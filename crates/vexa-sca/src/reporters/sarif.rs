use crate::scanner::vuln_scanner::ScanResult;
use crate::types::{ReachabilityStatus, RemediationAction, SeverityLevel};
use serde_json::json;
use std::collections::HashMap;
use std::path::Path;

/// Formats a scan result into standard OASIS SARIF v2.1.0 JSON format.
/// Adheres strictly to GitHub Code Scanning & GitLab SAST SARIF ingestion standards.
pub fn format_sarif_report(
    scan_result: &ScanResult,
    remediations: &[RemediationAction],
    manifest_file: Option<&Path>,
) -> String {
    let manifest_uri = manifest_file
        .map(|p| {
            // Preserve relative POSIX paths (e.g. "frontend/package-lock.json") for monorepo
            // GitHub Code Scanning deep links; only fall back to file_name() for absolute paths.
            if p.is_absolute() {
                p.file_name()
                    .map(|f| f.to_string_lossy().to_string())
                    .unwrap_or_else(|| "package-lock.json".to_string())
            } else {
                let norm = p.to_string_lossy().replace('\\', "/");
                norm.trim_start_matches("./").to_string()
            }
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "package-lock.json".to_string());

    let mut rules = Vec::new();
    let mut rule_id_to_index: HashMap<String, usize> = HashMap::new();
    let mut results = Vec::new();

    // Map remediation advice by package for quick lookup
    let _rem_map: HashMap<&str, &RemediationAction> = remediations
        .iter()
        .map(|r| (r.package.as_str(), r))
        .collect();

    for vuln in &scan_result.vulnerabilities {
        let rule_id = vuln.cve.as_deref().unwrap_or(&vuln.id).to_string();

        let rule_index = if let Some(&idx) = rule_id_to_index.get(&rule_id) {
            idx
        } else {
            let idx = rules.len();
            rule_id_to_index.insert(rule_id.clone(), idx);

            let sarif_level = match vuln.severity.level {
                SeverityLevel::Critical | SeverityLevel::High => "error",
                SeverityLevel::Medium => "warning",
                SeverityLevel::Low | SeverityLevel::Unknown => "note",
            };

            let help_text = if !vuln.fixed_in.is_empty() {
                format!(
                    "Upgrade affected package to a patched release (e.g. {}).",
                    vuln.fixed_in.join(", ")
                )
            } else {
                "No fixed version currently published; monitor upstream advisory or apply compensating controls.".to_string()
            };

            let help_md = format!(
                "### Remediation\n\n{}\n\n**Advisory**: `{}` ({})\n**Severity Score**: {:.1}\n**References**:\n{}",
                help_text,
                rule_id,
                vuln.ecosystem,
                vuln.severity.score,
                vuln.references
                    .iter()
                    .map(|r| format!("- [{}]({})", r, r))
                    .collect::<Vec<_>>()
                    .join("\n")
            );

            let precision = if vuln
                .reachability
                .as_ref()
                .is_some_and(|r| r.status == ReachabilityStatus::Reachable)
            {
                "high"
            } else if !vuln.is_transitive {
                "medium"
            } else {
                "low"
            };

            let mut tags = vec![
                "security".to_string(),
                "sca".to_string(),
                vuln.ecosystem.clone(),
            ];
            for cwe in &vuln.cwes {
                tags.push(cwe.clone());
            }
            if let Some(tax) = vexa_core::ai_taxonomy::map_rule_id(&rule_id) {
                tags.extend(tax.to_tags());
            }

            let rule_obj = json!({
                "id": rule_id,
                "name": format!("{}_{}", vuln.package.replace('/', "_").replace('@', ""), vuln.id.replace('-', "_")),
                "shortDescription": {
                    "text": vuln.title
                },
                "fullDescription": {
                    "text": vuln.details.as_deref().unwrap_or(&vuln.title)
                },
                "help": {
                    "text": help_text,
                    "markdown": help_md
                },
                "defaultConfiguration": {
                    "level": sarif_level
                },
                "properties": {
                    "security-severity": format!("{:.1}", vuln.severity.score),
                    "tags": tags,
                    "precision": precision
                }
            });

            rules.push(rule_obj);
            idx
        };

        let sarif_level = match vuln.severity.level {
            SeverityLevel::Critical | SeverityLevel::High => "error",
            SeverityLevel::Medium => "warning",
            SeverityLevel::Low | SeverityLevel::Unknown => "note",
        };

        // Determine location: if AST reachability pinpointed a call site, use that; else manifest file
        let (location_uri, line_number, snippet) = if let Some(reach) = &vuln.reachability {
            if reach.status == ReachabilityStatus::Reachable && !reach.call_sites.is_empty() {
                let site = &reach.call_sites[0];
                let norm_file = site.file.replace('\\', "/");
                (norm_file, site.line, Some(site.code.clone()))
            } else {
                (manifest_uri.clone(), 1, None)
            }
        } else {
            (manifest_uri.clone(), 1, None)
        };

        let fix_advice = if !vuln.fixed_in.is_empty() {
            format!("Upgrade to {}", vuln.fixed_in.join(", "))
        } else {
            "No fix available".to_string()
        };

        let message_text = format!(
            "Vulnerability {} in {}@{}: {}. {}",
            vuln.id, vuln.package, vuln.version, vuln.title, fix_advice
        );

        let mut location_region = json!({
            "startLine": line_number
        });
        if let Some(snip) = snippet {
            location_region["snippet"] = json!({ "text": snip });
        }

        let reach_str = vuln
            .reachability
            .as_ref()
            .map(|r| match r.status {
                ReachabilityStatus::Reachable => "REACHABLE",
                ReachabilityStatus::Unreachable => "UNREACHABLE",
                ReachabilityStatus::Unknown => "UNKNOWN",
            })
            .unwrap_or("NOT_EVALUATED");

        let dep_path = vuln
            .paths
            .first()
            .map(|p| p.join(" > "))
            .unwrap_or_else(|| vuln.pkg_id.clone());

        let result_obj = json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": sarif_level,
            "message": {
                "text": message_text
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": location_uri,
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": location_region
                    }
                }
            ],
            "partialFingerprints": {
                "vexaFindingFingerprint/v1": vuln.fingerprint.clone()
            },
            "properties": {
                "package": vuln.package,
                "version": vuln.version,
                "ecosystem": vuln.ecosystem,
                "isTransitive": vuln.is_transitive,
                "reachability": reach_str,
                "dependencyPath": dep_path,
                "fingerprint": vuln.fingerprint,
                "usageSignal": vuln.usage_signal.as_str(),
                "priorityScore": vuln.priority_score
            }
        });

        results.push(result_obj);
    }

    // Export Supply Chain & Behavioral Risk Signals into SARIF
    for sc in &scan_result.supply_chain_findings {
        let rule_id = sc.rule_id.clone();
        let (sarif_level, sec_score) = match sc.severity {
            SeverityLevel::Critical => ("error", "9.5"),
            SeverityLevel::High => ("error", "7.8"),
            SeverityLevel::Medium => ("warning", "5.5"),
            SeverityLevel::Low | SeverityLevel::Unknown => ("note", "3.0"),
        };
        let rule_index = if let Some(&idx) = rule_id_to_index.get(&rule_id) {
            idx
        } else {
            let idx = rules.len();
            rule_id_to_index.insert(rule_id.clone(), idx);
            let mut tags = vec![
                "security".to_string(),
                "supply-chain".to_string(),
                sc.signal_name.clone(),
            ];
            if let Some(tax) = vexa_core::ai_taxonomy::map_rule_id(&rule_id) {
                tags.extend(tax.to_tags());
            }
            rules.push(json!({
                "id": rule_id,
                "name": sc.signal_name,
                "shortDescription": { "text": format!("Supply Chain Signal: {}", sc.signal_name) },
                "fullDescription": { "text": sc.message },
                "defaultConfiguration": { "level": sarif_level },
                "properties": {
                    "security-severity": sec_score,
                    "tags": tags,
                    "precision": "medium"
                }
            }));
            idx
        };

        let loc_uri = sc
            .file_path
            .as_deref()
            .map(|p| p.replace('\\', "/").trim_start_matches("./").to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| manifest_uri.clone());
        let line_no = sc.line.unwrap_or(1).max(1);

        results.push(json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": sarif_level,
            "message": { "text": sc.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": loc_uri, "uriBaseId": "%SRCROOT%" },
                    "region": { "startLine": line_no }
                }
            }],
            "properties": {
                "category": "SUPPLY_CHAIN",
                "signalName": sc.signal_name
            }
        }));
    }

    // Export First-Party SAST & Secret Findings into SARIF
    for cf in &scan_result.code_findings {
        let rule_id = cf.rule_id.clone();
        let sev = SeverityLevel::from_str_loose(&cf.severity);
        let (sarif_level, sec_score) = match sev {
            SeverityLevel::Critical => ("error", "9.5"),
            SeverityLevel::High => ("error", "7.8"),
            SeverityLevel::Medium => ("warning", "5.5"),
            SeverityLevel::Low | SeverityLevel::Unknown => ("note", "3.0"),
        };
        let rule_index = if let Some(&idx) = rule_id_to_index.get(&rule_id) {
            idx
        } else {
            let idx = rules.len();
            rule_id_to_index.insert(rule_id.clone(), idx);
            let mut tags = vec!["security".to_string(), cf.category.to_lowercase()];
            if let Some(cwe) = &cf.cwe {
                tags.push(cwe.clone());
            }
            rules.push(json!({
                "id": rule_id,
                "name": cf.rule_id.replace('-', "_"),
                "shortDescription": { "text": cf.title },
                "fullDescription": { "text": cf.remediation.as_deref().unwrap_or(&cf.title) },
                "defaultConfiguration": { "level": sarif_level },
                "properties": {
                    "security-severity": sec_score,
                    "tags": tags,
                    "precision": "medium"
                }
            }));
            idx
        };

        let loc_uri = cf
            .file_path
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
        let line_no = cf.line.max(1);
        let msg = if let Some(rem) = &cf.remediation {
            format!("{}. {}", cf.title, rem)
        } else {
            cf.title.clone()
        };

        results.push(json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": sarif_level,
            "message": { "text": msg },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": loc_uri, "uriBaseId": "%SRCROOT%" },
                    "region": { "startLine": line_no }
                }
            }],
            "properties": {
                "category": cf.category,
                "cwe": cf.cwe
            }
        }));
    }

    let sarif_data = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vexa-sca",
                        "semanticVersion": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/vexa-sca/vexa-sca",
                        "rules": rules
                    }
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": {
                        "uri": "file:///"
                    }
                },
                "results": results
            }
        ]
    });

    serde_json::to_string_pretty(&sarif_data).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SeverityInfo;
    use crate::types::VulnerabilityFinding;
    use serde_json::Value;

    #[test]
    fn test_format_sarif_report_valid_schema() {
        let mut scan_result = ScanResult {
            scanned_packages_count: 5,
            ..Default::default()
        };

        scan_result.vulnerabilities.push(VulnerabilityFinding {
            id: "GHSA-35jh-r3h4-6jhm".to_string(),
            title: "Command Injection in lodash".to_string(),
            package: "lodash".to_string(),
            version: "4.17.15".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "lodash@4.17.15".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.4,
                vector: None,
            },
            cve: Some("CVE-2021-23337".to_string()),
            cwes: vec!["CWE-78".to_string()],
            fixed_in: vec!["4.17.21".to_string()],
            is_transitive: false,
            paths: vec![vec![
                "my-app@1.0.0".to_string(),
                "lodash@4.17.15".to_string(),
            ]],
            details: Some("A command injection flaw exists in lodash template.".to_string()),
            references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2021-23337".to_string()],
            reachability: None,
            ..Default::default()
        });

        let sarif_str =
            format_sarif_report(&scan_result, &[], Some(Path::new("package-lock.json")));
        let parsed: Value = serde_json::from_str(&sarif_str).expect("Valid JSON");

        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "vexa-sca");
        assert_eq!(
            parsed["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(parsed["runs"][0]["results"].as_array().unwrap().len(), 1);

        let res = &parsed["runs"][0]["results"][0];
        assert_eq!(res["ruleId"], "CVE-2021-23337");
        assert_eq!(res["level"], "error");
        assert_eq!(
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "package-lock.json"
        );
    }

    #[test]
    fn test_sarif_exports_sast_secrets_supply_chain_and_relative_paths() {
        let mut scan_result = ScanResult::default();
        scan_result.supply_chain_findings.push(
            crate::supply_chain::local_analyzer::SupplyChainFinding {
                rule_id: "SC-014".to_string(),
                signal_name: "github_actions_unpinned_ref".to_string(),
                severity: SeverityLevel::Medium,
                message: "Unpinned action".to_string(),
                file_path: Some(".github/workflows/ci.yml".to_string()),
                line: Some(12),
                snippet: None,
            },
        );
        scan_result
            .code_findings
            .push(crate::scanner::sast::CodeFinding {
                rule_id: "VEXA-SAST-001".to_string(),
                category: "SAST".to_string(),
                severity: "HIGH".to_string(),
                title: "Command injection".to_string(),
                cwe: Some("CWE-78".to_string()),
                file_path: "src/app.ts".to_string(),
                line: 42,
                matched_sink: Some("exec(cmd)".to_string()),
                remediation: Some("Use execFile".to_string()),
                ..Default::default()
            });
        let sarif_str = format_sarif_report(
            &scan_result,
            &[],
            Some(Path::new("frontend/package-lock.json")),
        );
        let parsed: Value = serde_json::from_str(&sarif_str).expect("Valid SARIF JSON");
        let results = parsed["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "SC-014");
        assert_eq!(results[1]["ruleId"], "VEXA-SAST-001");
    }
}
