use crate::core::dep_graph::DepGraph;
use crate::licenses::license_scanner::LicenseAudit;
use crate::scanner::vuln_scanner::ScanResult;
use chrono::Utc;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[value(rename_all = "lower")]
pub enum SbomFormat {
    #[value(name = "cyclonedx", alias = "cdx")]
    CycloneDx,
    #[value(name = "spdx")]
    Spdx,
}

impl SbomFormat {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        let up = s.trim().to_uppercase();
        if up.contains("CYCLONE") || up.contains("CDX") {
            Some(SbomFormat::CycloneDx)
        } else if up.contains("SPDX") {
            Some(SbomFormat::Spdx)
        } else {
            None
        }
    }
}

fn decode_base64_to_hex(input: &str) -> Option<String> {
    const B64_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut table = [255u8; 256];
    for (i, &c) in B64_CHARS.iter().enumerate() {
        table[c as usize] = i as u8;
    }
    let bytes = input.trim_end_matches('=').as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        let val = table[b as usize];
        if val == 255 {
            return None;
        }
        buffer = (buffer << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(hex::encode(decoded))
}

fn is_known_spdx_id(token: &str) -> bool {
    matches!(
        token,
        "MIT"
            | "Apache-2.0"
            | "ISC"
            | "BSD-2-Clause"
            | "BSD-3-Clause"
            | "BSD-4-Clause"
            | "0BSD"
            | "CC0-1.0"
            | "CC-BY-3.0"
            | "CC-BY-4.0"
            | "CC-BY-SA-4.0"
            | "Unlicense"
            | "WTFPL"
            | "Zlib"
            | "BlueOak-1.0.0"
            | "Python-2.0"
            | "Artistic-2.0"
            | "BSL-1.0"
            | "UPL-1.0"
            | "MPL-2.0"
            | "LGPL-2.1-only"
            | "LGPL-2.1-or-later"
            | "LGPL-3.0-only"
            | "LGPL-3.0-or-later"
            | "EPL-1.0"
            | "EPL-2.0"
            | "CDDL-1.0"
            | "CPL-1.0"
            | "GPL-2.0-only"
            | "GPL-2.0-or-later"
            | "GPL-3.0-only"
            | "GPL-3.0-or-later"
            | "AGPL-3.0-only"
            | "AGPL-3.0-or-later"
            | "SSPL-1.0"
            | "BUSL-1.1"
            | "Elastic-2.0"
    )
}

fn detect_cvss_method(vector: Option<&str>) -> &'static str {
    match vector.map(str::trim) {
        Some(v) if v.starts_with("CVSS:4.") => "CVSSv4",
        Some(v) if v.starts_with("CVSS:3.1/") => "CVSSv31",
        Some(v) if v.starts_with("CVSS:3.0/") => "CVSSv3",
        Some(v) if v.starts_with("AV:") || v.starts_with("(AV:") => "CVSSv2",
        _ => "other",
    }
}

/// Generates a standard CycloneDX v1.6 JSON Software & AI Bill of Materials (SBOM + AI-BOM)
pub fn format_cyclonedx_sbom(
    dep_graph: &DepGraph,
    scan_result: Option<&ScanResult>,
    license_audit: Option<&LicenseAudit>,
) -> String {
    let timestamp = Utc::now().to_rfc3339();

    // Map licenses by package id (name@version)
    let license_map: HashMap<String, String> = if let Some(audit) = license_audit {
        audit
            .results
            .iter()
            .map(|r| (format!("{}@{}", r.package, r.version), r.license.clone()))
            .collect()
    } else {
        HashMap::new()
    };

    // Deterministic RFC 4122 UUID v5 serialNumber from root_node_id and timestamp
    let mut hasher = Sha256::new();
    hasher.update(dep_graph.root_node_id.as_bytes());
    hasher.update(timestamp.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hasher.finalize()[..16]);
    // Set RFC 4122 version 5 (0101) and variant 1 (10xx) bits
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hash_hex = hex::encode(bytes);
    let serial_number = format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hash_hex[0..8],
        &hash_hex[8..12],
        &hash_hex[12..16],
        &hash_hex[16..20],
        &hash_hex[20..32]
    );

    let root_pkg = &dep_graph.root_pkg;

    let metadata_component = json!({
        "type": "application",
        "name": root_pkg.name,
        "version": root_pkg.version,
        "purl": root_pkg.purl,
        "bom-ref": dep_graph.root_node_id.clone()
    });

    let mut components = Vec::new();
    let all_nodes = dep_graph.get_all_nodes();

    for node in &all_nodes {
        if node.node_id == dep_graph.root_node_id {
            continue;
        }

        if let Some(pkg) = dep_graph.get_pkg(&node.pkg_id) {
            let pkg_key = format!("{}@{}", pkg.name, pkg.version);
            let lic = license_map.get(&pkg_key);

            let mut comp_obj = json!({
                "type": "library",
                "name": pkg.name,
                "version": pkg.version,
                "purl": pkg.purl,
                "bom-ref": node.node_id.clone(),
                "scope": if node.info.scope == "dev" { "optional" } else { "required" }
            });

            if let Some(l) = lic {
                if l.contains(" OR ") || l.contains(" AND ") || l.contains('/') {
                    let sanitized = l.replace('/', " OR ");
                    comp_obj["licenses"] = json!([
                        {
                            "expression": sanitized
                        }
                    ]);
                } else {
                    let canonical =
                        crate::licenses::license_scanner::LicenseScanner::canonicalize_spdx_id(l);
                    if is_known_spdx_id(&canonical) {
                        comp_obj["licenses"] = json!([
                            {
                                "license": {
                                    "id": canonical
                                }
                            }
                        ]);
                    } else {
                        comp_obj["licenses"] = json!([
                            {
                                "license": {
                                    "name": l
                                }
                            }
                        ]);
                    }
                }
            }

            if let Some(integrity) = &node.info.integrity {
                let raw_hash = integrity
                    .trim_start_matches("sha512-")
                    .trim_start_matches("sha384-")
                    .trim_start_matches("sha256-")
                    .trim_start_matches("sha1-")
                    .trim_start_matches("md5-");

                let hex_content = if matches!(raw_hash.len(), 32 | 40 | 64 | 96 | 128)
                    && raw_hash.chars().all(|c| c.is_ascii_hexdigit())
                {
                    Some(raw_hash.to_lowercase())
                } else {
                    decode_base64_to_hex(raw_hash)
                };

                if let Some(content) = hex_content {
                    let alg = match content.len() {
                        32 => Some("MD5"),
                        40 => Some("SHA-1"),
                        64 => Some("SHA-256"),
                        96 => Some("SHA-384"),
                        128 => Some("SHA-512"),
                        _ => None,
                    };
                    if let Some(alg) = alg {
                        comp_obj["hashes"] = json!([
                            {
                                "alg": alg,
                                "content": content
                            }
                        ]);
                    }
                }
            }

            components.push(comp_obj);
        }
    }

    // Build dependency relationships
    let mut dependencies = Vec::new();
    for node in &all_nodes {
        dependencies.push(json!({
            "ref": node.node_id,
            "dependsOn": node.deps
        }));
    }

    // Optional vulnerabilities block
    let mut vulnerabilities = Vec::new();
    if let Some(sr) = scan_result {
        for v in &sr.vulnerabilities {
            let advisory_source = if v.id.starts_with("GHSA-") {
                "GitHub Advisory Database"
            } else if v.id.starts_with("CVE-") {
                "NVD"
            } else {
                "OSV"
            };
            let cvss_method = detect_cvss_method(v.severity.vector.as_deref());
            let mut rating = json!({
                "source": { "name": advisory_source },
                "score": v.severity.score,
                "severity": v.severity.level.as_str().to_lowercase(),
                "method": cvss_method
            });
            if let Some(vec) = &v.severity.vector {
                rating["vector"] = json!(vec);
            }
            let ratings = vec![rating];

            let target_ref = all_nodes
                .iter()
                .find(|n| {
                    if let Some(pkg) = dep_graph.get_pkg(&n.pkg_id) {
                        pkg.name == v.package && pkg.version == v.version
                    } else {
                        false
                    }
                })
                .map(|n| n.node_id.clone())
                .unwrap_or_else(|| {
                    let prefix = if !dep_graph.pkg_manager.name.is_empty() {
                        dep_graph.pkg_manager.name.as_str()
                    } else {
                        "cargo"
                    };
                    format!("{}:{}@{}", prefix, v.package, v.version)
                });

            let mut vuln_obj = json!({
                "id": v.cve.as_deref().unwrap_or(&v.id),
                "source": {
                    "name": if v.id.starts_with("GHSA") { "GitHub Advisory Database" } else { "OSV" },
                    "url": v.references.first().cloned().unwrap_or_else(|| "https://osv.dev".to_string())
                },
                "ratings": ratings,
                "description": v.details.as_deref().unwrap_or(&v.title),
                "affects": [
                    {
                        "ref": target_ref
                    }
                ]
            });

            // Add CWEs if available
            let cwe_ids: Vec<u32> = v
                .cwes
                .iter()
                .filter_map(|c| {
                    c.trim_start_matches("CWE-")
                        .trim_start_matches("cwe-")
                        .parse::<u32>()
                        .ok()
                })
                .collect();
            if !cwe_ids.is_empty() {
                vuln_obj["cwes"] = json!(cwe_ids);
            }

            // VEX / Reachability analysis state (FR-009: emit `not_affected` ONLY with positive proof)
            if let Some(reach) = &v.reachability {
                use crate::types::{ReachabilityStatus, ReasonCode};
                let is_positive_proof_unreachable = reach.status == ReachabilityStatus::Unreachable
                    && reach.reason_code == Some(ReasonCode::AnalysisCompleteNoUsage);

                let analysis = match reach.status {
                    ReachabilityStatus::Reachable if v.is_kev => json!({
                        "state": "exploitable",
                        "detail": "Direct call site detected to vulnerable symbol and advisory is listed in KEV."
                    }),
                    ReachabilityStatus::Reachable => json!({
                        "state": "exploitable",
                        "detail": "Direct call site detected to vulnerable symbol in analyzed source (reachable; exploitability requires runtime context)."
                    }),
                    ReachabilityStatus::Unreachable if is_positive_proof_unreachable => json!({
                        "state": "not_affected",
                        "justification": "code_not_reachable",
                        "detail": "Positive-proof AST reachability confirmed no import or call path to the vulnerable symbol within analyzed scope."
                    }),
                    _ => json!({
                        "state": "in_triage",
                        "detail": "Under triage; inconclusive evidence in current analysis scope."
                    }),
                };
                vuln_obj["analysis"] = analysis;
            }

            vulnerabilities.push(vuln_obj);
        }
    }

    let mut services = Vec::new();
    let mut seen_model_refs = std::collections::HashSet::new();
    let mut seen_service_refs = std::collections::HashSet::new();

    if let Some(sr) = scan_result {
        for sc in &sr.supply_chain_findings {
            if sc.rule_id == "SC-018" {
                if let Some(ref fp) = sc.file_path {
                    let bom_ref = format!("model:{}", fp);
                    if seen_model_refs.insert(bom_ref.clone()) {
                        let name = fp.rsplit('/').next().unwrap_or(fp.as_str()).to_string();
                        components.push(json!({
                            "type": "machine-learning-model",
                            "bom-ref": bom_ref,
                            "name": name,
                            "properties": [
                                { "name": "vexa:ai:asset_kind", "value": "ml-model" },
                                { "name": "vexa:ai:file_path", "value": fp },
                                { "name": "vexa:ai:rule_id", "value": sc.rule_id },
                                { "name": "vexa:ai:signal", "value": sc.signal_name }
                            ]
                        }));
                    }
                }
            } else if sc.rule_id == "SC-015" {
                if let Some(ref fp) = sc.file_path {
                    let bom_ref = format!("mcp:{}", fp);
                    if seen_service_refs.insert(bom_ref.clone()) {
                        services.push(json!({
                            "bom-ref": bom_ref,
                            "name": fp,
                            "x-trust-boundary": true,
                            "properties": [
                                { "name": "vexa:ai:asset_kind", "value": "mcp-server" },
                                { "name": "vexa:ai:rule_id", "value": sc.rule_id },
                                { "name": "vexa:ai:signal", "value": sc.signal_name }
                            ]
                        }));
                    }
                }
            }
        }
    }

    let mut cyclonedx = json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [
                {
                    "vendor": "Vexa",
                    "name": "vexa-sca",
                    "version": env!("CARGO_PKG_VERSION")
                }
            ],
            "component": metadata_component
        },
        "components": components,
        "dependencies": dependencies
    });

    if !services.is_empty() {
        cyclonedx["services"] = json!(services);
    }

    if !vulnerabilities.is_empty() {
        cyclonedx["vulnerabilities"] = json!(vulnerabilities);
    }

    serde_json::to_string_pretty(&cyclonedx).unwrap_or_else(|_| "{}".to_string())
}

/// Sanitizes license string for SPDX 2.3 expression compliance
fn sanitize_spdx_license(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("UNKNOWN") {
        "NOASSERTION".to_string()
    } else if trimmed.contains('/') {
        trimmed.replace(" / ", " OR ").replace('/', " OR ")
    } else {
        trimmed.to_string()
    }
}

/// Generates a standard SPDX v2.3 JSON Software Bill of Materials (SBOM)
pub fn format_spdx_sbom(
    dep_graph: &DepGraph,
    scan_result: Option<&ScanResult>,
    license_audit: Option<&LicenseAudit>,
) -> String {
    let timestamp = Utc::now().to_rfc3339();

    let root_pkg = &dep_graph.root_pkg;

    let doc_namespace = format!(
        "https://spdx.org/spdxdocs/{}-{}-{}",
        root_pkg.name.replace(['/', '\\'], "-"),
        root_pkg.version,
        Utc::now().format("%Y%m%d%H%M%S")
    );

    let license_map: HashMap<String, String> = if let Some(audit) = license_audit {
        audit
            .results
            .iter()
            .map(|r| (format!("{}@{}", r.package, r.version), r.license.clone()))
            .collect()
    } else {
        HashMap::new()
    };

    let mut packages = Vec::new();
    let mut relationships = Vec::new();

    let root_spdx_id = "SPDXRef-RootPackage".to_string();

    // Document describes root
    relationships.push(json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_spdx_id.clone()
    }));

    // Add root package (with NTIA and SPDX mandatory fields)
    packages.push(json!({
        "SPDXID": root_spdx_id.clone(),
        "name": root_pkg.name,
        "versionInfo": root_pkg.version,
        "supplier": "NOASSERTION",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "copyrightText": "NOASSERTION",
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": root_pkg.purl
            }
        ]
    }));

    let all_nodes = dep_graph.get_all_nodes();
    let mut node_to_spdx: HashMap<String, String> = HashMap::new();
    node_to_spdx.insert(dep_graph.root_node_id.clone(), root_spdx_id);

    let mut counter = 1;
    for node in &all_nodes {
        if node.node_id == dep_graph.root_node_id {
            continue;
        }

        if let Some(pkg) = dep_graph.get_pkg(&node.pkg_id) {
            let spdx_id = format!("SPDXRef-Package-{}", counter);
            counter += 1;
            node_to_spdx.insert(node.node_id.clone(), spdx_id.clone());

            let pkg_key = format!("{}@{}", pkg.name, pkg.version);
            let raw_lic = license_map
                .get(&pkg_key)
                .map(|s| s.as_str())
                .unwrap_or("NOASSERTION");
            let lic = sanitize_spdx_license(raw_lic);

            let mut external_refs = vec![json!({
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": pkg.purl
            })];

            // If scan_result is available, link security advisories affecting this component
            if let Some(sr) = scan_result {
                for v in &sr.vulnerabilities {
                    if v.package == pkg.name && v.version == pkg.version {
                        let ref_loc = v.references.first().cloned().unwrap_or_else(|| {
                            if v.id.starts_with("GHSA") {
                                format!("https://github.com/advisories/{}", v.id)
                            } else {
                                format!("https://osv.dev/vulnerability/{}", v.id)
                            }
                        });
                        external_refs.push(json!({
                            "referenceCategory": "SECURITY",
                            "referenceType": "advisory",
                            "referenceLocator": ref_loc,
                            "comment": format!("{}: {}", v.id, v.title)
                        }));
                    }
                }
            }

            let mut pkg_obj = json!({
                "SPDXID": spdx_id,
                "name": pkg.name,
                "versionInfo": pkg.version,
                "supplier": "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": false,
                "copyrightText": "NOASSERTION",
                "licenseConcluded": lic,
                "licenseDeclared": lic,
                "externalRefs": external_refs
            });

            // Add artifact verification checksum if available (SPDX 2.3 §7.10 requires lowercase hex)
            if let Some(integrity) = &node.info.integrity {
                let raw_hash = integrity
                    .trim_start_matches("sha512-")
                    .trim_start_matches("sha384-")
                    .trim_start_matches("sha256-")
                    .trim_start_matches("sha1-")
                    .trim_start_matches("md5-");
                let hex_val = if matches!(raw_hash.len(), 32 | 40 | 64 | 96 | 128)
                    && raw_hash.chars().all(|c| c.is_ascii_hexdigit())
                {
                    Some(raw_hash.to_ascii_lowercase())
                } else {
                    decode_base64_to_hex(raw_hash)
                };
                if let Some(val) = hex_val {
                    let alg = match val.len() {
                        32 => Some("MD5"),
                        40 => Some("SHA1"),
                        64 => Some("SHA256"),
                        96 => Some("SHA384"),
                        128 => Some("SHA512"),
                        _ => None,
                    };
                    if let Some(alg) = alg {
                        pkg_obj["checksums"] = json!([
                            {
                                "algorithm": alg,
                                "checksumValue": val
                            }
                        ]);
                    }
                }
            }

            packages.push(pkg_obj);
        }
    }

    // Map dependencies to SPDX relationships
    for node in &all_nodes {
        if let Some(from_id) = node_to_spdx.get(&node.node_id) {
            for child_id in &node.deps {
                if let Some(to_id) = node_to_spdx.get(child_id) {
                    relationships.push(json!({
                        "spdxElementId": from_id,
                        "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": to_id
                    }));
                }
            }
        }
    }

    let spdx_doc = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": root_pkg.name,
        "documentNamespace": doc_namespace,
        "creationInfo": {
            "created": timestamp,
            "creators": [
                concat!("Tool: vexa-sca-", env!("CARGO_PKG_VERSION")),
                "Organization: Vexa"
            ]
        },
        "packages": packages,
        "relationships": relationships
    });

    serde_json::to_string_pretty(&spdx_doc).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::dep_graph::{NodeInfo, PkgManagerInfo};
    use crate::types::PkgInfo;
    use serde_json::Value;

    fn build_test_graph() -> DepGraph {
        let root = PkgInfo::new("test-app", "1.0.0", "npm");
        let mut graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "npm".to_string(),
                version: "8.0.0".to_string(),
            },
        );

        let lodash = PkgInfo::new("lodash", "4.17.15", "npm");
        graph.add_pkg(lodash.clone());
        let node_id = "npm:lodash@4.17.15".to_string();
        graph.add_node(
            node_id.clone(),
            lodash.id.clone(),
            NodeInfo {
                scope: "prod".to_string(),
                path: None,
                integrity: None,
            },
        );
        let _ = graph.add_edge(&graph.root_node_id.clone(), &node_id);

        graph
    }

    #[test]
    fn test_cyclonedx_sbom_generation() {
        let graph = build_test_graph();
        let cdx_json = format_cyclonedx_sbom(&graph, None, None);
        let parsed: Value = serde_json::from_str(&cdx_json).expect("valid CycloneDX JSON");

        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.6");
        assert_eq!(parsed["components"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["components"][0]["name"], "lodash");
        assert_eq!(parsed["components"][0]["version"], "4.17.15");
        assert_eq!(parsed["components"][0]["purl"], "pkg:npm/lodash@4.17.15");
    }

    #[test]
    fn test_spdx_sbom_generation() {
        let graph = build_test_graph();
        let spdx_json = format_spdx_sbom(&graph, None, None);
        let parsed: Value = serde_json::from_str(&spdx_json).expect("valid SPDX JSON");

        assert_eq!(parsed["spdxVersion"], "SPDX-2.3");
        assert_eq!(parsed["dataLicense"], "CC0-1.0");
        let pkgs = parsed["packages"].as_array().unwrap();
        assert!(pkgs.len() >= 2);
        // Verify NTIA Minimum Elements and SPDX 2.3 mandatory fields
        assert_eq!(pkgs[0]["supplier"], "NOASSERTION");
        assert_eq!(pkgs[0]["copyrightText"], "NOASSERTION");
        assert_eq!(pkgs[1]["supplier"], "NOASSERTION");
        assert_eq!(pkgs[1]["copyrightText"], "NOASSERTION");
    }

    #[test]
    fn test_spdx_sbom_compliance_and_security_advisories() {
        use crate::licenses::license_scanner::{
            LicenseAudit, LicenseCategory, LicenseRisk, PackageLicenseResult,
        };
        use crate::types::{SeverityInfo, SeverityLevel, VulnerabilityFinding};

        let root = PkgInfo::new("agentcontrol", "1.0.95", "cargo");
        let mut graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "cargo".to_string(),
                version: "1.90.0".to_string(),
            },
        );

        let pkg = PkgInfo::new("jsonwebtoken", "9.3.1", "cargo");
        graph.add_pkg(pkg.clone());
        let node_id = "cargo:jsonwebtoken@9.3.1".to_string();
        graph.add_node(
            node_id.clone(),
            pkg.id.clone(),
            NodeInfo {
                scope: "prod".to_string(),
                path: None,
                integrity: Some(
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                ),
            },
        );
        let _ = graph.add_edge(&graph.root_node_id.clone(), &node_id);

        let scan_result = ScanResult {
            vulnerabilities: vec![VulnerabilityFinding {
                id: "CVE-2026-25537".to_string(),
                title: "Type confusion in jsonwebtoken".to_string(),
                package: "jsonwebtoken".to_string(),
                version: "9.3.1".to_string(),
                ecosystem: "cargo".to_string(),
                pkg_id: "crates.io/jsonwebtoken@9.3.1".to_string(),
                severity: SeverityInfo {
                    level: SeverityLevel::High,
                    score: 7.5,
                    vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H".to_string()),
                },
                cve: Some("CVE-2026-25537".to_string()),
                cwes: vec!["CWE-843".to_string()],
                fixed_in: vec![],
                is_transitive: false,
                paths: vec![],
                details: Some("Validation logic bypass".to_string()),
                references: vec!["https://github.com/Keats/jsonwebtoken".to_string()],
                reachability: None,
                aliases: vec![],
                advisory_category: Default::default(),
                epss: None,
                fingerprint: "test-fp-1".to_string(),
                usage_signal: crate::types::UsageSignal::Unknown,
                reason_code: None,
                priority_score: 5.0,
                is_new: true,
                ..Default::default()
            }],
            ..Default::default()
        };

        let license_audit = LicenseAudit {
            summary: Default::default(),
            results: vec![PackageLicenseResult {
                package: "jsonwebtoken".to_string(),
                version: "9.3.1".to_string(),
                ecosystem: "cargo".to_string(),
                license: "MIT/Apache-2.0".to_string(), // Slashes should be sanitized to "MIT OR Apache-2.0"
                category: LicenseCategory::Permissive,
                risk: LicenseRisk {
                    level: "LOW".to_string(),
                    score: 0,
                },
                ..Default::default()
            }],
        };

        let spdx_json = format_spdx_sbom(&graph, Some(&scan_result), Some(&license_audit));
        let parsed: Value = serde_json::from_str(&spdx_json).expect("valid SPDX JSON");

        let pkgs = parsed["packages"].as_array().unwrap();
        let target_pkg = pkgs
            .iter()
            .find(|p| p["name"] == "jsonwebtoken")
            .expect("jsonwebtoken package");

        // Verify license was sanitized from "MIT/Apache-2.0" to "MIT OR Apache-2.0"
        assert_eq!(target_pkg["licenseConcluded"], "MIT OR Apache-2.0");
        assert_eq!(target_pkg["licenseDeclared"], "MIT OR Apache-2.0");

        // Verify checksums
        assert_eq!(target_pkg["checksums"][0]["algorithm"], "SHA256");
        assert_eq!(
            target_pkg["checksums"][0]["checksumValue"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        // Verify security advisory externalRefs
        let refs = target_pkg["externalRefs"].as_array().unwrap();
        let sec_ref = refs
            .iter()
            .find(|r| r["referenceCategory"] == "SECURITY")
            .expect("security externalRef");
        assert_eq!(sec_ref["referenceType"], "advisory");
        assert_eq!(
            sec_ref["referenceLocator"],
            "https://github.com/Keats/jsonwebtoken"
        );
    }

    #[test]
    fn test_cyclonedx_sbom_affects_ref_and_spdx_expression() {
        use crate::licenses::license_scanner::{
            LicenseAudit, LicenseCategory, LicenseRisk, PackageLicenseResult,
        };
        use crate::types::{SeverityInfo, SeverityLevel, VulnerabilityFinding};

        let root = PkgInfo::new("agentcontrol", "1.0.95", "cargo");
        let mut graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "cargo".to_string(),
                version: "1.90.0".to_string(),
            },
        );

        let pkg = PkgInfo::new("jsonwebtoken", "9.3.1", "cargo");
        graph.add_pkg(pkg.clone());
        let node_id = "cargo:jsonwebtoken@9.3.1".to_string();
        graph.add_node(
            node_id.clone(),
            pkg.id.clone(),
            NodeInfo {
                scope: "prod".to_string(),
                path: None,
                integrity: Some(
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                ),
            },
        );
        let _ = graph.add_edge(&graph.root_node_id.clone(), &node_id);

        let scan_result = ScanResult {
            vulnerabilities: vec![VulnerabilityFinding {
                id: "CVE-2026-25537".to_string(),
                title: "Type confusion in jsonwebtoken".to_string(),
                package: "jsonwebtoken".to_string(),
                version: "9.3.1".to_string(),
                ecosystem: "cargo".to_string(),
                pkg_id: "crates.io/jsonwebtoken@9.3.1".to_string(),
                severity: SeverityInfo {
                    level: SeverityLevel::High,
                    score: 7.5,
                    vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H".to_string()),
                },
                cve: Some("CVE-2026-25537".to_string()),
                cwes: vec!["CWE-843".to_string()],
                fixed_in: vec![],
                is_transitive: false,
                paths: vec![],
                details: Some("Validation logic bypass".to_string()),
                references: vec!["https://github.com/Keats/jsonwebtoken".to_string()],
                reachability: None,
                aliases: vec![],
                advisory_category: Default::default(),
                epss: None,
                fingerprint: "test-fp-2".to_string(),
                usage_signal: crate::types::UsageSignal::Unknown,
                reason_code: None,
                priority_score: 5.0,
                is_new: true,
                ..Default::default()
            }],
            ..Default::default()
        };

        let license_audit = LicenseAudit {
            summary: Default::default(),
            results: vec![PackageLicenseResult {
                package: "jsonwebtoken".to_string(),
                version: "9.3.1".to_string(),
                ecosystem: "cargo".to_string(),
                license: "(MIT OR Apache-2.0) AND Unicode-3.0".to_string(),
                category: LicenseCategory::Permissive,
                risk: LicenseRisk {
                    level: "LOW".to_string(),
                    score: 0,
                },
                ..Default::default()
            }],
        };

        let cdx_json = format_cyclonedx_sbom(&graph, Some(&scan_result), Some(&license_audit));
        let parsed: Value = serde_json::from_str(&cdx_json).expect("valid CycloneDX JSON");

        // Verify component bom-ref and hash
        let comp = &parsed["components"][0];
        assert_eq!(comp["bom-ref"], "cargo:jsonwebtoken@9.3.1");
        assert_eq!(
            comp["licenses"][0]["expression"],
            "(MIT OR Apache-2.0) AND Unicode-3.0"
        );
        assert_eq!(comp["hashes"][0]["alg"], "SHA-256");

        // Verify vulnerability affects matches bom-ref exactly!
        let vuln = &parsed["vulnerabilities"][0];
        assert_eq!(vuln["id"], "CVE-2026-25537");
        assert_eq!(vuln["affects"][0]["ref"], "cargo:jsonwebtoken@9.3.1");
        assert_eq!(
            vuln["ratings"][0]["vector"],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
        );
        assert_eq!(vuln["cwes"][0], 843);
    }

    #[test]
    fn test_cyclonedx_vex_emits_not_affected_only_with_positive_proof() {
        let root_pkg = PkgInfo::new("demo-app", "1.0.0", "npm");
        let mut graph = DepGraph::new(
            root_pkg,
            PkgManagerInfo {
                name: "npm".to_string(),
                version: "10".to_string(),
            },
        );
        let lodash = PkgInfo::new("lodash", "4.17.20", "npm");
        graph.add_pkg(lodash.clone());
        graph.add_node(
            "npm:lodash@4.17.20".to_string(),
            lodash.id,
            NodeInfo {
                scope: "prod".to_string(),
                path: None,
                integrity: None,
            },
        );
        let _ = graph.add_edge(&graph.root_node_id.clone(), "npm:lodash@4.17.20");

        let scan_result = ScanResult {
            vulnerabilities: vec![
                crate::types::VulnerabilityFinding {
                    id: "CVE-2021-23337".to_string(),
                    package: "lodash".to_string(),
                    version: "4.17.20".to_string(),
                    ecosystem: "npm".to_string(),
                    pkg_id: "lodash@4.17.20".to_string(),
                    reachability: Some(crate::types::ReachabilityResult {
                        status: crate::types::ReachabilityStatus::Unreachable,
                        is_direct_call: false,
                        call_sites: vec![],
                        target_functions: vec!["template".to_string()],
                        reason_code: Some(crate::types::ReasonCode::AnalysisCompleteNoUsage),
                        analyzer_version: env!("CARGO_PKG_VERSION").to_string(),
                    }),
                    ..Default::default()
                },
                crate::types::VulnerabilityFinding {
                    id: "CVE-2020-8203".to_string(),
                    package: "lodash".to_string(),
                    version: "4.17.20".to_string(),
                    ecosystem: "npm".to_string(),
                    pkg_id: "lodash@4.17.20".to_string(),
                    reachability: Some(crate::types::ReachabilityResult {
                        status: crate::types::ReachabilityStatus::Unknown,
                        is_direct_call: false,
                        call_sites: vec![],
                        target_functions: vec![],
                        reason_code: Some(crate::types::ReasonCode::NoSymbolData),
                        analyzer_version: env!("CARGO_PKG_VERSION").to_string(),
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let cdx_json = format_cyclonedx_sbom(&graph, Some(&scan_result), None);
        let parsed: Value = serde_json::from_str(&cdx_json).expect("valid CycloneDX JSON");
        assert_eq!(
            parsed["vulnerabilities"][0]["analysis"]["state"],
            "not_affected"
        );
        assert_eq!(
            parsed["vulnerabilities"][0]["analysis"]["justification"],
            "code_not_reachable"
        );
        assert_eq!(
            parsed["vulnerabilities"][1]["analysis"]["state"],
            "in_triage"
        );
        assert!(parsed["vulnerabilities"][1]["analysis"]["justification"].is_null());
    }

    #[test]
    fn test_cyclonedx_1_6_includes_ai_models_and_mcp_services() {
        use crate::scanner::vuln_scanner::ScanResult;
        use crate::supply_chain::local_analyzer::SupplyChainFinding;
        use crate::types::SeverityLevel;

        let root_pkg = crate::types::PkgInfo::new("ai-app", "1.0.0", "PyPI");
        let graph = DepGraph::new(
            root_pkg,
            crate::core::dep_graph::PkgManagerInfo {
                name: "uv".to_string(),
                version: "0.4.0".to_string(),
            },
        );
        let sr = ScanResult {
            supply_chain_findings: vec![
                SupplyChainFinding {
                    rule_id: "SC-018".to_string(),
                    signal_name: "ai_model_pickle_rce".to_string(),
                    severity: SeverityLevel::Critical,
                    message: "Pickle RCE".to_string(),
                    file_path: Some("models/evil.pkl".to_string()),
                    line: None,
                    snippet: None,
                },
                SupplyChainFinding {
                    rule_id: "SC-015".to_string(),
                    signal_name: "mcp_unsafe_tool_config".to_string(),
                    severity: SeverityLevel::High,
                    message: "Unpinned npx".to_string(),
                    file_path: Some("claude_desktop_config.json".to_string()),
                    line: None,
                    snippet: None,
                },
            ],
            ..Default::default()
        };

        let out = format_cyclonedx_sbom(&graph, Some(&sr), None);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["specVersion"], "1.6");
        assert!(parsed["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["type"] == "machine-learning-model" && c["name"] == "evil.pkl"));
        assert!(parsed["services"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "claude_desktop_config.json"));
    }
}
