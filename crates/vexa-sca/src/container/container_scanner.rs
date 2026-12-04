use crate::container::os_packages::{OsInfo, OsPackage, OsPackageDetector};
use crate::core::dep_graph::{DepGraph, NodeInfo, PkgManagerInfo};
use crate::licenses::license_scanner::{LicenseAudit, LicenseScanner};
use crate::scanner::vuln_scanner::{ScanResult, VulnScanner};
use crate::types::PkgInfo;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ContainerScanOutput {
    pub target: String,
    pub os_info: OsInfo,
    pub dep_graph: DepGraph,
    pub scan_result: ScanResult,
    pub license_audit: Option<LicenseAudit>,
    pub packages: Vec<OsPackage>,
}

pub struct ContainerScanner;

impl ContainerScanner {
    /// Scans a container target: remote OCI image ref (e.g. `alpine:3.20`, `ghcr.io/org/app:v1`),
    /// local `.tar`/`.tar.gz` archive, rootfs directory, or Dockerfile.
    pub async fn scan_target(target_path: &Path) -> Result<ContainerScanOutput, String> {
        let target_str = target_path.display().to_string();

        // If target does not exist on disk and looks like a remote OCI image ref, pull via OCI Distribution v1.1
        let mut temp_oci_dir: Option<std::path::PathBuf> = None;
        let effective_path: std::path::PathBuf = if !target_path.exists() {
            if crate::container::oci_registry::OciImageRef::looks_like_image_ref(&target_str) {
                let img_ref = crate::container::oci_registry::OciImageRef::parse(&target_str)?;
                let tmp = std::env::temp_dir().join(format!(
                    "vexa-oci-{}-{}",
                    std::process::id(),
                    chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
                ));
                let client = crate::container::oci_registry::OciRegistryClient::new();
                if let Err(e) = client.pull_inventory_rootfs(&img_ref, &tmp).await {
                    let _ = fs::remove_dir_all(&tmp);
                    return Err(format!("Failed to pull OCI image '{}': {}", target_str, e));
                }
                temp_oci_dir = Some(tmp.clone());
                tmp
            } else {
                return Err(format!(
                    "Target path '{}' does not exist",
                    target_path.display()
                ));
            }
        } else {
            target_path.to_path_buf()
        };
        let target_path = effective_path.as_path();

        let is_dockerfile = target_path.is_file() && {
            let file_name = target_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            file_name == "Dockerfile"
                || file_name.ends_with(".dockerfile")
                || file_name.starts_with("Dockerfile.")
        };

        let mut dockerfile_findings: Vec<crate::supply_chain::local_analyzer::SupplyChainFinding> =
            Vec::new();

        let (os_info, packages) = if target_path.is_file() {
            let file_name = target_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if file_name.ends_with(".tar")
                || file_name.ends_with(".tar.gz")
                || file_name.ends_with(".tgz")
            {
                OsPackageDetector::scan_tar_archive(target_path)?
            } else if is_dockerfile {
                let (info, findings) = Self::audit_dockerfile(target_path)?;
                dockerfile_findings = findings;
                (info, Vec::new())
            } else {
                return Err(format!("Unsupported container file '{}'. Provide a .tar/.tar.gz archive, Dockerfile, or rootfs directory.", target_path.display()));
            }
        } else {
            OsPackageDetector::scan_rootfs_dir(target_path)
        };

        if packages.is_empty() && !is_dockerfile {
            eprintln!(
                "Warning: No installed OS packages detected in {}. (Supported: Alpine/Wolfi/Chainguard apk, Debian/Ubuntu dpkg, RHEL/Alma/Rocky/Fedora/SUSE rpm)",
                target_path.display()
            );
        }

        // Build DepGraph from OS packages
        let root_name = format!("container-{}", os_info.id);
        let root_pkg = PkgInfo::new(&root_name, &os_info.version_id, &os_info.name);
        let mut graph = DepGraph::new(
            root_pkg,
            PkgManagerInfo {
                name: os_info.id.clone(),
                version: os_info.version_id.clone(),
            },
        );

        for pkg in &packages {
            let pkg_info = PkgInfo::new(&pkg.name, &pkg.version, &pkg.ecosystem);
            graph.add_pkg(pkg_info.clone());

            let node_id = format!(
                "{}:{}@{}",
                pkg.ecosystem.to_lowercase(),
                pkg.name,
                pkg.version
            );
            graph.add_node(
                node_id.clone(),
                pkg_info.id.clone(),
                NodeInfo {
                    scope: "prod".to_string(),
                    path: None,
                    integrity: None,
                },
            );

            let _ = graph.add_edge(&graph.root_node_id.clone(), &node_id);
        }

        // Also discover application-level dependencies (npm/PyPI/Cargo/Go/Maven) inside a rootfs directory
        if target_path.is_dir() {
            if let Ok(app_det) = crate::parsers::detector::detect_and_parse(target_path, false) {
                for pkg in app_det.graph.get_all_pkgs() {
                    if pkg.name == app_det.graph.root_pkg.name {
                        continue;
                    }
                    let node_id = format!(
                        "{}:{}@{}",
                        pkg.ecosystem.to_lowercase(),
                        pkg.name,
                        pkg.version
                    );
                    if graph.get_node(&node_id).is_none() {
                        graph.add_pkg(pkg.clone());
                        graph.add_node(
                            node_id.clone(),
                            pkg.id.clone(),
                            NodeInfo {
                                scope: "prod".to_string(),
                                path: None,
                                integrity: None,
                            },
                        );
                        let _ = graph.add_edge(&graph.root_node_id.clone(), &node_id);
                    }
                }
            }
        }

        // Scan OS & application packages via VulnScanner against live OSV
        let scanner = VulnScanner::default();
        let mut scan_result = scanner.scan_graph(&graph).await?;
        if !dockerfile_findings.is_empty() {
            let has_high = dockerfile_findings.iter().any(|f| {
                matches!(
                    f.severity,
                    crate::types::SeverityLevel::High | crate::types::SeverityLevel::Critical
                )
            });
            scan_result
                .supply_chain_findings
                .extend(dockerfile_findings);
            if has_high && scan_result.scan_status == crate::types::ScanStatus::Pass {
                scan_result.scan_status = crate::types::ScanStatus::Fail;
            }
        }

        // License audit
        let mut os_licenses = std::collections::HashMap::new();
        for pkg in &packages {
            if let Some(lic) = &pkg.license {
                os_licenses.insert(pkg.name.clone(), lic.clone());
                os_licenses.insert(format!("{}@{}", pkg.name, pkg.version), lic.clone());
            }
        }
        let license_audit = Some(LicenseScanner::scan_graph_licenses_with_overrides(
            &graph,
            target_path,
            Some(&os_licenses),
        ));

        if let Some(ref tmp) = temp_oci_dir {
            let _ = fs::remove_dir_all(tmp);
        }

        Ok(ContainerScanOutput {
            target: target_str,
            os_info,
            dep_graph: graph,
            scan_result,
            license_audit,
            packages,
        })
    }

    /// Audits a Dockerfile for container security misconfigurations (unpinned base images,
    /// missing non-root USER, pipe-to-shell downloads, remote ADD, hardcoded ENV secrets).
    /// Never fabricates synthetic OS packages for OSV queries.
    fn audit_dockerfile(
        dockerfile_path: &Path,
    ) -> Result<
        (
            OsInfo,
            Vec<crate::supply_chain::local_analyzer::SupplyChainFinding>,
        ),
        String,
    > {
        use crate::supply_chain::local_analyzer::SupplyChainFinding;
        use crate::types::SeverityLevel;

        let content = fs::read_to_string(dockerfile_path)
            .map_err(|e| format!("Failed to read {}: {}", dockerfile_path.display(), e))?;

        let mut os_info = OsInfo {
            name: "Dockerfile".to_string(),
            version_id: "static".to_string(),
            id: "dockerfile".to_string(),
        };
        let rel = dockerfile_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Dockerfile")
            .to_string();

        let mut findings = Vec::new();
        let mut has_non_root_user = false;
        let mut has_from = false;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let upper = line.to_ascii_uppercase();

            if upper.starts_with("FROM ") {
                has_from = true;
                let base_img = line[5..]
                    .split_whitespace()
                    .find(|tok| !tok.starts_with("--"))
                    .unwrap_or("")
                    .to_string();
                if !base_img.is_empty() && !base_img.eq_ignore_ascii_case("scratch") {
                    os_info.name = format!("Dockerfile ({})", base_img);
                    let is_pinned_digest = base_img.contains("@sha256:");
                    let is_latest_or_untagged =
                        base_img.ends_with(":latest") || !base_img.contains(':');
                    if !is_pinned_digest && is_latest_or_untagged {
                        findings.push(SupplyChainFinding {
                            rule_id: "CONTAINER-001".to_string(),
                            signal_name: "dockerfile_unpinned_base_image".to_string(),
                            severity: SeverityLevel::High,
                            message: format!(
                                "Base image '{}' is untagged or uses mutable ':latest'; pin to an immutable @sha256 digest or explicit version tag",
                                base_img
                            ),
                            file_path: Some(rel.clone()),
                            line: Some(line_no),
                            snippet: Some(line.to_string()),
                        });
                    }
                }
            } else if upper.starts_with("USER ") {
                let user_val = line[5..].trim();
                if !user_val.is_empty()
                    && user_val != "root"
                    && user_val != "0"
                    && !user_val.starts_with("0:")
                {
                    has_non_root_user = true;
                }
            } else if upper.starts_with("RUN ") {
                let lower = line.to_ascii_lowercase();
                if (lower.contains("curl ") || lower.contains("wget "))
                    && (lower.contains("| sh")
                        || lower.contains("| bash")
                        || lower.contains("|sh")
                        || lower.contains("|bash"))
                {
                    findings.push(SupplyChainFinding {
                        rule_id: "CONTAINER-003".to_string(),
                        signal_name: "dockerfile_pipe_to_shell".to_string(),
                        severity: SeverityLevel::High,
                        message: "RUN instruction pipes remote download directly into a shell (supply-chain RCE risk)".to_string(),
                        file_path: Some(rel.clone()),
                        line: Some(line_no),
                        snippet: Some(line.chars().take(120).collect()),
                    });
                }
            } else if upper.starts_with("ADD ") {
                let lower = line.to_ascii_lowercase();
                if lower.contains("http://") || lower.contains("https://") {
                    findings.push(SupplyChainFinding {
                        rule_id: "CONTAINER-004".to_string(),
                        signal_name: "dockerfile_remote_add".to_string(),
                        severity: SeverityLevel::Medium,
                        message: "ADD fetches a remote URL without checksum verification; use curl/wget with sha256sum verification".to_string(),
                        file_path: Some(rel.clone()),
                        line: Some(line_no),
                        snippet: Some(line.chars().take(120).collect()),
                    });
                }
            } else if upper.starts_with("ENV ") || upper.starts_with("ARG ") {
                let lower = line.to_ascii_lowercase();
                if (lower.contains("password=")
                    || lower.contains("secret=")
                    || lower.contains("api_key=")
                    || lower.contains("token="))
                    && !lower.contains("${")
                {
                    findings.push(SupplyChainFinding {
                        rule_id: "CONTAINER-005".to_string(),
                        signal_name: "dockerfile_hardcoded_secret".to_string(),
                        severity: SeverityLevel::Critical,
                        message: "Dockerfile embeds a potential secret or credential in ENV/ARG (persisted in image layers)".to_string(),
                        file_path: Some(rel.clone()),
                        line: Some(line_no),
                        snippet: Some(line.split('=').next().unwrap_or(line).to_string()),
                    });
                }
            }
        }

        if has_from && !has_non_root_user {
            findings.push(SupplyChainFinding {
                rule_id: "CONTAINER-002".to_string(),
                signal_name: "dockerfile_running_as_root".to_string(),
                severity: SeverityLevel::Medium,
                message: "Dockerfile does not declare a non-root USER instruction; container runs as root by default".to_string(),
                file_path: Some(rel),
                line: None,
                snippet: None,
            });
        }

        Ok((os_info, findings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_audit_dockerfile_misconfigurations_no_fake_packages() {
        let temp_dir = std::env::temp_dir().join("vexa-test-dockerfile-audit");
        let _ = std::fs::create_dir_all(&temp_dir);
        let dockerfile_path = temp_dir.join("Dockerfile");
        let _ = std::fs::write(
            &dockerfile_path,
            "FROM alpine:latest\nENV API_KEY=supersecret\nRUN curl -sSL https://example.com/install.sh | sh\n",
        );

        let res = ContainerScanner::scan_target(&dockerfile_path).await;
        let _ = std::fs::remove_dir_all(&temp_dir);

        assert!(res.is_ok());
        let output = res.unwrap();
        // Must NEVER fabricate synthetic OS packages from FROM lines
        assert!(output.packages.is_empty());
        let rule_ids: Vec<&str> = output
            .scan_result
            .supply_chain_findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert!(rule_ids.contains(&"CONTAINER-001"));
        assert!(rule_ids.contains(&"CONTAINER-002"));
        assert!(rule_ids.contains(&"CONTAINER-003"));
        assert!(rule_ids.contains(&"CONTAINER-005"));
    }
}
