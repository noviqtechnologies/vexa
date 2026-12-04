use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

use crate::scanner::AuditReport;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxBom {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub bom_format: &'static str,
    pub spec_version: &'static str,
    pub serial_number: String,
    pub version: u32,
    pub metadata: BomMetadata,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub components: Vec<BomComponent>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub services: Vec<BomService>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub dependencies: Vec<BomDependency>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomMetadata {
    pub timestamp: String,
    pub tools: BomToolsChoice,
    pub component: BomRootComponent,
}

/// CycloneDX 1.6 standard `metadata.tools` object format (`{ "components": [...] }`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomToolsChoice {
    pub components: Vec<BomToolComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomToolComponent {
    #[serde(rename = "type")]
    pub kind: String,
    pub author: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomRootComponent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomHash {
    pub alg: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomModelCard {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_parameters: Option<BomModelParameters>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub properties: Vec<BomProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomModelParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture_family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_architecture: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomComponent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub hashes: Vec<BomHash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_card: Option<BomModelCard>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub properties: Vec<BomProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomService {
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub endpoints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(rename = "x-trust-boundary", skip_serializing_if = "Option::is_none")]
    pub x_trust_boundary: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub properties: Vec<BomProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomDependency {
    #[serde(rename = "ref")]
    pub ref_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BomProperty {
    pub name: String,
    pub value: String,
}

fn unique_bom_ref(prefix: &str, raw_key: &str, seen: &mut HashSet<String>) -> String {
    let normalized = raw_key
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    let base = format!("{prefix}:{normalized}");
    if seen.insert(base.clone()) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}#{n}");
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn is_valid_iri_reference(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("ws://")
        || trimmed.starts_with("wss://")
        || trimmed.starts_with("stdio://")
}

pub fn generate_cyclonedx_1_6_bom(report: &AuditReport) -> CycloneDxBom {
    let now = chrono::Utc::now().to_rfc3339();
    let serial = format!("urn:uuid:{}", Uuid::new_v4());

    let mut seen_refs: HashSet<String> = HashSet::new();
    let root_name = report
        .scanned_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("workspace")
        .to_string();
    let root_ref = unique_bom_ref("app", &root_name, &mut seen_refs);

    let mut components = Vec::new();
    let mut services = Vec::new();
    let mut root_depends_on = Vec::new();

    // 1. Models (CycloneDX 1.6 AI-BOM `machine-learning-model` with `modelCard`)
    for model in &report.model_assets {
        let policy = vexa_core::model_policy::assess_model_asset(&model.name);
        let tier_str = match policy.license_tier {
            vexa_core::model_policy::ModelLicenseTier::Permissive => "permissive",
            vexa_core::model_policy::ModelLicenseTier::RestrictedCommercial => {
                "restricted_commercial"
            }
            vexa_core::model_policy::ModelLicenseTier::NonCommercial => "non_commercial",
            vexa_core::model_policy::ModelLicenseTier::Unknown => "unknown",
        };
        let rel_path = model
            .file_path
            .strip_prefix(&report.scanned_path)
            .unwrap_or(&model.file_path)
            .to_string_lossy()
            .replace('\\', "/");
        let bom_ref = unique_bom_ref("model", &rel_path, &mut seen_refs);
        root_depends_on.push(bom_ref.clone());

        let mut props = vec![
            BomProperty {
                name: "arc:asset:kind".to_string(),
                value: "ai-model".to_string(),
            },
            BomProperty {
                name: "arc:model:format".to_string(),
                value: model.kind.clone(),
            },
            BomProperty {
                name: "arc:model:size_bytes".to_string(),
                value: model.size_bytes.to_string(),
            },
            BomProperty {
                name: "vexa:ai:model_license".to_string(),
                value: policy.license_id.to_string(),
            },
            BomProperty {
                name: "vexa:ai:model_license_tier".to_string(),
                value: tier_str.to_string(),
            },
            BomProperty {
                name: "vexa:ai:provenance_pinned".to_string(),
                value: policy.provenance_pinned.to_string(),
            },
        ];
        if let Some(note) = policy.notes {
            props.push(BomProperty {
                name: "vexa:ai:model_license_note".to_string(),
                value: note.to_string(),
            });
        }
        let model_card = BomModelCard {
            model_parameters: Some(BomModelParameters {
                architecture_family: Some(model.kind.clone()),
                model_architecture: Some(model.name.clone()),
            }),
            properties: vec![
                BomProperty {
                    name: "vexa:ai:license_id".to_string(),
                    value: policy.license_id.to_string(),
                },
                BomProperty {
                    name: "vexa:ai:license_tier".to_string(),
                    value: tier_str.to_string(),
                },
            ],
        };
        components.push(BomComponent {
            kind: "machine-learning-model".to_string(),
            bom_ref,
            name: model.name.clone(),
            version: None,
            hashes: Vec::new(),
            model_card: Some(model_card),
            properties: props,
        });
    }

    // 2. Agent Skills (with standard CycloneDX SHA-256 `hashes`)
    for skill in &report.agent_skills {
        let rel_path = skill
            .file_path
            .strip_prefix(&report.scanned_path)
            .unwrap_or(&skill.file_path)
            .to_string_lossy()
            .replace('\\', "/");
        let bom_ref = unique_bom_ref("skill", &rel_path, &mut seen_refs);
        root_depends_on.push(bom_ref.clone());

        let hashes = if skill.content_hash.len() == 64
            && skill.content_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            vec![BomHash {
                alg: "SHA-256".to_string(),
                content: skill.content_hash.clone(),
            }]
        } else {
            Vec::new()
        };

        components.push(BomComponent {
            kind: "data".to_string(),
            bom_ref,
            name: skill.name.clone(),
            version: None,
            hashes,
            model_card: None,
            properties: vec![
                BomProperty {
                    name: "arc:asset:kind".to_string(),
                    value: "agent-skill".to_string(),
                },
                BomProperty {
                    name: "arc:skill:path".to_string(),
                    value: rel_path,
                },
                BomProperty {
                    name: "arc:skill:sha256".to_string(),
                    value: skill.content_hash.clone(),
                },
                BomProperty {
                    name: "arc:skill:lines".to_string(),
                    value: skill.line_count.to_string(),
                },
            ],
        });
    }

    // 3. MCP Servers (Services — strictly RFC 3987 IRI endpoints)
    for mcp in &report.mcp_servers {
        let rel_src = mcp
            .source_file
            .strip_prefix(&report.scanned_path)
            .unwrap_or(&mcp.source_file)
            .to_string_lossy()
            .replace('\\', "/");
        let bom_ref = unique_bom_ref("mcp", &format!("{rel_src}:{}", mcp.name), &mut seen_refs);
        root_depends_on.push(bom_ref.clone());

        let mut props = vec![
            BomProperty {
                name: "arc:asset:kind".to_string(),
                value: "mcp-server".to_string(),
            },
            BomProperty {
                name: "arc:mcp:transport".to_string(),
                value: mcp.transport.clone(),
            },
            BomProperty {
                name: "arc:mcp:risk_band".to_string(),
                value: format!("{:?}", mcp.profile.band).to_lowercase(),
            },
            BomProperty {
                name: "arc:mcp:risk_score".to_string(),
                value: mcp.profile.composite_risk_score.to_string(),
            },
        ];
        if let Some(ref cmd) = mcp.command {
            props.push(BomProperty {
                name: "arc:mcp:command".to_string(),
                value: cmd.clone(),
            });
        }
        if let Some(ref sh) = mcp.schema_hash {
            props.push(BomProperty {
                name: "arc:mcp:schema_hash".to_string(),
                value: sh.clone(),
            });
        }

        // Only emit RFC 3987 valid IRIs in `endpoints` (never raw Windows/POSIX command paths).
        let endpoints = match mcp.url.as_deref() {
            Some(u) if is_valid_iri_reference(u) => vec![u.trim().to_string()],
            _ => Vec::new(),
        };

        let has_auth_env = mcp.env_keys.iter().any(|k| {
            let u = k.to_ascii_uppercase();
            u.contains("TOKEN")
                || u.contains("KEY")
                || u.contains("SECRET")
                || u.contains("AUTH")
                || u.contains("PASS")
        });

        services.push(BomService {
            bom_ref,
            name: mcp.name.clone(),
            endpoints,
            authenticated: Some(has_auth_env),
            x_trust_boundary: Some(mcp.profile.untrusted_content_ingest > 250),
            properties: props,
        });
    }

    let dependencies = if root_depends_on.is_empty() {
        Vec::new()
    } else {
        vec![BomDependency {
            ref_id: root_ref.clone(),
            depends_on: root_depends_on,
        }]
    };

    CycloneDxBom {
        schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
        bom_format: "CycloneDX",
        spec_version: "1.6",
        serial_number: serial,
        version: 1,
        metadata: BomMetadata {
            timestamp: now,
            tools: BomToolsChoice {
                components: vec![BomToolComponent {
                    kind: "application".to_string(),
                    author: "Vexa".to_string(),
                    name: "Vexa Arc".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
            },
            component: BomRootComponent {
                kind: "application".to_string(),
                bom_ref: root_ref,
                name: root_name,
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
        },
        components,
        services,
        dependencies,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::DiscoveryScanner;
    use std::fs;

    #[test]
    fn test_cyclonedx_1_6_generation_and_uniqueness() {
        let dir = std::env::temp_dir().join(format!("arc_cdx_test_{}", Uuid::new_v4()));
        let sub_a = dir.join("a");
        let sub_b = dir.join("b");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();
        fs::write(sub_a.join("CLAUDE.md"), "# Agent A\n").unwrap();
        fs::write(sub_b.join("CLAUDE.md"), "# Agent B\n").unwrap();
        fs::write(
            dir.join("mcp.json"),
            r#"{"mcpServers": {"remote": {"url": "https://mcp.example.com/sse", "env": {"API_TOKEN": "x"}}, "local": {"command": "C:\\Program Files\\node\\node.exe"}}}"#,
        )
        .unwrap();
        fs::write(dir.join("llama-3.gguf"), b"GGUF").unwrap();

        let scanner = DiscoveryScanner::new();
        let report = scanner.audit_directory(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
        let bom = generate_cyclonedx_1_6_bom(&report);

        assert_eq!(bom.bom_format, "CycloneDX");
        assert_eq!(bom.spec_version, "1.6");
        assert_eq!(
            bom.schema,
            "http://cyclonedx.org/schema/bom-1.6.schema.json"
        );
        assert!(bom.serial_number.starts_with("urn:uuid:"));
        assert_eq!(bom.metadata.tools.components.len(), 1);
        assert_eq!(bom.services.len(), 2);

        // Verify unique bom-refs across duplicate basenames (a/CLAUDE.md vs b/CLAUDE.md)
        let mut refs = HashSet::new();
        assert!(refs.insert(bom.metadata.component.bom_ref.clone()));
        for c in &bom.components {
            assert!(
                refs.insert(c.bom_ref.clone()),
                "Duplicate bom-ref: {}",
                c.bom_ref
            );
        }
        for s in &bom.services {
            assert!(
                refs.insert(s.bom_ref.clone()),
                "Duplicate bom-ref: {}",
                s.bom_ref
            );
            for ep in &s.endpoints {
                assert!(is_valid_iri_reference(ep), "Invalid IRI endpoint: {ep}");
            }
        }

        // Remote server keeps its HTTPS IRI endpoint; Windows stdio command does NOT leak into endpoints
        let remote = bom.services.iter().find(|s| s.name == "remote").unwrap();
        assert_eq!(remote.endpoints, vec!["https://mcp.example.com/sse"]);
        assert_eq!(remote.authenticated, Some(true));
        let local = bom.services.iter().find(|s| s.name == "local").unwrap();
        assert!(local.endpoints.is_empty());
        assert_eq!(local.authenticated, Some(false));

        // Model component includes CycloneDX 1.6 modelCard
        let model = bom
            .components
            .iter()
            .find(|c| c.kind == "machine-learning-model")
            .unwrap();
        assert!(model.model_card.is_some());

        // Root dependency graph links all discovered components and services
        assert_eq!(bom.dependencies.len(), 1);
        assert_eq!(
            bom.dependencies[0].depends_on.len(),
            bom.components.len() + bom.services.len()
        );
    }
}
