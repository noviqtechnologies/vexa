#![forbid(unsafe_code)]

//! Deterministic AI Security Governance Taxonomy Mapper.
//!
//! Maps Vexa SCA AI/supply-chain rules (`SC-*`) and Vexa ARC runtime rules (`ARC-*`)
//! to industry-standard AI security frameworks:
//! - **OWASP Top 10 for LLM Applications (2025)** (`LLM01:2025` – `LLM10:2025`)
//! - **OWASP Top 10 for Agentic Applications** (`ASI01` – `ASI10`)
//! - **MITRE ATLAS** Adversarial Threat Landscape for AI Systems (`AML.T*`)

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AiTaxonomyMapping {
    pub owasp_llm: Option<&'static str>,
    pub owasp_agentic: Option<&'static str>,
    pub mitre_atlas: &'static [&'static str],
}

impl AiTaxonomyMapping {
    /// Returns standardized SARIF / compliance tags for this mapping.
    pub fn to_tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        if let Some(llm) = self.owasp_llm {
            tags.push(format!("owasp-llm/{llm}"));
        }
        if let Some(asi) = self.owasp_agentic {
            tags.push(format!("owasp-agentic/{asi}"));
        }
        for atlas in self.mitre_atlas {
            tags.push(format!("mitre-atlas/{atlas}"));
        }
        tags
    }

    /// Formats a concise one-line governance label for terminal/PR/audit outputs.
    pub fn format_summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(llm) = self.owasp_llm {
            parts.push(format!("OWASP-LLM: {llm}"));
        }
        if let Some(asi) = self.owasp_agentic {
            parts.push(format!("OWASP-Agentic: {asi}"));
        }
        if !self.mitre_atlas.is_empty() {
            parts.push(format!("MITRE-ATLAS: {}", self.mitre_atlas.join(", ")));
        }
        parts.join(" | ")
    }
}

/// Maps a Vexa rule ID (`ARC-*`, `SC-*`, or `MAL-*`) to OWASP LLM (2025),
/// OWASP Agentic Applications, and MITRE ATLAS techniques.
pub fn map_rule_id(rule_id: &str) -> Option<AiTaxonomyMapping> {
    let norm = rule_id.trim().to_ascii_uppercase();

    // OpenSSF Malicious Packages & AI/MCP Threat Feed Advisories
    if norm.starts_with("MAL-") || norm.starts_with("ARC-ADV-") || norm.starts_with("ARC-MCP-MAL-")
    {
        return Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM03:2025-Supply Chain"),
            owasp_agentic: Some("ASI04-Agentic Supply Chain Vulnerabilities"),
            mitre_atlas: &["AML.T0010-ML Supply Chain Compromise"],
        });
    }

    match norm.as_str() {
        // --- Vexa ARC Runtime Guardrails ---
        "ARC-MCP-POISON-001" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM01:2025-Prompt Injection"),
            owasp_agentic: Some("ASI01-Agent Goal Hijack"),
            mitre_atlas: &[
                "AML.T0051.001-Indirect Prompt Injection",
                "AML.T0053-AI Agent Tool Poisoning",
            ],
        }),
        "ARC-RUG-001" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM03:2025-Supply Chain"),
            owasp_agentic: Some("ASI04-Agentic Supply Chain Vulnerabilities"),
            mitre_atlas: &[
                "AML.T0010-ML Supply Chain Compromise",
                "AML.T0053-AI Agent Tool Poisoning",
            ],
        }),
        "ARC-LTT-001" | "ARC-EGRESS-001" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM02:2025-Sensitive Information Disclosure"),
            owasp_agentic: Some("ASI02-Tool Misuse and Exploitation"),
            mitre_atlas: &[
                "AML.T0024-Exfiltration via ML/Agent",
                "AML.T0051.001-Indirect Prompt Injection",
            ],
        }),
        "ARC-MODEL-LIC-001" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM03:2025-Supply Chain"),
            owasp_agentic: Some("ASI04-Agentic Supply Chain Vulnerabilities"),
            mitre_atlas: &["AML.T0010.003-ML Supply Chain Compromise: Model"],
        }),
        "ARC-DLP-001" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM02:2025-Sensitive Information Disclosure"),
            owasp_agentic: Some("ASI03-Identity and Privilege Abuse"),
            mitre_atlas: &["AML.T0057-LLM Data Leakage"],
        }),
        "ARC-MCP-001" | "ARC-MCP-002" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM06:2025-Excessive Agency"),
            owasp_agentic: Some("ASI02-Tool Misuse and Exploitation"),
            mitre_atlas: &["AML.T0053-AI Agent Tool Poisoning"],
        }),
        "ARC-SHELL-001" | "ARC-EXEC-001" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM06:2025-Excessive Agency"),
            owasp_agentic: Some("ASI05-Unexpected Code Execution"),
            mitre_atlas: &["AML.T0040-ML Model Inference API / Execution Abuse"],
        }),
        "ARC-SLOP-001" | "ARC-PKG-001" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM03:2025-Supply Chain"),
            owasp_agentic: Some("ASI04-Agentic Supply Chain Vulnerabilities"),
            mitre_atlas: &["AML.T0010-ML Supply Chain Compromise"],
        }),
        "ARC-EMG-001" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM06:2025-Excessive Agency"),
            owasp_agentic: Some("ASI10-Rogue Agents"),
            mitre_atlas: &["AML.T0048-External Harms"],
        }),

        // --- Vexa SCA AI & Supply-Chain Rules ---
        // MCP configs & AI instruction/skill files (prompt injection / unpinned MCP)
        "SC-015" | "SC-016" | "SC-017" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM01:2025-Prompt Injection"),
            owasp_agentic: Some("ASI06-Memory and Context Poisoning"),
            mitre_atlas: &[
                "AML.T0051.001-Indirect Prompt Injection",
                "AML.T0010-ML Supply Chain Compromise",
            ],
        }),
        // Unsafe model serialization (Pickle RCE, Keras Lambda, Zip Slip, ONNX traversal)
        "SC-018" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM03:2025-Supply Chain"),
            owasp_agentic: Some("ASI05-Unexpected Code Execution"),
            mitre_atlas: &[
                "AML.T0010.003-ML Supply Chain Compromise: Model",
                "AML.T0049-Exploit ML Artifact Deserialization",
            ],
        }),
        // Notebook unpinned installs / unsafe ML pipeline
        "SC-019" => Some(AiTaxonomyMapping {
            owasp_llm: Some("LLM03:2025-Supply Chain"),
            owasp_agentic: Some("ASI04-Agentic Supply Chain Vulnerabilities"),
            mitre_atlas: &["AML.T0010-ML Supply Chain Compromise"],
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_arc_and_sca_ai_rules_deterministically() {
        let poison = map_rule_id("ARC-MCP-POISON-001").expect("poison mapping");
        assert_eq!(poison.owasp_llm, Some("LLM01:2025-Prompt Injection"));
        assert_eq!(poison.owasp_agentic, Some("ASI01-Agent Goal Hijack"));
        assert!(poison
            .mitre_atlas
            .iter()
            .any(|t| t.starts_with("AML.T0051.001")));

        let pickle = map_rule_id("SC-018").expect("model serialization mapping");
        assert_eq!(pickle.owasp_llm, Some("LLM03:2025-Supply Chain"));
        assert_eq!(
            pickle.owasp_agentic,
            Some("ASI05-Unexpected Code Execution")
        );
        assert!(!pickle.to_tags().is_empty());

        let mal = map_rule_id("MAL-2026-0042").expect("malware mapping");
        assert_eq!(mal.owasp_llm, Some("LLM03:2025-Supply Chain"));

        assert_eq!(map_rule_id("UNKNOWN-RULE-999"), None);
    }
}
