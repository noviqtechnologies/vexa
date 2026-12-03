#![forbid(unsafe_code)]

//! AI Model Provenance & Open-Weight License Policy Classifier.
//!
//! Evaluates discovered ML model artifacts and registry references for:
//! - Mutable / unpinned tags (`:latest`, `main`, `master`) vs immutable SHA/digest pins
//! - Known open-weight model family license obligations (Commercial/Attribution/Non-Commercial)
//!   so CycloneDX v1.6 AI-BOMs carry actionable legal & supply-chain governance metadata.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelLicenseTier {
    Permissive,
    RestrictedCommercial,
    NonCommercial,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPolicyAssessment {
    pub license_id: &'static str,
    pub license_tier: ModelLicenseTier,
    pub provenance_pinned: bool,
    pub notes: Option<&'static str>,
}

/// Classifies an AI model name or reference (e.g. `llama-3.1-8b-instruct.gguf`,
/// `gemma-2-9b:latest`, `qwen2.5-coder-7b-q4.gguf`, `deepseek-r1-distill-qwen`)
/// into its license tier and provenance pinning state.
pub fn assess_model_asset(name: &str) -> ModelPolicyAssessment {
    let lower = name.trim().to_ascii_lowercase();

    // Provenance pinning: flag mutable tags (:latest, @main, @master) as unpinned;
    // sha256 digests or 40-char commit SHAs count as pinned.
    let is_mutable_tag = lower.ends_with(":latest")
        || lower.ends_with("@main")
        || lower.ends_with("@master")
        || lower.contains(":latest@");
    let has_digest = lower.contains("sha256:") || lower.contains("@sha256:");
    let provenance_pinned = !is_mutable_tag && (has_digest || !lower.contains(':'));

    if lower.contains("cc-by-nc")
        || lower.contains("non-commercial")
        || lower.contains("noncommercial")
    {
        return ModelPolicyAssessment {
            license_id: "CC-BY-NC-4.0",
            license_tier: ModelLicenseTier::NonCommercial,
            provenance_pinned,
            notes: Some("Non-commercial license prohibits commercial production deployment"),
        };
    }

    if lower.contains("llama-3")
        || lower.contains("llama3")
        || lower.contains("llama-2")
        || lower.contains("llama2")
        || lower.contains("codellama")
    {
        return ModelPolicyAssessment {
            license_id: "Meta-Llama-Community",
            license_tier: ModelLicenseTier::RestrictedCommercial,
            provenance_pinned,
            notes: Some("Requires 'Built with Llama' attribution and 700M MAU commercial cap"),
        };
    }

    if lower.contains("gemma") {
        return ModelPolicyAssessment {
            license_id: "Gemma-Terms-of-Use",
            license_tier: ModelLicenseTier::RestrictedCommercial,
            provenance_pinned,
            notes: Some("Subject to Google Gemma Prohibited Use Policy and redistribution notice"),
        };
    }

    if lower.contains("mistral")
        || lower.contains("mixtral")
        || lower.contains("qwen")
        || lower.contains("starcoder")
    {
        return ModelPolicyAssessment {
            license_id: "Apache-2.0",
            license_tier: ModelLicenseTier::Permissive,
            provenance_pinned,
            notes: None,
        };
    }

    if lower.contains("phi-3")
        || lower.contains("phi-4")
        || lower.contains("phi3")
        || lower.contains("phi4")
        || lower.contains("deepseek")
    {
        return ModelPolicyAssessment {
            license_id: "MIT",
            license_tier: ModelLicenseTier::Permissive,
            provenance_pinned,
            notes: None,
        };
    }

    ModelPolicyAssessment {
        license_id: "UNKNOWN",
        license_tier: ModelLicenseTier::Unknown,
        provenance_pinned,
        notes: Some("Model license could not be inferred from artifact name; verify model card"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_model_licenses_and_pinning() {
        let llama = assess_model_asset("meta-llama-3.1-8b-instruct:latest");
        assert_eq!(llama.license_id, "Meta-Llama-Community");
        assert_eq!(llama.license_tier, ModelLicenseTier::RestrictedCommercial);
        assert!(!llama.provenance_pinned);

        let gemma = assess_model_asset("gemma-2-9b@sha256:abcdef123456");
        assert_eq!(gemma.license_id, "Gemma-Terms-of-Use");
        assert!(gemma.provenance_pinned);

        let phi = assess_model_asset("phi-4-mini-instruct.safetensors");
        assert_eq!(phi.license_id, "MIT");
        assert_eq!(phi.license_tier, ModelLicenseTier::Permissive);
        assert!(phi.provenance_pinned);

        let nc = assess_model_asset("research-model-cc-by-nc.gguf");
        assert_eq!(nc.license_tier, ModelLicenseTier::NonCommercial);
    }
}
