#![forbid(unsafe_code)]

//! CISA Stakeholder-Specific Vulnerability Categorization (SSVC v2.1) Prioritization Engine.
//!
//! Translates raw SCA signals (KEV, Verified Exploits, EPSS, CVSS vector automatability,
//! AST Reachability, and Severity) into actionable CISA SSVC decisions:
//! - `Act`: Immediate remediation required (active exploitation + high impact/automatable)
//! - `Attend`: Prioritized out-of-band remediation
//! - `Track*` (`TrackStar`): Monitor closely; remediate on next scheduled cycle
//! - `Track`: Standard maintenance cadence (including positive-proof `UNREACHABLE` findings)

use crate::types::{
    ExploitMaturity, ReachabilityStatus, ReasonCode, SeverityLevel, VulnerabilityFinding,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SsvcExploitation {
    Active,
    Poc,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SsvcAutomatable {
    Yes,
    No,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SsvcTechnicalImpact {
    Total,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SsvcDecision {
    #[serde(rename = "Track")]
    Track,
    #[serde(rename = "Track*")]
    TrackStar,
    #[serde(rename = "Attend")]
    Attend,
    #[serde(rename = "Act")]
    Act,
}

impl SsvcDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Act => "Act",
            Self::Attend => "Attend",
            Self::TrackStar => "Track*",
            Self::Track => "Track",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsvcAssessment {
    pub exploitation: SsvcExploitation,
    pub automatable: SsvcAutomatable,
    pub technical_impact: SsvcTechnicalImpact,
    pub decision: SsvcDecision,
    pub vector: String,
}

/// Evaluates a `VulnerabilityFinding` through the CISA SSVC v2.1 Deployer decision tree.
pub fn evaluate_ssvc(finding: &VulnerabilityFinding) -> SsvcAssessment {
    // 1. Exploitation status
    let exploitation = if finding.is_kev || finding.exploit_maturity == ExploitMaturity::ActiveKev {
        SsvcExploitation::Active
    } else if finding.exploit_maturity == ExploitMaturity::PublicPoc
        || finding.exploit_maturity == ExploitMaturity::HighProbability
        || finding.epss.as_ref().is_some_and(|e| e.score >= 0.50)
    {
        SsvcExploitation::Poc
    } else {
        SsvcExploitation::None
    };

    // 2. Automatable (CVSS network-accessible, low complexity, no privs, no user interaction)
    let vec_str = finding
        .cvss_vector
        .as_deref()
        .or(finding.severity.vector.as_deref())
        .unwrap_or("");
    let is_automatable = (vec_str.contains("AV:N")
        && vec_str.contains("AC:L")
        && vec_str.contains("PR:N")
        && vec_str.contains("UI:N"))
        || (vec_str.is_empty() && finding.severity.score >= 9.0);
    let automatable = if is_automatable {
        SsvcAutomatable::Yes
    } else {
        SsvcAutomatable::No
    };

    // 3. Technical Impact (Total vs Partial)
    let has_total_cia = (vec_str.contains("C:H") && vec_str.contains("I:H"))
        || (vec_str.contains("VC:H") && vec_str.contains("VI:H"))
        || matches!(finding.severity.level, SeverityLevel::Critical)
        || finding.severity.score >= 8.5;
    let technical_impact = if has_total_cia {
        SsvcTechnicalImpact::Total
    } else {
        SsvcTechnicalImpact::Partial
    };

    // 4. Positive-proof AST reachability check
    let proven_unreachable = finding.reachability.as_ref().is_some_and(|r| {
        r.status == ReachabilityStatus::Unreachable
            && r.reason_code == Some(ReasonCode::AnalysisCompleteNoUsage)
    });

    // 5. CISA SSVC Deployer Decision Tree
    let base_decision = match (exploitation, automatable, technical_impact) {
        (SsvcExploitation::Active, SsvcAutomatable::Yes, _) => SsvcDecision::Act,
        (SsvcExploitation::Active, SsvcAutomatable::No, SsvcTechnicalImpact::Total) => {
            SsvcDecision::Act
        }
        (SsvcExploitation::Active, SsvcAutomatable::No, SsvcTechnicalImpact::Partial) => {
            SsvcDecision::Attend
        }
        (SsvcExploitation::Poc, SsvcAutomatable::Yes, SsvcTechnicalImpact::Total) => {
            SsvcDecision::Attend
        }
        (SsvcExploitation::Poc, SsvcAutomatable::Yes, SsvcTechnicalImpact::Partial) => {
            SsvcDecision::TrackStar
        }
        (SsvcExploitation::Poc, SsvcAutomatable::No, SsvcTechnicalImpact::Total) => {
            SsvcDecision::TrackStar
        }
        (SsvcExploitation::Poc, SsvcAutomatable::No, SsvcTechnicalImpact::Partial) => {
            SsvcDecision::Track
        }
        (SsvcExploitation::None, SsvcAutomatable::Yes, SsvcTechnicalImpact::Total) => {
            SsvcDecision::TrackStar
        }
        (SsvcExploitation::None, _, _) => SsvcDecision::Track,
    };

    // If positively proven UNREACHABLE in source code, demote by one tier (Act -> Attend,
    // Attend -> Track*, Track* -> Track) while never hiding Active KEV completely.
    let decision = if proven_unreachable {
        match base_decision {
            SsvcDecision::Act => SsvcDecision::Attend,
            SsvcDecision::Attend => SsvcDecision::TrackStar,
            SsvcDecision::TrackStar | SsvcDecision::Track => SsvcDecision::Track,
        }
    } else {
        base_decision
    };

    let e_code = match exploitation {
        SsvcExploitation::Active => "A",
        SsvcExploitation::Poc => "P",
        SsvcExploitation::None => "N",
    };
    let a_code = match automatable {
        SsvcAutomatable::Yes => "Y",
        SsvcAutomatable::No => "N",
    };
    let t_code = match technical_impact {
        SsvcTechnicalImpact::Total => "T",
        SsvcTechnicalImpact::Partial => "P",
    };
    let vector = format!(
        "SSVCv2/E:{e_code}/A:{a_code}/T:{t_code}/D:{}",
        decision.as_str()
    );

    SsvcAssessment {
        exploitation,
        automatable,
        technical_impact,
        decision,
        vector,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ReachabilityResult, SeverityInfo};

    #[test]
    fn active_kev_network_rce_is_act() {
        let f = VulnerabilityFinding {
            id: "CVE-2021-44228".to_string(),
            is_kev: true,
            exploit_maturity: ExploitMaturity::ActiveKev,
            severity: SeverityInfo {
                level: SeverityLevel::Critical,
                score: 10.0,
                vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H".to_string()),
            },
            ..Default::default()
        };
        let ssvc = evaluate_ssvc(&f);
        assert_eq!(ssvc.decision, SsvcDecision::Act);
        assert_eq!(ssvc.vector, "SSVCv2/E:A/A:Y/T:T/D:Act");
    }

    #[test]
    fn proven_unreachable_demotes_poc_to_track() {
        let f = VulnerabilityFinding {
            id: "CVE-2026-0002".to_string(),
            exploit_maturity: ExploitMaturity::PublicPoc,
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H".to_string()),
            },
            reachability: Some(ReachabilityResult {
                status: ReachabilityStatus::Unreachable,
                is_direct_call: false,
                call_sites: vec![],
                target_functions: vec!["vulnFn".to_string()],
                reason_code: Some(ReasonCode::AnalysisCompleteNoUsage),
                analyzer_version: "1.10.0".to_string(),
            }),
            ..Default::default()
        };
        let ssvc = evaluate_ssvc(&f);
        assert_eq!(ssvc.decision, SsvcDecision::Track);
    }
}
