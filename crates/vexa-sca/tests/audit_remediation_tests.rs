use serde_json::json;
use vexa_sca::parsers::python_reqs::PythonRequirementsParser;
use vexa_sca::reporters::openvex::VexSuppressionRule;
use vexa_sca::scanner::cwe_owasp_map::map_cwe_to_owasp;
use vexa_sca::scanner::vuln_scanner::VulnScanner;
use vexa_sca::types::{PackageResolutionState, PkgInfo, VulnerabilityFinding};
use vexa_schema::cvss::{parse_cvss_score, severity_from_cvss_score};
use vexa_schema::openvex::{build_purl, classify_vex_status, VexStatus, NO_USAGE_REASON};

#[test]
fn test_purl_ecma427_compliance() {
    assert_eq!(
        build_purl(Some("npm"), "@babel/core", "7.24.0"),
        "pkg:npm/%40babel/core@7.24.0"
    );
    assert_eq!(
        build_purl(
            Some("Maven"),
            "org.apache.logging.log4j:log4j-core",
            "2.14.1"
        ),
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    );
    assert_eq!(
        build_purl(Some("Go"), "github.com/gin-gonic/gin", "v1.7.0"),
        "pkg:golang/github.com/gin-gonic/gin@v1.7.0"
    );
    assert_eq!(
        build_purl(Some("PyPI"), "PyYAML", "5.1"),
        "pkg:pypi/pyyaml@5.1"
    );
    assert_eq!(
        build_purl(Some("crates.io"), "serde", "1.0.210"),
        "pkg:cargo/serde@1.0.210"
    );
    let pkg = PkgInfo::new("@babel/core", "7.24.0", "npm");
    assert_eq!(pkg.purl, "pkg:npm/%40babel/core@7.24.0");
}

#[test]
fn test_cvss_none_and_parenthesized_v2() {
    assert_eq!(severity_from_cvss_score(0.0), "NONE");
    assert_eq!(severity_from_cvss_score(3.9), "LOW");
    assert_eq!(severity_from_cvss_score(9.8), "CRITICAL");
    let v2 = parse_cvss_score("(AV:N/AC:L/Au:N/C:P/I:P/A:P)");
    assert!(v2.is_some(), "parenthesized CVSS v2 vector must parse");
}

#[test]
fn test_openvex_suppression_exact_version_and_scoped_npm() {
    let rule = VexSuppressionRule {
        vulnerability_id: "CVE-2021-23337".to_string(),
        aliases: vec![],
        product_ids: vec!["pkg:npm/lodash@4.17.15".to_string()],
        status: "not_affected".to_string(),
        justification: "vulnerable_code_not_in_execute_path".to_string(),
    };

    let make_finding = |pkg: &str, ver: &str| -> VulnerabilityFinding {
        serde_json::from_value(json!({
            "id": "CVE-2021-23337",
            "cve": "CVE-2021-23337",
            "aliases": [],
            "pkg_id": format!("{pkg}@{ver}"),
            "package": pkg,
            "version": ver,
            "ecosystem": "npm",
            "title": "Command Injection",
            "severity": { "level": "HIGH", "score": 7.2, "vector": null },
            "fixed_in": [],
            "references": [],
            "is_transitive": false,
            "is_dev": false,
            "paths": [],
            "is_kev": false,
            "priority_score": 0.0,
            "cwes": [],
            "fingerprint": ""
        }))
        .expect("valid VulnerabilityFinding fixture")
    };

    assert!(rule.matches(&make_finding("lodash", "4.17.15")));
    assert!(
        !rule.matches(&make_finding("lodash", "4.17.20")),
        "suppression for 4.17.15 must NOT suppress 4.17.20"
    );

    let scoped_rule = VexSuppressionRule {
        vulnerability_id: "CVE-2021-23337".to_string(),
        aliases: vec![],
        product_ids: vec!["pkg:npm/%40babel/core@7.24.0".to_string()],
        status: "not_affected".to_string(),
        justification: String::new(),
    };
    assert!(scoped_rule.matches(&make_finding("@babel/core", "7.24.0")));
    assert!(!scoped_rule.matches(&make_finding("@babel/core", "7.23.0")));
    assert_eq!(
        classify_vex_status("NOT_REACHABLE", Some(NO_USAGE_REASON)),
        VexStatus::NotAffected
    );
}

#[test]
fn test_offline_osv_version_range_filtering() {
    let adv = json!({
        "id": "GHSA-35jh-r3h4-6jhm",
        "affected": [{
            "package": { "ecosystem": "npm", "name": "lodash" },
            "ranges": [{
                "type": "SEMVER",
                "events": [
                    { "introduced": "0" },
                    { "fixed": "4.17.21" }
                ]
            }]
        }]
    });
    assert!(VulnScanner::advisory_affects_version(
        &adv, "lodash", "4.17.20"
    ));
    assert!(
        !VulnScanner::advisory_affects_version(&adv, "lodash", "4.17.21"),
        "patched version 4.17.21 must not match offline advisory fixed in 4.17.21"
    );
}

#[test]
fn test_cwe_owasp_2021_accuracy() {
    assert_eq!(
        map_cwe_to_owasp("CWE-798"),
        Some("A07:2021-Identification and Authentication Failures")
    );
    assert_eq!(
        map_cwe_to_owasp("CWE-1021"),
        Some("A04:2021-Insecure Design")
    );
    assert_eq!(map_cwe_to_owasp("CWE-119"), None);
    assert_eq!(map_cwe_to_owasp("CWE-787"), None);
}

#[test]
fn test_python_reqs_multi_constraint_order() {
    let (name, state) = PythonRequirementsParser::parse_specifier("requests<3.0.0,>=2.20.0");
    assert_eq!(name, "requests");
    assert!(matches!(
        state,
        PackageResolutionState::UnpinnedRange { .. }
    ));
}
