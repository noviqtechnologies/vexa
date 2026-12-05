#![forbid(unsafe_code)]

use std::str::FromStr;

/// Official FIRST.org CVSS v3.1 Roundup function (rounds up to 1 decimal place).
fn cvss_roundup(val: f64) -> f64 {
    let int_input = (val * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        (int_input as f64) / 100_000.0
    } else {
        (((int_input / 10_000) + 1) as f64) / 10.0
    }
}

/// Calculates the exact CVSS v3.0 / v3.1 Base Score from a vector string
/// (e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) using FIRST.org equations.
pub fn parse_cvss_v3_vector(vector: &str) -> Option<f64> {
    let v = vector.trim();
    if !v.starts_with("CVSS:3.") {
        return None;
    }
    let mut av: Option<f64> = None;
    let mut ac: Option<f64> = None;
    let mut pr_raw: Option<&str> = None;
    let mut ui: Option<f64> = None;
    let mut scope_changed: Option<bool> = None;
    let mut c: Option<f64> = None;
    let mut i: Option<f64> = None;
    let mut a: Option<f64> = None;

    for part in v.split('/').skip(1) {
        let Some((k, val)) = part.split_once(':') else {
            continue;
        };
        match k {
            "AV" => {
                av = match val {
                    "N" => Some(0.85),
                    "A" => Some(0.62),
                    "L" => Some(0.55),
                    "P" => Some(0.20),
                    _ => None,
                }
            }
            "AC" => {
                ac = match val {
                    "L" => Some(0.77),
                    "H" => Some(0.44),
                    _ => None,
                }
            }
            "PR" => pr_raw = Some(val),
            "UI" => {
                ui = match val {
                    "N" => Some(0.85),
                    "R" => Some(0.62),
                    _ => None,
                }
            }
            "S" => {
                scope_changed = match val {
                    "U" => Some(false),
                    "C" => Some(true),
                    _ => None,
                }
            }
            "C" => {
                c = match val {
                    "H" => Some(0.56),
                    "L" => Some(0.22),
                    "N" => Some(0.0),
                    _ => None,
                }
            }
            "I" => {
                i = match val {
                    "H" => Some(0.56),
                    "L" => Some(0.22),
                    "N" => Some(0.0),
                    _ => None,
                }
            }
            "A" => {
                a = match val {
                    "H" => Some(0.56),
                    "L" => Some(0.22),
                    "N" => Some(0.0),
                    _ => None,
                }
            }
            _ => {}
        }
    }

    let (av, ac, pr_str, ui, changed, c, i, a) =
        (av?, ac?, pr_raw?, ui?, scope_changed?, c?, i?, a?);
    let pr = match (changed, pr_str) {
        (_, "N") => 0.85,
        (false, "L") => 0.62,
        (true, "L") => 0.68,
        (false, "H") => 0.27,
        (true, "H") => 0.50,
        _ => return None,
    };

    let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
    if iss <= 0.0 {
        return Some(0.0);
    }

    let impact = if changed {
        if v.starts_with("CVSS:3.0/") {
            7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0)
        } else {
            7.52 * (iss - 0.029) - 3.25 * (iss * 0.9731 - 0.02).powf(13.0)
        }
    } else {
        6.42 * iss
    };

    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(cvss_roundup(raw))
}

/// Calculates the exact FIRST.org CVSS v4.0 Base/Threat/Environmental Score from a
/// `CVSS:4.0/...` vector string using the official MacroVector (`EQ1`–`EQ6`) lookup table
/// and severity-distance interpolation via the RustSec `cvss` crate.
pub fn parse_cvss_v4_vector(vector: &str) -> Option<f64> {
    let v = vector.trim();
    if !v.starts_with("CVSS:4.0/") {
        return None;
    }
    let parsed = cvss::v4::Vector::from_str(v).ok()?;
    let score = parsed.score().value();
    Some((score * 10.0).round() / 10.0)
}

/// Calculates the exact FIRST.org CVSS v2.0 Base Score from a v2 vector string
/// (e.g. `AV:N/AC:L/Au:N/C:P/I:P/A:P` or `CVSS:2.0/...`).
pub fn parse_cvss_v2_vector(vector: &str) -> Option<f64> {
    let v = vector.trim();
    let normalized = v.strip_prefix("CVSS:2.0/").unwrap_or(v);
    if !normalized.starts_with("AV:") {
        return None;
    }
    let parsed = cvss::v2::Vector::from_str(normalized).ok()?;
    let score = parsed.score().value();
    Some((score * 10.0).round() / 10.0)
}

/// Parses either a numeric CVSS score string (`"7.5"`) or a CVSS v2.0 / v3.x / v4.0 vector string.
pub fn parse_cvss_score(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if let Ok(num) = s.parse::<f64>() {
        if (0.0..=10.0).contains(&num) {
            return Some((num * 10.0).round() / 10.0);
        }
    }
    if s.starts_with("CVSS:3.") {
        return parse_cvss_v3_vector(s);
    }
    if s.starts_with("CVSS:4.") {
        return parse_cvss_v4_vector(s);
    }
    if s.starts_with("CVSS:2.0/") || s.starts_with("AV:") {
        return parse_cvss_v2_vector(s);
    }
    if s.starts_with("(AV:") && s.ends_with(')') {
        return parse_cvss_v2_vector(&s[1..s.len() - 1]);
    }
    None
}

/// Maps a numeric CVSS score to its qualitative FIRST.org severity rating.
pub fn severity_from_cvss_score(score: f64) -> String {
    if !score.is_finite() || score < 0.0 {
        "UNKNOWN".to_string()
    } else if score >= 9.0 {
        "CRITICAL".to_string()
    } else if score >= 7.0 {
        "HIGH".to_string()
    } else if score >= 4.0 {
        "MEDIUM".to_string()
    } else if score > 0.0 {
        "LOW".to_string()
    } else {
        "NONE".to_string()
    }
}

/// Extracts an authoritative CVSS score from an OSV vulnerability record (`severity[]` or `affected[].severity[]`).
/// Returns `None` when the advisory has no CVSS vector/score instead of fabricating a value.
pub fn extract_cvss_score(v: &serde_json::Value) -> Option<f64> {
    if let Some(sev_arr) = v.get("severity").and_then(|s| s.as_array()) {
        let mut best: Option<f64> = None;
        for item in sev_arr {
            if let Some(score_str) = item.get("score").and_then(|s| s.as_str()) {
                if let Some(val) = parse_cvss_score(score_str) {
                    best = Some(best.map_or(val, |b| b.max(val)));
                }
            }
        }
        if best.is_some() {
            return best;
        }
    }

    if let Some(affected) = v.get("affected").and_then(|a| a.as_array()) {
        let mut best: Option<f64> = None;
        for aff in affected {
            if let Some(sev_arr) = aff.get("severity").and_then(|s| s.as_array()) {
                for item in sev_arr {
                    if let Some(score_str) = item.get("score").and_then(|s| s.as_str()) {
                        if let Some(val) = parse_cvss_score(score_str) {
                            best = Some(best.map_or(val, |b| b.max(val)));
                        }
                    }
                }
            }
        }
        if best.is_some() {
            return best;
        }
    }

    if let Some(num) = v
        .pointer("/database_specific/cvss_score")
        .or_else(|| v.pointer("/database_specific/cvss/score"))
        .and_then(|x| x.as_f64())
    {
        if (0.0..=10.0).contains(&num) {
            return Some((num * 10.0).round() / 10.0);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss_v3_and_v4_scoring() {
        assert_eq!(
            parse_cvss_v3_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(severity_from_cvss_score(9.8), "CRITICAL");
        // Official FIRST.org CVSS v4.0 reference vectors:
        // Network, Low, None, None, None, VC:H/VI:H/VA:H, SC:N/SI:N/SA:N => 9.3
        assert_eq!(
            parse_cvss_v4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            Some(9.3)
        );
        // Maximum severity (vulnerable + subsequent system all High) => 10.0
        assert_eq!(
            parse_cvss_v4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"),
            Some(10.0)
        );
        // Zero impact => 0.0
        assert_eq!(
            parse_cvss_v4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
            Some(0.0)
        );
        // Local, Low, None, Low, None, VC:H/VI:H/VA:H/SC:N/SI:N/SA:N => 8.5
        assert_eq!(
            parse_cvss_v4_vector("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            Some(8.5)
        );
        // Threat metric adjustment (E:U lowers score vs base 9.3)
        let base =
            parse_cvss_v4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
                .unwrap();
        let unexploited = parse_cvss_v4_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U",
        )
        .unwrap();
        assert!(unexploited < base);

        // CVSS v2.0 vector support
        assert_eq!(parse_cvss_score("AV:N/AC:L/Au:N/C:P/I:P/A:P"), Some(7.5));
        assert_eq!(parse_cvss_score("not-a-score"), None);
    }
}
