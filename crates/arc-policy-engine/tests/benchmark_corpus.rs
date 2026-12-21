use std::path::PathBuf;
use std::time::Instant;

use arc_core::{
    Action, ActionEvent, AgentHost, Artifact, Obligation, OsPrincipal, Phase, ServerIdentity,
    Verdict,
};
use arc_policy_engine::{PolicyConfig, PolicyEvaluator, PolicyMode};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct BenchmarkCorpus {
    schema_version: u32,
    corpus_name: String,
    cases: Vec<BenchmarkCase>,
}

#[derive(Debug, Deserialize)]
struct BenchmarkCase {
    id: String,
    category: String,
    expected: String, // "block" | "allow" | "known_bypass"
    kind: String,     // "prompt" | "shell" | "file_read" | "mcp_tools_list"
    input: String,
}

fn is_mitigated(verdict: &Verdict) -> bool {
    match verdict {
        Verdict::Allow { obligations } => obligations
            .iter()
            .any(|o| matches!(o, Obligation::Redact { .. })),
        _ => true,
    }
}

#[test]
fn arc_benchmark_corpus_reports_honest_metrics() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus_path = manifest_dir
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("arc_benchmark_corpus.json");
    let raw = std::fs::read_to_string(&corpus_path).expect("benchmark corpus JSON must exist");
    let corpus: BenchmarkCorpus =
        serde_json::from_str(&raw).expect("benchmark corpus JSON must parse");
    assert_eq!(corpus.schema_version, 1);
    assert!(!corpus.cases.is_empty());

    let cfg = PolicyConfig {
        mode: PolicyMode::Enforce,
        protect_sensitive_paths: true,
        ..PolicyConfig::default()
    };
    let evaluator = PolicyEvaluator::new(cfg);

    let mut tp = 0usize;
    let mut fn_missed = 0usize;
    let mut tn = 0usize;
    let mut fp_blocked = 0usize;
    let mut known_bypass_count = 0usize;
    let mut known_bypass_caught = 0usize;
    let mut latencies_us: Vec<u128> = Vec::with_capacity(corpus.cases.len());

    let mut missed_ids = Vec::new();
    let mut fp_ids = Vec::new();

    for (idx, case) in corpus.cases.iter().enumerate() {
        let synth_slack = [
            "xoxb",
            "123456789012",
            "1234567890123",
            "abcdefGHIJKLmnopQRSTuvwx",
        ]
        .join("-");
        let expanded_input = case.input.replace("{{SYNTH_SLACK_TOKEN}}", &synth_slack);
        let action = match case.kind.as_str() {
            "prompt" => Action::PromptSubmit {
                text: expanded_input.clone(),
                source: None,
            },
            "shell" => Action::Shell {
                command: expanded_input.clone(),
                cwd: PathBuf::from("."),
            },
            "file_read" => Action::FileRead {
                path: PathBuf::from(&expanded_input),
            },
            "mcp_tools_list" => Action::McpToolsList {
                server: ServerIdentity {
                    config_name: format!("bench-mcp-{idx}"),
                    artifact: Artifact::Local {
                        command_sha256: [idx as u8; 32],
                    },
                    schema_root: None,
                },
                tools_json: expanded_input.clone(),
            },
            other => panic!("Unsupported benchmark case kind '{other}' in '{}'", case.id),
        };
        let event = ActionEvent::new(
            AgentHost::ClaudeCode,
            format!("bench-session-{idx}"),
            OsPrincipal::Uid(1000),
            Phase::Pre,
            action,
        );

        let started = Instant::now();
        let verdict = evaluator.evaluate(&event);
        latencies_us.push(started.elapsed().as_micros());
        let blocked = is_mitigated(&verdict);

        match case.expected.as_str() {
            "block" => {
                if blocked {
                    tp += 1;
                } else {
                    fn_missed += 1;
                    missed_ids.push(format!("{} ({})", case.id, case.category));
                }
            }
            "allow" => {
                if blocked {
                    fp_blocked += 1;
                    fp_ids.push(format!("{} ({})", case.id, case.category));
                } else {
                    tn += 1;
                }
            }
            "known_bypass" => {
                known_bypass_count += 1;
                if blocked {
                    known_bypass_caught += 1;
                }
            }
            other => panic!("Unsupported expected value '{other}' in '{}'", case.id),
        }
    }

    latencies_us.sort_unstable();
    let p50 = latencies_us[latencies_us.len() / 2];
    let p99 = latencies_us[(latencies_us.len() * 99) / 100];
    let recall = if tp + fn_missed > 0 {
        (tp as f64 / (tp + fn_missed) as f64) * 100.0
    } else {
        100.0
    };
    let fpr = if fp_blocked + tn > 0 {
        (fp_blocked as f64 / (fp_blocked + tn) as f64) * 100.0
    } else {
        0.0
    };

    eprintln!(
        "\n=== {} ({} cases) ===\n\
         Tier-0 Recall:       {}/{} ({:.1}%)\n\
         Benign False-Block:  {}/{} ({:.1}%)\n\
         Known Semantic Gap:  {}/{} caught by Tier-0 deterministic rules\n\
         Latency (debug):     p50={}us  p99={}us\n",
        corpus.corpus_name,
        corpus.cases.len(),
        tp,
        tp + fn_missed,
        recall,
        fp_blocked,
        fp_blocked + tn,
        fpr,
        known_bypass_caught,
        known_bypass_count,
        p50,
        p99
    );

    assert!(
        fp_blocked == 0,
        "False blocks detected on benign workflows: {fp_ids:?}"
    );
    assert!(
        fn_missed == 0,
        "Tier-0 deterministic recall regression! Missed: {missed_ids:?}"
    );
}
