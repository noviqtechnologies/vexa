use std::io::Write;
use std::process::{Command, Stdio};

fn vexa_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vexa")
}

#[test]
fn vexa_version_flag_matches_workspace_version() {
    let out = Command::new(vexa_bin())
        .arg("--version")
        .output()
        .expect("failed to execute vexa --version");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = format!("vexa {}", env!("CARGO_PKG_VERSION"));
    assert!(
        stdout.trim() == expected,
        "expected '{expected}', got '{}'",
        stdout.trim()
    );
}

#[test]
fn vexa_version_subcommand_reports_unified_components() {
    let out = Command::new(vexa_bin())
        .arg("version")
        .output()
        .expect("failed to execute vexa version");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let ver = env!("CARGO_PKG_VERSION");
    assert!(stdout.contains(&format!("vexa {ver}")), "stdout: {stdout}");
    assert!(stdout.contains(&format!("sca: {ver}")), "stdout: {stdout}");
    assert!(stdout.contains(&format!("arc: {ver}")), "stdout: {stdout}");
}

#[test]
fn vexa_help_lists_root_and_product_namespaces() {
    let out = Command::new(vexa_bin())
        .arg("--help")
        .output()
        .expect("failed to execute vexa --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for cmd in [
        "sca", "arc", "auth", "mcp", "doctor", "usage", "db", "version",
    ] {
        assert!(
            stdout.contains(cmd),
            "expected '{cmd}' in vexa --help:\n{stdout}"
        );
    }
}

#[test]
fn vexa_sca_and_arc_subcommand_help_work() {
    for sub in ["sca", "arc"] {
        let out = Command::new(vexa_bin())
            .args([sub, "--help"])
            .output()
            .unwrap_or_else(|e| panic!("failed to run vexa {sub} --help: {e}"));
        assert!(
            out.status.success(),
            "vexa {sub} --help failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn vexa_doctor_json_outputs_valid_json() {
    let out = Command::new(vexa_bin())
        .args(["doctor", "--json"])
        .output()
        .expect("failed to run vexa doctor --json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("vexa doctor --json must emit valid JSON");
    assert!(parsed.is_object(), "expected JSON object, got: {parsed}");
}

#[test]
fn vexa_auth_status_isolated_credentials() {
    let tmp = std::env::temp_dir().join(format!("vexa_cli_auth_test_{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);

    let out = Command::new(vexa_bin())
        .args(["auth", "status", "--json"])
        .env("VEXA_CREDENTIALS_PATH", &tmp)
        .env_remove("VEXA_TOKEN")
        .env_remove("VEXA_SECURITY_API_KEY")
        .env_remove("VEXA_SCA_SECURITY_API_KEY")
        .output()
        .expect("failed to run vexa auth status --json");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("expected JSON from vexa auth status --json: {e}\nstdout: {stdout}")
    });
    assert_eq!(parsed["authenticated"], serde_json::json!(false));
}

#[test]
fn vexa_arc_audit_runs_on_empty_workspace() {
    let tmp = std::env::temp_dir().join(format!("vexa_cli_audit_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);

    let out = Command::new(vexa_bin())
        .args(["arc", "audit", "--path"])
        .arg(&tmp)
        .args(["--json", "--no-upload"])
        .output()
        .expect("failed to run vexa arc audit");

    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("vexa arc audit --json must emit valid JSON");
    assert!(parsed.is_object());
}

#[test]
fn vexa_subcommand_help_hides_deduplicated_root_commands() {
    let sca_help = Command::new(vexa_bin())
        .args(["sca", "--help"])
        .output()
        .expect("failed to run vexa sca --help");
    assert!(sca_help.status.success());
    let sca_out = String::from_utf8_lossy(&sca_help.stdout);
    assert!(sca_out.contains("scan"));
    assert!(sca_out.contains("wrap"));
    for hidden in ["\n  auth ", "\n  db ", "\n  usage ", "\n  mcp "] {
        assert!(
            !sca_out.contains(hidden),
            "expected '{hidden}' to be hidden in vexa sca --help:\n{sca_out}"
        );
    }

    let arc_help = Command::new(vexa_bin())
        .args(["arc", "--help"])
        .output()
        .expect("failed to run vexa arc --help");
    assert!(arc_help.status.success());
    let arc_out = String::from_utf8_lossy(&arc_help.stdout);
    assert!(arc_out.contains("audit"));
    assert!(arc_out.contains("intercept"));
    for hidden in [
        "\n  auth ",
        "\n  sca ",
        "\n  mcp-server ",
        "\n  doctor ",
        "\n  version ",
    ] {
        assert!(
            !arc_out.contains(hidden),
            "expected '{hidden}' to be hidden in vexa arc --help:\n{arc_out}"
        );
    }
}

#[test]
fn vexa_mcp_stdio_lists_unified_sca_and_arc_tools() {
    let mut child = Command::new(vexa_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn vexa mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
    }

    let out = child
        .wait_with_output()
        .expect("failed waiting on vexa mcp");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() >= 2,
        "expected >= 2 JSON-RPC responses, got:\n{stdout}"
    );

    let tools_resp: serde_json::Value =
        serde_json::from_str(lines[1]).expect("tools/list response must be valid JSON");
    let tools = tools_resp["result"]["tools"]
        .as_array()
        .expect("tools/list must return tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for required in [
        "arc_scan_secrets",
        "arc_check_package",
        "arc_sca_audit",
        "arc_audit_ai_assets",
    ] {
        assert!(
            names.contains(&required),
            "expected unified MCP tool '{required}', got: {names:?}"
        );
    }
}

#[test]
fn vexa_secondary_subcommands_expose_help_cleanly() {
    for args in [
        &["sca", "diff", "--help"][..],
        &["sca", "explain", "--help"][..],
        &["sca", "graph", "--help"][..],
        &["db", "--help"][..],
        &["usage", "--help"][..],
    ] {
        let out = Command::new(vexa_bin())
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("failed to run vexa {args:?}: {e}"));
        assert!(
            out.status.success(),
            "vexa {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
