use std::io::Write;
use std::process::{Command, Output, Stdio};

fn lint(input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ores-analyze"))
        .args(["--lint-preview", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The child may reject an oversized stream before EOF.
    let result = child.stdin.take().unwrap().write_all(input);
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

#[test]
fn preview_exit_and_report_contract() {
    let output = lint("é unsafe #unsafe /* unsafe */".as_bytes());
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["advisory_only"], true);
    assert_eq!(report["compiler_certified"], false);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["byte_offset"], 3);
    assert_eq!(report["findings"][0]["scalar_column"], 3);
    assert_eq!(report["findings"][0]["byte_column"], 4);

    let output = lint(b"#unsafe /* unsafe */");
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn preview_never_emits_partial_findings_on_invalid_input() {
    let excess = "unsafe ".repeat(4097);
    let oversized = vec![b'x'; 1024 * 1024 + 1];
    for input in [
        b"unsafe /*".as_slice(),
        b"unsafe\0".as_slice(),
        &[0xff],
        excess.as_bytes(),
        oversized.as_slice(),
    ] {
        let output = lint(input);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}
