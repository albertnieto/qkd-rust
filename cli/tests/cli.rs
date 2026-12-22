use std::process::{Command, Output};

fn qkd(args: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qkd"))
        .args(args.split_whitespace())
        .output()
        .unwrap()
}

#[test]
fn runs_each_protocol() {
    for protocol in ["bb84", "six-state", "bbm92"] {
        let out = qkd(&format!("run --protocol {protocol}"));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{protocol}: {out:?}");
        assert!(text.contains("same key on both: true"), "{protocol}: {text}");
    }
}

#[test]
fn sweep_prints_a_table() {
    let out = qkd("sweep --from 0 --to 100 --step 100 --pulses 100000");
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[1].ends_with(",ok") && !lines[2].ends_with(",ok"), "{text}");
}

#[test]
fn bad_input_is_an_error() {
    for args in [
        "run --noise 2",
        "run --protocol x",
        "run --typo",
        "sweep --step 0",
        "fly",
    ] {
        assert!(!qkd(args).status.success(), "{args}");
    }
}
