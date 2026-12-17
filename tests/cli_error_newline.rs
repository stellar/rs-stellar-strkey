#![cfg(feature = "cli")]
use std::io::Write;
use std::process::{Command, Output, Stdio};

#[test]
fn decode_error_ends_with_newline() {
    let o = run("decode", "XYZ");
    assert!(!o.status.success());
    assert_eq!(
        o.stderr,
        b"error: decoding strkey: the strkey is not valid base32\n"
    );
}

#[test]
fn encode_error_ends_with_newline() {
    let o = run("encode", "not json");
    assert!(!o.status.success());
    assert!(o.stderr.starts_with(b"error: "));
    assert!(o.stderr.ends_with(b"\n"));
}

fn run(subcommand: &str, input: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_stellar-strkey"))
        .arg(subcommand)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    c.wait_with_output().unwrap()
}
