#![cfg(feature = "cli")]
use std::io::Write;
use std::process::{Command, Stdio};

fn decode(input: &str) -> String {
    let mut c = Command::new(env!("CARGO_BIN_EXE_stellar-strkey"))
        .arg("decode")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(!o.status.success());
    String::from_utf8(o.stderr).unwrap()
}

#[test]
fn non_private_key_errors_are_not_masked() {
    assert!(
        decode("PAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQCAIAABQ4A\n")
            .contains("non-zero padding bytes")
    );
    assert!(
        decode("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABVT6\n")
            .contains("payload is not the expected length")
    );
    assert!(
        decode("MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABEO2\n")
            .contains("payload is not the expected length")
    );
}
