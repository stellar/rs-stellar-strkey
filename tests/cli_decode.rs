#![cfg(feature = "cli")]
use std::io::Write;
use std::process::{Command, Output, Stdio};

#[test]
fn decodes_public_key_ed25519() {
    let o = decode("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "public_key_ed25519": "0000000000000000000000000000000000000000000000000000000000000000"
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_pre_auth_tx() {
    let o = decode("TAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABLVU");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "pre_auth_tx": "0000000000000000000000000000000000000000000000000000000000000000"
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_hash_x() {
    let o = decode("XAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAPQN");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "hash_x": "0000000000000000000000000000000000000000000000000000000000000000"
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_muxed_account_ed25519() {
    let o = decode("MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB5IG");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "muxed_account_ed25519": {
    "ed25519": "0000000000000000000000000000000000000000000000000000000000000000",
    "id": 0
  }
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_signed_payload_ed25519() {
    let o = decode("PAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAADSYC");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "signed_payload_ed25519": {
    "ed25519": "0000000000000000000000000000000000000000000000000000000000000000",
    "payload": "00"
  }
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_contract() {
    let o = decode("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "contract": "0000000000000000000000000000000000000000000000000000000000000000"
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_liquidity_pool() {
    let o = decode("LAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABLIR");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "liquidity_pool": "0000000000000000000000000000000000000000000000000000000000000000"
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_claimable_balance() {
    let o = decode("BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFMUE");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "claimable_balance": {
    "v0": "0000000000000000000000000000000000000000000000000000000000000000"
  }
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_muxed_contract() {
    let o = decode("WAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADCKU");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "muxed_contract": {
    "contract_id": "0000000000000000000000000000000000000000000000000000000000000000",
    "id": 0
  }
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn trims_trailing_newline() {
    let o = decode("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4\n");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "contract": "0000000000000000000000000000000000000000000000000000000000000000"
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn trims_surrounding_whitespace() {
    let o = decode("  CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4 \r\n");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "contract": "0000000000000000000000000000000000000000000000000000000000000000"
}
"#
    );
    assert_eq!(o.stderr, b"");
}

#[test]
fn decodes_private_key_with_warning() {
    let o = decode("SBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWHOKR");
    assert!(o.status.success());
    assert_eq!(
        o.stdout,
        br#"{
  "private_key_ed25519": "69a8c4cbb9f64e8a0798f6e1ac65d06c3162929056bcf4cdb7d3738d1855f363"
}
"#
    );
    assert_eq!(
        o.stderr,
        "⚠️  Warning: output contains a private key with secret material. Handle with care.\n"
            .as_bytes()
    );
}

#[test]
fn errors_signed_payload_invalid_padding() {
    let o = decode("PAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQCAIAABQ4A");
    assert!(!o.status.success());
    assert_eq!(o.stdout, b"");
    assert_eq!(
        o.stderr,
        b"error: decoding strkey: the strkey payload has non-zero padding bytes\n"
    );
}

#[test]
fn errors_contract_invalid_payload_length() {
    let o = decode("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABVT6");
    assert!(!o.status.success());
    assert_eq!(o.stdout, b"");
    assert_eq!(
        o.stderr,
        b"error: decoding strkey: the strkey payload is not the expected length\n"
    );
}

#[test]
fn errors_muxed_account_invalid_payload_length() {
    let o = decode("MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABEO2");
    assert!(!o.status.success());
    assert_eq!(o.stdout, b"");
    assert_eq!(
        o.stderr,
        b"error: decoding strkey: the strkey payload is not the expected length\n"
    );
}

#[test]
fn errors_checksum_mismatch() {
    let o = decode("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHA");
    assert!(!o.status.success());
    assert_eq!(o.stdout, b"");
    assert_eq!(
        o.stderr,
        b"error: decoding strkey: the strkey checksum does not match\n"
    );
}

#[test]
fn errors_invalid_base32() {
    let o = decode("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWH1");
    assert!(!o.status.success());
    assert_eq!(o.stdout, b"");
    assert_eq!(
        o.stderr,
        b"error: decoding strkey: the strkey is not valid base32\n"
    );
}

#[test]
fn errors_private_key_checksum_mismatch_without_warning() {
    let o = decode("SBU2RRGLXH3E5CQHTD3ODLDF2BWDCYUSSBLLZ5GNW7JXHDIYKXZWHOKA");
    assert!(!o.status.success());
    assert_eq!(o.stdout, b"");
    assert_eq!(
        o.stderr,
        b"error: decoding strkey: the strkey checksum does not match\n"
    );
}

#[test]
fn errors_empty_input() {
    let o = decode("");
    assert!(!o.status.success());
    assert_eq!(o.stdout, b"");
    assert_eq!(
        o.stderr,
        b"error: decoding strkey: the strkey decodes to fewer bytes than required\n"
    );
}

#[test]
fn errors_input_too_large() {
    let o = decode(&"A".repeat(200));
    assert!(!o.status.success());
    assert_eq!(o.stdout, b"");
    assert_eq!(
        o.stderr,
        b"error: strkey input too large: 182 bytes (max 181)\n"
    );
}

fn decode(input: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_stellar-strkey"))
        .arg("decode")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    c.wait_with_output().unwrap()
}
