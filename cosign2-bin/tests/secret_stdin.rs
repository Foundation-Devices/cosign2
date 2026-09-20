//! `--secret-stdin` reads the key off a pipe, so it cannot be exercised by the
//! in-process test harness in `src/tests`, which has no stdin to write to.

use std::io::Write;
use std::process::{Command, Stdio};

const SECRET_PEM: &[u8] = br"-----BEGIN EC PRIVATE KEY-----
MHQCAQEEIKWt4HaQLfMPkpyZOO0Nn9BC0CSPp/D3cyIBLNob3Xv0oAcGBSuBBAAK
oUQDQgAEEY9ZCCuOJnU8HKsb/q0yWTRMAzEsu0/3vezOuRXpLJu1JKvtgYI/b5PR
cL6iEfU7G/wu1pITiXhOX88QGg37qA==
-----END EC PRIVATE KEY-----";

const PUBKEY_HEX: &str = "02118f59082b8e26753c1cab1bfead3259344c03312cbb4ff7bdecceb915e92c9b";

fn cosign2(args: &[&str], stdin: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cosign2"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // cosign2 rejects bad arguments before it reads stdin, so the write can lose the race with
    // the child's exit; a broken pipe here would hide the error message the test asserts on.
    match child.stdin.take().unwrap().write_all(stdin) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(error) => panic!("failed to write the key to cosign2: {error}"),
    }
    child.wait_with_output().unwrap()
}

#[test]
fn signs_with_a_key_piped_on_stdin() {
    let input = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(input.path(), b"Hello, world!").unwrap();
    let input = input.path().to_str().unwrap();

    let sign = cosign2(
        &[
            "sign",
            "--developer",
            "--in-place",
            "-i",
            input,
            "--binary-version",
            "0.0.77",
            "--magic",
            "PRM1",
            "--secret-stdin",
        ],
        SECRET_PEM,
    );
    assert!(
        sign.status.success(),
        "{}",
        String::from_utf8_lossy(&sign.stderr)
    );

    let dump = cosign2(&["dump", "-i", input], b"");
    let dump = String::from_utf8(dump.stdout).unwrap();
    assert!(
        dump.contains(PUBKEY_HEX),
        "signed with an unexpected key:\n{dump}"
    );
}

#[test]
fn rejects_a_key_given_on_both_stdin_and_the_command_line() {
    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), SECRET_PEM).unwrap();
    let input = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(input.path(), b"Hello, world!").unwrap();

    let output = cosign2(
        &[
            "sign",
            "--developer",
            "--in-place",
            "-i",
            input.path().to_str().unwrap(),
            "--binary-version",
            "0.0.77",
            "--magic",
            "PRM1",
            "--secret-stdin",
            "--secret",
            secret.path().to_str().unwrap(),
        ],
        SECRET_PEM,
    );

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot specify both --secret-stdin"));
}

#[test]
fn a_key_on_stdin_overrides_a_secret_path_in_the_config() {
    let missing_secret = "/nonexistent/private.pem";
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        config.path(),
        format!("pubkey = \"{PUBKEY_HEX}\"\nsecret = \"{missing_secret}\"\nmagic = \"PRM1\"\n"),
    )
    .unwrap();
    let input = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(input.path(), b"Hello, world!").unwrap();

    let output = cosign2(
        &[
            "sign",
            "--developer",
            "--in-place",
            "-i",
            input.path().to_str().unwrap(),
            "--binary-version",
            "0.0.77",
            "-c",
            config.path().to_str().unwrap(),
            "--secret-stdin",
        ],
        SECRET_PEM,
    );

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
