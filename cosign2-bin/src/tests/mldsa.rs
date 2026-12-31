//! Signing and verifying with ML-DSA-87 along with ECDSA.

use {
    super::{input, test, Output},
    crate::ExitCode,
    std::path::Path,
};

// The example key pair of RFC 9881 appendix C.
const RFC9881_SECRET: &str = include_str!("rfc9881_mldsa87.pem");
const RFC9881_PUBKEY: &str = include_str!("rfc9881_mldsa87.pub.pem");

const SIG_SIZE: usize = 9258;
const SLOT_SIZE: usize = 4627;

/// A directory with a file to sign, and signers `1` and `2`. Signer 1 has the RFC's key.
struct Dir(tempfile::TempDir);

impl Dir {
    fn new() -> Self {
        let dir = Self(tempfile::tempdir().unwrap());
        dir.write("in", b"Hello, world!");
        dir.write("1.ec", input::SECRET_1_PEM);
        dir.write("2.ec", input::SECRET_2_PEM);
        dir.write("1.pem", RFC9881_SECRET.as_bytes());
        dir.write("1.pub", RFC9881_PUBKEY.as_bytes());
        dir.keygen("2").ok();
        dir
    }

    fn path(&self, name: &str) -> String {
        self.0.path().join(name).to_str().unwrap().to_owned()
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.path(name)).unwrap()
    }

    fn write(&self, name: &str, data: &[u8]) {
        std::fs::write(self.path(name), data).unwrap();
    }

    fn keygen(&self, signer: &str) -> Output {
        test([
            "mldsa-keygen",
            "--secret",
            &self.path(&format!("{signer}.pem")),
            "--pubkey",
            &self.path(&format!("{signer}.pub")),
        ])
    }

    /// The options naming both known signers, in this order.
    fn known(&self, signers: [&str; 2]) -> (String, String) {
        let ecdsa = signers.map(|signer| match signer {
            "1" => input::PUBKEY_1_HEX,
            _ => input::PUBKEY_2_HEX,
        });
        let mldsa = signers.map(|signer| self.path(&format!("{signer}.pub")));
        (ecdsa.join(","), mldsa.join(","))
    }

    /// Sign `input` into `output` with both keys of `signer`, one of the known signers.
    fn sign(&self, signer: &str, input: &str, output: &str) -> Output {
        let (known, known_mldsa) = self.known(["1", "2"]);
        test([
            "sign",
            "--secret",
            &self.path(&format!("{signer}.ec")),
            "-i",
            &self.path(input),
            "-o",
            &self.path(output),
            "--magic",
            "TST1",
            "--binary-version",
            "1.2.3",
            "--known-pubkey",
            &known,
            "mldsa",
            "--secret",
            &self.path(&format!("{signer}.pem")),
            "--known-pubkey",
            &known_mldsa,
        ])
    }

    fn sign_developer(&self) -> Output {
        test([
            "sign",
            "--secret",
            &self.path("2.ec"),
            "-i",
            &self.path("in"),
            "-o",
            &self.path("out"),
            "--magic",
            "TST1",
            "--binary-version",
            "1.2.3",
            "--developer",
            "mldsa",
            "--secret",
            &self.path("2.pem"),
        ])
    }

    fn verify(&self, input: &str, known: [&str; 2], signers: &str) -> Output {
        let (known, known_mldsa) = self.known(known);
        test([
            "verify",
            "-i",
            &self.path(input),
            "--known-pubkey",
            &known,
            "--known-mldsa-pubkey",
            &known_mldsa,
            "--signers",
            signers,
        ])
    }

    fn verify_developer(&self, signer: &str, pubkey: &str) -> Output {
        test([
            "verify",
            "-i",
            &self.path("out"),
            "--known-pubkey",
            pubkey,
            "--known-mldsa-pubkey",
            &self.path(&format!("{signer}.pub")),
            "--developer",
        ])
    }
}

impl Output {
    #[track_caller]
    fn ok(&self) -> &str {
        assert_eq!(self.exit_code, ExitCode(0), "{}", self.stderr);
        assert!(self.stderr.is_empty());
        &self.stdout
    }

    #[track_caller]
    fn fails_with(&self, message: &str) {
        assert_eq!(self.exit_code, ExitCode(1));
        assert!(self.stderr.contains(message), "{}", self.stderr);
    }
}

#[test]
fn keygen_writes_a_seed_only_key() {
    let dir = Dir::new();
    let secret = String::from_utf8(dir.read("2.pem")).unwrap();
    assert!(secret.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert_eq!(secret.len(), RFC9881_SECRET.len());
    assert_ne!(secret, RFC9881_SECRET);
    assert!(dir
        .read("2.pub")
        .starts_with(b"-----BEGIN PUBLIC KEY-----\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path("2.pem"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // A key that exists is never overwritten.
    dir.keygen("2").fails_with("failed to write");
    assert_eq!(dir.read("2.pem"), secret.as_bytes());
    std::fs::remove_file(dir.path("2.pub")).unwrap();
    dir.keygen("2").fails_with("failed to write");
    assert_eq!(dir.read("2.pem"), secret.as_bytes());
    assert!(!Path::new(&dir.path("2.pub")).exists());
}

#[test]
fn sign_with_two_known_signers() {
    let dir = Dir::new();
    dir.sign("2", "in", "one").ok();
    let one = dir.read("one.sig");
    assert_eq!(one.len(), SIG_SIZE);
    assert_eq!(&one[..4], b"ML87");
    assert!(one[4 + SLOT_SIZE..].iter().all(|&byte| byte == 0));
    let dump = test(["dump", "-i", &dir.path("one")]);
    assert_eq!(dump.ok().matches("present, not verified").count(), 1);

    dir.verify("one", ["1", "2"], "1").ok();
    dir.verify("one", ["1", "2"], "2")
        .fails_with("expected number of signers");

    dir.sign("1", "one", "two").ok();
    let two = dir.read("two.sig");
    assert_eq!(two[..4 + SLOT_SIZE], one[..4 + SLOT_SIZE]);
    let output = dir.verify("two", ["1", "2"], "2");
    assert!(output
        .ok()
        .contains(&format!("{} (index 1)", input::PUBKEY_2_HEX)));
    assert!(output
        .stdout
        .contains(&format!("{} (index 0)", input::PUBKEY_1_HEX)));
    dir.verify("two", ["2", "1"], "2").ok();
    dir.verify("two", ["1", "2"], "1")
        .fails_with("expected number of signers");

    dir.sign("1", "two", "three")
        .fails_with("signature2 already present");
}

#[test]
fn verify_rejects_changed_files() {
    let dir = Dir::new();
    dir.sign("1", "in", "one").ok();
    dir.sign("2", "one", "two").ok();
    let sig = dir.read("two.sig");
    let verify_with = |data: &[u8], message| {
        dir.write("two.sig", data);
        dir.verify("two", ["1", "2"], "2").fails_with(message);
    };

    for offset in [4, 3 + SLOT_SIZE, 4 + SLOT_SIZE, SIG_SIZE - 1] {
        let mut changed = sig.clone();
        changed[offset] ^= 1;
        verify_with(&changed, "invalid ML-DSA signature");
    }
    let swapped = [&sig[..4], &sig[4 + SLOT_SIZE..], &sig[4..4 + SLOT_SIZE]].concat();
    verify_with(&swapped, "invalid ML-DSA signature");
    verify_with(&sig[..SIG_SIZE - 1], "wrong size");
    verify_with(&dir.read("one.sig"), "slots do not match");
    std::fs::remove_file(dir.path("two.sig")).unwrap();
    dir.verify("two", ["1", "2"], "2")
        .fails_with("no ML-DSA signature file");

    // The signatures of another file.
    dir.write("in", b"Hello, World!");
    dir.sign("1", "in", "other").ok();
    dir.write("other.sig", &dir.read("one.sig"));
    dir.verify("other", ["1", "2"], "1")
        .fails_with("invalid ML-DSA signature");
}

#[test]
fn known_signers_must_be_paired() {
    let dir = Dir::new();
    dir.sign("1", "in", "one").ok();
    let verify = |known: &str, known_mldsa: &str| {
        test([
            "verify",
            "-i",
            &dir.path("one"),
            "--signers",
            "1",
            "--known-pubkey",
            known,
            "--known-mldsa-pubkey",
            known_mldsa,
        ])
    };
    let (known, known_mldsa) = dir.known(["1", "2"]);
    let (_, swapped_mldsa) = dir.known(["2", "1"]);
    verify(&known, &known_mldsa).ok();
    verify(&known, &swapped_mldsa).fails_with("invalid ML-DSA signature");
    verify(&known, &dir.path("1.pub")).fails_with("2 known ECDSA public keys but 1");
    let (_, repeated_mldsa) = dir.known(["1", "1"]);
    verify(&known, &repeated_mldsa).fails_with("given twice");
}

#[test]
fn sign_checks_the_key_pair() {
    let dir = Dir::new();
    dir.write("1.pem", &dir.read("2.pem"));
    dir.sign("1", "in", "out")
        .fails_with("not the known one at the index");
    dir.write("1.pem", input::SECRET_1_PEM);
    dir.sign("1", "in", "out")
        .fails_with("invalid ML-DSA-87 secret key");
    assert!(!Path::new(&dir.path("out")).exists());
}

#[test]
fn second_signer_must_use_both_keys() {
    let dir = Dir::new();
    dir.sign("1", "in", "one").ok();
    let sign_second = |ext: [&str; 3]| {
        let ext = if ext[0].is_empty() { &[][..] } else { &ext };
        let args = [
            "cosign2",
            "sign",
            "--secret",
            &dir.path("2.ec"),
            "-i",
            &dir.path("one"),
            "-o",
            &dir.path("two"),
        ]
        .iter()
        .chain(ext)
        .map(|arg| arg.to_string())
        .collect::<Vec<_>>();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit_code = crate::main_args(args, &mut stdout, &mut stderr);
        Output {
            exit_code,
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
        }
    };
    sign_second(["", "", ""]).fails_with("the second one must too");
    // The first signature can't be verified without the keys of the known signers.
    sign_second(["mldsa", "--secret", &dir.path("2.pem")]).fails_with("must be specified");
    std::fs::remove_file(dir.path("one.sig")).unwrap();
    dir.sign("2", "one", "two")
        .fails_with("no ML-DSA signature file");
}

#[test]
fn developer() {
    let dir = Dir::new();
    dir.sign_developer().ok();
    let sig = dir.read("out.sig");
    assert!(sig[4..4 + SLOT_SIZE].iter().all(|&byte| byte == 0));
    assert!(dir
        .verify_developer("2", input::PUBKEY_2_HEX)
        .ok()
        .contains("signer2"));
    dir.verify_developer("1", input::PUBKEY_2_HEX)
        .fails_with("invalid ML-DSA signature");
    dir.verify_developer("2", input::PUBKEY_1_HEX)
        .fails_with("unknown signer");

    // A release signer alone is not a developer.
    dir.sign("2", "in", "out").ok();
    dir.verify_developer("2", input::PUBKEY_2_HEX)
        .fails_with("expected number of signers");
}
