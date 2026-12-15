use {
    self::input::Input,
    crate::ExitCode,
    colored::Colorize,
    std::{
        io::{Read, Write},
        path::{Path, PathBuf},
    },
};

mod input;

/// --version goes to stdout and succeeds.
#[test]
fn version() {
    let output = test(["--version"]);
    assert_eq!(output.exit_code, ExitCode(0));
    assert_eq!(
        output.stdout,
        format!("cosign2-bin {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(output.stderr.is_empty());
}

/// --help goes to stdout and succeeds, for the program and for a subcommand.
#[test]
fn help() {
    for output in [test(["--help"]), test(["sign", "--help"])] {
        assert_eq!(output.exit_code, ExitCode(0));
        assert!(output.stdout.contains("Usage:"));
        assert!(output.stderr.is_empty());
    }
}

/// With no subcommand, clap prints the help as a usage error.
#[test]
fn no_subcommand() {
    let output = test([]);
    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("Usage:"));
}

/// Try to dump header contents of a file with no header.
#[test]
fn dump_no_header() {
    let file = create_file(b"Hello, world!");
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--magic",
        "TST1",
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains("no header"));
    assert!(output.stderr.is_empty());
}

/// Without a magic, dump reads the first bytes of a file with no header as a
/// header, and fails.
#[test]
fn dump_no_header_without_magic() {
    let file = create_file(b"Hello, world!");
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("header too short"));
}

/// Dump header contents of a valid file with a header containing one signature.
#[test]
fn dump_valid_header_one_signature() {
    let (file, sig1, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let (sig1_half_1, sig1_half_2) = sig1.split_at(sig1.len() / 2);
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(0));

    // Prints magic value.
    assert!(output.stdout.contains("TST1 (54535431)"));
    // Prints human-readable timestamp in UTC.
    assert!(output.stdout.contains("2024-04-09 11:06:11 UTC"));
    // Prints timestamp as number of seconds since UNIX epoch.
    assert!(output.stdout.contains("1712660771"));
    // Prints human readable date as it is in the header.
    assert!(output.stdout.contains("Apr 09 2024"));
    // Prints version.
    assert!(output.stdout.contains("0.0.77"));
    // Prints binary size.
    assert!(output.stdout.contains("13 B (13)"));
    // Prints first pubkey in hex.
    assert!(output.stdout.contains(input::PUBKEY_1_HEX));
    // Prints first signature in hex.
    assert!(output.stdout.contains(sig1_half_1));
    assert!(output.stdout.contains(sig1_half_2));
    // Prints second pubkey in hex (all zeros).
    assert!(output
        .stdout
        .contains("000000000000000000000000000000000000000000000000000000000000000000"));
    // Prints second signature in hex (all zeros).
    assert!(output
        .stdout
        .contains("0000000000000000000000000000000000000000000000000000000000000000"));

    assert!(output.stderr.is_empty());
}

/// Dump header contents of a valid file with a header containing two
/// signatures.
#[test]
fn dump_valid_header_two_signatures() {
    let (file, sig1, sig2) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: true,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let (sig1_half_1, sig1_half_2) = sig1.split_at(sig1.len() / 2);
    let (sig2_half_1, sig2_half_2) = sig2.split_at(sig2.len() / 2);
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(0));

    // Prints magic value.
    assert!(output.stdout.contains("TST1 (54535431)"));
    // Prints human-readable timestamp in UTC.
    assert!(output.stdout.contains("2024-04-09 11:06:11 UTC"));
    // Prints timestamp as number of seconds since UNIX epoch.
    assert!(output.stdout.contains("1712660771"));
    // Prints human readable date as it is in the header.
    assert!(output.stdout.contains("Apr 09 2024"));
    // Prints version.
    assert!(output.stdout.contains("0.0.77"));
    // Prints binary size.
    assert!(output.stdout.contains("13 B (13)"));
    // Prints first pubkey in hex.
    assert!(output.stdout.contains(input::PUBKEY_1_HEX));
    // Prints first signature in hex.
    assert!(output.stdout.contains(sig1_half_1));
    assert!(output.stdout.contains(sig1_half_2));
    // Prints second pubkey in hex.
    assert!(output.stdout.contains(input::PUBKEY_2_HEX));
    // Prints second signature in hex.
    assert!(output.stdout.contains(sig2_half_1));
    assert!(output.stdout.contains(sig2_half_2));

    assert!(output.stderr.is_empty());
}

/// Dump header with another magic value than the requested one. This is
/// interpreted as a file with no header, since the magic value is used to
/// identify the header.
#[test]
fn dump_invalid_magic() {
    let (file, _, _) = input::Params {
        magic: false,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: true,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--magic",
        "TST1",
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains("no header"));
    assert!(output.stderr.is_empty());
}

/// Dump headers with various fields changed, hence invalidating the signatures.
#[test]
fn dump_invalid_changed_fields() {
    let cases = [
        |input: &mut Input| {
            input.timestamp[3] = 0xAA;
        },
        |input: &mut Input| {
            input.date[5] = 0xBB;
        },
        |input: &mut Input| {
            input.version[2] = 0xCC;
        },
        |input: &mut Input| {
            input.bin_size[1] = 0xDD;
        },
        |input: &mut Input| {
            input.reserved[22] = 0xEE;
        },
        |input: &mut Input| {
            input.binary[5] = 0xFF;
        },
    ];

    for (i, case) in cases.into_iter().enumerate() {
        let (file, _, _) = input::Params {
            magic: true,
            timestamp: 1712660771,
            date: b"Apr 09 2024".to_vec(),
            version: b"0.0.77".to_vec(),
            signature1: true,
            // Test some cases with two signatures.
            signature2: i % 2 == 0,
            reserved: Default::default(),
            binary: b"Hello, world!".to_vec(),
            bin_size: 13,
        }
        .input()
        .update(case)
        .create_file();
        let output = test([
            "dump",
            "-i",
            file.path().to_str().unwrap(),
            "--header-size",
            "1024",
        ]);
        assert_eq!(output.exit_code, ExitCode(1));
        assert!(output.stdout.is_empty());
        assert!(output.stderr.contains("invalid signature1"));
    }
}

/// Dump header with the first pubkey changed.
#[test]
fn dump_invalid_header_invalid_pubkey1() {
    let (file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: true,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .update(|input| {
        input.pubkey1[5] = 0xFF;
    })
    .create_file();
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("invalid signature1"));
}

/// Dump header with the second pubkey changed.
#[test]
fn dump_invalid_header_invalid_pubkey2() {
    let (file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: true,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .update(|input| {
        input.pubkey2[5] = 0xFF;
    })
    .create_file();
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("invalid signature2"));
}

/// Dump header with the first signature changed.
#[test]
fn dump_invalid_header_invalid_signature1() {
    let (file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: true,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .update(|input| {
        input.signature1[5] = 0xDB;
    })
    .create_file();
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("invalid signature1"));
}

/// Dump header with the second signature changed.
#[test]
fn dump_invalid_header_invalid_signature2() {
    let (file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: true,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .update(|input| {
        input.signature2[5] = 0xDB;
    })
    .create_file();
    let output = test([
        "dump",
        "-i",
        file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("invalid signature2"));
}

/// Sign an image with two trusted keys (i.e. not developer keys).
#[test]
fn sign_with_trusted_keys() {
    // Sign the image with the first key.
    let input_file = create_file(b"Hello, world!");
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--binary-version",
        "1.2.4-alpha1",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let output = test([
        "dump",
        "-i",
        output_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains("TST1 (54535431)"));
    assert!(output.stdout.contains("1.2.4-alpha1"));
    assert!(output.stdout.contains("13 B (13)"));
    assert!(output.stdout.contains(input::PUBKEY_1_HEX));
    assert!(output
        .stdout
        .contains("000000000000000000000000000000000000000000000000000000000000000000"));
    assert!(output.stderr.is_empty());

    // Sign the image with the second key. The magic is read from the existing
    // header.
    let secret_pem = create_file(input::SECRET_2_PEM);
    let final_output_file = tempfile::NamedTempFile::new().unwrap();
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        output_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "-o",
        final_output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let output = test([
        "dump",
        "-i",
        final_output_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains("TST1 (54535431)"));
    assert!(output.stdout.contains("1.2.4-alpha1"));
    assert!(output.stdout.contains("13 B (13)"));
    assert!(output.stdout.contains(input::PUBKEY_1_HEX));
    assert!(output.stdout.contains(input::PUBKEY_2_HEX));
    assert!(!output
        .stdout
        .contains("000000000000000000000000000000000000000000000000000000000000000000"));
    assert!(!output
        .stdout
        .contains("0000000000000000000000000000000000000000000000000000000000000000"));
    assert!(output.stderr.is_empty());
}

/// Sign an image with a trusted key loaded from config.
#[test]
fn sign_with_trusted_key_from_config() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let config_file = create_file(
        format!(
            r#"
            pubkey = "{}"
            secret = "{}"
            known_pubkeys = ["{}", "{}"]
            magic = "TST1"
            "#,
            input::PUBKEY_2_HEX,
            secret_pem.path().to_str().unwrap(),
            input::PUBKEY_1_HEX,
            input::PUBKEY_2_HEX,
        )
        .as_bytes(),
    );

    let output = test([
        "sign",
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--config",
        config_file.path().to_str().unwrap(),
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let output = test([
        "dump",
        "-i",
        output_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains("TST1 (54535431)"));
    assert!(output.stdout.contains("0.0.77"));
    assert!(output.stdout.contains("13 B (13)"));
    assert!(output.stdout.contains(input::PUBKEY_1_HEX));
    assert!(output.stdout.contains(input::PUBKEY_2_HEX));
    assert!(!output
        .stdout
        .contains("000000000000000000000000000000000000000000000000000000000000000000"));
    assert!(!output
        .stdout
        .contains("0000000000000000000000000000000000000000000000000000000000000000"));
    assert!(output.stderr.is_empty());
}

/// Attempt to specify the pubkey both in the config file and on the CLI.
#[test]
fn pubkey_in_config_and_cli() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let config_file = create_file(
        format!(
            r#"
            pubkey = "{}"
            "#,
            input::PUBKEY_2_HEX,
        )
        .as_bytes(),
    );

    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "--pubkey",
        input::PUBKEY_1_HEX,
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
        "--config",
        config_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output
        .stderr
        .contains("pubkey specified in both config and cli"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to specify the secret both in the config file and on the CLI.
#[test]
fn secret_in_config_and_cli() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let config_file = create_file(
        format!(
            r#"
            secret = "{}"
            "#,
            secret_pem.path().to_str().unwrap(),
        )
        .as_bytes(),
    );

    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "--pubkey",
        input::PUBKEY_1_HEX,
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
        "--config",
        config_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output
        .stderr
        .contains("secret specified in both config and cli"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to specify the known pubkeys both in the config file and on the CLI.
#[test]
fn known_pubkeys_in_config_and_cli() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let config_file = create_file(
        format!(
            r#"
            known_pubkeys = ["{}", "{}"]
            "#,
            input::PUBKEY_2_HEX,
            input::PUBKEY_1_HEX,
        )
        .as_bytes(),
    );

    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "--pubkey",
        input::PUBKEY_1_HEX,
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
        "--config",
        config_file.path().to_str().unwrap(),
        "--known-pubkey",
        input::PUBKEY_2_HEX,
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output
        .stderr
        .contains("known pubkeys specified in both config and cli"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to specify the magic both in the config file and on the CLI.
#[test]
fn magic_in_config_and_cli() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let config_file = create_file(
        r#"
        magic = "TST1"
        "#
        .as_bytes(),
    );

    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "--pubkey",
        input::PUBKEY_1_HEX,
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
        "--config",
        config_file.path().to_str().unwrap(),
        "--known-pubkey",
        input::PUBKEY_2_HEX,
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output
        .stderr
        .contains("magic specified in both config and cli"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Sign an image with a single developer key.
#[test]
fn sign_with_developer_key() {
    let input_file = create_file(b"Hello, world!");
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--developer",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--binary-version",
        "1.2.4-alpha1",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let output = test([
        "dump",
        "-i",
        output_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains("TST1 (54535431)"));
    assert!(output.stdout.contains("1.2.4-alpha1"));
    assert!(output.stdout.contains("13 B (13)"));
    assert!(output.stdout.contains(input::PUBKEY_1_HEX));
    assert!(output
        .stdout
        .contains("000000000000000000000000000000000000000000000000000000000000000000"));
    assert!(output.stderr.is_empty());
}

/// Sign an image in place with a single developer key.
#[test]
fn sign_with_developer_key_in_place() {
    let input_file = create_file(b"Hello, World!");
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--developer",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--binary-version",
        "1.2.4-alpha1",
        "--magic",
        "TST1",
        "--in-place",
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let output = test([
        "dump",
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains("TST1 (54535431)"));
    assert!(output.stdout.contains("1.2.4-alpha1"));
    assert!(output.stdout.contains("13 B (13)"));
    assert!(output.stdout.contains(input::PUBKEY_1_HEX));
    assert!(output
        .stdout
        .contains("000000000000000000000000000000000000000000000000000000000000000000"));
    assert!(output.stderr.is_empty());
}

/// Attempt to sign an image in place while also specifying an output file.
#[test]
fn sign_with_developer_key_in_place_with_output_file() {
    let input_file = create_file(b"Hello, World!");
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--developer",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--binary-version",
        "1.2.4-alpha1",
        "--magic",
        "TST1",
        "--in-place",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output
        .stderr
        .contains("cannot specify both --in-place and --output (-o)"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to resign an image which has already been signed with a developer
/// key.
#[test]
fn resign_with_developer_key() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: false,
        signature2: true,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--developer",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("signature2 already present"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to sign with a private key that doesn't match the specified public
/// key.
#[test]
fn sign_pubkey_mismatch() {
    let input_file = create_file(b"Hello, World!");
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let output = test([
        "sign",
        "--developer",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "--pubkey",
        input::PUBKEY_1_HEX,
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output
        .stderr
        .contains("public key does not match secret key"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to resign an image which has already been signed with the given
/// trusted key.
#[test]
fn resign_with_trusted_key() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("same pubkey twice"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to sign an image which has already been signed by an unknown key.
#[test]
fn sign_header_contains_unknown_pubkey() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
        "--known-pubkey",
        input::PUBKEY_2_HEX,
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("unknown pubkey1"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to sign an image using an unknown key.
#[test]
fn sign_header_with_unknown_pubkey() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
        "--known-pubkey",
        input::PUBKEY_1_HEX,
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output
        .stderr
        .contains("signing key is not in known pubkeys list"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Sign an image with a second key which has already been signed by a
/// known key.
#[test]
fn sign_header_with_known_pubkeys() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
        "--known-pubkey",
        input::PUBKEY_2_HEX,
        "--known-pubkey",
        input::PUBKEY_1_HEX,
    ]);

    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

/// Attempt to sign an image with an invalid version UTF-8 in the header.
#[test]
fn sign_header_invalid_version_utf8() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: vec![0xFF; 5],
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("invalid version UTF-8"));
}

/// Attempt to sign an image with an invalid version SemVer in the header.
#[test]
fn sign_header_invalid_version_semver() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"invalid".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("invalid version SemVer"));
}

/// Attempt to sign an image with an invalid date UTF-8 in the header.
#[test]
fn sign_header_invalid_date_utf8() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: vec![0xFF; 5],
        version: b"0.0.7".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("invalid date UTF-8"));
}

/// Attempt to sign an image with an invalid binary size.
#[test]
fn sign_header_invalid_binary_size() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.7".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 53,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST1",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("invalid binary size"));
    assert!(output.stderr.contains("53"));
    assert!(output.stderr.contains("13"));
}

/// Sign an image with the magic given in hex.
#[test]
fn sign_with_hex_magic() {
    let input_file = create_file(b"Hello, world!");
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--developer",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--binary-version",
        "1.2.4",
        "--magic",
        "00ff1234",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);
    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stderr.is_empty());

    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert_eq!(buf[..4], [0x00, 0xff, 0x12, 0x34]);

    let output = test([
        "dump",
        "-i",
        output_file.path().to_str().unwrap(),
        "--magic",
        "00FF1234",
        "--header-size",
        "1024",
    ]);
    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains("00ff1234"));
    assert!(output.stderr.is_empty());
}

/// Attempt to sign an image whose header has another magic than the requested
/// one, which must not wrap the signed image in a second header.
#[test]
fn sign_header_with_other_magic() {
    let (input_file, _, _) = input::Params {
        magic: true,
        timestamp: 1712660771,
        date: b"Apr 09 2024".to_vec(),
        version: b"0.0.77".to_vec(),
        signature1: true,
        signature2: false,
        reserved: Default::default(),
        binary: b"Hello, world!".to_vec(),
        bin_size: 13,
    }
    .input()
    .create_file();
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_2_PEM);
    let output = test([
        "sign",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--magic",
        "TST2",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output
        .stderr
        .contains("unexpected magic in header TST1 (54535431), expected TST2 (54535432)"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to sign an image with no header without giving a magic.
#[test]
fn sign_no_header_without_magic() {
    let input_file = create_file(b"Hello, world!");
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let output = test([
        "sign",
        "--developer",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--header-size",
        "1024",
        "--binary-version",
        "1.2.4",
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("magic must be specified"));
    let mut buf = Vec::new();
    output_file.as_file().read_to_end(&mut buf).unwrap();
    assert!(buf.is_empty());
}

/// Attempt to give magics that are neither 4 ASCII characters nor 8 hex digits.
#[test]
fn sign_invalid_magic() {
    for magic in ["TST", "TST12", "54535431ff", "5453543g", "TSTé"] {
        let input_file = create_file(b"Hello, world!");
        let output_file = tempfile::NamedTempFile::new().unwrap();
        let secret_pem = create_file(input::SECRET_1_PEM);
        let output = test([
            "sign",
            "--developer",
            "--secret",
            secret_pem.path().to_str().unwrap(),
            "-i",
            input_file.path().to_str().unwrap(),
            "--binary-version",
            "1.2.4",
            "--magic",
            magic,
            "-o",
            output_file.path().to_str().unwrap(),
        ]);

        assert_eq!(output.exit_code, ExitCode(1));
        assert!(output.stdout.is_empty());
        assert!(output
            .stderr
            .contains(&format!(r#"user specified invalid magic: "{magic}""#)));
    }
}

/// Attempt to sign with a config file that still uses the removed `target` key.
#[test]
fn config_with_target_key() {
    let input_file = create_file(b"Hello, world!");
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let secret_pem = create_file(input::SECRET_1_PEM);
    let config_file = create_file(
        r#"
        target = "TST1"
        "#
        .as_bytes(),
    );
    let output = test([
        "sign",
        "--developer",
        "--secret",
        secret_pem.path().to_str().unwrap(),
        "-i",
        input_file.path().to_str().unwrap(),
        "--binary-version",
        "1.2.4",
        "--config",
        config_file.path().to_str().unwrap(),
        "-o",
        output_file.path().to_str().unwrap(),
    ]);

    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.contains("unknown field `target`"));
}

/// Generate an LMS key in `dir`, returning its secret file and public key.
fn lms_keygen(dir: &Path, name: &str) -> (PathBuf, String) {
    let secret = dir.join(name);
    let output = test(["lms-keygen", "--secret", secret.to_str().unwrap()]);
    assert_eq!(output.exit_code, ExitCode(0));
    (secret, output.stdout.trim().to_owned())
}

/// Sign `input` into `output` with ECDSA key `secret` and LMS key `lms`, in the same run.
fn sign_lms(
    dir: &Path,
    secret: &[u8],
    (lms_secret, lms_pubkey): &(PathBuf, String),
    input: &str,
    output: &str,
    developer: bool,
) -> Output {
    let secret_pem = dir.join("secret.pem");
    std::fs::write(&secret_pem, secret).unwrap();
    let input = dir.join(input);
    let output = dir.join(output);
    let mut args = vec![
        "sign",
        "--secret",
        secret_pem.to_str().unwrap(),
        "-i",
        input.to_str().unwrap(),
        "-o",
        output.to_str().unwrap(),
        "--header-size",
        "1024",
        "--binary-version",
        "1.2.4",
        "--magic",
        "TST1",
    ];
    if developer {
        args.push("--developer");
    }
    args.extend([
        "lms",
        "--secret",
        lms_secret.to_str().unwrap(),
        "--pubkey",
        lms_pubkey,
    ]);
    test(args)
}

fn dump(path: &Path) -> Output {
    test([
        "dump",
        "-i",
        path.to_str().unwrap(),
        "--header-size",
        "1024",
    ])
}

fn lms_line(label: &str, pubkey_hex: &str) -> String {
    format!("{:10} {pubkey_hex}", label.bold())
}

#[test]
fn sign_trusted_keys_with_lms() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("in"), b"Hello, world!").unwrap();
    let nico = lms_keygen(dir.path(), "nico.lms");
    let eugene = lms_keygen(dir.path(), "eugene.lms");
    let output = sign_lms(dir.path(), input::SECRET_1_PEM, &nico, "in", "one", false);
    assert_eq!(output.exit_code, ExitCode(0));
    let output = sign_lms(
        dir.path(),
        input::SECRET_2_PEM,
        &eugene,
        "one",
        "two",
        false,
    );
    assert_eq!(output.exit_code, ExitCode(0));

    // The signed file is the ECDSA-signed file, with nothing appended.
    let signed = std::fs::read(dir.path().join("two")).unwrap();
    assert_eq!(signed.len(), 1024 + 13);
    let output = dump(&dir.path().join("two"));
    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output.stdout.contains(input::PUBKEY_2_HEX));
    assert!(output.stdout.contains(&lms_line("lms_pub1", &nico.1)));
    assert!(output.stdout.contains(&lms_line("lms_pub2", &eugene.1)));
}

#[test]
fn sign_developer_key_with_lms() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("in"), b"Hello, world!").unwrap();
    let alex = lms_keygen(dir.path(), "alex.lms");
    let output = sign_lms(dir.path(), input::SECRET_1_PEM, &alex, "in", "out", true);
    assert_eq!(output.exit_code, ExitCode(0));

    let output = dump(&dir.path().join("out"));
    assert_eq!(output.exit_code, ExitCode(0));
    assert!(output
        .stdout
        .contains(&lms_line("lms_pub1", &"00".repeat(56))));
    assert!(output.stdout.contains(&lms_line("lms_pub2", &alex.1)));
}

#[test]
fn lms_signatures_use_successive_one_time_keys() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("in"), b"Hello, world!").unwrap();
    let nico = lms_keygen(dir.path(), "nico.lms");
    for output in ["a", "b"] {
        let output = sign_lms(dir.path(), input::SECRET_1_PEM, &nico, "in", output, false);
        assert_eq!(output.exit_code, ExitCode(0));
    }
    // q, the index of the one-time key, starts the first signature after the magic and pubkey1.
    let q = |name: &str| std::fs::read(dir.path().join(name)).unwrap()[60..64].to_vec();
    assert_eq!(q("a.sig"), [0, 0, 0, 0]);
    assert_eq!(q("b.sig"), [0, 0, 0, 1]);
}

/// The config's `[lms]` table signs only when the `lms` subcommand asks for an LMS signature.
#[test]
fn sign_with_lms_key_from_config() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("in"), b"Hello, world!").unwrap();
    let (nico_secret, nico_pubkey) = lms_keygen(dir.path(), "nico.lms");
    let secret_pem = dir.path().join("secret.pem");
    std::fs::write(&secret_pem, input::SECRET_1_PEM).unwrap();
    let config = dir.path().join("cosign2.toml");
    std::fs::write(
        &config,
        format!(
            r#"
            secret = "{}"
            magic = "TST1"

            [lms]
            secret = "{}"
            "#,
            secret_pem.display(),
            nico_secret.display(),
        ),
    )
    .unwrap();
    let (input, output) = (dir.path().join("in"), dir.path().join("out"));
    let sign = |lms_args: &[&str]| {
        let mut args = vec![
            "sign",
            "-c",
            config.to_str().unwrap(),
            "-i",
            input.to_str().unwrap(),
            "-o",
            output.to_str().unwrap(),
            "--header-size",
            "1024",
            "--binary-version",
            "1.2.4",
        ];
        args.extend(lms_args);
        test(args)
    };

    assert_eq!(sign(&[]).exit_code, ExitCode(0));
    assert!(!dir.path().join("out.sig").exists());

    assert_eq!(sign(&["lms"]).exit_code, ExitCode(0));
    assert!(dump(&output)
        .stdout
        .contains(&lms_line("lms_pub1", &nico_pubkey)));

    let both = sign(&["lms", "--secret", nico_secret.to_str().unwrap()]);
    assert_eq!(both.exit_code, ExitCode(1));
    assert!(both
        .stderr
        .contains("LMS secret specified in both config and cli"));
}

#[test]
fn dump_rejects_lms_signature_of_another_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("in"), b"Hello, world!").unwrap();
    std::fs::write(dir.path().join("other"), b"Hello, world?").unwrap();
    let alex = lms_keygen(dir.path(), "alex.lms");
    for (input, output) in [("in", "out"), ("other", "other")] {
        let output = sign_lms(dir.path(), input::SECRET_1_PEM, &alex, input, output, true);
        assert_eq!(output.exit_code, ExitCode(0));
    }
    std::fs::copy(dir.path().join("other.sig"), dir.path().join("out.sig")).unwrap();

    let output = dump(&dir.path().join("out"));
    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output.stderr.contains("invalid LMS signature2"));
}

#[test]
fn sign_lms_pubkey_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("in"), b"Hello, world!").unwrap();
    let (nico_secret, _) = lms_keygen(dir.path(), "nico.lms");
    let (_, eugene_pubkey) = lms_keygen(dir.path(), "eugene.lms");
    let mismatched = (nico_secret, eugene_pubkey);
    let output = sign_lms(
        dir.path(),
        input::SECRET_1_PEM,
        &mismatched,
        "in",
        "out",
        false,
    );
    assert_eq!(output.exit_code, ExitCode(1));
    assert!(output
        .stderr
        .contains("LMS public key does not match LMS secret key"));
    assert!(!dir.path().join("out.sig").exists());
}

fn test<'a>(args: impl AsRef<[&'a str]>) -> Output {
    let args = args.as_ref();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit_code = crate::main_args(
        std::iter::once("cosign2").chain(args.iter().copied()),
        &mut stdout,
        &mut stderr,
    );
    println!("* args: {:?}", args);
    println!("* exit_code: {:?}", exit_code);
    println!("* stdout:\n{}", String::from_utf8_lossy(&stdout));
    println!("* stderr:\n{}", String::from_utf8_lossy(&stderr));
    Output {
        exit_code,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

#[derive(Debug)]
struct Output {
    exit_code: ExitCode,
    stdout: String,
    stderr: String,
}

fn create_file(data: &[u8]) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(data).unwrap();
    file
}
