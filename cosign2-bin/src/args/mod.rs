use {
    clap::Parser, pkcs8::PrivateKeyInfo, sec1::der::Decode, std::io::Read, std::path::PathBuf,
    zeroize::Zeroizing,
};

mod cli;
mod config;

pub use config::Error as ConfigError;

/// Program arguments loaded from the CLI and config file.
#[allow(clippy::large_enum_variant)]
pub enum Args {
    /// Dump the header contents to stdout.
    Dump {
        input: PathBuf,
        magic: Option<cosign2::Magic>,
        header_size: usize,
    },
    /// Sign a binary file.
    Sign {
        pubkey: Option<secp256k1::PublicKey>,
        secret: Option<secp256k1::SecretKey>,
        ext_pubkey: Option<Vec<u8>>,
        ext_secret: Option<Zeroizing<Vec<u8>>>,
        input: PathBuf,
        output: Output,
        version: Option<semver::Version>,
        magic: Option<cosign2::Magic>,
        known_pubkeys: Vec<secp256k1::PublicKey>,
        ext_known_pubkeys: Vec<[u8; cosign2::MLDSA65_PUBLIC_KEY_BYTES]>,
        developer: bool,
        header_size: usize,
        ext_sig_type: cli::ExtSigType,
    },
}

#[derive(Debug, Clone)]
pub enum Output {
    InPlace,
    File(PathBuf),
}

pub fn args<I, T>(args: I) -> Result<Args, Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = cli::Args::try_parse_from(args).map_err(Error::Cli)?;
    match cli.command {
        cli::Command::Dump {
            input: file,
            magic,
            header_size,
        } => Ok(Args::Dump {
            input: file,
            magic: magic.map(parse_magic).transpose()?,
            header_size: header_size.into(),
        }),
        cli::Command::Sign {
            pubkey,
            secret,
            secret_stdin,
            ext_pubkey,
            ext_secret,
            config,
            input,
            in_place,
            output,
            binary_version,
            developer,
            magic,
            known_pubkey: known_pubkeys,
            ext_known_pubkey: ext_known_pubkeys,
            header_size,
            ext_sig_type,
        } => {
            // Load and validate the config.
            let config = config.map(|c| config::Config::load(&c)).transpose()?;
            let config_pubkey = config.as_ref().and_then(|config| config.pubkey.clone());
            let config_secret_path = config
                .as_ref()
                .and_then(|config| {
                    config.secret.as_ref().map(|secret| {
                        if !secret.is_absolute() {
                            return Err(Error::SecretPathNotAbsoluteInConfig(secret.clone()));
                        }
                        Ok(secret.clone())
                    })
                })
                .transpose()?;
            let config_known_pubkeys = config
                .as_ref()
                .and_then(|config| config.known_pubkeys.clone());
            let config_magic = config.as_ref().and_then(|config| config.magic.clone());
            let config_ext_pubkey = config.as_ref().and_then(|config| config.ext_pubkey.clone());
            let config_ext_secret_path = config
                .as_ref()
                .and_then(|config| {
                    config.ext_secret.as_ref().map(|secret| {
                        if !secret.is_absolute() {
                            return Err(Error::SecretPathNotAbsoluteInConfig(secret.clone()));
                        }
                        Ok(secret.clone())
                    })
                })
                .transpose()?;
            let config_ext_known_pubkeys = config
                .as_ref()
                .and_then(|config| config.ext_known_pubkeys.clone());

            // Reconcile the CLI and config arguments. Error if anything is specified both
            // on the CLI and in the config file.
            let pubkey = match (pubkey, config_pubkey) {
                (None, None) => None,
                (None, Some(pubkey)) => Some(pubkey),
                (Some(pubkey), None) => Some(pubkey),
                (Some(_), Some(_)) => return Err(Error::PubkeyInConfigAndCli),
            };
            // --secret-stdin overrides a secret path in the config file, so a caller holding the
            // key in memory can sign against a config written when the key still lived on disk.
            let secret_path = match (secret_stdin, secret, config_secret_path) {
                (true, Some(_), _) => return Err(Error::SecretStdinAndPath),
                (true, None, _) => None,
                (false, None, None) => None,
                (false, None, Some(secret_path)) => Some(secret_path),
                (false, Some(secret), None) => Some(secret),
                (false, Some(_), Some(_)) => return Err(Error::SecretInConfigAndCli),
            };
            let known_pubkeys = match (known_pubkeys, config_known_pubkeys) {
                (None, None) => Vec::new(),
                (None, Some(known_pubkeys)) => known_pubkeys,
                (Some(known_pubkeys), None) => known_pubkeys,
                (Some(_), Some(_)) => return Err(Error::KnownPubkeysInConfigAndCli),
            };
            let ext_pubkey = match (ext_pubkey, config_ext_pubkey) {
                (None, None) => None,
                (None, Some(ext_pubkey)) => Some(ext_pubkey),
                (Some(ext_pubkey), None) => Some(ext_pubkey),
                (Some(_), Some(_)) => return Err(Error::ExtPubkeyInConfigAndCli),
            };
            let ext_secret_path = match (ext_secret, config_ext_secret_path) {
                (None, None) => None,
                (None, Some(ext_secret_path)) => Some(ext_secret_path),
                (Some(ext_secret), None) => Some(ext_secret),
                (Some(_), Some(_)) => return Err(Error::ExtSecretInConfigAndCli),
            };
            let ext_known_pubkeys = match (ext_known_pubkeys, config_ext_known_pubkeys) {
                (None, None) => Vec::new(),
                (None, Some(ext_known_pubkeys)) => ext_known_pubkeys,
                (Some(ext_known_pubkeys), None) => ext_known_pubkeys,
                (Some(_), Some(_)) => return Err(Error::ExtKnownPubkeysInConfigAndCli),
            };
            let magic = match (magic, config_magic) {
                (None, None) => None,
                (None, Some(magic)) => Some(magic),
                (Some(magic), None) => Some(magic),
                (Some(_), Some(_)) => return Err(Error::MagicInConfigAndCli),
            };

            // Parse the arguments.
            let pubkey = pubkey
                .map(|p| {
                    secp256k1::PublicKey::from_slice(
                        &hex::decode(p).map_err(|_| Error::InvalidPubkeyHex)?,
                    )
                    .map_err(Error::InvalidPubkey)
                })
                .transpose()?;
            let pem = match secret_path {
                Some(path) => Some(Zeroizing::new(
                    std::fs::read(path).map_err(Error::ReadPemFile)?,
                )),
                None if secret_stdin => {
                    let mut pem = Zeroizing::new(Vec::new());
                    std::io::stdin()
                        .read_to_end(&mut pem)
                        .map_err(Error::ReadPemFile)?;
                    Some(pem)
                }
                None => None,
            };
            let secret = pem
                .map(|pem| {
                    let key = pem::parse(&pem)?;
                    if key.tag() != "EC PRIVATE KEY" {
                        return Err(Error::InvalidPemTag(key.tag().to_string()));
                    }
                    let der = Zeroizing::new(key.into_contents());
                    let secret = sec1::EcPrivateKey::from_der(&der)
                        .map_err(Error::ParseDerContent)?
                        .private_key;
                    secp256k1::SecretKey::from_slice(secret).map_err(Error::InvalidSecretKey)
                })
                .transpose()?;
            let ext_pubkey = ext_pubkey
                .map(|p| hex::decode(p).map_err(|_| Error::InvalidExtPubkeyHex))
                .transpose()?;
            let ext_secret = match ext_sig_type {
                cli::ExtSigType::None => None,
                cli::ExtSigType::MlDsa65 => {
                    if ext_pubkey.is_none() {
                        return Err(Error::ExtPubkeyMissing);
                    }
                    let path = ext_secret_path.ok_or(Error::ExtSecretMissing)?;
                    let pem =
                        Zeroizing::new(std::fs::read(path).map_err(Error::ReadExtSecretFile)?);
                    let key = pem::parse(&pem).map_err(|e| {
                        Error::InvalidExtSecretKey(format!("failed to parse PEM: {e}"))
                    })?;
                    if key.tag() != "PRIVATE KEY" {
                        return Err(Error::InvalidExtSecretKey(format!(
                            r#"invalid PEM tag: "{}", expected "PRIVATE KEY""#,
                            key.tag()
                        )));
                    }
                    let der = Zeroizing::new(key.into_contents());
                    let pki = PrivateKeyInfo::try_from(der.as_slice()).map_err(|e| {
                        Error::InvalidExtSecretKey(format!("failed to parse PKCS#8: {e}"))
                    })?;
                    // The raw ML-DSA-65 secret is the last 4032 bytes of the PKCS#8 private key.
                    let start = pki
                        .private_key
                        .len()
                        .checked_sub(cosign2::MLDSA65_SECRET_KEY_BYTES)
                        .ok_or_else(|| {
                            Error::InvalidExtSecretKey(format!(
                                "private key too short: {} < {}",
                                pki.private_key.len(),
                                cosign2::MLDSA65_SECRET_KEY_BYTES
                            ))
                        })?;
                    Some(Zeroizing::new(pki.private_key[start..].to_vec()))
                }
            };
            // An ML-DSA key alone signs the first round of an image with extended signatures.
            if secret.is_none() && ext_secret.is_none() {
                return Err(Error::SecretMissing);
            }
            if in_place && output.is_some() {
                return Err(Error::InPlaceAndOutputSpecified);
            }
            let output = if in_place {
                Output::InPlace
            } else {
                Output::File(output.unwrap())
            };
            let magic = magic.map(parse_magic).transpose()?;
            let known_pubkeys = known_pubkeys
                .into_iter()
                .map(|known_pubkey| {
                    hex::decode(&known_pubkey)
                        .map_err(|_| Error::InvalidKnownPubkeyHex(known_pubkey.clone()))
                        .and_then(|p| {
                            secp256k1::PublicKey::from_slice(&p)
                                .map_err(|_| Error::InvalidKnownPubkey(known_pubkey.clone()))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let ext_known_pubkeys = ext_known_pubkeys
                .into_iter()
                .map(|known_pubkey| {
                    hex::decode(&known_pubkey)
                        .map_err(|_| Error::InvalidExtKnownPubkeyHex(known_pubkey.clone()))
                        .and_then(|p| {
                            p.try_into()
                                .map_err(|_| Error::InvalidExtKnownPubkey(known_pubkey.clone()))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Args::Sign {
                pubkey,
                secret,
                ext_pubkey,
                ext_secret,
                input,
                output,
                version: binary_version,
                magic,
                developer,
                known_pubkeys,
                ext_known_pubkeys,
                header_size: header_size.into(),
                ext_sig_type,
            })
        }
    }
}

/// Parse a magic given as 4 ASCII characters or 8 hex digits.
fn parse_magic(magic: String) -> Result<cosign2::Magic, Error> {
    let bytes = match magic.len() {
        4 if magic.is_ascii() => magic.as_bytes().to_vec(),
        8 => hex::decode(&magic).map_err(|_| Error::InvalidMagic(magic.clone()))?,
        _ => return Err(Error::InvalidMagic(magic)),
    };
    Ok(cosign2::Magic(bytes.try_into().expect("4 bytes")))
}

#[derive(Debug)]
pub enum Error {
    Cli(clap::Error),
    Config(ConfigError),
    InPlaceAndOutputSpecified,
    InvalidKnownPubkey(String),
    InvalidKnownPubkeyHex(String),
    InvalidMagic(String),
    InvalidPemTag(String),
    InvalidPubkey(secp256k1::Error),
    InvalidPubkeyHex,
    InvalidSecretKey(secp256k1::Error),
    KnownPubkeysInConfigAndCli,
    MagicInConfigAndCli,
    ParseDerContent(sec1::der::Error),
    ParsePemFile(pem::PemError),
    PubkeyInConfigAndCli,
    ReadPemFile(std::io::Error),
    SecretInConfigAndCli,
    SecretMissing,
    SecretPathNotAbsoluteInConfig(PathBuf),
    SecretStdinAndPath,
    InvalidExtKnownPubkey(String),
    InvalidExtKnownPubkeyHex(String),
    InvalidExtPubkeyHex,
    InvalidExtSecretKey(String),
    ExtKnownPubkeysInConfigAndCli,
    ExtPubkeyInConfigAndCli,
    ExtSecretInConfigAndCli,
    ExtSecretMissing,
    ExtPubkeyMissing,
    ReadExtSecretFile(std::io::Error),
}

impl From<pem::PemError> for Error {
    fn from(e: pem::PemError) -> Self {
        Error::ParsePemFile(e)
    }
}

impl From<ConfigError> for Error {
    fn from(e: ConfigError) -> Self {
        Error::Config(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Cli(e) => write!(f, "{}", e.render().ansi()),
            Error::Config(e) => write!(f, "config error: {e}"),
            Error::InPlaceAndOutputSpecified => {
                write!(f, "cannot specify both --in-place and --output (-o)")
            }
            Error::InvalidKnownPubkey(pubkey) => {
                write!(f, r#"user specified invalid known public key: "{pubkey}""#)
            }
            Error::InvalidKnownPubkeyHex(pubkey) => {
                write!(
                    f,
                    r#"user specified invalid known public key hex: "{}""#,
                    pubkey
                )
            }
            Error::InvalidMagic(magic) => {
                write!(
                    f,
                    r#"user specified invalid magic: "{magic}", expected 4 ASCII characters or 8 hex digits"#
                )
            }
            Error::InvalidPemTag(tag) => {
                write!(f, r#"invalid PEM tag: "{tag}", expected "EC PRIVATE KEY""#)
            }
            Error::InvalidPubkey(e) => write!(f, "user specified invalid public key: {e}"),
            Error::InvalidPubkeyHex => write!(f, "user specified invalid public key hex"),
            Error::InvalidSecretKey(e) => write!(f, "user specified invalid secret key: {e}"),
            Error::KnownPubkeysInConfigAndCli => {
                write!(f, "known pubkeys specified in both config and cli")
            }
            Error::MagicInConfigAndCli => write!(f, "magic specified in both config and cli"),
            Error::ParseDerContent(e) => {
                write!(f, "failed to parse DER content inside PEM file: {e}")
            }
            Error::ParsePemFile(e) => write!(f, "invalid PEM file: {e}"),
            Error::PubkeyInConfigAndCli => write!(f, "pubkey specified in both config and cli"),
            Error::ReadPemFile(e) => write!(f, "failed to read PEM file: {e}"),
            Error::SecretInConfigAndCli => write!(f, "secret specified in both config and cli"),
            Error::SecretMissing => write!(f, "user did not specify a secret key"),
            Error::SecretPathNotAbsoluteInConfig(path) => {
                write!(
                    f,
                    r#"config error: secret key path is not absolute: "{}""#,
                    path.to_str().unwrap_or("<invalid path>")
                )
            }
            Error::SecretStdinAndPath => {
                write!(f, "cannot specify both --secret-stdin and --secret")
            }
            Error::InvalidExtKnownPubkey(pubkey) => {
                write!(
                    f,
                    r#"user specified invalid extended known public key: "{pubkey}""#
                )
            }
            Error::InvalidExtKnownPubkeyHex(pubkey) => {
                write!(
                    f,
                    r#"user specified invalid extended known public key hex: "{pubkey}""#
                )
            }
            Error::InvalidExtPubkeyHex => {
                write!(f, "user specified invalid extended public key hex")
            }
            Error::InvalidExtSecretKey(e) => {
                write!(f, "user specified invalid extended secret key: {e}")
            }
            Error::ExtKnownPubkeysInConfigAndCli => {
                write!(f, "extended known pubkeys specified in both config and cli")
            }
            Error::ExtPubkeyInConfigAndCli => {
                write!(f, "extended pubkey specified in both config and cli")
            }
            Error::ExtSecretInConfigAndCli => {
                write!(f, "extended secret specified in both config and cli")
            }
            Error::ExtSecretMissing => write!(f, "user did not specify an extended secret key"),
            Error::ExtPubkeyMissing => write!(f, "user did not specify an extended public key"),
            Error::ReadExtSecretFile(e) => write!(f, "failed to read extended secret file: {e}"),
        }
    }
}

impl std::error::Error for Error {}
