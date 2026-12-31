use {clap::Parser, sec1::der::Decode, std::io::Read, std::path::PathBuf, zeroize::Zeroizing};

mod cli;
mod config;

pub use config::Error as ConfigError;

/// Program arguments loaded from the CLI and config file.
#[derive(Debug, Clone)]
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
        secret: secp256k1::SecretKey,
        input: PathBuf,
        output: Output,
        version: Option<semver::Version>,
        magic: Option<cosign2::Magic>,
        known_pubkeys: Vec<secp256k1::PublicKey>,
        developer: bool,
        header_size: usize,
        mldsa: Option<Mldsa>,
    },
    /// Generate an ML-DSA-87 key pair.
    MldsaKeygen { secret: PathBuf, pubkey: PathBuf },
    /// Verify a signed file and its ML-DSA-87 signature file.
    Verify {
        input: PathBuf,
        known_pubkeys: Vec<secp256k1::PublicKey>,
        known_mldsa_pubkeys: Vec<PathBuf>,
        signers: Signers,
        magic: Option<cosign2::Magic>,
        header_size: usize,
    },
}

/// The ML-DSA-87 key to sign with, and those of the known signers.
#[derive(Debug, Clone)]
pub struct Mldsa {
    pub secret: PathBuf,
    pub known_pubkeys: Vec<PathBuf>,
}

/// The signers a file must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signers {
    One,
    Two,
    Developer,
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
            config,
            input,
            in_place,
            output,
            binary_version,
            developer,
            magic,
            known_pubkey: known_pubkeys,
            header_size,
            ext,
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
                Some(path) => Zeroizing::new(std::fs::read(path).map_err(Error::ReadPemFile)?),
                None if secret_stdin => {
                    let mut pem = Zeroizing::new(Vec::new());
                    std::io::stdin()
                        .read_to_end(&mut pem)
                        .map_err(Error::ReadPemFile)?;
                    pem
                }
                None => return Err(Error::SecretMissing),
            };
            let key = pem::parse(&pem)?;
            if key.tag() != "EC PRIVATE KEY" {
                return Err(Error::InvalidPemTag(key.tag().to_string()));
            }
            let der = Zeroizing::new(key.into_contents());
            let secret = sec1::EcPrivateKey::from_der(&der)
                .map_err(Error::ParseDerContent)?
                .private_key;
            let secret =
                secp256k1::SecretKey::from_slice(secret).map_err(Error::InvalidSecretKey)?;
            if in_place && output.is_some() {
                return Err(Error::InPlaceAndOutputSpecified);
            }
            let output = if in_place {
                Output::InPlace
            } else {
                Output::File(output.unwrap())
            };
            let magic = magic.map(parse_magic).transpose()?;
            let known_pubkeys = parse_known_pubkeys(known_pubkeys)?;
            Ok(Args::Sign {
                pubkey,
                secret,
                input,
                output,
                version: binary_version,
                magic,
                developer,
                known_pubkeys,
                header_size: header_size.into(),
                mldsa: ext.map(
                    |cli::ExtSig::Mldsa {
                         secret,
                         known_pubkey,
                     }| Mldsa {
                        secret,
                        known_pubkeys: known_pubkey,
                    },
                ),
            })
        }
        cli::Command::MldsaKeygen { secret, pubkey } => Ok(Args::MldsaKeygen { secret, pubkey }),
        cli::Command::Verify {
            input,
            known_pubkey,
            known_mldsa_pubkey,
            signers,
            developer,
            magic,
            header_size,
        } => Ok(Args::Verify {
            input,
            known_pubkeys: parse_known_pubkeys(known_pubkey)?,
            known_mldsa_pubkeys: known_mldsa_pubkey,
            signers: match signers {
                _ if developer => Signers::Developer,
                1 => Signers::One,
                _ => Signers::Two,
            },
            magic: magic.map(parse_magic).transpose()?,
            header_size: header_size.into(),
        }),
    }
}

fn parse_known_pubkeys(known_pubkeys: Vec<String>) -> Result<Vec<secp256k1::PublicKey>, Error> {
    known_pubkeys
        .into_iter()
        .map(|known_pubkey| {
            hex::decode(&known_pubkey)
                .map_err(|_| Error::InvalidKnownPubkeyHex(known_pubkey.clone()))
                .and_then(|p| {
                    secp256k1::PublicKey::from_slice(&p)
                        .map_err(|_| Error::InvalidKnownPubkey(known_pubkey.clone()))
                })
        })
        .collect()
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
        }
    }
}

impl std::error::Error for Error {}
