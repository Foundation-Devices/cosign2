//! Command line arguments.

use std::path::PathBuf;

use cosign2::Header;

#[derive(clap::Parser)]
#[command(version)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ExtSigType {
    #[clap(name = "none")]
    None,
    #[clap(name = "ml-dsa-65")]
    MlDsa65,
}

impl std::str::FromStr for ExtSigType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "ml-dsa-65" => Ok(Self::MlDsa65),
            _ => Err(format!("Invalid extended signature type: {s}")),
        }
    }
}

impl std::fmt::Display for ExtSigType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::MlDsa65 => write!(f, "ml-dsa-65"),
        }
    }
}

#[derive(clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// Dump the header contents to stdout.
    Dump {
        /// The binary file.
        #[clap(short, long)]
        input: PathBuf,
        /// Header magic, as 4 ASCII characters or 8 hex digits [default: the
        /// first 4 bytes of the file]
        #[clap(long)]
        magic: Option<String>,
        /// Size of the header in bytes.
        #[clap(long, default_value_t = Header::DEFAULT_SIZE as u16, value_parser = clap::value_parser!(u16).range(Header::MIN_SIZE as i64..=Header::MAX_SIZE as i64))]
        header_size: u16,
    },
    /// Sign a binary file.
    Sign {
        /// The public key in hex, verified against the secret key to avoid
        /// accidental signing.
        #[clap(long)]
        pubkey: Option<String>,
        /// Path to PEM-encoded secret key.
        #[clap(long)]
        secret: Option<PathBuf>,
        /// Read the PEM-encoded secret key from stdin, so it never has to exist as a file.
        #[clap(long)]
        secret_stdin: bool,
        /// The extended public key in hex, verified against the extended secret key to avoid
        /// accidental signing.
        #[clap(long)]
        ext_pubkey: Option<String>,
        /// Path to the PEM-encoded (PKCS#8) ML-DSA-65 secret key.
        #[clap(long)]
        ext_secret: Option<PathBuf>,
        /// Path to config file.
        #[clap(long, short)]
        config: Option<PathBuf>,
        /// The binary file.
        #[clap(short, long)]
        input: PathBuf,
        /// Update the binary file in place.
        #[clap(long)]
        in_place: bool,
        /// Path to write the signed binary file.
        #[clap(short, long)]
        output: Option<PathBuf>,
        /// Version to write in the header.
        #[clap(long)]
        binary_version: Option<semver::Version>,
        /// Developer mode, signs with a single key.
        #[clap(long)]
        developer: bool,
        /// Header magic, as 4 ASCII characters or 8 hex digits.
        #[clap(long)]
        magic: Option<String>,
        /// Known public keys to accept signatures from, separated by commas.
        #[clap(long)]
        known_pubkey: Option<Vec<String>>,
        /// Known extended public keys to accept signatures from, separated by commas.
        #[clap(long)]
        ext_known_pubkey: Option<Vec<String>>,
        /// Size of the header in bytes.
        #[clap(long, default_value_t = Header::DEFAULT_SIZE as u16, value_parser = clap::value_parser!(u16).range(Header::MIN_SIZE as i64..=Header::MAX_SIZE as i64))]
        header_size: u16,
        /// Type of extended signature to add next to the ECDSA one.
        #[clap(long, default_value = "none")]
        ext_sig_type: ExtSigType,
    },
}
