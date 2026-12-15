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
    None,
    Lms,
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
    /// Generate an LMS key for extended signatures and print its public key in hex.
    LmsKeygen {
        /// Path to write the secret key to. Signing updates it in place, as each one-time key is
        /// used.
        #[clap(long)]
        secret: PathBuf,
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
        /// Path to the LMS secret key from `lms-keygen`.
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
        #[clap(long, value_delimiter = ',')]
        known_pubkey: Option<Vec<String>>,
        /// Known extended public keys to accept signatures from, separated by commas.
        #[clap(long, value_delimiter = ',')]
        ext_known_pubkey: Option<Vec<String>>,
        /// Size of the header in bytes.
        #[clap(long, default_value_t = Header::DEFAULT_SIZE as u16, value_parser = clap::value_parser!(u16).range(Header::MIN_SIZE as i64..=Header::MAX_SIZE as i64))]
        header_size: u16,
        /// Type of extended signature to write, with the ECDSA one, in `<output>.sig`.
        #[clap(long, value_enum, default_value_t = ExtSigType::None)]
        ext_sig_type: ExtSigType,
    },
}
