//! Command line arguments.

use std::path::PathBuf;

use cosign2::Header;

#[derive(clap::Parser)]
#[command(version)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(clap::Subcommand)]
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
        /// Size of the header in bytes.
        #[clap(long, default_value_t = Header::DEFAULT_SIZE as u16, value_parser = clap::value_parser!(u16).range(Header::MIN_SIZE as i64..=Header::MAX_SIZE as i64))]
        header_size: u16,
        #[command(subcommand)]
        ext: Option<ExtSig>,
    },
    /// Generate an ML-DSA-87 key pair.
    MldsaKeygen {
        /// Path to write the PEM-encoded secret key.
        #[clap(long)]
        secret: PathBuf,
        /// Path to write the PEM-encoded public key.
        #[clap(long)]
        pubkey: PathBuf,
    },
    /// Verify the ECDSA and ML-DSA-87 signatures of a file and its `.sig` file.
    Verify {
        /// The signed file. Its ML-DSA-87 signatures are read from `<INPUT>.sig`.
        #[clap(short, long)]
        input: PathBuf,
        /// Known ECDSA public keys in hex, separated by commas.
        #[clap(long, required = true, value_delimiter = ',')]
        known_pubkey: Vec<String>,
        /// Paths to the PEM-encoded ML-DSA-87 public keys of the same signers, in the same order,
        /// separated by commas.
        #[clap(long, required = true, value_delimiter = ',')]
        known_mldsa_pubkey: Vec<PathBuf>,
        /// The number of signers the file must have.
        #[clap(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=2))]
        signers: u8,
        /// The file must be signed by a single developer, whose keys are the known ones.
        #[clap(long, conflicts_with = "signers")]
        developer: bool,
        /// Header magic, as 4 ASCII characters or 8 hex digits [default: the
        /// first 4 bytes of the file]
        #[clap(long)]
        magic: Option<String>,
        /// Size of the header in bytes.
        #[clap(long, default_value_t = Header::DEFAULT_SIZE as u16, value_parser = clap::value_parser!(u16).range(Header::MIN_SIZE as i64..=Header::MAX_SIZE as i64))]
        header_size: u16,
    },
}

#[derive(clap::Subcommand)]
pub enum ExtSig {
    /// Also sign with an ML-DSA-87 key, into `<file>.sig`.
    Mldsa {
        /// Path to the PEM-encoded ML-DSA-87 secret key.
        #[clap(long)]
        secret: PathBuf,
        /// Paths to the PEM-encoded ML-DSA-87 public keys of the known signers, in the order of
        /// their ECDSA keys, separated by commas. Required to add a second signature.
        #[clap(long, value_delimiter = ',')]
        known_pubkey: Vec<PathBuf>,
    },
}
