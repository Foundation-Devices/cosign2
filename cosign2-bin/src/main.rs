use {
    colored::Colorize,
    cosign2::VerificationResult,
    pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey},
    sha2::Digest,
    std::{
        ffi::OsString,
        io::{Read, Seek, Write},
        path::{Path, PathBuf},
    },
};

mod args;

#[cfg(test)]
mod tests;

fn main() -> std::process::ExitCode {
    main_args(
        std::env::args_os(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
    .into()
}

fn main_args<I, T>(args: I, mut stdout: impl Write, mut stderr: impl Write) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match run(args, &mut stdout) {
        Ok(()) => ExitCode(0),
        // Clap returns --help and --version as errors, but they succeeded. Like clap's own
        // `Error::exit`, print them to stdout and exit with 0.
        Err(Error::Args(args::Error::Cli(e))) if !e.use_stderr() => {
            write!(stdout, "{}", e.render().ansi()).expect("write to stdout");
            ExitCode(0)
        }
        Err(Error::Args(e @ args::Error::Cli(_))) => {
            // Clap already does the "error: {}" formatting.
            writeln!(stderr, "{e}").expect("write error to stderr");
            ExitCode(1)
        }
        Err(e) => {
            writeln!(stderr, "{} {e}", "error:".bold().red()).expect("write error to stderr");
            ExitCode(1)
        }
    }
}

fn write_compact(
    stdout: &mut impl Write,
    title: &str,
    data: &[u8],
    keep: usize,
) -> Result<(), Error> {
    writeln!(
        stdout,
        "{:12} {}...(total {} bytes)...{}",
        title.bold(),
        hex::encode(&data[..keep]),
        data.len(),
        hex::encode(&data[data.len() - keep..])
    )
    .map_err(Error::Stdout)
}

fn run<I, T>(args: I, mut stdout: impl Write) -> Result<(), Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match args::args(args)? {
        args::Args::Dump {
            input,
            magic,
            header_size,
        } => {
            let mut input_buf = Vec::new();
            std::fs::File::open(input)
                .map_err(Error::OpenInputFile)?
                .read_to_end(&mut input_buf)
                .map_err(Error::ReadInputFile)?;
            // Without a magic, whatever the file starts with is read as one. A header that isn't
            // well-formed must still give an error, not "no header found", so it can't be
            // detected with `header_magic`.
            let magic =
                magic.or_else(|| Some(cosign2::Magic(input_buf.get(..4)?.try_into().ok()?)));
            match cosign2::Header::parse(
                &input_buf,
                magic.as_slice(),
                &[],
                &Sha256,
                &Secp256k1Verify::default(),
                header_size,
                &[],
                &MldsaVerifier::default(),
            )? {
                Some(header) => {
                    let magic = display_magic(header.magic());
                    let timestamp = chrono::DateTime::from_timestamp(header.timestamp().into(), 0)
                        .expect("valid timestamp");
                    writeln!(&mut stdout, "{:12} {magic}", "magic".bold())
                        .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{:12} {timestamp} ({})",
                        "timestamp".bold(),
                        header.timestamp(),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(&mut stdout, "{:12} {}", "date".bold(), header.date())
                        .map_err(Error::Stdout)?;
                    writeln!(&mut stdout, "{:12} {}", "version".bold(), header.version())
                        .map_err(Error::Stdout)?;
                    let human_size = humansize::format_size(header.bin_size(), humansize::BINARY);
                    writeln!(
                        &mut stdout,
                        "{:12} {human_size} ({})",
                        "size".bold(),
                        header.bin_size(),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{:12} {}",
                        "pubkey1".bold(),
                        hex::encode(header.pubkey1()),
                    )
                    .map_err(Error::Stdout)?;
                    let signature1 = header.signature1();
                    writeln!(
                        &mut stdout,
                        "{:12} {}",
                        "signature1".bold(),
                        hex::encode(&signature1[..32]),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{} {}",
                        " ".repeat(12),
                        hex::encode(&signature1[32..]),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{:12} {}",
                        "pubkey2".bold(),
                        hex::encode(header.pubkey2()),
                    )
                    .map_err(Error::Stdout)?;
                    let signature2 = header.signature2();
                    writeln!(
                        &mut stdout,
                        "{:12} {}",
                        "signature2".bold(),
                        hex::encode(&signature2[..32]),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{} {}",
                        " ".repeat(12),
                        hex::encode(&signature2[32..]),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{:12} {}",
                        "ext_sig_type".bold(),
                        header.ext_sig_type()?,
                    )
                    .map_err(Error::Stdout)?;
                    let trailer_start = header_size + header.bin_size() as usize;
                    match cosign2::Trailer::parse(
                        &input_buf[trailer_start..],
                        header.ext_sig_type()?,
                    )? {
                        cosign2::Trailer::MlDsa65(mldsa_trailer) => {
                            writeln!(
                                &mut stdout,
                                "{:12} ML-DSA65 extended signatures",
                                "trailer".bold()
                            )
                            .map_err(Error::Stdout)?;
                            write_compact(&mut stdout, "ext_pub1", &mldsa_trailer.ext_pubkey1, 12)?;
                            write_compact(
                                &mut stdout,
                                "ext_sig1",
                                &mldsa_trailer.ext_signature1,
                                12,
                            )?;
                            write_compact(&mut stdout, "ext_pub2", &mldsa_trailer.ext_pubkey2, 12)?;
                            write_compact(
                                &mut stdout,
                                "ext_sig2",
                                &mldsa_trailer.ext_signature2,
                                12,
                            )?;
                        }
                        cosign2::Trailer::None => {
                            writeln!(&mut stdout, "{:12} No extended signature", "trailer".bold())
                                .map_err(Error::Stdout)?;
                        }
                    }
                }
                None => {
                    writeln!(&mut stdout, "{}", "no header found".bold()).map_err(Error::Stdout)?
                }
            }
        }
        args::Args::Sign {
            pubkey: expected_pubkey,
            secret,
            input: input_path,
            output,
            version,
            magic,
            known_pubkeys,
            developer,
            header_size,
            ext_pubkey,
            ext_secret,
            ext_known_pubkeys,
            ext_sig_type,
        } => {
            // Check that user is not accidentally signing with the wrong key.
            let pubkey = secret.public_key(&secp256k1::Secp256k1::new());
            if let Some(expected_pubkey) = expected_pubkey {
                if pubkey != expected_pubkey {
                    return Err(Error::KeyMismatch);
                }
            }
            if !known_pubkeys.is_empty() && !known_pubkeys.contains(&pubkey) {
                return Err(Error::UnknownSigner);
            }

            let known_pubkeys: Vec<_> = known_pubkeys.into_iter().map(|k| k.serialize()).collect();

            let mut input_options = std::fs::OpenOptions::new();
            input_options.read(true);
            if let args::Output::InPlace = output {
                // When working in-place, the input file will be written to.
                input_options.write(true);
            }
            let mut input = input_options
                .open(&input_path)
                .map_err(Error::OpenInputFile)?;
            let output = match output {
                args::Output::InPlace => OutputFile::InPlace(
                    // When working in-place, first write to a temporary file. The temporary
                    // file will be moved to the input file at the end of the process.
                    tempfile::NamedTempFile::new().map_err(Error::CreateTempFile)?,
                ),
                args::Output::File(path) => {
                    let mut output_options = std::fs::OpenOptions::new();
                    let file = output_options
                        // After being written, the output file will be read and parsed as a sanity
                        // check.
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&path)
                        .map_err(Error::OpenOutputFile)?;
                    OutputFile::File(file, path.to_owned())
                }
            };

            let mut input_buf = Vec::new();
            input
                .read_to_end(&mut input_buf)
                .map_err(Error::ReadInputFile)?;

            // A header already in the file must have the requested magic: with another one,
            // the signed file would be wrapped in a second header. Without a requested magic,
            // the existing header's is used.
            let existing_magic = header_magic(&input_buf, header_size);
            if let (Some(expected), Some(header)) = (magic, existing_magic) {
                if header != expected {
                    return Err(Error::MagicMismatch { header, expected });
                }
            }
            let magic = magic.or(existing_magic);

            let (header, binary, mut trailer) = match cosign2::Header::parse(
                &input_buf,
                magic.as_slice(),
                known_pubkeys.as_slice(),
                &Sha256,
                &Secp256k1Verify::default(),
                header_size,
                &ext_known_pubkeys,
                &MldsaVerifier::default(),
            )? {
                // If a header is present, add a second signature.
                Some(mut header) => {
                    match version {
                        Some(version) if header.version() != version.to_string() => {
                            return Err(Error::VersionMismatch {
                                header: header.version().to_owned(),
                                expected: version.to_string(),
                            });
                        }
                        _ => {}
                    }
                    header.add_second_signature(&Secp256k1Sign::new(secret))?;
                    let bin_size = header.bin_size() as usize;
                    let trailer = cosign2::Trailer::parse(
                        &input_buf[header_size + bin_size..],
                        header.ext_sig_type()?,
                    )?;
                    (
                        header,
                        &input_buf[header_size..header_size + bin_size],
                        trailer,
                    )
                }
                // If no header is present, create and sign a new header.
                None => {
                    let header = cosign2::Header::sign_new(
                        cosign2::SignConfig {
                            magic: magic.ok_or(Error::MagicMissing)?,
                            version: &version.ok_or(Error::VersionMissing)?.to_string(),
                            timestamp: chrono::Utc::now().timestamp().try_into().expect("not 2106"),
                            signer: if developer {
                                cosign2::Signer::Developer
                            } else {
                                cosign2::Signer::Trusted
                            },
                            binary: &input_buf,
                            header_size,
                            ext_sig_type: ext_sig_type as u8,
                        },
                        &Sha256,
                        &Secp256k1Sign::new(secret),
                    )?;
                    (header, input_buf.as_slice(), cosign2::Trailer::None)
                }
            };

            if let Some(ext_secret) = ext_secret {
                let ext_pubkey = ext_pubkey.expect("checked when parsing the arguments");
                header.add_extended_signature(
                    &mut trailer,
                    &Mldsa65Sign::new(&ext_secret, &ext_pubkey)?,
                )?;
            }

            // Write the signed header and binary to output file.
            let mut header_buf = vec![0; header_size];
            header.serialize(&mut header_buf)?;
            output
                .file()
                .write_all(&header_buf)
                .map_err(Error::WriteOutputFile)?;
            output
                .file()
                .write_all(binary)
                .map_err(Error::WriteOutputFile)?;

            // Write extended signature trailer if present
            if trailer.size() > 0 {
                let mut trailer_buf = vec![0; trailer.size()];
                trailer.serialize(&mut trailer_buf)?;
                output
                    .file()
                    .write_all(&trailer_buf)
                    .map_err(Error::WriteOutputFile)?;
            }

            // When working in-place, the output is actually first written to a temporary
            // file. To achieve the effect of in-place editing, the temporary
            // file must be moved to the input file, replacing it.
            if output.is_in_place() {
                move_file(output.file(), output.path(), &input, &input_path)
                    .map_err(Error::MoveTempFile)?;
            }

            // Sanity check that the output file can be parsed. If not, it's possible the
            // output file was being used by another process.
            output
                .file()
                .seek(std::io::SeekFrom::Start(0))
                .map_err(Error::SeekOutputFile)?;
            let mut output_buf = Vec::new();
            output
                .file()
                .read_to_end(&mut output_buf)
                .map_err(Error::ReadOutputFile)?;
            cosign2::Header::parse(
                &output_buf,
                &[header.magic()],
                &known_pubkeys,
                &Sha256,
                &Secp256k1Verify::default(),
                header_size,
                &ext_known_pubkeys,
                &MldsaVerifier::default(),
            )
            .map_err(Error::ParseOutputFile)?
            .ok_or(Error::ParseOutputFileNoHeader)?;
        }
    }
    Ok(())
}

/// The magic of the header `data` starts with, whatever its value, if that header
/// is well-formed. Its signatures are not checked.
fn header_magic(data: &[u8], header_size: usize) -> Option<cosign2::Magic> {
    let magic = cosign2::Magic(data.get(..4)?.try_into().ok()?);
    cosign2::Header::parse_unverified(data, &[magic], header_size, true)
        .ok()
        .flatten()
        .map(|header| header.magic())
}

/// A magic as text when its bytes are printable ASCII, followed by its hex.
fn display_magic(magic: cosign2::Magic) -> String {
    let hex = hex::encode(magic.0);
    if magic.0.iter().all(u8::is_ascii_graphic) {
        format!("{} ({hex})", String::from_utf8_lossy(&magic.0))
    } else {
        hex
    }
}

#[derive(Debug)]
struct Secp256k1Sign {
    secp256k1: secp256k1::Secp256k1<secp256k1::All>,
    key: secp256k1::SecretKey,
}

impl Secp256k1Sign {
    fn new(key: secp256k1::SecretKey) -> Self {
        Self {
            secp256k1: secp256k1::Secp256k1::new(),
            key,
        }
    }
}

impl cosign2::Secp256k1Sign for Secp256k1Sign {
    fn sign_ecdsa(&self, msg: [u8; 32]) -> [u8; 64] {
        self.secp256k1
            .sign_ecdsa(&secp256k1::Message::from_digest(msg), &self.key)
            .serialize_compact()
    }

    fn pubkey(&self) -> [u8; 33] {
        self.key.public_key(&self.secp256k1).serialize()
    }
}

#[derive(Debug, Default)]
struct Secp256k1Verify(secp256k1::Secp256k1<secp256k1::All>);

impl cosign2::Secp256k1Verify for Secp256k1Verify {
    fn verify_ecdsa(
        &self,
        msg: [u8; 32],
        signature: [u8; 64],
        pubkey: [u8; 33],
    ) -> VerificationResult {
        let Ok(pubkey) = secp256k1::PublicKey::from_slice(&pubkey) else {
            return VerificationResult::Invalid;
        };

        if self
            .0
            .verify_ecdsa(
                &secp256k1::Message::from_digest(msg),
                &secp256k1::ecdsa::Signature::from_compact(&signature).expect("64 bytes"),
                &pubkey,
            )
            .is_ok()
        {
            VerificationResult::Valid
        } else {
            VerificationResult::Invalid
        }
    }
}

#[derive(Debug, Default)]
struct MldsaVerifier {}

impl cosign2::Mldsa65Verify for MldsaVerifier {
    fn verify_mldsa65(
        &self,
        msg: [u8; 32],
        signature: &[u8; cosign2::MLDSA65_SIGNATURE_BYTES],
        pubkey: &[u8; cosign2::MLDSA65_PUBLIC_KEY_BYTES],
    ) -> cosign2::VerificationResult {
        let pk = match pqcrypto_mldsa::mldsa65::PublicKey::from_bytes(pubkey) {
            Ok(pk) => pk,
            Err(_) => return cosign2::VerificationResult::Invalid,
        };
        let sig = match pqcrypto_mldsa::mldsa65::DetachedSignature::from_bytes(signature) {
            Ok(sig) => sig,
            Err(_) => return cosign2::VerificationResult::Invalid,
        };
        match pqcrypto_mldsa::mldsa65::verify_detached_signature(&sig, &msg, &pk) {
            Ok(()) => cosign2::VerificationResult::Valid,
            Err(_) => cosign2::VerificationResult::Invalid,
        }
    }
}

struct Mldsa65Sign {
    secret_key: pqcrypto_mldsa::mldsa65::SecretKey,
    public_key_bytes: [u8; cosign2::MLDSA65_PUBLIC_KEY_BYTES],
}

impl Mldsa65Sign {
    fn new(secret: &[u8], pubkey: &[u8]) -> Result<Self, Error> {
        if secret.len() != cosign2::MLDSA65_SECRET_KEY_BYTES {
            return Err(Error::InvalidExtSecretKey(format!(
                "Invalid secret key length: {} != {}",
                secret.len(),
                cosign2::MLDSA65_SECRET_KEY_BYTES
            )));
        }
        if pubkey.len() != cosign2::MLDSA65_PUBLIC_KEY_BYTES {
            return Err(Error::InvalidExtPublicKey(format!(
                "Invalid public key length: {} != {}",
                pubkey.len(),
                cosign2::MLDSA65_PUBLIC_KEY_BYTES
            )));
        }
        let secret_key = match pqcrypto_mldsa::mldsa65::SecretKey::from_bytes(secret) {
            Ok(sk) => sk,
            Err(e) => {
                return Err(Error::InvalidExtSecretKey(format!(
                    "Failed to parse secret key: {:?}",
                    e
                )));
            }
        };
        let mut public_key_bytes = [0u8; cosign2::MLDSA65_PUBLIC_KEY_BYTES];
        public_key_bytes.copy_from_slice(pubkey);
        Ok(Self {
            secret_key,
            public_key_bytes,
        })
    }
}

impl cosign2::Mldsa65Sign for Mldsa65Sign {
    fn sign_mldsa65(&self, msg: [u8; 32]) -> [u8; cosign2::MLDSA65_SIGNATURE_BYTES] {
        let sig = pqcrypto_mldsa::mldsa65::detached_sign(&msg, &self.secret_key);
        let bytes = sig.as_bytes();
        let mut array = [0u8; cosign2::MLDSA65_SIGNATURE_BYTES];
        array.copy_from_slice(bytes);
        array
    }

    fn pubkey(&self) -> [u8; cosign2::MLDSA65_PUBLIC_KEY_BYTES] {
        self.public_key_bytes
    }
}

#[derive(Debug, Default)]
struct Sha256;

impl cosign2::Sha256 for Sha256 {
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        sha2::Sha256::digest(data).into()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExitCode(u8);

impl From<ExitCode> for std::process::ExitCode {
    fn from(code: ExitCode) -> Self {
        code.0.into()
    }
}

#[derive(Debug)]
enum OutputFile {
    InPlace(tempfile::NamedTempFile),
    File(std::fs::File, PathBuf),
}

impl OutputFile {
    fn file(&self) -> &std::fs::File {
        match self {
            OutputFile::InPlace(file) => file.as_file(),
            OutputFile::File(file, _) => file,
        }
    }

    fn path(&self) -> &Path {
        match self {
            OutputFile::InPlace(file) => file.path(),
            OutputFile::File(_, path) => path,
        }
    }

    fn is_in_place(&self) -> bool {
        matches!(self, OutputFile::InPlace(_))
    }
}

fn move_file(
    mut from_file: &std::fs::File,
    from_path: &Path,
    mut to_file: &std::fs::File,
    to_path: &Path,
) -> std::io::Result<()> {
    if std::fs::rename(from_path, to_path).is_err() {
        // If rename fails, the files might be on different filesystems.
        // Fall back to copying and removing the original file.
        from_file.seek(std::io::SeekFrom::Start(0))?;
        to_file.seek(std::io::SeekFrom::Start(0))?;
        std::io::copy(&mut from_file, &mut to_file)?;
        std::fs::remove_file(from_path)?;
    }
    Ok(())
}

#[derive(Debug)]
enum Error {
    Args(args::Error),
    Cosign2(cosign2::Error),
    CreateTempFile(std::io::Error),
    KeyMismatch,
    MagicMismatch {
        header: cosign2::Magic,
        expected: cosign2::Magic,
    },
    MagicMissing,
    MoveTempFile(std::io::Error),
    OpenInputFile(std::io::Error),
    OpenOutputFile(std::io::Error),
    ParseOutputFile(cosign2::Error),
    ParseOutputFileNoHeader,
    ReadInputFile(std::io::Error),
    ReadOutputFile(std::io::Error),
    SeekOutputFile(std::io::Error),
    Stdout(std::io::Error),
    UnknownSigner,
    VersionMismatch {
        header: String,
        expected: String,
    },
    VersionMissing,
    WriteOutputFile(std::io::Error),
    InvalidExtSecretKey(String),
    InvalidExtPublicKey(String),
}

impl From<args::Error> for Error {
    fn from(e: args::Error) -> Self {
        Error::Args(e)
    }
}

impl From<cosign2::Error> for Error {
    fn from(e: cosign2::Error) -> Self {
        Error::Cosign2(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Args(e) => write!(f, "{e}"),
            Error::Cosign2(e) => write!(f, "{e}"),
            Error::CreateTempFile(e) => write!(f, "failed to create temporary file: {e}"),
            Error::KeyMismatch => write!(f, "public key does not match secret key"),
            Error::MagicMismatch { header, expected } => {
                write!(
                    f,
                    "unexpected magic in header {}, expected {}",
                    display_magic(*header),
                    display_magic(*expected),
                )
            }
            Error::MagicMissing => {
                write!(
                    f,
                    "magic must be specified, either with --magic or in the config file, \
                     to sign a file without a header"
                )
            }
            Error::MoveTempFile(e) => write!(f, "failed to move temporary file to output: {e}"),
            Error::OpenInputFile(e) => write!(f, "failed to open input file: {e}"),
            Error::OpenOutputFile(e) => write!(f, "failed to open output file: {e}"),
            Error::ParseOutputFile(e) => {
                write!(
                    f,
                    "failed to parse output file after writing: {e}; is another process using it?"
                )
            }
            Error::ParseOutputFileNoHeader => {
                write!(
                    f,
                    "output file has no header after writing; is another process using it?"
                )
            }
            Error::ReadInputFile(e) => write!(f, "failed to read input file: {e}"),
            Error::ReadOutputFile(e) => write!(f, "failed to read output file: {e}"),
            Error::SeekOutputFile(e) => write!(f, "failed to seek output file: {e}"),
            Error::Stdout(e) => write!(f, "failed to write to stdout: {e}"),
            Error::UnknownSigner => write!(f, "signing key is not in known pubkeys list"),
            Error::VersionMismatch { header, expected } => {
                write!(
                    f,
                    "version in header ({header}) does not match --binary-version ({expected}), \
                     omit the flag or specify the correct version"
                )
            }
            Error::VersionMissing => {
                write!(
                    f,
                    "--binary-version must be specified when signing a file without a header"
                )
            }
            Error::WriteOutputFile(e) => write!(f, "failed to write to output file: {e}"),
            Error::InvalidExtSecretKey(e) => write!(f, "invalid extended secret key: {e}"),
            Error::InvalidExtPublicKey(e) => write!(f, "invalid extended public key: {e}"),
        }
    }
}

impl std::error::Error for Error {}
