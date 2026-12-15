use {
    colored::Colorize,
    cosign2::{lms, VerificationResult},
    hbs_lms::{HssParameter, LmotsAlgorithm, LmsAlgorithm, Sha256_256},
    sha2::Digest,
    std::{
        ffi::OsString,
        io::{Read, Seek, Write},
        path::{Path, PathBuf},
    },
    zerocopy::{
        byteorder::{BigEndian, U32},
        FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned,
    },
    zeroize::{Zeroize, Zeroizing},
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
            std::fs::File::open(&input)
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
            )? {
                Some(header) => {
                    let magic = display_magic(header.magic());
                    let timestamp = chrono::DateTime::from_timestamp(header.timestamp().into(), 0)
                        .expect("valid timestamp");
                    writeln!(&mut stdout, "{:10} {magic}", "magic".bold())
                        .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{:10} {timestamp} ({})",
                        "timestamp".bold(),
                        header.timestamp(),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(&mut stdout, "{:10} {}", "date".bold(), header.date())
                        .map_err(Error::Stdout)?;
                    writeln!(&mut stdout, "{:10} {}", "version".bold(), header.version())
                        .map_err(Error::Stdout)?;
                    let human_size = humansize::format_size(header.bin_size(), humansize::BINARY);
                    writeln!(
                        &mut stdout,
                        "{:10} {human_size} ({})",
                        "size".bold(),
                        header.bin_size(),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{:10} {}",
                        "pubkey1".bold(),
                        hex::encode(header.pubkey1()),
                    )
                    .map_err(Error::Stdout)?;
                    let signature1 = header.signature1();
                    writeln!(
                        &mut stdout,
                        "{:10} {}",
                        "signature1".bold(),
                        hex::encode(&signature1[..32]),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{} {}",
                        " ".repeat(10),
                        hex::encode(&signature1[32..]),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{:10} {}",
                        "pubkey2".bold(),
                        hex::encode(header.pubkey2()),
                    )
                    .map_err(Error::Stdout)?;
                    let signature2 = header.signature2();
                    writeln!(
                        &mut stdout,
                        "{:10} {}",
                        "signature2".bold(),
                        hex::encode(&signature2[..32]),
                    )
                    .map_err(Error::Stdout)?;
                    writeln!(
                        &mut stdout,
                        "{} {}",
                        " ".repeat(10),
                        hex::encode(&signature2[32..]),
                    )
                    .map_err(Error::Stdout)?;
                    if let Some(data) = read_sig_file(&input)? {
                        let (sig_file, _) =
                            lms::SigFile::parse(&data, *header.digest(), &[], &Sha256)?;
                        for (label, pubkey) in [
                            ("lms_pub1", sig_file.pubkey1()),
                            ("lms_pub2", sig_file.pubkey2()),
                        ] {
                            let pubkey = hex::encode(pubkey.as_bytes());
                            writeln!(&mut stdout, "{:10} {pubkey}", label.bold())
                                .map_err(Error::Stdout)?;
                        }
                    }
                }
                None => {
                    writeln!(&mut stdout, "{}", "no header found".bold()).map_err(Error::Stdout)?
                }
            }
        }
        args::Args::LmsKeygen { secret } => {
            let pubkey = LmsKey::generate(&secret)?;
            writeln!(&mut stdout, "{}", hex::encode(pubkey.as_bytes())).map_err(Error::Stdout)?;
        }
        args::Args::Sign {
            pubkey: expected_pubkey,
            secret,
            input: input_path,
            output,
            version,
            magic,
            known_pubkeys,
            ext,
            developer,
            header_size,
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

            let mut lms = ext
                .map(|ext| match ext {
                    args::ExtSig::Lms {
                        secret,
                        pubkey: expected_pubkey,
                        known_pubkeys,
                    } => {
                        let key = LmsKey::open(&secret)?;
                        if expected_pubkey.is_some_and(|expected| expected != key.contents.pubkey) {
                            return Err(Error::LmsKeyMismatch);
                        }
                        if !known_pubkeys.is_empty()
                            && !known_pubkeys.contains(&key.contents.pubkey)
                        {
                            return Err(Error::UnknownSigner);
                        }
                        Ok((key, known_pubkeys))
                    }
                })
                .transpose()?;

            let mut input_options = std::fs::OpenOptions::new();
            input_options.read(true);
            if let args::Output::InPlace = output {
                // When working in-place, the input file will be written to.
                input_options.write(true);
            }
            let mut input = input_options
                .open(&input_path)
                .map_err(Error::OpenInputFile)?;
            let sig_path = sig_file_path(match &output {
                args::Output::InPlace => &input_path,
                args::Output::File(path) => path,
            });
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

            let (header, binary, second_signature) = match cosign2::Header::parse(
                &input_buf,
                magic.as_slice(),
                known_pubkeys.as_slice(),
                &Sha256,
                &Secp256k1Verify::default(),
                header_size,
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
                    (header, &input_buf[header_size..], true)
                }
                // If no header is present, create and sign a new header.
                None => {
                    let header = cosign2::Header::sign_new(
                        magic.ok_or(Error::MagicMissing)?,
                        &version.ok_or(Error::VersionMissing)?.to_string(),
                        chrono::Utc::now().timestamp().try_into().expect("not 2106"),
                        signer(developer),
                        &input_buf,
                        &Sha256,
                        &Secp256k1Sign::new(secret),
                        header_size,
                    )?;
                    (header, input_buf.as_slice(), false)
                }
            };

            if let Some((lms_key, known_pubkeys)) = &mut lms {
                let digest = *header.digest();
                let (mut sig_file, signer) = if second_signature {
                    let data = read_sig_file(&input_path)?.ok_or(Error::SigFileMissing)?;
                    let (sig_file, _) = lms::SigFile::parse(&data, digest, known_pubkeys, &Sha256)?;
                    (sig_file.clone(), cosign2::Signer::Trusted)
                } else {
                    // A new header has a new digest, so any older signature file is stale.
                    (lms::SigFile::default(), signer(developer))
                };
                sig_file.add_signature(signer, lms_key.contents.pubkey, || lms_key.sign(digest))?;
                std::fs::write(&sig_path, sig_file.as_bytes()).map_err(Error::WriteSigFile)?;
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
            )
            .map_err(Error::ParseOutputFile)?
            .ok_or(Error::ParseOutputFileNoHeader)?;
        }
    }
    Ok(())
}

fn signer(developer: bool) -> cosign2::Signer {
    if developer {
        cosign2::Signer::Developer
    } else {
        cosign2::Signer::Trusted
    }
}

fn sig_file_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(lms::FILE_EXTENSION);
    name.into()
}

/// The signature file next to `path`, if there is one.
fn read_sig_file(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    match std::fs::read(sig_file_path(path)) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::ReadSigFile(e)),
    }
}

/// An LMS secret key file from `lms-keygen`.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct LmsKeyFile {
    pubkey: lms::PublicKey,
    /// Private key of a single-level `hbs-lms` HSS key, which holds the index of its next one-time
    /// key.
    private_key: [u8; 48],
    /// `hbs-lms` auxiliary data, which spares signing from recomputing the whole tree.
    aux: [u8; LMS_AUX_BYTES],
}

// What `hbs-lms` keeps of the top of an H15 tree; signing discards aux data of any other size.
const LMS_AUX_BYTES: usize = 21_860;

impl Zeroize for LmsKeyFile {
    fn zeroize(&mut self) {
        self.as_mut_bytes().zeroize();
    }
}

/// A single-level HSS public key (RFC 8554 section 6.1).
#[derive(FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct HssPublicKey {
    levels: U32<BigEndian>,
    pubkey: lms::PublicKey,
}

/// A single-level HSS signature (RFC 8554 section 6.2).
#[derive(FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct HssSignature {
    signed_pubkeys: U32<BigEndian>,
    signature: lms::Signature,
}

struct LmsKey {
    // Locked until dropped, so that two runs never sign with the same one-time key.
    file: std::fs::File,
    contents: Zeroizing<LmsKeyFile>,
}

impl LmsKey {
    fn generate(path: &Path) -> Result<lms::PublicKey, Error> {
        let mut seed = hbs_lms::Seed::<Sha256_256>::default();
        getrandom::fill(seed.as_mut_slice()).expect("OS random number generator");
        let mut key = Zeroizing::new(LmsKeyFile::new_zeroed());
        let mut aux = &mut key.aux[..];
        let (private_key, pubkey) = hbs_lms::keygen::<Sha256_256>(
            &[HssParameter::new(
                LmotsAlgorithm::LmotsW4,
                LmsAlgorithm::LmsH15,
            )],
            &seed,
            Some(&mut aux),
        )
        .map_err(|_| Error::LmsKeygen)?;
        if aux.len() != LMS_AUX_BYTES {
            return Err(Error::LmsKeygen);
        }
        key.pubkey = HssPublicKey::ref_from_bytes(pubkey.as_slice())
            .ok()
            .filter(|pubkey| pubkey.levels.get() == 1)
            .ok_or(Error::LmsKeygen)?
            .pubkey;
        key.private_key = private_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::LmsKeygen)?;

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path).map_err(Error::LmsSecretFile)?;
        file.write_all(key.as_bytes())
            .map_err(Error::LmsSecretFile)?;
        Ok(key.pubkey)
    }

    fn open(path: &Path) -> Result<Self, Error> {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(Error::LmsSecretFile)?;
        file.lock().map_err(Error::LmsSecretFile)?;
        let mut data = Zeroizing::new(Vec::new());
        file.read_to_end(&mut data).map_err(Error::LmsSecretFile)?;
        let key = LmsKeyFile::read_from_bytes(&data).map_err(|_| Error::InvalidLmsSecret)?;
        Ok(Self {
            file,
            contents: Zeroizing::new(key),
        })
    }

    /// Sign `msg` with the next one-time key, saving the key's new state before returning the
    /// signature.
    fn sign(&mut self, msg: [u8; 32]) -> Result<lms::Signature, Error> {
        let mut signing_key =
            hbs_lms::SigningKey::<Sha256_256>::from_bytes(&self.contents.private_key)
                .map_err(|_| Error::InvalidLmsSecret)?;
        let signature = signing_key
            .try_sign_with_aux(&msg, Some(&mut &mut self.contents.aux[..]))
            .map_err(|_| Error::LmsSign)?;
        self.contents.private_key = signing_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::LmsSign)?;
        self.file
            .seek(std::io::SeekFrom::Start(
                std::mem::offset_of!(LmsKeyFile, private_key) as u64,
            ))
            .and_then(|_| self.file.write_all(&self.contents.private_key))
            .and_then(|()| self.file.sync_data())
            .map_err(Error::LmsSecretFile)?;

        let signature = HssSignature::ref_from_bytes(signature.as_ref())
            .ok()
            .filter(|signature| signature.signed_pubkeys.get() == 0)
            .ok_or(Error::LmsSign)?;
        if lms::verify_lms(msg, &signature.signature, &self.contents.pubkey, &Sha256)
            != VerificationResult::Valid
        {
            return Err(Error::LmsKeyMismatch);
        }
        Ok(signature.signature.clone())
    }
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
    InvalidLmsSecret,
    KeyMismatch,
    Lms(lms::Error),
    LmsKeyMismatch,
    LmsKeygen,
    LmsSecretFile(std::io::Error),
    LmsSign,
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
    ReadSigFile(std::io::Error),
    SeekOutputFile(std::io::Error),
    SigFileMissing,
    Stdout(std::io::Error),
    UnknownSigner,
    VersionMismatch {
        header: String,
        expected: String,
    },
    VersionMissing,
    WriteOutputFile(std::io::Error),
    WriteSigFile(std::io::Error),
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

impl From<lms::Error> for Error {
    fn from(e: lms::Error) -> Self {
        Error::Lms(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Args(e) => write!(f, "{e}"),
            Error::Cosign2(e) => write!(f, "{e}"),
            Error::CreateTempFile(e) => write!(f, "failed to create temporary file: {e}"),
            Error::InvalidLmsSecret => write!(f, "invalid LMS secret key file"),
            Error::KeyMismatch => write!(f, "public key does not match secret key"),
            Error::Lms(e) => write!(f, "{e}"),
            Error::LmsKeyMismatch => write!(f, "LMS public key does not match LMS secret key"),
            Error::LmsKeygen => write!(f, "failed to generate LMS key"),
            Error::LmsSecretFile(e) => write!(f, "failed to access LMS secret key: {e}"),
            Error::LmsSign => write!(f, "failed to sign with LMS key; is it exhausted?"),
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
            Error::ReadSigFile(e) => write!(f, "failed to read signature file: {e}"),
            Error::SeekOutputFile(e) => write!(f, "failed to seek output file: {e}"),
            Error::SigFileMissing => {
                write!(
                    f,
                    "signature file missing next to the input file, which has a first signature"
                )
            }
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
            Error::WriteSigFile(e) => write!(f, "failed to write signature file: {e}"),
        }
    }
}

impl std::error::Error for Error {}
