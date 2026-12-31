//! ML-DSA-87 keys and signature files.

use {
    cosign2::{
        mldsa::{Mldsa87Verify, SigFile, FILE_EXTENSION, SIGNATURE_BYTES},
        Header, VerificationResult,
    },
    ml_dsa::MlDsa87,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding},
    std::{
        fs::File,
        io::Write,
        path::{Path, PathBuf},
    },
    zerocopy::IntoBytes,
    zeroize::Zeroizing,
};

type SigningKey = ml_dsa::SigningKey<MlDsa87>;
type VerifyingKey = ml_dsa::VerifyingKey<MlDsa87>;

/// Generate a key pair into two new files: the secret key as a seed-only PKCS #8 PEM and the public
/// key as an SPKI PEM (RFC 9881).
pub fn keygen(secret_path: &Path, pubkey_path: &Path) -> Result<(), Error> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *seed).map_err(Error::Random)?;
    let key = SigningKey::from_seed(&(*seed).into());
    let secret_pem = key.to_pkcs8_pem(LineEnding::LF).expect("encode key");
    let pubkey_pem = key
        .expanded_key()
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("encode public key");

    let mut options = File::options();
    options.write(true).create_new(true);
    let mut pubkey_file = options
        .open(pubkey_path)
        .map_err(|e| Error::WriteKey(pubkey_path.to_owned(), e))?;
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let secret_error = |e| Error::WriteKey(secret_path.to_owned(), e);
    let mut secret_file = match options.open(secret_path) {
        Ok(file) => file,
        Err(e) => {
            // Don't leave the empty file created above.
            let _ = std::fs::remove_file(pubkey_path);
            return Err(secret_error(e));
        }
    };
    secret_file
        .write_all(secret_pem.as_bytes())
        .and_then(|()| secret_file.sync_all())
        .map_err(secret_error)?;
    pubkey_file
        .write_all(pubkey_pem.as_bytes())
        .map_err(|e| Error::WriteKey(pubkey_path.to_owned(), e))
}

/// The keys of the known signers, each ECDSA key with the ML-DSA-87 key at the same index.
pub struct KnownSigners {
    ecdsa: Vec<[u8; 33]>,
    mldsa: Vec<VerifyingKey>,
}

impl KnownSigners {
    pub fn load(ecdsa: &[[u8; 33]], mldsa: &[PathBuf]) -> Result<Self, Error> {
        if ecdsa.len() != mldsa.len() {
            return Err(Error::KnownPubkeysCount {
                ecdsa: ecdsa.len(),
                mldsa: mldsa.len(),
            });
        }
        let mldsa = mldsa
            .iter()
            .map(|path| {
                let pem =
                    std::fs::read_to_string(path).map_err(|e| Error::ReadKey(path.clone(), e))?;
                VerifyingKey::from_public_key_pem(&pem)
                    .map_err(|e| Error::InvalidPublicKey(path.clone(), e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let repeated = (1..ecdsa.len())
            .any(|i| ecdsa[..i].contains(&ecdsa[i]) || mldsa[..i].contains(&mldsa[i]));
        if repeated {
            return Err(Error::RepeatedKnownPubkey);
        }
        Ok(Self {
            ecdsa: ecdsa.to_vec(),
            mldsa,
        })
    }

    /// The index of the signer with this ECDSA key.
    pub fn index(&self, pubkey: &[u8; 33]) -> Option<usize> {
        self.ecdsa.iter().position(|known| known == pubkey)
    }

    /// Verify the signature file `data` of the file `header` comes from.
    pub fn verify<'a>(&self, header: &Header, data: &'a [u8]) -> Result<&'a SigFile, Error> {
        let sig_file = SigFile::parse(data)?;
        sig_file.verify(header, &self.ecdsa, self)?;
        Ok(sig_file)
    }
}

impl Mldsa87Verify for KnownSigners {
    fn verify_mldsa87(
        &self,
        signer_index: u32,
        digest: &[u8; 32],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> VerificationResult {
        let valid = self.mldsa.get(signer_index as usize).is_some_and(|key| {
            ml_dsa::Signature::<MlDsa87>::try_from(&signature[..])
                .is_ok_and(|signature| key.verify_with_context(digest, &[], &signature))
        });
        if valid {
            VerificationResult::Valid
        } else {
            VerificationResult::Invalid
        }
    }
}

/// A signer's ML-DSA-87 key, to use along with its ECDSA key.
pub struct Signer {
    key: SigningKey,
    ecdsa_pubkey: [u8; 33],
    known: KnownSigners,
    // Whether `known` was given by the user, or is only this signer.
    knows_others: bool,
}

impl Signer {
    pub fn load(
        args: &crate::args::Mldsa,
        ecdsa_pubkey: [u8; 33],
        known_pubkeys: &[[u8; 33]],
    ) -> Result<Self, Error> {
        let path = &args.secret;
        let pem = std::fs::read_to_string(path)
            .map(Zeroizing::new)
            .map_err(|e| Error::ReadKey(path.clone(), e))?;
        let key = SigningKey::from_pkcs8_pem(&pem)
            .map_err(|e| Error::InvalidSecretKey(path.clone(), e))?;
        let pubkey = key.expanded_key().verifying_key();
        let knows_others = !args.known_pubkeys.is_empty();
        let known = if knows_others {
            KnownSigners::load(known_pubkeys, &args.known_pubkeys)?
        } else {
            KnownSigners {
                ecdsa: vec![ecdsa_pubkey],
                mldsa: vec![pubkey.clone()],
            }
        };
        if known.index(&ecdsa_pubkey).map(|i| &known.mldsa[i]) != Some(&pubkey) {
            return Err(Error::KeyMismatch);
        }
        Ok(Self {
            key,
            ecdsa_pubkey,
            known,
            knows_others,
        })
    }

    /// Read the signature file next to `path`, whose other signer signed `header`.
    pub fn read_first_signature(&self, header: &Header, path: &Path) -> Result<SigFile, Error> {
        if !self.knows_others {
            return Err(Error::KnownPubkeysMissing);
        }
        let data = read_sig_file(path)?.ok_or(Error::SigFileMissing)?;
        self.known.verify(header, &data).cloned()
    }

    /// Sign `header`, which already holds this signer's ECDSA signature.
    pub fn sign(&self, header: &Header, sig_file: &mut SigFile) -> Result<(), Error> {
        let signature: [u8; SIGNATURE_BYTES] = self
            .key
            .expanded_key()
            .sign_randomized(header.digest(), &[], &mut getrandom::SysRng)
            .map_err(|_| Error::Sign)?
            .encode()
            .into();
        Ok(sig_file.insert_signature(header, self.ecdsa_pubkey, &signature)?)
    }

    /// Verify the signature file written next to `path`.
    pub fn verify_output(&self, header: &Header, path: &Path) -> Result<(), Error> {
        let data = read_sig_file(path)?.ok_or(Error::SigFileMissing)?;
        self.known.verify(header, &data).map(|_| ())
    }
}

fn sig_file_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(FILE_EXTENSION);
    name.into()
}

/// The contents of the signature file next to `path`, if there is one.
pub fn read_sig_file(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    match std::fs::read(sig_file_path(path)) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::ReadSigFile(e)),
    }
}

pub fn write_sig_file(path: &Path, sig_file: &SigFile) -> Result<(), Error> {
    std::fs::write(sig_file_path(path), sig_file.as_bytes()).map_err(Error::WriteSigFile)
}

#[derive(Debug)]
pub enum Error {
    InvalidPublicKey(PathBuf, pkcs8::spki::Error),
    InvalidSecretKey(PathBuf, pkcs8::Error),
    KeyMismatch,
    KnownPubkeysCount { ecdsa: usize, mldsa: usize },
    KnownPubkeysMissing,
    Random(getrandom::Error),
    ReadKey(PathBuf, std::io::Error),
    ReadSigFile(std::io::Error),
    RepeatedKnownPubkey,
    SigFile(cosign2::mldsa::Error),
    SigFileMissing,
    Sign,
    WriteKey(PathBuf, std::io::Error),
    WriteSigFile(std::io::Error),
}

impl From<cosign2::mldsa::Error> for Error {
    fn from(e: cosign2::mldsa::Error) -> Self {
        Error::SigFile(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidPublicKey(path, e) => {
                write!(f, "invalid ML-DSA-87 public key {}: {e}", path.display())
            }
            Error::InvalidSecretKey(path, e) => {
                write!(f, "invalid ML-DSA-87 secret key {}: {e}", path.display())
            }
            Error::KeyMismatch => write!(
                f,
                "ML-DSA-87 secret key is not the known one at the index of the ECDSA key"
            ),
            Error::KnownPubkeysCount { ecdsa, mldsa } => write!(
                f,
                "{ecdsa} known ECDSA public keys but {mldsa} known ML-DSA-87 public keys"
            ),
            Error::KnownPubkeysMissing => write!(
                f,
                "known ML-DSA-87 public keys must be specified to add a second signature"
            ),
            Error::Random(e) => write!(f, "failed to get random bytes: {e}"),
            Error::ReadKey(path, e) => write!(f, "failed to read {}: {e}", path.display()),
            Error::ReadSigFile(e) => write!(f, "failed to read ML-DSA signature file: {e}"),
            Error::RepeatedKnownPubkey => write!(f, "same known public key given twice"),
            Error::SigFile(e) => write!(f, "{e}"),
            Error::SigFileMissing => write!(f, "no ML-DSA signature file next to the signed file"),
            Error::Sign => write!(f, "failed to sign with ML-DSA-87"),
            Error::WriteKey(path, e) => write!(f, "failed to write {}: {e}", path.display()),
            Error::WriteSigFile(e) => write!(f, "failed to write ML-DSA signature file: {e}"),
        }
    }
}

impl std::error::Error for Error {}
