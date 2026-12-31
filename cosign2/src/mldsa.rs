//! ML-DSA-87 signatures (FIPS 204) kept in a file of their own next to the signed file,
//! `<file>.sig`.
//!
//! They sign [`Header::digest`], the digest the ECDSA signatures sign, so the signed file stays
//! unchanged. The file holds no public keys: each slot belongs to the signer of the same slot in
//! the header, whose ECDSA key gives its index in the verifier's lists of known signers.

use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{Header, Trust, VerificationResult};

/// Extension added to the signed file's name to name its signature file.
pub const FILE_EXTENSION: &str = "sig";

pub const SIGNATURE_BYTES: usize = 4627;

const MAGIC: [u8; 4] = *b"ML87";

/// ML-DSA-87 verification, FIPS 204 pure mode with an empty context.
pub trait Mldsa87Verify {
    /// Verify `signature` over `digest` with the ML-DSA-87 key of the signer at `signer_index`.
    ///
    /// The implementation holds these keys, in the order of the `known_signers` given to
    /// [`SigFile::verify`]. It must reject an index it has no key for.
    fn verify_mldsa87(
        &self,
        signer_index: u32,
        digest: &[u8; 32],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> VerificationResult;
}

/// Signature file contents: one slot for each signature slot of the header.
#[derive(Debug, Clone, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct SigFile {
    magic: [u8; 4],
    signature1: [u8; SIGNATURE_BYTES],
    signature2: [u8; SIGNATURE_BYTES],
}

const _: () = assert!(SigFile::SIZE == 9258);

impl Default for SigFile {
    /// A file with both slots empty.
    fn default() -> Self {
        Self {
            magic: MAGIC,
            ..Self::new_zeroed()
        }
    }
}

impl SigFile {
    pub const SIZE: usize = size_of::<Self>();

    /// Check the layout of a signature file and borrow it. Its signatures are not verified, see
    /// [`verify`](SigFile::verify).
    pub fn parse(data: &[u8]) -> Result<&Self, Error> {
        let sig_file = Self::ref_from_bytes(data).map_err(|_| Error::InvalidSize)?;
        if sig_file.magic != MAGIC {
            return Err(Error::InvalidMagic);
        }
        if is_zero(&sig_file.signature1) && is_zero(&sig_file.signature2) {
            return Err(Error::NoSignature);
        }
        Ok(sig_file)
    }

    /// Verify that every signer of `header` also signed it with ML-DSA-87.
    ///
    /// `header` must come from [`Header::parse`], which verifies its ECDSA signatures.
    /// `known_signers` are the ECDSA keys of the known signers, in the order of the ML-DSA-87 keys
    /// `mldsa` holds. Unlike in [`Header::parse`], an empty list accepts no signer.
    ///
    /// This doesn't check how many signers there are: the caller must require the
    /// [`Header::trust`] or the slots it expects. For a file signed by a developer,
    /// `known_signers` is the developer's own key.
    pub fn verify(
        &self,
        header: &Header,
        known_signers: &[[u8; 33]],
        mldsa: &impl Mldsa87Verify,
    ) -> Result<(), Error> {
        if header.trust == Trust::Unverified {
            return Err(Error::HeaderUnverified);
        }
        if header.pubkey1 == header.pubkey2 {
            return Err(Error::RepeatedSigner);
        }
        for (pubkey, ecdsa_signature, signature) in [
            (&header.pubkey1, &header.signature1, &self.signature1),
            (&header.pubkey2, &header.signature2, &self.signature2),
        ] {
            let empty = is_zero(signature);
            if is_zero(ecdsa_signature) != empty || is_zero(pubkey) != empty {
                return Err(Error::SlotMismatch);
            }
            if empty {
                continue;
            }
            let signer_index = known_signers
                .iter()
                .position(|known| known == pubkey)
                .ok_or(Error::UnknownSigner)?;
            if mldsa.verify_mldsa87(signer_index as u32, &header.hash, signature)
                != VerificationResult::Valid
            {
                return Err(Error::InvalidSignature);
            }
        }
        Ok(())
    }

    /// Put the ML-DSA-87 signature of a signer into the slot of its ECDSA signature in `header`,
    /// where `ecdsa_pubkey` must already have signed.
    ///
    /// The signature itself is not verified.
    pub fn insert_signature(
        &mut self,
        header: &Header,
        ecdsa_pubkey: [u8; 33],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> Result<(), Error> {
        let slot = if is_zero(&ecdsa_pubkey) {
            return Err(Error::UnknownSigner);
        } else if header.pubkey1 == ecdsa_pubkey {
            &mut self.signature1
        } else if header.pubkey2 == ecdsa_pubkey {
            &mut self.signature2
        } else {
            return Err(Error::UnknownSigner);
        };
        if !is_zero(slot) {
            return Err(Error::SlotFull);
        }
        *slot = *signature;
        Ok(())
    }

    /// The signature in slot 1, or `None` if the slot is empty.
    pub fn signature1(&self) -> Option<&[u8; SIGNATURE_BYTES]> {
        (!is_zero(&self.signature1)).then_some(&self.signature1)
    }

    /// The signature in slot 2, or `None` if the slot is empty.
    pub fn signature2(&self) -> Option<&[u8; SIGNATURE_BYTES]> {
        (!is_zero(&self.signature2)).then_some(&self.signature2)
    }
}

// Comparing against a `[0; N]` literal would store kilobytes of zeros in rodata.
fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidSize,
    InvalidMagic,
    NoSignature,
    HeaderUnverified,
    RepeatedSigner,
    SlotMismatch,
    UnknownSigner,
    InvalidSignature,
    SlotFull,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidSize => write!(f, "ML-DSA signature file has the wrong size"),
            Self::InvalidMagic => write!(f, "ML-DSA signature file has the wrong magic"),
            Self::NoSignature => write!(f, "ML-DSA signature file holds no signature"),
            Self::HeaderUnverified => {
                write!(f, "ECDSA signatures of the header have not been verified")
            }
            Self::RepeatedSigner => write!(f, "same signer in both slots of the header"),
            Self::SlotMismatch => {
                write!(f, "ML-DSA signature slots do not match those of the header")
            }
            Self::UnknownSigner => write!(f, "ML-DSA signature of an unknown signer"),
            Self::InvalidSignature => write!(f, "invalid ML-DSA signature"),
            Self::SlotFull => write!(f, "ML-DSA signature slot of this signer already filled"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Magic, Sha256};

    const KEY_A: [u8; 33] = [0xA; 33];
    const KEY_B: [u8; 33] = [0xB; 33];
    const KEY_C: [u8; 33] = [0xC; 33];
    const DIGEST: [u8; 32] = [0x42; 32];

    struct FakeSha;

    impl Sha256 for FakeSha {
        fn hash(&self, _data: &[u8]) -> [u8; 32] {
            DIGEST
        }
    }

    /// Accepts the signature made of `0x10 + signer_index` bytes, for an index below 4.
    struct FakeMldsa;

    impl Mldsa87Verify for FakeMldsa {
        fn verify_mldsa87(
            &self,
            signer_index: u32,
            digest: &[u8; 32],
            signature: &[u8; SIGNATURE_BYTES],
        ) -> VerificationResult {
            if signer_index < 4 && *digest == DIGEST && *signature == signature_of(signer_index) {
                VerificationResult::Valid
            } else {
                VerificationResult::Invalid
            }
        }
    }

    fn signature_of(signer_index: u32) -> [u8; SIGNATURE_BYTES] {
        [0x10 + signer_index as u8; SIGNATURE_BYTES]
    }

    /// A header with these signers in its slots, as if its ECDSA signatures had been verified.
    fn header(pubkey1: Option<[u8; 33]>, pubkey2: Option<[u8; 33]>) -> Header {
        let mut header = Header::new_unsigned(
            Magic(*b"TST1"),
            "1.2.3",
            1712660771,
            &[],
            &FakeSha,
            Header::DEFAULT_SIZE,
        )
        .unwrap();
        if let Some(pubkey) = pubkey1 {
            (header.pubkey1, header.signature1) = (pubkey, [1; 64]);
        }
        if let Some(pubkey) = pubkey2 {
            (header.pubkey2, header.signature2) = (pubkey, [2; 64]);
        }
        header.trust = Trust::Disabled;
        header
    }

    fn sig_file(signer1: Option<u32>, signer2: Option<u32>) -> SigFile {
        let slot = |signer: Option<u32>| signer.map_or([0; SIGNATURE_BYTES], signature_of);
        SigFile {
            magic: MAGIC,
            signature1: slot(signer1),
            signature2: slot(signer2),
        }
    }

    #[test]
    fn layout() {
        let file = sig_file(Some(0), Some(1));
        let bytes = file.as_bytes();
        assert_eq!(bytes.len(), 9258);
        assert_eq!(&bytes[..4], b"ML87");
        assert!(bytes[4..4631].iter().all(|&b| b == 0x10));
        assert!(bytes[4631..].iter().all(|&b| b == 0x11));
    }

    #[test]
    fn parse_checks_the_layout() {
        let file = sig_file(Some(0), Some(1));
        let mut buf = [0; SigFile::SIZE + 1];
        buf[..SigFile::SIZE].copy_from_slice(file.as_bytes());
        assert_eq!(SigFile::parse(&buf[..SigFile::SIZE]), Ok(&file));
        for size in [0, 4, SigFile::SIZE - 1, SigFile::SIZE + 1] {
            assert_eq!(SigFile::parse(&buf[..size]), Err(Error::InvalidSize));
        }
        buf[0] ^= 1;
        assert_eq!(
            SigFile::parse(&buf[..SigFile::SIZE]),
            Err(Error::InvalidMagic)
        );
        assert_eq!(
            SigFile::parse(SigFile::default().as_bytes()),
            Err(Error::NoSignature)
        );
    }

    #[test]
    fn verify_uses_the_index_of_the_ecdsa_key() {
        let known = [KEY_A, KEY_B, KEY_C];
        let verify = |pubkey1, pubkey2, signer1, signer2| {
            sig_file(signer1, signer2).verify(&header(pubkey1, pubkey2), &known, &FakeMldsa)
        };
        assert_eq!(verify(Some(KEY_A), Some(KEY_B), Some(0), Some(1)), Ok(()));
        assert_eq!(verify(Some(KEY_C), Some(KEY_A), Some(2), Some(0)), Ok(()));
        assert_eq!(verify(Some(KEY_B), None, Some(1), None), Ok(()));
        assert_eq!(verify(None, Some(KEY_B), None, Some(1)), Ok(()));
        // Both signatures are valid, but in the slots of each other's signer.
        assert_eq!(
            verify(Some(KEY_A), Some(KEY_B), Some(1), Some(0)),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            verify(Some(KEY_A), Some(KEY_B), Some(0), Some(0)),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn verify_rejects_unknown_and_repeated_signers() {
        let file = sig_file(Some(0), Some(1));
        let both = header(Some(KEY_A), Some(KEY_B));
        for known in [&[][..], &[KEY_A], &[KEY_C, KEY_B]] {
            assert_eq!(
                file.verify(&both, known, &FakeMldsa),
                Err(Error::UnknownSigner)
            );
        }
        assert_eq!(
            sig_file(Some(0), Some(0)).verify(
                &header(Some(KEY_A), Some(KEY_A)),
                &[KEY_A],
                &FakeMldsa
            ),
            Err(Error::RepeatedSigner)
        );
    }

    #[test]
    fn verify_rejects_other_slots_than_the_header() {
        let known = [KEY_A, KEY_B];
        for (pubkey1, pubkey2, signer1, signer2) in [
            (Some(KEY_A), Some(KEY_B), Some(0), None),
            (Some(KEY_A), Some(KEY_B), None, Some(1)),
            (Some(KEY_A), None, Some(0), Some(1)),
            (Some(KEY_A), None, None, Some(0)),
            (None, Some(KEY_A), Some(0), None),
        ] {
            assert_eq!(
                sig_file(signer1, signer2).verify(&header(pubkey1, pubkey2), &known, &FakeMldsa),
                Err(Error::SlotMismatch)
            );
        }
    }

    #[test]
    fn verify_rejects_an_unverified_header() {
        let mut header = header(Some(KEY_A), None);
        header.trust = Trust::Unverified;
        assert_eq!(
            sig_file(Some(0), None).verify(&header, &[KEY_A], &FakeMldsa),
            Err(Error::HeaderUnverified)
        );
    }

    #[test]
    fn insert_signature_follows_the_header() {
        let both = header(Some(KEY_A), Some(KEY_B));
        let mut file = SigFile::default();
        file.insert_signature(&both, KEY_B, &signature_of(1))
            .unwrap();
        assert_eq!(file, sig_file(None, Some(1)));
        file.insert_signature(&both, KEY_A, &signature_of(0))
            .unwrap();
        assert_eq!(file, sig_file(Some(0), Some(1)));
        assert_eq!(
            file.insert_signature(&both, KEY_A, &signature_of(0)),
            Err(Error::SlotFull)
        );

        let developer = header(None, Some(KEY_B));
        for pubkey in [KEY_A, [0; 33]] {
            assert_eq!(
                SigFile::default().insert_signature(&developer, pubkey, &signature_of(0)),
                Err(Error::UnknownSigner)
            );
        }
    }
}
