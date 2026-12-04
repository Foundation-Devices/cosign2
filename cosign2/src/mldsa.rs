//! ML-DSA-65 signatures kept in a file of their own next to the signed file, `<file>.mldsa`.
//!
//! They sign [`Header::digest`](crate::Header::digest), the digest the ECDSA signatures sign, so a
//! signer makes both signatures at once and the signed file stays unchanged.

use crate::{Signer, VerificationResult};

pub const SECRET_KEY_BYTES: usize = 4032;
pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;

/// Extension added to the signed file's name to name its signature file.
pub const FILE_EXTENSION: &str = "mldsa";

const MAGIC: [u8; 4] = *b"ML65";

/// ML-DSA-65 signing.
pub trait Mldsa65Sign {
    fn sign_mldsa65(&self, msg: [u8; 32]) -> [u8; SIGNATURE_BYTES];

    fn pubkey(&self) -> [u8; PUBLIC_KEY_BYTES];
}

/// ML-DSA-65 verification, FIPS 204 pure mode with an empty context string.
pub trait Mldsa65Verify {
    fn verify_mldsa65(
        &self,
        msg: [u8; 32],
        signature: &[u8; SIGNATURE_BYTES],
        pubkey: &[u8; PUBLIC_KEY_BYTES],
    ) -> VerificationResult;
}

/// Signature file contents: two slots that follow the rules of the two ECDSA slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigFile {
    pub pubkey1: [u8; PUBLIC_KEY_BYTES],
    pub signature1: [u8; SIGNATURE_BYTES],
    pub pubkey2: [u8; PUBLIC_KEY_BYTES],
    pub signature2: [u8; SIGNATURE_BYTES],
}

impl Default for SigFile {
    fn default() -> Self {
        Self {
            pubkey1: [0; PUBLIC_KEY_BYTES],
            signature1: [0; SIGNATURE_BYTES],
            pubkey2: [0; PUBLIC_KEY_BYTES],
            signature2: [0; SIGNATURE_BYTES],
        }
    }
}

impl SigFile {
    pub const SIZE: usize = MAGIC.len() + (PUBLIC_KEY_BYTES + SIGNATURE_BYTES) * 2;

    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let sig_file = SigFileRef::parse(data)?;
        Ok(Self {
            pubkey1: *sig_file.pubkey1,
            signature1: *sig_file.signature1,
            pubkey2: *sig_file.pubkey2,
            signature2: *sig_file.signature2,
        })
    }

    /// Sign `digest` into the slot `signer` uses: a trusted key takes the first empty slot, a
    /// developer key takes the second slot and leaves the first one empty.
    pub fn add_signature(
        &mut self,
        signer: Signer,
        mldsa: &impl Mldsa65Sign,
        digest: [u8; 32],
    ) -> Result<(), Error> {
        let pubkey = mldsa.pubkey();
        let slot1_empty = is_zero(&self.signature1);
        let (slot_pubkey, slot_signature) = match signer {
            Signer::Trusted if slot1_empty => (&mut self.pubkey1, &mut self.signature1),
            Signer::Trusted if self.pubkey1 == pubkey => return Err(Error::PubkeyAlreadyUsed),
            Signer::Developer if !slot1_empty => return Err(Error::SlotsFull),
            _ if is_zero(&self.signature2) => (&mut self.pubkey2, &mut self.signature2),
            _ => return Err(Error::SlotsFull),
        };
        *slot_pubkey = pubkey;
        *slot_signature = mldsa.sign_mldsa65(digest);
        Ok(())
    }

    pub fn serialize(&self, buf: &mut [u8; Self::SIZE]) {
        let fields: [&[u8]; 5] = [
            &MAGIC,
            &self.pubkey1,
            &self.signature1,
            &self.pubkey2,
            &self.signature2,
        ];
        let mut offset = 0;
        for field in fields {
            buf[offset..offset + field.len()].copy_from_slice(field);
            offset += field.len();
        }
    }
}

/// Signature file borrowed from where it was loaded, so verifying it copies none of its 10 KiB.
pub struct SigFileRef<'a> {
    pubkey1: &'a [u8; PUBLIC_KEY_BYTES],
    signature1: &'a [u8; SIGNATURE_BYTES],
    pubkey2: &'a [u8; PUBLIC_KEY_BYTES],
    signature2: &'a [u8; SIGNATURE_BYTES],
}

impl<'a> SigFileRef<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() != SigFile::SIZE {
            return Err(Error::InvalidSize);
        }
        let (magic, data) = data.split_first_chunk::<4>().ok_or(Error::InvalidSize)?;
        if *magic != MAGIC {
            return Err(Error::InvalidMagic);
        }
        let (pubkey1, data) = data.split_first_chunk().ok_or(Error::InvalidSize)?;
        let (signature1, data) = data.split_first_chunk().ok_or(Error::InvalidSize)?;
        let (pubkey2, data) = data.split_first_chunk().ok_or(Error::InvalidSize)?;
        let (signature2, _) = data.split_first_chunk().ok_or(Error::InvalidSize)?;
        let sig_file = Self {
            pubkey1,
            signature1,
            pubkey2,
            signature2,
        };

        if is_zero(signature1) && is_zero(signature2) {
            return Err(Error::NoSignature);
        }
        if is_zero(signature1) && !is_zero(pubkey1) {
            return Err(Error::InvalidPubkey1);
        }
        if is_zero(signature2) && !is_zero(pubkey2) {
            return Err(Error::InvalidPubkey2);
        }
        Ok(sig_file)
    }

    /// Verify the signatures over `digest`, the [`Header::digest`](crate::Header::digest) of the
    /// signed file. An empty `known_signers` accepts any signer.
    pub fn verify(
        &self,
        digest: [u8; 32],
        known_signers: &[[u8; PUBLIC_KEY_BYTES]],
        mldsa: &impl Mldsa65Verify,
    ) -> Result<(), Error> {
        let trusted = !is_zero(self.signature1);
        if trusted {
            if !known_signers.is_empty() && !known_signers.contains(self.pubkey1) {
                return Err(Error::UnknownPubkey1);
            }
            if mldsa.verify_mldsa65(digest, self.signature1, self.pubkey1)
                != VerificationResult::Valid
            {
                return Err(Error::InvalidSignature1);
            }
        }
        if !is_zero(self.signature2) {
            // A developer signature alone may come from any key, like an ECDSA one.
            if trusted && !known_signers.is_empty() && !known_signers.contains(self.pubkey2) {
                return Err(Error::UnknownPubkey2);
            }
            if mldsa.verify_mldsa65(digest, self.signature2, self.pubkey2)
                != VerificationResult::Valid
            {
                return Err(Error::InvalidSignature2);
            }
        }
        Ok(())
    }

    pub fn pubkey1(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        self.pubkey1
    }

    pub fn pubkey2(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        self.pubkey2
    }
}

// Comparing against a `[0; N]` literal stores that literal in rodata, kilobytes for ML-DSA slots.
fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidSize,
    InvalidMagic,
    NoSignature,
    InvalidPubkey1,
    InvalidPubkey2,
    UnknownPubkey1,
    UnknownPubkey2,
    InvalidSignature1,
    InvalidSignature2,
    PubkeyAlreadyUsed,
    SlotsFull,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidSize => write!(f, "ML-DSA signature file has the wrong size"),
            Self::InvalidMagic => write!(f, "ML-DSA signature file has the wrong magic"),
            Self::NoSignature => write!(f, "ML-DSA signature file holds no signature"),
            Self::InvalidPubkey1 => write!(f, "ML-DSA pubkey1 set without signature1"),
            Self::InvalidPubkey2 => write!(f, "ML-DSA pubkey2 set without signature2"),
            Self::UnknownPubkey1 => write!(f, "unknown ML-DSA pubkey1"),
            Self::UnknownPubkey2 => write!(f, "unknown ML-DSA pubkey2"),
            Self::InvalidSignature1 => write!(f, "invalid ML-DSA signature1"),
            Self::InvalidSignature2 => write!(f, "invalid ML-DSA signature2"),
            Self::PubkeyAlreadyUsed => {
                write!(f, "attempting to sign with the same ML-DSA pubkey twice")
            }
            Self::SlotsFull => write!(f, "no ML-DSA signature slot left for this signer"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBKEY1: [u8; PUBLIC_KEY_BYTES] = [0xAB; PUBLIC_KEY_BYTES];
    const PUBKEY2: [u8; PUBLIC_KEY_BYTES] = [0xBC; PUBLIC_KEY_BYTES];

    struct Sign([u8; PUBLIC_KEY_BYTES]);

    impl Mldsa65Sign for Sign {
        fn sign_mldsa65(&self, _msg: [u8; 32]) -> [u8; SIGNATURE_BYTES] {
            [0xCD; SIGNATURE_BYTES]
        }

        fn pubkey(&self) -> [u8; PUBLIC_KEY_BYTES] {
            self.0
        }
    }

    /// Accepts any signature over one message.
    struct VerifyMsg([u8; 32]);

    impl Mldsa65Verify for VerifyMsg {
        fn verify_mldsa65(
            &self,
            msg: [u8; 32],
            _signature: &[u8; SIGNATURE_BYTES],
            _pubkey: &[u8; PUBLIC_KEY_BYTES],
        ) -> VerificationResult {
            if msg == self.0 {
                VerificationResult::Valid
            } else {
                VerificationResult::Invalid
            }
        }
    }

    fn full() -> SigFile {
        SigFile {
            pubkey1: PUBKEY1,
            signature1: [0xCD; SIGNATURE_BYTES],
            pubkey2: PUBKEY2,
            signature2: [0xEF; SIGNATURE_BYTES],
        }
    }

    fn serialized(sig_file: &SigFile) -> [u8; SigFile::SIZE] {
        let mut buf = [0; SigFile::SIZE];
        sig_file.serialize(&mut buf);
        buf
    }

    #[test]
    fn round_trip() {
        let mut buf = serialized(&full());
        assert_eq!(SigFile::parse(&buf).unwrap(), full());
        assert_eq!(
            SigFileRef::parse(&buf[..SigFile::SIZE - 1]).err(),
            Some(Error::InvalidSize)
        );
        buf[0] ^= 1;
        assert_eq!(SigFileRef::parse(&buf).err(), Some(Error::InvalidMagic));
    }

    #[test]
    fn parse_rejects_inconsistent_slots() {
        let parse = |sig_file: &SigFile| SigFileRef::parse(&serialized(sig_file)).err();
        assert_eq!(parse(&SigFile::default()), Some(Error::NoSignature));
        let mut sig_file = full();
        sig_file.signature1 = [0; SIGNATURE_BYTES];
        assert_eq!(parse(&sig_file), Some(Error::InvalidPubkey1));
        let mut sig_file = full();
        sig_file.signature2 = [0; SIGNATURE_BYTES];
        assert_eq!(parse(&sig_file), Some(Error::InvalidPubkey2));
    }

    #[test]
    fn verification() {
        let digest = [0x42; 32];
        let verify = |sig_file: &SigFile, known: &[[u8; PUBLIC_KEY_BYTES]]| {
            SigFileRef::parse(&serialized(sig_file))
                .unwrap()
                .verify(digest, known, &VerifyMsg(digest))
                .err()
        };
        assert_eq!(verify(&full(), &[]), None);
        assert_eq!(verify(&full(), &[PUBKEY1, PUBKEY2]), None);
        assert_eq!(verify(&full(), &[PUBKEY2]), Some(Error::UnknownPubkey1));
        assert_eq!(verify(&full(), &[PUBKEY1]), Some(Error::UnknownPubkey2));

        let mut developer = full();
        developer.pubkey1 = [0; PUBLIC_KEY_BYTES];
        developer.signature1 = [0; SIGNATURE_BYTES];
        assert_eq!(verify(&developer, &[PUBKEY1]), None);

        assert_eq!(
            SigFileRef::parse(&serialized(&full()))
                .unwrap()
                .verify(digest, &[], &VerifyMsg([0; 32]))
                .err(),
            Some(Error::InvalidSignature1)
        );
    }

    #[test]
    fn slots() {
        let digest = [0x42; 32];
        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Trusted, &Sign(PUBKEY1), digest)
            .unwrap();
        assert_eq!(
            sig_file.add_signature(Signer::Trusted, &Sign(PUBKEY1), digest),
            Err(Error::PubkeyAlreadyUsed)
        );
        sig_file
            .add_signature(Signer::Trusted, &Sign(PUBKEY2), digest)
            .unwrap();
        assert_eq!((sig_file.pubkey1, sig_file.pubkey2), (PUBKEY1, PUBKEY2));
        assert_eq!(
            sig_file.add_signature(Signer::Trusted, &Sign([0x55; PUBLIC_KEY_BYTES]), digest),
            Err(Error::SlotsFull)
        );

        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Developer, &Sign(PUBKEY2), digest)
            .unwrap();
        assert!(is_zero(&sig_file.signature1));
        assert_eq!(sig_file.pubkey2, PUBKEY2);

        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Trusted, &Sign(PUBKEY1), digest)
            .unwrap();
        assert_eq!(
            sig_file.add_signature(Signer::Developer, &Sign(PUBKEY2), digest),
            Err(Error::SlotsFull)
        );
    }
}
