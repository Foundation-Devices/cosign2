//! LMS signatures (RFC 8554) kept in a file of their own next to the signed file, `<file>.sig`.
//!
//! They sign [`Header::digest`](crate::Header::digest), the digest the ECDSA signatures sign, so a
//! signer makes both signatures at once and the signed file stays unchanged. Keys are
//! `LMS_SHA256_M32_H15` with `LMOTS_SHA256_N32_W4`.

use crate::{Sha256, Signer, VerificationResult};

/// Extension added to the signed file's name to name its signature file.
pub const FILE_EXTENSION: &str = "sig";

/// `type || otstype || I || T[1]`.
pub const PUBLIC_KEY_BYTES: usize = 4 + 4 + ID_BYTES + N;
/// `q || otstype || C || y[0..P] || type || path[0..H]`.
pub const SIGNATURE_BYTES: usize = 4 + 4 + N + P * N + 4 + H * N;

const MAGIC: [u8; 4] = *b"LMS1";

const LMS_SHA256_M32_H15: [u8; 4] = 7u32.to_be_bytes();
const LMOTS_SHA256_N32_W4: [u8; 4] = 3u32.to_be_bytes();
const N: usize = 32;
const ID_BYTES: usize = 16;
const H: usize = 15;
// Winternitz parameter 4: P chains of up to 15 hashes, the last 3 for the checksum (RFC 8554
// appendix B).
const P: usize = 67;
const CHECKSUM_SHIFT: u32 = 4;
const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];

/// Verify an LMS signature over a 32-byte message (RFC 8554 algorithms 4b and 6a).
pub fn verify_lms(
    msg: [u8; 32],
    signature: &[u8; SIGNATURE_BYTES],
    pubkey: &[u8; PUBLIC_KEY_BYTES],
    sha: &impl Sha256,
) -> VerificationResult {
    let (key_types, pubkey) = pubkey.split_at(8);
    let (id, root) = pubkey.split_at(ID_BYTES);
    let (q, signature) = signature.split_at(4);
    let (ots_type, signature) = signature.split_at(4);
    let (c, signature) = signature.split_at(N);
    let (y, signature) = signature.split_at(P * N);
    let (lms_type, path) = signature.split_at(4);
    let q = u32::from_be_bytes(q.try_into().unwrap());
    if key_types[..4] != LMS_SHA256_M32_H15
        || key_types[4..] != LMOTS_SHA256_N32_W4
        || lms_type != LMS_SHA256_M32_H15
        || ots_type != LMOTS_SHA256_N32_W4
        || q >= 1 << H
    {
        return VerificationResult::Invalid;
    }

    // I || u32str(q) || D_PBLC || z[0..P], filled with I || u32str(q) || D_MESG || C || message
    // first to hash Q.
    let mut buf = [0; ID_BYTES + 4 + 2 + P * N];
    buf[..ID_BYTES].copy_from_slice(id);
    buf[ID_BYTES..ID_BYTES + 4].copy_from_slice(&q.to_be_bytes());
    let mut chain = [0; ID_BYTES + 4 + 2 + 1 + N];
    chain[..ID_BYTES + 4].copy_from_slice(&buf[..ID_BYTES + 4]);
    buf[ID_BYTES + 4..ID_BYTES + 6].copy_from_slice(&D_MESG);
    buf[ID_BYTES + 6..ID_BYTES + 6 + N].copy_from_slice(c);
    buf[ID_BYTES + 6 + N..ID_BYTES + 6 + 2 * N].copy_from_slice(&msg);
    let mut digits = [0; N + 2];
    digits[..N].copy_from_slice(&sha.hash(&buf[..ID_BYTES + 6 + 2 * N]));
    let digit = |digits: &[u8; N + 2], i: usize| (digits[i / 2] >> (4 * (1 - i % 2))) & 0xf;
    let checksum: u16 = (0..N * 2).map(|i| 15 - u16::from(digit(&digits, i))).sum();
    digits[N..].copy_from_slice(&(checksum << CHECKSUM_SHIFT).to_be_bytes());

    let z = buf[ID_BYTES + 6..].as_chunks_mut().0;
    for (i, (y, z)) in y.as_chunks().0.iter().zip(z).enumerate() {
        *z = *y;
        chain[ID_BYTES + 4..ID_BYTES + 6].copy_from_slice(&(i as u16).to_be_bytes());
        for j in digit(&digits, i)..15 {
            chain[ID_BYTES + 6] = j;
            chain[ID_BYTES + 7..].copy_from_slice(z);
            *z = sha.hash(&chain);
        }
    }
    buf[ID_BYTES + 4..ID_BYTES + 6].copy_from_slice(&D_PBLC);
    let candidate_ots_pubkey = sha.hash(&buf);

    let mut node = (1 << H) + q;
    let mut leaf = [0; ID_BYTES + 4 + 2 + N];
    leaf[..ID_BYTES].copy_from_slice(id);
    leaf[ID_BYTES..ID_BYTES + 4].copy_from_slice(&node.to_be_bytes());
    leaf[ID_BYTES + 4..ID_BYTES + 6].copy_from_slice(&D_LEAF);
    leaf[ID_BYTES + 6..].copy_from_slice(&candidate_ots_pubkey);
    let mut tmp = sha.hash(&leaf);
    let mut inner = [0; ID_BYTES + 4 + 2 + 2 * N];
    inner[..ID_BYTES].copy_from_slice(id);
    inner[ID_BYTES + 4..ID_BYTES + 6].copy_from_slice(&D_INTR);
    for sibling in path.as_chunks().0 {
        let (left, right) = if node % 2 == 1 {
            (sibling, &tmp)
        } else {
            (&tmp, sibling)
        };
        node /= 2;
        inner[ID_BYTES..ID_BYTES + 4].copy_from_slice(&node.to_be_bytes());
        inner[ID_BYTES + 6..ID_BYTES + 6 + N].copy_from_slice(left);
        inner[ID_BYTES + 6 + N..].copy_from_slice(right);
        tmp = sha.hash(&inner);
    }
    if tmp == root {
        VerificationResult::Valid
    } else {
        VerificationResult::Invalid
    }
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

    /// Fill the slot `signer` uses with `pubkey` and the signature `sign` makes: a trusted key
    /// takes the first empty slot, a developer key takes the second slot and leaves the first one
    /// empty. `sign` is only called once the slot is known, so a full file spends no one-time key.
    pub fn add_signature<E: From<Error>>(
        &mut self,
        signer: Signer,
        pubkey: [u8; PUBLIC_KEY_BYTES],
        sign: impl FnOnce() -> Result<[u8; SIGNATURE_BYTES], E>,
    ) -> Result<(), E> {
        let slot1_empty = is_zero(&self.signature1);
        let (slot_pubkey, slot_signature) = match signer {
            Signer::Trusted if slot1_empty => (&mut self.pubkey1, &mut self.signature1),
            Signer::Trusted if self.pubkey1 == pubkey => {
                return Err(Error::PubkeyAlreadyUsed.into())
            }
            Signer::Developer if !slot1_empty => return Err(Error::SlotsFull.into()),
            _ if is_zero(&self.signature2) => (&mut self.pubkey2, &mut self.signature2),
            _ => return Err(Error::SlotsFull.into()),
        };
        *slot_signature = sign()?;
        *slot_pubkey = pubkey;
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

/// Signature file borrowed from where it was loaded, so verifying it copies none of it.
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
        sha: &impl Sha256,
    ) -> Result<(), Error> {
        let trusted = !is_zero(self.signature1);
        if trusted {
            if !known_signers.is_empty() && !known_signers.contains(self.pubkey1) {
                return Err(Error::UnknownPubkey1);
            }
            if verify_lms(digest, self.signature1, self.pubkey1, sha) != VerificationResult::Valid {
                return Err(Error::InvalidSignature1);
            }
        }
        if !is_zero(self.signature2) {
            // A developer signature alone may come from any key, like an ECDSA one.
            if trusted && !known_signers.is_empty() && !known_signers.contains(self.pubkey2) {
                return Err(Error::UnknownPubkey2);
            }
            if verify_lms(digest, self.signature2, self.pubkey2, sha) != VerificationResult::Valid {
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

// Comparing against a `[0; N]` literal stores that literal in rodata, kilobytes for LMS slots.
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
            Self::InvalidSize => write!(f, "LMS signature file has the wrong size"),
            Self::InvalidMagic => write!(f, "LMS signature file has the wrong magic"),
            Self::NoSignature => write!(f, "LMS signature file holds no signature"),
            Self::InvalidPubkey1 => write!(f, "LMS pubkey1 set without signature1"),
            Self::InvalidPubkey2 => write!(f, "LMS pubkey2 set without signature2"),
            Self::UnknownPubkey1 => write!(f, "unknown LMS pubkey1"),
            Self::UnknownPubkey2 => write!(f, "unknown LMS pubkey2"),
            Self::InvalidSignature1 => write!(f, "invalid LMS signature1"),
            Self::InvalidSignature2 => write!(f, "invalid LMS signature2"),
            Self::PubkeyAlreadyUsed => {
                write!(f, "attempting to sign with the same LMS pubkey twice")
            }
            Self::SlotsFull => write!(f, "no LMS signature slot left for this signer"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A digest, then a signature file over it, signed with two `hbs-lms` keys.
    const VECTOR: &[u8; 32 + SigFile::SIZE] = include_bytes!("lms_test_vector.bin");

    struct Sha256;

    impl crate::Sha256 for Sha256 {
        fn hash(&self, data: &[u8]) -> [u8; 32] {
            <sha2::Sha256 as sha2::Digest>::digest(data).into()
        }
    }

    fn vector() -> ([u8; 32], SigFile) {
        let (digest, sig_file) = VECTOR.split_first_chunk().unwrap();
        (*digest, SigFile::parse(sig_file).unwrap())
    }

    fn serialized(sig_file: &SigFile) -> [u8; SigFile::SIZE] {
        let mut buf = [0; SigFile::SIZE];
        sig_file.serialize(&mut buf);
        buf
    }

    fn verify(
        digest: [u8; 32],
        sig_file: &SigFile,
        known: &[[u8; PUBLIC_KEY_BYTES]],
    ) -> Option<Error> {
        SigFileRef::parse(&serialized(sig_file))
            .unwrap()
            .verify(digest, known, &Sha256)
            .err()
    }

    #[test]
    fn round_trip() {
        let mut buf = *VECTOR.last_chunk::<{ SigFile::SIZE }>().unwrap();
        assert_eq!(serialized(&vector().1), buf);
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
        let mut sig_file = vector().1;
        sig_file.signature1 = [0; SIGNATURE_BYTES];
        assert_eq!(parse(&sig_file), Some(Error::InvalidPubkey1));
        let mut sig_file = vector().1;
        sig_file.signature2 = [0; SIGNATURE_BYTES];
        assert_eq!(parse(&sig_file), Some(Error::InvalidPubkey2));
    }

    #[test]
    fn verification() {
        let (digest, sig_file) = vector();
        let (pubkey1, pubkey2) = (sig_file.pubkey1, sig_file.pubkey2);
        assert_eq!(verify(digest, &sig_file, &[]), None);
        assert_eq!(verify(digest, &sig_file, &[pubkey1, pubkey2]), None);
        assert_eq!(
            verify(digest, &sig_file, &[pubkey2]),
            Some(Error::UnknownPubkey1)
        );
        assert_eq!(
            verify(digest, &sig_file, &[pubkey1]),
            Some(Error::UnknownPubkey2)
        );

        let mut developer = sig_file.clone();
        developer.pubkey1 = [0; PUBLIC_KEY_BYTES];
        developer.signature1 = [0; SIGNATURE_BYTES];
        assert_eq!(verify(digest, &developer, &[pubkey1]), None);

        let mut swapped = sig_file.clone();
        swapped.pubkey2 = pubkey1;
        assert_eq!(
            verify(digest, &swapped, &[]),
            Some(Error::InvalidSignature2)
        );
        assert_eq!(
            verify([0x42; 32], &sig_file, &[]),
            Some(Error::InvalidSignature1)
        );
    }

    #[test]
    fn verify_lms_rejects_any_changed_byte() {
        let (digest, sig_file) = vector();
        let valid = |signature: &[u8; SIGNATURE_BYTES], pubkey: &[u8; PUBLIC_KEY_BYTES]| {
            verify_lms(digest, signature, pubkey, &Sha256) == VerificationResult::Valid
        };
        assert!(valid(&sig_file.signature1, &sig_file.pubkey1));
        for i in 0..SIGNATURE_BYTES {
            let mut signature = sig_file.signature1;
            signature[i] ^= 1;
            assert!(!valid(&signature, &sig_file.pubkey1), "signature byte {i}");
        }
        for i in 0..PUBLIC_KEY_BYTES {
            let mut pubkey = sig_file.pubkey1;
            pubkey[i] ^= 1;
            assert!(!valid(&sig_file.signature1, &pubkey), "pubkey byte {i}");
        }
        let mut signature = sig_file.signature1;
        signature[..4].copy_from_slice(&(1u32 << H).to_be_bytes());
        assert!(!valid(&signature, &sig_file.pubkey1));
    }

    #[test]
    fn slots() {
        const PUBKEY1: [u8; PUBLIC_KEY_BYTES] = [0xAB; PUBLIC_KEY_BYTES];
        const PUBKEY2: [u8; PUBLIC_KEY_BYTES] = [0xBC; PUBLIC_KEY_BYTES];
        let sign = || Ok::<_, Error>([0xCD; SIGNATURE_BYTES]);
        let unused = || -> Result<_, Error> { panic!("spent a one-time key") };

        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Trusted, PUBKEY1, sign)
            .unwrap();
        assert_eq!(
            sig_file.add_signature(Signer::Trusted, PUBKEY1, unused),
            Err(Error::PubkeyAlreadyUsed)
        );
        sig_file
            .add_signature(Signer::Trusted, PUBKEY2, sign)
            .unwrap();
        assert_eq!((sig_file.pubkey1, sig_file.pubkey2), (PUBKEY1, PUBKEY2));
        assert_eq!(
            sig_file.add_signature(Signer::Trusted, [0x55; PUBLIC_KEY_BYTES], unused),
            Err(Error::SlotsFull)
        );

        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Developer, PUBKEY2, sign)
            .unwrap();
        assert!(is_zero(&sig_file.signature1));
        assert_eq!(sig_file.pubkey2, PUBKEY2);

        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Trusted, PUBKEY1, sign)
            .unwrap();
        assert_eq!(
            sig_file.add_signature(Signer::Developer, PUBKEY2, unused),
            Err(Error::SlotsFull)
        );
    }
}
