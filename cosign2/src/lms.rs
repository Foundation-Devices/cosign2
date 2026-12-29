//! LMS signatures (RFC 8554) kept in a file of their own next to the signed file, `<file>.sig`.
//!
//! They sign [`Header::digest`](crate::Header::digest), the digest the ECDSA signatures sign, so a
//! signer makes both signatures at once and the signed file stays unchanged. Keys are
//! `LMS_SHA256_M32_H15` with `LMOTS_SHA256_N32_W4`.

use zerocopy::{
    byteorder::{BigEndian, U16, U32},
    FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned,
};

use crate::{is_zero, Sha256, Signer, Trust, VerificationResult};

/// Extension added to the signed file's name to name its signature file.
pub const FILE_EXTENSION: &str = "sig";

const MAGIC: [u8; 4] = *b"LMS1";

const LMS_SHA256_M32_H15: u32 = 7;
const LMOTS_SHA256_N32_W4: u32 = 3;
const N: usize = 32;
const H: usize = 15;
// Winternitz parameter 4: P chains of up to 15 hashes, the last 3 for the checksum (RFC 8554
// appendix B).
const P: usize = 67;
const CHECKSUM_SHIFT: u32 = 4;
const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

/// LMS public key (RFC 8554 section 5.3).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned,
)]
#[repr(C)]
pub struct PublicKey {
    lms_type: U32<BigEndian>,
    ots_type: U32<BigEndian>,
    id: [u8; 16],
    root: [u8; N],
}

/// LMS signature (RFC 8554 section 5.4), with its LM-OTS signature (section 4.5) inline.
#[derive(Debug, Clone, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct Signature {
    q: U32<BigEndian>,
    ots_type: U32<BigEndian>,
    c: [u8; N],
    y: [[u8; N]; P],
    lms_type: U32<BigEndian>,
    path: [[u8; N]; H],
}

// The lengths RFC 8554 gives for these parameters, so the layouts can't drift from it.
const _: () = assert!(size_of::<PublicKey>() == 24 + N);
const _: () = assert!(size_of::<Signature>() == 12 + N * (P + 1) + N * H);

// The hash inputs of RFC 8554 algorithms 4b and 6a.

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct MessageHashInput {
    id: [u8; 16],
    q: U32<BigEndian>,
    d_mesg: U16<BigEndian>,
    c: [u8; N],
    message: [u8; 32],
}

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct MessageDigits {
    q: [u8; N],
    checksum: U16<BigEndian>,
}

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct ChainHashInput {
    id: [u8; 16],
    q: U32<BigEndian>,
    i: U16<BigEndian>,
    j: u8,
    tmp: [u8; N],
}

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct OtsPublicKeyHashInput {
    id: [u8; 16],
    q: U32<BigEndian>,
    d_pblc: U16<BigEndian>,
    z: [[u8; N]; P],
}

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct LeafHashInput {
    id: [u8; 16],
    r: U32<BigEndian>,
    d_leaf: U16<BigEndian>,
    ots_public_key: [u8; N],
}

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct InteriorHashInput {
    id: [u8; 16],
    r: U32<BigEndian>,
    d_intr: U16<BigEndian>,
    left: [u8; N],
    right: [u8; N],
}

/// Verify an LMS signature over a 32-byte message (RFC 8554 algorithms 4b and 6a).
pub fn verify_lms(
    message: [u8; 32],
    signature: &Signature,
    pubkey: &PublicKey,
    sha: &impl Sha256,
) -> VerificationResult {
    let q = signature.q.get();
    if pubkey.lms_type.get() != LMS_SHA256_M32_H15
        || pubkey.ots_type.get() != LMOTS_SHA256_N32_W4
        || signature.lms_type.get() != LMS_SHA256_M32_H15
        || signature.ots_type.get() != LMOTS_SHA256_N32_W4
        || q >= 1 << H
    {
        return VerificationResult::Invalid;
    }

    let id = pubkey.id;
    let digits = message_digits(id, q, signature.c, message, sha);
    let z = core::array::from_fn(|i| {
        chain(
            id,
            q,
            i,
            signature.y[i],
            coef(digits.as_bytes(), i)..15,
            sha,
        )
    });
    let mut node = (1 << H) + q;
    let mut tmp = leaf(id, q, &z, sha);
    for sibling in &signature.path {
        let (left, right) = if node % 2 == 1 {
            (*sibling, tmp)
        } else {
            (tmp, *sibling)
        };
        node /= 2;
        tmp = interior(id, node, left, right, sha);
    }
    if tmp == pubkey.root {
        VerificationResult::Valid
    } else {
        VerificationResult::Invalid
    }
}

impl Signature {
    /// The index of the one-time key that made this signature.
    pub fn index(&self) -> u32 {
        self.q.get()
    }
}

/// The Merkle tree of an LMS key's one-time public keys. It holds nothing secret, so a signer can
/// store it as is and derive the seed again at each use.
///
/// It is 2 MiB: borrow a stored one with `ref_from_bytes` rather than copying it to the stack.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct Tree {
    // Node `r` at index `r`: the root at 1, the leaves from `LEAVES` on. Index 0 is unused.
    nodes: [[u8; N]; 2 << H],
}

impl Tree {
    /// The number of leaves, one for each one-time key.
    pub const LEAVES: u32 = 1 << H;
    /// The end of the node numbers, which start at 1.
    pub const NODES: u32 = 2 << H;

    /// Compute node `r` of the key of `id` and `seed`, so that a caller can spread the generation
    /// over many short calls. A leaf takes about a thousand hashes, an interior node only one.
    ///
    /// Call it once for each `r` from `NODES - 1` down to 1, with the same `id` and `seed`. The
    /// tree is unfinished until node 1, the root, is computed. Any other order gives a wrong tree
    /// that still has a root, whose signatures don't verify.
    ///
    /// # Panics
    ///
    /// If `r` is 0 or is not below `NODES`.
    pub fn generate_node(&mut self, r: u32, id: [u8; 16], seed: &[u8; N], sha: &impl Sha256) {
        assert!((1..Self::NODES).contains(&r), "no such LMS tree node");
        // Without a root, the tree counts as unfinished, even if it held another key before.
        self.nodes[1] = [0; N];
        self.nodes[r as usize] = if r >= Self::LEAVES {
            let q = r - Self::LEAVES;
            let z =
                core::array::from_fn(|i| chain(id, q, i, secret(id, seed, q, i, sha), 0..15, sha));
            leaf(id, q, &z, sha)
        } else {
            let left = self.nodes[2 * r as usize];
            let right = self.nodes[2 * r as usize + 1];
            interior(id, r, left, right, sha)
        };
    }

    /// The public key of the key `id` this tree was generated for, or `None` if the tree is
    /// unfinished.
    pub fn public_key(&self, id: [u8; 16]) -> Option<PublicKey> {
        self.is_finished().then(|| public_key(id, self.nodes[1]))
    }

    /// Sign `message` with one-time key `q` and the random `c` (RFC 8554 algorithms 3 and 5), or
    /// return `None` if the tree is unfinished or `q` is not below `LEAVES`.
    ///
    /// `id` and `seed` must be those the tree was generated for, otherwise the signature doesn't
    /// verify.
    ///
    /// # Security
    ///
    /// The caller must never use the same `q` twice for a given `id` and `seed`: two messages
    /// signed with one one-time key let anyone forge signatures. The next `q` must be saved before
    /// the signature is released, and must never go back, for example when a backup is restored.
    pub fn sign(
        &self,
        q: u32,
        id: [u8; 16],
        seed: &[u8; N],
        message: [u8; 32],
        c: [u8; N],
        sha: &impl Sha256,
    ) -> Option<Signature> {
        if q >= Self::LEAVES || !self.is_finished() {
            return None;
        }
        let digits = message_digits(id, q, c, message, sha);
        let y = core::array::from_fn(|i| {
            let digit = coef(digits.as_bytes(), i);
            chain(id, q, i, secret(id, seed, q, i, sha), 0..digit, sha)
        });
        let mut node = (Self::LEAVES + q) as usize;
        let path = core::array::from_fn(|_| {
            let sibling = self.nodes[node ^ 1];
            node /= 2;
            sibling
        });
        Some(Signature {
            q: q.into(),
            ots_type: LMOTS_SHA256_N32_W4.into(),
            c,
            y,
            lms_type: LMS_SHA256_M32_H15.into(),
            path,
        })
    }

    fn is_finished(&self) -> bool {
        self.nodes[1] != [0; N]
    }
}

/// LMS private key: the identifier and seed its one-time keys derive from (RFC 8554 appendix A),
/// the index of the next one to use, and the Merkle tree of their public keys.
///
/// A signer that keeps these parts separately uses [`Tree`] alone.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct PrivateKey {
    q: U32<BigEndian>,
    id: [u8; 16],
    seed: [u8; N],
    tree: Tree,
}

impl PrivateKey {
    /// Turn a zeroed key into the key of `id` and `seed`, which hashes some 35 million times.
    /// [`Tree::generate_node`] does the same work in short calls.
    pub fn generate(&mut self, id: [u8; 16], seed: [u8; N], sha: &impl Sha256) {
        self.id = id;
        self.seed = seed;
        for r in (1..Tree::NODES).rev() {
            self.tree.generate_node(r, id, &self.seed, sha);
        }
    }

    pub fn public_key(&self) -> PublicKey {
        public_key(self.id, self.tree.nodes[1])
    }

    /// Sign `message` with the next one-time key and the random `c` (RFC 8554 algorithms 3 and 5),
    /// or return `None` once they are all spent or if the key was never generated. The key must be
    /// saved before the signature is released, so that no one-time key ever signs twice.
    pub fn sign(&mut self, message: [u8; 32], c: [u8; N], sha: &impl Sha256) -> Option<Signature> {
        let q = self.q.get();
        let signature = self.tree.sign(q, self.id, &self.seed, message, c, sha)?;
        self.q = (q + 1).into();
        Some(signature)
    }
}

fn public_key(id: [u8; 16], root: [u8; N]) -> PublicKey {
    PublicKey {
        lms_type: LMS_SHA256_M32_H15.into(),
        ots_type: LMOTS_SHA256_N32_W4.into(),
        id,
        root,
    }
}

/// The start of hash chain `i` of one-time key `q`, `x_q[i]`, whose hash input is a chain
/// step's with `j` = 0xff (RFC 8554 appendix A).
fn secret(id: [u8; 16], seed: &[u8; N], q: u32, i: usize, sha: &impl Sha256) -> [u8; N] {
    let input = ChainHashInput {
        id,
        q: q.into(),
        i: (i as u16).into(),
        j: 0xff,
        tmp: *seed,
    };
    sha.hash(input.as_bytes())
}

/// The digits a one-time signature encodes: the message hash and its checksum.
fn message_digits(
    id: [u8; 16],
    q: u32,
    c: [u8; N],
    message: [u8; 32],
    sha: &impl Sha256,
) -> MessageDigits {
    let input = MessageHashInput {
        id,
        q: q.into(),
        d_mesg: D_MESG.into(),
        c,
        message,
    };
    let q_hash = sha.hash(input.as_bytes());
    let checksum: u16 = (0..N * 2).map(|i| 15 - u16::from(coef(&q_hash, i))).sum();
    MessageDigits {
        q: q_hash,
        checksum: (checksum << CHECKSUM_SHIFT).into(),
    }
}

/// Steps `steps` of hash chain `i` of one-time key `q`, from `tmp`.
fn chain(
    id: [u8; 16],
    q: u32,
    i: usize,
    tmp: [u8; N],
    steps: core::ops::Range<u8>,
    sha: &impl Sha256,
) -> [u8; N] {
    let mut input = ChainHashInput {
        id,
        q: q.into(),
        i: (i as u16).into(),
        j: 0,
        tmp,
    };
    for j in steps {
        input.j = j;
        input.tmp = sha.hash(input.as_bytes());
    }
    input.tmp
}

/// The tree leaf of one-time key `q`, from the ends `z` of its hash chains.
fn leaf(id: [u8; 16], q: u32, z: &[[u8; N]; P], sha: &impl Sha256) -> [u8; N] {
    let ots_public_key = OtsPublicKeyHashInput {
        id,
        q: q.into(),
        d_pblc: D_PBLC.into(),
        z: *z,
    };
    let input = LeafHashInput {
        id,
        r: ((1 << H) + q).into(),
        d_leaf: D_LEAF.into(),
        ots_public_key: sha.hash(ots_public_key.as_bytes()),
    };
    sha.hash(input.as_bytes())
}

fn interior(id: [u8; 16], r: u32, left: [u8; N], right: [u8; N], sha: &impl Sha256) -> [u8; N] {
    let input = InteriorHashInput {
        id,
        r: r.into(),
        d_intr: D_INTR.into(),
        left,
        right,
    };
    sha.hash(input.as_bytes())
}

/// The `i`th base-16 digit of `bytes` (RFC 8554 section 3.1.3, `coef(S, i, 4)`).
fn coef(bytes: &[u8], i: usize) -> u8 {
    (bytes[i / 2] >> (4 * (1 - i % 2))) & 0xf
}

/// Signature file contents: two slots that follow the rules of the two ECDSA slots.
#[derive(Debug, Clone, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct SigFile {
    magic: [u8; 4],
    pubkey1: PublicKey,
    signature1: Signature,
    pubkey2: PublicKey,
    signature2: Signature,
}

impl Default for SigFile {
    fn default() -> Self {
        Self {
            magic: MAGIC,
            ..Self::new_zeroed()
        }
    }
}

impl SigFile {
    pub const SIZE: usize = size_of::<Self>();

    /// Parse a signature file and verify its signatures over `digest`, the
    /// [`Header::digest`](crate::Header::digest) of the signed file.
    ///
    /// Like [`Header::parse`](crate::Header::parse), it checks the signers against
    /// `known_signers` and reports their [`Trust`]. If `known_signers` is empty, any signer is
    /// accepted.
    pub fn parse<'a>(
        data: &'a [u8],
        digest: [u8; 32],
        known_signers: &[PublicKey],
        sha: &impl Sha256,
    ) -> Result<(&'a Self, Trust), Error> {
        let sig_file = Self::ref_from_bytes(data).map_err(|_| Error::InvalidSize)?;
        if sig_file.magic != MAGIC {
            return Err(Error::InvalidMagic);
        }
        let signed1 = !is_zero(&sig_file.signature1);
        let signed2 = !is_zero(&sig_file.signature2);
        if !signed1 && !signed2 {
            return Err(Error::NoSignature);
        }
        if !signed1 && !is_zero(&sig_file.pubkey1) {
            return Err(Error::InvalidPubkey1);
        }
        if !signed2 && !is_zero(&sig_file.pubkey2) {
            return Err(Error::InvalidPubkey2);
        }

        let known = |pubkey| known_signers.is_empty() || known_signers.contains(pubkey);
        let valid = |signature, pubkey| {
            verify_lms(digest, signature, pubkey, sha) == VerificationResult::Valid
        };
        if signed1 {
            if !known(&sig_file.pubkey1) {
                return Err(Error::UnknownPubkey1);
            }
            if !valid(&sig_file.signature1, &sig_file.pubkey1) {
                return Err(Error::InvalidSignature1);
            }
        }
        if signed2 {
            // A developer signature alone may come from any key, like an ECDSA one.
            if signed1 && !known(&sig_file.pubkey2) {
                return Err(Error::UnknownPubkey2);
            }
            if !valid(&sig_file.signature2, &sig_file.pubkey2) {
                return Err(Error::InvalidSignature2);
            }
        }
        let trust = crate::trust(&sig_file.pubkey1, &sig_file.pubkey2, known_signers)
            .ok_or(Error::BrokenSignatures)?;
        Ok((sig_file, trust))
    }

    /// Fill the slot `signer` uses with `pubkey` and the signature `sign` makes: a trusted key
    /// takes the first empty slot, a developer key takes the second slot and leaves the first one
    /// empty. `sign` is only called once the slot is known, so a full file spends no one-time key.
    pub fn add_signature<E: From<Error>>(
        &mut self,
        signer: Signer,
        pubkey: PublicKey,
        sign: impl FnOnce() -> Result<Signature, E>,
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

    pub fn pubkey1(&self) -> &PublicKey {
        &self.pubkey1
    }

    pub fn pubkey2(&self) -> &PublicKey {
        &self.pubkey2
    }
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
    BrokenSignatures,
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
            Self::BrokenSignatures => write!(f, "broken LMS signatures scheme"),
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
        (*digest, SigFile::read_from_bytes(sig_file).unwrap())
    }

    fn parse(digest: [u8; 32], sig_file: &SigFile, known: &[PublicKey]) -> Result<Trust, Error> {
        SigFile::parse(sig_file.as_bytes(), digest, known, &Sha256).map(|(_, trust)| trust)
    }

    #[test]
    fn parse_rejects_wrong_size_and_magic() {
        let (digest, _) = vector();
        let parse = |data: &[u8]| SigFile::parse(data, digest, &[], &Sha256).err();
        let mut buf = *VECTOR.last_chunk::<{ SigFile::SIZE }>().unwrap();
        assert_eq!(parse(&buf), None);
        assert_eq!(parse(&buf[..SigFile::SIZE - 1]), Some(Error::InvalidSize));
        buf[0] ^= 1;
        assert_eq!(parse(&buf), Some(Error::InvalidMagic));
    }

    #[test]
    fn parse_rejects_inconsistent_slots() {
        let (digest, sig_file) = vector();
        assert_eq!(
            parse(digest, &SigFile::default(), &[]),
            Err(Error::NoSignature)
        );
        let mut no_signature1 = sig_file.clone();
        no_signature1.signature1 = Signature::new_zeroed();
        assert_eq!(
            parse(digest, &no_signature1, &[]),
            Err(Error::InvalidPubkey1)
        );
        let mut no_signature2 = sig_file;
        no_signature2.signature2 = Signature::new_zeroed();
        assert_eq!(
            parse(digest, &no_signature2, &[]),
            Err(Error::InvalidPubkey2)
        );
    }

    #[test]
    fn verification() {
        let (digest, sig_file) = vector();
        let (pubkey1, pubkey2) = (sig_file.pubkey1, sig_file.pubkey2);
        assert_eq!(parse(digest, &sig_file, &[]), Ok(Trust::Disabled));
        assert_eq!(
            parse(digest, &sig_file, &[pubkey1, pubkey2]),
            Ok(Trust::FullyTrusted)
        );
        assert_eq!(
            parse(digest, &sig_file, &[pubkey2]),
            Err(Error::UnknownPubkey1)
        );
        assert_eq!(
            parse(digest, &sig_file, &[pubkey1]),
            Err(Error::UnknownPubkey2)
        );

        let mut developer = sig_file.clone();
        developer.pubkey1 = PublicKey::new_zeroed();
        developer.signature1 = Signature::new_zeroed();
        assert_eq!(parse(digest, &developer, &[pubkey1]), Ok(Trust::ThirdParty));
        assert_eq!(
            parse(digest, &developer, &[pubkey2]),
            Err(Error::BrokenSignatures)
        );

        let mut swapped = sig_file.clone();
        swapped.pubkey2 = pubkey1;
        assert_eq!(parse(digest, &swapped, &[]), Err(Error::InvalidSignature2));
        assert_eq!(
            parse([0x42; 32], &sig_file, &[]),
            Err(Error::InvalidSignature1)
        );
    }

    #[test]
    fn verify_lms_rejects_any_changed_byte() {
        let (digest, sig_file) = vector();
        let valid = |signature: &Signature, pubkey: &PublicKey| {
            verify_lms(digest, signature, pubkey, &Sha256) == VerificationResult::Valid
        };
        assert!(valid(&sig_file.signature1, &sig_file.pubkey1));
        for i in 0..size_of::<Signature>() {
            let mut signature = sig_file.signature1.clone();
            signature.as_mut_bytes()[i] ^= 1;
            assert!(!valid(&signature, &sig_file.pubkey1), "signature byte {i}");
        }
        for i in 0..size_of::<PublicKey>() {
            let mut pubkey = sig_file.pubkey1;
            pubkey.as_mut_bytes()[i] ^= 1;
            assert!(!valid(&sig_file.signature1, &pubkey), "pubkey byte {i}");
        }
        let mut signature = sig_file.signature1.clone();
        signature.q = U32::new(1 << H);
        assert!(!valid(&signature, &sig_file.pubkey1));
    }

    #[test]
    fn signatures_verify_from_first_to_last_one_time_key() {
        extern crate std;
        let mut bytes = std::vec![0; size_of::<PrivateKey>()];
        let key = PrivateKey::mut_from_bytes(&mut bytes).unwrap();
        key.generate([0x11; 16], [0x22; N], &Sha256);
        let pubkey = key.public_key();
        let verify = |key: &mut PrivateKey, q: u32| {
            let signature = key.sign([q as u8; 32], [0x33; N], &Sha256).unwrap();
            assert_eq!(signature.q.get(), q);
            assert_eq!(
                verify_lms([q as u8; 32], &signature, &pubkey, &Sha256),
                VerificationResult::Valid
            );
        };
        verify(key, 0);
        verify(key, 1);
        key.q = U32::new((1 << H) - 1);
        verify(key, (1 << H) - 1);
        assert!(key.sign([0; 32], [0x33; N], &Sha256).is_none());

        // The tree alone signs like the key, once it is finished.
        let (id, seed) = ([0x11; 16], [0x22; N]);
        let mut bytes = key.tree.as_bytes().to_vec();
        let tree = Tree::mut_from_bytes(&mut bytes).unwrap();
        let sign = |tree: &Tree, q| tree.sign(q, id, &seed, [0x44; 32], [0x33; N], &Sha256);
        key.q = U32::new(1234);
        let signature = key.sign([0x44; 32], [0x33; N], &Sha256);
        assert_eq!(signature.as_ref().unwrap().index(), 1234);
        assert_eq!(sign(tree, 1234), signature);
        assert_eq!(tree.public_key(id), Some(pubkey));
        assert_eq!(sign(tree, Tree::LEAVES), None);

        // Computing any other node again makes it unfinished until the root is computed.
        for r in [Tree::NODES - 1, 2] {
            tree.generate_node(r, id, &seed, &Sha256);
            assert_eq!(tree.public_key(id), None);
            assert_eq!(sign(tree, 1234), None);
        }
        tree.generate_node(1, id, &seed, &Sha256);
        assert!(tree.as_bytes() == key.tree.as_bytes());
    }

    #[test]
    fn ungenerated_key_does_not_sign() {
        extern crate std;
        let mut bytes = std::vec![0; size_of::<PrivateKey>()];
        let key = PrivateKey::mut_from_bytes(&mut bytes).unwrap();
        assert!(key.sign([0; 32], [0x33; N], &Sha256).is_none());
        assert_eq!(key.q.get(), 0);
        assert_eq!(key.tree.public_key([0; 16]), None);
    }

    #[test]
    fn slots() {
        let pubkey =
            |byte: u8| PublicKey::read_from_bytes(&[byte; size_of::<PublicKey>()]).unwrap();
        let (pubkey1, pubkey2) = (pubkey(0xAB), pubkey(0xBC));
        let sign =
            || Ok::<_, Error>(Signature::read_from_bytes(&[0xCD; size_of::<Signature>()]).unwrap());
        let unused = || -> Result<_, Error> { panic!("spent a one-time key") };

        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Trusted, pubkey1, sign)
            .unwrap();
        assert_eq!(
            sig_file.add_signature(Signer::Trusted, pubkey1, unused),
            Err(Error::PubkeyAlreadyUsed)
        );
        sig_file
            .add_signature(Signer::Trusted, pubkey2, sign)
            .unwrap();
        assert_eq!((sig_file.pubkey1, sig_file.pubkey2), (pubkey1, pubkey2));
        assert_eq!(
            sig_file.add_signature(Signer::Trusted, pubkey(0x55), unused),
            Err(Error::SlotsFull)
        );

        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Developer, pubkey2, sign)
            .unwrap();
        assert!(is_zero(&sig_file.signature1));
        assert_eq!(sig_file.pubkey2, pubkey2);

        let mut sig_file = SigFile::default();
        sig_file
            .add_signature(Signer::Trusted, pubkey1, sign)
            .unwrap();
        assert_eq!(
            sig_file.add_signature(Signer::Developer, pubkey2, unused),
            Err(Error::SlotsFull)
        );
    }
}
