#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "semver")]
use core::str::FromStr;

use chrono::Datelike;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Trust {
    /// only signed by a developper key
    ThirdParty,
    /// trust is disabled by the verifier
    Disabled,
    /// only signed by a key declared as trusted, but unverified yet
    Unverified,
    /// only signed by a single verified trusted key
    PartiallyTrusted,
    /// fully signed by two different verified trusted keys
    FullyTrusted,
}

#[derive(Debug, Clone)]
pub struct Header {
    magic: [u8; 4],
    timestamp: [u8; 4],
    date: [u8; 14],
    version: [u8; 20],
    bin_size: [u8; 4],
    pubkey1: [u8; 33],
    signature1: [u8; 64],
    pubkey2: [u8; 33],
    signature2: [u8; 64],
    /// First byte of the reserved padding, so a header without extended signatures keeps the
    /// digest it had before they existed.
    ext_sig_type: u8,

    /// Size of the header in bytes (not present in the header).
    size: usize,
    /// Hash of the header and binary code (not present in the header).
    hash: [u8; 32],
    /// Hash of the header and of the binary without its trailer (not present in the header).
    #[cfg(feature = "extended-signatures")]
    ext_hash: [u8; 32],
    /// Hash of the binary only (not present in the header).
    bin_hash: [u8; 32],
    /// State of trust according to included signatures (not present in the header).
    trust: Trust,
}

/// SHA-256 hash function.
pub trait Sha256 {
    fn hash(&self, data: &[u8]) -> [u8; 32];

    /// Returns the hashes of `data[..prefix_len]` and of `data`. Override it to hash the shared
    /// prefix only once.
    #[cfg(feature = "extended-signatures")]
    fn hash_with_prefix(&self, data: &[u8], prefix_len: usize) -> ([u8; 32], [u8; 32]) {
        (self.hash(&data[..prefix_len]), self.hash(data))
    }
}

#[cfg(feature = "std")]
pub trait Sha256Streaming {
    type Error;

    /// `total_len`: total length of data to hash
    /// `reader`: reader that provides the data to hash (e.g., file)
    fn hash_streaming<R: std::io::Read>(
        &self,
        total_len: usize,
        reader: R,
    ) -> Result<[u8; 32], Self::Error>;
}

/// ECDSA secp256k1 signing.
pub trait Secp256k1Sign {
    /// Sign a message on the secp256k1 curve.
    fn sign_ecdsa(&self, msg: [u8; 32]) -> [u8; 64];

    /// Get the public key used for signing.
    fn pubkey(&self) -> [u8; 33];
}

/// ECDSA secp256k1 verification.
pub trait Secp256k1Verify {
    /// Verify an ECDSA signature against the given public key.
    fn verify_ecdsa(
        &self,
        msg: [u8; 32],
        signature: [u8; 64],
        pubkey: [u8; 33],
    ) -> VerificationResult;
}

#[cfg(feature = "extended-signatures")]
pub const MLDSA65_SECRET_KEY_BYTES: usize = 4032;
#[cfg(feature = "extended-signatures")]
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
#[cfg(feature = "extended-signatures")]
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;

/// MLDSA-65 signing.
#[cfg(feature = "extended-signatures")]
pub trait Mldsa65Sign {
    /// Sign a message with MLDSA-65.
    fn sign_mldsa65(&self, msg: [u8; 32]) -> [u8; MLDSA65_SIGNATURE_BYTES];

    /// Get the public key used for signing.
    fn pubkey(&self) -> [u8; MLDSA65_PUBLIC_KEY_BYTES];
}

/// MLDSA-65 verification.
#[cfg(feature = "extended-signatures")]
pub trait Mldsa65Verify {
    /// Verify an MLDSA-65 signature against the given public key.
    fn verify_mldsa65(
        &self,
        msg: [u8; 32],
        signature: &[u8; MLDSA65_SIGNATURE_BYTES],
        pubkey: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
    ) -> VerificationResult;
}

/// Extended signature types.
#[cfg(feature = "extended-signatures")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum ExtSigType {
    None,
    MlDsa65,
}

#[cfg(feature = "extended-signatures")]
impl core::str::FromStr for ExtSigType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "ml-dsa-65" => Ok(Self::MlDsa65),
            _ => Err(Error::InvalidExtSigType),
        }
    }
}

#[cfg(feature = "extended-signatures")]
impl TryFrom<u8> for ExtSigType {
    type Error = Error;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::MlDsa65),
            _ => Err(Error::InvalidExtSigType),
        }
    }
}

#[cfg(feature = "extended-signatures")]
impl core::fmt::Display for ExtSigType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::MlDsa65 => write!(f, "ml-dsa-65"),
        }
    }
}

#[cfg(feature = "extended-signatures")]
impl ExtSigType {
    /// Get the total size of the extended signature in bytes.
    pub fn trailer_size(&self) -> usize {
        match self {
            Self::None => 0,
            Self::MlDsa65 => Mldsa65Trailer::SIZE,
        }
    }
}

/// Verification result.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u32)]
pub enum VerificationResult {
    // The values are arbitrary, but chosen to be different by more than one bit to make glitching
    // attacks more difficult.
    Valid = 0xcafebabe,
    Invalid = 0xdeadbeef,
}

/// MLDSA-65 trailer containing public keys and signatures.
#[cfg(feature = "extended-signatures")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mldsa65Trailer {
    /// First MLDSA-65 public key.
    pub ext_pubkey1: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    /// First MLDSA-65 signature.
    pub ext_signature1: [u8; MLDSA65_SIGNATURE_BYTES],
    /// Second MLDSA-65 public key.
    pub ext_pubkey2: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    /// Second MLDSA-65 signature.
    pub ext_signature2: [u8; MLDSA65_SIGNATURE_BYTES],
}

#[cfg(feature = "extended-signatures")]
impl Default for Mldsa65Trailer {
    fn default() -> Self {
        Self::new()
    }
}

// Comparing against a `[0; N]` literal stores that literal in rodata, kilobytes for ML-DSA slots.
#[cfg(feature = "extended-signatures")]
fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

#[cfg(feature = "extended-signatures")]
impl Mldsa65Trailer {
    pub const SIZE: usize = (MLDSA65_PUBLIC_KEY_BYTES + MLDSA65_SIGNATURE_BYTES) * 2;

    /// Create a new MLDSA-65 trailer with all fields set to zero.
    pub fn new() -> Self {
        Self {
            ext_pubkey1: [0; MLDSA65_PUBLIC_KEY_BYTES],
            ext_signature1: [0; MLDSA65_SIGNATURE_BYTES],
            ext_pubkey2: [0; MLDSA65_PUBLIC_KEY_BYTES],
            ext_signature2: [0; MLDSA65_SIGNATURE_BYTES],
        }
    }

    /// Sign `msg` into the slot `signer` uses, like the ECDSA slots: a trusted key takes the
    /// first empty slot, a developer key takes the second slot and leaves the first one empty.
    pub fn add_extended_signature(
        &mut self,
        signer: Signer,
        mldsa: &impl Mldsa65Sign,
        msg: [u8; 32],
    ) -> Result<(), Error> {
        let pubkey = mldsa.pubkey();
        let slot1_empty = is_zero(&self.ext_signature1);
        let (slot_pubkey, slot_signature) = match signer {
            Signer::Trusted if slot1_empty => (&mut self.ext_pubkey1, &mut self.ext_signature1),
            Signer::Trusted if self.ext_pubkey1 == pubkey => return Err(Error::PubkeyAlreadyUsed),
            Signer::Developer if !slot1_empty => return Err(Error::ExtSigSlotsFull),
            _ if is_zero(&self.ext_signature2) => (&mut self.ext_pubkey2, &mut self.ext_signature2),
            _ => return Err(Error::ExtSigSlotsFull),
        };
        *slot_pubkey = pubkey;
        *slot_signature = mldsa.sign_mldsa65(msg);
        Ok(())
    }

    /// Serialize the trailer to a byte slice.
    pub fn serialize(&self, buf: &mut [u8]) -> Result<(), Error> {
        if buf.len() < Self::SIZE {
            return Err(Error::SerializeBufferTooSmall);
        }

        let mut offset = 0;
        buf[offset..offset + MLDSA65_PUBLIC_KEY_BYTES].copy_from_slice(&self.ext_pubkey1);
        offset += MLDSA65_PUBLIC_KEY_BYTES;
        buf[offset..offset + MLDSA65_SIGNATURE_BYTES].copy_from_slice(&self.ext_signature1);
        offset += MLDSA65_SIGNATURE_BYTES;
        buf[offset..offset + MLDSA65_PUBLIC_KEY_BYTES].copy_from_slice(&self.ext_pubkey2);
        offset += MLDSA65_PUBLIC_KEY_BYTES;
        buf[offset..offset + MLDSA65_SIGNATURE_BYTES].copy_from_slice(&self.ext_signature2);

        Ok(())
    }

    /// Parse a trailer from a byte slice.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let trailer = Mldsa65TrailerRef::parse(data)?;
        Ok(Self {
            ext_pubkey1: *trailer.ext_pubkey1,
            ext_signature1: *trailer.ext_signature1,
            ext_pubkey2: *trailer.ext_pubkey2,
            ext_signature2: *trailer.ext_signature2,
        })
    }
}

/// ML-DSA-65 trailer borrowed from the signed image, so verifying it copies none of its 10 KiB.
#[cfg(feature = "extended-signatures")]
struct Mldsa65TrailerRef<'a> {
    ext_pubkey1: &'a [u8; MLDSA65_PUBLIC_KEY_BYTES],
    ext_signature1: &'a [u8; MLDSA65_SIGNATURE_BYTES],
    ext_pubkey2: &'a [u8; MLDSA65_PUBLIC_KEY_BYTES],
    ext_signature2: &'a [u8; MLDSA65_SIGNATURE_BYTES],
}

#[cfg(feature = "extended-signatures")]
impl<'a> Mldsa65TrailerRef<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let (ext_pubkey1, data) = data.split_first_chunk().ok_or(Error::ExtSigTooLong)?;
        let (ext_signature1, data) = data.split_first_chunk().ok_or(Error::ExtSigTooLong)?;
        let (ext_pubkey2, data) = data.split_first_chunk().ok_or(Error::ExtSigTooLong)?;
        let (ext_signature2, _) = data.split_first_chunk().ok_or(Error::ExtSigTooLong)?;
        Ok(Self {
            ext_pubkey1,
            ext_signature1,
            ext_pubkey2,
            ext_signature2,
        })
    }

    fn validate_fields(&self) -> Result<(), Error> {
        if is_zero(self.ext_signature1) && is_zero(self.ext_signature2) {
            return Err(Error::HeaderWithNoExtSignature);
        }
        // If a signature is zero, corresponding pubkey must also be zero.
        if is_zero(self.ext_signature1) && !is_zero(self.ext_pubkey1) {
            return Err(Error::InvalidExtPubkey1);
        }
        if is_zero(self.ext_signature2) && !is_zero(self.ext_pubkey2) {
            return Err(Error::InvalidExtPubkey2);
        }

        Ok(())
    }

    fn verify_signatures(
        &self,
        hash: [u8; 32],
        known_ext_signers: &[[u8; MLDSA65_PUBLIC_KEY_BYTES]],
        mldsa: &impl Mldsa65Verify,
    ) -> Result<(), Error> {
        if !is_zero(self.ext_signature1) {
            // Trusted scheme only
            if !known_ext_signers.is_empty() && !known_ext_signers.contains(self.ext_pubkey1) {
                return Err(Error::UnknownExtPubkey1);
            }
            if mldsa.verify_mldsa65(hash, self.ext_signature1, self.ext_pubkey1)
                != VerificationResult::Valid
            {
                return Err(Error::InvalidExtSignature1);
            }
        }
        if !is_zero(self.ext_signature2) {
            if !known_ext_signers.is_empty()
                && !known_ext_signers.contains(self.ext_pubkey2)
                && !is_zero(self.ext_signature1)
            {
                // Trusted scheme only
                return Err(Error::UnknownExtPubkey2);
            }
            if mldsa.verify_mldsa65(hash, self.ext_signature2, self.ext_pubkey2)
                != VerificationResult::Valid
            {
                return Err(Error::InvalidExtSignature2);
            }
        }
        Ok(())
    }
}

impl Header {
    /// Default size of the header in bytes.
    pub const DEFAULT_SIZE: usize = 2048;
    /// Maximum size of the header in bytes.
    pub const MAX_SIZE: usize = 4096;
    /// Minimum size of the header in bytes.
    pub const MIN_SIZE: usize = 256;

    /// Magic number.
    pub fn magic(&self) -> Magic {
        Magic(self.magic)
    }

    /// Binary timestamp in seconds since the Unix epoch.
    pub fn timestamp(&self) -> u32 {
        u32::from_le_bytes(self.timestamp)
    }

    /// Human-readable binary date.
    ///
    /// Used for displaying the binary date during device boot, where advanced
    /// date manipulation functions are not available.
    pub fn date(&self) -> &str {
        let first_zero = self
            .date
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.date.len());
        core::str::from_utf8(&self.date[..first_zero]).expect("validated")
    }

    /// Binary version.
    pub fn version(&self) -> &str {
        let first_zero = self
            .version
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.version.len());
        core::str::from_utf8(&self.version[..first_zero]).expect("validated")
    }

    /// The size of the binary.
    pub fn bin_size(&self) -> u32 {
        u32::from_le_bytes(self.bin_size)
    }

    /// Public key of the first signer.
    pub fn pubkey1(&self) -> [u8; 33] {
        self.pubkey1
    }

    /// First signature.
    pub fn signature1(&self) -> [u8; 64] {
        self.signature1
    }

    /// Public key of the second signer.
    pub fn pubkey2(&self) -> [u8; 33] {
        self.pubkey2
    }

    /// Second signature.
    pub fn signature2(&self) -> [u8; 64] {
        self.signature2
    }

    /// The type of the extended signature.
    #[cfg(feature = "extended-signatures")]
    pub fn ext_sig_type(&self) -> Result<ExtSigType, Error> {
        ExtSigType::try_from(self.ext_sig_type)
    }

    /// Sign [`ext_digest`](Header::ext_digest) into the trailer at the end of `binary`, in the
    /// slot `signer` uses, then recompute both digests.
    ///
    /// Both ECDSA slots must be empty, since the ECDSA digest covers the trailer.
    #[cfg(feature = "extended-signatures")]
    pub fn add_extended_signature(
        &mut self,
        binary: &mut [u8],
        signer: Signer,
        mldsa: &impl Mldsa65Sign,
        sha: &impl Sha256,
    ) -> Result<(), Error> {
        if self.signature1 != [0; 64] || self.signature2 != [0; 64] {
            return Err(Error::HeaderAlreadySigned);
        }
        if self.ext_sig_type()? != ExtSigType::MlDsa65 {
            return Err(Error::HeaderNoExtSig);
        }
        self.validate_fields(binary, true)?;
        let trailer_start = trailer_start(binary)?;
        let mut trailer = Mldsa65Trailer::parse(&binary[trailer_start..])?;
        trailer.add_extended_signature(signer, mldsa, self.ext_hash)?;
        trailer.serialize(&mut binary[trailer_start..])?;
        self.rehash(binary, sha)
    }

    /// Hash of the binary that this header is for, trailer included.
    ///
    /// All zeros if the header was created using
    /// [`parse_unverified`](Header::parse_unverified).
    pub fn binary_hash(&self) -> &[u8; 32] {
        &self.bin_hash
    }

    /// The digest the ECDSA signatures sign.
    ///
    /// All zeros if the header was created using
    /// [`parse_unverified`](Header::parse_unverified).
    pub fn digest(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The digest the ML-DSA signatures sign: [`digest`](Header::digest) computed over the
    /// binary without its trailer, so it doesn't depend on the ML-DSA signatures.
    ///
    /// All zeros without extended signatures, or if the header was created using
    /// [`parse_unverified`](Header::parse_unverified) or
    /// [`parse_unsigned`](Header::parse_unsigned).
    #[cfg(feature = "extended-signatures")]
    pub fn ext_digest(&self) -> &[u8; 32] {
        &self.ext_hash
    }

    /// State of trust according to included signatures.
    pub fn trust(&self) -> Trust {
        self.trust
    }
}

/// Configuration for header signing.
pub struct SignConfig<'a> {
    pub magic: Magic,
    pub version: &'a str,
    pub timestamp: u32,
    pub signer: Signer,
    pub binary: &'a [u8],
    pub header_size: usize,
}

impl Header {
    /// Create a new header without extended signatures and sign it.
    pub fn sign_new(
        config: SignConfig,
        sha: &impl Sha256,
        secp: &impl Secp256k1Sign,
    ) -> Result<Self, Error> {
        let mut header = Self::new_unsigned(
            config.magic,
            config.version,
            config.timestamp,
            config.binary,
            sha,
            config.header_size,
            0,
        )?;
        header.sign(config.signer, secp)?;
        Ok(header)
    }

    /// Sign [`digest`](Header::digest) into the slot `signer` uses: the first slot for a trusted
    /// key, which expects a second signature, or the second slot alone for a developer key.
    ///
    /// Both slots must be empty.
    pub fn sign(&mut self, signer: Signer, secp: &impl Secp256k1Sign) -> Result<(), Error> {
        if self.signature1 != [0; 64] || self.signature2 != [0; 64] {
            return Err(Error::HeaderAlreadySigned);
        }
        match signer {
            Signer::Trusted => {
                self.pubkey1 = secp.pubkey();
                self.signature1 = secp.sign_ecdsa(self.hash);
            }
            Signer::Developer => {
                self.pubkey2 = secp.pubkey();
                self.signature2 = secp.sign_ecdsa(self.hash);
                self.trust = Trust::ThirdParty;
            }
        }
        Ok(())
    }

    /// Create a new header with both signature slots empty, to be signed with
    /// [`insert_signature`](Header::insert_signature) or [`sign`](Header::sign).
    ///
    /// With extended signatures, `binary` must end with a zero-filled trailer of
    /// [`ExtSigType::trailer_size`] bytes, for
    /// [`add_extended_signature`](Header::add_extended_signature) to fill before any ECDSA
    /// signature.
    pub fn new_unsigned(
        magic: Magic,
        version: &str,
        timestamp: u32,
        binary: &[u8],
        sha: &impl Sha256,
        header_size: usize,
        ext_sig_type: u8,
    ) -> Result<Self, Error> {
        // Validate the version string.
        #[cfg(feature = "semver")]
        semver::Version::from_str(version).map_err(|_| Error::InvalidVersionSemver)?;

        if header_size > Self::MAX_SIZE {
            return Err(Error::HeaderTooLong);
        }
        if header_size < Self::MIN_SIZE {
            return Err(Error::HeaderTooShort);
        }

        let mut header = Self {
            magic: magic.0,
            timestamp: timestamp.to_le_bytes(),
            date: [0; 14],
            version: [0; 20],
            bin_size: u32::try_from(binary.len())
                .map_err(|_| Error::BinaryTooLong)?
                .to_le_bytes(),
            pubkey1: [0; 33],
            signature1: [0; 64],
            pubkey2: [0; 33],
            signature2: [0; 64],
            ext_sig_type,
            size: header_size,
            hash: [0; 32],
            #[cfg(feature = "extended-signatures")]
            ext_hash: [0; 32],
            bin_hash: [0; 32],
            trust: Trust::Unverified,
        };
        header.set_date(timestamp);
        header.set_version(version)?;
        header.validate_fields(binary, true)?;
        header.rehash(binary, sha)?;
        Ok(header)
    }

    /// Parse a header.
    ///
    /// Verifies that any existing signatures are signed by the given known
    /// signers. If the known signers slice is empty, any signer is
    /// accepted.
    ///
    /// If `data` doesn't start with one of `magics`, it has no header and
    /// `None` is returned.
    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        data: &[u8],
        magics: &[Magic],
        known_signers: &[[u8; 33]],
        sha: &impl Sha256,
        secp: &impl Secp256k1Verify,
        header_size: usize,
        #[cfg(feature = "extended-signatures")]
        known_ext_signers: &[[u8; MLDSA65_PUBLIC_KEY_BYTES]],
        #[cfg(feature = "extended-signatures")] mldsa: &impl Mldsa65Verify,
    ) -> Result<Option<Self>, Error> {
        if header_size > Self::MAX_SIZE {
            return Err(Error::HeaderTooLong);
        }

        let Some(mut header) = Header::deserialize(data, magics, header_size)? else {
            return Ok(None);
        };

        // When parsing an existing header, there should always be at least one
        // signature.
        if header.signature1 == [0; 64] && header.signature2 == [0; 64] {
            return Err(Error::HeaderWithNoSignature);
        }

        let reserved = &data[header.payload_size()..header_size];
        let binary = &data[header_size..];
        header.hash(reserved, binary, sha)?;
        header.verify_signatures(known_signers, secp)?;
        header.update_trust(known_signers)?;
        header.validate_fields(binary, true)?;
        #[cfg(feature = "extended-signatures")]
        header.verify_ext_signatures(binary, known_ext_signers, mldsa)?;
        Ok(Some(header))
    }

    /// Parse an image between the two signing rounds: its ECDSA slots are both empty, and its
    /// trailer holds ML-DSA signatures.
    ///
    /// Verifies that the ML-DSA signatures are signed by the given known extended signers. If
    /// the known extended signers slice is empty, any signer is accepted.
    ///
    /// If `data` doesn't start with one of `magics`, it has no header and `None` is returned.
    #[cfg(feature = "extended-signatures")]
    pub fn parse_ext_signed(
        data: &[u8],
        magics: &[Magic],
        header_size: usize,
        sha: &impl Sha256,
        known_ext_signers: &[[u8; MLDSA65_PUBLIC_KEY_BYTES]],
        mldsa: &impl Mldsa65Verify,
    ) -> Result<Option<Self>, Error> {
        if header_size > Self::MAX_SIZE {
            return Err(Error::HeaderTooLong);
        }

        let Some(mut header) = Header::deserialize(data, magics, header_size)? else {
            return Ok(None);
        };
        if header.signature1 != [0; 64] || header.signature2 != [0; 64] {
            return Err(Error::HeaderAlreadySigned);
        }
        if header.ext_sig_type()? == ExtSigType::None {
            return Err(Error::HeaderWithNoSignature);
        }

        let reserved = &data[header.payload_size()..header_size];
        let binary = &data[header_size..];
        header.hash(reserved, binary, sha)?;
        header.validate_fields(binary, true)?;
        header.verify_ext_signatures(binary, known_ext_signers, mldsa)?;
        Ok(Some(header))
    }

    /// Reads the header without verifying the signatures. Be careful with
    /// trusting the unverified data.
    ///
    /// Use the [`parse`](Header::parse) method to read and verify the header
    /// signatures.
    ///
    /// If `data` doesn't start with one of `magics`, it has no header and
    /// `None` is returned.
    pub fn parse_unverified(
        data: &[u8],
        magics: &[Magic],
        header_size: usize,
        check_size: bool,
    ) -> Result<Option<Self>, Error> {
        if header_size > Self::MAX_SIZE {
            return Err(Error::HeaderTooLong);
        }

        let Some(header) = Self::deserialize(data, magics, header_size)? else {
            return Ok(None);
        };

        header.validate_fields(&data[header.size..], check_size)?;
        Ok(Some(header))
    }

    /// Parse a header whose signature slots are both empty, computing its
    /// [`digest`](Header::digest) from the hash of the binary instead of the
    /// binary itself.
    ///
    /// `header` must be exactly the header, so its length is the header size.
    /// The binary size field is not checked. If `header` doesn't start with
    /// one of `magics`, `None` is returned.
    ///
    /// With extended signatures, the hash of the binary without its trailer gives the digest
    /// the ML-DSA signatures sign, and the hash of the whole binary the ECDSA one.
    pub fn parse_unsigned(
        header: &[u8],
        magics: &[Magic],
        bin_hash: [u8; 32],
        sha: &impl Sha256,
    ) -> Result<Option<Self>, Error> {
        if header.len() > Self::MAX_SIZE {
            return Err(Error::HeaderTooLong);
        }
        if header.len() < Self::MIN_SIZE {
            return Err(Error::HeaderTooShort);
        }

        let Some(mut parsed) = Self::deserialize(header, magics, header.len())? else {
            return Ok(None);
        };
        if parsed.signature1 != [0; 64] || parsed.signature2 != [0; 64] {
            return Err(Error::HeaderAlreadySigned);
        }
        parsed.validate_fields(&[], false)?;
        // `serialize` writes the padding after `ext_sig_type` as zeros, so other padding gives a
        // digest the signed header can't reproduce.
        let reserved = &header[parsed.payload_size()..];
        if reserved[1..].iter().any(|&byte| byte != 0) {
            return Err(Error::InvalidReservedBytes);
        }

        let header_hash = parsed.compute_header_fields_hash(sha);
        let reserved_hash = sha.hash(reserved);
        parsed.finalize_hash(header_hash, reserved_hash, bin_hash, sha);
        Ok(Some(parsed))
    }

    /// Parse a header with streaming hash computation
    ///
    /// This is a memory-efficient version of [`parse`](Header::parse) that uses
    /// streaming SHA-256 to hash the binary data without loading it entirely into memory.
    ///
    /// It checks the ECDSA signatures only: ML-DSA signatures in a trailer are not verified.
    #[cfg(feature = "std")]
    #[allow(clippy::too_many_arguments)]
    pub fn parse_streaming<E, R>(
        header_data: &[u8],
        magics: &[Magic],
        binary_size: usize,
        known_signers: &[[u8; 33]],
        sha: &impl Sha256,
        sha_streaming: &impl Sha256Streaming<Error = E>,
        secp: &impl Secp256k1Verify,
        header_size: usize,
        binary_reader: R,
    ) -> Result<Option<Self>, Error>
    where
        E: core::fmt::Debug,
        R: std::io::Read,
    {
        if header_size > Self::MAX_SIZE {
            return Err(Error::HeaderTooLong);
        }
        if header_data.len() < header_size {
            return Err(Error::HeaderTooShort);
        }

        let Some(mut header) = Header::deserialize(header_data, magics, header_size)? else {
            return Ok(None);
        };

        // When parsing an existing header, there should always be at least one
        // signature.
        if header.signature1 == [0; 64] && header.signature2 == [0; 64] {
            return Err(Error::HeaderWithNoSignature);
        }

        // Validate binary size matches header
        if header.bin_size() as usize != binary_size {
            return Err(Error::InvalidSize);
        }

        let reserved = &header_data[header.payload_size()..header_size];

        // Hash the binary with a streaming SHA-256
        header
            .hash_streaming(reserved, binary_size, sha, sha_streaming, binary_reader)
            .map_err(|_| Error::HashError)?;

        header.verify_signatures(known_signers, secp)?;
        header.update_trust(known_signers)?;

        // Use validate_fields with check_size: `false` since we already validated
        // binary size above and don't have the binary slice in memory
        header.validate_fields(&[], false)?;

        Ok(Some(header))
    }

    /// Serialize the header to a buffer. Exactly [`self.size`] bytes will be
    /// written.
    pub fn serialize(&self, buf: &mut [u8]) -> Result<(), Error> {
        if buf.len() < self.size {
            return Err(Error::SerializeBufferTooSmall);
        }

        buf[..4].copy_from_slice(&self.magic);
        buf[4..8].copy_from_slice(&self.timestamp);
        buf[8..22].copy_from_slice(&self.date);
        buf[22..42].copy_from_slice(&self.version);
        buf[42..46].copy_from_slice(&self.bin_size);
        buf[46..79].copy_from_slice(&self.pubkey1);
        buf[79..143].copy_from_slice(&self.signature1);
        buf[143..176].copy_from_slice(&self.pubkey2);
        buf[176..240].copy_from_slice(&self.signature2);
        buf[240] = self.ext_sig_type;
        buf[241..self.size].fill(0);

        Ok(())
    }

    /// Add a second signature to the header.
    ///
    /// The first signature must be present, and the second signature must be
    /// missing, otherwise an error is returned.
    pub fn add_second_signature(&mut self, secp: &impl Secp256k1Sign) -> Result<(), Error> {
        if self.signature1 == [0; 64] && self.signature2 == [0; 64] {
            return Err(Error::Signature1Missing);
        }
        self.insert_signature(secp.pubkey(), secp.sign_ecdsa(self.hash))
    }

    /// Put a signature over [`digest`](Header::digest) into the first empty
    /// slot.
    ///
    /// The signature itself is not verified. An error is returned if the
    /// second slot is already filled, or if `pubkey` already signed the first.
    pub fn insert_signature(&mut self, pubkey: [u8; 33], signature: [u8; 64]) -> Result<(), Error> {
        if self.signature2 != [0; 64] {
            return Err(Error::Signature2Present);
        }
        if self.signature1 == [0; 64] {
            self.pubkey1 = pubkey;
            self.signature1 = signature;
        } else if self.pubkey1 == pubkey {
            return Err(Error::PubkeyAlreadyUsed);
        } else {
            self.pubkey2 = pubkey;
            self.signature2 = signature;
        }
        Ok(())
    }

    /// Returns the size of the actual header data in bytes (excuding the reserved padding).
    #[inline]
    const fn payload_size(&self) -> usize {
        self.magic.len()
            + self.timestamp.len()
            + self.date.len()
            + self.version.len()
            + self.bin_size.len()
            + self.pubkey1.len()
            + self.signature1.len()
            + self.pubkey2.len()
            + self.signature2.len()
    }

    /// Update the trust status according to a list of known trusted signers.
    ///
    /// No assumption is done during this check because the header could have been maliciously manually
    /// modified.
    fn update_trust(&mut self, known_signers: &[[u8; 33]]) -> Result<(), Error> {
        self.trust = if known_signers.is_empty() {
            Trust::Disabled
        } else {
            match (self.pubkey1, self.pubkey2) {
                (pubkey1, pubkey2)
                    if known_signers.contains(&pubkey1)
                        && known_signers.contains(&pubkey2)
                        && pubkey1 != pubkey2 =>
                {
                    Trust::FullyTrusted
                }
                (pubkey1, pubkey2) if known_signers.contains(&pubkey1) && pubkey2 == [0; 33] => {
                    Trust::PartiallyTrusted
                }
                (pubkey1, pubkey2) if pubkey1 == [0; 33] && !known_signers.contains(&pubkey2) => {
                    Trust::ThirdParty
                }
                _ => return Err(Error::BrokenSignatures),
            }
        };
        Ok(())
    }

    /// Deserialize the header fields from a buffer.
    ///
    /// Returns `None` if the buffer does not start with one of `magics`.
    fn deserialize(
        data: &[u8],
        magics: &[Magic],
        header_size: usize,
    ) -> Result<Option<Self>, Error> {
        if data.len() < 4 {
            return Ok(None);
        }

        let magic = data[..4].try_into().unwrap();
        if !magics.contains(&Magic(magic)) {
            // Magic value is missing or not accepted, so this is not a header.
            return Ok(None);
        }

        // The data contains a header, so make sure it's of appropriate length.
        if data.len() < header_size {
            return Err(Error::HeaderTooShort);
        }

        let timestamp = data[4..8].try_into().unwrap();
        let date = data[8..22].try_into().unwrap();
        let version = data[22..42].try_into().unwrap();
        let bin_size = data[42..46].try_into().unwrap();
        let pubkey1 = data[46..79].try_into().unwrap();
        let signature1 = data[79..143].try_into().unwrap();
        let pubkey2 = data[143..176].try_into().unwrap();
        let signature2 = data[176..240].try_into().unwrap();
        let ext_sig_type = data[240];

        Ok(Some(Self {
            size: header_size,
            magic,
            timestamp,
            date,
            version,
            bin_size,
            pubkey1,
            signature1,
            pubkey2,
            signature2,
            ext_sig_type,
            hash: [0; 32],
            #[cfg(feature = "extended-signatures")]
            ext_hash: [0; 32],
            bin_hash: [0; 32],
            trust: Trust::Unverified,
        }))
    }

    /// Hash up the header fields (magic, timestamp, date, version, bin_size)
    fn compute_header_fields_hash(&self, sha: &impl Sha256) -> [u8; 32] {
        let mut hash_buf = [0; 128];

        // Fill header hash buf with header data
        let mut offset = 0;
        hash_buf[offset..offset + self.magic.len()].copy_from_slice(&self.magic);
        offset += self.magic.len();
        hash_buf[offset..offset + self.timestamp.len()].copy_from_slice(&self.timestamp);
        offset += self.timestamp.len();
        hash_buf[offset..offset + self.date.len()].copy_from_slice(&self.date);
        offset += self.date.len();
        hash_buf[offset..offset + self.version.len()].copy_from_slice(&self.version);
        offset += self.version.len();
        hash_buf[offset..offset + self.bin_size.len()].copy_from_slice(&self.bin_size);
        sha.hash(&hash_buf)
    }

    /// Compute the final hash from the header, reserved, and binary hashes
    /// Sets `self.hash` and `self.bin_hash`
    fn finalize_hash(
        &mut self,
        header_hash: [u8; 32],
        reserved_hash: [u8; 32],
        bin_hash: [u8; 32],
        sha: &impl Sha256,
    ) {
        self.hash = digest(header_hash, reserved_hash, bin_hash, sha);
        self.bin_hash = bin_hash;
    }

    /// Hash up the header and store it in the `hash` field, and in the `ext_hash` field when
    /// `binary` ends with ML-DSA signatures.
    fn hash(&mut self, reserved: &[u8], binary: &[u8], sha: &impl Sha256) -> Result<(), Error> {
        let header_hash = self.compute_header_fields_hash(sha);
        let reserved_hash = sha.hash(reserved);
        #[cfg(feature = "extended-signatures")]
        if self.ext_sig_type()? == ExtSigType::MlDsa65 {
            let (payload_hash, bin_hash) = sha.hash_with_prefix(binary, trailer_start(binary)?);
            self.ext_hash = digest(header_hash, reserved_hash, payload_hash, sha);
            self.finalize_hash(header_hash, reserved_hash, bin_hash, sha);
            return Ok(());
        }
        let bin_hash = sha.hash(binary);
        self.finalize_hash(header_hash, reserved_hash, bin_hash, sha);
        Ok(())
    }

    /// Hash up the header as [`serialize`](Header::serialize) writes it.
    fn rehash(&mut self, binary: &[u8], sha: &impl Sha256) -> Result<(), Error> {
        let mut reserved = [0; Self::MAX_SIZE];
        reserved[0] = self.ext_sig_type;
        self.hash(&reserved[..self.size - self.payload_size()], binary, sha)
    }

    #[cfg(feature = "extended-signatures")]
    fn verify_ext_signatures(
        &self,
        binary: &[u8],
        known_ext_signers: &[[u8; MLDSA65_PUBLIC_KEY_BYTES]],
        mldsa: &impl Mldsa65Verify,
    ) -> Result<(), Error> {
        if self.ext_sig_type()? == ExtSigType::None {
            return Ok(());
        }
        let trailer = Mldsa65TrailerRef::parse(&binary[trailer_start(binary)?..])?;
        trailer.validate_fields()?;
        trailer.verify_signatures(self.ext_hash, known_ext_signers, mldsa)
    }

    /// Hash up the header using streaming SHA-256 for the binary data
    #[cfg(feature = "std")]
    fn hash_streaming<E, R: std::io::Read>(
        &mut self,
        reserved: &[u8],
        binary_size: usize,
        sha: &impl Sha256,
        sha_streaming: &impl Sha256Streaming<Error = E>,
        binary_reader: R,
    ) -> Result<(), E> {
        let header_hash = self.compute_header_fields_hash(sha);
        let reserved_hash = sha.hash(reserved);
        let bin_hash = sha_streaming.hash_streaming(binary_size, binary_reader)?;
        self.finalize_hash(header_hash, reserved_hash, bin_hash, sha);
        Ok(())
    }

    fn verify_signatures(
        &mut self,
        known_signers: &[[u8; 33]],
        secp: &impl Secp256k1Verify,
    ) -> Result<(), Error> {
        if self.signature1 != [0; 64] {
            if secp.verify_ecdsa(self.hash, self.signature1, self.pubkey1)
                != VerificationResult::Valid
            {
                return Err(Error::InvalidSignature1);
            }
            // Trusted scheme only
            if !known_signers.is_empty() && !known_signers.contains(&self.pubkey1) {
                return Err(Error::UnknownPubkey1);
            }
        }
        if self.signature2 != [0; 64] {
            if secp.verify_ecdsa(self.hash, self.signature2, self.pubkey2)
                != VerificationResult::Valid
            {
                return Err(Error::InvalidSignature2);
            }
            if !known_signers.is_empty()
                && !known_signers.contains(&self.pubkey2)
                && self.signature1 != [0; 64]
            {
                // Trusted scheme only
                return Err(Error::UnknownPubkey2);
            }
        }
        Ok(())
    }

    /// Validate the fields in the header.
    fn validate_fields(&self, binary: &[u8], check_size: bool) -> Result<(), Error> {
        // Validate that the version string is UTF-8 formatted according to SemVer, and
        // that the unused bytes are all zero.
        let first_zero = self
            .version
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.version.len());
        let _version = core::str::from_utf8(&self.version[..first_zero])
            .map_err(|_| Error::InvalidVersionUtf8)?;
        #[cfg(feature = "semver")]
        semver::Version::from_str(_version).map_err(|_| Error::InvalidVersionSemver)?;
        if self.version[first_zero..].iter().any(|&b| b != 0) {
            return Err(Error::InvalidVersionTrailingBytes);
        }

        // Validate that the date string is UTF-8, and that the unused bytes are all
        // zero.
        let first_zero = self
            .date
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.date.len());
        core::str::from_utf8(&self.date[..first_zero]).map_err(|_| Error::InvalidDateUtf8)?;
        if self.date[first_zero..].iter().any(|&b| b != 0) {
            return Err(Error::InvalidDateTrailingBytes);
        }

        // Verify that the binary size is correct if requested
        if check_size {
            let bin_size = self.bin_size();
            let actual_bin_size = u32::try_from(binary.len()).map_err(|_| Error::BinaryTooLong)?;
            if bin_size != actual_bin_size {
                return Err(Error::InvalidBinarySize {
                    header: bin_size,
                    actual: actual_bin_size,
                });
            }
        }

        // If a signature is zero, the corresponding pubkey must also be zero.
        if self.signature1 == [0; 64] && self.pubkey1 != [0; 33] {
            return Err(Error::InvalidPubkey1);
        }
        if self.signature2 == [0; 64] && self.pubkey2 != [0; 33] {
            return Err(Error::InvalidPubkey2);
        }

        #[cfg(feature = "extended-signatures")]
        if (self.bin_size() as usize) < self.ext_sig_type()?.trailer_size() {
            return Err(Error::ExtSigTooLong);
        }

        Ok(())
    }

    /// Set the binary date field.
    fn set_date(&mut self, timestamp: u32) {
        let date = chrono::DateTime::from_timestamp(timestamp.into(), 0).expect("before 2106");
        let month_num = date.month();
        let month: &[u8] = match month_num {
            1 => b"Jan",
            2 => b"Feb",
            3 => b"Mar",
            4 => b"Apr",
            5 => b"May",
            6 => b"June",
            7 => b"July",
            8 => b"Aug",
            9 => b"Sep",
            10 => b"Oct",
            11 => b"Nov",
            12 => b"Dec",
            _ => unreachable!(),
        };
        self.date.fill(0);

        let mut offset = 0;
        push_slice(&mut self.date, &mut offset, month);

        // Keep month abbreviations punctuated except months that fit naturally in 3-4 chars
        // without punctuation (May/June/July).
        if !(5..=7).contains(&month_num) {
            push_byte(&mut self.date, &mut offset, b'.');
        }

        push_byte(&mut self.date, &mut offset, b' ');

        let day = date.day();
        if day >= 10 {
            push_byte(&mut self.date, &mut offset, ascii_digit(day / 10));
        }
        push_byte(&mut self.date, &mut offset, ascii_digit(day % 10));

        push_byte(&mut self.date, &mut offset, b',');
        push_byte(&mut self.date, &mut offset, b' ');

        let year: u32 = date.year().try_into().expect("year in timestamp is valid");
        push_byte(&mut self.date, &mut offset, ascii_digit((year / 1000) % 10));
        push_byte(&mut self.date, &mut offset, ascii_digit((year / 100) % 10));
        push_byte(&mut self.date, &mut offset, ascii_digit((year / 10) % 10));
        push_byte(&mut self.date, &mut offset, ascii_digit(year % 10));
    }

    /// Set the binary version field.
    fn set_version(&mut self, version: &str) -> Result<(), Error> {
        if version.len() > self.version.len() {
            return Err(Error::VersionTooLong);
        }
        self.version[..version.len()].copy_from_slice(version.as_bytes());
        Ok(())
    }
}

/// Who is signing the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// Signed by a trusted identity from Foundation Devices, Inc.
    ///
    /// Headers signed by trusted keys expect both signatures to be filled in.
    Trusted,
    /// Signed by a third-party developer.
    ///
    /// Headers signed by developer keys expect only the second signature to be
    /// filled in. The first signature is left empty (zeroed out).
    Developer,
}

/// Magic number at the start of the header.
///
/// Identifies the header, and usually the device or image type it is for. The
/// library gives the value no meaning: callers choose the magic a header is
/// created with, and the magics they accept when parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Magic(pub [u8; 4]);

/// The digest signatures sign, from the hashes of the header fields, of the reserved bytes and
/// of the binary.
fn digest(
    header_hash: [u8; 32],
    reserved_hash: [u8; 32],
    bin_hash: [u8; 32],
    sha: &impl Sha256,
) -> [u8; 32] {
    let mut hash_buf = [0u8; 128];
    hash_buf[0..32].copy_from_slice(&header_hash);
    hash_buf[32..64].copy_from_slice(&reserved_hash);
    hash_buf[64..96].copy_from_slice(&bin_hash);
    let hash = sha.hash(&hash_buf);

    // Hash twice to prevent length extension attacks
    sha.hash(&hash)
}

/// Offset of the ML-DSA trailer that ends `binary`.
#[cfg(feature = "extended-signatures")]
fn trailer_start(binary: &[u8]) -> Result<usize, Error> {
    binary
        .len()
        .checked_sub(Mldsa65Trailer::SIZE)
        .ok_or(Error::ExtSigTooLong)
}

fn ascii_digit(b: u32) -> u8 {
    match b {
        0 => b'0',
        1 => b'1',
        2 => b'2',
        3 => b'3',
        4 => b'4',
        5 => b'5',
        6 => b'6',
        7 => b'7',
        8 => b'8',
        9 => b'9',
        _ => unreachable!(),
    }
}

fn push_byte<const N: usize>(buf: &mut [u8; N], offset: &mut usize, b: u8) {
    buf[*offset] = b;
    *offset += 1;
}

fn push_slice<const N: usize>(buf: &mut [u8; N], offset: &mut usize, s: &[u8]) {
    buf[*offset..*offset + s.len()].copy_from_slice(s);
    *offset += s.len();
}

#[derive(Debug)]
pub enum Error {
    BinaryTooLong,
    HeaderTooShort,
    HeaderTooLong,
    HeaderWithNoSignature,
    HeaderAlreadySigned,
    InvalidDateTrailingBytes,
    InvalidDateUtf8,
    InvalidBinarySize {
        header: u32,
        actual: u32,
    },
    InvalidPubkey1,
    InvalidPubkey2,
    InvalidReservedBytes,
    InvalidSignature1,
    InvalidSignature2,
    InvalidTimestamp,
    InvalidVersionSemver,
    InvalidVersionTrailingBytes,
    InvalidVersionUtf8,
    PubkeyAlreadyUsed,
    SerializeBufferTooSmall,
    Signature1Missing,
    Signature2Present,
    UnknownPubkey1,
    UnknownPubkey2,
    VersionTooLong,
    BrokenSignatures,
    InvalidSize,
    HashError,
    #[cfg(feature = "extended-signatures")]
    ExtSigTooLong,
    #[cfg(feature = "extended-signatures")]
    HeaderWithNoExtSignature,
    #[cfg(feature = "extended-signatures")]
    InvalidExtPubkey1,
    #[cfg(feature = "extended-signatures")]
    InvalidExtPubkey2,
    #[cfg(feature = "extended-signatures")]
    InvalidExtSignature1,
    #[cfg(feature = "extended-signatures")]
    InvalidExtSignature2,
    #[cfg(feature = "extended-signatures")]
    UnknownExtPubkey1,
    #[cfg(feature = "extended-signatures")]
    UnknownExtPubkey2,
    #[cfg(feature = "extended-signatures")]
    InvalidExtSigType,
    #[cfg(feature = "extended-signatures")]
    ExtSigSlotsFull,
    #[cfg(feature = "extended-signatures")]
    HeaderNoExtSig,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BinaryTooLong => write!(f, "binary too long"),
            Self::HeaderTooShort => write!(f, "header too short"),
            Self::HeaderTooLong => write!(f, "header too long"),
            Self::HeaderWithNoSignature => write!(f, "header with no signature"),
            Self::HeaderAlreadySigned => write!(f, "header is already signed"),
            Self::InvalidDateTrailingBytes => write!(f, "invalid date trailing bytes in header"),
            Self::InvalidDateUtf8 => write!(f, "invalid date UTF-8 in header"),
            Self::InvalidBinarySize {
                header: in_header,
                actual,
            } => {
                write!(
                    f,
                    "invalid binary size in header: should be {actual}, but is {in_header}",
                )
            }
            Self::InvalidPubkey1 => write!(f, "invalid pubkey1 in header"),
            Self::InvalidPubkey2 => write!(f, "invalid pubkey2 in header"),
            Self::InvalidReservedBytes => write!(f, "invalid reserved bytes in header"),
            Self::InvalidSignature1 => write!(f, "invalid signature1 in header"),
            Self::InvalidSignature2 => write!(f, "invalid signature2 in header"),
            Self::InvalidTimestamp => write!(f, "invalid timestamp in header"),
            Self::InvalidVersionSemver => write!(f, "invalid version SemVer in header"),
            Self::InvalidVersionTrailingBytes => {
                write!(f, "invalid version trailing bytes in header")
            }
            Self::InvalidVersionUtf8 => write!(f, "invalid version UTF-8 in header"),
            Self::PubkeyAlreadyUsed => write!(f, "attempting to sign with the same pubkey twice"),
            Self::SerializeBufferTooSmall => write!(f, "buffer too small for serialization"),
            Self::Signature1Missing => write!(f, "signature1 missing in header"),
            Self::Signature2Present => {
                write!(f, "signature2 already present in header")
            }
            Self::UnknownPubkey1 => write!(f, "unknown pubkey1 in header"),
            Self::UnknownPubkey2 => write!(f, "unknown pubkey2 in header"),
            Self::VersionTooLong => write!(f, "version too long to write in header"),
            Self::BrokenSignatures => write!(f, "broken signatures scheme in header"),
            Self::InvalidSize => write!(f, "binary size in the header doesn't match actual size"),
            Self::HashError => write!(f, "error during streaming hash computation"),
            #[cfg(feature = "extended-signatures")]
            Self::ExtSigTooLong => write!(f, "extended signatures longer than the binary"),
            #[cfg(feature = "extended-signatures")]
            Self::HeaderWithNoExtSignature => write!(f, "header with no extended signature"),
            #[cfg(feature = "extended-signatures")]
            Self::InvalidExtPubkey1 => write!(f, "invalid extended pubkey1"),
            #[cfg(feature = "extended-signatures")]
            Self::InvalidExtPubkey2 => write!(f, "invalid extended pubkey2"),
            #[cfg(feature = "extended-signatures")]
            Self::InvalidExtSignature1 => write!(f, "invalid extended signature1"),
            #[cfg(feature = "extended-signatures")]
            Self::InvalidExtSignature2 => write!(f, "invalid extended signature2"),
            #[cfg(feature = "extended-signatures")]
            Self::UnknownExtPubkey1 => write!(f, "unknown extended pubkey1"),
            #[cfg(feature = "extended-signatures")]
            Self::UnknownExtPubkey2 => write!(f, "unknown extended pubkey2"),
            #[cfg(feature = "extended-signatures")]
            Self::InvalidExtSigType => write!(f, "invalid extended signatures type in header"),
            #[cfg(feature = "extended-signatures")]
            Self::ExtSigSlotsFull => write!(f, "extended signature slots are full"),
            #[cfg(feature = "extended-signatures")]
            Self::HeaderNoExtSig => write!(f, "header was not created with extended signatures"),
        }
    }
}
