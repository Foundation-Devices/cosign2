use super::*;

const DEV_PUBKEY1: [u8; 33] = [0x12; 33];

const MAGIC: Magic = Magic(*b"TST1");
const OTHER_MAGIC: Magic = Magic(*b"TST2");

const KNOWN_PUBKEY1: [u8; 33] = [0xAB; 33];
const KNOWN_PUBKEY2: [u8; 33] = [0xCD; 33];
const KNOWN_PUBKEY3: [u8; 33] = [0xEF; 33];

#[cfg(feature = "extended-signatures")]
const MLDSA65_PUBKEY1: [u8; MLDSA65_PUBLIC_KEY_BYTES] = [0x33; MLDSA65_PUBLIC_KEY_BYTES];
#[cfg(feature = "extended-signatures")]
const MLDSA65_PUBKEY2: [u8; MLDSA65_PUBLIC_KEY_BYTES] = [0x44; MLDSA65_PUBLIC_KEY_BYTES];

struct Secp256k1Sign([u8; 33]);

impl crate::Secp256k1Sign for Secp256k1Sign {
    fn sign_ecdsa(&self, _msg: [u8; 32]) -> [u8; 64] {
        [0xAB; 64]
    }

    fn pubkey(&self) -> [u8; 33] {
        self.0
    }
}

struct Secp256k1Verify;

impl crate::Secp256k1Verify for Secp256k1Verify {
    fn verify_ecdsa(
        &self,
        _msg: [u8; 32],
        _sig: [u8; 64],
        _pubkey: [u8; 33],
    ) -> VerificationResult {
        VerificationResult::Valid
    }
}

struct Sha256;

impl crate::Sha256 for Sha256 {
    fn hash(&self, _data: &[u8]) -> [u8; 32] {
        [1; 32]
    }
}

#[cfg(feature = "extended-signatures")]
struct Mldsa65Verify;

#[cfg(feature = "extended-signatures")]
impl crate::Mldsa65Verify for Mldsa65Verify {
    fn verify_mldsa65(
        &self,
        _msg: [u8; 32],
        _signature: &[u8; MLDSA65_SIGNATURE_BYTES],
        _pubkey: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
    ) -> VerificationResult {
        VerificationResult::Valid
    }
}

#[cfg(feature = "extended-signatures")]
struct Mldsa65Sign([u8; MLDSA65_PUBLIC_KEY_BYTES]);

#[cfg(feature = "extended-signatures")]
impl crate::Mldsa65Sign for Mldsa65Sign {
    fn sign_mldsa65(&self, _msg: [u8; 32]) -> [u8; MLDSA65_SIGNATURE_BYTES] {
        [0xCD; MLDSA65_SIGNATURE_BYTES]
    }

    fn pubkey(&self) -> [u8; MLDSA65_PUBLIC_KEY_BYTES] {
        self.0
    }
}

fn parse(
    data: &[u8],
    magics: &[Magic],
    known_signers: &[[u8; 33]],
    sha: &impl crate::Sha256,
    header_size: usize,
) -> Result<Option<Header>, Error> {
    #[cfg(feature = "extended-signatures")]
    let parsed = Header::parse(
        data,
        magics,
        known_signers,
        sha,
        &Secp256k1Verify,
        header_size,
        &[],
        &Mldsa65Verify,
    );
    #[cfg(not(feature = "extended-signatures"))]
    let parsed = Header::parse(
        data,
        magics,
        known_signers,
        sha,
        &Secp256k1Verify,
        header_size,
    );
    parsed
}

fn timestamp_for_date(year: i32, month: u32, day: u32) -> u32 {
    chrono::NaiveDate::from_ymd_opt(year, month, day)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc()
        .timestamp()
        .try_into()
        .unwrap()
}

#[test]
fn developer_signing() {
    let binary = [0x01, 0x02, 0x03, 0x04];
    const HEADER_SIZE: usize = 1024;
    let header = Header::sign_new(
        SignConfig {
            magic: MAGIC,
            version: "1.2.3",
            timestamp: binary.len().try_into().unwrap(),
            signer: Signer::Developer,
            binary: &binary[..],
            header_size: HEADER_SIZE,
        },
        &Sha256,
        &Secp256k1Sign(DEV_PUBKEY1),
    )
    .unwrap();

    assert_eq!(Trust::ThirdParty, header.trust());

    let mut buf = [0u8; HEADER_SIZE + 4];
    header.serialize(&mut buf).unwrap();
    buf[HEADER_SIZE..].copy_from_slice(&binary);
    let parsed = parse(
        &buf[..],
        &[MAGIC],
        &[KNOWN_PUBKEY1, KNOWN_PUBKEY2, KNOWN_PUBKEY3],
        &Sha256,
        HEADER_SIZE,
    )
    .unwrap()
    .unwrap();

    // The parsed header is the same as the serialized header.
    assert_eq!(header.magic(), parsed.magic());
    assert_eq!(header.timestamp(), parsed.timestamp());
    assert_eq!(header.date(), parsed.date());
    assert_eq!(header.version(), parsed.version());
    assert_eq!(header.bin_size(), parsed.bin_size());
    assert_eq!(header.pubkey1(), parsed.pubkey1());
    assert_eq!(header.signature1(), parsed.signature1());
    assert_eq!(header.pubkey2(), parsed.pubkey2());
    assert_eq!(header.signature2(), parsed.signature2());
    assert_eq!(Trust::ThirdParty, parsed.trust());

    // The signing procedure filled in the correct field.
    assert_eq!(header.pubkey1(), [0; 33]);
    assert_eq!(header.signature1(), [0; 64]);
    assert_ne!(header.pubkey2(), [0; 33]);
    assert_ne!(header.signature2(), [0; 64]);

    // The binary representation is correct.
    assert_eq!(buf.len(), HEADER_SIZE + binary.len());
    // Magic number.
    assert_eq!(buf[..4], MAGIC.0);
    // Timestamp.
    assert_eq!(buf[4..8], header.timestamp().to_le_bytes(),);
    // Date.
    assert_eq!(&buf[8..20], b"Jan. 1, 1970");
    assert_eq!(&buf[20..22], &[0, 0]);
    // Version.
    assert_eq!(&buf[22..42], b"1.2.3\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    // Binary size.
    assert_eq!(buf[42..46], [4, 0, 0, 0]);
    // Public key 1.
    assert_eq!(&buf[46..79], [0; 33]);
    // Signature 1.
    assert_eq!(&buf[79..143], [0; 64]);
    // Public key 2.
    assert_eq!(&buf[143..176], DEV_PUBKEY1);
    // Signature 2.
    assert_ne!(buf[176..240], [0; 64]);
    // Extended signature type and reserved.
    assert!(&buf[240..HEADER_SIZE].iter().all(|&b| b == 0));
}

#[test]
fn trusted_signing() {
    let binary = [0x01, 0x02, 0x03, 0x04];
    const HEADER_SIZE: usize = 1024;
    let mut header = Header::sign_new(
        SignConfig {
            magic: MAGIC,
            version: "1.2.3-alpha1",
            timestamp: binary.len().try_into().unwrap(),
            signer: Signer::Trusted,
            binary: &binary[..],
            header_size: HEADER_SIZE,
        },
        &Sha256,
        &Secp256k1Sign(KNOWN_PUBKEY1),
    )
    .unwrap();

    assert_eq!(Trust::Unverified, header.trust());

    let mut buf = [0u8; HEADER_SIZE + 4];
    header.serialize(&mut buf).unwrap();
    buf[HEADER_SIZE..].copy_from_slice(&binary);
    let parsed = parse(
        &buf[..],
        &[MAGIC],
        &[KNOWN_PUBKEY1, KNOWN_PUBKEY2, KNOWN_PUBKEY3],
        &Sha256,
        HEADER_SIZE,
    )
    .unwrap()
    .unwrap();

    // The parsed header is the same as the serialized header.
    assert_eq!(header.magic(), parsed.magic());
    assert_eq!(header.timestamp(), parsed.timestamp());
    assert_eq!(header.date(), parsed.date());
    assert_eq!(header.version(), parsed.version());
    assert_eq!(header.bin_size(), parsed.bin_size());
    assert_eq!(header.pubkey1(), parsed.pubkey1());
    assert_eq!(header.signature1(), parsed.signature1());
    assert_eq!(header.pubkey2(), parsed.pubkey2());
    assert_eq!(header.signature2(), parsed.signature2());
    assert_eq!(Trust::PartiallyTrusted, parsed.trust());

    // The signing procedure filled in the correct field.
    assert_ne!(header.pubkey1(), [0; 33]);
    assert_ne!(header.signature1(), [0; 64]);
    assert_eq!(header.pubkey2(), [0; 33]);
    assert_eq!(header.signature2(), [0; 64]);

    // The binary representation is correct.
    assert_eq!(buf.len(), HEADER_SIZE + binary.len());
    // Magic number.
    assert_eq!(buf[..4], MAGIC.0);
    // Timestamp.
    assert_eq!(buf[4..8], header.timestamp().to_le_bytes());
    // Date.
    assert_eq!(&buf[8..20], b"Jan. 1, 1970");
    assert_eq!(&buf[20..22], &[0, 0]);
    // Version.
    assert_eq!(&buf[22..42], b"1.2.3-alpha1\0\0\0\0\0\0\0\0");
    // Binary size.
    assert_eq!(buf[42..46], [4, 0, 0, 0]);
    // Public key 1.
    assert_eq!(&buf[46..79], KNOWN_PUBKEY1);
    // Signature 1.
    assert_ne!(&buf[79..143], [0; 64]);
    // Public key 2.
    assert_eq!(&buf[143..176], [0; 33]);
    // Signature 2.
    assert_eq!(buf[176..240], [0; 64]);
    // Extended signature type and reserved.
    assert!(&buf[240..HEADER_SIZE].iter().all(|&b| b == 0));

    // Add second signature.
    header
        .add_second_signature(&Secp256k1Sign(KNOWN_PUBKEY3))
        .unwrap();

    let mut buf = [0u8; HEADER_SIZE + 4];
    header.serialize(&mut buf).unwrap();
    buf[HEADER_SIZE..].copy_from_slice(&binary);
    let parsed = parse(
        &buf[..],
        &[MAGIC],
        &[KNOWN_PUBKEY1, KNOWN_PUBKEY2, KNOWN_PUBKEY3],
        &Sha256,
        HEADER_SIZE,
    )
    .unwrap()
    .unwrap();

    // The parsed header is the same as the serialized header.
    assert_eq!(header.magic(), parsed.magic());
    assert_eq!(header.timestamp(), parsed.timestamp());
    assert_eq!(header.date(), parsed.date());
    assert_eq!(header.version(), parsed.version());
    assert_eq!(header.bin_size(), parsed.bin_size());
    assert_eq!(header.pubkey1(), parsed.pubkey1());
    assert_eq!(header.signature1(), parsed.signature1());
    assert_eq!(header.pubkey2(), parsed.pubkey2());
    assert_eq!(header.signature2(), parsed.signature2());
    assert_eq!(Trust::FullyTrusted, parsed.trust());

    // The signing procedure filled in the correct fields.
    assert_ne!(header.pubkey1(), [0; 33]);
    assert_ne!(header.signature1(), [0; 64]);
    assert_ne!(header.pubkey2(), [0; 33]);
    assert_ne!(header.signature2(), [0; 64]);

    // The binary representation is correct.
    assert_eq!(buf.len(), HEADER_SIZE + binary.len());
    // Magic number.
    assert_eq!(buf[..4], MAGIC.0);
    // Timestamp.
    assert_eq!(buf[4..8], header.timestamp().to_le_bytes());
    // Date.
    assert_eq!(&buf[8..20], b"Jan. 1, 1970");
    assert_eq!(&buf[20..22], &[0, 0]);
    // Version.
    assert_eq!(&buf[22..42], b"1.2.3-alpha1\0\0\0\0\0\0\0\0");
    // Binary size.
    assert_eq!(buf[42..46], [4, 0, 0, 0]);
    // Public key 1.
    assert_eq!(&buf[46..79], KNOWN_PUBKEY1);
    // Signature 1.
    assert_ne!(&buf[79..143], [0; 64]);
    // Public key 2.
    assert_eq!(&buf[143..176], KNOWN_PUBKEY3);
    // Signature 2.
    assert_ne!(buf[176..240], [0; 64]);
    // Extended signature type and reserved.
    assert!(&buf[240..HEADER_SIZE].iter().all(|&b| b == 0));
}

#[test]
fn date_format_examples() {
    const HEADER_SIZE: usize = 1024;
    let binary = [0u8; 1];
    let assert_date = |year, month, day, date| {
        let header = Header::sign_new(
            SignConfig {
                magic: MAGIC,
                version: "1.2.3",
                timestamp: timestamp_for_date(year, month, day),
                signer: Signer::Trusted,
                binary: &binary[..],
                header_size: HEADER_SIZE,
            },
            &Sha256,
            &Secp256k1Sign(KNOWN_PUBKEY1),
        )
        .unwrap();
        assert_eq!(header.date(), date);
    };

    assert_date(2026, 1, 13, "Jan. 13, 2026");
    assert_date(2028, 8, 7, "Aug. 7, 2028");
    assert_date(2025, 5, 12, "May 12, 2025");
    assert_date(2027, 6, 9, "June 9, 2027");
    assert_date(2024, 7, 21, "July 21, 2024");
}

struct RealSha256;

impl crate::Sha256 for RealSha256 {
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        <sha2::Sha256 as sha2::Digest>::digest(data).into()
    }
}

#[test]
fn unsigned_header_collects_two_signatures() {
    let binary = [0x01, 0x02, 0x03, 0x04];
    const HEADER_SIZE: usize = 1024;
    let header = Header::new_unsigned(
        OTHER_MAGIC,
        "1.2.3",
        1_700_000_000,
        &binary[..],
        &RealSha256,
        HEADER_SIZE,
        0,
    )
    .unwrap();
    let mut buf = [0u8; HEADER_SIZE + 4];
    header.serialize(&mut buf).unwrap();
    buf[HEADER_SIZE..].copy_from_slice(&binary);

    let bin_hash = crate::Sha256::hash(&RealSha256, &binary);
    let mut unsigned =
        Header::parse_unsigned(&buf[..HEADER_SIZE], &[OTHER_MAGIC], bin_hash, &RealSha256)
            .unwrap()
            .unwrap();
    assert_eq!(unsigned.digest(), header.digest());
    assert_eq!(unsigned.version(), "1.2.3");
    assert_eq!(unsigned.magic(), OTHER_MAGIC);

    unsigned
        .insert_signature(KNOWN_PUBKEY2, [0xAB; 64])
        .unwrap();
    assert!(matches!(
        unsigned.insert_signature(KNOWN_PUBKEY2, [0xCD; 64]),
        Err(Error::PubkeyAlreadyUsed)
    ));
    unsigned
        .insert_signature(KNOWN_PUBKEY1, [0xCD; 64])
        .unwrap();
    assert!(matches!(
        unsigned.insert_signature(KNOWN_PUBKEY3, [0xEF; 64]),
        Err(Error::Signature2Present)
    ));

    unsigned.serialize(&mut buf).unwrap();
    let parsed = parse(
        &buf[..],
        &[MAGIC, OTHER_MAGIC],
        &[KNOWN_PUBKEY1, KNOWN_PUBKEY2, KNOWN_PUBKEY3],
        &RealSha256,
        HEADER_SIZE,
    )
    .unwrap()
    .unwrap();
    assert_eq!(Trust::FullyTrusted, parsed.trust());
    assert_eq!(parsed.digest(), header.digest());
    assert_eq!(parsed.pubkey1(), KNOWN_PUBKEY2);
    assert_eq!(parsed.pubkey2(), KNOWN_PUBKEY1);
}

#[test]
fn parse_unsigned_rejects_malformed_headers() {
    let binary = [0x01, 0x02, 0x03, 0x04];
    const HEADER_SIZE: usize = 1024;
    let header = Header::sign_new(
        SignConfig {
            magic: MAGIC,
            version: "1.2.3",
            timestamp: 0,
            signer: Signer::Developer,
            binary: &binary[..],
            header_size: HEADER_SIZE,
        },
        &RealSha256,
        &Secp256k1Sign(DEV_PUBKEY1),
    )
    .unwrap();
    let mut buf = [0u8; HEADER_SIZE];
    header.serialize(&mut buf).unwrap();

    assert!(matches!(
        Header::parse_unsigned(&buf, &[MAGIC], [0; 32], &RealSha256),
        Err(Error::HeaderAlreadySigned)
    ));
    assert!(matches!(
        Header::parse_unsigned(&buf[..Header::MIN_SIZE - 1], &[MAGIC], [0; 32], &RealSha256),
        Err(Error::HeaderTooShort)
    ));

    let unsigned =
        Header::new_unsigned(MAGIC, "1.2.3", 0, &binary[..], &RealSha256, HEADER_SIZE, 0).unwrap();
    unsigned.serialize(&mut buf).unwrap();
    buf[HEADER_SIZE - 1] = 1;
    assert!(matches!(
        Header::parse_unsigned(&buf, &[MAGIC], [0; 32], &RealSha256),
        Err(Error::InvalidReservedBytes)
    ));

    assert!(matches!(
        Header::new_unsigned(
            MAGIC,
            "1.2.3",
            0,
            &binary[..],
            &RealSha256,
            Header::MIN_SIZE - 1,
            0
        ),
        Err(Error::HeaderTooShort)
    ));
}

#[test]
fn parse_ignores_headers_with_other_magics() {
    let binary = [0x01, 0x02, 0x03, 0x04];
    const HEADER_SIZE: usize = 1024;
    let header = Header::sign_new(
        SignConfig {
            magic: MAGIC,
            version: "1.2.3",
            timestamp: 0,
            signer: Signer::Developer,
            binary: &binary[..],
            header_size: HEADER_SIZE,
        },
        &Sha256,
        &Secp256k1Sign(DEV_PUBKEY1),
    )
    .unwrap();
    let mut buf = [0u8; HEADER_SIZE + 4];
    header.serialize(&mut buf).unwrap();
    buf[HEADER_SIZE..].copy_from_slice(&binary);

    for magics in [&[OTHER_MAGIC][..], &[]] {
        assert!(matches!(
            parse(&buf, magics, &[], &Sha256, HEADER_SIZE),
            Ok(None)
        ));
        assert!(matches!(
            Header::parse_unverified(&buf, magics, HEADER_SIZE, true),
            Ok(None)
        ));
    }
    assert!(matches!(
        Header::parse_unverified(&buf, &[OTHER_MAGIC, MAGIC], HEADER_SIZE, true),
        Ok(Some(_))
    ));

    let unsigned =
        Header::new_unsigned(MAGIC, "1.2.3", 0, &binary[..], &Sha256, HEADER_SIZE, 0).unwrap();
    unsigned.serialize(&mut buf).unwrap();
    assert!(matches!(
        Header::parse_unsigned(&buf[..HEADER_SIZE], &[OTHER_MAGIC], [0; 32], &Sha256),
        Ok(None)
    ));
}

#[cfg(feature = "extended-signatures")]
extern crate std;
#[cfg(feature = "extended-signatures")]
use std::{vec, vec::Vec};

/// ML-DSA verifier that only accepts signatures over one message.
#[cfg(feature = "extended-signatures")]
struct Mldsa65VerifyMsg([u8; 32]);

#[cfg(feature = "extended-signatures")]
impl crate::Mldsa65Verify for Mldsa65VerifyMsg {
    fn verify_mldsa65(
        &self,
        msg: [u8; 32],
        _signature: &[u8; MLDSA65_SIGNATURE_BYTES],
        _pubkey: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
    ) -> VerificationResult {
        if msg == self.0 {
            VerificationResult::Valid
        } else {
            VerificationResult::Invalid
        }
    }
}

#[cfg(feature = "extended-signatures")]
fn full_trailer() -> Mldsa65Trailer {
    Mldsa65Trailer {
        ext_pubkey1: MLDSA65_PUBKEY1,
        ext_signature1: [0xCD; MLDSA65_SIGNATURE_BYTES],
        ext_pubkey2: MLDSA65_PUBKEY2,
        ext_signature2: [0xEF; MLDSA65_SIGNATURE_BYTES],
    }
}

#[cfg(feature = "extended-signatures")]
fn serialized(trailer: &Mldsa65Trailer) -> [u8; Mldsa65Trailer::SIZE] {
    let mut buf = [0; Mldsa65Trailer::SIZE];
    trailer.serialize(&mut buf).unwrap();
    buf
}

/// A binary followed by an empty ML-DSA trailer, and the header created for it.
#[cfg(feature = "extended-signatures")]
fn unsigned_ext_image(payload: &[u8], header_size: usize) -> (Header, Vec<u8>) {
    let mut binary = payload.to_vec();
    binary.resize(payload.len() + Mldsa65Trailer::SIZE, 0);
    let header =
        Header::new_unsigned(MAGIC, "1.2.3", 0, &binary, &RealSha256, header_size, 1).unwrap();
    (header, binary)
}

#[cfg(feature = "extended-signatures")]
fn serialize_image(header: &Header, binary: &[u8], header_size: usize) -> Vec<u8> {
    let mut image = vec![0; header_size];
    header.serialize(&mut image).unwrap();
    image.extend_from_slice(binary);
    image
}

#[test]
#[cfg(feature = "extended-signatures")]
fn mldsa65_trailer_round_trip() {
    let buf = serialized(&full_trailer());
    assert_eq!(Mldsa65Trailer::parse(&buf).unwrap(), full_trailer());
    assert!(matches!(
        Mldsa65Trailer::parse(&buf[..Mldsa65Trailer::SIZE - 1]),
        Err(Error::ExtSigTooLong)
    ));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn trailer_validate_fields() {
    let validate = |trailer: &Mldsa65Trailer| {
        Mldsa65TrailerRef::parse(&serialized(trailer))
            .unwrap()
            .validate_fields()
    };
    assert!(validate(&full_trailer()).is_ok());
    assert!(matches!(
        validate(&Mldsa65Trailer::new()),
        Err(Error::HeaderWithNoExtSignature)
    ));

    let mut trailer = full_trailer();
    trailer.ext_signature1 = [0; MLDSA65_SIGNATURE_BYTES];
    assert!(matches!(validate(&trailer), Err(Error::InvalidExtPubkey1)));
    let mut trailer = full_trailer();
    trailer.ext_signature2 = [0; MLDSA65_SIGNATURE_BYTES];
    assert!(matches!(validate(&trailer), Err(Error::InvalidExtPubkey2)));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn trailer_verification() {
    let hash = [0x42; 32];
    let verify = |trailer: &Mldsa65Trailer, known: &[[u8; MLDSA65_PUBLIC_KEY_BYTES]]| {
        Mldsa65TrailerRef::parse(&serialized(trailer))
            .unwrap()
            .verify_signatures(hash, known, &Mldsa65VerifyMsg(hash))
    };
    assert!(verify(&full_trailer(), &[]).is_ok());
    assert!(verify(&full_trailer(), &[MLDSA65_PUBKEY1, MLDSA65_PUBKEY2]).is_ok());
    assert!(matches!(
        verify(&full_trailer(), &[MLDSA65_PUBKEY2]),
        Err(Error::UnknownExtPubkey1)
    ));
    assert!(matches!(
        verify(&full_trailer(), &[MLDSA65_PUBKEY1]),
        Err(Error::UnknownExtPubkey2)
    ));

    // A developer key signs the second slot alone, and is never a known key.
    let mut developer = full_trailer();
    developer.ext_pubkey1 = [0; MLDSA65_PUBLIC_KEY_BYTES];
    developer.ext_signature1 = [0; MLDSA65_SIGNATURE_BYTES];
    assert!(verify(&developer, &[MLDSA65_PUBKEY1]).is_ok());

    assert!(matches!(
        Mldsa65TrailerRef::parse(&serialized(&full_trailer()))
            .unwrap()
            .verify_signatures(hash, &[], &Mldsa65VerifyMsg([0; 32])),
        Err(Error::InvalidExtSignature1)
    ));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn trailer_slots() {
    let msg = [0x42; 32];
    let mut trailer = Mldsa65Trailer::new();
    trailer
        .add_extended_signature(Signer::Trusted, &Mldsa65Sign(MLDSA65_PUBKEY1), msg)
        .unwrap();
    assert!(matches!(
        trailer.add_extended_signature(Signer::Trusted, &Mldsa65Sign(MLDSA65_PUBKEY1), msg),
        Err(Error::PubkeyAlreadyUsed)
    ));
    trailer
        .add_extended_signature(Signer::Trusted, &Mldsa65Sign(MLDSA65_PUBKEY2), msg)
        .unwrap();
    assert_eq!(trailer.ext_pubkey1, MLDSA65_PUBKEY1);
    assert_eq!(trailer.ext_pubkey2, MLDSA65_PUBKEY2);
    assert!(matches!(
        trailer.add_extended_signature(
            Signer::Trusted,
            &Mldsa65Sign([0x55; MLDSA65_PUBLIC_KEY_BYTES]),
            msg
        ),
        Err(Error::ExtSigSlotsFull)
    ));

    let mut trailer = Mldsa65Trailer::new();
    trailer
        .add_extended_signature(Signer::Developer, &Mldsa65Sign(MLDSA65_PUBKEY2), msg)
        .unwrap();
    assert!(is_zero(&trailer.ext_signature1));
    assert_eq!(trailer.ext_pubkey2, MLDSA65_PUBKEY2);
    assert!(matches!(
        trailer.add_extended_signature(Signer::Developer, &Mldsa65Sign(MLDSA65_PUBKEY1), msg),
        Err(Error::ExtSigSlotsFull)
    ));

    let mut trailer = Mldsa65Trailer::new();
    trailer
        .add_extended_signature(Signer::Trusted, &Mldsa65Sign(MLDSA65_PUBKEY1), msg)
        .unwrap();
    assert!(matches!(
        trailer.add_extended_signature(Signer::Developer, &Mldsa65Sign(MLDSA65_PUBKEY2), msg),
        Err(Error::ExtSigSlotsFull)
    ));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn two_round_signing() {
    const HEADER_SIZE: usize = 1024;
    let payload = [0x01, 0x02, 0x03, 0x04];
    let ext_signers = [MLDSA65_PUBKEY1, MLDSA65_PUBKEY2];
    let (mut header, mut binary) = unsigned_ext_image(&payload, HEADER_SIZE);
    let ext_digest = *header.ext_digest();

    header
        .add_extended_signature(
            &mut binary,
            Signer::Trusted,
            &Mldsa65Sign(MLDSA65_PUBKEY1),
            &RealSha256,
        )
        .unwrap();
    let digest = *header.digest();
    header
        .add_extended_signature(
            &mut binary,
            Signer::Trusted,
            &Mldsa65Sign(MLDSA65_PUBKEY2),
            &RealSha256,
        )
        .unwrap();
    assert_eq!(*header.ext_digest(), ext_digest);
    assert_ne!(*header.digest(), digest);

    // Both digests use the construction of headers without extended signatures, which a verifier
    // that predates them computes over the whole binary.
    let image = serialize_image(&header, &binary, HEADER_SIZE);
    let digest_for = |data: &[u8]| {
        let bin_hash = crate::Sha256::hash(&RealSha256, data);
        *Header::parse_unsigned(&image[..HEADER_SIZE], &[MAGIC], bin_hash, &RealSha256)
            .unwrap()
            .unwrap()
            .digest()
    };
    assert_eq!(digest_for(&binary), *header.digest());
    assert_eq!(digest_for(&payload), ext_digest);

    let verifier = Mldsa65VerifyMsg(ext_digest);
    let parsed = Header::parse_ext_signed(
        &image,
        &[MAGIC],
        HEADER_SIZE,
        &RealSha256,
        &ext_signers,
        &verifier,
    )
    .unwrap()
    .unwrap();
    assert_eq!(parsed.digest(), header.digest());
    assert!(matches!(
        parse(&image, &[MAGIC], &[], &RealSha256, HEADER_SIZE),
        Err(Error::HeaderWithNoSignature)
    ));

    header
        .sign(Signer::Trusted, &Secp256k1Sign(KNOWN_PUBKEY1))
        .unwrap();
    header
        .add_second_signature(&Secp256k1Sign(KNOWN_PUBKEY2))
        .unwrap();
    assert!(matches!(
        header.add_extended_signature(
            &mut binary,
            Signer::Trusted,
            &Mldsa65Sign(MLDSA65_PUBKEY1),
            &RealSha256
        ),
        Err(Error::HeaderAlreadySigned)
    ));

    let image = serialize_image(&header, &binary, HEADER_SIZE);
    let parse_with = |verifier: &Mldsa65VerifyMsg| {
        Header::parse(
            &image,
            &[MAGIC],
            &[KNOWN_PUBKEY1, KNOWN_PUBKEY2],
            &RealSha256,
            &Secp256k1Verify,
            HEADER_SIZE,
            &ext_signers,
            verifier,
        )
    };
    assert_eq!(
        parse_with(&verifier).unwrap().unwrap().trust(),
        Trust::FullyTrusted
    );
    assert!(matches!(
        parse_with(&Mldsa65VerifyMsg(*header.digest())),
        Err(Error::InvalidExtSignature1)
    ));
    assert!(matches!(
        Header::parse_ext_signed(
            &image,
            &[MAGIC],
            HEADER_SIZE,
            &RealSha256,
            &ext_signers,
            &verifier
        ),
        Err(Error::HeaderAlreadySigned)
    ));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn developer_signs_both_rounds() {
    const HEADER_SIZE: usize = 1024;
    let (mut header, mut binary) = unsigned_ext_image(&[0x01, 0x02, 0x03, 0x04], HEADER_SIZE);
    header
        .add_extended_signature(
            &mut binary,
            Signer::Developer,
            &Mldsa65Sign(MLDSA65_PUBKEY2),
            &RealSha256,
        )
        .unwrap();
    header
        .sign(Signer::Developer, &Secp256k1Sign(DEV_PUBKEY1))
        .unwrap();

    let parsed = Header::parse(
        &serialize_image(&header, &binary, HEADER_SIZE),
        &[MAGIC],
        &[KNOWN_PUBKEY1, KNOWN_PUBKEY2],
        &RealSha256,
        &Secp256k1Verify,
        HEADER_SIZE,
        &[MLDSA65_PUBKEY1],
        &Mldsa65VerifyMsg(*header.ext_digest()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(parsed.trust(), Trust::ThirdParty);
    assert_eq!(parsed.pubkey2(), DEV_PUBKEY1);
}

#[test]
#[cfg(feature = "extended-signatures")]
fn ext_image_needs_mldsa_signatures() {
    const HEADER_SIZE: usize = 1024;
    let (mut header, binary) = unsigned_ext_image(&[0x01, 0x02, 0x03, 0x04], HEADER_SIZE);
    header
        .sign(Signer::Trusted, &Secp256k1Sign(KNOWN_PUBKEY1))
        .unwrap();
    assert!(matches!(
        parse(
            &serialize_image(&header, &binary, HEADER_SIZE),
            &[MAGIC],
            &[],
            &RealSha256,
            HEADER_SIZE
        ),
        Err(Error::HeaderWithNoExtSignature)
    ));

    let short = [0; Mldsa65Trailer::SIZE - 1];
    assert!(matches!(
        Header::new_unsigned(MAGIC, "1.2.3", 0, &short, &RealSha256, HEADER_SIZE, 1),
        Err(Error::ExtSigTooLong)
    ));
    assert!(matches!(
        Header::new_unsigned(MAGIC, "1.2.3", 0, &short, &RealSha256, HEADER_SIZE, 2),
        Err(Error::InvalidExtSigType)
    ));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn test_ext_sig_type_display() {
    // Display output must match FromStr input
    assert_eq!("none".parse::<ExtSigType>().unwrap(), ExtSigType::None);
    assert_eq!(
        "ml-dsa-65".parse::<ExtSigType>().unwrap(),
        ExtSigType::MlDsa65
    );
    assert!("invalid".parse::<ExtSigType>().is_err());
}
