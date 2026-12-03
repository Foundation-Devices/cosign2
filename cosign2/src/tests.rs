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
        _signature: [u8; MLDSA65_SIGNATURE_BYTES],
        _pubkey: [u8; MLDSA65_PUBLIC_KEY_BYTES],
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
            ext_sig_type: 0,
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
            ext_sig_type: 0,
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
                ext_sig_type: 0,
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
            ext_sig_type: 0,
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
            ext_sig_type: 0,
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

#[test]
#[cfg(feature = "extended-signatures")]
fn test_mldsa65_sign_implementation() {
    // Test that the MLDSA65Sign implementation works correctly
    let signer = Mldsa65Sign(MLDSA65_PUBKEY1);
    let message = [0x42; 32];

    // Test signing
    let signature = crate::Mldsa65Sign::sign_mldsa65(&signer, message);
    assert_eq!(signature.len(), MLDSA65_SIGNATURE_BYTES);
    assert_eq!(signature, [0xCD; MLDSA65_SIGNATURE_BYTES]);

    // Test pubkey retrieval
    let pubkey = crate::Mldsa65Sign::pubkey(&signer);
    assert_eq!(pubkey.len(), MLDSA65_PUBLIC_KEY_BYTES);
    assert_eq!(pubkey, MLDSA65_PUBKEY1);

    // Test verification with the corresponding verifier
    let verifier = Mldsa65Verify;
    let result = crate::Mldsa65Verify::verify_mldsa65(&verifier, message, signature, pubkey);
    assert_eq!(result, VerificationResult::Valid);
}

#[test]
#[cfg(feature = "extended-signatures")]
fn test_mldsa65_trailer() {
    // Test Mldsa65Trailer creation and serialization
    let mut trailer = Mldsa65Trailer::new();

    // Set some test data
    trailer.ext_pubkey1 = MLDSA65_PUBKEY1;
    trailer.ext_signature1 = [0xAB; MLDSA65_SIGNATURE_BYTES];
    trailer.ext_pubkey2 = MLDSA65_PUBKEY2;
    trailer.ext_signature2 = [0xEF; MLDSA65_SIGNATURE_BYTES];

    // Test size calculation
    let expected_size = MLDSA65_PUBLIC_KEY_BYTES * 2 + MLDSA65_SIGNATURE_BYTES * 2;
    assert_eq!(Mldsa65Trailer::SIZE, expected_size);

    // Test serialization
    let mut buf = [0u8; 11000]; // Large enough buffer
    trailer.serialize(&mut buf).unwrap();

    // Test parsing
    let parsed_trailer = Mldsa65Trailer::parse(&buf[..expected_size]).unwrap();
    assert_eq!(trailer, parsed_trailer);

    // Test with insufficient buffer
    let result = Mldsa65Trailer::parse(&buf[..expected_size - 1]);
    assert!(matches!(result, Err(Error::ExtSigTooLong)));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn test_trailer_enum() {
    // Test Trailer::None variant
    let none_trailer = Trailer::None;
    assert_eq!(none_trailer.ext_sig_type(), ExtSigType::None);
    assert_eq!(none_trailer.size(), 0);

    // Test serialization of None
    let mut buf = [];
    assert!(none_trailer.serialize(&mut buf).is_ok());

    // Test parsing None
    let parsed_none = Trailer::parse(&[], ExtSigType::None).unwrap();
    assert_eq!(parsed_none, none_trailer);

    // Test Trailer::MlDsa65 variant
    let mut mldsa_trailer = Mldsa65Trailer::new();
    mldsa_trailer.ext_pubkey1 = MLDSA65_PUBKEY1;
    mldsa_trailer.ext_signature1 = [0xCD; MLDSA65_SIGNATURE_BYTES];
    mldsa_trailer.ext_pubkey2 = MLDSA65_PUBKEY2;
    mldsa_trailer.ext_signature2 = [0xEF; MLDSA65_SIGNATURE_BYTES];

    let mldsa_trailer_enum = Trailer::MlDsa65(mldsa_trailer.clone());
    assert_eq!(mldsa_trailer_enum.ext_sig_type(), ExtSigType::MlDsa65);
    assert_eq!(mldsa_trailer_enum.size(), Mldsa65Trailer::SIZE);

    // Test serialization and parsing of MlDsa65
    let mut buf = [0u8; 11000];
    mldsa_trailer_enum.serialize(&mut buf).unwrap();

    let parsed_mldsa = Trailer::parse(&buf[..Mldsa65Trailer::SIZE], ExtSigType::MlDsa65).unwrap();
    assert_eq!(parsed_mldsa, mldsa_trailer_enum);
}

#[test]
#[cfg(feature = "extended-signatures")]
fn test_trailer_verification() {
    // Test verification with None trailer
    let none_trailer = Trailer::None;
    let hash = [0x42; 32];
    let known_signers = [];
    let verifier = Mldsa65Verify;

    // Should always succeed for None
    assert!(none_trailer
        .verify_signatures(hash, &known_signers, &verifier)
        .is_ok());

    // Test verification with MlDsa65 trailer
    let mut mldsa_trailer = Mldsa65Trailer::new();
    mldsa_trailer.ext_pubkey1 = MLDSA65_PUBKEY1;
    mldsa_trailer.ext_signature1 = [0xCD; MLDSA65_SIGNATURE_BYTES];
    mldsa_trailer.ext_pubkey2 = MLDSA65_PUBKEY2;
    mldsa_trailer.ext_signature2 = [0xEF; MLDSA65_SIGNATURE_BYTES];

    let mldsa_trailer_enum = Trailer::MlDsa65(mldsa_trailer);

    // Should succeed with mock verifier (always returns Valid)
    assert!(mldsa_trailer_enum
        .verify_signatures(hash, &known_signers, &verifier)
        .is_ok());

    // Test with known signers
    let known_signers = [MLDSA65_PUBKEY1, MLDSA65_PUBKEY2];
    assert!(mldsa_trailer_enum
        .verify_signatures(hash, &known_signers, &verifier)
        .is_ok());

    // Test with empty signatures (should succeed)
    let empty_trailer = Mldsa65Trailer::new();
    let empty_trailer_enum = Trailer::MlDsa65(empty_trailer);
    assert!(empty_trailer_enum
        .verify_signatures(hash, &known_signers, &verifier)
        .is_ok());
}

#[test]
#[cfg(feature = "extended-signatures")]
fn test_trailer_validate_fields() {
    // Test validation with None trailer
    let none_trailer = Trailer::None;
    assert!(none_trailer.validate_fields().is_ok());

    // Test validation with valid MlDsa65 trailer (both signatures and pubkeys present)
    let mut valid_trailer = Mldsa65Trailer::new();
    valid_trailer.ext_pubkey1 = MLDSA65_PUBKEY1;
    valid_trailer.ext_signature1 = [0xCD; MLDSA65_SIGNATURE_BYTES];
    valid_trailer.ext_pubkey2 = MLDSA65_PUBKEY2;
    valid_trailer.ext_signature2 = [0xEF; MLDSA65_SIGNATURE_BYTES];

    let valid_trailer_enum = Trailer::MlDsa65(valid_trailer);
    assert!(valid_trailer_enum.validate_fields().is_ok());

    // Test validation with empty signatures and empty pubkeys (should succeed)
    let empty_trailer = Mldsa65Trailer::new();
    let empty_trailer_enum = Trailer::MlDsa65(empty_trailer);
    assert!(empty_trailer_enum.validate_fields().is_ok());

    // Test validation error: signature1 empty but pubkey1 present
    let mut invalid_trailer = Mldsa65Trailer::new();
    invalid_trailer.ext_pubkey1 = MLDSA65_PUBKEY1;

    let invalid_trailer_enum = Trailer::MlDsa65(invalid_trailer);
    let result = invalid_trailer_enum.validate_fields();
    assert!(matches!(result, Err(Error::InvalidExtPubkey1)));

    // Test validation error: signature2 empty but pubkey2 present
    let mut invalid_trailer2 = Mldsa65Trailer::new();
    invalid_trailer2.ext_pubkey2 = MLDSA65_PUBKEY2;

    let invalid_trailer2_enum = Trailer::MlDsa65(invalid_trailer2);
    let result2 = invalid_trailer2_enum.validate_fields();
    assert!(matches!(result2, Err(Error::InvalidExtPubkey2)));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn test_header_trailer_accessor() {
    let config = SignConfig {
        magic: MAGIC,
        timestamp: 1234567890,
        version: "1.0.0",
        binary: b"test binary",
        header_size: 1024,
        signer: Signer::Developer,
        ext_sig_type: 0,
    };

    let header = Header::sign_new(config, &Sha256, &Secp256k1Sign(DEV_PUBKEY1)).unwrap();

    // By default, trailer should be None
    assert!(matches!(header.trailer(), Trailer::None));
}

#[test]
#[cfg(feature = "extended-signatures")]
fn test_add_extended_signature() {
    // Test adding first signature
    let mut trailer = Mldsa65Trailer::new();
    let signer1 = Mldsa65Sign(MLDSA65_PUBKEY1);
    let message = [0x42; 32];

    // Add first signature
    assert!(trailer.add_extended_signature(&signer1, message).is_ok());
    assert_eq!(trailer.ext_pubkey1, MLDSA65_PUBKEY1);
    assert_eq!(trailer.ext_signature1, [0xCD; MLDSA65_SIGNATURE_BYTES]);
    assert_eq!(trailer.ext_pubkey2, [0; MLDSA65_PUBLIC_KEY_BYTES]);
    assert_eq!(trailer.ext_signature2, [0; MLDSA65_SIGNATURE_BYTES]);

    // Test adding second signature
    let signer2 = Mldsa65Sign(MLDSA65_PUBKEY2);
    assert!(trailer.add_extended_signature(&signer2, message).is_ok());
    assert_eq!(trailer.ext_pubkey1, MLDSA65_PUBKEY1);
    assert_eq!(trailer.ext_signature1, [0xCD; MLDSA65_SIGNATURE_BYTES]);
    assert_eq!(trailer.ext_pubkey2, MLDSA65_PUBKEY2);
    assert_eq!(trailer.ext_signature2, [0xCD; MLDSA65_SIGNATURE_BYTES]);

    // Test adding third signature (should fail - slots full)
    let signer3 = Mldsa65Sign([0x55; MLDSA65_PUBLIC_KEY_BYTES]);
    let result = trailer.add_extended_signature(&signer3, message);
    assert!(matches!(result, Err(Error::ExtSigSlotsFull)));

    // Test with empty trailer (both slots should be available)
    let mut empty_trailer = Mldsa65Trailer::new();
    assert!(empty_trailer
        .add_extended_signature(&signer1, message)
        .is_ok());
    assert!(empty_trailer
        .add_extended_signature(&signer2, message)
        .is_ok());
    assert!(empty_trailer
        .add_extended_signature(&signer3, message)
        .is_err());
}

#[test]
#[cfg(feature = "extended-signatures")]
fn test_trailer_add_extended_signature() {
    // Test adding signature to None trailer (should convert to MlDsa65)
    let mut trailer = Trailer::None;
    let signer1 = Mldsa65Sign(MLDSA65_PUBKEY1);
    let message = [0x42; 32];

    // First signature should convert None to MlDsa65
    assert!(trailer.add_extended_signature(&signer1, message).is_ok());
    assert!(matches!(trailer, Trailer::MlDsa65(_)));
    assert_eq!(trailer.ext_pubkey1(), Some(MLDSA65_PUBKEY1));
    assert_eq!(
        trailer.ext_signature1(),
        Some([0xCD; MLDSA65_SIGNATURE_BYTES])
    );
    assert_eq!(trailer.ext_pubkey2(), Some([0; MLDSA65_PUBLIC_KEY_BYTES]));
    assert_eq!(trailer.ext_signature2(), Some([0; MLDSA65_SIGNATURE_BYTES]));

    // Add second signature
    let signer2 = Mldsa65Sign(MLDSA65_PUBKEY2);
    assert!(trailer.add_extended_signature(&signer2, message).is_ok());
    assert_eq!(trailer.ext_pubkey1(), Some(MLDSA65_PUBKEY1));
    assert_eq!(
        trailer.ext_signature1(),
        Some([0xCD; MLDSA65_SIGNATURE_BYTES])
    );
    assert_eq!(trailer.ext_pubkey2(), Some(MLDSA65_PUBKEY2));
    assert_eq!(
        trailer.ext_signature2(),
        Some([0xCD; MLDSA65_SIGNATURE_BYTES])
    );

    // Third signature should fail
    let signer3 = Mldsa65Sign([0x55; MLDSA65_PUBLIC_KEY_BYTES]);
    let result = trailer.add_extended_signature(&signer3, message);
    assert!(matches!(result, Err(Error::ExtSigSlotsFull)));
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

#[test]
#[cfg(feature = "extended-signatures")]
fn test_header_add_extended_signature() {
    let config = SignConfig {
        magic: MAGIC,
        timestamp: 1234567890,
        version: "1.0.0",
        binary: b"test binary for extended signatures",
        header_size: 1024,
        signer: Signer::Developer,
        ext_sig_type: 1,
    };

    let mut header = Header::sign_new(config, &Sha256, &Secp256k1Sign(DEV_PUBKEY1)).unwrap();

    // Initially trailer should be None
    assert!(matches!(header.trailer(), Trailer::None));

    // Add first extended signature
    let signer1 = Mldsa65Sign(MLDSA65_PUBKEY1);
    assert!(header.add_extended_signature(&signer1).is_ok());

    // Trailer should now be MlDsa65 with first signature
    assert!(matches!(header.trailer(), Trailer::MlDsa65(_)));
    assert_eq!(header.trailer().ext_pubkey1(), Some(MLDSA65_PUBKEY1));
    assert_eq!(
        header.trailer().ext_signature1(),
        Some([0xCD; MLDSA65_SIGNATURE_BYTES])
    );
    assert_eq!(
        header.trailer().ext_pubkey2(),
        Some([0; MLDSA65_PUBLIC_KEY_BYTES])
    );
    assert_eq!(
        header.trailer().ext_signature2(),
        Some([0; MLDSA65_SIGNATURE_BYTES])
    );

    // Add second extended signature
    let signer2 = Mldsa65Sign(MLDSA65_PUBKEY2);
    assert!(header.add_extended_signature(&signer2).is_ok());

    // Both signatures should be present
    assert_eq!(header.trailer().ext_pubkey1(), Some(MLDSA65_PUBKEY1));
    assert_eq!(
        header.trailer().ext_signature1(),
        Some([0xCD; MLDSA65_SIGNATURE_BYTES])
    );
    assert_eq!(header.trailer().ext_pubkey2(), Some(MLDSA65_PUBKEY2));
    assert_eq!(
        header.trailer().ext_signature2(),
        Some([0xCD; MLDSA65_SIGNATURE_BYTES])
    );

    // Third signature should fail
    let signer3 = Mldsa65Sign([0x55; MLDSA65_PUBLIC_KEY_BYTES]);
    let result = header.add_extended_signature(&signer3);
    assert!(matches!(result, Err(Error::ExtSigSlotsFull)));
}
