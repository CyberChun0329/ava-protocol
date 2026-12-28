//! Hybrid post-quantum transfer envelope for Vault records.
//!
//! The envelope combines ML-KEM-768 (NIST FIPS 203) and X25519 (RFC 7748) using
//! HKDF-SHA-256 (RFC 5869) with a seven-part transcript of fixed length. AES-256-GCM
//! wraps the data encryption key. The envelope preserves the exact canonical record bytes
//! whose SHA-256 digest appears in `receipt.ciphertextHash`.

use crate::json::{has_exact_keys, json_obj, JsonValue, ZeroizingJsonGuard};
use crate::private_files::{
    b64_decode, b64_decode_array, b64_decode_zeroizing_array, b64_encode, b64_encode_into,
    b64_encode_slice, b64_encoded_len, ct_eq, entry_exists_at, fill_random, hmac_sha256,
    open_parent_dir_fd, publish_private_file_excl_at, read_private_zeroizing_at, sha256,
    sha256_hex_0x_buf, validate_hex32, AtomicPublishError, Hex32Buf, PrivateFileError, ProjectRoot,
    StackBuf, RECEIPT_FIELDS,
};
use crate::vault::{
    AuthorizerRef, CustodyError, DecodedCrypto, KeyBytes, ParsedRecordHeader, ReceiptCanonicalBuf,
    RecordVersion, TransferValidatorFn, Vault, MAX_RECORD_BYTES,
};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed, B32};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use subtle::{Choice, ConstantTimeEq};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const TRANSFER_VERSION: u64 = 1;
pub const TRANSFER_SUITE: &str = "x25519-mlkem768";

pub const X25519_KEY_BYTES: usize = 32;
pub const MLKEM768_SEED_BYTES: usize = 64;
pub const MLKEM768_EK_BYTES: usize = 1184;
pub const MLKEM768_CT_BYTES: usize = 1088;
pub const MLKEM768_SS_BYTES: usize = 32;
pub const WRAP_NONCE_BYTES: usize = 12;
pub const WRAPPED_DEK_BYTES: usize = 48;
pub const MAX_RECIPIENT_KEY_FILE_BYTES: usize = 4096;

const MAX_ENVELOPE_B64_LEN: usize = b64_encoded_len(MAX_RECORD_BYTES);

const HKDF_SALT: &[u8; 32] = b"ava-transfer:v1:x25519-mlkem768\0";
const HKDF_INFO_PREFIX: &[u8; 36] = b"ava-transfer:v1:x25519-mlkem768:kek\0";
const DEK_AAD_PREFIX: &[u8; 36] = b"ava-transfer:v1:x25519-mlkem768:dek\0";

const RECIPIENT_PUBLIC_KEY_FIELDS: [&str; 5] = [
    "mlkem768PublicKeyBase64",
    "recipientKeyId",
    "suite",
    "version",
    "x25519PublicKeyBase64",
];

// The canonical recipient private key file is 308 bytes. Its sorted keys are
// mlkem768SeedBase64, recipientKeyId, suite, version, and x25519SecretKeyBase64.
const KEY_FILE_PREFIX: &[u8] = b"{\"mlkem768SeedBase64\":\"";
const KEY_FILE_MID1: &[u8] = b"\",\"recipientKeyId\":\"";
const KEY_FILE_MID2: &[u8] =
    b"\",\"suite\":\"x25519-mlkem768\",\"version\":1,\"x25519SecretKeyBase64\":\"";
const KEY_FILE_SUFFIX: &[u8] = b"\"}";
const X25519_KEY_B64_LEN: usize = 44;
const MLKEM768_SEED_B64_LEN: usize = 88;
const MLKEM768_EK_B64_LEN: usize = 1580;

const SEALED_BUNDLE_FIELDS: [&str; 9] = [
    "envelopeBase64",
    "mlkem768CiphertextBase64",
    "receipt",
    "recipientKeyId",
    "suite",
    "version",
    "wrapNonceBase64",
    "wrappedContentKeyBase64",
    "x25519EphemeralPublicKeyBase64",
];

/// Validated recipient public key material ready for hybrid KEM encapsulation.
#[derive(Clone, Debug)]
pub struct ValidatedRecipientKey {
    pub recipient_key_id: String,
    pub x25519_pk: PublicKey,
    pub x25519_pk_bytes: [u8; X25519_KEY_BYTES],
    pub mlkem_ek: EncapsulationKey<MlKem768>,
    pub mlkem_ek_bytes: [u8; MLKEM768_EK_BYTES],
}

struct LoadedRecipientKey {
    recipient_key_id: Hex32Buf,
    x25519_sk: StaticSecret,
    x25519_pk_bytes: [u8; X25519_KEY_BYTES],
    mlkem_dk: DecapsulationKey<MlKem768>,
    mlkem_ek_bytes: [u8; MLKEM768_EK_BYTES],
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

/// The seven low-order u-coordinates of Curve25519 and its quadratic twist after
/// clearing bit 255. The set `{0, 1, u_8a, u_8b, p-1, p, p+1}` covers points of
/// order 1, 2, 4, or 8 and noncanonical encodings with `u + p < 2^255`.
const LOW_ORDER_X25519_U: [[u8; X25519_KEY_BYTES]; 7] = [
    [0x00; 32],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Check in constant time whether an RFC 7748 X25519 public key is contributory.
///
/// After clearing bit 255, `2^254 * P == O` on Curve25519 (`8*L`) or its quadratic
/// twist (`4*L'`) exactly when `u` matches one of the seven values in
/// `LOW_ORDER_X25519_U`. Compare with `subtle::ConstantTimeEq`.
fn is_contributory_x25519_pk(pk: &PublicKey) -> bool {
    let mut u = pk.to_bytes();
    u[31] &= 0x7f;
    let mut is_low = Choice::from(0u8);
    for bad in &LOW_ORDER_X25519_U {
        is_low |= u.ct_eq(bad);
    }
    !bool::from(is_low)
}

fn compute_recipient_key_id_from_b64_bytes(
    x25519_pk_b64: &[u8],
    mlkem_ek_b64: &[u8],
) -> Result<Hex32Buf, CustodyError> {
    let mut hasher = Sha256::new();
    // The canonical JSON preimage uses the sorted keys mlkem768PublicKeyBase64, suite,
    // version, and x25519PublicKeyBase64.
    hasher.update(b"{\"mlkem768PublicKeyBase64\":\"");
    hasher.update(mlkem_ek_b64);
    hasher.update(b"\",\"suite\":\"x25519-mlkem768\",\"version\":1,\"x25519PublicKeyBase64\":\"");
    hasher.update(x25519_pk_b64);
    hasher.update(b"\"}");
    let digest: [u8; 32] = hasher.finalize().into();
    if is_all_zero(&digest) {
        return Err(CustodyError::vault("Invalid recipient key identifier"));
    }
    Ok(Hex32Buf::from_bytes(&digest))
}

#[cfg(test)]
fn compute_recipient_key_id(
    x25519_pk_b64: &str,
    mlkem_ek_b64: &str,
) -> Result<String, CustodyError> {
    let buf =
        compute_recipient_key_id_from_b64_bytes(x25519_pk_b64.as_bytes(), mlkem_ek_b64.as_bytes())?;
    Ok(buf.as_str().to_string())
}

fn compute_recipient_key_id_bytes(
    x25519_pk_bytes: &[u8; X25519_KEY_BYTES],
    mlkem_ek_bytes: &[u8; MLKEM768_EK_BYTES],
) -> Result<Hex32Buf, CustodyError> {
    let mut x25519_pk_b64 = [0u8; X25519_KEY_B64_LEN];
    let mut mlkem_ek_b64 = [0u8; MLKEM768_EK_B64_LEN];
    let x_written = b64_encode_slice(x25519_pk_bytes, &mut x25519_pk_b64);
    let m_written = b64_encode_slice(mlkem_ek_bytes, &mut mlkem_ek_b64);
    debug_assert_eq!(x_written, X25519_KEY_B64_LEN);
    debug_assert_eq!(m_written, MLKEM768_EK_B64_LEN);
    compute_recipient_key_id_from_b64_bytes(&x25519_pk_b64, &mlkem_ek_b64)
}

fn build_recipient_public_key_json(
    recipient_key_id: &str,
    x25519_pk_b64: String,
    mlkem_ek_b64: String,
) -> JsonValue {
    json_obj! {
        "mlkem768PublicKeyBase64" => JsonValue::String(mlkem_ek_b64),
        "recipientKeyId" => JsonValue::String(recipient_key_id.to_string()),
        "suite" => JsonValue::String(TRANSFER_SUITE.to_string()),
        "version" => JsonValue::int_u64(TRANSFER_VERSION),
        "x25519PublicKeyBase64" => JsonValue::String(x25519_pk_b64),
    }
}

/// Write the five-field canonical recipient private key JSON to a zeroizing buffer.
/// This keeps secret keys out of ordinary JSON maps.
fn format_recipient_key_file(
    x25519_sk_bytes: &[u8; X25519_KEY_BYTES],
    mlkem_seed_bytes: &[u8; MLKEM768_SEED_BYTES],
    recipient_key_id: &str,
) -> Zeroizing<Vec<u8>> {
    let mut mlkem_seed_b64 = Zeroizing::new([0u8; MLKEM768_SEED_B64_LEN]);
    let mut x25519_sk_b64 = Zeroizing::new([0u8; X25519_KEY_B64_LEN]);
    let m_written = b64_encode_slice(mlkem_seed_bytes, &mut *mlkem_seed_b64);
    let x_written = b64_encode_slice(x25519_sk_bytes, &mut *x25519_sk_b64);
    debug_assert_eq!(m_written, MLKEM768_SEED_B64_LEN);
    debug_assert_eq!(x_written, X25519_KEY_B64_LEN);

    let total_len = KEY_FILE_PREFIX.len()
        + MLKEM768_SEED_B64_LEN
        + KEY_FILE_MID1.len()
        + recipient_key_id.len()
        + KEY_FILE_MID2.len()
        + X25519_KEY_B64_LEN
        + KEY_FILE_SUFFIX.len();
    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(KEY_FILE_PREFIX);
    out.extend_from_slice(mlkem_seed_b64.as_slice());
    out.extend_from_slice(KEY_FILE_MID1);
    out.extend_from_slice(recipient_key_id.as_bytes());
    out.extend_from_slice(KEY_FILE_MID2);
    out.extend_from_slice(x25519_sk_b64.as_slice());
    out.extend_from_slice(KEY_FILE_SUFFIX);
    out
}

fn derive_keypair_material(
    x25519_sk_bytes: &[u8; X25519_KEY_BYTES],
    mlkem_seed_bytes: &[u8; MLKEM768_SEED_BYTES],
    zero_pk_error: &'static str,
) -> Result<LoadedRecipientKey, CustodyError> {
    let x25519_sk = StaticSecret::from(*x25519_sk_bytes);
    let x25519_pk_bytes = PublicKey::from(&x25519_sk).to_bytes();
    if is_all_zero(&x25519_pk_bytes) {
        return Err(CustodyError::vault(zero_pk_error));
    }

    let mut seed = Seed::from(*mlkem_seed_bytes);
    let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    seed.as_mut_slice().zeroize();

    let mlkem_ek_arr = mlkem_dk.encapsulation_key().to_bytes();
    let mut mlkem_ek_bytes = [0u8; MLKEM768_EK_BYTES];
    mlkem_ek_bytes.copy_from_slice(mlkem_ek_arr.as_slice());

    let recipient_key_id = compute_recipient_key_id_bytes(&x25519_pk_bytes, &mlkem_ek_bytes)?;

    Ok(LoadedRecipientKey {
        recipient_key_id,
        x25519_sk,
        x25519_pk_bytes,
        mlkem_dk,
        mlkem_ek_bytes,
    })
}

pub(crate) fn derive_recipient_keypair_from_seeds(
    x25519_sk_bytes: &[u8; X25519_KEY_BYTES],
    mlkem_seed_bytes: &[u8; MLKEM768_SEED_BYTES],
) -> Result<(JsonValue, Zeroizing<Vec<u8>>), CustodyError> {
    let mat = derive_keypair_material(
        x25519_sk_bytes,
        mlkem_seed_bytes,
        "Invalid X25519 public key",
    )?;
    let file_bytes = format_recipient_key_file(
        x25519_sk_bytes,
        mlkem_seed_bytes,
        mat.recipient_key_id.as_str(),
    );
    let public_bundle = build_recipient_public_key_json(
        mat.recipient_key_id.as_str(),
        b64_encode(&mat.x25519_pk_bytes),
        b64_encode(&mat.mlkem_ek_bytes),
    );
    Ok((public_bundle, file_bytes))
}

/// Generate a fresh X25519 and ML-KEM-768 recipient keypair. Create a new private seed
/// file with mode `0o600` inside `project_root` and return the five-field public key bundle.
pub fn generate_recipient_key(
    project_root: &ProjectRoot,
    key_file: &Path,
) -> Result<JsonValue, CustodyError> {
    let (dir_fd, name) = open_parent_dir_fd(project_root, key_file)
        .map_err(|_| CustodyError::vault("Recipient key path unavailable or unsafe"))?;
    if entry_exists_at(dir_fd.as_raw_fd(), &name).unwrap_or(true) {
        return Err(CustodyError::vault("Cannot create recipient key file"));
    }

    let mut rand_seeds = Zeroizing::new([0u8; X25519_KEY_BYTES + MLKEM768_SEED_BYTES]);
    fill_random(&mut *rand_seeds).map_err(|_| CustodyError::vault("CSPRNG failure"))?;
    let x25519_sk_bytes: &[u8; X25519_KEY_BYTES] =
        rand_seeds[..X25519_KEY_BYTES].try_into().unwrap();
    let mlkem_seed_bytes: &[u8; MLKEM768_SEED_BYTES] =
        rand_seeds[X25519_KEY_BYTES..].try_into().unwrap();

    let (public_bundle, file_bytes) =
        derive_recipient_keypair_from_seeds(x25519_sk_bytes, mlkem_seed_bytes)?;
    drop(rand_seeds);

    publish_private_file_excl_at(
        dir_fd.as_raw_fd(),
        ".ava-recipient-key-",
        &name,
        &file_bytes,
        true,
    )
    .map_err(|e| match e {
        AtomicPublishError::Csprng => CustodyError::vault("CSPRNG failure"),
        AtomicPublishError::SyncDir => CustodyError::vault("Recipient key file write failed"),
        AtomicPublishError::OpenTemp
        | AtomicPublishError::WriteTemp
        | AtomicPublishError::AlreadyExists
        | AtomicPublishError::Rename => CustodyError::vault("Cannot create recipient key file"),
    })?;

    Ok(public_bundle)
}

/// Validate the five fields of a `TransferRecipientPublicKey` and its canonical
/// base64 field lengths. Check the derived `recipientKeyId` and require every ML-KEM-768
/// encapsulation key coefficient to be below 3329 (FIPS 203 §7.2). Reject low-order
/// X25519 keys and their noncanonical encodings in constant time.
pub fn validate_recipient_public_key(
    value: &JsonValue,
) -> Result<ValidatedRecipientKey, CustodyError> {
    (|| -> Result<ValidatedRecipientKey, ()> {
        let obj = value.as_object().ok_or(())?;
        if !has_exact_keys(obj, &RECIPIENT_PUBLIC_KEY_FIELDS)
            || !obj["version"].is_int_eq("1")
            || obj["suite"].as_str() != Some(TRANSFER_SUITE)
        {
            return Err(());
        }
        let recipient_key_id = obj["recipientKeyId"].as_str().ok_or(())?;
        if !validate_hex32(recipient_key_id, false) {
            return Err(());
        }

        let x25519_pk_b64 = obj["x25519PublicKeyBase64"].as_str().ok_or(())?;
        let x25519_pk_bytes =
            b64_decode_array::<X25519_KEY_BYTES>(x25519_pk_b64).map_err(|_| ())?;
        let x25519_pk = PublicKey::from(x25519_pk_bytes);
        if !is_contributory_x25519_pk(&x25519_pk) {
            return Err(());
        }

        let mlkem_ek_b64 = obj["mlkem768PublicKeyBase64"].as_str().ok_or(())?;
        let mlkem_ek_bytes = b64_decode_array::<MLKEM768_EK_BYTES>(mlkem_ek_b64).map_err(|_| ())?;

        let expected_key_id =
            compute_recipient_key_id_from_b64_bytes(x25519_pk_b64.as_bytes(), mlkem_ek_b64.as_bytes())
                .map_err(|_| ())?;
        if !ct_eq(expected_key_id.as_bytes(), recipient_key_id.as_bytes()) {
            return Err(());
        }

        let ek_arr = ml_kem::array::Array::try_from(mlkem_ek_bytes.as_slice()).map_err(|_| ())?;
        let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_arr).map_err(|_| ())?;

        Ok(ValidatedRecipientKey {
            recipient_key_id: recipient_key_id.to_string(),
            x25519_pk,
            x25519_pk_bytes,
            mlkem_ek,
            mlkem_ek_bytes,
        })
    })()
    .map_err(|()| CustodyError::vault("Invalid recipient public key"))
}

fn load_recipient_private_key(
    project_root: &ProjectRoot,
    key_file: &Path,
) -> Result<LoadedRecipientKey, CustodyError> {
    let raw = (|| -> Result<Zeroizing<Vec<u8>>, ()> {
        let (dir_fd, name) = open_parent_dir_fd(project_root, key_file).map_err(|_| ())?;
        read_private_zeroizing_at(dir_fd.as_raw_fd(), &name, MAX_RECIPIENT_KEY_FILE_BYTES)
            .map_err(|_| ())
    })()
    .map_err(|()| CustodyError::vault("Recipient key file unavailable or unsafe"))?;

    // Match the exact 308-byte output of `format_recipient_key_file` directly. Decode
    // the private seeds into zeroizing stack arrays without a JSON map or temporary strings.
    (|| -> Result<LoadedRecipientKey, ()> {
        let rest = raw.strip_prefix(KEY_FILE_PREFIX).ok_or(())?;
        if rest.len() < MLKEM768_SEED_B64_LEN {
            return Err(());
        }
        let (mlkem_seed_b64_bytes, rest) = rest.split_at(MLKEM768_SEED_B64_LEN);
        let rest = rest.strip_prefix(KEY_FILE_MID1).ok_or(())?;
        if rest.len() < 66 {
            return Err(());
        }
        let (file_key_id_bytes, rest) = rest.split_at(66);
        let rest = rest.strip_prefix(KEY_FILE_MID2).ok_or(())?;
        if rest.len() < X25519_KEY_B64_LEN {
            return Err(());
        }
        let (x25519_sk_b64_bytes, rest) = rest.split_at(X25519_KEY_B64_LEN);
        if rest != KEY_FILE_SUFFIX {
            return Err(());
        }

        let file_key_id = std::str::from_utf8(file_key_id_bytes).map_err(|_| ())?;
        if !validate_hex32(file_key_id, false) {
            return Err(());
        }
        let mlkem_seed_b64 = std::str::from_utf8(mlkem_seed_b64_bytes).map_err(|_| ())?;
        let mlkem_seed_bytes =
            b64_decode_zeroizing_array::<MLKEM768_SEED_BYTES>(mlkem_seed_b64).map_err(|_| ())?;
        let x25519_sk_b64 = std::str::from_utf8(x25519_sk_b64_bytes).map_err(|_| ())?;
        let x25519_sk_bytes =
            b64_decode_zeroizing_array::<X25519_KEY_BYTES>(x25519_sk_b64).map_err(|_| ())?;

        let mat = derive_keypair_material(
            &x25519_sk_bytes,
            &mlkem_seed_bytes,
            "Invalid recipient key file",
        )
        .map_err(|_| ())?;
        if !ct_eq(mat.recipient_key_id.as_bytes(), file_key_id.as_bytes()) {
            return Err(());
        }

        Ok(mat)
    })()
    .map_err(|()| CustodyError::vault("Invalid recipient key file"))
}

/// Encapsulate with a single-use X25519 secret. Consume `eph_sk_bytes` and drop the
/// ephemeral scalar immediately to prevent reuse.
fn x25519_encap(
    recip_pk: &PublicKey,
    eph_sk_bytes: Zeroizing<[u8; X25519_KEY_BYTES]>,
) -> Result<([u8; X25519_KEY_BYTES], Zeroizing<[u8; X25519_KEY_BYTES]>), CustodyError> {
    let eph_sk = StaticSecret::from(*eph_sk_bytes);
    let eph_pk_bytes = PublicKey::from(&eph_sk).to_bytes();
    let ss = eph_sk.diffie_hellman(recip_pk);
    drop(eph_sk);
    drop(eph_sk_bytes);

    if is_all_zero(&eph_pk_bytes) || !ss.was_contributory() {
        return Err(CustodyError::vault("Non-contributory X25519 shared secret"));
    }
    let mut ss_bytes = Zeroizing::new([0u8; X25519_KEY_BYTES]);
    ss_bytes.copy_from_slice(ss.as_bytes());
    Ok((eph_pk_bytes, ss_bytes))
}

/// RFC 5869 HKDF-SHA-256 extract and expand for one 32-byte output block.
///
/// Compute `PRK = HMAC-SHA-256(salt, ikm_parts)` and `OKM = HMAC-SHA-256(PRK, info_parts || 0x01)`.
/// The PRK and HMAC key pad are zeroized. The computation uses no heap allocation.
fn hkdf_sha256_block1(
    salt: &[u8],
    ikm_parts: &[&[u8]],
    info_parts: &[&[u8]],
) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha256(salt, ikm_parts, &[]);
    hmac_sha256(prk.as_slice(), info_parts, &[0x01u8])
}

struct KekTranscript<'a> {
    ct_mlkem: &'a [u8; MLKEM768_CT_BYTES],
    eph_x25519_pk: &'a [u8; X25519_KEY_BYTES],
    recip_mlkem_ek: &'a [u8; MLKEM768_EK_BYTES],
    recip_x25519_pk: &'a [u8; X25519_KEY_BYTES],
    receipt_canonical: &'a [u8],
    recipient_key_id: &'a str,
}

// Max canonical DEK AAD: 36 B prefix + 11 B + 587 B receipt + 19 B + 66 B key ID + 2 B = 721 B.
const MAX_DEK_AAD_BYTES: usize = 768;

fn derive_kek_and_aad(
    ss_mlkem: &[u8; MLKEM768_SS_BYTES],
    ss_x25519: &[u8; X25519_KEY_BYTES],
    transcript: &KekTranscript<'_>,
) -> (KeyBytes, StackBuf<MAX_DEK_AAD_BYTES>) {
    debug_assert_eq!(transcript.recipient_key_id.len(), 66);
    let receipt_digest = sha256(transcript.receipt_canonical);
    let info: [&[u8]; 7] = [
        HKDF_INFO_PREFIX,
        transcript.ct_mlkem,
        transcript.eph_x25519_pk,
        transcript.recip_mlkem_ek,
        transcript.recip_x25519_pk,
        &receipt_digest,
        transcript.recipient_key_id.as_bytes(),
    ];
    let kek = hkdf_sha256_block1(HKDF_SALT, &[ss_mlkem, ss_x25519], &info);
    let dek_aad =
        build_dek_aad_from_canonical(transcript.receipt_canonical, transcript.recipient_key_id);
    (kek, dek_aad)
}

fn build_dek_aad_from_canonical(
    receipt_canonical: &[u8],
    recipient_key_id: &str,
) -> StackBuf<MAX_DEK_AAD_BYTES> {
    debug_assert!(validate_hex32(recipient_key_id, false));
    // "receipt" < "recipientKeyId" lexicographically and recipient_key_id is canonical ASCII hex.
    let mut aad = StackBuf::new();
    aad.extend_from_slice(DEK_AAD_PREFIX);
    aad.extend_from_slice(b"{\"receipt\":");
    aad.extend_from_slice(receipt_canonical);
    aad.extend_from_slice(b",\"recipientKeyId\":\"");
    aad.extend_from_slice(recipient_key_id.as_bytes());
    aad.extend_from_slice(b"\"}");
    aad
}

struct SealedTransferCrypto {
    ct_mlkem_bytes: [u8; MLKEM768_CT_BYTES],
    eph_x25519_pk_bytes: [u8; X25519_KEY_BYTES],
    wrap_nonce: [u8; WRAP_NONCE_BYTES],
    wrapped_dek: Zeroizing<[u8; WRAPPED_DEK_BYTES]>,
}

fn seal_crypto_deterministic(
    recipient: &ValidatedRecipientKey,
    receipt_canonical: &[u8],
    dek: &KeyBytes,
    eph_sk_bytes: Zeroizing<[u8; X25519_KEY_BYTES]>,
    mlkem_m_bytes: Zeroizing<[u8; 32]>,
    wrap_nonce: [u8; WRAP_NONCE_BYTES],
) -> Result<SealedTransferCrypto, CustodyError> {
    let (eph_x25519_pk_bytes, ss_x25519) = x25519_encap(&recipient.x25519_pk, eph_sk_bytes)?;

    let mut m = B32::from(*mlkem_m_bytes);
    let (ct_mlkem_arr, mut ss_mlkem_raw) = recipient.mlkem_ek.encapsulate_deterministic(&m);
    m.as_mut_slice().zeroize();
    drop(mlkem_m_bytes);

    let mut ct_mlkem_bytes = [0u8; MLKEM768_CT_BYTES];
    ct_mlkem_bytes.copy_from_slice(ct_mlkem_arr.as_slice());

    let mut ss_mlkem = Zeroizing::new([0u8; MLKEM768_SS_BYTES]);
    ss_mlkem.copy_from_slice(ss_mlkem_raw.as_slice());
    ss_mlkem_raw.as_mut_slice().zeroize();

    let (kek, dek_aad) = derive_kek_and_aad(
        &ss_mlkem,
        &ss_x25519,
        &KekTranscript {
            ct_mlkem: &ct_mlkem_bytes,
            eph_x25519_pk: &eph_x25519_pk_bytes,
            recip_mlkem_ek: &recipient.mlkem_ek_bytes,
            recip_x25519_pk: &recipient.x25519_pk_bytes,
            receipt_canonical,
            recipient_key_id: &recipient.recipient_key_id,
        },
    );
    let kek_cipher = Aes256Gcm::new((&*kek).into());
    let mut wrapped_dek = Zeroizing::new([0u8; WRAPPED_DEK_BYTES]);
    wrapped_dek[..32].copy_from_slice(&**dek);
    let wrap_tag = kek_cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&wrap_nonce),
            &dek_aad,
            &mut wrapped_dek[..32],
        )
        .map_err(|_| CustodyError::vault("Transfer encryption failed"))?;
    wrapped_dek[32..].copy_from_slice(wrap_tag.as_slice());

    Ok(SealedTransferCrypto {
        ct_mlkem_bytes,
        eph_x25519_pk_bytes,
        wrap_nonce,
        wrapped_dek,
    })
}

fn seal_crypto_random(
    recipient: &ValidatedRecipientKey,
    receipt_canonical: &[u8],
    dek: &KeyBytes,
) -> Result<SealedTransferCrypto, CustodyError> {
    let mut rand_mat = Zeroizing::new([0u8; X25519_KEY_BYTES + 32 + WRAP_NONCE_BYTES]);
    fill_random(&mut *rand_mat).map_err(|_| CustodyError::vault("CSPRNG failure"))?;
    let mut eph_sk_bytes = Zeroizing::new([0u8; X25519_KEY_BYTES]);
    eph_sk_bytes.copy_from_slice(&rand_mat[..X25519_KEY_BYTES]);
    let mut mlkem_m_bytes = Zeroizing::new([0u8; 32]);
    mlkem_m_bytes.copy_from_slice(&rand_mat[X25519_KEY_BYTES..X25519_KEY_BYTES + 32]);
    let mut wrap_nonce = [0u8; WRAP_NONCE_BYTES];
    wrap_nonce.copy_from_slice(&rand_mat[X25519_KEY_BYTES + 32..]);
    drop(rand_mat);

    seal_crypto_deterministic(
        recipient,
        receipt_canonical,
        dek,
        eph_sk_bytes,
        mlkem_m_bytes,
        wrap_nonce,
    )
}

fn build_sealed_bundle_json(
    recipient_key_id: &str,
    receipt: JsonValue,
    encoded_record: &[u8],
    crypto: &SealedTransferCrypto,
) -> JsonValue {
    json_obj! {
        "envelopeBase64" => JsonValue::String(b64_encode(encoded_record)),
        "mlkem768CiphertextBase64" => JsonValue::String(b64_encode(&crypto.ct_mlkem_bytes)),
        "receipt" => receipt,
        "recipientKeyId" => JsonValue::String(recipient_key_id.to_string()),
        "suite" => JsonValue::String(TRANSFER_SUITE.to_string()),
        "version" => JsonValue::int_u64(TRANSFER_VERSION),
        "wrapNonceBase64" => JsonValue::String(b64_encode(&crypto.wrap_nonce)),
        "wrappedContentKeyBase64" => JsonValue::String(b64_encode(&*crypto.wrapped_dek)),
        "x25519EphemeralPublicKeyBase64" => JsonValue::String(b64_encode(&crypto.eph_x25519_pk_bytes)),
    }
}

/// Write the nine-field canonical `SealedTransferBundle` with `prefix` and `suffix` into
/// one pre-sized zeroizing buffer. This avoids an intermediate JSON tree or a separate
/// copy of the potentially multi-megabyte `envelopeBase64` string.
fn format_sealed_bundle_bytes(
    recipient_key_id: &str,
    receipt_canonical: &[u8],
    encoded_record: &[u8],
    crypto: &SealedTransferCrypto,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
    // Strict lexicographic key order matching `SEALED_BUNDLE_FIELDS`.
    const ENVELOPE_PREFIX: &[u8] = b"{\"envelopeBase64\":\"";
    const MLKEM_CT_FIELD: &[u8] = b"\",\"mlkem768CiphertextBase64\":\"";
    const RECEIPT_FIELD: &[u8] = b"\",\"receipt\":";
    const RECIPIENT_KEY_ID_FIELD: &[u8] = b",\"recipientKeyId\":\"";
    const SUITE_VERSION_NONCE_FIELD: &[u8] =
        b"\",\"suite\":\"x25519-mlkem768\",\"version\":1,\"wrapNonceBase64\":\"";
    const WRAPPED_DEK_FIELD: &[u8] = b"\",\"wrappedContentKeyBase64\":\"";
    const EPH_PK_FIELD: &[u8] = b"\",\"x25519EphemeralPublicKeyBase64\":\"";
    const BUNDLE_SUFFIX: &[u8] = b"\"}";

    debug_assert!(validate_hex32(recipient_key_id, false));
    let total_len = prefix.len()
        + ENVELOPE_PREFIX.len()
        + b64_encoded_len(encoded_record.len())
        + MLKEM_CT_FIELD.len()
        + b64_encoded_len(MLKEM768_CT_BYTES)
        + RECEIPT_FIELD.len()
        + receipt_canonical.len()
        + RECIPIENT_KEY_ID_FIELD.len()
        + recipient_key_id.len()
        + SUITE_VERSION_NONCE_FIELD.len()
        + b64_encoded_len(WRAP_NONCE_BYTES)
        + WRAPPED_DEK_FIELD.len()
        + b64_encoded_len(WRAPPED_DEK_BYTES)
        + EPH_PK_FIELD.len()
        + b64_encoded_len(X25519_KEY_BYTES)
        + BUNDLE_SUFFIX.len()
        + suffix.len();
    if total_len > max_total_bytes {
        return Err(CustodyError::vault(
            "Transfer bundle exceeds wire size limit",
        ));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(prefix);
    out.extend_from_slice(ENVELOPE_PREFIX);
    b64_encode_into(encoded_record, &mut out);
    out.extend_from_slice(MLKEM_CT_FIELD);
    b64_encode_into(&crypto.ct_mlkem_bytes, &mut out);
    out.extend_from_slice(RECEIPT_FIELD);
    out.extend_from_slice(receipt_canonical);
    out.extend_from_slice(RECIPIENT_KEY_ID_FIELD);
    out.extend_from_slice(recipient_key_id.as_bytes());
    out.extend_from_slice(SUITE_VERSION_NONCE_FIELD);
    b64_encode_into(&crypto.wrap_nonce, &mut out);
    out.extend_from_slice(WRAPPED_DEK_FIELD);
    b64_encode_into(&*crypto.wrapped_dek, &mut out);
    out.extend_from_slice(EPH_PK_FIELD);
    b64_encode_into(&crypto.eph_x25519_pk_bytes, &mut out);
    out.extend_from_slice(BUNDLE_SUFFIX);
    out.extend_from_slice(suffix);
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_envelope_deterministic(
    recipient: &ValidatedRecipientKey,
    receipt: &JsonValue,
    encoded_record: &[u8],
    dek: &KeyBytes,
    eph_sk_bytes: Zeroizing<[u8; X25519_KEY_BYTES]>,
    mlkem_m_bytes: Zeroizing<[u8; 32]>,
    wrap_nonce: [u8; WRAP_NONCE_BYTES],
) -> Result<JsonValue, CustodyError> {
    let receipt_canonical = crate::vault::encode_canonical_json(receipt)?;
    let crypto = seal_crypto_deterministic(
        recipient,
        &receipt_canonical,
        dek,
        eph_sk_bytes,
        mlkem_m_bytes,
        wrap_nonce,
    )?;
    Ok(build_sealed_bundle_json(
        &recipient.recipient_key_id,
        receipt.clone(),
        encoded_record,
        &crypto,
    ))
}

pub(crate) fn seal_opened_transfer_json(
    validated: &ValidatedRecipientKey,
    receipt: JsonValue,
    receipt_canonical: &[u8],
    encoded_record: &[u8],
    dek: &KeyBytes,
) -> Result<JsonValue, CustodyError> {
    let crypto = seal_crypto_random(validated, receipt_canonical, dek)?;
    Ok(build_sealed_bundle_json(
        &validated.recipient_key_id,
        receipt,
        encoded_record,
        &crypto,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_opened_transfer_to_canonical_bytes(
    validated: &ValidatedRecipientKey,
    receipt_canonical: &[u8],
    encoded_record: &[u8],
    dek: &KeyBytes,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
    let crypto = seal_crypto_random(validated, receipt_canonical, dek)?;
    format_sealed_bundle_bytes(
        &validated.recipient_key_id,
        receipt_canonical,
        encoded_record,
        &crypto,
        prefix,
        suffix,
        max_total_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_transfer_with_validated_key(
    vault: &Vault,
    resource_id: &str,
    persona: &str,
    role: &str,
    purpose: &str,
    authorizer: Option<AuthorizerRef<'_>>,
    validator: Option<TransferValidatorFn<'_>>,
    validated: &ValidatedRecipientKey,
) -> Result<JsonValue, CustodyError> {
    let opened = vault.open_record_for_transfer(
        resource_id,
        persona,
        role,
        purpose,
        authorizer,
        validator,
    )?;
    seal_opened_transfer_json(
        validated,
        opened.receipt,
        &opened.receipt_canonical,
        &opened.encoded,
        &opened.dek,
    )
}

/// Seal a Vault record's DEK and canonical ciphertext envelope to `recipient_public_key`.
///
/// Validate `recipient_public_key` before invoking the authorizer or opening the record.
/// The Vault calls the authorizer before revalidating credentials or decrypting. Ephemeral
/// key material and decrypted plaintext are scrubbed before this function returns.
#[allow(clippy::too_many_arguments)]
pub fn seal_transfer_with_vault(
    vault: &Vault,
    resource_id: &str,
    persona: &str,
    role: &str,
    purpose: &str,
    authorizer: Option<AuthorizerRef<'_>>,
    validator: Option<TransferValidatorFn<'_>>,
    recipient_public_key: &JsonValue,
) -> Result<JsonValue, CustodyError> {
    let validated = validate_recipient_public_key(recipient_public_key)?;
    seal_transfer_with_validated_key(
        vault,
        resource_id,
        persona,
        role,
        purpose,
        authorizer,
        validator,
        &validated,
    )
}

pub(crate) fn validate_bundle_receipt(
    receipt_val: &JsonValue,
    require_default_policy: bool,
) -> Result<(&str, &str), CustodyError> {
    (|| -> Result<(&str, &str), ()> {
        let r_obj = receipt_val.as_object().ok_or(())?;
        if !has_exact_keys(r_obj, &RECEIPT_FIELDS) {
            return Err(());
        }
        let resource_id = r_obj["resourceId"].as_str().ok_or(())?;
        let app_id = r_obj["appId"].as_str().ok_or(())?;
        let case_id = r_obj["caseId"].as_str().ok_or(())?;
        let material_class = r_obj["materialClass"].as_str().ok_or(())?;
        let ct_hash = r_obj["ciphertextHash"].as_str().ok_or(())?;
        if !validate_hex32(resource_id, false)
            || !validate_hex32(app_id, false)
            || !validate_hex32(case_id, false)
            || !validate_hex32(material_class, false)
            || !validate_hex32(ct_hash, true)
        {
            return Err(());
        }
        let policy_ok = if require_default_policy {
            r_obj["policyId"].is_int_eq("1")
        } else {
            r_obj["policyId"].is_valid_policy_id()
        };
        if !policy_ok {
            return Err(());
        }
        let uri = r_obj["uri"].as_str().ok_or(())?;
        if uri.strip_prefix("ava-private:v1:") != Some(&resource_id[2..]) {
            return Err(());
        }
        Ok((resource_id, ct_hash))
    })()
    .map_err(|()| CustodyError::vault("Invalid transfer bundle"))
}

/// Verify and open a nine-field `SealedTransferBundle` using a recipient private key
/// file inside `project_root`.
///
/// The bundle, envelope commitment, and full receipt are checked before opening the
/// private key file, as documented in [`open_transfer_with_options`]. Use that function
/// with an explicit opt-in to open archived bundles that contain legacy Vault v1 records.
pub fn open_transfer(
    project_root: &ProjectRoot,
    key_file: &Path,
    bundle: &JsonValue,
    require_default_policy: bool,
) -> Result<(JsonValue, Zeroizing<Vec<u8>>, JsonValue), CustodyError> {
    open_transfer_with_options(
        project_root,
        key_file,
        bundle,
        require_default_policy,
        false,
    )
}

struct SealedTransferCryptoFields {
    eph_x25519_pk: PublicKey,
    ct_mlkem_bytes: [u8; MLKEM768_CT_BYTES],
    wrap_nonce: [u8; WRAP_NONCE_BYTES],
    wrapped_dek: [u8; WRAPPED_DEK_BYTES],
}

struct OwnedBundleMeta {
    recipient_key_id: Hex32Buf,
    resource_id: Hex32Buf,
    receipt_ct_hash: Hex32Buf,
}

fn parse_sealed_bundle_fixed(
    obj: &BTreeMap<String, JsonValue>,
    require_default_policy: bool,
) -> Result<(OwnedBundleMeta, SealedTransferCryptoFields), CustodyError> {
    let invalid = || CustodyError::vault("Invalid transfer bundle");
    if !has_exact_keys(obj, &SEALED_BUNDLE_FIELDS)
        || !obj["version"].is_int_eq("1")
        || obj["suite"].as_str() != Some(TRANSFER_SUITE)
    {
        return Err(invalid());
    }
    let bundle_recipient_key_id = obj["recipientKeyId"].as_str().ok_or_else(invalid)?;
    let recipient_key_id =
        Hex32Buf::try_from_0x(bundle_recipient_key_id, false).ok_or_else(invalid)?;
    let receipt_val = &obj["receipt"];
    let (resource_id_str, receipt_ct_hash_str) =
        validate_bundle_receipt(receipt_val, require_default_policy).map_err(|_| invalid())?;
    let resource_id = Hex32Buf::try_from_0x(resource_id_str, false).ok_or_else(invalid)?;
    let receipt_ct_hash = Hex32Buf::try_from_0x(receipt_ct_hash_str, true).ok_or_else(invalid)?;
    let eph_b64 = obj["x25519EphemeralPublicKeyBase64"]
        .as_str()
        .ok_or_else(invalid)?;
    let eph_x25519_pk_bytes =
        b64_decode_array::<X25519_KEY_BYTES>(eph_b64).map_err(|_| invalid())?;
    let eph_x25519_pk = PublicKey::from(eph_x25519_pk_bytes);
    if !is_contributory_x25519_pk(&eph_x25519_pk) {
        return Err(CustodyError::vault("Transfer authentication failed"));
    }

    let ct_mlkem_bytes = b64_decode_array::<MLKEM768_CT_BYTES>(
        obj["mlkem768CiphertextBase64"]
            .as_str()
            .ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())?;
    let wrap_nonce =
        b64_decode_array::<WRAP_NONCE_BYTES>(obj["wrapNonceBase64"].as_str().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
    let wrapped_dek = b64_decode_array::<WRAPPED_DEK_BYTES>(
        obj["wrappedContentKeyBase64"]
            .as_str()
            .ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())?;

    Ok((
        OwnedBundleMeta {
            recipient_key_id,
            resource_id,
            receipt_ct_hash,
        },
        SealedTransferCryptoFields {
            eph_x25519_pk,
            ct_mlkem_bytes,
            wrap_nonce,
            wrapped_dek,
        },
    ))
}

fn decode_envelope_base64(value: &str) -> Result<Vec<u8>, CustodyError> {
    b64_decode(value, None, Some(MAX_ENVELOPE_B64_LEN)).map_err(|e| match e {
        PrivateFileError::TooLarge => CustodyError::vault("Encrypted record too large"),
        _ => CustodyError::vault("Invalid transfer bundle"),
    })
}

pub(crate) struct VerifiedSealedTransfer {
    bundle_recipient_key_id: Hex32Buf,
    crypto: SealedTransferCryptoFields,
    envelope_bytes: Vec<u8>,
    header: ParsedRecordHeader,
    receipt_canonical: ReceiptCanonicalBuf,
}

fn verify_sealed_transfer_envelope(
    meta: OwnedBundleMeta,
    receipt_val: &JsonValue,
    crypto: SealedTransferCryptoFields,
    envelope_bytes: Vec<u8>,
    allow_legacy_v1: bool,
) -> Result<VerifiedSealedTransfer, CustodyError> {
    // Check the envelope commitment and canonical Vault record header without decoding ciphertext.
    let actual_hash_buf = sha256_hex_0x_buf(&envelope_bytes);
    let actual_hash = actual_hash_buf.as_str();
    if !ct_eq(actual_hash.as_bytes(), meta.receipt_ct_hash.as_bytes()) {
        return Err(CustodyError::vault("Transfer envelope commitment mismatch"));
    }

    let header =
        Vault::parse_and_verify_record_header(&envelope_bytes, Some(meta.resource_id.as_str()))?;
    if !header.matches_receipt(receipt_val, actual_hash) {
        return Err(CustodyError::vault("Transfer receipt mismatch"));
    }
    if !allow_legacy_v1 && matches!(header.version, RecordVersion::V1) {
        return Err(CustodyError::vault(
            "Legacy vault v1 transfer requires explicit opt-in",
        ));
    }
    let receipt_canonical =
        Vault::encode_receipt_from_ctx_json(&header.ctx_json, meta.receipt_ct_hash.as_str());
    Ok(VerifiedSealedTransfer {
        bundle_recipient_key_id: meta.recipient_key_id,
        crypto,
        envelope_bytes,
        header,
        receipt_canonical,
    })
}

/// Validate a transfer object, take ownership of `envelopeBase64` so it is zeroized and
/// freed immediately after base64 decoding, and verify the envelope commitment, canonical
/// header, receipt, and version before the caller drops the request and opens the key file.
pub(crate) fn prepare_open_transfer_owned(
    obj: &mut BTreeMap<String, JsonValue>,
    require_default_policy: bool,
    allow_legacy_v1: bool,
) -> Result<VerifiedSealedTransfer, CustodyError> {
    let (meta, crypto) = parse_sealed_bundle_fixed(obj, require_default_policy)?;
    let envelope_b64 = match obj.remove("envelopeBase64") {
        Some(JsonValue::String(s)) => Zeroizing::new(s),
        other => {
            if let Some(v) = other {
                drop(ZeroizingJsonGuard(v));
            }
            return Err(CustodyError::vault("Invalid transfer bundle"));
        }
    };
    let envelope_bytes = decode_envelope_base64(&envelope_b64)?;
    drop(envelope_b64);

    let receipt_val = obj
        .get("receipt")
        .ok_or_else(|| CustodyError::vault("Invalid transfer bundle"))?;
    verify_sealed_transfer_envelope(meta, receipt_val, crypto, envelope_bytes, allow_legacy_v1)
}

fn decapsulate_and_decode(
    project_root: &ProjectRoot,
    key_file: &Path,
    verified: VerifiedSealedTransfer,
) -> Result<(ReceiptCanonicalBuf, DecodedCrypto, KeyBytes), CustodyError> {
    // Load the recipient key file and verify its key ID.
    let recip = load_recipient_private_key(project_root, key_file)?;
    if !ct_eq(
        recip.recipient_key_id.as_bytes(),
        verified.bundle_recipient_key_id.as_bytes(),
    ) {
        return Err(CustodyError::vault("Transfer recipient key mismatch"));
    }

    // Report decapsulation and DEK unwrap failures with the same authentication error.
    let dek: KeyBytes = (|| -> Result<KeyBytes, ()> {
        let ss_x25519 = recip.x25519_sk.diffie_hellman(&verified.crypto.eph_x25519_pk);
        if !ss_x25519.was_contributory() {
            return Err(());
        }

        let ct_arr = ml_kem::array::Array::try_from(verified.crypto.ct_mlkem_bytes.as_slice())
            .map_err(|_| ())?;
        let mut ss_mlkem_raw = recip.mlkem_dk.decapsulate(&ct_arr);
        let mut ss_mlkem = Zeroizing::new([0u8; MLKEM768_SS_BYTES]);
        ss_mlkem.copy_from_slice(ss_mlkem_raw.as_slice());
        ss_mlkem_raw.as_mut_slice().zeroize();

        let (kek, dek_aad) = derive_kek_and_aad(
            &ss_mlkem,
            ss_x25519.as_bytes(),
            &KekTranscript {
                ct_mlkem: &verified.crypto.ct_mlkem_bytes,
                eph_x25519_pk: verified.crypto.eph_x25519_pk.as_bytes(),
                recip_mlkem_ek: &recip.mlkem_ek_bytes,
                recip_x25519_pk: &recip.x25519_pk_bytes,
                receipt_canonical: &verified.receipt_canonical,
                recipient_key_id: recip.recipient_key_id.as_str(),
            },
        );
        let kek_cipher = Aes256Gcm::new((&*kek).into());
        let mut dek: KeyBytes = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&verified.crypto.wrapped_dek[..32]);
        kek_cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&verified.crypto.wrap_nonce),
                &dek_aad,
                &mut *dek,
                Tag::from_slice(&verified.crypto.wrapped_dek[32..]),
            )
            .map_err(|_| ())?;
        Ok(dek)
    })()
    .map_err(|()| CustodyError::vault("Transfer authentication failed"))?;

    // Defer the up-to-2 MiB ciphertext base64 decode until receipt, version, key-ID,
    // and DEK unwrap all succeed. `parse_and_verify_record_header` already validated
    // canonical base64 syntax and length.
    let decoded = verified.header.decode(&verified.envelope_bytes)?;
    drop(verified.envelope_bytes);
    Ok((verified.receipt_canonical, decoded, dek))
}

fn map_transfer_auth_err(err: CustodyError) -> CustodyError {
    if err == CustodyError::vault("Encrypted record authentication failed") {
        CustodyError::vault("Transfer authentication failed")
    } else {
        err
    }
}

pub(crate) struct OpenedTransfer {
    pub payload: Zeroizing<Vec<u8>>,
    pub metadata: JsonValue,
}

pub(crate) struct OpenedTransferWire {
    pub receipt_canonical: ReceiptCanonicalBuf,
    pub payload: Zeroizing<Vec<u8>>,
    pub encoded_meta: Zeroizing<Vec<u8>>,
}

pub(crate) fn finish_open_transfer_wire(
    project_root: &ProjectRoot,
    key_file: &Path,
    verified: VerifiedSealedTransfer,
) -> Result<OpenedTransferWire, CustodyError> {
    let (receipt_canonical, decoded, dek) =
        decapsulate_and_decode(project_root, key_file, verified)?;
    let content =
        Vault::decrypt_content_wire_with_dek(decoded, &dek).map_err(map_transfer_auth_err)?;
    Ok(OpenedTransferWire {
        receipt_canonical,
        payload: content.payload,
        encoded_meta: content.encoded_meta,
    })
}

pub(crate) fn open_transfer_core(
    project_root: &ProjectRoot,
    key_file: &Path,
    bundle: &JsonValue,
    require_default_policy: bool,
    allow_legacy_v1: bool,
) -> Result<OpenedTransfer, CustodyError> {
    // Validate the bundle structure and reject a low-order ephemeral public key before loading secrets.
    let obj = bundle
        .as_object()
        .ok_or_else(|| CustodyError::vault("Invalid transfer bundle"))?;
    let (meta, crypto) = parse_sealed_bundle_fixed(obj, require_default_policy)?;
    let receipt_val = &obj["receipt"];
    let envelope_b64 = obj["envelopeBase64"]
        .as_str()
        .ok_or_else(|| CustodyError::vault("Invalid transfer bundle"))?;
    let envelope_bytes = decode_envelope_base64(envelope_b64)?;
    let verified =
        verify_sealed_transfer_envelope(meta, receipt_val, crypto, envelope_bytes, allow_legacy_v1)?;
    let (_, decoded, dek) = decapsulate_and_decode(project_root, key_file, verified)?;

    // Decrypt the content and check the canonical metadata framing. Use one transfer
    // authentication error so callers cannot distinguish key commitment and GCM tag
    // mismatches from the key unwrap error.
    let (payload, metadata) =
        Vault::decrypt_content_with_dek(decoded, &dek).map_err(map_transfer_auth_err)?;
    Ok(OpenedTransfer { payload, metadata })
}

/// Verify and open a nine-field `SealedTransferBundle` using a recipient private key
/// file inside `project_root`. Set `allow_legacy_v1` to accept bundles containing Vault v1 records.
///
/// Before opening the private key file, check the bundle structure, canonical base64,
/// envelope hash commitment, canonical Vault record format, full receipt equality, and
/// whether the Vault record version is allowed.
pub fn open_transfer_with_options(
    project_root: &ProjectRoot,
    key_file: &Path,
    bundle: &JsonValue,
    require_default_policy: bool,
    allow_legacy_v1: bool,
) -> Result<(JsonValue, Zeroizing<Vec<u8>>, JsonValue), CustodyError> {
    let opened = open_transfer_core(
        project_root,
        key_file,
        bundle,
        require_default_policy,
        allow_legacy_v1,
    )?;
    let receipt = bundle
        .as_object()
        .and_then(|m| m.get("receipt"))
        .cloned()
        .ok_or_else(|| CustodyError::vault("Invalid transfer bundle"))?;
    Ok((receipt, opened.payload, opened.metadata))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_unique_json;
    use crate::private_files::{fchmod, openat_file_excl, random_bytes, sha256_hex_0x, write_all_fd};
    use crate::vault::{encode_canonical_json, test_counters};
    use aes_gcm::aead::{Aead, Payload};
    use std::cell::Cell;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir {
        dir: PathBuf,
        root: ProjectRoot,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "ava-transfer-ut-{}-{}-{}",
                std::process::id(),
                label,
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let root = ProjectRoot::new(&dir).unwrap();
            Self { dir, root }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn id(n: u64) -> String {
        format!("0x{:064x}", n)
    }

    #[test]
    fn test_deterministic_kat_vector_and_open_roundtrip() {
        let td = TestDir::new("kat");
        let vault_dir = td.dir.join("vault");
        let master_key = [0x11u8; 32];
        let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();

        let mut meta = BTreeMap::new();
        meta.insert(
            "kind".to_string(),
            JsonValue::String("kat-vector".to_string()),
        );
        let payload = b"Deterministic hybrid PQ KAT payload";
        let receipt = vault
            .put(
                &id(1),
                &id(2),
                JsonValue::int_u64(1),
                &id(3),
                payload,
                &JsonValue::Object(meta.clone()),
                Some(&id(0xAA)),
            )
            .unwrap();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        let (opened_receipt, encoded, dek, _, _) = vault
            .open_record_with_receipt(res_id, &id(4), &id(5), &id(6), None)
            .unwrap();
        assert_eq!(opened_receipt, receipt);

        // Use fixed secrets and randomness to reproduce the test vector.
        let recip_x25519_sk = Zeroizing::new([0x22u8; X25519_KEY_BYTES]);
        let recip_mlkem_seed = Zeroizing::new([0x33u8; MLKEM768_SEED_BYTES]);
        let (pub_key_1, key_file_bytes_1) =
            derive_recipient_keypair_from_seeds(&recip_x25519_sk, &recip_mlkem_seed).unwrap();
        let (pub_key_2, key_file_bytes_2) =
            derive_recipient_keypair_from_seeds(&recip_x25519_sk, &recip_mlkem_seed).unwrap();
        assert_eq!(pub_key_1, pub_key_2);
        assert_eq!(&*key_file_bytes_1, &*key_file_bytes_2);

        // Verify exact canonical JSON of key file on disk
        let parsed_kf = parse_unique_json(&key_file_bytes_1).unwrap();
        assert_eq!(
            encode_canonical_json(&parsed_kf).unwrap(),
            key_file_bytes_1.as_slice()
        );

        let validated = validate_recipient_public_key(&pub_key_1).unwrap();
        let eph_sk = Zeroizing::new([0x44u8; X25519_KEY_BYTES]);
        let mlkem_m = Zeroizing::new([0x55u8; 32]);
        let wrap_nonce = [0x66u8; WRAP_NONCE_BYTES];

        let bundle_1 = seal_envelope_deterministic(
            &validated,
            &receipt,
            &encoded,
            &dek,
            eph_sk.clone(),
            mlkem_m.clone(),
            wrap_nonce,
        )
        .unwrap();
        let bundle_2 = seal_envelope_deterministic(
            &validated,
            &receipt,
            &encoded,
            &dek,
            eph_sk.clone(),
            mlkem_m.clone(),
            wrap_nonce,
        )
        .unwrap();

        // Check that a repeated seal produces the same bytes in every field.
        assert_eq!(bundle_1, bundle_2);

        // Verify streaming `format_sealed_bundle_bytes` matches canonical JSON byte-for-byte
        // for both one-shot stdio and `--worker` envelope framing.
        let receipt_canon = encode_canonical_json(&receipt).unwrap();
        let det_crypto = seal_crypto_deterministic(
            &validated,
            &receipt_canon,
            &dek,
            eph_sk,
            mlkem_m,
            wrap_nonce,
        )
        .unwrap();
        let expected_stdio = encode_canonical_json(&bundle_1).unwrap();
        let streamed_stdio = format_sealed_bundle_bytes(
            &validated.recipient_key_id,
            &receipt_canon,
            &encoded,
            &det_crypto,
            b"",
            b"",
            expected_stdio.len(),
        )
        .unwrap();
        assert_eq!(&*streamed_stdio, &expected_stdio);
        let mut expected_worker = b"{\"ok\":true,\"result\":".to_vec();
        expected_worker.extend_from_slice(&expected_stdio);
        expected_worker.extend_from_slice(b"}\n");
        let streamed_worker = format_sealed_bundle_bytes(
            &validated.recipient_key_id,
            &receipt_canon,
            &encoded,
            &det_crypto,
            b"{\"ok\":true,\"result\":",
            b"}\n",
            expected_worker.len(),
        )
        .unwrap();
        assert_eq!(&*streamed_worker, &expected_worker);
        assert!(format_sealed_bundle_bytes(
            &validated.recipient_key_id,
            &receipt_canon,
            &encoded,
            &det_crypto,
            b"",
            b"",
            expected_stdio.len() - 1,
        )
        .is_err());
        let b_obj = bundle_1.as_object().unwrap();
        let key_id = pub_key_1.as_object().unwrap()["recipientKeyId"]
            .as_str()
            .unwrap();
        assert_eq!(b_obj["recipientKeyId"].as_str().unwrap(), key_id);

        // Independently verify the exact 2470-byte 7-part HKDF-SHA-256 combiner and AES-GCM wrap
        let expected_eph_sk = StaticSecret::from([0x44u8; 32]);
        let expected_eph_pk = PublicKey::from(&expected_eph_sk).to_bytes();
        assert_eq!(
            b_obj["x25519EphemeralPublicKeyBase64"].as_str().unwrap(),
            b64_encode(&expected_eph_pk)
        );
        let expected_ss_x25519 = expected_eph_sk
            .diffie_hellman(&validated.x25519_pk)
            .to_bytes();
        let (expected_ct_mlkem, expected_ss_mlkem) = validated
            .mlkem_ek
            .encapsulate_deterministic(&B32::from([0x55u8; 32]));
        assert_eq!(
            b_obj["mlkem768CiphertextBase64"].as_str().unwrap(),
            b64_encode(expected_ct_mlkem.as_slice())
        );

        let mut raw_info = Vec::with_capacity(2470);
        raw_info.extend_from_slice(b"ava-transfer:v1:x25519-mlkem768:kek\0");
        raw_info.extend_from_slice(expected_ct_mlkem.as_slice());
        raw_info.extend_from_slice(&expected_eph_pk);
        raw_info.extend_from_slice(&validated.mlkem_ek_bytes);
        raw_info.extend_from_slice(&validated.x25519_pk_bytes);
        raw_info.extend_from_slice(&sha256(&encode_canonical_json(&receipt).unwrap()));
        raw_info.extend_from_slice(key_id.as_bytes());
        assert_eq!(raw_info.len(), 2470);

        let mut raw_ikm = [0u8; 64];
        raw_ikm[..32].copy_from_slice(expected_ss_mlkem.as_slice());
        raw_ikm[32..].copy_from_slice(&expected_ss_x25519);
        let expected_kek = hkdf_sha256_block1(
            b"ava-transfer:v1:x25519-mlkem768\0",
            &[&raw_ikm],
            &[&raw_info],
        );
        let mut aad_map = BTreeMap::new();
        aad_map.insert("receipt".to_string(), receipt.clone());
        aad_map.insert(
            "recipientKeyId".to_string(),
            JsonValue::String(key_id.to_string()),
        );
        let mut expected_aad = DEK_AAD_PREFIX.to_vec();
        expected_aad
            .extend_from_slice(&encode_canonical_json(&JsonValue::Object(aad_map)).unwrap());
        assert_eq!(
            expected_aad.as_slice(),
            build_dek_aad_from_canonical(&encode_canonical_json(&receipt).unwrap(), key_id)
                .as_slice()
        );
        let expected_wrapped = Aes256Gcm::new((&*expected_kek).into())
            .encrypt(
                Nonce::from_slice(&wrap_nonce),
                Payload {
                    msg: &*dek,
                    aad: &expected_aad,
                },
            )
            .unwrap();
        assert_eq!(
            b_obj["wrappedContentKeyBase64"].as_str().unwrap(),
            b64_encode(&expected_wrapped)
        );

        // Write recipient private key file 0o600 and open the deterministic bundle
        let key_path = td.dir.join("kat-recipient.json");
        let (dir_fd, name) = open_parent_dir_fd(&td.root, &key_path).unwrap();
        let fd = openat_file_excl(dir_fd.as_raw_fd(), &name, 0o600).unwrap();
        fchmod(fd.as_raw_fd(), 0o600).unwrap();
        write_all_fd(fd.as_raw_fd(), &key_file_bytes_1).unwrap();
        drop(fd);

        let (out_receipt, out_payload, out_meta) =
            open_transfer(&td.root, &key_path, &bundle_1, true).unwrap();
        assert_eq!(out_receipt, receipt);
        assert_eq!(&*out_payload, payload);
        assert_eq!(out_meta, JsonValue::Object(meta));
    }

    #[test]
    fn test_seal_transfer_authorizer_denial_and_invalid_mlkem_key_zero_decrypts() {
        let td = TestDir::new("auth-order");
        let vault_dir = td.dir.join("vault");
        let master_key = random_bytes::<32>().unwrap();
        let auth_calls = Rc::new(Cell::new(0usize));
        let allow = Rc::new(Cell::new(false));
        let auth_calls_c = auth_calls.clone();
        let allow_c = allow.clone();
        let vault = Vault::new(
            &vault_dir,
            &master_key,
            Box::new(move |_, _, _, _| {
                auth_calls_c.set(auth_calls_c.get() + 1);
                Ok(allow_c.get())
            }),
        )
        .unwrap();

        let receipt = vault
            .put(
                &id(1),
                &id(2),
                JsonValue::int_u64(1),
                &id(3),
                b"confidential",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

        let key_path = td.dir.join("recip.json");
        let valid_pub = generate_recipient_key(&td.root, &key_path).unwrap();

        // Authorizer denial yields `AccessDenied` before any decryption.
        let before_decrypts = test_counters::decrypt_calls();
        let err = vault
            .seal_transfer(res_id, &id(4), &id(5), &id(6), None, None, &valid_pub)
            .unwrap_err();
        assert!(err.is_access_denied());
        assert_eq!(auth_calls.get(), 1);
        assert_eq!(test_counters::decrypt_calls(), before_decrypts);

        // Reject an ML-KEM-768 coefficient above the modulus before Vault access or authorization.
        let bad_mlkem_b64 = b64_encode(&[0xFFu8; MLKEM768_EK_BYTES]);
        let x25519_b64 = valid_pub.as_object().unwrap()["x25519PublicKeyBase64"]
            .as_str()
            .unwrap()
            .to_string();
        let bad_key_id = compute_recipient_key_id(&x25519_b64, &bad_mlkem_b64).unwrap();
        let bad_pub = build_recipient_public_key_json(&bad_key_id, x25519_b64, bad_mlkem_b64);

        let auth_before = auth_calls.get();
        let before_decrypts = test_counters::decrypt_calls();
        let err = vault
            .seal_transfer(res_id, &id(4), &id(5), &id(6), None, None, &bad_pub)
            .unwrap_err();
        assert!(err.is_vault_error());
        assert_eq!(
            auth_calls.get(),
            auth_before,
            "invalid ML-KEM key must reject before invoking authorizer or opening vault"
        );
        assert_eq!(test_counters::decrypt_calls(), before_decrypts);
    }

    fn set_mlkem768_coeff(ek: &mut [u8; MLKEM768_EK_BYTES], idx: usize, val: u16) {
        assert!(idx < 768);
        assert!(val < 4096);
        let pair = idx / 2;
        let base = pair * 3;
        if idx.is_multiple_of(2) {
            ek[base] = (val & 0xFF) as u8;
            ek[base + 1] = (ek[base + 1] & 0xF0) | (((val >> 8) & 0x0F) as u8);
        } else {
            ek[base + 1] = (ek[base + 1] & 0x0F) | (((val & 0x0F) as u8) << 4);
            ek[base + 2] = ((val >> 4) & 0xFF) as u8;
        }
    }

    #[test]
    fn test_low_order_x25519_points_and_non_canonical_rejected_before_auth_and_decrypt() {
        let td = TestDir::new("x25519-low-order");
        let vault_dir = td.dir.join("vault");
        let master_key = random_bytes::<32>().unwrap();
        let auth_calls = Rc::new(Cell::new(0usize));
        let auth_calls_c = auth_calls.clone();
        let vault = Vault::new(
            &vault_dir,
            &master_key,
            Box::new(move |_, _, _, _| {
                auth_calls_c.set(auth_calls_c.get() + 1);
                Ok(true)
            }),
        )
        .unwrap();

        let receipt = vault
            .put(
                &id(1),
                &id(2),
                JsonValue::int_u64(1),
                &id(3),
                b"confidential-low-order",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

        let key_path = td.dir.join("recip.json");
        let valid_pub = generate_recipient_key(&td.root, &key_path).unwrap();
        let valid_mlkem_b64 = valid_pub.as_object().unwrap()["mlkem768PublicKeyBase64"]
            .as_str()
            .unwrap()
            .to_string();
        let valid_sealed = vault
            .seal_transfer(res_id, &id(4), &id(5), &id(6), None, None, &valid_pub)
            .unwrap();
        assert_eq!(auth_calls.get(), 1);

        // Include all 7 RFC 7748 low-order points + bit-255-set non-canonical variants (14 total).
        let mut all_low_order = Vec::with_capacity(14);
        for pt in LOW_ORDER_X25519_U {
            all_low_order.push(pt);
            let mut hi = pt;
            hi[31] |= 0x80;
            all_low_order.push(hi);
        }

        let missing_key = td.dir.join("never-opened.json");
        for (idx, pt) in all_low_order.iter().enumerate() {
            let pt_b64 = b64_encode(pt);
            let key_id = compute_recipient_key_id(&pt_b64, &valid_mlkem_b64).unwrap();
            let bad_pub =
                build_recipient_public_key_json(&key_id, pt_b64.clone(), valid_mlkem_b64.clone());

            let auth_before = auth_calls.get();
            let decrypt_before = test_counters::decrypt_calls();
            let err = vault
                .seal_transfer(res_id, &id(4), &id(5), &id(6), None, None, &bad_pub)
                .unwrap_err();
            assert!(
                err.is_vault_error(),
                "low-order X25519 encoding #{idx} must fail with Vault error"
            );
            assert_eq!(
                auth_calls.get(),
                auth_before,
                "low-order X25519 encoding #{idx} must reject with 0 authorizer calls"
            );
            assert_eq!(
                test_counters::decrypt_calls(),
                decrypt_before,
                "low-order X25519 encoding #{idx} must reject with 0 decrypt calls"
            );

            // Opening rejects the low-order key before loading the recipient key and returns the uniform error.
            let mut bad_bundle = valid_sealed.clone();
            bad_bundle.as_object_mut().unwrap().insert(
                "x25519EphemeralPublicKeyBase64".to_string(),
                JsonValue::String(pt_b64),
            );
            let err_missing = open_transfer(&td.root, &missing_key, &bad_bundle, true).unwrap_err();
            assert_eq!(
                err_missing.to_string(),
                "Transfer authentication failed",
                "low-order ephemeral key #{idx} must reject before touching private key file"
            );
            let err_real = open_transfer(&td.root, &key_path, &bad_bundle, true).unwrap_err();
            assert_eq!(
                err_real.to_string(),
                "Transfer authentication failed",
                "low-order ephemeral key #{idx} must return uniform auth error"
            );
        }
    }

    #[test]
    fn test_mlkem768_ek_modulus_boundary_first_and_last_coeff_slots() {
        let td = TestDir::new("mlkem-mod-boundary");
        let vault_dir = td.dir.join("vault");
        let master_key = random_bytes::<32>().unwrap();
        let auth_calls = Rc::new(Cell::new(0usize));
        let auth_calls_c = auth_calls.clone();
        let vault = Vault::new(
            &vault_dir,
            &master_key,
            Box::new(move |_, _, _, _| {
                auth_calls_c.set(auth_calls_c.get() + 1);
                Ok(true)
            }),
        )
        .unwrap();

        let receipt = vault
            .put(
                &id(1),
                &id(2),
                JsonValue::int_u64(1),
                &id(3),
                b"mlkem-boundary-payload",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

        let key_path = td.dir.join("recip.json");
        let valid_pub = generate_recipient_key(&td.root, &key_path).unwrap();
        let x25519_b64 = valid_pub.as_object().unwrap()["x25519PublicKeyBase64"]
            .as_str()
            .unwrap()
            .to_string();
        let valid_ek = b64_decode_array::<MLKEM768_EK_BYTES>(
            valid_pub.as_object().unwrap()["mlkem768PublicKeyBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();

        for slot in [0usize, 767usize] {
            // A coefficient equal to 3329 is rejected before authorization or decryption.
            let mut bad_ek = valid_ek;
            set_mlkem768_coeff(&mut bad_ek, slot, 3329);
            let bad_ek_b64 = b64_encode(&bad_ek);
            let bad_id = compute_recipient_key_id(&x25519_b64, &bad_ek_b64).unwrap();
            let bad_pub = build_recipient_public_key_json(&bad_id, x25519_b64.clone(), bad_ek_b64);

            let auth_before = auth_calls.get();
            let decrypt_before = test_counters::decrypt_calls();
            let err = vault
                .seal_transfer(res_id, &id(4), &id(5), &id(6), None, None, &bad_pub)
                .unwrap_err();
            assert!(
                err.is_vault_error(),
                "ML-KEM-768 coeff slot {slot} == 3329 must reject"
            );
            assert_eq!(auth_calls.get(), auth_before);
            assert_eq!(test_counters::decrypt_calls(), decrypt_before);

            // A coefficient one below 3329 is accepted.
            let mut ok_ek = valid_ek;
            set_mlkem768_coeff(&mut ok_ek, slot, 3328);
            let ok_ek_b64 = b64_encode(&ok_ek);
            let ok_id = compute_recipient_key_id(&x25519_b64, &ok_ek_b64).unwrap();
            let ok_pub = build_recipient_public_key_json(&ok_id, x25519_b64.clone(), ok_ek_b64);

            assert!(
                validate_recipient_public_key(&ok_pub).is_ok(),
                "ML-KEM-768 coeff slot {slot} == 3328 must accept"
            );
            assert!(
                vault
                    .seal_transfer(res_id, &id(4), &id(5), &id(6), None, None, &ok_pub)
                    .is_ok(),
                "seal_transfer with coeff slot {slot} == 3328 must succeed"
            );
        }
    }

    #[test]
    fn test_x25519_bit255_and_plus_p_non_canonical_rejected_via_kdf_transcript_binding() {
        let td = TestDir::new("x25519-kdf-binding");
        let vault_dir = td.dir.join("vault");
        let master_key = [0x77u8; 32];
        let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();

        let receipt = vault
            .put(
                &id(1),
                &id(2),
                JsonValue::int_u64(1),
                &id(3),
                b"transcript-binding-payload",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        let (_, encoded, dek, _, _) = vault
            .open_record_with_receipt(res_id, &id(4), &id(5), &id(6), None)
            .unwrap();

        let key_path = td.dir.join("recip.json");
        let valid_pub = generate_recipient_key(&td.root, &key_path).unwrap();
        let recip = load_recipient_private_key(&td.root, &key_path).unwrap();
        let validated = validate_recipient_public_key(&valid_pub).unwrap();

        // 1. eph_pk bit-255 flip: identical X25519 DH shared secret, rejected via KDF transcript binding.
        let sealed = vault
            .seal_transfer(res_id, &id(4), &id(5), &id(6), None, None, &valid_pub)
            .unwrap();
        let eph_orig = b64_decode_array::<X25519_KEY_BYTES>(
            sealed.as_object().unwrap()["x25519EphemeralPublicKeyBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let mut eph_bit255 = eph_orig;
        eph_bit255[31] ^= 0x80;
        assert_eq!(
            recip
                .x25519_sk
                .diffie_hellman(&PublicKey::from(eph_orig))
                .to_bytes(),
            recip
                .x25519_sk
                .diffie_hellman(&PublicKey::from(eph_bit255))
                .to_bytes(),
            "bit-255 flip must yield identical X25519 DH output"
        );
        let mut flipped_eph_bundle = sealed.clone();
        flipped_eph_bundle.as_object_mut().unwrap().insert(
            "x25519EphemeralPublicKeyBase64".to_string(),
            JsonValue::String(b64_encode(&eph_bit255)),
        );
        let err = open_transfer(&td.root, &key_path, &flipped_eph_bundle, true).unwrap_err();
        assert_eq!(err.to_string(), "Transfer authentication failed");

        // 2. eph_pk +p non-canonical encoding: u = 9 (Curve25519 basepoint, prime order L) vs u + p.
        let mut u_canon = [0u8; 32];
        u_canon[0] = 9;
        let mut u_plus_p = [0xffu8; 32];
        u_plus_p[0] = 0xf6; // (2^255 - 19) + 9 = 2^255 - 10
        u_plus_p[31] = 0x7f;
        let ss_canon = recip
            .x25519_sk
            .diffie_hellman(&PublicKey::from(u_canon))
            .to_bytes();
        let ss_plus_p = recip
            .x25519_sk
            .diffie_hellman(&PublicKey::from(u_plus_p))
            .to_bytes();
        assert_eq!(
            ss_canon, ss_plus_p,
            "+p must yield identical X25519 DH output"
        );
        assert!(is_contributory_x25519_pk(&PublicKey::from(u_canon)));
        assert!(is_contributory_x25519_pk(&PublicKey::from(u_plus_p)));

        // Construct a valid bundle whose ephemeral public key is canonical u = 9.
        let m = B32::from([0x42u8; 32]);
        let (ct_mlkem_arr, ss_mlkem_raw) = validated.mlkem_ek.encapsulate_deterministic(&m);
        let mut ct_mlkem_bytes = [0u8; MLKEM768_CT_BYTES];
        ct_mlkem_bytes.copy_from_slice(ct_mlkem_arr.as_slice());
        let mut ss_mlkem = [0u8; MLKEM768_SS_BYTES];
        ss_mlkem.copy_from_slice(ss_mlkem_raw.as_slice());
        let receipt_canonical = encode_canonical_json(&receipt).unwrap();
        let (kek_canon, dek_aad) = derive_kek_and_aad(
            &ss_mlkem,
            &ss_canon,
            &KekTranscript {
                ct_mlkem: &ct_mlkem_bytes,
                eph_x25519_pk: &u_canon,
                recip_mlkem_ek: &validated.mlkem_ek_bytes,
                recip_x25519_pk: &validated.x25519_pk_bytes,
                receipt_canonical: &receipt_canonical,
                recipient_key_id: &validated.recipient_key_id,
            },
        );
        let wrap_nonce = [0x99u8; WRAP_NONCE_BYTES];
        let wrapped_dek = Aes256Gcm::new((&*kek_canon).into())
            .encrypt(
                Nonce::from_slice(&wrap_nonce),
                Payload {
                    msg: &*dek,
                    aad: &dek_aad,
                },
            )
            .unwrap();
        let mut base_u9_bundle = BTreeMap::new();
        base_u9_bundle.insert(
            "envelopeBase64".to_string(),
            JsonValue::String(b64_encode(&encoded)),
        );
        base_u9_bundle.insert(
            "mlkem768CiphertextBase64".to_string(),
            JsonValue::String(b64_encode(&ct_mlkem_bytes)),
        );
        base_u9_bundle.insert("receipt".to_string(), receipt.clone());
        base_u9_bundle.insert(
            "recipientKeyId".to_string(),
            JsonValue::String(validated.recipient_key_id.clone()),
        );
        base_u9_bundle.insert(
            "suite".to_string(),
            JsonValue::String(TRANSFER_SUITE.to_string()),
        );
        base_u9_bundle.insert("version".to_string(), JsonValue::int_u64(TRANSFER_VERSION));
        base_u9_bundle.insert(
            "wrapNonceBase64".to_string(),
            JsonValue::String(b64_encode(&wrap_nonce)),
        );
        base_u9_bundle.insert(
            "wrappedContentKeyBase64".to_string(),
            JsonValue::String(b64_encode(&wrapped_dek)),
        );
        base_u9_bundle.insert(
            "x25519EphemeralPublicKeyBase64".to_string(),
            JsonValue::String(b64_encode(&u_canon)),
        );
        let u9_bundle = JsonValue::Object(base_u9_bundle);
        // The transfer opens with canonical `u = 9`.
        let (_, opened_payload, _) = open_transfer(&td.root, &key_path, &u9_bundle, true).unwrap();
        assert_eq!(&*opened_payload, b"transcript-binding-payload");

        // Replacing eph_pk with u + p keeps identical DH secret, yet rejects via KDF transcript binding.
        let mut plus_p_eph_bundle = u9_bundle;
        plus_p_eph_bundle.as_object_mut().unwrap().insert(
            "x25519EphemeralPublicKeyBase64".to_string(),
            JsonValue::String(b64_encode(&u_plus_p)),
        );
        let err = open_transfer(&td.root, &key_path, &plus_p_eph_bundle, true).unwrap_err();
        assert_eq!(err.to_string(), "Transfer authentication failed");

        // 3. recip_pk bit-255 flip: identical DH secret & identical recipientKeyId, rejected via KDF binding.
        let mut recip_bit255 = validated.clone();
        recip_bit255.x25519_pk_bytes[31] ^= 0x80;
        recip_bit255.x25519_pk = PublicKey::from(recip_bit255.x25519_pk_bytes);
        let eph_sk = Zeroizing::new([0x55u8; X25519_KEY_BYTES]);
        let (_, ss_recip_canon) = x25519_encap(&validated.x25519_pk, eph_sk.clone()).unwrap();
        let (_, ss_recip_bit255) = x25519_encap(&recip_bit255.x25519_pk, eph_sk.clone()).unwrap();
        assert_eq!(&*ss_recip_canon, &*ss_recip_bit255);
        let bit255_recip_bundle = seal_envelope_deterministic(
            &recip_bit255,
            &receipt,
            &encoded,
            &dek,
            eph_sk.clone(),
            Zeroizing::new([0x66u8; 32]),
            [0x77u8; WRAP_NONCE_BYTES],
        )
        .unwrap();
        let err = open_transfer(&td.root, &key_path, &bit255_recip_bundle, true).unwrap_err();
        assert_eq!(err.to_string(), "Transfer authentication failed");

        // 4. recip_pk +p non-canonical encoding: identical DH secret, distinct KDF transcript KEK.
        let (_, ss_u_canon) = x25519_encap(&PublicKey::from(u_canon), eph_sk.clone()).unwrap();
        let (_, ss_u_plus_p) = x25519_encap(&PublicKey::from(u_plus_p), eph_sk).unwrap();
        assert_eq!(&*ss_u_canon, &*ss_u_plus_p);
        let (kek_recip_canon, _) = derive_kek_and_aad(
            &ss_mlkem,
            &ss_u_canon,
            &KekTranscript {
                ct_mlkem: &ct_mlkem_bytes,
                eph_x25519_pk: &eph_orig,
                recip_mlkem_ek: &validated.mlkem_ek_bytes,
                recip_x25519_pk: &u_canon,
                receipt_canonical: &receipt_canonical,
                recipient_key_id: &validated.recipient_key_id,
            },
        );
        let (kek_recip_plus_p, _) = derive_kek_and_aad(
            &ss_mlkem,
            &ss_u_plus_p,
            &KekTranscript {
                ct_mlkem: &ct_mlkem_bytes,
                eph_x25519_pk: &eph_orig,
                recip_mlkem_ek: &validated.mlkem_ek_bytes,
                recip_x25519_pk: &u_plus_p,
                receipt_canonical: &receipt_canonical,
                recipient_key_id: &validated.recipient_key_id,
            },
        );
        assert_ne!(
            &*kek_recip_canon, &*kek_recip_plus_p,
            "+p recip_pk must derive a distinct KEK via KDF transcript binding"
        );
    }

    #[test]
    fn test_is_contributory_x25519_pk_matches_montgomery_ladder_and_streaming_key_id() {
        let zero_scalar = StaticSecret::from([0u8; 32]);
        let check_equiv = |bytes: [u8; 32], expected: bool| {
            let pk = PublicKey::from(bytes);
            let fast = is_contributory_x25519_pk(&pk);
            let ladder = zero_scalar.diffie_hellman(&pk).was_contributory();
            assert_eq!(
                fast, ladder,
                "mismatch vs Montgomery ladder for {bytes:02x?}"
            );
            assert_eq!(fast, expected, "unexpected result for {bytes:02x?}");
        };

        // The seven low-order points and their bit-255-set variants are noncontributory.
        for pt in LOW_ORDER_X25519_U {
            check_equiv(pt, false);
            let mut hi = pt;
            hi[31] |= 0x80;
            check_equiv(hi, false);
        }

        // These neighboring values and alternative encodings remain contributory.
        let mut u2 = [0u8; 32];
        u2[0] = 2;
        let mut u9 = [0u8; 32];
        u9[0] = 9;
        let mut p_minus_2 = LOW_ORDER_X25519_U[4];
        p_minus_2[0] = 0xeb;
        let mut p_plus_2 = LOW_ORDER_X25519_U[6];
        p_plus_2[0] = 0xef;
        let mut u9_plus_p = [0xffu8; 32];
        u9_plus_p[0] = 0xf6;
        u9_plus_p[31] = 0x7f;
        let mut max_255 = [0xffu8; 32];
        max_255[31] = 0x7f;
        let mut near_8a = LOW_ORDER_X25519_U[2];
        near_8a[0] ^= 0x01;
        let mut near_8b = LOW_ORDER_X25519_U[3];
        near_8b[0] ^= 0x01;

        for base in [
            u2,
            u9,
            p_minus_2,
            p_plus_2,
            u9_plus_p,
            max_255,
            near_8a,
            near_8b,
            PublicKey::from(&StaticSecret::from([0x22u8; 32])).to_bytes(),
            PublicKey::from(&StaticSecret::from([0x44u8; 32])).to_bytes(),
        ] {
            check_equiv(base, true);
            let mut hi = base;
            hi[31] |= 0x80;
            check_equiv(hi, true);
        }

        // Verify streaming compute_recipient_key_id matches canonical JSON SHA-256 byte-for-byte.
        let x25519_b64 = b64_encode(&PublicKey::from(&StaticSecret::from([0x22u8; 32])).to_bytes());
        let mlkem_b64 = b64_encode(&[0x5Au8; MLKEM768_EK_BYTES]);
        let mut material = BTreeMap::new();
        material.insert(
            "mlkem768PublicKeyBase64".to_string(),
            JsonValue::String(mlkem_b64.clone()),
        );
        material.insert(
            "suite".to_string(),
            JsonValue::String(TRANSFER_SUITE.to_string()),
        );
        material.insert("version".to_string(), JsonValue::int_u64(TRANSFER_VERSION));
        material.insert(
            "x25519PublicKeyBase64".to_string(),
            JsonValue::String(x25519_b64.clone()),
        );
        let expected = sha256_hex_0x(&encode_canonical_json(&JsonValue::Object(material)).unwrap());
        assert_eq!(
            compute_recipient_key_id(&x25519_b64, &mlkem_b64).unwrap(),
            expected
        );

        // Verify stack DEK AAD matches canonical JSON at the 78-digit max-u256 policyId bound.
        const MAX_U256: &str =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let max_receipt = json_obj! {
            "appId" => JsonValue::String(id(1)),
            "caseId" => JsonValue::String(id(2)),
            "ciphertextHash" => JsonValue::String(id(3)),
            "materialClass" => JsonValue::String(id(4)),
            "policyId" => JsonValue::Int(MAX_U256.to_string()),
            "resourceId" => JsonValue::String(id(5)),
            "uri" => JsonValue::String(format!("ava-private:v1:{}", &id(5)[2..])),
        };
        let max_receipt_canonical = encode_canonical_json(&max_receipt).unwrap();
        assert_eq!(max_receipt_canonical.len(), 587);
        let stack_dek_aad = build_dek_aad_from_canonical(&max_receipt_canonical, &expected);
        assert_eq!(stack_dek_aad.len(), 721);
        let mut expected_dek_aad = DEK_AAD_PREFIX.to_vec();
        expected_dek_aad.extend_from_slice(
            &encode_canonical_json(&json_obj! {
                "receipt" => max_receipt,
                "recipientKeyId" => JsonValue::String(expected),
            })
            .unwrap(),
        );
        assert_eq!(stack_dek_aad.as_slice(), expected_dek_aad.as_slice());
    }

    #[test]
    fn test_hkdf_sha256_rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];

        let expected_prk: [u8; 32] = [
            0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b,
            0xba, 0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a,
            0xd7, 0xc2, 0xb3, 0xe5,
        ];
        let expected_okm_block1: [u8; 32] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf,
        ];

        assert_eq!(*hmac_sha256(&salt, &[&ikm], &[]), expected_prk);
        assert_eq!(
            *hkdf_sha256_block1(&salt, &[&ikm], &[&info]),
            expected_okm_block1
        );
        // Multi-part IKM and info streaming must match contiguous inputs bit-for-bit.
        assert_eq!(
            *hkdf_sha256_block1(
                &salt,
                &[&ikm[..7], &ikm[7..]],
                &[&info[..3], &[], &info[3..7], &info[7..]],
            ),
            expected_okm_block1
        );
    }

    #[test]
    fn test_hkdf_sha256_rfc5869_test_case_2_long_inputs() {
        let mut ikm = [0u8; 80];
        let mut salt = [0u8; 80];
        let mut info = [0u8; 80];
        for i in 0..80 {
            ikm[i] = i as u8;
            salt[i] = (0x60 + i) as u8;
            info[i] = (0xb0 + i) as u8;
        }

        let expected_prk: [u8; 32] = [
            0x06, 0xa6, 0xb8, 0x8c, 0x58, 0x53, 0x36, 0x1a, 0x06, 0x10, 0x4c, 0x9c, 0xeb, 0x35,
            0xb4, 0x5c, 0xef, 0x76, 0x00, 0x14, 0x90, 0x46, 0x71, 0x01, 0x4a, 0x19, 0x3f, 0x40,
            0xc1, 0x5f, 0xc2, 0x44,
        ];
        let expected_okm_block1: [u8; 32] = [
            0xb1, 0x1e, 0x39, 0x8d, 0xc8, 0x03, 0x27, 0xa1, 0xc8, 0xe7, 0xf7, 0x8c, 0x59, 0x6a,
            0x49, 0x34, 0x4f, 0x01, 0x2e, 0xda, 0x2d, 0x4e, 0xfa, 0xd8, 0xa0, 0x50, 0xcc, 0x4c,
            0x19, 0xaf, 0xa9, 0x7c,
        ];

        // 80-byte salt exceeds the 64-byte SHA-256 HMAC block size, exercising RFC 2104 key hashing.
        assert_eq!(*hmac_sha256(&salt, &[&ikm], &[]), expected_prk);
        assert_eq!(
            *hkdf_sha256_block1(&salt, &[&ikm], &[&info]),
            expected_okm_block1
        );
        assert_eq!(
            *hkdf_sha256_block1(&salt, &[&ikm], &[&info[..17], &info[17..64], &info[64..]]),
            expected_okm_block1
        );
    }

    #[test]
    fn test_hkdf_sha256_rfc5869_test_case_3_empty_salt_and_info() {
        let ikm = [0x0bu8; 22];
        let expected_prk: [u8; 32] = [
            0x19, 0xef, 0x24, 0xa3, 0x2c, 0x71, 0x7b, 0x16, 0x7f, 0x33, 0xa9, 0x1d, 0x6f, 0x64,
            0x8b, 0xdf, 0x96, 0x59, 0x67, 0x76, 0xaf, 0xdb, 0x63, 0x77, 0xac, 0x43, 0x4c, 0x1c,
            0x29, 0x3c, 0xcb, 0x04,
        ];
        let expected_okm_block1: [u8; 32] = [
            0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c,
            0x5a, 0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f,
            0x3c, 0x73, 0x8d, 0x2d,
        ];

        assert_eq!(*hmac_sha256(&[], &[&ikm], &[]), expected_prk);
        assert_eq!(*hmac_sha256(&[0u8; 32], &[&ikm], &[]), expected_prk);
        assert_eq!(*hkdf_sha256_block1(&[], &[&ikm], &[]), expected_okm_block1);
        assert_eq!(
            *hkdf_sha256_block1(&[0u8; 32], &[&ikm], &[&[]]),
            expected_okm_block1
        );
    }

    #[test]
    fn test_open_transfer_v2_key_commitment_gcm_and_forged_dek_uniform_error() {
        let td = TestDir::new("v2-key-commit-transfer");
        let vault_dir = td.dir.join("vault");
        let master_key = [0x11u8; 32];
        let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();

        let mut meta = BTreeMap::new();
        meta.insert(
            "kind".to_string(),
            JsonValue::String("key-commit-transfer".to_string()),
        );
        let payload = b"Key-committed uniform transfer error verification payload";
        let receipt = vault
            .put(
                &id(1),
                &id(2),
                JsonValue::int_u64(1),
                &id(3),
                payload,
                &JsonValue::Object(meta.clone()),
                Some(&id(0xCC)),
            )
            .unwrap();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        let (_, encoded_v2, real_dek, _, _) = vault
            .open_record_with_receipt(res_id, &id(4), &id(5), &id(6), None)
            .unwrap();
        let v2_rec = parse_unique_json(&encoded_v2).unwrap();
        assert_eq!(
            v2_rec.as_object().unwrap()["version"],
            JsonValue::int_u64(2)
        );

        let key_path = td.dir.join("recip.json");
        let pub_key = generate_recipient_key(&td.root, &key_path).unwrap();
        let validated = validate_recipient_public_key(&pub_key).unwrap();

        // Helper: re-seal an arbitrary record bytes + DEK with updated receipt.ciphertextHash
        let seal_custom = |rec_bytes: &[u8], dek_to_seal: &KeyBytes, nonce_byte: u8| -> JsonValue {
            let mut r = receipt.clone();
            r.as_object_mut().unwrap().insert(
                "ciphertextHash".to_string(),
                JsonValue::String(sha256_hex_0x(rec_bytes)),
            );
            seal_envelope_deterministic(
                &validated,
                &r,
                rec_bytes,
                dek_to_seal,
                Zeroizing::new([0x40u8 ^ nonce_byte; X25519_KEY_BYTES]),
                Zeroizing::new([0x50u8 ^ nonce_byte; 32]),
                [0x60u8 ^ nonce_byte; WRAP_NONCE_BYTES],
            )
            .unwrap()
        };

        // 0. Baseline valid v2 deterministic seal + open roundtrip
        let valid_bundle = seal_custom(&encoded_v2, &real_dek, 1);
        let (out_r, out_p, out_m) =
            open_transfer(&td.root, &key_path, &valid_bundle, true).unwrap();
        assert_eq!(out_r, receipt);
        assert_eq!(&*out_p, payload);
        assert_eq!(out_m, JsonValue::Object(meta.clone()));

        // A changed key commitment yields the uniform authentication error even with a
        // recomputed ciphertext hash and a correctly wrapped DEK.
        let mut kc_tampered_rec = v2_rec.clone();
        let mut kc_bytes = b64_decode_array::<32>(
            v2_rec.as_object().unwrap()["keyCommitment"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        kc_bytes[15] ^= 0x01;
        kc_tampered_rec.as_object_mut().unwrap().insert(
            "keyCommitment".to_string(),
            JsonValue::String(b64_encode(&kc_bytes)),
        );
        let kc_tampered_bytes = encode_canonical_json(&kc_tampered_rec).unwrap();
        let kc_bundle = seal_custom(&kc_tampered_bytes, &real_dek, 2);
        let err_kc = open_transfer(&td.root, &key_path, &kc_bundle, true).unwrap_err();
        assert_eq!(err_kc.to_string(), "Transfer authentication failed");

        // A changed ciphertext also yields the uniform error when the commitment, DEK,
        // and updated ciphertext hash are valid.
        let mut ct_tampered_rec = v2_rec.clone();
        let mut ct_bytes = b64_decode(
            v2_rec.as_object().unwrap()["ciphertext"].as_str().unwrap(),
            None,
            None,
        )
        .unwrap();
        ct_bytes[0] ^= 0x01;
        ct_tampered_rec.as_object_mut().unwrap().insert(
            "ciphertext".to_string(),
            JsonValue::String(b64_encode(&ct_bytes)),
        );
        let ct_tampered_bytes = encode_canonical_json(&ct_tampered_rec).unwrap();
        let ct_bundle = seal_custom(&ct_tampered_bytes, &real_dek, 3);
        let err_ct = open_transfer(&td.root, &key_path, &ct_bundle, true).unwrap_err();
        assert_eq!(err_ct.to_string(), "Transfer authentication failed");

        // The v2 commitment rejects a forged DEK even when the ciphertext decrypts
        // with that key and the commitment is valid for the original DEK.
        let forged_dek = Zeroizing::new([0xEFu8; 32]);
        let ctx_json = encode_canonical_json(&v2_rec.as_object().unwrap()["context"]).unwrap();
        let mut content_aad_v2 = b"ava-private:v2:content\0".to_vec();
        content_aad_v2.extend_from_slice(&ctx_json);
        let data_nonce =
            b64_decode_array::<12>(v2_rec.as_object().unwrap()["dataNonce"].as_str().unwrap())
                .unwrap();
        let forged_enc_key = hmac_sha256(
            &*forged_dek,
            &[b"ava-private:v2:enc-key\0", &data_nonce, &content_aad_v2],
            &[],
        );
        let meta_bytes = encode_canonical_json(&JsonValue::Object(meta)).unwrap();
        let mut forged_pt = Vec::new();
        forged_pt.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
        forged_pt.extend_from_slice(&meta_bytes);
        forged_pt.extend_from_slice(b"forged-transfer-payload");
        let forged_ct = Aes256Gcm::new((&*forged_enc_key).into())
            .encrypt(
                Nonce::from_slice(&data_nonce),
                Payload {
                    msg: &forged_pt,
                    aad: &content_aad_v2,
                },
            )
            .unwrap();
        let mut forged_rec = v2_rec.clone();
        forged_rec.as_object_mut().unwrap().insert(
            "ciphertext".to_string(),
            JsonValue::String(b64_encode(&forged_ct)),
        );
        let forged_rec_bytes = encode_canonical_json(&forged_rec).unwrap();
        let forged_bundle = seal_custom(&forged_rec_bytes, &forged_dek, 4);
        let err_forged = open_transfer(&td.root, &key_path, &forged_bundle, true).unwrap_err();
        assert_eq!(err_forged.to_string(), "Transfer authentication failed");

        // 4. Legacy v1 record deterministic KAT + open_transfer roundtrip & uniform GCM error
        let v1_res_id = id(0xDD);
        let mut v1_ctx_map = BTreeMap::new();
        v1_ctx_map.insert("appId".to_string(), JsonValue::String(id(1)));
        v1_ctx_map.insert("caseId".to_string(), JsonValue::String(id(2)));
        v1_ctx_map.insert("materialClass".to_string(), JsonValue::String(id(3)));
        v1_ctx_map.insert("policyId".to_string(), JsonValue::int_u64(1));
        v1_ctx_map.insert(
            "resourceId".to_string(),
            JsonValue::String(v1_res_id.clone()),
        );
        let v1_ctx = JsonValue::Object(v1_ctx_map.clone());
        let v1_ctx_json = encode_canonical_json(&v1_ctx).unwrap();
        let mut v1_key_aad = b"ava-private:v1:key\0".to_vec();
        v1_key_aad.extend_from_slice(&v1_ctx_json);
        let mut v1_content_aad = b"ava-private:v1:content\0".to_vec();
        v1_content_aad.extend_from_slice(&v1_ctx_json);
        let v1_dek = Zeroizing::new([0x77u8; 32]);
        let v1_wrap_nonce = [0x88u8; 12];
        let v1_data_nonce = [0x99u8; 12];
        let v1_wrapped = Aes256Gcm::new((&master_key).into())
            .encrypt(
                Nonce::from_slice(&v1_wrap_nonce),
                Payload {
                    msg: v1_dek.as_slice(),
                    aad: &v1_key_aad,
                },
            )
            .unwrap();
        let v1_meta = JsonValue::Object(BTreeMap::new());
        let v1_meta_bytes = encode_canonical_json(&v1_meta).unwrap();
        let mut v1_pt = Vec::new();
        v1_pt.extend_from_slice(&(v1_meta_bytes.len() as u32).to_be_bytes());
        v1_pt.extend_from_slice(&v1_meta_bytes);
        v1_pt.extend_from_slice(b"legacy-v1-transfer-kat");
        let v1_ct = Aes256Gcm::new((&*v1_dek).into())
            .encrypt(
                Nonce::from_slice(&v1_data_nonce),
                Payload {
                    msg: &v1_pt,
                    aad: &v1_content_aad,
                },
            )
            .unwrap();
        let mut v1_rec_map = BTreeMap::new();
        v1_rec_map.insert(
            "ciphertext".to_string(),
            JsonValue::String(b64_encode(&v1_ct)),
        );
        v1_rec_map.insert("context".to_string(), v1_ctx);
        v1_rec_map.insert(
            "dataNonce".to_string(),
            JsonValue::String(b64_encode(&v1_data_nonce)),
        );
        v1_rec_map.insert("version".to_string(), JsonValue::int_u64(1));
        v1_rec_map.insert(
            "wrapNonce".to_string(),
            JsonValue::String(b64_encode(&v1_wrap_nonce)),
        );
        v1_rec_map.insert(
            "wrappedKey".to_string(),
            JsonValue::String(b64_encode(&v1_wrapped)),
        );
        let v1_encoded = encode_canonical_json(&JsonValue::Object(v1_rec_map.clone())).unwrap();
        let v1_receipt = Vault::build_receipt(v1_ctx_map.clone(), &v1_encoded).unwrap();
        let v1_bundle = seal_envelope_deterministic(
            &validated,
            &v1_receipt,
            &v1_encoded,
            &v1_dek,
            Zeroizing::new([0x31u8; X25519_KEY_BYTES]),
            Zeroizing::new([0x32u8; 32]),
            [0x33u8; WRAP_NONCE_BYTES],
        )
        .unwrap();
        // By default, `open_transfer` rejects v1 before reading the recipient private key file.
        let missing_key = td.dir.join("missing-v1-recip.json");
        let err_v1_missing = open_transfer(&td.root, &missing_key, &v1_bundle, true).unwrap_err();
        assert_eq!(
            err_v1_missing.to_string(),
            "Legacy vault v1 transfer requires explicit opt-in"
        );
        let err_v1_default = open_transfer(&td.root, &key_path, &v1_bundle, true).unwrap_err();
        assert_eq!(
            err_v1_default.to_string(),
            "Legacy vault v1 transfer requires explicit opt-in"
        );
        let err_v1_opt_false =
            open_transfer_with_options(&td.root, &key_path, &v1_bundle, true, false).unwrap_err();
        assert_eq!(
            err_v1_opt_false.to_string(),
            "Legacy vault v1 transfer requires explicit opt-in"
        );

        // Opting in allows a genuine v1 transfer to open.
        let (v1_out_r, v1_out_p, v1_out_m) =
            open_transfer_with_options(&td.root, &key_path, &v1_bundle, true, true).unwrap();
        assert_eq!(v1_out_r, v1_receipt);
        assert_eq!(&*v1_out_p, b"legacy-v1-transfer-kat");
        assert_eq!(v1_out_m, v1_meta);

        // A v1 ciphertext change with a recomputed hash is rejected at the default version
        // gate. Opting in reaches authentication and yields the uniform error.
        let mut bad_v1_ct = v1_ct;
        bad_v1_ct[0] ^= 0x01;
        let mut bad_v1_map = v1_rec_map;
        bad_v1_map.insert(
            "ciphertext".to_string(),
            JsonValue::String(b64_encode(&bad_v1_ct)),
        );
        let bad_v1_encoded = encode_canonical_json(&JsonValue::Object(bad_v1_map)).unwrap();
        let bad_v1_receipt = Vault::build_receipt(v1_ctx_map, &bad_v1_encoded).unwrap();
        let bad_v1_bundle = seal_envelope_deterministic(
            &validated,
            &bad_v1_receipt,
            &bad_v1_encoded,
            &v1_dek,
            Zeroizing::new([0x34u8; X25519_KEY_BYTES]),
            Zeroizing::new([0x35u8; 32]),
            [0x36u8; WRAP_NONCE_BYTES],
        )
        .unwrap();
        let err_v1_rejected = open_transfer(&td.root, &key_path, &bad_v1_bundle, true).unwrap_err();
        assert_eq!(
            err_v1_rejected.to_string(),
            "Legacy vault v1 transfer requires explicit opt-in"
        );
        let err_v1 = open_transfer_with_options(&td.root, &key_path, &bad_v1_bundle, true, true)
            .unwrap_err();
        assert_eq!(err_v1.to_string(), "Transfer authentication failed");

        // Oversized envelopeBase64 returns "Encrypted record too large" instead of "Invalid transfer bundle".
        let mut oversized_bundle = valid_bundle;
        oversized_bundle.as_object_mut().unwrap().insert(
            "envelopeBase64".to_string(),
            JsonValue::String("A".repeat(MAX_ENVELOPE_B64_LEN + 4)),
        );
        let err_oversized =
            open_transfer(&td.root, &key_path, &oversized_bundle, true).unwrap_err();
        assert_eq!(err_oversized.to_string(), "Encrypted record too large");
    }
}
