mod common;

use ava_custody::json::{canonical_json, parse_unique_json, JsonValue};
use ava_custody::private_files::{b64_decode, b64_encode, random_bytes, sha256_hex};
use ava_custody::transfer::{
    generate_recipient_key, open_transfer, open_transfer_with_options,
    validate_recipient_public_key, MLKEM768_EK_BYTES, TRANSFER_SUITE, TRANSFER_VERSION,
};
use ava_custody::vault::{Vault, MAX_PLAINTEXT_BYTES};
use common::{contains_subslice, identifier, json_obj, write_legacy_v1_record, TempDir};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

/// RFC 7748 small-order X25519 points (order 1, 2, 8, and non-canonical p-1, p, p+1).
const LOW_ORDER_X25519_POINTS: [[u8; 32]; 7] = [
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

fn allow_all_vault(dir: &std::path::Path, master_key: &[u8; 32]) -> Vault {
    Vault::new(dir, master_key, Box::new(|_, _, _, _| Ok(true))).unwrap()
}

fn compute_pub_key_id(x25519_b64: &str, mlkem_b64: &str) -> String {
    let mat = json_obj(vec![
        (
            "mlkem768PublicKeyBase64",
            JsonValue::String(mlkem_b64.to_string()),
        ),
        ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
        ("version", JsonValue::int_u64(TRANSFER_VERSION)),
        (
            "x25519PublicKeyBase64",
            JsonValue::String(x25519_b64.to_string()),
        ),
    ]);
    format!("0x{}", sha256_hex(&canonical_json(&mat).unwrap()))
}

fn flip_one_bit_b64(encoded: &str) -> String {
    let mut bytes = b64_decode(encoded, None, None).unwrap();
    let idx = bytes.len() / 2;
    bytes[idx] ^= 0x01;
    b64_encode(&bytes)
}

fn flip_one_nibble_hex32(hex: &str) -> String {
    let mut bytes = hex.as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
    String::from_utf8(bytes).unwrap()
}

#[test]
fn test_pq_transfer_roundtrip_empty_utf8_float_and_exact_2mib_boundary() {
    let sender = TempDir::new("pq-rt-sender");
    let recipient = TempDir::new("pq-rt-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&sender.dir.join("vault"), &master_key);

    let key_path = recipient.dir.join("recipient-key.json");
    let pub_key = generate_recipient_key(&recipient.root, &key_path).unwrap();

    // Verify 0o600, nlink == 1, exact 5-key public bundle, exact 5-key canonical private key file
    let key_meta = fs::symlink_metadata(&key_path).unwrap();
    assert_eq!(key_meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(key_meta.nlink(), 1);
    assert_eq!(pub_key.as_object().unwrap().len(), 5);
    let raw_key_file = fs::read(&key_path).unwrap();
    let parsed_key_file = parse_unique_json(&raw_key_file).unwrap();
    assert_eq!(parsed_key_file.as_object().unwrap().len(), 5);
    assert_eq!(canonical_json(&parsed_key_file).unwrap(), raw_key_file);

    // 1. Empty payload + empty metadata
    let empty_meta = json_obj(vec![]);
    let receipt_empty = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"",
            &empty_meta,
            None,
        )
        .unwrap();
    let res_empty = receipt_empty.as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    let sealed_empty = vault
        .seal_transfer(
            res_empty,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();
    let (r_out, p_out, m_out) =
        open_transfer(&recipient.root, &key_path, &sealed_empty, true).unwrap();
    assert_eq!(r_out, receipt_empty);
    assert!(p_out.is_empty());
    assert_eq!(m_out, empty_meta);

    // 2. UTF-8 + float + nested metadata
    let rich_meta = json_obj(vec![
        (
            "label",
            JsonValue::String("αβγ-line1\nline2\u{2028}ok".to_string()),
        ),
        ("score", JsonValue::Float(42.25)),
        (
            "tags",
            JsonValue::Array(vec![
                JsonValue::String("pq".to_string()),
                JsonValue::Bool(true),
            ]),
        ),
    ]);
    let rich_payload = b"Governed hybrid post-quantum confidential payload";
    let receipt_rich = vault
        .put(
            &identifier(11),
            &identifier(12),
            JsonValue::int_u64(1),
            &identifier(13),
            rich_payload,
            &rich_meta,
            None,
        )
        .unwrap();
    let res_rich = receipt_rich.as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    let sealed_rich = vault
        .seal_transfer(
            res_rich,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();
    let (r_out, p_out, m_out) =
        open_transfer(&recipient.root, &key_path, &sealed_rich, true).unwrap();
    assert_eq!(r_out, receipt_rich);
    assert_eq!(&*p_out, rich_payload);
    assert_eq!(m_out, rich_meta);

    // 3. Exact 2 MiB max plaintext boundary: 4 + meta.len() + payload.len() == MAX_PLAINTEXT_BYTES
    let max_meta = json_obj(vec![("boundary", JsonValue::String("2mib".to_string()))]);
    let meta_bytes = canonical_json(&max_meta).unwrap();
    let max_payload_len = MAX_PLAINTEXT_BYTES - 4 - meta_bytes.len();
    let mut max_payload = vec![0u8; max_payload_len];
    for (i, b) in max_payload.iter_mut().enumerate() {
        *b = ((i * 31 + 17) & 0xFF) as u8;
    }
    let receipt_max = vault
        .put(
            &identifier(21),
            &identifier(22),
            JsonValue::int_u64(1),
            &identifier(23),
            &max_payload,
            &max_meta,
            None,
        )
        .unwrap();
    let res_max = receipt_max.as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    let sealed_max = vault
        .seal_transfer(
            res_max,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();
    let (r_out, p_out, m_out) =
        open_transfer(&recipient.root, &key_path, &sealed_max, true).unwrap();
    assert_eq!(r_out, receipt_max);
    assert_eq!(p_out.len(), max_payload_len);
    assert_eq!(&*p_out, max_payload.as_slice());
    assert_eq!(m_out, max_meta);

    // 4. Non-default policyId (u256) accepted when require_default_policy == false, rejected when true
    let big_policy = JsonValue::int_u64(99);
    let receipt_p99 = vault
        .put(
            &identifier(31),
            &identifier(32),
            big_policy,
            &identifier(33),
            b"policy-99",
            &empty_meta,
            None,
        )
        .unwrap();
    let res_p99 = receipt_p99.as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    let sealed_p99 = vault
        .seal_transfer(
            res_p99,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();
    assert!(open_transfer(&recipient.root, &key_path, &sealed_p99, true).is_err());
    let (r_p99, p_p99, _) = open_transfer(&recipient.root, &key_path, &sealed_p99, false).unwrap();
    assert_eq!(r_p99, receipt_p99);
    assert_eq!(&*p_p99, b"policy-99");
}

#[test]
fn test_sealed_bundle_zero_leakage_and_exact_ciphertext_hash_commitment() {
    let sender = TempDir::new("pq-leak-sender");
    let recipient = TempDir::new("pq-leak-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&sender.dir.join("vault"), &master_key);

    let key_path = recipient.dir.join("recip.json");
    let pub_key = generate_recipient_key(&recipient.root, &key_path).unwrap();

    let secret_payload = b"TOP-SECRET-PAYLOAD-MARKER-987654321";
    let secret_meta = json_obj(vec![(
        "secretField",
        JsonValue::String("TOP-SECRET-METADATA-MARKER-123456789".to_string()),
    )]);
    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            secret_payload,
            &secret_meta,
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

    // Use the raw DEK from the legacy export API to check that the sealed output omits it.
    let legacy = vault
        .export_for_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
        )
        .unwrap();
    let dek_b64 = legacy.as_object().unwrap()["contentKeyBase64"]
        .as_str()
        .unwrap();
    let dek_raw = b64_decode(dek_b64, Some(32), None).unwrap();

    let sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();
    let sealed_bytes = canonical_json(&sealed).unwrap();
    let env_bytes = b64_decode(
        sealed.as_object().unwrap()["envelopeBase64"]
            .as_str()
            .unwrap(),
        None,
        None,
    )
    .unwrap();

    // The transfer preserves the exact receipt commitment used on chain.
    let expected_ct_hash = receipt.as_object().unwrap()["ciphertextHash"]
        .as_str()
        .unwrap();
    assert_eq!(format!("0x{}", sha256_hex(&env_bytes)), expected_ct_hash);
    let env_json = parse_unique_json(&env_bytes).unwrap();
    assert_eq!(
        env_json.as_object().unwrap()["version"],
        JsonValue::int_u64(2)
    );
    assert!(env_json.as_object().unwrap().contains_key("keyCommitment"));

    // Check the sealed bundle and envelope for exposed plaintext, metadata, master key, or raw DEK.
    let mk_b64 = b64_encode(&master_key);
    for needle in [
        secret_payload.as_slice(),
        b"TOP-SECRET-METADATA-MARKER-123456789".as_slice(),
        b"secretField".as_slice(),
        master_key.as_slice(),
        mk_b64.as_bytes(),
        dek_raw.as_slice(),
        dek_b64.as_bytes(),
    ] {
        assert!(!contains_subslice(&sealed_bytes, needle));
        assert!(!contains_subslice(&env_bytes, needle));
    }
}

#[test]
fn test_one_bit_tamper_failure_on_every_bundle_and_receipt_field() {
    let sender = TempDir::new("pq-tamper-sender");
    let recipient = TempDir::new("pq-tamper-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&sender.dir.join("vault"), &master_key);

    let key_path = recipient.dir.join("recip.json");
    let pub_key = generate_recipient_key(&recipient.root, &key_path).unwrap();

    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"tamper-check-payload",
            &json_obj(vec![("a", JsonValue::String("b".to_string()))]),
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();

    // Altering KEM or DEK fields yields the same "Transfer authentication failed" error.
    for field in [
        "mlkem768CiphertextBase64",
        "x25519EphemeralPublicKeyBase64",
        "wrapNonceBase64",
        "wrappedContentKeyBase64",
    ] {
        let mut tampered = sealed.clone();
        let orig = tampered.as_object().unwrap()[field]
            .as_str()
            .unwrap()
            .to_string();
        tampered.as_object_mut().unwrap().insert(
            field.to_string(),
            JsonValue::String(flip_one_bit_b64(&orig)),
        );
        let err = open_transfer(&recipient.root, &key_path, &tampered, true).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Transfer authentication failed",
            "field {field} must return uniform authentication error"
        );
    }

    // Flip one bit in the encoded envelope.
    {
        let mut tampered = sealed.clone();
        let orig = tampered.as_object().unwrap()["envelopeBase64"]
            .as_str()
            .unwrap()
            .to_string();
        tampered.as_object_mut().unwrap().insert(
            "envelopeBase64".to_string(),
            JsonValue::String(flip_one_bit_b64(&orig)),
        );
        assert!(open_transfer(&recipient.root, &key_path, &tampered, true).is_err());
    }

    // Flip one bit in `recipientKeyId`.
    {
        let mut tampered = sealed.clone();
        let orig = tampered.as_object().unwrap()["recipientKeyId"]
            .as_str()
            .unwrap()
            .to_string();
        tampered.as_object_mut().unwrap().insert(
            "recipientKeyId".to_string(),
            JsonValue::String(flip_one_nibble_hex32(&orig)),
        );
        assert!(open_transfer(&recipient.root, &key_path, &tampered, true).is_err());
    }

    // Alter each of the seven receipt fields in turn.
    for hex_field in [
        "appId",
        "caseId",
        "materialClass",
        "resourceId",
        "ciphertextHash",
    ] {
        let mut tampered = sealed.clone();
        let r_obj = tampered
            .as_object_mut()
            .unwrap()
            .get_mut("receipt")
            .unwrap()
            .as_object_mut()
            .unwrap();
        let orig = r_obj[hex_field].as_str().unwrap().to_string();
        r_obj.insert(
            hex_field.to_string(),
            JsonValue::String(flip_one_nibble_hex32(&orig)),
        );
        assert!(
            open_transfer(&recipient.root, &key_path, &tampered, true).is_err(),
            "tampered receipt.{hex_field} must fail"
        );
    }

    // Altering `receipt.policyId` fails even when the default policy is optional.
    {
        let mut tampered = sealed.clone();
        tampered
            .as_object_mut()
            .unwrap()
            .get_mut("receipt")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("policyId".to_string(), JsonValue::int_u64(2));
        assert!(open_transfer(&recipient.root, &key_path, &tampered, false).is_err());
    }

    // receipt.uri tampered
    {
        let mut tampered = sealed.clone();
        let r_obj = tampered
            .as_object_mut()
            .unwrap()
            .get_mut("receipt")
            .unwrap()
            .as_object_mut()
            .unwrap();
        let orig = r_obj["uri"].as_str().unwrap().to_string();
        let flipped = format!(
            "{}{}",
            &orig[..orig.len() - 1],
            if orig.ends_with('0') { '1' } else { '0' }
        );
        r_obj.insert("uri".to_string(), JsonValue::String(flipped));
        assert!(open_transfer(&recipient.root, &key_path, &tampered, true).is_err());
    }

    // Verify that a commitment mismatch is reported before loading the recipient private key.
    {
        let mut tampered = sealed.clone();
        let orig = tampered.as_object().unwrap()["envelopeBase64"]
            .as_str()
            .unwrap()
            .to_string();
        tampered.as_object_mut().unwrap().insert(
            "envelopeBase64".to_string(),
            JsonValue::String(flip_one_bit_b64(&orig)),
        );
        let missing_key = recipient.dir.join("does-not-exist.json");
        let err = open_transfer(&recipient.root, &missing_key, &tampered, true).unwrap_err();
        assert_eq!(err.to_string(), "Transfer envelope commitment mismatch");
    }
}

#[test]
fn test_version_suite_shape_base64_and_wrong_recipient_key_rejected() {
    let sender = TempDir::new("pq-shape-sender");
    let recipient = TempDir::new("pq-shape-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&sender.dir.join("vault"), &master_key);

    let key_a = recipient.dir.join("recip-a.json");
    let pub_a = generate_recipient_key(&recipient.root, &key_a).unwrap();
    let key_b = recipient.dir.join("recip-b.json");
    let pub_b = generate_recipient_key(&recipient.root, &key_b).unwrap();

    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"shape-test",
            &json_obj(vec![]),
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_a,
        )
        .unwrap();

    // Wrong version
    for bad_ver in [JsonValue::int_u64(2), JsonValue::String("1".to_string())] {
        let mut b = sealed.clone();
        b.as_object_mut()
            .unwrap()
            .insert("version".to_string(), bad_ver.clone());
        assert!(open_transfer(&recipient.root, &key_a, &b, true).is_err());

        let mut p = pub_a.clone();
        p.as_object_mut()
            .unwrap()
            .insert("version".to_string(), bad_ver);
        assert!(validate_recipient_public_key(&p).is_err());
    }

    // Wrong suite (downgrade attempts)
    for bad_suite in ["x25519", "mlkem768", "x25519-mlkem1024", ""] {
        let mut b = sealed.clone();
        b.as_object_mut().unwrap().insert(
            "suite".to_string(),
            JsonValue::String(bad_suite.to_string()),
        );
        assert!(open_transfer(&recipient.root, &key_a, &b, true).is_err());

        let mut p = pub_a.clone();
        p.as_object_mut().unwrap().insert(
            "suite".to_string(),
            JsonValue::String(bad_suite.to_string()),
        );
        assert!(validate_recipient_public_key(&p).is_err());
    }

    // Extra / missing keys
    {
        let mut b = sealed.clone();
        b.as_object_mut()
            .unwrap()
            .insert("extra".to_string(), JsonValue::Bool(true));
        assert!(open_transfer(&recipient.root, &key_a, &b, true).is_err());

        let mut b2 = sealed.clone();
        b2.as_object_mut().unwrap().remove("wrapNonceBase64");
        assert!(open_transfer(&recipient.root, &key_a, &b2, true).is_err());

        let mut p = pub_a.clone();
        p.as_object_mut()
            .unwrap()
            .insert("extra".to_string(), JsonValue::Null);
        assert!(validate_recipient_public_key(&p).is_err());

        let mut p2 = pub_a.clone();
        p2.as_object_mut().unwrap().remove("suite");
        assert!(validate_recipient_public_key(&p2).is_err());
    }

    // Non-canonical base64: missing `=` padding and non-zero trailing bits
    {
        let mut b = sealed.clone();
        let eph = b.as_object().unwrap()["x25519EphemeralPublicKeyBase64"]
            .as_str()
            .unwrap()
            .trim_end_matches('=')
            .to_string();
        b.as_object_mut().unwrap().insert(
            "x25519EphemeralPublicKeyBase64".to_string(),
            JsonValue::String(eph),
        );
        assert!(open_transfer(&recipient.root, &key_a, &b, true).is_err());

        // Non-zero trailing bits on 32-byte value (44-char base64 ends with `X=`; flip bit 0 of char 42)
        let mut b2 = sealed.clone();
        let orig = b2.as_object().unwrap()["x25519EphemeralPublicKeyBase64"]
            .as_str()
            .unwrap()
            .to_string();
        let mut chars: Vec<char> = orig.chars().collect();
        assert_eq!(chars[43], '=');
        // Use 'B', whose base64 index 1 has nonzero low bits.
        chars[42] = 'B';
        let non_canon: String = chars.into_iter().collect();
        b2.as_object_mut().unwrap().insert(
            "x25519EphemeralPublicKeyBase64".to_string(),
            JsonValue::String(non_canon),
        );
        assert!(open_transfer(&recipient.root, &key_a, &b2, true).is_err());
    }

    // The wrong key fails the key ID check. Changing the bundle ID to match reaches KEM/GCM authentication.
    let err_normal = open_transfer(&recipient.root, &key_b, &sealed, true).unwrap_err();
    assert_eq!(err_normal.to_string(), "Transfer recipient key mismatch");

    let mut swapped = sealed.clone();
    swapped.as_object_mut().unwrap().insert(
        "recipientKeyId".to_string(),
        pub_b.as_object().unwrap()["recipientKeyId"].clone(),
    );
    let err_swapped = open_transfer(&recipient.root, &key_b, &swapped, true).unwrap_err();
    assert_eq!(err_swapped.to_string(), "Transfer authentication failed");
}

#[test]
fn test_low_order_x25519_points_and_invalid_mlkem_key_rejected() {
    let sender = TempDir::new("pq-loworder-sender");
    let recipient = TempDir::new("pq-loworder-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&sender.dir.join("vault"), &master_key);

    let key_path = recipient.dir.join("recip.json");
    let valid_pub = generate_recipient_key(&recipient.root, &key_path).unwrap();
    let valid_mlkem_b64 = valid_pub.as_object().unwrap()["mlkem768PublicKeyBase64"]
        .as_str()
        .unwrap()
        .to_string();
    let valid_x25519_b64 = valid_pub.as_object().unwrap()["x25519PublicKeyBase64"]
        .as_str()
        .unwrap()
        .to_string();

    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"low-order-test",
            &json_obj(vec![]),
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let valid_sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &valid_pub,
        )
        .unwrap();

    for (idx, pt) in LOW_ORDER_X25519_POINTS.iter().enumerate() {
        let pt_b64 = b64_encode(pt);
        // Rejected on seal_transfer
        let key_id = compute_pub_key_id(&pt_b64, &valid_mlkem_b64);
        let bad_pub = json_obj(vec![
            (
                "mlkem768PublicKeyBase64",
                JsonValue::String(valid_mlkem_b64.clone()),
            ),
            ("recipientKeyId", JsonValue::String(key_id)),
            ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
            ("version", JsonValue::int_u64(TRANSFER_VERSION)),
            ("x25519PublicKeyBase64", JsonValue::String(pt_b64.clone())),
        ]);
        assert!(
            vault
                .seal_transfer(
                    res_id,
                    &identifier(4),
                    &identifier(5),
                    &identifier(6),
                    None,
                    None,
                    &bad_pub,
                )
                .is_err(),
            "low-order point #{idx} must be rejected on seal_transfer"
        );

        // Rejected on open_transfer
        let mut bad_bundle = valid_sealed.clone();
        bad_bundle.as_object_mut().unwrap().insert(
            "x25519EphemeralPublicKeyBase64".to_string(),
            JsonValue::String(pt_b64),
        );
        assert!(
            open_transfer(&recipient.root, &key_path, &bad_bundle, true).is_err(),
            "low-order point #{idx} must be rejected on open_transfer"
        );
    }

    // Reject coefficients above the ML-KEM-768 modulus before invoking the authorizer.
    let bad_mlkem_b64 = b64_encode(&[0xFFu8; MLKEM768_EK_BYTES]);
    let bad_mlkem_id = compute_pub_key_id(&valid_x25519_b64, &bad_mlkem_b64);
    let bad_mlkem_pub = json_obj(vec![
        ("mlkem768PublicKeyBase64", JsonValue::String(bad_mlkem_b64)),
        ("recipientKeyId", JsonValue::String(bad_mlkem_id)),
        ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
        ("version", JsonValue::int_u64(TRANSFER_VERSION)),
        ("x25519PublicKeyBase64", JsonValue::String(valid_x25519_b64)),
    ]);
    assert!(validate_recipient_public_key(&bad_mlkem_pub).is_err());

    let deny_vault = Vault::new(
        sender.dir.join("vault"),
        &master_key,
        Box::new(|_, _, _, _| Ok(false)),
    )
    .unwrap();
    let err = deny_vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &bad_mlkem_pub,
        )
        .unwrap_err();
    assert!(
        err.is_vault_error(),
        "invalid ML-KEM key must fail with Vault error before invoking authorizer"
    );
}

#[test]
fn test_tampered_or_non_canonical_recipient_key_file_rejected() {
    let sender = TempDir::new("pq-kf-sender");
    let recipient = TempDir::new("pq-kf-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&sender.dir.join("vault"), &master_key);

    let key_path = recipient.dir.join("recip.json");
    let pub_key = generate_recipient_key(&recipient.root, &key_path).unwrap();
    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"keyfile-integrity",
            &json_obj(vec![]),
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();

    let orig_bytes = fs::read(&key_path).unwrap();
    let orig_json = parse_unique_json(&orig_bytes).unwrap();

    // Alter the first 32 bytes of the ML-KEM-768 seed that derive the encapsulation key and key ID.
    let mut bad_seed = orig_json.clone();
    let s = bad_seed.as_object().unwrap()["mlkem768SeedBase64"]
        .as_str()
        .unwrap()
        .to_string();
    let mut seed_bytes = b64_decode(&s, Some(64), None).unwrap();
    seed_bytes[0] ^= 0x01;
    bad_seed.as_object_mut().unwrap().insert(
        "mlkem768SeedBase64".to_string(),
        JsonValue::String(b64_encode(&seed_bytes)),
    );
    let p1 = recipient.write_key_bytes("bad-seed.json", &canonical_json(&bad_seed).unwrap());
    assert!(open_transfer(&recipient.root, &p1, &sealed, true).is_err());

    // Alter the X25519 secret key to create a key ID mismatch.
    let mut bad_x = orig_json.clone();
    let x = bad_x.as_object().unwrap()["x25519SecretKeyBase64"]
        .as_str()
        .unwrap()
        .to_string();
    bad_x.as_object_mut().unwrap().insert(
        "x25519SecretKeyBase64".to_string(),
        JsonValue::String(flip_one_bit_b64(&x)),
    );
    let p2 = recipient.write_key_bytes("bad-x.json", &canonical_json(&bad_x).unwrap());
    assert!(open_transfer(&recipient.root, &p2, &sealed, true).is_err());

    // Reject key file JSON with a trailing newline or extra whitespace.
    let mut with_nl = orig_bytes.clone();
    with_nl.push(b'\n');
    let p3 = recipient.write_key_bytes("non-canon.json", &with_nl);
    assert!(open_transfer(&recipient.root, &p3, &sealed, true).is_err());

    let spaced = String::from_utf8(orig_bytes).unwrap().replace(':', ": ");
    let p4 = recipient.write_key_bytes("spaced.json", spaced.as_bytes());
    assert!(open_transfer(&recipient.root, &p4, &sealed, true).is_err());
}

#[test]
fn test_authorizer_and_transfer_validator_rejection() {
    let td = TempDir::new("pq-validator");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&td.dir.join("vault"), &master_key);
    let key_path = td.dir.join("recip.json");
    let pub_key = generate_recipient_key(&td.root, &key_path).unwrap();

    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"validator-payload",
            &json_obj(vec![("flag", JsonValue::Bool(false))]),
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

    // An authorizer override that returns false yields `AccessDenied`.
    let deny_auth =
        |_: &JsonValue, _: &str, _: &str, _: &str| -> Result<bool, String> { Ok(false) };
    let err = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            Some(&deny_auth),
            None,
            &pub_key,
        )
        .unwrap_err();
    assert!(err.is_access_denied());

    // A transfer validator that returns false yields `AccessDenied`.
    let v_false = |_: &[u8], _: &JsonValue| -> Result<bool, String> { Ok(false) };
    let err = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            Some(&v_false),
            &pub_key,
        )
        .unwrap_err();
    assert!(err.is_access_denied());

    // A transfer validator error yields `AccessDenied`.
    let v_err = |_: &[u8], _: &JsonValue| -> Result<bool, String> { Err("nope".to_string()) };
    let err = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            Some(&v_err),
            &pub_key,
        )
        .unwrap_err();
    assert!(err.is_access_denied());

    // A transfer validator panic yields `AccessDenied`.
    let v_panic = |_: &[u8], _: &JsonValue| -> Result<bool, String> { panic!("boom") };
    let err = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            Some(&v_panic),
            &pub_key,
        )
        .unwrap_err();
    assert!(err.is_access_denied());

    // The transfer succeeds when the validator returns true.
    let v_ok = |p: &[u8], m: &JsonValue| -> Result<bool, String> {
        Ok(p == b"validator-payload" && m.as_object().unwrap()["flag"] == JsonValue::Bool(false))
    };
    let sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            Some(&v_ok),
            &pub_key,
        )
        .unwrap();
    let (_, payload, _) = open_transfer(&td.root, &key_path, &sealed, true).unwrap();
    assert_eq!(&*payload, b"validator-payload");
}

#[test]
fn test_posix_confinement_on_generate_and_open_transfer() {
    let sender = TempDir::new("pq-conf-sender");
    let recipient = TempDir::new("pq-conf-recip");
    let outside = TempDir::new("pq-conf-outside");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&sender.dir.join("vault"), &master_key);

    // 1. generate_recipient_key refuses existing file (O_EXCL)
    let key_path = recipient.dir.join("recip.json");
    let pub_key = generate_recipient_key(&recipient.root, &key_path).unwrap();
    assert!(generate_recipient_key(&recipient.root, &key_path).is_err());

    // 2. generate_recipient_key refuses `..` traversal, outside root, symlink parent, symlink leaf
    assert!(
        generate_recipient_key(&recipient.root, std::path::Path::new("../escape.json")).is_err()
    );
    assert!(generate_recipient_key(&recipient.root, &outside.dir.join("out.json")).is_err());

    let real_sub = recipient.dir.join("real-sub");
    fs::create_dir(&real_sub).unwrap();
    let link_sub = recipient.dir.join("link-sub");
    symlink(&real_sub, &link_sub).unwrap();
    assert!(generate_recipient_key(&recipient.root, &link_sub.join("k.json")).is_err());

    let leaf_link = recipient.dir.join("leaf-link.json");
    symlink(recipient.dir.join("target-new.json"), &leaf_link).unwrap();
    assert!(generate_recipient_key(&recipient.root, &leaf_link).is_err());

    // Seal a valid bundle to test open_transfer confinement
    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"confinement-check",
            &json_obj(vec![]),
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();

    // 3. open_transfer refuses 0o644 key file
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(open_transfer(&recipient.root, &key_path, &sealed, true).is_err());
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 4. open_transfer refuses hardlinked (nlink == 2) key file
    let hardlink = recipient.dir.join("recip-hardlink.json");
    fs::hard_link(&key_path, &hardlink).unwrap();
    assert!(open_transfer(&recipient.root, &key_path, &sealed, true).is_err());
    fs::remove_file(&hardlink).unwrap();

    // 5. open_transfer refuses symlink leaf
    let sym_leaf = recipient.dir.join("recip-sym.json");
    symlink(&key_path, &sym_leaf).unwrap();
    assert!(open_transfer(&recipient.root, &sym_leaf, &sealed, true).is_err());

    // 6. open_transfer refuses outside-root key file and `..` traversal
    let outside_key = outside.write_key_bytes("recip.json", &fs::read(&key_path).unwrap());
    assert!(open_transfer(&recipient.root, &outside_key, &sealed, true).is_err());
    assert!(open_transfer(
        &recipient.root,
        std::path::Path::new("../recip.json"),
        &sealed,
        true
    )
    .is_err());

    // Confirm valid key still opens cleanly once restored
    let (_, payload, _) = open_transfer(&recipient.root, &key_path, &sealed, true).unwrap();
    assert_eq!(&*payload, b"confinement-check");
}

fn set_mlkem768_ek_coeff(ek: &mut [u8; MLKEM768_EK_BYTES], idx: usize, val: u16) {
    assert!(idx < 768 && val < 4096);
    let base = (idx / 2) * 3;
    if idx.is_multiple_of(2) {
        ek[base] = (val & 0xFF) as u8;
        ek[base + 1] = (ek[base + 1] & 0xF0) | (((val >> 8) & 0x0F) as u8);
    } else {
        ek[base + 1] = (ek[base + 1] & 0x0F) | (((val & 0x0F) as u8) << 4);
        ek[base + 2] = ((val >> 4) & 0xFF) as u8;
    }
}

#[test]
fn test_adversarial_rfc7748_and_fips203_boundary_vectors() {
    let sender = TempDir::new("pq-adv-sender");
    let recipient = TempDir::new("pq-adv-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault = allow_all_vault(&sender.dir.join("vault"), &master_key);
    let deny_vault = Vault::new(
        sender.dir.join("vault"),
        &master_key,
        Box::new(|_, _, _, _| Ok(false)),
    )
    .unwrap();

    let key_path = recipient.dir.join("recip.json");
    let valid_pub = generate_recipient_key(&recipient.root, &key_path).unwrap();
    let valid_mlkem_b64 = valid_pub.as_object().unwrap()["mlkem768PublicKeyBase64"]
        .as_str()
        .unwrap()
        .to_string();
    let valid_x25519_b64 = valid_pub.as_object().unwrap()["x25519PublicKeyBase64"]
        .as_str()
        .unwrap()
        .to_string();
    let valid_ek_bytes: [u8; MLKEM768_EK_BYTES] =
        b64_decode(&valid_mlkem_b64, Some(MLKEM768_EK_BYTES), None)
            .unwrap()
            .try_into()
            .unwrap();

    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"adversarial-boundary-payload",
            &json_obj(vec![]),
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let valid_sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &valid_pub,
        )
        .unwrap();

    // The seven low-order coordinates and their bit-255-set variants produce the same
    // authentication error before authorization or private key loading.
    let missing_key = recipient.dir.join("absent.json");
    for pt in LOW_ORDER_X25519_POINTS {
        let mut hi = pt;
        hi[31] |= 0x80;
        for variant in [pt, hi] {
            let pt_b64 = b64_encode(&variant);
            let bad_pub = json_obj(vec![
                (
                    "mlkem768PublicKeyBase64",
                    JsonValue::String(valid_mlkem_b64.clone()),
                ),
                (
                    "recipientKeyId",
                    JsonValue::String(compute_pub_key_id(&pt_b64, &valid_mlkem_b64)),
                ),
                ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
                ("version", JsonValue::int_u64(TRANSFER_VERSION)),
                ("x25519PublicKeyBase64", JsonValue::String(pt_b64.clone())),
            ]);
            assert!(validate_recipient_public_key(&bad_pub).is_err());
            // A Vault error here confirms rejection occurred before the denying authorizer ran.
            let err = deny_vault
                .seal_transfer(
                    res_id,
                    &identifier(4),
                    &identifier(5),
                    &identifier(6),
                    None,
                    None,
                    &bad_pub,
                )
                .unwrap_err();
            assert!(err.is_vault_error());

            let mut bad_bundle = valid_sealed.clone();
            bad_bundle.as_object_mut().unwrap().insert(
                "x25519EphemeralPublicKeyBase64".to_string(),
                JsonValue::String(pt_b64),
            );
            assert_eq!(
                open_transfer(&recipient.root, &missing_key, &bad_bundle, true)
                    .unwrap_err()
                    .to_string(),
                "Transfer authentication failed"
            );
            assert_eq!(
                open_transfer(&recipient.root, &key_path, &bad_bundle, true)
                    .unwrap_err()
                    .to_string(),
                "Transfer authentication failed"
            );
        }
    }

    // 2. ML-KEM-768 EK single 12-bit coefficient boundary: 3329 (reject) vs 3328 (accept) at first & last slots.
    for slot in [0usize, 767usize] {
        let mut bad_ek = valid_ek_bytes;
        set_mlkem768_ek_coeff(&mut bad_ek, slot, 3329);
        let bad_b64 = b64_encode(&bad_ek);
        let bad_pub = json_obj(vec![
            (
                "mlkem768PublicKeyBase64",
                JsonValue::String(bad_b64.clone()),
            ),
            (
                "recipientKeyId",
                JsonValue::String(compute_pub_key_id(&valid_x25519_b64, &bad_b64)),
            ),
            ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
            ("version", JsonValue::int_u64(TRANSFER_VERSION)),
            (
                "x25519PublicKeyBase64",
                JsonValue::String(valid_x25519_b64.clone()),
            ),
        ]);
        assert!(validate_recipient_public_key(&bad_pub).is_err());
        assert!(deny_vault
            .seal_transfer(
                res_id,
                &identifier(4),
                &identifier(5),
                &identifier(6),
                None,
                None,
                &bad_pub,
            )
            .unwrap_err()
            .is_vault_error());

        let mut ok_ek = valid_ek_bytes;
        set_mlkem768_ek_coeff(&mut ok_ek, slot, 3328);
        let ok_b64 = b64_encode(&ok_ek);
        let ok_pub = json_obj(vec![
            ("mlkem768PublicKeyBase64", JsonValue::String(ok_b64.clone())),
            (
                "recipientKeyId",
                JsonValue::String(compute_pub_key_id(&valid_x25519_b64, &ok_b64)),
            ),
            ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
            ("version", JsonValue::int_u64(TRANSFER_VERSION)),
            (
                "x25519PublicKeyBase64",
                JsonValue::String(valid_x25519_b64.clone()),
            ),
        ]);
        assert!(validate_recipient_public_key(&ok_pub).is_ok());
        assert!(vault
            .seal_transfer(
                res_id,
                &identifier(4),
                &identifier(5),
                &identifier(6),
                None,
                None,
                &ok_pub,
            )
            .is_ok());
    }

    // 3. Non-canonical X25519 bit-255 flip on eph_pk and recip_pk rejected via KDF transcript binding.
    let mut eph_bytes = b64_decode(
        valid_sealed.as_object().unwrap()["x25519EphemeralPublicKeyBase64"]
            .as_str()
            .unwrap(),
        Some(32),
        None,
    )
    .unwrap();
    eph_bytes[31] ^= 0x80;
    let mut flipped_eph = valid_sealed.clone();
    flipped_eph.as_object_mut().unwrap().insert(
        "x25519EphemeralPublicKeyBase64".to_string(),
        JsonValue::String(b64_encode(&eph_bytes)),
    );
    assert_eq!(
        open_transfer(&recipient.root, &key_path, &flipped_eph, true)
            .unwrap_err()
            .to_string(),
        "Transfer authentication failed"
    );

    let mut recip_x_bytes = b64_decode(&valid_x25519_b64, Some(32), None).unwrap();
    recip_x_bytes[31] ^= 0x80;
    let flipped_recip_x_b64 = b64_encode(&recip_x_bytes);
    let flipped_recip_pub = json_obj(vec![
        (
            "mlkem768PublicKeyBase64",
            JsonValue::String(valid_mlkem_b64.clone()),
        ),
        (
            "recipientKeyId",
            JsonValue::String(compute_pub_key_id(&flipped_recip_x_b64, &valid_mlkem_b64)),
        ),
        ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
        ("version", JsonValue::int_u64(TRANSFER_VERSION)),
        (
            "x25519PublicKeyBase64",
            JsonValue::String(flipped_recip_x_b64),
        ),
    ]);
    let sealed_to_flipped = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &flipped_recip_pub,
        )
        .unwrap();
    assert_eq!(
        open_transfer(&recipient.root, &key_path, &sealed_to_flipped, true)
            .unwrap_err()
            .to_string(),
        "Transfer recipient key mismatch"
    );
    // Even if recipientKeyId is rewritten to the real canonical recipientKeyId, KDF transcript binding rejects.
    let mut forged_id_bundle = sealed_to_flipped;
    forged_id_bundle.as_object_mut().unwrap().insert(
        "recipientKeyId".to_string(),
        valid_pub.as_object().unwrap()["recipientKeyId"].clone(),
    );
    assert_eq!(
        open_transfer(&recipient.root, &key_path, &forged_id_bundle, true)
            .unwrap_err()
            .to_string(),
        "Transfer authentication failed"
    );
}

#[test]
fn test_legacy_v1_record_seal_and_open_transfer_compat() {
    let sender = TempDir::new("pq-v1-compat-sender");
    let recipient = TempDir::new("pq-v1-compat-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault_dir = sender.dir.join("vault");
    let vault = allow_all_vault(&vault_dir, &master_key);

    let key_path = recipient.dir.join("recip.json");
    let pub_key = generate_recipient_key(&recipient.root, &key_path).unwrap();

    let v1_res = identifier(0x202);
    let v1_payload = b"Legacy v1 Vault record transferred via PQ hybrid envelope";
    let v1_meta = json_obj(vec![("legacy", JsonValue::Bool(true))]);
    let v1_receipt = write_legacy_v1_record(
        &vault_dir,
        &master_key,
        &identifier(1),
        &identifier(2),
        JsonValue::int_u64(1),
        &identifier(3),
        &v1_res,
        v1_payload,
        &v1_meta,
    );

    let sealed = vault
        .seal_transfer(
            &v1_res,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();
    let env_bytes = b64_decode(
        sealed.as_object().unwrap()["envelopeBase64"]
            .as_str()
            .unwrap(),
        None,
        None,
    )
    .unwrap();
    let env_json = parse_unique_json(&env_bytes).unwrap();
    assert_eq!(
        env_json.as_object().unwrap()["version"],
        JsonValue::int_u64(1)
    );
    assert_eq!(env_json.as_object().unwrap().len(), 6);

    // By default, `open_transfer` rejects v1 before reading the recipient key file.
    let missing_key = recipient.dir.join("absent-v1-key.json");
    let err_missing = open_transfer(&recipient.root, &missing_key, &sealed, true).unwrap_err();
    assert_eq!(
        err_missing.to_string(),
        "Legacy vault v1 transfer requires explicit opt-in"
    );
    let err_default = open_transfer(&recipient.root, &key_path, &sealed, true).unwrap_err();
    assert_eq!(
        err_default.to_string(),
        "Legacy vault v1 transfer requires explicit opt-in"
    );
    let err_opt_false =
        open_transfer_with_options(&recipient.root, &key_path, &sealed, true, false).unwrap_err();
    assert_eq!(
        err_opt_false.to_string(),
        "Legacy vault v1 transfer requires explicit opt-in"
    );

    // Opting in allows a genuine legacy v1 bundle to open.
    let (out_receipt, out_payload, out_meta) =
        open_transfer_with_options(&recipient.root, &key_path, &sealed, true, true).unwrap();
    assert_eq!(out_receipt, v1_receipt);
    assert_eq!(&*out_payload, v1_payload);
    assert_eq!(out_meta, v1_meta);
}
