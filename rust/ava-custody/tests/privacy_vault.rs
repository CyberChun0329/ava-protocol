mod common;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ava_custody::json::{canonical_json, parse_unique_json, JsonValue};
use ava_custody::private_files::{b64_decode, b64_encode, random_bytes, sha256_hex};
use ava_custody::vault::{build_aad, CustodyError, Vault, MAX_PLAINTEXT_BYTES, MAX_RECORD_BYTES};
use common::{
    contains_subslice, hmac_sha256_ref, identifier, json_obj, write_legacy_v1_record, TempDir,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::rc::Rc;

type AuthCallLog = Rc<RefCell<Vec<(JsonValue, String, String, String)>>>;

struct VaultFixture {
    _tmp: TempDir,
    base: PathBuf,
    store: PathBuf,
    key: [u8; 32],
    allowed: Rc<Cell<bool>>,
    calls: AuthCallLog,
    vault: Vault,
    payload: Vec<u8>,
    metadata: JsonValue,
}

impl VaultFixture {
    fn new(label: &str) -> Self {
        let tmp = TempDir::new(label);
        let base = tmp.dir.clone();
        let store = base.join("vault");
        let key = random_bytes::<32>().unwrap();
        let allowed = Rc::new(Cell::new(true));
        let calls = Rc::new(RefCell::new(Vec::new()));
        let a = allowed.clone();
        let c = calls.clone();
        let vault = Vault::new(
            &store,
            &key,
            Box::new(move |receipt, p, r, u| {
                c.borrow_mut()
                    .push((receipt.clone(), p.to_string(), r.to_string(), u.to_string()));
                Ok(a.get())
            }),
        )
        .unwrap();
        let metadata = json_obj(vec![
            (
                "originalFilename",
                JsonValue::String("private-alice-record.txt".to_string()),
            ),
            (
                "actorIdentity",
                JsonValue::String("alice@example.invalid".to_string()),
            ),
            (
                "nested",
                json_obj(vec![(
                    "token",
                    JsonValue::String("secret-token".to_string()),
                )]),
            ),
        ]);
        Self {
            _tmp: tmp,
            base,
            store,
            key,
            allowed,
            calls,
            vault,
            payload: b"Confidential application record payload.\n".to_vec(),
            metadata,
        }
    }

    fn put_default(&self) -> JsonValue {
        self.vault
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(3),
                &self.payload,
                &self.metadata,
                None,
            )
            .unwrap()
    }

    fn rec_path(&self, receipt: &JsonValue) -> PathBuf {
        let res = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        self.store.join(format!("{}.json", &res[2..]))
    }

    fn mutate(&self, receipt: &JsonValue, op: impl FnOnce(&mut JsonValue)) {
        let p = self.rec_path(receipt);
        let mut rec = parse_unique_json(&fs::read(&p).unwrap()).unwrap();
        op(&mut rec);
        fs::write(&p, canonical_json(&rec).unwrap()).unwrap();
    }
}

#[test]
fn test_round_trip_receipt_commitment_and_private_disk_contents() {
    let f = VaultFixture::new("roundtrip");
    let receipt = f.put_default();
    let r_obj = receipt.as_object().unwrap();
    assert_eq!(r_obj.len(), 7);
    let res_id = r_obj["resourceId"].as_str().unwrap();
    assert_eq!(f.vault.receipt(res_id).unwrap(), receipt);
    assert_eq!(
        r_obj["uri"].as_str().unwrap(),
        format!("ava-private:v1:{}", &res_id[2..])
    );
    assert!(f.calls.borrow().is_empty());

    let (got_payload, got_meta) = f
        .vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap();
    assert_eq!(got_payload, f.payload);
    assert_eq!(got_meta, f.metadata);
    assert_eq!(f.calls.borrow().len(), 1);
    assert_eq!(f.calls.borrow()[0].0, receipt);

    let stored = fs::read(f.rec_path(&receipt)).unwrap();
    let stored_json = parse_unique_json(&stored).unwrap();
    let stored_obj = stored_json.as_object().unwrap();
    assert_eq!(stored_obj.len(), 7);
    assert_eq!(stored_obj["version"], JsonValue::int_u64(2));
    assert_eq!(
        b64_decode(
            stored_obj["keyCommitment"].as_str().unwrap(),
            Some(32),
            None
        )
        .unwrap()
        .len(),
        32
    );
    assert_eq!(
        r_obj["ciphertextHash"].as_str().unwrap(),
        format!("0x{}", sha256_hex(&stored))
    );
    for secret in [
        f.payload.as_slice(),
        &f.key,
        b"private-alice-record.txt",
        b"alice@example.invalid",
        b"secret-token",
    ] {
        assert!(!contains_subslice(&stored, secret));
    }
    assert_eq!(
        fs::metadata(&f.store).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(f.rec_path(&receipt))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(fs::read_dir(&f.store).unwrap().count(), 1);
}

#[test]
fn test_transfer_exports_only_selected_authenticated_envelope_and_key() {
    let f = VaultFixture::new("transfer");
    let first = f.put_default();
    let second = f.put_default();
    let first_id = first.as_object().unwrap()["resourceId"].as_str().unwrap();

    let transfer = f
        .vault
        .export_for_transfer(
            first_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
        )
        .unwrap();
    let t_obj = transfer.as_object().unwrap();
    assert_eq!(t_obj.len(), 2);
    let encoded = b64_decode(t_obj["envelopeBase64"].as_str().unwrap(), None, None).unwrap();
    let dek = b64_decode(t_obj["contentKeyBase64"].as_str().unwrap(), Some(32), None).unwrap();
    assert_eq!(
        first.as_object().unwrap()["ciphertextHash"]
            .as_str()
            .unwrap(),
        format!("0x{}", sha256_hex(&encoded))
    );
    assert_ne!(dek.as_slice(), &f.key);

    let rec = parse_unique_json(&encoded).unwrap();
    let rec_obj = rec.as_object().unwrap();
    assert_eq!(rec_obj["version"], JsonValue::int_u64(2));
    let data_nonce = b64_decode(rec_obj["dataNonce"].as_str().unwrap(), Some(12), None).unwrap();
    let mut content_aad_v2 = b"ava-private:v2:content\0".to_vec();
    content_aad_v2.extend_from_slice(&canonical_json(&rec_obj["context"]).unwrap());
    let expected_kc = hmac_sha256_ref(
        &dek,
        &[b"ava-private:v2:key-commit\0", &data_nonce, &content_aad_v2],
    );
    assert_eq!(
        rec_obj["keyCommitment"].as_str().unwrap(),
        b64_encode(&expected_kc)
    );
    let enc_key = hmac_sha256_ref(
        &dek,
        &[b"ava-private:v2:enc-key\0", &data_nonce, &content_aad_v2],
    );
    let cipher = Aes256Gcm::new_from_slice(&enc_key).unwrap();
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&data_nonce),
            Payload {
                msg: &b64_decode(rec_obj["ciphertext"].as_str().unwrap(), None, None).unwrap(),
                aad: &content_aad_v2,
            },
        )
        .unwrap();
    assert!(pt.ends_with(&f.payload));

    let other = parse_unique_json(&fs::read(f.rec_path(&second)).unwrap()).unwrap();
    let other_obj = other.as_object().unwrap();
    let other_nonce = b64_decode(other_obj["dataNonce"].as_str().unwrap(), Some(12), None).unwrap();
    let mut other_aad_v2 = b"ava-private:v2:content\0".to_vec();
    other_aad_v2.extend_from_slice(&canonical_json(&other_obj["context"]).unwrap());
    let other_enc_key = hmac_sha256_ref(
        &dek,
        &[b"ava-private:v2:enc-key\0", &other_nonce, &other_aad_v2],
    );
    assert!(Aes256Gcm::new_from_slice(&other_enc_key)
        .unwrap()
        .decrypt(
            Nonce::from_slice(&other_nonce),
            Payload {
                msg: &b64_decode(other_obj["ciphertext"].as_str().unwrap(), None, None).unwrap(),
                aad: &other_aad_v2,
            },
        )
        .is_err());

    f.allowed.set(false);
    let err = f
        .vault
        .export_for_transfer(
            first_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
        )
        .unwrap_err();
    assert!(err.is_access_denied());

    // The validator can deny access even after authorization.
    f.allowed.set(true);
    let validator = |_: &[u8], _: &JsonValue| Ok(false);
    let err = f
        .vault
        .export_for_transfer(
            first_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            Some(&validator),
        )
        .unwrap_err();
    assert!(err.is_access_denied());
}

#[test]
fn test_no_cached_grants_and_revocation_is_immediate_on_next_read() {
    let f = VaultFixture::new("revocation");
    let receipt = f.put_default();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    for _ in 0..2 {
        f.vault
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap();
    }
    f.allowed.set(false);
    assert!(f
        .vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
    assert_eq!(f.calls.borrow().len(), 3);
}

#[test]
fn test_per_read_authorizer_does_not_replace_default_or_accept_truthy_values() {
    let f = VaultFixture::new("per-read-auth");
    let receipt = f.put_default();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let observed = Rc::new(RefCell::new(Vec::new()));
    let obs = observed.clone();
    let allow = move |actual: &JsonValue, _: &str, _: &str, _: &str| -> Result<bool, String> {
        obs.borrow_mut().push(actual.clone());
        Ok(true)
    };

    f.allowed.set(false);
    let (got, _) = f
        .vault
        .read_with_authorizer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            Some(&allow),
        )
        .unwrap();
    assert_eq!(got, f.payload);
    assert_eq!(*observed.borrow(), vec![receipt.clone()]);
    assert!(f
        .vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
    let deny = |_: &JsonValue, _: &str, _: &str, _: &str| -> Result<bool, String> { Ok(false) };
    assert!(f
        .vault
        .read_with_authorizer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            Some(&deny),
        )
        .unwrap_err()
        .is_access_denied());
}

#[test]
fn test_wrong_key_fails_but_ciphertext_receipt_is_key_independent() {
    let f = VaultFixture::new("wrong-key");
    let receipt = f.put_default();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let wrong_key = random_bytes::<32>().unwrap();
    let wrong = Vault::new(&f.store, &wrong_key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    assert_eq!(wrong.receipt(res_id).unwrap(), receipt);
    assert!(wrong
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_vault_error());
}

#[test]
fn test_each_encrypted_component_detects_tampering() {
    let f = VaultFixture::new("tamper-comp");
    for field in [
        "ciphertext",
        "wrappedKey",
        "wrapNonce",
        "dataNonce",
        "keyCommitment",
    ] {
        let receipt = f.put_default();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        f.mutate(&receipt, |rec| {
            let map = rec.as_object_mut().unwrap();
            let mut raw = b64_decode(map[field].as_str().unwrap(), None, None).unwrap();
            raw[0] ^= 1;
            map.insert(field.to_string(), JsonValue::String(b64_encode(&raw)));
        });
        assert!(f
            .vault
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap_err()
            .is_vault_error());
    }
}

#[test]
fn test_all_public_context_is_authenticated() {
    let f = VaultFixture::new("tamper-ctx");
    for field in ["appId", "caseId", "policyId", "materialClass"] {
        let receipt = f.put_default();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        f.mutate(&receipt, |rec| {
            let ctx = rec
                .as_object_mut()
                .unwrap()
                .get_mut("context")
                .unwrap()
                .as_object_mut()
                .unwrap();
            let val = if field == "policyId" {
                JsonValue::int_u64(99)
            } else {
                JsonValue::String(identifier(99))
            };
            ctx.insert(field.to_string(), val);
        });
        assert!(f
            .vault
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap_err()
            .is_vault_error());
    }
}

#[test]
fn test_resource_context_and_cross_record_ciphertext_swaps_fail() {
    let f = VaultFixture::new("cross-swap");
    let first = f.put_default();
    let second = f.put_default();
    let first_rec = parse_unique_json(&fs::read(f.rec_path(&first)).unwrap()).unwrap();
    let first_obj = first_rec.as_object().unwrap();

    for field in ["wrappedKey", "ciphertext", "keyCommitment"] {
        let target = f.put_default();
        let target_id = target.as_object().unwrap()["resourceId"].as_str().unwrap();
        f.mutate(&target, |other| {
            other
                .as_object_mut()
                .unwrap()
                .insert(field.to_string(), first_obj[field].clone());
        });
        assert!(f
            .vault
            .read(target_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap_err()
            .is_vault_error());
    }

    fs::write(f.rec_path(&second), fs::read(f.rec_path(&first)).unwrap()).unwrap();
    let second_id = second.as_object().unwrap()["resourceId"].as_str().unwrap();
    assert!(f
        .vault
        .read(second_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_vault_error());
}

#[test]
fn test_identical_inputs_have_distinct_ciphertexts_and_random_ids() {
    let f = VaultFixture::new("distinct-ct");
    let first = f.put_default();
    let second = f.put_default();
    assert_ne!(
        first.as_object().unwrap()["resourceId"],
        second.as_object().unwrap()["resourceId"]
    );
    assert_ne!(
        first.as_object().unwrap()["ciphertextHash"],
        second.as_object().unwrap()["ciphertextHash"]
    );
    let one = parse_unique_json(&fs::read(f.rec_path(&first)).unwrap()).unwrap();
    let two = parse_unique_json(&fs::read(f.rec_path(&second)).unwrap()).unwrap();
    let o1 = one.as_object().unwrap();
    let o2 = two.as_object().unwrap();
    for field in [
        "wrappedKey",
        "ciphertext",
        "dataNonce",
        "wrapNonce",
        "keyCommitment",
    ] {
        assert_ne!(o1[field], o2[field]);
    }
}

#[test]
fn test_put_is_exclusive_and_never_overwrites() {
    let f = VaultFixture::new("exclusive-put");
    let explicit = identifier(100);
    let receipt = f
        .vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            &f.payload,
            &f.metadata,
            Some(&explicit),
        )
        .unwrap();
    let original = fs::read(f.rec_path(&receipt)).unwrap();
    assert!(f
        .vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"replacement",
            &f.metadata,
            Some(&explicit),
        )
        .unwrap_err()
        .is_vault_error());
    assert_eq!(original, fs::read(f.rec_path(&receipt)).unwrap());
}

#[test]
fn test_invalid_context_and_actor_values_fail_closed() {
    let f = VaultFixture::new("invalid-ctx");
    let bad_ids = [
        "../escape".to_string(),
        identifier(1).to_uppercase(),
        format!("0x{}", "0".repeat(64)),
        format!("0x{}", "f".repeat(63)),
    ];
    for bad in &bad_ids {
        assert!(f
            .vault
            .put(
                bad,
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(3),
                &f.payload,
                &f.metadata,
                None
            )
            .is_err());
        assert!(f
            .vault
            .put(
                &identifier(1),
                bad,
                JsonValue::int_u64(1),
                &identifier(3),
                &f.payload,
                &f.metadata,
                None
            )
            .is_err());
        assert!(f
            .vault
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                bad,
                &f.payload,
                &f.metadata,
                None
            )
            .is_err());
        assert!(f
            .vault
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(3),
                &f.payload,
                &f.metadata,
                Some(bad)
            )
            .is_err());
    }

    // The largest uint256 is accepted. Reject zero, negative and out-of-range integers, booleans, and strings.
    let bad_policies = [
        JsonValue::Int("0".to_string()),
        JsonValue::Int("-1".to_string()),
        JsonValue::Int(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
                .to_string(),
        ),
        JsonValue::Bool(true),
        JsonValue::String("1".to_string()),
    ];
    for bad_pol in bad_policies {
        assert!(f
            .vault
            .put(
                &identifier(1),
                &identifier(2),
                bad_pol,
                &identifier(3),
                &f.payload,
                &f.metadata,
                None,
            )
            .is_err());
    }
    let max_u256 = JsonValue::Int(
        "115792089237316195423570985008687907853269984665640564039457584007913129639935"
            .to_string(),
    );
    let max_rec = f
        .vault
        .put(
            &identifier(1),
            &identifier(2),
            max_u256.clone(),
            &identifier(3),
            b"max policy",
            &f.metadata,
            None,
        )
        .unwrap();
    assert_eq!(max_rec.as_object().unwrap()["policyId"], max_u256);

    let receipt = f.put_default();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    assert!(f
        .vault
        .read(res_id, "../escape", &identifier(5), &identifier(6))
        .is_err());
    assert!(f
        .vault
        .read(res_id, &identifier(4), "../escape", &identifier(6))
        .is_err());
    assert!(f
        .vault
        .read(res_id, &identifier(4), &identifier(5), "../escape")
        .is_err());
    assert!(f.calls.borrow().is_empty());
}

#[test]
fn test_size_boundary_counts_encrypted_metadata_and_payload() {
    let f = VaultFixture::new("size-boundary");
    let empty = JsonValue::Object(BTreeMap::new());
    let max_payload = vec![b'x'; MAX_PLAINTEXT_BYTES - 6];
    let receipt = f
        .vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            &max_payload,
            &empty,
            None,
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let (got, _) = f
        .vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap();
    assert_eq!(got.len(), MAX_PLAINTEXT_BYTES - 6);

    let too_big = vec![b'x'; MAX_PLAINTEXT_BYTES - 5];
    assert!(f
        .vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            &too_big,
            &empty,
            None,
        )
        .is_err());
    let huge_meta = json_obj(vec![(
        "x",
        JsonValue::String("x".repeat(MAX_PLAINTEXT_BYTES)),
    )]);
    assert!(f
        .vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"",
            &huge_meta,
            None,
        )
        .is_err());
}

#[test]
fn test_invalid_metadata_and_keys_are_rejected_without_storing() {
    let f = VaultFixture::new("invalid-meta-key");
    let bad_metas = [
        JsonValue::Array(Vec::new()),
        json_obj(vec![("x", JsonValue::Float(f64::NAN))]),
        json_obj(vec![("x", JsonValue::Float(f64::INFINITY))]),
    ];
    for meta in &bad_metas {
        assert!(f
            .vault
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(3),
                &f.payload,
                meta,
                None,
            )
            .is_err());
    }
    assert!(Vault::new(&f.store, b"short", Box::new(|_, _, _, _| Ok(true))).is_err());
    assert!(Vault::new(&f.store, &[0u8; 33], Box::new(|_, _, _, _| Ok(true))).is_err());
    assert_eq!(fs::read_dir(&f.store).unwrap().count(), 0);
}

#[test]
fn test_missing_corrupt_and_oversized_records_fail_closed() {
    let f = VaultFixture::new("corrupt-records");
    assert!(f
        .vault
        .read(
            &identifier(88),
            &identifier(4),
            &identifier(5),
            &identifier(6)
        )
        .unwrap_err()
        .is_vault_error());

    let mut oversized = vec![b'{'];
    oversized.resize(MAX_RECORD_BYTES + 1, b'x');
    let payloads: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"{}".to_vec(),
        b"null".to_vec(),
        vec![0xff],
        oversized,
    ];
    for data in payloads {
        let receipt = f.put_default();
        let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        fs::write(f.rec_path(&receipt), &data).unwrap();
        assert!(f
            .vault
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap_err()
            .is_vault_error());
    }
    assert!(f.calls.borrow().is_empty());
}

#[test]
fn test_receipt_rejects_duplicate_fields_noncanonical_and_unknown_fields() {
    let f = VaultFixture::new("receipt-canonical");
    let receipt = f.put_default();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let p = f.rec_path(&receipt);
    let original = fs::read(&p).unwrap();

    let mut with_nl = original.clone();
    with_nl.push(b'\n');

    let orig_str = std::str::from_utf8(&original).unwrap();
    let with_dup = orig_str
        .replacen("\"version\":2", "\"version\":2,\"version\":2", 1)
        .into_bytes();
    assert_ne!(with_dup, original);
    let with_extra = format!(
        "{},\"filename\":\"private.txt\"}}",
        &orig_str[..orig_str.len() - 1]
    )
    .into_bytes();

    for bad in [with_nl, with_dup, with_extra] {
        fs::write(&p, bad).unwrap();
        assert!(f.vault.receipt(res_id).unwrap_err().is_vault_error());
    }
}

#[test]
fn test_filesystem_path_symlink_hardlink_and_permissions_guards() {
    let f = VaultFixture::new("fs-guards");
    assert!(Vault::new(
        f.base.join("..").join("escape"),
        &f.key,
        Box::new(|_, _, _, _| Ok(true))
    )
    .is_err());

    let link = f.base.join("link");
    symlink(&f.store, &link).unwrap();
    assert!(Vault::new(&link, &f.key, Box::new(|_, _, _, _| Ok(true))).is_err());
    assert!(Vault::new(link.join("child"), &f.key, Box::new(|_, _, _, _| Ok(true))).is_err());

    let receipt = f.put_default();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let p = f.rec_path(&receipt);
    let saved = f.base.join("saved");
    fs::rename(&p, &saved).unwrap();
    symlink(&saved, &p).unwrap();
    assert!(f
        .vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .is_err());

    fs::remove_file(&p).unwrap();
    fs::hard_link(&saved, &p).unwrap();
    assert!(f.vault.receipt(res_id).is_err());

    fs::remove_file(&saved).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(f.vault.receipt(res_id).is_err());

    fs::set_permissions(&f.store, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(f
        .vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .is_err());
}

#[test]
fn test_root_replaced_by_symlink_after_initialization_is_rejected() {
    let f = VaultFixture::new("root-symlink-swap");
    let receipt = f.put_default();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let moved = f.base.join("moved");
    fs::rename(&f.store, &moved).unwrap();
    symlink(&moved, &f.store).unwrap();
    assert!(f
        .vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .is_err());
    assert!(f
        .vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            &f.payload,
            &f.metadata,
            None,
        )
        .is_err());
}

#[test]
fn test_zeroize_key_hygiene() {
    use zeroize::Zeroize;
    let mut secret = [0xABu8; 32];
    secret.zeroize();
    assert_eq!(secret, [0u8; 32]);
}

#[test]
fn test_legacy_v1_record_read_receipt_and_export_compat() {
    let f = VaultFixture::new("legacy-v1-compat");
    let v1_res = identifier(0x101);
    let v1_receipt = write_legacy_v1_record(
        &f.store,
        &f.key,
        &identifier(1),
        &identifier(2),
        JsonValue::int_u64(1),
        &identifier(3),
        &v1_res,
        &f.payload,
        &f.metadata,
    );
    // Verify receipt and read work identically for legacy v1 records
    assert_eq!(f.vault.receipt(&v1_res).unwrap(), v1_receipt);
    let (got_payload, got_meta) = f
        .vault
        .read(&v1_res, &identifier(4), &identifier(5), &identifier(6))
        .unwrap();
    assert_eq!(got_payload, f.payload);
    assert_eq!(got_meta, f.metadata);

    // Export a v1 record and verify that the returned DEK works with the v1 AES-GCM AAD.
    let transfer = f
        .vault
        .export_for_transfer(
            &v1_res,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
        )
        .unwrap();
    let t_obj = transfer.as_object().unwrap();
    let encoded = b64_decode(t_obj["envelopeBase64"].as_str().unwrap(), None, None).unwrap();
    let dek = b64_decode(t_obj["contentKeyBase64"].as_str().unwrap(), Some(32), None).unwrap();
    let rec = parse_unique_json(&encoded).unwrap();
    let rec_obj = rec.as_object().unwrap();
    assert_eq!(rec_obj["version"], JsonValue::int_u64(1));
    assert_eq!(rec_obj.len(), 6);
    let pt = Aes256Gcm::new_from_slice(&dek)
        .unwrap()
        .decrypt(
            Nonce::from_slice(
                &b64_decode(rec_obj["dataNonce"].as_str().unwrap(), Some(12), None).unwrap(),
            ),
            Payload {
                msg: &b64_decode(rec_obj["ciphertext"].as_str().unwrap(), None, None).unwrap(),
                aad: &build_aad(&rec_obj["context"], b"content").unwrap(),
            },
        )
        .unwrap();
    assert!(pt.ends_with(&f.payload));

    // Duplicate version field on v1 record is rejected
    let v1_path = f.rec_path(&v1_receipt);
    let v1_raw = fs::read(&v1_path).unwrap();
    let v1_dup = std::str::from_utf8(&v1_raw).unwrap().replacen(
        "\"version\":1",
        "\"version\":1,\"version\":1",
        1,
    );
    assert_ne!(v1_dup.as_bytes(), v1_raw.as_slice());
    fs::write(&v1_path, v1_dup.as_bytes()).unwrap();
    assert!(f.vault.receipt(&v1_res).unwrap_err().is_vault_error());
}

#[test]
fn test_oversized_static_record_returns_too_large_error() {
    let f = VaultFixture::new("oversized-static-record");
    let receipt = f.put_default();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let path = f.rec_path(&receipt);

    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len((MAX_RECORD_BYTES + 1) as u64)
        .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    assert_eq!(
        f.vault.receipt(res_id).unwrap_err(),
        CustodyError::vault("Encrypted record too large")
    );
    assert_eq!(
        f.vault
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap_err(),
        CustodyError::vault("Encrypted record too large")
    );
    assert!(f.calls.borrow().is_empty());

    // Unsafe permissions take precedence over the size error for the same file.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        f.vault.receipt(res_id).unwrap_err(),
        CustodyError::vault("Encrypted record unavailable or unsafe")
    );
}
