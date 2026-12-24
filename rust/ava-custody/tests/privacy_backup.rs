mod common;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ava_custody::backup::{create_backup, restore_backup, MAGIC_V1, MAGIC_V2, MAX_BACKUP_BYTES};
use ava_custody::credentials::{
    activate_rotation, install_portable_profile, open_vault, portable_profile, prepare_rotation,
    CredentialSource, SELECTOR,
};
use ava_custody::json::{canonical_json, parse_unique_json, JsonValue};
use ava_custody::private_files::{
    b64_decode, b64_encode, b64_encoded_len, random_bytes, sha256_hex,
};
use ava_custody::vault::{AuthorizerFn, CustodyError, Vault, MAX_RECORD_BYTES};
use common::{
    contains_subslice, identifier, json_obj, no_restore_residue, write_legacy_v1_record, TempDir,
};
use std::cell::Cell;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::rc::Rc;

struct BackupFixture {
    tmp: TempDir,
    key: [u8; 32],
    backup_key: [u8; 32],
    allowed: Rc<Cell<bool>>,
    vault: Vault,
    payload: Vec<u8>,
    metadata: JsonValue,
    receipts: Vec<JsonValue>,
    archive: PathBuf,
    destination: PathBuf,
}

impl BackupFixture {
    fn new(label: &str) -> Self {
        let tmp = TempDir::new(label);
        let key = random_bytes::<32>().unwrap();
        let backup_key = random_bytes::<32>().unwrap();
        let allowed = Rc::new(Cell::new(true));
        let a = allowed.clone();
        let vault = Vault::new(
            tmp.dir.join("source"),
            &key,
            Box::new(move |_, _, _, _| Ok(a.get())),
        )
        .unwrap();
        let payload = b"Synthetic confidential record payload.\n".to_vec();
        let metadata = json_obj(vec![
            (
                "originalFilename",
                JsonValue::String("synthetic-alice.txt".to_string()),
            ),
            (
                "identity",
                JsonValue::String("alice@example.invalid".to_string()),
            ),
            (
                "note",
                JsonValue::String("synthetic-confidential-note".to_string()),
            ),
        ]);
        let r1 = vault
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(3),
                &payload,
                &metadata,
                None,
            )
            .unwrap();
        let r2 = vault
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(7),
                b"Synthetic identity mapping",
                &json_obj(vec![(
                    "name",
                    JsonValue::String("Synthetic Alice".to_string()),
                )]),
                None,
            )
            .unwrap();
        let archive = tmp.dir.join("encrypted.backup");
        let destination = tmp.dir.join("restored");
        Self {
            tmp,
            key,
            backup_key,
            allowed,
            vault,
            payload,
            metadata,
            receipts: vec![r1, r2],
            archive,
            destination,
        }
    }

    fn auth(&self) -> AuthorizerFn {
        let a = self.allowed.clone();
        Box::new(move |_, _, _, _| Ok(a.get()))
    }

    fn create_default(&self) -> Result<(), CustodyError> {
        create_backup(
            &self.vault,
            &self.receipts,
            &self.archive,
            &self.backup_key,
            &identifier(4),
            &identifier(5),
            &identifier(6),
        )
    }

    fn restore_default(&self) -> Result<Vec<JsonValue>, CustodyError> {
        restore_backup(
            &self.tmp.root,
            &self.archive,
            &self.destination,
            &self.backup_key,
            &self.key,
            None,
            None,
        )
    }

    fn rotated_backup(&self) -> (Vault, PathBuf, Vec<JsonValue>) {
        let old = self.tmp.write_key_bytes("old.key", &self.key);
        let new = self.tmp.write_key("active.key");
        let prepared = prepare_rotation(
            &self.tmp.root,
            &self.vault.root,
            &new,
            &JsonValue::Array(self.receipts.clone()),
            Some(CredentialSource::MasterKeyFile(&old)),
        )
        .unwrap();
        activate_rotation(
            &self.tmp.root,
            &self.vault.root,
            prepared.as_object().unwrap()["generationId"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let sel = self.vault.root.join(SELECTOR);
        let source = open_vault(
            &self.tmp.root,
            &self.vault.root,
            self.auth(),
            Some(CredentialSource::CredentialProfileFile(&sel)),
        )
        .unwrap();
        let r3 = source
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(8),
                b"Synthetic new-generation content",
                &json_obj(vec![("generation", JsonValue::int_u64(2))]),
                None,
            )
            .unwrap();
        let mut all = self.receipts.clone();
        all.push(r3);
        create_backup(
            &source,
            &all,
            &self.archive,
            &self.backup_key,
            &identifier(4),
            &identifier(5),
            &identifier(6),
        )
        .unwrap();
        (source, new, all)
    }

    fn later_profile_backups(&self) -> (PathBuf, PathBuf, PathBuf, Vec<JsonValue>) {
        let old = self.tmp.write_key_bytes("history-old.key", &self.key);
        self.create_default().unwrap();
        let first = self.tmp.write_key("history-first.key");
        let p1 = prepare_rotation(
            &self.tmp.root,
            &self.vault.root,
            &first,
            &JsonValue::Array(self.receipts.clone()),
            Some(CredentialSource::MasterKeyFile(&old)),
        )
        .unwrap();
        activate_rotation(
            &self.tmp.root,
            &self.vault.root,
            p1.as_object().unwrap()["generationId"].as_str().unwrap(),
        )
        .unwrap();
        let sel = self.vault.root.join(SELECTOR);
        let selected = open_vault(
            &self.tmp.root,
            &self.vault.root,
            self.auth(),
            Some(CredentialSource::CredentialProfileFile(&sel)),
        )
        .unwrap();
        let newer = selected
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(8),
                b"Synthetic first-rotation content",
                &json_obj(vec![("generation", JsonValue::int_u64(1))]),
                None,
            )
            .unwrap();
        let mut receipts = self.receipts.clone();
        receipts.push(newer);
        let v2_archive = self.tmp.dir.join("history-v2.backup");
        create_backup(
            &selected,
            &receipts,
            &v2_archive,
            &self.backup_key,
            &identifier(4),
            &identifier(5),
            &identifier(6),
        )
        .unwrap();
        let current = self.tmp.write_key("history-current.key");
        let p2 = prepare_rotation(
            &self.tmp.root,
            &self.vault.root,
            &current,
            &JsonValue::Array(receipts.clone()),
            Some(CredentialSource::CredentialProfileFile(&sel)),
        )
        .unwrap();
        activate_rotation(
            &self.tmp.root,
            &self.vault.root,
            p2.as_object().unwrap()["generationId"].as_str().unwrap(),
        )
        .unwrap();
        fs::remove_file(&old).unwrap();
        fs::remove_file(&first).unwrap();
        (sel, current, v2_archive, receipts)
    }

    fn rewrite_v1_bundle(&self, op: impl FnOnce(&mut JsonValue)) {
        let encoded = fs::read(&self.archive).unwrap();
        let cipher = Aes256Gcm::new((&self.backup_key).into());
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&encoded[MAGIC_V1.len()..MAGIC_V1.len() + 12]),
                Payload {
                    msg: &encoded[MAGIC_V1.len() + 12..],
                    aad: MAGIC_V1,
                },
            )
            .unwrap();
        let mut pkg = parse_unique_json(&pt).unwrap();
        op(&mut pkg);
        let changed = canonical_json(&pkg).unwrap();
        let nonce = random_bytes::<12>().unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &changed,
                    aad: MAGIC_V1,
                },
            )
            .unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC_V1);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        fs::write(&self.archive, out).unwrap();
    }
}

#[test]
fn test_roundtrip_preserves_ciphertext_receipts_content_and_private_permissions() {
    let f = BackupFixture::new("roundtrip");
    f.create_default().unwrap();
    let restored_receipts = f.restore_default().unwrap();
    assert_eq!(restored_receipts, f.receipts);

    let restored = Vault::new(&f.destination, &f.key, f.auth()).unwrap();
    for receipt in &f.receipts {
        let res = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        assert_eq!(restored.receipt(res).unwrap(), *receipt);
        assert_eq!(
            restored
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap(),
            f.vault
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap()
        );
        let fname = format!("{}.json", &res[2..]);
        assert_eq!(
            fs::read(f.destination.join(&fname)).unwrap(),
            fs::read(f.vault.root.join(&fname)).unwrap()
        );
        assert_eq!(
            fs::metadata(f.destination.join(&fname))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert_eq!(
        fs::metadata(&f.destination).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&f.archive).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let encoded = fs::read(&f.archive).unwrap();
    let r0_id = f.receipts[0].as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    for secret in [
        &f.key[..],
        &f.backup_key[..],
        &f.payload[..],
        b"synthetic-alice.txt",
        b"alice@example.invalid",
        b"synthetic-confidential-note",
        b"Synthetic Alice",
        r0_id.as_bytes(),
    ] {
        assert!(!contains_subslice(&encoded, secret));
    }

    let names: HashSet<String> = fs::read_dir(&f.destination)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    let expected: HashSet<String> = f
        .receipts
        .iter()
        .map(|r| {
            format!(
                "{}.json",
                &r.as_object().unwrap()["resourceId"].as_str().unwrap()[2..]
            )
        })
        .collect();
    assert_eq!(names, expected);
}

#[test]
fn test_legacy_backup_restores_via_current_profile_after_two_rotations() {
    let f = BackupFixture::new("legacy-via-current");
    let (sel, current, _, _) = f.later_profile_backups();
    let current_bytes = fs::read(&current).unwrap();
    let result = restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &f.backup_key,
        &current_bytes,
        Some(&current),
        Some(&sel),
    )
    .unwrap();
    assert_eq!(result, f.receipts);

    let dest_sel = f.destination.join(SELECTOR);
    let restored = open_vault(
        &f.tmp.root,
        &f.destination,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&dest_sel)),
    )
    .unwrap();
    let current_source = open_vault(
        &f.tmp.root,
        &f.vault.root,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    for receipt in &f.receipts {
        let res = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        assert_eq!(restored.receipt(res).unwrap(), *receipt);
        assert_eq!(
            restored
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap(),
            current_source
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap()
        );
        let fname = format!("{}.json", &res[2..]);
        assert_eq!(
            fs::read(f.destination.join(&fname)).unwrap(),
            fs::read(f.vault.root.join(&fname)).unwrap()
        );
    }
    f.allowed.set(false);
    let r0 = f.receipts[0].as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    assert!(restored
        .read(r0, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
}

#[test]
fn test_rotated_backup_restores_via_profile_from_later_rotation() {
    let f = BackupFixture::new("rotated-via-later");
    let (sel, current, v2_archive, receipts) = f.later_profile_backups();
    let current_bytes = fs::read(&current).unwrap();
    let result = restore_backup(
        &f.tmp.root,
        &v2_archive,
        &f.destination,
        &f.backup_key,
        &current_bytes,
        Some(&current),
        Some(&sel),
    )
    .unwrap();
    assert_eq!(result, receipts);

    let dest_sel = f.destination.join(SELECTOR);
    let restored = open_vault(
        &f.tmp.root,
        &f.destination,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&dest_sel)),
    )
    .unwrap();
    let current_source = open_vault(
        &f.tmp.root,
        &f.vault.root,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    for receipt in &receipts {
        let res = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        assert_eq!(restored.receipt(res).unwrap(), *receipt);
        assert_eq!(
            restored
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap(),
            current_source
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap()
        );
    }
    f.allowed.set(false);
    let last = receipts.last().unwrap().as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    assert!(restored
        .read(last, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
}

#[test]
fn test_current_profile_restore_rejects_foreign_keys_and_tampered_archive() {
    let f = BackupFixture::new("foreign-profile-restore");
    let (sel, current, v2_archive, receipts) = f.later_profile_backups();
    let foreign_old = f.tmp.write_key("foreign-old.key");
    let foreign_active = f.tmp.write_key("foreign-active.key");
    let foreign_root = f.tmp.dir.join("foreign");
    let _ = open_vault(
        &f.tmp.root,
        &foreign_root,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&foreign_old)),
    )
    .unwrap();
    let prep = prepare_rotation(
        &f.tmp.root,
        &foreign_root,
        &foreign_active,
        &JsonValue::Array(Vec::new()),
        Some(CredentialSource::MasterKeyFile(&foreign_old)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &foreign_root,
        prep.as_object().unwrap()["generationId"].as_str().unwrap(),
    )
    .unwrap();
    let foreign_sel = foreign_root.join(SELECTOR);
    let missing_sel = f.tmp.dir.join("missing-profile.json");
    let foreign_bytes = fs::read(&foreign_active).unwrap();
    let current_bytes = fs::read(&current).unwrap();

    for src in [&f.archive, &v2_archive] {
        let cases: Vec<(&[u8], Option<&PathBuf>, &PathBuf)> = vec![
            (&foreign_bytes, Some(&foreign_active), &foreign_sel),
            (&foreign_bytes, Some(&foreign_active), &sel),
            (&current_bytes, Some(&foreign_active), &sel),
            (&current_bytes, None, &sel),
            (&current_bytes, Some(&current), &missing_sel),
        ];
        for (kb, kf, pf) in cases {
            assert!(matches!(
                restore_backup(
                    &f.tmp.root,
                    src,
                    &f.destination,
                    &f.backup_key,
                    kb,
                    kf.map(|p| p.as_path()),
                    Some(pf.as_path()),
                ),
                Err(CustodyError::Backup(_))
            ));
            assert!(!f.destination.exists());
            assert!(no_restore_residue(&f.tmp.dir));
        }
    }

    // Tampered sealedHistory in v2 archive
    let original = fs::read(&v2_archive).unwrap();
    let cipher = Aes256Gcm::new((&f.backup_key).into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&original[MAGIC_V2.len()..MAGIC_V2.len() + 12]),
            Payload {
                msg: &original[MAGIC_V2.len() + 12..],
                aad: MAGIC_V2,
            },
        )
        .unwrap();
    let mut pkg = parse_unique_json(&pt).unwrap();
    let prof = pkg
        .as_object_mut()
        .unwrap()
        .get_mut("profile")
        .unwrap()
        .as_object_mut()
        .unwrap();
    let mut sh = b64_decode(prof["sealedHistory"].as_str().unwrap(), None, None).unwrap();
    sh[0] ^= 1;
    prof.insert(
        "sealedHistory".to_string(),
        JsonValue::String(b64_encode(&sh)),
    );
    let tampered = canonical_json(&pkg).unwrap();
    let nonce = random_bytes::<12>().unwrap();
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &tampered,
                aad: MAGIC_V2,
            },
        )
        .unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC_V2);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    fs::write(&v2_archive, out).unwrap();

    assert!(matches!(
        restore_backup(
            &f.tmp.root,
            &v2_archive,
            &f.destination,
            &f.backup_key,
            &current_bytes,
            Some(&current),
            Some(&sel),
        ),
        Err(CustodyError::Backup(_))
    ));
    assert!(!f.destination.exists());
    assert!(no_restore_residue(&f.tmp.dir));

    fs::write(&v2_archive, &original).unwrap();
    assert_eq!(
        restore_backup(
            &f.tmp.root,
            &v2_archive,
            &f.destination,
            &f.backup_key,
            &current_bytes,
            Some(&current),
            Some(&sel),
        )
        .unwrap(),
        receipts
    );
}

#[test]
fn test_rotated_backup_restores_both_generations_with_current_authorization() {
    let f = BackupFixture::new("rotated-both-gens");
    let (source, new, all_receipts) = f.rotated_backup();
    let new_bytes = fs::read(&new).unwrap();
    let restored_receipts = restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &f.backup_key,
        &new_bytes,
        Some(&new),
        None,
    )
    .unwrap();
    assert_eq!(restored_receipts, all_receipts);

    let dest_sel = f.destination.join(SELECTOR);
    let restored = open_vault(
        &f.tmp.root,
        &f.destination,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&dest_sel)),
    )
    .unwrap();
    for receipt in &all_receipts {
        let res = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
        assert_eq!(restored.receipt(res).unwrap(), *receipt);
        assert_eq!(
            restored
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap(),
            source
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap()
        );
    }
    f.allowed.set(false);
    let last = all_receipts.last().unwrap().as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    assert!(restored
        .read(last, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());

    let encoded = fs::read(&f.archive).unwrap();
    let new_path_str = new.to_string_lossy().into_owned();
    for secret in [
        &f.key[..],
        &new_bytes[..],
        &f.backup_key[..],
        &f.payload[..],
        new_path_str.as_bytes(),
    ] {
        assert!(!contains_subslice(&encoded, secret));
    }
}

#[test]
fn test_rotated_restore_rejects_wrong_keys_and_tamper() {
    let f = BackupFixture::new("rotated-wrong-keys");
    let (_, new, _) = f.rotated_backup();
    let original = fs::read(&f.archive).unwrap();
    let other = f.tmp.write_key("wrong.key");
    let new_bytes = fs::read(&new).unwrap();
    let rand_bk = random_bytes::<32>().unwrap();
    let rand_mk = random_bytes::<32>().unwrap();

    // Wrong backup_key, wrong master_key, wrong active_key_file, missing active_key_file
    assert!(restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &rand_bk,
        &new_bytes,
        Some(&new),
        None
    )
    .is_err());
    assert!(restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &f.backup_key,
        &rand_mk,
        Some(&new),
        None
    )
    .is_err());
    assert!(restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &f.backup_key,
        &new_bytes,
        Some(&other),
        None
    )
    .is_err());
    assert!(restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &f.backup_key,
        &new_bytes,
        None,
        None
    )
    .is_err());
    assert!(!f.destination.exists());
    assert!(no_restore_residue(&f.tmp.dir));

    let mut flipped = original.clone();
    *flipped.last_mut().unwrap() ^= 1;
    for changed in [
        &original[..original.len() - 1],
        &original[..15],
        &flipped[..],
    ] {
        fs::write(&f.archive, changed).unwrap();
        assert!(restore_backup(
            &f.tmp.root,
            &f.archive,
            &f.destination,
            &f.backup_key,
            &new_bytes,
            Some(&new),
            None,
        )
        .is_err());
        assert!(!f.destination.exists());
        assert!(no_restore_residue(&f.tmp.dir));
    }
}

#[test]
fn test_authenticated_rotated_package_rejects_profile_tampering_without_staging() {
    let f = BackupFixture::new("rotated-pkg-tamper");
    let (_, new, _) = f.rotated_backup();
    let new_bytes = fs::read(&new).unwrap();
    let encoded = fs::read(&f.archive).unwrap();
    assert!(encoded.starts_with(MAGIC_V2));

    let cipher = Aes256Gcm::new((&f.backup_key).into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&encoded[MAGIC_V2.len()..MAGIC_V2.len() + 12]),
            Payload {
                msg: &encoded[MAGIC_V2.len() + 12..],
                aad: MAGIC_V2,
            },
        )
        .unwrap();
    let b64_old = b64_encode(&f.key);
    let b64_new = b64_encode(&new_bytes);
    let new_str = new.to_string_lossy().into_owned();
    for secret in [
        &f.key[..],
        &new_bytes[..],
        b64_old.as_bytes(),
        b64_new.as_bytes(),
        new_str.as_bytes(),
    ] {
        assert!(!contains_subslice(&pt, secret));
    }

    for attack in ["invalid-ring", "missing-profile", "extra-profile-field"] {
        let mut pkg = parse_unique_json(&pt).unwrap();
        match attack {
            "invalid-ring" => {
                let prof = pkg
                    .as_object_mut()
                    .unwrap()
                    .get_mut("profile")
                    .unwrap()
                    .as_object_mut()
                    .unwrap();
                let mut raw =
                    b64_decode(prof["sealedHistory"].as_str().unwrap(), None, None).unwrap();
                raw[0] ^= 1;
                prof.insert(
                    "sealedHistory".to_string(),
                    JsonValue::String(b64_encode(&raw)),
                );
            }
            "missing-profile" => {
                pkg.as_object_mut()
                    .unwrap()
                    .insert("profile".to_string(), JsonValue::Null);
            }
            _ => {
                pkg.as_object_mut()
                    .unwrap()
                    .get_mut("profile")
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert(
                        "activeKeyFile".to_string(),
                        JsonValue::String("unexpected".to_string()),
                    );
            }
        }
        let changed = canonical_json(&pkg).unwrap();
        let nonce = random_bytes::<12>().unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &changed,
                    aad: MAGIC_V2,
                },
            )
            .unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC_V2);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        fs::write(&f.archive, out).unwrap();

        assert!(matches!(
            restore_backup(
                &f.tmp.root,
                &f.archive,
                &f.destination,
                &f.backup_key,
                &new_bytes,
                Some(&new),
                None,
            ),
            Err(CustodyError::Backup(_))
        ));
        assert!(!f.destination.exists());
        assert!(no_restore_residue(&f.tmp.dir));
    }
}

#[test]
fn test_rotated_backup_contains_only_selected_records_and_requires_source_authorization() {
    let f = BackupFixture::new("rotated-subset");
    let (source, new, receipts) = f.rotated_backup();
    let subset = vec![receipts[0].clone(), receipts[2].clone()];
    let subset_archive = f.tmp.dir.join("subset.backup");

    f.allowed.set(false);
    assert!(create_backup(
        &source,
        &subset,
        &subset_archive,
        &f.backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap_err()
    .is_access_denied());
    assert!(!subset_archive.exists());

    f.allowed.set(true);
    create_backup(
        &source,
        &subset,
        &subset_archive,
        &f.backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    let new_bytes = fs::read(&new).unwrap();
    assert_eq!(
        restore_backup(
            &f.tmp.root,
            &subset_archive,
            &f.destination,
            &f.backup_key,
            &new_bytes,
            Some(&new),
            None,
        )
        .unwrap(),
        subset
    );
    let dest_sel = f.destination.join(SELECTOR);
    let restored = open_vault(
        &f.tmp.root,
        &f.destination,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&dest_sel)),
    )
    .unwrap();
    for r in &subset {
        let res = r.as_object().unwrap()["resourceId"].as_str().unwrap();
        assert_eq!(
            restored
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap(),
            source
                .read(res, &identifier(4), &identifier(5), &identifier(6))
                .unwrap()
        );
    }
    let excluded = receipts[1].as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    assert!(restored.receipt(excluded).is_err());
}

#[test]
fn test_source_backup_requires_current_read_authorization() {
    let f = BackupFixture::new("source-auth");
    f.allowed.set(false);
    assert!(f.create_default().unwrap_err().is_access_denied());
    assert!(!f.archive.exists());
}

#[test]
fn test_restored_records_require_new_current_authorization_on_every_read() {
    let f = BackupFixture::new("restored-auth");
    f.create_default().unwrap();
    f.allowed.set(false);
    assert_eq!(f.restore_default().unwrap(), f.receipts);
    let restored = Vault::new(&f.destination, &f.key, f.auth()).unwrap();
    let res = f.receipts[0].as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    assert!(restored
        .read(res, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
    f.allowed.set(true);
    assert_eq!(
        restored
            .read(res, &identifier(4), &identifier(5), &identifier(6))
            .unwrap(),
        (f.payload.clone(), f.metadata.clone())
    );
    f.allowed.set(false);
    assert!(restored
        .read(res, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
}

#[test]
fn test_wrong_backup_or_vault_key_is_rejected_without_partial_destination() {
    let f = BackupFixture::new("wrong-keys");
    f.create_default().unwrap();
    let rand_bk = random_bytes::<32>().unwrap();
    let rand_mk = random_bytes::<32>().unwrap();
    assert!(restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &rand_bk,
        &f.key,
        None,
        None
    )
    .is_err());
    assert!(!f.destination.exists());
    assert!(no_restore_residue(&f.tmp.dir));

    assert!(restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &f.backup_key,
        &rand_mk,
        None,
        None
    )
    .is_err());
    assert!(!f.destination.exists());
    assert!(no_restore_residue(&f.tmp.dir));
}

#[test]
fn test_tampered_or_truncated_encrypted_bundle_is_rejected() {
    let f = BackupFixture::new("tampered-bundle");
    f.create_default().unwrap();
    let original = fs::read(&f.archive).unwrap();
    for idx in [0, 20, original.len() - 1] {
        let mut changed = original.clone();
        changed[idx] ^= 1;
        fs::write(&f.archive, &changed).unwrap();
        assert!(f.restore_default().is_err());
        assert!(!f.destination.exists());
    }
    fs::write(&f.archive, &original[..15]).unwrap();
    assert!(f.restore_default().is_err());
}

#[test]
fn test_existing_backup_or_destination_is_never_overwritten() {
    let f = BackupFixture::new("no-overwrite");
    f.create_default().unwrap();
    let original = fs::read(&f.archive).unwrap();
    assert!(f.create_default().is_err());
    assert_eq!(fs::read(&f.archive).unwrap(), original);

    for populated in [false, true] {
        fs::create_dir(&f.destination).unwrap();
        fs::set_permissions(&f.destination, fs::Permissions::from_mode(0o700)).unwrap();
        if populated {
            fs::write(f.destination.join("keep"), b"existing data").unwrap();
        }
        assert!(f.restore_default().is_err());
        if populated {
            assert_eq!(
                fs::read(f.destination.join("keep")).unwrap(),
                b"existing data"
            );
            fs::remove_file(f.destination.join("keep")).unwrap();
        } else {
            assert_eq!(fs::read_dir(&f.destination).unwrap().count(), 0);
        }
        fs::remove_dir(&f.destination).unwrap();
        assert!(no_restore_residue(&f.tmp.dir));
    }
}

#[test]
fn test_unsafe_paths_symlinks_hardlinks_and_file_permissions_are_rejected() {
    let f = BackupFixture::new("unsafe-paths");
    f.create_default().unwrap();
    let link = f.tmp.dir.join("linked-parent");
    symlink(&f.tmp.dir, &link).unwrap();

    for dest in [link.join("restored"), f.tmp.dir.join("..").join("escape")] {
        assert!(restore_backup(
            &f.tmp.root,
            &f.archive,
            &dest,
            &f.backup_key,
            &f.key,
            None,
            None
        )
        .is_err());
    }

    symlink(&f.vault.root, &f.destination).unwrap();
    assert!(f.restore_default().is_err());
    assert!(fs::symlink_metadata(&f.destination)
        .unwrap()
        .file_type()
        .is_symlink());
    fs::remove_file(&f.destination).unwrap();

    for kind in ["symlink", "hardlink", "permissions"] {
        let other = f.tmp.dir.join("unsafe-backup");
        match kind {
            "symlink" => symlink(&f.archive, &other).unwrap(),
            "hardlink" => fs::hard_link(&f.archive, &other).unwrap(),
            _ => {
                fs::write(&other, fs::read(&f.archive).unwrap()).unwrap();
                fs::set_permissions(&other, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        assert!(restore_backup(
            &f.tmp.root,
            &other,
            &f.destination,
            &f.backup_key,
            &f.key,
            None,
            None
        )
        .is_err());
        fs::remove_file(&other).unwrap();
    }

    assert!(create_backup(
        &f.vault,
        &f.receipts,
        link.join("new-backup"),
        &f.backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .is_err());
    assert!(!f.destination.exists());
}

#[test]
fn test_authenticated_bundle_rejects_paths_duplicates_and_extra_files() {
    let f = BackupFixture::new("hostile-bundle");
    f.create_default().unwrap();
    let original = fs::read(&f.archive).unwrap();

    type AttackFn = Box<dyn Fn(&mut JsonValue)>;
    let attacks: Vec<AttackFn> = vec![
        Box::new(|pkg| {
            let recs = pkg.as_object_mut().unwrap().get_mut("records").unwrap();
            if let JsonValue::Array(arr) = recs {
                arr[0]
                    .as_object_mut()
                    .unwrap()
                    .get_mut("receipt")
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert(
                        "resourceId".to_string(),
                        JsonValue::String("../escape".to_string()),
                    );
            }
        }),
        Box::new(|pkg| {
            let recs = pkg.as_object_mut().unwrap().get_mut("records").unwrap();
            if let JsonValue::Array(arr) = recs {
                let first = arr[0].clone();
                arr.push(first);
            }
        }),
        Box::new(|pkg| {
            let recs = pkg.as_object_mut().unwrap().get_mut("records").unwrap();
            if let JsonValue::Array(arr) = recs {
                arr[0].as_object_mut().unwrap().insert(
                    "filename".to_string(),
                    JsonValue::String("../escape".to_string()),
                );
            }
        }),
        Box::new(|pkg| {
            pkg.as_object_mut().unwrap().insert(
                "credentials".to_string(),
                json_obj(vec![("bearer", JsonValue::String("synthetic".to_string()))]),
            );
        }),
    ];

    for attack in attacks {
        fs::write(&f.archive, &original).unwrap();
        f.rewrite_v1_bundle(|pkg| attack(pkg));
        assert!(f.restore_default().is_err());
        assert!(!f.destination.exists());
        assert!(no_restore_residue(&f.tmp.dir));
    }
}

#[test]
fn test_bad_second_record_or_receipt_rolls_back_entire_restore() {
    let f = BackupFixture::new("bad-second");
    f.create_default().unwrap();
    let original = fs::read(&f.archive).unwrap();

    type AttackFn = Box<dyn Fn(&mut JsonValue)>;
    let attacks: Vec<AttackFn> = vec![
        Box::new(|pkg| {
            if let JsonValue::Array(arr) = pkg.as_object_mut().unwrap().get_mut("records").unwrap()
            {
                arr[1]
                    .as_object_mut()
                    .unwrap()
                    .insert("record".to_string(), JsonValue::String("e30=".to_string()));
            }
        }),
        Box::new(|pkg| {
            if let JsonValue::Array(arr) = pkg.as_object_mut().unwrap().get_mut("records").unwrap()
            {
                arr[1]
                    .as_object_mut()
                    .unwrap()
                    .get_mut("receipt")
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert(
                        "ciphertextHash".to_string(),
                        JsonValue::String(identifier(999)),
                    );
            }
        }),
        Box::new(|pkg| {
            if let JsonValue::Array(arr) = pkg.as_object_mut().unwrap().get_mut("records").unwrap()
            {
                arr[1]
                    .as_object_mut()
                    .unwrap()
                    .get_mut("receipt")
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert(
                        "uri".to_string(),
                        JsonValue::String("ava-private:v1:wrong".to_string()),
                    );
            }
        }),
    ];

    for attack in attacks {
        fs::write(&f.archive, &original).unwrap();
        f.rewrite_v1_bundle(|pkg| attack(pkg));
        assert!(f.restore_default().is_err());
        assert!(!f.destination.exists());
        assert!(no_restore_residue(&f.tmp.dir));
    }
}

#[test]
fn test_invalid_or_mismatched_receipts_are_rejected_before_backup() {
    let f = BackupFixture::new("invalid-receipts");
    let mut mismatch = f.receipts[0].clone();
    mismatch
        .as_object_mut()
        .unwrap()
        .insert("caseId".to_string(), JsonValue::String(identifier(999)));
    let mut extra = f.receipts[0].clone();
    extra.as_object_mut().unwrap().insert(
        "master_key".to_string(),
        JsonValue::String("forbidden".to_string()),
    );
    let mut too_many = Vec::new();
    for _ in 0..100 {
        too_many.extend(f.receipts.iter().cloned());
    }

    let cases = vec![
        vec![],
        too_many,
        vec![f.receipts[0].clone(), f.receipts[0].clone()],
        vec![mismatch],
        vec![extra],
    ];
    for list in cases {
        assert!(create_backup(
            &f.vault,
            &list,
            &f.archive,
            &f.backup_key,
            &identifier(4),
            &identifier(5),
            &identifier(6),
        )
        .is_err());
        assert!(!f.archive.exists());
    }
}

#[test]
fn test_recommitted_record_tampering_still_fails_vault_authentication() {
    let f = BackupFixture::new("recommitted-tamper");
    f.create_default().unwrap();
    let original = fs::read(&f.archive).unwrap();

    for field in [
        "wrappedKey",
        "ciphertext",
        "wrapNonce",
        "dataNonce",
        "keyCommitment",
    ] {
        fs::write(&f.archive, &original).unwrap();
        f.rewrite_v1_bundle(|pkg| {
            if let JsonValue::Array(arr) = pkg.as_object_mut().unwrap().get_mut("records").unwrap()
            {
                let entry = arr[1].as_object_mut().unwrap();
                let raw_rec = b64_decode(entry["record"].as_str().unwrap(), None, None).unwrap();
                let mut rec = parse_unique_json(&raw_rec).unwrap();
                let rec_obj = rec.as_object_mut().unwrap();
                let mut bytes = b64_decode(rec_obj[field].as_str().unwrap(), None, None).unwrap();
                bytes[0] ^= 1;
                rec_obj.insert(field.to_string(), JsonValue::String(b64_encode(&bytes)));
                let encoded = canonical_json(&rec).unwrap();
                entry.insert(
                    "record".to_string(),
                    JsonValue::String(b64_encode(&encoded)),
                );
                entry
                    .get_mut("receipt")
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert(
                        "ciphertextHash".to_string(),
                        JsonValue::String(format!("0x{}", sha256_hex(&encoded))),
                    );
            }
        });
        assert!(f.restore_default().is_err());
        assert!(!f.destination.exists());
        assert!(no_restore_residue(&f.tmp.dir));
    }
}

#[test]
fn test_backup_creation_enforces_encrypted_archive_size_limit() {
    let f = BackupFixture::new("backup-near-size-limit");
    // Nine v2 records of this length produce a v1 archive 28 bytes below the limit.
    let payload = vec![b'x'; 2_096_385];
    let metadata = json_obj(vec![]);
    let receipts: Vec<_> = (10..19)
        .map(|id| {
            f.vault
                .put(
                    &identifier(1),
                    &identifier(2),
                    JsonValue::int_u64(1),
                    &identifier(3),
                    &payload,
                    &metadata,
                    Some(&identifier(id)),
                )
                .unwrap()
        })
        .collect();

    create_backup(
        &f.vault,
        &receipts,
        &f.archive,
        &f.backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    assert_eq!(
        fs::metadata(&f.archive).unwrap().len(),
        (MAX_BACKUP_BYTES - 28) as u64
    );
    assert_eq!(f.restore_default().unwrap(), receipts);

    let mut oversized_receipts = receipts;
    oversized_receipts.push(f.receipts[0].clone());
    let oversized = f.tmp.dir.join("oversized-creation.backup");
    assert_eq!(
        create_backup(
            &f.vault,
            &oversized_receipts,
            &oversized,
            &f.backup_key,
            &identifier(4),
            &identifier(5),
            &identifier(6),
        )
        .unwrap_err(),
        CustodyError::backup("Backup exceeds its size limit")
    );
    assert!(!oversized.exists());
}

#[test]
fn test_backup_size_and_key_bounds_are_enforced_without_destination() {
    let f = BackupFixture::new("size-key-bounds");
    f.create_default().unwrap();
    let oversized = f.tmp.dir.join("oversized.backup");
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&oversized)
        .unwrap();
    file.set_len((MAX_BACKUP_BYTES + 1) as u64).unwrap();
    drop(file);
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).unwrap();

    assert!(restore_backup(
        &f.tmp.root,
        &oversized,
        &f.destination,
        &f.backup_key,
        &f.key,
        None,
        None,
    )
    .is_err());

    let short = b"short";
    assert!(restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        short,
        &f.key,
        None,
        None
    )
    .is_err());
    assert!(restore_backup(
        &f.tmp.root,
        &f.archive,
        &f.destination,
        &f.backup_key,
        short,
        None,
        None
    )
    .is_err());
    let invalid_dest = f.tmp.dir.join("invalid-key.backup");
    assert!(create_backup(
        &f.vault,
        &f.receipts,
        &invalid_dest,
        short,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .is_err());
    assert!(!f.destination.exists());
    assert!(!invalid_dest.exists());
}

#[test]
fn test_restore_with_root_level_and_nested_relative_credential_profile_file() {
    use std::path::Path;

    // Case 1: nested relative selector ("source/.ava-custody-profile.json")
    let f = BackupFixture::new("rel-nested-profile");
    let (_sel, current, v2_archive, receipts) = f.later_profile_backups();
    let current_bytes = fs::read(&current).unwrap();
    let restored = restore_backup(
        &f.tmp.root,
        &v2_archive,
        &f.destination,
        &f.backup_key,
        &current_bytes,
        Some(Path::new("history-current.key")),
        Some(Path::new("source/.ava-custody-profile.json")),
    )
    .unwrap();
    assert_eq!(restored, receipts);

    // Case 2: root-level relative selector (".ava-custody-profile.json" where vault == project_root)
    let tmp = TempDir::new("rel-root-profile");
    let creds_dir = tmp.dir.join(".ava-credentials");
    fs::create_dir(&creds_dir).unwrap();
    fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let old = creds_dir.join("old.key");
    fs::write(&old, random_bytes::<32>().unwrap()).unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).unwrap();
    let active = creds_dir.join("active.key");
    fs::write(&active, random_bytes::<32>().unwrap()).unwrap();
    fs::set_permissions(&active, fs::Permissions::from_mode(0o600)).unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let vault = open_vault(
        &tmp.root,
        tmp.root.as_path(),
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let r1 = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"root-level vault payload",
            &json_obj(vec![]),
            None,
        )
        .unwrap();
    let prep = prepare_rotation(
        &tmp.root,
        tmp.root.as_path(),
        &active,
        &JsonValue::Array(vec![r1.clone()]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    activate_rotation(
        &tmp.root,
        tmp.root.as_path(),
        prep.as_object().unwrap()["generationId"].as_str().unwrap(),
    )
    .unwrap();
    let sel_abs = tmp.dir.join(SELECTOR);
    let rotated = open_vault(
        &tmp.root,
        tmp.root.as_path(),
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel_abs)),
    )
    .unwrap();
    let archive = creds_dir.join("root.backup");
    create_backup(
        &rotated,
        std::slice::from_ref(&r1),
        &archive,
        &backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();

    let dest = creds_dir.join("restored-from-root-rel");
    let active_bytes = fs::read(&active).unwrap();
    let got = restore_backup(
        &tmp.root,
        &archive,
        &dest,
        &backup_key,
        &active_bytes,
        Some(Path::new(".ava-credentials/active.key")),
        Some(Path::new(SELECTOR)),
    )
    .unwrap();
    assert_eq!(got, vec![r1]);
}

#[test]
fn test_mixed_v1_and_v2_rotation_portable_profile_and_backup_restore() {
    let tmp = TempDir::new("mixed-v1-v2-rot-backup");
    let source = tmp.dir.join("source");
    let key1_path = tmp.write_key("key1.bin");
    let key2_path = tmp.write_key("key2.bin");
    let key3_path = tmp.write_key("key3.bin");
    let key1: [u8; 32] = fs::read(&key1_path).unwrap().try_into().unwrap();
    let key2: [u8; 32] = fs::read(&key2_path).unwrap().try_into().unwrap();
    let key3: [u8; 32] = fs::read(&key3_path).unwrap().try_into().unwrap();
    let backup_key = random_bytes::<32>().unwrap();

    let v1_vault = open_vault(
        &tmp.root,
        &source,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&key1_path)),
    )
    .unwrap();

    // Write a legacy v1 record directly to disk and a v2 record through `Vault::put`, both under key1.
    let v1_res = identifier(0x301);
    let v1_meta = json_obj(vec![("ver", JsonValue::int_u64(1))]);
    let v1_payload = b"mixed-vault-legacy-v1-payload";
    let r_v1 = write_legacy_v1_record(
        &source,
        &key1,
        &identifier(1),
        &identifier(2),
        JsonValue::int_u64(1),
        &identifier(3),
        &v1_res,
        v1_payload,
        &v1_meta,
    );

    let v2_k1_meta = json_obj(vec![("ver", JsonValue::int_u64(2))]);
    let v2_k1_payload = b"mixed-vault-key1-v2-payload";
    let r_v2_k1 = v1_vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            v2_k1_payload,
            &v2_k1_meta,
            Some(&identifier(0x302)),
        )
        .unwrap();

    // Back up and restore mixed v1 and v2 records in an unrotated archive (`MAGIC_V1`).
    let v1_archive = tmp.dir.join("mixed-unrotated.bak");
    create_backup(
        &v1_vault,
        &[r_v1.clone(), r_v2_k1.clone()],
        &v1_archive,
        &backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    assert!(fs::read(&v1_archive).unwrap().starts_with(MAGIC_V1));
    let unrot_dest = tmp.dir.join("restored-unrotated");
    let got_unrot = restore_backup(
        &tmp.root,
        &v1_archive,
        &unrot_dest,
        &backup_key,
        &key1,
        None,
        None,
    )
    .unwrap();
    assert_eq!(got_unrot, vec![r_v1.clone(), r_v2_k1.clone()]);
    let unrot_vault = Vault::new(&unrot_dest, &key1, Box::new(|_, _, _, _| Ok(true))).unwrap();
    assert_eq!(
        unrot_vault
            .read(&v1_res, &identifier(4), &identifier(5), &identifier(6))
            .unwrap(),
        (v1_payload.to_vec(), v1_meta.clone())
    );
    assert_eq!(
        unrot_vault
            .read(
                &identifier(0x302),
                &identifier(4),
                &identifier(5),
                &identifier(6)
            )
            .unwrap(),
        (v2_k1_payload.to_vec(), v2_k1_meta.clone())
    );

    // Rotate from key1 to key2 with a mixed v1 and v2 inventory.
    let prep1 = prepare_rotation(
        &tmp.root,
        &source,
        &key2_path,
        &JsonValue::Array(vec![r_v1.clone(), r_v2_k1.clone()]),
        Some(CredentialSource::MasterKeyFile(&key1_path)),
    )
    .unwrap();
    activate_rotation(
        &tmp.root,
        &source,
        prep1.as_object().unwrap()["generationId"].as_str().unwrap(),
    )
    .unwrap();

    let sel_path = source.join(SELECTOR);
    let rot_vault = open_vault(
        &tmp.root,
        &source,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel_path)),
    )
    .unwrap();

    // Add a fresh v2 record encrypted under key2
    let v2_k2_meta = json_obj(vec![("gen", JsonValue::int_u64(2))]);
    let v2_k2_payload = b"mixed-vault-key2-v2-payload";
    let r_v2_k2 = rot_vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            v2_k2_payload,
            &v2_k2_meta,
            Some(&identifier(0x303)),
        )
        .unwrap();

    // Export and install a profile for a Vault copy containing one v1 and two v2 records.
    let copied = tmp.dir.join("copied-for-portable");
    fs::create_dir(&copied).unwrap();
    fs::set_permissions(&copied, fs::Permissions::from_mode(0o700)).unwrap();
    for res in [identifier(0x301), identifier(0x302), identifier(0x303)] {
        let fname = format!("{}.json", &res[2..]);
        let dst = copied.join(&fname);
        fs::copy(source.join(&fname), &dst).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let exported = portable_profile(&rot_vault, true).unwrap().unwrap();
    install_portable_profile(&tmp.root, &copied, &exported, &key2_path).unwrap();
    let copied_sel = copied.join(SELECTOR);
    let installed_vault = open_vault(
        &tmp.root,
        &copied,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&copied_sel)),
    )
    .unwrap();
    assert_eq!(
        installed_vault
            .read(&v1_res, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        v1_payload
    );
    assert_eq!(
        installed_vault
            .read(
                &identifier(0x302),
                &identifier(4),
                &identifier(5),
                &identifier(6)
            )
            .unwrap()
            .0,
        v2_k1_payload
    );
    assert_eq!(
        installed_vault
            .read(
                &identifier(0x303),
                &identifier(4),
                &identifier(5),
                &identifier(6)
            )
            .unwrap()
            .0,
        v2_k2_payload
    );

    // Create a rotated `MAGIC_V2` backup with both records from key1 and the v2 record from key2.
    let v2_archive = tmp.dir.join("mixed-rotated.bak");
    let all_receipts = vec![r_v1.clone(), r_v2_k1.clone(), r_v2_k2.clone()];
    create_backup(
        &rot_vault,
        &all_receipts,
        &v2_archive,
        &backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    assert!(fs::read(&v2_archive).unwrap().starts_with(MAGIC_V2));

    // Direct restore under key2
    let rot_dest = tmp.dir.join("restored-rotated");
    let got_rot = restore_backup(
        &tmp.root,
        &v2_archive,
        &rot_dest,
        &backup_key,
        &key2,
        Some(&key2_path),
        None,
    )
    .unwrap();
    assert_eq!(got_rot, all_receipts);
    let rot_restored_sel = rot_dest.join(SELECTOR);
    let rot_restored = open_vault(
        &tmp.root,
        &rot_dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&rot_restored_sel)),
    )
    .unwrap();
    assert_eq!(
        rot_restored
            .read(&v1_res, &identifier(4), &identifier(5), &identifier(6))
            .unwrap(),
        (v1_payload.to_vec(), v1_meta.clone())
    );
    assert_eq!(
        rot_restored
            .read(
                &identifier(0x302),
                &identifier(4),
                &identifier(5),
                &identifier(6)
            )
            .unwrap(),
        (v2_k1_payload.to_vec(), v2_k1_meta.clone())
    );
    assert_eq!(
        rot_restored
            .read(
                &identifier(0x303),
                &identifier(4),
                &identifier(5),
                &identifier(6)
            )
            .unwrap(),
        (v2_k2_payload.to_vec(), v2_k2_meta.clone())
    );

    // Rotate the source from key2 to key3, then restore the generation-2 archive under the newer profile.
    let prep2 = prepare_rotation(
        &tmp.root,
        &source,
        &key3_path,
        &JsonValue::Array(all_receipts.clone()),
        Some(CredentialSource::CredentialProfileFile(&sel_path)),
    )
    .unwrap();
    activate_rotation(
        &tmp.root,
        &source,
        prep2.as_object().unwrap()["generationId"].as_str().unwrap(),
    )
    .unwrap();
    let fwd_dest = tmp.dir.join("restored-forward");
    let got_fwd = restore_backup(
        &tmp.root,
        &v2_archive,
        &fwd_dest,
        &backup_key,
        &key3,
        Some(&key3_path),
        Some(&sel_path),
    )
    .unwrap();
    assert_eq!(got_fwd, all_receipts);
    let fwd_sel = fwd_dest.join(SELECTOR);
    let fwd_vault = open_vault(
        &tmp.root,
        &fwd_dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&fwd_sel)),
    )
    .unwrap();
    assert_eq!(
        fwd_vault
            .read(&v1_res, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        v1_payload
    );
    assert_eq!(
        fwd_vault
            .read(
                &identifier(0x302),
                &identifier(4),
                &identifier(5),
                &identifier(6)
            )
            .unwrap()
            .0,
        v2_k1_payload
    );
    assert_eq!(
        fwd_vault
            .read(
                &identifier(0x303),
                &identifier(4),
                &identifier(5),
                &identifier(6)
            )
            .unwrap()
            .0,
        v2_k2_payload
    );
}

#[test]
fn test_oversized_static_backup_returns_size_limit_error() {
    let f = BackupFixture::new("oversized-static-backup");
    let oversized = f.tmp.dir.join("oversized-static.backup");
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&oversized)
        .unwrap();
    file.set_len((MAX_BACKUP_BYTES + 1) as u64).unwrap();
    drop(file);
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).unwrap();

    assert_eq!(
        restore_backup(
            &f.tmp.root,
            &oversized,
            &f.destination,
            &f.backup_key,
            &f.key,
            None,
            None,
        )
        .unwrap_err(),
        CustodyError::backup("Backup material exceeds its size limit")
    );
    assert!(!f.destination.exists());
    assert!(no_restore_residue(&f.tmp.dir));

    // Unsafe permissions on the same oversized archive must still report unsafe backup material.
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        restore_backup(
            &f.tmp.root,
            &oversized,
            &f.destination,
            &f.backup_key,
            &f.key,
            None,
            None,
        )
        .unwrap_err(),
        CustodyError::backup("Unsafe backup material")
    );
    assert!(!f.destination.exists());
    assert!(no_restore_residue(&f.tmp.dir));
}

#[test]
fn test_backup_unpack_rejects_oversized_record_string_before_decode() {
    let f = BackupFixture::new("oversized-record-b64");
    f.create_default().unwrap();

    // Craft an authenticated v1 archive (under MAX_BACKUP_BYTES) whose record string exceeds
    // b64_encoded_len(MAX_RECORD_BYTES) with non-base64 bytes to prove size cap triggers first.
    let oversized_len = b64_encoded_len(MAX_RECORD_BYTES) + 1;
    f.rewrite_v1_bundle(|pkg| {
        let records = pkg.as_object_mut().unwrap().get_mut("records").unwrap();
        let JsonValue::Array(ref mut items) = records else {
            panic!("records must be an array");
        };
        items[0].as_object_mut().unwrap().insert(
            "record".to_string(),
            JsonValue::String("!".repeat(oversized_len)),
        );
    });

    assert_eq!(
        f.restore_default().unwrap_err(),
        CustodyError::backup("Encrypted record exceeds its size limit")
    );
    assert!(!f.destination.exists());
    assert!(no_restore_residue(&f.tmp.dir));
}
