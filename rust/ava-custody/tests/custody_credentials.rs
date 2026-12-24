mod common;

use ava_custody::backup::create_backup;
use ava_custody::credentials::{
    activate_rotation, authenticate_portable_profile, inspect_credentials,
    install_portable_profile, open_vault, portable_profile, prepare_rotation, CredentialSource,
    SELECTOR,
};
use ava_custody::json::{canonical_json, parse_unique_json, JsonValue};
use ava_custody::private_files::{hex_encode, open_dir_path, random_bytes, DirFlock};
use ava_custody::vault::{AuthorizerFn, Vault};
use common::{identifier, json_obj, TempDir};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::rc::Rc;

struct CredFixture {
    tmp: TempDir,
    vault_dir: PathBuf,
    old: PathBuf,
    new: PathBuf,
    allowed: Rc<Cell<bool>>,
}

impl CredFixture {
    fn new(label: &str) -> Self {
        let tmp = TempDir::new(label);
        let vault_dir = tmp.dir.join("vault");
        let old = tmp.write_key("old");
        let new = tmp.write_key("new");
        Self {
            tmp,
            vault_dir,
            old,
            new,
            allowed: Rc::new(Cell::new(true)),
        }
    }

    fn auth(&self) -> AuthorizerFn {
        let a = self.allowed.clone();
        Box::new(move |_, _, _, _| Ok(a.get()))
    }

    fn put(&self, vault: &Vault, payload: &[u8]) -> JsonValue {
        vault
            .put(
                &identifier(1),
                &identifier(2),
                JsonValue::int_u64(1),
                &identifier(3),
                payload,
                &json_obj(vec![("owner", JsonValue::String("private".to_string()))]),
                None,
            )
            .unwrap()
    }
}

#[test]
fn test_open_requires_exactly_one_private_credential_and_keeps_legacy_behavior() {
    let f = CredFixture::new("open-one");
    assert!(open_vault(&f.tmp.root, &f.vault_dir, f.auth(), None).is_err());

    let vault = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&vault, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let (pt, meta) = vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap();
    assert_eq!(pt, b"private payload");
    assert_eq!(
        meta,
        json_obj(vec![("owner", JsonValue::String("private".to_string()))])
    );
    f.allowed.set(false);
    assert!(vault
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
}

#[test]
fn test_rotation_keeps_old_records_and_receipts_and_new_writes_use_new_key() {
    let f = CredFixture::new("rotation-basic");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let original = fs::read(f.vault_dir.join(format!("{}.json", &res_id[2..]))).unwrap();

    let prepared = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    // Legacy still readable before activate
    assert_eq!(
        legacy
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"private payload"
    );

    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap();
    activate_rotation(&f.tmp.root, &f.vault_dir, gen_id).unwrap();

    // Unmanaged legacy Vault blocked
    assert!(Vault::new(&f.vault_dir, &fs::read(&f.old).unwrap(), f.auth()).is_err());

    let sel = f.vault_dir.join(SELECTOR);
    let current = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    assert_eq!(current.receipt(res_id).unwrap(), receipt);
    assert_eq!(
        current
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"private payload"
    );
    assert_eq!(
        fs::read(f.vault_dir.join(format!("{}.json", &res_id[2..]))).unwrap(),
        original
    );

    // New write uses new key only
    let new_receipt = f.put(&current, b"after rotation");
    let new_id = new_receipt.as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap();
    let copy = f.tmp.dir.join("independent-control");
    fs::create_dir(&copy).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).unwrap();
    let rec_name = format!("{}.json", &new_id[2..]);
    fs::write(
        copy.join(&rec_name),
        fs::read(f.vault_dir.join(&rec_name)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(copy.join(&rec_name), fs::Permissions::from_mode(0o600)).unwrap();

    assert!(Vault::new(&copy, &fs::read(&f.old).unwrap(), f.auth())
        .unwrap()
        .read(new_id, &identifier(4), &identifier(5), &identifier(6))
        .is_err());
    assert_eq!(
        Vault::new(&copy, &fs::read(&f.new).unwrap(), f.auth())
            .unwrap()
            .read(new_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"after rotation"
    );

    f.allowed.set(false);
    assert!(current
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
}

#[test]
fn test_missing_selector_never_falls_back_and_current_denial_stays_first() {
    let f = CredFixture::new("missing-sel");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let prepared = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &f.vault_dir,
        prepared.as_object().unwrap()["generationId"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    let sel = f.vault_dir.join(SELECTOR);
    let current = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let saved = fs::read(&sel).unwrap();
    fs::remove_file(&sel).unwrap();

    assert!(Vault::new(&f.vault_dir, &fs::read(&f.old).unwrap(), f.auth()).is_err());
    assert!(open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .is_err());

    // The authorizer denies access before credential revalidation.
    f.allowed.set(false);
    assert!(current
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
    f.allowed.set(true);
    assert!(current
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_vault_error());

    fs::write(&sel, &saved).unwrap();
    fs::set_permissions(&sel, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        current
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"private payload"
    );
}

#[test]
fn test_twice_rotation_retains_orphans_and_rejects_stale_or_reused_generations() {
    let f = CredFixture::new("twice-rot");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let orphan = f.put(&legacy, b"orphan");
    let p1 = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    assert_eq!(
        p1.as_object().unwrap()["recordCount"],
        JsonValue::int_u64(2)
    );
    let p1_id = p1.as_object().unwrap()["generationId"].as_str().unwrap();

    // Inventory drift blocks activation
    let late = f.put(&legacy, b"late");
    assert!(activate_rotation(&f.tmp.root, &f.vault_dir, p1_id).is_err());
    assert_eq!(
        inspect_credentials(&f.tmp.root, &f.vault_dir)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );
    let late_id = late.as_object().unwrap()["resourceId"].as_str().unwrap();
    fs::remove_file(f.vault_dir.join(format!("{}.json", &late_id[2..]))).unwrap();

    activate_rotation(&f.tmp.root, &f.vault_dir, p1_id).unwrap();
    let sel = f.vault_dir.join(SELECTOR);
    let current = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let second = f.put(&current, b"written after first");

    // Reused key rejected
    assert!(prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.old,
        &JsonValue::Array(vec![receipt.clone(), second.clone()]),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .is_err());

    let third = f.tmp.write_key("third");
    let p2 = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &third,
        &JsonValue::Array(vec![receipt.clone(), second.clone()]),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &f.vault_dir,
        p2.as_object().unwrap()["generationId"].as_str().unwrap(),
    )
    .unwrap();

    // Sealed history lets the Vault read all three generations after removing the old key files.
    fs::remove_file(&f.old).unwrap();
    fs::remove_file(&f.new).unwrap();
    let final_v = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    assert_eq!(
        final_v
            .read(
                receipt.as_object().unwrap()["resourceId"].as_str().unwrap(),
                &identifier(4),
                &identifier(5),
                &identifier(6),
            )
            .unwrap()
            .0,
        b"private payload"
    );
    assert_eq!(
        final_v
            .read(
                orphan.as_object().unwrap()["resourceId"].as_str().unwrap(),
                &identifier(4),
                &identifier(5),
                &identifier(6),
            )
            .unwrap()
            .0,
        b"orphan"
    );
    assert_eq!(
        final_v
            .read(
                second.as_object().unwrap()["resourceId"].as_str().unwrap(),
                &identifier(4),
                &identifier(5),
                &identifier(6),
            )
            .unwrap()
            .0,
        b"written after first"
    );

    // Stale generation activation & stale open handle rejected
    assert!(activate_rotation(&f.tmp.root, &f.vault_dir, p1_id).is_err());
    assert!(current
        .read(
            receipt.as_object().unwrap()["resourceId"].as_str().unwrap(),
            &identifier(4),
            &identifier(5),
            &identifier(6),
        )
        .is_err());
    assert_eq!(
        inspect_credentials(&f.tmp.root, &f.vault_dir)
            .unwrap()
            .as_object()
            .unwrap()["keyCount"],
        JsonValue::int_u64(3)
    );
}

#[test]
fn test_portable_profile_reconstructs_in_fresh_root_and_rejects_wrong_key() {
    let f = CredFixture::new("portable-reconstruct");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let prepared = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &f.vault_dir,
        prepared.as_object().unwrap()["generationId"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    let sel = f.vault_dir.join(SELECTOR);
    let current = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let portable = portable_profile(&current, false).unwrap().unwrap();
    let raw = portable.to_canonical_string().unwrap();
    assert!(!raw.contains(&f.tmp.dir.to_string_lossy().to_string()));
    assert!(!raw.contains(&hex_encode(&fs::read(&f.old).unwrap())));
    assert!(!raw.contains(&hex_encode(&fs::read(&f.new).unwrap())));

    let dest = f.tmp.dir.join("restored");
    fs::create_dir(&dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    let rec_name = format!("{}.json", &res_id[2..]);
    fs::write(
        dest.join(&rec_name),
        fs::read(f.vault_dir.join(&rec_name)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(dest.join(&rec_name), fs::Permissions::from_mode(0o600)).unwrap();

    assert!(install_portable_profile(&f.tmp.root, &dest, &portable, &f.old).is_err());
    assert!(!dest.join(SELECTOR).exists());

    install_portable_profile(&f.tmp.root, &dest, &portable, &f.new).unwrap();
    let dest_sel = dest.join(SELECTOR);
    let restored = open_vault(
        &f.tmp.root,
        &dest,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&dest_sel)),
    )
    .unwrap();
    assert_eq!(portable_profile(&restored, false).unwrap(), Some(portable));
    assert_eq!(restored.receipt(res_id).unwrap(), receipt);
    assert_eq!(
        restored
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"private payload"
    );
    f.allowed.set(false);
    assert!(restored
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
}

#[test]
fn test_missing_and_conflicting_receipts_and_damaged_history_fail_closed() {
    let f = CredFixture::new("conflicting-receipts");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

    let mut conflict = receipt.clone();
    conflict.as_object_mut().unwrap().insert(
        "ciphertextHash".to_string(),
        JsonValue::String(format!("0x{}", "a".repeat(64))),
    );
    let mut missing = receipt.clone();
    missing
        .as_object_mut()
        .unwrap()
        .insert("resourceId".to_string(), JsonValue::String(identifier(99)));

    for bad_list in [
        vec![conflict],
        vec![receipt.clone(), receipt.clone()],
        vec![missing],
    ] {
        assert!(prepare_rotation(
            &f.tmp.root,
            &f.vault_dir,
            &f.new,
            &JsonValue::Array(bad_list),
            Some(CredentialSource::MasterKeyFile(&f.old)),
        )
        .is_err());
    }

    let prepared = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap();
    activate_rotation(&f.tmp.root, &f.vault_dir, gen_id).unwrap();

    let sel = f.vault_dir.join(SELECTOR);
    let current = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let gen_file = f
        .vault_dir
        .join(".ava-credentials")
        .join(gen_id)
        .join("generation.json");
    let before = fs::read(&gen_file).unwrap();
    let mut changed = parse_unique_json(&before).unwrap();
    let sh = changed.as_object().unwrap()["sealedHistory"]
        .as_str()
        .unwrap()
        .to_string();
    let tampered_sh = format!("{}AAAA", &sh[..sh.len() - 4]);
    changed
        .as_object_mut()
        .unwrap()
        .insert("sealedHistory".to_string(), JsonValue::String(tampered_sh));
    fs::write(&gen_file, canonical_json(&changed).unwrap()).unwrap();

    assert!(current
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .is_err());
    assert!(open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .is_err());

    fs::write(&gen_file, &before).unwrap();
    assert_eq!(
        current
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"private payload"
    );
}

#[test]
fn test_key_capacity_never_discards_history() {
    let f = CredFixture::new("key-capacity");
    let _ = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let sel = f.vault_dir.join(SELECTOR);
    let mut selected: Option<JsonValue> = None;
    for index in 1..32 {
        let key = f.tmp.write_key(&format!("capacity-{index}"));
        let cred = if selected.is_none() {
            CredentialSource::MasterKeyFile(&f.old)
        } else {
            CredentialSource::CredentialProfileFile(&sel)
        };
        let prepared = prepare_rotation(
            &f.tmp.root,
            &f.vault_dir,
            &key,
            &JsonValue::Array(Vec::new()),
            Some(cred),
        )
        .unwrap();
        let gen_id = prepared.as_object().unwrap()["generationId"]
            .as_str()
            .unwrap();
        selected = Some(activate_rotation(&f.tmp.root, &f.vault_dir, gen_id).unwrap());
    }
    let selected = selected.unwrap();
    assert_eq!(
        selected.as_object().unwrap()["keyCount"],
        JsonValue::int_u64(32)
    );

    let too_many = f.tmp.write_key("too-many");
    assert!(prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &too_many,
        &JsonValue::Array(Vec::new()),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .is_err());
    assert_eq!(
        inspect_credentials(&f.tmp.root, &f.vault_dir).unwrap(),
        selected
    );
}

#[test]
fn test_active_key_and_selector_are_revalidated_for_each_operation() {
    let f = CredFixture::new("revalidate-each-op");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let prepared = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &f.vault_dir,
        prepared.as_object().unwrap()["generationId"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    let sel = f.vault_dir.join(SELECTOR);
    let current = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let original = fs::read(&f.new).unwrap();
    fs::write(&f.new, random_bytes::<32>().unwrap()).unwrap();

    assert!(current
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"x",
            &JsonValue::Object(BTreeMap::new()),
            None,
        )
        .is_err());
    f.allowed.set(false);
    assert!(current
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());
    f.allowed.set(true);
    assert!(current
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_vault_error());

    fs::write(&f.new, &original).unwrap();
    fs::set_permissions(&f.new, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .is_err());

    fs::set_permissions(&f.new, fs::Permissions::from_mode(0o600)).unwrap();
    let other_sel = f.vault_dir.join("other.json");
    assert!(open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&other_sel)),
    )
    .is_err());
    assert_eq!(
        current
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"private payload"
    );
}

#[test]
fn test_corrupt_orphan_also_prevents_rotation() {
    let f = CredFixture::new("corrupt-orphan");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let orphan = f.put(&legacy, b"orphan");
    let orphan_id = orphan.as_object().unwrap()["resourceId"].as_str().unwrap();
    let p = f.vault_dir.join(format!("{}.json", &orphan_id[2..]));
    let mut rec = parse_unique_json(&fs::read(&p).unwrap()).unwrap();
    let ct = rec.as_object().unwrap()["ciphertext"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = format!(
        "{}{}",
        if ct.starts_with('A') { 'B' } else { 'A' },
        &ct[1..]
    );
    rec.as_object_mut()
        .unwrap()
        .insert("ciphertext".to_string(), JsonValue::String(flipped));
    fs::write(&p, canonical_json(&rec).unwrap()).unwrap();

    assert!(prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .is_err());
    assert_eq!(
        inspect_credentials(&f.tmp.root, &f.vault_dir)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );
}

#[test]
fn test_foreign_portable_cannot_take_over_existing_legacy_material() {
    let f = CredFixture::new("foreign-portable");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

    let foreign_root = f.tmp.dir.join("foreign");
    let foreign = open_vault(
        &f.tmp.root,
        &foreign_root,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.new)),
    )
    .unwrap();
    let foreign_receipt = f.put(&foreign, b"foreign");
    let foreign_active = f.tmp.write_key("foreign-active");
    let prepared = prepare_rotation(
        &f.tmp.root,
        &foreign_root,
        &foreign_active,
        &JsonValue::Array(vec![foreign_receipt]),
        Some(CredentialSource::MasterKeyFile(&f.new)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &foreign_root,
        prepared.as_object().unwrap()["generationId"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let foreign_sel = foreign_root.join(SELECTOR);
    let foreign_opened = open_vault(
        &f.tmp.root,
        &foreign_root,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&foreign_sel)),
    )
    .unwrap();
    let profile = portable_profile(&foreign_opened, false).unwrap().unwrap();

    assert!(
        install_portable_profile(&f.tmp.root, &f.vault_dir, &profile, &foreign_active).is_err()
    );
    assert_eq!(
        inspect_credentials(&f.tmp.root, &f.vault_dir)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );
    assert_eq!(
        legacy
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"private payload"
    );
    assert!(!f.vault_dir.join(".ava-credentials").exists());

    // Legitimate rotation still succeeds
    let legit = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &f.vault_dir,
        legit.as_object().unwrap()["generationId"].as_str().unwrap(),
    )
    .unwrap();
    let sel = f.vault_dir.join(SELECTOR);
    let managed = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    assert_eq!(
        managed
            .read(res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap()
            .0,
        b"private payload"
    );
}

#[test]
fn test_archived_profile_authenticates_via_current_history_without_grants() {
    let f = CredFixture::new("auth-archived");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

    let first = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &f.vault_dir,
        first.as_object().unwrap()["generationId"].as_str().unwrap(),
    )
    .unwrap();

    let sel = f.vault_dir.join(SELECTOR);
    let first_vault = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let archived = portable_profile(&first_vault, false).unwrap().unwrap();

    let third = f.tmp.write_key("archive-current");
    let second = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &third,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    activate_rotation(
        &f.tmp.root,
        &f.vault_dir,
        second.as_object().unwrap()["generationId"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    let incomplete = open_vault(
        &f.tmp.root,
        f.tmp.dir.join("incomplete-history"),
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.new)),
    )
    .unwrap();
    assert!(authenticate_portable_profile(&archived, &incomplete, false).is_err());

    fs::remove_file(&f.old).unwrap();
    fs::remove_file(&f.new).unwrap();
    let current = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    authenticate_portable_profile(&archived, &current, false).unwrap();

    let mut damaged = archived.clone();
    let sh = damaged.as_object().unwrap()["sealedHistory"]
        .as_str()
        .unwrap()
        .to_string();
    damaged.as_object_mut().unwrap().insert(
        "sealedHistory".to_string(),
        JsonValue::String(format!("{}AAAA", &sh[..sh.len() - 4])),
    );
    assert!(authenticate_portable_profile(&damaged, &current, false).is_err());

    let unrelated_key = f.tmp.write_key("unrelated-key");
    let unrelated = open_vault(
        &f.tmp.root,
        f.tmp.dir.join("unrelated"),
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&unrelated_key)),
    )
    .unwrap();
    assert!(authenticate_portable_profile(&archived, &unrelated, false).is_err());

    // Rotation succeeds even when the authorizer denies application reads.
    f.allowed.set(false);
    authenticate_portable_profile(&archived, &current, false).unwrap();
    assert!(current
        .read(res_id, &identifier(4), &identifier(5), &identifier(6))
        .unwrap_err()
        .is_access_denied());

    // Mutating active key file fails authentication
    fs::write(&third, random_bytes::<32>().unwrap()).unwrap();
    assert!(authenticate_portable_profile(&archived, &current, false).is_err());
}

#[test]
fn test_orphan_temp_record_and_managed_tolerance_and_unsafe_rejection() {
    let f = CredFixture::new("orphan-temps");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"durable payload");

    // Orphaned temporary record and managed-marker files are allowed at mode `0o600` with one link.
    let valid_tmp_rec = f.vault_dir.join(format!(".ava-record-{}", "a".repeat(32)));
    let valid_tmp_mgd = f.vault_dir.join(format!(".ava-managed-{}", "b".repeat(32)));
    fs::write(&valid_tmp_rec, b"truncated-record").unwrap();
    fs::set_permissions(&valid_tmp_rec, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&valid_tmp_mgd, b"partial-managed").unwrap();
    fs::set_permissions(&valid_tmp_mgd, fs::Permissions::from_mode(0o600)).unwrap();

    let prepared = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();

    // Reject a temporary record with mode `0o644`.
    fs::set_permissions(&valid_tmp_rec, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(activate_rotation(&f.tmp.root, &f.vault_dir, &gen_id).is_err());
    fs::set_permissions(&valid_tmp_rec, fs::Permissions::from_mode(0o600)).unwrap();

    // Reject a temporary record with two hard links.
    let hardlink = f.tmp.dir.join("hl-temp-rec");
    fs::hard_link(&valid_tmp_rec, &hardlink).unwrap();
    assert!(activate_rotation(&f.tmp.root, &f.vault_dir, &gen_id).is_err());
    fs::remove_file(&hardlink).unwrap();

    // Reject a temporary managed-marker file with mode `0o644`.
    fs::set_permissions(&valid_tmp_mgd, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(activate_rotation(&f.tmp.root, &f.vault_dir, &gen_id).is_err());
    fs::set_permissions(&valid_tmp_mgd, fs::Permissions::from_mode(0o600)).unwrap();

    // Reject a malformed temporary filename.
    let bad_name = f.vault_dir.join(".ava-record-short");
    fs::write(&bad_name, b"x").unwrap();
    fs::set_permissions(&bad_name, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(activate_rotation(&f.tmp.root, &f.vault_dir, &gen_id).is_err());
    fs::remove_file(&bad_name).unwrap();

    // Activation succeeds when only valid orphaned temporary files remain.
    let activated = activate_rotation(&f.tmp.root, &f.vault_dir, &gen_id).unwrap();
    assert_eq!(
        activated.as_object().unwrap()["mode"].as_str(),
        Some("profile")
    );
}

#[test]
fn test_flock_mutual_exclusion_and_zero_self_deadlock() {
    let f = CredFixture::new("flock-mutex");
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"locked payload");
    let res_id = receipt.as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap()
        .to_string();

    // Prepare a generation for the lock tests that exercise activation.
    let prepared = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();

    // A shared lock blocks rotation preparation and activation with "Vault is busy".
    {
        let fd = open_dir_path(&f.vault_dir, true).unwrap();
        let _sh_guard = DirFlock::lock_shared(fd).unwrap();

        let err_prep = prepare_rotation(
            &f.tmp.root,
            &f.vault_dir,
            &f.new,
            &JsonValue::Array(vec![receipt.clone()]),
            Some(CredentialSource::MasterKeyFile(&f.old)),
        )
        .unwrap_err();
        assert_eq!(err_prep.to_string(), "Vault is busy");

        let err_act = activate_rotation(&f.tmp.root, &f.vault_dir, &gen_id).unwrap_err();
        assert_eq!(err_act.to_string(), "Vault is busy");

        // Receipt lookup, reads, inspection, and backup can proceed under the shared lock.
        assert_eq!(legacy.receipt(&res_id).unwrap(), receipt);
        assert_eq!(
            legacy
                .read(&res_id, &identifier(4), &identifier(5), &identifier(6))
                .unwrap()
                .0,
            b"locked payload"
        );
        assert_eq!(
            inspect_credentials(&f.tmp.root, &f.vault_dir)
                .unwrap()
                .as_object()
                .unwrap()["mode"]
                .as_str(),
            Some("legacy")
        );
        let bkey = random_bytes::<32>().unwrap();
        let archive = f.tmp.dir.join("while-shared.backup");
        create_backup(
            &legacy,
            std::slice::from_ref(&receipt),
            &archive,
            &bkey,
            &identifier(4),
            &identifier(5),
            &identifier(6),
        )
        .unwrap();
    }

    // An exclusive lock makes concurrent rotation preparation and activation report "Vault is busy".
    {
        let fd = open_dir_path(&f.vault_dir, true).unwrap();
        let _ex_guard = DirFlock::try_lock_exclusive(fd).unwrap();

        let err_act = activate_rotation(&f.tmp.root, &f.vault_dir, &gen_id).unwrap_err();
        assert_eq!(err_act.to_string(), "Vault is busy");

        let err_prep = prepare_rotation(
            &f.tmp.root,
            &f.vault_dir,
            &f.new,
            &JsonValue::Array(vec![receipt.clone()]),
            Some(CredentialSource::MasterKeyFile(&f.old)),
        )
        .unwrap_err();
        assert_eq!(err_prep.to_string(), "Vault is busy");
    }

    // Activation succeeds after the exclusive lock is released.
    activate_rotation(&f.tmp.root, &f.vault_dir, &gen_id).unwrap();
    let sel = f.vault_dir.join(SELECTOR);
    let current = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let portable = portable_profile(&current, false).unwrap().unwrap();

    // Installing a portable profile reports "Vault is busy" if the destination is locked.
    let dest = f.tmp.dir.join("install-dest");
    fs::create_dir(&dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    {
        let fd = open_dir_path(&dest, true).unwrap();
        let _sh_guard = DirFlock::lock_shared(fd).unwrap();
        let err = install_portable_profile(&f.tmp.root, &dest, &portable, &f.new).unwrap_err();
        assert_eq!(err.to_string(), "Vault is busy");
    }
    {
        let fd = open_dir_path(&dest, true).unwrap();
        let _ex_guard = DirFlock::try_lock_exclusive(fd).unwrap();
        let err = install_portable_profile(&f.tmp.root, &dest, &portable, &f.new).unwrap_err();
        assert_eq!(err.to_string(), "Vault is busy");
    }
    let installed = install_portable_profile(&f.tmp.root, &dest, &portable, &f.new).unwrap();
    assert_eq!(
        installed.as_object().unwrap()["generationId"].as_str(),
        Some(gen_id.as_str())
    );

    // The authorizer can acquire an exclusive lock because the read released its shared lock.
    let root_clone = f.vault_dir.clone();
    let callback_auth = move |_: &JsonValue, _: &str, _: &str, _: &str| -> Result<bool, String> {
        let fd = open_dir_path(&root_clone, true).map_err(|e| e.to_string())?;
        let _ex = DirFlock::try_lock_exclusive(fd).map_err(|e| e.to_string())?;
        Ok(true)
    };
    let (pt, _) = current
        .read_with_authorizer(
            &res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            Some(&callback_auth),
        )
        .unwrap();
    assert_eq!(pt, b"locked payload");
}

#[test]
fn test_create_backup_releases_lock_during_authorizer_and_rejects_mid_auth_rotation() {
    let f = CredFixture::new("backup-auth-lock");
    let root_for_ex = f.vault_dir.clone();
    let ex_ok = Rc::new(Cell::new(false));
    let ex_ok_c = ex_ok.clone();
    let legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        Box::new(move |_, _, _, _| {
            let fd = open_dir_path(&root_for_ex, true).map_err(|e| e.to_string())?;
            let _ex = DirFlock::try_lock_exclusive(fd).map_err(|e| e.to_string())?;
            ex_ok_c.set(true);
            Ok(true)
        }),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let receipt = f.put(&legacy, b"backup-lock-payload");
    let bkey = random_bytes::<32>().unwrap();

    // During backup, the authorizer can acquire an exclusive lock.
    let archive1 = f.tmp.dir.join("ok.backup");
    create_backup(
        &legacy,
        std::slice::from_ref(&receipt),
        &archive1,
        &bkey,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    assert!(ex_ok.get());
    assert!(archive1.exists());

    // A rotation that activates during authorization aborts the backup before archive publication.
    let prepared = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();

    let proj_root = f.tmp.root.clone();
    let vault_dir_c = f.vault_dir.clone();
    let gen_id_c = gen_id.clone();
    let rotated_in_auth = Rc::new(Cell::new(false));
    let rotated_in_auth_c = rotated_in_auth.clone();
    let rotating_vault = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        Box::new(move |_, _, _, _| {
            activate_rotation(&proj_root, &vault_dir_c, &gen_id_c).map_err(|e| e.to_string())?;
            rotated_in_auth_c.set(true);
            Ok(true)
        }),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();

    let archive2 = f.tmp.dir.join("torn.backup");
    let err = create_backup(
        &rotating_vault,
        std::slice::from_ref(&receipt),
        &archive2,
        &bkey,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap_err();
    assert!(rotated_in_auth.get());
    assert!(err.is_vault_error());
    assert!(!archive2.exists());
}

#[test]
fn test_activate_rotation_rejects_dropped_truncated_mutated_or_extra_key_history() {
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use ava_custody::private_files::{b64_encode, sha256_hex};
    use ava_custody::vault::CustodyError;

    let stage_forged_generation = |vault_dir: &std::path::Path,
                                   gen_id: &str,
                                   rel_active_key: &str,
                                   active_key: &[u8],
                                   history_keys: &[&[u8]],
                                   manifest_bytes: &[u8]| {
        let gen_dir = vault_dir.join(".ava-credentials").join(gen_id);
        fs::create_dir_all(&gen_dir).unwrap();
        fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let mut all_keys: Vec<&[u8]> = Vec::with_capacity(1 + history_keys.len());
        all_keys.push(active_key);
        all_keys.extend_from_slice(history_keys);
        let key_ids: Vec<JsonValue> = all_keys
            .iter()
            .map(|k| JsonValue::String(sha256_hex(k)))
            .collect();
        let manifest_hash = sha256_hex(manifest_bytes);
        let nonce = random_bytes::<12>().unwrap();

        let aad_obj = json_obj(vec![
            ("generationId", JsonValue::String(gen_id.to_string())),
            ("keyIds", JsonValue::Array(key_ids.clone())),
            ("manifestHash", JsonValue::String(manifest_hash.clone())),
            ("version", JsonValue::int_u64(1)),
        ]);
        let mut aad = b"ava-custody-history:v1\0".to_vec();
        aad.extend_from_slice(&canonical_json(&aad_obj).unwrap());

        let mut sealed = Vec::with_capacity(history_keys.len() * 32 + 16);
        for k in history_keys {
            sealed.extend_from_slice(k);
        }
        let cipher = Aes256Gcm::new(active_key.into());
        cipher
            .encrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut sealed)
            .unwrap();

        let gen_val = json_obj(vec![
            ("activeKeyFile", JsonValue::String(rel_active_key.to_string())),
            ("generationId", JsonValue::String(gen_id.to_string())),
            ("keyIds", JsonValue::Array(key_ids)),
            ("manifestHash", JsonValue::String(manifest_hash)),
            ("nonce", JsonValue::String(b64_encode(&nonce))),
            ("sealedHistory", JsonValue::String(b64_encode(&sealed))),
            ("version", JsonValue::int_u64(1)),
        ]);
        let gen_bytes = canonical_json(&gen_val).unwrap();
        let manifest_path = gen_dir.join("manifest.json");
        let gen_path = gen_dir.join("generation.json");
        fs::write(&manifest_path, manifest_bytes).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&gen_path, &gen_bytes).unwrap();
        fs::set_permissions(&gen_path, fs::Permissions::from_mode(0o600)).unwrap();
    };

    // 1. Legacy -> managed activation rejects a staged generation with > 2 keys.
    let f_legacy = CredFixture::new("forged-legacy-extra-key");
    let legacy = open_vault(
        &f_legacy.tmp.root,
        &f_legacy.vault_dir,
        f_legacy.auth(),
        Some(CredentialSource::MasterKeyFile(&f_legacy.old)),
    )
    .unwrap();
    let r_legacy = f_legacy.put(&legacy, b"legacy payload");
    let legit_p1 = prepare_rotation(
        &f_legacy.tmp.root,
        &f_legacy.vault_dir,
        &f_legacy.new,
        &JsonValue::Array(vec![r_legacy]),
        Some(CredentialSource::MasterKeyFile(&f_legacy.old)),
    )
    .unwrap();
    let legit_p1_id = legit_p1.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap();
    let legacy_manifest = fs::read(
        f_legacy
            .vault_dir
            .join(".ava-credentials")
            .join(legit_p1_id)
            .join("manifest.json"),
    )
    .unwrap();
    let k_old_bytes = fs::read(&f_legacy.old).unwrap();
    let k_new_bytes = fs::read(&f_legacy.new).unwrap();
    let k_extra_bytes = random_bytes::<32>().unwrap();
    let forged_legacy_id = "11".repeat(16);
    stage_forged_generation(
        &f_legacy.vault_dir,
        &forged_legacy_id,
        "new",
        &k_new_bytes,
        &[&k_old_bytes, &k_extra_bytes],
        &legacy_manifest,
    );
    let err = activate_rotation(&f_legacy.tmp.root, &f_legacy.vault_dir, &forged_legacy_id)
        .unwrap_err();
    assert_eq!(err, CustodyError::vault("Invalid credential generation"));
    assert!(!f_legacy.vault_dir.join(SELECTOR).exists());
    assert!(!f_legacy.vault_dir.join(".ava-custody-managed").exists());
    assert_eq!(
        inspect_credentials(&f_legacy.tmp.root, &f_legacy.vault_dir)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );

    // 2. Managed -> managed activation enforces strict monotonic key-ring extension.
    // Even with zero records encrypted under k1, dropping/mutating k1 must be rejected.
    let f = CredFixture::new("forged-managed-history");
    let _legacy = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let p1 = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &f.new,
        &JsonValue::Array(Vec::new()),
        Some(CredentialSource::MasterKeyFile(&f.old)),
    )
    .unwrap();
    let p1_id = p1.as_object().unwrap()["generationId"].as_str().unwrap();
    activate_rotation(&f.tmp.root, &f.vault_dir, p1_id).unwrap();

    let sel = f.vault_dir.join(SELECTOR);
    let managed = open_vault(
        &f.tmp.root,
        &f.vault_dir,
        f.auth(),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let r_k2 = f.put(&managed, b"written under k2 only");

    let third = f.tmp.write_key("third");
    let p2 = prepare_rotation(
        &f.tmp.root,
        &f.vault_dir,
        &third,
        &JsonValue::Array(vec![r_k2]),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let p2_id = p2.as_object().unwrap()["generationId"].as_str().unwrap();
    let p2_manifest = fs::read(
        f.vault_dir
            .join(".ava-credentials")
            .join(p2_id)
            .join("manifest.json"),
    )
    .unwrap();
    let selector_before = fs::read(&sel).unwrap();

    let k1 = fs::read(&f.old).unwrap();
    let k2 = fs::read(&f.new).unwrap();
    let k3 = fs::read(&third).unwrap();
    let k_mutated = random_bytes::<32>().unwrap();
    let k_extra = random_bytes::<32>().unwrap();

    let cases: [(&str, Vec<&[u8]>); 5] = [
        // Truncated: drops k1 (retains only k2)
        ("22", vec![k2.as_slice()]),
        // Empty history: drops both k2 and k1
        ("33", vec![]),
        // Mutated historical key (same length, k1 replaced with bogus key)
        ("44", vec![k2.as_slice(), k_mutated.as_slice()]),
        // Reordered historical keys ([k1, k2] instead of [k2, k1])
        ("55", vec![k1.as_slice(), k2.as_slice()]),
        // Extra historical key (keys.len() == cur_keys.len() + 2)
        ("66", vec![k2.as_slice(), k1.as_slice(), k_extra.as_slice()]),
    ];

    for (hex_byte, history) in cases {
        let forged_id = hex_byte.repeat(16);
        stage_forged_generation(
            &f.vault_dir,
            &forged_id,
            "third",
            &k3,
            &history,
            &p2_manifest,
        );
        let err = activate_rotation(&f.tmp.root, &f.vault_dir, &forged_id).unwrap_err();
        assert_eq!(
            err,
            CustodyError::vault("Invalid credential generation"),
            "forged generation {forged_id} must be rejected"
        );
        assert_eq!(
            fs::read(&sel).unwrap(),
            selector_before,
            "selector must remain untouched after rejecting {forged_id}"
        );
    }

    // The legitimate p2 generation still activates cleanly.
    let activated = activate_rotation(&f.tmp.root, &f.vault_dir, p2_id).unwrap();
    assert_eq!(
        activated.as_object().unwrap()["keyCount"],
        JsonValue::int_u64(3)
    );
}
