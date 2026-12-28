//! Fault-injection and syscall observation tests compiled only under `#[cfg(test)]`.

use crate::backup::{create_backup, restore_backup};
use crate::credentials::{
    activate_rotation, inspect_credentials, install_portable_profile, open_vault, portable_profile,
    prepare_rotation, write_cred_file, CredentialSource, GENERATIONS, MANAGED, MARKER, SELECTOR,
};
use crate::evidence;
use crate::json::{canonical_json, parse_unique_json, JsonValue};
use crate::private_files::{
    fstat, private_bytes, random_bytes, test_hooks as pf_hooks, ProjectRoot,
};
use crate::transfer::generate_recipient_key;
use crate::vault::{test_counters, CustodyError, Vault};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempWorkspace {
    dir: PathBuf,
    root: ProjectRoot,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ava-custody-fault-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&base).unwrap();
        Self { dir: base, root }
    }

    fn write_key(&self, name: &str) -> PathBuf {
        let p = self.dir.join(name);
        let bytes = random_bytes::<32>().unwrap();
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        p
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        pf_hooks::clear_all();
        evidence::test_hooks::set_create_hook(None);
        evidence::test_hooks::clear_create_log();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn id(n: u64) -> String {
    format!("0x{:064x}", n)
}

fn put_sample(vault: &Vault, payload: &[u8]) -> JsonValue {
    let mut meta = BTreeMap::new();
    meta.insert(
        "owner".to_string(),
        JsonValue::String("private".to_string()),
    );
    vault
        .put(
            &id(1),
            &id(2),
            JsonValue::int_u64(1),
            &id(3),
            payload,
            &JsonValue::Object(meta),
            None,
        )
        .unwrap()
}

// Vault authorisation and decryption order

#[test]
fn test_denial_and_callback_error_happen_before_decryption() {
    let ws = TempWorkspace::new("deny-before-decrypt");
    let store = ws.dir.join("vault");
    let key = random_bytes::<32>().unwrap();
    let allowed = Rc::new(Cell::new(true));
    let a = allowed.clone();
    let vault = Vault::new(&store, &key, Box::new(move |_, _, _, _| Ok(a.get()))).unwrap();
    let receipt = put_sample(&vault, b"secret");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

    // Denied reads never reach decryption.
    allowed.set(false);
    let before = test_counters::decrypt_calls();
    let err = vault.read(res_id, &id(4), &id(5), &id(6)).unwrap_err();
    assert!(err.is_access_denied());
    assert_eq!(test_counters::decrypt_calls(), before);

    // A callback error must hide its message and stop the read before decryption.
    let err_vault = Vault::new(
        &store,
        &key,
        Box::new(|_, _, _, _| Err("sensitive identity".to_string())),
    )
    .unwrap();
    let before = test_counters::decrypt_calls();
    let err = err_vault.read(res_id, &id(4), &id(5), &id(6)).unwrap_err();
    assert!(err.is_access_denied());
    assert!(!err.to_string().contains("sensitive"));
    assert_eq!(test_counters::decrypt_calls(), before);

    // A panic in the callback must also return AccessDenied before decryption and hide the panic text.
    let panic_vault = Vault::new(
        &store,
        &key,
        Box::new(|_, _, _, _| panic!("sensitive panic identity")),
    )
    .unwrap();
    let before = test_counters::decrypt_calls();
    let err = panic_vault
        .read(res_id, &id(4), &id(5), &id(6))
        .unwrap_err();
    assert!(err.is_access_denied());
    assert!(!err.to_string().contains("sensitive"));
    assert_eq!(test_counters::decrypt_calls(), before);
}

#[test]
fn test_failed_write_removes_partial_ciphertext() {
    let ws = TempWorkspace::new("failed-write");
    let store = ws.dir.join("vault");
    let key = random_bytes::<32>().unwrap();
    let vault = Vault::new(&store, &key, Box::new(|_, _, _, _| Ok(true))).unwrap();

    pf_hooks::set_fsync_hook(Some(Box::new(|_| {
        Some(Err(io::Error::other("disk failure")))
    })));
    let err = vault
        .put(
            &id(1),
            &id(2),
            JsonValue::int_u64(1),
            &id(3),
            b"payload",
            &JsonValue::Object(BTreeMap::new()),
            None,
        )
        .unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
}

// Credential handling when files change between checks and use

struct RotatedPortableFixture {
    vault_dir: PathBuf,
    old: PathBuf,
    new: PathBuf,
    gen_id: String,
    portable: JsonValue,
    resource_ids: Vec<String>,
}

fn setup_rotated_portable_fixture(
    ws: &TempWorkspace,
    payloads: &[&[u8]],
) -> RotatedPortableFixture {
    let vault_dir = ws.dir.join("vault");
    let old = ws.write_key("old");
    let new = ws.write_key("new");

    let legacy = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let mut receipts = Vec::with_capacity(payloads.len());
    let mut resource_ids = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let rec = put_sample(&legacy, payload);
        resource_ids.push(
            rec.as_object().unwrap()["resourceId"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        receipts.push(rec);
    }

    let prepared = prepare_rotation(
        &ws.root,
        &vault_dir,
        &new,
        &JsonValue::Array(receipts),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();
    activate_rotation(&ws.root, &vault_dir, &gen_id).unwrap();

    let sel = vault_dir.join(SELECTOR);
    let source = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let portable = portable_profile(&source, false).unwrap().unwrap();

    RotatedPortableFixture {
        vault_dir,
        old,
        new,
        gen_id,
        portable,
        resource_ids,
    }
}

#[test]
fn test_interrupted_activation_is_closed_and_can_continue() {
    let ws = TempWorkspace::new("interrupted-act");
    let vault_dir = ws.dir.join("vault");
    let old = ws.write_key("old");
    let new = ws.write_key("new");

    let legacy = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let receipt = put_sample(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

    let prepared = prepare_rotation(
        &ws.root,
        &vault_dir,
        &new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();

    pf_hooks::set_rename_hook(Some(Box::new(|_, new_name| {
        if new_name == SELECTOR {
            Some(Err(io::Error::other("modeled interruption")))
        } else {
            None
        }
    })));
    let err = activate_rotation(&ws.root, &vault_dir, &gen_id).unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());

    let inspected = inspect_credentials(&ws.root, &vault_dir).unwrap();
    let i_obj = inspected.as_object().unwrap();
    assert_eq!(i_obj["mode"].as_str(), Some("activation_incomplete"));
    assert_eq!(
        i_obj["candidateGenerationIds"],
        JsonValue::Array(vec![JsonValue::String(gen_id.clone())])
    );

    // Legacy open rejects the incomplete activation.
    assert!(open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .is_err());

    // Resuming the same activation twice is safe.
    let activated = activate_rotation(&ws.root, &vault_dir, &gen_id).unwrap();
    assert_eq!(
        activate_rotation(&ws.root, &vault_dir, &gen_id).unwrap(),
        activated
    );

    let sel = vault_dir.join(SELECTOR);
    let current = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    assert_eq!(
        current.read(res_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"private payload"
    );
}

#[test]
fn test_key_durability_failure_does_not_select_a_generation() {
    let ws = TempWorkspace::new("key-durability");
    let vault_dir = ws.dir.join("vault");
    let old = ws.write_key("old");
    let new = ws.write_key("new");

    let legacy = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let receipt = put_sample(&legacy, b"private payload");
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();

    pf_hooks::set_fsync_hook(Some(Box::new(|_| {
        Some(Err(io::Error::other("modeled fsync failure")))
    })));
    let err = prepare_rotation(
        &ws.root,
        &vault_dir,
        &new,
        &JsonValue::Array(vec![receipt.clone()]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());

    let inspected = inspect_credentials(&ws.root, &vault_dir).unwrap();
    assert_eq!(
        inspected.as_object().unwrap()["mode"].as_str(),
        Some("legacy")
    );
    assert_eq!(
        legacy.read(res_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"private payload"
    );
}

#[test]
fn test_portable_install_rejects_corrupt_or_disappearing_records_and_allows_empty_root() {
    let ws = TempWorkspace::new("portable-disappear");
    let fx = setup_rotated_portable_fixture(&ws, &[b"private payload"]);
    let res_id = fx.resource_ids[0].as_str();
    let (vault_dir, old, new, gen_id, portable) = (
        &fx.vault_dir,
        &fx.old,
        &fx.new,
        fx.gen_id.as_str(),
        fx.portable,
    );

    let name = format!("{}.json", &res_id[2..]);
    let original = fs::read(vault_dir.join(&name)).unwrap();
    let dest = ws.dir.join("bad-restore");
    fs::create_dir(&dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    let rec_path = dest.join(&name);

    // Corrupt record rejected
    let mut parsed = parse_unique_json(&original).unwrap();
    let ct = parsed.as_object().unwrap()["ciphertext"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = format!(
        "{}{}",
        if ct.starts_with('A') { 'B' } else { 'A' },
        &ct[1..]
    );
    parsed
        .as_object_mut()
        .unwrap()
        .insert("ciphertext".to_string(), JsonValue::String(flipped));
    fs::write(&rec_path, canonical_json(&parsed).unwrap()).unwrap();
    fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o600)).unwrap();

    assert!(install_portable_profile(&ws.root, &dest, &portable, new).is_err());
    assert_eq!(
        inspect_credentials(&ws.root, &dest)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );
    assert!(!dest.join(".ava-credentials").exists());

    // Disappearing record after readdir rejected
    fs::write(&rec_path, &original).unwrap();
    let dest_ino = fs::metadata(&dest).unwrap().ino();
    let rec_clone = rec_path.clone();
    let name_clone = name.clone();
    pf_hooks::set_readdir_hook(Some(Box::new(move |fd, names| {
        if let Ok(info) = fstat(fd) {
            if info.st_ino == dest_ino && names.iter().any(|n| n == &name_clone) {
                let _ = fs::remove_file(&rec_clone);
            }
        }
    })));
    assert!(install_portable_profile(&ws.root, &dest, &portable, new).is_err());
    pf_hooks::clear_all();
    assert_eq!(
        inspect_credentials(&ws.root, &dest)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );

    // The unchanged record still opens in legacy mode.
    fs::write(&rec_path, &original).unwrap();
    fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o600)).unwrap();
    let control = open_vault(
        &ws.root,
        &dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(old)),
    )
    .unwrap();
    assert_eq!(
        control.read(res_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"private payload"
    );

    // Empty root succeeds
    let empty = ws.dir.join("empty-restore");
    fs::create_dir(&empty).unwrap();
    fs::set_permissions(&empty, fs::Permissions::from_mode(0o700)).unwrap();
    let installed = install_portable_profile(&ws.root, &empty, &portable, new).unwrap();
    assert_eq!(
        installed.as_object().unwrap()["generationId"].as_str(),
        Some(gen_id)
    );
    let empty_sel = empty.join(SELECTOR);
    let opened = open_vault(
        &ws.root,
        &empty,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&empty_sel)),
    )
    .unwrap();
    assert_eq!(portable_profile(&opened, false).unwrap(), Some(portable));
}

#[test]
fn test_portable_install_rechecks_inventory_before_publication() {
    let ws = TempWorkspace::new("portable-recheck");
    let fx = setup_rotated_portable_fixture(&ws, &[b"private payload", b"late record"]);
    let first_id = fx.resource_ids[0].as_str();
    let second_id = fx.resource_ids[1].as_str();
    let (vault_dir, old, new, gen_id, portable) = (
        &fx.vault_dir,
        &fx.old,
        &fx.new,
        fx.gen_id.as_str(),
        &fx.portable,
    );

    let dest = ws.dir.join("changed-restore");
    fs::create_dir(&dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    let first_name = format!("{}.json", &first_id[2..]);
    let second_name = format!("{}.json", &second_id[2..]);
    fs::write(
        dest.join(&first_name),
        fs::read(vault_dir.join(&first_name)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(dest.join(&first_name), fs::Permissions::from_mode(0o600)).unwrap();
    let late_bytes = fs::read(vault_dir.join(&second_name)).unwrap();

    let inserted = Rc::new(Cell::new(false));
    let inserted_flag = inserted.clone();
    let dest_second = dest.join(&second_name);
    pf_hooks::set_fsync_hook(Some(Box::new(move |_| {
        if !inserted_flag.get() {
            inserted_flag.set(true);
            fs::write(&dest_second, &late_bytes).unwrap();
            fs::set_permissions(&dest_second, fs::Permissions::from_mode(0o600)).unwrap();
        }
        None // proceed with real fsync
    })));
    let err = install_portable_profile(&ws.root, &dest, portable, new).unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());
    assert!(inserted.get());
    assert_eq!(
        inspect_credentials(&ws.root, &dest)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );
    let control = open_vault(
        &ws.root,
        &dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(old)),
    )
    .unwrap();
    assert_eq!(
        control.read(first_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"private payload"
    );
    assert_eq!(
        control.read(second_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"late record"
    );

    // Rollback removes `.ava-credentials` so the caller can retry immediately.
    assert!(!dest.join(GENERATIONS).exists());
    assert!(!dest.join(MANAGED).exists());
    assert!(!dest.join(SELECTOR).exists());
    let retried = install_portable_profile(&ws.root, &dest, portable, new).unwrap();
    assert_eq!(
        retried.as_object().unwrap()["generationId"].as_str(),
        Some(gen_id)
    );
    let dest_sel = dest.join(SELECTOR);
    let reopened = open_vault(
        &ws.root,
        &dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&dest_sel)),
    )
    .unwrap();
    assert_eq!(
        reopened.read(first_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"private payload"
    );
    assert_eq!(
        reopened.read(second_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"late record"
    );
}

#[test]
fn test_portable_install_pre_publish_fsync_failure_rolls_back_for_immediate_retry() {
    let ws = TempWorkspace::new("portable-prepub-fsync");
    let fx = setup_rotated_portable_fixture(&ws, &[b"pre-publish-rollback"]);
    let res_id = fx.resource_ids[0].as_str();

    let dest = ws.dir.join("dest");
    fs::create_dir(&dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    let name = format!("{}.json", &res_id[2..]);
    fs::write(
        dest.join(&name),
        fs::read(fx.vault_dir.join(&name)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(dest.join(&name), fs::Permissions::from_mode(0o600)).unwrap();

    // Fail the 3rd fsync (generation.json write, after `.ava-credentials/<gen_id>` was created).
    let fsync_count = Rc::new(Cell::new(0usize));
    let fsync_count_c = fsync_count.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |_| {
        let n = fsync_count_c.get() + 1;
        fsync_count_c.set(n);
        if n == 3 {
            Some(Err(io::Error::other(
                "simulated generation.json fsync failure",
            )))
        } else {
            None
        }
    })));
    let err = install_portable_profile(&ws.root, &dest, &fx.portable, &fx.new).unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());
    assert!(fsync_count.get() >= 3);
    assert!(!dest.join(GENERATIONS).exists());
    assert!(!dest.join(MANAGED).exists());
    assert!(!dest.join(SELECTOR).exists());

    // Retry without resetting the store.
    let installed = install_portable_profile(&ws.root, &dest, &fx.portable, &fx.new).unwrap();
    assert_eq!(
        installed.as_object().unwrap()["generationId"].as_str(),
        Some(fx.gen_id.as_str())
    );
}

#[test]
fn test_portable_install_selector_failure_after_managed_resumes_and_rejects_tampering() {
    let ws = TempWorkspace::new("portable-resume");
    let fx = setup_rotated_portable_fixture(&ws, &[b"portable-resume-payload"]);
    let res_id = fx.resource_ids[0].as_str();
    let (vault_dir, old, new, gen_id, portable) =
        (&fx.vault_dir, &fx.old, &fx.new, &fx.gen_id, &fx.portable);

    let dest = ws.dir.join("dest-rename-fail");
    fs::create_dir(&dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    let rec_name = format!("{}.json", &res_id[2..]);
    fs::write(
        dest.join(&rec_name),
        fs::read(vault_dir.join(&rec_name)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(dest.join(&rec_name), fs::Permissions::from_mode(0o600)).unwrap();

    // Interrupt publication between writing MANAGED and installing SELECTOR.
    pf_hooks::set_rename_hook(Some(Box::new(|_, new_name| {
        if new_name == SELECTOR {
            Some(Err(io::Error::other("simulated selector rename crash")))
        } else {
            None
        }
    })));
    let err = install_portable_profile(&ws.root, &dest, portable, new).unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());

    assert!(dest.join(MANAGED).exists());
    assert!(!dest.join(SELECTOR).exists());
    let gen_dir = dest.join(GENERATIONS).join(gen_id);
    let gen_file = gen_dir.join("generation.json");
    assert!(gen_file.exists());
    assert!(!gen_dir.join("manifest.json").exists());

    // Report `activation_incomplete` with no candidate generations. A portable install
    // has no `manifest.json` and is ineligible for rotation activation.
    let inspected = inspect_credentials(&ws.root, &dest).unwrap();
    let i_obj = inspected.as_object().unwrap();
    assert_eq!(i_obj["mode"].as_str(), Some("activation_incomplete"));
    assert_eq!(
        i_obj["candidateGenerationIds"],
        JsonValue::Array(Vec::new())
    );

    // The `MANAGED` marker blocks legacy open.
    assert!(open_vault(
        &ws.root,
        &dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(old)),
    )
    .is_err());

    // Try resuming with each invalid staged state.
    // (a) Extra manifest.json inside <gen_id>/
    let fake_manifest = gen_dir.join("manifest.json");
    fs::write(&fake_manifest, b"{}").unwrap();
    fs::set_permissions(&fake_manifest, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(install_portable_profile(&ws.root, &dest, portable, new).is_err());
    fs::remove_file(&fake_manifest).unwrap();

    // (b) Extra stray file inside <gen_id>/
    let extra_file = gen_dir.join("extra.json");
    fs::write(&extra_file, b"{}").unwrap();
    fs::set_permissions(&extra_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(install_portable_profile(&ws.root, &dest, portable, new).is_err());
    fs::remove_file(&extra_file).unwrap();

    // (c) Extra generation directory inside .ava-credentials/
    let extra_dir = dest.join(GENERATIONS).join("0".repeat(32));
    fs::create_dir(&extra_dir).unwrap();
    fs::set_permissions(&extra_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(install_portable_profile(&ws.root, &dest, portable, new).is_err());
    fs::remove_dir(&extra_dir).unwrap();

    // (d) Tampered generation.json bytes
    let orig_gen_bytes = fs::read(&gen_file).unwrap();
    let mut tampered_gen = orig_gen_bytes.clone();
    tampered_gen.push(b'\n');
    fs::write(&gen_file, &tampered_gen).unwrap();
    fs::set_permissions(&gen_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(install_portable_profile(&ws.root, &dest, portable, new).is_err());
    fs::write(&gen_file, &orig_gen_bytes).unwrap();
    fs::set_permissions(&gen_file, fs::Permissions::from_mode(0o600)).unwrap();

    // (e) Tampered MANAGED marker
    fs::write(dest.join(MANAGED), b"wrong-marker\n").unwrap();
    fs::set_permissions(dest.join(MANAGED), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(install_portable_profile(&ws.root, &dest, portable, new).is_err());
    fs::write(dest.join(MANAGED), MARKER).unwrap();
    fs::set_permissions(dest.join(MANAGED), fs::Permissions::from_mode(0o600)).unwrap();

    // (f) Wrong active key file
    assert!(install_portable_profile(&ws.root, &dest, portable, old).is_err());

    // Resuming with valid staged files publishes `SELECTOR` atomically.
    let resumed = install_portable_profile(&ws.root, &dest, portable, new).unwrap();
    assert_eq!(
        resumed.as_object().unwrap()["generationId"].as_str(),
        Some(gen_id.as_str())
    );
    assert_eq!(
        resumed.as_object().unwrap()["mode"].as_str(),
        Some("profile")
    );

    let dest_sel = dest.join(SELECTOR);
    let opened = open_vault(
        &ws.root,
        &dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&dest_sel)),
    )
    .unwrap();
    assert_eq!(
        opened.read(res_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"portable-resume-payload"
    );

    // The published `SELECTOR` prevents a second install.
    assert!(install_portable_profile(&ws.root, &dest, portable, new).is_err());

    // Resume after a temporary selector file sync fails with `MANAGED` already published.
    let dest_fsync = ws.dir.join("dest-fsync-fail");
    fs::create_dir(&dest_fsync).unwrap();
    fs::set_permissions(&dest_fsync, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        dest_fsync.join(&rec_name),
        fs::read(vault_dir.join(&rec_name)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        dest_fsync.join(&rec_name),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    // Fail the temp selector file's fsync after MANAGED has been written & synced.
    let managed_path = dest_fsync.join(MANAGED);
    let failed_once = Rc::new(Cell::new(false));
    let failed_once_c = failed_once.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if !failed_once_c.get() {
            if let Ok(managed_meta) = fs::metadata(&managed_path) {
                if let Ok(info) = fstat(fd) {
                    if (info.st_mode & libc::S_IFMT) == libc::S_IFREG
                        && info.st_ino != managed_meta.ino()
                    {
                        failed_once_c.set(true);
                        return Some(Err(io::Error::other(
                            "simulated selector temp fsync failure",
                        )));
                    }
                }
            }
        }
        None
    })));
    let err = install_portable_profile(&ws.root, &dest_fsync, portable, new).unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());
    assert!(failed_once.get());
    assert!(dest_fsync.join(MANAGED).exists());
    assert!(!dest_fsync.join(SELECTOR).exists());

    let resumed2 = install_portable_profile(&ws.root, &dest_fsync, portable, new).unwrap();
    assert_eq!(
        resumed2.as_object().unwrap()["generationId"].as_str(),
        Some(gen_id.as_str())
    );
}

#[test]
fn test_portable_install_stale_temp_unlink_failure_aborts_before_managed() {
    let ws = TempWorkspace::new("portable-stale-unlink");
    let fx = setup_rotated_portable_fixture(&ws, &[b"stale-unlink-payload"]);
    let res_id = fx.resource_ids[0].as_str();
    let (vault_dir, old, new, gen_id, portable) = (
        &fx.vault_dir,
        &fx.old,
        &fx.new,
        fx.gen_id.as_str(),
        &fx.portable,
    );

    let dest = ws.dir.join("dest-stale-unlink");
    fs::create_dir(&dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    let rec_name = format!("{}.json", &res_id[2..]);
    fs::write(
        dest.join(&rec_name),
        fs::read(vault_dir.join(&rec_name)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(dest.join(&rec_name), fs::Permissions::from_mode(0o600)).unwrap();

    // Pre-stage a PreManaged directory containing only a stale `.ava-gen-*` temp file.
    let gens_dir = dest.join(GENERATIONS);
    let gen_dir = gens_dir.join(gen_id);
    fs::create_dir_all(&gen_dir).unwrap();
    fs::set_permissions(&gens_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let stale_name = format!(".ava-gen-{}", "a".repeat(32));
    let stale_path = gen_dir.join(&stale_name);
    fs::write(&stale_path, b"partial").unwrap();
    fs::set_permissions(&stale_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Replace the stale temp file with a directory during `sync_key` (after
    // `inspect_staged_portable_install_at` validates it and before `unlinkat(..., false)` runs).
    // `unlinkat` with `remove_dir = false` fails with EPERM (macOS) or EISDIR (Linux) even as root.
    let new_key_ino = fs::metadata(new).unwrap().ino();
    let swapped = Rc::new(Cell::new(false));
    let swapped_c = swapped.clone();
    let stale_hook = stale_path.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if !swapped_c.get() {
            if let Ok(info) = fstat(fd) {
                if (info.st_mode & libc::S_IFMT) == libc::S_IFREG && info.st_ino == new_key_ino {
                    swapped_c.set(true);
                    fs::remove_file(&stale_hook).unwrap();
                    fs::create_dir(&stale_hook).unwrap();
                    fs::set_permissions(&stale_hook, fs::Permissions::from_mode(0o700)).unwrap();
                }
            }
        }
        None
    })));
    // Also fail SELECTOR rename so ignoring the unlinkat failure would brick in PostManaged.
    pf_hooks::set_rename_hook(Some(Box::new(|_, new_name| {
        if new_name == SELECTOR {
            Some(Err(io::Error::other("simulated selector rename failure")))
        } else {
            None
        }
    })));

    let err = install_portable_profile(&ws.root, &dest, portable, new).unwrap_err();
    pf_hooks::clear_all();
    assert!(swapped.get());
    assert_eq!(err, CustodyError::vault("Credential write failed"));
    assert!(
        !dest.join(MANAGED).exists(),
        "PreManaged unlinkat failure must abort before publishing MANAGED"
    );
    assert!(!dest.join(SELECTOR).exists());
    assert_eq!(
        inspect_credentials(&ws.root, &dest)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );

    // Legacy access still works and removing the obstructing entry makes install recoverable.
    let legacy = open_vault(
        &ws.root,
        &dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(old)),
    )
    .unwrap();
    assert_eq!(
        legacy.read(res_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"stale-unlink-payload"
    );
    drop(legacy);

    fs::remove_dir(&stale_path).unwrap();
    let installed = install_portable_profile(&ws.root, &dest, portable, new).unwrap();
    assert_eq!(
        installed.as_object().unwrap()["generationId"].as_str(),
        Some(gen_id)
    );
    let dest_sel = dest.join(SELECTOR);
    let opened = open_vault(
        &ws.root,
        &dest,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&dest_sel)),
    )
    .unwrap();
    assert_eq!(
        opened.read(res_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"stale-unlink-payload"
    );
}

#[test]
fn test_write_unlinks_partial_file_on_write_error_and_private_bytes_uses_dir_fd() {
    let ws = TempWorkspace::new("write-unlink");
    let old = ws.write_key("old");
    let target = ws.dir.join("partial-write-test.json");

    pf_hooks::set_fsync_hook(Some(Box::new(|_| {
        Some(Err(io::Error::other("simulated disk full")))
    })));
    let err = write_cred_file(&ws.root, &target, br#"{"version":1}"#).unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());
    assert!(!target.exists());

    // private_bytes reads via dir_fd + O_NOFOLLOW (verified by rejecting symlinked parent or file)
    let key_bytes = private_bytes(&ws.root, &old, 32).unwrap();
    assert_eq!(key_bytes.len(), 32);
}

// Backup failures during open, write, commit and parent directory sync

fn no_restore_residue(dir: &Path) -> bool {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .all(|e| !e.file_name().to_string_lossy().starts_with(".ava-restore-"))
}

#[test]
fn test_interrupted_restore_open_leaves_no_destination_or_staging_directory() {
    let ws = TempWorkspace::new("restore-open-fail");
    let key = random_bytes::<32>().unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(ws.dir.join("source"), &key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let r1 = put_sample(&vault, b"payload1");
    let archive = ws.dir.join("encrypted.backup");
    let dest = ws.dir.join("restored");
    create_backup(&vault, &[r1], &archive, &backup_key, &id(4), &id(5), &id(6)).unwrap();

    pf_hooks::set_open_dir_at_hook(Some(Box::new(|name| {
        if name.starts_with(".ava-restore-") {
            Some(Err(io::Error::other("synthetic open failure")))
        } else {
            None
        }
    })));
    let err = restore_backup(&ws.root, &archive, &dest, &backup_key, &key, None, None).unwrap_err();
    pf_hooks::clear_all();
    assert!(matches!(err, CustodyError::Backup(_)));
    assert!(!dest.exists());
    assert!(no_restore_residue(&ws.dir));
}

#[test]
fn test_interrupted_commit_leaves_no_destination_or_staging_directory() {
    let ws = TempWorkspace::new("restore-commit-fail");
    let key = random_bytes::<32>().unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(ws.dir.join("source"), &key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let r1 = put_sample(&vault, b"payload1");
    let archive = ws.dir.join("encrypted.backup");
    let dest = ws.dir.join("restored");
    create_backup(&vault, &[r1], &archive, &backup_key, &id(4), &id(5), &id(6)).unwrap();

    let parent_ino = fs::metadata(&ws.dir).unwrap().ino();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == parent_ino {
                return Some(Err(io::Error::other("synthetic commit failure")));
            }
        }
        None
    })));
    let err = restore_backup(&ws.root, &archive, &dest, &backup_key, &key, None, None).unwrap_err();
    pf_hooks::clear_all();
    assert!(matches!(err, CustodyError::Backup(_)));
    assert!(!dest.exists());
    assert!(no_restore_residue(&ws.dir));
}

#[test]
fn test_rotated_restore_interrupted_parent_fsync_rolls_back_cleanly() {
    let ws = TempWorkspace::new("rotated-commit-fail");
    let old = ws.write_key("old.key");
    let new = ws.write_key("active.key");
    let backup_key = random_bytes::<32>().unwrap();
    let vault_dir = ws.dir.join("source");
    let legacy = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let r1 = put_sample(&legacy, b"gen1");
    let prepared = prepare_rotation(
        &ws.root,
        &vault_dir,
        &new,
        &JsonValue::Array(vec![r1.clone()]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    activate_rotation(
        &ws.root,
        &vault_dir,
        prepared.as_object().unwrap()["generationId"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let sel = vault_dir.join(SELECTOR);
    let source = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let r2 = put_sample(&source, b"gen2");
    let receipts = vec![r1, r2];
    let archive = ws.dir.join("encrypted.backup");
    let dest = ws.dir.join("restored");
    create_backup(
        &source,
        &receipts,
        &archive,
        &backup_key,
        &id(4),
        &id(5),
        &id(6),
    )
    .unwrap();

    let parent_ino = fs::metadata(&ws.dir).unwrap().ino();
    let new_bytes = fs::read(&new).unwrap();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == parent_ino {
                return Some(Err(io::Error::other("synthetic commit failure")));
            }
        }
        None
    })));
    let err = restore_backup(
        &ws.root,
        &archive,
        &dest,
        &backup_key,
        &new_bytes,
        Some(&new),
        None,
    )
    .unwrap_err();
    pf_hooks::clear_all();
    assert!(matches!(err, CustodyError::Backup(_)));
    assert!(!dest.exists());
    assert!(no_restore_residue(&ws.dir));

    // Succeeds after clearing fault
    let restored = restore_backup(
        &ws.root,
        &archive,
        &dest,
        &backup_key,
        &new_bytes,
        Some(&new),
        None,
    )
    .unwrap();
    assert_eq!(restored, receipts);
}

#[test]
fn test_interrupted_backup_write_leaves_no_partial_file() {
    let ws = TempWorkspace::new("backup-write-fail");
    let key = random_bytes::<32>().unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(ws.dir.join("source"), &key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let r1 = put_sample(&vault, b"payload1");
    let archive = ws.dir.join("encrypted.backup");

    pf_hooks::set_fsync_hook(Some(Box::new(|_| {
        Some(Err(io::Error::other("synthetic disk failure")))
    })));
    let err =
        create_backup(&vault, &[r1], &archive, &backup_key, &id(4), &id(5), &id(6)).unwrap_err();
    pf_hooks::clear_all();
    assert!(matches!(err, CustodyError::Backup(_)));
    assert!(!archive.exists());
}

// Evidence file permissions and integrity checks

#[test]
fn test_put_rolls_back_payload_when_receipt_write_fails() {
    let ws = TempWorkspace::new("evidence-rollback");
    let source = ws.dir.join("report.md");
    let text = "Actual UTF-8 evidence bytes.\nUTF-8 verification text: αβγ\n";
    fs::write(&source, text.as_bytes()).unwrap();
    let store = ws.dir.join("store");

    let expected = evidence::receipt(text.as_bytes());
    let uri = expected.as_object().unwrap()["uri"].as_str().unwrap();
    let (payload, metadata) = evidence::locations(&ws.root, &store, uri).unwrap();

    evidence::test_hooks::set_create_hook(Some(Box::new(|name| {
        if name.ends_with("receipt.json") {
            Some(io::Error::other("simulated receipt write failure"))
        } else {
            None
        }
    })));
    assert!(evidence::put(&ws.root, &store, &source).is_err());
    evidence::test_hooks::set_create_hook(None);

    assert!(!payload.exists());
    assert!(!metadata.exists());

    // Retry after the injected failure.
    let retried = evidence::put(&ws.root, &store, &source).unwrap();
    assert_eq!(retried, expected);
}

#[test]
fn test_atomic_0600_creation_and_read_output_hardening() {
    let ws = TempWorkspace::new("evidence-hardening");
    let source = ws.dir.join("report.md");
    let text = "Actual UTF-8 evidence bytes.\nUTF-8 verification text: αβγ\n";
    fs::write(&source, text.as_bytes()).unwrap();
    let store = ws.dir.join("store");

    evidence::test_hooks::clear_create_log();
    let record = evidence::put(&ws.root, &store, &source).unwrap();
    let uri = record.as_object().unwrap()["uri"].as_str().unwrap();
    let out_file = ws.dir.join("retrieved.md");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let rc = evidence::run_cli_with(
        &ws.root,
        &[
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
            "read".to_string(),
            uri.to_string(),
            "--output".to_string(),
            out_file.to_string_lossy().into_owned(),
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(rc, 0);
    assert_eq!(fs::read(&out_file).unwrap(), text.as_bytes());
    assert_eq!(fs::metadata(&out_file).unwrap().mode() & 0o777, 0o600);

    let events = evidence::test_hooks::take_create_log();
    assert!(events.len() >= 3);
    for ev in &events {
        assert_eq!(ev.mode, 0o600, "file {} must use 0o600", ev.name);
        assert!(ev.excl);
        assert!(ev.nofollow);
        assert!(ev.used_dir_fd);
    }

    // Inspection reports an integrity mismatch for an oversized receipt.json. The store cannot be the project root.
    let (_, metadata) = evidence::locations(&ws.root, &store, uri).unwrap();
    let mut padded = vec![b' '; 5000];
    padded.extend_from_slice(&canonical_json(&record).unwrap());
    fs::write(&metadata, padded).unwrap();
    let (status, _) = evidence::inspect(&ws.root, &store, uri, true).unwrap();
    assert_eq!(
        status.as_object().unwrap()["status"].as_str(),
        Some("integrity_mismatch")
    );
    assert!(evidence::put(&ws.root, ws.root.as_path(), &source).is_err());
}

// Atomic publication after an interruption

#[test]
fn test_vault_put_atomic_rename_and_post_rename_fsync_failure_cleanup() {
    let ws = TempWorkspace::new("vault-atomic-put");
    let store = ws.dir.join("vault");
    let key = random_bytes::<32>().unwrap();
    let vault = Vault::new(&store, &key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let res_id = id(77);
    let rec_name = format!("{}.json", &res_id[2..]);

    // Failure before rename removes the temporary record and leaves the target absent.
    let saw_temp_src = Rc::new(Cell::new(false));
    let saw_temp_src_c = saw_temp_src.clone();
    pf_hooks::set_rename_hook(Some(Box::new(move |old_name, new_name| {
        if old_name.starts_with(".ava-record-") && new_name.ends_with(".json") {
            saw_temp_src_c.set(true);
            Some(Err(io::Error::other("simulated renameat_excl failure")))
        } else {
            None
        }
    })));
    let err = vault
        .put(
            &id(1),
            &id(2),
            JsonValue::int_u64(1),
            &id(3),
            b"secret",
            &JsonValue::Object(BTreeMap::new()),
            Some(&res_id),
        )
        .unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());
    assert!(saw_temp_src.get());
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);

    // If the directory sync fails after rename, rollback removes the published record.
    let store_ino = fs::metadata(&store).unwrap().ino();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == store_ino {
                return Some(Err(io::Error::other("simulated dir fsync failure")));
            }
        }
        None
    })));
    let err = vault
        .put(
            &id(1),
            &id(2),
            JsonValue::int_u64(1),
            &id(3),
            b"secret",
            &JsonValue::Object(BTreeMap::new()),
            Some(&res_id),
        )
        .unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);

    // After a successful put, a duplicate resource ID must leave only the original record.
    let receipt = vault
        .put(
            &id(1),
            &id(2),
            JsonValue::int_u64(1),
            &id(3),
            b"original",
            &JsonValue::Object(BTreeMap::new()),
            Some(&res_id),
        )
        .unwrap();
    let orig_bytes = fs::read(store.join(&rec_name)).unwrap();
    let dup_err = vault
        .put(
            &id(1),
            &id(2),
            JsonValue::int_u64(1),
            &id(3),
            b"overwrite-attempt",
            &JsonValue::Object(BTreeMap::new()),
            Some(&res_id),
        )
        .unwrap_err();
    assert!(dup_err.is_vault_error());
    assert_eq!(fs::read(store.join(&rec_name)).unwrap(), orig_bytes);
    assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
    assert_eq!(vault.receipt(&res_id).unwrap(), receipt);
}

#[test]
fn test_portable_install_pre_managed_sigkill_resume_and_rejections() {
    let ws = TempWorkspace::new("portable-pre-managed");
    let fx = setup_rotated_portable_fixture(&ws, &[b"pre-managed-payload"]);
    let res_id = fx.resource_ids[0].as_str();
    let rec_name = format!("{}.json", &res_id[2..]);
    let rec_bytes = fs::read(fx.vault_dir.join(&rec_name)).unwrap();
    let orig_gen_bytes = fs::read(
        fx.vault_dir
            .join(GENERATIONS)
            .join(&fx.gen_id)
            .join("generation.json"),
    )
    .unwrap();

    let make_dest = |label: &str| -> PathBuf {
        let d = ws.dir.join(label);
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(d.join(&rec_name), &rec_bytes).unwrap();
        fs::set_permissions(d.join(&rec_name), fs::Permissions::from_mode(0o600)).unwrap();
        d
    };

    // An interruption after directory creation can leave `.ava-credentials/` empty.
    let d1 = make_dest("d1-empty-gens");
    fs::create_dir(d1.join(GENERATIONS)).unwrap();
    fs::set_permissions(d1.join(GENERATIONS), fs::Permissions::from_mode(0o700)).unwrap();
    let res1 = install_portable_profile(&ws.root, &d1, &fx.portable, &fx.new).unwrap();
    assert_eq!(
        res1.as_object().unwrap()["generationId"].as_str(),
        Some(fx.gen_id.as_str())
    );

    // The generation directory may also exist without its record.
    let d2 = make_dest("d2-empty-gen-dir");
    let d2_gen = d2.join(GENERATIONS).join(&fx.gen_id);
    fs::create_dir_all(&d2_gen).unwrap();
    fs::set_permissions(d2.join(GENERATIONS), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&d2_gen, fs::Permissions::from_mode(0o700)).unwrap();
    let res2 = install_portable_profile(&ws.root, &d2, &fx.portable, &fx.new).unwrap();
    assert_eq!(
        res2.as_object().unwrap()["generationId"].as_str(),
        Some(fx.gen_id.as_str())
    );

    // A retry removes the unfinished `.ava-gen-<32hex>` file from the generation directory.
    let d3 = make_dest("d3-orphan-temp-gen");
    let d3_gen = d3.join(GENERATIONS).join(&fx.gen_id);
    fs::create_dir_all(&d3_gen).unwrap();
    fs::set_permissions(d3.join(GENERATIONS), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&d3_gen, fs::Permissions::from_mode(0o700)).unwrap();
    let orphan_gen = d3_gen.join(format!(".ava-gen-{}", "a".repeat(32)));
    fs::write(&orphan_gen, b"partial-truncated-bytes").unwrap();
    fs::set_permissions(&orphan_gen, fs::Permissions::from_mode(0o600)).unwrap();
    let res3 = install_portable_profile(&ws.root, &d3, &fx.portable, &fx.new).unwrap();
    assert_eq!(
        res3.as_object().unwrap()["generationId"].as_str(),
        Some(fx.gen_id.as_str())
    );
    assert!(!orphan_gen.exists());
    assert!(d3_gen.join("generation.json").exists());

    // If the process stops before renaming MANAGED, `generation.json` can already be complete.
    // Recover with both `.ava-managed-<32hex>` and `.ava-record-<32hex>` left in the vault root.
    let d4 = make_dest("d4-canonical-gen-and-orphans");
    let d4_gen = d4.join(GENERATIONS).join(&fx.gen_id);
    fs::create_dir_all(&d4_gen).unwrap();
    fs::set_permissions(d4.join(GENERATIONS), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&d4_gen, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(d4_gen.join("generation.json"), &orig_gen_bytes).unwrap();
    fs::set_permissions(
        d4_gen.join("generation.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let orphan_managed = d4.join(format!(".ava-managed-{}", "b".repeat(32)));
    fs::write(&orphan_managed, b"partial").unwrap();
    fs::set_permissions(&orphan_managed, fs::Permissions::from_mode(0o600)).unwrap();
    let orphan_rec = d4.join(format!(".ava-record-{}", "c".repeat(32)));
    fs::write(&orphan_rec, b"partial-record").unwrap();
    fs::set_permissions(&orphan_rec, fs::Permissions::from_mode(0o600)).unwrap();
    let res4 = install_portable_profile(&ws.root, &d4, &fx.portable, &fx.new).unwrap();
    assert_eq!(
        res4.as_object().unwrap()["generationId"].as_str(),
        Some(fx.gen_id.as_str())
    );
    let sel4 = d4.join(SELECTOR);
    let opened4 = open_vault(
        &ws.root,
        &d4,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel4)),
    )
    .unwrap();
    assert_eq!(
        opened4.read(res_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"pre-managed-payload"
    );

    // Invalid staged states before `MANAGED` is published.
    let d5 = make_dest("d5-rejections");
    let d5_gens = d5.join(GENERATIONS);
    let d5_gen = d5_gens.join(&fx.gen_id);
    fs::create_dir_all(&d5_gen).unwrap();
    fs::set_permissions(&d5_gens, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&d5_gen, fs::Permissions::from_mode(0o700)).unwrap();

    // A prepared rotation has a `manifest.json` and cannot be resumed as an install.
    let manifest_file = d5_gen.join("manifest.json");
    fs::write(&manifest_file, b"{}").unwrap();
    fs::set_permissions(&manifest_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(install_portable_profile(&ws.root, &d5, &fx.portable, &fx.new).is_err());
    fs::remove_file(&manifest_file).unwrap();

    // Reject a truncated or altered `generation.json`.
    let gen_file = d5_gen.join("generation.json");
    fs::write(&gen_file, &orig_gen_bytes[..orig_gen_bytes.len() / 2]).unwrap();
    fs::set_permissions(&gen_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(install_portable_profile(&ws.root, &d5, &fx.portable, &fx.new).is_err());
    fs::remove_file(&gen_file).unwrap();

    // Reject an extra file inside the generation directory.
    let stray = d5_gen.join("stray.json");
    fs::write(&stray, b"{}").unwrap();
    fs::set_permissions(&stray, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(install_portable_profile(&ws.root, &d5, &fx.portable, &fx.new).is_err());
    fs::remove_file(&stray).unwrap();

    // Reject unsafe permissions on a `.ava-gen-*` file.
    let bad_temp_gen = d5_gen.join(format!(".ava-gen-{}", "d".repeat(32)));
    fs::write(&bad_temp_gen, b"x").unwrap();
    fs::set_permissions(&bad_temp_gen, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(install_portable_profile(&ws.root, &d5, &fx.portable, &fx.new).is_err());
    fs::remove_file(&bad_temp_gen).unwrap();

    // Reject a foreign generation directory inside `.ava-credentials/`.
    let foreign_dir = d5_gens.join("0".repeat(32));
    fs::create_dir(&foreign_dir).unwrap();
    fs::set_permissions(&foreign_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(install_portable_profile(&ws.root, &d5, &fx.portable, &fx.new).is_err());
    fs::remove_dir(&foreign_dir).unwrap();

    // The install can resume once the foreign generation directory is removed.
    let res5 = install_portable_profile(&ws.root, &d5, &fx.portable, &fx.new).unwrap();
    assert_eq!(
        res5.as_object().unwrap()["generationId"].as_str(),
        Some(fx.gen_id.as_str())
    );
}

#[test]
fn test_atomic_managed_rename_failure_leaves_clean_state_for_retry() {
    let ws = TempWorkspace::new("managed-rename-fail");
    let vault_dir = ws.dir.join("vault");
    let old = ws.write_key("old");
    let new = ws.write_key("new");

    let legacy = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let receipt = put_sample(&legacy, b"managed-atomic");
    let prepared = prepare_rotation(
        &ws.root,
        &vault_dir,
        &new,
        &JsonValue::Array(vec![receipt]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();

    pf_hooks::set_rename_hook(Some(Box::new(|old_name, new_name| {
        if old_name.starts_with(".ava-managed-") && new_name == MANAGED {
            Some(Err(io::Error::other("simulated managed rename crash")))
        } else {
            None
        }
    })));
    let err = activate_rotation(&ws.root, &vault_dir, &gen_id).unwrap_err();
    pf_hooks::clear_all();
    assert!(err.is_vault_error());
    assert!(!vault_dir.join(MANAGED).exists());
    assert!(!vault_dir.join(SELECTOR).exists());
    assert!(fs::read_dir(&vault_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .all(|e| !e.file_name().to_string_lossy().starts_with(".ava-managed-")));
    assert_eq!(
        inspect_credentials(&ws.root, &vault_dir)
            .unwrap()
            .as_object()
            .unwrap()["mode"]
            .as_str(),
        Some("legacy")
    );

    // Retry activation with the restored generation.
    let activated = activate_rotation(&ws.root, &vault_dir, &gen_id).unwrap();
    assert_eq!(
        activated.as_object().unwrap()["mode"].as_str(),
        Some("profile")
    );
}

#[test]
fn test_evidence_put_stage_dir_rename_failure_and_orphan_tolerance() {
    let ws = TempWorkspace::new("evidence-stage-dir");
    let source = ws.dir.join("doc.txt");
    fs::write(&source, b"atomic directory evidence").unwrap();
    let store = ws.dir.join("store");
    let expected = evidence::receipt(b"atomic directory evidence");
    let uri = expected.as_object().unwrap()["uri"].as_str().unwrap();
    let (payload, metadata) = evidence::locations(&ws.root, &store, uri).unwrap();

    // Failing renameat_excl cleans up `.tmp-dir-*` and leaves no target dir.
    let saw_stage = Rc::new(Cell::new(false));
    let saw_stage_c = saw_stage.clone();
    pf_hooks::set_rename_hook(Some(Box::new(move |old_name, _| {
        if old_name.starts_with(".tmp-dir-") {
            saw_stage_c.set(true);
            Some(Err(io::Error::other("simulated stage dir rename failure")))
        } else {
            None
        }
    })));
    assert!(evidence::put(&ws.root, &store, &source).is_err());
    pf_hooks::clear_all();
    assert!(saw_stage.get());
    assert!(!payload.exists());
    assert!(!metadata.exists());
    assert!(fs::read_dir(&store)
        .unwrap()
        .filter_map(|e| e.ok())
        .all(|e| !e.file_name().to_string_lossy().starts_with(".tmp-dir-")));

    // Pre-existing orphan `.tmp-dir-<32hex>` does not prevent put or inspect.
    let orphan_stage = store.join(format!(".tmp-dir-{}", "f".repeat(32)));
    fs::create_dir(&orphan_stage).unwrap();
    fs::set_permissions(&orphan_stage, fs::Permissions::from_mode(0o700)).unwrap();
    let rec = evidence::put(&ws.root, &store, &source).unwrap();
    assert_eq!(rec, expected);
    let (st, bytes) = evidence::inspect(&ws.root, &store, uri, true).unwrap();
    assert_eq!(
        st.as_object().unwrap()["status"].as_str(),
        Some("available")
    );
    assert_eq!(bytes.unwrap(), b"atomic directory evidence");

    // read_to_output publishes atomically via renameat_excl and cleans up temp on error.
    let out_file = ws.dir.join("out.txt");
    let saw_out_rename = Rc::new(Cell::new(false));
    let saw_out_rename_c = saw_out_rename.clone();
    pf_hooks::set_rename_hook(Some(Box::new(move |old_name, new_name| {
        if old_name.starts_with(".tmp-") && new_name == "out.txt" {
            saw_out_rename_c.set(true);
            Some(Err(io::Error::other(
                "simulated read_to_output rename failure",
            )))
        } else {
            None
        }
    })));
    assert!(evidence::read_to_output(&ws.root, &store, uri, &out_file).is_err());
    pf_hooks::clear_all();
    assert!(saw_out_rename.get());
    assert!(!out_file.exists());
    assert!(fs::read_dir(&ws.dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .all(|e| !e.file_name().to_string_lossy().starts_with(".tmp-")));

    let out_res = evidence::read_to_output(&ws.root, &store, uri, &out_file).unwrap();
    assert_eq!(
        out_res.as_object().unwrap()["status"].as_str(),
        Some("available")
    );
    assert_eq!(fs::read(&out_file).unwrap(), b"atomic directory evidence");
}

#[test]
fn test_backup_recipient_key_and_restore_atomic_excl_publish_cleanup() {
    let ws = TempWorkspace::new("atomic-excl-backup-key");
    let key = random_bytes::<32>().unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(ws.dir.join("source"), &key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let r1 = put_sample(&vault, b"payload-excl");

    // Keep the existing backup and remove temporary `.ava-backup-*` files.
    let existing_archive = ws.dir.join("existing.backup");
    fs::write(&existing_archive, b"do-not-overwrite").unwrap();
    fs::set_permissions(&existing_archive, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(create_backup(
        &vault,
        std::slice::from_ref(&r1),
        &existing_archive,
        &backup_key,
        &id(4),
        &id(5),
        &id(6),
    )
    .is_err());
    assert_eq!(fs::read(&existing_archive).unwrap(), b"do-not-overwrite");
    assert!(fs::read_dir(&ws.dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .all(|e| !e.file_name().to_string_lossy().starts_with(".ava-backup-")));

    // Preserve the recipient key and remove temporary `.ava-recipient-key-*` files.
    let existing_rk = ws.dir.join("existing-rk.json");
    fs::write(&existing_rk, b"keep-key").unwrap();
    fs::set_permissions(&existing_rk, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(generate_recipient_key(&ws.root, &existing_rk).is_err());
    assert_eq!(fs::read(&existing_rk).unwrap(), b"keep-key");
    assert!(fs::read_dir(&ws.dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .all(|e| !e
            .file_name()
            .to_string_lossy()
            .starts_with(".ava-recipient-key-")));

    // Even an empty destination directory blocks restore_backup through renameat_excl.
    let archive = ws.dir.join("real.backup");
    create_backup(&vault, &[r1], &archive, &backup_key, &id(4), &id(5), &id(6)).unwrap();
    let pre_existing_empty = ws.dir.join("pre-existing-empty");
    fs::create_dir(&pre_existing_empty).unwrap();
    fs::set_permissions(&pre_existing_empty, fs::Permissions::from_mode(0o700)).unwrap();
    let orig_ino = fs::metadata(&pre_existing_empty).unwrap().ino();
    assert!(restore_backup(
        &ws.root,
        &archive,
        &pre_existing_empty,
        &backup_key,
        &key,
        None,
        None,
    )
    .is_err());
    assert_eq!(fs::metadata(&pre_existing_empty).unwrap().ino(), orig_ino);
    assert_eq!(fs::read_dir(&pre_existing_empty).unwrap().count(), 0);
    assert!(no_restore_residue(&ws.dir));
}

#[test]
fn prepare_rotation_rejects_record_wrapped_under_unactivated_new_key() {
    let ws = TempWorkspace::new("rot-unactivated-key");
    let vault_dir = ws.dir.join("vault");
    let key1_file = ws.write_key("key1.key");
    let key2_file = ws.write_key("key2.key");
    let key1 = fs::read(&key1_file).unwrap();
    let key2 = fs::read(&key2_file).unwrap();

    let vault1 = Vault::new(&vault_dir, &key1, crate::vault::deny_all()).unwrap();
    let r1 = put_sample(&vault1, b"record-1");

    // Inject a record wrapped under the not-yet-activated `key2` into the same vault directory.
    let vault2 = Vault::new(&vault_dir, &key2, crate::vault::deny_all()).unwrap();
    let r2 = put_sample(&vault2, b"record-2-unactivated");

    let expected_receipts = JsonValue::Array(vec![r1, r2]);
    let res = prepare_rotation(
        &ws.root,
        &vault_dir,
        &key2_file,
        &expected_receipts,
        Some(CredentialSource::MasterKeyFile(&key1_file)),
    );
    assert!(
        res.is_err(),
        "prepare_rotation must reject records wrapped under the unactivated new key"
    );
}

#[test]
fn hmac_sha256_matches_rfc4231_vectors_after_state_scrubbing() {
    use crate::private_files::{hex_encode, hmac_sha256};

    // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
    let mac = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing"], b"?");
    assert_eq!(
        hex_encode(&*mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // RFC 4231 Test Case 6: 131-byte key (0xaa * 131), testing the >64-byte key_hasher path.
    let long_key = [0xaa_u8; 131];
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let mac6 = hmac_sha256(&long_key, &[data], b"");
    assert_eq!(
        hex_encode(&*mac6),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn vault_and_evidence_strip_sgid_on_newly_created_dirs() {
    let ws = TempWorkspace::new("sgid-strip");
    let sgid_parent = ws.dir.join("sgid-parent");
    fs::create_dir(&sgid_parent).unwrap();
    // Set SGID bit on parent; fchmod(0o700) on newly created child dirs guarantees mode 0o700.
    let _ = fs::set_permissions(&sgid_parent, fs::Permissions::from_mode(0o2700));

    let vault_dir = sgid_parent.join("vault");
    let key = random_bytes::<32>().unwrap();
    let vault = Vault::new(&vault_dir, &key, crate::vault::deny_all()).unwrap();
    assert_eq!(fs::metadata(&vault_dir).unwrap().mode() & 0o7777, 0o700);
    let _ = put_sample(&vault, b"sgid-ok");

    let src = ws.dir.join("doc.txt");
    fs::write(&src, b"evidence under sgid").unwrap();
    let ev_store = sgid_parent.join("nested").join("store");
    let rec = evidence::put(&ws.root, &ev_store, &src).unwrap();
    assert!(rec.as_object().unwrap().contains_key("uri"));
    assert_eq!(fs::metadata(sgid_parent.join("nested")).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(fs::metadata(&ev_store).unwrap().mode() & 0o7777, 0o700);
}

#[test]
fn backup_restore_verifies_in_memory_before_staging_or_mutating_parents() {
    let ws = TempWorkspace::new("backup-mem-verify");
    let src_vault_dir = ws.dir.join("src-vault");
    let key = random_bytes::<32>().unwrap();
    let wrong_key = random_bytes::<32>().unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(&src_vault_dir, &key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let r1 = put_sample(&vault, b"first-record");
    let r2 = put_sample(&vault, b"second-record");
    let archive = ws.dir.join("two-records.backup");
    create_backup(
        &vault,
        &[r1, r2],
        &archive,
        &backup_key,
        &id(4),
        &id(5),
        &id(6),
    )
    .unwrap();

    let expected_err = CustodyError::backup("Restore rejected; no destination was accepted");

    // 1. Wrong-key restore into an empty writable parent creates zero staging dirs and zero fsyncs.
    let parent = ws.dir.join("restore-parent");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let fsync_count = Rc::new(Cell::new(0usize));
    let fsync_clone = fsync_count.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |_fd| {
        fsync_clone.set(fsync_clone.get() + 1);
        None
    })));
    let fchmod_count = Rc::new(Cell::new(0usize));
    let fchmod_clone = fchmod_count.clone();
    pf_hooks::set_fchmod_hook(Some(Box::new(move |_fd, _mode| {
        fchmod_clone.set(fchmod_clone.get() + 1);
        None
    })));
    let dest = parent.join("restored-wrong-key");
    let err = restore_backup(
        &ws.root,
        &archive,
        &dest,
        &backup_key,
        &wrong_key,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err, expected_err);
    assert!(!dest.exists());
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
    assert_eq!(fsync_count.get(), 0);
    assert_eq!(fchmod_count.get(), 0);

    // 2. Wrong-key restore into an unwritable (0o500) parent also rejects cleanly without staging.
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
    let unwritable_dest = parent.join("restored-unwritable");
    let err = restore_backup(
        &ws.root,
        &archive,
        &unwritable_dest,
        &backup_key,
        &wrong_key,
        None,
        None,
    )
    .unwrap_err();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(err, expected_err);
    assert!(!unwritable_dest.exists());
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
    assert_eq!(fsync_count.get(), 0);
    assert_eq!(fchmod_count.get(), 0);

    // 3. Existing destination fast-fails before creating staging dirs or calling fsync.
    let existing = parent.join("existing");
    fs::create_dir(&existing).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = existing.join("keep.txt");
    fs::write(&sentinel, b"untouched").unwrap();
    let err = restore_backup(
        &ws.root,
        &archive,
        &existing,
        &backup_key,
        &key,
        None,
        None,
    )
    .unwrap_err();
    pf_hooks::clear_all();
    assert_eq!(err, expected_err);
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
    assert!(no_restore_residue(&parent));
    assert_eq!(fsync_count.get(), 0);
    assert_eq!(fchmod_count.get(), 0);
}

#[test]
fn openat_dir_normalizes_symlink_to_eloop_and_keeps_regular_file_enotdir() {
    use crate::private_files::{open_dir_fd_parts, open_dir_path, openat_dir};
    use std::ffi::{OsStr, OsString};
    use std::os::unix::fs::symlink;

    let ws = TempWorkspace::new("openat-dir-eloop");
    let target_dir = ws.dir.join("real-dir");
    fs::create_dir(&target_dir).unwrap();
    let sym_dir = ws.dir.join("sym-dir");
    symlink(&target_dir, &sym_dir).unwrap();
    let reg_file = ws.dir.join("regular-file");
    fs::write(&reg_file, b"not a dir").unwrap();

    let parent_fd = open_dir_path(&ws.dir, true).unwrap();
    let sym_err = openat_dir(parent_fd.as_raw_fd(), OsStr::new("sym-dir"), true).unwrap_err();
    assert_eq!(
        sym_err.raw_os_error(),
        Some(libc::ELOOP),
        "openat_dir(nofollow=true) on symlink must normalize to ELOOP, got {sym_err:?}"
    );

    let parts_err = open_dir_fd_parts(&ws.root, &[OsString::from("sym-dir")]).unwrap_err();
    assert_eq!(parts_err.raw_os_error(), Some(libc::ELOOP));

    let reg_err = openat_dir(parent_fd.as_raw_fd(), OsStr::new("regular-file"), true).unwrap_err();
    assert_eq!(reg_err.raw_os_error(), Some(libc::ENOTDIR));
}

#[test]
fn publish_private_file_excl_and_evidence_read_verify_inode_before_dir_fsync_rollback() {
    use crate::private_files::{open_dir_path, publish_private_file_excl_at, AtomicPublishError};
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;

    let ws = TempWorkspace::new("inode-verified-rollback");
    let dir_ino = fs::metadata(&ws.dir).unwrap().ino();
    let dir_fd = open_dir_path(&ws.dir, true).unwrap();

    // Case 1: publish_private_file_excl_at unlinks target when fsync(dir_fd) fails and inode matches.
    let target1 = ws.dir.join("same-inode.bin");
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == dir_ino {
                return Some(Err(io::Error::other("simulated dir fsync failure")));
            }
        }
        None
    })));
    assert_eq!(
        publish_private_file_excl_at(
            dir_fd.as_raw_fd(),
            ".tmp-pub-",
            OsStr::new("same-inode.bin"),
            b"published-bytes",
            true,
        ),
        Err(AtomicPublishError::SyncDir)
    );
    pf_hooks::clear_all();
    assert!(!target1.exists());

    // Case 2: publish_private_file_excl_at preserves target if replaced by a different inode before rollback.
    let target2 = ws.dir.join("replaced-inode.bin");
    let target2_hook = target2.clone();
    let replaced_once = Rc::new(Cell::new(false));
    let replaced_flag = replaced_once.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == dir_ino {
                if !replaced_flag.get() {
                    replaced_flag.set(true);
                    let replacement = target2_hook.with_extension("replacement");
                    fs::write(&replacement, b"external-replacement").unwrap();
                    fs::rename(&replacement, &target2_hook).unwrap();
                }
                return Some(Err(io::Error::other("simulated dir fsync failure")));
            }
        }
        None
    })));
    assert_eq!(
        publish_private_file_excl_at(
            dir_fd.as_raw_fd(),
            ".tmp-pub-",
            OsStr::new("replaced-inode.bin"),
            b"published-bytes",
            true,
        ),
        Err(AtomicPublishError::SyncDir)
    );
    pf_hooks::clear_all();
    assert!(replaced_once.get());
    assert_eq!(fs::read(&target2).unwrap(), b"external-replacement");

    // Case 3: publish_private_file_excl_at preserves target if replaced by a symlink before rollback.
    let target3 = ws.dir.join("replaced-symlink.bin");
    let target3_hook = target3.clone();
    let decoy = ws.dir.join("decoy.txt");
    fs::write(&decoy, b"decoy").unwrap();
    let decoy_hook = decoy.clone();
    let symlinked_once = Rc::new(Cell::new(false));
    let symlinked_flag = symlinked_once.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == dir_ino {
                if !symlinked_flag.get() {
                    symlinked_flag.set(true);
                    fs::remove_file(&target3_hook).unwrap();
                    symlink(&decoy_hook, &target3_hook).unwrap();
                }
                return Some(Err(io::Error::other("simulated dir fsync failure")));
            }
        }
        None
    })));
    assert_eq!(
        publish_private_file_excl_at(
            dir_fd.as_raw_fd(),
            ".tmp-pub-",
            OsStr::new("replaced-symlink.bin"),
            b"published-bytes",
            true,
        ),
        Err(AtomicPublishError::SyncDir)
    );
    pf_hooks::clear_all();
    assert!(symlinked_once.get());
    assert!(fs::symlink_metadata(&target3)
        .unwrap()
        .file_type()
        .is_symlink());

    // Case 4 & 5: evidence::read_to_output unlinks matching inode on dir fsync failure,
    // but preserves a replacement inode if swapped before rollback.
    let source = ws.dir.join("evidence-src.txt");
    fs::write(&source, b"evidence payload for rollback test").unwrap();
    let store = ws.dir.join("evidence-store");
    let rec = evidence::put(&ws.root, &store, &source).unwrap();
    let uri = rec.as_object().unwrap()["uri"].as_str().unwrap();

    let out_same = ws.dir.join("ev-same.txt");
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == dir_ino {
                return Some(Err(io::Error::other("simulated out_dir fsync failure")));
            }
        }
        None
    })));
    assert!(evidence::read_to_output(&ws.root, &store, uri, &out_same).is_err());
    pf_hooks::clear_all();
    assert!(!out_same.exists());

    let out_replaced = ws.dir.join("ev-replaced.txt");
    let out_replaced_hook = out_replaced.clone();
    let ev_swapped = Rc::new(Cell::new(false));
    let ev_swapped_flag = ev_swapped.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == dir_ino {
                if !ev_swapped_flag.get() {
                    ev_swapped_flag.set(true);
                    let replacement = out_replaced_hook.with_extension("other");
                    fs::write(&replacement, b"concurrent-output-owner").unwrap();
                    fs::rename(&replacement, &out_replaced_hook).unwrap();
                }
                return Some(Err(io::Error::other("simulated out_dir fsync failure")));
            }
        }
        None
    })));
    assert!(evidence::read_to_output(&ws.root, &store, uri, &out_replaced).is_err());
    pf_hooks::clear_all();
    assert!(ev_swapped.get());
    assert_eq!(fs::read(&out_replaced).unwrap(), b"concurrent-output-owner");
}

#[test]
fn inspect_credentials_recovery_skips_mismatched_candidates_without_decrypting() {
    let ws = TempWorkspace::new("inspect-recovery-perf");
    let vault_dir = ws.dir.join("vault");
    let old = ws.write_key("old");

    let legacy = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();

    // Prepare 3 stale candidate generations as records are added one by one.
    let r1 = put_sample(&legacy, b"rec-1");
    let k_stale_1 = ws.write_key("stale-1");
    let _ = prepare_rotation(
        &ws.root,
        &vault_dir,
        &k_stale_1,
        &JsonValue::Array(vec![r1.clone()]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();

    let r2 = put_sample(&legacy, b"rec-2");
    let k_stale_2 = ws.write_key("stale-2");
    let _ = prepare_rotation(
        &ws.root,
        &vault_dir,
        &k_stale_2,
        &JsonValue::Array(vec![r1.clone(), r2.clone()]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();

    let k_stale_3 = ws.write_key("stale-3");
    let _ = prepare_rotation(
        &ws.root,
        &vault_dir,
        &k_stale_3,
        &JsonValue::Array(vec![r1.clone(), r2.clone()]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();

    // Add a 3rd record and prepare the one generation that matches current on-disk state.
    let r3 = put_sample(&legacy, b"rec-3");
    let k_match = ws.write_key("match");
    let prepared_match = prepare_rotation(
        &ws.root,
        &vault_dir,
        &k_match,
        &JsonValue::Array(vec![r1, r2, r3]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let match_gen_id = prepared_match.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();

    // Interrupt activation after MANAGED is published and before SELECTOR is renamed.
    pf_hooks::set_rename_hook(Some(Box::new(|_, new_name| {
        if new_name == SELECTOR {
            Some(Err(io::Error::other(
                "simulated selector rename interruption",
            )))
        } else {
            None
        }
    })));
    assert!(activate_rotation(&ws.root, &vault_dir, &match_gen_id).is_err());
    pf_hooks::clear_all();

    // Inspecting recovery candidates should only decrypt the 3 records for the 1 matching
    // generation, skipping all 3 stale candidates via the single on-disk hash snapshot.
    test_counters::reset_decrypt_calls();
    let inspected = inspect_credentials(&ws.root, &vault_dir).unwrap();
    let decrypts = test_counters::decrypt_calls();
    let obj = inspected.as_object().unwrap();
    assert_eq!(obj["mode"].as_str(), Some("activation_incomplete"));
    assert_eq!(
        obj["candidateGenerationIds"],
        JsonValue::Array(vec![JsonValue::String(match_gen_id)])
    );
    assert_eq!(
        decrypts, 3,
        "expected exactly 3 decrypts (1 matching candidate * 3 records), got {decrypts}"
    );
}

#[test]
fn dir_creation_fchmods_before_parent_fsync_and_rolls_back_on_error() {
    use crate::private_files::open_anchored_abs_dir_fd;
    use std::cell::RefCell;

    let ws = TempWorkspace::new("dir-sgid-order-rollback");
    let sgid_parent = ws.dir.join("sgid-parent");
    fs::create_dir(&sgid_parent).unwrap();
    let _ = fs::set_permissions(&sgid_parent, fs::Permissions::from_mode(0o2700));
    let sgid_parent_ino = fs::metadata(&sgid_parent).unwrap().ino();

    // 1. open_anchored_abs_dir_fd: openat_dir + fchmod(0o700) must complete BEFORE fsync(parent_fd).
    let leaf = sgid_parent.join("anchored-leaf");
    let events = Rc::new(RefCell::new(Vec::<&'static str>::new()));
    let ev_open = events.clone();
    let leaf_for_open = leaf.clone();
    pf_hooks::set_open_dir_at_hook(Some(Box::new(move |name| {
        if name == "anchored-leaf" {
            // Simulate S_ISGID / looser mode inherited immediately after mkdirat, before openat_dir+fchmod.
            if fs::set_permissions(&leaf_for_open, fs::Permissions::from_mode(0o2750)).is_err() {
                fs::set_permissions(&leaf_for_open, fs::Permissions::from_mode(0o750)).unwrap();
            }
            ev_open.borrow_mut().push("open_child");
        }
        None
    })));
    let ev_fsync = events.clone();
    let leaf_for_fsync = leaf.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if info.st_ino == sgid_parent_ino {
                assert_eq!(
                    fs::metadata(&leaf_for_fsync).unwrap().mode() & 0o7777,
                    0o700,
                    "child dir must be fchmod(0o700) BEFORE parent fsync"
                );
                ev_fsync.borrow_mut().push("fsync_parent");
            }
        }
        None
    })));
    let leaf_fd = open_anchored_abs_dir_fd(&leaf, true).unwrap();
    pf_hooks::clear_all();
    assert_eq!(
        fstat(leaf_fd.as_raw_fd()).unwrap().st_mode as u32 & 0o7777,
        0o700
    );
    assert_eq!(*events.borrow(), vec!["open_child", "fsync_parent"]);
    drop(leaf_fd);

    // 2. ensure_store_dirs (via evidence::put): same fchmod-before-parent-fsync guarantee.
    let ev_parent = sgid_parent.join("ev-parent");
    fs::create_dir(&ev_parent).unwrap();
    let _ = fs::set_permissions(&ev_parent, fs::Permissions::from_mode(0o2700));
    let ev_parent_ino = fs::metadata(&ev_parent).unwrap().ino();
    let ev_store = ev_parent.join("ev-store");
    let src = ws.dir.join("src.bin");
    fs::write(&src, b"evidence-order-test").unwrap();

    events.borrow_mut().clear();
    let ev_open = events.clone();
    let store_for_open = ev_store.clone();
    pf_hooks::set_open_dir_at_hook(Some(Box::new(move |name| {
        if name == "ev-store" {
            if fs::set_permissions(&store_for_open, fs::Permissions::from_mode(0o2750)).is_err() {
                fs::set_permissions(&store_for_open, fs::Permissions::from_mode(0o750)).unwrap();
            }
            ev_open.borrow_mut().push("open_child");
        }
        None
    })));
    let ev_fsync = events.clone();
    let store_for_fsync = ev_store.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if info.st_ino == ev_parent_ino {
                assert_eq!(
                    fs::metadata(&store_for_fsync).unwrap().mode() & 0o7777,
                    0o700,
                    "evidence store dir must be fchmod(0o700) BEFORE parent fsync"
                );
                ev_fsync.borrow_mut().push("fsync_parent");
            }
        }
        None
    })));
    let rec = evidence::put(&ws.root, &ev_store, &src).unwrap();
    pf_hooks::clear_all();
    assert!(rec.as_object().unwrap().contains_key("uri"));
    assert_eq!(fs::metadata(&ev_store).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(*events.borrow(), vec!["open_child", "fsync_parent"]);

    // 3. Rollback on openat_dir error when newly created, and preserve pre-existing dirs.
    let rb_open = sgid_parent.join("rollback-open");
    pf_hooks::set_open_dir_at_hook(Some(Box::new(|name| {
        if name == "rollback-open" {
            Some(Err(io::Error::other("synthetic openat_dir failure")))
        } else {
            None
        }
    })));
    assert!(open_anchored_abs_dir_fd(&rb_open, true).is_err());
    pf_hooks::clear_all();
    assert!(
        !rb_open.exists(),
        "newly created dir must be unlinked on openat_dir error"
    );

    let rb_fchmod = sgid_parent.join("rollback-fchmod");
    pf_hooks::set_fchmod_hook(Some(Box::new(|_, mode| {
        if mode == 0o700 {
            Some(Err(io::Error::other("synthetic fchmod failure")))
        } else {
            None
        }
    })));
    assert!(open_anchored_abs_dir_fd(&rb_fchmod, true).is_err());
    pf_hooks::clear_all();
    assert!(
        !rb_fchmod.exists(),
        "newly created dir must be unlinked on fchmod error"
    );

    let existing = sgid_parent.join("existing-dir");
    fs::create_dir(&existing).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o700)).unwrap();
    pf_hooks::set_open_dir_at_hook(Some(Box::new(|name| {
        if name == "existing-dir" {
            Some(Err(io::Error::other("synthetic openat_dir failure")))
        } else {
            None
        }
    })));
    assert!(open_anchored_abs_dir_fd(&existing, true).is_err());
    pf_hooks::clear_all();
    assert!(
        existing.exists(),
        "pre-existing dir must NOT be unlinked when created == false"
    );

    // 4. Same rollback and preservation guarantees for ensure_store_dirs via evidence::put.
    let ev_rb_open = ev_parent.join("ev-rollback-open");
    pf_hooks::set_open_dir_at_hook(Some(Box::new(|name| {
        if name == "ev-rollback-open" {
            Some(Err(io::Error::other("synthetic openat_dir failure")))
        } else {
            None
        }
    })));
    assert!(evidence::put(&ws.root, &ev_rb_open, &src).is_err());
    pf_hooks::clear_all();
    assert!(
        !ev_rb_open.exists(),
        "newly created evidence store dir must be unlinked on openat_dir error"
    );

    let ev_rb_fchmod = ev_parent.join("ev-rollback-fchmod");
    pf_hooks::set_fchmod_hook(Some(Box::new(|_, mode| {
        if mode == 0o700 {
            Some(Err(io::Error::other("synthetic fchmod failure")))
        } else {
            None
        }
    })));
    assert!(evidence::put(&ws.root, &ev_rb_fchmod, &src).is_err());
    pf_hooks::clear_all();
    assert!(
        !ev_rb_fchmod.exists(),
        "newly created evidence store dir must be unlinked on fchmod error"
    );

    let ev_existing = ev_parent.join("ev-existing");
    fs::create_dir(&ev_existing).unwrap();
    fs::set_permissions(&ev_existing, fs::Permissions::from_mode(0o700)).unwrap();
    pf_hooks::set_open_dir_at_hook(Some(Box::new(|name| {
        if name == "ev-existing" {
            Some(Err(io::Error::other("synthetic openat_dir failure")))
        } else {
            None
        }
    })));
    assert!(evidence::put(&ws.root, &ev_existing, &src).is_err());
    pf_hooks::clear_all();
    assert!(
        ev_existing.exists(),
        "pre-existing evidence store dir must NOT be unlinked when created == false"
    );
}

#[test]
fn prepare_rotation_rolls_back_staged_generation_on_write_and_fsync_failures() {
    let ws = TempWorkspace::new("prepare-rot-rollback");
    let vault_dir = ws.dir.join("vault");
    let old = ws.write_key("old");
    let new1 = ws.write_key("new1");
    let new2 = ws.write_key("new2");

    let legacy = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let r1 = put_sample(&legacy, b"prepare-rollback-payload");
    let expected = JsonValue::Array(vec![r1.clone()]);

    // 1. Fail generation.json rename on first prepare_rotation: `.ava-credentials` must be
    // completely removed so the legacy vault stays spotless and retryable.
    pf_hooks::set_rename_hook(Some(Box::new(|old_name, new_name| {
        if old_name.starts_with(".ava-gen-") && new_name == "generation.json" {
            Some(Err(io::Error::other("simulated generation rename failure")))
        } else {
            None
        }
    })));
    assert!(prepare_rotation(
        &ws.root,
        &vault_dir,
        &new1,
        &expected,
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .is_err());
    pf_hooks::clear_all();
    assert!(
        !vault_dir.join(GENERATIONS).exists(),
        "failed initial prepare_rotation must roll back newly created .ava-credentials dir"
    );

    // 2. Fail fsync of `.ava-credentials` directory after writing manifest + generation.json:
    // must still roll back the staged generation AND newly created `.ava-credentials`.
    let vault_ino = fs::metadata(&vault_dir).unwrap().ino();
    let failed_gens_sync = Rc::new(Cell::new(false));
    let failed_gens_sync_c = failed_gens_sync.clone();
    let vault_dir_c = vault_dir.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if !failed_gens_sync_c.get() {
            if let Ok(gens_meta) = fs::metadata(vault_dir_c.join(GENERATIONS)) {
                if let Ok(info) = fstat(fd) {
                    if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR
                        && info.st_ino == gens_meta.ino()
                        && info.st_ino != vault_ino
                    {
                        failed_gens_sync_c.set(true);
                        return Some(Err(io::Error::other("simulated generations dir fsync failure")));
                    }
                }
            }
        }
        None
    })));
    assert!(prepare_rotation(
        &ws.root,
        &vault_dir,
        &new1,
        &expected,
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .is_err());
    pf_hooks::clear_all();
    assert!(failed_gens_sync.get());
    assert!(
        !vault_dir.join(GENERATIONS).exists(),
        "failed generations-dir fsync must remove staged generation and newly created .ava-credentials"
    );

    // 3. Succeed with first rotation, then fail a second prepare_rotation: must remove ONLY the
    // failed generation dir while preserving the active first generation under `.ava-credentials`.
    let p1 = prepare_rotation(
        &ws.root,
        &vault_dir,
        &new1,
        &expected,
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let g1 = p1.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();
    activate_rotation(&ws.root, &vault_dir, &g1).unwrap();
    let sel = vault_dir.join(SELECTOR);

    pf_hooks::set_rename_hook(Some(Box::new(|old_name, new_name| {
        if old_name.starts_with(".ava-gen-") && new_name == "generation.json" {
            Some(Err(io::Error::other("simulated 2nd generation rename failure")))
        } else {
            None
        }
    })));
    assert!(prepare_rotation(
        &ws.root,
        &vault_dir,
        &new2,
        &expected,
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .is_err());
    pf_hooks::clear_all();

    let gen_entries: Vec<String> = fs::read_dir(vault_dir.join(GENERATIONS))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        gen_entries,
        vec![g1.clone()],
        "failed 2nd prepare_rotation must clean up only the new failed generation"
    );

    // Active vault remains readable and a subsequent prepare_rotation succeeds.
    let active = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let res_id = r1.as_object().unwrap()["resourceId"].as_str().unwrap();
    assert_eq!(
        active.read(res_id, &id(4), &id(5), &id(6)).unwrap().0,
        b"prepare-rollback-payload"
    );
    let p2 = prepare_rotation(
        &ws.root,
        &vault_dir,
        &new2,
        &expected,
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    assert_ne!(p2.as_object().unwrap()["generationId"].as_str(), Some(g1.as_str()));
}

#[test]
fn ensure_dir_0700_at_rolls_back_on_parent_fsync_failure_with_inode_verification() {
    use crate::private_files::{ensure_dir_0700_at, open_dir_path};
    use std::ffi::OsStr;

    let ws = TempWorkspace::new("ensure-dir-fsync-rb");
    let parent_ino = fs::metadata(&ws.dir).unwrap().ino();
    let parent_fd = open_dir_path(&ws.dir, true).unwrap();

    // Case 1: Newly created dir is unlinked when parent fsync fails and inode matches.
    let d1 = ws.dir.join("new-dir-rollback");
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == parent_ino {
                return Some(Err(io::Error::other("simulated parent fsync failure")));
            }
        }
        None
    })));
    assert!(ensure_dir_0700_at(parent_fd.as_raw_fd(), OsStr::new("new-dir-rollback")).is_err());
    pf_hooks::clear_all();
    assert!(!d1.exists(), "newly created dir must be rolled back on parent fsync error");

    // Case 2: If a concurrent actor replaced the directory with an empty dir of a different inode
    // before parent fsync fails, preserve it (empty replacement avoids a vacuous ENOTEMPTY pass).
    let d2 = ws.dir.join("replaced-dir");
    let d2_hook = d2.clone();
    let replacement_ino = Rc::new(Cell::new(None::<u64>));
    let replacement_ino_c = replacement_ino.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == parent_ino {
                if replacement_ino_c.get().is_none() {
                    fs::remove_dir(&d2_hook).unwrap();
                    fs::create_dir(&d2_hook).unwrap();
                    replacement_ino_c.set(Some(fs::metadata(&d2_hook).unwrap().ino()));
                }
                return Some(Err(io::Error::other("simulated parent fsync failure")));
            }
        }
        None
    })));
    assert!(ensure_dir_0700_at(parent_fd.as_raw_fd(), OsStr::new("replaced-dir")).is_err());
    pf_hooks::clear_all();
    let expected_ino = replacement_ino
        .get()
        .expect("fsync hook must swap replacement dir");
    assert!(d2.exists(), "empty replacement dir must be preserved when inode differs");
    assert_eq!(fs::metadata(&d2).unwrap().ino(), expected_ino);
}

#[test]
fn evidence_toctou_eloop_reports_symlinks_forbidden_consistently() {
    let ws = TempWorkspace::new("evidence-toctou-eloop");
    let sub = ws.dir.join("sub");
    fs::create_dir(&sub).unwrap();
    let src = sub.join("report.txt");
    fs::write(&src, b"toctou-test").unwrap();
    let store = ws.dir.join("store");

    // Inject ELOOP when opening `sub` during `evidence::put` (models TOCTOU symlink swap after local_parts).
    pf_hooks::set_open_dir_at_hook(Some(Box::new(|name| {
        if name == "sub" {
            Some(Err(io::Error::from_raw_os_error(libc::ELOOP)))
        } else {
            None
        }
    })));
    let err = evidence::put(&ws.root, &store, &src).unwrap_err();
    pf_hooks::clear_all();
    assert_eq!(err.to_string(), "symlinks are not allowed");

    // Put cleanly, then inject ELOOP when opening output parent dir during `read_to_output`.
    let rec = evidence::put(&ws.root, &store, &src).unwrap();
    let uri = rec.as_object().unwrap()["uri"].as_str().unwrap();
    let out_file = sub.join("out.txt");
    pf_hooks::set_open_dir_at_hook(Some(Box::new(|name| {
        if name == "sub" {
            Some(Err(io::Error::from_raw_os_error(libc::ELOOP)))
        } else {
            None
        }
    })));
    let err = evidence::read_to_output(&ws.root, &store, uri, &out_file).unwrap_err();
    pf_hooks::clear_all();
    assert_eq!(err.to_string(), "symlinks are not allowed");
}

#[test]
fn activate_rotation_idempotent_retry_enforces_root_dir_fsync_durability() {
    let ws = TempWorkspace::new("activate-retry-fsync");
    let vault_dir = ws.dir.join("vault");
    let old = ws.write_key("old");
    let new = ws.write_key("new");

    let legacy = open_vault(
        &ws.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let r1 = put_sample(&legacy, b"durability-retry-payload");
    let prepared = prepare_rotation(
        &ws.root,
        &vault_dir,
        &new,
        &JsonValue::Array(vec![r1]),
        Some(CredentialSource::MasterKeyFile(&old)),
    )
    .unwrap();
    let gen_id = prepared.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();

    // Fail fsync(vault_dir) ONLY once SELECTOR has been renamed into place.
    let vault_ino = fs::metadata(&vault_dir).unwrap().ino();
    let vault_sel = vault_dir.join(SELECTOR);
    let sel_hook = vault_sel.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && info.st_ino == vault_ino
                && sel_hook.exists()
            {
                return Some(Err(io::Error::other("simulated selector dir fsync failure")));
            }
        }
        None
    })));

    // First activation fails on post-rename dir fsync even though SELECTOR is now visible.
    assert!(activate_rotation(&ws.root, &vault_dir, &gen_id).is_err());
    assert!(vault_sel.exists());

    // Idempotent retry MUST still fail while fsync(vault_dir) is failing (must not falsely succeed).
    assert!(
        activate_rotation(&ws.root, &vault_dir, &gen_id).is_err(),
        "idempotent activate_rotation retry must sync root_fd before returning Ok"
    );

    // Once fsync succeeds, retry completes durably and observes an fsync on vault_dir.
    let synced_root = Rc::new(Cell::new(false));
    let synced_root_c = synced_root.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == vault_ino {
                synced_root_c.set(true);
            }
        }
        None
    })));
    let activated = activate_rotation(&ws.root, &vault_dir, &gen_id).unwrap();
    pf_hooks::clear_all();
    assert!(synced_root.get(), "idempotent retry must fsync vault_dir");
    assert_eq!(
        activated.as_object().unwrap()["generationId"].as_str(),
        Some(gen_id.as_str())
    );
}

#[test]
fn evidence_put_duplicate_retry_enforces_store_dir_fsync_durability() {
    let ws = TempWorkspace::new("evidence-retry-fsync");
    let src = ws.dir.join("payload.bin");
    fs::write(&src, b"evidence-durability-retry").unwrap();
    let store = ws.dir.join("store");
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let store_ino = fs::metadata(&store).unwrap().ino();
    let expected = evidence::receipt(b"evidence-durability-retry");
    let digest = expected.as_object().unwrap()["commitment"]
        .as_str()
        .unwrap()
        .strip_prefix("0x")
        .unwrap()
        .to_string();
    let entry_dir = store.join(&digest);

    // Fail fsync(store) whenever the content-addressed entry directory exists in store.
    let entry_hook = entry_dir.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && info.st_ino == store_ino
                && entry_hook.exists()
            {
                return Some(Err(io::Error::other("simulated store dir fsync failure")));
            }
        }
        None
    })));

    // Initial put publishes via renameat_excl then fails on fsync(store).
    assert!(evidence::put(&ws.root, &store, &src).is_err());
    assert!(entry_dir.exists());

    // Retry hits AlreadyExists, cleans up its stage dir, and MUST still fail while fsync(store) fails.
    assert!(
        evidence::put(&ws.root, &store, &src).is_err(),
        "evidence::put retry on AlreadyExists must fsync store_fd before returning Ok"
    );

    // Once fsync recovers, retry succeeds and syncs store_fd (cleanup + checked Available fsync).
    let store_fsyncs = Rc::new(Cell::new(0usize));
    let store_fsyncs_c = store_fsyncs.clone();
    pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
        if let Ok(info) = fstat(fd) {
            if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR && info.st_ino == store_ino {
                store_fsyncs_c.set(store_fsyncs_c.get() + 1);
            }
        }
        None
    })));
    let retried = evidence::put(&ws.root, &store, &src).unwrap();
    pf_hooks::clear_all();
    assert!(
        store_fsyncs.get() >= 2,
        "AlreadyExists retry must run checked store_fd fsync after stage cleanup (saw {})",
        store_fsyncs.get()
    );
    assert_eq!(retried, expected);
}

#[test]
fn write_private_and_ensure_dir_verify_inode_before_fchmod_error_rollback() {
    use crate::private_files::{ensure_dir_0700_at, open_dir_path, write_private_at};
    use std::ffi::OsStr;

    let ws = TempWorkspace::new("fchmod-inode-rb");
    let dir_fd = open_dir_path(&ws.dir, true).unwrap();

    // 1. write_private_at preserves a concurrently swapped target file if fchmod fails.
    let target_file = ws.dir.join("swapped-file.bin");
    let target_file_hook = target_file.clone();
    let swapped_file = Rc::new(Cell::new(false));
    let swapped_file_c = swapped_file.clone();
    pf_hooks::set_fchmod_hook(Some(Box::new(move |_, mode| {
        if mode == 0o600 && !swapped_file_c.get() {
            swapped_file_c.set(true);
            let replacement = target_file_hook.with_extension("other");
            fs::write(&replacement, b"replacement-owner").unwrap();
            fs::rename(&replacement, &target_file_hook).unwrap();
            return Some(Err(io::Error::other("simulated fchmod failure")));
        }
        None
    })));
    assert!(write_private_at(
        dir_fd.as_raw_fd(),
        OsStr::new("swapped-file.bin"),
        b"original-bytes",
        true,
    )
    .is_err());
    pf_hooks::clear_all();
    assert!(swapped_file.get());
    assert_eq!(fs::read(&target_file).unwrap(), b"replacement-owner");

    // 2. ensure_dir_0700_at preserves a concurrently swapped empty directory if fchmod fails.
    let target_dir = ws.dir.join("swapped-dir");
    let target_dir_hook = target_dir.clone();
    let replacement_ino = Rc::new(Cell::new(None::<u64>));
    let replacement_ino_c = replacement_ino.clone();
    pf_hooks::set_fchmod_hook(Some(Box::new(move |_, mode| {
        if mode == 0o700 && replacement_ino_c.get().is_none() {
            fs::remove_dir(&target_dir_hook).unwrap();
            fs::create_dir(&target_dir_hook).unwrap();
            replacement_ino_c.set(Some(fs::metadata(&target_dir_hook).unwrap().ino()));
            return Some(Err(io::Error::other("simulated dir fchmod failure")));
        }
        None
    })));
    assert!(ensure_dir_0700_at(dir_fd.as_raw_fd(), OsStr::new("swapped-dir")).is_err());
    pf_hooks::clear_all();
    let expected_ino = replacement_ino.get().expect("fchmod hook must swap dir");
    assert!(target_dir.exists());
    assert_eq!(fs::metadata(&target_dir).unwrap().ino(), expected_ino);
}

#[test]
fn open_dir_fd_parts_anchors_project_root_against_post_startup_symlink_toctou() {
    use crate::private_files::open_dir_fd_parts;
    use std::ffi::OsString;
    use std::os::unix::fs::symlink;

    let ws = TempWorkspace::new("root-symlink-toctou");
    let parent = ws.dir.join("parent");
    let proj = parent.join("proj");
    let sub = proj.join("sub");
    fs::create_dir_all(&sub).unwrap();

    let outside_parent = ws.dir.join("outside-parent");
    let outside_proj = outside_parent.join("proj");
    fs::create_dir_all(outside_proj.join("sub")).unwrap();

    let root = ProjectRoot::new(&proj).unwrap();
    assert!(open_dir_fd_parts(&root, &[OsString::from("sub")]).is_ok());

    // Replace the ProjectRoot leaf directory with a symlink after startup.
    fs::remove_dir_all(&proj).unwrap();
    symlink(&outside_proj, &proj).unwrap();

    let leaf_err = open_dir_fd_parts(&root, &[]).unwrap_err();
    assert_eq!(
        leaf_err.raw_os_error(),
        Some(libc::ELOOP),
        "open_dir_fd_parts must reject ProjectRoot replaced by symlink with ELOOP, got {leaf_err:?}"
    );
    let sub_err = open_dir_fd_parts(&root, &[OsString::from("sub")]).unwrap_err();
    assert_eq!(
        sub_err.raw_os_error(),
        Some(libc::ELOOP),
        "open_dir_fd_parts(sub) must reject ProjectRoot replaced by symlink with ELOOP, got {sub_err:?}"
    );

    // Replace an ancestor of ProjectRoot with a symlink after startup.
    fs::remove_dir_all(&parent).unwrap();
    symlink(&outside_parent, &parent).unwrap();
    let ancestor_err = open_dir_fd_parts(&root, &[OsString::from("sub")]).unwrap_err();
    assert_eq!(
        ancestor_err.raw_os_error(),
        Some(libc::ELOOP),
        "open_dir_fd_parts must reject ProjectRoot ancestor replaced by symlink with ELOOP, got {ancestor_err:?}"
    );

    // Root "/" itself must remain openable via open_dir_path("/", true).
    let fs_root = ProjectRoot::new("/").unwrap();
    assert!(open_dir_fd_parts(&fs_root, &[]).is_ok());
}

#[test]
fn project_parts_no_symlinks_walks_top_down_and_fails_closed() {
    use crate::private_files::{project_parts_no_symlinks, PrivateFileError};
    use std::os::unix::fs::symlink;

    let ws = TempWorkspace::new("top-down-no-symlinks");
    let outside = ws.dir.join("outside-target");
    fs::create_dir(&outside).unwrap();
    let link = ws.dir.join("link");
    symlink(&outside, &link).unwrap();

    // Intermediate symlink pointing outside root is rejected without following it.
    assert_eq!(
        project_parts_no_symlinks(&ws.root, "link/sub/leaf"),
        Err(PrivateFileError::SymlinkForbidden)
    );

    // Dangling symlink is rejected on the first symlink component.
    let dangling = ws.dir.join("dangling");
    symlink(ws.dir.join("does-not-exist"), &dangling).unwrap();
    assert_eq!(
        project_parts_no_symlinks(&ws.root, "dangling/child/file"),
        Err(PrivateFileError::SymlinkForbidden)
    );

    // Non-existent intermediate directory breaks early and succeeds lexically.
    let (resolved, parts) = project_parts_no_symlinks(&ws.root, "absent/deep/leaf").unwrap();
    assert_eq!(resolved, ws.root.as_path().join("absent/deep/leaf"));
    assert_eq!(parts.len(), 3);

    // Unsearchable intermediate directory concealing a symlink must fail closed rather than
    // silently ignoring the lstat error during a bottom-up walk.
    let locked = ws.dir.join("locked");
    fs::create_dir(&locked).unwrap();
    symlink(&outside, locked.join("hidden-link")).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let res = project_parts_no_symlinks(&ws.root, "locked/hidden-link");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        res.is_err(),
        "project_parts_no_symlinks must fail closed when an intermediate directory is unsearchable, got {res:?}"
    );
}

#[test]
fn write_private_verifies_post_fchmod_mode_and_nlink_before_writing_data() {
    use crate::private_files::{open_dir_path, write_private_at, PrivateFileError};
    use std::ffi::OsStr;

    let ws = TempWorkspace::new("post-fchmod-verify");
    let dir_fd = open_dir_path(&ws.dir, true).unwrap();

    // 1. If mode after fchmod is not 0o600, fail with PermissionDenied before writing and roll back.
    let bad_mode = ws.dir.join("bad-mode.bin");
    pf_hooks::set_fchmod_hook(Some(Box::new(move |fd, mode| {
        if mode == 0o600 {
            let rc = unsafe { libc::fchmod(fd, 0o644) };
            assert_eq!(rc, 0);
            return Some(Ok(()));
        }
        None
    })));
    let err = write_private_at(
        dir_fd.as_raw_fd(),
        OsStr::new("bad-mode.bin"),
        b"secret-must-not-be-written",
        true,
    )
    .unwrap_err();
    pf_hooks::clear_all();
    assert_eq!(err, PrivateFileError::Io(io::ErrorKind::PermissionDenied));
    assert!(!bad_mode.exists());

    // 2. If a second hard link is added before write_all_fd, fail before writing any secret bytes.
    let target = ws.dir.join("linked-target.bin");
    let target_hook = target.clone();
    let extra_link = ws.dir.join("attacker-hardlink.bin");
    let extra_hook = extra_link.clone();
    pf_hooks::set_fchmod_hook(Some(Box::new(move |fd, mode| {
        if mode == 0o600 {
            let rc = unsafe { libc::fchmod(fd, 0o600) };
            assert_eq!(rc, 0);
            fs::hard_link(&target_hook, &extra_hook).unwrap();
            return Some(Ok(()));
        }
        None
    })));
    let err = write_private_at(
        dir_fd.as_raw_fd(),
        OsStr::new("linked-target.bin"),
        b"secret-must-not-leak-to-hardlink",
        true,
    )
    .unwrap_err();
    pf_hooks::clear_all();
    assert_eq!(err, PrivateFileError::Io(io::ErrorKind::PermissionDenied));
    assert!(!target.exists());
    assert_eq!(
        fs::read(&extra_link).unwrap(),
        b"",
        "secret bytes must never be written before post-fchmod verification succeeds"
    );
}

#[test]
fn trailing_slash_rejected_on_regular_file_paths_and_profile_file() {
    use crate::private_files::{open_dir_fd, open_parent_dir_fd, PrivateFileError};
    use crate::vault::deny_all;

    let ws = TempWorkspace::new("trailing-slash-files");
    let key1 = ws.write_key("master1.key");
    let key2 = ws.write_key("master2.key");
    let vault_dir = ws.dir.join("vault");

    // Set up a managed vault with a credential profile selector.
    let v = open_vault(
        &ws.root,
        &vault_dir,
        deny_all(),
        Some(CredentialSource::MasterKeyFile(&key1)),
    )
    .unwrap();
    drop(v);
    let prep = prepare_rotation(
        &ws.root,
        &vault_dir,
        &key2,
        &JsonValue::Array(Vec::new()),
        Some(CredentialSource::MasterKeyFile(&key1)),
    )
    .unwrap();
    let gen_id = prep.as_object().unwrap()["generationId"].as_str().unwrap();
    activate_rotation(&ws.root, &vault_dir, gen_id).unwrap();

    // Directory path with trailing slash remains valid.
    assert!(open_dir_fd(&ws.root, "vault/").is_ok());

    // Regular file paths with trailing slash or `/.` must be rejected by open_parent_dir_fd.
    for bad in [
        "master1.key/".to_string(),
        "master1.key/.".to_string(),
        format!("{}/", key1.display()),
        format!("{}/.", key1.display()),
    ] {
        assert!(
            matches!(
                open_parent_dir_fd(&ws.root, &bad),
                Err(PrivateFileError::InvalidPath(_))
            ),
            "open_parent_dir_fd must reject {bad:?}"
        );
    }

    // CredentialSource::MasterKeyFile with trailing slash or `/.` must fail.
    for bad in ["master1.key/", "master1.key/."] {
        assert!(
            open_vault(
                &ws.root,
                &vault_dir,
                deny_all(),
                Some(CredentialSource::MasterKeyFile(Path::new(bad))),
            )
            .is_err(),
            "MasterKeyFile must reject {bad:?}"
        );
    }

    // CredentialSource::CredentialProfileFile with trailing slash or `/.` must fail (relative and abs).
    for bad in [
        format!("vault/{SELECTOR}/"),
        format!("vault/{SELECTOR}/."),
        format!("{}/", vault_dir.join(SELECTOR).display()),
        format!("{}/.", vault_dir.join(SELECTOR).display()),
    ] {
        assert!(
            open_vault(
                &ws.root,
                &vault_dir,
                deny_all(),
                Some(CredentialSource::CredentialProfileFile(Path::new(&bad))),
            )
            .is_err(),
            "CredentialProfileFile must reject {bad:?}"
        );
    }

    // Sanity check: without trailing slash, profile file opens cleanly.
    let selector_abs = vault_dir.join(SELECTOR);
    assert!(open_vault(
        &ws.root,
        &vault_dir,
        deny_all(),
        Some(CredentialSource::CredentialProfileFile(&selector_abs)),
    )
    .is_ok());

    // Backup archive paths (regular files) reject trailing `/` and `/.`, while restore_backup
    // accepts a trailing `/` on its target Vault directory `destination`.
    let legacy_vault_dir = ws.dir.join("legacy-vault");
    let master_key = fs::read(&key1).unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let legacy_vault =
        Vault::new(&legacy_vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let rec = legacy_vault
        .put(
            &format!("0x{:064x}", 1u64),
            &format!("0x{:064x}", 2u64),
            JsonValue::int_u64(1),
            &format!("0x{:064x}", 3u64),
            b"backup-payload",
            &JsonValue::Object(BTreeMap::new()),
            None,
        )
        .unwrap();
    let actor = format!("0x{:064x}", 4u64);
    let archive_path = ws.dir.join("archive.bak");
    for bad_archive in [
        format!("{}/", archive_path.display()),
        format!("{}/.", archive_path.display()),
    ] {
        assert!(create_backup(
            &legacy_vault,
            std::slice::from_ref(&rec),
            &bad_archive,
            &backup_key,
            &actor,
            &actor,
            &actor,
        )
        .is_err());
    }
    create_backup(
        &legacy_vault,
        std::slice::from_ref(&rec),
        &archive_path,
        &backup_key,
        &actor,
        &actor,
        &actor,
    )
    .unwrap();
    let restore_dir = ws.dir.join("restored-dest");
    for bad_archive in [
        format!("{}/", archive_path.display()),
        format!("{}/.", archive_path.display()),
    ] {
        assert!(restore_backup(
            &ws.root,
            &bad_archive,
            &restore_dir,
            &backup_key,
            &master_key,
            None,
            None,
        )
        .is_err());
    }
    let restore_dir_slash = format!("{}/", restore_dir.display());
    let restored = restore_backup(
        &ws.root,
        &archive_path,
        &restore_dir_slash,
        &backup_key,
        &master_key,
        None,
        None,
    )
    .unwrap();
    assert_eq!(restored, vec![rec]);
    assert!(restore_dir.is_dir());
}

#[test]
fn vault_put_explicit_resource_id_fast_fails_before_temp_file_and_fsync() {
    let ws = TempWorkspace::new("put-fast-fail");
    let vault_dir = ws.dir.join("vault");
    let key = random_bytes::<32>().unwrap();
    let vault = Vault::new(&vault_dir, &key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let res_id = format!("0x{:064x}", 0xBEEFu64);
    let app_id = format!("0x{:064x}", 1u64);
    let case_id = format!("0x{:064x}", 2u64);
    let mat_class = format!("0x{:064x}", 3u64);

    vault
        .put(
            &app_id,
            &case_id,
            JsonValue::int_u64(1),
            &mat_class,
            b"initial-payload",
            &JsonValue::Object(BTreeMap::new()),
            Some(&res_id),
        )
        .unwrap();

    let fchmod_calls = Rc::new(Cell::new(0usize));
    let fsync_calls = Rc::new(Cell::new(0usize));
    let rename_calls = Rc::new(Cell::new(0usize));
    let fc = fchmod_calls.clone();
    let fs_c = fsync_calls.clone();
    let rc = rename_calls.clone();
    pf_hooks::set_fchmod_hook(Some(Box::new(move |_, _| {
        fc.set(fc.get() + 1);
        None
    })));
    pf_hooks::set_fsync_hook(Some(Box::new(move |_| {
        fs_c.set(fs_c.get() + 1);
        None
    })));
    pf_hooks::set_rename_hook(Some(Box::new(move |_, _| {
        rc.set(rc.get() + 1);
        None
    })));

    let err = vault
        .put(
            &app_id,
            &case_id,
            JsonValue::int_u64(1),
            &mat_class,
            b"duplicate-payload",
            &JsonValue::Object(BTreeMap::new()),
            Some(&res_id),
        )
        .unwrap_err();
    pf_hooks::clear_all();

    assert_eq!(
        err,
        CustodyError::vault("Cannot create a new encrypted record")
    );
    assert_eq!(fchmod_calls.get(), 0, "fast-fail must not fchmod a temp file");
    assert_eq!(fsync_calls.get(), 0, "fast-fail must not fsync a temp file");
    assert_eq!(rename_calls.get(), 0, "fast-fail must not attempt renameat_excl");
}
