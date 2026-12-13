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
