//! Local JSON stdio commands for a trusted operator while the service is stopped.
//!
//! The commands are available exclusively over one-shot stdio. The adapter exposes
//! `prepare`, `activate`, `inspect`, `export-profile`, and `install-profile` and reports
//! rejected requests with `E_CUSTODY`.

use crate::credentials::{
    activate_rotation, inspect_credentials, install_portable_profile, open_vault_locked_shared,
    portable_profile, prepare_rotation,
};
use crate::json::{has_exact_keys, has_exact_keys_with_extra, json_obj, JsonValue};
use crate::material_custody::{resolve_credential, run_stdio, RequestError};
use crate::private_files::ProjectRoot;
use crate::vault::deny_all;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;

pub fn operate(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, RequestError> {
    let operation = obj
        .get("operation")
        .and_then(|v| v.as_str())
        .ok_or(RequestError)?;
    let vault_path_str = obj
        .get("vaultPath")
        .and_then(|v| v.as_str())
        .ok_or(RequestError)?;
    let root = Path::new(vault_path_str);

    match operation {
        "prepare" => {
            let cred = resolve_credential(obj)?;
            if !has_exact_keys_with_extra(
                obj,
                &[
                    "operation",
                    "vaultPath",
                    "newMasterKeyFile",
                    "expectedReceipts",
                ],
                Some(cred.field_name()),
            ) {
                return Err(RequestError);
            }
            let new_key_str = obj
                .get("newMasterKeyFile")
                .and_then(|v| v.as_str())
                .ok_or(RequestError)?;
            let expected = obj.get("expectedReceipts").ok_or(RequestError)?;
            prepare_rotation(
                project_root,
                root,
                Path::new(new_key_str),
                expected,
                Some(cred),
            )
            .map_err(|_| RequestError)
        }
        "activate" => {
            if !has_exact_keys(obj, &["operation", "vaultPath", "generationId"]) {
                return Err(RequestError);
            }
            let gen_id = obj
                .get("generationId")
                .and_then(|v| v.as_str())
                .ok_or(RequestError)?;
            activate_rotation(project_root, root, gen_id).map_err(|_| RequestError)
        }
        "inspect" => {
            if !has_exact_keys(obj, &["operation", "vaultPath"]) {
                return Err(RequestError);
            }
            inspect_credentials(project_root, root).map_err(|_| RequestError)
        }
        "export-profile" => {
            if !has_exact_keys(obj, &["operation", "vaultPath", "credentialProfileFile"]) {
                return Err(RequestError);
            }
            let cred = resolve_credential(obj)?;
            let (vault, _dir_lock) =
                open_vault_locked_shared(project_root, root, deny_all(), Some(cred), false)
                    .map_err(|_| RequestError)?;
            let profile = portable_profile(&vault, true)
                .map_err(|_| RequestError)?
                .ok_or(RequestError)?;
            Ok(json_obj! {
                "mode" => JsonValue::String("portable".to_string()),
                "profile" => profile,
            })
        }
        "install-profile" => {
            if !has_exact_keys(obj, &["operation", "vaultPath", "profile", "activeKeyFile"]) {
                return Err(RequestError);
            }
            let profile = obj.get("profile").ok_or(RequestError)?;
            let active_key_str = obj
                .get("activeKeyFile")
                .and_then(|v| v.as_str())
                .ok_or(RequestError)?;
            install_portable_profile(project_root, root, profile, Path::new(active_key_str))
                .map_err(|_| RequestError)
        }
        _ => Err(RequestError),
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    if !args.is_empty() {
        let _ = io::stderr().write_all(b"E_CUSTODY\n");
        return 1;
    }
    let Ok(project_root) = ProjectRoot::from_env() else {
        let _ = io::stderr().write_all(b"E_CUSTODY\n");
        return 1;
    };
    run_stdio(io::stdin(), io::stdout(), io::stderr(), |req| {
        operate(&project_root, req)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{
        activate_rotation, open_vault, prepare_rotation, CredentialSource, SELECTOR,
    };
    use crate::private_files::{open_dir_path, random_bytes, DirFlock};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn export_profile_serializes_behind_exclusive_vault_lock() {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ava-operator-lock-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&dir).unwrap();

        let key1 = dir.join("key1.bin");
        let key2 = dir.join("key2.bin");
        fs::write(&key1, random_bytes::<32>().unwrap()).unwrap();
        fs::set_permissions(&key1, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&key2, random_bytes::<32>().unwrap()).unwrap();
        fs::set_permissions(&key2, fs::Permissions::from_mode(0o600)).unwrap();

        let vault_dir = dir.join("vault");
        let _v = open_vault(
            &root,
            &vault_dir,
            deny_all(),
            Some(CredentialSource::MasterKeyFile(&key1)),
        )
        .unwrap();
        let prep = prepare_rotation(
            &root,
            &vault_dir,
            &key2,
            &JsonValue::Array(Vec::new()),
            Some(CredentialSource::MasterKeyFile(&key1)),
        )
        .unwrap();
        let gen_id = prep.as_object().unwrap()["generationId"].as_str().unwrap();
        activate_rotation(&root, &vault_dir, gen_id).unwrap();

        let ex_fd = open_dir_path(&vault_dir, true).unwrap();
        let ex_lock = DirFlock::try_lock_exclusive(ex_fd).unwrap();

        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let root_c = root.clone();
        let vault_str = vault_dir.to_string_lossy().into_owned();
        let selector_str = vault_dir.join(SELECTOR).to_string_lossy().into_owned();
        let handle = std::thread::spawn(move || {
            let mut req = BTreeMap::new();
            req.insert(
                "operation".to_string(),
                JsonValue::String("export-profile".to_string()),
            );
            req.insert("vaultPath".to_string(), JsonValue::String(vault_str));
            req.insert(
                "credentialProfileFile".to_string(),
                JsonValue::String(selector_str),
            );
            let _ = started_tx.send(());
            let res = operate(&root_c, &req);
            let _ = done_tx.send(res);
        });

        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "export-profile must block on LOCK_SH while LOCK_EX is held"
        );
        drop(ex_lock);

        let result = done_rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        handle.join().unwrap();
        assert_eq!(
            result.as_object().unwrap()["mode"].as_str(),
            Some("portable")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
