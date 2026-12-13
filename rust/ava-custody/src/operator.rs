//! Local JSON stdio commands for a trusted operator while the service is stopped.
//!
//! The commands are available exclusively over one-shot stdio. The adapter exposes
//! `prepare`, `activate`, `inspect`, `export-profile`, and `install-profile` and reports
//! rejected requests with `E_CUSTODY`.

use crate::credentials::{
    activate_rotation, inspect_credentials, install_portable_profile, open_vault, portable_profile,
    prepare_rotation,
};
use crate::json::{has_exact_keys, has_exact_keys_with_extra, JsonValue};
use crate::material_custody::{credential_field_name, resolve_credential, run_stdio, RequestError};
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
            let cred_field = credential_field_name(obj)?;
            if !has_exact_keys_with_extra(
                obj,
                &[
                    "operation",
                    "vaultPath",
                    "newMasterKeyFile",
                    "expectedReceipts",
                ],
                Some(cred_field),
            ) {
                return Err(RequestError);
            }
            let new_key_str = obj
                .get("newMasterKeyFile")
                .and_then(|v| v.as_str())
                .ok_or(RequestError)?;
            let expected = obj.get("expectedReceipts").ok_or(RequestError)?;
            let cred = resolve_credential(obj)?;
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
            let cred_field = credential_field_name(obj)?;
            if !has_exact_keys_with_extra(obj, &["operation", "vaultPath"], Some(cred_field)) {
                return Err(RequestError);
            }
            let cred = resolve_credential(obj)?;
            let vault =
                open_vault(project_root, root, deny_all(), Some(cred)).map_err(|_| RequestError)?;
            let profile = portable_profile(&vault, true)
                .map_err(|_| RequestError)?
                .ok_or(RequestError)?;
            let mut out = BTreeMap::new();
            out.insert(
                "mode".to_string(),
                JsonValue::String("portable".to_string()),
            );
            out.insert("profile".to_string(), profile);
            Ok(JsonValue::Object(out))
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
