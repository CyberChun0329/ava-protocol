//! Credential generations and sealed key history for rotation while the service is stopped.
//!
//! Active and historical keys are zeroized on drop. Filesystem access follows each path
//! component through an open directory descriptor using `O_NOFOLLOW`.

use crate::json::{
    append_canonical_json, has_exact_keys, has_exact_keys_with_extra, json_obj, JsonValue,
};
use crate::private_files::{
    b64_decode, b64_decode_array, b64_encode, check_private_dir_fd, ct_eq, entry_exists_at, fchmod,
    fstat, fsync, hex_encode, is_lower_hex_len, is_mode_dir_0700, is_mode_reg_0600_unique, mkdirat,
    open_dir_fd, open_dir_fd_parts, open_parent_dir_fd, openat_dir, openat_file_ro, project_path,
    project_relative_parts, random_bytes, read_fd_once, read_private_at, readdir_fd,
    relative_path_string, renameat, sha256_hex, sha256_hex_0x_buf, sha256_hex_scrubbed,
    unlink_if_same_dir_at, unlinkat, write_private_at, DirFlock, OwnedFd, PrivateFileError,
    ProjectRoot, TempName, RECEIPT_FIELDS,
};
use crate::vault::{
    deny_all, encode_canonical_json, parse_record_json, AuthorizerFn, CustodyError, KeyBytes,
    KeyScheduleCache, Vault, MAX_RECORD_BYTES,
};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::io;
use std::os::unix::io::RawFd;
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroizing;

pub const SELECTOR: &str = ".ava-custody-profile.json";
pub const GENERATIONS: &str = ".ava-credentials";
pub const MANAGED: &str = ".ava-custody-managed";
pub const MARKER: &[u8] = b"ava-custody-managed:v1\n";
pub const MAX_KEYS: usize = 32;

const PORTABLE_FIELDS: [&str; 6] = [
    "generationId",
    "keyIds",
    "manifestHash",
    "nonce",
    "sealedHistory",
    "version",
];

fn is_valid_gen_id(s: &str) -> bool {
    is_lower_hex_len(s, 32)
}

fn is_valid_hash(s: &str) -> bool {
    is_lower_hex_len(s, 64)
}

fn is_valid_record_name(s: &str) -> bool {
    s.strip_suffix(".json")
        .is_some_and(|hex| is_lower_hex_len(hex, 64))
}

fn is_valid_temp_name(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|rest| is_lower_hex_len(rest, 32))
}

fn lock_vault_exclusive(fd: OwnedFd) -> Result<DirFlock, CustodyError> {
    DirFlock::try_lock_exclusive(fd).map_err(|e| {
        if e.kind() == io::ErrorKind::WouldBlock {
            CustodyError::vault("Vault is busy")
        } else {
            CustodyError::vault("Vault storage unavailable or unsafe")
        }
    })
}

fn lock_vault_shared(fd: OwnedFd) -> Result<DirFlock, CustodyError> {
    DirFlock::lock_shared(fd)
        .map_err(|_| CustodyError::vault("Vault storage unavailable or unsafe"))
}

fn key_id(key: &[u8; 32]) -> String {
    sha256_hex_scrubbed(key)
}

fn confined_path(
    project_root: &ProjectRoot,
    value: impl AsRef<Path>,
) -> Result<PathBuf, CustodyError> {
    project_path(project_root, value).map_err(|_| CustodyError::vault("Invalid custody path"))
}

fn read_exact_32_zeroizing(fd: RawFd) -> io::Result<Option<KeyBytes>> {
    let mut buf = Zeroizing::new([0u8; 33]);
    let mut len = 0usize;
    while len < buf.len() {
        let n = read_fd_once(fd, &mut buf[len..])?;
        if n == 0 {
            break;
        }
        len += n;
    }
    if len != 32 {
        return Ok(None);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&buf[..32]);
    Ok(Some(key))
}

pub(crate) fn read_key_file(
    project_root: &ProjectRoot,
    path: impl AsRef<Path>,
    sync: bool,
    expected: Option<&[u8; 32]>,
    open_error: &'static str,
) -> Result<KeyBytes, CustodyError> {
    let (dir_fd, name) =
        open_parent_dir_fd(project_root, path).map_err(|_| CustodyError::vault(open_error))?;
    let fd =
        openat_file_ro(dir_fd.as_raw_fd(), &name).map_err(|_| CustodyError::vault(open_error))?;
    let info = fstat(fd.as_raw_fd()).map_err(|_| CustodyError::vault(open_error))?;
    let invalid_err = if !sync && expected.is_none() {
        open_error
    } else {
        "Invalid private credential file"
    };
    if !is_mode_reg_0600_unique(&info) || info.st_size != 32 {
        return Err(CustodyError::vault(invalid_err));
    }
    let key = read_exact_32_zeroizing(fd.as_raw_fd())
        .map_err(|_| CustodyError::vault(open_error))?
        .ok_or(CustodyError::vault(invalid_err))?;
    if let Some(exp) = expected {
        if !ct_eq(&*key, exp) {
            return Err(CustodyError::vault("Invalid private credential file"));
        }
    }
    if sync && (fsync(fd.as_raw_fd()).is_err() || fsync(dir_fd.as_raw_fd()).is_err()) {
        return Err(CustodyError::vault("Credential durability failed"));
    }
    Ok(key)
}

fn open_private_resolved_dir_fd(
    project_root: &ProjectRoot,
    resolved: &Path,
) -> Result<OwnedFd, CustodyError> {
    (|| -> Result<OwnedFd, ()> {
        let fd = open_dir_fd(project_root, resolved).map_err(|_| ())?;
        check_private_dir_fd(fd.as_raw_fd()).map_err(|_| ())?;
        Ok(fd)
    })()
    .map_err(|_| CustodyError::vault("Unsafe credential directory"))
}

fn open_private_dir_fd(
    project_root: &ProjectRoot,
    path: impl AsRef<Path>,
) -> Result<(PathBuf, OwnedFd), CustodyError> {
    (|| -> Result<(PathBuf, OwnedFd), ()> {
        let (resolved, parts) = project_relative_parts(project_root, path).map_err(|_| ())?;
        let fd = open_dir_fd_parts(project_root, &parts).map_err(|_| ())?;
        check_private_dir_fd(fd.as_raw_fd()).map_err(|_| ())?;
        Ok((resolved, fd))
    })()
    .map_err(|_| CustodyError::vault("Unsafe credential directory"))
}

fn open_private_subdir_at_raw(parent_fd: RawFd, name: &str) -> Result<OwnedFd, ()> {
    let fd = openat_dir(parent_fd, OsStr::new(name), true).map_err(|_| ())?;
    check_private_dir_fd(fd.as_raw_fd()).map_err(|_| ())?;
    Ok(fd)
}

fn open_private_subdir_at(parent_fd: RawFd, name: &str) -> Result<OwnedFd, CustodyError> {
    open_private_subdir_at_raw(parent_fd, name)
        .map_err(|_| CustodyError::vault("Unsafe credential directory"))
}

fn parse_canonical_object(data: &[u8]) -> Result<BTreeMap<String, JsonValue>, CustodyError> {
    let obj = parse_record_json(data)?;
    if obj.as_object().is_none() || encode_canonical_json(&obj)? != data {
        return Err(CustodyError::vault("Invalid credential material"));
    }
    match obj {
        JsonValue::Object(map) => Ok(map),
        _ => Err(CustodyError::vault("Invalid credential material")),
    }
}

fn write_cred_file_at(dir_fd: RawFd, name: &str, data: &[u8]) -> Result<(), CustodyError> {
    write_private_at(dir_fd, OsStr::new(name), data, true)
        .map_err(|_| CustodyError::vault("Credential write failed"))
}

#[cfg(test)]
pub(crate) fn write_cred_file(
    project_root: &ProjectRoot,
    path: impl AsRef<Path>,
    data: &[u8],
) -> Result<(), CustodyError> {
    let (dir_fd, name) = open_parent_dir_fd(project_root, path)
        .map_err(|_| CustodyError::vault("Credential write failed"))?;
    write_cred_file_at(dir_fd.as_raw_fd(), &name.to_string_lossy(), data)
}

fn sync_dir_fd(fd: RawFd) -> Result<(), CustodyError> {
    fsync(fd).map_err(|_| CustodyError::vault("Credential durability failed"))
}

pub(crate) fn profile_summary(gen_id: &str, key_count: usize) -> JsonValue {
    json_obj! {
        "generationId" => JsonValue::String(gen_id.to_string()),
        "keyCount" => JsonValue::int_usize(key_count),
        "mode" => JsonValue::String("profile".to_string()),
    }
}

fn encode_selector(gen_id: &str, encoded_generation: &[u8]) -> Result<Vec<u8>, CustodyError> {
    let sel = json_obj! {
        "generationHash" => JsonValue::String(sha256_hex(encoded_generation)),
        "generationId" => JsonValue::String(gen_id.to_string()),
        "version" => JsonValue::int_u64(1),
    };
    encode_canonical_json(&sel)
}

fn sync_key(
    project_root: &ProjectRoot,
    path: impl AsRef<Path>,
    expected: &[u8; 32],
) -> Result<(), CustodyError> {
    let _ = read_key_file(
        project_root,
        path,
        true,
        Some(expected),
        "Credential durability failed",
    )?;
    Ok(())
}

fn entry_present_at(dir_fd: RawFd, name: &str) -> Result<bool, CustodyError> {
    entry_exists_at(dir_fd, OsStr::new(name))
        .map_err(|_| CustodyError::vault("Credential material unavailable"))
}

fn require_managed_marker_at(root_fd: RawFd) -> Result<(), CustodyError> {
    let marker = read_private_at(root_fd, OsStr::new(MANAGED), 64)
        .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
    if marker != MARKER {
        return Err(CustodyError::vault("Invalid managed vault marker"));
    }
    Ok(())
}

struct ParsedSelector {
    generation_id: String,
    generation_hash: String,
    bytes: Vec<u8>,
}

fn read_selector_at(root_fd: RawFd) -> Result<Option<ParsedSelector>, CustodyError> {
    let encoded = match read_private_at(root_fd, OsStr::new(SELECTOR), 4096) {
        Ok(bytes) => bytes,
        Err(PrivateFileError::NotFound) => return Ok(None),
        Err(_) => {
            return Err(CustodyError::vault(
                "Credential material unavailable or unsafe",
            ))
        }
    };
    require_managed_marker_at(root_fd)?;

    let obj = parse_canonical_object(&encoded)?;
    if !has_exact_keys(&obj, &["generationHash", "generationId", "version"])
        || !obj.get("version").is_some_and(|v| v.is_int_eq("1"))
    {
        return Err(CustodyError::vault("Invalid credential selector"));
    }
    let generation_id = obj
        .get("generationId")
        .and_then(JsonValue::as_str)
        .filter(|s| is_valid_gen_id(s))
        .ok_or(CustodyError::vault("Invalid credential selector"))?
        .to_string();
    let generation_hash = obj
        .get("generationHash")
        .and_then(JsonValue::as_str)
        .filter(|s| is_valid_hash(s))
        .ok_or(CustodyError::vault("Invalid credential selector"))?
        .to_string();
    Ok(Some(ParsedSelector {
        generation_id,
        generation_hash,
        bytes: encoded,
    }))
}

#[cfg(test)]
fn read_selector(
    project_root: &ProjectRoot,
    root: &Path,
) -> Result<Option<ParsedSelector>, CustodyError> {
    let root_fd = match open_dir_fd(project_root, root) {
        Ok(fd) => fd,
        Err(PrivateFileError::NotFound) => return Ok(None),
        Err(_) => return Err(CustodyError::vault("Credential material unavailable")),
    };
    read_selector_at(root_fd.as_raw_fd())
}

fn open_generation_dir_at(root_fd: RawFd, generation_id: &str) -> Result<OwnedFd, CustodyError> {
    if !is_valid_gen_id(generation_id) {
        return Err(CustodyError::vault("Invalid credential generation"));
    }
    let generations_dir_fd = open_private_subdir_at(root_fd, GENERATIONS)?;
    open_private_subdir_at(generations_dir_fd.as_raw_fd(), generation_id)
}

fn history_aad(value: &BTreeMap<String, JsonValue>) -> Result<Vec<u8>, CustodyError> {
    // Keys in strict canonical lexicographic order.
    const AAD_KEYS: [&str; 4] = ["generationId", "keyIds", "manifestHash", "version"];
    let mut aad = Vec::with_capacity(256);
    aad.extend_from_slice(b"ava-custody-history:v1\0{");
    for (i, k) in AAD_KEYS.iter().enumerate() {
        if i > 0 {
            aad.push(b',');
        }
        aad.push(b'"');
        aad.extend_from_slice(k.as_bytes());
        aad.extend_from_slice(b"\":");
        let v = value
            .get(*k)
            .ok_or(CustodyError::vault("Invalid credential profile"))?;
        append_canonical_json(v, &mut aad)
            .map_err(|_| CustodyError::vault("Invalid JSON value"))?;
    }
    aad.push(b'}');
    Ok(aad)
}

fn validate_portable_map(
    obj: &BTreeMap<String, JsonValue>,
    active: &KeyBytes,
    expect_active_key_file: bool,
) -> Result<Vec<KeyBytes>, CustodyError> {
    let key_ids = (|| -> Result<Vec<&str>, ()> {
        if !has_exact_keys_with_extra(
            obj,
            &PORTABLE_FIELDS,
            expect_active_key_file.then_some("activeKeyFile"),
        ) || !obj.get("version").is_some_and(|v| v.is_int_eq("1"))
            || !obj
                .get("generationId")
                .and_then(JsonValue::as_str)
                .is_some_and(is_valid_gen_id)
            || !obj
                .get("manifestHash")
                .and_then(JsonValue::as_str)
                .is_some_and(is_valid_hash)
        {
            return Err(());
        }
        let key_ids_arr = obj.get("keyIds").and_then(JsonValue::as_array).ok_or(())?;
        if key_ids_arr.is_empty() || key_ids_arr.len() > MAX_KEYS {
            return Err(());
        }
        let mut key_ids: Vec<&str> = Vec::with_capacity(key_ids_arr.len());
        let mut seen = HashSet::with_capacity(key_ids_arr.len());
        for item in key_ids_arr {
            let s = item.as_str().ok_or(())?;
            if !is_valid_hash(s) || !seen.insert(s) {
                return Err(());
            }
            key_ids.push(s);
        }
        if key_ids[0] != key_id(active) {
            return Err(());
        }
        Ok(key_ids)
    })()
    .map_err(|()| CustodyError::vault("Invalid credential profile"))?;

    let (nonce, sealed) = (|| -> Result<([u8; 12], Vec<u8>), ()> {
        let nonce_str = obj.get("nonce").and_then(JsonValue::as_str).ok_or(())?;
        let sealed_str = obj
            .get("sealedHistory")
            .and_then(JsonValue::as_str)
            .ok_or(())?;
        let nonce = b64_decode_array::<12>(nonce_str).map_err(|_| ())?;
        let sealed = b64_decode(sealed_str, None, Some(4096)).map_err(|_| ())?;
        Ok((nonce, sealed))
    })()
    .map_err(|()| CustodyError::vault("Invalid sealed credential history"))?;
    if sealed.len() != 16 + 32 * (key_ids.len() - 1) {
        return Err(CustodyError::vault("Invalid credential history size"));
    }
    let aad = history_aad(obj)?;
    let cipher = Aes256Gcm::new((&**active).into());
    let mut history = Zeroizing::new(sealed);
    cipher
        .decrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut *history)
        .map_err(|_| CustodyError::vault("Credential authentication failed"))?;
    debug_assert_eq!(history.len(), 32 * (key_ids.len() - 1));

    let mut keys = Vec::with_capacity(key_ids.len());
    keys.push(active.clone());
    let (history_keys, _) = history.as_chunks::<32>();
    for (chunk, expected_id) in history_keys.iter().zip(key_ids.iter().skip(1)) {
        let key = Zeroizing::new(*chunk);
        if key_id(&key) != *expected_id {
            return Err(CustodyError::vault("Credential history mismatch"));
        }
        keys.push(key);
    }
    Ok(keys)
}

fn validate_portable(value: &JsonValue, active: &KeyBytes) -> Result<Vec<KeyBytes>, CustodyError> {
    let obj = value
        .as_object()
        .ok_or(CustodyError::vault("Invalid credential profile"))?;
    validate_portable_map(obj, active, false)
}

struct LoadedGeneration {
    generation: JsonValue,
    active_key_file: String,
    manifest_hash: String,
    encoded: Vec<u8>,
    keys: Vec<KeyBytes>,
}

fn load_generation_from_dir(
    project_root: &ProjectRoot,
    generation_dir_fd: RawFd,
    generation_id: &str,
    expected_hash: Option<&str>,
) -> Result<LoadedGeneration, CustodyError> {
    let encoded = read_private_at(generation_dir_fd, OsStr::new("generation.json"), 16384)
        .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
    if let Some(exp) = expected_hash {
        if sha256_hex(&encoded) != exp {
            return Err(CustodyError::vault("Credential generation mismatch"));
        }
    }
    let obj = parse_canonical_object(&encoded)?;
    if !has_exact_keys_with_extra(&obj, &PORTABLE_FIELDS, Some("activeKeyFile"))
        || obj.get("generationId").and_then(JsonValue::as_str) != Some(generation_id)
    {
        return Err(CustodyError::vault("Invalid credential generation"));
    }
    let active_key_str = obj
        .get("activeKeyFile")
        .and_then(JsonValue::as_str)
        .ok_or(CustodyError::vault("Invalid credential generation"))?;
    let active_path = Path::new(active_key_str);
    if active_path.is_absolute()
        || active_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CustodyError::vault("Invalid credential file reference"));
    }
    let active = read_key_file(
        project_root,
        active_path,
        false,
        None,
        "Invalid private credential file",
    )?;
    let keys = validate_portable_map(&obj, &active, true)?;
    let manifest_hash = obj
        .get("manifestHash")
        .and_then(JsonValue::as_str)
        .ok_or(CustodyError::vault("Invalid credential profile"))?
        .to_string();
    let active_key_file = active_key_str.to_string();
    Ok(LoadedGeneration {
        generation: JsonValue::Object(obj),
        active_key_file,
        manifest_hash,
        encoded,
        keys,
    })
}

fn load_generation_at(
    project_root: &ProjectRoot,
    root_fd: RawFd,
    generation_id: &str,
    expected_hash: Option<&str>,
) -> Result<LoadedGeneration, CustodyError> {
    let generation_dir_fd = open_generation_dir_at(root_fd, generation_id)?;
    load_generation_from_dir(
        project_root,
        generation_dir_fd.as_raw_fd(),
        generation_id,
        expected_hash,
    )
}

struct LoadedManifest {
    baseline: JsonValue,
    expected_receipts: JsonValue,
    inventory: JsonValue,
}

fn load_manifest_from_dir(
    generation_dir_fd: RawFd,
    expected_hash: &str,
) -> Result<LoadedManifest, CustodyError> {
    let manifest_bytes = read_private_at(
        generation_dir_fd,
        OsStr::new("manifest.json"),
        64 * 1024 * 1024,
    )
    .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
    if sha256_hex(&manifest_bytes) != expected_hash {
        return Err(CustodyError::vault("Credential preparation mismatch"));
    }
    let JsonValue::Object(mut obj) = parse_record_json(&manifest_bytes)? else {
        return Err(CustodyError::vault("Invalid credential preparation"));
    };
    if !has_exact_keys(
        &obj,
        &["baseline", "expectedReceipts", "inventory", "version"],
    ) || !obj.get("version").is_some_and(|v| v.is_int_eq("1"))
    {
        return Err(CustodyError::vault("Invalid credential preparation"));
    }
    let inventory = obj
        .remove("inventory")
        .filter(|v| v.as_object().is_some())
        .ok_or(CustodyError::vault("Invalid credential preparation"))?;
    let baseline = obj
        .remove("baseline")
        .ok_or(CustodyError::vault("Invalid credential preparation"))?;
    let expected_receipts = obj
        .remove("expectedReceipts")
        .ok_or(CustodyError::vault("Invalid credential preparation"))?;
    Ok(LoadedManifest {
        baseline,
        expected_receipts,
        inventory,
    })
}

#[derive(Clone)]
pub struct CredentialState {
    project_root: ProjectRoot,
    root: PathBuf,
    pub generation_id: String,
    pub selector_bytes: Vec<u8>,
    pub generation: JsonValue,
    encoded: Vec<u8>,
    active_path: PathBuf,
    pub keys: Vec<KeyBytes>,
}

impl CredentialState {
    pub fn validate(&self, dir_fd: Option<RawFd>) -> Result<(), CustodyError> {
        if !is_valid_gen_id(&self.generation_id) {
            return Err(CustodyError::vault(
                "Invalid credential generation identifier",
            ));
        }

        let (owned_fd, root_raw) = match dir_fd {
            Some(fd) => (None, fd),
            None => {
                let fd = open_private_resolved_dir_fd(&self.project_root, &self.root)?;
                let raw = fd.as_raw_fd();
                (Some(fd), raw)
            }
        };

        require_managed_marker_at(root_raw)?;

        let selector_data = read_private_at(root_raw, OsStr::new(SELECTOR), 4096)
            .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
        if !ct_eq(&selector_data, &self.selector_bytes) {
            return Err(CustodyError::vault(
                "Selected credential generation changed",
            ));
        }

        let generation_dir_fd = open_generation_dir_at(root_raw, &self.generation_id)?;
        let gen_data = read_private_at(
            generation_dir_fd.as_raw_fd(),
            OsStr::new("generation.json"),
            16384,
        )
        .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
        if !ct_eq(&gen_data, &self.encoded) {
            return Err(CustodyError::vault(
                "Selected credential generation changed",
            ));
        }
        drop(generation_dir_fd);
        drop(owned_fd);

        let current_key = read_key_file(
            &self.project_root,
            &self.active_path,
            false,
            None,
            "Invalid private credential file",
        )?;
        let active_key = self
            .keys
            .first()
            .ok_or(CustodyError::vault("Invalid credential profile"))?;
        if !ct_eq(&*current_key, &**active_key) {
            return Err(CustodyError::vault(
                "Selected credential generation changed",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum CredentialSource<'a> {
    MasterKeyFile(&'a Path),
    CredentialProfileFile(&'a Path),
}

fn open_profile_vault_at(
    project_root: &ProjectRoot,
    root: &Path,
    root_fd: RawFd,
    selector: ParsedSelector,
    authorizer: AuthorizerFn,
) -> Result<Vault, CustodyError> {
    let loaded = load_generation_at(
        project_root,
        root_fd,
        &selector.generation_id,
        Some(&selector.generation_hash),
    )?;
    let active_key = loaded
        .keys
        .first()
        .ok_or(CustodyError::vault("Invalid credential profile"))?
        .clone();
    let state = CredentialState {
        project_root: project_root.clone(),
        root: root.to_path_buf(),
        generation_id: selector.generation_id,
        selector_bytes: selector.bytes,
        generation: loaded.generation,
        encoded: loaded.encoded,
        active_path: PathBuf::from(loaded.active_key_file),
        keys: loaded.keys,
    };
    Vault::new_internal(root, &*active_key, authorizer, Some(state), true)
}

pub fn open_vault(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
    authorizer: AuthorizerFn,
    credential: Option<CredentialSource<'_>>,
) -> Result<Vault, CustodyError> {
    let cred = credential.ok_or(CustodyError::vault(
        "Exactly one custody credential is required",
    ))?;
    let root = confined_path(project_root, root)?;
    match cred {
        CredentialSource::MasterKeyFile(key_file) => {
            let key = read_key_file(
                project_root,
                key_file,
                false,
                None,
                "Invalid private credential file",
            )?;
            Vault::new(&root, &*key, authorizer)
        }
        CredentialSource::CredentialProfileFile(profile_file) => {
            if confined_path(project_root, profile_file)? != root.join(SELECTOR) {
                return Err(CustodyError::vault(
                    "Credential profile must be the vault selector",
                ));
            }
            let root_fd = open_private_resolved_dir_fd(project_root, &root)?;
            let selector = read_selector_at(root_fd.as_raw_fd())?
                .ok_or(CustodyError::vault("Credential profile unavailable"))?;
            open_profile_vault_at(
                project_root,
                &root,
                root_fd.as_raw_fd(),
                selector,
                authorizer,
            )
        }
    }
}

enum InventoryCheck<'a> {
    Vault(&'a Vault),
    RequireUnselected,
}

fn check_inventory_temp_entry_at(dir_fd: RawFd, name: &str) -> Result<bool, CustodyError> {
    if is_valid_temp_name(name, ".ava-selector-") || is_valid_temp_name(name, ".ava-managed-") {
        let _ = read_private_at(dir_fd, OsStr::new(name), 4096)
            .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
        return Ok(true);
    }
    if is_valid_temp_name(name, ".ava-record-") {
        let fd = openat_file_ro(dir_fd, OsStr::new(name))
            .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
        let info = fstat(fd.as_raw_fd())
            .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
        if !is_mode_reg_0600_unique(&info)
            || info.st_size < 0
            || (info.st_size as u64) > (MAX_RECORD_BYTES as u64)
        {
            return Err(CustodyError::vault(
                "Credential material unavailable or unsafe",
            ));
        }
        return Ok(true);
    }
    Ok(false)
}

fn list_inventory_record_names_at(dir_fd: RawFd) -> Result<Vec<String>, CustodyError> {
    let names =
        readdir_fd(dir_fd).map_err(|_| CustodyError::vault("Vault inventory unavailable"))?;
    let mut records = Vec::with_capacity(names.len());
    for name in names {
        if name == SELECTOR || name == GENERATIONS || name == MANAGED {
            continue;
        }
        if check_inventory_temp_entry_at(dir_fd, &name)? {
            continue;
        }
        if !is_valid_record_name(&name) {
            return Err(CustodyError::vault("Unexpected vault inventory entry"));
        }
        records.push(name);
    }
    Ok(records)
}

#[inline]
fn resource_id_buf(record_name: &str) -> [u8; 66] {
    let mut buf = [0u8; 66];
    buf[0] = b'0';
    buf[1] = b'x';
    buf[2..].copy_from_slice(&record_name.as_bytes()[..64]);
    buf
}

fn verify_inventory_at(
    check: InventoryCheck<'_>,
    dir_fd: RawFd,
    keys: &[KeyBytes],
    expected_receipts: &JsonValue,
) -> Result<BTreeMap<String, JsonValue>, CustodyError> {
    match check {
        InventoryCheck::Vault(vault) => vault.check_credentials(Some(dir_fd))?,
        InventoryCheck::RequireUnselected => {
            if read_selector_at(dir_fd)?.is_some() {
                return Err(CustodyError::vault("Credential baseline changed"));
            }
        }
    }

    let expected_arr = expected_receipts.as_array().ok_or(CustodyError::vault(
        "Expected receipts must be a complete list",
    ))?;
    let mut expected: BTreeMap<&str, &JsonValue> = BTreeMap::new();
    for receipt in expected_arr {
        let obj = receipt
            .as_object()
            .ok_or(CustodyError::vault("Invalid expected receipt"))?;
        if !has_exact_keys(obj, &RECEIPT_FIELDS) {
            return Err(CustodyError::vault("Invalid expected receipt"));
        }
        let resource = obj
            .get("resourceId")
            .and_then(JsonValue::as_str)
            .ok_or(CustodyError::vault("Invalid expected receipt"))?;
        if expected.insert(resource, receipt).is_some() {
            return Err(CustodyError::vault("Duplicate expected receipt"));
        }
    }

    let record_names = list_inventory_record_names_at(dir_fd)?;
    let mut inventory: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut key_cache = KeyScheduleCache::new(keys);
    for name in record_names {
        let res_buf = resource_id_buf(&name);
        let resource = std::str::from_utf8(&res_buf).unwrap();
        let (encoded, decoded) = Vault::load_decoded_at(dir_fd, resource)?;
        let digest_0x_buf = sha256_hex_0x_buf(&encoded);
        let digest_0x = std::str::from_utf8(&digest_0x_buf).unwrap();
        if let Some(exp) = expected.get(resource) {
            if !decoded.matches_receipt(exp, digest_0x) {
                return Err(CustodyError::vault("Expected receipt mismatch"));
            }
        }
        let _dek = Vault::verify_record_cached(decoded, &mut key_cache)?;
        inventory.insert(
            resource.to_string(),
            JsonValue::String(digest_0x[2..].to_string()),
        );
    }
    drop(key_cache);
    for &req_res in expected.keys() {
        if !inventory.contains_key(req_res) {
            return Err(CustodyError::vault("Expected receipt unavailable"));
        }
    }
    Ok(inventory)
}

/// Check an inventory whose records were already authenticated. The caller holds
/// `LOCK_EX` continuously from that authentication through this check.
///
/// Confirm that the selector is absent, temporary entries are safe, and the set of
/// resources and their SHA-256 digests match `expected_inventory`. Each record must still
/// meet the `read_private_at` requirements, including `0o600`, one link, and the size limit.
fn verify_inventory_hashes_unchanged_at(
    dir_fd: RawFd,
    expected_inventory: &BTreeMap<String, JsonValue>,
) -> Result<(), CustodyError> {
    if read_selector_at(dir_fd)?.is_some() {
        return Err(CustodyError::vault("Credential baseline changed"));
    }
    let record_names = list_inventory_record_names_at(dir_fd)?;
    let mut seen: HashSet<&str> = HashSet::with_capacity(expected_inventory.len());
    for name in record_names {
        let res_buf = resource_id_buf(&name);
        let resource = std::str::from_utf8(&res_buf).unwrap();
        let encoded =
            read_private_at(dir_fd, OsStr::new(&name), MAX_RECORD_BYTES).map_err(|e| match e {
                PrivateFileError::TooLarge => CustodyError::vault("Encrypted record too large"),
                _ => CustodyError::vault("Encrypted record unavailable or unsafe"),
            })?;
        let Some((key, expected_hash)) = expected_inventory.get_key_value(resource) else {
            return Err(CustodyError::vault("Vault inventory changed"));
        };
        if expected_hash.as_str() != Some(sha256_hex(&encoded).as_str()) {
            return Err(CustodyError::vault("Vault inventory changed"));
        }
        seen.insert(key.as_str());
    }
    if seen.len() != expected_inventory.len() {
        return Err(CustodyError::vault("Vault inventory changed"));
    }
    Ok(())
}

fn mkdir_0700_with_identity_at(
    parent_fd: RawFd,
    name: &str,
) -> Result<(OwnedFd, (libc::dev_t, libc::ino_t)), CustodyError> {
    let os_name = OsStr::new(name);
    mkdirat(parent_fd, os_name, 0o700)
        .map_err(|_| CustodyError::vault("Cannot create credential generation"))?;
    let mut identity: Option<(libc::dev_t, libc::ino_t)> = None;
    let res = (|| -> Result<(OwnedFd, (libc::dev_t, libc::ino_t)), ()> {
        let child_fd = openat_dir(parent_fd, os_name, true).map_err(|_| ())?;
        let initial = fstat(child_fd.as_raw_fd()).map_err(|_| ())?;
        identity = Some((initial.st_dev, initial.st_ino));
        fchmod(child_fd.as_raw_fd(), 0o700).map_err(|_| ())?;
        let info = fstat(child_fd.as_raw_fd()).map_err(|_| ())?;
        if !is_mode_dir_0700(&info) {
            return Err(());
        }
        Ok((child_fd, (info.st_dev, info.st_ino)))
    })();
    match res {
        Ok(pair) => Ok(pair),
        Err(()) => {
            if let Some((dev, ino)) = identity {
                unlink_if_same_dir_at(parent_fd, os_name, dev, ino, true);
            } else {
                let _ = unlinkat(parent_fd, os_name, true);
                let _ = fsync(parent_fd);
            }
            Err(CustodyError::vault("Cannot create credential generation"))
        }
    }
}

fn mkdir_0700_at(parent_fd: RawFd, name: &str) -> Result<OwnedFd, CustodyError> {
    mkdir_0700_with_identity_at(parent_fd, name).map(|(fd, _)| fd)
}

fn publish_cred_atomic_at(
    dir_fd: RawFd,
    temp_prefix: &str,
    target: &str,
    data: &[u8],
    check_dir: bool,
    err_msg: &'static str,
) -> Result<(), CustodyError> {
    let temp_name =
        TempName::new::<16>(temp_prefix).map_err(|_| CustodyError::vault("CSPRNG failure"))?;
    let temp_os = temp_name.as_os_str();
    write_cred_file_at(dir_fd, temp_name.as_str(), data)?;

    let mut renamed = false;
    let replace_res = (if check_dir {
        check_private_dir_fd(dir_fd).map_err(|_| io::Error::other("unsafe credential directory"))
    } else {
        Ok(())
    })
    .and_then(|()| {
        renameat(dir_fd, temp_os, dir_fd, OsStr::new(target))?;
        renamed = true;
        fsync(dir_fd)
    });

    if !renamed {
        let _ = unlinkat(dir_fd, temp_os, false);
        let _ = fsync(dir_fd);
    }

    if replace_res.is_err() {
        return Err(CustodyError::vault(err_msg));
    }
    Ok(())
}

fn publish_generation_atomic_at(generation_dir_fd: RawFd, data: &[u8]) -> Result<(), CustodyError> {
    publish_cred_atomic_at(
        generation_dir_fd,
        ".ava-gen-",
        "generation.json",
        data,
        false,
        "Credential write failed",
    )
}

fn publish_managed_atomic_at(root_fd: RawFd) -> Result<(), CustodyError> {
    publish_cred_atomic_at(
        root_fd,
        ".ava-managed-",
        MANAGED,
        MARKER,
        true,
        "Credential durability failed",
    )
}

fn publish_selector_atomic_at(root_fd: RawFd, sel_bytes: &[u8]) -> Result<(), CustodyError> {
    publish_cred_atomic_at(
        root_fd,
        ".ava-selector-",
        SELECTOR,
        sel_bytes,
        true,
        "Credential activation failed; inspect selector",
    )
}

pub fn prepare_rotation(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
    new_master_key_file: impl AsRef<Path>,
    expected_receipts: &JsonValue,
    credential: Option<CredentialSource<'_>>,
) -> Result<JsonValue, CustodyError> {
    let root = confined_path(project_root, root)?;
    let root_lock = match open_dir_fd(project_root, &root) {
        Ok(fd) => {
            check_private_dir_fd(fd.as_raw_fd())
                .map_err(|_| CustodyError::vault("Unsafe credential directory"))?;
            Some(lock_vault_exclusive(fd)?)
        }
        Err(PrivateFileError::NotFound) => None,
        Err(_) => return Err(CustodyError::vault("Unsafe credential directory")),
    };
    let vault = open_vault(project_root, &root, deny_all(), credential)?;
    let root_lock = match root_lock {
        Some(lock) => lock,
        None => {
            let fd = open_private_resolved_dir_fd(project_root, &root)?;
            lock_vault_exclusive(fd)?
        }
    };
    let old_keys = vault.key_ring_slice();
    let active_path = confined_path(project_root, new_master_key_file)?;
    let new_key = read_key_file(
        project_root,
        &active_path,
        true,
        None,
        "Invalid private credential file",
    )?;
    if old_keys.iter().any(|old| ct_eq(&*new_key, &**old)) || old_keys.len() >= MAX_KEYS {
        return Err(CustodyError::vault(
            "Reused key or credential capacity exceeded",
        ));
    }
    let mut keys = Vec::with_capacity(old_keys.len() + 1);
    keys.push(new_key.clone());
    keys.extend(old_keys.iter().cloned());

    let root_raw = root_lock.as_raw_fd();
    let inventory = verify_inventory_at(
        InventoryCheck::Vault(&vault),
        root_raw,
        old_keys,
        expected_receipts,
    )?;
    let selector_bytes = match vault.credential_state() {
        Some(st) => Some(st.selector_bytes.clone()),
        None => read_selector_at(root_raw)?.map(|sel| sel.bytes),
    };

    // Write the manifest in sorted key order (`baseline`, `expectedReceipts`, `inventory`,
    // `version`) while borrowing the receipts and inventory.
    let record_count = inventory.len();
    let inventory_val = JsonValue::Object(inventory);
    let mut manifest_bytes = Vec::with_capacity(256);
    manifest_bytes.extend_from_slice(b"{\"baseline\":");
    match selector_bytes {
        Some(ref b) => {
            manifest_bytes.push(b'"');
            manifest_bytes.extend_from_slice(sha256_hex(b).as_bytes());
            manifest_bytes.push(b'"');
        }
        None => manifest_bytes.extend_from_slice(b"null"),
    }
    manifest_bytes.extend_from_slice(b",\"expectedReceipts\":");
    append_canonical_json(expected_receipts, &mut manifest_bytes)
        .map_err(|_| CustodyError::vault("Invalid JSON value"))?;
    manifest_bytes.extend_from_slice(b",\"inventory\":");
    append_canonical_json(&inventory_val, &mut manifest_bytes)
        .map_err(|_| CustodyError::vault("Invalid JSON value"))?;
    drop(inventory_val);
    manifest_bytes.extend_from_slice(b",\"version\":1}");

    let generation_id =
        hex_encode(&random_bytes::<16>().map_err(|_| CustodyError::vault("CSPRNG failure"))?);
    let rel_active = relative_path_string(project_root, &active_path)
        .map_err(|_| CustodyError::vault("Invalid custody path"))?;
    let nonce = random_bytes::<12>().map_err(|_| CustodyError::vault("CSPRNG failure"))?;
    let mut portable_map = BTreeMap::new();
    portable_map.insert(
        "generationId".to_string(),
        JsonValue::String(generation_id.clone()),
    );
    portable_map.insert(
        "keyIds".to_string(),
        JsonValue::Array(keys.iter().map(|k| JsonValue::String(key_id(k))).collect()),
    );
    portable_map.insert(
        "manifestHash".to_string(),
        JsonValue::String(sha256_hex(&manifest_bytes)),
    );
    portable_map.insert("nonce".to_string(), JsonValue::String(b64_encode(&nonce)));
    portable_map.insert("version".to_string(), JsonValue::int_u64(1));

    let mut sealed = Zeroizing::new(Vec::with_capacity(old_keys.len() * 32 + 16));
    for k in old_keys {
        sealed.extend_from_slice(&**k);
    }
    let aad = history_aad(&portable_map)?;
    let cipher = Aes256Gcm::new((&*new_key).into());
    cipher
        .encrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut *sealed)
        .map_err(|_| CustodyError::vault("Credential encryption failed"))?;
    portable_map.insert(
        "sealedHistory".to_string(),
        JsonValue::String(b64_encode(&sealed)),
    );

    let mut gen_map = portable_map;
    gen_map.insert("activeKeyFile".to_string(), JsonValue::String(rel_active));
    let generation_bytes = encode_canonical_json(&JsonValue::Object(gen_map))?;

    check_private_dir_fd(root_raw)
        .map_err(|_| CustodyError::vault("Unsafe credential directory"))?;
    let mut created_generations_identity: Option<(libc::dev_t, libc::ino_t)> = None;
    let generations_dir_fd = if !entry_present_at(root_raw, GENERATIONS)? {
        let (fd, identity) = mkdir_0700_with_identity_at(root_raw, GENERATIONS)?;
        if let Err(err) = sync_dir_fd(root_raw) {
            drop(fd);
            unlink_if_same_dir_at(root_raw, OsStr::new(GENERATIONS), identity.0, identity.1, true);
            return Err(err);
        }
        created_generations_identity = Some(identity);
        fd
    } else {
        open_private_subdir_at(root_raw, GENERATIONS)?
    };
    let mut generation_dir: Option<(OwnedFd, (libc::dev_t, libc::ino_t))> = None;
    let stage_res = (|| -> Result<(), CustodyError> {
        let (gen_fd, gen_identity) =
            mkdir_0700_with_identity_at(generations_dir_fd.as_raw_fd(), &generation_id)?;
        let gen_raw = gen_fd.as_raw_fd();
        generation_dir = Some((gen_fd, gen_identity));
        write_cred_file_at(gen_raw, "manifest.json", &manifest_bytes)?;
        publish_generation_atomic_at(gen_raw, &generation_bytes)?;
        sync_dir_fd(generations_dir_fd.as_raw_fd())
    })();
    if let Err(err) = stage_res {
        if let Some((gen_fd, (gen_dev, gen_ino))) = generation_dir.take() {
            if let Ok(entries) = readdir_fd(gen_fd.as_raw_fd()) {
                for entry in entries {
                    if entry == "manifest.json"
                        || entry == "generation.json"
                        || is_valid_temp_name(&entry, ".ava-gen-")
                    {
                        let _ = unlinkat(gen_fd.as_raw_fd(), OsStr::new(&entry), false);
                    }
                }
            } else {
                let _ = unlinkat(gen_fd.as_raw_fd(), OsStr::new("manifest.json"), false);
                let _ = unlinkat(gen_fd.as_raw_fd(), OsStr::new("generation.json"), false);
            }
            let _ = fsync(gen_fd.as_raw_fd());
            drop(gen_fd);
            unlink_if_same_dir_at(
                generations_dir_fd.as_raw_fd(),
                OsStr::new(&generation_id),
                gen_dev,
                gen_ino,
                true,
            );
        }
        drop(generations_dir_fd);
        if let Some((gens_dev, gens_ino)) = created_generations_identity {
            unlink_if_same_dir_at(root_raw, OsStr::new(GENERATIONS), gens_dev, gens_ino, true);
        }
        return Err(err);
    }
    drop(generation_dir);
    drop(generations_dir_fd);
    drop(root_lock);

    let expected_receipt_count = expected_receipts
        .as_array()
        .ok_or(CustodyError::vault(
            "Expected receipts must be a complete list",
        ))?
        .len();
    Ok(json_obj! {
        "expectedReceiptCount" => JsonValue::int_usize(expected_receipt_count),
        "generationId" => JsonValue::String(generation_id),
        "keyCount" => JsonValue::int_usize(keys.len()),
        "mode" => JsonValue::String("prepared".to_string()),
        "recordCount" => JsonValue::int_usize(record_count),
    })
}

pub fn activate_rotation(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
    generation_id: &str,
) -> Result<JsonValue, CustodyError> {
    let (root, root_fd) = open_private_dir_fd(project_root, root)?;
    let root_lock = lock_vault_exclusive(root_fd)?;
    let root_raw = root_lock.as_raw_fd();
    let current = read_selector_at(root_raw)?;
    if let Some(ref cur_sel) = current {
        if cur_sel.generation_id == generation_id {
            let loaded = load_generation_at(
                project_root,
                root_raw,
                generation_id,
                Some(&cur_sel.generation_hash),
            )?;
            // Ensure a retry after a post-rename dir fsync failure persists the selector entry.
            sync_dir_fd(root_raw)?;
            return Ok(profile_summary(generation_id, loaded.keys.len()));
        }
    }

    let target_generation_dir_fd = open_generation_dir_at(root_raw, generation_id)?;
    let loaded = load_generation_from_dir(
        project_root,
        target_generation_dir_fd.as_raw_fd(),
        generation_id,
        None,
    )?;
    let manifest =
        load_manifest_from_dir(target_generation_dir_fd.as_raw_fd(), &loaded.manifest_hash)?;
    drop(target_generation_dir_fd);

    let baseline_val = match &current {
        Some(sel) => JsonValue::String(sha256_hex(&sel.bytes)),
        None => JsonValue::Null,
    };
    if manifest.baseline != baseline_val {
        return Err(CustodyError::vault("Credential baseline changed"));
    }

    let actual_inventory = match current {
        None => {
            if loaded.keys.len() != 2 {
                return Err(CustodyError::vault("Invalid credential generation"));
            }
            if entry_present_at(root_raw, MANAGED)? {
                require_managed_marker_at(root_raw)?;
            } else {
                Vault::check_unmanaged_dir(root_raw)?;
            }
            verify_inventory_at(
                InventoryCheck::RequireUnselected,
                root_raw,
                &loaded.keys[1..],
                &manifest.expected_receipts,
            )?
        }
        Some(cur_sel) => {
            let vault =
                open_profile_vault_at(project_root, &root, root_raw, cur_sel, deny_all())?;
            let cur_keys = vault.key_ring_slice();
            if loaded.keys.len() != cur_keys.len() + 1
                || !loaded.keys[1..]
                    .iter()
                    .zip(cur_keys.iter())
                    .all(|(next, cur)| ct_eq(&**next, &**cur))
            {
                return Err(CustodyError::vault("Invalid credential generation"));
            }
            verify_inventory_at(
                InventoryCheck::Vault(&vault),
                root_raw,
                cur_keys,
                &manifest.expected_receipts,
            )?
        }
    };
    if JsonValue::Object(actual_inventory) != manifest.inventory {
        return Err(CustodyError::vault("Vault inventory changed"));
    }

    let active_key = loaded
        .keys
        .first()
        .ok_or(CustodyError::vault("Invalid credential generation"))?;
    sync_key(project_root, &loaded.active_key_file, active_key)?;

    if !entry_present_at(root_raw, MANAGED)? {
        publish_managed_atomic_at(root_raw)?;
    }

    let sel_bytes = encode_selector(generation_id, &loaded.encoded)?;
    publish_selector_atomic_at(root_raw, &sel_bytes)?;

    Ok(profile_summary(generation_id, loaded.keys.len()))
}

fn snapshot_inventory_hashes_at(dir_fd: RawFd) -> Result<JsonValue, CustodyError> {
    let record_names = list_inventory_record_names_at(dir_fd)?;
    let mut inventory: BTreeMap<String, JsonValue> = BTreeMap::new();
    for name in record_names {
        let res_buf = resource_id_buf(&name);
        let resource = std::str::from_utf8(&res_buf).unwrap();
        let encoded =
            read_private_at(dir_fd, OsStr::new(&name), MAX_RECORD_BYTES).map_err(|e| match e {
                PrivateFileError::TooLarge => CustodyError::vault("Encrypted record too large"),
                _ => CustodyError::vault("Encrypted record unavailable or unsafe"),
            })?;
        inventory.insert(
            resource.to_string(),
            JsonValue::String(sha256_hex(&encoded)),
        );
    }
    Ok(JsonValue::Object(inventory))
}

pub fn inspect_credentials(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
) -> Result<JsonValue, CustodyError> {
    let (_, root_fd) = open_private_dir_fd(project_root, root)?;
    let root_lock = lock_vault_shared(root_fd)?;
    let root_raw = root_lock.as_raw_fd();
    let selector = read_selector_at(root_raw)?;
    let Some(sel) = selector else {
        if entry_present_at(root_raw, MANAGED)? {
            require_managed_marker_at(root_raw)?;
            let parent_fd = open_private_subdir_at(root_raw, GENERATIONS)?;
            let mut names = readdir_fd(parent_fd.as_raw_fd())
                .map_err(|_| CustodyError::vault("Credential generations unavailable"))?;
            names.sort();
            let mut candidates: Vec<JsonValue> = Vec::new();
            let mut disk_inventory: Option<Result<JsonValue, ()>> = None;
            for name in names {
                if !is_valid_gen_id(&name) {
                    continue;
                }
                let ok = (|| -> Result<bool, CustodyError> {
                    let generation_dir_fd = open_private_subdir_at(parent_fd.as_raw_fd(), &name)?;
                    let loaded = load_generation_from_dir(
                        project_root,
                        generation_dir_fd.as_raw_fd(),
                        &name,
                        None,
                    )?;
                    let manifest = load_manifest_from_dir(
                        generation_dir_fd.as_raw_fd(),
                        &loaded.manifest_hash,
                    )?;
                    drop(generation_dir_fd);
                    if manifest.baseline != JsonValue::Null || loaded.keys.len() != 2 {
                        return Ok(false);
                    }
                    let current_inv = match disk_inventory.get_or_insert_with(|| {
                        snapshot_inventory_hashes_at(root_raw).map_err(|_| ())
                    }) {
                        Ok(inv) => inv,
                        Err(()) => return Ok(false),
                    };
                    if *current_inv != manifest.inventory {
                        return Ok(false);
                    }
                    let inv = verify_inventory_at(
                        InventoryCheck::RequireUnselected,
                        root_raw,
                        &loaded.keys[1..],
                        &manifest.expected_receipts,
                    )?;
                    Ok(JsonValue::Object(inv) == manifest.inventory)
                })();
                if matches!(ok, Ok(true)) {
                    candidates.push(JsonValue::String(name));
                    if candidates.len() > 128 {
                        return Err(CustodyError::vault(
                            "Too many incomplete activation candidates",
                        ));
                    }
                }
            }
            return Ok(json_obj! {
                "candidateGenerationIds" => JsonValue::Array(candidates),
                "mode" => JsonValue::String("activation_incomplete".to_string()),
            });
        }
        return Ok(json_obj! {
            "mode" => JsonValue::String("legacy".to_string()),
        });
    };

    let loaded = load_generation_at(
        project_root,
        root_raw,
        &sel.generation_id,
        Some(&sel.generation_hash),
    )?;
    Ok(profile_summary(&sel.generation_id, loaded.keys.len()))
}

pub fn portable_profile(vault: &Vault, verified: bool) -> Result<Option<JsonValue>, CustodyError> {
    if !verified {
        vault.check_credentials(None)?;
    }
    let Some(state) = vault.credential_state() else {
        return Ok(None);
    };
    let gen_obj = state
        .generation
        .as_object()
        .ok_or(CustodyError::vault("Invalid credential profile"))?;
    let mut map = BTreeMap::new();
    for k in PORTABLE_FIELDS {
        let val = gen_obj
            .get(k)
            .ok_or(CustodyError::vault("Invalid credential profile"))?;
        map.insert(k.to_string(), val.clone());
    }
    Ok(Some(JsonValue::Object(map)))
}

pub fn authenticate_portable_profile(
    portable: &JsonValue,
    vault: &Vault,
    verified: bool,
) -> Result<(), CustodyError> {
    if !verified {
        vault.check_credentials(None)?;
    }
    let keys = vault.key_ring_slice();
    let obj = portable
        .as_object()
        .ok_or_else(|| CustodyError::vault("Invalid credential profile"))?;
    let key_ids = obj
        .get("keyIds")
        .and_then(|v| v.as_array())
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| CustodyError::vault("Invalid credential profile"))?;
    let first_id = key_ids[0]
        .as_str()
        .ok_or_else(|| CustodyError::vault("Invalid credential profile"))?;
    let active = keys
        .iter()
        .find(|k| key_id(k) == first_id)
        .ok_or_else(|| CustodyError::vault("Archived credential is not retained"))?;
    let archived_keys = validate_portable(portable, active)?;
    for archived in &archived_keys {
        if !keys.iter().any(|retained| ct_eq(&**archived, &**retained)) {
            return Err(CustodyError::vault(
                "Archived credential history is not retained",
            ));
        }
    }
    Ok(())
}

/// Try to remove a newly staged portable generation before publishing `MANAGED`.
/// Open directories with `O_NOFOLLOW`, unlink through those descriptors, and sync the root.
fn rollback_staged_portable_generation_at(root_fd: RawFd, gen_id: &str) {
    if check_private_dir_fd(root_fd).is_err() {
        return;
    }
    if let Ok(generations_dir_fd) = open_private_subdir_at_raw(root_fd, GENERATIONS) {
        if let Ok(generation_dir_fd) =
            open_private_subdir_at_raw(generations_dir_fd.as_raw_fd(), gen_id)
        {
            if let Ok(entries) = readdir_fd(generation_dir_fd.as_raw_fd()) {
                for entry in entries {
                    if entry == "generation.json" || is_valid_temp_name(&entry, ".ava-gen-") {
                        let _ = unlinkat(generation_dir_fd.as_raw_fd(), OsStr::new(&entry), false);
                    }
                }
            } else {
                let _ = unlinkat(
                    generation_dir_fd.as_raw_fd(),
                    OsStr::new("generation.json"),
                    false,
                );
            }
            let _ = fsync(generation_dir_fd.as_raw_fd());
        }
        let _ = unlinkat(generations_dir_fd.as_raw_fd(), OsStr::new(gen_id), true);
        let _ = fsync(generations_dir_fd.as_raw_fd());
    }
    let _ = unlinkat(root_fd, OsStr::new(GENERATIONS), true);
    let _ = fsync(root_fd);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallResumeMode {
    Fresh,
    PreManaged,
    PostManaged,
}

struct StagedPortableState {
    generations_dir_fd: OwnedFd,
    generation_dir_fd: Option<OwnedFd>,
    has_valid_gen_json: bool,
    stale_temp_gens: Vec<String>,
}

/// Verify the staged state before resuming a portable profile install. Set
/// `post_managed` to match whether the `MANAGED` marker has been published.
///
/// A resumable install has no `SELECTOR`, `manifest.json`, foreign generation directory,
/// or extra files. If `generation.json` exists, it must match the expected canonical bytes.
fn inspect_staged_portable_install_at(
    root_fd: RawFd,
    gen_id: &str,
    expected_encoded: &[u8],
    post_managed: bool,
) -> Result<StagedPortableState, CustodyError> {
    if entry_present_at(root_fd, SELECTOR)? {
        return Err(CustodyError::vault("Destination already has credentials"));
    }
    if post_managed {
        require_managed_marker_at(root_fd)?;
    } else if entry_present_at(root_fd, MANAGED)? {
        return Err(CustodyError::vault("Destination already has credentials"));
    }
    (|| -> Result<StagedPortableState, ()> {
        let generations_dir_fd = open_private_subdir_at_raw(root_fd, GENERATIONS)?;
        let gens_entries = readdir_fd(generations_dir_fd.as_raw_fd()).map_err(|_| ())?;
        if gens_entries.is_empty() && !post_managed {
            return Ok(StagedPortableState {
                generations_dir_fd,
                generation_dir_fd: None,
                has_valid_gen_json: false,
                stale_temp_gens: Vec::new(),
            });
        }
        if gens_entries.len() != 1 || gens_entries[0] != gen_id {
            return Err(());
        }
        let generation_dir_fd = open_private_subdir_at_raw(generations_dir_fd.as_raw_fd(), gen_id)?;
        let gen_entries = readdir_fd(generation_dir_fd.as_raw_fd()).map_err(|_| ())?;
        let mut has_valid_gen_json = false;
        let mut stale_temp_gens = Vec::new();
        for entry in gen_entries {
            if entry == "generation.json" {
                let existing_encoded = read_private_at(
                    generation_dir_fd.as_raw_fd(),
                    OsStr::new("generation.json"),
                    16384,
                )
                .map_err(|_| ())?;
                if !ct_eq(&existing_encoded, expected_encoded) {
                    return Err(());
                }
                has_valid_gen_json = true;
            } else if !post_managed && is_valid_temp_name(&entry, ".ava-gen-") {
                let _ = read_private_at(generation_dir_fd.as_raw_fd(), OsStr::new(&entry), 16384)
                    .map_err(|_| ())?;
                stale_temp_gens.push(entry);
            } else {
                return Err(());
            }
        }
        if post_managed && !has_valid_gen_json {
            return Err(());
        }
        Ok(StagedPortableState {
            generations_dir_fd,
            generation_dir_fd: Some(generation_dir_fd),
            has_valid_gen_json,
            stale_temp_gens,
        })
    })()
    .map_err(|_| CustodyError::vault("Destination already has credentials"))
}

pub fn install_portable_profile(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
    portable: &JsonValue,
    active_key_file: impl AsRef<Path>,
) -> Result<JsonValue, CustodyError> {
    let (_, root_fd) = open_private_dir_fd(project_root, root)?;
    let root_lock = lock_vault_exclusive(root_fd)?;
    let root_raw = root_lock.as_raw_fd();
    let has_selector = entry_present_at(root_raw, SELECTOR)?;
    let has_generations = entry_present_at(root_raw, GENERATIONS)?;
    let has_managed = entry_present_at(root_raw, MANAGED)?;
    let resume_mode = match (has_selector, has_generations, has_managed) {
        (false, false, false) => InstallResumeMode::Fresh,
        (false, true, false) => InstallResumeMode::PreManaged,
        (false, true, true) => {
            require_managed_marker_at(root_raw)?;
            InstallResumeMode::PostManaged
        }
        _ => return Err(CustodyError::vault("Destination already has credentials")),
    };

    let active_path = confined_path(project_root, active_key_file)?;
    let active_key = read_key_file(
        project_root,
        &active_path,
        false,
        None,
        "Invalid private credential file",
    )?;
    let portable_obj = portable
        .as_object()
        .ok_or(CustodyError::vault("Invalid credential profile"))?;
    let keys = validate_portable_map(portable_obj, &active_key, false)?;
    let gen_id = portable_obj
        .get("generationId")
        .and_then(JsonValue::as_str)
        .ok_or(CustodyError::vault("Invalid credential profile"))?
        .to_string();
    let mut gen_map = portable_obj.clone();
    let rel_active = relative_path_string(project_root, &active_path)
        .map_err(|_| CustodyError::vault("Invalid custody path"))?;
    gen_map.insert("activeKeyFile".to_string(), JsonValue::String(rel_active));
    let encoded = encode_canonical_json(&JsonValue::Object(gen_map))?;

    let pre_staged = match resume_mode {
        InstallResumeMode::Fresh => None,
        InstallResumeMode::PreManaged => Some(inspect_staged_portable_install_at(
            root_raw, &gen_id, &encoded, false,
        )?),
        InstallResumeMode::PostManaged => Some(inspect_staged_portable_install_at(
            root_raw, &gen_id, &encoded, true,
        )?),
    };

    let empty_receipts = JsonValue::Array(Vec::new());
    let inventory = verify_inventory_at(
        InventoryCheck::RequireUnselected,
        root_raw,
        &keys,
        &empty_receipts,
    )?;
    let active_synced_key = keys
        .first()
        .ok_or(CustodyError::vault("Invalid credential profile"))?;
    sync_key(project_root, &active_path, active_synced_key)?;

    let sel_bytes = encode_selector(&gen_id, &encoded)?;

    match resume_mode {
        InstallResumeMode::Fresh | InstallResumeMode::PreManaged => {
            let stage_res = (|| -> Result<(), CustodyError> {
                let (generations_dir_fd, generation_dir_fd, has_valid_gen_json, stale_temps) =
                    match pre_staged {
                        None => {
                            let generations_dir_fd = mkdir_0700_at(root_raw, GENERATIONS)?;
                            let generation_dir_fd =
                                mkdir_0700_at(generations_dir_fd.as_raw_fd(), &gen_id)?;
                            (generations_dir_fd, generation_dir_fd, false, Vec::new())
                        }
                        Some(pre) => {
                            let generation_dir_fd = match pre.generation_dir_fd {
                                Some(fd) => fd,
                                None => mkdir_0700_at(pre.generations_dir_fd.as_raw_fd(), &gen_id)?,
                            };
                            (
                                pre.generations_dir_fd,
                                generation_dir_fd,
                                pre.has_valid_gen_json,
                                pre.stale_temp_gens,
                            )
                        }
                    };
                for tmp in &stale_temps {
                    let _ = unlinkat(generation_dir_fd.as_raw_fd(), OsStr::new(tmp), false);
                }
                if !has_valid_gen_json {
                    publish_generation_atomic_at(generation_dir_fd.as_raw_fd(), &encoded)?;
                } else {
                    sync_dir_fd(generation_dir_fd.as_raw_fd())?;
                }
                sync_dir_fd(generations_dir_fd.as_raw_fd())?;
                sync_dir_fd(root_raw)?;
                drop((generation_dir_fd, generations_dir_fd));

                // Check the inventory for mid-install changes before publication.
                // Hash comparison reuses the authentication already performed under `LOCK_EX`.
                verify_inventory_hashes_unchanged_at(root_raw, &inventory)?;
                Ok(())
            })();
            if let Err(err) = stage_res {
                rollback_staged_portable_generation_at(root_raw, &gen_id);
                return Err(err);
            }

            if let Err(err) = publish_managed_atomic_at(root_raw) {
                if !entry_present_at(root_raw, MANAGED).unwrap_or(true) {
                    rollback_staged_portable_generation_at(root_raw, &gen_id);
                }
                return Err(err);
            }
        }
        InstallResumeMode::PostManaged => {
            // Sync the staged directories and recheck inventory hashes before publishing the selector.
            let staged = pre_staged
                .ok_or(CustodyError::vault("Destination already has credentials"))?;
            let gen_dir_fd = staged
                .generation_dir_fd
                .as_ref()
                .ok_or(CustodyError::vault("Destination already has credentials"))?;
            sync_dir_fd(gen_dir_fd.as_raw_fd())?;
            sync_dir_fd(staged.generations_dir_fd.as_raw_fd())?;
            sync_dir_fd(root_raw)?;
            drop(staged);
            verify_inventory_hashes_unchanged_at(root_raw, &inventory)?;
        }
    }

    publish_selector_atomic_at(root_raw, &sel_bytes)?;

    Ok(profile_summary(&gen_id, keys.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn ancestor_symlink_to_nonexistent_target_fails_closed() {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ava-cred-symlink-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&base).unwrap();

        // The ancestor symlink points to a nonexistent target inside the project root.
        let dangling_ancestor = base.join("dangling-dir");
        symlink(base.join("does-not-exist"), &dangling_ancestor).unwrap();
        let nested_vault = dangling_ancestor.join("vault");

        assert!(
            read_selector(&root, &nested_vault).is_err(),
            "read_selector must fail closed on ELOOP from dangling ancestor symlink"
        );
        assert!(inspect_credentials(&root, &nested_vault).is_err());
        assert!(activate_rotation(&root, &nested_vault, &"0".repeat(32)).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fail_closed_on_malformed_credential_state_and_non_ascii_record_names() {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ava-cred-malformed-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&base).unwrap();
        let vault_dir = base.join("vault");
        fs::create_dir_all(&vault_dir).unwrap();
        fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Multi-byte UTF-8 69-byte filename ending in ".json" must not panic.
        let non_ascii_69 = format!("{}é.json", "a".repeat(62));
        assert_eq!(non_ascii_69.len(), 69);
        assert!(!is_valid_record_name(&non_ascii_69));

        // Non-object or incomplete CredentialState.generation fails closed in portable_profile.
        let key = [0x42u8; 32];
        for bad_generation in [JsonValue::Null, json_obj! { "version" => JsonValue::int_u64(1) }] {
            let state = CredentialState {
                project_root: root.clone(),
                root: vault_dir.clone(),
                generation_id: "0".repeat(32),
                selector_bytes: Vec::new(),
                generation: bad_generation,
                encoded: Vec::new(),
                active_path: PathBuf::from("key.bin"),
                keys: vec![Zeroizing::new(key)],
            };
            let vault = Vault::new_internal(&vault_dir, &key, deny_all(), Some(state), true).unwrap();
            assert_eq!(
                portable_profile(&vault, true).unwrap_err(),
                CustodyError::vault("Invalid credential profile")
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
}
