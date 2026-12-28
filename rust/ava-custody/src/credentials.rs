//! Credential generations and sealed key history for rotation while the service is stopped.
//!
//! Active and historical keys are zeroized on drop. Filesystem access follows each path
//! component through an open directory descriptor using `O_NOFOLLOW`.

use crate::json::{
    append_canonical_json, has_exact_keys, has_exact_keys_with_extra, json_obj, JsonValue,
};
use crate::private_files::{
    b64_decode, b64_decode_array, b64_encode, check_private_dir_fd, create_dir_0700_excl_at,
    ct_eq, entry_exists_at, fstat, fsync, hex_encode, is_lower_hex_len, is_mode_reg_0600_unique,
    open_dir_fd, open_dir_fd_parts, open_parent_dir_fd, openat_dir, openat_file_ro,
    project_file_path, project_path, project_relative_parts, random_bytes, read_fd_once,
    read_private_at, readdir_fd,
    relative_path_string, renameat, sha256_hex, sha256_hex_0x_buf, sha256_hex_scrubbed,
    unlink_if_same_dir_at, unlink_if_same_reg_at, unlinkat, write_private_with_identity_at,
    DirFlock, Hex32Buf, OwnedFd, PrivateFileError, ProjectRoot, TempName, RECEIPT_FIELDS,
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

fn confined_file_path(
    project_root: &ProjectRoot,
    value: impl AsRef<Path>,
) -> Result<PathBuf, CustodyError> {
    project_file_path(project_root, value).map_err(|_| CustodyError::vault("Invalid custody path"))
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
    open_private_dir_fd(project_root, resolved).map(|(_, fd)| fd)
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
    match obj {
        JsonValue::Object(_) if encode_canonical_json(&obj)? == data => {
            let JsonValue::Object(map) = obj else {
                unreachable!();
            };
            Ok(map)
        }
        _ => Err(CustodyError::vault("Invalid credential material")),
    }
}

fn write_cred_file_at(
    dir_fd: RawFd,
    name: &str,
    data: &[u8],
) -> Result<(libc::dev_t, libc::ino_t), CustodyError> {
    write_private_with_identity_at(dir_fd, OsStr::new(name), data, true)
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
    write_cred_file_at(dir_fd.as_raw_fd(), &name.to_string_lossy(), data).map(|_| ())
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

pub(crate) fn validate_portable(
    value: &JsonValue,
    active: &KeyBytes,
) -> Result<Vec<KeyBytes>, CustodyError> {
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
    pub generation_id: String,
    pub selector_bytes: Vec<u8>,
    pub generation: JsonValue,
    encoded: Vec<u8>,
    active_path: PathBuf,
    pub keys: Vec<KeyBytes>,
}

impl CredentialState {
    pub fn validate(&self, dir_fd: RawFd) -> Result<(), CustodyError> {
        if !is_valid_gen_id(&self.generation_id) {
            return Err(CustodyError::vault(
                "Invalid credential generation identifier",
            ));
        }

        require_managed_marker_at(dir_fd)?;

        let selector_data = read_private_at(dir_fd, OsStr::new(SELECTOR), 4096)
            .map_err(|_| CustodyError::vault("Credential material unavailable or unsafe"))?;
        if !ct_eq(&selector_data, &self.selector_bytes) {
            return Err(CustodyError::vault(
                "Selected credential generation changed",
            ));
        }

        let generation_dir_fd = open_generation_dir_at(dir_fd, &self.generation_id)?;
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

impl CredentialSource<'_> {
    pub(crate) const fn field_name(&self) -> &'static str {
        match self {
            CredentialSource::MasterKeyFile(_) => "masterKeyFile",
            CredentialSource::CredentialProfileFile(_) => "credentialProfileFile",
        }
    }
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
        generation_id: selector.generation_id,
        selector_bytes: selector.bytes,
        generation: loaded.generation,
        encoded: loaded.encoded,
        active_path: PathBuf::from(loaded.active_key_file),
        keys: loaded.keys,
    };
    Vault::new_internal(
        root,
        &*active_key,
        authorizer,
        Some(state),
        true,
        false,
        Some(root_fd),
    )
}

enum VaultDirMode {
    Unlocked,
    LockShared,
    Borrowed(RawFd),
}

fn open_vault_core(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
    authorizer: AuthorizerFn,
    credential: Option<CredentialSource<'_>>,
    create: bool,
    mode: VaultDirMode,
) -> Result<(Vault, Option<DirFlock>), CustodyError> {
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
            let (dir_lock, dir_fd) = match mode {
                VaultDirMode::Unlocked => (None, None),
                VaultDirMode::LockShared => {
                    let fd = Vault::open_directory_path(&root, create)?;
                    let lock = lock_vault_shared(fd)?;
                    let raw = lock.as_raw_fd();
                    (Some(lock), Some(raw))
                }
                VaultDirMode::Borrowed(fd) => (None, Some(fd)),
            };
            let vault =
                Vault::new_internal(&root, &*key, authorizer, None, false, create, dir_fd)?;
            Ok((vault, dir_lock))
        }
        CredentialSource::CredentialProfileFile(profile_file) => {
            if confined_file_path(project_root, profile_file)? != root.join(SELECTOR) {
                return Err(CustodyError::vault(
                    "Credential profile must be the vault selector",
                ));
            }
            let (_owned_fd, dir_lock, root_raw) = match mode {
                VaultDirMode::Unlocked => {
                    let fd = open_private_resolved_dir_fd(project_root, &root)?;
                    let raw = fd.as_raw_fd();
                    (Some(fd), None, raw)
                }
                VaultDirMode::LockShared => {
                    let fd = open_private_resolved_dir_fd(project_root, &root)?;
                    let lock = lock_vault_shared(fd)?;
                    let raw = lock.as_raw_fd();
                    (None, Some(lock), raw)
                }
                VaultDirMode::Borrowed(fd) => (None, None, fd),
            };
            let selector = read_selector_at(root_raw)?
                .ok_or(CustodyError::vault("Credential profile unavailable"))?;
            let vault = open_profile_vault_at(project_root, &root, root_raw, selector, authorizer)?;
            Ok((vault, dir_lock))
        }
    }
}

/// Acquire `LOCK_SH` on the vault directory once, load and validate credentials under
/// that lock, and return `(Vault, DirFlock)` for callers that perform a single operation
/// without releasing the lock between credential validation and record I/O.
pub(crate) fn open_vault_locked_shared(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
    authorizer: AuthorizerFn,
    credential: Option<CredentialSource<'_>>,
    create: bool,
) -> Result<(Vault, DirFlock), CustodyError> {
    let (vault, dir_lock) = open_vault_core(
        project_root,
        root,
        authorizer,
        credential,
        create,
        VaultDirMode::LockShared,
    )?;
    let dir_lock = dir_lock.expect("LockShared always returns DirFlock");
    Ok((vault, dir_lock))
}

pub fn open_vault(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
    authorizer: AuthorizerFn,
    credential: Option<CredentialSource<'_>>,
) -> Result<Vault, CustodyError> {
    open_vault_core(
        project_root,
        root,
        authorizer,
        credential,
        true,
        VaultDirMode::Unlocked,
    )
    .map(|(vault, _)| vault)
}

enum InventoryCheck<'a> {
    Vault(&'a Vault),
    RequireUnselected,
    AlreadyVerified,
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

fn list_inventory_records_at(dir_fd: RawFd) -> Result<Vec<Hex32Buf>, CustodyError> {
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
        let res_buf = Hex32Buf::try_from_record_filename(&name)
            .ok_or(CustodyError::vault("Unexpected vault inventory entry"))?;
        records.push(res_buf);
    }
    Ok(records)
}

fn parse_expected_receipts(
    expected_receipts: &JsonValue,
) -> Result<(usize, BTreeMap<&str, &JsonValue>), CustodyError> {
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
    Ok((expected_arr.len(), expected))
}

fn verify_inventory_at(
    check: InventoryCheck<'_>,
    dir_fd: RawFd,
    keys: &[KeyBytes],
    expected_receipts: &JsonValue,
) -> Result<BTreeMap<String, JsonValue>, CustodyError> {
    let (_, expected) = parse_expected_receipts(expected_receipts)?;
    verify_inventory_with_expected_at(check, dir_fd, keys, &expected)
}

fn verify_inventory_with_expected_at(
    check: InventoryCheck<'_>,
    dir_fd: RawFd,
    keys: &[KeyBytes],
    expected: &BTreeMap<&str, &JsonValue>,
) -> Result<BTreeMap<String, JsonValue>, CustodyError> {
    match check {
        InventoryCheck::Vault(vault) => vault.check_credentials(dir_fd)?,
        InventoryCheck::RequireUnselected => {
            if read_selector_at(dir_fd)?.is_some() {
                return Err(CustodyError::vault("Credential baseline changed"));
            }
        }
        InventoryCheck::AlreadyVerified => {}
    }

    let records = list_inventory_records_at(dir_fd)?;
    let mut inventory: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut key_cache = KeyScheduleCache::new(keys);
    for res_buf in records {
        let resource = res_buf.as_str();
        let (encoded, header) = Vault::load_header_with_buf_at(dir_fd, &res_buf)?;
        let digest_0x_buf = sha256_hex_0x_buf(&encoded);
        if let Some(exp) = expected.get(resource) {
            if !header.matches_receipt(exp, digest_0x_buf.as_str()) {
                return Err(CustodyError::vault("Expected receipt mismatch"));
            }
        }
        let _dek = Vault::verify_record_header_cached(header, &encoded, &mut key_cache)?;
        inventory.insert(
            resource.to_string(),
            JsonValue::String(digest_0x_buf.hex_str().to_string()),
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
    let records = list_inventory_records_at(dir_fd)?;
    let mut seen: HashSet<&str> = HashSet::with_capacity(expected_inventory.len());
    for res_buf in records {
        let resource = res_buf.as_str();
        let encoded = Vault::read_record_bytes_at(dir_fd, &res_buf)?;
        let Some((key, expected_hash)) = expected_inventory.get_key_value(resource) else {
            return Err(CustodyError::vault("Vault inventory changed"));
        };
        let digest_0x_buf = sha256_hex_0x_buf(&encoded);
        if expected_hash.as_str() != Some(digest_0x_buf.hex_str()) {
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
    create_dir_0700_excl_at(parent_fd, OsStr::new(name))
        .map_err(|_| CustodyError::vault("Cannot create credential generation"))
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
    let (dev, ino) = write_cred_file_at(dir_fd, temp_name.as_str(), data)?;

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
        unlink_if_same_reg_at(dir_fd, temp_os, dev, ino, true);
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
    // Validate inputs before `open_vault` so rejected requests never create an orphan directory.
    let (expected_receipt_count, expected_map) = parse_expected_receipts(expected_receipts)?;
    let active_path = confined_file_path(project_root, new_master_key_file)?;
    let rel_active = relative_path_string(project_root, &active_path)
        .map_err(|_| CustodyError::vault("Invalid custody path"))?;
    let new_key = read_key_file(
        project_root,
        &active_path,
        false,
        None,
        "Invalid private credential file",
    )?;
    let root_lock = match open_dir_fd(project_root, &root) {
        Ok(fd) => {
            check_private_dir_fd(fd.as_raw_fd())
                .map_err(|_| CustodyError::vault("Unsafe credential directory"))?;
            Some(lock_vault_exclusive(fd)?)
        }
        Err(PrivateFileError::NotFound) => None,
        Err(_) => return Err(CustodyError::vault("Unsafe credential directory")),
    };
    let preloaded_legacy_key = if root_lock.is_none() {
        if let Some(CredentialSource::MasterKeyFile(key_file)) = credential.as_ref() {
            let old_key = read_key_file(
                project_root,
                key_file,
                false,
                None,
                "Invalid private credential file",
            )?;
            if ct_eq(&*new_key, &*old_key) {
                return Err(CustodyError::vault(
                    "Reused key or credential capacity exceeded",
                ));
            }
            if !expected_map.is_empty() {
                return Err(CustodyError::vault("Expected receipt unavailable"));
            }
            Some(old_key)
        } else {
            None
        }
    } else {
        None
    };
    let already_locked = root_lock.is_some();
    let vault = match preloaded_legacy_key {
        Some(old_key) => Vault::new(&root, &*old_key, deny_all())?,
        None => open_vault_core(
            project_root,
            &root,
            deny_all(),
            credential,
            true,
            match root_lock.as_ref() {
                Some(lock) => VaultDirMode::Borrowed(lock.as_raw_fd()),
                None => VaultDirMode::Unlocked,
            },
        )?
        .0,
    };
    let root_lock = match root_lock {
        Some(lock) => lock,
        None => {
            let fd = open_private_resolved_dir_fd(project_root, &root)?;
            lock_vault_exclusive(fd)?
        }
    };
    let old_keys = vault.key_ring_slice();
    if old_keys.iter().any(|old| ct_eq(&*new_key, &**old)) || old_keys.len() >= MAX_KEYS {
        return Err(CustodyError::vault(
            "Reused key or credential capacity exceeded",
        ));
    }
    let mut keys = Vec::with_capacity(old_keys.len() + 1);
    keys.push(new_key.clone());
    keys.extend(old_keys.iter().cloned());

    let root_raw = root_lock.as_raw_fd();
    let check = if already_locked {
        InventoryCheck::AlreadyVerified
    } else {
        InventoryCheck::Vault(&vault)
    };
    let inventory = verify_inventory_with_expected_at(check, root_raw, old_keys, &expected_map)?;
    sync_key(project_root, &active_path, &new_key)?;
    let selector_bytes = vault
        .credential_state()
        .map(|st| st.selector_bytes.clone());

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
    let records = list_inventory_records_at(dir_fd)?;
    let mut inventory: BTreeMap<String, JsonValue> = BTreeMap::new();
    for res_buf in records {
        let resource = res_buf.as_str();
        let encoded = Vault::read_record_bytes_at(dir_fd, &res_buf)?;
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
                        InventoryCheck::AlreadyVerified,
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
    let _dir_lock = if !verified {
        Some(vault.lock_shared_and_check()?)
    } else {
        None
    };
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
    let _dir_lock = if !verified {
        Some(vault.lock_shared_and_check()?)
    } else {
        None
    };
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
/// Open directories with `O_NOFOLLOW`, verify each directory's `(st_dev, st_ino)` via
/// `fstat`, unlink contents through those descriptors, drop each descriptor, and remove
/// the directory only if it still matches its verified identity.
fn rollback_staged_portable_generation_at(root_fd: RawFd, gen_id: &str) {
    if check_private_dir_fd(root_fd).is_err() {
        return;
    }
    if let Ok(generations_dir_fd) = open_private_subdir_at_raw(root_fd, GENERATIONS) {
        let gens_id = fstat(generations_dir_fd.as_raw_fd())
            .ok()
            .map(|info| (info.st_dev, info.st_ino));
        if let Ok(generation_dir_fd) =
            open_private_subdir_at_raw(generations_dir_fd.as_raw_fd(), gen_id)
        {
            let gen_dir_id = fstat(generation_dir_fd.as_raw_fd())
                .ok()
                .map(|info| (info.st_dev, info.st_ino));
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
            drop(generation_dir_fd);
            if let Some((dev, ino)) = gen_dir_id {
                unlink_if_same_dir_at(
                    generations_dir_fd.as_raw_fd(),
                    OsStr::new(gen_id),
                    dev,
                    ino,
                    true,
                );
            }
        }
        drop(generations_dir_fd);
        if let Some((dev, ino)) = gens_id {
            unlink_if_same_dir_at(root_fd, OsStr::new(GENERATIONS), dev, ino, true);
        }
    }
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

pub(crate) fn install_portable_profile_at(
    project_root: &ProjectRoot,
    root_fd: RawFd,
    portable: &JsonValue,
    active_key_file: &Path,
    prevalidated_keys: &[KeyBytes],
) -> Result<JsonValue, CustodyError> {
    install_portable_profile_locked(
        project_root,
        root_fd,
        portable,
        active_key_file,
        Some(prevalidated_keys),
    )
}

pub fn install_portable_profile(
    project_root: &ProjectRoot,
    root: impl AsRef<Path>,
    portable: &JsonValue,
    active_key_file: impl AsRef<Path>,
) -> Result<JsonValue, CustodyError> {
    let (_, root_fd) = open_private_dir_fd(project_root, root)?;
    let root_lock = lock_vault_exclusive(root_fd)?;
    install_portable_profile_locked(
        project_root,
        root_lock.as_raw_fd(),
        portable,
        active_key_file.as_ref(),
        None,
    )
}

fn install_portable_profile_locked(
    project_root: &ProjectRoot,
    root_raw: RawFd,
    portable: &JsonValue,
    active_key_file: &Path,
    prevalidated_keys: Option<&[KeyBytes]>,
) -> Result<JsonValue, CustodyError> {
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

    let active_path = confined_file_path(project_root, active_key_file)?;
    let portable_obj = portable
        .as_object()
        .ok_or(CustodyError::vault("Invalid credential profile"))?;
    let owned_keys;
    let keys: &[KeyBytes] = match prevalidated_keys {
        Some(pre) => pre,
        None => {
            let active_key = read_key_file(
                project_root,
                &active_path,
                false,
                None,
                "Invalid private credential file",
            )?;
            owned_keys = validate_portable_map(portable_obj, &active_key, false)?;
            &owned_keys
        }
    };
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

    let empty_expected = BTreeMap::new();
    let inventory = verify_inventory_with_expected_at(
        InventoryCheck::RequireUnselected,
        root_raw,
        keys,
        &empty_expected,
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
                    if let Err(err) =
                        unlinkat(generation_dir_fd.as_raw_fd(), OsStr::new(tmp), false)
                    {
                        if err.kind() != io::ErrorKind::NotFound {
                            return Err(CustodyError::vault("Credential write failed"));
                        }
                    }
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
        assert!(Hex32Buf::try_from_record_filename(&non_ascii_69).is_none());

        // Non-object or incomplete CredentialState.generation fails closed in portable_profile.
        let key = [0x42u8; 32];
        for bad_generation in [JsonValue::Null, json_obj! { "version" => JsonValue::int_u64(1) }] {
            let state = CredentialState {
                project_root: root.clone(),
                generation_id: "0".repeat(32),
                selector_bytes: Vec::new(),
                generation: bad_generation,
                encoded: Vec::new(),
                active_path: PathBuf::from("key.bin"),
                keys: vec![Zeroizing::new(key)],
            };
            let vault =
                Vault::new_internal(&vault_dir, &key, deny_all(), Some(state), true, true, None)
                    .unwrap();
            assert_eq!(
                portable_profile(&vault, true).unwrap_err(),
                CustodyError::vault("Invalid credential profile")
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_rotation_rejects_invalid_inputs_without_creating_vault_dir() {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ava-cred-prepare-no-orphan-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&base).unwrap();
        let vault_dir = base.join("missing-vault");

        let old_key = base.join("old.key");
        let new_key = base.join("new.key");
        let short_key = base.join("short.key");
        let missing_key = base.join("does-not-exist.key");
        fs::write(&old_key, [0x11u8; 32]).unwrap();
        fs::set_permissions(&old_key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&new_key, [0x22u8; 32]).unwrap();
        fs::set_permissions(&new_key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&short_key, [0x33u8; 16]).unwrap();
        fs::set_permissions(&short_key, fs::Permissions::from_mode(0o600)).unwrap();

        let hex1 = format!("0x{:064x}", 1);
        let valid_receipt = json_obj! {
            "appId" => JsonValue::String(hex1.clone()),
            "caseId" => JsonValue::String(hex1.clone()),
            "ciphertextHash" => JsonValue::String(hex1.clone()),
            "materialClass" => JsonValue::String(hex1.clone()),
            "policyId" => JsonValue::int_u64(1),
            "resourceId" => JsonValue::String(hex1.clone()),
            "uri" => JsonValue::String(format!("ava-private:v1:{}", &hex1[2..])),
        };
        let empty = JsonValue::Array(Vec::new());

        let cases = [
            (&new_key, JsonValue::Null, "non-array expectedReceipts"),
            (&new_key, JsonValue::Array(vec![JsonValue::Null]), "invalid receipt entry"),
            (&new_key, JsonValue::Array(vec![valid_receipt.clone(), valid_receipt.clone()]), "duplicate receipt entry"),
            (&missing_key, empty.clone(), "missing new master key"),
            (&short_key, empty.clone(), "wrong-length new master key"),
            (&old_key, empty, "reused master key"),
            (&new_key, JsonValue::Array(vec![valid_receipt]), "unmatched expected receipt"),
        ];
        for (candidate_key, receipts, label) in cases {
            let err = prepare_rotation(
                &root,
                &vault_dir,
                candidate_key,
                &receipts,
                Some(CredentialSource::MasterKeyFile(&old_key)),
            )
            .unwrap_err();
            assert!(err.is_vault_error(), "{label}: expected vault error");
            assert!(
                !vault_dir.exists(),
                "{label}: rejected prepare_rotation must not create vault dir"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rollback_staged_portable_generation_skips_unverified_non_0700_dirs() {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ava-cred-rb-mode-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&base).unwrap();

        let vault_dir = base.join("vault");
        fs::create_dir(&vault_dir).unwrap();
        fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let gens_dir = vault_dir.join(GENERATIONS);
        fs::create_dir(&gens_dir).unwrap();
        fs::set_permissions(&gens_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let gen_id = "a".repeat(32);
        let gen_dir = gens_dir.join(&gen_id);
        fs::create_dir(&gen_dir).unwrap();
        // Non-0o700 generation dir must NOT be unlinked when open_private_subdir_at_raw rejects it.
        fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let (_, root_fd) = open_private_dir_fd(&root, &vault_dir).unwrap();
        rollback_staged_portable_generation_at(root_fd.as_raw_fd(), &gen_id);
        assert!(
            gen_dir.exists(),
            "unverified non-0o700 generation dir must NOT be unlinked on rollback"
        );
        assert!(
            gens_dir.exists(),
            "parent generations dir containing unverified child must remain intact"
        );

        // Non-0o700 GENERATIONS dir itself must NOT be unlinked either.
        fs::remove_dir(&gen_dir).unwrap();
        fs::set_permissions(&gens_dir, fs::Permissions::from_mode(0o755)).unwrap();
        rollback_staged_portable_generation_at(root_fd.as_raw_fd(), &gen_id);
        assert!(
            gens_dir.exists(),
            "unverified non-0o700 generations dir must NOT be unlinked on rollback"
        );

        // Verified 0o700 staged generation dir is still cleaned up completely.
        fs::set_permissions(&gens_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&gen_dir).unwrap();
        fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(gen_dir.join("generation.json"), b"{}").unwrap();
        fs::set_permissions(gen_dir.join("generation.json"), fs::Permissions::from_mode(0o600))
            .unwrap();
        rollback_staged_portable_generation_at(root_fd.as_raw_fd(), &gen_id);
        assert!(!gen_dir.exists(), "verified 0o700 generation dir must be removed");
        assert!(
            !gens_dir.exists(),
            "empty verified 0o700 generations dir must be removed"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn portable_profile_and_authenticate_serialize_behind_exclusive_vault_lock() {
        use crate::private_files::open_dir_path;
        use std::sync::mpsc;
        use std::time::Duration;

        static CTR: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ava-cred-portable-lock-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&base).unwrap();

        let key1 = base.join("k1.bin");
        let key2 = base.join("k2.bin");
        fs::write(&key1, random_bytes::<32>().unwrap()).unwrap();
        fs::set_permissions(&key1, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&key2, random_bytes::<32>().unwrap()).unwrap();
        fs::set_permissions(&key2, fs::Permissions::from_mode(0o600)).unwrap();

        let vault_dir = base.join("vault");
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

        let sel = vault_dir.join(SELECTOR);
        let vault = open_vault(
            &root,
            &vault_dir,
            deny_all(),
            Some(CredentialSource::CredentialProfileFile(&sel)),
        )
        .unwrap();
        let portable = portable_profile(&vault, false).unwrap().unwrap();

        // 1. portable_profile(..., false) must block on LOCK_SH while LOCK_EX is held.
        let key2_bytes = fs::read(&key2).unwrap();
        let ex_fd = open_dir_path(&vault_dir, true).unwrap();
        let ex_lock = DirFlock::try_lock_exclusive(ex_fd).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let portable_c = portable.clone();
        let state_c = vault.credential_state().unwrap().clone();
        let key2_c = key2_bytes.clone();
        let vault_dir_c = vault_dir.clone();
        let handle = std::thread::spawn(move || {
            let v = Vault::new_internal(
                &vault_dir_c,
                &key2_c,
                deny_all(),
                Some(state_c),
                true,
                false,
                None,
            )
            .unwrap();
            let _ = started_tx.send(());
            let res = portable_profile(&v, false);
            let _ = done_tx.send(res);
        });
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "portable_profile(..., false) must block on LOCK_SH while LOCK_EX is held"
        );
        drop(ex_lock);
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap(),
            Some(portable_c)
        );
        handle.join().unwrap();

        // 2. authenticate_portable_profile(..., false) must block on LOCK_SH while LOCK_EX is held.
        let ex_fd = open_dir_path(&vault_dir, true).unwrap();
        let ex_lock = DirFlock::try_lock_exclusive(ex_fd).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let state_c = vault.credential_state().unwrap().clone();
        let vault_dir_c = vault_dir.clone();
        let portable_c = portable;
        let handle = std::thread::spawn(move || {
            let v = Vault::new_internal(
                &vault_dir_c,
                &key2_bytes,
                deny_all(),
                Some(state_c),
                true,
                false,
                None,
            )
            .unwrap();
            let _ = started_tx.send(());
            let res = authenticate_portable_profile(&portable_c, &v, false);
            let _ = done_tx.send(res);
        });
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "authenticate_portable_profile(..., false) must block on LOCK_SH while LOCK_EX is held"
        );
        drop(ex_lock);
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        handle.join().unwrap();

        let _ = fs::remove_dir_all(&base);
    }
}
