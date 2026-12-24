//! Size-limited local backups of encrypted Vault records and their exact receipts.
//!
//! The backup code supports legacy v1 and rotated-profile v2 archives. Restore verifies the
//! archive offline for legacy, rotated, and forward-profile restores. It publishes into an
//! unused destination and checks the staged directory's inode before removing it by name
//! during rollback. Backup keys, master keys, and decrypted archive buffers are zeroized on drop.

use crate::credentials::{
    authenticate_portable_profile, install_portable_profile, open_vault, portable_profile,
    read_key_file, CredentialSource, SELECTOR,
};
use crate::json::{
    canonical_json, has_exact_keys, has_exact_keys_with_extra, parse_unique_json, JsonValue,
};
use crate::private_files::{
    absolute_no_dotdot, b64_decode, b64_encode_into, b64_encoded_len, fchmod, fstat,
    fstatat_nofollow, fsync, mkdirat, open_anchored_abs_dir_fd, open_dir_path, openat_dir,
    project_path, publish_private_file_excl_at, random_bytes, read_private_at, readdir_fd,
    renameat_excl, unlink_if_same_dir_at, unlinkat, validate_hex32, write_private_at,
    AtomicPublishError, OwnedFd, PrivateFileError, ProjectRoot, TempName, RECEIPT_FIELDS,
};
use crate::vault::{deny_all, CustodyError, KeyScheduleCache, Vault, MAX_RECORD_BYTES};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MAX_BACKUP_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_BACKUP_RECORDS: usize = 128;
pub const MAGIC_V1: &[u8; 20] = b"AVA-PRIVATE-BACKUP\x00\x01";
pub const MAGIC_V2: &[u8; 20] = b"AVA-PRIVATE-BACKUP\x00\x02";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

fn validate_key(key: &[u8]) -> Result<Zeroizing<[u8; 32]>, CustodyError> {
    if key.len() != 32 {
        return Err(CustodyError::backup(
            "A caller-owned 32-byte key is required",
        ));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(key);
    Ok(arr)
}

fn backup_json(value: &JsonValue) -> Result<Vec<u8>, CustodyError> {
    canonical_json(value).map_err(|_| CustodyError::backup("Invalid backup metadata"))
}

fn validate_receipt_and_encode(receipt: &JsonValue) -> Result<(&str, Vec<u8>), CustodyError> {
    let obj = receipt
        .as_object()
        .ok_or_else(|| CustodyError::backup("An exact Vault receipt is required"))?;
    if !has_exact_keys(obj, &RECEIPT_FIELDS) {
        return Err(CustodyError::backup("An exact Vault receipt is required"));
    }
    let resource_id = obj
        .get("resourceId")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CustodyError::backup("Invalid resource identifier"))?;
    if !validate_hex32(resource_id, false) {
        return Err(CustodyError::backup("Invalid resource identifier"));
    }
    Ok((resource_id, backup_json(receipt)?))
}

/// Pin every parent component without following a symbolic link.
fn open_parent(path: impl AsRef<Path>) -> Result<(PathBuf, OwnedFd), CustodyError> {
    let abs = absolute_no_dotdot(path.as_ref())
        .map_err(|_| CustodyError::backup("Unsafe backup path"))?;
    let parent = abs
        .parent()
        .ok_or_else(|| CustodyError::backup("Unsafe backup path"))?;
    if parent == Path::new("/") {
        let fd = open_dir_path(Path::new("/"), true)
            .map_err(|_| CustodyError::backup("Backup path unavailable or unsafe"))?;
        return Ok((abs, fd));
    }
    let fd = open_anchored_abs_dir_fd(parent, false)
        .map_err(|_| CustodyError::backup("Backup path unavailable or unsafe"))?;
    Ok((abs, fd))
}

fn read_backup_file(dir_fd: RawFd, name: &OsStr, limit: usize) -> Result<Vec<u8>, CustodyError> {
    read_private_at(dir_fd, name, limit).map_err(|e| match e {
        PrivateFileError::TooLarge => {
            CustodyError::backup("Backup material exceeds its size limit")
        }
        PrivateFileError::UnsafeFile => CustodyError::backup("Unsafe backup material"),
        _ => CustodyError::backup("Backup material unavailable or unsafe"),
    })
}

fn write_backup_file(dir_fd: RawFd, name: &OsStr, data: &[u8]) -> Result<(), CustodyError> {
    write_private_at(dir_fd, name, data, false)
        .map_err(|_| CustodyError::backup("Cannot create private backup material"))
}

const MAX_STAGE_CLEANUP_DEPTH: usize = 16;

fn empty_stage(dir_fd: RawFd, depth: usize) {
    if depth >= MAX_STAGE_CLEANUP_DEPTH {
        return;
    }
    let Ok(names) = readdir_fd(dir_fd) else {
        return;
    };
    for name in names {
        let os_name = OsStr::new(&name);
        let Ok(info) = fstatat_nofollow(dir_fd, os_name) else {
            continue;
        };
        if (info.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            if let Ok(child) = openat_dir(dir_fd, os_name, true) {
                empty_stage(child.as_raw_fd(), depth + 1);
            }
            let _ = unlinkat(dir_fd, os_name, true);
        } else {
            let _ = unlinkat(dir_fd, os_name, false);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn create_backup(
    vault: &Vault,
    receipts: &[JsonValue],
    destination: impl AsRef<Path>,
    backup_key: &[u8],
    persona: &str,
    role: &str,
    purpose: &str,
) -> Result<(), CustodyError> {
    let backup_key = validate_key(backup_key)?;
    if receipts.is_empty() || receipts.len() > MAX_BACKUP_RECORDS {
        return Err(CustodyError::backup(
            "Provide a bounded nonempty receipt list",
        ));
    }

    const RECEIPT_PREFIX: &[u8] = b"{\"receipt\":";
    const RECORD_PREFIX: &[u8] = b",\"record\":\"";
    const RECORD_SUFFIX: &[u8] = b"\"}";

    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(receipts.len());
    let mut seen: HashSet<&str> = HashSet::with_capacity(receipts.len());
    let mut key_cache = KeyScheduleCache::new(vault.key_ring_slice());
    let mut entries_len = 0;

    for value in receipts {
        let (resource, receipt_bytes) = validate_receipt_and_encode(value)?;
        if !seen.insert(resource) {
            return Err(CustodyError::backup("Duplicate backup resource"));
        }
        let record = match vault.backup_read(
            resource,
            persona,
            role,
            purpose,
            value,
            &receipt_bytes,
            &mut key_cache,
        ) {
            Ok(rec) => rec,
            Err(e @ CustodyError::AccessDenied(_)) => return Err(e),
            Err(e) => return Err(e.into_backup()),
        };
        entries_len += usize::from(!entries.is_empty())
            + RECEIPT_PREFIX.len()
            + receipt_bytes.len()
            + RECORD_PREFIX.len()
            + b64_encoded_len(record.len())
            + RECORD_SUFFIX.len();
        // Bound the records we retain. The final check below includes framing and the key profile.
        if entries_len > MAX_BACKUP_BYTES {
            return Err(CustodyError::backup("Backup exceeds its size limit"));
        }
        entries.push((receipt_bytes, record));
    }
    drop(key_cache);

    let profile = {
        let dir_lock = vault.lock_shared().map_err(CustodyError::into_backup)?;
        vault
            .check_credentials(Some(dir_lock.as_raw_fd()))
            .map_err(CustodyError::into_backup)?;
        portable_profile(vault, true).map_err(CustodyError::into_backup)?
    };
    // The same byte slices set the size and the canonical JSON field order.
    let profile_bytes = profile.map(|value| backup_json(&value)).transpose()?;
    let (magic, prefix, suffix): (&[u8], &[&[u8]], &[u8]) = match profile_bytes.as_deref() {
        None => (MAGIC_V1, &[b"{\"records\":["], b"],\"version\":1}"),
        Some(bytes) => (
            MAGIC_V2,
            &[b"{\"profile\":", bytes, b",\"records\":["],
            b"],\"version\":2}",
        ),
    };
    let header_len = magic.len() + NONCE_LEN;
    let prefix_len: usize = prefix.iter().map(|part| part.len()).sum();
    let total_len = header_len + prefix_len + entries_len + suffix.len() + TAG_LEN;
    if total_len > MAX_BACKUP_BYTES {
        return Err(CustodyError::backup("Backup exceeds its size limit"));
    }

    let nonce = random_bytes::<NONCE_LEN>().map_err(|_| CustodyError::backup("CSPRNG failure"))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(total_len));
    buf.extend_from_slice(magic);
    buf.extend_from_slice(&nonce);
    for part in prefix {
        buf.extend_from_slice(part);
    }
    for (i, (receipt_bytes, record)) in entries.iter().enumerate() {
        if i > 0 {
            buf.push(b',');
        }
        buf.extend_from_slice(RECEIPT_PREFIX);
        buf.extend_from_slice(receipt_bytes);
        buf.extend_from_slice(RECORD_PREFIX);
        b64_encode_into(record, &mut buf);
        buf.extend_from_slice(RECORD_SUFFIX);
    }
    buf.extend_from_slice(suffix);
    drop(entries);
    debug_assert_eq!(buf.len() + TAG_LEN, total_len);

    let cipher = Aes256Gcm::new((&*backup_key).into());
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), magic, &mut buf[header_len..])
        .map_err(|_| CustodyError::backup("Backup encryption failed"))?;
    buf.extend_from_slice(tag.as_slice());

    let (dest_path, parent_fd) = open_parent(destination)?;
    let file_name = dest_path
        .file_name()
        .ok_or(CustodyError::backup("Unsafe backup path"))?;
    publish_private_file_excl_at(
        parent_fd.as_raw_fd(),
        ".ava-backup-",
        file_name,
        &buf,
        false,
    )
    .map_err(|e| match e {
        AtomicPublishError::Csprng => CustodyError::backup("CSPRNG failure"),
        AtomicPublishError::OpenTemp
        | AtomicPublishError::WriteTemp
        | AtomicPublishError::AlreadyExists => {
            CustodyError::backup("Cannot create private backup material")
        }
        AtomicPublishError::Rename | AtomicPublishError::SyncDir => {
            CustodyError::backup("Backup write failed")
        }
    })?;
    Ok(())
}

struct UnpackedEntry {
    receipt: JsonValue,
    resource_id: String,
    receipt_bytes: Vec<u8>,
    record: Vec<u8>,
}

type UnpackedEntries = Vec<UnpackedEntry>;

fn unpack(
    encoded: Vec<u8>,
    backup_key: &[u8; 32],
) -> Result<(UnpackedEntries, Option<JsonValue>), CustodyError> {
    let mut buf = Zeroizing::new(encoded);
    let magic: &[u8] = if buf.starts_with(MAGIC_V1) {
        MAGIC_V1
    } else if buf.starts_with(MAGIC_V2) {
        MAGIC_V2
    } else {
        return Err(CustodyError::backup("Invalid encrypted backup"));
    };
    let header_len = magic.len() + NONCE_LEN;
    if buf.len() < header_len + TAG_LEN {
        return Err(CustodyError::backup("Invalid encrypted backup"));
    }
    let ct_end = buf.len() - TAG_LEN;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&buf[magic.len()..header_len]);
    let mut tag_bytes = [0u8; TAG_LEN];
    tag_bytes.copy_from_slice(&buf[ct_end..]);

    let cipher = Aes256Gcm::new(backup_key.into());
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce_bytes),
            magic,
            &mut buf[header_len..ct_end],
            Tag::from_slice(&tag_bytes),
        )
        .map_err(|_| CustodyError::backup("Backup authentication failed"))?;

    let JsonValue::Object(mut pkg_obj) = parse_unique_json(&buf[header_len..ct_end])
        .map_err(|_| CustodyError::backup("Invalid backup package"))?
    else {
        return Err(CustodyError::backup("Invalid backup package"));
    };
    drop(buf);
    let is_v2 = magic == MAGIC_V2;
    let expected_version = if is_v2 { "2" } else { "1" };
    if !has_exact_keys_with_extra(
        &pkg_obj,
        &["records", "version"],
        is_v2.then_some("profile"),
    ) || !pkg_obj
        .get("version")
        .is_some_and(|v| v.is_int_eq(expected_version))
    {
        return Err(CustodyError::backup("Invalid backup package"));
    }
    let profile = if is_v2 {
        let prof = pkg_obj
            .remove("profile")
            .filter(|v| v.as_object().is_some())
            .ok_or_else(|| CustodyError::backup("Invalid backup package"))?;
        Some(prof)
    } else {
        None
    };
    let Some(JsonValue::Array(records)) = pkg_obj.remove("records") else {
        return Err(CustodyError::backup("Invalid backup package"));
    };
    if records.is_empty() || records.len() > MAX_BACKUP_RECORDS {
        return Err(CustodyError::backup("Invalid backup package"));
    }

    let mut entries = Vec::with_capacity(records.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(records.len());
    for entry in records {
        let JsonValue::Object(mut e_obj) = entry else {
            return Err(CustodyError::backup("Invalid backup entry"));
        };
        if !has_exact_keys(&e_obj, &["receipt", "record"]) {
            return Err(CustodyError::backup("Invalid backup entry"));
        }
        let receipt = e_obj
            .remove("receipt")
            .ok_or_else(|| CustodyError::backup("Invalid backup entry"))?;
        let (resource_str, receipt_bytes) = validate_receipt_and_encode(&receipt)?;
        let resource_id = resource_str.to_string();
        if !seen.insert(resource_id.clone()) {
            return Err(CustodyError::backup("Duplicate backup resource"));
        }
        let record_val = e_obj
            .remove("record")
            .ok_or_else(|| CustodyError::backup("Invalid backup entry"))?;
        let rec_str = record_val
            .as_str()
            .ok_or_else(|| CustodyError::backup("Invalid encrypted backup record"))?;
        let record = b64_decode(rec_str, None, Some(b64_encoded_len(MAX_RECORD_BYTES))).map_err(
            |e| match e {
                PrivateFileError::TooLarge => {
                    CustodyError::backup("Encrypted record exceeds its size limit")
                }
                _ => CustodyError::backup("Invalid encrypted backup record"),
            },
        )?;
        if record.len() > MAX_RECORD_BYTES {
            return Err(CustodyError::backup(
                "Encrypted record exceeds its size limit",
            ));
        }
        entries.push(UnpackedEntry {
            receipt,
            resource_id,
            receipt_bytes,
            record,
        });
    }
    Ok((entries, profile))
}

#[allow(clippy::too_many_arguments)]
pub fn restore_backup(
    project_root: &ProjectRoot,
    backup_path: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    backup_key: &[u8],
    master_key: &[u8],
    active_key_file: Option<&Path>,
    credential_profile_file: Option<&Path>,
) -> Result<Vec<JsonValue>, CustodyError> {
    let backup_key = validate_key(backup_key)?;
    let master_key = validate_key(master_key)?;

    let encoded = {
        let (backup_abs_path, backup_parent_fd) = open_parent(backup_path)?;
        let backup_file_name = backup_abs_path
            .file_name()
            .ok_or_else(|| CustodyError::backup("Unsafe backup path"))?;
        read_backup_file(
            backup_parent_fd.as_raw_fd(),
            backup_file_name,
            MAX_BACKUP_BYTES,
        )?
    };
    let (entries, mut profile) = unpack(encoded, &backup_key)?;
    let mut current_vault: Option<Vault> = None;

    if profile.is_some() || credential_profile_file.is_some() {
        let Some(active_key_path) = active_key_file else {
            return Err(CustodyError::backup(
                "Active credential file does not match the supplied master key",
            ));
        };
        read_key_file(
            project_root,
            active_key_path,
            false,
            Some(&*master_key),
            "Active credential file does not match the supplied master key",
        )
        .map_err(|_| {
            CustodyError::backup("Active credential file does not match the supplied master key")
        })?;
    } else if active_key_file.is_some() {
        return Err(CustodyError::backup(
            "Legacy backup requires its original master key",
        ));
    }

    if let Some(selected) = credential_profile_file {
        let selected_abs = project_path(project_root, selected).map_err(|_| {
            CustodyError::backup("Current credential profile could not authenticate the backup")
        })?;
        let selected_parent = selected_abs.parent().ok_or_else(|| {
            CustodyError::backup("Current credential profile could not authenticate the backup")
        })?;
        let current_profile_vault = open_vault(
            project_root,
            selected_parent,
            deny_all(),
            Some(CredentialSource::CredentialProfileFile(&selected_abs)),
        )
        .map_err(|_| {
            CustodyError::backup("Current credential profile could not authenticate the backup")
        })?;
        let current_profile = portable_profile(&current_profile_vault, true)
            .map_err(|_| {
                CustodyError::backup("Current credential profile could not authenticate the backup")
            })?
            .ok_or_else(|| {
                CustodyError::backup("Current credential profile could not authenticate the backup")
            })?;
        if let Some(ref archived_profile) = profile {
            authenticate_portable_profile(archived_profile, &current_profile_vault, true).map_err(
                |_| {
                    CustodyError::backup(
                        "Current credential profile could not authenticate the backup",
                    )
                },
            )?;
        }
        profile = Some(current_profile);
        current_vault = Some(current_profile_vault);
    }

    let (dest_path, parent_fd) = open_parent(destination)?;
    let dest_name = dest_path
        .file_name()
        .ok_or_else(|| CustodyError::backup("Unsafe backup path"))?;
    let dest_parent = dest_path
        .parent()
        .ok_or_else(|| CustodyError::backup("Unsafe backup path"))?;

    let stage_name =
        TempName::new::<12>(".ava-restore-").map_err(|_| CustodyError::backup("CSPRNG failure"))?;
    let stage_os = stage_name.as_os_str();

    let mut stage_identity: Option<(libc::dev_t, libc::ino_t)> = None;
    let mut directory: Option<OwnedFd> = None;
    let mut published = false;
    let mut committed = false;

    let result: Result<(), CustodyError> = (|| {
        mkdirat(parent_fd.as_raw_fd(), stage_os, 0o700)
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;
        let (dir_fd, stage_stat) = match (|| -> std::io::Result<(OwnedFd, libc::stat)> {
            let fd = openat_dir(parent_fd.as_raw_fd(), stage_os, true)?;
            let st = fstat(fd.as_raw_fd())?;
            Ok((fd, st))
        })() {
            Ok(pair) => pair,
            Err(_) => {
                let _ = unlinkat(parent_fd.as_raw_fd(), stage_os, true);
                let _ = fsync(parent_fd.as_raw_fd());
                return Err(CustodyError::backup(
                    "Restore rejected; no destination was accepted",
                ));
            }
        };
        stage_identity = Some((stage_stat.st_dev, stage_stat.st_ino));
        let dir_raw = dir_fd.as_raw_fd();
        directory = Some(dir_fd);
        fchmod(dir_raw, 0o700)
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;

        let stage_path = dest_parent.join(stage_name.as_str());
        if let Some(ref prof) = profile {
            let active_key_path = active_key_file.ok_or_else(|| {
                CustodyError::backup("Active credential file does not match the supplied master key")
            })?;
            install_portable_profile(project_root, &stage_path, prof, active_key_path)?;
        }

        let verifier = match profile {
            None => Vault::new(&stage_path, &*master_key, deny_all())?,
            Some(_) => {
                let sel = stage_path.join(SELECTOR);
                open_vault(
                    project_root,
                    &stage_path,
                    deny_all(),
                    Some(CredentialSource::CredentialProfileFile(&sel)),
                )?
            }
        };

        // Authenticate every backup record in memory before writing or fsyncing any record files.
        let mut key_cache = KeyScheduleCache::new(verifier.key_ring_slice());
        for entry in &entries {
            Vault::verify_record_bytes(
                &entry.record,
                &entry.resource_id,
                &entry.receipt_bytes,
                &mut key_cache,
            )?;
        }
        drop(key_cache);

        for entry in &entries {
            let filename = Vault::filename_buf(&entry.resource_id)?;
            write_backup_file(dir_raw, OsStr::from_bytes(&filename), &entry.record)?;
        }
        fsync(dir_raw)
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;

        if let Some(ref current_profile_vault) = current_vault {
            current_profile_vault.check_credentials(None)?;
        }

        // Publish the staged directory atomically. The destination appears fully populated
        // and any existing directory, file, or symlink causes the rename to fail.
        renameat_excl(
            parent_fd.as_raw_fd(),
            stage_os,
            parent_fd.as_raw_fd(),
            dest_name,
        )
        .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;
        published = true;

        fsync(parent_fd.as_raw_fd())
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;
        committed = true;
        Ok(())
    })();

    if let Some(dir_fd) = directory {
        if !committed {
            empty_stage(dir_fd.as_raw_fd(), 0);
        }
        drop(dir_fd);
    }
    if !committed {
        let target_name = if published { dest_name } else { stage_os };
        if let Some((dev, ino)) = stage_identity {
            unlink_if_same_dir_at(parent_fd.as_raw_fd(), target_name, dev, ino, true);
        }
    }

    match result {
        Ok(()) => Ok(entries.into_iter().map(|e| e.receipt).collect()),
        Err(_) => Err(CustodyError::backup(
            "Restore rejected; no destination was accepted",
        )),
    }
}
