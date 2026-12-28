//! Size-limited local backups of encrypted Vault records and their exact receipts.
//!
//! The backup code supports legacy v1 and rotated-profile v2 archives. Restore verifies the
//! archive offline for legacy, rotated, and forward-profile restores. It publishes into an
//! unused destination and checks the staged directory's inode before removing it by name
//! during rollback. Backup keys, master keys, and decrypted archive buffers are zeroized on drop.

use crate::credentials::{
    authenticate_portable_profile, install_portable_profile_at, open_vault_locked_shared,
    portable_profile, read_key_file, validate_portable, CredentialSource,
};
use crate::json::{
    canonical_json, has_exact_keys, has_exact_keys_with_extra, parse_unique_json, JsonValue,
};
use crate::private_files::{
    absolute_no_dotdot, b64_decode, b64_encode_into, b64_encoded_len, create_dir_0700_excl_at,
    ct_eq, entry_exists_at, fstatat_nofollow, fsync, has_dir_syntax_suffix, is_same_owned_dir_at,
    open_anchored_abs_dir_fd, open_dir_path, openat_dir, project_file_path, project_path,
    publish_private_file_excl_at, random_bytes, read_private_at, readdir_fd, renameat_excl,
    unlink_if_same_dir_at, unlinkat, validate_hex32, write_private_at, AtomicPublishError,
    OwnedFd, PrivateFileError, ProjectRoot, TempName, RECEIPT_FIELDS,
};
use crate::vault::{deny_all, CustodyError, KeyBytes, KeyScheduleCache, Vault, MAX_RECORD_BYTES};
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

fn validate_receipt_resource_id(receipt: &JsonValue) -> Result<&str, CustodyError> {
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
    Ok(resource_id)
}

fn validate_receipt_and_encode(receipt: &JsonValue) -> Result<(&str, Vec<u8>), CustodyError> {
    let resource_id = validate_receipt_resource_id(receipt)?;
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
        let _dir_lock = vault
            .lock_shared_and_check()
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

    let dest_ref = destination.as_ref();
    if has_dir_syntax_suffix(dest_ref) {
        return Err(CustodyError::backup("Unsafe backup path"));
    }
    let (dest_path, parent_fd) = open_parent(dest_ref)?;
    let file_name = dest_path
        .file_name()
        .ok_or(CustodyError::backup("Unsafe backup path"))?;
    if entry_exists_at(parent_fd.as_raw_fd(), file_name).unwrap_or(true) {
        return Err(CustodyError::backup(
            "Cannot create private backup material",
        ));
    }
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
        let resource_id = validate_receipt_resource_id(&receipt)?.to_string();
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
        entries.push(UnpackedEntry {
            receipt,
            resource_id,
            record,
        });
    }
    Ok((entries, profile))
}

enum RestoreProfile<'a> {
    Archived {
        profile: JsonValue,
        active_key_path: &'a Path,
    },
    Current {
        profile: JsonValue,
        active_key_path: &'a Path,
        vault: Box<Vault>,
    },
}

enum VerifiedRestoreProfile<'a> {
    Archived {
        profile: &'a JsonValue,
        active_key_path: &'a Path,
        keys: Vec<KeyBytes>,
    },
    Current {
        profile: &'a JsonValue,
        active_key_path: &'a Path,
        vault: &'a Vault,
    },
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
        let backup_ref = backup_path.as_ref();
        if has_dir_syntax_suffix(backup_ref) {
            return Err(CustodyError::backup("Unsafe backup path"));
        }
        let (backup_abs_path, backup_parent_fd) = open_parent(backup_ref)?;
        let backup_file_name = backup_abs_path
            .file_name()
            .ok_or_else(|| CustodyError::backup("Unsafe backup path"))?;
        read_backup_file(
            backup_parent_fd.as_raw_fd(),
            backup_file_name,
            MAX_BACKUP_BYTES,
        )?
    };
    let (entries, raw_profile) = unpack(encoded, &backup_key)?;

    let profile: Option<RestoreProfile<'_>> =
        if raw_profile.is_some() || credential_profile_file.is_some() {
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

            if let Some(selected) = credential_profile_file {
                let selected_abs = project_file_path(project_root, selected).map_err(|_| {
                    CustodyError::backup(
                        "Current credential profile could not authenticate the backup",
                    )
                })?;
                let selected_parent = selected_abs.parent().ok_or_else(|| {
                    CustodyError::backup(
                        "Current credential profile could not authenticate the backup",
                    )
                })?;
                let (current_profile_vault, dir_lock) = open_vault_locked_shared(
                    project_root,
                    selected_parent,
                    deny_all(),
                    Some(CredentialSource::CredentialProfileFile(&selected_abs)),
                    false,
                )
                .map_err(|_| {
                    CustodyError::backup(
                        "Current credential profile could not authenticate the backup",
                    )
                })?;
                let current_profile = portable_profile(&current_profile_vault, true)
                    .map_err(|_| {
                        CustodyError::backup(
                            "Current credential profile could not authenticate the backup",
                        )
                    })?
                    .ok_or_else(|| {
                        CustodyError::backup(
                            "Current credential profile could not authenticate the backup",
                        )
                    })?;
                drop(dir_lock);
                if let Some(ref archived_profile) = raw_profile {
                    authenticate_portable_profile(archived_profile, &current_profile_vault, true)
                        .map_err(|_| {
                            CustodyError::backup(
                                "Current credential profile could not authenticate the backup",
                            )
                        })?;
                }
                Some(RestoreProfile::Current {
                    profile: current_profile,
                    active_key_path,
                    vault: Box::new(current_profile_vault),
                })
            } else {
                raw_profile.map(|archived_profile| RestoreProfile::Archived {
                    profile: archived_profile,
                    active_key_path,
                })
            }
        } else if active_key_file.is_some() {
            return Err(CustodyError::backup(
                "Legacy backup requires its original master key",
            ));
        } else {
            None
        };

    let (dest_path, parent_fd) = open_parent(destination)?;
    let dest_name = dest_path
        .file_name()
        .ok_or_else(|| CustodyError::backup("Unsafe backup path"))?;

    if profile.is_some() {
        project_path(project_root, &dest_path)
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;
    }

    // Fast-fail if destination already exists; `renameat_excl` remains the atomic guard.
    if entry_exists_at(parent_fd.as_raw_fd(), dest_name).unwrap_or(true) {
        return Err(CustodyError::backup(
            "Restore rejected; no destination was accepted",
        ));
    }

    // Verify or derive the key ring in memory and authenticate every backup record before
    // creating any staging directory, installing credentials, or writing record files.
    let mut verified_profile = match profile.as_ref() {
        Some(RestoreProfile::Current {
            profile: prof,
            active_key_path,
            vault,
        }) => {
            if !ct_eq(vault.master_key(), &*master_key) {
                return Err(CustodyError::backup(
                    "Restore rejected; no destination was accepted",
                ));
            }
            Some(VerifiedRestoreProfile::Current {
                profile: prof,
                active_key_path,
                vault,
            })
        }
        Some(RestoreProfile::Archived {
            profile: prof,
            active_key_path,
        }) => Some(VerifiedRestoreProfile::Archived {
            profile: prof,
            active_key_path,
            keys: validate_portable(prof, &master_key).map_err(|_| {
                CustodyError::backup("Restore rejected; no destination was accepted")
            })?,
        }),
        None => None,
    };
    {
        let key_ring: &[KeyBytes] = match verified_profile.as_ref() {
            Some(VerifiedRestoreProfile::Current { vault, .. }) => vault.key_ring_slice(),
            Some(VerifiedRestoreProfile::Archived { keys, .. }) => keys.as_slice(),
            None => std::slice::from_ref(&master_key),
        };

        let mut key_cache = KeyScheduleCache::new(key_ring);
        for entry in &entries {
            Vault::verify_record_bytes(
                &entry.record,
                &entry.resource_id,
                &entry.receipt,
                &mut key_cache,
            )
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;
        }
    }

    let stage_name =
        TempName::new::<12>(".ava-restore-").map_err(|_| CustodyError::backup("CSPRNG failure"))?;
    let stage_os = stage_name.as_os_str();

    let mut staged: Option<(OwnedFd, (libc::dev_t, libc::ino_t))> = None;
    let mut published = false;
    let mut committed = false;

    let result: Result<(), CustodyError> = (|| {
        let (dir_fd, id) = create_dir_0700_excl_at(parent_fd.as_raw_fd(), stage_os)
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;
        let dir_raw = dir_fd.as_raw_fd();
        staged = Some((dir_fd, id));

        let current_vault: Option<&Vault> = match verified_profile.take() {
            Some(VerifiedRestoreProfile::Archived {
                profile: prof,
                active_key_path,
                keys,
            }) => {
                install_portable_profile_at(project_root, dir_raw, prof, active_key_path, &keys)?;
                drop(keys);
                None
            }
            Some(VerifiedRestoreProfile::Current {
                profile: prof,
                active_key_path,
                vault,
            }) => {
                install_portable_profile_at(
                    project_root,
                    dir_raw,
                    prof,
                    active_key_path,
                    vault.key_ring_slice(),
                )?;
                Some(vault)
            }
            None => None,
        };

        for entry in &entries {
            let filename = Vault::filename_buf(&entry.resource_id)?;
            write_backup_file(dir_raw, OsStr::from_bytes(&filename), &entry.record)?;
        }
        fsync(dir_raw)
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;

        let current_lock = if let Some(current_profile_vault) = current_vault {
            Some(current_profile_vault.lock_shared_and_check()?)
        } else {
            None
        };

        // Publish the staged directory atomically while holding `LOCK_SH` on the profile
        // vault so no concurrent rotation can supersede the profile before publication.
        renameat_excl(
            parent_fd.as_raw_fd(),
            stage_os,
            parent_fd.as_raw_fd(),
            dest_name,
        )
        .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;
        published = true;
        drop(current_lock);

        fsync(parent_fd.as_raw_fd())
            .map_err(|_| CustodyError::backup("Restore rejected; no destination was accepted"))?;
        committed = true;
        Ok(())
    })();

    if let Some((dir_fd, (dev, ino))) = staged {
        if !committed {
            let target_name = if published { dest_name } else { stage_os };
            let same_dir = is_same_owned_dir_at(parent_fd.as_raw_fd(), target_name, dev, ino);
            if same_dir {
                empty_stage(dir_fd.as_raw_fd(), 0);
                let _ = fsync(dir_fd.as_raw_fd());
            }
            drop(dir_fd);
            if same_dir {
                unlink_if_same_dir_at(parent_fd.as_raw_fd(), target_name, dev, ino, true);
            }
        }
    }

    match result {
        Ok(()) => Ok(entries.into_iter().map(|e| e.receipt).collect()),
        Err(_) => Err(CustodyError::backup(
            "Restore rejected; no destination was accepted",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{activate_rotation, prepare_rotation, SELECTOR};
    use crate::private_files::{test_hooks as pf_hooks, DirFlock};
    use pf_hooks::ClearHooksGuard;
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    struct BackupTestDir {
        dir: PathBuf,
        root: ProjectRoot,
    }

    impl BackupTestDir {
        fn new(label: &str) -> Self {
            static CTR: AtomicU64 = AtomicU64::new(0);
            let n = CTR.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "ava-backup-ut-{}-{}-{}",
                std::process::id(),
                label,
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let root = ProjectRoot::new(&dir).unwrap();
            Self { dir, root }
        }

        fn write_key(&self, name: &str, bytes: &[u8; 32]) -> PathBuf {
            let p = self.dir.join(name);
            fs::write(&p, bytes).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            p
        }
    }

    impl Drop for BackupTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn hex_id(n: u64) -> String {
        format!("0x{:064x}", n)
    }

    #[test]
    fn restore_backup_serializes_behind_exclusive_profile_vault_lock() {
        let td = BackupTestDir::new("restore-lock");
        let k1 = random_bytes::<32>().unwrap();
        let k2 = random_bytes::<32>().unwrap();
        let backup_key = random_bytes::<32>().unwrap();
        let k1_file = td.write_key("k1.bin", &k1);
        let k2_file = td.write_key("k2.bin", &k2);

        let vault_dir = td.dir.join("vault");
        let vault = Vault::new(&vault_dir, &k1, Box::new(|_, _, _, _| Ok(true))).unwrap();
        let receipt = vault
            .put(
                &hex_id(1),
                &hex_id(2),
                JsonValue::int_u64(1),
                &hex_id(3),
                b"backup-lock-serialization-payload",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();

        let archive = td.dir.join("legacy.backup");
        create_backup(
            &vault,
            std::slice::from_ref(&receipt),
            &archive,
            &backup_key,
            &hex_id(4),
            &hex_id(5),
            &hex_id(6),
        )
        .unwrap();

        let prep = prepare_rotation(
            &td.root,
            &vault_dir,
            &k2_file,
            &JsonValue::Array(vec![receipt.clone()]),
            Some(CredentialSource::MasterKeyFile(&k1_file)),
        )
        .unwrap();
        let gen_id = prep.as_object().unwrap()["generationId"].as_str().unwrap();
        activate_rotation(&td.root, &vault_dir, gen_id).unwrap();

        // 1. Initial credential load in restore_backup must block behind LOCK_EX.
        let selector_path = vault_dir.join(SELECTOR);
        let ex_fd = open_dir_path(&vault_dir, true).unwrap();
        let ex_lock = DirFlock::try_lock_exclusive(ex_fd).unwrap();

        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let root_c = td.root.clone();
        let archive_c = archive.clone();
        let dest1 = td.dir.join("restored-initial");
        let k2_file_c = k2_file.clone();
        let selector_c = selector_path.clone();
        let handle = std::thread::spawn(move || {
            let _ = started_tx.send(());
            let res = restore_backup(
                &root_c,
                &archive_c,
                &dest1,
                &backup_key,
                &k2,
                Some(&k2_file_c),
                Some(&selector_c),
            );
            let _ = done_tx.send(res);
        });

        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "restore_backup must block on LOCK_SH while LOCK_EX is held during profile open"
        );
        drop(ex_lock);
        let restored = done_rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        handle.join().unwrap();
        assert_eq!(restored, vec![receipt.clone()]);

        // 2. Pre-publish credential recheck in restore_backup must block behind LOCK_EX,
        // hold LOCK_SH across renameat_excl, and release LOCK_SH before fsync(parent_fd).
        let _guard = ClearHooksGuard;
        let record_filename = format!(
            "{}.json",
            &receipt.as_object().unwrap()["resourceId"].as_str().unwrap()[2..]
        );
        let vault_for_fsync = vault_dir.clone();
        let vault_for_rename = vault_dir.clone();
        let triggered = Arc::new(AtomicUsize::new(0));
        let triggered_c = triggered.clone();
        let rename_saw_shared_lock = Arc::new(AtomicUsize::new(0));
        let rename_saw_shared_lock_c = rename_saw_shared_lock.clone();
        let parent_fsync_saw_unlocked = Arc::new(AtomicUsize::new(0));
        let parent_fsync_saw_unlocked_c = parent_fsync_saw_unlocked.clone();
        let helper_handle: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let helper_handle_c = helper_handle.clone();
        let lock_released_at: Arc<std::sync::Mutex<Option<std::time::Instant>>> =
            Arc::new(std::sync::Mutex::new(None));
        let lock_released_c = lock_released_at.clone();

        pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
            // Detect the post-record-write fsync on the staging directory (which has the
            // installed profile marker, selector, and restored record file).
            if triggered_c.load(Ordering::SeqCst) == 0
                && entry_exists_at(fd, OsStr::new(".ava-custody-managed")).unwrap_or(false)
                && entry_exists_at(fd, OsStr::new(SELECTOR)).unwrap_or(false)
                && entry_exists_at(fd, OsStr::new(&record_filename)).unwrap_or(false)
            {
                triggered_c.store(1, Ordering::SeqCst);
                let ex_fd = open_dir_path(&vault_for_fsync, true).unwrap();
                let ex_lock = DirFlock::try_lock_exclusive(ex_fd).unwrap();
                let released_c = lock_released_c.clone();
                let t = std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(90));
                    *released_c.lock().unwrap() = Some(std::time::Instant::now());
                    drop(ex_lock);
                });
                *helper_handle_c.lock().unwrap() = Some(t);
            } else if triggered_c.load(Ordering::SeqCst) == 1
                && entry_exists_at(fd, OsStr::new("restored-recheck")).unwrap_or(false)
            {
                let probe_fd = open_dir_path(&vault_for_fsync, true).unwrap();
                if DirFlock::try_lock_exclusive(probe_fd).is_ok() {
                    parent_fsync_saw_unlocked_c.fetch_add(1, Ordering::SeqCst);
                }
            }
            None
        })));

        pf_hooks::set_rename_hook(Some(Box::new(move |_old_name, new_name| {
            if new_name == "restored-recheck" {
                let probe_fd = open_dir_path(&vault_for_rename, true).unwrap();
                match DirFlock::try_lock_exclusive(probe_fd) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        rename_saw_shared_lock_c.fetch_add(1, Ordering::SeqCst);
                    }
                    other => {
                        panic!(
                            "current_profile_vault LOCK_SH must remain held across renameat_excl, got {other:?}"
                        );
                    }
                }
            }
            None
        })));

        let dest2 = td.dir.join("restored-recheck");
        let restored2 = restore_backup(
            &td.root,
            &archive,
            &dest2,
            &backup_key,
            &k2,
            Some(&k2_file),
            Some(&selector_path),
        )
        .unwrap();
        let finished_at = std::time::Instant::now();
        pf_hooks::clear_all();
        if let Some(t) = helper_handle.lock().unwrap().take() {
            t.join().unwrap();
        }
        assert_eq!(restored2, vec![receipt]);
        assert_eq!(triggered.load(Ordering::SeqCst), 1);
        assert_eq!(
            rename_saw_shared_lock.load(Ordering::SeqCst),
            1,
            "renameat_excl hook must observe LOCK_SH held on current_profile_vault"
        );
        assert_eq!(
            parent_fsync_saw_unlocked.load(Ordering::SeqCst),
            1,
            "current_profile_vault LOCK_SH must be dropped before fsync(parent_fd)"
        );
        let released = lock_released_at
            .lock()
            .unwrap()
            .expect("helper thread must have released LOCK_EX");
        assert!(
            finished_at >= released,
            "restore_backup pre-publish credential recheck must wait for LOCK_EX release"
        );
    }

    #[test]
    fn create_backup_fast_fails_existing_destination_without_temp_io() {
        let _guard = ClearHooksGuard;
        let td = BackupTestDir::new("fast-fail-exists");
        let key = random_bytes::<32>().unwrap();
        let backup_key = random_bytes::<32>().unwrap();
        let allowed = Rc::new(Cell::new(true));
        let allowed_c = allowed.clone();
        let vault = Vault::new(
            td.dir.join("vault"),
            &key,
            Box::new(move |_, _, _, _| Ok(allowed_c.get())),
        )
        .unwrap();
        let receipt = vault
            .put(
                &hex_id(1),
                &hex_id(2),
                JsonValue::int_u64(1),
                &hex_id(3),
                b"fast-fail-payload",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();

        let dest = td.dir.join("existing.backup");
        fs::write(&dest, b"keep-me-intact").unwrap();
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).unwrap();

        let fchmod_calls = Arc::new(AtomicUsize::new(0));
        let fsync_calls = Arc::new(AtomicUsize::new(0));
        let fchmod_c = fchmod_calls.clone();
        let fsync_c = fsync_calls.clone();
        pf_hooks::set_fchmod_hook(Some(Box::new(move |_fd, _mode| {
            fchmod_c.fetch_add(1, Ordering::SeqCst);
            None
        })));
        pf_hooks::set_fsync_hook(Some(Box::new(move |_fd| {
            fsync_c.fetch_add(1, Ordering::SeqCst);
            None
        })));

        let err = create_backup(
            &vault,
            std::slice::from_ref(&receipt),
            &dest,
            &backup_key,
            &hex_id(4),
            &hex_id(5),
            &hex_id(6),
        )
        .unwrap_err();
        pf_hooks::clear_all();

        assert_eq!(
            err,
            CustodyError::backup("Cannot create private backup material")
        );
        assert_eq!(
            fchmod_calls.load(Ordering::SeqCst),
            0,
            "fast-fail must return before creating/fchmoding any temp file"
        );
        assert_eq!(
            fsync_calls.load(Ordering::SeqCst),
            0,
            "fast-fail must return before fsyncing any temp file"
        );
        assert_eq!(fs::read(&dest).unwrap(), b"keep-me-intact");

        // Auth denial still takes precedence over an existing destination.
        allowed.set(false);
        let auth_err = create_backup(
            &vault,
            std::slice::from_ref(&receipt),
            &dest,
            &backup_key,
            &hex_id(4),
            &hex_id(5),
            &hex_id(6),
        )
        .unwrap_err();
        assert!(auth_err.is_access_denied());
    }

    #[test]
    fn backup_rejects_dot_file_path_and_restore_accepts_trailing_slash_destination() {
        let td = BackupTestDir::new("dot-path");
        let key = random_bytes::<32>().unwrap();
        let backup_key = random_bytes::<32>().unwrap();
        let vault = Vault::new(
            td.dir.join("vault"),
            &key,
            Box::new(|_, _, _, _| Ok(true)),
        )
        .unwrap();
        let receipt = vault
            .put(
                &hex_id(1),
                &hex_id(2),
                JsonValue::int_u64(1),
                &hex_id(3),
                b"dot-path-payload",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();

        let archive = td.dir.join("ok.backup");
        create_backup(
            &vault,
            std::slice::from_ref(&receipt),
            &archive,
            &backup_key,
            &hex_id(4),
            &hex_id(5),
            &hex_id(6),
        )
        .unwrap();

        // create_backup rejects bare "." as destination with "Unsafe backup path".
        let err_create = create_backup(
            &vault,
            std::slice::from_ref(&receipt),
            Path::new("."),
            &backup_key,
            &hex_id(4),
            &hex_id(5),
            &hex_id(6),
        )
        .unwrap_err();
        assert_eq!(err_create, CustodyError::backup("Unsafe backup path"));

        // restore_backup rejects bare "." as backup_path with "Unsafe backup path".
        let err_restore = restore_backup(
            &td.root,
            Path::new("."),
            td.dir.join("out-dot"),
            &backup_key,
            &key,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err_restore, CustodyError::backup("Unsafe backup path"));

        // restore_backup still accepts trailing "/" on its destination directory.
        let dest_with_slash = format!("{}/", td.dir.join("restored-slash").display());
        let restored = restore_backup(
            &td.root,
            &archive,
            Path::new(&dest_with_slash),
            &backup_key,
            &key,
            None,
            None,
        )
        .unwrap();
        assert_eq!(restored, vec![receipt]);
    }

    #[test]
    fn restore_backup_rollback_does_not_wipe_externally_renamed_live_dir() {
        let _guard = ClearHooksGuard;
        let td = BackupTestDir::new("rollback-moved-live");
        let key = random_bytes::<32>().unwrap();
        let backup_key = random_bytes::<32>().unwrap();
        let vault = Vault::new(
            td.dir.join("vault"),
            &key,
            Box::new(|_, _, _, _| Ok(true)),
        )
        .unwrap();
        let receipt = vault
            .put(
                &hex_id(1),
                &hex_id(2),
                JsonValue::int_u64(1),
                &hex_id(3),
                b"keep-moved-live-payload",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();
        let record_filename = format!(
            "{}.json",
            &receipt.as_object().unwrap()["resourceId"].as_str().unwrap()[2..]
        );

        let archive = td.dir.join("live.backup");
        create_backup(
            &vault,
            std::slice::from_ref(&receipt),
            &archive,
            &backup_key,
            &hex_id(4),
            &hex_id(5),
            &hex_id(6),
        )
        .unwrap();

        let dest = td.dir.join("restored-move");
        let moved_live = td.dir.join("moved-live");
        let dest_c = dest.clone();
        let moved_c = moved_live.clone();
        let triggered = Arc::new(AtomicUsize::new(0));
        let triggered_c = triggered.clone();

        pf_hooks::set_fsync_hook(Some(Box::new(move |fd| {
            if triggered_c.load(Ordering::SeqCst) == 0
                && entry_exists_at(fd, OsStr::new("restored-move")).unwrap_or(false)
            {
                triggered_c.store(1, Ordering::SeqCst);
                fs::rename(&dest_c, &moved_c).unwrap();
                return Some(Err(std::io::Error::other("simulated parent fsync failure")));
            }
            None
        })));

        let err = restore_backup(
            &td.root,
            &archive,
            &dest,
            &backup_key,
            &key,
            None,
            None,
        )
        .unwrap_err();
        pf_hooks::clear_all();

        assert!(err.is_vault_error());
        assert_eq!(triggered.load(Ordering::SeqCst), 1);
        assert!(!dest.exists());
        assert!(
            moved_live.join(&record_filename).exists(),
            "externally renamed live directory must NOT be emptied during rollback"
        );
    }

    #[test]
    fn restore_backup_with_profile_rejects_unconfined_destination_before_staging() {
        let _guard = ClearHooksGuard;
        let td = BackupTestDir::new("profile-unconfined-dest");
        let outside = BackupTestDir::new("profile-outside-root");
        let k1 = random_bytes::<32>().unwrap();
        let k2 = random_bytes::<32>().unwrap();
        let backup_key = random_bytes::<32>().unwrap();
        let k1_file = td.write_key("k1.bin", &k1);
        let k2_file = td.write_key("k2.bin", &k2);

        let vault_dir = td.dir.join("vault");
        let vault = Vault::new(&vault_dir, &k1, Box::new(|_, _, _, _| Ok(true))).unwrap();
        let receipt = vault
            .put(
                &hex_id(1),
                &hex_id(2),
                JsonValue::int_u64(1),
                &hex_id(3),
                b"profile-confinement-payload",
                &JsonValue::Object(BTreeMap::new()),
                None,
            )
            .unwrap();

        let archive = td.dir.join("v1.backup");
        create_backup(
            &vault,
            std::slice::from_ref(&receipt),
            &archive,
            &backup_key,
            &hex_id(4),
            &hex_id(5),
            &hex_id(6),
        )
        .unwrap();

        let prep = prepare_rotation(
            &td.root,
            &vault_dir,
            &k2_file,
            &JsonValue::Array(vec![receipt]),
            Some(CredentialSource::MasterKeyFile(&k1_file)),
        )
        .unwrap();
        let gen_id = prep.as_object().unwrap()["generationId"].as_str().unwrap();
        activate_rotation(&td.root, &vault_dir, gen_id).unwrap();

        let fchmod_0700_calls = Arc::new(AtomicUsize::new(0));
        let fchmod_c = fchmod_0700_calls.clone();
        pf_hooks::set_fchmod_hook(Some(Box::new(move |_fd, mode| {
            if mode == 0o700 {
                fchmod_c.fetch_add(1, Ordering::SeqCst);
            }
            None
        })));

        let err = restore_backup(
            &td.root,
            &archive,
            outside.dir.join("restored"),
            &backup_key,
            &k2,
            Some(&k2_file),
            Some(&vault_dir.join(SELECTOR)),
        )
        .unwrap_err();
        pf_hooks::clear_all();

        assert_eq!(
            err,
            CustodyError::backup("Restore rejected; no destination was accepted")
        );
        assert_eq!(
            fchmod_0700_calls.load(Ordering::SeqCst),
            0,
            "unconfined profile restore must reject destination before creating any staging dir"
        );
        assert_eq!(fs::read_dir(&outside.dir).unwrap().count(), 0);
    }
}
