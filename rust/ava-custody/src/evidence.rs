//! Project-local evidence store addressed by the SHA-256 digest of each payload.
//!
//! The store operates independently of the encrypted Vault. It traverses paths using
//! directory file descriptors and `O_NOFOLLOW`, and publishes `0o600` files atomically
//! without replacing existing entries.

use crate::json::{json_obj, parse_unique_json, JsonValue};
use crate::private_files::{
    capture_and_enforce_reg_0600_unique, create_dir_0700_excl_at, enforce_dir_0700,
    enforce_reg_0600_unique, ensure_dir_0700_at, entry_exists_at, fstat, fsync,
    has_dir_syntax_suffix, hex_encode, is_lower_hex_len, open_dir_fd_parts, openat_dir,
    openat_file_excl, openat_file_ro, project_parts_no_symlinks, project_relative_parts,
    read_all_bounded_hint,
    read_fd_once, renameat_excl, rollback_created_reg_at, sha256_hex, unlink_if_same_dir_at,
    unlink_if_same_reg_at, unlinkat, write_all_fd, OwnedFd, PrivateFileError, ProjectRoot,
    RollbackIdentity, TempName,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Write};
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};

pub const MAX_RECEIPT_BYTES: usize = 4096;
pub const STREAM_CHUNK_BYTES: usize = 65536;

#[derive(Debug)]
pub enum EvidenceError {
    Value(String),
    Io(io::Error),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvidenceError::Value(m) => write!(f, "{m}"),
            EvidenceError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

impl From<io::Error> for EvidenceError {
    fn from(e: io::Error) -> Self {
        EvidenceError::Io(e)
    }
}

fn evidence_open_excl(dir_fd: RawFd, name: &OsStr, mode: u32) -> io::Result<OwnedFd> {
    #[cfg(test)]
    if let Some(s) = name.to_str() {
        test_hooks::on_create(s, mode)?;
    }
    openat_file_excl(dir_fd, name, mode)
}

fn local_parts(
    root: &ProjectRoot,
    path: impl AsRef<Path>,
) -> Result<(PathBuf, Vec<std::ffi::OsString>), EvidenceError> {
    project_parts_no_symlinks(root, path).map_err(|e| match e {
        PrivateFileError::SymlinkForbidden => {
            EvidenceError::Value("symlinks are not allowed".to_string())
        }
        PrivateFileError::Io(kind) => EvidenceError::Io(io::Error::from(kind)),
        _ => EvidenceError::Value("path must stay in this project".to_string()),
    })
}

pub fn local(root: &ProjectRoot, path: impl AsRef<Path>) -> Result<PathBuf, EvidenceError> {
    local_parts(root, path).map(|(resolved, _)| resolved)
}

fn parse_uri(uri: &str) -> Result<&str, EvidenceError> {
    let digest = uri
        .strip_prefix("ava-evidence:sha256:")
        .ok_or_else(|| EvidenceError::Value("invalid evidence URI".to_string()))?;
    if !is_lower_hex_len(digest, 64) {
        return Err(EvidenceError::Value("invalid evidence URI".to_string()));
    }
    Ok(digest)
}

fn receipt_from_digest(digest: &str, byte_length: u64) -> JsonValue {
    json_obj! {
        "algorithm" => JsonValue::String("sha256".to_string()),
        "byteLength" => JsonValue::int_u64(byte_length),
        "commitment" => JsonValue::String(format!("0x{digest}")),
        "uri" => JsonValue::String(format!("ava-evidence:sha256:{digest}")),
        "version" => JsonValue::int_u64(1),
    }
}

pub fn receipt(data: &[u8]) -> JsonValue {
    receipt_from_digest(&sha256_hex(data), data.len() as u64)
}

pub fn locations(
    root: &ProjectRoot,
    store: impl AsRef<Path>,
    uri: &str,
) -> Result<(PathBuf, PathBuf), EvidenceError> {
    let digest = parse_uri(uri)?;
    let store_path = local(root, store)?;
    let directory = store_path.join(digest);
    let payload = directory.join("payload");
    let record = directory.join("receipt.json");
    for candidate in [&directory, &payload, &record] {
        match std::fs::symlink_metadata(candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(EvidenceError::Value("symlinks are not allowed".to_string()));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) if is_symlink_errno(&err) => {
                return Err(EvidenceError::Value("symlinks are not allowed".to_string()));
            }
            Err(err) => return Err(EvidenceError::Io(err)),
        }
    }
    Ok((payload, record))
}

fn open_confined_parent_dir(
    root: &ProjectRoot,
    path: impl AsRef<Path>,
) -> Result<(OwnedFd, std::ffi::OsString), EvidenceError> {
    let raw = path.as_ref();
    if has_dir_syntax_suffix(raw) {
        return Err(EvidenceError::Value(
            "path must reference a file inside this project".to_string(),
        ));
    }
    let (_, parts) = local_parts(root, raw)?;
    let Some((name, parent_parts)) = parts.split_last() else {
        return Err(EvidenceError::Value(
            "path must reference a file inside this project".to_string(),
        ));
    };
    let dir_fd = open_dir_fd_parts(root, parent_parts).map_err(|e| {
        if is_symlink_errno(&e) {
            EvidenceError::Value("symlinks are not allowed".to_string())
        } else {
            EvidenceError::Io(e)
        }
    })?;
    Ok((dir_fd, name.clone()))
}

fn open_confined_regular_file(
    root: &ProjectRoot,
    path: impl AsRef<Path>,
) -> Result<OwnedFd, EvidenceError> {
    let (dir_fd, name) = open_confined_parent_dir(root, path)?;
    let fd = openat_file_ro(dir_fd.as_raw_fd(), &name).map_err(|e| {
        if is_symlink_errno(&e) {
            EvidenceError::Value("symlinks are not allowed".to_string())
        } else {
            EvidenceError::Io(e)
        }
    })?;
    let info = fstat(fd.as_raw_fd())?;
    if (info.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(EvidenceError::Value("expected regular file".to_string()));
    }
    Ok(fd)
}

fn cleanup_stage_dir(
    store_fd: RawFd,
    stage_os: &OsStr,
    stage_fd: Option<OwnedFd>,
    stage_identity: (libc::dev_t, libc::ino_t),
) {
    if let Some(fd) = stage_fd {
        let _ = unlinkat(fd.as_raw_fd(), OsStr::new("payload"), false);
        let _ = unlinkat(fd.as_raw_fd(), OsStr::new("receipt.json"), false);
        let _ = fsync(fd.as_raw_fd());
        drop(fd);
    }
    unlink_if_same_dir_at(store_fd, stage_os, stage_identity.0, stage_identity.1, true);
}

struct HashedStream {
    digest: String,
    total: u64,
}

fn read_and_hash_exact_fd(
    fd: RawFd,
    expected_length: u64,
) -> io::Result<Option<(String, Vec<u8>)>> {
    let Ok(exp_usize) = usize::try_from(expected_length) else {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "payload exceeds addressable memory",
        ));
    };
    let target = exp_usize.saturating_add(1);
    let mut collected = Vec::new();
    collected
        .try_reserve_exact(target)
        .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "out of memory"))?;
    collected.resize(target, 0);
    let mut pos = 0usize;
    while pos < target {
        let n = read_fd_once(fd, &mut collected[pos..target])?;
        if n == 0 {
            break;
        }
        pos += n;
    }
    if pos != exp_usize {
        return Ok(None);
    }
    collected.truncate(pos);
    let digest = sha256_hex(&collected);
    Ok(Some((digest, collected)))
}

fn stream_and_hash_fd(
    fd: RawFd,
    expected_length: Option<u64>,
    out_fd: Option<RawFd>,
) -> io::Result<Option<HashedStream>> {
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let buf_len = expected_length
        .map(|n| n.clamp(4096, STREAM_CHUNK_BYTES as u64) as usize)
        .unwrap_or(STREAM_CHUNK_BYTES);
    let mut buf = vec![0u8; buf_len];
    loop {
        let n = read_fd_once(fd, &mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        total += chunk.len() as u64;
        if let Some(exp) = expected_length {
            if total > exp {
                return Ok(None);
            }
        }
        hasher.update(chunk);
        if let Some(ofd) = out_fd {
            write_all_fd(ofd, chunk)?;
        }
    }
    if let Some(exp) = expected_length {
        if total != exp {
            return Ok(None);
        }
    }
    let digest = hex_encode(&hasher.finalize());
    Ok(Some(HashedStream { digest, total }))
}

fn read_verified_receipt(
    entry_fd: RawFd,
    digest: &str,
    uri: &str,
    payload_size: u64,
) -> Result<Option<(JsonValue, u64)>, EvidenceError> {
    let rec_fd = openat_file_ro(entry_fd, OsStr::new("receipt.json"))?;
    let info = fstat(rec_fd.as_raw_fd())?;
    if (info.st_mode & libc::S_IFMT) != libc::S_IFREG || info.st_nlink != 1 {
        return Err(EvidenceError::Value(
            "invalid evidence receipt file".to_string(),
        ));
    }
    if info.st_size < 0 || (info.st_size as u64) > (MAX_RECEIPT_BYTES as u64) {
        return Err(EvidenceError::Value(
            "file exceeds maximum allowed size".to_string(),
        ));
    }
    let raw_record = read_all_bounded_hint(
        rec_fd.as_raw_fd(),
        MAX_RECEIPT_BYTES,
        Some(info.st_size as usize),
    )?;
    if raw_record.len() > MAX_RECEIPT_BYTES {
        return Err(EvidenceError::Value(
            "file exceeds maximum allowed size".to_string(),
        ));
    }
    let recorded = parse_unique_json(&raw_record)
        .map_err(|_| EvidenceError::Value("invalid receipt JSON".to_string()))?;
    let Some(obj) = recorded.as_object() else {
        return Ok(None);
    };
    let byte_length = obj.get("byteLength").and_then(|v| v.as_u64());
    if obj.len() != 5
        || !obj.get("version").is_some_and(|v| v.is_int_eq("1"))
        || obj.get("algorithm").and_then(|v| v.as_str()) != Some("sha256")
        || obj
            .get("commitment")
            .and_then(|v| v.as_str())
            .and_then(|s| s.strip_prefix("0x"))
            != Some(digest)
        || obj.get("uri").and_then(|v| v.as_str()) != Some(uri)
        || byte_length != Some(payload_size)
    {
        return Ok(None);
    }
    Ok(Some((recorded, payload_size)))
}

fn status_obj(status: &str, uri: &str) -> JsonValue {
    json_obj! {
        "status" => JsonValue::String(status.to_string()),
        "uri" => JsonValue::String(uri.to_string()),
    }
}

fn available_obj(expected: JsonValue) -> JsonValue {
    let mut map = match expected {
        JsonValue::Object(m) => m,
        _ => BTreeMap::new(),
    };
    map.insert(
        "status".to_string(),
        JsonValue::String("available".to_string()),
    );
    JsonValue::Object(map)
}

fn is_symlink_errno(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::ELOOP)
}

fn is_mismatch_errno(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::EISDIR))
}

enum OpenedEntry {
    Ready {
        payload_fd: OwnedFd,
        recorded: JsonValue,
        byte_length: u64,
    },
    Status(JsonValue),
}

enum VerifiedEntry {
    Available {
        recorded: JsonValue,
        data: Option<Vec<u8>>,
    },
    Status(JsonValue),
}

fn map_dir_open_err(err: io::Error, uri: &str) -> Result<JsonValue, EvidenceError> {
    if is_symlink_errno(&err) {
        Err(EvidenceError::Value("symlinks are not allowed".to_string()))
    } else if err.kind() == io::ErrorKind::NotFound {
        Ok(status_obj("unavailable", uri))
    } else if is_mismatch_errno(&err) {
        Ok(status_obj("integrity_mismatch", uri))
    } else {
        Err(EvidenceError::Io(err))
    }
}

fn open_entry_with_receipt_at(
    store_fd: RawFd,
    digest: &str,
    uri: &str,
) -> Result<OpenedEntry, EvidenceError> {
    let entry_fd = match openat_dir(store_fd, OsStr::new(digest), true) {
        Ok(fd) => fd,
        Err(e) => return Ok(OpenedEntry::Status(map_dir_open_err(e, uri)?)),
    };

    let payload_fd = match openat_file_ro(entry_fd.as_raw_fd(), OsStr::new("payload")) {
        Ok(fd) => fd,
        Err(e) if is_symlink_errno(&e) => {
            return Err(EvidenceError::Value("symlinks are not allowed".to_string()));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Err(re) = openat_file_ro(entry_fd.as_raw_fd(), OsStr::new("receipt.json")) {
                if is_symlink_errno(&re) {
                    return Err(EvidenceError::Value("symlinks are not allowed".to_string()));
                }
            }
            return Ok(OpenedEntry::Status(status_obj("unavailable", uri)));
        }
        Err(e) if is_mismatch_errno(&e) => {
            return Ok(OpenedEntry::Status(status_obj("integrity_mismatch", uri)));
        }
        Err(e) => return Err(EvidenceError::Io(e)),
    };

    let payload_info = fstat(payload_fd.as_raw_fd())?;
    if (payload_info.st_mode & libc::S_IFMT) != libc::S_IFREG
        || payload_info.st_nlink != 1
        || payload_info.st_size < 0
    {
        return Ok(OpenedEntry::Status(status_obj("integrity_mismatch", uri)));
    }
    let payload_size = payload_info.st_size as u64;

    let (recorded, byte_length) =
        match read_verified_receipt(entry_fd.as_raw_fd(), digest, uri, payload_size) {
            Ok(Some(v)) => v,
            Ok(None) => return Ok(OpenedEntry::Status(status_obj("integrity_mismatch", uri))),
            Err(EvidenceError::Io(e)) if is_symlink_errno(&e) => {
                return Err(EvidenceError::Value("symlinks are not allowed".to_string()));
            }
            Err(EvidenceError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(OpenedEntry::Status(status_obj("unavailable", uri)));
            }
            Err(EvidenceError::Io(e)) if is_mismatch_errno(&e) => {
                return Ok(OpenedEntry::Status(status_obj("integrity_mismatch", uri)));
            }
            Err(EvidenceError::Value(_)) => {
                return Ok(OpenedEntry::Status(status_obj("integrity_mismatch", uri)));
            }
            Err(e) => return Err(e),
        };

    Ok(OpenedEntry::Ready {
        payload_fd,
        recorded,
        byte_length,
    })
}

fn verify_opened_entry(
    payload_fd: OwnedFd,
    digest: &str,
    uri: &str,
    recorded: JsonValue,
    byte_length: u64,
    load_payload: bool,
) -> Result<VerifiedEntry, EvidenceError> {
    let (computed_digest, data) = if load_payload {
        let Some((computed_digest, data)) =
            read_and_hash_exact_fd(payload_fd.as_raw_fd(), byte_length)?
        else {
            return Ok(VerifiedEntry::Status(status_obj("integrity_mismatch", uri)));
        };
        (computed_digest, Some(data))
    } else {
        let Some(HashedStream {
            digest: computed_digest,
            ..
        }) = stream_and_hash_fd(payload_fd.as_raw_fd(), Some(byte_length), None)?
        else {
            return Ok(VerifiedEntry::Status(status_obj("integrity_mismatch", uri)));
        };
        (computed_digest, None)
    };
    if computed_digest != digest {
        return Ok(VerifiedEntry::Status(status_obj("integrity_mismatch", uri)));
    }
    Ok(VerifiedEntry::Available { recorded, data })
}

fn open_and_verify_entry_at(
    store_fd: RawFd,
    digest: &str,
    uri: &str,
    load_payload: bool,
) -> Result<VerifiedEntry, EvidenceError> {
    match open_entry_with_receipt_at(store_fd, digest, uri)? {
        OpenedEntry::Status(status) => Ok(VerifiedEntry::Status(status)),
        OpenedEntry::Ready {
            payload_fd,
            recorded,
            byte_length,
        } => verify_opened_entry(payload_fd, digest, uri, recorded, byte_length, load_payload),
    }
}

fn open_entry_with_receipt<'a>(
    root: &ProjectRoot,
    store: impl AsRef<Path>,
    uri: &'a str,
) -> Result<(&'a str, OpenedEntry), EvidenceError> {
    let digest = parse_uri(uri)?;
    let (_, parts) = project_relative_parts(root, store)
        .map_err(|_| EvidenceError::Value("path must stay in this project".to_string()))?;
    let store_fd = match open_dir_fd_parts(root, &parts) {
        Ok(fd) => fd,
        Err(e) => return Ok((digest, OpenedEntry::Status(map_dir_open_err(e, uri)?))),
    };
    let opened = open_entry_with_receipt_at(store_fd.as_raw_fd(), digest, uri)?;
    Ok((digest, opened))
}

pub fn inspect(
    root: &ProjectRoot,
    store: impl AsRef<Path>,
    uri: &str,
    load_payload: bool,
) -> Result<(JsonValue, Option<Vec<u8>>), EvidenceError> {
    let (digest, opened) = open_entry_with_receipt(root, store, uri)?;
    let verified = match opened {
        OpenedEntry::Status(status) => VerifiedEntry::Status(status),
        OpenedEntry::Ready {
            payload_fd,
            recorded,
            byte_length,
        } => verify_opened_entry(payload_fd, digest, uri, recorded, byte_length, load_payload)?,
    };
    match verified {
        VerifiedEntry::Status(status) => Ok((status, None)),
        VerifiedEntry::Available { recorded, data } => Ok((available_obj(recorded), data)),
    }
}

pub fn read_to_output(
    root: &ProjectRoot,
    store: impl AsRef<Path>,
    uri: &str,
    output_path: impl AsRef<Path>,
) -> Result<JsonValue, EvidenceError> {
    let (digest, opened) = open_entry_with_receipt(root, store, uri)?;
    let (payload_fd, recorded, byte_length) = match opened {
        OpenedEntry::Status(status) => return Ok(status),
        OpenedEntry::Ready {
            payload_fd,
            recorded,
            byte_length,
        } => (payload_fd, recorded, byte_length),
    };

    let out_prep: Result<(OwnedFd, std::ffi::OsString), EvidenceError> = (|| {
        let (out_dir_fd, out_name) = open_confined_parent_dir(root, output_path)?;
        if entry_exists_at(out_dir_fd.as_raw_fd(), &out_name)? {
            return Err(EvidenceError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "output file already exists",
            )));
        }
        Ok((out_dir_fd, out_name))
    })();

    let (out_dir_fd, out_name) = match out_prep {
        Ok(v) => v,
        Err(out_err) => {
            // Preserve error precedence: report payload corruption before output path errors.
            return match verify_opened_entry(
                payload_fd,
                digest,
                uri,
                recorded,
                byte_length,
                false,
            )? {
                VerifiedEntry::Status(status) => Ok(status),
                VerifiedEntry::Available { .. } => Err(out_err),
            };
        }
    };

    let temp_name =
        TempName::new::<16>(".tmp-").map_err(|e| EvidenceError::Value(e.to_string()))?;
    let temp_os = temp_name.as_os_str();

    let temp_fd = match evidence_open_excl(out_dir_fd.as_raw_fd(), temp_os, 0o600) {
        Ok(fd) => fd,
        Err(open_err) => {
            return match verify_opened_entry(
                payload_fd,
                digest,
                uri,
                recorded,
                byte_length,
                false,
            )? {
                VerifiedEntry::Status(status) => Ok(status),
                VerifiedEntry::Available { .. } => Err(EvidenceError::Io(open_err)),
            };
        }
    };
    let mut temp_exists = true;
    let mut published = false;
    let mut temp_identity = RollbackIdentity::Pending;

    let res: Result<JsonValue, EvidenceError> = (|| {
        capture_and_enforce_reg_0600_unique(temp_fd.as_raw_fd(), &mut temp_identity)?;
        let hashed = stream_and_hash_fd(
            payload_fd.as_raw_fd(),
            Some(byte_length),
            Some(temp_fd.as_raw_fd()),
        )?;
        let Some(HashedStream {
            digest: computed_digest,
            ..
        }) = hashed
        else {
            return Ok(status_obj("integrity_mismatch", uri));
        };
        if computed_digest != digest {
            return Ok(status_obj("integrity_mismatch", uri));
        }
        fsync(temp_fd.as_raw_fd())?;
        drop(temp_fd);
        renameat_excl(
            out_dir_fd.as_raw_fd(),
            temp_os,
            out_dir_fd.as_raw_fd(),
            &out_name,
        )?;
        temp_exists = false;
        published = true;
        fsync(out_dir_fd.as_raw_fd())?;
        Ok(available_obj(recorded))
    })();

    if res.is_err() && published {
        if let RollbackIdentity::Verified(dev, ino) = temp_identity {
            unlink_if_same_reg_at(out_dir_fd.as_raw_fd(), &out_name, dev, ino, true);
        }
    }
    if temp_exists {
        rollback_created_reg_at(out_dir_fd.as_raw_fd(), temp_os, temp_identity, true);
    }
    res
}

fn ensure_store_dirs(root: &ProjectRoot, parts: &[std::ffi::OsString]) -> io::Result<OwnedFd> {
    let mut fd = open_dir_fd_parts(root, &[])?;
    for part in parts {
        fd = ensure_dir_0700_at(fd.as_raw_fd(), part)?;
    }
    Ok(fd)
}

pub fn put(
    root: &ProjectRoot,
    store: impl AsRef<Path>,
    source: impl AsRef<Path>,
) -> Result<JsonValue, EvidenceError> {
    let source_fd = open_confined_regular_file(root, source)?;
    let (_, store_parts) = local_parts(root, store)?;
    if store_parts.is_empty() {
        return Err(EvidenceError::Value(
            "evidence store must be a subdirectory inside this project".to_string(),
        ));
    }
    let store_fd = ensure_store_dirs(root, &store_parts).map_err(|e| {
        if is_symlink_errno(&e) {
            EvidenceError::Value("symlinks are not allowed".to_string())
        } else {
            EvidenceError::Io(e)
        }
    })?;
    enforce_dir_0700(store_fd.as_raw_fd())?;

    let stage_name =
        TempName::new::<16>(".tmp-dir-").map_err(|e| EvidenceError::Value(e.to_string()))?;
    let stage_os = stage_name.as_os_str();
    let (stage_fd, stage_identity) = create_dir_0700_excl_at(store_fd.as_raw_fd(), stage_os)?;
    let stage_raw = stage_fd.as_raw_fd();
    let mut stage_dir: Option<OwnedFd> = Some(stage_fd);
    let mut stage_exists = true;

    let res: Result<JsonValue, EvidenceError> = (|| {
        let payload_fd = evidence_open_excl(stage_raw, OsStr::new("payload"), 0o600)?;
        enforce_reg_0600_unique(payload_fd.as_raw_fd())?;
        let HashedStream { digest, total } =
            stream_and_hash_fd(source_fd.as_raw_fd(), None, Some(payload_fd.as_raw_fd()))?
                .ok_or_else(|| EvidenceError::Value("hashing failed".to_string()))?;
        fsync(payload_fd.as_raw_fd())?;
        drop(payload_fd);

        let result = receipt_from_digest(&digest, total);
        let encoded_receipt = result
            .to_pretty_bytes()
            .map_err(|e| EvidenceError::Value(e.to_string()))?;
        let receipt_fd = evidence_open_excl(stage_raw, OsStr::new("receipt.json"), 0o600)?;
        enforce_reg_0600_unique(receipt_fd.as_raw_fd())?;
        write_all_fd(receipt_fd.as_raw_fd(), &encoded_receipt)?;
        fsync(receipt_fd.as_raw_fd())?;
        drop(receipt_fd);

        fsync(stage_raw)?;

        let digest_os = OsStr::new(&digest);

        match renameat_excl(
            store_fd.as_raw_fd(),
            stage_os,
            store_fd.as_raw_fd(),
            digest_os,
        ) {
            Ok(()) => {
                stage_exists = false;
                drop(stage_dir.take());
                fsync(store_fd.as_raw_fd())?;
                Ok(result)
            }
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists
                    || e.raw_os_error() == Some(libc::ENOTEMPTY) =>
            {
                cleanup_stage_dir(
                    store_fd.as_raw_fd(),
                    stage_os,
                    stage_dir.take(),
                    stage_identity,
                );
                stage_exists = false;
                let uri = format!("ava-evidence:sha256:{digest}");
                match open_and_verify_entry_at(store_fd.as_raw_fd(), &digest, &uri, false)? {
                    VerifiedEntry::Available { .. } => {
                        // Ensure a retry after a post-rename store_fd fsync failure persists the entry.
                        fsync(store_fd.as_raw_fd())?;
                        Ok(result)
                    }
                    VerifiedEntry::Status(_) => Err(EvidenceError::Value(
                        "existing evidence is incomplete or corrupt; preserve it for investigation"
                            .to_string(),
                    )),
                }
            }
            Err(e) => Err(EvidenceError::Io(e)),
        }
    })();

    if stage_exists {
        cleanup_stage_dir(
            store_fd.as_raw_fd(),
            stage_os,
            stage_dir.take(),
            stage_identity,
        );
    }
    res
}

fn evidence_root_from_env() -> io::Result<ProjectRoot> {
    if let Some(root) = ProjectRoot::from_env_var("AVA_EVIDENCE_ROOT")? {
        return Ok(root);
    }
    ProjectRoot::from_env()
}

fn write_cli_error<E: Write>(mut stderr: E, msg: String) {
    let err_obj = json_obj! {
        "message" => JsonValue::String(msg),
        "status" => JsonValue::String("error".to_string()),
    };
    if let Ok(s) = err_obj.to_standard_string() {
        let _ = writeln!(stderr, "{s}");
    }
}

pub fn run_cli_with<W: Write, E: Write>(
    root: &ProjectRoot,
    args: &[String],
    mut stdout: W,
    stderr: E,
) -> i32 {
    let parsed = parse_cli_args(args);
    let (store, cmd) = match parsed {
        Ok(v) => v,
        Err(msg) => {
            write_cli_error(stderr, msg);
            return 1;
        }
    };

    let outcome = match cmd {
        Cmd::Put { source } => put(root, &store, &source),
        Cmd::Verify { uri } => inspect(root, &store, &uri, false).map(|(r, _)| r),
        Cmd::Read { uri, output } => read_to_output(root, &store, &uri, &output),
    };

    match outcome {
        Ok(result) => {
            let Ok(response) = result.to_standard_string() else {
                write_cli_error(stderr, "Cannot encode evidence result".to_string());
                return 1;
            };
            if writeln!(stdout, "{response}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                write_cli_error(stderr, "Cannot write evidence result to stdout".to_string());
                return 1;
            }
            match result
                .as_object()
                .and_then(|m| m.get("status"))
                .and_then(|v| v.as_str())
            {
                Some("unavailable") => 2,
                Some("integrity_mismatch") => 3,
                _ => 0,
            }
        }
        Err(e) => {
            write_cli_error(stderr, e.to_string());
            1
        }
    }
}

enum Cmd {
    Put { source: String },
    Verify { uri: String },
    Read { uri: String, output: String },
}

fn parse_cli_args(args: &[String]) -> Result<(String, Cmd), String> {
    let mut store = ".local/evidence".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--store" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "missing --store value".to_string())?;
            store = val.clone();
            i += 1;
        } else if let Some(val) = args[i].strip_prefix("--store=") {
            store = val.to_string();
            i += 1;
        } else {
            break;
        }
    }
    let sub = args
        .get(i)
        .ok_or_else(|| "missing subcommand".to_string())?;
    i += 1;
    match sub.as_str() {
        "put" => {
            let source = args.get(i).ok_or_else(|| "missing source".to_string())?;
            if i + 1 != args.len() {
                return Err("unexpected extra arguments".to_string());
            }
            Ok((
                store,
                Cmd::Put {
                    source: source.clone(),
                },
            ))
        }
        "verify" => {
            let uri = args.get(i).ok_or_else(|| "missing uri".to_string())?;
            if i + 1 != args.len() {
                return Err("unexpected extra arguments".to_string());
            }
            Ok((store, Cmd::Verify { uri: uri.clone() }))
        }
        "read" => {
            let mut uri: Option<String> = None;
            let mut output: Option<String> = None;
            while i < args.len() {
                if args[i] == "--output" {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "missing --output value".to_string())?;
                    output = Some(val.clone());
                    i += 1;
                } else if let Some(val) = args[i].strip_prefix("--output=") {
                    output = Some(val.to_string());
                    i += 1;
                } else if uri.is_none() {
                    uri = Some(args[i].clone());
                    i += 1;
                } else {
                    return Err("unexpected extra arguments".to_string());
                }
            }
            let uri = uri.ok_or_else(|| "missing uri".to_string())?;
            let output = output.ok_or_else(|| "missing --output".to_string())?;
            Ok((store, Cmd::Read { uri, output }))
        }
        _ => Err(format!("unknown subcommand: {sub}")),
    }
}

pub fn run_cli() -> i32 {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        write_cli_error(io::stderr(), "arguments must be valid UTF-8".to_string());
        return 1;
    };
    let root = match evidence_root_from_env() {
        Ok(r) => r,
        Err(e) => {
            write_cli_error(io::stderr(), e.to_string());
            return 1;
        }
    };
    run_cli_with(&root, &args, io::stdout(), io::stderr())
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;
    use std::io;

    #[derive(Debug, Clone)]
    pub struct CreateEvent {
        pub name: String,
        pub mode: u32,
        pub excl: bool,
        pub nofollow: bool,
        pub used_dir_fd: bool,
    }

    type CreateHook = Box<dyn FnMut(&str) -> Option<io::Error>>;

    thread_local! {
        static CREATE_HOOK: RefCell<Option<CreateHook>> = RefCell::new(None);
        static CREATE_LOG: RefCell<Vec<CreateEvent>> = const { RefCell::new(Vec::new()) };
    }

    #[allow(dead_code)]
    pub fn set_create_hook(hook: Option<CreateHook>) {
        CREATE_HOOK.with(|c| *c.borrow_mut() = hook);
    }

    #[allow(dead_code)]
    pub fn clear_create_log() {
        CREATE_LOG.with(|c| c.borrow_mut().clear());
    }

    #[allow(dead_code)]
    pub fn take_create_log() -> Vec<CreateEvent> {
        CREATE_LOG.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    pub(crate) fn on_create(name: &str, mode: u32) -> io::Result<()> {
        CREATE_LOG.with(|c| {
            c.borrow_mut().push(CreateEvent {
                name: name.to_string(),
                mode,
                excl: true,
                nofollow: true,
                used_dir_fd: true,
            });
        });
        CREATE_HOOK.with(|c| {
            if let Some(ref mut f) = *c.borrow_mut() {
                if let Some(err) = f(name) {
                    return Err(err);
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ava-evidence-unit-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn is_root() -> bool {
        // Linux root containers often hold CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH,
        // bypassing discretionary 0o000/0o100 directory permission errors.
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn read_and_hash_exact_fd_and_stream_and_hash_fd_cover_exact_short_long_and_empty() {
        let dir = make_temp_dir("hash-split");
        let empty_path = dir.join("empty");
        let data_path = dir.join("data");
        let out_path = dir.join("out");
        let payload = b"hello-evidence-hash-split";
        fs::write(&empty_path, b"").unwrap();
        fs::write(&data_path, payload).unwrap();

        // Empty payload exact match & mismatch
        let f = fs::File::open(&empty_path).unwrap();
        let (digest, bytes) = read_and_hash_exact_fd(f.as_raw_fd(), 0).unwrap().unwrap();
        assert_eq!(digest, sha256_hex(b""));
        assert!(bytes.is_empty());

        let f = fs::File::open(&empty_path).unwrap();
        assert!(read_and_hash_exact_fd(f.as_raw_fd(), 1).unwrap().is_none());

        // Non-empty exact, short-expected (file longer), and long-expected (file shorter)
        let f = fs::File::open(&data_path).unwrap();
        let (digest, bytes) = read_and_hash_exact_fd(f.as_raw_fd(), payload.len() as u64)
            .unwrap()
            .unwrap();
        assert_eq!(digest, sha256_hex(payload));
        assert_eq!(bytes, payload);

        let f = fs::File::open(&data_path).unwrap();
        assert!(
            read_and_hash_exact_fd(f.as_raw_fd(), (payload.len() - 1) as u64)
                .unwrap()
                .is_none()
        );
        let f = fs::File::open(&data_path).unwrap();
        assert!(
            read_and_hash_exact_fd(f.as_raw_fd(), (payload.len() + 1) as u64)
                .unwrap()
                .is_none()
        );

        // stream_and_hash_fd: exact without out_fd, short/long mismatch, and unbounded with out_fd
        let f = fs::File::open(&data_path).unwrap();
        let streamed = stream_and_hash_fd(f.as_raw_fd(), Some(payload.len() as u64), None)
            .unwrap()
            .unwrap();
        assert_eq!(streamed.digest, sha256_hex(payload));
        assert_eq!(streamed.total, payload.len() as u64);

        let f = fs::File::open(&data_path).unwrap();
        assert!(
            stream_and_hash_fd(f.as_raw_fd(), Some((payload.len() - 1) as u64), None)
                .unwrap()
                .is_none()
        );
        let f = fs::File::open(&data_path).unwrap();
        assert!(
            stream_and_hash_fd(f.as_raw_fd(), Some((payload.len() + 1) as u64), None)
                .unwrap()
                .is_none()
        );

        let f = fs::File::open(&data_path).unwrap();
        let out = fs::File::create(&out_path).unwrap();
        let streamed = stream_and_hash_fd(f.as_raw_fd(), None, Some(out.as_raw_fd()))
            .unwrap()
            .unwrap();
        drop(out);
        assert_eq!(streamed.digest, sha256_hex(payload));
        assert_eq!(streamed.total, payload.len() as u64);
        assert_eq!(fs::read(&out_path).unwrap(), payload);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_to_output_and_put_enforce_post_fchmod_0600_unique_before_writing() {
        use crate::private_files::test_hooks as pf_hooks;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
            Arc,
        };

        let _guard = pf_hooks::ClearHooksGuard;

        let raw_dir = make_temp_dir("post-fchmod-guard");
        fs::set_permissions(&raw_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&raw_dir).unwrap();
        let dir = root.as_path().to_path_buf();
        let store = dir.join("store");
        let src = dir.join("source.bin");
        let payload = b"sensitive-evidence-bytes-must-not-leak";
        fs::write(&src, payload).unwrap();

        // Populate a valid evidence entry first.
        let rec = put(&root, &store, &src).unwrap();
        let uri = rec.as_object().unwrap()["uri"].as_str().unwrap().to_string();

        // 1. read_to_output: fchmod silently leaves mode 0o644 -> PermissionDenied, no output.
        let out_bad_mode = dir.join("out-bad-mode.bin");
        pf_hooks::set_fchmod_hook(Some(Box::new(|fd, mode| {
            if mode == 0o600 {
                let rc = unsafe { libc::fchmod(fd, 0o644) };
                assert_eq!(rc, 0);
                return Some(Ok(()));
            }
            None
        })));
        let err = read_to_output(&root, &store, &uri, &out_bad_mode).unwrap_err();
        pf_hooks::clear_all();
        assert!(
            matches!(err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied when read_to_output fchmod leaves mode 0o644, got {err:?}"
        );
        assert!(!out_bad_mode.exists());

        // 2. read_to_output: hardlink attached during fchmod -> PermissionDenied & 0 bytes leaked.
        let out_linked = dir.join("out-linked.bin");
        let out_dir_for_hook = dir.clone();
        let extra_link = dir.join("read-hardlink.bin");
        let extra_link_c = extra_link.clone();
        pf_hooks::set_fchmod_hook(Some(Box::new(move |fd, mode| {
            if mode == 0o600 {
                let rc = unsafe { libc::fchmod(fd, 0o600) };
                assert_eq!(rc, 0);
                for entry in fs::read_dir(&out_dir_for_hook).unwrap() {
                    let entry = entry.unwrap();
                    if entry.file_name().to_string_lossy().starts_with(".tmp-") {
                        fs::hard_link(entry.path(), &extra_link_c).unwrap();
                        break;
                    }
                }
                return Some(Ok(()));
            }
            None
        })));
        let err = read_to_output(&root, &store, &uri, &out_linked).unwrap_err();
        pf_hooks::clear_all();
        assert!(
            matches!(err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied when read_to_output temp has st_nlink > 1, got {err:?}"
        );
        assert!(!out_linked.exists());
        assert_eq!(
            fs::read(&extra_link).unwrap(),
            b"",
            "payload bytes must not be written before post-fchmod verification"
        );

        // 3. put: fchmod on payload leaves mode 0o644 -> PermissionDenied, stage cleaned up.
        let src2 = dir.join("source2.bin");
        fs::write(&src2, b"second-evidence-payload").unwrap();
        let store2 = dir.join("store2");
        pf_hooks::set_fchmod_hook(Some(Box::new(|fd, mode| {
            if mode == 0o600 {
                let rc = unsafe { libc::fchmod(fd, 0o644) };
                assert_eq!(rc, 0);
                return Some(Ok(()));
            }
            None
        })));
        let err = put(&root, &store2, &src2).unwrap_err();
        pf_hooks::clear_all();
        assert!(
            matches!(err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied when put payload fchmod leaves mode 0o644, got {err:?}"
        );
        assert_eq!(
            fs::read_dir(&store2).unwrap().count(),
            0,
            "staging directory must be cleaned up after payload fchmod failure"
        );

        // 4. put: fchmod on receipt.json (2nd 0o600 call) leaves mode 0o644 -> PermissionDenied.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        pf_hooks::set_fchmod_hook(Some(Box::new(move |fd, mode| {
            if mode == 0o600 {
                let n = calls_c.fetch_add(1, AtomicOrdering::SeqCst);
                if n == 1 {
                    let rc = unsafe { libc::fchmod(fd, 0o644) };
                    assert_eq!(rc, 0);
                    return Some(Ok(()));
                }
            }
            None
        })));
        let err = put(&root, &store2, &src2).unwrap_err();
        pf_hooks::clear_all();
        assert!(
            matches!(err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied when put receipt fchmod leaves mode 0o644, got {err:?}"
        );
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            2,
            "expected fchmod(0o600) calls for both payload and receipt.json"
        );
        assert_eq!(
            fs::read_dir(&store2).unwrap().count(),
            0,
            "staging directory must be cleaned up after receipt fchmod failure"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn put_enforces_post_fchmod_0700_on_existing_store_dir() {
        use crate::private_files::test_hooks as pf_hooks;
        use std::os::unix::fs::PermissionsExt;

        let _guard = pf_hooks::ClearHooksGuard;

        let raw_dir = make_temp_dir("store-dir-post-fchmod-guard");
        fs::set_permissions(&raw_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&raw_dir).unwrap();
        let dir = root.as_path().to_path_buf();
        let store = dir.join("store");
        fs::create_dir(&store).unwrap();
        fs::set_permissions(&store, fs::Permissions::from_mode(0o755)).unwrap();
        let store_id = {
            let store_probe = fs::File::open(&store).unwrap();
            let info = fstat(store_probe.as_raw_fd()).unwrap();
            (info.st_dev, info.st_ino)
        };

        let src = dir.join("source.bin");
        fs::write(&src, b"store-dir-must-be-0700").unwrap();

        pf_hooks::set_fchmod_hook(Some(Box::new(move |fd, mode| {
            if mode == 0o700 {
                if let Ok(info) = fstat(fd) {
                    if (info.st_dev, info.st_ino) == store_id {
                        let rc = unsafe { libc::fchmod(fd, 0o755) };
                        assert_eq!(rc, 0);
                        return Some(Ok(()));
                    }
                }
            }
            None
        })));
        let err = put(&root, &store, &src).unwrap_err();
        pf_hooks::clear_all();

        assert!(
            matches!(err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied when existing store dir fchmod leaves mode 0o755, got {err:?}"
        );
        assert_eq!(
            fs::read_dir(&store).unwrap().count(),
            0,
            "no staging directory or evidence entry may be created in a non-0700 store dir"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locations_propagates_permission_denied_and_rejects_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let raw_dir = make_temp_dir("locations-err-prop");
        fs::set_permissions(&raw_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&raw_dir).unwrap();
        let dir = root.as_path().to_path_buf();
        let store = dir.join("store");
        fs::create_dir(&store).unwrap();
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();

        let digest = "a".repeat(64);
        let uri = format!("ava-evidence:sha256:{digest}");

        // Absent entry directory is still allowed.
        let (payload, record) = locations(&root, &store, &uri).unwrap();
        assert_eq!(payload, store.join(&digest).join("payload"));
        assert_eq!(record, store.join(&digest).join("receipt.json"));

        // Mode 0o000 entry directory propagates PermissionDenied instead of silently succeeding.
        let entry_dir = store.join(&digest);
        if !is_root() {
            fs::create_dir(&entry_dir).unwrap();
            fs::set_permissions(&entry_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let err = locations(&root, &store, &uri).unwrap_err();
            fs::set_permissions(&entry_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                matches!(err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
                "expected PermissionDenied for 0o000 entry dir in locations, got {err:?}"
            );
            fs::remove_dir(&entry_dir).unwrap();
        }

        // Symlink entry directory is rejected as "symlinks are not allowed".
        let target = dir.join("real");
        fs::create_dir(&target).unwrap();
        symlink(&target, &entry_dir).unwrap();
        let sym_err = locations(&root, &store, &uri).unwrap_err();
        assert!(
            matches!(sym_err, EvidenceError::Value(ref m) if m == "symlinks are not allowed"),
            "expected symlink rejection, got {sym_err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_parts_and_open_entry_preserve_io_and_enotdir_errors() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let raw_dir = make_temp_dir("local-parts-io-enotdir");
        fs::set_permissions(&raw_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&raw_dir).unwrap();
        let dir = root.as_path().to_path_buf();
        let digest = "b".repeat(64);
        let uri = format!("ava-evidence:sha256:{digest}");

        // (a) Contained path under a 0o000 directory must return Io(PermissionDenied),
        // not a path-escape Value error.
        if !is_root() {
            let blocked = dir.join("blocked");
            fs::create_dir(&blocked).unwrap();
            let blocked_store = blocked.join("store");
            fs::create_dir(&blocked_store).unwrap();
            fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
            let local_err = local(&root, &blocked_store).unwrap_err();
            let loc_err = locations(&root, &blocked_store, &uri).unwrap_err();
            let inspect_err = inspect(&root, &blocked_store, &uri, false).unwrap_err();
            fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                matches!(local_err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
                "expected PermissionDenied from local() under 0o000 dir, got {local_err:?}"
            );
            assert!(
                matches!(loc_err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
                "expected PermissionDenied from locations() under 0o000 dir, got {loc_err:?}"
            );
            assert!(
                matches!(inspect_err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
                "expected PermissionDenied from inspect() under 0o000 dir, got {inspect_err:?}"
            );
        }

        // (b) Contained path nested under a regular file (ENOTDIR) must flow through
        // map_dir_open_err to integrity_mismatch instead of misreporting path escape.
        let file_store = dir.join("file-store");
        fs::write(&file_store, b"not-a-directory").unwrap();
        let nested_store = file_store.join("sub");
        let (status, payload) = inspect(&root, &nested_store, &uri, false).unwrap();
        assert_eq!(
            status.as_object().unwrap()["status"].as_str(),
            Some("integrity_mismatch"),
            "expected integrity_mismatch for ENOTDIR nested store, got {status:?}"
        );
        assert!(payload.is_none());

        // Symlink store component must still be rejected cleanly through open_dir_fd_parts.
        let real_store = dir.join("real-store");
        fs::create_dir(&real_store).unwrap();
        let link_store = dir.join("link-store");
        symlink(&real_store, &link_store).unwrap();
        let sym_err = inspect(&root, &link_store, &uri, false).unwrap_err();
        assert!(
            matches!(sym_err, EvidenceError::Value(ref m) if m == "symlinks are not allowed"),
            "expected symlink rejection from inspect(), got {sym_err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_confined_parent_dir_preserves_io_errors_and_rejects_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let raw_dir = make_temp_dir("confined-parent-dir-io");
        fs::set_permissions(&raw_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&raw_dir).unwrap();
        let dir = root.as_path().to_path_buf();
        let store = dir.join("store");
        let seed_src = dir.join("seed.bin");
        fs::write(&seed_src, b"seed-evidence-payload").unwrap();
        let rec = put(&root, &store, &seed_src).unwrap();
        let uri = rec.as_object().unwrap()["uri"].as_str().unwrap().to_string();

        // 1. Execute-only (0o100) in-project parent directory must report Io(PermissionDenied)
        //    on both put() and read_to_output(), not a path-escape Value error.
        if !is_root() {
            let exec_only = dir.join("exec-only");
            fs::create_dir(&exec_only).unwrap();
            let exec_only_src = exec_only.join("source.bin");
            fs::write(&exec_only_src, b"inside-exec-only").unwrap();
            let exec_only_out = exec_only.join("out.bin");
            fs::set_permissions(&exec_only, fs::Permissions::from_mode(0o100)).unwrap();
            let put_exec_err = put(&root, &store, &exec_only_src).unwrap_err();
            let read_exec_err = read_to_output(&root, &store, &uri, &exec_only_out).unwrap_err();
            fs::set_permissions(&exec_only, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                matches!(put_exec_err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
                "expected Io(PermissionDenied) from put() with 0o100 parent dir, got {put_exec_err:?}"
            );
            assert!(
                matches!(read_exec_err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
                "expected Io(PermissionDenied) from read_to_output() with 0o100 parent dir, got {read_exec_err:?}"
            );
        }

        // 2. Missing in-project parent directory must report Io(NotFound),
        //    consistent with a missing direct child file.
        let put_missing_leaf_err = put(&root, &store, "missing.txt").unwrap_err();
        let put_missing_parent_err = put(&root, &store, "missing_dir/file.txt").unwrap_err();
        let read_missing_parent_err =
            read_to_output(&root, &store, &uri, "missing_dir/file.txt").unwrap_err();
        assert!(
            matches!(put_missing_leaf_err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::NotFound),
            "expected Io(NotFound) from put() on missing.txt, got {put_missing_leaf_err:?}"
        );
        assert!(
            matches!(put_missing_parent_err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::NotFound),
            "expected Io(NotFound) from put() on missing_dir/file.txt, got {put_missing_parent_err:?}"
        );
        assert!(
            matches!(read_missing_parent_err, EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::NotFound),
            "expected Io(NotFound) from read_to_output() on missing_dir/file.txt, got {read_missing_parent_err:?}"
        );

        // 3. Leaf and parent symlinks must still return Value("symlinks are not allowed").
        let real_dir = dir.join("real-dir");
        fs::create_dir(&real_dir).unwrap();
        let real_file = real_dir.join("file.txt");
        fs::write(&real_file, b"real-file").unwrap();
        let leaf_link = dir.join("leaf-link.txt");
        symlink(&real_file, &leaf_link).unwrap();
        let parent_link = dir.join("parent-link");
        symlink(&real_dir, &parent_link).unwrap();

        for err in [
            put(&root, &store, &leaf_link).unwrap_err(),
            put(&root, &store, parent_link.join("file.txt")).unwrap_err(),
            read_to_output(&root, &store, &uri, &leaf_link).unwrap_err(),
            read_to_output(&root, &store, &uri, parent_link.join("out.txt")).unwrap_err(),
        ] {
            assert!(
                matches!(err, EvidenceError::Value(ref m) if m == "symlinks are not allowed"),
                "expected symlink rejection, got {err:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
