//! Project-local evidence store addressed by the SHA-256 digest of each payload.
//!
//! The store operates independently of the encrypted Vault. It traverses paths using
//! directory file descriptors and `O_NOFOLLOW`, and publishes `0o600` files atomically
//! without replacing existing entries.

use crate::json::{json_obj, parse_unique_json, JsonValue};
use crate::private_files::{
    ensure_dir_0700_at, entry_exists_at, fchmod, fstat, fsync, hex_encode, is_lower_hex_len,
    mkdirat, open_dir_fd_parts, openat_dir, openat_file_excl, openat_file_ro,
    project_parts_no_symlinks, read_all_bounded_hint, read_fd_once, renameat_excl, sha256_hex,
    unlink_if_same_reg_at, unlinkat, write_all_fd, OwnedFd, PrivateFileError, ProjectRoot,
    TempName,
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
        if let Ok(meta) = std::fs::symlink_metadata(candidate) {
            if meta.file_type().is_symlink() {
                return Err(EvidenceError::Value("symlinks are not allowed".to_string()));
            }
        }
    }
    Ok((payload, record))
}

fn open_confined_regular_file(
    root: &ProjectRoot,
    path: impl AsRef<Path>,
) -> Result<OwnedFd, EvidenceError> {
    let (_, parts) = local_parts(root, path)?;
    let Some((name, parent_parts)) = parts.split_last() else {
        return Err(EvidenceError::Value(
            "path must reference a file inside this project".to_string(),
        ));
    };
    let dir_fd = open_dir_fd_parts(root, parent_parts).map_err(|e| {
        if is_symlink_errno(&e) {
            EvidenceError::Value("symlinks are not allowed".to_string())
        } else {
            EvidenceError::Value("path must reference a file inside this project".to_string())
        }
    })?;
    let fd = openat_file_ro(dir_fd.as_raw_fd(), name).map_err(|e| {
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

fn cleanup_stage_dir(store_fd: RawFd, stage_os: &OsStr) {
    if let Ok(stage_fd) = openat_dir(store_fd, stage_os, true) {
        let _ = unlinkat(stage_fd.as_raw_fd(), OsStr::new("payload"), false);
        let _ = unlinkat(stage_fd.as_raw_fd(), OsStr::new("receipt.json"), false);
        let _ = fsync(stage_fd.as_raw_fd());
    }
    let _ = unlinkat(store_fd, stage_os, true);
    let _ = fsync(store_fd);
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
    let (_, parts) = local_parts(root, store)?;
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
        let (_, out_parts) = local_parts(root, output_path)?;
        let Some((out_name, out_parent_parts)) = out_parts.split_last() else {
            return Err(EvidenceError::Value(
                "path must reference a file inside this project".to_string(),
            ));
        };
        let out_dir_fd = open_dir_fd_parts(root, out_parent_parts).map_err(|e| {
            if is_symlink_errno(&e) {
                EvidenceError::Value("symlinks are not allowed".to_string())
            } else {
                EvidenceError::Value("path must reference a file inside this project".to_string())
            }
        })?;
        if entry_exists_at(out_dir_fd.as_raw_fd(), out_name)? {
            return Err(EvidenceError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "output file already exists",
            )));
        }
        Ok((out_dir_fd, out_name.clone()))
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
    let mut temp_identity: Option<(libc::dev_t, libc::ino_t)> = None;

    let res: Result<JsonValue, EvidenceError> = (|| {
        let temp_stat = fstat(temp_fd.as_raw_fd())?;
        temp_identity = Some((temp_stat.st_dev, temp_stat.st_ino));
        fchmod(temp_fd.as_raw_fd(), 0o600)?;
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
        if let Some((dev, ino)) = temp_identity {
            unlink_if_same_reg_at(out_dir_fd.as_raw_fd(), &out_name, dev, ino, true);
        }
    }
    if temp_exists {
        if let Some((dev, ino)) = temp_identity {
            unlink_if_same_reg_at(out_dir_fd.as_raw_fd(), temp_os, dev, ino, true);
        } else {
            let _ = unlinkat(out_dir_fd.as_raw_fd(), temp_os, false);
            let _ = fsync(out_dir_fd.as_raw_fd());
        }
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
    fchmod(store_fd.as_raw_fd(), 0o700)?;

    let stage_name =
        TempName::new::<16>(".tmp-dir-").map_err(|e| EvidenceError::Value(e.to_string()))?;
    let stage_os = stage_name.as_os_str();
    mkdirat(store_fd.as_raw_fd(), stage_os, 0o700)?;
    let mut stage_exists = true;

    let res: Result<JsonValue, EvidenceError> = (|| {
        let stage_fd = openat_dir(store_fd.as_raw_fd(), stage_os, true)?;
        fchmod(stage_fd.as_raw_fd(), 0o700)?;

        let payload_fd = evidence_open_excl(stage_fd.as_raw_fd(), OsStr::new("payload"), 0o600)?;
        fchmod(payload_fd.as_raw_fd(), 0o600)?;
        let HashedStream { digest, total } =
            stream_and_hash_fd(source_fd.as_raw_fd(), None, Some(payload_fd.as_raw_fd()))?
                .ok_or_else(|| EvidenceError::Value("hashing failed".to_string()))?;
        fsync(payload_fd.as_raw_fd())?;
        drop(payload_fd);

        let result = receipt_from_digest(&digest, total);
        let encoded_receipt = result
            .to_pretty_bytes()
            .map_err(|e| EvidenceError::Value(e.to_string()))?;
        let receipt_fd =
            evidence_open_excl(stage_fd.as_raw_fd(), OsStr::new("receipt.json"), 0o600)?;
        fchmod(receipt_fd.as_raw_fd(), 0o600)?;
        write_all_fd(receipt_fd.as_raw_fd(), &encoded_receipt)?;
        fsync(receipt_fd.as_raw_fd())?;
        drop(receipt_fd);

        fsync(stage_fd.as_raw_fd())?;
        drop(stage_fd);

        let digest_os = OsStr::new(&digest);

        match renameat_excl(
            store_fd.as_raw_fd(),
            stage_os,
            store_fd.as_raw_fd(),
            digest_os,
        ) {
            Ok(()) => {
                stage_exists = false;
                fsync(store_fd.as_raw_fd())?;
                Ok(result)
            }
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists
                    || e.raw_os_error() == Some(libc::ENOTEMPTY) =>
            {
                cleanup_stage_dir(store_fd.as_raw_fd(), stage_os);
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
        cleanup_stage_dir(store_fd.as_raw_fd(), stage_os);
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
}
