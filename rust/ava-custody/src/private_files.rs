//! POSIX I/O for private files, with project path confinement and canonical encoding helpers.
//!
//! File operations use open directory descriptors to avoid resolving a checked path again.
//! `OwnedFd` closes each descriptor on drop.

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;
#[cfg(test)]
use zeroize::Zeroize;
use zeroize::Zeroizing;

pub const RECEIPT_FIELDS: [&str; 7] = [
    "appId",
    "caseId",
    "ciphertextHash",
    "materialClass",
    "policyId",
    "resourceId",
    "uri",
];

/// RAII wrapper around a POSIX file descriptor.
#[derive(Debug)]
pub struct OwnedFd(std::os::fd::OwnedFd);

impl OwnedFd {
    /// Wrap a freshly opened, exclusively owned file descriptor.
    ///
    /// # Safety
    /// `fd` must be a valid, open file descriptor owned exclusively by the caller.
    unsafe fn from_raw(fd: RawFd) -> Self {
        debug_assert!(fd >= 0);
        // SAFETY: Caller guarantees `fd` is a valid, exclusively owned file descriptor.
        Self(unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.0)
    }
}

/// Advisory `flock(2)` guard that owns the directory file descriptor.
///
/// The guard releases the lock with `LOCK_UN` before closing the descriptor. Acquire it
/// only at public entry points, since an internal helper may run while its caller already
/// holds the exclusive lock.
#[derive(Debug)]
pub struct DirFlock {
    fd: OwnedFd,
}

impl DirFlock {
    /// Acquire a blocking shared (`LOCK_SH`) advisory lock, retrying on `EINTR`.
    pub fn lock_shared(fd: OwnedFd) -> io::Result<Self> {
        retry_eintr(|| unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_SH) as isize })?;
        Ok(Self { fd })
    }

    /// Attempt to acquire a non-blocking exclusive (`LOCK_EX | LOCK_NB`) advisory lock,
    /// retrying on `EINTR` and returning `WouldBlock` immediately if busy.
    pub fn try_lock_exclusive(fd: OwnedFd) -> io::Result<Self> {
        retry_eintr(|| unsafe {
            libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) as isize
        })?;
        Ok(Self { fd })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Drop for DirFlock {
    fn drop(&mut self) {
        if self.fd.as_raw_fd() >= 0 {
            unsafe {
                let _ = libc::flock(self.fd.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// Canonicalized custody project root (`AVA_CUSTODY_ROOT` or current working directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRoot(PathBuf);

impl ProjectRoot {
    pub fn new(path: impl AsRef<Path>) -> io::Result<Self> {
        let canonical = std::fs::canonicalize(path.as_ref())?;
        Ok(Self(canonical))
    }

    /// Resolve a project root from `var`. An empty or whitespace-only value is an error.
    pub fn from_env_var(var: &str) -> io::Result<Option<Self>> {
        match std::env::var_os(var) {
            Some(val) => {
                if val.is_empty() || val.to_str().is_some_and(|s| s.trim().is_empty()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("empty {var}"),
                    ));
                }
                Self::new(PathBuf::from(val)).map(Some)
            }
            None => Ok(None),
        }
    }

    /// Resolve `AVA_CUSTODY_ROOT` or, if unset, canonicalize the working directory.
    pub fn from_env() -> io::Result<Self> {
        if let Some(root) = Self::from_env_var("AVA_CUSTODY_ROOT")? {
            return Ok(root);
        }
        Self::new(std::env::current_dir()?)
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateFileError {
    InvalidPath(&'static str),
    SymlinkForbidden,
    NotFound,
    UnsafeFile,
    TooLarge,
    Io(io::ErrorKind),
}

impl PrivateFileError {
    fn from_io(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::NotFound => PrivateFileError::NotFound,
            kind => PrivateFileError::Io(kind),
        }
    }
}

impl std::fmt::Display for PrivateFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrivateFileError::InvalidPath(m) => f.write_str(m),
            PrivateFileError::SymlinkForbidden => f.write_str("symlink paths are forbidden"),
            PrivateFileError::NotFound => f.write_str("private file not found"),
            PrivateFileError::UnsafeFile => f.write_str("unsafe private file"),
            PrivateFileError::TooLarge => f.write_str("private file exceeds size limit"),
            PrivateFileError::Io(kind) => write!(f, "{kind}"),
        }
    }
}

impl std::error::Error for PrivateFileError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicPublishError {
    Csprng,
    OpenTemp,
    WriteTemp,
    AlreadyExists,
    Rename,
    SyncDir,
}

// Low-level POSIX syscall wrappers

enum StackCStr {
    Stack([u8; 128]),
    Heap(CString),
}

impl StackCStr {
    fn new(s: &OsStr) -> io::Result<Self> {
        let bytes = s.as_bytes();
        if bytes.contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL byte"));
        }
        if bytes.len() < 128 {
            let mut buf = [0u8; 128];
            buf[..bytes.len()].copy_from_slice(bytes);
            Ok(Self::Stack(buf))
        } else {
            CString::new(bytes)
                .map(Self::Heap)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte"))
        }
    }

    fn as_ptr(&self) -> *const libc::c_char {
        match self {
            Self::Stack(b) => b.as_ptr() as *const libc::c_char,
            Self::Heap(c) => c.as_ptr(),
        }
    }
}

#[inline]
fn retry_eintr(mut f: impl FnMut() -> isize) -> io::Result<isize> {
    loop {
        let rc = f();
        if rc >= 0 {
            return Ok(rc);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

pub fn getuid() -> libc::uid_t {
    unsafe { libc::getuid() }
}

pub fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut info) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(info)
    }
}

pub fn fstatat_nofollow(dir_fd: RawFd, name: &OsStr) -> io::Result<libc::stat> {
    let c_name = StackCStr::new(name)?;
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            &mut info,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(info)
    }
}

pub fn entry_exists_at(dir_fd: RawFd, name: &OsStr) -> io::Result<bool> {
    match fstatat_nofollow(dir_fd, name) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn fchmod(fd: RawFd, mode: u32) -> io::Result<()> {
    #[cfg(test)]
    if let Some(res) = test_hooks::check_fchmod(fd, mode) {
        return res;
    }
    retry_eintr(|| unsafe { libc::fchmod(fd, mode as libc::mode_t) as isize })?;
    Ok(())
}

pub fn fsync(fd: RawFd) -> io::Result<()> {
    #[cfg(test)]
    if let Some(res) = test_hooks::check_fsync(fd) {
        return res;
    }
    retry_eintr(|| unsafe { libc::fsync(fd) as isize })?;
    Ok(())
}

pub fn open_dir_path(path: &Path, nofollow: bool) -> io::Result<OwnedFd> {
    let c_path = StackCStr::new(path.as_os_str())?;
    let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let fd = retry_eintr(|| unsafe { libc::open(c_path.as_ptr(), flags) as isize })?;
    // SAFETY: `libc::open` succeeded and returned a freshly opened descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw(fd as RawFd) })
}

pub fn openat_dir(dir_fd: RawFd, name: &OsStr, nofollow: bool) -> io::Result<OwnedFd> {
    #[cfg(test)]
    if let Some(s) = name.to_str() {
        if let Some(res) = test_hooks::check_open_dir_at(s) {
            res?;
        }
    }
    let c_name = StackCStr::new(name)?;
    let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    match retry_eintr(|| unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) as isize }) {
        // SAFETY: `libc::openat` succeeded and returned a freshly opened descriptor owned by this process.
        Ok(fd) => Ok(unsafe { OwnedFd::from_raw(fd as RawFd) }),
        Err(err) if nofollow && err.raw_os_error() == Some(libc::ENOTDIR) => {
            // macOS reports ENOTDIR rather than ELOOP for O_DIRECTORY | O_NOFOLLOW on a symlink.
            if let Ok(info) = fstatat_nofollow(dir_fd, name) {
                if (info.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

pub fn openat_file_ro(dir_fd: RawFd, name: &OsStr) -> io::Result<OwnedFd> {
    let c_name = StackCStr::new(name)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = retry_eintr(|| unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) as isize })?;
    // SAFETY: `libc::openat` succeeded and returned a freshly opened descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw(fd as RawFd) })
}

pub fn openat_file_excl(dir_fd: RawFd, name: &OsStr, mode: u32) -> io::Result<OwnedFd> {
    let c_name = StackCStr::new(name)?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = retry_eintr(|| unsafe {
        libc::openat(dir_fd, c_name.as_ptr(), flags, mode as libc::c_uint) as isize
    })?;
    // SAFETY: `libc::openat` succeeded and returned a freshly opened descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw(fd as RawFd) })
}

pub fn mkdirat(dir_fd: RawFd, name: &OsStr, mode: u32) -> io::Result<()> {
    let c_name = StackCStr::new(name)?;
    retry_eintr(|| unsafe {
        libc::mkdirat(dir_fd, c_name.as_ptr(), mode as libc::mode_t) as isize
    })?;
    Ok(())
}

pub fn unlinkat(dir_fd: RawFd, name: &OsStr, remove_dir: bool) -> io::Result<()> {
    let c_name = StackCStr::new(name)?;
    let flags = if remove_dir { libc::AT_REMOVEDIR } else { 0 };
    retry_eintr(|| unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), flags) as isize })?;
    Ok(())
}

pub fn renameat(
    old_dir_fd: RawFd,
    old_name: &OsStr,
    new_dir_fd: RawFd,
    new_name: &OsStr,
) -> io::Result<()> {
    #[cfg(test)]
    if let (Some(a), Some(b)) = (old_name.to_str(), new_name.to_str()) {
        if let Some(res) = test_hooks::check_rename(a, b) {
            return res;
        }
    }
    let c_old = StackCStr::new(old_name)?;
    let c_new = StackCStr::new(new_name)?;
    retry_eintr(|| unsafe {
        libc::renameat(old_dir_fd, c_old.as_ptr(), new_dir_fd, c_new.as_ptr()) as isize
    })?;
    Ok(())
}

/// Atomically publish a file or staged directory to an unused `new_name`.
/// The exclusive rename avoids the two-link window of a link-and-unlink operation.
pub fn renameat_excl(
    old_dir_fd: RawFd,
    old_name: &OsStr,
    new_dir_fd: RawFd,
    new_name: &OsStr,
) -> io::Result<()> {
    #[cfg(test)]
    if let (Some(a), Some(b)) = (old_name.to_str(), new_name.to_str()) {
        if let Some(res) = test_hooks::check_rename(a, b) {
            return res;
        }
    }
    let c_old = StackCStr::new(old_name)?;
    let c_new = StackCStr::new(new_name)?;
    retry_eintr(|| {
        #[cfg(target_os = "macos")]
        unsafe {
            libc::renameatx_np(
                old_dir_fd,
                c_old.as_ptr(),
                new_dir_fd,
                c_new.as_ptr(),
                libc::RENAME_EXCL,
            ) as isize
        }
        #[cfg(target_os = "linux")]
        unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                old_dir_fd as libc::c_int,
                c_old.as_ptr(),
                new_dir_fd as libc::c_int,
                c_new.as_ptr(),
                libc::RENAME_NOREPLACE as libc::c_uint,
            ) as isize
        }
    })?;
    Ok(())
}

pub(crate) fn read_fd_once(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let to_read = buf.len().min(0x7fff_f000);
    let n =
        retry_eintr(|| unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, to_read) })?;
    Ok(n as usize)
}

pub(crate) fn read_all_into_bounded(
    fd: RawFd,
    max_bytes: usize,
    size_hint: Option<usize>,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    debug_assert!(out.is_empty());
    let target = max_bytes.saturating_add(1);
    let initial = size_hint.unwrap_or(4096).min(max_bytes).saturating_add(1);
    out.resize(initial, 0);
    let mut pos = 0usize;
    while pos < target {
        if pos == out.len() {
            let next_len = out.len().saturating_mul(2).max(4096).min(target);
            out.resize(next_len, 0);
        }
        let n = read_fd_once(fd, &mut out[pos..])?;
        if n == 0 {
            break;
        }
        pos += n;
    }
    out.truncate(pos);
    Ok(())
}

pub(crate) fn read_all_bounded_hint(
    fd: RawFd,
    max_bytes: usize,
    size_hint: Option<usize>,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    read_all_into_bounded(fd, max_bytes, size_hint, &mut out)?;
    Ok(out)
}

pub fn read_all_bounded(fd: RawFd, max_bytes: usize) -> io::Result<Vec<u8>> {
    read_all_bounded_hint(fd, max_bytes, None)
}

pub fn write_all_fd(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let to_write = data.len().min(0x7fff_f000);
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, to_write) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// List entry names (excluding `.` and `..`) directly from an already-opened directory fd.
pub fn readdir_fd(dir_fd: RawFd) -> io::Result<Vec<String>> {
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }
    unsafe { libc::rewinddir(dirp) };
    let mut names = Vec::new();
    let mut read_err: Option<io::Error> = None;
    loop {
        set_errno(0);
        let entry = unsafe { libc::readdir(dirp) };
        if entry.is_null() {
            let e = io::Error::last_os_error();
            if e.raw_os_error().unwrap_or(0) != 0 {
                read_err = Some(e);
            }
            break;
        }
        let name_cstr = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name_cstr.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        match std::str::from_utf8(bytes) {
            Ok(s) => names.push(s.to_owned()),
            Err(_) => {
                read_err = Some(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-UTF-8 directory entry",
                ));
                break;
            }
        }
    }
    unsafe { libc::closedir(dirp) };
    if let Some(e) = read_err {
        return Err(e);
    }
    #[cfg(test)]
    test_hooks::notify_readdir(dir_fd, &mut names);
    Ok(names)
}

fn set_errno(val: i32) {
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error() = val;
    }
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = val;
    }
}

pub fn is_mode_dir_0700(info: &libc::stat) -> bool {
    (info.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && info.st_uid == getuid()
        && (info.st_mode & 0o7777) == 0o700
}

pub fn is_mode_reg_0600_unique(info: &libc::stat) -> bool {
    (info.st_mode & libc::S_IFMT) == libc::S_IFREG
        && info.st_uid == getuid()
        && info.st_nlink == 1
        && (info.st_mode & 0o7777) == 0o600
}

pub fn check_private_dir_fd(fd: RawFd) -> Result<(), PrivateFileError> {
    let info = fstat(fd).map_err(PrivateFileError::from_io)?;
    if !is_mode_dir_0700(&info) {
        return Err(PrivateFileError::UnsafeFile);
    }
    Ok(())
}

// Path confinement and symlink-free traversal

/// Remove `.` and reject `..` lexically, without consulting the filesystem.
fn normalize_no_dotdot(path: &Path) -> Result<PathBuf, PrivateFileError> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(PrivateFileError::InvalidPath(
                    "path must stay inside this project",
                ));
            }
            Component::Normal(p) => out.push(p),
        }
    }
    Ok(out)
}

pub fn project_relative_parts(
    root: &ProjectRoot,
    value: impl AsRef<Path>,
) -> Result<(PathBuf, Vec<OsString>), PrivateFileError> {
    let raw = value.as_ref();
    if raw.as_os_str().is_empty() || raw.as_os_str().as_bytes().contains(&0) {
        return Err(PrivateFileError::InvalidPath(
            "path must stay inside this project",
        ));
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        root.as_path().join(raw)
    };
    let normalized = normalize_no_dotdot(&joined)?;
    let rel = normalized
        .strip_prefix(root.as_path())
        .map_err(|_| PrivateFileError::InvalidPath("path must stay inside this project"))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(p) => parts.push(p.to_os_string()),
            Component::CurDir => {}
            _ => {
                return Err(PrivateFileError::InvalidPath(
                    "path must stay inside this project",
                ));
            }
        }
    }
    Ok((normalized, parts))
}

pub(crate) fn project_parts_no_symlinks(
    root: &ProjectRoot,
    value: impl AsRef<Path>,
) -> Result<(PathBuf, Vec<OsString>), PrivateFileError> {
    let (path, parts) = project_relative_parts(root, value)?;
    let mut cur = path.as_path();
    while cur != root.as_path() {
        if let Ok(meta) = std::fs::symlink_metadata(cur) {
            if meta.file_type().is_symlink() {
                return Err(PrivateFileError::SymlinkForbidden);
            }
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    Ok((path, parts))
}

pub fn project_path(
    root: &ProjectRoot,
    value: impl AsRef<Path>,
) -> Result<PathBuf, PrivateFileError> {
    project_parts_no_symlinks(root, value).map(|(path, _)| path)
}

/// Make an absolute path lexically (without following symlinks) and reject `..` or `/`.
pub fn absolute_no_dotdot(path: &Path) -> Result<PathBuf, PrivateFileError> {
    if path.as_os_str().is_empty() || path.as_os_str().as_bytes().contains(&0) {
        return Err(PrivateFileError::InvalidPath("unsafe path"));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(PrivateFileError::from_io)?;
        cwd.join(path)
    };
    let normalized =
        normalize_no_dotdot(&abs).map_err(|_| PrivateFileError::InvalidPath("unsafe path"))?;
    if normalized == Path::new("/") {
        return Err(PrivateFileError::InvalidPath("unsafe path"));
    }
    Ok(normalized)
}

/// Create `name` under `parent_fd` with mode `0o700` if absent, open it without following
/// symlinks, strip any inherited permission bits (such as `S_ISGID`) via `fchmod(0o700)` before
/// `fsync(parent_fd)`, and roll back the newly created directory on `openat_dir`/`fchmod`/`fstat`/
/// `fsync(parent_fd)` failure.
pub(crate) fn ensure_dir_0700_at(parent_fd: RawFd, name: &OsStr) -> io::Result<OwnedFd> {
    let created = match mkdirat(parent_fd, name, 0o700) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e),
    };
    let mut created_identity: Option<(libc::dev_t, libc::ino_t)> = None;
    let next = match (|| -> io::Result<OwnedFd> {
        let child = openat_dir(parent_fd, name, true)?;
        if created {
            let info = fstat(child.as_raw_fd())?;
            created_identity = Some((info.st_dev, info.st_ino));
            fchmod(child.as_raw_fd(), 0o700)?;
        }
        Ok(child)
    })() {
        Ok(fd) => fd,
        Err(e) => {
            if created {
                if let Some((dev, ino)) = created_identity {
                    unlink_if_same_dir_at(parent_fd, name, dev, ino, true);
                } else {
                    let _ = unlinkat(parent_fd, name, true);
                    let _ = fsync(parent_fd);
                }
            }
            return Err(e);
        }
    };
    if let Some((dev, ino)) = created_identity {
        if let Err(e) = fsync(parent_fd) {
            drop(next);
            unlink_if_same_dir_at(parent_fd, name, dev, ino, true);
            return Err(e);
        }
    }
    Ok(next)
}

/// Open every component of an already-normalized absolute path (no `..`, not `/`) from `/`
/// without following symlinks.
pub(crate) fn open_anchored_abs_dir_fd(
    abs: &Path,
    create_leaf: bool,
) -> Result<OwnedFd, PrivateFileError> {
    if !abs.is_absolute() || abs.as_os_str().as_bytes().contains(&0) {
        return Err(PrivateFileError::InvalidPath("unsafe path"));
    }
    let mut parts = abs.components().peekable();
    let mut fd = open_dir_path(Path::new("/"), true).map_err(PrivateFileError::from_io)?;
    let mut saw_normal = false;
    while let Some(comp) = parts.next() {
        match comp {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir | Component::Prefix(_) => {
                return Err(PrivateFileError::InvalidPath("unsafe path"));
            }
            Component::Normal(part) => {
                saw_normal = true;
                fd = if create_leaf && parts.peek().is_none() {
                    ensure_dir_0700_at(fd.as_raw_fd(), part).map_err(PrivateFileError::from_io)?
                } else {
                    openat_dir(fd.as_raw_fd(), part, true).map_err(PrivateFileError::from_io)?
                };
            }
        }
    }
    if !saw_normal {
        return Err(PrivateFileError::InvalidPath("unsafe path"));
    }
    Ok(fd)
}

/// Open an absolute path from `/` without following symlinks.
/// Library and backup callers can use this for directories outside `ProjectRoot`.
pub fn open_anchored_dir_fd(
    path: impl AsRef<Path>,
    create_leaf: bool,
) -> Result<(PathBuf, OwnedFd), PrivateFileError> {
    let abs = absolute_no_dotdot(path.as_ref())?;
    let fd = open_anchored_abs_dir_fd(&abs, create_leaf)?;
    Ok((abs, fd))
}

pub fn open_dir_fd_parts(root: &ProjectRoot, parts: &[OsString]) -> io::Result<OwnedFd> {
    let mut fd = open_dir_path(root.as_path(), false)?;
    for part in parts {
        fd = openat_dir(fd.as_raw_fd(), part, true)?;
    }
    Ok(fd)
}

pub fn open_dir_fd(
    root: &ProjectRoot,
    path: impl AsRef<Path>,
) -> Result<OwnedFd, PrivateFileError> {
    let (_, parts) = project_relative_parts(root, path)?;
    open_dir_fd_parts(root, &parts).map_err(PrivateFileError::from_io)
}

pub fn open_parent_dir_fd(
    root: &ProjectRoot,
    path: impl AsRef<Path>,
) -> Result<(OwnedFd, OsString), PrivateFileError> {
    let (_, parts) = project_relative_parts(root, path)?;
    let Some((leaf, parent_parts)) = parts.split_last() else {
        return Err(PrivateFileError::InvalidPath(
            "path must stay inside this project",
        ));
    };
    let dir_fd = open_dir_fd_parts(root, parent_parts).map_err(PrivateFileError::from_io)?;
    Ok((dir_fd, leaf.clone()))
}

fn read_private_into_at(
    dir_fd: RawFd,
    name: &OsStr,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<(), PrivateFileError> {
    let fd = openat_file_ro(dir_fd, name).map_err(PrivateFileError::from_io)?;
    let info = fstat(fd.as_raw_fd()).map_err(PrivateFileError::from_io)?;
    if !is_mode_reg_0600_unique(&info) || info.st_size < 0 {
        return Err(PrivateFileError::UnsafeFile);
    }
    if (info.st_size as u64) > (limit as u64) {
        return Err(PrivateFileError::TooLarge);
    }
    read_all_into_bounded(fd.as_raw_fd(), limit, Some(info.st_size as usize), out)
        .map_err(PrivateFileError::from_io)?;
    if out.len() > limit {
        return Err(PrivateFileError::TooLarge);
    }
    Ok(())
}

/// Read a regular file through `dir_fd`. Require mode `0o600`, one link, and matching ownership.
pub fn read_private_at(
    dir_fd: RawFd,
    name: &OsStr,
    limit: usize,
) -> Result<Vec<u8>, PrivateFileError> {
    let mut out = Vec::new();
    read_private_into_at(dir_fd, name, limit, &mut out)?;
    Ok(out)
}

/// Read a regular file through `dir_fd`. Require mode `0o600`, one link, and matching ownership.
/// The buffer is scrubbed on drop, including on errors.
pub fn read_private_zeroizing_at(
    dir_fd: RawFd,
    name: &OsStr,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, PrivateFileError> {
    // Pre-size to `limit + 1` so secret reads never reallocate even on concurrent file growth.
    let mut out = Zeroizing::new(Vec::with_capacity(limit.saturating_add(1)));
    read_private_into_at(dir_fd, name, limit, &mut out)?;
    Ok(out)
}

/// Random temporary filename formed from a prefix and hex-encoded random bytes.
/// Names up to 64 bytes fit on the stack. Longer names use the heap.
pub(crate) enum TempName {
    Stack([u8; 64], usize),
    Heap(String),
}

impl TempName {
    pub(crate) fn new<const N: usize>(prefix: &str) -> Result<Self, PrivateFileError> {
        let hex_len = N
            .checked_mul(2)
            .ok_or(PrivateFileError::InvalidPath("temp filename too long"))?;
        let len = prefix
            .len()
            .checked_add(hex_len)
            .ok_or(PrivateFileError::InvalidPath("temp filename too long"))?;
        let rand = random_bytes::<N>()?;
        if len <= 64 {
            let mut buf = [0u8; 64];
            buf[..prefix.len()].copy_from_slice(prefix.as_bytes());
            write_hex_bytes(&rand, &mut buf[prefix.len()..len]);
            Ok(Self::Stack(buf, len))
        } else {
            let mut raw = Vec::with_capacity(len);
            raw.extend_from_slice(prefix.as_bytes());
            raw.resize(len, 0);
            write_hex_bytes(&rand, &mut raw[prefix.len()..len]);
            Ok(Self::Heap(
                String::from_utf8(raw).expect("TempName is valid UTF-8"),
            ))
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Stack(buf, len) => {
                std::str::from_utf8(&buf[..*len]).expect("TempName is valid UTF-8")
            }
            Self::Heap(s) => s.as_str(),
        }
    }

    pub(crate) fn as_os_str(&self) -> &OsStr {
        OsStr::new(self.as_str())
    }
}

fn write_and_sync_file_at(
    dir_fd: RawFd,
    name: &OsStr,
    fd: OwnedFd,
    data: &[u8],
    fsync_on_unlink: bool,
) -> io::Result<(libc::dev_t, libc::ino_t)> {
    let mut identity: Option<(libc::dev_t, libc::ino_t)> = None;
    let res = (|| -> io::Result<(libc::dev_t, libc::ino_t)> {
        let info = fstat(fd.as_raw_fd())?;
        let id = (info.st_dev, info.st_ino);
        identity = Some(id);
        fchmod(fd.as_raw_fd(), 0o600)?;
        write_all_fd(fd.as_raw_fd(), data)?;
        fsync(fd.as_raw_fd())?;
        Ok(id)
    })();
    drop(fd);
    match res {
        Ok(id) => Ok(id),
        Err(e) => {
            if let Some((dev, ino)) = identity {
                unlink_if_same_reg_at(dir_fd, name, dev, ino, fsync_on_unlink);
            } else {
                let _ = unlinkat(dir_fd, name, false);
                if fsync_on_unlink {
                    let _ = fsync(dir_fd);
                }
            }
            Err(e)
        }
    }
}

fn unlink_if_same_entry_at(
    dir_fd: RawFd,
    name: &OsStr,
    is_dir: bool,
    dev: libc::dev_t,
    ino: libc::ino_t,
    fsync_on_unlink: bool,
) {
    let expected_type = if is_dir { libc::S_IFDIR } else { libc::S_IFREG };
    if let Ok(info) = fstatat_nofollow(dir_fd, name) {
        if (info.st_mode & libc::S_IFMT) == expected_type
            && info.st_dev == dev
            && info.st_ino == ino
        {
            let _ = unlinkat(dir_fd, name, is_dir);
            if fsync_on_unlink {
                let _ = fsync(dir_fd);
            }
        }
    }
}

/// Remove `name` under `dir_fd` only if `fstatat(AT_SYMLINK_NOFOLLOW)` confirms it is still
/// the same regular file (`S_IFREG`, matching `(st_dev, st_ino)`).
pub(crate) fn unlink_if_same_reg_at(
    dir_fd: RawFd,
    name: &OsStr,
    dev: libc::dev_t,
    ino: libc::ino_t,
    fsync_on_unlink: bool,
) {
    unlink_if_same_entry_at(dir_fd, name, false, dev, ino, fsync_on_unlink);
}

/// Remove `name` under `dir_fd` only if `fstatat(AT_SYMLINK_NOFOLLOW)` confirms it is still
/// the same directory (`S_IFDIR`, matching `(st_dev, st_ino)`).
pub(crate) fn unlink_if_same_dir_at(
    dir_fd: RawFd,
    name: &OsStr,
    dev: libc::dev_t,
    ino: libc::ino_t,
    fsync_on_unlink: bool,
) {
    unlink_if_same_entry_at(dir_fd, name, true, dev, ino, fsync_on_unlink);
}

/// Create a new regular file through `dir_fd`, set mode `0o600`, and sync it.
/// Try to remove the file if writing, setting permissions, or syncing fails.
pub fn write_private_at(
    dir_fd: RawFd,
    name: &OsStr,
    data: &[u8],
    fsync_on_unlink: bool,
) -> Result<(), PrivateFileError> {
    let fd = openat_file_excl(dir_fd, name, 0o600).map_err(PrivateFileError::from_io)?;
    write_and_sync_file_at(dir_fd, name, fd, data, fsync_on_unlink)
        .map(|_| ())
        .map_err(PrivateFileError::from_io)
}

/// Write `data` to a randomly named temporary file with mode `0o600` and sync it.
/// Publish it to an unused `target_name` via `renameat_excl`, then sync `dir_fd`.
/// On failure, try to remove the temporary file or the published target (only if its
/// `(st_dev, st_ino)` still matches the file we published).
pub fn publish_private_file_excl_at(
    dir_fd: RawFd,
    temp_prefix: &str,
    target_name: &OsStr,
    data: &[u8],
    fsync_on_unlink: bool,
) -> Result<(), AtomicPublishError> {
    let temp_name = TempName::new::<16>(temp_prefix).map_err(|_| AtomicPublishError::Csprng)?;
    let temp_os = temp_name.as_os_str();

    let file_fd =
        openat_file_excl(dir_fd, temp_os, 0o600).map_err(|_| AtomicPublishError::OpenTemp)?;
    let (dev, ino) = write_and_sync_file_at(dir_fd, temp_os, file_fd, data, fsync_on_unlink)
        .map_err(|_| AtomicPublishError::WriteTemp)?;

    if let Err(err) = renameat_excl(dir_fd, temp_os, dir_fd, target_name) {
        unlink_if_same_reg_at(dir_fd, temp_os, dev, ino, fsync_on_unlink);
        return Err(if err.kind() == io::ErrorKind::AlreadyExists {
            AtomicPublishError::AlreadyExists
        } else {
            AtomicPublishError::Rename
        });
    }

    if fsync(dir_fd).is_err() {
        unlink_if_same_reg_at(dir_fd, target_name, dev, ino, fsync_on_unlink);
        return Err(AtomicPublishError::SyncDir);
    }
    Ok(())
}

pub fn private_bytes(
    root: &ProjectRoot,
    path: impl AsRef<Path>,
    limit: usize,
) -> Result<Vec<u8>, PrivateFileError> {
    let (dir_fd, name) = open_parent_dir_fd(root, path)?;
    read_private_at(dir_fd.as_raw_fd(), &name, limit)
}

// Canonical encoding, hashing, randomness, and constant-time equality

pub fn validate_hex32(value: &str, allow_zero: bool) -> bool {
    if value.len() != 66 || !value.starts_with("0x") {
        return false;
    }
    let hex_part = &value.as_bytes()[2..];
    if !hex_part
        .iter()
        .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    if !allow_zero && hex_part.iter().all(|&b| b == b'0') {
        return false;
    }
    true
}

pub fn is_lower_hex_len(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .as_bytes()
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn write_hex_bytes(bytes: &[u8], out: &mut [u8]) {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = TABLE[(b >> 4) as usize];
        out[i * 2 + 1] = TABLE[(b & 0x0F) as usize];
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut raw = vec![0u8; bytes.len() * 2];
    write_hex_bytes(bytes, &mut raw);
    String::from_utf8(raw).expect("hex is ASCII")
}

pub fn hex_encode_0x(bytes: &[u8]) -> String {
    let mut raw = vec![0u8; 2 + bytes.len() * 2];
    raw[0] = b'0';
    raw[1] = b'x';
    write_hex_bytes(bytes, &mut raw[2..]);
    String::from_utf8(raw).expect("hex is ASCII")
}

pub fn b64_encoded_len(byte_len: usize) -> usize {
    byte_len.div_ceil(3) * 4
}

pub fn b64_encode(bytes: &[u8]) -> String {
    B64_STANDARD.encode(bytes)
}

pub(crate) fn b64_encode_slice(bytes: &[u8], out: &mut [u8]) -> usize {
    B64_STANDARD
        .encode_slice(bytes, out)
        .expect("exact base64 output buffer")
}

pub fn b64_encode_into(bytes: &[u8], out: &mut Vec<u8>) {
    let b64_len = b64_encoded_len(bytes.len());
    let start = out.len();
    out.resize(start + b64_len, 0);
    let written = b64_encode_slice(bytes, &mut out[start..]);
    debug_assert_eq!(written, b64_len);
}

fn b64_decode_exact_slice(value: &str, out: &mut [u8]) -> Result<(), PrivateFileError> {
    let n = out.len();
    let bytes = value.as_bytes();
    let expected_b64_len = b64_encoded_len(n);
    if bytes.len() != expected_b64_len {
        return Err(PrivateFileError::InvalidPath("Invalid base64"));
    }
    if n == 0 {
        return Ok(());
    }
    let rem = n % 3;
    if rem == 0 {
        let written = B64_STANDARD
            .decode_slice(bytes, out)
            .map_err(|_| PrivateFileError::InvalidPath("Invalid base64"))?;
        if written != n {
            return Err(PrivateFileError::InvalidPath("Invalid base64"));
        }
        return Ok(());
    }
    let prefix_b64 = expected_b64_len - 4;
    let prefix_out = n - rem;
    if prefix_b64 > 0 {
        let written = B64_STANDARD
            .decode_slice(&bytes[..prefix_b64], &mut out[..prefix_out])
            .map_err(|_| PrivateFileError::InvalidPath("Invalid base64"))?;
        if written != prefix_out {
            return Err(PrivateFileError::InvalidPath("Invalid base64"));
        }
    }
    let mut tail = Zeroizing::new([0u8; 3]);
    let tail_written = B64_STANDARD
        .decode_slice(&bytes[prefix_b64..], &mut *tail)
        .map_err(|_| PrivateFileError::InvalidPath("Invalid base64"))?;
    if tail_written != rem {
        return Err(PrivateFileError::InvalidPath("Invalid base64"));
    }
    out[prefix_out..].copy_from_slice(&tail[..rem]);
    Ok(())
}

pub fn b64_decode_into<const N: usize>(
    value: &str,
    out: &mut [u8; N],
) -> Result<(), PrivateFileError> {
    b64_decode_exact_slice(value, out)
}

pub fn b64_decode_array<const N: usize>(value: &str) -> Result<[u8; N], PrivateFileError> {
    let mut out = [0u8; N];
    b64_decode_into(value, &mut out)?;
    Ok(out)
}

pub fn b64_decode_zeroizing_array<const N: usize>(
    value: &str,
) -> Result<Zeroizing<[u8; N]>, PrivateFileError> {
    let mut out = Zeroizing::new([0u8; N]);
    b64_decode_into(value, &mut out)?;
    Ok(out)
}

pub(crate) fn b64_decode_bytes(bytes: &[u8]) -> Result<Vec<u8>, PrivateFileError> {
    // The decoder accepts exactly the strings produced by `b64_encode`. It requires
    // the RFC 4648 standard alphabet, canonical `=` padding, and zero trailing bits.
    B64_STANDARD
        .decode(bytes)
        .map_err(|_| PrivateFileError::InvalidPath("Invalid base64"))
}

pub fn b64_decode(
    value: &str,
    expected: Option<usize>,
    max_len: Option<usize>,
) -> Result<Vec<u8>, PrivateFileError> {
    if let Some(max) = max_len {
        if value.len() > max {
            return Err(PrivateFileError::TooLarge);
        }
    }
    let decoded = b64_decode_bytes(value.as_bytes())?;
    if let Some(exp) = expected {
        if decoded.len() != exp {
            return Err(PrivateFileError::InvalidPath("Invalid base64"));
        }
    }
    Ok(decoded)
}

pub(crate) fn b64_decode_slice(bytes: &[u8], out: &mut [u8]) -> Result<usize, PrivateFileError> {
    B64_STANDARD
        .decode_slice(bytes, out)
        .map_err(|_| PrivateFileError::InvalidPath("Invalid base64"))
}

/// Decode canonical RFC 4648 standard base64 into a zeroizing buffer.
/// This also scrubs any plaintext decoded before an error.
#[cfg(test)]
pub(crate) fn b64_decode_zeroizing(
    value: &str,
    expected: Option<usize>,
    max_len: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, PrivateFileError> {
    if let Some(max) = max_len {
        if value.len() > max {
            return Err(PrivateFileError::TooLarge);
        }
    }
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(PrivateFileError::InvalidPath("Invalid base64"));
    }
    if let Some(exp) = expected {
        if bytes.len() != b64_encoded_len(exp) {
            return Err(PrivateFileError::InvalidPath("Invalid base64"));
        }
    }
    let cap = (bytes.len() / 4) * 3;
    let mut out = Zeroizing::new(vec![0u8; cap]);
    let written = B64_STANDARD
        .decode_slice(bytes, out.as_mut_slice())
        .map_err(|_| PrivateFileError::InvalidPath("Invalid base64"))?;
    if written < cap {
        out[written..].zeroize();
        out.truncate(written);
    }
    if let Some(exp) = expected {
        if out.len() != exp {
            return Err(PrivateFileError::InvalidPath("Invalid base64"));
        }
    }
    Ok(out)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

pub fn sha256_hex_0x(data: &[u8]) -> String {
    hex_encode_0x(&sha256(data))
}

pub(crate) fn sha256_hex_0x_buf(data: &[u8]) -> [u8; 66] {
    let mut out = [0u8; 66];
    out[0] = b'0';
    out[1] = b'x';
    write_hex_bytes(&sha256(data), &mut out[2..]);
    out
}

#[inline]
fn scrub_sha256(hasher: &mut Sha256) {
    sha2::Digest::reset(hasher);
    let mut discard = Zeroizing::new([0u8; 32]);
    hasher.finalize_into_reset((&mut *discard).into());
    std::hint::black_box(&*discard);
    std::hint::black_box(&hasher);
}

/// Compute lowercase hex SHA-256 while scrubbing the internal compression state and block buffer.
pub(crate) fn sha256_hex_scrubbed(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let mut digest = Zeroizing::new([0u8; 32]);
    hasher.finalize_into_reset((&mut *digest).into());
    scrub_sha256(&mut hasher);
    hex_encode(digest.as_slice())
}

/// RFC 2104 HMAC-SHA-256 over separate input slices and an optional trailer.
///
/// Reuse one 64-byte zeroizing key block for both pads. XOR it with `0x36` for `ipad`,
/// then with `0x36 ^ 0x5c` for `opad`. The pads, digests, and SHA-256 compression states
/// are zeroized without heap allocation.
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]], trailer: &[u8]) -> Zeroizing<[u8; 32]> {
    const BLOCK_LEN: usize = 64;
    let mut pad = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let mut key_hasher = Sha256::new();
        key_hasher.update(key);
        key_hasher.finalize_into_reset((&mut pad[..32]).into());
        scrub_sha256(&mut key_hasher);
    } else {
        pad[..key.len()].copy_from_slice(key);
    }

    for b in pad.iter_mut() {
        *b ^= 0x36;
    }
    let mut inner = Sha256::new();
    inner.update(pad.as_slice());
    for part in parts {
        inner.update(part);
    }
    if !trailer.is_empty() {
        inner.update(trailer);
    }
    let mut inner_digest = Zeroizing::new([0u8; 32]);
    inner.finalize_into_reset((&mut *inner_digest).into());
    scrub_sha256(&mut inner);

    for b in pad.iter_mut() {
        *b ^= 0x36 ^ 0x5c;
    }
    let mut outer = Sha256::new();
    outer.update(pad.as_slice());
    outer.update(inner_digest.as_slice());
    let mut out = Zeroizing::new([0u8; 32]);
    outer.finalize_into_reset((&mut *out).into());
    scrub_sha256(&mut outer);
    out
}

pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), PrivateFileError> {
    getrandom::getrandom(buf).map_err(|_| PrivateFileError::Io(io::ErrorKind::Other))
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], PrivateFileError> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Convert a relative `Path` (already verified inside `root`) to a UTF-8 relative path string.
pub fn relative_path_string(root: &ProjectRoot, path: &Path) -> Result<String, PrivateFileError> {
    let rel = path
        .strip_prefix(root.as_path())
        .map_err(|_| PrivateFileError::InvalidPath("path must stay inside this project"))?;
    let s = rel
        .to_str()
        .ok_or(PrivateFileError::InvalidPath("non-UTF-8 path"))?;
    Ok(s.to_string())
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;
    use std::io;
    use std::os::unix::io::RawFd;

    type FchmodHook = Box<dyn FnMut(RawFd, u32) -> Option<io::Result<()>>>;
    type FsyncHook = Box<dyn FnMut(RawFd) -> Option<io::Result<()>>>;
    type RenameHook = Box<dyn FnMut(&str, &str) -> Option<io::Result<()>>>;
    type OpenDirAtHook = Box<dyn FnMut(&str) -> Option<io::Result<()>>>;
    type ReaddirHook = Box<dyn FnMut(RawFd, &mut Vec<String>)>;

    thread_local! {
        static FCHMOD_HOOK: RefCell<Option<FchmodHook>> = RefCell::new(None);
        static FSYNC_HOOK: RefCell<Option<FsyncHook>> = RefCell::new(None);
        static RENAME_HOOK: RefCell<Option<RenameHook>> = RefCell::new(None);
        static OPEN_DIR_AT_HOOK: RefCell<Option<OpenDirAtHook>> = RefCell::new(None);
        static READDIR_HOOK: RefCell<Option<ReaddirHook>> = RefCell::new(None);
    }

    #[allow(dead_code)]
    pub fn set_fchmod_hook(hook: Option<FchmodHook>) {
        FCHMOD_HOOK.with(|cell| *cell.borrow_mut() = hook);
    }

    #[allow(dead_code)]
    pub fn set_fsync_hook(hook: Option<FsyncHook>) {
        FSYNC_HOOK.with(|cell| *cell.borrow_mut() = hook);
    }

    #[allow(dead_code)]
    pub fn set_rename_hook(hook: Option<RenameHook>) {
        RENAME_HOOK.with(|cell| *cell.borrow_mut() = hook);
    }

    #[allow(dead_code)]
    pub fn set_open_dir_at_hook(hook: Option<OpenDirAtHook>) {
        OPEN_DIR_AT_HOOK.with(|cell| *cell.borrow_mut() = hook);
    }

    #[allow(dead_code)]
    pub fn set_readdir_hook(hook: Option<ReaddirHook>) {
        READDIR_HOOK.with(|cell| *cell.borrow_mut() = hook);
    }

    #[allow(dead_code)]
    pub fn clear_all() {
        set_fchmod_hook(None);
        set_fsync_hook(None);
        set_rename_hook(None);
        set_open_dir_at_hook(None);
        set_readdir_hook(None);
    }

    pub(crate) fn check_fchmod(fd: RawFd, mode: u32) -> Option<io::Result<()>> {
        FCHMOD_HOOK.with(|cell| {
            if let Some(ref mut f) = *cell.borrow_mut() {
                f(fd, mode)
            } else {
                None
            }
        })
    }

    pub(crate) fn check_fsync(fd: RawFd) -> Option<io::Result<()>> {
        FSYNC_HOOK.with(|cell| {
            if let Some(ref mut f) = *cell.borrow_mut() {
                f(fd)
            } else {
                None
            }
        })
    }

    pub(crate) fn check_rename(old_name: &str, new_name: &str) -> Option<io::Result<()>> {
        RENAME_HOOK.with(|cell| {
            if let Some(ref mut f) = *cell.borrow_mut() {
                f(old_name, new_name)
            } else {
                None
            }
        })
    }

    pub(crate) fn check_open_dir_at(name: &str) -> Option<io::Result<()>> {
        OPEN_DIR_AT_HOOK.with(|cell| {
            if let Some(ref mut f) = *cell.borrow_mut() {
                f(name)
            } else {
                None
            }
        })
    }

    pub(crate) fn notify_readdir(fd: RawFd, names: &mut Vec<String>) {
        READDIR_HOOK.with(|cell| {
            if let Some(ref mut f) = *cell.borrow_mut() {
                f(fd, names);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex32_and_base64_canonical_validation() {
        let zero = format!("0x{}", "0".repeat(64));
        let one = format!("0x{}1", "0".repeat(63));
        assert!(!validate_hex32(&zero, false));
        assert!(validate_hex32(&zero, true));
        assert!(validate_hex32(&one, false));
        assert!(!validate_hex32(&one.to_uppercase(), false));
        assert!(!validate_hex32(&format!("{one}\n"), false));

        // Canonical base64 rejects non-zero trailing bits and unpadded inputs
        assert_eq!(b64_decode("YQ==", Some(1), None).unwrap(), b"a");
        assert!(b64_decode("YR==", Some(1), None).is_err()); // non-zero trailing bits
        assert!(b64_decode("YQ", Some(1), None).is_err()); // missing padding
        assert!(b64_decode("YQ==\n", Some(1), None).is_err()); // trailing newline

        // Fixed-size array decoding (N % 3 == 0, 1, 2) preserves exact canonical bijection
        assert_eq!(b64_decode_array::<1>("YQ==").unwrap(), *b"a");
        assert!(b64_decode_array::<1>("YR==").is_err());
        assert!(b64_decode_array::<1>("YWI=").is_err());
        assert!(b64_decode_array::<1>("YWJj").is_err());
        assert_eq!(b64_decode_array::<2>("YWI=").unwrap(), *b"ab");
        assert!(b64_decode_array::<2>("YWJ=").is_err()); // non-zero trailing bits
        assert!(b64_decode_array::<2>("YQ==").is_err());
        assert_eq!(b64_decode_array::<3>("YWJj").unwrap(), *b"abc");
        assert!(b64_decode_array::<3>("YWI=").is_err());
        let key = [0x5Au8; 32];
        let key_b64 = b64_encode(&key);
        assert_eq!(*b64_decode_zeroizing_array::<32>(&key_b64).unwrap(), key);
        assert!(b64_decode_array::<32>(&format!("AA=={}", &key_b64[4..])).is_err()); // mid-string padding
        let mut encoded_into = b"prefix:".to_vec();
        b64_encode_into(&key, &mut encoded_into);
        assert_eq!(encoded_into, format!("prefix:{key_b64}").into_bytes());

        // Zeroizing decoder matches `b64_decode` across padding, error, and limit boundaries
        assert_eq!(&*b64_decode_zeroizing("", None, None).unwrap(), b"");
        assert_eq!(&*b64_decode_zeroizing("YQ==", Some(1), None).unwrap(), b"a");
        assert_eq!(
            &*b64_decode_zeroizing("YWI=", Some(2), None).unwrap(),
            b"ab"
        );
        assert_eq!(
            &*b64_decode_zeroizing("YWJj", Some(3), None).unwrap(),
            b"abc"
        );
        assert_eq!(
            &*b64_decode_zeroizing(&key_b64, Some(32), Some(44)).unwrap(),
            &key
        );
        assert_eq!(
            b64_decode_zeroizing(&key_b64, None, Some(43)).unwrap_err(),
            PrivateFileError::TooLarge
        );
        assert!(b64_decode_zeroizing("YR==", Some(1), None).is_err());
        assert!(b64_decode_zeroizing("YQ", None, None).is_err());
        assert!(b64_decode_zeroizing("YWJj@@@@", None, None).is_err());
        assert!(b64_decode_zeroizing("YQ==", Some(2), None).is_err());
    }

    #[test]
    fn temp_name_stack_fast_path_and_long_prefix_heap_fallback() {
        let short = TempName::new::<16>(".ava-record-").unwrap();
        assert!(matches!(short, TempName::Stack(_, 44)));
        let short_rest = short.as_str().strip_prefix(".ava-record-").unwrap();
        assert!(is_lower_hex_len(short_rest, 32));

        let boundary_prefix = "a".repeat(32);
        let boundary = TempName::new::<16>(&boundary_prefix).unwrap();
        assert!(matches!(boundary, TempName::Stack(_, 64)));
        assert!(is_lower_hex_len(
            boundary
                .as_str()
                .strip_prefix(boundary_prefix.as_str())
                .unwrap(),
            32
        ));

        let long_prefix = format!(".{}", "p".repeat(39)); // 40 bytes -> 72 bytes total
        let long = TempName::new::<16>(&long_prefix).unwrap();
        assert!(matches!(long, TempName::Heap(_)));
        assert_eq!(long.as_str().len(), 72);
        assert_eq!(long.as_os_str(), OsStr::new(long.as_str()));
        let long_rest = long.as_str().strip_prefix(long_prefix.as_str()).unwrap();
        assert!(is_lower_hex_len(long_rest, 32));
    }

    #[test]
    fn sha256_hex_scrubbed_matches_sha256_hex() {
        for input in [b"".as_slice(), &[0x42u8; 32], &[0xa5u8; 64], &[0x7fu8; 131]] {
            assert_eq!(sha256_hex_scrubbed(input), sha256_hex(input));
        }
    }
}
