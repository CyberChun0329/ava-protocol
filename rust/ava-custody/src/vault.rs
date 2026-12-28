//! Local Vault with AES-256-GCM envelope encryption. Application reads require authorization
//! before decryption.
//!
//! Master keys, per-record data encryption keys, and decryption buffers are zeroized on drop.

use crate::credentials::{CredentialState, MANAGED, SELECTOR};
use crate::json::{
    canonical_json, has_exact_keys, is_valid_policy_id_str, json_obj, parse_unique_json, JsonValue,
    ZeroizingJsonGuard,
};
use crate::private_files::{
    absolute_no_dotdot, b64_decode_array, b64_decode_bytes, b64_decode_slice,
    b64_decoded_len_canonical, b64_encode, b64_encode_into, b64_encoded_len, ct_eq,
    entry_exists_at, fill_random, fstat, hmac_sha256, is_mode_dir_0700,
    open_anchored_abs_dir_fd, publish_private_file_excl_at, random_bytes, read_private_at,
    sha256_hex_0x, sha256_hex_0x_buf, validate_hex32, AtomicPublishError, DirFlock, Hex32Buf,
    OwnedFd, StackBuf, RECEIPT_FIELDS,
};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
#[cfg(test)]
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RECORD_BYTES: usize = ((MAX_PLAINTEXT_BYTES + 18) / 3) * 4 + 4096;

pub type KeyBytes = Zeroizing<[u8; 32]>;
pub type AuthorizerRef<'a> = &'a dyn Fn(&JsonValue, &str, &str, &str) -> Result<bool, String>;
pub type AuthorizerFn = Box<dyn Fn(&JsonValue, &str, &str, &str) -> Result<bool, String>>;
pub type TransferValidatorFn<'a> = &'a dyn Fn(&[u8], &JsonValue) -> Result<bool, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyError {
    Vault(&'static str),
    Backup(&'static str),
    AccessDenied(&'static str),
}

impl CustodyError {
    pub const fn vault(msg: &'static str) -> Self {
        CustodyError::Vault(msg)
    }

    pub const fn backup(msg: &'static str) -> Self {
        CustodyError::Backup(msg)
    }

    pub const fn access_denied(msg: &'static str) -> Self {
        CustodyError::AccessDenied(msg)
    }

    pub const fn message(self) -> &'static str {
        match self {
            CustodyError::Vault(m) | CustodyError::Backup(m) | CustodyError::AccessDenied(m) => m,
        }
    }

    pub(crate) const fn into_backup(self) -> Self {
        CustodyError::Backup(self.message())
    }

    pub const fn is_access_denied(&self) -> bool {
        matches!(self, CustodyError::AccessDenied(_))
    }

    pub const fn is_vault_error(&self) -> bool {
        matches!(self, CustodyError::Vault(_) | CustodyError::Backup(_))
    }
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for CustodyError {}

pub fn deny_all() -> AuthorizerFn {
    Box::new(|_, _, _, _| Ok(false))
}

pub(crate) fn check_hex32(value: &str) -> Result<&str, CustodyError> {
    if !validate_hex32(value, false) {
        return Err(CustodyError::vault(
            "Expected a nonzero canonical bytes32 identifier",
        ));
    }
    Ok(value)
}

#[cfg(test)]
pub(crate) fn hex32(value: &str) -> Result<String, CustodyError> {
    Ok(check_hex32(value)?.to_string())
}

#[cfg(test)]
pub(crate) fn build_context(
    resource_id: &str,
    app_id: &str,
    case_id: &str,
    policy_id: &JsonValue,
    material_class: &str,
) -> Result<JsonValue, CustodyError> {
    if !policy_id.is_valid_policy_id() {
        return Err(CustodyError::vault("Invalid policy identifier"));
    }
    Ok(json_obj! {
        "appId" => JsonValue::String(hex32(app_id)?),
        "caseId" => JsonValue::String(hex32(case_id)?),
        "materialClass" => JsonValue::String(hex32(material_class)?),
        "policyId" => policy_id.clone(),
        "resourceId" => JsonValue::String(hex32(resource_id)?),
    })
}

fn valid_policy_id_str(value: &JsonValue) -> Result<&str, CustodyError> {
    match value {
        JsonValue::Int(s) if is_valid_policy_id_str(s) => Ok(s.as_str()),
        _ => Err(CustodyError::vault("Invalid policy identifier")),
    }
}

// Canonical `context` JSON layout:
// {"appId":"<66B>","caseId":"<66B>","materialClass":"<66B>","policyId":<1..78 digits>,"resourceId":"<66B>"}
const CTX_PREFIX_LEN: usize = 10 + 66 + 12 + 66 + 19 + 66 + 13;
const CTX_SUFFIX_LEN: usize = 15 + 66 + 2;
const MAX_POLICY_ID_DIGITS: usize = 78;
const MAX_CONTEXT_JSON_BYTES: usize = CTX_PREFIX_LEN + MAX_POLICY_ID_DIGITS + CTX_SUFFIX_LEN;
const RECEIPT_CT_HASH_FIELD: &[u8] = b",\"ciphertextHash\":\"";
const RECEIPT_URI_PREFIX: &[u8] = b",\"uri\":\"ava-private:v1:";
const MAX_RECEIPT_CANONICAL_BYTES: usize =
    MAX_CONTEXT_JSON_BYTES + RECEIPT_CT_HASH_FIELD.len() + 66 + 1 + RECEIPT_URI_PREFIX.len() + 64 + 1;

pub(crate) type ContextJsonBuf = StackBuf<MAX_CONTEXT_JSON_BYTES>;
pub(crate) type ReceiptCanonicalBuf = StackBuf<MAX_RECEIPT_CANONICAL_BYTES>;

pub(crate) struct PreparedPutContext {
    resource_id: Hex32Buf,
    ctx_json: ContextJsonBuf,
}

impl PreparedPutContext {
    fn from_validated(
        app_id: &str,
        case_id: &str,
        policy_id: &str,
        material_class: &str,
        resource_id: Hex32Buf,
    ) -> Self {
        debug_assert!(validate_hex32(app_id, false));
        debug_assert!(validate_hex32(case_id, false));
        debug_assert!(is_valid_policy_id_str(policy_id));
        debug_assert!(validate_hex32(material_class, false));
        debug_assert!(validate_hex32(resource_id.as_str(), false));

        let expected_len = CTX_PREFIX_LEN + policy_id.len() + CTX_SUFFIX_LEN;
        let mut ctx_json = ContextJsonBuf::new();
        ctx_json.extend_from_slice(b"{\"appId\":\"");
        ctx_json.extend_from_slice(app_id.as_bytes());
        ctx_json.extend_from_slice(b"\",\"caseId\":\"");
        ctx_json.extend_from_slice(case_id.as_bytes());
        ctx_json.extend_from_slice(b"\",\"materialClass\":\"");
        ctx_json.extend_from_slice(material_class.as_bytes());
        ctx_json.extend_from_slice(b"\",\"policyId\":");
        ctx_json.extend_from_slice(policy_id.as_bytes());
        ctx_json.extend_from_slice(b",\"resourceId\":\"");
        ctx_json.extend_from_slice(resource_id.as_bytes());
        ctx_json.extend_from_slice(b"\"}");
        debug_assert_eq!(ctx_json.len(), expected_len);
        Self {
            resource_id,
            ctx_json,
        }
    }

    fn filename_buf(&self) -> [u8; 69] {
        self.resource_id.record_filename_buf()
    }
}

pub(crate) fn encode_canonical_json(value: &JsonValue) -> Result<Vec<u8>, CustodyError> {
    canonical_json(value).map_err(|_| CustodyError::vault("Invalid JSON value"))
}

pub(crate) fn parse_record_json(data: &[u8]) -> Result<JsonValue, CustodyError> {
    parse_unique_json(data).map_err(|_| CustodyError::vault("Invalid encrypted record"))
}

fn encode_metadata(value: &JsonValue) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
    if value.as_object().is_none() {
        return Err(CustodyError::vault("Metadata must be a JSON object"));
    }
    value
        .to_canonical_zeroizing_with_suffix(b"")
        .map_err(|_| CustodyError::vault("Invalid JSON value"))
}

const V1_AAD_PREFIX: &[u8] = b"ava-private:v1:";
const V2_AAD_PREFIX: &[u8] = b"ava-private:v2:";
const V2_KEY_COMMIT_DOMAIN: &[u8] = b"ava-private:v2:key-commit\0";
const V2_ENC_KEY_DOMAIN: &[u8] = b"ava-private:v2:enc-key\0";

const CONTEXT_FIELDS: [&str; 5] = ["appId", "caseId", "materialClass", "policyId", "resourceId"];

// Max internal canonical AAD: 15 B prefix + 7 B domain ("content") + 1 B NUL + 413 B context = 436 B.
const MAX_INTERNAL_AAD_BYTES: usize = 448;
const _: () = assert!(
    V1_AAD_PREFIX.len() == V2_AAD_PREFIX.len()
        && V2_AAD_PREFIX.len() + b"content".len() + 1 + MAX_CONTEXT_JSON_BYTES
            <= MAX_INTERNAL_AAD_BYTES
);

const fn aad_parts<'a>(
    prefix: &'a [u8],
    domain: &'a [u8],
    ctx_json: &'a [u8],
) -> [&'a [u8]; 4] {
    [prefix, domain, b"\0", ctx_json]
}

fn build_aad_from_ctx_json(
    prefix: &[u8],
    ctx_json: &[u8],
    domain: &[u8],
) -> StackBuf<MAX_INTERNAL_AAD_BYTES> {
    let mut aad = StackBuf::new();
    for part in aad_parts(prefix, domain, ctx_json) {
        aad.extend_from_slice(part);
    }
    aad
}

fn derive_v2_key_commitment(
    dek: &[u8],
    data_nonce: &[u8; 12],
    content_aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    hmac_sha256(dek, &[V2_KEY_COMMIT_DOMAIN, data_nonce, content_aad], &[])
}

fn derive_v2_enc_key(dek: &[u8], data_nonce: &[u8; 12], content_aad: &[u8]) -> Zeroizing<[u8; 32]> {
    hmac_sha256(dek, &[V2_ENC_KEY_DOMAIN, data_nonce, content_aad], &[])
}

pub fn build_aad(context: &JsonValue, domain: &[u8]) -> Result<Vec<u8>, CustodyError> {
    let ctx_json = encode_canonical_json(context)?;
    let parts = aad_parts(V1_AAD_PREFIX, domain, &ctx_json);
    let mut aad = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for part in parts {
        aad.extend_from_slice(part);
    }
    Ok(aad)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordVersion {
    V1,
    V2 { key_commitment: [u8; 32] },
}

impl RecordVersion {
    const fn aad_prefix(self) -> &'static [u8] {
        match self {
            RecordVersion::V1 => V1_AAD_PREFIX,
            RecordVersion::V2 { .. } => V2_AAD_PREFIX,
        }
    }
}

pub(crate) struct WireContent {
    pub payload: Zeroizing<Vec<u8>>,
    pub encoded_meta: Zeroizing<Vec<u8>>,
}

struct DecryptedContent {
    plaintext: Zeroizing<Vec<u8>>,
    meta_end: usize,
    metadata: ZeroizingJsonGuard,
    encoded_meta: Zeroizing<Vec<u8>>,
}

pub(crate) struct OpenedTransferRecord {
    pub receipt: JsonValue,
    pub receipt_canonical: ReceiptCanonicalBuf,
    pub encoded: Vec<u8>,
    pub dek: KeyBytes,
}

pub(crate) struct ParsedRecordHeader {
    pub version: RecordVersion,
    pub ctx_json: ContextJsonBuf,
    pub wrap_nonce: [u8; 12],
    pub wrapped_key: [u8; 48],
    pub data_nonce: [u8; 12],
    ct_range: std::ops::Range<usize>,
}

impl ParsedRecordHeader {
    pub(crate) fn matches_receipt(&self, receipt: &JsonValue, ciphertext_hash: &str) -> bool {
        matches_receipt_ctx_json(&self.ctx_json, receipt, ciphertext_hash)
    }

    pub(crate) fn build_receipt(&self, encoded: &[u8]) -> Result<JsonValue, CustodyError> {
        build_receipt_from_ctx_json_with_hash(&self.ctx_json, sha256_hex_0x(encoded))
    }

    pub(crate) fn decode(self, encoded: &[u8]) -> Result<DecodedCrypto, CustodyError> {
        let ciphertext = b64_decode_bytes(&encoded[self.ct_range])
            .map_err(|_| CustodyError::vault("Invalid encrypted record"))?;
        Ok(DecodedCrypto {
            version: self.version,
            ctx_json: self.ctx_json,
            #[cfg(test)]
            wrap_nonce: self.wrap_nonce,
            #[cfg(test)]
            wrapped_key: self.wrapped_key,
            data_nonce: self.data_nonce,
            ciphertext,
        })
    }
}

pub(crate) struct DecodedCrypto {
    pub version: RecordVersion,
    pub ctx_json: ContextJsonBuf,
    #[cfg(test)]
    pub wrap_nonce: [u8; 12],
    #[cfg(test)]
    pub wrapped_key: [u8; 48],
    pub data_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

struct CanonicalContext<'a> {
    app_id: &'a str,
    case_id: &'a str,
    material_class: &'a str,
    policy_id: &'a str,
    resource_id: &'a str,
}

/// Parse canonical `context` JSON in sorted key order without allocating.
/// `{"appId":"<66B>","caseId":"<66B>","materialClass":"<66B>","policyId":<u256>,"resourceId":"<66B>"}`.
fn parse_canonical_context(ctx_slice: &[u8]) -> Option<CanonicalContext<'_>> {
    let rest = ctx_slice.strip_prefix(b"{\"appId\":\"")?;
    if rest.len() < 66 {
        return None;
    }
    let (app_bytes, rest) = rest.split_at(66);
    let rest = rest.strip_prefix(b"\",\"caseId\":\"")?;
    if rest.len() < 66 {
        return None;
    }
    let (case_bytes, rest) = rest.split_at(66);
    let rest = rest.strip_prefix(b"\",\"materialClass\":\"")?;
    if rest.len() < 66 {
        return None;
    }
    let (mat_bytes, rest) = rest.split_at(66);
    let rest = rest.strip_prefix(b"\",\"policyId\":")?;
    let rest = rest.strip_suffix(b"\"}")?;
    let (rest, res_bytes) = rest.split_at(rest.len().checked_sub(66)?);
    let policy_bytes = rest.strip_suffix(b",\"resourceId\":\"")?;

    let app_id = std::str::from_utf8(app_bytes).ok()?;
    let case_id = std::str::from_utf8(case_bytes).ok()?;
    let material_class = std::str::from_utf8(mat_bytes).ok()?;
    let policy_id = std::str::from_utf8(policy_bytes).ok()?;
    let resource_id = std::str::from_utf8(res_bytes).ok()?;
    if !validate_hex32(app_id, false)
        || !validate_hex32(case_id, false)
        || !validate_hex32(material_class, false)
        || !validate_hex32(resource_id, false)
        || !is_valid_policy_id_str(policy_id)
    {
        return None;
    }
    Some(CanonicalContext {
        app_id,
        case_id,
        material_class,
        policy_id,
        resource_id,
    })
}

fn build_receipt_from_ctx_json_with_hash(
    ctx_json: &[u8],
    ciphertext_hash: String,
) -> Result<JsonValue, CustodyError> {
    let ctx = parse_canonical_context(ctx_json)
        .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
    Ok(json_obj! {
        "appId" => JsonValue::String(ctx.app_id.to_string()),
        "caseId" => JsonValue::String(ctx.case_id.to_string()),
        "ciphertextHash" => JsonValue::String(ciphertext_hash),
        "materialClass" => JsonValue::String(ctx.material_class.to_string()),
        "policyId" => JsonValue::Int(ctx.policy_id.to_string()),
        "resourceId" => JsonValue::String(ctx.resource_id.to_string()),
        "uri" => JsonValue::String(format!("ava-private:v1:{}", &ctx.resource_id[2..])),
    })
}

fn matches_receipt_ctx_json(ctx_json: &[u8], receipt: &JsonValue, ciphertext_hash: &str) -> bool {
    let Some(r_obj) = receipt.as_object() else {
        return false;
    };
    if !has_exact_keys(r_obj, &RECEIPT_FIELDS) {
        return false;
    }
    let Some(ctx) = parse_canonical_context(ctx_json) else {
        return false;
    };
    r_obj["appId"].as_str() == Some(ctx.app_id)
        && r_obj["caseId"].as_str() == Some(ctx.case_id)
        && r_obj["ciphertextHash"].as_str() == Some(ciphertext_hash)
        && r_obj["materialClass"].as_str() == Some(ctx.material_class)
        && r_obj["policyId"].is_int_eq(ctx.policy_id)
        && r_obj["resourceId"].as_str() == Some(ctx.resource_id)
        && r_obj["uri"]
            .as_str()
            .and_then(|u| u.strip_prefix("ava-private:v1:"))
            == Some(&ctx.resource_id[2..])
}

impl DecodedCrypto {
    #[cfg(test)]
    pub(crate) fn matches_receipt(&self, receipt: &JsonValue, ciphertext_hash: &str) -> bool {
        matches_receipt_ctx_json(&self.ctx_json, receipt, ciphertext_hash)
    }

    #[cfg(test)]
    pub(crate) fn build_receipt_with_hash(
        &self,
        ciphertext_hash: String,
    ) -> Result<JsonValue, CustodyError> {
        build_receipt_from_ctx_json_with_hash(&self.ctx_json, ciphertext_hash)
    }
}

/// Build one cipher per key on first use and reuse it within a single batch of records.
/// `aes` clears round keys on drop. `aes-gcm` clears the temporary GHASH key during setup.
pub(crate) struct KeyScheduleCache<'a> {
    keys: &'a [KeyBytes],
    ciphers: Vec<Option<Aes256Gcm>>,
}

impl<'a> KeyScheduleCache<'a> {
    pub(crate) fn new(keys: &'a [KeyBytes]) -> Self {
        let mut ciphers = Vec::with_capacity(keys.len());
        ciphers.resize_with(keys.len(), || None);
        Self { keys, ciphers }
    }
}

pub struct Vault {
    pub root: PathBuf,
    master_key: KeyBytes,
    authorizer: AuthorizerFn,
    credential_state: Option<CredentialState>,
}

impl Vault {
    pub fn new(
        root: impl AsRef<Path>,
        master_key: &[u8],
        authorizer: AuthorizerFn,
    ) -> Result<Self, CustodyError> {
        Self::new_internal(root, master_key, authorizer, None, false, true, None)
    }

    /// Construct a `Vault`. When `existing_dir_fd` is `Some(fd)`, the caller must already
    /// have opened and verified `fd` as a `0o700` directory owned by `getuid()`, avoiding a
    /// redundant root-to-leaf directory traversal.
    pub(crate) fn new_internal(
        root: impl AsRef<Path>,
        master_key: &[u8],
        authorizer: AuthorizerFn,
        credential_state: Option<CredentialState>,
        skip_initial_check: bool,
        create: bool,
        existing_dir_fd: Option<RawFd>,
    ) -> Result<Self, CustodyError> {
        if master_key.len() != 32 {
            return Err(CustodyError::vault(
                "Master key must contain exactly 32 bytes",
            ));
        }
        let abs_root = absolute_no_dotdot(root.as_ref())
            .map_err(|_| CustodyError::vault("Unsafe vault root"))?;
        let mut master_key_buf: KeyBytes = Zeroizing::new([0u8; 32]);
        master_key_buf.copy_from_slice(master_key);
        let vault = Self {
            root: abs_root,
            master_key: master_key_buf,
            authorizer,
            credential_state,
        };
        match existing_dir_fd {
            Some(fd) => {
                if !skip_initial_check {
                    vault.check_credentials(fd)?;
                }
            }
            None => {
                let dir_fd = vault.open_directory(create)?;
                if !skip_initial_check {
                    vault.check_credentials(dir_fd.as_raw_fd())?;
                }
            }
        }
        Ok(vault)
    }

    pub fn master_key(&self) -> &[u8; 32] {
        &self.master_key
    }

    pub(crate) fn credential_state(&self) -> Option<&CredentialState> {
        self.credential_state.as_ref()
    }

    pub(crate) fn key_ring_slice(&self) -> &[KeyBytes] {
        match &self.credential_state {
            Some(state) => &state.keys,
            None => std::slice::from_ref(&self.master_key),
        }
    }

    pub fn key_ring(&self) -> Vec<KeyBytes> {
        self.key_ring_slice().to_vec()
    }

    pub(crate) fn open_directory_path(root: &Path, create: bool) -> Result<OwnedFd, CustodyError> {
        let fd = open_anchored_abs_dir_fd(root, create)
            .map_err(|_| CustodyError::vault("Vault storage unavailable or unsafe"))?;
        let info = fstat(fd.as_raw_fd())
            .map_err(|_| CustodyError::vault("Vault storage unavailable or unsafe"))?;
        if !is_mode_dir_0700(&info) {
            return Err(CustodyError::vault("Unsafe vault directory permissions"));
        }
        Ok(fd)
    }

    pub(crate) fn open_directory(&self, create: bool) -> Result<OwnedFd, CustodyError> {
        Self::open_directory_path(&self.root, create)
    }

    pub(crate) fn lock_shared(&self) -> Result<DirFlock, CustodyError> {
        let dir_fd = self.open_directory(false)?;
        DirFlock::lock_shared(dir_fd)
            .map_err(|_| CustodyError::vault("Vault storage unavailable or unsafe"))
    }

    pub(crate) fn lock_shared_and_check(&self) -> Result<DirFlock, CustodyError> {
        let dir_lock = self.lock_shared()?;
        self.check_credentials(dir_lock.as_raw_fd())?;
        Ok(dir_lock)
    }

    pub(crate) fn check_credentials(&self, dir_fd: RawFd) -> Result<(), CustodyError> {
        if let Some(state) = &self.credential_state {
            return state.validate(dir_fd);
        }
        Self::check_unmanaged_dir(dir_fd)
    }

    pub(crate) fn check_unmanaged_dir(dir_fd: RawFd) -> Result<(), CustodyError> {
        for name in [SELECTOR, MANAGED] {
            if !matches!(entry_exists_at(dir_fd, OsStr::new(name)), Ok(false)) {
                return Err(CustodyError::vault(
                    "Managed vault requires its selected credential profile",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn filename_buf(resource_id: &str) -> Result<[u8; 69], CustodyError> {
        Hex32Buf::try_from_0x(resource_id, false)
            .map(|buf| buf.record_filename_buf())
            .ok_or(CustodyError::vault(
                "Expected a nonzero canonical bytes32 identifier",
            ))
    }

    /// Locate the fields of a canonical v1 or v2 record from its bounded suffix without
    /// decoding or allocating the ciphertext. Validate the context, expected resource ID,
    /// fixed-length base64 fields, and canonical ciphertext base64 syntax/length. On `None`,
    /// the caller uses the full JSON parser to preserve the exact validation error.
    fn try_parse_canonical_record_header(
        encoded: &[u8],
        expected_resource_id: Option<&str>,
    ) -> Option<ParsedRecordHeader> {
        const CT_PREFIX: &[u8] = b"{\"ciphertext\":\"";
        let body = encoded.strip_prefix(CT_PREFIX)?;

        let tail = body.strip_suffix(b"\"}")?;
        let (tail, wrapped_key_bytes) = tail.split_at(tail.len().checked_sub(64)?);
        let tail = tail.strip_suffix(b"\",\"wrappedKey\":\"")?;
        let (tail, wrap_nonce_bytes) = tail.split_at(tail.len().checked_sub(16)?);

        let (before_data_nonce, data_nonce_bytes, key_commitment_bytes) =
            if let Some(t) = tail.strip_suffix(b"\",\"version\":2,\"wrapNonce\":\"") {
                let (t, commitment) = t.split_at(t.len().checked_sub(44)?);
                let t = t.strip_suffix(b"\",\"keyCommitment\":\"")?;
                let (t, nonce) = t.split_at(t.len().checked_sub(16)?);
                let before = t.strip_suffix(b",\"dataNonce\":\"")?;
                (before, nonce, Some(commitment))
            } else {
                let t = tail.strip_suffix(b"\",\"version\":1,\"wrapNonce\":\"")?;
                let (t, nonce) = t.split_at(t.len().checked_sub(16)?);
                let before = t.strip_suffix(b",\"dataNonce\":\"")?;
                (before, nonce, None)
            };

        // Read the bounded canonical `context` suffix in O(1) time.
        let policy_end = before_data_nonce.len().checked_sub(CTX_SUFFIX_LEN)?;
        let policy_len = before_data_nonce[..policy_end]
            .iter()
            .rev()
            .take(MAX_POLICY_ID_DIGITS + 1)
            .take_while(|b| b.is_ascii_digit())
            .count();
        if !(1..=MAX_POLICY_ID_DIGITS).contains(&policy_len) {
            return None;
        }
        let ctx_len = CTX_PREFIX_LEN + policy_len + CTX_SUFFIX_LEN;
        let (before_ctx, ctx_slice) =
            before_data_nonce.split_at(before_data_nonce.len().checked_sub(ctx_len)?);
        let ct_bytes = before_ctx.strip_suffix(b"\",\"context\":")?;
        let ctx = parse_canonical_context(ctx_slice)?;
        if let Some(expected_id) = expected_resource_id {
            if ctx.resource_id != expected_id {
                return None;
            }
        }

        let wrap_nonce_b64 = std::str::from_utf8(wrap_nonce_bytes).ok()?;
        let wrap_nonce = b64_decode_array::<12>(wrap_nonce_b64).ok()?;
        let data_nonce_b64 = std::str::from_utf8(data_nonce_bytes).ok()?;
        let data_nonce = b64_decode_array::<12>(data_nonce_b64).ok()?;
        let wrapped_key_b64 = std::str::from_utf8(wrapped_key_bytes).ok()?;
        let wrapped_key = b64_decode_array::<48>(wrapped_key_b64).ok()?;
        let version = match key_commitment_bytes {
            Some(commitment_raw) => {
                let commitment_b64 = std::str::from_utf8(commitment_raw).ok()?;
                let key_commitment = b64_decode_array::<32>(commitment_b64).ok()?;
                RecordVersion::V2 { key_commitment }
            }
            None => RecordVersion::V1,
        };
        if ct_bytes.len() < b64_encoded_len(20)
            || ct_bytes.len() > b64_encoded_len(MAX_PLAINTEXT_BYTES + 16)
        {
            return None;
        }
        // RFC 4648 base64 excludes JSON delimiters and non-ASCII bytes. Any JSON fields
        // injected into the ciphertext segment fail validation and go to the full JSON parser.
        let ct_decoded_len = b64_decoded_len_canonical(ct_bytes).ok()?;
        if !(20..=MAX_PLAINTEXT_BYTES + 16).contains(&ct_decoded_len) {
            return None;
        }

        Some(ParsedRecordHeader {
            version,
            ctx_json: ContextJsonBuf::from_slice(ctx_slice),
            wrap_nonce,
            wrapped_key,
            data_nonce,
            ct_range: CT_PREFIX.len()..(CT_PREFIX.len() + ct_bytes.len()),
        })
    }

    pub(crate) fn parse_and_verify_record_header(
        encoded: &[u8],
        expected_resource_id: Option<&str>,
    ) -> Result<ParsedRecordHeader, CustodyError> {
        if encoded.len() > MAX_RECORD_BYTES {
            return Err(CustodyError::vault("Encrypted record too large"));
        }
        if let Some(parsed) = Self::try_parse_canonical_record_header(encoded, expected_resource_id)
        {
            return Ok(parsed);
        }

        let record = parse_record_json(encoded)?;
        let obj = record
            .as_object()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        const RECORD_FIELDS_V1: [&str; 6] = [
            "ciphertext",
            "context",
            "dataNonce",
            "version",
            "wrapNonce",
            "wrappedKey",
        ];
        const RECORD_FIELDS_V2: [&str; 7] = [
            "ciphertext",
            "context",
            "dataNonce",
            "keyCommitment",
            "version",
            "wrapNonce",
            "wrappedKey",
        ];
        let is_v2 = if obj.get("version").is_some_and(|v| v.is_int_eq("1")) {
            if !has_exact_keys(obj, &RECORD_FIELDS_V1) {
                return Err(CustodyError::vault("Invalid encrypted record"));
            }
            false
        } else if obj.get("version").is_some_and(|v| v.is_int_eq("2")) {
            if !has_exact_keys(obj, &RECORD_FIELDS_V2) {
                return Err(CustodyError::vault("Invalid encrypted record"));
            }
            true
        } else {
            return Err(CustodyError::vault("Invalid encrypted record"));
        };
        let ctx_obj = obj["context"]
            .as_object()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        if !has_exact_keys(ctx_obj, &CONTEXT_FIELDS) {
            return Err(CustodyError::vault("Invalid encrypted record"));
        }
        let res_str = ctx_obj["resourceId"]
            .as_str()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let app_str = ctx_obj["appId"]
            .as_str()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let case_str = ctx_obj["caseId"]
            .as_str()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let mat_str = ctx_obj["materialClass"]
            .as_str()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        if !ctx_obj["policyId"].is_valid_policy_id() {
            return Err(CustodyError::vault("Invalid policy identifier"));
        }
        let _ = check_hex32(app_str)?;
        let _ = check_hex32(case_str)?;
        let _ = check_hex32(mat_str)?;
        let _ = check_hex32(res_str)?;
        if let Some(expected_id) = expected_resource_id {
            if res_str != expected_id {
                return Err(CustodyError::vault("Encrypted record identity mismatch"));
            }
        }

        let wrap_nonce_b64 = obj["wrapNonce"]
            .as_str()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let _ = b64_decode_array::<12>(wrap_nonce_b64)
            .map_err(|_| CustodyError::vault("Invalid encrypted record"))?;
        let data_nonce_b64 = obj["dataNonce"]
            .as_str()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let _ = b64_decode_array::<12>(data_nonce_b64)
            .map_err(|_| CustodyError::vault("Invalid encrypted record"))?;
        let wrapped_key_b64 = obj["wrappedKey"]
            .as_str()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let _ = b64_decode_array::<48>(wrapped_key_b64)
            .map_err(|_| CustodyError::vault("Invalid encrypted record"))?;
        if is_v2 {
            let s = obj["keyCommitment"]
                .as_str()
                .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
            let _ = b64_decode_array::<32>(s)
                .map_err(|_| CustodyError::vault("Invalid encrypted record"))?;
        }
        let ct_str = obj["ciphertext"]
            .as_str()
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let ct_decoded_len = b64_decoded_len_canonical(ct_str.as_bytes())
            .map_err(|_| CustodyError::vault("Invalid encrypted record"))?;
        if !(20..=MAX_PLAINTEXT_BYTES + 16).contains(&ct_decoded_len) {
            return Err(CustodyError::vault("Invalid encrypted payload size"));
        }

        // `try_parse_canonical_record_header` accepts every valid canonical v1/v2 record,
        // so any input that passes field validation here is strictly non-canonical.
        Err(CustodyError::vault("Encrypted record identity mismatch"))
    }

    #[cfg(test)]
    pub(crate) fn parse_and_verify_record(
        encoded: &[u8],
        expected_resource_id: Option<&str>,
    ) -> Result<DecodedCrypto, CustodyError> {
        let header = Self::parse_and_verify_record_header(encoded, expected_resource_id)?;
        header.decode(encoded)
    }

    pub(crate) fn read_record_bytes_at(
        dir_fd: RawFd,
        resource_id: &Hex32Buf,
    ) -> Result<Vec<u8>, CustodyError> {
        let filename = resource_id.record_filename_buf();
        read_private_at(dir_fd, OsStr::from_bytes(&filename), MAX_RECORD_BYTES).map_err(|e| {
            match e {
                crate::private_files::PrivateFileError::TooLarge => {
                    CustodyError::vault("Encrypted record too large")
                }
                _ => CustodyError::vault("Encrypted record unavailable or unsafe"),
            }
        })
    }

    pub(crate) fn load_header_with_buf_at(
        dir_fd: RawFd,
        resource_id: &Hex32Buf,
    ) -> Result<(Vec<u8>, ParsedRecordHeader), CustodyError> {
        let encoded = Self::read_record_bytes_at(dir_fd, resource_id)?;
        let header = Self::parse_and_verify_record_header(&encoded, Some(resource_id.as_str()))?;
        Ok((encoded, header))
    }

    pub(crate) fn load_header_at(
        dir_fd: RawFd,
        resource_id: &str,
    ) -> Result<(Vec<u8>, ParsedRecordHeader), CustodyError> {
        let res_buf = Hex32Buf::try_from_0x(resource_id, false).ok_or(CustodyError::vault(
            "Expected a nonzero canonical bytes32 identifier",
        ))?;
        Self::load_header_with_buf_at(dir_fd, &res_buf)
    }

    /// Exact byte length of the seven-field canonical receipt encoded from `ctx_json`.
    pub(crate) fn encoded_receipt_len(ctx_json: &[u8]) -> usize {
        // `,"ciphertextHash":"<66B>"` + `,"uri":"ava-private:v1:<64B>"` = 174 bytes beyond `ctx_json`.
        ctx_json.len() + RECEIPT_CT_HASH_FIELD.len() + 66 + 1 + RECEIPT_URI_PREFIX.len() + 64 + 1
    }

    fn receipt_slices<'a>(ctx_json: &'a [u8], ciphertext_hash: &'a str) -> [&'a [u8]; 8] {
        // The canonical context prefix includes the closing quote of `caseId`.
        // `{"appId":"<66B>","caseId":"<66B>"` = 10 + 66 + 12 + 66 + 1 = 155 bytes.
        const CASE_END: usize = 155;
        debug_assert!(ctx_json.len() > CASE_END + 68);
        debug_assert!(ctx_json[CASE_END..].starts_with(b",\"materialClass\":\""));
        debug_assert!(ctx_json.ends_with(b"\"}"));
        debug_assert_eq!(ciphertext_hash.len(), 66);

        let res_hex = &ctx_json[ctx_json.len() - 66..ctx_json.len() - 2];
        [
            &ctx_json[..CASE_END],
            RECEIPT_CT_HASH_FIELD,
            ciphertext_hash.as_bytes(),
            b"\"",
            &ctx_json[CASE_END..ctx_json.len() - 1],
            RECEIPT_URI_PREFIX,
            res_hex,
            b"\"}",
        ]
    }

    /// Append the seven-field canonical receipt directly from validated `ctx_json` and
    /// `ciphertext_hash` into `out` without constructing a map or intermediate buffer.
    pub(crate) fn append_receipt_from_ctx_json(
        ctx_json: &[u8],
        ciphertext_hash: &str,
        out: &mut Vec<u8>,
    ) {
        let start = out.len();
        for part in Self::receipt_slices(ctx_json, ciphertext_hash) {
            out.extend_from_slice(part);
        }
        debug_assert_eq!(out.len() - start, Self::encoded_receipt_len(ctx_json));
    }

    /// Encode the seven-field canonical receipt directly onto the stack from validated
    /// `ctx_json` and `ciphertext_hash` without allocating.
    pub(crate) fn encode_receipt_from_ctx_json(
        ctx_json: &[u8],
        ciphertext_hash: &str,
    ) -> ReceiptCanonicalBuf {
        let mut out = ReceiptCanonicalBuf::new();
        for part in Self::receipt_slices(ctx_json, ciphertext_hash) {
            out.extend_from_slice(part);
        }
        debug_assert_eq!(out.len(), Self::encoded_receipt_len(ctx_json));
        out
    }

    #[cfg(test)]
    pub(crate) fn build_receipt_with_hash(
        mut ctx_map: BTreeMap<String, JsonValue>,
        ciphertext_hash: String,
    ) -> Result<JsonValue, CustodyError> {
        let res_hex = ctx_map
            .get("resourceId")
            .and_then(JsonValue::as_str)
            .and_then(|s| s.strip_prefix("0x"))
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let uri = format!("ava-private:v1:{res_hex}");
        ctx_map.insert(
            "ciphertextHash".to_string(),
            JsonValue::String(ciphertext_hash),
        );
        ctx_map.insert("uri".to_string(), JsonValue::String(uri));
        Ok(JsonValue::Object(ctx_map))
    }

    #[cfg(test)]
    pub(crate) fn build_receipt(
        ctx_map: BTreeMap<String, JsonValue>,
        encoded: &[u8],
    ) -> Result<JsonValue, CustodyError> {
        Self::build_receipt_with_hash(ctx_map, sha256_hex_0x(encoded))
    }

    /// Write `4B meta_len || canonical(metadata)` into a pre-sized zeroizing buffer with
    /// room for `payload_reserve` payload bytes plus the 16-byte AES-GCM tag.
    fn encode_metadata_prefix(
        metadata: &JsonValue,
        payload_len: usize,
        payload_reserve: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
        if payload_len > MAX_PLAINTEXT_BYTES {
            return Err(CustodyError::vault("Plaintext exceeds the 2 MiB limit"));
        }
        if metadata.as_object().is_none() {
            return Err(CustodyError::vault("Metadata must be a JSON object"));
        }
        let max_meta = MAX_PLAINTEXT_BYTES
            .checked_sub(4 + payload_len)
            .ok_or_else(|| CustodyError::vault("Plaintext exceeds the 2 MiB limit"))?;
        let (meta_min, meta_max) = crate::json::canonical_size_bounds(metadata)
            .map_err(|_| CustodyError::vault("Invalid JSON value"))?;
        if meta_min > max_meta {
            return Err(CustodyError::vault("Plaintext exceeds the 2 MiB limit"));
        }

        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            4 + meta_max.min(max_meta) + payload_reserve + 16,
        ));
        plaintext.extend_from_slice(&[0u8; 4]);
        crate::json::write_canonical_json_bounded(metadata, &mut plaintext, 4 + max_meta).map_err(
            |e| match e {
                crate::json::JsonError::InvalidJson("JSON output exceeds size limit") => {
                    CustodyError::vault("Plaintext exceeds the 2 MiB limit")
                }
                _ => CustodyError::vault("Invalid JSON value"),
            },
        )?;
        let meta_len = plaintext.len() - 4;
        plaintext[..4].copy_from_slice(&(meta_len as u32).to_be_bytes());
        Ok(plaintext)
    }

    pub(crate) fn encode_plaintext_base64(
        payload_b64: &str,
        metadata: &JsonValue,
    ) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
        let bytes = payload_b64.as_bytes();
        if bytes.len() > b64_encoded_len(MAX_PLAINTEXT_BYTES) {
            return Err(CustodyError::vault("Plaintext exceeds the 2 MiB limit"));
        }
        if !bytes.len().is_multiple_of(4) {
            return Err(CustodyError::vault("Invalid base64"));
        }
        let decoded_upper = (bytes.len() / 4) * 3;
        let padding = if bytes.ends_with(b"==") {
            2
        } else if bytes.ends_with(b"=") {
            1
        } else {
            0
        };
        let exact_payload_len = decoded_upper - padding;
        let mut plaintext = Self::encode_metadata_prefix(metadata, exact_payload_len, decoded_upper)?;
        let payload_start = plaintext.len();
        plaintext.resize(payload_start + decoded_upper, 0);
        let written = b64_decode_slice(bytes, &mut plaintext[payload_start..])
            .map_err(|_| CustodyError::vault("Invalid base64"))?;
        if written != exact_payload_len {
            return Err(CustodyError::vault("Invalid base64"));
        }
        if written < decoded_upper {
            plaintext[payload_start + written..].zeroize();
            plaintext.truncate(payload_start + written);
        }
        Ok(plaintext)
    }

    pub(crate) fn encrypt_and_publish_plaintext(
        &self,
        dir_lock: DirFlock,
        context: PreparedPutContext,
        mut plaintext: Zeroizing<Vec<u8>>,
        check_existing: bool,
    ) -> Result<(ContextJsonBuf, Hex32Buf), CustodyError> {
        let dir_raw = dir_lock.as_raw_fd();
        let filename = context.filename_buf();
        if check_existing
            && entry_exists_at(dir_raw, OsStr::from_bytes(&filename)).unwrap_or(true)
        {
            return Err(CustodyError::vault("Cannot create a new encrypted record"));
        }

        // Draw the 32-byte DEK and both 12-byte nonces directly into zeroizing storage.
        let mut rand_mat = Zeroizing::new([0u8; 56]);
        fill_random(&mut *rand_mat).map_err(|_| CustodyError::vault("CSPRNG failure"))?;
        let dek = &rand_mat[..32];
        let wrap_nonce: &[u8; 12] = rand_mat[32..44].try_into().unwrap();
        let data_nonce: &[u8; 12] = rand_mat[44..56].try_into().unwrap();

        let ctx_json = context.ctx_json;
        let key_aad = build_aad_from_ctx_json(V2_AAD_PREFIX, &ctx_json, b"key");
        let content_aad = build_aad_from_ctx_json(V2_AAD_PREFIX, &ctx_json, b"content");

        let master_cipher = Aes256Gcm::new((&*self.master_key).into());
        let mut wrapped_key = Zeroizing::new([0u8; 48]);
        wrapped_key[..32].copy_from_slice(dek);
        let wrap_tag = master_cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(wrap_nonce),
                &key_aad,
                &mut wrapped_key[..32],
            )
            .map_err(|_| CustodyError::vault("Encryption failed"))?;
        wrapped_key[32..].copy_from_slice(wrap_tag.as_slice());

        // Derive a 32-byte key commitment and a separate content encryption subkey from the DEK,
        // binding both to the nonce and v2 content AAD.
        let key_commitment = derive_v2_key_commitment(dek, data_nonce, &content_aad);
        let enc_key = derive_v2_enc_key(dek, data_nonce, &content_aad);
        let enc_cipher = Aes256Gcm::new((&*enc_key).into());
        drop(enc_key);
        enc_cipher
            .encrypt_in_place(Nonce::from_slice(data_nonce), &content_aad, &mut *plaintext)
            .map_err(|_| CustodyError::vault("Encryption failed"))?;

        // Sorted keys are ciphertext, context, dataNonce, keyCommitment, version, wrapNonce,
        // and wrappedKey. Fixed overhead is 245 bytes (literals + fixed-width base64 fields).
        let ct_b64_len = b64_encoded_len(plaintext.len());
        let expected_len = 245 + ct_b64_len + ctx_json.len();
        let mut encoded = Vec::with_capacity(expected_len);
        encoded.extend_from_slice(b"{\"ciphertext\":\"");
        b64_encode_into(&plaintext, &mut encoded);
        drop(plaintext);
        encoded.extend_from_slice(b"\",\"context\":");
        encoded.extend_from_slice(&ctx_json);
        encoded.extend_from_slice(b",\"dataNonce\":\"");
        b64_encode_into(data_nonce, &mut encoded);
        encoded.extend_from_slice(b"\",\"keyCommitment\":\"");
        b64_encode_into(key_commitment.as_slice(), &mut encoded);
        drop(key_commitment);
        encoded.extend_from_slice(b"\",\"version\":2,\"wrapNonce\":\"");
        b64_encode_into(wrap_nonce, &mut encoded);
        encoded.extend_from_slice(b"\",\"wrappedKey\":\"");
        b64_encode_into(&*wrapped_key, &mut encoded);
        encoded.extend_from_slice(b"\"}");
        debug_assert_eq!(encoded.len(), expected_len);
        drop(wrapped_key);
        drop(rand_mat);

        publish_private_file_excl_at(
            dir_raw,
            ".ava-record-",
            OsStr::from_bytes(&filename),
            &encoded,
            false,
        )
        .map_err(|e| match e {
            AtomicPublishError::Csprng => CustodyError::vault("CSPRNG failure"),
            AtomicPublishError::OpenTemp | AtomicPublishError::AlreadyExists => {
                CustodyError::vault("Cannot create a new encrypted record")
            }
            AtomicPublishError::WriteTemp
            | AtomicPublishError::Rename
            | AtomicPublishError::SyncDir => CustodyError::vault("Encrypted record write failed"),
        })?;
        drop(dir_lock);

        let ct_hash = sha256_hex_0x_buf(&encoded);
        Ok((ctx_json, ct_hash))
    }

    fn generate_resource_id() -> Result<Hex32Buf, CustodyError> {
        let rand = random_bytes::<32>().map_err(|_| CustodyError::vault("CSPRNG failure"))?;
        if rand == [0u8; 32] {
            return Err(CustodyError::vault("CSPRNG failure"));
        }
        Ok(Hex32Buf::from_bytes(&rand))
    }

    fn prepare_put_context(
        app_id: &str,
        case_id: &str,
        policy_id: &JsonValue,
        material_class: &str,
        resource_id: Option<&str>,
    ) -> Result<PreparedPutContext, CustodyError> {
        let policy_id_str = valid_policy_id_str(policy_id)?;
        let app_id = check_hex32(app_id)?;
        let case_id = check_hex32(case_id)?;
        let material_class = check_hex32(material_class)?;
        let res_id = match resource_id {
            Some(id) => Hex32Buf::try_from_0x(id, false).ok_or(CustodyError::vault(
                "Expected a nonzero canonical bytes32 identifier",
            ))?,
            None => Self::generate_resource_id()?,
        };
        Ok(PreparedPutContext::from_validated(
            app_id,
            case_id,
            policy_id_str,
            material_class,
            res_id,
        ))
    }

    pub(crate) fn prepare_put_context_prevalidated(
        app_id: &str,
        case_id: &str,
        policy_id: &str,
        material_class: &str,
    ) -> Result<PreparedPutContext, CustodyError> {
        let res_id = Self::generate_resource_id()?;
        Ok(PreparedPutContext::from_validated(
            app_id,
            case_id,
            policy_id,
            material_class,
            res_id,
        ))
    }

    pub(crate) fn put_plaintext_locked(
        &self,
        dir_lock: DirFlock,
        context: PreparedPutContext,
        plaintext: Zeroizing<Vec<u8>>,
    ) -> Result<JsonValue, CustodyError> {
        let (ctx_json, ct_hash_buf) =
            self.encrypt_and_publish_plaintext(dir_lock, context, plaintext, false)?;
        build_receipt_from_ctx_json_with_hash(&ctx_json, ct_hash_buf.as_str().to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &self,
        app_id: &str,
        case_id: &str,
        policy_id: JsonValue,
        material_class: &str,
        payload: &[u8],
        metadata: &JsonValue,
        resource_id: Option<&str>,
    ) -> Result<JsonValue, CustodyError> {
        let context =
            Self::prepare_put_context(app_id, case_id, &policy_id, material_class, resource_id)?;
        let mut plaintext = Self::encode_metadata_prefix(metadata, payload.len(), payload.len())?;
        plaintext.extend_from_slice(payload);
        let dir_lock = self.lock_shared_and_check()?;
        let (ctx_json, ct_hash_buf) = self.encrypt_and_publish_plaintext(
            dir_lock,
            context,
            plaintext,
            resource_id.is_some(),
        )?;
        build_receipt_from_ctx_json_with_hash(&ctx_json, ct_hash_buf.as_str().to_string())
    }

    pub fn receipt(&self, resource_id: &str) -> Result<JsonValue, CustodyError> {
        let dir_lock = self.lock_shared_and_check()?;
        let (encoded, header) = Self::load_header_at(dir_lock.as_raw_fd(), resource_id)?;
        drop(dir_lock);
        header.build_receipt(&encoded)
    }

    pub fn read(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
    ) -> Result<(Vec<u8>, JsonValue), CustodyError> {
        self.read_with_authorizer(resource_id, persona, role, purpose, None)
    }

    pub fn read_with_authorizer(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
        authorizer: Option<AuthorizerRef<'_>>,
    ) -> Result<(Vec<u8>, JsonValue), CustodyError> {
        let (mut payload, metadata) =
            self.read_zeroizing_with_authorizer(resource_id, persona, role, purpose, authorizer)?;
        Ok((std::mem::take(&mut *payload), metadata))
    }

    pub(crate) fn read_zeroizing_with_authorizer(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
        authorizer: Option<AuthorizerRef<'_>>,
    ) -> Result<(Zeroizing<Vec<u8>>, JsonValue), CustodyError> {
        let (_, encoded, header) =
            self.prepare_authorized_record(resource_id, persona, role, purpose, authorizer)?;
        let dek = Self::unwrap_dek(&header, self.key_ring_slice(), None)?;
        let decoded = header.decode(&encoded)?;
        drop(encoded);
        let (payload, metadata) = Self::decrypt_content_with_dek(decoded, &dek)?;
        Ok((payload, metadata))
    }

    pub fn export_for_transfer(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
        authorizer: Option<AuthorizerRef<'_>>,
        validator: Option<TransferValidatorFn<'_>>,
    ) -> Result<JsonValue, CustodyError> {
        let opened = self.open_record_for_transfer(
            resource_id,
            persona,
            role,
            purpose,
            authorizer,
            validator,
        )?;
        Ok(json_obj! {
            "contentKeyBase64" => JsonValue::String(b64_encode(&*opened.dek)),
            "envelopeBase64" => JsonValue::String(b64_encode(&opened.encoded)),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_transfer(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
        authorizer: Option<AuthorizerRef<'_>>,
        validator: Option<TransferValidatorFn<'_>>,
        recipient_public_key: &JsonValue,
    ) -> Result<JsonValue, CustodyError> {
        crate::transfer::seal_transfer_with_vault(
            self,
            resource_id,
            persona,
            role,
            purpose,
            authorizer,
            validator,
            recipient_public_key,
        )
    }

    fn invoke_authorizer(
        auth: AuthorizerRef<'_>,
        receipt: &JsonValue,
        persona: &str,
        role: &str,
        purpose: &str,
    ) -> Result<(), CustodyError> {
        let outcome = catch_unwind(AssertUnwindSafe(|| auth(receipt, persona, role, purpose)));
        match outcome {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(CustodyError::access_denied("Read access denied")),
            Ok(Err(_)) | Err(_) => Err(CustodyError::access_denied("Read authorization failed")),
        }
    }

    fn prepare_authorized_record(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
        authorizer: Option<AuthorizerRef<'_>>,
    ) -> Result<(JsonValue, Vec<u8>, ParsedRecordHeader), CustodyError> {
        let persona = check_hex32(persona)?;
        let role = check_hex32(role)?;
        let purpose = check_hex32(purpose)?;
        let (encoded, header) = {
            let dir_lock = self.lock_shared()?;
            Self::load_header_at(dir_lock.as_raw_fd(), resource_id)?
        };
        let receipt = header.build_receipt(&encoded)?;

        // Security invariant. Invoke the authorizer before revalidating credentials,
        // decoding ciphertext, or decrypting. Release `LOCK_SH` before the callback so it
        // can acquire its own lock.
        Self::invoke_authorizer(
            authorizer.unwrap_or(&*self.authorizer),
            &receipt,
            persona,
            role,
            purpose,
        )?;

        {
            let _dir_lock = self.lock_shared_and_check()?;
        }
        Ok((receipt, encoded, header))
    }

    /// Read and authorize a record under an already-held `LOCK_SH` whose credentials were
    /// validated under that lock, using zero-alloc `header.matches_receipt(...)` before
    /// releasing `LOCK_SH` and before any decryption.
    fn prepare_authorized_record_locked(
        &self,
        dir_lock: DirFlock,
        resource_id: &str,
        expected_receipt: &JsonValue,
    ) -> Result<(Vec<u8>, ParsedRecordHeader, Hex32Buf), CustodyError> {
        let (encoded, header) = Self::load_header_at(dir_lock.as_raw_fd(), resource_id)?;
        let actual_hash_buf = sha256_hex_0x_buf(&encoded);
        if !header.matches_receipt(expected_receipt, actual_hash_buf.as_str()) {
            return Err(CustodyError::access_denied("Read access denied"));
        }
        drop(dir_lock);
        Ok((encoded, header, actual_hash_buf))
    }

    pub(crate) fn read_zeroizing_locked(
        &self,
        dir_lock: DirFlock,
        resource_id: &str,
        expected_receipt: &JsonValue,
    ) -> Result<(Zeroizing<Vec<u8>>, JsonValue), CustodyError> {
        let (encoded, header, _) =
            self.prepare_authorized_record_locked(dir_lock, resource_id, expected_receipt)?;
        let dek = Self::unwrap_dek(&header, self.key_ring_slice(), None)?;
        let decoded = header.decode(&encoded)?;
        drop(encoded);
        Self::decrypt_content_with_dek(decoded, &dek)
    }

    pub(crate) fn read_zeroizing_locked_wire(
        &self,
        dir_lock: DirFlock,
        resource_id: &str,
        expected_receipt: &JsonValue,
    ) -> Result<WireContent, CustodyError> {
        let (encoded, header, _) =
            self.prepare_authorized_record_locked(dir_lock, resource_id, expected_receipt)?;
        let dek = Self::unwrap_dek(&header, self.key_ring_slice(), None)?;
        let decoded = header.decode(&encoded)?;
        drop(encoded);
        Self::decrypt_content_wire_with_dek(decoded, &dek)
    }

    pub(crate) fn open_record_for_transfer_locked(
        &self,
        dir_lock: DirFlock,
        resource_id: &str,
        expected_receipt: &JsonValue,
    ) -> Result<(ReceiptCanonicalBuf, Vec<u8>, KeyBytes), CustodyError> {
        let (encoded, header, actual_hash_buf) =
            self.prepare_authorized_record_locked(dir_lock, resource_id, expected_receipt)?;
        let receipt_canonical =
            Self::encode_receipt_from_ctx_json(&header.ctx_json, actual_hash_buf.as_str());
        let dek = Self::unwrap_dek(&header, self.key_ring_slice(), None)?;
        let decoded = header.decode(&encoded)?;
        Self::verify_content_with_dek(decoded, &dek)?;
        Ok((receipt_canonical, encoded, dek))
    }

    pub(crate) fn open_record_for_transfer(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
        authorizer: Option<AuthorizerRef<'_>>,
        validator: Option<TransferValidatorFn<'_>>,
    ) -> Result<OpenedTransferRecord, CustodyError> {
        let (receipt, encoded, header) =
            self.prepare_authorized_record(resource_id, persona, role, purpose, authorizer)?;
        let ct_hash = receipt
            .as_object()
            .and_then(|m| m.get("ciphertextHash"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| CustodyError::vault("Invalid encrypted record"))?;
        let receipt_canonical = Self::encode_receipt_from_ctx_json(&header.ctx_json, ct_hash);
        let dek = Self::unwrap_dek(&header, self.key_ring_slice(), None)?;
        let decoded = header.decode(&encoded)?;
        if let Some(val_fn) = validator {
            let (payload, metadata) = Self::decrypt_content_with_dek(decoded, &dek)?;
            let metadata = ZeroizingJsonGuard(metadata);
            let ok = catch_unwind(AssertUnwindSafe(|| val_fn(&payload, &metadata)))
                .map_err(|_| CustodyError::access_denied("Transfer material is not supported"))?
                .map_err(|_| CustodyError::access_denied("Transfer material is not supported"))?;
            if !ok {
                return Err(CustodyError::access_denied(
                    "Transfer material is not supported",
                ));
            }
            drop(payload);
            drop(metadata);
        } else {
            Self::verify_content_with_dek(decoded, &dek)?;
        }
        Ok(OpenedTransferRecord {
            receipt,
            receipt_canonical,
            encoded,
            dek,
        })
    }

    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn open_record_with_receipt(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
        authorizer: Option<AuthorizerRef<'_>>,
    ) -> Result<(JsonValue, Vec<u8>, KeyBytes, Zeroizing<Vec<u8>>, JsonValue), CustodyError> {
        let (receipt, encoded, header) =
            self.prepare_authorized_record(resource_id, persona, role, purpose, authorizer)?;
        let dek = Self::unwrap_dek(&header, self.key_ring_slice(), None)?;
        let decoded = header.decode(&encoded)?;
        let (payload, metadata) = Self::decrypt_content_with_dek(decoded, &dek)?;
        Ok((receipt, encoded, dek, payload, metadata))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn backup_read(
        &self,
        resource_id: &str,
        persona: &str,
        role: &str,
        purpose: &str,
        expected_receipt: &JsonValue,
        key_cache: &mut KeyScheduleCache<'_>,
    ) -> Result<Vec<u8>, CustodyError> {
        let persona = check_hex32(persona)?;
        let role = check_hex32(role)?;
        let purpose = check_hex32(purpose)?;
        let (encoded, header) = {
            let dir_lock = self.lock_shared_and_check()?;
            Self::load_header_at(dir_lock.as_raw_fd(), resource_id)?
        };
        let actual_hash_buf = sha256_hex_0x_buf(&encoded);
        if !header.matches_receipt(expected_receipt, actual_hash_buf.as_str()) {
            return Err(CustodyError::vault("Vault receipt mismatch"));
        }
        // Verify all seven receipt fields directly against the parsed header and ciphertext
        // hash before invoking the authorizer. Release `LOCK_SH` for the authorizer callback,
        // then revalidate under `LOCK_SH` to detect credential changes during the callback.
        Self::invoke_authorizer(&*self.authorizer, expected_receipt, persona, role, purpose)?;
        {
            let _dir_lock = self.lock_shared_and_check()?;
        }
        let _dek = Self::verify_record_header_cached(header, &encoded, key_cache)?;
        Ok(encoded)
    }

    pub(crate) fn verify_record_bytes(
        encoded: &[u8],
        resource_id: &str,
        expected_receipt: &JsonValue,
        key_cache: &mut KeyScheduleCache<'_>,
    ) -> Result<(), CustodyError> {
        let header = Self::parse_and_verify_record_header(encoded, Some(resource_id))?;
        let actual_hash_buf = sha256_hex_0x_buf(encoded);
        if !header.matches_receipt(expected_receipt, actual_hash_buf.as_str()) {
            return Err(CustodyError::vault("Vault receipt mismatch"));
        }
        let _dek = Self::verify_record_header_cached(header, encoded, key_cache)?;
        Ok(())
    }

    fn decrypt_and_verify_content(
        decoded: DecodedCrypto,
        dek: &KeyBytes,
    ) -> Result<DecryptedContent, CustodyError> {
        let content_aad =
            build_aad_from_ctx_json(decoded.version.aad_prefix(), &decoded.ctx_json, b"content");

        let mut plaintext = Zeroizing::new(decoded.ciphertext);
        match decoded.version {
            RecordVersion::V1 => {
                let dek_cipher = Aes256Gcm::new((&**dek).into());
                dek_cipher
                    .decrypt_in_place(
                        Nonce::from_slice(&decoded.data_nonce),
                        &content_aad,
                        &mut *plaintext,
                    )
                    .map_err(|_| CustodyError::vault("Encrypted record authentication failed"))?;
            }
            RecordVersion::V2 { key_commitment } => {
                let expected_commitment =
                    derive_v2_key_commitment(&**dek, &decoded.data_nonce, &content_aad);
                if !ct_eq(expected_commitment.as_slice(), &key_commitment) {
                    return Err(CustodyError::vault(
                        "Encrypted record authentication failed",
                    ));
                }
                drop(expected_commitment);
                let enc_key = derive_v2_enc_key(&**dek, &decoded.data_nonce, &content_aad);
                let enc_cipher = Aes256Gcm::new((&*enc_key).into());
                drop(enc_key);
                enc_cipher
                    .decrypt_in_place(
                        Nonce::from_slice(&decoded.data_nonce),
                        &content_aad,
                        &mut *plaintext,
                    )
                    .map_err(|_| CustodyError::vault("Encrypted record authentication failed"))?;
            }
        }

        if plaintext.len() < 4 || plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(CustodyError::vault("Invalid encrypted payload"));
        }
        let meta_len =
            u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
        if meta_len > plaintext.len() - 4 {
            return Err(CustodyError::vault("Invalid encrypted metadata"));
        }
        let meta_end = 4 + meta_len;
        let meta_slice = &plaintext[4..meta_end];
        let metadata = ZeroizingJsonGuard(parse_record_json(meta_slice)?);
        let encoded_meta = encode_metadata(&metadata)?;
        if encoded_meta.as_slice() != meta_slice {
            return Err(CustodyError::vault("Invalid encrypted metadata"));
        }
        Ok(DecryptedContent {
            plaintext,
            meta_end,
            metadata,
            encoded_meta,
        })
    }

    fn strip_metadata_prefix_in_place(plaintext: &mut Zeroizing<Vec<u8>>, meta_end: usize) {
        // Move the payload in place to avoid a second 2 MiB allocation. Zeroize the discarded
        // bytes before truncating so the optimizer cannot elide the erase.
        let payload_len = plaintext.len() - meta_end;
        plaintext.copy_within(meta_end.., 0);
        plaintext[payload_len..].zeroize();
        plaintext.truncate(payload_len);
    }

    pub(crate) fn decrypt_content_with_dek(
        decoded: DecodedCrypto,
        dek: &KeyBytes,
    ) -> Result<(Zeroizing<Vec<u8>>, JsonValue), CustodyError> {
        let DecryptedContent {
            mut plaintext,
            meta_end,
            mut metadata,
            encoded_meta,
        } = Self::decrypt_and_verify_content(decoded, dek)?;
        drop(encoded_meta);
        Self::strip_metadata_prefix_in_place(&mut plaintext, meta_end);
        Ok((
            plaintext,
            std::mem::replace(&mut metadata.0, JsonValue::Null),
        ))
    }

    /// Decrypt and verify content, dropping `ZeroizingJsonGuard(metadata)` immediately after
    /// canonical verification and returning `(payload, encoded_meta)` for wire framing.
    pub(crate) fn decrypt_content_wire_with_dek(
        decoded: DecodedCrypto,
        dek: &KeyBytes,
    ) -> Result<WireContent, CustodyError> {
        let DecryptedContent {
            mut plaintext,
            meta_end,
            metadata,
            encoded_meta,
        } = Self::decrypt_and_verify_content(decoded, dek)?;
        drop(metadata);
        Self::strip_metadata_prefix_in_place(&mut plaintext, meta_end);
        Ok(WireContent {
            payload: plaintext,
            encoded_meta,
        })
    }

    fn verify_content_with_dek(decoded: DecodedCrypto, dek: &KeyBytes) -> Result<(), CustodyError> {
        let _content = Self::decrypt_and_verify_content(decoded, dek)?;
        Ok(())
    }

    fn unwrap_dek_fields(
        version: RecordVersion,
        ctx_json: &[u8],
        wrap_nonce: &[u8; 12],
        wrapped_key: &[u8; 48],
        keys: &[KeyBytes],
        mut cache: Option<&mut [Option<Aes256Gcm>]>,
    ) -> Result<KeyBytes, CustodyError> {
        #[cfg(test)]
        test_counters::record_decrypt_call();

        let key_aad = build_aad_from_ctx_json(version.aad_prefix(), ctx_json, b"key");
        let wrap_nonce = Nonce::from_slice(wrap_nonce);
        let wrap_tag = Tag::from_slice(&wrapped_key[32..]);

        let mut candidate: KeyBytes = Zeroizing::new([0u8; 32]);
        for (idx, key) in keys.iter().enumerate() {
            candidate.copy_from_slice(&wrapped_key[..32]);
            let ok = if let Some(slots) = cache.as_deref_mut() {
                let cipher = slots[idx].get_or_insert_with(|| Aes256Gcm::new((&**key).into()));
                cipher
                    .decrypt_in_place_detached(wrap_nonce, &key_aad, &mut *candidate, wrap_tag)
                    .is_ok()
            } else {
                let cipher = Aes256Gcm::new((&**key).into());
                cipher
                    .decrypt_in_place_detached(wrap_nonce, &key_aad, &mut *candidate, wrap_tag)
                    .is_ok()
            };
            if ok {
                return Ok(candidate);
            }
        }
        Err(CustodyError::vault(
            "Encrypted record authentication failed",
        ))
    }

    pub(crate) fn unwrap_dek(
        header: &ParsedRecordHeader,
        keys: &[KeyBytes],
        cache: Option<&mut [Option<Aes256Gcm>]>,
    ) -> Result<KeyBytes, CustodyError> {
        Self::unwrap_dek_fields(
            header.version,
            &header.ctx_json,
            &header.wrap_nonce,
            &header.wrapped_key,
            keys,
            cache,
        )
    }

    #[cfg(test)]
    pub(crate) fn decrypt_record(
        decoded: DecodedCrypto,
        keys: &[KeyBytes],
    ) -> Result<(KeyBytes, Zeroizing<Vec<u8>>, JsonValue), CustodyError> {
        let dek = Self::unwrap_dek_fields(
            decoded.version,
            &decoded.ctx_json,
            &decoded.wrap_nonce,
            &decoded.wrapped_key,
            keys,
            None,
        )?;
        let (plaintext, metadata) = Self::decrypt_content_with_dek(decoded, &dek)?;
        Ok((dek, plaintext, metadata))
    }

    pub(crate) fn verify_record_header_cached(
        header: ParsedRecordHeader,
        encoded: &[u8],
        cache: &mut KeyScheduleCache<'_>,
    ) -> Result<KeyBytes, CustodyError> {
        debug_assert_eq!(cache.keys.len(), cache.ciphers.len());
        let dek = Self::unwrap_dek(&header, cache.keys, Some(&mut cache.ciphers))?;
        let decoded = header.decode(encoded)?;
        Self::verify_content_with_dek(decoded, &dek)?;
        Ok(dek)
    }
}

#[cfg(test)]
pub(crate) mod test_counters {
    use std::cell::Cell;

    thread_local! {
        static DECRYPT_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    #[allow(dead_code)]
    pub fn reset_decrypt_calls() {
        DECRYPT_CALLS.with(|c| c.set(0));
    }
    pub fn record_decrypt_call() {
        DECRYPT_CALLS.with(|c| c.set(c.get() + 1));
    }
    #[allow(dead_code)]
    pub fn decrypt_calls() -> usize {
        DECRYPT_CALLS.with(|c| c.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, Payload};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct VaultTestDir {
        dir: PathBuf,
    }

    impl VaultTestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "ava-vault-ut-{}-{}-{}",
                std::process::id(),
                label,
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self { dir }
        }
    }

    impl Drop for VaultTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn hex_id(n: u64) -> String {
        format!("0x{:064x}", n)
    }

    fn build_deterministic_v2_record(
        master_key: &[u8; 32],
        dek: &[u8; 32],
        wrap_nonce: &[u8; 12],
        data_nonce: &[u8; 12],
        context: &JsonValue,
        payload: &[u8],
        metadata: &JsonValue,
    ) -> Vec<u8> {
        let meta = encode_metadata(metadata).unwrap();
        let mut plaintext = Vec::with_capacity(4 + meta.len() + payload.len());
        plaintext.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        plaintext.extend_from_slice(&meta);
        plaintext.extend_from_slice(payload);

        let ctx_json = encode_canonical_json(context).unwrap();
        let key_aad = build_aad_from_ctx_json(V2_AAD_PREFIX, &ctx_json, b"key");
        let content_aad = build_aad_from_ctx_json(V2_AAD_PREFIX, &ctx_json, b"content");

        let wrapped_key = Aes256Gcm::new(master_key.into())
            .encrypt(
                Nonce::from_slice(wrap_nonce),
                Payload {
                    msg: dek.as_slice(),
                    aad: &key_aad,
                },
            )
            .unwrap();
        let key_commitment = derive_v2_key_commitment(dek, data_nonce, &content_aad);
        let enc_key = derive_v2_enc_key(dek, data_nonce, &content_aad);
        let ciphertext = Aes256Gcm::new((&*enc_key).into())
            .encrypt(
                Nonce::from_slice(data_nonce),
                Payload {
                    msg: &plaintext,
                    aad: &content_aad,
                },
            )
            .unwrap();

        let mut map = BTreeMap::new();
        map.insert(
            "ciphertext".to_string(),
            JsonValue::String(b64_encode(&ciphertext)),
        );
        map.insert("context".to_string(), context.clone());
        map.insert(
            "dataNonce".to_string(),
            JsonValue::String(b64_encode(data_nonce)),
        );
        map.insert(
            "keyCommitment".to_string(),
            JsonValue::String(b64_encode(key_commitment.as_slice())),
        );
        map.insert("version".to_string(), JsonValue::int_u64(2));
        map.insert(
            "wrapNonce".to_string(),
            JsonValue::String(b64_encode(wrap_nonce)),
        );
        map.insert(
            "wrappedKey".to_string(),
            JsonValue::String(b64_encode(&wrapped_key)),
        );
        encode_canonical_json(&JsonValue::Object(map)).unwrap()
    }

    fn build_deterministic_v1_record(
        master_key: &[u8; 32],
        dek: &[u8; 32],
        wrap_nonce: &[u8; 12],
        data_nonce: &[u8; 12],
        context: &JsonValue,
        payload: &[u8],
        metadata: &JsonValue,
    ) -> Vec<u8> {
        let meta = encode_metadata(metadata).unwrap();
        let mut plaintext = Vec::with_capacity(4 + meta.len() + payload.len());
        plaintext.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        plaintext.extend_from_slice(&meta);
        plaintext.extend_from_slice(payload);

        let ctx_json = encode_canonical_json(context).unwrap();
        let key_aad = build_aad_from_ctx_json(V1_AAD_PREFIX, &ctx_json, b"key");
        let content_aad = build_aad_from_ctx_json(V1_AAD_PREFIX, &ctx_json, b"content");

        let wrapped_key = Aes256Gcm::new(master_key.into())
            .encrypt(
                Nonce::from_slice(wrap_nonce),
                Payload {
                    msg: dek.as_slice(),
                    aad: &key_aad,
                },
            )
            .unwrap();
        let ciphertext = Aes256Gcm::new(dek.into())
            .encrypt(
                Nonce::from_slice(data_nonce),
                Payload {
                    msg: &plaintext,
                    aad: &content_aad,
                },
            )
            .unwrap();

        let mut map = BTreeMap::new();
        map.insert(
            "ciphertext".to_string(),
            JsonValue::String(b64_encode(&ciphertext)),
        );
        map.insert("context".to_string(), context.clone());
        map.insert(
            "dataNonce".to_string(),
            JsonValue::String(b64_encode(data_nonce)),
        );
        map.insert("version".to_string(), JsonValue::int_u64(1));
        map.insert(
            "wrapNonce".to_string(),
            JsonValue::String(b64_encode(wrap_nonce)),
        );
        map.insert(
            "wrappedKey".to_string(),
            JsonValue::String(b64_encode(&wrapped_key)),
        );
        encode_canonical_json(&JsonValue::Object(map)).unwrap()
    }

    #[test]
    fn test_v2_deterministic_kat_and_key_commitment_forged_dek_rejection() {
        let td = VaultTestDir::new("v2-kat");
        let master_key = [0x11u8; 32];
        let dek = [0x22u8; 32];
        let wrap_nonce = [0x33u8; 12];
        let data_nonce = [0x44u8; 12];
        let res_id = hex_id(0xAA);
        let context = build_context(
            &res_id,
            &hex_id(1),
            &hex_id(2),
            &JsonValue::int_u64(1),
            &hex_id(3),
        )
        .unwrap();
        let mut meta_map = BTreeMap::new();
        meta_map.insert("kind".to_string(), JsonValue::String("v2-kat".to_string()));
        let metadata = JsonValue::Object(meta_map);
        let payload = b"Deterministic key-committed v2 KAT payload";

        let encoded = build_deterministic_v2_record(
            &master_key,
            &dek,
            &wrap_nonce,
            &data_nonce,
            &context,
            payload,
            &metadata,
        );

        // Verify deterministic keyCommitment and enc_key domain separation
        let ctx_json = encode_canonical_json(&context).unwrap();
        let mut expected_content_aad = b"ava-private:v2:content\0".to_vec();
        expected_content_aad.extend_from_slice(&ctx_json);
        let expected_kc = hmac_sha256(
            &dek,
            &[
                b"ava-private:v2:key-commit\0",
                &data_nonce,
                &expected_content_aad,
            ],
            &[],
        );
        let expected_ek = hmac_sha256(
            &dek,
            &[
                b"ava-private:v2:enc-key\0",
                &data_nonce,
                &expected_content_aad,
            ],
            &[],
        );
        assert_ne!(&*expected_kc, &*expected_ek);
        assert_ne!(&*expected_ek, &dek);

        let parsed = parse_record_json(&encoded).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.len(), 7);
        assert_eq!(obj["version"], JsonValue::int_u64(2));
        assert_eq!(
            obj["keyCommitment"].as_str().unwrap(),
            b64_encode(expected_kc.as_slice())
        );
        assert_eq!(obj["keyCommitment"].as_str().unwrap().len(), 44);

        // Write deterministic v2 record to vault and verify receipt + read
        let vault_dir = td.dir.join("vault");
        let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();
        let rec_path = vault_dir.join(format!("{}.json", &res_id[2..]));
        fs::write(&rec_path, &encoded).unwrap();
        fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o600)).unwrap();

        let receipt = vault.receipt(&res_id).unwrap();
        let r_obj = receipt.as_object().unwrap();
        assert_eq!(r_obj.len(), 7);
        assert_eq!(
            r_obj["uri"].as_str().unwrap(),
            format!("ava-private:v1:{}", &res_id[2..])
        );
        assert_eq!(
            r_obj["ciphertextHash"].as_str().unwrap(),
            sha256_hex_0x(&encoded)
        );
        let (got_payload, got_meta) = vault
            .read(&res_id, &hex_id(4), &hex_id(5), &hex_id(6))
            .unwrap();
        assert_eq!(got_payload, payload);
        assert_eq!(got_meta, metadata);

        // A one-bit change to `keyCommitment` yields "Encrypted record authentication failed".
        let mut kc_tampered = parsed.clone();
        let mut kc_bytes = b64_decode_array::<32>(obj["keyCommitment"].as_str().unwrap()).unwrap();
        kc_bytes[0] ^= 0x01;
        kc_tampered.as_object_mut().unwrap().insert(
            "keyCommitment".to_string(),
            JsonValue::String(b64_encode(&kc_bytes)),
        );
        let kc_tampered_bytes = encode_canonical_json(&kc_tampered).unwrap();
        let decoded_kc_tampered =
            Vault::parse_and_verify_record(&kc_tampered_bytes, Some(&res_id)).unwrap();
        let err =
            Vault::decrypt_record(decoded_kc_tampered, &[Zeroizing::new(master_key)]).unwrap_err();
        assert_eq!(
            err,
            CustodyError::vault("Encrypted record authentication failed")
        );

        // Key-commitment verification rejects a forged DEK before AES-GCM decryption. The
        // ciphertext is valid for the forged key, while the commitment binds the record to the
        // original DEK.
        let forged_dek = Zeroizing::new([0x99u8; 32]);
        let forged_enc_key = derive_v2_enc_key(&*forged_dek, &data_nonce, &expected_content_aad);
        let mut forged_pt = Vec::new();
        let forged_meta = encode_metadata(&metadata).unwrap();
        forged_pt.extend_from_slice(&(forged_meta.len() as u32).to_be_bytes());
        forged_pt.extend_from_slice(&forged_meta);
        forged_pt.extend_from_slice(b"forged-plaintext-under-second-dek");
        let forged_ct = Aes256Gcm::new((&*forged_enc_key).into())
            .encrypt(
                Nonce::from_slice(&data_nonce),
                Payload {
                    msg: &forged_pt,
                    aad: &expected_content_aad,
                },
            )
            .unwrap();
        let mut cross_key_rec = parsed.clone();
        cross_key_rec.as_object_mut().unwrap().insert(
            "ciphertext".to_string(),
            JsonValue::String(b64_encode(&forged_ct)),
        );
        let cross_key_bytes = encode_canonical_json(&cross_key_rec).unwrap();
        let decoded_cross =
            Vault::parse_and_verify_record(&cross_key_bytes, Some(&res_id)).unwrap();
        let err = Vault::decrypt_content_with_dek(decoded_cross, &forged_dek).unwrap_err();
        assert_eq!(
            err,
            CustodyError::vault("Encrypted record authentication failed")
        );
    }

    #[test]
    fn test_v1_v2_version_downgrade_upgrade_and_malformed_commitment_rejected() {
        let master_key = [0x55u8; 32];
        let dek = [0x66u8; 32];
        let wrap_nonce = [0x77u8; 12];
        let data_nonce = [0x88u8; 12];
        let res_id = hex_id(0xBB);
        let context = build_context(
            &res_id,
            &hex_id(1),
            &hex_id(2),
            &JsonValue::int_u64(1),
            &hex_id(3),
        )
        .unwrap();
        let metadata = JsonValue::Object(BTreeMap::new());
        let payload = b"version-separation-check";

        let v1_bytes = build_deterministic_v1_record(
            &master_key,
            &dek,
            &wrap_nonce,
            &data_nonce,
            &context,
            payload,
            &metadata,
        );
        let v2_bytes = build_deterministic_v2_record(
            &master_key,
            &dek,
            &wrap_nonce,
            &data_nonce,
            &context,
            payload,
            &metadata,
        );

        // One master key can open both the v1 and v2 fixtures.
        let d1 = Vault::parse_and_verify_record(&v1_bytes, Some(&res_id)).unwrap();
        let (_, p1, _) = Vault::decrypt_record(d1, &[Zeroizing::new(master_key)]).unwrap();
        assert_eq!(&*p1, payload);
        let d2 = Vault::parse_and_verify_record(&v2_bytes, Some(&res_id)).unwrap();
        let (_, p2, _) = Vault::decrypt_record(d2, &[Zeroizing::new(master_key)]).unwrap();
        assert_eq!(&*p2, payload);

        let v1_val = parse_record_json(&v1_bytes).unwrap();
        let v2_val = parse_record_json(&v2_bytes).unwrap();
        let ctx_json = encode_canonical_json(&context).unwrap();

        // A record marked v1 cannot carry `keyCommitment`.
        let mut bad = v2_val.clone();
        bad.as_object_mut()
            .unwrap()
            .insert("version".to_string(), JsonValue::int_u64(1));
        assert!(Vault::parse_and_verify_record(
            &encode_canonical_json(&bad).unwrap(),
            Some(&res_id)
        )
        .is_err());

        // Removing the v2 commitment leaves key-wrap AAD that fails v1 authentication.
        let mut downgraded = v2_val.clone();
        downgraded.as_object_mut().unwrap().remove("keyCommitment");
        downgraded
            .as_object_mut()
            .unwrap()
            .insert("version".to_string(), JsonValue::int_u64(1));
        let d_down = Vault::parse_and_verify_record(
            &encode_canonical_json(&downgraded).unwrap(),
            Some(&res_id),
        )
        .unwrap();
        assert_eq!(
            Vault::decrypt_record(d_down, &[Zeroizing::new(master_key)]).unwrap_err(),
            CustodyError::vault("Encrypted record authentication failed")
        );
        // Supplying the DEK directly still leaves a mismatch with v1 content AAD and key derivation.
        let d_down2 = Vault::parse_and_verify_record(
            &encode_canonical_json(&downgraded).unwrap(),
            Some(&res_id),
        )
        .unwrap();
        assert_eq!(
            Vault::decrypt_content_with_dek(d_down2, &Zeroizing::new(dek)).unwrap_err(),
            CustodyError::vault("Encrypted record authentication failed")
        );

        // A record marked v2 requires `keyCommitment`.
        let mut bad_up = v1_val.clone();
        bad_up
            .as_object_mut()
            .unwrap()
            .insert("version".to_string(), JsonValue::int_u64(2));
        assert!(Vault::parse_and_verify_record(
            &encode_canonical_json(&bad_up).unwrap(),
            Some(&res_id)
        )
        .is_err());

        // Adding a valid commitment to a v1 record leaves mismatches in key-wrap AAD and content authentication.
        let content_aad_v2 = build_aad_from_ctx_json(V2_AAD_PREFIX, &ctx_json, b"content");
        let kc = derive_v2_key_commitment(&dek, &data_nonce, &content_aad_v2);
        let mut upgraded = v1_val.clone();
        upgraded
            .as_object_mut()
            .unwrap()
            .insert("version".to_string(), JsonValue::int_u64(2));
        upgraded.as_object_mut().unwrap().insert(
            "keyCommitment".to_string(),
            JsonValue::String(b64_encode(kc.as_slice())),
        );
        let up_bytes = encode_canonical_json(&upgraded).unwrap();
        let d_up = Vault::parse_and_verify_record(&up_bytes, Some(&res_id)).unwrap();
        assert_eq!(
            Vault::decrypt_record(d_up, &[Zeroizing::new(master_key)]).unwrap_err(),
            CustodyError::vault("Encrypted record authentication failed")
        );
        let d_up2 = Vault::parse_and_verify_record(&up_bytes, Some(&res_id)).unwrap();
        assert_eq!(
            Vault::decrypt_content_with_dek(d_up2, &Zeroizing::new(dek)).unwrap_err(),
            CustodyError::vault("Encrypted record authentication failed")
        );

        // Reject unsupported version numbers and a version encoded as a string.
        for bad_ver in [
            JsonValue::int_u64(0),
            JsonValue::int_u64(3),
            JsonValue::String("2".to_string()),
        ] {
            let mut v = v2_val.clone();
            v.as_object_mut()
                .unwrap()
                .insert("version".to_string(), bad_ver);
            assert!(Vault::parse_and_verify_record(
                &encode_canonical_json(&v).unwrap(),
                Some(&res_id)
            )
            .is_err());
        }

        // Reject a commitment with the wrong length, padding, trailing bits, or JSON type.
        let valid_kc = v2_val.as_object().unwrap()["keyCommitment"]
            .as_str()
            .unwrap();
        let mut bad_trail: Vec<char> = valid_kc.chars().collect();
        bad_trail[42] = 'B'; // index 1 -> non-zero low 2 trailing bits
        let bad_trail_str: String = bad_trail.into_iter().collect();
        for bad_kc in [
            JsonValue::String(b64_encode(&[0u8; 31])),
            JsonValue::String(b64_encode(&[0u8; 33])),
            JsonValue::String(valid_kc.trim_end_matches('=').to_string()),
            JsonValue::String(bad_trail_str),
            JsonValue::Null,
        ] {
            let mut v = v2_val.clone();
            v.as_object_mut()
                .unwrap()
                .insert("keyCommitment".to_string(), bad_kc);
            assert!(Vault::parse_and_verify_record(
                &encode_canonical_json(&v).unwrap(),
                Some(&res_id)
            )
            .is_err());
        }
    }

    #[test]
    fn test_backward_anchored_canonical_record_fast_path_and_fallback() {
        let master_key = [0x42u8; 32];
        let dek = [0x43u8; 32];
        let wrap_nonce = [0x44u8; 12];
        let data_nonce = [0x45u8; 12];
        let res_id = hex_id(0xEE);
        // Exercise maximum 78-digit u256 policyId in backward-anchored context parser.
        let max_u256 = JsonValue::Int(
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
                .to_string(),
        );
        let context =
            build_context(&res_id, &hex_id(1), &hex_id(2), &max_u256, &hex_id(3)).unwrap();
        let metadata = JsonValue::Object(BTreeMap::new());
        let v2_bytes = build_deterministic_v2_record(
            &master_key,
            &dek,
            &wrap_nonce,
            &data_nonce,
            &context,
            b"u256-policy-payload",
            &metadata,
        );
        let parsed = Vault::try_parse_canonical_record_header(&v2_bytes, Some(&res_id)).unwrap();
        assert_eq!(
            parsed.ctx_json.as_slice(),
            encode_canonical_json(&context).unwrap().as_slice()
        );

        // The full parser reports the exact identity-mismatch error after the fast path declines.
        let wrong_id = hex_id(0xEF);
        assert!(Vault::try_parse_canonical_record_header(&v2_bytes, Some(&wrong_id)).is_none());
        assert_eq!(
            Vault::parse_and_verify_record(&v2_bytes, Some(&wrong_id)).err(),
            Some(CustodyError::vault("Encrypted record identity mismatch"))
        );

        // An injected JSON field fails base64 decoding on the fast path and is rejected by the full parser.
        let needle = b"\",\"context\":";
        let split_at = v2_bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        let mut injected = Vec::with_capacity(v2_bytes.len() + 32);
        injected.extend_from_slice(&v2_bytes[..split_at]);
        injected.extend_from_slice(b"\",\"extra\":1,\"ciphertext\":\"AAAA");
        injected.extend_from_slice(&v2_bytes[split_at..]);
        assert!(Vault::try_parse_canonical_record_header(&injected, Some(&res_id)).is_none());
        assert_eq!(
            Vault::parse_and_verify_record(&injected, Some(&res_id)).err(),
            Some(CustodyError::vault("Invalid encrypted record"))
        );
    }

    #[test]
    fn test_put_rejects_oversized_metadata_and_round_trips() {
        let td = VaultTestDir::new("put-meta-bounds");
        let master_key = [0x31u8; 32];
        let vault_dir = td.dir.join("vault");
        let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();
        let app_id = hex_id(1);
        let case_id = hex_id(2);
        let mat_class = hex_id(3);
        let persona = hex_id(4);
        let role = hex_id(5);
        let purpose = hex_id(6);

        // Error precedence: oversized payload is rejected before non-object metadata.
        let too_big_payload = vec![0xAAu8; MAX_PLAINTEXT_BYTES + 1];
        assert_eq!(
            vault
                .put(
                    &app_id,
                    &case_id,
                    JsonValue::int_u64(1),
                    &mat_class,
                    &too_big_payload,
                    &JsonValue::Null,
                    Some(&hex_id(0x10)),
                )
                .unwrap_err(),
            CustodyError::vault("Plaintext exceeds the 2 MiB limit")
        );
        assert_eq!(
            vault
                .put(
                    &app_id,
                    &case_id,
                    JsonValue::int_u64(1),
                    &mat_class,
                    b"ok",
                    &JsonValue::Null,
                    Some(&hex_id(0x11)),
                )
                .unwrap_err(),
            CustodyError::vault("Metadata must be a JSON object")
        );

        // Metadata alone exceeds MAX_PLAINTEXT_BYTES.
        let oversized_meta = json_obj! {
            "blob" => JsonValue::String("a".repeat(MAX_PLAINTEXT_BYTES + 1)),
        };
        assert_eq!(
            vault
                .put(
                    &app_id,
                    &case_id,
                    JsonValue::int_u64(1),
                    &mat_class,
                    b"",
                    &oversized_meta,
                    Some(&hex_id(0x12)),
                )
                .unwrap_err(),
            CustodyError::vault("Plaintext exceeds the 2 MiB limit")
        );

        // Payload and metadata fit individually, but 4 + meta + payload exceeds MAX_PLAINTEXT_BYTES.
        let near_max_payload = vec![0xBBu8; MAX_PLAINTEXT_BYTES - 10];
        let small_overflow_meta = json_obj! {
            "k" => JsonValue::String("123456".to_string()),
        };
        assert_eq!(
            vault
                .put(
                    &app_id,
                    &case_id,
                    JsonValue::int_u64(1),
                    &mat_class,
                    &near_max_payload,
                    &small_overflow_meta,
                    Some(&hex_id(0x13)),
                )
                .unwrap_err(),
            CustodyError::vault("Plaintext exceeds the 2 MiB limit")
        );

        // Payload leaves fewer than 4 header bytes (checked_sub returns None).
        let header_overflow_payload = vec![0xCCu8; MAX_PLAINTEXT_BYTES - 3];
        assert_eq!(
            vault
                .put(
                    &app_id,
                    &case_id,
                    JsonValue::int_u64(1),
                    &mat_class,
                    &header_overflow_payload,
                    &JsonValue::Object(BTreeMap::new()),
                    Some(&hex_id(0x14)),
                )
                .unwrap_err(),
            CustodyError::vault("Plaintext exceeds the 2 MiB limit")
        );

        // Float bounds bracket max_meta (min=9 <= 12 < max=30), overflowing during bounded write.
        let float_meta = json_obj! {
            "f" => JsonValue::Float(1.23456789),
        };
        let float_payload = vec![0xDDu8; MAX_PLAINTEXT_BYTES - 4 - 12];
        assert_eq!(
            vault
                .put(
                    &app_id,
                    &case_id,
                    JsonValue::int_u64(1),
                    &mat_class,
                    &float_payload,
                    &float_meta,
                    Some(&hex_id(0x15)),
                )
                .unwrap_err(),
            CustodyError::vault("Plaintext exceeds the 2 MiB limit")
        );

        // No record files were written for any rejected put.
        assert_eq!(fs::read_dir(&vault_dir).unwrap().count(), 0);

        // Valid round-trip at the exact MAX_PLAINTEXT_BYTES boundary (`{"k":"v"}` is 9 bytes).
        let exact_id = hex_id(0x20);
        let exact_meta = json_obj! {
            "k" => JsonValue::String("v".to_string()),
        };
        let exact_payload = vec![0x5Au8; MAX_PLAINTEXT_BYTES - 4 - 9];
        let exact_receipt = vault
            .put(
                &app_id,
                &case_id,
                JsonValue::int_u64(1),
                &mat_class,
                &exact_payload,
                &exact_meta,
                Some(&exact_id),
            )
            .unwrap();
        assert_eq!(
            exact_receipt.as_object().unwrap()["resourceId"].as_str(),
            Some(exact_id.as_str())
        );
        let (got_payload, got_meta) = vault.read(&exact_id, &persona, &role, &purpose).unwrap();
        assert_eq!(got_payload, exact_payload);
        assert_eq!(got_meta, exact_meta);

        // Valid round-trip with structured metadata (including float).
        let struct_id = hex_id(0x21);
        let struct_payload = b"streamed-metadata-round-trip";
        let receipt = vault
            .put(
                &app_id,
                &case_id,
                JsonValue::int_u64(1),
                &mat_class,
                struct_payload,
                &float_meta,
                Some(&struct_id),
            )
            .unwrap();
        assert_eq!(
            receipt.as_object().unwrap()["resourceId"].as_str(),
            Some(struct_id.as_str())
        );
        let (got_payload, got_meta) = vault.read(&struct_id, &persona, &role, &purpose).unwrap();
        assert_eq!(got_payload, struct_payload);
        assert_eq!(got_meta, float_meta);
    }

    #[test]
    fn fail_closed_on_malformed_decoded_context_and_receipt_maps() {
        let bad_decoded = DecodedCrypto {
            version: RecordVersion::V1,
            ctx_json: ContextJsonBuf::from_slice(b"{}"),
            wrap_nonce: [0u8; 12],
            wrapped_key: [0u8; 48],
            data_nonce: [0u8; 12],
            ciphertext: Vec::new(),
        };
        let empty_receipt = json_obj! {
            "appId" => JsonValue::String(hex_id(1)),
            "caseId" => JsonValue::String(hex_id(2)),
            "ciphertextHash" => JsonValue::String(hex_id(3)),
            "materialClass" => JsonValue::String(hex_id(4)),
            "policyId" => JsonValue::int_u64(1),
            "resourceId" => JsonValue::String(hex_id(5)),
            "uri" => JsonValue::String(format!("ava-private:v1:{}", &hex_id(5)[2..])),
        };
        assert!(!bad_decoded.matches_receipt(&empty_receipt, &hex_id(3)));
        assert!(bad_decoded.build_receipt_with_hash(hex_id(3)).is_err());

        // Missing or malformed resourceId in build_receipt_with_hash fails closed without panicking.
        assert!(Vault::build_receipt_with_hash(BTreeMap::new(), hex_id(3)).is_err());
        let mut bad_ctx = BTreeMap::new();
        bad_ctx.insert("resourceId".to_string(), JsonValue::String("x".to_string()));
        assert!(Vault::build_receipt_with_hash(bad_ctx, hex_id(3)).is_err());
    }

    #[test]
    fn non_canonical_records_and_put_pre_lock_validation() {
        let master_key = [0x42u8; 32];
        let dek = [0x43u8; 32];
        let wrap_nonce = [0x44u8; 12];
        let data_nonce = [0x45u8; 12];
        let res_id = hex_id(0xF1);
        let context = build_context(
            &res_id,
            &hex_id(1),
            &hex_id(2),
            &JsonValue::int_u64(1),
            &hex_id(3),
        )
        .unwrap();
        let metadata = JsonValue::Object(BTreeMap::new());

        for encoded in [
            build_deterministic_v1_record(
                &master_key,
                &dek,
                &wrap_nonce,
                &data_nonce,
                &context,
                b"v1-non-canonical",
                &metadata,
            ),
            build_deterministic_v2_record(
                &master_key,
                &dek,
                &wrap_nonce,
                &data_nonce,
                &context,
                b"v2-non-canonical",
                &metadata,
            ),
        ] {
            // Trailing whitespace makes an otherwise valid record non-canonical.
            let mut spaced = encoded.clone();
            spaced.push(b'\n');
            assert!(Vault::try_parse_canonical_record_header(&spaced, Some(&res_id)).is_none());
            assert_eq!(
                Vault::parse_and_verify_record(&spaced, Some(&res_id)).err(),
                Some(CustodyError::vault("Encrypted record identity mismatch"))
            );

            // Escaping a key character preserves JSON meaning while breaking canonical bytes.
            let escaped_s = String::from_utf8(encoded)
                .unwrap()
                .replacen("\"ciphertext\"", "\"\\u0063iphertext\"", 1);
            assert!(
                Vault::try_parse_canonical_record_header(escaped_s.as_bytes(), Some(&res_id))
                    .is_none()
            );
            assert_eq!(
                Vault::parse_and_verify_record(escaped_s.as_bytes(), Some(&res_id)).err(),
                Some(CustodyError::vault("Encrypted record identity mismatch"))
            );
        }

        // Verify `Vault::put` validates context and payload/metadata before `lock_shared_and_check`.
        let td = VaultTestDir::new("put-pre-lock");
        let vault_dir = td.dir.join("vault");
        let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();
        fs::write(vault_dir.join(MANAGED), b"marker").unwrap();
        assert_eq!(
            vault
                .put(
                    "bad",
                    &hex_id(2),
                    JsonValue::int_u64(1),
                    &hex_id(3),
                    b"ok",
                    &metadata,
                    Some(&res_id),
                )
                .unwrap_err(),
            CustodyError::vault("Expected a nonzero canonical bytes32 identifier")
        );
        assert_eq!(
            vault
                .put(
                    &hex_id(1),
                    &hex_id(2),
                    JsonValue::int_u64(1),
                    &hex_id(3),
                    b"ok",
                    &JsonValue::Null,
                    Some(&res_id),
                )
                .unwrap_err(),
            CustodyError::vault("Metadata must be a JSON object")
        );
        assert_eq!(
            vault
                .put(
                    &hex_id(1),
                    &hex_id(2),
                    JsonValue::int_u64(1),
                    &hex_id(3),
                    b"ok",
                    &metadata,
                    Some(&res_id),
                )
                .unwrap_err(),
            CustodyError::vault("Managed vault requires its selected credential profile")
        );
    }

    #[test]
    fn stack_aad_matches_public_build_aad_at_max_u256_policy_id() {
        const MAX_U256: &str =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let context = json_obj! {
            "appId" => JsonValue::String(hex_id(1)),
            "caseId" => JsonValue::String(hex_id(2)),
            "materialClass" => JsonValue::String(hex_id(3)),
            "policyId" => JsonValue::Int(MAX_U256.to_string()),
            "resourceId" => JsonValue::String(hex_id(4)),
        };
        let ctx_json = encode_canonical_json(&context).unwrap();
        assert_eq!(ctx_json.len(), 413);
        let stack_content = build_aad_from_ctx_json(V1_AAD_PREFIX, &ctx_json, b"content");
        assert_eq!(stack_content.len(), 436);
        assert_eq!(
            stack_content.as_slice(),
            build_aad(&context, b"content").unwrap().as_slice()
        );
        let stack_key = build_aad_from_ctx_json(V1_AAD_PREFIX, &ctx_json, b"key");
        assert_eq!(stack_key.len(), 432);
        assert_eq!(
            stack_key.as_slice(),
            build_aad(&context, b"key").unwrap().as_slice()
        );

        let v2_content = build_aad_from_ctx_json(V2_AAD_PREFIX, &ctx_json, b"content");
        assert_eq!(v2_content.len(), 436);
        assert!(v2_content.starts_with(V2_AAD_PREFIX));
        assert_eq!(&v2_content[V2_AAD_PREFIX.len()..], &stack_content[V1_AAD_PREFIX.len()..]);

        let v2_key = build_aad_from_ctx_json(V2_AAD_PREFIX, &ctx_json, b"key");
        assert_eq!(v2_key.len(), 432);
        assert!(v2_key.starts_with(V2_AAD_PREFIX));
        assert_eq!(&v2_key[V2_AAD_PREFIX.len()..], &stack_key[V1_AAD_PREFIX.len()..]);
    }

    #[test]
    fn append_receipt_from_ctx_json_matches_encode_and_len() {
        let context = build_context(
            &hex_id(4),
            &hex_id(1),
            &hex_id(2),
            &JsonValue::int_u64(1),
            &hex_id(3),
        )
        .unwrap();
        let ctx_json = encode_canonical_json(&context).unwrap();
        let ct_hash = hex_id(9);
        let encoded = Vault::encode_receipt_from_ctx_json(&ctx_json, &ct_hash);
        assert_eq!(encoded.len(), Vault::encoded_receipt_len(&ctx_json));
        let mut framed = b"prefix:".to_vec();
        Vault::append_receipt_from_ctx_json(&ctx_json, &ct_hash, &mut framed);
        framed.extend_from_slice(b":suffix");
        assert_eq!(&framed[7..7 + encoded.len()], encoded.as_slice());
        assert_eq!(&framed[7 + encoded.len()..], b":suffix");
    }
}
