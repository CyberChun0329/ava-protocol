//! Application-neutral JSON stdio interface to the encrypted Vault, with one-shot
//! requests and a persistent NDJSON worker.
//!
//! Requests are confined to the project root. Frames are limited to 4 MiB and Vault
//! plaintext to 2 MiB. The worker drops keys and Vault handles between frames and
//! zeroizes frame buffers.

use crate::credentials::{open_vault_locked_shared, profile_summary, CredentialSource};
use crate::json::{
    canonical_size_bounds, has_exact_keys, has_exact_keys_with_extra, json_obj, parse_unique_json,
    write_canonical_json_bounded, zeroize_json_value, JsonValue, ZeroizingJsonGuard,
};
use crate::private_files::{
    b64_encode, b64_encode_into, b64_encoded_len, validate_hex32, DirFlock, ProjectRoot,
};
use crate::transfer::{
    finish_open_transfer_wire, generate_recipient_key, open_transfer_core,
    prepare_open_transfer_owned, seal_opened_transfer_json,
    seal_opened_transfer_to_canonical_bytes, validate_bundle_receipt,
    validate_recipient_public_key, OpenedTransfer, ValidatedRecipientKey,
};
use crate::vault::{deny_all, Vault};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_WIRE_BYTES: usize = 4 * 1024 * 1024;
const INITIAL_WIRE_CAP: usize = 8 * 1024;
pub use crate::vault::MAX_PLAINTEXT_BYTES;
pub const DEFAULT_POLICY_ID: u64 = 1;
pub const PERSONA: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
pub const ROLE: &str = "0x0000000000000000000000000000000000000000000000000000000000000002";
pub const PURPOSE: &str = "0x0000000000000000000000000000000000000000000000000000000000000003";

#[derive(Debug)]
pub struct RequestError;

enum OwnedCredentialSource {
    MasterKeyFile(PathBuf),
    CredentialProfileFile(PathBuf),
}

impl OwnedCredentialSource {
    fn from_source(src: CredentialSource<'_>) -> Self {
        match src {
            CredentialSource::MasterKeyFile(path) => Self::MasterKeyFile(path.to_path_buf()),
            CredentialSource::CredentialProfileFile(path) => {
                Self::CredentialProfileFile(path.to_path_buf())
            }
        }
    }

    fn as_borrowed(&self) -> CredentialSource<'_> {
        match self {
            Self::MasterKeyFile(path) => CredentialSource::MasterKeyFile(path),
            Self::CredentialProfileFile(path) => CredentialSource::CredentialProfileFile(path),
        }
    }
}

fn credential_field_name(
    obj: &BTreeMap<String, JsonValue>,
) -> Result<&'static str, RequestError> {
    let has_mk = obj.contains_key("masterKeyFile");
    let has_cp = obj.contains_key("credentialProfileFile");
    match (has_mk, has_cp) {
        (true, false) => Ok("masterKeyFile"),
        (false, true) => Ok("credentialProfileFile"),
        _ => Err(RequestError),
    }
}

pub(crate) fn resolve_credential(
    obj: &BTreeMap<String, JsonValue>,
) -> Result<CredentialSource<'_>, RequestError> {
    let field = credential_field_name(obj)?;
    let path_str = obj
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or(RequestError)?;
    let path = Path::new(path_str);
    if field == "masterKeyFile" {
        Ok(CredentialSource::MasterKeyFile(path))
    } else {
        Ok(CredentialSource::CredentialProfileFile(path))
    }
}

fn require_hex32<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, RequestError> {
    let s = obj.get(key).and_then(|v| v.as_str()).ok_or(RequestError)?;
    if !validate_hex32(s, false) {
        return Err(RequestError);
    }
    Ok(s)
}

pub fn parse_request_bytes(raw: &[u8]) -> Result<BTreeMap<String, JsonValue>, RequestError> {
    if raw.len() > MAX_WIRE_BYTES {
        return Err(RequestError);
    }
    let mut val = parse_unique_json(raw).map_err(|_| RequestError)?;
    match val {
        JsonValue::Object(map) => Ok(map),
        _ => {
            zeroize_json_value(&mut val);
            Err(RequestError)
        }
    }
}

fn load_vault_with_cred_locked_shared(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
    cred: CredentialSource<'_>,
    create: bool,
) -> Result<(Vault, DirFlock), RequestError> {
    let vp_str = obj
        .get("vaultPath")
        .and_then(|v| v.as_str())
        .ok_or(RequestError)?;
    open_vault_locked_shared(project_root, vp_str, deny_all(), Some(cred), create)
        .map_err(|_| RequestError)
}

pub fn handle_check(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, RequestError> {
    let cred = resolve_credential(obj)?;
    if !has_exact_keys_with_extra(obj, &["operation", "vaultPath"], Some(cred.field_name())) {
        return Err(RequestError);
    }
    if obj.get("operation").and_then(|v| v.as_str()) != Some("check") {
        return Err(RequestError);
    }
    let (vault, dir_lock) = load_vault_with_cred_locked_shared(project_root, obj, cred, true)?;
    drop(dir_lock);
    match vault.credential_state() {
        None => Ok(json_obj! {
            "mode" => JsonValue::String("legacy".to_string()),
            "writeVaultVersion" => JsonValue::int_u64(2),
        }),
        Some(state) => {
            let mut summary = profile_summary(&state.generation_id, state.keys.len());
            if let Some(map) = summary.as_object_mut() {
                map.insert("writeVaultVersion".to_string(), JsonValue::int_u64(2));
            } else {
                return Err(RequestError);
            }
            Ok(summary)
        }
    }
}

fn validate_put_header(
    obj: &BTreeMap<String, JsonValue>,
) -> Result<(&str, &str, &str, &str, CredentialSource<'_>), RequestError> {
    let cred = resolve_credential(obj)?;
    if !has_exact_keys_with_extra(
        obj,
        &[
            "operation",
            "vaultPath",
            "appId",
            "caseId",
            "materialClass",
            "payloadBase64",
            "metadata",
        ],
        Some(cred.field_name()),
    ) {
        return Err(RequestError);
    }
    if obj.get("operation").and_then(|v| v.as_str()) != Some("put") {
        return Err(RequestError);
    }
    let vault_path = obj
        .get("vaultPath")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty() && !s.as_bytes().contains(&0))
        .ok_or(RequestError)?;
    let app_id = require_hex32(obj, "appId")?;
    let case_id = require_hex32(obj, "caseId")?;
    let material_class = require_hex32(obj, "materialClass")?;
    Ok((vault_path, app_id, case_id, material_class, cred))
}

const DEFAULT_POLICY_ID_STR: &str = "1";

pub fn handle_put(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, RequestError> {
    let (vault_path, app_id, case_id, material_class, cred) = validate_put_header(obj)?;
    let payload_b64 = obj
        .get("payloadBase64")
        .and_then(|v| v.as_str())
        .ok_or(RequestError)?;
    let metadata = obj.get("metadata").ok_or(RequestError)?;
    let plaintext =
        Vault::encode_plaintext_base64(payload_b64, metadata).map_err(|_| RequestError)?;
    let (vault, dir_lock) =
        open_vault_locked_shared(project_root, vault_path, deny_all(), Some(cred), true)
            .map_err(|_| RequestError)?;
    let ctx = Vault::prepare_put_context_prevalidated(
        app_id,
        case_id,
        DEFAULT_POLICY_ID_STR,
        material_class,
    )
    .map_err(|_| RequestError)?;
    vault
        .put_plaintext_locked(dir_lock, ctx, plaintext)
        .map_err(|_| RequestError)
}

fn validate_read_request(
    obj: &BTreeMap<String, JsonValue>,
) -> Result<(&JsonValue, &str, CredentialSource<'_>), RequestError> {
    let cred = resolve_credential(obj)?;
    if !has_exact_keys_with_extra(
        obj,
        &["operation", "vaultPath", "receipt"],
        Some(cred.field_name()),
    ) {
        return Err(RequestError);
    }
    if obj.get("operation").and_then(|v| v.as_str()) != Some("read") {
        return Err(RequestError);
    }
    let receipt_val = obj.get("receipt").ok_or(RequestError)?;
    let (resource_id, _) = validate_bundle_receipt(receipt_val, true).map_err(|_| RequestError)?;
    Ok((receipt_val, resource_id, cred))
}

pub fn handle_read(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, RequestError> {
    let (receipt_val, resource_id, cred) = validate_read_request(obj)?;
    let (vault, dir_lock) = load_vault_with_cred_locked_shared(project_root, obj, cred, false)?;
    let (payload, metadata) = vault
        .read_zeroizing_locked(dir_lock, resource_id, receipt_val)
        .map_err(|_| RequestError)?;
    Ok(json_obj! {
        "metadata" => metadata,
        "payloadBase64" => JsonValue::String(b64_encode(&payload)),
    })
}

pub fn handle_generate_recipient_key(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, RequestError> {
    if !has_exact_keys(obj, &["operation", "recipientKeyFile"]) {
        return Err(RequestError);
    }
    if obj.get("operation").and_then(|v| v.as_str()) != Some("generate-recipient-key") {
        return Err(RequestError);
    }
    let key_str = obj
        .get("recipientKeyFile")
        .and_then(|v| v.as_str())
        .ok_or(RequestError)?;
    generate_recipient_key(project_root, Path::new(key_str)).map_err(|_| RequestError)
}

struct PreparedSealTransfer<'a> {
    vault: Vault,
    dir_lock: DirFlock,
    receipt_val: &'a JsonValue,
    resource_id: &'a str,
    validated: ValidatedRecipientKey,
}

fn prepare_seal_transfer<'a>(
    project_root: &ProjectRoot,
    obj: &'a BTreeMap<String, JsonValue>,
) -> Result<PreparedSealTransfer<'a>, RequestError> {
    let cred = resolve_credential(obj)?;
    if !has_exact_keys_with_extra(
        obj,
        &["operation", "vaultPath", "receipt", "recipientPublicKey"],
        Some(cred.field_name()),
    ) {
        return Err(RequestError);
    }
    if obj.get("operation").and_then(|v| v.as_str()) != Some("seal-transfer") {
        return Err(RequestError);
    }
    let receipt_val = obj.get("receipt").ok_or(RequestError)?;
    let (resource_id, _) = validate_bundle_receipt(receipt_val, true).map_err(|_| RequestError)?;
    let recipient_pk = obj.get("recipientPublicKey").ok_or(RequestError)?;
    // Validate recipient public key before opening the Vault or loading credentials.
    let validated = validate_recipient_public_key(recipient_pk).map_err(|_| RequestError)?;
    let (vault, dir_lock) = load_vault_with_cred_locked_shared(project_root, obj, cred, false)?;
    Ok(PreparedSealTransfer {
        vault,
        dir_lock,
        receipt_val,
        resource_id,
        validated,
    })
}

pub fn handle_seal_transfer(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, RequestError> {
    let prepared = prepare_seal_transfer(project_root, obj)?;
    let (receipt_canonical, encoded, dek) = prepared
        .vault
        .open_record_for_transfer_locked(
            prepared.dir_lock,
            prepared.resource_id,
            prepared.receipt_val,
        )
        .map_err(|_| RequestError)?;
    drop(prepared.vault);
    seal_opened_transfer_json(
        &prepared.validated,
        prepared.receipt_val.clone(),
        &receipt_canonical,
        &encoded,
        &dek,
    )
    .map_err(|_| RequestError)
}

fn validate_open_transfer_header(
    obj: &BTreeMap<String, JsonValue>,
) -> Result<(&str, bool), RequestError> {
    let extra = obj.contains_key("allowLegacyV1").then_some("allowLegacyV1");
    if !has_exact_keys_with_extra(obj, &["operation", "recipientKeyFile", "transfer"], extra) {
        return Err(RequestError);
    }
    if obj.get("operation").and_then(|v| v.as_str()) != Some("open-transfer") {
        return Err(RequestError);
    }
    let allow_legacy_v1 = match obj.get("allowLegacyV1") {
        None => false,
        Some(JsonValue::Bool(b)) => *b,
        Some(_) => return Err(RequestError),
    };
    let key_str = obj
        .get("recipientKeyFile")
        .and_then(|v| v.as_str())
        .ok_or(RequestError)?;
    Ok((key_str, allow_legacy_v1))
}

fn execute_open_transfer(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<OpenedTransfer, RequestError> {
    let (key_str, allow_legacy_v1) = validate_open_transfer_header(obj)?;
    let transfer_val = obj.get("transfer").ok_or(RequestError)?;
    open_transfer_core(
        project_root,
        Path::new(key_str),
        transfer_val,
        true,
        allow_legacy_v1,
    )
    .map_err(|_| RequestError)
}

pub fn handle_open_transfer(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, RequestError> {
    let opened = execute_open_transfer(project_root, obj)?;
    let receipt = obj
        .get("transfer")
        .and_then(JsonValue::as_object)
        .and_then(|t| t.get("receipt"))
        .cloned()
        .ok_or(RequestError)?;
    Ok(json_obj! {
        "metadata" => opened.metadata,
        "payloadBase64" => JsonValue::String(b64_encode(&opened.payload)),
        "receipt" => receipt,
    })
}

pub fn dispatch(
    project_root: &ProjectRoot,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, RequestError> {
    match obj.get("operation").and_then(|v| v.as_str()) {
        Some("check") => handle_check(project_root, obj),
        Some("put") => handle_put(project_root, obj),
        Some("read") => handle_read(project_root, obj),
        Some("generate-recipient-key") => handle_generate_recipient_key(project_root, obj),
        Some("seal-transfer") => handle_seal_transfer(project_root, obj),
        Some("open-transfer") => handle_open_transfer(project_root, obj),
        _ => Err(RequestError),
    }
}

const WORKER_OK_PREFIX: &[u8] = b"{\"ok\":true,\"result\":";
const WORKER_OK_SUFFIX: &[u8] = b"}\n";

fn encode_json_frame(
    value: JsonValue,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    let value = ZeroizingJsonGuard(value);
    let (val_min, val_max) = canonical_size_bounds(&value).map_err(|_| RequestError)?;
    let min_total = prefix
        .len()
        .checked_add(val_min)
        .and_then(|n| n.checked_add(suffix.len()))
        .ok_or(RequestError)?;
    if min_total > max_total_bytes {
        return Err(RequestError);
    }
    let cap = prefix
        .len()
        .saturating_add(val_max)
        .saturating_add(suffix.len())
        .min(max_total_bytes);
    let max_body_end = max_total_bytes - suffix.len();
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    out.extend_from_slice(prefix);
    write_canonical_json_bounded(&value, &mut out, max_body_end).map_err(|_| RequestError)?;
    out.extend_from_slice(suffix);
    debug_assert!(out.len() <= cap);
    drop(value);
    Ok(out)
}

// Both read operations return canonical metadata bytes and a payload. A transfer also
// returns its canonical receipt. Write directly into one exact-sized buffer without
// re-walking or re-serializing canonical JSON.
fn encode_payload_frame(
    payload: Zeroizing<Vec<u8>>,
    encoded_meta: Zeroizing<Vec<u8>>,
    receipt: Option<&[u8]>,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    const METADATA: &[u8] = b"{\"metadata\":";
    const PAYLOAD: &[u8] = b",\"payloadBase64\":\"";
    const RECEIPT: &[u8] = b",\"receipt\":";

    let receipt_len = receipt.map_or(0, |bytes| RECEIPT.len() + bytes.len());
    let total_len = prefix
        .len()
        .checked_add(METADATA.len())
        .and_then(|n| n.checked_add(encoded_meta.len()))
        .and_then(|n| n.checked_add(PAYLOAD.len() + b"\"}".len()))
        .and_then(|n| n.checked_add(b64_encoded_len(payload.len())))
        .and_then(|n| n.checked_add(receipt_len))
        .and_then(|n| n.checked_add(suffix.len()))
        .ok_or(RequestError)?;
    if total_len > max_total_bytes {
        return Err(RequestError);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(prefix);
    out.extend_from_slice(METADATA);
    out.extend_from_slice(&encoded_meta);
    drop(encoded_meta);
    out.extend_from_slice(PAYLOAD);
    b64_encode_into(&payload, &mut out);
    drop(payload);
    out.push(b'"');
    if let Some(bytes) = receipt {
        out.extend_from_slice(RECEIPT);
        out.extend_from_slice(bytes);
    }
    out.push(b'}');
    out.extend_from_slice(suffix);
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

fn handle_put_wire(
    project_root: &ProjectRoot,
    req: ZeroizingJsonGuard,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    let (vault_path, cred, ctx, plaintext) = {
        let obj = req.as_object().ok_or(RequestError)?;
        let (vault_path, app_id, case_id, material_class, cred) = validate_put_header(obj)?;
        // Validate and frame payloadBase64 + metadata before calling CSPRNG or opening the
        // vault so invalid inputs never create directories or load keys.
        let payload_b64 = obj
            .get("payloadBase64")
            .and_then(JsonValue::as_str)
            .ok_or(RequestError)?;
        let metadata = obj.get("metadata").ok_or(RequestError)?;
        let plaintext =
            Vault::encode_plaintext_base64(payload_b64, metadata).map_err(|_| RequestError)?;
        let vault_path = PathBuf::from(vault_path);
        let cred = OwnedCredentialSource::from_source(cred);
        let ctx = Vault::prepare_put_context_prevalidated(
            app_id,
            case_id,
            DEFAULT_POLICY_ID_STR,
            material_class,
        )
        .map_err(|_| RequestError)?;
        (vault_path, cred, ctx, plaintext)
    };
    drop(req);
    let (vault, dir_lock) = open_vault_locked_shared(
        project_root,
        &vault_path,
        deny_all(),
        Some(cred.as_borrowed()),
        true,
    )
    .map_err(|_| RequestError)?;
    let (ctx_json, ct_hash_buf) = vault
        .encrypt_and_publish_plaintext(dir_lock, ctx, plaintext, false)
        .map_err(|_| RequestError)?;
    drop(vault);
    let receipt_len = Vault::encoded_receipt_len(&ctx_json);
    let total_len = prefix
        .len()
        .checked_add(receipt_len)
        .and_then(|n| n.checked_add(suffix.len()))
        .ok_or(RequestError)?;
    if total_len > max_total_bytes {
        return Err(RequestError);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(prefix);
    Vault::append_receipt_from_ctx_json(&ctx_json, ct_hash_buf.as_str(), &mut out);
    out.extend_from_slice(suffix);
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

fn handle_read_wire(
    project_root: &ProjectRoot,
    req: ZeroizingJsonGuard,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    let content = {
        let obj = req.as_object().ok_or(RequestError)?;
        let (receipt_val, resource_id, cred) = validate_read_request(obj)?;
        let (vault, dir_lock) =
            load_vault_with_cred_locked_shared(project_root, obj, cred, false)?;
        vault
            .read_zeroizing_locked_wire(dir_lock, resource_id, receipt_val)
            .map_err(|_| RequestError)?
    };
    drop(req);
    encode_payload_frame(
        content.payload,
        content.encoded_meta,
        None,
        prefix,
        suffix,
        max_total_bytes,
    )
}

fn handle_seal_transfer_wire(
    project_root: &ProjectRoot,
    req: ZeroizingJsonGuard,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    let (validated, receipt_canonical, encoded, dek) = {
        let obj = req.as_object().ok_or(RequestError)?;
        let prepared = prepare_seal_transfer(project_root, obj)?;
        let (receipt_canonical, encoded, dek) = prepared
            .vault
            .open_record_for_transfer_locked(
                prepared.dir_lock,
                prepared.resource_id,
                prepared.receipt_val,
            )
            .map_err(|_| RequestError)?;
        drop(prepared.vault);
        (prepared.validated, receipt_canonical, encoded, dek)
    };
    drop(req);
    seal_opened_transfer_to_canonical_bytes(
        &validated,
        &receipt_canonical,
        &encoded,
        &dek,
        prefix,
        suffix,
        max_total_bytes,
    )
    .map_err(|_| RequestError)
}

fn handle_open_transfer_wire(
    project_root: &ProjectRoot,
    mut req: ZeroizingJsonGuard,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    let (key_path, verified) = {
        let obj = req.as_object_mut().ok_or(RequestError)?;
        let (key_path, allow_legacy_v1) = {
            let (key_str, allow_legacy_v1) = validate_open_transfer_header(obj)?;
            (PathBuf::from(key_str), allow_legacy_v1)
        };
        let transfer_obj = obj
            .get_mut("transfer")
            .and_then(JsonValue::as_object_mut)
            .ok_or(RequestError)?;
        // Take ownership of `transfer.envelopeBase64` inside `prepare_open_transfer_owned` so
        // it is dropped immediately after base64 decoding, then drop `req` before key load and
        // decryption.
        let verified = prepare_open_transfer_owned(transfer_obj, true, allow_legacy_v1)
            .map_err(|_| RequestError)?;
        (key_path, verified)
    };
    drop(req);
    let opened =
        finish_open_transfer_wire(project_root, &key_path, verified).map_err(|_| RequestError)?;
    encode_payload_frame(
        opened.payload,
        opened.encoded_meta,
        Some(opened.receipt_canonical.as_slice()),
        prefix,
        suffix,
        max_total_bytes,
    )
}

fn dispatch_to_wire_bytes(
    project_root: &ProjectRoot,
    req: ZeroizingJsonGuard,
    prefix: &[u8],
    suffix: &[u8],
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    let op = req
        .as_object()
        .ok_or(RequestError)?
        .get("operation")
        .and_then(JsonValue::as_str);
    match op {
        Some("put") => handle_put_wire(project_root, req, prefix, suffix, max_total_bytes),
        Some("read") => handle_read_wire(project_root, req, prefix, suffix, max_total_bytes),
        Some("open-transfer") => {
            handle_open_transfer_wire(project_root, req, prefix, suffix, max_total_bytes)
        }
        Some("seal-transfer") => {
            handle_seal_transfer_wire(project_root, req, prefix, suffix, max_total_bytes)
        }
        Some("check") => {
            let obj = req.as_object().ok_or(RequestError)?;
            let response = handle_check(project_root, obj)?;
            drop(req);
            encode_json_frame(response, prefix, suffix, max_total_bytes)
        }
        Some("generate-recipient-key") => {
            let obj = req.as_object().ok_or(RequestError)?;
            let response = handle_generate_recipient_key(project_root, obj)?;
            drop(req);
            encode_json_frame(response, prefix, suffix, max_total_bytes)
        }
        _ => Err(RequestError),
    }
}

/// Grow capacity geometrically, up to `max_cap`. Near the limit, reserve enough
/// room for the delimiter and overflow probe to avoid copying a full 4 MiB frame again.
fn next_zeroizing_cap(current: usize, needed: usize, max_cap: usize) -> usize {
    let mut cap = current.max(INITIAL_WIRE_CAP);
    while cap < needed {
        cap = cap.saturating_mul(2);
    }
    if cap >= max_cap.saturating_sub(64) {
        max_cap
    } else {
        cap
    }
}

/// Append `src` with an explicit grow-and-copy step if `dst` needs more capacity.
/// The old buffer is zeroized before it is freed, keeping secrets out of a discarded allocation.
fn extend_zeroizing(dst: &mut Zeroizing<Vec<u8>>, src: &[u8], max_cap: usize) {
    let needed = dst.len() + src.len();
    debug_assert!(needed <= max_cap);
    if needed > dst.capacity() {
        let mut next = Zeroizing::new(Vec::with_capacity(next_zeroizing_cap(
            dst.capacity(),
            needed,
            max_cap,
        )));
        next.extend_from_slice(dst);
        *dst = next;
    }
    dst.extend_from_slice(src);
}

/// Read up to `max_bytes` into a zeroizing buffer. On growth, copy into a new buffer
/// and zeroize the old allocation before freeing it.
fn read_bounded_zeroizing<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    let limit = max_bytes + 1;
    let mut raw = Zeroizing::new(vec![0u8; INITIAL_WIRE_CAP.min(limit)]);
    let mut len = 0usize;
    while len < limit {
        if len == raw.len() {
            let mut next = Zeroizing::new(vec![0u8; next_zeroizing_cap(raw.len(), len + 1, limit)]);
            next[..len].copy_from_slice(&raw[..len]);
            raw = next;
        }
        match reader.read(&mut raw[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(RequestError),
        }
    }
    if len > max_bytes {
        return Err(RequestError);
    }
    raw.truncate(len);
    Ok(raw)
}

fn run_stdio_raw<R, W, E, F>(mut stdin: R, mut stdout: W, mut stderr: E, handler: F) -> i32
where
    R: Read,
    W: Write,
    E: Write,
    F: FnOnce(ZeroizingJsonGuard) -> Result<Zeroizing<Vec<u8>>, RequestError>,
{
    let result: Result<Zeroizing<Vec<u8>>, RequestError> = (|| {
        let raw = read_bounded_zeroizing(&mut stdin, MAX_WIRE_BYTES)?;
        let req = ZeroizingJsonGuard(JsonValue::Object(parse_request_bytes(&raw)?));
        drop(raw);
        let out = handler(req)?;
        if out.len() > MAX_WIRE_BYTES {
            return Err(RequestError);
        }
        Ok(out)
    })();

    match result {
        Ok(out) => {
            if stdout.write_all(&out).is_err() || stdout.flush().is_err() {
                let _ = stderr.write_all(b"E_CUSTODY\n");
                let _ = stderr.flush();
                return 1;
            }
            0
        }
        Err(_) => {
            let _ = stderr.write_all(b"E_CUSTODY\n");
            let _ = stderr.flush();
            1
        }
    }
}

/// One-shot stdio runner (shared by `material-custody` and `custody-operator`).
pub fn run_stdio<R, W, E, F>(stdin: R, stdout: W, stderr: E, handler: F) -> i32
where
    R: Read,
    W: Write,
    E: Write,
    F: FnOnce(&BTreeMap<String, JsonValue>) -> Result<JsonValue, RequestError>,
{
    run_stdio_raw(stdin, stdout, stderr, |req| {
        let resp = handler(req.as_object().ok_or(RequestError)?)?;
        drop(req);
        encode_json_frame(resp, b"", b"", MAX_WIRE_BYTES)
    })
}

/// Buffered reader that scrubs consumed request bytes after copying them to `line`.
/// The remaining buffer is scrubbed on drop.
struct ZeroizingBufReader<R> {
    inner: R,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    filled: usize,
}

impl<R: Read> ZeroizingBufReader<R> {
    fn with_capacity(cap: usize, inner: R) -> Self {
        Self {
            inner,
            buf: Zeroizing::new(vec![0u8; cap]),
            pos: 0,
            filled: 0,
        }
    }

    fn read_line_bounded_into(
        &mut self,
        line: &mut Zeroizing<Vec<u8>>,
        max_bytes: usize,
    ) -> io::Result<()> {
        while line.len() < max_bytes {
            if self.pos >= self.filled {
                self.pos = 0;
                self.filled = 0;
                loop {
                    match self.inner.read(&mut self.buf) {
                        Ok(0) => return Ok(()),
                        Ok(n) => {
                            self.filled = n;
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            let old_pos = self.pos;
            let avail = &self.buf[old_pos..self.filled];
            let remaining = max_bytes - line.len();
            let search_len = avail.len().min(remaining);
            let (take, done) = match avail[..search_len].iter().position(|&b| b == b'\n') {
                Some(nl_pos) => (nl_pos + 1, true),
                None => (search_len, false),
            };
            extend_zeroizing(line, &avail[..take], max_bytes);
            self.pos = old_pos + take;
            self.buf[old_pos..self.pos].zeroize();
            if self.pos == self.filled {
                self.pos = 0;
                self.filled = 0;
            }
            if done {
                break;
            }
        }
        Ok(())
    }
}

/// Parse and scrub `line` before invoking `handler`. Return the newline-terminated
/// canonical response in one buffer.
fn handle_worker_frame<F>(handler: &F, line: &mut Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>>
where
    F: Fn(ZeroizingJsonGuard) -> Result<Zeroizing<Vec<u8>>, RequestError>,
{
    let attempt: Result<Zeroizing<Vec<u8>>, RequestError> = (|| {
        let parsed = parse_request_bytes(&line[..line.len() - 1]);
        // The reader only appends bytes. Scrub the entire frame before clearing it
        // so later short frames do not repeatedly zero the retained spare capacity.
        line.as_mut_slice().zeroize();
        line.clear();
        let req = ZeroizingJsonGuard(JsonValue::Object(parsed?));
        let out = handler(req)?;
        // Wire cap excludes the NDJSON delimiter byte '\n'.
        if out.len() > MAX_WIRE_BYTES + 1 {
            return Err(RequestError);
        }
        Ok(out)
    })();
    match attempt {
        Ok(out) => out,
        Err(_) => Zeroizing::new(b"{\"ok\":false}\n".to_vec()),
    }
}

fn run_worker_raw<R, W, F>(stdin: R, mut stdout: W, handler: F) -> i32
where
    R: Read,
    W: Write,
    F: Fn(ZeroizingJsonGuard) -> Result<Zeroizing<Vec<u8>>, RequestError>,
{
    let mut reader = ZeroizingBufReader::with_capacity(64 * 1024, stdin);
    let mut line = Zeroizing::new(Vec::with_capacity(INITIAL_WIRE_CAP));
    loop {
        if reader
            .read_line_bounded_into(&mut line, MAX_WIRE_BYTES + 2)
            .is_err()
        {
            return 1;
        }
        if line.is_empty() {
            return 0;
        }
        if !line.ends_with(b"\n") || line.len() > MAX_WIRE_BYTES + 1 {
            return 1;
        }
        if line.len() >= 2 && line[line.len() - 2] == b'\r' {
            return 1;
        }
        let output = handle_worker_frame(&handler, &mut line);
        let write_res = stdout.write_all(&output).and_then(|()| stdout.flush());
        drop(output);
        if let Err(e) = write_res {
            return if e.kind() == io::ErrorKind::BrokenPipe {
                0
            } else {
                1
            };
        }
    }
}

/// Run the persistent NDJSON worker (`material-custody --worker`).
/// The worker writes responses to stdout and keeps stderr silent. It drops keys and
/// Vault handles between frames and zeroizes frame buffers.
pub fn run_worker<R, W, F>(stdin: R, stdout: W, handler: F) -> i32
where
    R: Read,
    W: Write,
    F: Fn(&BTreeMap<String, JsonValue>) -> Result<JsonValue, RequestError>,
{
    run_worker_raw(stdin, stdout, |req| {
        let resp = handler(req.as_object().ok_or(RequestError)?)?;
        drop(req);
        encode_json_frame(resp, WORKER_OK_PREFIX, WORKER_OK_SUFFIX, MAX_WIRE_BYTES + 1)
    })
}

pub fn run_cli(args: &[String]) -> i32 {
    let Ok(project_root) = ProjectRoot::from_env() else {
        if args != ["--worker"] {
            let _ = io::stderr().write_all(b"E_CUSTODY\n");
        }
        return 1;
    };
    if args.is_empty() {
        run_stdio_raw(io::stdin(), io::stdout(), io::stderr(), |req| {
            dispatch_to_wire_bytes(&project_root, req, b"", b"", MAX_WIRE_BYTES)
        })
    } else if args.len() == 1 && args[0] == "--worker" {
        run_worker_raw(io::stdin(), io::stdout(), |req| {
            dispatch_to_wire_bytes(
                &project_root,
                req,
                WORKER_OK_PREFIX,
                WORKER_OK_SUFFIX,
                MAX_WIRE_BYTES + 1,
            )
        })
    } else {
        let _ = io::stderr().write_all(b"E_CUSTODY\n");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_size: usize,
        inject_eintr_every: usize,
        calls: usize,
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.inject_eintr_every > 0 && self.calls.is_multiple_of(self.inject_eintr_every) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let take = (self.data.len() - self.pos)
                .min(self.chunk_size)
                .min(buf.len());
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn test_read_bounded_zeroizing_exact_limit_and_overflow_no_realloc() {
        // Exact MAX_WIRE_BYTES accepted without reallocation, even across chunked reads + EINTR.
        let exact = vec![b'x'; MAX_WIRE_BYTES];
        let mut r = ChunkedReader {
            data: &exact,
            pos: 0,
            chunk_size: 131_072,
            inject_eintr_every: 5,
            calls: 0,
        };
        let got = read_bounded_zeroizing(&mut r, MAX_WIRE_BYTES).unwrap();
        assert_eq!(got.len(), MAX_WIRE_BYTES);
        assert_eq!(got.capacity(), MAX_WIRE_BYTES + 1);
        assert_eq!(&*got, &exact);

        // MAX_WIRE_BYTES + 1 rejected.
        let over = vec![b'x'; MAX_WIRE_BYTES + 1];
        let mut r_over = ChunkedReader {
            data: &over,
            pos: 0,
            chunk_size: 262_144,
            inject_eintr_every: 3,
            calls: 0,
        };
        assert!(read_bounded_zeroizing(&mut r_over, MAX_WIRE_BYTES).is_err());
    }

    #[test]
    fn test_run_stdio_and_worker_wire_boundaries() {
        // Exact MAX_WIRE_BYTES JSON request accepted by run_stdio.
        let prefix = b"{\"pad\":\"";
        let suffix = b"\"}";
        let pad_len = MAX_WIRE_BYTES - prefix.len() - suffix.len();
        let mut exact_json = Vec::with_capacity(MAX_WIRE_BYTES);
        exact_json.extend_from_slice(prefix);
        exact_json.resize(prefix.len() + pad_len, b'a');
        exact_json.extend_from_slice(suffix);
        assert_eq!(exact_json.len(), MAX_WIRE_BYTES);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let rc = run_stdio(exact_json.as_slice(), &mut stdout, &mut stderr, |req| {
            assert_eq!(req["pad"].as_str().unwrap().len(), pad_len);
            Ok(JsonValue::Bool(true))
        });
        assert_eq!(rc, 0);
        assert_eq!(stdout, b"true");
        assert!(stderr.is_empty());

        // MAX_WIRE_BYTES + 1 JSON request rejected by run_stdio.
        let mut over_json = Vec::with_capacity(MAX_WIRE_BYTES + 1);
        over_json.extend_from_slice(prefix);
        over_json.resize(prefix.len() + pad_len + 1, b'a');
        over_json.extend_from_slice(suffix);
        assert_eq!(over_json.len(), MAX_WIRE_BYTES + 1);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let rc = run_stdio(over_json.as_slice(), &mut stdout, &mut stderr, |_| {
            panic!("handler must not run on oversized stdio request");
        });
        assert_eq!(rc, 1);
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"E_CUSTODY\n");

        // Worker line buffer never reallocates across a multi-chunk frame.
        let mut exact_line = exact_json;
        exact_line.push(b'\n');
        let mut reader = ZeroizingBufReader::with_capacity(
            64 * 1024,
            ChunkedReader {
                data: &exact_line,
                pos: 0,
                chunk_size: 40_000,
                inject_eintr_every: 4,
                calls: 0,
            },
        );
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_WIRE_BYTES + 2));
        let ptr_before = line.as_ptr();
        let cap_before = line.capacity();
        reader
            .read_line_bounded_into(&mut line, MAX_WIRE_BYTES + 2)
            .unwrap();
        assert_eq!(line.len(), MAX_WIRE_BYTES + 1);
        assert_eq!(
            line.as_ptr(),
            ptr_before,
            "worker line buffer must never reallocate"
        );
        assert_eq!(line.capacity(), cap_before);
    }

    #[test]
    fn test_small_frames_stay_within_initial_wire_cap_and_grow_cleanly() {
        // Small one-shot stdio read stays within INITIAL_WIRE_CAP (8 KiB).
        let small = br#"{"operation":"check","vaultPath":"v","masterKeyFile":"k"}"#;
        let mut r = ChunkedReader {
            data: small,
            pos: 0,
            chunk_size: 16,
            inject_eintr_every: 2,
            calls: 0,
        };
        let got = read_bounded_zeroizing(&mut r, MAX_WIRE_BYTES).unwrap();
        assert_eq!(&*got, small);
        assert!(
            got.capacity() <= INITIAL_WIRE_CAP,
            "small frame allocated {} bytes > INITIAL_WIRE_CAP ({INITIAL_WIRE_CAP})",
            got.capacity()
        );

        // Small worker frames stay within INITIAL_WIRE_CAP across repeated iterations.
        let mut small_frames = Vec::new();
        small_frames.extend_from_slice(small);
        small_frames.push(b'\n');
        small_frames.extend_from_slice(small);
        small_frames.push(b'\n');
        let mut reader = ZeroizingBufReader::with_capacity(
            64 * 1024,
            ChunkedReader {
                data: &small_frames,
                pos: 0,
                chunk_size: 20,
                inject_eintr_every: 3,
                calls: 0,
            },
        );
        let mut line = Zeroizing::new(Vec::with_capacity(INITIAL_WIRE_CAP));
        let ptr_initial = line.as_ptr();
        for _ in 0..2 {
            reader
                .read_line_bounded_into(&mut line, MAX_WIRE_BYTES + 2)
                .unwrap();
            assert_eq!(&line[..line.len() - 1], small);
            assert!(line.capacity() <= INITIAL_WIRE_CAP);
            assert_eq!(line.as_ptr(), ptr_initial);
            line.zeroize();
            assert!(line.is_empty());
        }

        // Adaptive worker growth from INITIAL_WIRE_CAP to exact MAX_WIRE_BYTES + '\n'.
        let mut exact_line = vec![b'z'; MAX_WIRE_BYTES];
        exact_line.push(b'\n');
        let mut reader_big = ZeroizingBufReader::with_capacity(
            64 * 1024,
            ChunkedReader {
                data: &exact_line,
                pos: 0,
                chunk_size: 40_000,
                inject_eintr_every: 7,
                calls: 0,
            },
        );
        let mut adaptive = Zeroizing::new(Vec::with_capacity(INITIAL_WIRE_CAP));
        reader_big
            .read_line_bounded_into(&mut adaptive, MAX_WIRE_BYTES + 2)
            .unwrap();
        assert_eq!(adaptive.len(), MAX_WIRE_BYTES + 1);
        assert_eq!(adaptive.capacity(), MAX_WIRE_BYTES + 2);
        assert_eq!(&*adaptive, &exact_line);
    }

    #[test]
    fn test_zeroizing_buf_reader_scrubs_consumed_slices_preserving_pipelined_frames() {
        let f1 = b"{\"a\":1}\n";
        let f2 = b"{\"b\":2}\n";
        let mut combined = Vec::new();
        combined.extend_from_slice(f1);
        combined.extend_from_slice(f2);
        let mut reader = ZeroizingBufReader::with_capacity(64, combined.as_slice());
        let mut line = Zeroizing::new(Vec::with_capacity(INITIAL_WIRE_CAP));

        // Reading f1 scrubs f1's bytes in `reader.buf` while preserving pipelined f2.
        reader
            .read_line_bounded_into(&mut line, MAX_WIRE_BYTES + 2)
            .unwrap();
        assert_eq!(&*line, f1);
        assert!(reader.buf[..f1.len()].iter().all(|&b| b == 0));
        assert_eq!(&reader.buf[reader.pos..reader.filled], f2);
        line.zeroize();

        // Reading f2 scrubs f2's bytes and resets pos = filled = 0 when drained.
        reader
            .read_line_bounded_into(&mut line, MAX_WIRE_BYTES + 2)
            .unwrap();
        assert_eq!(&*line, f2);
        assert_eq!(reader.pos, 0);
        assert_eq!(reader.filled, 0);
        assert!(reader.buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_streaming_wire_dispatch_matches_ast_dispatch_byte_for_byte() {
        use crate::private_files::random_bytes;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ava-mc-stream-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&dir).unwrap();

        let key_path = dir.join("master.key");
        fs::write(&key_path, random_bytes::<32>().unwrap()).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let vault_path = dir.join("vault");
        let recip_key = dir.join("recip.json");

        // put via dispatch
        let mut meta = BTreeMap::new();
        meta.insert(
            "tag".to_string(),
            JsonValue::String("stream-test".to_string()),
        );
        let mut put_req = BTreeMap::new();
        put_req.insert(
            "operation".to_string(),
            JsonValue::String("put".to_string()),
        );
        put_req.insert(
            "vaultPath".to_string(),
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        );
        put_req.insert(
            "masterKeyFile".to_string(),
            JsonValue::String(key_path.to_string_lossy().into_owned()),
        );
        put_req.insert("appId".to_string(), JsonValue::String(PERSONA.to_string()));
        put_req.insert("caseId".to_string(), JsonValue::String(ROLE.to_string()));
        put_req.insert(
            "materialClass".to_string(),
            JsonValue::String(PURPOSE.to_string()),
        );
        put_req.insert(
            "payloadBase64".to_string(),
            JsonValue::String(b64_encode(b"streaming wire test payload")),
        );
        put_req.insert("metadata".to_string(), JsonValue::Object(meta));
        let receipt = dispatch(&root, &put_req).unwrap();

        // Compare both read paths against the canonical JSON encoder below.
        let mut read_req = BTreeMap::new();
        read_req.insert(
            "operation".to_string(),
            JsonValue::String("read".to_string()),
        );
        read_req.insert(
            "vaultPath".to_string(),
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        );
        read_req.insert(
            "masterKeyFile".to_string(),
            JsonValue::String(key_path.to_string_lossy().into_owned()),
        );
        read_req.insert("receipt".to_string(), receipt.clone());

        // generate-recipient-key + seal-transfer + open-transfer via streaming wire path
        let pub_key = generate_recipient_key(&root, &recip_key).unwrap();
        let mut seal_req = BTreeMap::new();
        seal_req.insert(
            "operation".to_string(),
            JsonValue::String("seal-transfer".to_string()),
        );
        seal_req.insert(
            "vaultPath".to_string(),
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        );
        seal_req.insert(
            "masterKeyFile".to_string(),
            JsonValue::String(key_path.to_string_lossy().into_owned()),
        );
        seal_req.insert("receipt".to_string(), receipt);
        seal_req.insert("recipientPublicKey".to_string(), pub_key);

        let sealed_bytes = dispatch_to_wire_bytes(
            &root,
            ZeroizingJsonGuard(JsonValue::Object(seal_req)),
            b"",
            b"",
            MAX_WIRE_BYTES,
        )
        .unwrap();
        let sealed_val = parse_unique_json(&sealed_bytes).unwrap();
        assert_eq!(&*sealed_bytes, &sealed_val.to_canonical_bytes().unwrap());

        let mut open_req = BTreeMap::new();
        open_req.insert(
            "operation".to_string(),
            JsonValue::String("open-transfer".to_string()),
        );
        open_req.insert(
            "recipientKeyFile".to_string(),
            JsonValue::String(recip_key.to_string_lossy().into_owned()),
        );
        open_req.insert("transfer".to_string(), sealed_val);

        for request in [read_req, open_req] {
            let body = dispatch(&root, &request)
                .unwrap()
                .to_canonical_bytes()
                .unwrap();
            for (prefix, suffix) in [
                (b"".as_slice(), b"".as_slice()),
                (WORKER_OK_PREFIX, WORKER_OK_SUFFIX),
            ] {
                let expected = [prefix, &body, suffix].concat();
                let encode = |limit| {
                    dispatch_to_wire_bytes(
                        &root,
                        ZeroizingJsonGuard(JsonValue::Object(request.clone())),
                        prefix,
                        suffix,
                        limit,
                    )
                };
                assert_eq!(&*encode(expected.len()).unwrap(), &expected);
                assert!(encode(expected.len() - 1).is_err());
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encode_frames_reject_oversized_control_char_metadata_before_allocating() {
        let mut meta = BTreeMap::new();
        meta.insert(
            "control".to_string(),
            JsonValue::String("\x00".repeat(256)),
        );
        let meta_val = JsonValue::Object(meta);
        // Escaped length is 256 * 6 = 1536+ bytes; limit 1024 must be rejected immediately.
        assert!(encode_json_frame(meta_val.clone(), b"", b"", 1024).is_err());
        let encoded_meta = meta_val.to_canonical_zeroizing_with_suffix(b"").unwrap();
        assert!(encode_payload_frame(
            Zeroizing::new(b"hi".to_vec()),
            encoded_meta,
            None,
            b"",
            b"",
            1024
        )
        .is_err());
    }

    #[test]
    fn encode_frames_reject_float_inflated_oversized_payloads_within_bound() {
        let mut meta = BTreeMap::new();
        meta.insert(
            "floats".to_string(),
            JsonValue::Array(vec![JsonValue::Float(-1.7976931348623157e308); 64]),
        );
        let meta_val = JsonValue::Object(meta);
        let (meta_min, meta_max) = canonical_size_bounds(&meta_val).unwrap();
        let meta_actual = meta_val.to_canonical_bytes().unwrap().len();
        assert!(meta_min < meta_actual && meta_actual <= meta_max);

        // encode_json_frame: exact fit succeeds, one byte below actual rejects cleanly
        // even though min_total < limit < actual_len <= val_max.
        let json_exact = WORKER_OK_PREFIX.len() + meta_actual + WORKER_OK_SUFFIX.len();
        let encoded = encode_json_frame(
            meta_val.clone(),
            WORKER_OK_PREFIX,
            WORKER_OK_SUFFIX,
            json_exact,
        )
        .unwrap();
        assert_eq!(encoded.len(), json_exact);
        assert!(encode_json_frame(
            meta_val.clone(),
            WORKER_OK_PREFIX,
            WORKER_OK_SUFFIX,
            json_exact - 1,
        )
        .is_err());

        // encode_payload_frame: exact fit succeeds, one byte below actual rejects cleanly.
        let payload = b"secret-payload".to_vec();
        let encoded_meta = meta_val.to_canonical_zeroizing_with_suffix(b"").unwrap();
        let payload_exact = encode_payload_frame(
            Zeroizing::new(payload.clone()),
            encoded_meta.clone(),
            None,
            WORKER_OK_PREFIX,
            WORKER_OK_SUFFIX,
            MAX_WIRE_BYTES,
        )
        .unwrap();
        let exact_len = payload_exact.len();
        assert_eq!(
            &*encode_payload_frame(
                Zeroizing::new(payload.clone()),
                encoded_meta.clone(),
                None,
                WORKER_OK_PREFIX,
                WORKER_OK_SUFFIX,
                exact_len,
            )
            .unwrap(),
            &*payload_exact
        );
        assert!(encode_payload_frame(
            Zeroizing::new(payload),
            encoded_meta,
            None,
            WORKER_OK_PREFIX,
            WORKER_OK_SUFFIX,
            exact_len - 1,
        )
        .is_err());
    }

    #[test]
    fn test_fast_wire_put_padding_boundaries_and_invalid_base64() {
        use crate::private_files::{b64_decode, random_bytes};
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ava-mc-fast-put-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&dir).unwrap();

        let key_path = dir.join("master.key");
        fs::write(&key_path, random_bytes::<32>().unwrap()).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let vault_path = dir.join("vault");

        let make_put_req = |payload_b64: String, meta: JsonValue| -> BTreeMap<String, JsonValue> {
            let mut m = BTreeMap::new();
            m.insert("operation".to_string(), JsonValue::String("put".to_string()));
            m.insert(
                "vaultPath".to_string(),
                JsonValue::String(vault_path.to_string_lossy().into_owned()),
            );
            m.insert(
                "masterKeyFile".to_string(),
                JsonValue::String(key_path.to_string_lossy().into_owned()),
            );
            m.insert("appId".to_string(), JsonValue::String(PERSONA.to_string()));
            m.insert("caseId".to_string(), JsonValue::String(ROLE.to_string()));
            m.insert(
                "materialClass".to_string(),
                JsonValue::String(PURPOSE.to_string()),
            );
            m.insert(
                "payloadBase64".to_string(),
                JsonValue::String(payload_b64),
            );
            m.insert("metadata".to_string(), meta);
            m
        };

        let empty_meta = JsonValue::Object(BTreeMap::new());

        // Invalid base64 and > 2 MiB plaintext must fail BEFORE load_vault creates vault_path on disk.
        let over_payload = vec![0x5a_u8; MAX_PLAINTEXT_BYTES - 4 - 2 + 1];
        assert!(dispatch_to_wire_bytes(
            &root,
            ZeroizingJsonGuard(JsonValue::Object(make_put_req(
                b64_encode(&over_payload),
                empty_meta.clone(),
            ))),
            WORKER_OK_PREFIX,
            WORKER_OK_SUFFIX,
            MAX_WIRE_BYTES + 1,
        )
        .is_err());
        assert!(
            !vault_path.exists(),
            "oversized put must not create vault directory"
        );

        for bad_b64 in ["YQ", "YR==", "====", "YWJj@@@@"] {
            assert!(
                dispatch_to_wire_bytes(
                    &root,
                    ZeroizingJsonGuard(JsonValue::Object(make_put_req(
                        bad_b64.to_string(),
                        empty_meta.clone(),
                    ))),
                    WORKER_OK_PREFIX,
                    WORKER_OK_SUFFIX,
                    MAX_WIRE_BYTES + 1,
                )
                .is_err(),
                "expected invalid base64 {bad_b64:?} to fail"
            );
            assert!(
                !vault_path.exists(),
                "invalid base64 {bad_b64:?} must not create vault directory"
            );
        }

        // Cover 0, 1 (==), 2 (=), and 3 (no padding) byte payloads plus exact 2 MiB boundary.
        let max_payload = vec![0x5a_u8; MAX_PLAINTEXT_BYTES - 4 - 2];
        for payload in [
            b"".as_slice(),
            b"a".as_slice(),
            b"ab".as_slice(),
            b"abc".as_slice(),
            max_payload.as_slice(),
        ] {
            let wire = dispatch_to_wire_bytes(
                &root,
                ZeroizingJsonGuard(JsonValue::Object(make_put_req(
                    b64_encode(payload),
                    empty_meta.clone(),
                ))),
                WORKER_OK_PREFIX,
                WORKER_OK_SUFFIX,
                MAX_WIRE_BYTES + 1,
            )
            .unwrap();
            assert!(wire.starts_with(WORKER_OK_PREFIX));
            assert!(wire.ends_with(WORKER_OK_SUFFIX));
            let parsed = parse_unique_json(&wire[..wire.len() - 1]).unwrap();
            let receipt = parsed.as_object().unwrap()["result"].clone();

            let mut read_req = BTreeMap::new();
            read_req.insert(
                "operation".to_string(),
                JsonValue::String("read".to_string()),
            );
            read_req.insert(
                "vaultPath".to_string(),
                JsonValue::String(vault_path.to_string_lossy().into_owned()),
            );
            read_req.insert(
                "masterKeyFile".to_string(),
                JsonValue::String(key_path.to_string_lossy().into_owned()),
            );
            read_req.insert("receipt".to_string(), receipt);
            let opened = dispatch(&root, &read_req).unwrap();
            assert_eq!(
                b64_decode(
                    opened.as_object().unwrap()["payloadBase64"]
                        .as_str()
                        .unwrap(),
                    None,
                    None
                )
                .unwrap(),
                payload
            );
            assert_eq!(opened.as_object().unwrap()["metadata"], empty_meta);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_locked_read_and_seal_transfer_enforce_authorize_before_decrypt() {
        use crate::private_files::random_bytes;
        use crate::vault::test_counters;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ava-mc-auth-before-dec-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&dir).unwrap();

        let key_path = dir.join("master.key");
        fs::write(&key_path, random_bytes::<32>().unwrap()).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let vault_path = dir.join("vault");
        let recip_key = dir.join("recip.json");

        let mut put_req = BTreeMap::new();
        put_req.insert("operation".to_string(), JsonValue::String("put".to_string()));
        put_req.insert(
            "vaultPath".to_string(),
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        );
        put_req.insert(
            "masterKeyFile".to_string(),
            JsonValue::String(key_path.to_string_lossy().into_owned()),
        );
        put_req.insert("appId".to_string(), JsonValue::String(PERSONA.to_string()));
        put_req.insert("caseId".to_string(), JsonValue::String(ROLE.to_string()));
        put_req.insert(
            "materialClass".to_string(),
            JsonValue::String(PURPOSE.to_string()),
        );
        put_req.insert(
            "payloadBase64".to_string(),
            JsonValue::String(b64_encode(b"top-secret")),
        );
        put_req.insert(
            "metadata".to_string(),
            JsonValue::Object(BTreeMap::new()),
        );

        let wire_put = dispatch_to_wire_bytes(
            &root,
            ZeroizingJsonGuard(JsonValue::Object(put_req)),
            b"",
            b"",
            MAX_WIRE_BYTES,
        )
        .unwrap();
        let receipt = parse_unique_json(&wire_put).unwrap();
        assert_eq!(&*wire_put, &receipt.to_canonical_bytes().unwrap());

        // Tamper receipt appId so receipt passes structural validation but fails header.matches_receipt.
        let mut bad_receipt = receipt.clone();
        bad_receipt.as_object_mut().unwrap().insert(
            "appId".to_string(),
            JsonValue::String(format!("0x{:064x}", 0x99u64)),
        );

        let before = test_counters::decrypt_calls();

        let mut bad_read = BTreeMap::new();
        bad_read.insert("operation".to_string(), JsonValue::String("read".to_string()));
        bad_read.insert(
            "vaultPath".to_string(),
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        );
        bad_read.insert(
            "masterKeyFile".to_string(),
            JsonValue::String(key_path.to_string_lossy().into_owned()),
        );
        bad_read.insert("receipt".to_string(), bad_receipt.clone());

        assert!(dispatch(&root, &bad_read).is_err());
        assert!(dispatch_to_wire_bytes(
            &root,
            ZeroizingJsonGuard(JsonValue::Object(bad_read)),
            WORKER_OK_PREFIX,
            WORKER_OK_SUFFIX,
            MAX_WIRE_BYTES + 1,
        )
        .is_err());

        let pub_key = generate_recipient_key(&root, &recip_key).unwrap();
        let mut bad_seal = BTreeMap::new();
        bad_seal.insert(
            "operation".to_string(),
            JsonValue::String("seal-transfer".to_string()),
        );
        bad_seal.insert(
            "vaultPath".to_string(),
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        );
        bad_seal.insert(
            "masterKeyFile".to_string(),
            JsonValue::String(key_path.to_string_lossy().into_owned()),
        );
        bad_seal.insert("receipt".to_string(), bad_receipt);
        bad_seal.insert("recipientPublicKey".to_string(), pub_key);

        assert!(dispatch(&root, &bad_seal).is_err());
        assert!(dispatch_to_wire_bytes(
            &root,
            ZeroizingJsonGuard(JsonValue::Object(bad_seal)),
            WORKER_OK_PREFIX,
            WORKER_OK_SUFFIX,
            MAX_WIRE_BYTES + 1,
        )
        .is_err());

        assert_eq!(
            test_counters::decrypt_calls(),
            before,
            "mismatched receipt on locked read / seal-transfer must fail before unwrap_dek"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handle_put_wire_supports_credential_profile_file() {
        use crate::credentials::{activate_rotation, open_vault, prepare_rotation, SELECTOR};
        use crate::private_files::{b64_decode, random_bytes};
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ava-mc-put-profile-{}-{n}", std::process::id()));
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

        let vault_path = dir.join("vault");
        let _v = open_vault(
            &root,
            &vault_path,
            deny_all(),
            Some(CredentialSource::MasterKeyFile(&key1)),
        )
        .unwrap();
        let prep = prepare_rotation(
            &root,
            &vault_path,
            &key2,
            &JsonValue::Array(Vec::new()),
            Some(CredentialSource::MasterKeyFile(&key1)),
        )
        .unwrap();
        let gen_id = prep.as_object().unwrap()["generationId"].as_str().unwrap();
        activate_rotation(&root, &vault_path, gen_id).unwrap();

        let selector_str = vault_path.join(SELECTOR).to_string_lossy().into_owned();
        let mut put_req = BTreeMap::new();
        put_req.insert("operation".to_string(), JsonValue::String("put".to_string()));
        put_req.insert(
            "vaultPath".to_string(),
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        );
        put_req.insert(
            "credentialProfileFile".to_string(),
            JsonValue::String(selector_str.clone()),
        );
        put_req.insert("appId".to_string(), JsonValue::String(PERSONA.to_string()));
        put_req.insert("caseId".to_string(), JsonValue::String(ROLE.to_string()));
        put_req.insert(
            "materialClass".to_string(),
            JsonValue::String(PURPOSE.to_string()),
        );
        put_req.insert(
            "payloadBase64".to_string(),
            JsonValue::String(b64_encode(b"profile-wire-payload")),
        );
        put_req.insert(
            "metadata".to_string(),
            JsonValue::Object(BTreeMap::new()),
        );

        let wire = dispatch_to_wire_bytes(
            &root,
            ZeroizingJsonGuard(JsonValue::Object(put_req)),
            WORKER_OK_PREFIX,
            WORKER_OK_SUFFIX,
            MAX_WIRE_BYTES + 1,
        )
        .unwrap();
        let parsed = parse_unique_json(&wire[..wire.len() - 1]).unwrap();
        let receipt = parsed.as_object().unwrap()["result"].clone();

        let mut read_req = BTreeMap::new();
        read_req.insert(
            "operation".to_string(),
            JsonValue::String("read".to_string()),
        );
        read_req.insert(
            "vaultPath".to_string(),
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        );
        read_req.insert(
            "credentialProfileFile".to_string(),
            JsonValue::String(selector_str),
        );
        read_req.insert("receipt".to_string(), receipt);
        let opened = dispatch(&root, &read_req).unwrap();
        assert_eq!(
            b64_decode(
                opened.as_object().unwrap()["payloadBase64"]
                    .as_str()
                    .unwrap(),
                None,
                None
            )
            .unwrap(),
            b"profile-wire-payload"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_put_header_rejects_invalid_vault_path_before_payload_decode() {
        let make_req = |vault_path: JsonValue| -> BTreeMap<String, JsonValue> {
            let mut m = BTreeMap::new();
            m.insert("operation".to_string(), JsonValue::String("put".to_string()));
            m.insert("vaultPath".to_string(), vault_path);
            m.insert(
                "masterKeyFile".to_string(),
                JsonValue::String("master.key".to_string()),
            );
            m.insert("appId".to_string(), JsonValue::String(PERSONA.to_string()));
            m.insert("caseId".to_string(), JsonValue::String(ROLE.to_string()));
            m.insert(
                "materialClass".to_string(),
                JsonValue::String(PURPOSE.to_string()),
            );
            m.insert(
                "payloadBase64".to_string(),
                JsonValue::String(b64_encode(b"payload")),
            );
            m.insert(
                "metadata".to_string(),
                JsonValue::Object(BTreeMap::new()),
            );
            m
        };

        for bad in [
            JsonValue::Null,
            JsonValue::int_u64(42),
            JsonValue::String(String::new()),
            JsonValue::String("vault\0bad".to_string()),
        ] {
            assert!(
                validate_put_header(&make_req(bad)).is_err(),
                "validate_put_header must reject invalid vaultPath before decoding payloadBase64"
            );
        }
    }
}
