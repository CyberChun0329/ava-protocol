#![allow(dead_code)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ava_custody::json::{canonical_json, JsonValue};
use ava_custody::private_files::{b64_encode, random_bytes, sha256_hex_0x, ProjectRoot};
use ava_custody::transfer::{TRANSFER_SUITE, TRANSFER_VERSION};
use ava_custody::vault::build_aad;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct TempDir {
    pub dir: PathBuf,
    pub root: ProjectRoot,
}

impl TempDir {
    pub fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ava-custody-it-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = ProjectRoot::new(&base).unwrap();
        Self { dir: base, root }
    }

    pub fn write_key(&self, name: &str) -> PathBuf {
        let p = self.dir.join(name);
        let bytes = random_bytes::<32>().unwrap();
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    pub fn write_key_bytes(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.dir.join(name);
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub fn custody_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ava-custody")
}

pub fn evidence_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ava-evidence")
}

pub fn write_private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

pub fn compute_pub_key_id(x25519_b64: &str, mlkem_b64: &str) -> String {
    let mat = json_obj(vec![
        (
            "mlkem768PublicKeyBase64",
            JsonValue::String(mlkem_b64.to_string()),
        ),
        ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
        ("version", JsonValue::int_u64(TRANSFER_VERSION)),
        (
            "x25519PublicKeyBase64",
            JsonValue::String(x25519_b64.to_string()),
        ),
    ]);
    sha256_hex_0x(&canonical_json(&mat).unwrap())
}

pub fn identifier(n: u64) -> String {
    format!("0x{:064x}", n)
}

pub fn json_obj(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

pub fn no_restore_residue(dir: &Path) -> bool {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .all(|e| !e.file_name().to_string_lossy().starts_with(".ava-restore-"))
}

pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Independent RFC 2104 HMAC-SHA-256 reference implementation for test verification.
pub fn hmac_sha256_ref(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Write a canonical Vault v1 record directly to disk with mode `0o600` and return
/// its exact seven-field receipt.
#[allow(clippy::too_many_arguments)]
pub fn write_legacy_v1_record(
    vault_dir: &Path,
    master_key: &[u8; 32],
    app_id: &str,
    case_id: &str,
    policy_id: JsonValue,
    material_class: &str,
    resource_id: &str,
    payload: &[u8],
    metadata: &JsonValue,
) -> JsonValue {
    let context = json_obj(vec![
        ("appId", JsonValue::String(app_id.to_string())),
        ("caseId", JsonValue::String(case_id.to_string())),
        (
            "materialClass",
            JsonValue::String(material_class.to_string()),
        ),
        ("policyId", policy_id.clone()),
        ("resourceId", JsonValue::String(resource_id.to_string())),
    ]);
    let dek = random_bytes::<32>().unwrap();
    let wrap_nonce = random_bytes::<12>().unwrap();
    let data_nonce = random_bytes::<12>().unwrap();

    let meta_bytes = canonical_json(metadata).unwrap();
    let mut plaintext = Vec::with_capacity(4 + meta_bytes.len() + payload.len());
    plaintext.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
    plaintext.extend_from_slice(&meta_bytes);
    plaintext.extend_from_slice(payload);

    let key_aad = build_aad(&context, b"key").unwrap();
    let content_aad = build_aad(&context, b"content").unwrap();

    let wrapped_key = Aes256Gcm::new(master_key.into())
        .encrypt(
            Nonce::from_slice(&wrap_nonce),
            Payload {
                msg: &dek,
                aad: &key_aad,
            },
        )
        .unwrap();
    let ciphertext = Aes256Gcm::new((&dek).into())
        .encrypt(
            Nonce::from_slice(&data_nonce),
            Payload {
                msg: &plaintext,
                aad: &content_aad,
            },
        )
        .unwrap();

    let record = json_obj(vec![
        ("ciphertext", JsonValue::String(b64_encode(&ciphertext))),
        ("context", context),
        ("dataNonce", JsonValue::String(b64_encode(&data_nonce))),
        ("version", JsonValue::int_u64(1)),
        ("wrapNonce", JsonValue::String(b64_encode(&wrap_nonce))),
        ("wrappedKey", JsonValue::String(b64_encode(&wrapped_key))),
    ]);
    let encoded = canonical_json(&record).unwrap();
    let rec_path = vault_dir.join(format!("{}.json", &resource_id[2..]));
    fs::write(&rec_path, &encoded).unwrap();
    fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o600)).unwrap();

    json_obj(vec![
        ("appId", JsonValue::String(app_id.to_string())),
        ("caseId", JsonValue::String(case_id.to_string())),
        ("ciphertextHash", JsonValue::String(sha256_hex_0x(&encoded))),
        (
            "materialClass",
            JsonValue::String(material_class.to_string()),
        ),
        ("policyId", policy_id),
        ("resourceId", JsonValue::String(resource_id.to_string())),
        (
            "uri",
            JsonValue::String(format!("ava-private:v1:{}", &resource_id[2..])),
        ),
    ])
}
