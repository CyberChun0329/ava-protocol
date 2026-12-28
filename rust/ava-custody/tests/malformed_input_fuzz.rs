mod common;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ava_custody::backup::{
    create_backup, restore_backup, MAGIC_V1, MAGIC_V2, MAX_BACKUP_BYTES, MAX_BACKUP_RECORDS,
};
use ava_custody::credentials::{
    activate_rotation, authenticate_portable_profile, inspect_credentials,
    install_portable_profile, open_vault, portable_profile, prepare_rotation, CredentialSource,
    GENERATIONS, MANAGED, MARKER, SELECTOR,
};
use ava_custody::evidence;
use ava_custody::json::{canonical_json, parse_unique_json, JsonValue};
use ava_custody::material_custody::{dispatch, run_stdio, run_worker, RequestError, MAX_WIRE_BYTES};
use ava_custody::operator::operate;
use ava_custody::private_files::{b64_decode, b64_encode, random_bytes, sha256_hex, sha256_hex_0x};
use ava_custody::transfer::{
    generate_recipient_key, open_transfer, open_transfer_with_options,
    validate_recipient_public_key, MLKEM768_CT_BYTES, MLKEM768_EK_BYTES, TRANSFER_SUITE,
    TRANSFER_VERSION, X25519_KEY_BYTES,
};
use ava_custody::vault::{build_aad, CustodyError, Vault, MAX_RECORD_BYTES};
use common::{
    compute_pub_key_id, custody_bin, evidence_bin, hmac_sha256_ref, identifier, json_obj,
    no_restore_residue, write_legacy_v1_record, write_private_file, TempDir,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

/// Deterministic, zero-dependency xorshift64 PRNG for reproducible fuzzing.
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = self.next_byte();
        }
    }

    /// Produce a mutated copy of `base` (bit flips, overwrites, truncation, splicing, or garbage).
    fn mutate_bytes(&mut self, base: &[u8]) -> Vec<u8> {
        if base.is_empty() {
            let len = self.next_usize(32);
            let mut v = vec![0u8; len];
            self.fill_bytes(&mut v);
            return v;
        }
        let mut out = base.to_vec();
        match self.next_usize(6) {
            0 => {
                // Single-bit flip
                let idx = self.next_usize(out.len());
                out[idx] ^= 1u8 << self.next_usize(8);
            }
            1 => {
                // Multi-byte overwrite
                let count = 1 + self.next_usize(4);
                for _ in 0..count {
                    let idx = self.next_usize(out.len());
                    out[idx] = self.next_byte();
                }
            }
            2 => {
                // Truncate
                let new_len = self.next_usize(out.len());
                out.truncate(new_len);
            }
            3 => {
                // Insert random bytes
                let pos = self.next_usize(out.len() + 1);
                let extra = 1 + self.next_usize(8);
                let mut patch = vec![0u8; extra];
                self.fill_bytes(&mut patch);
                out.splice(pos..pos, patch);
            }
            4 => {
                // Append trailing bytes
                let extra = 1 + self.next_usize(16);
                let old_len = out.len();
                out.resize(old_len + extra, 0);
                self.fill_bytes(&mut out[old_len..]);
            }
            _ => {
                // Completely random buffer
                let len = self.next_usize(base.len().saturating_add(16).clamp(1, 2048));
                out = vec![0u8; len];
                self.fill_bytes(&mut out);
            }
        }
        out
    }
}

fn build_v1_archive(backup_key: &[u8; 32], pkg: &JsonValue, magic: &[u8; 20]) -> Vec<u8> {
    let encoded = canonical_json(pkg).unwrap();
    let nonce = random_bytes::<12>().unwrap();
    let ct = Aes256Gcm::new(backup_key.into())
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &encoded,
                aad: magic,
            },
        )
        .unwrap();
    let mut out = Vec::with_capacity(magic.len() + 12 + ct.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

fn decrypt_backup_pkg(encoded: &[u8], backup_key: &[u8; 32], magic: &[u8; 20]) -> JsonValue {
    let ct = Aes256Gcm::new(backup_key.into())
        .decrypt(
            Nonce::from_slice(&encoded[magic.len()..magic.len() + 12]),
            Payload {
                msg: &encoded[magic.len() + 12..],
                aad: magic,
            },
        )
        .unwrap();
    parse_unique_json(&ct).unwrap()
}

fn craft_v2_record(
    master_key: &[u8; 32],
    dek: &[u8; 32],
    context: &JsonValue,
    plaintext: &[u8],
    key_aad_prefix: &[u8],
    content_aad_prefix: &[u8],
    commitment_override: Option<[u8; 32]>,
) -> Vec<u8> {
    let wrap_nonce = random_bytes::<12>().unwrap();
    let data_nonce = random_bytes::<12>().unwrap();
    let ctx_json = canonical_json(context).unwrap();

    let mut key_aad = key_aad_prefix.to_vec();
    key_aad.extend_from_slice(&ctx_json);
    let mut content_aad = content_aad_prefix.to_vec();
    content_aad.extend_from_slice(&ctx_json);

    let wrapped_key = Aes256Gcm::new(master_key.into())
        .encrypt(
            Nonce::from_slice(&wrap_nonce),
            Payload {
                msg: dek.as_slice(),
                aad: &key_aad,
            },
        )
        .unwrap();
    let kc = commitment_override.unwrap_or_else(|| {
        hmac_sha256_ref(
            dek,
            &[b"ava-private:v2:key-commit\0", &data_nonce, &content_aad],
        )
    });
    let enc_key = hmac_sha256_ref(
        dek,
        &[b"ava-private:v2:enc-key\0", &data_nonce, &content_aad],
    );
    let ciphertext = Aes256Gcm::new((&enc_key).into())
        .encrypt(
            Nonce::from_slice(&data_nonce),
            Payload {
                msg: plaintext,
                aad: &content_aad,
            },
        )
        .unwrap();

    canonical_json(&json_obj(vec![
        ("ciphertext", JsonValue::String(b64_encode(&ciphertext))),
        ("context", context.clone()),
        ("dataNonce", JsonValue::String(b64_encode(&data_nonce))),
        ("keyCommitment", JsonValue::String(b64_encode(&kc))),
        ("version", JsonValue::int_u64(2)),
        ("wrapNonce", JsonValue::String(b64_encode(&wrap_nonce))),
        ("wrappedKey", JsonValue::String(b64_encode(&wrapped_key))),
    ]))
    .unwrap()
}

fn default_context(resource_id: &str) -> JsonValue {
    json_obj(vec![
        ("appId", JsonValue::String(identifier(1))),
        ("caseId", JsonValue::String(identifier(2))),
        ("materialClass", JsonValue::String(identifier(3))),
        ("policyId", JsonValue::int_u64(1)),
        ("resourceId", JsonValue::String(resource_id.to_string())),
    ])
}

// ============================================================================
// 1. Vault malformed-input fuzzing & edge cases
// ============================================================================

#[test]
fn vault_v1_v2_record_mutation_and_truncation_fuzz() {
    let tmp = TempDir::new("fuzz-vault-mut");
    let vault_dir = tmp.dir.join("vault");
    let master_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();

    let v2_receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"vault-v2-fuzz-payload",
            &json_obj(vec![("tag", JsonValue::String("v2".to_string()))]),
            Some(&identifier(0x501)),
        )
        .unwrap();
    let v2_res = v2_receipt.as_object().unwrap()["resourceId"]
        .as_str()
        .unwrap()
        .to_string();
    let v2_path = vault_dir.join(format!("{}.json", &v2_res[2..]));
    let v2_orig = fs::read(&v2_path).unwrap();

    let v1_res = identifier(0x502);
    let _v1_receipt = write_legacy_v1_record(
        &vault_dir,
        &master_key,
        &identifier(1),
        &identifier(2),
        JsonValue::int_u64(1),
        &identifier(3),
        &v1_res,
        b"vault-v1-fuzz-payload",
        &json_obj(vec![("tag", JsonValue::String("v1".to_string()))]),
    );
    let v1_path = vault_dir.join(format!("{}.json", &v1_res[2..]));
    let v1_orig = fs::read(&v1_path).unwrap();

    let mut rng = XorShift64::new(0xA1B2_C3D4_E5F6_0718);
    for (label, res_id, path, orig) in [
        ("v2", v2_res.as_str(), v2_path.as_path(), v2_orig.as_slice()),
        ("v1", v1_res.as_str(), v1_path.as_path(), v1_orig.as_slice()),
    ] {
        // Every prefix truncation near the start, midpoint, and end.
        let mut trunc_points: Vec<usize> = (0..=40.min(orig.len())).collect();
        trunc_points.extend((orig.len().saturating_sub(40))..orig.len());
        trunc_points.push(orig.len() / 2);
        for len in trunc_points {
            write_private_file(path, &orig[..len]);
            assert!(
                vault.receipt(res_id).unwrap_err().is_vault_error(),
                "{label} truncation at len={len} must fail receipt"
            );
            assert!(
                vault
                    .read(res_id, &identifier(4), &identifier(5), &identifier(6))
                    .unwrap_err()
                    .is_vault_error(),
                "{label} truncation at len={len} must fail read"
            );
        }

        // Single-byte flips across the first 48, last 96, and evenly sampled interior offsets.
        let mut offsets: Vec<usize> = (0..48.min(orig.len())).collect();
        offsets.extend((orig.len().saturating_sub(96))..orig.len());
        offsets.extend((48..orig.len().saturating_sub(96)).step_by(7));
        for idx in offsets {
            let mut mutated = orig.to_vec();
            mutated[idx] ^= 0x01;
            write_private_file(path, &mutated);
            assert!(
                vault
                    .read(res_id, &identifier(4), &identifier(5), &identifier(6))
                    .unwrap_err()
                    .is_vault_error(),
                "{label} single-bit flip at idx={idx} must fail read"
            );
        }

        // 250 fixed-seed PRNG mutations per record version.
        for iter in 0..250 {
            let mutated = rng.mutate_bytes(orig);
            if mutated == orig {
                continue;
            }
            write_private_file(path, &mutated);
            let res = vault.read(res_id, &identifier(4), &identifier(5), &identifier(6));
            assert!(
                res.is_err_and(|e| e.is_vault_error()),
                "{label} mutation iter={iter} must fail closed"
            );
        }

        // Trailing whitespace, NUL byte, and injected duplicate key.
        for suffix in [b"\n".as_slice(), b" ", b"\0", b"\r\n"] {
            let mut bad = orig.to_vec();
            bad.extend_from_slice(suffix);
            write_private_file(path, &bad);
            assert!(vault.receipt(res_id).unwrap_err().is_vault_error());
        }
        let orig_str = std::str::from_utf8(orig).unwrap();
        let needle = "\",\"context\":";
        let split_at = orig_str.find(needle).unwrap();
        let injected = format!(
            "{}\",\"extra\":1,\"ciphertext\":\"AAAA{}",
            &orig_str[..split_at],
            &orig_str[split_at..]
        );
        write_private_file(path, injected.as_bytes());
        assert!(vault.receipt(res_id).unwrap_err().is_vault_error());
    }
}

#[test]
fn vault_mismatched_key_aad_context_versions_and_empty_oversized_fields() {
    let tmp = TempDir::new("fuzz-vault-edge");
    let vault_dir = tmp.dir.join("vault");
    let master_key = random_bytes::<32>().unwrap();
    let other_key = random_bytes::<32>().unwrap();
    let dek = random_bytes::<32>().unwrap();
    let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let other_vault = Vault::new(&vault_dir, &other_key, Box::new(|_, _, _, _| Ok(true))).unwrap();

    let res_id = identifier(0x601);
    let rec_path = vault_dir.join(format!("{}.json", &res_id[2..]));
    let ctx = default_context(&res_id);

    let make_pt = |meta_bytes: &[u8], payload: &[u8]| -> Vec<u8> {
        let mut pt = Vec::with_capacity(4 + meta_bytes.len() + payload.len());
        pt.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
        pt.extend_from_slice(meta_bytes);
        pt.extend_from_slice(payload);
        pt
    };

    // Valid baseline v2 record fails with wrong master key.
    let valid_v2 = craft_v2_record(
        &master_key,
        &dek,
        &ctx,
        &make_pt(b"{}", b"ok"),
        b"ava-private:v2:key\0",
        b"ava-private:v2:content\0",
        None,
    );
    write_private_file(&rec_path, &valid_v2);
    assert_eq!(
        other_vault
            .read(&res_id, &identifier(4), &identifier(5), &identifier(6))
            .unwrap_err(),
        CustodyError::vault("Encrypted record authentication failed")
    );

    // Mismatched AAD prefixes (v1 prefix in v2 record, swapped key/content domain) & bad commitment.
    let ctx_json = canonical_json(&ctx).unwrap();
    let mut wrong_kc_domain = b"ava-private:v2:content\0".to_vec();
    wrong_kc_domain.extend_from_slice(&ctx_json);
    let enc_key_as_commit = hmac_sha256_ref(
        &dek,
        &[b"ava-private:v2:enc-key\0", &[0u8; 12], &wrong_kc_domain],
    );
    let aad_cases = [
        (
            b"ava-private:v1:key\0".as_slice(),
            b"ava-private:v2:content\0".as_slice(),
            None,
        ),
        (
            b"ava-private:v2:key\0".as_slice(),
            b"ava-private:v1:content\0".as_slice(),
            None,
        ),
        (
            b"ava-private:v2:content\0".as_slice(),
            b"ava-private:v2:key\0".as_slice(),
            None,
        ),
        (
            b"ava-private:v2:key\0".as_slice(),
            b"ava-private:v2:content\0".as_slice(),
            Some([0u8; 32]),
        ),
        (
            b"ava-private:v2:key\0".as_slice(),
            b"ava-private:v2:content\0".as_slice(),
            Some([0xffu8; 32]),
        ),
        (
            b"ava-private:v2:key\0".as_slice(),
            b"ava-private:v2:content\0".as_slice(),
            Some(enc_key_as_commit),
        ),
    ];
    for (k_aad, c_aad, kc_override) in aad_cases {
        let rec = craft_v2_record(
            &master_key,
            &dek,
            &ctx,
            &make_pt(b"{}", b"aad"),
            k_aad,
            c_aad,
            kc_override,
        );
        write_private_file(&rec_path, &rec);
        assert_eq!(
            vault
                .read(&res_id, &identifier(4), &identifier(5), &identifier(6))
                .unwrap_err(),
            CustodyError::vault("Encrypted record authentication failed")
        );
    }

    // Valid AES-GCM ciphertext containing malformed/non-canonical/non-object metadata framing.
    let bad_plaintexts: Vec<Vec<u8>> = vec![
        vec![],
        vec![0, 0, 0],                                    // < 4 bytes
        vec![0xff, 0xff, 0xff, 0xff, b'{', b'}'],         // meta_len = u32::MAX
        vec![0, 0, 0, 3, b'{', b'}'],                     // meta_len = plaintext.len() - 3
        vec![0, 0, 0, 0],                                 // empty metadata slice
        make_pt(br#"{ "a" : 1 }"#, b"x"),                 // non-canonical whitespace in metadata
        make_pt(br#"{"a":1,"a":2}"#, b"x"),               // duplicate key in metadata
        make_pt(b"[]", b"x"),                             // array metadata
        make_pt(b"null", b"x"),                           // null metadata
        make_pt(b"\"str\"", b"x"),                        // string metadata
    ];
    for pt in bad_plaintexts {
        let rec = craft_v2_record(
            &master_key,
            &dek,
            &ctx,
            &pt,
            b"ava-private:v2:key\0",
            b"ava-private:v2:content\0",
            None,
        );
        write_private_file(&rec_path, &rec);
        assert!(
            vault
                .read(&res_id, &identifier(4), &identifier(5), &identifier(6))
                .unwrap_err()
                .is_vault_error(),
            "malformed decrypted plaintext len={} must fail",
            pt.len()
        );
    }

    // Structural field tampering: version tags, oversized/empty fields, invalid context values.
    let base_val = parse_unique_json(&valid_v2).unwrap();
    for bad_ver in [
        JsonValue::int_u64(0),
        JsonValue::int_u64(3),
        JsonValue::int_u64(99),
        JsonValue::Int("-1".to_string()),
        JsonValue::Float(2.0),
        JsonValue::String("1".to_string()),
        JsonValue::String("2".to_string()),
        JsonValue::Bool(true),
        JsonValue::Null,
        JsonValue::Array(vec![]),
        json_obj(vec![]),
    ] {
        let mut v = base_val.clone();
        v.as_object_mut()
            .unwrap()
            .insert("version".to_string(), bad_ver);
        write_private_file(&rec_path, &canonical_json(&v).unwrap());
        assert!(vault.receipt(&res_id).unwrap_err().is_vault_error());
    }

    for (field, bad_vals) in [
        (
            "ciphertext",
            vec![
                b64_encode(&[]),
                b64_encode(&[0u8; 19]),
                "not-base64!!!".to_string(),
            ],
        ),
        (
            "wrapNonce",
            vec![b64_encode(&[]), b64_encode(&[0u8; 11]), b64_encode(&[0u8; 13])],
        ),
        (
            "dataNonce",
            vec![b64_encode(&[]), b64_encode(&[0u8; 11]), b64_encode(&[0u8; 13])],
        ),
        (
            "wrappedKey",
            vec![b64_encode(&[]), b64_encode(&[0u8; 47]), b64_encode(&[0u8; 49])],
        ),
        (
            "keyCommitment",
            vec![b64_encode(&[]), b64_encode(&[0u8; 31]), b64_encode(&[0u8; 33])],
        ),
    ] {
        for bad in bad_vals {
            let mut v = base_val.clone();
            v.as_object_mut()
                .unwrap()
                .insert(field.to_string(), JsonValue::String(bad));
            write_private_file(&rec_path, &canonical_json(&v).unwrap());
            assert!(
                vault.receipt(&res_id).unwrap_err().is_vault_error(),
                "field {field} bad value must fail"
            );
        }
    }
    // 20- and 21-byte ciphertexts pass `receipt()`'s `>= 20` syntactic floor (min valid v2 ciphertext
    // is 4B meta_len + 2B "{}" + 16B tag = 22B) but still fail closed on `read()`.
    for short_ct_len in [20usize, 21] {
        let mut v = base_val.clone();
        v.as_object_mut().unwrap().insert(
            "ciphertext".to_string(),
            JsonValue::String(b64_encode(&vec![0u8; short_ct_len])),
        );
        write_private_file(&rec_path, &canonical_json(&v).unwrap());
        assert_eq!(
            vault
                .read(&res_id, &identifier(4), &identifier(5), &identifier(6))
                .unwrap_err(),
            CustodyError::vault("Encrypted record authentication failed")
        );
    }

    // Invalid context entries including empty, uppercase, all-zero, and 79-digit policyId.
    let mut bad_contexts = vec![
        json_obj(vec![]),
        json_obj(vec![
            ("appId", JsonValue::String(identifier(1))),
            ("caseId", JsonValue::String(identifier(2))),
            ("extra", JsonValue::int_u64(1)),
            ("materialClass", JsonValue::String(identifier(3))),
            ("policyId", JsonValue::int_u64(1)),
            ("resourceId", JsonValue::String(res_id.clone())),
        ]),
    ];
    for hex_field in ["appId", "caseId", "materialClass", "resourceId"] {
        for bad_hex in [
            "".to_string(),
            format!("0x{}", "0".repeat(64)),
            identifier(1).to_uppercase(),
            format!("0x{}", "g".repeat(64)),
        ] {
            let mut c = ctx.clone();
            c.as_object_mut()
                .unwrap()
                .insert(hex_field.to_string(), JsonValue::String(bad_hex));
            bad_contexts.push(c);
        }
    }
    for bad_pol in [
        JsonValue::Int("0".to_string()),
        JsonValue::Int("-1".to_string()),
        JsonValue::Int("9".repeat(79)),
        JsonValue::Float(1.0),
        JsonValue::String("".to_string()),
    ] {
        let mut c = ctx.clone();
        c.as_object_mut()
            .unwrap()
            .insert("policyId".to_string(), bad_pol);
        bad_contexts.push(c);
    }
    for bad_ctx in bad_contexts {
        let mut v = base_val.clone();
        v.as_object_mut()
            .unwrap()
            .insert("context".to_string(), bad_ctx);
        write_private_file(&rec_path, &canonical_json(&v).unwrap());
        assert!(vault.receipt(&res_id).unwrap_err().is_vault_error());
    }

    // Wrong resourceId inside valid record stored under res_id filename.
    let wrong_res = identifier(0x602);
    let wrong_rec = craft_v2_record(
        &master_key,
        &dek,
        &default_context(&wrong_res),
        &make_pt(b"{}", b"mismatch"),
        b"ava-private:v2:key\0",
        b"ava-private:v2:content\0",
        None,
    );
    write_private_file(&rec_path, &wrong_rec);
    assert_eq!(
        vault.receipt(&res_id).unwrap_err(),
        CustodyError::vault("Encrypted record identity mismatch")
    );

    // `build_aad` rejects non-finite floats and excessive nesting depth without panicking.
    assert!(build_aad(&json_obj(vec![("f", JsonValue::Float(f64::NAN))]), b"key").is_err());
    assert!(build_aad(
        &json_obj(vec![("f", JsonValue::Float(f64::NEG_INFINITY))]),
        b"key"
    )
    .is_err());
    let mut deep = JsonValue::int_u64(1);
    for _ in 0..135 {
        deep = JsonValue::Array(vec![deep]);
    }
    assert!(build_aad(&deep, b"key").is_err());
}

#[test]
fn json_and_vault_random_payload_fuzz() {
    let tmp = TempDir::new("fuzz-json-vault");
    let vault_dir = tmp.dir.join("vault");
    let master_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let res_id = identifier(0x701);
    let rec_path = vault_dir.join(format!("{}.json", &res_id[2..]));

    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_BABE);
    for i in 0..250 {
        let len = rng.next_usize(384);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        // Never panic on arbitrary bytes; if parse succeeds, canonical re-encode must round-trip.
        if let Ok(val) = parse_unique_json(&raw) {
            let re = canonical_json(&val).expect("parsed JSON must canonicalize");
            assert_eq!(parse_unique_json(&re).unwrap(), val, "iter={i}");
        }
        write_private_file(&rec_path, &raw);
        assert!(
            vault.receipt(&res_id).unwrap_err().is_vault_error(),
            "random vault record iter={i} must fail closed"
        );
    }
}

// ============================================================================
// 2. Backup malformed-input fuzzing, bounds & systematic bit flips
// ============================================================================

#[test]
fn backup_magic_version_truncation_trailing_and_record_count_bounds() {
    let tmp = TempDir::new("fuzz-backup-bounds");
    let key = random_bytes::<32>().unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(tmp.dir.join("vault"), &key, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let r1 = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"backup-fuzz-payload",
            &json_obj(vec![]),
            Some(&identifier(0x801)),
        )
        .unwrap();
    let archive = tmp.dir.join("fuzz.backup");
    let dest = tmp.dir.join("restored");

    create_backup(
        &vault,
        std::slice::from_ref(&r1),
        &archive,
        &backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    let valid_v1 = fs::read(&archive).unwrap();
    assert!(valid_v1.starts_with(MAGIC_V1));
    let v1_pkg = decrypt_backup_pkg(&valid_v1, &backup_key, MAGIC_V1);

    let assert_restore_fails = |bytes: &[u8], label: &str| {
        write_private_file(&archive, bytes);
        assert!(
            matches!(
                restore_backup(&tmp.root, &archive, &dest, &backup_key, &key, None, None),
                Err(CustodyError::Backup(_))
            ),
            "{label} must fail with CustodyError::Backup"
        );
        assert!(!dest.exists(), "{label} must not create destination");
        assert!(no_restore_residue(&tmp.dir), "{label} left restore residue");
    };

    // Corrupted MAGIC_V1 / MAGIC_V2 header bytes (every byte position) & invalid version tags.
    for i in 0..MAGIC_V1.len() {
        let mut bad = valid_v1.clone();
        bad[i] ^= 0x01;
        assert_restore_fails(&bad, &format!("corrupt magic byte {i}"));
    }
    for bad_magic_ver in [0x00u8, 0x03, 0x7f, 0xff] {
        let mut bad = valid_v1.clone();
        bad[19] = bad_magic_ver;
        assert_restore_fails(&bad, &format!("magic version byte 0x{bad_magic_ver:02x}"));
    }

    // Swapping MAGIC_V1 <-> MAGIC_V2 without re-encrypting breaks AAD binding.
    let mut swapped_magic = valid_v1.clone();
    swapped_magic[..20].copy_from_slice(MAGIC_V2);
    assert_restore_fails(&swapped_magic, "MAGIC_V1 ciphertext relabeled MAGIC_V2");

    // Every truncated prefix length covering empty, header, nonce, and GCM tag (0..=48).
    for len in 0..=48.min(valid_v1.len() - 1) {
        assert_restore_fails(&valid_v1[..len], &format!("truncated len={len}"));
    }

    // Trailing bytes after valid encrypted archive.
    for trailer in [b"\x00".as_slice(), b"\n", b"extra-trailing-bytes"] {
        let mut bad = valid_v1.clone();
        bad.extend_from_slice(trailer);
        assert_restore_fails(&bad, "trailing bytes");
    }

    // Authenticated empty plaintext (`{}`) under both MAGIC_V1 and MAGIC_V2.
    for magic in [MAGIC_V1, MAGIC_V2] {
        let empty_pkg = build_v1_archive(&backup_key, &json_obj(vec![]), magic);
        assert_restore_fails(&empty_pkg, "authenticated empty package");
    }

    // Magic-vs-version mismatch and profile mismatch inside authenticated package.
    let mut v1_with_ver2 = v1_pkg.clone();
    v1_with_ver2
        .as_object_mut()
        .unwrap()
        .insert("version".to_string(), JsonValue::int_u64(2));
    assert_restore_fails(
        &build_v1_archive(&backup_key, &v1_with_ver2, MAGIC_V1),
        "MAGIC_V1 with version=2",
    );

    let mut v1_with_profile = v1_pkg.clone();
    v1_with_profile
        .as_object_mut()
        .unwrap()
        .insert("profile".to_string(), json_obj(vec![]));
    assert_restore_fails(
        &build_v1_archive(&backup_key, &v1_with_profile, MAGIC_V1),
        "MAGIC_V1 with profile field",
    );

    let mut v2_with_ver1 = v1_pkg.clone();
    v2_with_ver1
        .as_object_mut()
        .unwrap()
        .insert("profile".to_string(), json_obj(vec![]));
    assert_restore_fails(
        &build_v1_archive(&backup_key, &v2_with_ver1, MAGIC_V2),
        "MAGIC_V2 with version=1",
    );

    let mut v2_with_ver3 = v2_with_ver1.clone();
    v2_with_ver3
        .as_object_mut()
        .unwrap()
        .insert("version".to_string(), JsonValue::int_u64(3));
    assert_restore_fails(
        &build_v1_archive(&backup_key, &v2_with_ver3, MAGIC_V2),
        "MAGIC_V2 with version=3",
    );

    // Authenticated package with 0 records and 129 records (> MAX_BACKUP_RECORDS) rejected by unpack.
    let empty_recs = json_obj(vec![
        ("records", JsonValue::Array(vec![])),
        ("version", JsonValue::int_u64(1)),
    ]);
    assert_restore_fails(
        &build_v1_archive(&backup_key, &empty_recs, MAGIC_V1),
        "0 records in authenticated archive",
    );

    let mut many_recs = Vec::with_capacity(MAX_BACKUP_RECORDS + 1);
    for idx in 1..=(MAX_BACKUP_RECORDS + 1) {
        let mut entry = v1_pkg.as_object().unwrap()["records"].as_array().unwrap()[0].clone();
        let rid = identifier(0x1000 + idx as u64);
        entry
            .as_object_mut()
            .unwrap()
            .get_mut("receipt")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("resourceId".to_string(), JsonValue::String(rid));
        many_recs.push(entry);
    }
    let too_many_pkg = json_obj(vec![
        ("records", JsonValue::Array(many_recs)),
        ("version", JsonValue::int_u64(1)),
    ]);
    assert_restore_fails(
        &build_v1_archive(&backup_key, &too_many_pkg, MAGIC_V1),
        "129 records in authenticated archive",
    );

    // Exact MAX_BACKUP_RECORDS (128) succeeds in create_backup + restore_backup; 129 fails create_backup.
    let mut receipts_128 = Vec::with_capacity(MAX_BACKUP_RECORDS);
    receipts_128.push(r1);
    for idx in 2..=MAX_BACKUP_RECORDS {
        receipts_128.push(
            vault
                .put(
                    &identifier(1),
                    &identifier(2),
                    JsonValue::int_u64(1),
                    &identifier(3),
                    b"x",
                    &json_obj(vec![]),
                    Some(&identifier(0x800 + idx as u64)),
                )
                .unwrap(),
        );
    }
    let archive_128 = tmp.dir.join("max-128.backup");
    create_backup(
        &vault,
        &receipts_128,
        &archive_128,
        &backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    let restored_128 = restore_backup(
        &tmp.root,
        &archive_128,
        &dest,
        &backup_key,
        &key,
        None,
        None,
    )
    .unwrap();
    assert_eq!(restored_128.len(), MAX_BACKUP_RECORDS);

    let r129 = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"y",
            &json_obj(vec![]),
            Some(&identifier(0x800 + (MAX_BACKUP_RECORDS + 1) as u64)),
        )
        .unwrap();
    let mut receipts_129 = receipts_128;
    receipts_129.push(r129);
    let archive_129 = tmp.dir.join("max-129.backup");
    assert_eq!(
        create_backup(
            &vault,
            &receipts_129,
            &archive_129,
            &backup_key,
            &identifier(4),
            &identifier(5),
            &identifier(6),
        )
        .unwrap_err(),
        CustodyError::backup("Provide a bounded nonempty receipt list")
    );
    assert!(!archive_129.exists());

    // Exact MAX_BACKUP_BYTES (32 MiB) sparse file with MAGIC_V1 header fails closed (no panic),
    // and MAX_BACKUP_BYTES + 1 is rejected with the size-limit error.
    let exact_32m = tmp.dir.join("exact-32m.backup");
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&exact_32m)
        .unwrap();
    f.write_all(MAGIC_V1).unwrap();
    f.set_len(MAX_BACKUP_BYTES as u64).unwrap();
    drop(f);
    fs::set_permissions(&exact_32m, fs::Permissions::from_mode(0o600)).unwrap();
    let dest_32m = tmp.dir.join("dest-32m");
    assert!(matches!(
        restore_backup(&tmp.root, &exact_32m, &dest_32m, &backup_key, &key, None, None),
        Err(CustodyError::Backup(_))
    ));
    assert!(!dest_32m.exists());
    assert!(no_restore_residue(&tmp.dir));

    let over_32m = tmp.dir.join("over-32m.backup");
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&over_32m)
        .unwrap();
    f.write_all(MAGIC_V1).unwrap();
    f.set_len((MAX_BACKUP_BYTES + 1) as u64).unwrap();
    drop(f);
    fs::set_permissions(&over_32m, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        restore_backup(&tmp.root, &over_32m, &dest_32m, &backup_key, &key, None, None).unwrap_err(),
        CustodyError::backup("Backup material exceeds its size limit")
    );
    assert!(!dest_32m.exists());
    assert!(no_restore_residue(&tmp.dir));
}

#[test]
fn backup_systematic_single_bit_flips_v1_and_v2() {
    let tmp = TempDir::new("fuzz-backup-bitflips");
    let k1_path = tmp.write_key("k1.key");
    let k2_path = tmp.write_key("k2.key");
    let k1: [u8; 32] = fs::read(&k1_path).unwrap().try_into().unwrap();
    let k2: [u8; 32] = fs::read(&k2_path).unwrap().try_into().unwrap();
    let backup_key = random_bytes::<32>().unwrap();
    let vault_dir = tmp.dir.join("vault");
    let vault = Vault::new(&vault_dir, &k1, Box::new(|_, _, _, _| Ok(true))).unwrap();
    let r1 = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"bitflip-check",
            &json_obj(vec![]),
            Some(&identifier(0x901)),
        )
        .unwrap();

    let v1_archive = tmp.dir.join("v1.backup");
    create_backup(
        &vault,
        std::slice::from_ref(&r1),
        &v1_archive,
        &backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    let v1_bytes = fs::read(&v1_archive).unwrap();
    assert!(v1_bytes.starts_with(MAGIC_V1));

    // Rotate to produce a genuine MAGIC_V2 archive.
    let prep = prepare_rotation(
        &tmp.root,
        &vault_dir,
        &k2_path,
        &JsonValue::Array(vec![r1.clone()]),
        Some(CredentialSource::MasterKeyFile(&k1_path)),
    )
    .unwrap();
    activate_rotation(
        &tmp.root,
        &vault_dir,
        prep.as_object().unwrap()["generationId"].as_str().unwrap(),
    )
    .unwrap();
    let sel = vault_dir.join(SELECTOR);
    let rot_vault = open_vault(
        &tmp.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel)),
    )
    .unwrap();
    let v2_archive = tmp.dir.join("v2.backup");
    create_backup(
        &rot_vault,
        std::slice::from_ref(&r1),
        &v2_archive,
        &backup_key,
        &identifier(4),
        &identifier(5),
        &identifier(6),
    )
    .unwrap();
    let v2_bytes = fs::read(&v2_archive).unwrap();
    assert!(v2_bytes.starts_with(MAGIC_V2));

    let dest = tmp.dir.join("restored");
    let target = tmp.dir.join("flipped.backup");

    // Flip full magic/header/nonce/leading-ciphertext/tag bytes plus ~32 sampled interior
    // ciphertext offsets across v1 and v2 archives (and all 8 bits on v1 boundary bytes).
    let sample_offsets = |len: usize| -> Vec<usize> {
        let head_end = 48.min(len);
        let tail_start = len.saturating_sub(16);
        let mut offsets: Vec<usize> = (0..head_end).collect();
        if head_end < tail_start {
            let step = ((tail_start - head_end) / 32).max(1);
            offsets.extend((head_end..tail_start).step_by(step));
        }
        offsets.extend(tail_start.max(head_end)..len);
        offsets
    };
    for idx in sample_offsets(v1_bytes.len()) {
        let mut flipped = v1_bytes.clone();
        flipped[idx] ^= 0x01;
        write_private_file(&target, &flipped);
        assert!(
            matches!(
                restore_backup(&tmp.root, &target, &dest, &backup_key, &k1, None, None),
                Err(CustodyError::Backup(_))
            ),
            "v1 bitflip at byte {idx}/{} must fail",
            v1_bytes.len()
        );
    }
    for idx in [0usize, 19, 20, 31, 32, v1_bytes.len() - 16, v1_bytes.len() - 1] {
        for bit in 0..8 {
            let mut flipped = v1_bytes.clone();
            flipped[idx] ^= 1u8 << bit;
            write_private_file(&target, &flipped);
            assert!(matches!(
                restore_backup(&tmp.root, &target, &dest, &backup_key, &k1, None, None),
                Err(CustodyError::Backup(_))
            ));
        }
    }

    for idx in sample_offsets(v2_bytes.len()) {
        let mut flipped = v2_bytes.clone();
        flipped[idx] ^= 0x01;
        write_private_file(&target, &flipped);
        assert!(
            matches!(
                restore_backup(
                    &tmp.root,
                    &target,
                    &dest,
                    &backup_key,
                    &k2,
                    Some(&k2_path),
                    None
                ),
                Err(CustodyError::Backup(_))
            ),
            "v2 bitflip at byte {idx}/{} must fail",
            v2_bytes.len()
        );
    }

    // 150 fixed-seed PRNG mutations across both archives.
    let mut rng = XorShift64::new(0x1357_2468_9ACE_BDF0);
    for iter in 0..75 {
        let m1 = rng.mutate_bytes(&v1_bytes);
        if m1 != v1_bytes {
            write_private_file(&target, &m1);
            assert!(
                restore_backup(&tmp.root, &target, &dest, &backup_key, &k1, None, None).is_err(),
                "v1 mutation iter={iter}"
            );
        }
        let m2 = rng.mutate_bytes(&v2_bytes);
        if m2 != v2_bytes {
            write_private_file(&target, &m2);
            assert!(
                restore_backup(
                    &tmp.root,
                    &target,
                    &dest,
                    &backup_key,
                    &k2,
                    Some(&k2_path),
                    None
                )
                .is_err(),
                "v2 mutation iter={iter}"
            );
        }
    }
    assert!(!dest.exists());
    assert!(no_restore_residue(&tmp.dir));
}

// ============================================================================
// 3. Transfer (X25519 + ML-KEM-768) malformed-input fuzzing & v1 gating
// ============================================================================

#[test]
fn transfer_malformed_envelopes_kem_and_recipient_binding_fuzz() {
    let sender = TempDir::new("fuzz-tx-sender");
    let recipient = TempDir::new("fuzz-tx-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault = Vault::new(
        sender.dir.join("vault"),
        &master_key,
        Box::new(|_, _, _, _| Ok(true)),
    )
    .unwrap();

    let key_a = recipient.dir.join("recip-a.json");
    let pub_a = generate_recipient_key(&recipient.root, &key_a).unwrap();
    let key_b = recipient.dir.join("recip-b.json");
    let pub_b = generate_recipient_key(&recipient.root, &key_b).unwrap();

    let receipt = vault
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"transfer-fuzz-payload",
            &json_obj(vec![]),
            Some(&identifier(0xA01)),
        )
        .unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let sealed = vault
        .seal_transfer(
            res_id,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_a,
        )
        .unwrap();
    let sealed_bytes = canonical_json(&sealed).unwrap();

    // Wrong recipient and forged recipientKeyId transcript binding.
    assert_eq!(
        open_transfer(&recipient.root, &key_b, &sealed, true)
            .unwrap_err()
            .to_string(),
        "Transfer recipient key mismatch"
    );
    let mut rebound = sealed.clone();
    rebound.as_object_mut().unwrap().insert(
        "recipientKeyId".to_string(),
        pub_b.as_object().unwrap()["recipientKeyId"].clone(),
    );
    assert_eq!(
        open_transfer(&recipient.root, &key_b, &rebound, true)
            .unwrap_err()
            .to_string(),
        "Transfer authentication failed"
    );

    // Truncated/extended/empty KEM ciphertext, ephemeral X25519 pk, nonce, wrapped DEK, oversized envelope.
    for (field, valid_len) in [
        ("mlkem768CiphertextBase64", MLKEM768_CT_BYTES),
        ("x25519EphemeralPublicKeyBase64", X25519_KEY_BYTES),
        ("wrapNonceBase64", 12),
        ("wrappedContentKeyBase64", 48),
    ] {
        for bad_len in [0usize, valid_len - 1, valid_len + 1] {
            let mut b = sealed.clone();
            b.as_object_mut().unwrap().insert(
                field.to_string(),
                JsonValue::String(b64_encode(&vec![0x42u8; bad_len])),
            );
            assert!(
                open_transfer(&recipient.root, &key_a, &b, true).is_err(),
                "field {field} len={bad_len} must fail"
            );
        }
    }
    let mut oversized_env = sealed.clone();
    oversized_env.as_object_mut().unwrap().insert(
        "envelopeBase64".to_string(),
        JsonValue::String(b64_encode(&vec![b'x'; MAX_RECORD_BYTES + 1])),
    );
    assert!(open_transfer(&recipient.root, &key_a, &oversized_env, true).is_err());

    // FIPS 203 implicit rejection: random / all-zero / all-0xff / bit-flipped ML-KEM-768 ciphertexts.
    let mut rng = XorShift64::new(0x0F1E_2D3C_4B5A_6978);
    let orig_ct = b64_decode(
        sealed.as_object().unwrap()["mlkem768CiphertextBase64"]
            .as_str()
            .unwrap(),
        Some(MLKEM768_CT_BYTES),
        None,
    )
    .unwrap();
    for fixed in [vec![0u8; MLKEM768_CT_BYTES], vec![0xffu8; MLKEM768_CT_BYTES]] {
        let mut b = sealed.clone();
        b.as_object_mut().unwrap().insert(
            "mlkem768CiphertextBase64".to_string(),
            JsonValue::String(b64_encode(&fixed)),
        );
        assert_eq!(
            open_transfer(&recipient.root, &key_a, &b, true)
                .unwrap_err()
                .to_string(),
            "Transfer authentication failed"
        );
    }
    for iter in 0..100 {
        let mut ct = orig_ct.clone();
        if iter % 2 == 0 {
            let idx = rng.next_usize(ct.len());
            ct[idx] ^= 1u8 << rng.next_usize(8);
        } else {
            rng.fill_bytes(&mut ct);
        }
        let mut b = sealed.clone();
        b.as_object_mut().unwrap().insert(
            "mlkem768CiphertextBase64".to_string(),
            JsonValue::String(b64_encode(&ct)),
        );
        assert_eq!(
            open_transfer(&recipient.root, &key_a, &b, true)
                .unwrap_err()
                .to_string(),
            "Transfer authentication failed",
            "corrupted ML-KEM ct iter={iter}"
        );
    }

    // Mutate recipient public keys (random ML-KEM EK bytes + recomputed keyId, bad lengths, bad base64).
    let valid_x_b64 = pub_a.as_object().unwrap()["x25519PublicKeyBase64"]
        .as_str()
        .unwrap()
        .to_string();
    let valid_mlkem_b64 = pub_a.as_object().unwrap()["mlkem768PublicKeyBase64"]
        .as_str()
        .unwrap()
        .to_string();
    for bad_ek_len in [0usize, MLKEM768_EK_BYTES - 1, MLKEM768_EK_BYTES + 1] {
        let ek_b64 = b64_encode(&vec![0x11u8; bad_ek_len]);
        let kid = compute_pub_key_id(&valid_x_b64, &ek_b64);
        let pk = json_obj(vec![
            ("mlkem768PublicKeyBase64", JsonValue::String(ek_b64)),
            ("recipientKeyId", JsonValue::String(kid)),
            ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
            ("version", JsonValue::int_u64(TRANSFER_VERSION)),
            (
                "x25519PublicKeyBase64",
                JsonValue::String(valid_x_b64.clone()),
            ),
        ]);
        assert!(validate_recipient_public_key(&pk).is_err());
    }
    for _ in 0..150 {
        let mut ek = vec![0u8; MLKEM768_EK_BYTES];
        rng.fill_bytes(&mut ek);
        let ek_b64 = b64_encode(&ek);
        let mut xpk = [0u8; X25519_KEY_BYTES];
        rng.fill_bytes(&mut xpk);
        let x_b64 = b64_encode(&xpk);
        let kid = compute_pub_key_id(&x_b64, &ek_b64);
        let pk = json_obj(vec![
            ("mlkem768PublicKeyBase64", JsonValue::String(ek_b64)),
            ("recipientKeyId", JsonValue::String(kid)),
            ("suite", JsonValue::String(TRANSFER_SUITE.to_string())),
            ("version", JsonValue::int_u64(TRANSFER_VERSION)),
            ("x25519PublicKeyBase64", JsonValue::String(x_b64)),
        ]);
        // Random EKs overwhelmingly contain coeffs >= 3329; must never panic regardless.
        let _ = validate_recipient_public_key(&pk);
    }
    // Bad recipientKeyId / missing padding on public key.
    let mut bad_kid = pub_a.clone();
    bad_kid
        .as_object_mut()
        .unwrap()
        .insert("recipientKeyId".to_string(), JsonValue::String(identifier(9)));
    assert!(validate_recipient_public_key(&bad_kid).is_err());
    let mut bad_ek_pad = pub_a;
    bad_ek_pad.as_object_mut().unwrap().insert(
        "mlkem768PublicKeyBase64".to_string(),
        JsonValue::String(valid_mlkem_b64.trim_end_matches('=').to_string()),
    );
    assert!(validate_recipient_public_key(&bad_ek_pad).is_err());

    // Random mutations on serialized sealed bundle JSON.
    for iter in 0..150 {
        let mutated = rng.mutate_bytes(&sealed_bytes);
        if mutated == sealed_bytes {
            continue;
        }
        if let Ok(parsed) = parse_unique_json(&mutated) {
            assert!(
                open_transfer(&recipient.root, &key_a, &parsed, true).is_err(),
                "mutated transfer bundle iter={iter} must fail"
            );
        }
    }

    // Mutated, truncated, duplicate-key, and garbage recipient private key files.
    let key_orig = fs::read(&key_a).unwrap();
    let bad_key_path = recipient.dir.join("mut-key.json");
    let key_dup = std::str::from_utf8(&key_orig)
        .unwrap()
        .replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
    write_private_file(&bad_key_path, key_dup.as_bytes());
    assert!(open_transfer(&recipient.root, &bad_key_path, &sealed, true).is_err());

    let mut all_zero_x = parse_unique_json(&key_orig).unwrap();
    all_zero_x.as_object_mut().unwrap().insert(
        "x25519SecretKeyBase64".to_string(),
        JsonValue::String(b64_encode(&[0u8; 32])),
    );
    write_private_file(&bad_key_path, &canonical_json(&all_zero_x).unwrap());
    assert!(open_transfer(&recipient.root, &bad_key_path, &sealed, true).is_err());

    for iter in 0..80 {
        let mutated = rng.mutate_bytes(&key_orig);
        if mutated == key_orig {
            continue;
        }
        write_private_file(&bad_key_path, &mutated);
        let res = open_transfer(&recipient.root, &bad_key_path, &sealed, true);
        if res.is_ok() {
            // Confirm `Ok` happens ONLY when a mutation touches non-public FIPS 203 implicit-rejection
            // bytes `z` (mlkem768SeedBase64[32..64]) and/or RFC 7748 clamped bits of x25519SecretKeyBase64.
            let orig_json = parse_unique_json(&key_orig).unwrap();
            let mut_json = parse_unique_json(&mutated).unwrap();
            let orig_obj = orig_json.as_object().unwrap();
            let mut_obj = mut_json.as_object().unwrap();
            assert_eq!(orig_obj["recipientKeyId"], mut_obj["recipientKeyId"]);
            assert_eq!(orig_obj["suite"], mut_obj["suite"]);
            assert_eq!(orig_obj["version"], mut_obj["version"]);

            let s_orig = b64_decode(
                orig_obj["mlkem768SeedBase64"].as_str().unwrap(),
                Some(64),
                None,
            )
            .unwrap();
            let s_mut = b64_decode(
                mut_obj["mlkem768SeedBase64"].as_str().unwrap(),
                Some(64),
                None,
            )
            .unwrap();
            assert_eq!(
                &s_orig[..32],
                &s_mut[..32],
                "mutation to FIPS 203 seed `d` (bytes 0..32) must never succeed (iter={iter})"
            );

            let x_orig = b64_decode(
                orig_obj["x25519SecretKeyBase64"].as_str().unwrap(),
                Some(32),
                None,
            )
            .unwrap();
            let x_mut = b64_decode(
                mut_obj["x25519SecretKeyBase64"].as_str().unwrap(),
                Some(32),
                None,
            )
            .unwrap();
            for (idx, (&a, &b)) in x_orig.iter().zip(x_mut.iter()).enumerate() {
                let xor = a ^ b;
                let allowed_mask = match idx {
                    0 => 0x07u8,
                    31 => 0xc0u8,
                    _ => 0x00u8,
                };
                assert_eq!(
                    xor & !allowed_mask,
                    0,
                    "unexpected non-clamped x25519 keyfile mutation accepted at iter={iter} byte={idx} xor=0x{xor:02x}"
                );
            }
            assert!(
                s_orig[32..] != s_mut[32..] || x_orig != x_mut,
                "expected z or clamped x25519 diff at iter={iter}"
            );
            // Even with mutated `z`, a corrupted ML-KEM ciphertext must still fail authentication.
            let mut bad_ct = orig_ct.clone();
            bad_ct[0] ^= 0x01;
            let mut bad_bundle = sealed.clone();
            bad_bundle.as_object_mut().unwrap().insert(
                "mlkem768CiphertextBase64".to_string(),
                JsonValue::String(b64_encode(&bad_ct)),
            );
            assert_eq!(
                open_transfer(&recipient.root, &bad_key_path, &bad_bundle, true)
                    .unwrap_err()
                    .to_string(),
                "Transfer authentication failed"
            );
        }
    }
}

#[test]
fn transfer_v1_vault_in_transfer_gating_and_tampering() {
    let sender = TempDir::new("fuzz-tx-v1-sender");
    let recipient = TempDir::new("fuzz-tx-v1-recip");
    let master_key = random_bytes::<32>().unwrap();
    let vault_dir = sender.dir.join("vault");
    let vault = Vault::new(&vault_dir, &master_key, Box::new(|_, _, _, _| Ok(true))).unwrap();

    let key_path = recipient.dir.join("recip.json");
    let pub_key = generate_recipient_key(&recipient.root, &key_path).unwrap();

    let v1_res = identifier(0xB01);
    let v1_payload = b"legacy-v1-in-transfer-gating";
    let v1_meta = json_obj(vec![("v", JsonValue::int_u64(1))]);
    let v1_receipt = write_legacy_v1_record(
        &vault_dir,
        &master_key,
        &identifier(1),
        &identifier(2),
        JsonValue::int_u64(2), // non-default policyId
        &identifier(3),
        &v1_res,
        v1_payload,
        &v1_meta,
    );

    let sealed_v1 = vault
        .seal_transfer(
            &v1_res,
            &identifier(4),
            &identifier(5),
            &identifier(6),
            None,
            None,
            &pub_key,
        )
        .unwrap();

    // Policy check + legacy v1 gating check before touching recipient private key.
    let absent_key = recipient.dir.join("absent.json");
    assert_eq!(
        open_transfer_with_options(&recipient.root, &absent_key, &sealed_v1, false, false)
            .unwrap_err()
            .to_string(),
        "Legacy vault v1 transfer requires explicit opt-in"
    );
    assert!(open_transfer_with_options(&recipient.root, &key_path, &sealed_v1, true, true).is_err());

    let (got_r, got_p, got_m) =
        open_transfer_with_options(&recipient.root, &key_path, &sealed_v1, false, true).unwrap();
    assert_eq!(got_r, v1_receipt);
    assert_eq!(&*got_p, v1_payload);
    assert_eq!(got_m, v1_meta);

    // Mutated v1 fields inside bundle (with recomputed ciphertextHash) still fail at gate when
    // allow_legacy_v1 = false, and fail authentication when allow_legacy_v1 = true.
    let env_orig = b64_decode(
        sealed_v1.as_object().unwrap()["envelopeBase64"]
            .as_str()
            .unwrap(),
        None,
        None,
    )
    .unwrap();
    let env_val = parse_unique_json(&env_orig).unwrap();
    for field in ["ciphertext", "wrappedKey", "wrapNonce", "dataNonce"] {
        let mut bad_env = env_val.clone();
        let mut raw = b64_decode(
            bad_env.as_object().unwrap()[field].as_str().unwrap(),
            None,
            None,
        )
        .unwrap();
        raw[0] ^= 0x80;
        bad_env
            .as_object_mut()
            .unwrap()
            .insert(field.to_string(), JsonValue::String(b64_encode(&raw)));
        let bad_env_bytes = canonical_json(&bad_env).unwrap();

        let mut bad_bundle = sealed_v1.clone();
        bad_bundle.as_object_mut().unwrap().insert(
            "envelopeBase64".to_string(),
            JsonValue::String(b64_encode(&bad_env_bytes)),
        );
        bad_bundle
            .as_object_mut()
            .unwrap()
            .get_mut("receipt")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "ciphertextHash".to_string(),
                JsonValue::String(sha256_hex_0x(&bad_env_bytes)),
            );

        assert_eq!(
            open_transfer_with_options(&recipient.root, &absent_key, &bad_bundle, false, false)
                .unwrap_err()
                .to_string(),
            "Legacy vault v1 transfer requires explicit opt-in",
            "v1 tamper on {field} with allow_legacy_v1=false"
        );
        assert_eq!(
            open_transfer_with_options(&recipient.root, &key_path, &bad_bundle, false, true)
                .unwrap_err()
                .to_string(),
            "Transfer authentication failed",
            "v1 tamper on {field} with allow_legacy_v1=true"
        );
    }
}

// ============================================================================
// 4. Credentials duplicate JSON, invalid base64/lengths, corrupt meta & rollback
// ============================================================================

#[test]
fn credentials_malformed_json_keys_metadata_and_rollback_safety() {
    let tmp = TempDir::new("fuzz-creds");
    let vault_dir = tmp.dir.join("vault");
    let k1 = tmp.write_key("k1");
    let k2 = tmp.write_key("k2");
    let k3 = tmp.write_key("k3");

    // Invalid key file lengths rejected for open_vault, prepare_rotation, and install_portable_profile.
    for bad_len in [0usize, 1, 31, 33, 64] {
        let bad_key = tmp.write_key_bytes(&format!("bad-{bad_len}"), &vec![0x55u8; bad_len]);
        assert!(open_vault(
            &tmp.root,
            &vault_dir,
            Box::new(|_, _, _, _| Ok(true)),
            Some(CredentialSource::MasterKeyFile(&bad_key)),
        )
        .is_err());
    }

    // Set up valid k1 -> k2 -> k3 rotated vault.
    let v1 = open_vault(
        &tmp.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::MasterKeyFile(&k1)),
    )
    .unwrap();
    let r1 = v1
        .put(
            &identifier(1),
            &identifier(2),
            JsonValue::int_u64(1),
            &identifier(3),
            b"gen1",
            &json_obj(vec![]),
            Some(&identifier(0xC01)),
        )
        .unwrap();

    // Bad newMasterKeyFile length rejected without creating .ava-credentials.
    let bad_new = tmp.write_key_bytes("bad-new-31", &[0x77u8; 31]);
    assert!(prepare_rotation(
        &tmp.root,
        &vault_dir,
        &bad_new,
        &JsonValue::Array(vec![r1.clone()]),
        Some(CredentialSource::MasterKeyFile(&k1)),
    )
    .is_err());
    assert!(!vault_dir.join(GENERATIONS).exists());

    let p1 = prepare_rotation(
        &tmp.root,
        &vault_dir,
        &k2,
        &JsonValue::Array(vec![r1.clone()]),
        Some(CredentialSource::MasterKeyFile(&k1)),
    )
    .unwrap();
    let g1 = p1.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();
    activate_rotation(&tmp.root, &vault_dir, &g1).unwrap();

    let sel_path = vault_dir.join(SELECTOR);
    let v2 = open_vault(
        &tmp.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel_path)),
    )
    .unwrap();
    let portable_g1 = portable_profile(&v2, true).unwrap().unwrap();

    let p2 = prepare_rotation(
        &tmp.root,
        &vault_dir,
        &k3,
        &JsonValue::Array(vec![r1]),
        Some(CredentialSource::CredentialProfileFile(&sel_path)),
    )
    .unwrap();
    let g2 = p2.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap()
        .to_string();
    activate_rotation(&tmp.root, &vault_dir, &g2).unwrap();

    let sel_orig = fs::read(&sel_path).unwrap();
    let gen_path = vault_dir.join(GENERATIONS).join(&g2).join("generation.json");
    let gen_orig = fs::read(&gen_path).unwrap();
    let gen_val = parse_unique_json(&gen_orig).unwrap();
    let managed_path = vault_dir.join(MANAGED);

    // Rotation rollback safety: re-activating g1 or installing older portable_g1 onto g2 vault fails.
    assert!(activate_rotation(&tmp.root, &vault_dir, &g1).is_err());
    assert_eq!(fs::read(&sel_path).unwrap(), sel_orig);
    assert!(install_portable_profile(&tmp.root, &vault_dir, &portable_g1, &k2).is_err());
    assert_eq!(fs::read(&sel_path).unwrap(), sel_orig);

    // Duplicate JSON fields (including unicode-escaped duplicates) in selector & generation.json.
    let sel_str = std::str::from_utf8(&sel_orig).unwrap();
    for bad_sel in [
        sel_str.replacen("\"version\":1", "\"version\":1,\"version\":1", 1),
        sel_str.replacen("\"version\":1", "\"\\u0076ersion\":1,\"version\":1", 1),
        format!("{sel_str}\n"),
        "a".repeat(4097),
    ] {
        write_private_file(&sel_path, bad_sel.as_bytes());
        assert!(open_vault(
            &tmp.root,
            &vault_dir,
            Box::new(|_, _, _, _| Ok(true)),
            Some(CredentialSource::CredentialProfileFile(&sel_path)),
        )
        .is_err());
        assert!(inspect_credentials(&tmp.root, &vault_dir).is_err());
    }
    write_private_file(&sel_path, &sel_orig);

    // Corrupt managed marker rejected.
    for bad_marker in [b"".as_slice(), b"ava-custody-managed:v2\n", &[b'x'; 65]] {
        write_private_file(&managed_path, bad_marker);
        assert!(inspect_credentials(&tmp.root, &vault_dir).is_err());
    }
    write_private_file(&managed_path, MARKER);

    // Corrupt generation.json: duplicate keys, invalid base64/lengths, bad activeKeyFile, bad keyIds.
    let gen_str = std::str::from_utf8(&gen_orig).unwrap();
    write_private_file(
        &gen_path,
        gen_str
            .replacen("\"version\":1", "\"version\":1,\"\\u0076ersion\":1", 1)
            .as_bytes(),
    );
    assert!(open_vault(
        &tmp.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel_path)),
    )
    .is_err());

    let orig_sh = gen_val.as_object().unwrap()["sealedHistory"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_nonce = gen_val.as_object().unwrap()["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_gen_mutations: Vec<(&str, JsonValue)> = vec![
        ("nonce", JsonValue::String(b64_encode(&[0u8; 11]))),
        ("nonce", JsonValue::String(b64_encode(&[0u8; 13]))),
        ("nonce", JsonValue::String(format!("{orig_nonce}="))),
        ("nonce", JsonValue::String("!!!!!!!!!!!!!!!!".to_string())),
        ("sealedHistory", JsonValue::String(b64_encode(&[]))),
        ("sealedHistory", JsonValue::String(b64_encode(&[0u8; 79]))),
        ("sealedHistory", JsonValue::String(b64_encode(&[0u8; 81]))),
        (
            "sealedHistory",
            JsonValue::String(orig_sh.trim_end_matches('=').to_string()),
        ),
        ("activeKeyFile", JsonValue::String("../k3".to_string())),
        ("activeKeyFile", JsonValue::String("/etc/passwd".to_string())),
        ("activeKeyFile", JsonValue::String("k3\0bad".to_string())),
        ("generationId", JsonValue::String(g2.to_uppercase())),
        ("generationId", JsonValue::String("a".repeat(32))),
        ("manifestHash", JsonValue::String("0".repeat(63))),
        ("keyIds", JsonValue::Array(vec![])),
        (
            "keyIds",
            JsonValue::Array(vec![JsonValue::String(sha256_hex(&fs::read(&k3).unwrap())); 33]),
        ),
        ("version", JsonValue::int_u64(2)),
        ("version", JsonValue::String("1".to_string())),
    ];
    let v3 = open_vault(
        &tmp.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel_path)),
    );
    write_private_file(&gen_path, &gen_orig);
    assert!(v3.is_err()); // was corrupted when opened above
    let v3 = open_vault(
        &tmp.root,
        &vault_dir,
        Box::new(|_, _, _, _| Ok(true)),
        Some(CredentialSource::CredentialProfileFile(&sel_path)),
    )
    .unwrap();
    for (field, bad_val) in bad_gen_mutations {
        write_private_file(&gen_path, &gen_orig);
        let mut p = portable_g1.clone();
        p.as_object_mut()
            .unwrap()
            .insert(field.to_string(), bad_val.clone());
        assert!(
            authenticate_portable_profile(&p, &v3, false).is_err(),
            "portable field {field} must fail auth"
        );
        let mut g = gen_val.clone();
        g.as_object_mut()
            .unwrap()
            .insert(field.to_string(), bad_val);
        write_private_file(&gen_path, &canonical_json(&g).unwrap());
        assert!(
            open_vault(
                &tmp.root,
                &vault_dir,
                Box::new(|_, _, _, _| Ok(true)),
                Some(CredentialSource::CredentialProfileFile(&sel_path)),
            )
            .is_err(),
            "generation.json field {field} must fail open"
        );
    }
    write_private_file(&gen_path, &gen_orig);

    // 100 fixed-seed PRNG mutations on selector and generation.json.
    let mut rng = XorShift64::new(0x55AA_1122_3344_7788);
    for iter in 0..50 {
        let m_sel = rng.mutate_bytes(&sel_orig);
        if m_sel != sel_orig {
            write_private_file(&sel_path, &m_sel);
            assert!(
                inspect_credentials(&tmp.root, &vault_dir).is_err(),
                "mutated selector iter={iter}"
            );
        }
        write_private_file(&sel_path, &sel_orig);
        let m_gen = rng.mutate_bytes(&gen_orig);
        if m_gen != gen_orig {
            write_private_file(&gen_path, &m_gen);
            assert!(
                inspect_credentials(&tmp.root, &vault_dir).is_err(),
                "mutated generation.json iter={iter}"
            );
        }
        write_private_file(&gen_path, &gen_orig);
    }

    // Corrupt PreManaged staged directory cannot be hijacked by install_portable_profile.
    let dest = tmp.dir.join("partial-install");
    let g1_id = portable_g1.as_object().unwrap()["generationId"]
        .as_str()
        .unwrap();
    let staged_dir = dest.join(GENERATIONS).join(g1_id);
    fs::create_dir_all(&staged_dir).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(dest.join(GENERATIONS), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&staged_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut forged_gen = portable_g1.as_object().unwrap().clone();
    forged_gen.insert("activeKeyFile".to_string(), JsonValue::String("k2".to_string()));
    let mut forged_bytes = canonical_json(&JsonValue::Object(forged_gen)).unwrap();
    forged_bytes.push(b'\n'); // non-canonical
    write_private_file(&staged_dir.join("generation.json"), &forged_bytes);
    assert!(install_portable_profile(&tmp.root, &dest, &portable_g1, &k2).is_err());
    assert!(!dest.join(SELECTOR).exists());
    assert!(!dest.join(MANAGED).exists());
}

// ============================================================================
// 5. Worker JSON-RPC framing & ava-custody / ava-evidence CLI adversarial tests
// ============================================================================

#[test]
fn worker_json_rpc_framing_malformed_nested_oversized_control_and_fuzz() {
    let handler = |req: &BTreeMap<String, JsonValue>| {
        if req.get("sentinel") == Some(&JsonValue::Bool(true)) {
            Ok(JsonValue::int_u64(42))
        } else {
            Err(RequestError)
        }
    };

    // Deeply nested arrays/objects, empty line, primitives, escaped duplicate keys, NUL/control bytes, invalid UTF-8.
    let mut bad_frames: Vec<Vec<u8>> = vec![
        b"\n".to_vec(),
        b"   \t\n".to_vec(),
        b"null\n".to_vec(),
        b"true\n".to_vec(),
        b"false\n".to_vec(),
        b"0\n".to_vec(),
        b"1.5\n".to_vec(),
        b"\"str\"\n".to_vec(),
        b"[]\n".to_vec(),
        b"{\"\\u006fperation\":\"check\",\"operation\":\"check\"}\n".to_vec(),
        b"{\"operation\":\"unknown\"}\n".to_vec(),
        b"{\"operation\":\"check\",\"vaultPath\":\"v\\u0000x\",\"masterKeyFile\":\"k\"}\n".to_vec(),
        b"\xff\xfe\xfd\n".to_vec(),
        b"\xc3\n".to_vec(),
        b"\xc0\xaf\n".to_vec(),
        b"\xed\xa0\x80\n".to_vec(),
        [&b"[".repeat(129)[..], &b"]".repeat(129)[..], b"\n"].concat(),
        [&b"[".repeat(2000)[..], &b"]".repeat(2000)[..], b"\n"].concat(),
        [&b"{\"a\":".repeat(129)[..], b"1", &b"}".repeat(129)[..], b"\n"].concat(),
        [&b"{\"a\":".repeat(1500)[..], b"1", &b"}".repeat(1500)[..], b"\n"].concat(),
    ];
    for ctrl in 0x00u8..=0x1fu8 {
        if ctrl == b'\n' || ctrl == b'\r' {
            continue;
        }
        bad_frames.push(vec![b'{', b'"', b'k', b'"', b':', b'"', ctrl, b'"', b'}', b'\n']);
    }

    // 500 fixed-seed mutated frames (newlines stripped so worker stays synchronized).
    let mut rng = XorShift64::new(0x9876_5432_10FE_DCBA);
    let seed_frame = br#"{"operation":"check","vaultPath":"v","masterKeyFile":"k"}"#;
    for _ in 0..500 {
        let mut frame = rng.mutate_bytes(seed_frame);
        frame.retain(|&b| b != b'\n' && b != b'\r');
        frame.push(b'\n');
        bad_frames.push(frame);
    }

    let expected_bad_count = bad_frames.len();
    let mut stream = Vec::new();
    for f in &bad_frames {
        stream.extend_from_slice(f);
    }
    stream.extend_from_slice(b"{\"sentinel\":true}\n");

    let mut stdout = Vec::new();
    let rc = run_worker(stream.as_slice(), &mut stdout, handler);
    assert_eq!(rc, 0);
    let mut expected_out = b"{\"ok\":false}\n".repeat(expected_bad_count);
    expected_out.extend_from_slice(b"{\"ok\":true,\"result\":42}\n");
    assert_eq!(stdout, expected_out);

    // Exact MAX_WIRE_BYTES JSON frame + '\n' is processed safely; +1 byte exits 1 silently.
    let prefix = b"{\"pad\":\"";
    let suffix = b"\"}\n";
    let mut exact = Vec::with_capacity(MAX_WIRE_BYTES + 1);
    exact.extend_from_slice(prefix);
    exact.resize(MAX_WIRE_BYTES + 1 - suffix.len(), b'p');
    exact.extend_from_slice(suffix);
    assert_eq!(exact.len(), MAX_WIRE_BYTES + 1);
    let mut stdout = Vec::new();
    assert_eq!(run_worker(exact.as_slice(), &mut stdout, handler), 0);
    assert_eq!(stdout, b"{\"ok\":false}\n");

    let mut over = Vec::with_capacity(MAX_WIRE_BYTES + 2);
    over.extend_from_slice(prefix);
    over.resize(MAX_WIRE_BYTES + 2 - suffix.len(), b'p');
    over.extend_from_slice(suffix);
    assert_eq!(over.len(), MAX_WIRE_BYTES + 2);
    let mut stdout = Vec::new();
    assert_eq!(run_worker(over.as_slice(), &mut stdout, handler), 1);
    assert!(stdout.is_empty());

    // One-shot stdio runner rejects malformed/nested/NUL/invalid-UTF-8/oversized inputs cleanly.
    for bad in [
        b"".as_slice(),
        b"[]",
        b"{\"a\":\"\x00\"}",
        b"\xff\xfe",
        &[b'['; 2000],
        &vec![b' '; MAX_WIRE_BYTES + 1],
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_stdio(bad, &mut out, &mut err, handler), 1);
        assert!(out.is_empty());
        assert_eq!(err, b"E_CUSTODY\n");
    }
}

#[test]
fn ava_custody_and_ava_evidence_cli_adversarial_inputs() {
    let tmp = TempDir::new("fuzz-cli-bins");
    let invalid_utf8 = OsString::from_vec(vec![0x80, 0xff]);

    // Subprocess checks for non-UTF-8 `OsString` arguments in `ava-custody`.
    for args in [
        vec![invalid_utf8.clone()],
        vec![OsString::from("custody-operator"), invalid_utf8.clone()],
        vec![OsString::from("material-custody"), invalid_utf8.clone()],
        vec![
            OsString::from("material-custody"),
            OsString::from("--worker"),
            invalid_utf8.clone(),
        ],
    ] {
        let out = Command::new(custody_bin())
            .args(&args)
            .env("AVA_CUSTODY_ROOT", &tmp.dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "ava-custody args={args:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"E_CUSTODY\n");
    }

    // Subprocess checks for UTF-8 bad/missing/extra verb and flag matrix in `ava-custody`.
    for args in [
        vec![],
        vec![""],
        vec!["unknown"],
        vec!["--help"],
        vec!["material-custody", "--unknown"],
        vec!["material-custody", "--worker", "extra"],
        vec!["custody-operator", "--worker"],
    ] {
        let out = Command::new(custody_bin())
            .args(&args)
            .env("AVA_CUSTODY_ROOT", &tmp.dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "ava-custody args={args:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"E_CUSTODY\n");
    }

    // Empty `AVA_CUSTODY_ROOT` under `material-custody --worker` exits 1 with silent stderr.
    let worker_env_out = Command::new(custody_bin())
        .args(["material-custody", "--worker"])
        .env("AVA_CUSTODY_ROOT", "")
        .output()
        .unwrap();
    assert_eq!(worker_env_out.status.code(), Some(1));
    assert!(worker_env_out.stdout.is_empty());
    assert!(worker_env_out.stderr.is_empty());

    // In-process `material-custody --worker` with bad/nested/control/UTF-8 frames.
    let worker_input = [
        b"{\x00}\n".as_slice(),
        b"\xff\n",
        b"{\"operation\":\"unknown\"}\n",
        b"{\"operation\":\"check\",\"vaultPath\":\"v\\u0000x\",\"masterKeyFile\":\"k\"}\n",
        &[&b"[".repeat(300)[..], &b"]".repeat(300)[..], b"\n"].concat(),
    ]
    .concat();
    let mut worker_out = Vec::new();
    let rc = run_worker(worker_input.as_slice(), &mut worker_out, |req| {
        dispatch(&tmp.root, req)
    });
    assert_eq!(rc, 0);
    assert_eq!(worker_out, b"{\"ok\":false}\n".repeat(5));

    // In-process `custody-operator` with malformed/nested/NUL/unknown-verb requests.
    for bad_in in [
        b"".as_slice(),
        b"\xff\xfe",
        b"{\"operation\":\"inspect\",\"vaultPath\":\"v\\u0000x\"}",
        b"{\"operation\":\"delete\",\"vaultPath\":\"v\"}",
        b"{\"operation\":\"export-profile\",\"vaultPath\":\"v\",\"masterKeyFile\":\"k\"}",
        &[&b"{\"a\":".repeat(200)[..], b"1", &b"}".repeat(200)[..]].concat(),
    ] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let rc = run_stdio(bad_in, &mut stdout, &mut stderr, |req| {
            operate(&tmp.root, req)
        });
        assert_eq!(rc, 1);
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"E_CUSTODY\n");
    }

    // Subprocess checks for non-UTF-8 `OsString` arguments in `ava-evidence`.
    let bad_ev_os_args: Vec<Vec<OsString>> = vec![
        vec![invalid_utf8.clone()],
        vec![
            OsString::from("--store"),
            invalid_utf8.clone(),
            OsString::from("put"),
            OsString::from("x"),
        ],
        vec![OsString::from("verify"), invalid_utf8.clone()],
        vec![
            OsString::from("read"),
            OsString::from("ava-evidence:sha256:0"),
            OsString::from("--output"),
            invalid_utf8,
        ],
    ];
    for args in bad_ev_os_args {
        let out = Command::new(evidence_bin())
            .args(&args)
            .env("AVA_EVIDENCE_ROOT", &tmp.dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "ava-evidence args={args:?}");
        assert!(out.stdout.is_empty());
        let err = parse_unique_json(&out.stderr).unwrap();
        assert_eq!(err.as_object().unwrap()["status"].as_str(), Some("error"));
    }

    // In-process `evidence::run_cli_with` for UTF-8 CLI arg validation, NUL, and control chars.
    let src_file = tmp.dir.join("ev-src.txt");
    fs::write(&src_file, b"evidence-cli-fuzz").unwrap();
    let stored = evidence::put(&tmp.root, ".local/evidence", &src_file).unwrap();
    let stored_uri = stored.as_object().unwrap()["uri"]
        .as_str()
        .unwrap()
        .to_string();
    let valid_uri = format!("ava-evidence:sha256:{}", "0".repeat(64));
    let bad_ev_utf8_args: Vec<Vec<String>> = vec![
        vec![],
        vec!["".into()],
        vec!["--help".into()],
        vec!["delete".into(), "x".into()],
        vec!["put\n".into(), "x".into()],
        vec!["--store".into()],
        vec!["put".into()],
        vec!["put".into(), "a".into(), "b".into()],
        vec!["verify".into()],
        vec!["verify".into(), "ava-evidence:sha512:00".into()],
        vec![
            "verify".into(),
            format!("ava-evidence:sha256:{}", "A".repeat(64)),
        ],
        vec![
            "verify".into(),
            format!("ava-evidence:sha256:{}", "0".repeat(65)),
        ],
        vec!["read".into(), "x".into()],
        vec!["read".into(), "x".into(), "--output".into()],
        vec![
            "read".into(),
            "x".into(),
            "y".into(),
            "--output".into(),
            "z".into(),
        ],
        vec![
            "--store".into(),
            "bad\0store".into(),
            "verify".into(),
            valid_uri.clone(),
        ],
        vec!["--store=".into(), "verify".into(), valid_uri.clone()],
        vec!["put".into(), "src\0file".into()],
        vec!["put".into(), "src\x01file".into()],
        vec![
            "verify".into(),
            format!("ava-evidence:sha256:{}\0", "0".repeat(63)),
        ],
        vec!["read".into(), stored_uri, "--output".into(), "out\0file".into()],
    ];
    for args in bad_ev_utf8_args {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            evidence::run_cli_with(&tmp.root, &args, &mut stdout, &mut stderr),
            1,
            "evidence::run_cli_with args={args:?}"
        );
        assert!(stdout.is_empty());
        let err = parse_unique_json(&stderr).unwrap();
        assert_eq!(err.as_object().unwrap()["status"].as_str(), Some("error"));
    }
    // Missing URI reports `unavailable` (exit 2) before validating `--output`.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    assert_eq!(
        evidence::run_cli_with(
            &tmp.root,
            &["read".into(), valid_uri, "--output".into(), "out\0file".into()],
            &mut stdout,
            &mut stderr,
        ),
        2
    );
    assert!(stderr.is_empty());
    let status = parse_unique_json(&stdout).unwrap();
    assert_eq!(status.as_object().unwrap()["status"].as_str(), Some("unavailable"));
}
