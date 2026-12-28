mod common;

use ava_custody::json::{canonical_json, parse_unique_json, JsonValue};
use ava_custody::material_custody::{run_worker, RequestError, MAX_WIRE_BYTES};
use ava_custody::private_files::{b64_decode, b64_encode, random_bytes};
use common::{
    contains_subslice, custody_bin, identifier, json_obj, write_legacy_v1_record, TempDir,
};
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
fn test_ava_custody_cli_rejects_non_utf8_arguments() {
    let tmp = TempDir::new("mc-argv");
    let output = Command::new(custody_bin())
        .arg("material-custody")
        .arg(OsString::from_vec(vec![0xff]))
        .env("AVA_CUSTODY_ROOT", &tmp.dir)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"E_CUSTODY\n");
}

fn run_oneshot(root: &Path, subcmd: &str, input: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut child = Command::new(custody_bin())
        .arg(subcmd)
        .env("AVA_CUSTODY_ROOT", root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(input).unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap_or(-1), out.stdout, out.stderr)
}

#[test]
fn test_exact_encrypted_receipt_reopens_and_wrong_key_is_denied() {
    let tmp = TempDir::new("mc-oneshot");
    let key = tmp.write_key("key");
    let vault_path = tmp.dir.join("vault");

    let req = |val: &JsonValue, good: bool| -> Option<JsonValue> {
        let bytes = canonical_json(val).unwrap();
        let (rc, stdout, stderr) = run_oneshot(&tmp.dir, "material-custody", &bytes);
        assert_eq!(
            rc == 0,
            good,
            "stderr={:?}",
            String::from_utf8_lossy(&stderr)
        );
        if good {
            assert!(stderr.is_empty());
            assert!(
                !stdout.ends_with(b"\n"),
                "one-shot stdout must have no trailing newline"
            );
            Some(parse_unique_json(&stdout).unwrap())
        } else {
            assert!(stdout.is_empty());
            assert_eq!(stderr, b"E_CUSTODY\n");
            None
        }
    };

    let payload = b"Synthetic governed record statement";
    let put_req = json_obj(vec![
        ("operation", JsonValue::String("put".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(key.to_string_lossy().into_owned()),
        ),
        ("appId", JsonValue::String(format!("0x{}", "01".repeat(32)))),
        (
            "caseId",
            JsonValue::String(format!("0x{}", "02".repeat(32))),
        ),
        (
            "materialClass",
            JsonValue::String(format!("0x{}", "03".repeat(32))),
        ),
        ("payloadBase64", JsonValue::String(b64_encode(payload))),
        (
            "metadata",
            json_obj(vec![("case", JsonValue::String("synthetic".to_string()))]),
        ),
    ]);
    let receipt = req(&put_req, true).unwrap();
    let res_id = receipt.as_object().unwrap()["resourceId"].as_str().unwrap();
    let encrypted = fs::read(vault_path.join(format!("{}.json", &res_id[2..]))).unwrap();
    assert!(!contains_subslice(&encrypted, payload));

    let read_req = json_obj(vec![
        ("operation", JsonValue::String("read".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(key.to_string_lossy().into_owned()),
        ),
        ("receipt", receipt.clone()),
    ]);
    let opened = req(&read_req, true).unwrap();
    let o_obj = opened.as_object().unwrap();
    assert_eq!(
        b64_decode(o_obj["payloadBase64"].as_str().unwrap(), None, None).unwrap(),
        payload
    );
    assert_eq!(
        o_obj["metadata"],
        json_obj(vec![("case", JsonValue::String("synthetic".to_string()))])
    );

    // Modified receipt caseId denied
    let mut bad_receipt = receipt.clone();
    bad_receipt.as_object_mut().unwrap().insert(
        "caseId".to_string(),
        JsonValue::String(format!("0x{}", "04".repeat(32))),
    );
    let mut bad_read = read_req.clone();
    bad_read
        .as_object_mut()
        .unwrap()
        .insert("receipt".to_string(), bad_receipt);
    req(&bad_read, false);

    // 0o644 key denied
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    req(&read_req, false);
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

    // Symlinked key denied
    let alias = tmp.dir.join("key-link");
    symlink(&key, &alias).unwrap();
    let mut sym_read = read_req.clone();
    sym_read.as_object_mut().unwrap().insert(
        "masterKeyFile".to_string(),
        JsonValue::String(alias.to_string_lossy().into_owned()),
    );
    req(&sym_read, false);

    // Out-of-root key denied
    let mut esc_read = read_req.clone();
    esc_read.as_object_mut().unwrap().insert(
        "masterKeyFile".to_string(),
        JsonValue::String("/etc/passwd".to_string()),
    );
    req(&esc_read, false);

    // Wrong key denied
    fs::write(&key, random_bytes::<32>().unwrap()).unwrap();
    req(&read_req, false);
}

#[test]
fn test_worker_ndjson_roundtrip_unicode_errors_and_clean_eof() {
    let tmp = TempDir::new("mc-worker");
    let key = tmp.write_key("key");
    let vault_path = tmp.dir.join("vault");

    let mut child = Command::new(custody_bin())
        .args(["material-custody", "--worker"])
        .env("AVA_CUSTODY_ROOT", &tmp.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut send_line = |line: &[u8]| -> JsonValue {
        stdin.write_all(line).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        assert!(resp.ends_with('\n'));
        parse_unique_json(&resp.as_bytes()[..resp.len() - 1]).unwrap()
    };

    // Begin with a valid check request.
    let check_req = json_obj(vec![
        ("operation", JsonValue::String("check".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(key.to_string_lossy().into_owned()),
        ),
    ]);
    let resp = send_line(&canonical_json(&check_req).unwrap());
    assert_eq!(resp.as_object().unwrap()["ok"], JsonValue::Bool(true));
    let check_res = resp.as_object().unwrap()["result"].as_object().unwrap();
    assert_eq!(check_res["mode"].as_str(), Some("legacy"));
    assert_eq!(check_res["writeVaultVersion"], JsonValue::int_u64(2));

    // A request with duplicate keys gets `{"ok":false}` and the worker keeps reading.
    let dup_resp = send_line(br#"{"operation":"check","operation":"check"}"#);
    assert_eq!(dup_resp, json_obj(vec![("ok", JsonValue::Bool(false))]));

    // Store metadata containing a newline, \u2028, and \u2029.
    let payload = b"Worker payload with unicode metadata";
    let meta = json_obj(vec![(
        "text",
        JsonValue::String("line1\nline2\u{2028}sep\u{2029}αβγ".to_string()),
    )]);
    let put_req = json_obj(vec![
        ("operation", JsonValue::String("put".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(key.to_string_lossy().into_owned()),
        ),
        ("appId", JsonValue::String(format!("0x{}", "01".repeat(32)))),
        (
            "caseId",
            JsonValue::String(format!("0x{}", "02".repeat(32))),
        ),
        (
            "materialClass",
            JsonValue::String(format!("0x{}", "03".repeat(32))),
        ),
        ("payloadBase64", JsonValue::String(b64_encode(payload))),
        ("metadata", meta.clone()),
    ]);
    let put_resp = send_line(&canonical_json(&put_req).unwrap());
    assert_eq!(put_resp.as_object().unwrap()["ok"], JsonValue::Bool(true));
    let receipt = put_resp.as_object().unwrap()["result"].clone();

    // The read returns the exact payload and metadata.
    let read_req = json_obj(vec![
        ("operation", JsonValue::String("read".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(key.to_string_lossy().into_owned()),
        ),
        ("receipt", receipt),
    ]);
    let read_resp = send_line(&canonical_json(&read_req).unwrap());
    assert_eq!(read_resp.as_object().unwrap()["ok"], JsonValue::Bool(true));
    let res_obj = read_resp.as_object().unwrap()["result"]
        .as_object()
        .unwrap();
    assert_eq!(
        b64_decode(res_obj["payloadBase64"].as_str().unwrap(), None, None).unwrap(),
        payload
    );
    assert_eq!(res_obj["metadata"], meta);

    // The worker exits successfully at EOF and writes nothing to stderr.
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
}

#[test]
fn test_worker_handles_small_frames_after_a_large_frame_and_recovers_from_bad_json() {
    struct FailedRead;

    impl Read for FailedRead {
        fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("synthetic read failure"))
        }
    }

    let mut input = br#"{"value":1}"#.to_vec();
    input.resize(3 * 1024 * 1024, b' ');
    input.extend_from_slice(b"\n{\n{\"value\":2}\n{\"value\":3}");
    let stdin = input.as_slice().chain(FailedRead);
    let mut stdout = Vec::new();

    let rc = run_worker(stdin, &mut stdout, |request| {
        request.get("value").cloned().ok_or(RequestError)
    });
    assert_eq!(rc, 1);
    assert_eq!(
        stdout,
        b"{\"ok\":true,\"result\":1}\n{\"ok\":false}\n{\"ok\":true,\"result\":2}\n"
    );
}

#[test]
fn test_worker_framing_violations_exit_1_silently() {
    let tmp = TempDir::new("mc-worker-bad");

    let run_worker_raw = |input: &[u8]| -> (i32, Vec<u8>, Vec<u8>) {
        let mut child = Command::new(custody_bin())
            .args(["material-custody", "--worker"])
            .env("AVA_CUSTODY_ROOT", &tmp.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.as_mut().unwrap().write_all(input);
        drop(child.stdin.take());
        let out = child.wait_with_output().unwrap();
        (out.status.code().unwrap_or(-1), out.stdout, out.stderr)
    };

    // CRLF rejected
    let (rc, stdout, stderr) = run_worker_raw(b"{}\r\n");
    assert_eq!(rc, 1);
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());

    // Missing trailing newline before EOF rejected
    let (rc, stdout, stderr) = run_worker_raw(b"{}");
    assert_eq!(rc, 1);
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());

    // Oversized frame (> 4 MiB) rejected
    let mut big = vec![b' '; MAX_WIRE_BYTES + 2];
    big.push(b'\n');
    let (rc, stdout, stderr) = run_worker_raw(&big);
    assert_eq!(rc, 1);
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());
}

#[test]
fn test_custody_operator_cli_end_to_end_and_attack_surface_isolation() {
    let tmp = TempDir::new("operator-e2e");
    let old = tmp.write_key("old");
    let new = tmp.write_key("new");
    let vault_path = tmp.dir.join("vault");

    // Put a record via material-custody first
    let put_req = json_obj(vec![
        ("operation", JsonValue::String("put".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(old.to_string_lossy().into_owned()),
        ),
        ("appId", JsonValue::String(format!("0x{}", "01".repeat(32)))),
        (
            "caseId",
            JsonValue::String(format!("0x{}", "02".repeat(32))),
        ),
        (
            "materialClass",
            JsonValue::String(format!("0x{}", "03".repeat(32))),
        ),
        (
            "payloadBase64",
            JsonValue::String(b64_encode(b"operator test")),
        ),
        ("metadata", json_obj(vec![])),
    ]);
    let (rc, out, _) = run_oneshot(
        &tmp.dir,
        "material-custody",
        &canonical_json(&put_req).unwrap(),
    );
    assert_eq!(rc, 0);
    let receipt = parse_unique_json(&out).unwrap();

    // Inspection initially reports the legacy state.
    let (rc, out, _) = run_oneshot(
        &tmp.dir,
        "custody-operator",
        &canonical_json(&json_obj(vec![
            ("operation", JsonValue::String("inspect".to_string())),
            (
                "vaultPath",
                JsonValue::String(vault_path.to_string_lossy().into_owned()),
            ),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 0);
    assert_eq!(
        parse_unique_json(&out).unwrap().as_object().unwrap()["mode"].as_str(),
        Some("legacy")
    );

    // Exporting a legacy profile yields `E_CUSTODY`.
    let (rc, out, err) = run_oneshot(
        &tmp.dir,
        "custody-operator",
        &canonical_json(&json_obj(vec![
            ("operation", JsonValue::String("export-profile".to_string())),
            (
                "vaultPath",
                JsonValue::String(vault_path.to_string_lossy().into_owned()),
            ),
            (
                "masterKeyFile",
                JsonValue::String(old.to_string_lossy().into_owned()),
            ),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert_eq!(err, b"E_CUSTODY\n");

    // 2. prepare
    let (rc, out, _) = run_oneshot(
        &tmp.dir,
        "custody-operator",
        &canonical_json(&json_obj(vec![
            ("operation", JsonValue::String("prepare".to_string())),
            (
                "vaultPath",
                JsonValue::String(vault_path.to_string_lossy().into_owned()),
            ),
            (
                "masterKeyFile",
                JsonValue::String(old.to_string_lossy().into_owned()),
            ),
            (
                "newMasterKeyFile",
                JsonValue::String(new.to_string_lossy().into_owned()),
            ),
            ("expectedReceipts", JsonValue::Array(vec![receipt.clone()])),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 0);
    let prep = parse_unique_json(&out).unwrap();
    let gen_id = prep.as_object().unwrap()["generationId"].as_str().unwrap();

    // 3. activate
    let (rc, out, _) = run_oneshot(
        &tmp.dir,
        "custody-operator",
        &canonical_json(&json_obj(vec![
            ("operation", JsonValue::String("activate".to_string())),
            (
                "vaultPath",
                JsonValue::String(vault_path.to_string_lossy().into_owned()),
            ),
            ("generationId", JsonValue::String(gen_id.to_string())),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 0);
    let act = parse_unique_json(&out).unwrap();
    assert_eq!(act.as_object().unwrap()["mode"].as_str(), Some("profile"));
    assert_eq!(act.as_object().unwrap()["keyCount"], JsonValue::int_u64(2));

    // Export the profile and verify that profile mode reports `writeVaultVersion` 2.
    let sel = vault_path.join(".ava-custody-profile.json");
    let (rc, out, err) = run_oneshot(
        &tmp.dir,
        "material-custody",
        &canonical_json(&json_obj(vec![
            ("operation", JsonValue::String("check".to_string())),
            (
                "vaultPath",
                JsonValue::String(vault_path.to_string_lossy().into_owned()),
            ),
            (
                "credentialProfileFile",
                JsonValue::String(sel.to_string_lossy().into_owned()),
            ),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    assert!(err.is_empty());
    let profile_check = parse_unique_json(&out).unwrap();
    let pc_obj = profile_check.as_object().unwrap();
    assert_eq!(pc_obj["mode"].as_str(), Some("profile"));
    assert_eq!(pc_obj["generationId"].as_str(), Some(gen_id));
    assert_eq!(pc_obj["keyCount"], JsonValue::int_u64(2));
    assert_eq!(pc_obj["writeVaultVersion"], JsonValue::int_u64(2));
    let (rc, out, _) = run_oneshot(
        &tmp.dir,
        "custody-operator",
        &canonical_json(&json_obj(vec![
            ("operation", JsonValue::String("export-profile".to_string())),
            (
                "vaultPath",
                JsonValue::String(vault_path.to_string_lossy().into_owned()),
            ),
            (
                "credentialProfileFile",
                JsonValue::String(sel.to_string_lossy().into_owned()),
            ),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 0);
    let exported = parse_unique_json(&out).unwrap();
    assert_eq!(
        exported.as_object().unwrap()["mode"].as_str(),
        Some("portable")
    );
    let profile = exported.as_object().unwrap()["profile"].clone();

    // 5. install-profile on fresh directory
    let dest = tmp.dir.join("installed");
    fs::create_dir(&dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    let (rc, out, _) = run_oneshot(
        &tmp.dir,
        "custody-operator",
        &canonical_json(&json_obj(vec![
            (
                "operation",
                JsonValue::String("install-profile".to_string()),
            ),
            (
                "vaultPath",
                JsonValue::String(dest.to_string_lossy().into_owned()),
            ),
            ("profile", profile),
            (
                "activeKeyFile",
                JsonValue::String(new.to_string_lossy().into_owned()),
            ),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 0);
    let installed = parse_unique_json(&out).unwrap();
    assert_eq!(
        installed.as_object().unwrap()["generationId"].as_str(),
        Some(gen_id)
    );

    // Unknown flags and subcommands, including `evidence`, yield `E_CUSTODY\n`.
    for bad_args in [
        vec!["evidence", "verify", "x"],
        vec!["material-custody", "--unknown"],
        vec!["custody-operator", "--worker"],
        vec![],
    ] {
        let out = Command::new(custody_bin())
            .args(&bad_args)
            .env("AVA_CUSTODY_ROOT", &tmp.dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"E_CUSTODY\n");
    }
}

#[test]
fn test_pq_transfer_oneshot_and_worker_including_2mib_boundary() {
    use ava_custody::vault::MAX_PLAINTEXT_BYTES;

    let sender = TempDir::new("mc-pq-sender");
    let recipient = TempDir::new("mc-pq-recip");
    let master_key = sender.write_key("master.key");
    let vault_path = sender.dir.join("vault");
    let recip_key_file = recipient.dir.join("recipient-pq.json");

    // 1. One-shot: generate-recipient-key (in recipient root)
    let gen_req = json_obj(vec![
        (
            "operation",
            JsonValue::String("generate-recipient-key".to_string()),
        ),
        (
            "recipientKeyFile",
            JsonValue::String(recip_key_file.to_string_lossy().into_owned()),
        ),
    ]);
    let (rc, out, err) = run_oneshot(
        &recipient.dir,
        "material-custody",
        &canonical_json(&gen_req).unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    assert!(err.is_empty());
    assert!(!out.ends_with(b"\n"));
    let recip_pub = parse_unique_json(&out).unwrap();
    assert_eq!(recip_pub.as_object().unwrap().len(), 5);
    assert_eq!(
        fs::symlink_metadata(&recip_key_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );

    // A pre-existing recipient key file yields `E_CUSTODY\n`.
    let (rc, out, err) = run_oneshot(
        &recipient.dir,
        "material-custody",
        &canonical_json(&gen_req).unwrap(),
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert_eq!(err, b"E_CUSTODY\n");

    // Use one-shot commands to store, seal, and open a small payload.
    let payload_small = b"One-shot hybrid PQ transfer payload";
    let meta_small = json_obj(vec![("channel", JsonValue::String("oneshot".to_string()))]);
    let put_req = json_obj(vec![
        ("operation", JsonValue::String("put".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(master_key.to_string_lossy().into_owned()),
        ),
        ("appId", JsonValue::String(format!("0x{}", "01".repeat(32)))),
        (
            "caseId",
            JsonValue::String(format!("0x{}", "02".repeat(32))),
        ),
        (
            "materialClass",
            JsonValue::String(format!("0x{}", "03".repeat(32))),
        ),
        (
            "payloadBase64",
            JsonValue::String(b64_encode(payload_small)),
        ),
        ("metadata", meta_small.clone()),
    ]);
    let (rc, out, err) = run_oneshot(
        &sender.dir,
        "material-custody",
        &canonical_json(&put_req).unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    let receipt_small = parse_unique_json(&out).unwrap();

    let seal_req = json_obj(vec![
        ("operation", JsonValue::String("seal-transfer".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(master_key.to_string_lossy().into_owned()),
        ),
        ("receipt", receipt_small.clone()),
        ("recipientPublicKey", recip_pub.clone()),
    ]);
    let (rc, out, err) = run_oneshot(
        &sender.dir,
        "material-custody",
        &canonical_json(&seal_req).unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    assert!(err.is_empty());
    let bundle_small = parse_unique_json(&out).unwrap();
    assert_eq!(bundle_small.as_object().unwrap().len(), 9);
    assert!(!contains_subslice(&out, payload_small));

    let open_req = json_obj(vec![
        ("operation", JsonValue::String("open-transfer".to_string())),
        (
            "recipientKeyFile",
            JsonValue::String(recip_key_file.to_string_lossy().into_owned()),
        ),
        ("transfer", bundle_small.clone()),
    ]);
    let (rc, out, err) = run_oneshot(
        &recipient.dir,
        "material-custody",
        &canonical_json(&open_req).unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    assert!(err.is_empty());
    let opened = parse_unique_json(&out).unwrap();
    let opened_obj = opened.as_object().unwrap();
    assert_eq!(opened_obj.len(), 3);
    assert_eq!(opened_obj["receipt"], receipt_small);
    assert_eq!(opened_obj["metadata"], meta_small);
    assert_eq!(
        b64_decode(opened_obj["payloadBase64"].as_str().unwrap(), None, None).unwrap(),
        payload_small
    );

    // Exercise the 2 MiB plaintext boundary and recovery from a bad request in worker mode.
    let mut child = Command::new(custody_bin())
        .args(["material-custody", "--worker"])
        .env("AVA_CUSTODY_ROOT", &sender.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut send_frame = |req: &JsonValue| -> (usize, JsonValue) {
        let bytes = canonical_json(req).unwrap();
        assert!(
            bytes.len() <= MAX_WIRE_BYTES,
            "request frame exceeded 4 MiB: {}",
            bytes.len()
        );
        stdin.write_all(&bytes).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        assert!(resp.ends_with('\n'));
        let frame_len = resp.len() - 1;
        assert!(
            frame_len <= MAX_WIRE_BYTES,
            "response frame exceeded 4 MiB: {frame_len}"
        );
        (
            frame_len,
            parse_unique_json(&resp.as_bytes()[..frame_len]).unwrap(),
        )
    };

    // Generate a recipient key inside sender.dir via worker
    let worker_recip_key = sender.dir.join("worker-recip.json");
    let (_, gen_resp) = send_frame(&json_obj(vec![
        (
            "operation",
            JsonValue::String("generate-recipient-key".to_string()),
        ),
        (
            "recipientKeyFile",
            JsonValue::String(worker_recip_key.to_string_lossy().into_owned()),
        ),
    ]));
    assert_eq!(gen_resp.as_object().unwrap()["ok"], JsonValue::Bool(true));
    let worker_pub = gen_resp.as_object().unwrap()["result"].clone();

    // Exact 2 MiB plaintext: 4 + meta.len() + payload.len() == MAX_PLAINTEXT_BYTES
    let max_meta = json_obj(vec![("size", JsonValue::String("max-2mib".to_string()))]);
    let max_meta_bytes = canonical_json(&max_meta).unwrap();
    let max_payload_len = MAX_PLAINTEXT_BYTES - 4 - max_meta_bytes.len();
    let mut max_payload = vec![0u8; max_payload_len];
    for (i, b) in max_payload.iter_mut().enumerate() {
        *b = ((i * 73 + 9) & 0xFF) as u8;
    }

    let (_, put_resp) = send_frame(&json_obj(vec![
        ("operation", JsonValue::String("put".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(master_key.to_string_lossy().into_owned()),
        ),
        ("appId", JsonValue::String(format!("0x{}", "11".repeat(32)))),
        (
            "caseId",
            JsonValue::String(format!("0x{}", "22".repeat(32))),
        ),
        (
            "materialClass",
            JsonValue::String(format!("0x{}", "33".repeat(32))),
        ),
        ("payloadBase64", JsonValue::String(b64_encode(&max_payload))),
        ("metadata", max_meta.clone()),
    ]));
    assert_eq!(put_resp.as_object().unwrap()["ok"], JsonValue::Bool(true));
    let receipt_2m = put_resp.as_object().unwrap()["result"].clone();

    // Seal 2 MiB record via worker and confirm wire size < 4 MiB
    let (seal_frame_len, seal_resp) = send_frame(&json_obj(vec![
        ("operation", JsonValue::String("seal-transfer".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(master_key.to_string_lossy().into_owned()),
        ),
        ("receipt", receipt_2m.clone()),
        ("recipientPublicKey", worker_pub.clone()),
    ]));
    assert_eq!(seal_resp.as_object().unwrap()["ok"], JsonValue::Bool(true));
    assert!(
        seal_frame_len < MAX_WIRE_BYTES,
        "2 MiB sealed bundle frame ({seal_frame_len} B) must stay below 4 MiB cap"
    );
    let bundle_2m = seal_resp.as_object().unwrap()["result"].clone();

    // An altered recipient key ID yields `{"ok":false}` without stopping the worker.
    let mut bad_bundle = bundle_2m.clone();
    bad_bundle.as_object_mut().unwrap().insert(
        "recipientKeyId".to_string(),
        JsonValue::String(format!("0x{}", "ff".repeat(32))),
    );
    let (_, err_resp) = send_frame(&json_obj(vec![
        ("operation", JsonValue::String("open-transfer".to_string())),
        (
            "recipientKeyFile",
            JsonValue::String(worker_recip_key.to_string_lossy().into_owned()),
        ),
        ("transfer", bad_bundle),
    ]));
    assert_eq!(err_resp, json_obj(vec![("ok", JsonValue::Bool(false))]));

    // The same worker can then open the valid 2 MiB transfer bundle.
    let (_, open_resp) = send_frame(&json_obj(vec![
        ("operation", JsonValue::String("open-transfer".to_string())),
        (
            "recipientKeyFile",
            JsonValue::String(worker_recip_key.to_string_lossy().into_owned()),
        ),
        ("transfer", bundle_2m),
    ]));
    assert_eq!(open_resp.as_object().unwrap()["ok"], JsonValue::Bool(true));
    let opened_2m = open_resp.as_object().unwrap()["result"]
        .as_object()
        .unwrap();
    assert_eq!(opened_2m["receipt"], receipt_2m);
    assert_eq!(opened_2m["metadata"], max_meta);
    assert_eq!(
        b64_decode(opened_2m["payloadBase64"].as_str().unwrap(), None, None).unwrap(),
        max_payload
    );

    // Clean EOF with silent stderr
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
}

#[test]
fn test_open_transfer_cli_rejects_legacy_v1_by_default_and_non_bool_flag() {
    let sender = TempDir::new("mc-pq-v1-sender");
    let recipient = TempDir::new("mc-pq-v1-recip");
    let master_key_bytes = random_bytes::<32>().unwrap();
    let master_key_path = sender.write_key_bytes("master.key", &master_key_bytes);
    let vault_path = sender.dir.join("vault");
    fs::create_dir(&vault_path).unwrap();
    fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o700)).unwrap();

    let recip_key_file = recipient.dir.join("recipient-pq.json");
    let gen_req = json_obj(vec![
        (
            "operation",
            JsonValue::String("generate-recipient-key".to_string()),
        ),
        (
            "recipientKeyFile",
            JsonValue::String(recip_key_file.to_string_lossy().into_owned()),
        ),
    ]);
    let (rc, out, err) = run_oneshot(
        &recipient.dir,
        "material-custody",
        &canonical_json(&gen_req).unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    let recip_pub = parse_unique_json(&out).unwrap();

    // Write a genuine legacy v1 record directly on disk and seal it via CLI.
    let v1_res = identifier(0x303);
    let v1_payload = b"Legacy v1 CLI transfer payload";
    let v1_meta = json_obj(vec![("legacy", JsonValue::Bool(true))]);
    let v1_receipt = write_legacy_v1_record(
        &vault_path,
        &master_key_bytes,
        &identifier(1),
        &identifier(2),
        JsonValue::int_u64(1),
        &identifier(3),
        &v1_res,
        v1_payload,
        &v1_meta,
    );

    let seal_req = json_obj(vec![
        ("operation", JsonValue::String("seal-transfer".to_string())),
        (
            "vaultPath",
            JsonValue::String(vault_path.to_string_lossy().into_owned()),
        ),
        (
            "masterKeyFile",
            JsonValue::String(master_key_path.to_string_lossy().into_owned()),
        ),
        ("receipt", v1_receipt.clone()),
        ("recipientPublicKey", recip_pub),
    ]);
    let (rc, out, err) = run_oneshot(
        &sender.dir,
        "material-custody",
        &canonical_json(&seal_req).unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    let v1_bundle = parse_unique_json(&out).unwrap();

    // Omitting `allowLegacyV1` rejects the v1 transfer.
    let open_default = json_obj(vec![
        ("operation", JsonValue::String("open-transfer".to_string())),
        (
            "recipientKeyFile",
            JsonValue::String(recip_key_file.to_string_lossy().into_owned()),
        ),
        ("transfer", v1_bundle.clone()),
    ]);
    let (rc, out, err) = run_oneshot(
        &recipient.dir,
        "material-custody",
        &canonical_json(&open_default).unwrap(),
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert_eq!(err, b"E_CUSTODY\n");

    // Setting `allowLegacyV1` to false also rejects the v1 transfer.
    let open_false = json_obj(vec![
        ("operation", JsonValue::String("open-transfer".to_string())),
        (
            "recipientKeyFile",
            JsonValue::String(recip_key_file.to_string_lossy().into_owned()),
        ),
        ("transfer", v1_bundle.clone()),
        ("allowLegacyV1", JsonValue::Bool(false)),
    ]);
    let (rc, out, err) = run_oneshot(
        &recipient.dir,
        "material-custody",
        &canonical_json(&open_false).unwrap(),
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert_eq!(err, b"E_CUSTODY\n");

    // Reject non-boolean `allowLegacyV1` values and unknown keys.
    for bad_flag in [
        JsonValue::String("true".to_string()),
        JsonValue::int_u64(1),
        JsonValue::Null,
        JsonValue::Array(vec![]),
    ] {
        let open_bad = json_obj(vec![
            ("operation", JsonValue::String("open-transfer".to_string())),
            (
                "recipientKeyFile",
                JsonValue::String(recip_key_file.to_string_lossy().into_owned()),
            ),
            ("transfer", v1_bundle.clone()),
            ("allowLegacyV1", bad_flag),
        ]);
        let (rc, out, err) = run_oneshot(
            &recipient.dir,
            "material-custody",
            &canonical_json(&open_bad).unwrap(),
        );
        assert_eq!(rc, 1);
        assert!(out.is_empty());
        assert_eq!(err, b"E_CUSTODY\n");
    }

    let open_extra = json_obj(vec![
        ("operation", JsonValue::String("open-transfer".to_string())),
        (
            "recipientKeyFile",
            JsonValue::String(recip_key_file.to_string_lossy().into_owned()),
        ),
        ("transfer", v1_bundle.clone()),
        ("allowLegacyV1", JsonValue::Bool(true)),
        ("extra", JsonValue::Bool(true)),
    ]);
    let (rc, out, err) = run_oneshot(
        &recipient.dir,
        "material-custody",
        &canonical_json(&open_extra).unwrap(),
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert_eq!(err, b"E_CUSTODY\n");

    // Setting `allowLegacyV1` to true opens the genuine v1 bundle.
    let open_true = json_obj(vec![
        ("operation", JsonValue::String("open-transfer".to_string())),
        (
            "recipientKeyFile",
            JsonValue::String(recip_key_file.to_string_lossy().into_owned()),
        ),
        ("transfer", v1_bundle),
        ("allowLegacyV1", JsonValue::Bool(true)),
    ]);
    let (rc, out, err) = run_oneshot(
        &recipient.dir,
        "material-custody",
        &canonical_json(&open_true).unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    assert!(err.is_empty());
    let opened = parse_unique_json(&out).unwrap();
    let o_obj = opened.as_object().unwrap();
    assert_eq!(o_obj["receipt"], v1_receipt);
    assert_eq!(o_obj["metadata"], v1_meta);
    assert_eq!(
        b64_decode(o_obj["payloadBase64"].as_str().unwrap(), None, None).unwrap(),
        v1_payload
    );
}

#[test]
fn test_export_profile_rejects_master_key_file_without_creating_vault_dir() {
    let tmp = TempDir::new("export-profile-no-mkdir");
    let master_key_file = tmp.write_key("mk");
    let missing_vault = tmp.dir.join("missing-vault");
    assert!(!missing_vault.exists());

    let (rc, out, err) = run_oneshot(
        &tmp.dir,
        "custody-operator",
        &canonical_json(&json_obj(vec![
            ("operation", JsonValue::String("export-profile".to_string())),
            (
                "vaultPath",
                JsonValue::String(missing_vault.to_string_lossy().into_owned()),
            ),
            (
                "masterKeyFile",
                JsonValue::String(master_key_file.to_string_lossy().into_owned()),
            ),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    assert_eq!(err, b"E_CUSTODY\n");
    assert!(!missing_vault.exists());
}

#[test]
fn test_read_and_seal_transfer_reject_missing_vault_without_creating_vault_dir() {
    let tmp = TempDir::new("readonly-missing-vault-no-mkdir");
    let master_key_file = tmp.write_key("mk");
    let recipient_key_file = tmp.dir.join("recipient.json");
    let missing_vault = tmp.dir.join("missing-vault");
    assert!(!missing_vault.exists());

    let (rc, pub_key_bytes, err) = run_oneshot(
        &tmp.dir,
        "material-custody",
        &canonical_json(&json_obj(vec![
            (
                "operation",
                JsonValue::String("generate-recipient-key".to_string()),
            ),
            (
                "recipientKeyFile",
                JsonValue::String(recipient_key_file.to_string_lossy().into_owned()),
            ),
        ]))
        .unwrap(),
    );
    assert_eq!(rc, 0, "stderr={:?}", String::from_utf8_lossy(&err));
    let recipient_pub_key = parse_unique_json(&pub_key_bytes).unwrap();

    let res_id = identifier(0xaa);
    let receipt = json_obj(vec![
        ("appId", JsonValue::String(identifier(1))),
        ("caseId", JsonValue::String(identifier(2))),
        ("ciphertextHash", JsonValue::String(identifier(3))),
        ("materialClass", JsonValue::String(identifier(4))),
        ("policyId", JsonValue::int_u64(1)),
        ("resourceId", JsonValue::String(res_id.clone())),
        (
            "uri",
            JsonValue::String(format!("ava-private:v1:{}", &res_id[2..])),
        ),
    ]);

    for (label, request) in [
        (
            "read",
            json_obj(vec![
                ("operation", JsonValue::String("read".to_string())),
                (
                    "vaultPath",
                    JsonValue::String(missing_vault.to_string_lossy().into_owned()),
                ),
                (
                    "masterKeyFile",
                    JsonValue::String(master_key_file.to_string_lossy().into_owned()),
                ),
                ("receipt", receipt.clone()),
            ]),
        ),
        (
            "seal-transfer",
            json_obj(vec![
                ("operation", JsonValue::String("seal-transfer".to_string())),
                (
                    "vaultPath",
                    JsonValue::String(missing_vault.to_string_lossy().into_owned()),
                ),
                (
                    "masterKeyFile",
                    JsonValue::String(master_key_file.to_string_lossy().into_owned()),
                ),
                ("receipt", receipt),
                ("recipientPublicKey", recipient_pub_key),
            ]),
        ),
    ] {
        let (rc, out, err) = run_oneshot(
            &tmp.dir,
            "material-custody",
            &canonical_json(&request).unwrap(),
        );
        assert_eq!(rc, 1, "{label}: expected exit code 1");
        assert!(out.is_empty(), "{label}: expected empty stdout");
        assert_eq!(err, b"E_CUSTODY\n", "{label}: expected E_CUSTODY");
        assert!(
            !missing_vault.exists(),
            "{label}: nonexistent vault must not be created"
        );
    }
}
