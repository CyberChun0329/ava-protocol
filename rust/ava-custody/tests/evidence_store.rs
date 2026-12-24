mod common;

use ava_custody::evidence;
use ava_custody::json::{canonical_json, parse_unique_json, JsonValue};
use common::TempDir;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::Command;

fn evidence_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ava-evidence")
}

#[test]
fn test_ava_evidence_cli_rejects_non_utf8_arguments() {
    let tmp = TempDir::new("ev-argv");
    let output = Command::new(evidence_bin())
        .arg("put")
        .arg(OsString::from_vec(vec![0xff]))
        .env("AVA_EVIDENCE_ROOT", &tmp.dir)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error = parse_unique_json(&output.stderr).unwrap();
    assert_eq!(error.as_object().unwrap()["status"].as_str(), Some("error"));
}

#[test]
fn test_round_trip_and_idempotent_receipt() {
    let tmp = TempDir::new("ev-roundtrip");
    let source = tmp.dir.join("report.md");
    let text = "Actual UTF-8 evidence bytes.\nUTF-8 verification text: αβγ\n";
    fs::write(&source, text.as_bytes()).unwrap();
    let store = tmp.dir.join("store");

    let record = evidence::put(&tmp.root, &store, &source).unwrap();
    let uri = record.as_object().unwrap()["uri"].as_str().unwrap();
    let (status, data) = evidence::inspect(&tmp.root, &store, uri, true).unwrap();
    assert_eq!(
        status.as_object().unwrap()["status"].as_str(),
        Some("available")
    );
    assert_eq!(data.unwrap(), text.as_bytes());
    assert_eq!(evidence::put(&tmp.root, &store, &source).unwrap(), record);

    let (payload, _) = evidence::locations(&tmp.root, &store, uri).unwrap();
    assert_eq!(
        fs::metadata(&payload).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&store).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn test_missing_and_tampered_bytes_are_distinct_from_decision() {
    let tmp = TempDir::new("ev-tamper");
    let source = tmp.dir.join("report.md");
    fs::write(&source, "Actual UTF-8 evidence bytes.\nαβγ\n").unwrap();
    let store = tmp.dir.join("store");

    let record = evidence::put(&tmp.root, &store, &source).unwrap();
    let uri = record.as_object().unwrap()["uri"].as_str().unwrap();
    let (payload, metadata) = evidence::locations(&tmp.root, &store, uri).unwrap();

    fs::write(&payload, b"changed").unwrap();
    let (status, data) = evidence::inspect(&tmp.root, &store, uri, true).unwrap();
    assert_eq!(
        status.as_object().unwrap()["status"].as_str(),
        Some("integrity_mismatch")
    );
    assert!(data.is_none());
    assert!(evidence::put(&tmp.root, &store, &source).is_err());

    fs::remove_file(&payload).unwrap();
    let (status, _) = evidence::inspect(&tmp.root, &store, uri, true).unwrap();
    assert_eq!(
        status.as_object().unwrap()["status"].as_str(),
        Some("unavailable")
    );
    assert!(metadata.exists());
    assert!(evidence::put(&tmp.root, &store, &source).is_err());
}

#[test]
fn test_receipt_mutation_is_detected() {
    let tmp = TempDir::new("ev-receipt-mut");
    let source = tmp.dir.join("report.md");
    fs::write(&source, b"some evidence").unwrap();
    let store = tmp.dir.join("store");

    let record = evidence::put(&tmp.root, &store, &source).unwrap();
    let uri = record.as_object().unwrap()["uri"].as_str().unwrap();
    let (_, metadata) = evidence::locations(&tmp.root, &store, uri).unwrap();

    let mut modified = record.clone();
    modified
        .as_object_mut()
        .unwrap()
        .insert("byteLength".to_string(), JsonValue::int_u64(0));
    fs::write(&metadata, canonical_json(&modified).unwrap()).unwrap();
    let (status, _) = evidence::inspect(&tmp.root, &store, uri, true).unwrap();
    assert_eq!(
        status.as_object().unwrap()["status"].as_str(),
        Some("integrity_mismatch")
    );
}

#[test]
fn test_path_escape_and_symlinks_are_rejected() {
    let tmp = TempDir::new("ev-escape");
    let source = tmp.dir.join("report.md");
    fs::write(&source, b"some evidence").unwrap();
    let store = tmp.dir.join("store");

    for invalid in ["../outside", "/private/tmp/outside"] {
        assert!(evidence::local(&tmp.root, invalid).is_err());
    }
    let link = tmp.dir.join("linked");
    symlink(&source, &link).unwrap();
    assert!(evidence::put(&tmp.root, &store, &link).is_err());

    let short_uri = format!("ava-evidence:sha256:{}", "0".repeat(63));
    let trail_uri = format!("ava-evidence:sha256:{}/x", "0".repeat(64));
    for uri in ["../payload", short_uri.as_str(), trail_uri.as_str()] {
        assert!(evidence::inspect(&tmp.root, &store, uri, true).is_err());
    }
}

#[test]
fn test_inspect_rejects_hardlinks_symlinks_non_dirs_and_malformed_receipts() {
    let tmp = TempDir::new("ev-hardlinks");
    let source = tmp.dir.join("report.md");
    fs::write(&source, b"some evidence bytes").unwrap();
    let store = tmp.dir.join("store");

    let record = evidence::put(&tmp.root, &store, &source).unwrap();
    let uri = record.as_object().unwrap()["uri"].as_str().unwrap();
    let (payload, metadata) = evidence::locations(&tmp.root, &store, uri).unwrap();
    let digest = uri.rsplit(':').next().unwrap();

    // Reject malformed receipts during verification.
    let mut bad1 = record.clone();
    bad1.as_object_mut()
        .unwrap()
        .insert("extra".to_string(), JsonValue::int_u64(1));
    let mut bad2 = record.clone();
    bad2.as_object_mut()
        .unwrap()
        .insert("version".to_string(), JsonValue::Bool(true));
    let mut bad3 = record.clone();
    bad3.as_object_mut().unwrap().insert(
        "algorithm".to_string(),
        JsonValue::String("sha512".to_string()),
    );
    let mut bad4 = record.clone();
    bad4.as_object_mut().unwrap().insert(
        "commitment".to_string(),
        JsonValue::String(format!("0x{}", "0".repeat(64))),
    );
    let mut bad5 = record.clone();
    bad5.as_object_mut()
        .unwrap()
        .insert("byteLength".to_string(), JsonValue::Bool(true));
    let bad6 = JsonValue::Array(vec![JsonValue::String("not-a-dict".to_string())]);

    for bad in [bad1, bad2, bad3, bad4, bad5, bad6] {
        fs::write(&metadata, canonical_json(&bad).unwrap()).unwrap();
        let (st, _) = evidence::inspect(&tmp.root, &store, uri, true).unwrap();
        assert_eq!(
            st.as_object().unwrap()["status"].as_str(),
            Some("integrity_mismatch")
        );
    }
    fs::write(&metadata, record.to_pretty_bytes().unwrap()).unwrap();
    assert_eq!(
        evidence::inspect(&tmp.root, &store, uri, true)
            .unwrap()
            .0
            .as_object()
            .unwrap()["status"]
            .as_str(),
        Some("available")
    );

    // Reject hard links to stored files.
    let payload_link = tmp.dir.join("payload-hardlink");
    fs::hard_link(&payload, &payload_link).unwrap();
    assert_eq!(
        evidence::inspect(&tmp.root, &store, uri, true)
            .unwrap()
            .0
            .as_object()
            .unwrap()["status"]
            .as_str(),
        Some("integrity_mismatch")
    );
    fs::remove_file(&payload_link).unwrap();

    let meta_link = tmp.dir.join("meta-hardlink");
    fs::hard_link(&metadata, &meta_link).unwrap();
    assert_eq!(
        evidence::inspect(&tmp.root, &store, uri, true)
            .unwrap()
            .0
            .as_object()
            .unwrap()["status"]
            .as_str(),
        Some("integrity_mismatch")
    );
    fs::remove_file(&meta_link).unwrap();

    // A store or digest path that is a file yields `integrity_mismatch`.
    let file_store = tmp.dir.join("file-store");
    fs::write(&file_store, b"not a dir").unwrap();
    assert_eq!(
        evidence::inspect(&tmp.root, &file_store, uri, true)
            .unwrap()
            .0
            .as_object()
            .unwrap()["status"]
            .as_str(),
        Some("integrity_mismatch")
    );
    let bad_digest_store = tmp.dir.join("bad-digest-store");
    fs::create_dir(&bad_digest_store).unwrap();
    fs::write(bad_digest_store.join(digest), b"not a dir").unwrap();
    assert_eq!(
        evidence::inspect(&tmp.root, &bad_digest_store, uri, true)
            .unwrap()
            .0
            .as_object()
            .unwrap()["status"]
            .as_str(),
        Some("integrity_mismatch")
    );

    // Reject symlinks at the store, digest, payload, and receipt paths.
    let linked_store = tmp.dir.join("linked-store");
    symlink(&store, &linked_store).unwrap();
    assert!(evidence::inspect(&tmp.root, &linked_store, uri, true).is_err());

    let linked_digest_store = tmp.dir.join("linked-digest-store");
    fs::create_dir(&linked_digest_store).unwrap();
    symlink(payload.parent().unwrap(), linked_digest_store.join(digest)).unwrap();
    assert!(evidence::inspect(&tmp.root, &linked_digest_store, uri, true).is_err());

    fs::remove_file(&payload).unwrap();
    symlink(&source, &payload).unwrap();
    assert!(evidence::inspect(&tmp.root, &store, uri, true).is_err());

    fs::remove_file(&payload).unwrap();
    fs::remove_file(&metadata).unwrap();
    symlink(&source, &metadata).unwrap();
    assert!(evidence::inspect(&tmp.root, &store, uri, true).is_err());
}

#[test]
fn test_ava_evidence_binary_cli_exit_codes() {
    let tmp = TempDir::new("ev-cli");
    let source = tmp.dir.join("doc.txt");
    fs::write(&source, b"CLI evidence content").unwrap();
    let store = tmp.dir.join("store");

    // Storing evidence exits successfully.
    let out = Command::new(evidence_bin())
        .args([
            "--store",
            &store.to_string_lossy(),
            "put",
            &source.to_string_lossy(),
        ])
        .env("AVA_EVIDENCE_ROOT", &tmp.dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let rec = parse_unique_json(&out.stdout).unwrap();
    let uri = rec.as_object().unwrap()["uri"]
        .as_str()
        .unwrap()
        .to_string();

    // Verifying stored evidence exits successfully.
    let out = Command::new(evidence_bin())
        .args(["--store", &store.to_string_lossy(), "verify", &uri])
        .env("AVA_EVIDENCE_ROOT", &tmp.dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // Reading to an output file exits successfully.
    let retrieved = tmp.dir.join("out.txt");
    let out = Command::new(evidence_bin())
        .args([
            "--store",
            &store.to_string_lossy(),
            "read",
            &uri,
            "--output",
            &retrieved.to_string_lossy(),
        ])
        .env("AVA_EVIDENCE_ROOT", &tmp.dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(&retrieved).unwrap(), b"CLI evidence content");

    // Verifying a missing digest exits with status 2.
    let missing_uri = format!("ava-evidence:sha256:{}", "0".repeat(64));
    let out = Command::new(evidence_bin())
        .args(["--store", &store.to_string_lossy(), "verify", &missing_uri])
        .env("AVA_EVIDENCE_ROOT", &tmp.dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // Verifying an altered payload exits with status 3.
    let (payload, _) = evidence::locations(&tmp.root, &store, &uri).unwrap();
    fs::write(&payload, b"tampered").unwrap();
    let out = Command::new(evidence_bin())
        .args(["--store", &store.to_string_lossy(), "verify", &uri])
        .env("AVA_EVIDENCE_ROOT", &tmp.dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    // An invalid URI exits with status 1 and a JSON error on stderr.
    let out = Command::new(evidence_bin())
        .args(["--store", &store.to_string_lossy(), "verify", "../bad"])
        .env("AVA_EVIDENCE_ROOT", &tmp.dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err_json = parse_unique_json(&out.stderr).unwrap();
    assert_eq!(
        err_json.as_object().unwrap()["status"].as_str(),
        Some("error")
    );
}

#[test]
fn test_ava_evidence_cli_reports_failed_stdout() {
    struct FailingOutput {
        fail_on_write: bool,
    }

    impl Write for FailingOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fail_on_write {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    let tmp = TempDir::new("ev-cli-output");
    let source = tmp.dir.join("doc.txt");
    fs::write(&source, b"CLI evidence content").unwrap();
    let store = tmp.dir.join("store");
    let receipt = evidence::put(&tmp.root, &store, &source).unwrap();
    let uri = receipt.as_object().unwrap()["uri"].as_str().unwrap();
    let args = vec![
        "--store".into(),
        "store".into(),
        "verify".into(),
        uri.into(),
    ];

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    assert_eq!(
        evidence::run_cli_with(&tmp.root, &args, &mut stdout, &mut stderr),
        0
    );
    assert!(stderr.is_empty());
    assert_eq!(
        parse_unique_json(&stdout).unwrap().as_object().unwrap()["status"].as_str(),
        Some("available")
    );

    for fail_on_write in [true, false] {
        assert_eq!(
            evidence::run_cli_with(
                &tmp.root,
                &args,
                FailingOutput { fail_on_write },
                &mut stderr
            ),
            1,
            "failed stdout must be reported (fail_on_write={fail_on_write})"
        );
        let error = parse_unique_json(&stderr).unwrap();
        let error = error.as_object().unwrap();
        assert_eq!(error["status"].as_str(), Some("error"));
        assert_eq!(
            error["message"].as_str(),
            Some("Cannot write evidence result to stdout")
        );
        stderr.clear();
    }
}

#[test]
fn test_concurrent_identical_content_evidence_put_idempotency() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let tmp = TempDir::new("ev-concurrent");
    let source = tmp.dir.join("shared.bin");
    let content: Vec<u8> = (0..131_072).map(|i| (i % 251) as u8).collect();
    fs::write(&source, &content).unwrap();
    let store = tmp.dir.join("store");
    let expected = evidence::receipt(&content);
    let uri = expected.as_object().unwrap()["uri"]
        .as_str()
        .unwrap()
        .to_string();

    let n_threads = 8;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::with_capacity(n_threads);
    for _ in 0..n_threads {
        let b = Arc::clone(&barrier);
        let root = tmp.root.clone();
        let store_c = store.clone();
        let source_c = source.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            evidence::put(&root, &store_c, &source_c)
        }));
    }

    for h in handles {
        let rec = h.join().unwrap().unwrap();
        assert_eq!(rec, expected);
    }

    let (status, data) = evidence::inspect(&tmp.root, &store, &uri, true).unwrap();
    assert_eq!(
        status.as_object().unwrap()["status"].as_str(),
        Some("available")
    );
    assert_eq!(data.unwrap(), content);

    // Concurrent writers leave no `.tmp-dir-*` staging directories.
    for entry in fs::read_dir(&store).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".tmp-dir-"),
            "unexpected leftover staging dir: {name}"
        );
    }
}

#[test]
fn test_ava_evidence_cli_rejects_empty_evidence_root_without_fallback() {
    let tmp = TempDir::new("ev-empty-root");
    let source = tmp.dir.join("doc.txt");
    fs::write(&source, b"CLI evidence content").unwrap();
    let store = tmp.dir.join("store");

    // Place valid evidence in the fallback root and create a directory whose name is
    // three spaces. An incorrect fallback or a lookup using the literal value could
    // then succeed, so the assertions can detect either behavior.
    let rec = evidence::put(&tmp.root, &store, &source).unwrap();
    let uri = rec.as_object().unwrap()["uri"].as_str().unwrap();
    let put_store = tmp.dir.join("should-not-exist");
    let blank_dir = tmp.dir.join("   ");
    fs::create_dir(&blank_dir).unwrap();
    fs::write(blank_dir.join("doc.txt"), b"blank dir evidence content").unwrap();
    let blank_put_store = blank_dir.join("should-not-exist");

    for blank in ["", "   ", "\t"] {
        // A blank `AVA_EVIDENCE_ROOT` makes `verify` fail even when both fallbacks
        // and the literal whitespace directory exist.
        let out = Command::new(evidence_bin())
            .current_dir(&tmp.dir)
            .args(["--store", "store", "verify", uri])
            .env("AVA_EVIDENCE_ROOT", blank)
            .env("AVA_CUSTODY_ROOT", &tmp.dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let err_json = parse_unique_json(&out.stderr).unwrap();
        let err_obj = err_json.as_object().unwrap();
        assert_eq!(err_obj["status"].as_str(), Some("error"));
        assert_eq!(err_obj["message"].as_str(), Some("empty AVA_EVIDENCE_ROOT"));

        // A blank `AVA_EVIDENCE_ROOT` also makes `put` fail with `AVA_CUSTODY_ROOT`
        // unset, leaving both working-directory paths untouched.
        let out = Command::new(evidence_bin())
            .current_dir(&tmp.dir)
            .args(["--store", "should-not-exist", "put", "doc.txt"])
            .env("AVA_EVIDENCE_ROOT", blank)
            .env_remove("AVA_CUSTODY_ROOT")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let err_json = parse_unique_json(&out.stderr).unwrap();
        let err_obj = err_json.as_object().unwrap();
        assert_eq!(err_obj["status"].as_str(), Some("error"));
        assert_eq!(err_obj["message"].as_str(), Some("empty AVA_EVIDENCE_ROOT"));
        assert!(!put_store.exists());
        assert!(!blank_put_store.exists());

        // If `AVA_EVIDENCE_ROOT` is unset, a blank `AVA_CUSTODY_ROOT` produces
        // `empty AVA_CUSTODY_ROOT` and leaves both working-directory paths untouched.
        let out = Command::new(evidence_bin())
            .current_dir(&tmp.dir)
            .args(["--store", "should-not-exist", "put", "doc.txt"])
            .env_remove("AVA_EVIDENCE_ROOT")
            .env("AVA_CUSTODY_ROOT", blank)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let err_json = parse_unique_json(&out.stderr).unwrap();
        let err_obj = err_json.as_object().unwrap();
        assert_eq!(err_obj["status"].as_str(), Some("error"));
        assert_eq!(err_obj["message"].as_str(), Some("empty AVA_CUSTODY_ROOT"));
        assert!(!put_store.exists());
        assert!(!blank_put_store.exists());
    }
}

#[test]
fn test_read_to_output_single_pass_error_precedence_and_temp_cleanup() {
    let tmp = TempDir::new("ev-read-precedence");
    let source = tmp.dir.join("doc.txt");
    let original = b"exact length evidence payload!!";
    fs::write(&source, original).unwrap();
    let store = tmp.dir.join("store");

    let rec = evidence::put(&tmp.root, &store, &source).unwrap();
    let uri = rec.as_object().unwrap()["uri"].as_str().unwrap();
    let (payload, _) = evidence::locations(&tmp.root, &store, uri).unwrap();

    // Tamper payload bytes while keeping exact byteLength so only hashing detects corruption.
    let mut tampered = original.to_vec();
    tampered[0] ^= 0xff;
    assert_eq!(tampered.len(), original.len());
    fs::write(&payload, &tampered).unwrap();

    // 1. Tampered payload + absent output file -> integrity_mismatch, no output or .tmp-* left.
    let absent_out = tmp.dir.join("absent-out.txt");
    let st = evidence::read_to_output(&tmp.root, &store, uri, &absent_out).unwrap();
    assert_eq!(
        st.as_object().unwrap()["status"].as_str(),
        Some("integrity_mismatch")
    );
    assert!(!absent_out.exists());
    assert!(fs::read_dir(&tmp.dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .all(|e| !e.file_name().to_string_lossy().starts_with(".tmp-")));

    // 2. Tampered payload + already-existing output file -> integrity_mismatch before AlreadyExists.
    let existing_out = tmp.dir.join("existing-out.txt");
    fs::write(&existing_out, b"keep-existing").unwrap();
    let st = evidence::read_to_output(&tmp.root, &store, uri, &existing_out).unwrap();
    assert_eq!(
        st.as_object().unwrap()["status"].as_str(),
        Some("integrity_mismatch")
    );
    assert_eq!(fs::read(&existing_out).unwrap(), b"keep-existing");

    // 3. Tampered payload + escaping output path -> integrity_mismatch before invalid path error.
    let st = evidence::read_to_output(&tmp.root, &store, uri, "../outside-out.txt").unwrap();
    assert_eq!(
        st.as_object().unwrap()["status"].as_str(),
        Some("integrity_mismatch")
    );

    // 4. Valid payload + already-existing output file -> AlreadyExists error, file untouched.
    fs::write(&payload, original).unwrap();
    let err = evidence::read_to_output(&tmp.root, &store, uri, &existing_out).unwrap_err();
    assert!(matches!(
        err,
        evidence::EvidenceError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(fs::read(&existing_out).unwrap(), b"keep-existing");

    // 5. Missing payload + already-existing output file -> unavailable before AlreadyExists.
    fs::remove_file(&payload).unwrap();
    let st = evidence::read_to_output(&tmp.root, &store, uri, &existing_out).unwrap();
    assert_eq!(
        st.as_object().unwrap()["status"].as_str(),
        Some("unavailable")
    );
    assert_eq!(fs::read(&existing_out).unwrap(), b"keep-existing");
}
