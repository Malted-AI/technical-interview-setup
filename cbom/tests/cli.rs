//! End-to-end tests of the `cbom` binary against generated fixture repos.
//! Fixtures are written at runtime so no key material is committed.

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::str::contains;
use serde_json::Value;

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn cbom() -> Command {
    Command::cargo_bin("cbom").unwrap()
}

fn scan_json(root: &Path, extra: &[&str]) -> (Value, i32) {
    let out = cbom()
        .args(["scan", "--reproducible", "--root"])
        .arg(root)
        .args(extra)
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    (doc, out.status.code().unwrap())
}

fn names(doc: &Value) -> Vec<String> {
    doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn clean_repo_passes_and_is_valid_cyclonedx() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "app/util.py",
        "import hashlib\nhashlib.sha256(b'x').hexdigest()\n",
    );
    write(
        dir.path(),
        "web/x.ts",
        "await crypto.subtle.digest('SHA-256', data)\n",
    );

    let (doc, code) = scan_json(dir.path(), &[]);
    assert_eq!(code, 0);
    assert_eq!(doc["bomFormat"], "CycloneDX");
    assert_eq!(doc["specVersion"], "1.6");
    assert!(
        doc["metadata"].get("timestamp").is_none(),
        "reproducible omits timestamp"
    );

    let sha = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "SHA-256")
        .expect("SHA-256 component");
    assert_eq!(sha["type"], "cryptographic-asset");
    assert_eq!(sha["cryptoProperties"]["assetType"], "algorithm");
    assert_eq!(
        sha["cryptoProperties"]["algorithmProperties"]["primitive"],
        "hash"
    );
    assert_eq!(sha["evidence"]["occurrences"].as_array().unwrap().len(), 2);

    // Every dependency ref must point at a declared bom-ref.
    let mut refs: Vec<&str> = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["bom-ref"].as_str().unwrap())
        .collect();
    refs.push("root");
    for d in doc["dependencies"].as_array().unwrap() {
        assert!(refs.contains(&d["ref"].as_str().unwrap()));
        for r in d["dependsOn"].as_array().unwrap() {
            assert!(refs.contains(&r.as_str().unwrap()), "dangling ref {r}");
        }
    }
}

#[test]
fn weak_first_party_crypto_fails_policy() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "svc/legacy.py",
        "import hashlib\n\nhashlib.md5(b'pw')\n",
    );
    write(
        dir.path(),
        "svc/enc.js",
        "crypto.createCipheriv('des-ede3-cbc', k, iv)\n",
    );
    let key_header = ["-----BEGIN", " PRIVATE KEY-----"].concat();
    write(
        dir.path(),
        "certs/server.pem",
        &format!("{key_header}\nAAAA\n"),
    );

    cbom()
        .args(["scan", "--output", "-", "--root"])
        .arg(dir.path())
        .assert()
        .code(1)
        .stderr(contains("FAIL [weak] MD5"))
        .stderr(contains("svc/legacy.py:3"))
        .stderr(contains("3DES-CBC"))
        .stderr(contains("private-key certs/server.pem"));

    let (_, code) = scan_json(dir.path(), &["--fail-on", "none"]);
    assert_eq!(code, 0, "--fail-on none only reports");

    let (_, code) = scan_json(
        dir.path(),
        &["--exclude", "svc/**", "--exclude", "certs/**"],
    );
    assert_eq!(code, 0, "excluded paths are not scanned");
}

#[test]
fn cbomignore_is_honoured() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "fixtures/bad.py", "hashlib.md5()\n");
    write(dir.path(), ".cbomignore", "fixtures/\n");
    let (doc, code) = scan_json(dir.path(), &[]);
    assert_eq!(code, 0);
    assert!(names(&doc).is_empty());
}

#[test]
fn deep_scan_reports_dependencies_without_failing() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "client/node_modules/legacy-hash/package.json",
        r#"{"name":"legacy-hash","version":"0.1.0"}"#,
    );
    write(
        dir.path(),
        "client/node_modules/legacy-hash/index.js",
        "createHash('md5')\n",
    );

    let (doc, code) = scan_json(dir.path(), &["--deep"]);
    assert_eq!(code, 0, "dependency findings warn by default");
    let lib = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "library")
        .expect("owning package recorded");
    assert_eq!(lib["purl"], "pkg:npm/legacy-hash@0.1.0");

    let (_, code) = scan_json(dir.path(), &["--deep", "--fail-on-deps"]);
    assert_eq!(code, 1);
}

#[test]
fn sbom_libraries_are_lifted_and_deduplicated() {
    let dir = tempfile::tempdir().unwrap();
    let bom = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
        {"type":"library","name":"openssl/libssl3t64","version":"3.5.9","purl":"pkg:deb/debian/libssl3t64@3.5.9?distro=debian-trixie"},
        {"type":"library","name":"openssl/libssl3t64","version":"3.5.9","purl":"pkg:deb/debian/libssl3t64@3.5.9?distro=debian-trixie"},
        {"type":"library","name":"certifi","version":"2026.4.22","purl":"pkg:pypi/certifi@2026.4.22"},
        {"type":"library","name":"zlib1g","purl":"pkg:deb/debian/zlib1g@1.3"}]}"#;
    write(dir.path(), "sbom/image.cdx.json", bom);

    let glob = format!("{}/sbom/*.json", dir.path().display());
    let (doc, code) = scan_json(dir.path(), &["--sbom", &glob]);
    assert_eq!(code, 0);
    let libs: Vec<String> = names(&doc);
    assert_eq!(libs, vec!["libssl3t64".to_string(), "certifi".to_string()]);
}

#[test]
fn output_is_reproducible() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "a.py",
        "hashlib.sha512()\nssl.create_default_context()\n",
    );
    let (a, _) = scan_json(dir.path(), &[]);
    let (b, _) = scan_json(dir.path(), &[]);
    assert_eq!(a, b);
}

#[test]
fn bad_sbom_glob_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    cbom()
        .args(["scan", "--sbom", "does-not-exist/*.json", "--root"])
        .arg(dir.path())
        .assert()
        .code(2)
        .stderr(contains("matched no files"));
}

#[test]
fn lists_rules() {
    cbom()
        .arg("rules")
        .assert()
        .success()
        .stdout(contains("py-hashlib"))
        .stdout(contains("js-webcrypto"));
}
