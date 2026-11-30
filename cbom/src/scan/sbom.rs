//! Reads CycloneDX SBOMs and picks out components that are cryptographic
//! libraries (TLS stacks, primitive libraries, CA bundles, JWT libraries...).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoLibrary {
    pub purl: String,
    pub name: String,
    pub version: Option<String>,
    pub category: &'static str,
    pub label: &'static str,
    pub sources: BTreeSet<String>,
}

struct Known {
    /// purl types this entry applies to; empty means any OS package type.
    types: &'static [&'static str],
    pattern: Regex,
    category: &'static str,
    label: &'static str,
}

const OS_TYPES: &[&str] = &["deb", "apk", "rpm", "alpm", "generic"];

static KNOWN: LazyLock<Vec<Known>> = LazyLock::new(|| {
    let k = |types: &'static [&'static str], pat: &str, category, label| Known {
        types,
        pattern: Regex::new(pat).expect("valid known-library regex"),
        category,
        label,
    };
    vec![
        // OS packages
        k(
            OS_TYPES,
            r"^(libssl\d|libssl$|openssl$|libcrypto\d)",
            "tls-library",
            "OpenSSL",
        ),
        k(OS_TYPES, r"^libgnutls", "tls-library", "GnuTLS"),
        k(
            OS_TYPES,
            r"^(libnettle|libhogweed)",
            "crypto-primitives",
            "Nettle",
        ),
        k(OS_TYPES, r"^libgcrypt", "crypto-primitives", "libgcrypt"),
        k(
            OS_TYPES,
            r"^libgmp",
            "bignum",
            "GMP (arbitrary precision arithmetic for public-key crypto)",
        ),
        k(OS_TYPES, r"^libsodium", "crypto-primitives", "libsodium"),
        k(
            OS_TYPES,
            r"^(libcrypt\d|libxcrypt)",
            "password-hashing",
            "libxcrypt",
        ),
        k(
            OS_TYPES,
            r"^ca-certificates$",
            "ca-certificates",
            "CA certificate bundle",
        ),
        k(
            OS_TYPES,
            r"^(libk5crypto|libkrb5)",
            "crypto-primitives",
            "MIT Kerberos crypto",
        ),
        k(OS_TYPES, r"^(libssh|openssh)", "ssh", "SSH implementation"),
        k(
            OS_TYPES,
            r"^(sqv|gpgv|gnupg|libgpgme)",
            "signature-verification",
            "OpenPGP signature verification",
        ),
        k(
            OS_TYPES,
            r"^(libmbedcrypto|libmbedtls|libwolfssl|libnss3)",
            "tls-library",
            "TLS library",
        ),
        // Python
        k(
            &["pypi"],
            r"^cryptography$",
            "crypto-primitives",
            "pyca/cryptography",
        ),
        k(&["pypi"], r"^pyopenssl$", "tls-library", "pyOpenSSL"),
        k(
            &["pypi"],
            r"^pycryptodomex?$",
            "crypto-primitives",
            "PyCryptodome",
        ),
        k(
            &["pypi"],
            r"^pynacl$",
            "crypto-primitives",
            "PyNaCl (libsodium)",
        ),
        k(
            &["pypi"],
            r"^certifi$",
            "ca-certificates",
            "Mozilla CA bundle",
        ),
        k(
            &["pypi"],
            r"^truststore$",
            "ca-certificates",
            "OS trust store bridge",
        ),
        k(
            &["pypi"],
            r"^(bcrypt|argon2-cffi|passlib)$",
            "password-hashing",
            "Password hashing",
        ),
        k(
            &["pypi"],
            r"^(pyjwt|python-jose|joserfc|authlib|itsdangerous)$",
            "jwt",
            "Token signing",
        ),
        k(
            &["pypi"],
            r"^(paramiko|asyncssh)$",
            "ssh",
            "SSH implementation",
        ),
        k(
            &["pypi"],
            r"^(ecdsa|rsa)$",
            "crypto-primitives",
            "Pure-Python public-key crypto",
        ),
        // npm
        k(
            &["npm"],
            r"^(node-forge|crypto-js|sjcl|tweetnacl|elliptic|openpgp|crypto-browserify)$",
            "crypto-primitives",
            "JavaScript crypto library",
        ),
        k(
            &["npm"],
            r"^@noble/",
            "crypto-primitives",
            "noble cryptography",
        ),
        k(
            &["npm"],
            r"^(bcrypt|bcryptjs|argon2|scrypt-js)$",
            "password-hashing",
            "Password hashing",
        ),
        k(
            &["npm"],
            r"^(jsonwebtoken|jose|jws|jwa)$",
            "jwt",
            "JWT / JOSE",
        ),
        k(
            &["npm"],
            r"^(selfsigned|pem)$",
            "certificate-tooling",
            "Certificate generation",
        ),
        // Rust / Go
        k(
            &["cargo"],
            r"^(ring|rustls|openssl|aws-lc-rs|sha2|aes-gcm|chacha20poly1305|ed25519-dalek|x25519-dalek|rsa)$",
            "crypto-primitives",
            "Rust crypto crate",
        ),
        k(
            &["golang"],
            r"^golang\.org/x/crypto",
            "crypto-primitives",
            "Go x/crypto",
        ),
    ]
});

/// Minimal purl parser: returns (type, name, version), name without namespace
/// for OS packages and with namespace (scope/group) for language ecosystems.
pub fn parse_purl(purl: &str) -> Option<(String, String, Option<String>)> {
    let rest = purl.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next()?;
    let (ty, path) = rest.split_once('/')?;
    let (path, version) = match path.rsplit_once('@') {
        Some((p, v)) if !p.is_empty() => (p, Some(percent_decode(v))),
        _ => (path, None),
    };
    let path = percent_decode(path);
    let name = match ty {
        "npm" | "golang" => path,
        _ => path.rsplit('/').next().unwrap_or(&path).to_string(),
    };
    Some((ty.to_ascii_lowercase(), name, version))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
            if let Some(b) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Purl without qualifiers/subpath, used to merge duplicates across inputs.
pub fn purl_key(purl: &str) -> String {
    purl.split(['?', '#']).next().unwrap_or(purl).to_string()
}

pub fn classify_purl(purl: &str) -> Option<(&'static str, &'static str)> {
    let (ty, name, _) = parse_purl(purl)?;
    let lname = name.to_ascii_lowercase();
    KNOWN
        .iter()
        .find(|k| k.types.contains(&ty.as_str()) && k.pattern.is_match(&lname))
        .map(|k| (k.category, k.label))
}

fn collect(components: &Value, source: &str, out: &mut Vec<CryptoLibrary>) {
    let Some(list) = components.as_array() else {
        return;
    };
    for c in list {
        if let Some(purl) = c.get("purl").and_then(Value::as_str) {
            if let Some((category, label)) = classify_purl(purl) {
                let (_, name, version) = parse_purl(purl).expect("classified purls parse");
                let key = purl_key(purl);
                if let Some(existing) = out.iter_mut().find(|l| l.purl == key) {
                    existing.sources.insert(source.to_string());
                } else {
                    out.push(CryptoLibrary {
                        purl: key,
                        name,
                        version,
                        category,
                        label,
                        sources: BTreeSet::from([source.to_string()]),
                    });
                }
            }
        }
        if let Some(nested) = c.get("components") {
            collect(nested, source, out);
        }
    }
}

/// Expands the `--sbom` globs (the shell may not have).
pub fn expand(patterns: &[String]) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for pat in patterns {
        let mut matched = false;
        for p in glob::glob(pat).with_context(|| format!("invalid --sbom glob `{pat}`"))? {
            paths.push(p?);
            matched = true;
        }
        if !matched {
            bail!("--sbom `{pat}` matched no files");
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

pub fn read_libraries(paths: &[PathBuf], root: &Path) -> Result<Vec<CryptoLibrary>> {
    let mut out = Vec::new();
    for path in paths {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let json: Value =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if json.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
            bail!("{} is not a CycloneDX JSON document", path.display());
        }
        let abs = path.canonicalize().unwrap_or_else(|_| path.clone());
        let source = format!("sbom:{}", crate::scan::rel_path(root, &abs));
        if let Some(comps) = json.get("components") {
            collect(comps, &source, &mut out);
        }
        if let Some(meta) = json.pointer("/metadata/component") {
            collect(&Value::Array(vec![meta.clone()]), &source, &mut out);
        }
    }
    out.sort_by(|a, b| a.purl.cmp(&b.purl));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_purls() {
        assert_eq!(
            parse_purl("pkg:deb/debian/libssl3t64@3.5.9-1~deb13u1?distro=debian-trixie"),
            Some((
                "deb".into(),
                "libssl3t64".into(),
                Some("3.5.9-1~deb13u1".into())
            ))
        );
        assert_eq!(
            parse_purl("pkg:npm/%40noble/hashes@1.4.0"),
            Some(("npm".into(), "@noble/hashes".into(), Some("1.4.0".into())))
        );
        assert_eq!(
            parse_purl("pkg:deb/debian/libcap2@1%3A2.75-10"),
            Some(("deb".into(), "libcap2".into(), Some("1:2.75-10".into())))
        );
    }

    #[test]
    fn classifies_known_libraries() {
        assert_eq!(
            classify_purl("pkg:deb/debian/libssl3t64@3.5.9").unwrap().1,
            "OpenSSL"
        );
        assert_eq!(
            classify_purl("pkg:pypi/certifi@2026.4.22").unwrap().0,
            "ca-certificates"
        );
        assert!(classify_purl("pkg:npm/%40noble/curves@1.0.0").is_some());
        assert!(classify_purl("pkg:deb/debian/libzstd1@1.5.7").is_none());
        // Language package names must not match OS patterns.
        assert!(classify_purl("pkg:npm/openssl@1.0.0").is_none());
    }

    #[test]
    fn deduplicates_across_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let bom = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
            {"name":"a","purl":"pkg:deb/debian/libssl3t64@3.5.9?distro=trixie"},
            {"name":"b","purl":"pkg:deb/debian/libssl3t64@3.5.9?distro=trixie"},
            {"name":"c","purl":"pkg:deb/debian/libzstd1@1.5.7"}]}"#;
        let a = dir.path().join("a.json");
        let b = dir.path().join("b.json");
        std::fs::write(&a, bom).unwrap();
        std::fs::write(&b, bom).unwrap();
        let libs = read_libraries(&[a, b], dir.path()).unwrap();
        assert_eq!(libs.len(), 1);
        assert_eq!(libs[0].sources.len(), 2);
    }
}
