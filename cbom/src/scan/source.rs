//! Regex-driven detection over individual files, plus the first-party walk.

use std::path::Path;

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;

use crate::algorithms;
use crate::findings::{Asset, Finding, MaterialKind, Owner};
use crate::rules::{Language, Rule, RuleKind, webcrypto_function};
use crate::scan::rel_path;

/// Files larger than this are skipped (bundles, generated data).
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

const MATERIAL_EXTS: &[&str] = &[
    "pem", "crt", "cer", "der", "key", "p12", "pfx", "jks", "keystore",
];

/// Runs every rule for `lang` over `text`.
pub fn scan_text(
    text: &str,
    lang: Language,
    rules: &[Rule],
    location: &str,
    owner: &Owner,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut line_starts: Option<Vec<usize>> = None;
    for rule in rules.iter().filter(|r| r.languages.contains(&lang)) {
        for caps in rule.regex.captures_iter(text) {
            let whole = caps.get(0).expect("group 0 always matches");
            let starts = line_starts.get_or_insert_with(|| {
                std::iter::once(0)
                    .chain(text.match_indices('\n').map(|(i, _)| i + 1))
                    .collect()
            });
            let line = starts.partition_point(|&s| s <= whole.start());

            let mut functions = rule.functions.clone();
            if let Some(f) = caps.name("fn") {
                functions = vec![webcrypto_function(f.as_str()).to_string()];
            }

            let asset = match rule.kind {
                RuleKind::Protocol => Asset::protocol(caps.name("ver").map(|m| m.as_str())),
                RuleKind::Algorithm => {
                    let raw = match (caps.name("alg"), &rule.algorithm) {
                        (Some(m), _) => m.as_str().to_string(),
                        (None, Some(a)) => a.clone(),
                        (None, None) => continue,
                    };
                    let raw = match &rule.prefix {
                        Some(p) => format!("{p}{raw}"),
                        None => raw,
                    };
                    let bits = caps.name("bits").and_then(|m| m.as_str().parse().ok());
                    let mode = caps.name("mode").map(|m| m.as_str());
                    Asset::Algorithm(algorithms::classify(&raw, bits, mode))
                }
            };

            out.push(Finding {
                asset,
                functions,
                location: location.to_string(),
                line: Some(line),
                rule: rule.id.clone(),
                owner: owner.clone(),
            });
        }
    }
    out
}

/// Classifies a key/certificate file without ever copying its contents out.
pub fn detect_material(path: &Path, location: &str, owner: &Owner) -> Option<Finding> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    if !MATERIAL_EXTS.contains(&ext.as_str()) {
        return None;
    }
    let (kind, count) = match ext.as_str() {
        "p12" | "pfx" | "jks" | "keystore" => (MaterialKind::Keystore, 1),
        "der" | "cer" | "crt" | "pem" | "key" => {
            let bytes = std::fs::read(path).ok()?;
            let head = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_FILE_BYTES as usize)]);
            let certs = head.matches("-----BEGIN CERTIFICATE-----").count();
            if head.contains("PRIVATE KEY-----") {
                (MaterialKind::PrivateKey, 1)
            } else if certs > 0 {
                (MaterialKind::Certificate, certs)
            } else if head.contains("PUBLIC KEY-----") {
                (MaterialKind::PublicKey, 1)
            } else if ext == "key" {
                (MaterialKind::PrivateKey, 1)
            } else if ext == "pem" {
                return None;
            } else {
                (MaterialKind::Certificate, 1)
            }
        }
        _ => return None,
    };
    Some(Finding {
        asset: Asset::Material {
            kind,
            path: location.to_string(),
            count,
        },
        functions: Vec::new(),
        location: location.to_string(),
        line: None,
        rule: "file-material".into(),
        owner: owner.clone(),
    })
}

/// Scans one file: rules for its language, then key/certificate detection.
pub fn scan_file(
    path: &Path,
    location: &str,
    owner: &Owner,
    rules: &[Rule],
    languages: &[Language],
    out: &mut Vec<Finding>,
) {
    if let Some(f) = detect_material(path, location, owner) {
        out.push(f);
        return;
    }
    let Some(lang) = Language::for_path(path) else {
        return;
    };
    if !languages.contains(&lang) {
        return;
    }
    match std::fs::metadata(path) {
        Ok(m) if m.len() <= MAX_FILE_BYTES => {}
        _ => return,
    }
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let text = String::from_utf8_lossy(&bytes);
    out.extend(scan_text(&text, lang, rules, location, owner));
}

/// Walks the repository honouring .gitignore and .cbomignore.
pub fn scan_first_party(root: &Path, excludes: &[String], rules: &[Rule]) -> Result<Vec<Finding>> {
    let mut overrides = OverrideBuilder::new(root);
    for ex in excludes {
        overrides
            .add(&format!("!{ex}"))
            .with_context(|| format!("invalid --exclude glob `{ex}`"))?;
    }
    let overrides = overrides.build()?;

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        .add_custom_ignore_filename(".cbomignore")
        .overrides(overrides)
        .filter_entry(|e| {
            let name = e.file_name();
            !(name == ".git" || name == "node_modules" || name == "target")
        })
        .build();

    let langs = [Language::Python, Language::Js, Language::Config];
    let mut out = Vec::new();
    for entry in walker {
        let entry = entry?;
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let location = rel_path(root, entry.path());
        scan_file(
            entry.path(),
            &location,
            &Owner::FirstParty,
            rules,
            &langs,
            &mut out,
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{BUILTIN_RULES, load};

    fn names(text: &str, lang: Language) -> Vec<String> {
        let rules = load(BUILTIN_RULES).unwrap();
        scan_text(text, lang, &rules, "f", &Owner::FirstParty)
            .into_iter()
            .map(|f| f.asset.display_name())
            .collect()
    }

    #[test]
    fn python_detection() {
        let src = "import hashlib, ssl\nh = hashlib.md5(b'x')\nhashlib.new('sha256')\n\
                   ctx = ssl.create_default_context()\nctx.minimum_version = ssl.TLSVersion.TLSv1_2\n\
                   k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n";
        let n = names(src, Language::Python);
        assert!(n.contains(&"MD5".to_string()), "{n:?}");
        assert!(n.contains(&"SHA-256".to_string()));
        assert!(n.contains(&"TLS".to_string()));
        assert!(n.contains(&"TLS 1.2".to_string()));
        assert!(n.contains(&"RSA-1024".to_string()));
    }

    #[test]
    fn js_detection() {
        let src = "crypto.createHash('sha1');\ncreateCipheriv(\"aes-256-gcm\", k, iv)\n\
                   await crypto.subtle.digest('SHA-384', d)\n\
                   generateKeyPairSync('rsa', {\n  modulusLength: 4096,\n})\n\
                   jwt.sign(p, k, { algorithm: 'HS256' })\n";
        let n = names(src, Language::Js);
        for want in [
            "SHA-1",
            "AES-256-GCM",
            "SHA-384",
            "RSA-4096",
            "HMAC-SHA-256",
        ] {
            assert!(n.contains(&want.to_string()), "missing {want}: {n:?}");
        }
    }

    #[test]
    fn reports_line_numbers() {
        let rules = load(BUILTIN_RULES).unwrap();
        let f = scan_text(
            "a\nb\nhashlib.sha1()\n",
            Language::Python,
            &rules,
            "x.py",
            &Owner::FirstParty,
        );
        assert_eq!(f[0].line, Some(3));
    }

    #[test]
    fn plain_code_has_no_findings() {
        let src = "import random\nx = random.random()\nprint('hash', hash(x))\n";
        assert!(names(src, Language::Python).is_empty());
    }
}
