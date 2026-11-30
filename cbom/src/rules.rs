//! Loads and compiles the data-driven detection rules.

use std::path::Path;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;

/// Rules shipped with the binary; `--rules` can replace them.
pub const BUILTIN_RULES: &str = include_str!("../rules/crypto-rules.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    Js,
    Config,
}

impl Language {
    /// Picks the rule language for a file, or `None` if it is not scanned.
    pub fn for_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        let lower = name.to_ascii_lowercase();
        if lower == "dockerfile"
            || lower.starts_with("dockerfile.")
            || lower.ends_with(".dockerfile")
        {
            return Some(Language::Config);
        }
        if lower.starts_with(".env") {
            return Some(Language::Config);
        }
        let ext = lower.rsplit_once('.').map(|(_, e)| e)?;
        match ext {
            "py" | "pyi" => Some(Language::Python),
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => {
                if lower.ends_with(".d.ts") || lower.ends_with(".min.js") {
                    None
                } else {
                    Some(Language::Js)
                }
            }
            "yml" | "yaml" | "toml" | "ini" | "cfg" | "conf" => Some(Language::Config),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    Algorithm,
    Protocol,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    id: String,
    #[serde(default)]
    description: String,
    languages: Vec<Language>,
    kind: RuleKind,
    pattern: String,
    algorithm: Option<String>,
    prefix: Option<String>,
    #[serde(default)]
    functions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RuleFile {
    rule: Vec<RawRule>,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub description: String,
    pub languages: Vec<Language>,
    pub kind: RuleKind,
    pub regex: Regex,
    pub algorithm: Option<String>,
    pub prefix: Option<String>,
    pub functions: Vec<String>,
}

const CRYPTO_FUNCTIONS: &[&str] = &[
    "generate",
    "keygen",
    "encrypt",
    "decrypt",
    "digest",
    "tag",
    "keyderive",
    "sign",
    "verify",
    "encapsulate",
    "decapsulate",
    "other",
    "unknown",
];

pub fn load(source: &str) -> Result<Vec<Rule>> {
    let file: RuleFile = toml::from_str(source).context("parsing rules TOML")?;
    let mut seen = std::collections::HashSet::new();
    file.rule
        .into_iter()
        .map(|r| {
            if !seen.insert(r.id.clone()) {
                bail!("duplicate rule id `{}`", r.id);
            }
            let regex = Regex::new(&r.pattern)
                .with_context(|| format!("compiling pattern for rule `{}`", r.id))?;
            let names: Vec<&str> = regex.capture_names().flatten().collect();
            if r.kind == RuleKind::Algorithm && r.algorithm.is_none() && !names.contains(&"alg") {
                bail!(
                    "rule `{}` needs `algorithm` or an `alg` capture group",
                    r.id
                );
            }
            for f in &r.functions {
                if !CRYPTO_FUNCTIONS.contains(&f.as_str()) {
                    bail!("rule `{}`: unknown crypto function `{f}`", r.id);
                }
            }
            Ok(Rule {
                id: r.id,
                description: r.description,
                languages: r.languages,
                kind: r.kind,
                regex,
                algorithm: r.algorithm,
                prefix: r.prefix,
                functions: r.functions,
            })
        })
        .collect()
}

pub fn load_from(path: Option<&Path>) -> Result<Vec<Rule>> {
    match path {
        Some(p) => {
            let text = std::fs::read_to_string(p)
                .with_context(|| format!("reading rules file {}", p.display()))?;
            load(&text)
        }
        None => load(BUILTIN_RULES),
    }
}

/// Maps a WebCrypto method name to a CycloneDX crypto function.
pub fn webcrypto_function(f: &str) -> &'static str {
    match f {
        "digest" => "digest",
        "encrypt" => "encrypt",
        "decrypt" => "decrypt",
        "sign" => "sign",
        "verify" => "verify",
        "generateKey" => "keygen",
        "deriveKey" | "deriveBits" => "keyderive",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_compile() {
        let rules = load(BUILTIN_RULES).unwrap();
        assert!(rules.len() > 30);
    }

    #[test]
    fn languages() {
        assert_eq!(
            Language::for_path(Path::new("a/b.py")),
            Some(Language::Python)
        );
        assert_eq!(Language::for_path(Path::new("x.tsx")), Some(Language::Js));
        assert_eq!(Language::for_path(Path::new("x.d.ts")), None);
        assert_eq!(Language::for_path(Path::new("x.min.js")), None);
        assert_eq!(
            Language::for_path(Path::new("Dockerfile")),
            Some(Language::Config)
        );
        assert_eq!(Language::for_path(Path::new("README.md")), None);
    }

    #[test]
    fn rejects_bad_rules() {
        let bad = "[[rule]]\nid='x'\nlanguages=['python']\nkind='algorithm'\npattern='foo'\n";
        assert!(load(bad).is_err());
    }
}
