//! Deep scan of installed dependencies (node_modules, Python site-packages).
//! Each hit is attributed to the package that ships the file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use ignore::WalkBuilder;

use crate::findings::{Ecosystem, Finding, Owner};
use crate::rules::{Language, Rule};
use crate::scan::rel_path;
use crate::scan::source::scan_file;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepRoot {
    NodeModules(PathBuf),
    SitePackages(PathBuf),
}

impl DepRoot {
    pub fn path(&self) -> &Path {
        match self {
            DepRoot::NodeModules(p) | DepRoot::SitePackages(p) => p,
        }
    }

    /// Classifies a user-supplied `--dep-root`.
    pub fn from_path(p: PathBuf) -> Self {
        if p.file_name().is_some_and(|n| n == "node_modules") {
            DepRoot::NodeModules(p)
        } else {
            DepRoot::SitePackages(p)
        }
    }
}

/// Directories never descended into during the deep scan: tests, docs and
/// examples ship in many packages but are not part of the runtime.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".bin",
    "__pycache__",
    "test",
    "tests",
    "__tests__",
    "testing",
    "docs",
    "doc",
    "example",
    "examples",
    "benchmark",
    "benchmarks",
    "fixtures",
];

/// Finds top-level `node_modules` and virtualenv `site-packages` under `root`.
pub fn discover(root: &Path) -> Vec<DepRoot> {
    let mut found = Vec::new();
    let walker = WalkBuilder::new(root)
        .standard_filters(false)
        .max_depth(Some(6))
        .filter_entry(|e| {
            let n = e.file_name();
            // Do not descend into a dependency root once found.
            let inside_root = e
                .path()
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|p| p == "node_modules" || p == "site-packages");
            n != ".git" && n != "target" && !inside_root
        })
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_dir()) {
            continue;
        }
        let p = entry.path();
        // Only the outermost node_modules; nested ones are walked from it.
        let nested = p
            .parent()
            .is_some_and(|parent| parent.components().any(|c| c.as_os_str() == "node_modules"));
        if p.file_name().is_some_and(|n| n == "node_modules") && !nested {
            found.push(DepRoot::NodeModules(p.to_path_buf()));
        } else if p.file_name().is_some_and(|n| n == "site-packages")
            && !p.components().any(|c| c.as_os_str() == "node_modules")
        {
            found.push(DepRoot::SitePackages(p.to_path_buf()));
        }
    }
    found.sort_by(|a, b| a.path().cmp(b.path()));
    found.dedup();
    found
}

/// Maps importable top-level names to (distribution name, version).
fn python_index(site: &Path) -> HashMap<String, (String, Option<String>)> {
    let mut index = HashMap::new();
    let Ok(entries) = std::fs::read_dir(site) else {
        return index;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.extension().is_some_and(|e| e == "dist-info") {
            continue;
        }
        let meta = std::fs::read_to_string(dir.join("METADATA")).unwrap_or_default();
        let field = |k: &str| {
            meta.lines()
                .find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()))
        };
        let Some(name) = field("Name:") else {
            continue;
        };
        let version = field("Version:");

        let mut tops: Vec<String> = std::fs::read_to_string(dir.join("top_level.txt"))
            .map(|t| {
                t.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        if tops.is_empty() {
            let record = std::fs::read_to_string(dir.join("RECORD")).unwrap_or_default();
            for line in record.lines() {
                let path = line.split(',').next().unwrap_or_default();
                let first = path.split('/').next().unwrap_or_default();
                if first.is_empty()
                    || first == ".."
                    || first == "__pycache__"
                    || first.ends_with(".dist-info")
                    || first.ends_with(".data")
                {
                    continue;
                }
                let top = first.strip_suffix(".py").unwrap_or(first).to_string();
                if !tops.contains(&top) {
                    tops.push(top);
                }
            }
        }
        for top in tops {
            index.insert(top, (name.clone(), version.clone()));
        }
    }
    index
}

fn npm_owner(
    file: &Path,
    cache: &mut HashMap<PathBuf, Option<(String, Option<String>)>>,
) -> Option<Owner> {
    // Nearest ancestor that is a package directory directly inside node_modules.
    let pkg_dir = file.ancestors().skip(1).find(|a| {
        let Some(parent) = a.parent() else {
            return false;
        };
        if parent.file_name().is_some_and(|n| n == "node_modules") {
            return !a
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('@'));
        }
        parent
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with('@'))
            && parent
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "node_modules")
    })?;
    let info = cache
        .entry(pkg_dir.to_path_buf())
        .or_insert_with(|| {
            let text = std::fs::read_to_string(pkg_dir.join("package.json")).ok()?;
            let json: serde_json::Value = serde_json::from_str(&text).ok()?;
            let name = json.get("name")?.as_str()?.to_string();
            let version = json
                .get("version")
                .and_then(|v| v.as_str())
                .map(String::from);
            Some((name, version))
        })
        .clone()?;
    Some(Owner::Package {
        ecosystem: Ecosystem::Npm,
        name: info.0,
        version: info.1,
    })
}

fn python_owner(
    site: &Path,
    file: &Path,
    index: &HashMap<String, (String, Option<String>)>,
) -> Option<Owner> {
    let rel = file.strip_prefix(site).ok()?;
    let first = rel
        .components()
        .next()?
        .as_os_str()
        .to_string_lossy()
        .to_string();
    let top = first.strip_suffix(".py").unwrap_or(&first).to_string();
    let (name, version) = index.get(&top).cloned().unwrap_or((top, None));
    Some(Owner::Package {
        ecosystem: Ecosystem::Pypi,
        name,
        version,
    })
}

/// Scans every dependency root, returning findings attributed to packages.
pub fn scan_dependencies(
    root: &Path,
    dep_roots: &[DepRoot],
    rules: &[Rule],
) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    for dep in dep_roots {
        let (languages, py_index) = match dep {
            DepRoot::NodeModules(_) => (vec![Language::Js], None),
            DepRoot::SitePackages(p) => (vec![Language::Python], Some(python_index(p))),
        };
        let mut npm_cache = HashMap::new();
        let walker = WalkBuilder::new(dep.path())
            .standard_filters(false)
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                !(e.file_type().is_some_and(|t| t.is_dir()) && SKIP_DIRS.contains(&n.as_ref()))
            })
            .build();
        for entry in walker.flatten() {
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            let path = entry.path();
            let owner = match (&dep, &py_index) {
                (DepRoot::NodeModules(_), _) => npm_owner(path, &mut npm_cache),
                (DepRoot::SitePackages(site), Some(index)) => python_owner(site, path, index),
                _ => None,
            };
            let Some(owner) = owner else {
                continue;
            };
            let location = rel_path(root, path);
            scan_file(path, &location, &owner, rules, &languages, &mut out);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{BUILTIN_RULES, load};
    use std::fs;

    #[test]
    fn attributes_npm_and_python_packages() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let pkg = root.join("node_modules/@scope/hasher");
        fs::create_dir_all(pkg.join("lib")).unwrap();
        fs::write(
            pkg.join("package.json"),
            r#"{"name":"@scope/hasher","version":"1.2.3"}"#,
        )
        .unwrap();
        fs::write(
            pkg.join("lib/index.js"),
            "require('crypto').createHash('md5')",
        )
        .unwrap();
        fs::create_dir_all(pkg.join("test")).unwrap();
        fs::write(pkg.join("test/t.js"), "createHash('sha1')").unwrap();

        let site = root.join(".venv/lib/python3.12/site-packages");
        fs::create_dir_all(site.join("websockets")).unwrap();
        fs::create_dir_all(site.join("websockets-16.0.dist-info")).unwrap();
        fs::write(
            site.join("websockets-16.0.dist-info/METADATA"),
            "Name: websockets\nVersion: 16.0\n",
        )
        .unwrap();
        fs::write(
            site.join("websockets-16.0.dist-info/RECORD"),
            "websockets/handshake.py,,\n",
        )
        .unwrap();
        fs::write(site.join("websockets/handshake.py"), "hashlib.sha1(key)").unwrap();

        let roots = discover(root);
        assert_eq!(roots.len(), 2, "{roots:?}");

        let rules = load(BUILTIN_RULES).unwrap();
        let findings = scan_dependencies(root, &roots, &rules).unwrap();
        assert_eq!(findings.len(), 2, "test dirs must be skipped: {findings:?}");
        let purls: Vec<String> = findings.iter().filter_map(|f| f.owner.purl()).collect();
        assert!(purls.contains(&"pkg:npm/%40scope/hasher@1.2.3".to_string()));
        assert!(purls.contains(&"pkg:pypi/websockets@16.0".to_string()));
    }
}
