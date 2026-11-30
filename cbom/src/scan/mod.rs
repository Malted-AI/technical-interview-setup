pub mod deps;
pub mod sbom;
pub mod source;

use std::path::Path;

/// `/`-separated path of `path` relative to `base` (falls back to `path`).
pub fn rel_path(base: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(base).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}
