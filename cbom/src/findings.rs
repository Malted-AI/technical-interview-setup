//! Raw detections produced by the scanners, before aggregation.

use crate::algorithms::{self, Algorithm, Severity, Weakness};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    Npm,
    Pypi,
}

impl Ecosystem {
    pub fn purl(self, name: &str, version: Option<&str>) -> String {
        let (ty, name) = match self {
            Ecosystem::Npm => ("npm", name.replace('@', "%40")),
            Ecosystem::Pypi => ("pypi", name.to_ascii_lowercase().replace(['_', '.'], "-")),
        };
        match version {
            Some(v) => format!("pkg:{ty}/{name}@{v}"),
            None => format!("pkg:{ty}/{name}"),
        }
    }
}

/// Who the code containing a finding belongs to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Owner {
    FirstParty,
    Package {
        ecosystem: Ecosystem,
        name: String,
        version: Option<String>,
    },
}

impl Owner {
    pub fn is_first_party(&self) -> bool {
        matches!(self, Owner::FirstParty)
    }

    pub fn purl(&self) -> Option<String> {
        match self {
            Owner::FirstParty => None,
            Owner::Package {
                ecosystem,
                name,
                version,
            } => Some(ecosystem.purl(name, version.as_deref())),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Owner::FirstParty => "first-party".into(),
            Owner::Package { name, version, .. } => match version {
                Some(v) => format!("dependency {name}@{v}"),
                None => format!("dependency {name}"),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterialKind {
    Certificate,
    PrivateKey,
    PublicKey,
    Keystore,
}

impl MaterialKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MaterialKind::Certificate => "certificate",
            MaterialKind::PrivateKey => "private-key",
            MaterialKind::PublicKey => "public-key",
            MaterialKind::Keystore => "keystore",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Asset {
    Algorithm(Algorithm),
    Protocol {
        name: String,
        version: Option<String>,
        weakness: Option<Weakness>,
    },
    Material {
        kind: MaterialKind,
        /// Repository-relative path of the file; materials are per file.
        path: String,
        /// Number of certificates in a PEM bundle.
        count: usize,
    },
}

impl Asset {
    pub fn protocol(ver: Option<&str>) -> Self {
        let (name, version, weakness) = algorithms::protocol(ver);
        Asset::Protocol {
            name,
            version,
            weakness,
        }
    }

    /// Aggregation key; also the suffix of the component `bom-ref`.
    pub fn key(&self) -> String {
        match self {
            Asset::Algorithm(a) => format!("algorithm/{}", a.key()),
            Asset::Protocol { name, version, .. } => match version {
                Some(v) => format!("protocol/{}", algorithms::slug(&format!("{name} {v}"))),
                None => format!("protocol/{}", algorithms::slug(name)),
            },
            Asset::Material { kind, path, .. } => {
                format!("{}/{}", kind.as_str(), algorithms::slug(path))
            }
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            Asset::Algorithm(a) => a.name.clone(),
            Asset::Protocol { name, version, .. } => match version {
                Some(v) => format!("{name} {v}"),
                None => name.clone(),
            },
            Asset::Material { kind, path, .. } => format!("{} {path}", kind.as_str()),
        }
    }

    /// Weakness of the asset itself, independent of where it was found.
    /// Committed private keys are only a problem in first-party code, which
    /// the policy decides; here they are reported as weak unconditionally.
    pub fn weakness(&self) -> Option<Weakness> {
        match self {
            Asset::Algorithm(a) => a.weakness.clone(),
            Asset::Protocol { weakness, .. } => weakness.clone(),
            Asset::Material { kind, .. } => match kind {
                MaterialKind::PrivateKey | MaterialKind::Keystore => Some(Weakness {
                    severity: Severity::Weak,
                    reason: "private key material is committed alongside the code".into(),
                }),
                _ => None,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub asset: Asset,
    pub functions: Vec<String>,
    /// Path relative to the scan root (or dependency root), `/`-separated.
    pub location: String,
    pub line: Option<usize>,
    pub rule: String,
    pub owner: Owner,
}
