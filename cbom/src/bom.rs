//! Aggregates findings and libraries into a CycloneDX 1.6 CBOM document.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::findings::{Asset, Finding};
use crate::scan::sbom::{CryptoLibrary, classify_purl, purl_key};

pub const ROOT_REF: &str = "root";

#[derive(Debug, Clone)]
pub struct Occurrence {
    pub location: String,
    pub line: Option<usize>,
    pub context: String,
}

#[derive(Debug, Clone)]
pub struct AssetEntry {
    pub asset: Asset,
    pub functions: BTreeSet<String>,
    pub rules: BTreeSet<String>,
    pub occurrences: Vec<Occurrence>,
    pub total: usize,
    pub first_party: usize,
    pub dependency: usize,
    /// First-party occurrences kept for policy reporting (uncapped).
    pub first_party_locations: Vec<Occurrence>,
}

impl AssetEntry {
    pub fn bom_ref(&self) -> String {
        format!("crypto/{}", self.asset.key())
    }
}

#[derive(Debug, Clone)]
pub struct Library {
    pub purl: String,
    pub name: String,
    pub version: Option<String>,
    pub category: String,
    pub label: Option<String>,
    pub sources: BTreeSet<String>,
    pub uses: BTreeSet<String>,
}

#[derive(Debug, Default)]
pub struct Inventory {
    pub assets: BTreeMap<String, AssetEntry>,
    pub libraries: BTreeMap<String, Library>,
}

impl Inventory {
    pub fn build(
        mut findings: Vec<Finding>,
        sbom_libs: Vec<CryptoLibrary>,
        max_occurrences: usize,
    ) -> Self {
        // Directory walk order differs between platforms; sort so the capped
        // occurrence list (and thus the document) is identical everywhere.
        findings.sort_by(|a, b| {
            (!a.owner.is_first_party(), &a.location, a.line, &a.rule).cmp(&(
                !b.owner.is_first_party(),
                &b.location,
                b.line,
                &b.rule,
            ))
        });
        let mut inv = Inventory::default();

        for lib in sbom_libs {
            inv.libraries.insert(
                lib.purl.clone(),
                Library {
                    purl: lib.purl,
                    name: lib.name,
                    version: lib.version,
                    category: lib.category.to_string(),
                    label: Some(lib.label.to_string()),
                    sources: lib.sources,
                    uses: BTreeSet::new(),
                },
            );
        }

        for f in findings {
            let key = f.asset.key();
            let entry = inv.assets.entry(key).or_insert_with(|| AssetEntry {
                asset: f.asset.clone(),
                functions: BTreeSet::new(),
                rules: BTreeSet::new(),
                occurrences: Vec::new(),
                total: 0,
                first_party: 0,
                dependency: 0,
                first_party_locations: Vec::new(),
            });
            entry.functions.extend(f.functions.iter().cloned());
            entry.rules.insert(f.rule.clone());
            entry.total += 1;
            let occ = Occurrence {
                location: f.location.clone(),
                line: f.line,
                context: format!("{}; rule {}", f.owner.label(), f.rule),
            };
            if f.owner.is_first_party() {
                entry.first_party += 1;
                entry.first_party_locations.push(occ.clone());
            } else {
                entry.dependency += 1;
            }
            if entry.occurrences.len() < max_occurrences {
                entry.occurrences.push(occ);
            }
            let bom_ref = entry.bom_ref();

            if let Some(purl) = f.owner.purl() {
                let key = purl_key(&purl);
                let lib = inv.libraries.entry(key.clone()).or_insert_with(|| {
                    let (category, label) = classify_purl(&key)
                        .map(|(c, l)| (c.to_string(), Some(l.to_string())))
                        .unwrap_or_else(|| ("uses-cryptography".to_string(), None));
                    let (name, version) = match &f.owner {
                        crate::findings::Owner::Package { name, version, .. } => {
                            (name.clone(), version.clone())
                        }
                        crate::findings::Owner::FirstParty => unreachable!("has purl"),
                    };
                    Library {
                        purl: key.clone(),
                        name,
                        version,
                        category,
                        label,
                        sources: BTreeSet::new(),
                        uses: BTreeSet::new(),
                    }
                });
                lib.sources.insert("deep-scan".to_string());
                lib.uses.insert(bom_ref);
            }
        }
        inv
    }

    pub fn to_cyclonedx(&self, meta: &DocMeta) -> Value {
        let mut components: Vec<Value> = self.assets.values().map(asset_component).collect();
        components.extend(self.libraries.values().map(library_component));

        let mut root_deps: BTreeSet<String> = self
            .assets
            .values()
            .filter(|a| a.first_party > 0)
            .map(AssetEntry::bom_ref)
            .collect();
        root_deps.extend(self.libraries.keys().cloned());

        let mut dependencies = vec![json!({ "ref": ROOT_REF, "dependsOn": root_deps })];
        for lib in self.libraries.values() {
            dependencies.push(json!({ "ref": lib.purl, "dependsOn": lib.uses }));
        }
        for a in self.assets.values() {
            dependencies.push(json!({ "ref": a.bom_ref(), "dependsOn": [] }));
        }

        let body = json!({ "components": components, "dependencies": dependencies });
        // Deterministic serial number: same inventory => same document.
        let serial = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, body.to_string().as_bytes());

        let mut metadata = json!({
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "cbom",
                    "version": env!("CARGO_PKG_VERSION"),
                    "description": env!("CARGO_PKG_DESCRIPTION"),
                }]
            },
            "component": {
                "type": "application",
                "bom-ref": ROOT_REF,
                "name": meta.name,
            },
            "properties": [
                { "name": "cbom:deep-scan", "value": meta.deep.to_string() },
                { "name": "cbom:sbom-inputs", "value": meta.sbom_inputs.join(",") },
            ],
        });
        if let Some(ts) = &meta.timestamp {
            metadata["timestamp"] = json!(ts);
        }

        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": format!("urn:uuid:{serial}"),
            "version": 1,
            "metadata": metadata,
            "components": body["components"],
            "dependencies": body["dependencies"],
        })
    }
}

pub struct DocMeta {
    pub name: String,
    pub timestamp: Option<String>,
    pub deep: bool,
    pub sbom_inputs: Vec<String>,
}

fn prop(name: &str, value: impl ToString) -> Value {
    json!({ "name": name, "value": value.to_string() })
}

fn asset_component(e: &AssetEntry) -> Value {
    let crypto = match &e.asset {
        Asset::Algorithm(a) => {
            let mut props = json!({ "primitive": a.primitive.as_str() });
            if let Some(p) = &a.parameter_set {
                props["parameterSetIdentifier"] = json!(p);
            }
            if let Some(m) = &a.mode {
                props["mode"] = json!(m);
            }
            if !e.functions.is_empty() {
                props["cryptoFunctions"] = json!(e.functions);
            }
            if let Some(c) = a.classical_security_level {
                props["classicalSecurityLevel"] = json!(c);
            }
            if let Some(q) = a.nist_quantum_security_level {
                props["nistQuantumSecurityLevel"] = json!(q);
            }
            json!({ "assetType": "algorithm", "algorithmProperties": props })
        }
        Asset::Protocol { version, .. } => {
            let mut props = json!({ "type": "tls" });
            if let Some(v) = version {
                props["version"] = json!(v);
            }
            json!({ "assetType": "protocol", "protocolProperties": props })
        }
        Asset::Material { kind, .. } => match kind {
            crate::findings::MaterialKind::Certificate => json!({
                "assetType": "certificate",
                "certificateProperties": { "certificateFormat": "X.509" },
            }),
            crate::findings::MaterialKind::Keystore => json!({
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": { "type": "key", "format": "keystore" },
            }),
            other => json!({
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": { "type": other.as_str() },
            }),
        },
    };

    let occurrences: Vec<Value> = e
        .occurrences
        .iter()
        .map(|o| {
            let mut v = json!({ "location": o.location, "additionalContext": o.context });
            if let Some(l) = o.line {
                v["line"] = json!(l);
            }
            v
        })
        .collect();

    let mut properties = vec![
        prop("cbom:occurrences", e.total),
        prop("cbom:first-party-occurrences", e.first_party),
        prop("cbom:dependency-occurrences", e.dependency),
        prop(
            "cbom:detected-by",
            e.rules.iter().cloned().collect::<Vec<_>>().join(","),
        ),
    ];
    if let Asset::Material { count, .. } = &e.asset {
        if *count > 1 {
            properties.push(prop("cbom:certificate-count", count));
        }
    }
    if let Some(w) = e.asset.weakness() {
        properties.push(prop("cbom:weakness", w.severity.as_str()));
        properties.push(prop("cbom:weakness-reason", w.reason));
    }

    json!({
        "type": "cryptographic-asset",
        "bom-ref": e.bom_ref(),
        "name": e.asset.display_name(),
        "cryptoProperties": crypto,
        "evidence": { "occurrences": occurrences },
        "properties": properties,
    })
}

fn library_component(l: &Library) -> Value {
    let mut c = json!({
        "type": "library",
        "bom-ref": l.purl,
        "name": l.name,
        "purl": l.purl,
        "properties": [
            prop("cbom:crypto-category", &l.category),
            prop("cbom:sources", l.sources.iter().cloned().collect::<Vec<_>>().join(",")),
        ],
    });
    if let Some(v) = &l.version {
        c["version"] = json!(v);
    }
    if let Some(label) = &l.label {
        c["description"] = json!(label);
    }
    c
}
