//! `cbom`: generate a CycloneDX 1.6 Cryptography Bill of Materials.
//!
//! Sources of evidence:
//! * first-party code (Python, JS/TS, Dockerfiles and config) via regex rules,
//! * installed dependencies (`node_modules`, `site-packages`) with `--deep`,
//! * CycloneDX SBOMs, from which known crypto libraries are lifted.

pub mod algorithms;
pub mod bom;
pub mod findings;
pub mod policy;
pub mod rules;
pub mod scan;
