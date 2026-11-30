//! Turns weak findings into policy violations.

use crate::algorithms::Severity;
use crate::bom::{Inventory, Occurrence};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FailOn {
    /// Fail on broken algorithms/protocols and committed private keys.
    Weak,
    /// Also fail on deprecated (legacy) algorithms.
    Deprecated,
    /// Report only.
    None,
}

#[derive(Debug)]
pub struct Violation {
    pub asset: String,
    pub severity: Severity,
    pub reason: String,
    pub locations: Vec<Occurrence>,
    pub dependency_occurrences: usize,
}

pub fn evaluate(
    inv: &Inventory,
    fail_on: FailOn,
    include_deps: bool,
) -> (Vec<Violation>, Vec<Violation>) {
    let threshold = match fail_on {
        FailOn::Weak => Some(Severity::Weak),
        FailOn::Deprecated => Some(Severity::Deprecated),
        FailOn::None => None,
    };
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    for entry in inv.assets.values() {
        let Some(w) = entry.asset.weakness() else {
            continue;
        };
        let v = Violation {
            asset: entry.asset.display_name(),
            severity: w.severity,
            reason: w.reason,
            locations: entry.first_party_locations.clone(),
            dependency_occurrences: entry.dependency,
        };
        let relevant = entry.first_party > 0 || include_deps;
        let fails = threshold.is_some_and(|t| w.severity >= t) && relevant;
        if fails {
            failures.push(v);
        } else {
            warnings.push(v);
        }
    }
    (failures, warnings)
}
