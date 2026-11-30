use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use cbom::bom::{DocMeta, Inventory};
use cbom::policy::{self, FailOn};
use cbom::rules;
use cbom::scan::{deps, rel_path, sbom, source};

#[derive(Parser)]
#[command(
    name = "cbom",
    version,
    about = "Generate a CycloneDX 1.6 Cryptography Bill of Materials"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a repository and write a CBOM.
    Scan(ScanArgs),
    /// List the detection rules.
    Rules {
        /// Use this rules file instead of the built-in rules.
        #[arg(long)]
        rules: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Repository root to scan.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Name recorded as metadata.component (defaults to the root directory name).
    #[arg(long)]
    name: Option<String>,
    /// CycloneDX SBOM(s) to lift crypto libraries from. Globs are expanded.
    #[arg(long = "sbom", value_name = "GLOB")]
    sboms: Vec<String>,
    /// Also scan installed dependencies (node_modules, site-packages).
    #[arg(long)]
    deep: bool,
    /// Extra dependency directory for --deep (node_modules or site-packages).
    #[arg(long = "dep-root", value_name = "DIR")]
    dep_roots: Vec<PathBuf>,
    /// Glob (relative to root) to exclude from the first-party scan. Repeatable.
    #[arg(long = "exclude", value_name = "GLOB")]
    excludes: Vec<String>,
    /// Output file, or `-` for stdout.
    #[arg(long, short, default_value = "-")]
    output: String,
    /// Fail (exit 1) when first-party code uses crypto at or above this level.
    #[arg(long, value_enum, default_value_t = FailOn::Weak)]
    fail_on: FailOn,
    /// Apply --fail-on to dependency findings too.
    #[arg(long)]
    fail_on_deps: bool,
    /// Omit the timestamp so identical inputs give byte-identical output.
    #[arg(long)]
    reproducible: bool,
    /// Maximum evidence occurrences recorded per asset.
    #[arg(long, default_value_t = 25)]
    max_occurrences: usize,
    /// Use this rules file instead of the built-in rules.
    #[arg(long)]
    rules: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan(args) => scan(args),
        Command::Rules { rules } => list_rules(rules).map(|()| ExitCode::SUCCESS),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn list_rules(path: Option<PathBuf>) -> Result<()> {
    for r in rules::load_from(path.as_deref())? {
        let langs: Vec<String> = r
            .languages
            .iter()
            .map(|l| format!("{l:?}").to_lowercase())
            .collect();
        println!("{:<28} {:<18} {}", r.id, langs.join(","), r.description);
    }
    Ok(())
}

fn scan(args: ScanArgs) -> Result<ExitCode> {
    let root = args
        .root
        .canonicalize()
        .with_context(|| format!("root {} does not exist", args.root.display()))?;
    let rules = rules::load_from(args.rules.as_deref())?;

    let mut findings = source::scan_first_party(&root, &args.excludes, &rules)?;

    let mut dep_roots = Vec::new();
    if args.deep {
        dep_roots = deps::discover(&root);
        for p in &args.dep_roots {
            let p = p
                .canonicalize()
                .with_context(|| format!("--dep-root {} does not exist", p.display()))?;
            let d = deps::DepRoot::from_path(p);
            if !dep_roots.contains(&d) {
                dep_roots.push(d);
            }
        }
        for d in &dep_roots {
            eprintln!("deep scan: {}", rel_path(&root, d.path()));
        }
        findings.extend(deps::scan_dependencies(&root, &dep_roots, &rules)?);
    }

    let sbom_paths = sbom::expand(&args.sboms)?;
    let libraries = sbom::read_libraries(&sbom_paths, &root)?;

    let inventory = Inventory::build(findings, libraries, args.max_occurrences.max(1));

    let name = args.name.unwrap_or_else(|| {
        root.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "project".into())
    });
    let timestamp = (!args.reproducible).then(|| {
        time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .expect("RFC 3339 formatting")
    });
    let meta = DocMeta {
        name,
        timestamp,
        deep: args.deep,
        sbom_inputs: sbom_paths
            .iter()
            .map(|p| rel_path(&root, &p.canonicalize().unwrap_or_else(|_| p.clone())))
            .collect(),
    };
    let doc = inventory.to_cyclonedx(&meta);
    let mut text = serde_json::to_string_pretty(&doc)?;
    text.push('\n');

    if args.output == "-" {
        std::io::stdout().write_all(text.as_bytes())?;
    } else {
        std::fs::write(&args.output, &text).with_context(|| format!("writing {}", args.output))?;
    }

    let (failures, warnings) = policy::evaluate(&inventory, args.fail_on, args.fail_on_deps);
    let fp = inventory
        .assets
        .values()
        .filter(|a| a.first_party > 0)
        .count();
    eprintln!(
        "cbom: {} crypto assets ({} in first-party code), {} crypto libraries, {} dependency roots",
        inventory.assets.len(),
        fp,
        inventory.libraries.len(),
        dep_roots.len()
    );
    for w in &warnings {
        let scope = if w.locations.is_empty() {
            format!("{} dependency occurrence(s)", w.dependency_occurrences)
        } else {
            format!("{} first-party occurrence(s)", w.locations.len())
        };
        eprintln!(
            "  warning [{}] {}: {} ({scope})",
            w.severity.as_str(),
            w.asset,
            w.reason
        );
    }
    for f in &failures {
        eprintln!("  FAIL [{}] {}: {}", f.severity.as_str(), f.asset, f.reason);
        for o in &f.locations {
            match o.line {
                Some(l) => eprintln!("      at {}:{l}", o.location),
                None => eprintln!("      at {}", o.location),
            }
        }
        if f.locations.is_empty() {
            eprintln!(
                "      in {} dependency occurrence(s)",
                f.dependency_occurrences
            );
        }
    }
    if failures.is_empty() {
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("cbom: policy failed ({} violation(s))", failures.len());
        Ok(ExitCode::from(1))
    }
}
