# cbom — Cryptography Bill of Materials generator

A small Rust CLI that inventories the cryptography a project uses and writes it as a
[CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) CBOM. It can also fail CI
when first-party code uses broken cryptography.

## Evidence sources

| Source | What is found | Flag |
| --- | --- | --- |
| First-party code | Python, JS/TS, Dockerfiles and config files are matched against [`rules/crypto-rules.toml`](rules/crypto-rules.toml): hashes, ciphers and modes, key generation and sizes, KDFs, CSPRNG, TLS versions, JWT algorithms. Key and certificate files are detected too (by type only; their contents are never copied). | always |
| Installed dependencies | Runs the same rules over `node_modules` and virtualenv `site-packages`. Each hit is attributed to its owning package (purl and version). Test, doc and example directories are skipped. | `--deep` |
| SBOMs | Components of CycloneDX SBOMs that are known crypto libraries (OpenSSL, Nettle, GMP, libxcrypt, certifi, cryptography, jose…). These become `library` components, deduplicated by purl. | `--sbom GLOB` |

## Output

- Each algorithm, protocol, certificate or key becomes a `cryptographic-asset` component. It carries `cryptoProperties` (primitive, parameter set, mode, crypto functions, classical and NIST quantum security levels).
- `evidence.occurrences` records the file and line of each use. It is capped per asset with `--max-occurrences`.
- The `properties` field records occurrence counts (first-party and dependency), the rules that matched, and any `cbom:weakness`.
- The `dependencies` graph has three kinds of entry:
  - root → first-party assets and crypto libraries
  - library → the assets found in it
  - each asset itself
- `--reproducible` omits the timestamp. The serial number is always derived from the content, so the same inputs give byte-identical output.

## Policy

The tool exits with `1` when **first-party** code contains anything at or above `--fail-on`. The levels are:

- `weak` (default): MD4/MD5, SHA-1, DES/3DES/RC4/RC2/Blowfish/CAST5/IDEA, ECB mode, RSA/DSA/DH keys below 2048 bits, SSL or TLS below 1.2, JWT `none`, or a committed private key or keystore.
- `deprecated`: also fails on legacy algorithms such as HMAC-SHA1, RIPEMD-160 and DSA.
- `none`: reports only.

Dependency findings are printed as warnings. Add `--fail-on-deps` to make them fail too.

Exit codes: `0` ok, `1` policy violation, `2` usage or I/O error.

## Usage

```bash
cargo run --release -- scan \
  --root .. \
  --sbom '../sbom/*.cdx.json' \
  --deep \
  --reproducible \
  --output ../sbom/cbom.cdx.json

cargo run -- rules          # list detection rules
```

A `.cbomignore` file (gitignore syntax) at the scan root excludes paths from the first-party scan. `.gitignore` is honoured too, and so is `--exclude GLOB`. This repository's `.cbomignore` excludes the rule definitions and tests, which contain weak algorithm names on purpose.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check        # advisories, licences, sources
```

Add detections by appending a `[[rule]]` to `rules/crypto-rules.toml`. The named captures `alg`, `bits`, `mode`, `ver` and `fn` feed the classifier in `src/algorithms.rs`. Add a unit test for any new spelling the classifier has to normalise.
