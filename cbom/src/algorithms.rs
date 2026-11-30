//! Normalises the many spellings of cryptographic algorithms found in code
//! (`hashlib.sha256`, `createCipheriv('aes-256-gcm')`, `{ name: 'AES-GCM' }`,
//! JWT `HS256`, ...) into a canonical description that maps onto CycloneDX
//! 1.6 `algorithmProperties`.

/// CycloneDX 1.6 `algorithmProperties.primitive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primitive {
    Drbg,
    Mac,
    BlockCipher,
    StreamCipher,
    Signature,
    Hash,
    Pke,
    Xof,
    Kdf,
    KeyAgree,
    Ae,
    Other,
    Unknown,
}

impl Primitive {
    pub fn as_str(self) -> &'static str {
        match self {
            Primitive::Drbg => "drbg",
            Primitive::Mac => "mac",
            Primitive::BlockCipher => "block-cipher",
            Primitive::StreamCipher => "stream-cipher",
            Primitive::Signature => "signature",
            Primitive::Hash => "hash",
            Primitive::Pke => "pke",
            Primitive::Xof => "xof",
            Primitive::Kdf => "kdf",
            Primitive::KeyAgree => "key-agree",
            Primitive::Ae => "ae",
            Primitive::Other => "other",
            Primitive::Unknown => "unknown",
        }
    }
}

/// How bad a finding is from a policy point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Legacy but not broken; reported as a warning.
    Deprecated,
    /// Broken or unsafe; fails the policy for first-party code.
    Weak,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Deprecated => "deprecated",
            Severity::Weak => "weak",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weakness {
    pub severity: Severity,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Algorithm {
    /// Canonical display name, e.g. `AES-256-GCM`, `SHA-256`, `RSA-2048`.
    pub name: String,
    pub primitive: Primitive,
    /// `parameterSetIdentifier`: key size, curve, or digest size.
    pub parameter_set: Option<String>,
    /// CycloneDX mode enum value (`cbc`, `ecb`, `gcm`, ..., `other`).
    pub mode: Option<String>,
    pub classical_security_level: Option<u32>,
    pub nist_quantum_security_level: Option<u32>,
    pub weakness: Option<Weakness>,
}

impl Algorithm {
    fn new(name: impl Into<String>, primitive: Primitive) -> Self {
        Self {
            name: name.into(),
            primitive,
            parameter_set: None,
            mode: None,
            classical_security_level: None,
            nist_quantum_security_level: None,
            weakness: None,
        }
    }

    fn params(mut self, p: impl Into<String>) -> Self {
        self.parameter_set = Some(p.into());
        self
    }

    fn levels(mut self, classical: Option<u32>, quantum: u32) -> Self {
        self.classical_security_level = classical;
        self.nist_quantum_security_level = Some(quantum);
        self
    }

    fn weak(mut self, reason: &str) -> Self {
        self.weakness = Some(Weakness {
            severity: Severity::Weak,
            reason: reason.to_string(),
        });
        self
    }

    fn deprecated(mut self, reason: &str) -> Self {
        if self.weakness.is_none() {
            self.weakness = Some(Weakness {
                severity: Severity::Deprecated,
                reason: reason.to_string(),
            });
        }
        self
    }

    /// Stable identifier used to aggregate occurrences and build `bom-ref`s.
    pub fn key(&self) -> String {
        slug(&self.name)
    }
}

pub fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut dash = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Classify an algorithm string as written in code.
///
/// `bits` is a key size captured separately (e.g. `modulusLength: 1024`) and
/// `mode` a block-cipher mode captured separately (e.g. `AES.MODE_ECB`).
pub fn classify(raw: &str, bits: Option<u32>, mode: Option<&str>) -> Algorithm {
    let s = raw.trim().to_ascii_lowercase().replace(['_', '/'], "-");

    if let Some(m) = s.strip_prefix("mode:") {
        return block_mode(m);
    }
    if let Some(h) = s.strip_prefix("hmac-").or_else(|| s.strip_prefix("hmac")) {
        if !h.is_empty() {
            return hmac(h);
        }
    }
    if let Some(a) = hash(&s) {
        return a;
    }
    if let Some(a) = jwt(&s) {
        return a;
    }
    if let Some(a) = asymmetric(&s, bits) {
        return a;
    }
    if let Some(a) = kdf_and_misc(&s) {
        return a;
    }
    if let Some(a) = cipher(&s, bits, mode) {
        return a;
    }
    Algorithm::new(raw.trim().to_ascii_uppercase(), Primitive::Unknown)
}

fn hash(s: &str) -> Option<Algorithm> {
    let compact = s.replace('-', "");
    let a = match compact.as_str() {
        "md2" | "md4" | "md5" => {
            let name = compact.to_ascii_uppercase();
            Algorithm::new(name.clone(), Primitive::Hash)
                .levels(None, 0)
                .weak(&format!(
                    "{name} is collision-broken; do not use for security"
                ))
        }
        "sha" | "sha1" => Algorithm::new("SHA-1", Primitive::Hash)
            .levels(None, 0)
            .weak("SHA-1 is collision-broken (SHAttered); use SHA-256 or better"),
        "sha224" => Algorithm::new("SHA-224", Primitive::Hash).levels(Some(112), 1),
        "sha256" => Algorithm::new("SHA-256", Primitive::Hash).levels(Some(128), 2),
        "sha384" => Algorithm::new("SHA-384", Primitive::Hash).levels(Some(192), 4),
        "sha512" => Algorithm::new("SHA-512", Primitive::Hash).levels(Some(256), 5),
        "sha512224" => Algorithm::new("SHA-512/224", Primitive::Hash).levels(Some(112), 1),
        "sha512256" => Algorithm::new("SHA-512/256", Primitive::Hash).levels(Some(128), 2),
        "sha3224" => Algorithm::new("SHA3-224", Primitive::Hash).levels(Some(112), 1),
        "sha3256" | "sha3" => Algorithm::new("SHA3-256", Primitive::Hash).levels(Some(128), 2),
        "sha3384" => Algorithm::new("SHA3-384", Primitive::Hash).levels(Some(192), 4),
        "sha3512" => Algorithm::new("SHA3-512", Primitive::Hash).levels(Some(256), 5),
        "shake128" => Algorithm::new("SHAKE128", Primitive::Xof).levels(Some(128), 2),
        "shake256" => Algorithm::new("SHAKE256", Primitive::Xof).levels(Some(256), 5),
        "blake2b" | "blake2b512" => Algorithm::new("BLAKE2b", Primitive::Hash).levels(Some(256), 5),
        "blake2s" | "blake2s256" => Algorithm::new("BLAKE2s", Primitive::Hash).levels(Some(128), 2),
        "blake3" => Algorithm::new("BLAKE3", Primitive::Hash).levels(Some(128), 2),
        "sm3" => Algorithm::new("SM3", Primitive::Hash).levels(Some(128), 2),
        "ripemd160" | "rmd160" => Algorithm::new("RIPEMD-160", Primitive::Hash)
            .levels(Some(80), 0)
            .deprecated("RIPEMD-160 offers only 80-bit collision resistance"),
        _ => return None,
    };
    Some(a)
}

fn hmac(h: &str) -> Algorithm {
    let inner = hash(h).unwrap_or_else(|| Algorithm::new(h.to_ascii_uppercase(), Primitive::Hash));
    let mut a = Algorithm::new(format!("HMAC-{}", inner.name), Primitive::Mac);
    a.classical_security_level = inner.classical_security_level;
    a.nist_quantum_security_level = inner.nist_quantum_security_level;
    if inner.weakness.is_some() {
        // HMAC does not rely on collision resistance, so HMAC-MD5/HMAC-SHA1
        // are legacy rather than broken.
        a = a.deprecated(&format!(
            "HMAC built on {} is legacy; prefer HMAC-SHA-256",
            inner.name
        ));
    }
    a
}

fn jwt(s: &str) -> Option<Algorithm> {
    if !s.is_ascii() {
        return None;
    }
    let (fam, size) = s.split_at(s.len().min(2));
    let size: Option<u32> = size.parse().ok().filter(|n| [256, 384, 512].contains(n));
    let a = match (fam, size) {
        ("hs", Some(n)) => hmac(&format!("sha{n}")),
        ("rs", Some(n)) => {
            Algorithm::new(format!("RSASSA-PKCS1-v1_5-SHA{n}"), Primitive::Signature)
                .levels(Some(112), 0)
        }
        ("ps", Some(n)) => {
            Algorithm::new(format!("RSASSA-PSS-SHA{n}"), Primitive::Signature).levels(Some(112), 0)
        }
        ("es", Some(n)) => {
            let curve = match n {
                256 => "P-256",
                384 => "P-384",
                _ => "P-521",
            };
            Algorithm::new(format!("ECDSA-{curve}-SHA{n}"), Primitive::Signature)
                .params(curve)
                .levels(Some(n / 2), 0)
        }
        _ => match s {
            "eddsa" => Algorithm::new("EdDSA", Primitive::Signature).levels(Some(128), 0),
            "none" => Algorithm::new("JWT-none", Primitive::Signature)
                .weak("JWT 'none' algorithm disables signature verification"),
            _ => return None,
        },
    };
    Some(a)
}

fn rsa_levels(a: Algorithm, bits: Option<u32>, what: &str) -> Algorithm {
    match bits {
        Some(b) => {
            let classical = match b {
                0..=1023 => 0,
                1024..=2047 => 80,
                2048..=3071 => 112,
                3072..=7679 => 128,
                7680..=15359 => 192,
                _ => 256,
            };
            let mut a = a.params(b.to_string()).levels(Some(classical), 0);
            a.name = format!("{}-{b}", a.name);
            if b < 2048 {
                a = a.weak(&format!("{what} keys below 2048 bits are breakable"));
            }
            a
        }
        None => a.levels(None, 0),
    }
}

fn asymmetric(s: &str, bits: Option<u32>) -> Option<Algorithm> {
    let a = match s {
        "rsa" => rsa_levels(Algorithm::new("RSA", Primitive::Pke), bits, "RSA"),
        "rsa-oaep" => rsa_levels(Algorithm::new("RSA-OAEP", Primitive::Pke), bits, "RSA"),
        "rsa-pss" => rsa_levels(Algorithm::new("RSA-PSS", Primitive::Signature), bits, "RSA"),
        "rsassa-pkcs1-v1-5" => rsa_levels(
            Algorithm::new("RSASSA-PKCS1-v1_5", Primitive::Signature),
            bits,
            "RSA",
        ),
        "dsa" => rsa_levels(Algorithm::new("DSA", Primitive::Signature), bits, "DSA")
            .deprecated("DSA is withdrawn for signature generation (FIPS 186-5)"),
        "dh" => rsa_levels(Algorithm::new("DH", Primitive::KeyAgree), bits, "DH"),
        "ecdsa" => Algorithm::new("ECDSA", Primitive::Signature).levels(None, 0),
        "ecdh" => Algorithm::new("ECDH", Primitive::KeyAgree).levels(None, 0),
        "ec" => Algorithm::new("EC", Primitive::Other).levels(None, 0),
        "ed25519" => Algorithm::new("Ed25519", Primitive::Signature).levels(Some(128), 0),
        "ed448" => Algorithm::new("Ed448", Primitive::Signature).levels(Some(224), 0),
        "x25519" => Algorithm::new("X25519", Primitive::KeyAgree).levels(Some(128), 0),
        "x448" => Algorithm::new("X448", Primitive::KeyAgree).levels(Some(224), 0),
        "secp256r1" | "prime256v1" | "p-256" => curve("P-256", 128),
        "secp384r1" | "p-384" => curve("P-384", 192),
        "secp521r1" | "p-521" => curve("P-521", 256),
        "secp256k1" => curve("secp256k1", 128),
        "secp224r1" | "p-224" => curve("P-224", 112),
        _ => return None,
    };
    Some(a)
}

fn curve(name: &str, classical: u32) -> Algorithm {
    Algorithm::new(format!("EC-{name}"), Primitive::Other)
        .params(name)
        .levels(Some(classical), 0)
}

fn kdf_and_misc(s: &str) -> Option<Algorithm> {
    let a = match s {
        "pbkdf2" => Algorithm::new("PBKDF2", Primitive::Kdf),
        "hkdf" => Algorithm::new("HKDF", Primitive::Kdf),
        "scrypt" => Algorithm::new("scrypt", Primitive::Kdf),
        "bcrypt" => Algorithm::new("bcrypt", Primitive::Kdf),
        "argon2" | "argon2id" => Algorithm::new("Argon2id", Primitive::Kdf),
        "argon2i" => Algorithm::new("Argon2i", Primitive::Kdf),
        "csprng" => Algorithm::new("CSPRNG", Primitive::Drbg),
        "hmac" => Algorithm::new("HMAC", Primitive::Mac),
        "fernet" => Algorithm::new("Fernet", Primitive::Ae)
            .params("128")
            .levels(Some(128), 1),
        _ => return None,
    };
    Some(a)
}

fn mode_enum(m: &str) -> &'static str {
    match m {
        "ecb" => "ecb",
        "cbc" => "cbc",
        "ccm" => "ccm",
        "gcm" => "gcm",
        "cfb" | "cfb8" | "cfb1" => "cfb",
        "ofb" => "ofb",
        "ctr" => "ctr",
        _ => "other",
    }
}

const MODES: &[&str] = &[
    "ecb", "cbc", "ccm", "gcm", "cfb", "cfb8", "cfb1", "ofb", "ctr", "xts", "ocb", "ocb3", "wrap",
    "kw", "eax", "siv", "gcm-siv",
];

fn block_mode(m: &str) -> Algorithm {
    let m = m.to_ascii_lowercase();
    let mut a = Algorithm::new(
        format!("{}-mode", m.to_ascii_uppercase()),
        Primitive::BlockCipher,
    );
    a.mode = Some(mode_enum(&m).to_string());
    if m == "ecb" {
        a = a.weak("ECB mode leaks plaintext patterns");
    }
    a
}

fn cipher(s: &str, bits: Option<u32>, mode: Option<&str>) -> Option<Algorithm> {
    // Python `cryptography` AEAD class names.
    match s {
        "aesgcm" => return Some(aes(bits, Some("gcm"), Primitive::Ae)),
        "aesccm" => return Some(aes(bits, Some("ccm"), Primitive::Ae)),
        "aesocb3" => return Some(aes(bits, Some("ocb"), Primitive::Ae)),
        "aessiv" | "aesgcmsiv" => return Some(aes(bits, Some("siv"), Primitive::Ae)),
        "aes-kw" | "aeskw" => return Some(aes(bits, Some("kw"), Primitive::BlockCipher)),
        "chacha20poly1305"
        | "chacha20-poly1305"
        | "xchacha20poly1305"
        | "chacha20-poly1305-ietf" => {
            return Some(
                Algorithm::new("ChaCha20-Poly1305", Primitive::Ae)
                    .params("256")
                    .levels(Some(256), 5),
            );
        }
        _ => {}
    }

    let tokens: Vec<&str> = s.split('-').filter(|t| !t.is_empty()).collect();
    let first = *tokens.first()?;
    let mut size: Option<u32> = bits;
    let mut found_mode: Option<String> = mode.map(|m| m.to_ascii_lowercase());
    for t in &tokens[1..] {
        if let Ok(n) = t.parse::<u32>() {
            size = size.or(Some(n));
        } else if MODES.contains(t) && found_mode.is_none() {
            found_mode = Some((*t).to_string());
        }
    }

    let (family, embedded) = split_family(first);
    let size = size.or(embedded);
    let m = found_mode.as_deref();

    let a = match family {
        "aes" | "rijndael" => aes(size, m, Primitive::BlockCipher),
        "des" if tokens.get(1) == Some(&"ede3") || tokens.get(1) == Some(&"ede") => {
            sym("3DES", Primitive::BlockCipher, None, m)
                .levels(Some(112), 0)
                .weak("3DES (64-bit block) is disallowed by NIST SP 800-131A")
        }
        "des3" | "3des" | "tripledes" | "desede" => sym("3DES", Primitive::BlockCipher, None, m)
            .levels(Some(112), 0)
            .weak("3DES (64-bit block) is disallowed by NIST SP 800-131A"),
        "des" => sym("DES", Primitive::BlockCipher, None, m)
            .levels(Some(56), 0)
            .weak("DES has a 56-bit key and is trivially brute-forced"),
        "rc4" | "arc4" | "arcfour" => sym("RC4", Primitive::StreamCipher, None, None)
            .levels(None, 0)
            .weak("RC4 keystream biases make it insecure"),
        "rc2" | "arc2" => sym("RC2", Primitive::BlockCipher, None, m)
            .levels(None, 0)
            .weak("RC2 is obsolete and weak"),
        "bf" | "blowfish" => sym("Blowfish", Primitive::BlockCipher, None, m)
            .levels(None, 0)
            .weak("Blowfish has a 64-bit block (Sweet32)"),
        "cast" | "cast5" | "cast128" => sym("CAST5", Primitive::BlockCipher, None, m)
            .levels(None, 0)
            .weak("CAST5 has a 64-bit block (Sweet32)"),
        "idea" => sym("IDEA", Primitive::BlockCipher, None, m)
            .levels(None, 0)
            .weak("IDEA has a 64-bit block (Sweet32)"),
        "chacha20" | "chacha" => {
            sym("ChaCha20", Primitive::StreamCipher, Some(256), None).levels(Some(256), 5)
        }
        "salsa20" => sym("Salsa20", Primitive::StreamCipher, Some(256), None).levels(Some(256), 5),
        "rabbit" => sym("Rabbit", Primitive::StreamCipher, Some(128), None)
            .levels(Some(128), 1)
            .deprecated("Rabbit is not a standardised cipher"),
        "camellia" | "aria" | "sm4" | "seed" => {
            let name = match family {
                "sm4" => "SM4".to_string(),
                "seed" => "SEED".to_string(),
                f => {
                    let mut c = f.chars();
                    c.next()
                        .map(|h| h.to_ascii_uppercase().to_string() + c.as_str())
                        .unwrap_or_default()
                }
            };
            sym(&name, Primitive::BlockCipher, size, m)
        }
        _ => return None,
    };
    Some(a)
}

/// Splits `aes256` into (`aes`, Some(256)) for families that embed a key size.
fn split_family(tok: &str) -> (&str, Option<u32>) {
    for family in ["aes", "camellia", "aria", "rijndael"] {
        if let Some(rest) = tok.strip_prefix(family) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return (family, rest.parse().ok());
            }
        }
    }
    (tok, None)
}

fn sym(name: &str, primitive: Primitive, size: Option<u32>, mode: Option<&str>) -> Algorithm {
    let mut full = name.to_string();
    if let Some(n) = size {
        full.push_str(&format!("-{n}"));
    }
    if let Some(m) = mode {
        full.push_str(&format!("-{}", m.to_ascii_uppercase()));
    }
    let mut a = Algorithm::new(full, primitive);
    if let Some(n) = size {
        a.parameter_set = Some(n.to_string());
    }
    if let Some(m) = mode {
        a.mode = Some(mode_enum(m).to_string());
        if m == "ecb" {
            a = a.weak("ECB mode leaks plaintext patterns");
        }
    }
    a
}

fn aes(size: Option<u32>, mode: Option<&str>, primitive: Primitive) -> Algorithm {
    let primitive = match mode {
        Some("gcm" | "ccm" | "ocb" | "ocb3" | "siv" | "gcm-siv" | "eax") => Primitive::Ae,
        _ => primitive,
    };
    let a = sym("AES", primitive, size, mode);
    match size {
        Some(128) => a.levels(Some(128), 1),
        Some(192) => a.levels(Some(192), 3),
        Some(256) => a.levels(Some(256), 5),
        _ => a,
    }
}

/// Canonical (name, version, weakness) for a TLS/SSL protocol version string.
pub fn protocol(raw: Option<&str>) -> (String, Option<String>, Option<Weakness>) {
    let Some(raw) = raw else {
        return ("TLS".into(), None, None);
    };
    let s = raw.trim().to_ascii_lowercase().replace(['_', 'v'], "");
    let weak = |r: &str| {
        Some(Weakness {
            severity: Severity::Weak,
            reason: r.to_string(),
        })
    };
    match s.as_str() {
        "ssl2" => (
            "SSL".into(),
            Some("2.0".into()),
            weak("SSL 2.0 is broken (RFC 6176)"),
        ),
        "ssl3" => (
            "SSL".into(),
            Some("3.0".into()),
            weak("SSL 3.0 is broken (POODLE, RFC 7568)"),
        ),
        "tls1" | "tls1.0" | "tls10" => (
            "TLS".into(),
            Some("1.0".into()),
            weak("TLS 1.0 is deprecated (RFC 8996)"),
        ),
        "tls1.1" | "tls11" => (
            "TLS".into(),
            Some("1.1".into()),
            weak("TLS 1.1 is deprecated (RFC 8996)"),
        ),
        "tls1.2" | "tls12" => ("TLS".into(), Some("1.2".into()), None),
        "tls1.3" | "tls13" => ("TLS".into(), Some("1.3".into()), None),
        _ => ("TLS".into(), None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weak(a: &Algorithm) -> bool {
        a.weakness
            .as_ref()
            .is_some_and(|w| w.severity == Severity::Weak)
    }

    #[test]
    fn hashes() {
        assert_eq!(classify("sha256", None, None).name, "SHA-256");
        assert_eq!(classify("SHA-256", None, None).name, "SHA-256");
        assert_eq!(classify("sha3_256", None, None).name, "SHA3-256");
        assert_eq!(classify("sha512_256", None, None).name, "SHA-512/256");
        assert!(weak(&classify("md5", None, None)));
        assert!(weak(&classify("SHA1", None, None)));
        assert!(!weak(&classify("blake2b", None, None)));
    }

    #[test]
    fn ciphers() {
        let a = classify("aes-256-gcm", None, None);
        assert_eq!(a.name, "AES-256-GCM");
        assert_eq!(a.primitive, Primitive::Ae);
        assert_eq!(a.mode.as_deref(), Some("gcm"));
        assert_eq!(a.nist_quantum_security_level, Some(5));

        assert_eq!(classify("aes256", None, None).name, "AES-256");
        assert_eq!(classify("AES-GCM", None, None).name, "AES-GCM");
        assert!(weak(&classify("aes-128-ecb", None, None)));
        assert!(weak(&classify("AES", None, Some("ECB"))));
        assert!(weak(&classify("des-ede3-cbc", None, None)));
        assert_eq!(classify("des-ede3-cbc", None, None).name, "3DES-CBC");
        assert!(weak(&classify("TripleDES", None, None)));
        assert!(weak(&classify("rc4", None, None)));
        assert!(weak(&classify("bf-cbc", None, None)));
        assert_eq!(
            classify("chacha20-poly1305", None, None).primitive,
            Primitive::Ae
        );
        assert_eq!(classify("AESGCM", None, None).name, "AES-GCM");
    }

    #[test]
    fn asymmetric_key_sizes() {
        assert!(weak(&classify("rsa", Some(1024), None)));
        let ok = classify("rsa", Some(3072), None);
        assert!(!weak(&ok));
        assert_eq!(ok.name, "RSA-3072");
        assert_eq!(ok.classical_security_level, Some(128));
        assert_eq!(classify("secp256r1", None, None).name, "EC-P-256");
    }

    #[test]
    fn jwt_and_hmac() {
        assert_eq!(classify("HS256", None, None).name, "HMAC-SHA-256");
        assert_eq!(classify("ES384", None, None).name, "ECDSA-P-384-SHA384");
        assert!(weak(&classify("none", None, None)));
        let h = classify("HmacMD5", None, None);
        assert_eq!(h.name, "HMAC-MD5");
        assert_eq!(h.weakness.unwrap().severity, Severity::Deprecated);
    }

    #[test]
    fn modes_and_protocols() {
        assert!(weak(&classify("mode:ECB", None, None)));
        assert!(!weak(&classify("mode:GCM", None, None)));
        assert_eq!(protocol(Some("TLSv1_2")).1.as_deref(), Some("1.2"));
        assert!(protocol(Some("TLSv1")).2.is_some());
        assert!(protocol(Some("SSLv3")).2.is_some());
        assert!(protocol(Some("TLSv1.3")).2.is_none());
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("SHA-512/256"), "sha-512-256");
        assert_eq!(slug("AES-256-GCM"), "aes-256-gcm");
    }
}
