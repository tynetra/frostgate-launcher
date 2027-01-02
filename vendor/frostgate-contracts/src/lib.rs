pub mod catalog;
use anyhow::{Result, ensure};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    #[schemars(range(min = 1, max = 1))]
    pub schema_version: u8,
    pub product_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub component: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<catalog::Metadata>,
    pub release_id: String,
    pub version: String,
    pub game_build: u32,
    pub created_at: String,
    pub min_launcher_version: String,
    #[schemars(length(min = 1))]
    pub files: Vec<Entry>,
    pub release_notes: String,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub size: u64,
    #[schemars(regex(pattern = "^[a-f0-9]{64}$"))]
    pub sha256: String,
    pub object: String,
    pub category: Category,
    pub deltas: Vec<Delta>,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    GameCore,
    GameModifications,
    Localization,
    ManagedAddon,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Delta {
    pub algorithm: String,
    pub format_version: u8,
    pub from_sha256: String,
    pub to_sha256: String,
    pub size: u64,
    pub sha256: String,
    pub object: String,
}
pub fn safe_path(path: &str) -> Result<()> {
    ensure!(path.len() <= 1024, "Path too long");
    for part in path.split('/') {
        ensure!(
            !part.is_empty()
                && part.len() <= 255
                && !part.ends_with(['.', ' '])
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b" ._-()[]+".contains(&c)),
            "Unsafe path"
        );
        let name = part
            .split('.')
            .next()
            .unwrap()
            .trim_end()
            .to_ascii_uppercase();
        ensure!(
            !matches!(name.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                && !(name.len() == 4
                    && (name.starts_with("COM") || name.starts_with("LPT"))
                    && name.as_bytes()[3].is_ascii_digit()),
            "Device name"
        );
    }
    Ok(())
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
fn object(kind: &str, h: &str, k: &str) -> Result<()> {
    ensure!(
        digest(h) && k == format!("{kind}/sha256/{}/{h}", &h[..2]),
        "Invalid CAS key"
    );
    Ok(())
}
impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if !self.component.is_empty() {
            catalog::validate_component(&self.component)?;
        }
        if let Some(meta) = &self.metadata {
            meta.validate(&self.component)?;
        }
        ensure!(
            self.schema_version == 1 && self.game_build > 0 && !self.files.is_empty(),
            "Unsupported or empty release"
        );
        ensure!(
            (1..=64).contains(&self.product_id.len())
                && self
                    .product_id
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
            "Product ID"
        );
        let id = uuid::Uuid::parse_str(&self.release_id)?;
        ensure!(
            !id.is_nil() && id.to_string() == self.release_id,
            "Release ID"
        );
        semver::Version::parse(&self.version)?;
        semver::Version::parse(&self.min_launcher_version)?;
        time::OffsetDateTime::parse(
            &self.created_at,
            &time::format_description::well_known::Rfc3339,
        )?;
        let mut seen = BTreeSet::new();
        let mut total = 0u64;
        for f in &self.files {
            safe_path(&f.path)?;
            let lower = f.path.to_lowercase();
            ensure!(
                !matches!(
                    lower.split('/').next(),
                    Some("wtf" | "cache" | "logs" | "errors" | "screenshots")
                ) && !lower.split('/').any(|p| p == "savedvariables")
                    && !lower.ends_with(".fgsecret")
                    && !lower.ends_with(".fgtransfer")
                    && !lower.ends_with(".fgkey"),
                "Protected file"
            );
            match f.category {
                Category::GameCore | Category::GameModifications => ensure!(
                    self.component.is_empty()
                        && !lower.starts_with("interface/addons/")
                        && !lower
                            .strip_prefix("data/")
                            .and_then(|s| s.split_once('/'))
                            .is_some_and(
                                |(n, _)| n.len() == 4 && n.bytes().all(|b| b.is_ascii_alphabetic())
                            ),
                    "Core scope"
                ),
                Category::Localization => ensure!(
                    self.component.starts_with("Data/")
                        && self.component.ends_with('/')
                        && self.component.len() == 10
                        && f.path.starts_with(&self.component),
                    "Locale scope"
                ),
                Category::ManagedAddon => ensure!(
                    self.component.starts_with("Interface/AddOns/")
                        && self.component.ends_with('/')
                        && self.component.matches('/').count() == 3
                        && f.path.starts_with(&self.component),
                    "Addon scope"
                ),
            }
            let p = f.path.to_ascii_lowercase();
            ensure!(seen.insert(p), "Duplicate file");
            total = total
                .checked_add(f.size)
                .ok_or_else(|| anyhow::anyhow!("Overflow"))?;
            ensure!(total <= 9007199254740991, "Size outside safe integer range");
            object("objects", &f.sha256, &f.object)?;
            let mut sources = BTreeSet::new();
            for d in &f.deltas {
                ensure!(
                    matches!(d.algorithm.as_str(), "xdelta3" | "fg-block")
                        && d.format_version == 1
                        && digest(&d.from_sha256)
                        && d.from_sha256 != f.sha256
                        && d.to_sha256 == f.sha256
                        && d.size > 0
                        && d.size < f.size
                        && sources.insert(&d.from_sha256),
                    "Invalid delta"
                );
                object("deltas", &d.sha256, &d.object)?;
            }
        }
        for path in &seen {
            for (i, _) in path.match_indices('/') {
                ensure!(!seen.contains(&path[..i]), "File is used as directory")
            }
        }
        Ok(())
    }
    pub fn sign(&mut self, key: &SigningKey) -> Result<(Vec<u8>, Signature)> {
        self.validate()?;
        self.files.sort_by(|a, b| a.path.cmp(&b.path));
        for f in &mut self.files {
            f.deltas.sort_by(|a, b| a.from_sha256.cmp(&b.from_sha256));
        }
        let bytes = serde_json::to_vec(self)?;
        let sig = key.sign(&bytes);
        Ok((bytes, sig))
    }
    pub fn verify(
        bytes: &[u8],
        signature: &Signature,
        key: &VerifyingKey,
        product: &str,
    ) -> Result<Self> {
        key.verify_strict(bytes, signature)?;
        let m: Self = serde_json::from_slice(bytes)?;
        m.validate()?;
        ensure!(m.product_id == product, "Wrong product");
        Ok(m)
    }
}
#[test]
fn rejects_windows_aliases() {
    for p in [
        "a//b", "../x", "C:/wow", "a:ads", "con.txt", "Lpt1", "a.", "a ", "a\\b", "/x", "aux .txt",
    ] {
        assert!(safe_path(p).is_err(), "{p}")
    }
}
#[test]
fn signed_fixture() -> Result<()> {
    let raw = include_str!("../../../contracts/examples/manifest.json");
    let mut m: Manifest = serde_json::from_str(raw)?;
    let schema = serde_json::to_value(schemars::schema_for!(Manifest))?;
    assert!(jsonschema::is_valid(&schema, &serde_json::from_str(raw)?));
    let key = SigningKey::from_bytes(&[7; 32]);
    let (mut bytes, sig) = m.sign(&key)?;
    let public = key.verifying_key();
    Manifest::verify(&bytes, &sig, &public, "fixture")?;
    assert!(Manifest::verify(&bytes, &sig, &public, "other").is_err());
    bytes[0] ^= 1;
    assert!(Manifest::verify(&bytes, &sig, &public, "fixture").is_err());
    m.files[0].object.push('a');
    assert!(m.validate().is_err());
    Ok(())
}
pub mod rotation;
pub mod route;

#[test]
fn protected_scopes() {
    let mut m: Manifest =
        serde_json::from_str(include_str!("../../../contracts/examples/manifest.json")).unwrap();
    m.validate().unwrap();
    for path in [
        "Data/ruRU/a.bin",
        "WTF/account",
        "Logs/a",
        "a.FGKEY",
        "Interface/AddOns/Main/a",
    ] {
        m.files[0].path = path.into();
        assert!(m.validate().is_err(), "{path}");
    }
    for path in ["Data/1234/", "Interface/AddOns/A/B/"] {
        assert!(catalog::validate_component(path).is_err());
    }
}
