use super::*;
use std::collections::BTreeMap;
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Metadata {
    pub display_name: String,
    pub native_name: String,
    pub required: bool,
    pub dependencies: Vec<String>,
}
fn dependency(spec: &str) -> (&str, Option<&str>) {
    spec.split_once('@')
        .map_or((spec, None), |(name, req)| (name, Some(req)))
}
pub fn validate_component(path: &str) -> Result<()> {
    let name = path
        .strip_suffix('/')
        .ok_or_else(|| anyhow::anyhow!("Package path"))?;
    safe_path(name)?;
    ensure!(
        name.strip_prefix("Data/")
            .is_some_and(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_alphabetic()))
            || name
                .strip_prefix("Interface/AddOns/")
                .is_some_and(|s| !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))),
        "Invalid component scope"
    );
    Ok(())
}
impl Metadata {
    pub fn validate(&self, path: &str) -> Result<()> {
        ensure!(
            !self.display_name.trim().is_empty()
                && self.display_name.len() <= 150
                && self.native_name.len() <= 150,
            "Invalid package name"
        );
        ensure!(self.dependencies.len() <= 64, "Too many dependencies");
        if path.starts_with("Data/") {
            ensure!(
                !self.required
                    && !self.native_name.trim().is_empty()
                    && self.dependencies.is_empty(),
                "Invalid locale metadata"
            )
        } else {
            ensure!(path.starts_with("Interface/AddOns/"), "Invalid package");
            let mut names = std::collections::BTreeSet::new();
            for dep in &self.dependencies {
                let (dep, req) = dependency(dep);
                if let Some(req) = req {
                    semver::VersionReq::parse(req)?;
                }
                safe_path(dep)?;
                ensure!(
                    names.insert(dep.to_ascii_lowercase()),
                    "Duplicate dependency"
                );
                ensure!(!dep.contains('/'), "Invalid addon name")
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Package {
    pub metadata: Metadata,
    pub version: String,
    pub release_id: String,
    pub size: u64,
    pub file_count: usize,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Catalog {
    pub schema_version: u8,
    pub product: String,
    pub channel: String,
    pub build: u32,
    pub sequence: u64,
    pub packages: BTreeMap<String, Package>,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedCatalog {
    pub catalog: Catalog,
    pub signature: Vec<u8>,
}
impl Catalog {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1
                && self.build > 0
                && self.sequence > 0
                && matches!(self.channel.as_str(), "beta" | "stable"),
            "Catalog version or channel"
        );
        let mut seen = BTreeSet::new();
        let mut ready = BTreeSet::new();
        for (path, p) in &self.packages {
            let name = path
                .strip_suffix('/')
                .ok_or_else(|| anyhow::anyhow!("Package path"))?;
            safe_path(name)?;
            ensure!(
                seen.insert(name.to_ascii_lowercase()),
                "Duplicate component"
            );
            validate_component(path)?;
            ensure!(
                p.file_count > 0
                    && p.size <= 9007199254740991
                    && uuid::Uuid::parse_str(&p.release_id)?.to_string() == p.release_id,
                "Invalid release"
            );
            semver::Version::parse(&p.version)?;
            p.metadata.validate(path)?;
            for spec in &p.metadata.dependencies {
                let (name, req) = dependency(spec);
                let installed = self
                    .packages
                    .get(&format!("Interface/AddOns/{name}/"))
                    .ok_or_else(|| anyhow::anyhow!("Нет зависимости {name}"))?;
                if let Some(req) = req {
                    ensure!(
                        semver::VersionReq::parse(req)?
                            .matches(&semver::Version::parse(&installed.version)?),
                        "Несовместимая версия {spec}"
                    );
                }
            }
        }
        while ready.len() < self.packages.len() {
            let n = ready.len();
            for (path, p) in &self.packages {
                if p.metadata
                    .dependencies
                    .iter()
                    .all(|d| ready.contains(&format!("Interface/AddOns/{}/", dependency(d).0)))
                {
                    ready.insert(path.clone());
                }
            }
            ensure!(
                n != ready.len(),
                "Не найдена зависимость или обнаружен цикл"
            );
        }
        Ok(())
    }
    pub fn sign(self, key: &SigningKey) -> Result<Vec<u8>> {
        self.validate()?;
        let signature = key.sign(&serde_json::to_vec(&self)?).to_bytes().to_vec();
        Ok(serde_json::to_vec(&SignedCatalog {
            catalog: self,
            signature,
        })?)
    }
    pub fn verify(
        data: &[u8],
        public: &VerifyingKey,
        product: &str,
        channel: &str,
        build: u32,
    ) -> Result<Self> {
        let s: SignedCatalog = serde_json::from_slice(data)?;
        let c = s.catalog;
        public.verify_strict(
            &serde_json::to_vec(&c)?,
            &Signature::from_slice(&s.signature)?,
        )?;
        ensure!(
            c.product == product && c.channel == channel && c.build == build,
            "Catalog mismatch"
        );
        c.validate()?;
        Ok(c)
    }
}
#[test]
fn catalog_dependencies() -> Result<()> {
    let mut c = Catalog {
        schema_version: 1,
        product: "test".into(),
        build: 12340,
        channel: "beta".into(),
        sequence: 1,
        packages: BTreeMap::new(),
    };
    let mut p = Package {
        version: "1.0.0".into(),
        release_id: "81963b41-f3ef-4278-b06c-7c854d72b87e".into(),
        size: 3,
        file_count: 1,
        metadata: Metadata {
            display_name: "Test".into(),
            native_name: String::new(),
            required: false,
            dependencies: vec!["Lib".into()],
        },
    };
    c.packages
        .insert("Interface/AddOns/Main/".into(), p.clone());
    assert!(c.validate().is_err());
    p.metadata.dependencies.clear();
    c.packages.insert("Interface/AddOns/Lib/".into(), p);
    c.packages
        .get_mut("Interface/AddOns/Main/")
        .unwrap()
        .metadata
        .dependencies = vec!["Lib@^2".into()];
    assert!(c.validate().is_err());
    c.packages
        .get_mut("Interface/AddOns/Main/")
        .unwrap()
        .metadata
        .dependencies = vec!["Lib@^1".into()];
    let sk = SigningKey::from_bytes(&[8; 32]);
    let bytes = c.sign(&sk)?;
    assert!(Catalog::verify(&bytes, &sk.verifying_key(), "test", "stable", 12340).is_err());
    let mut c = Catalog::verify(&bytes, &sk.verifying_key(), "test", "beta", 12340)?;
    c.packages.remove("Interface/AddOns/Lib/");
    assert!(c.validate().is_err());
    Ok(())
}
