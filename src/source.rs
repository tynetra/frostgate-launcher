use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use frostgate_contracts::{Manifest, catalog::Catalog};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io::Read, time::Duration};

pub const PRODUCT: &str = "frostgate-game";
pub const BUILD: u32 = 12340;
const CDN: Option<&str> = option_env!("FROSTGATE_CDN");
const PUBLIC: Option<&str> = option_env!("FROSTGATE_PUBLIC_KEY");

pub trait Source {
    fn open(&self, key: &str) -> Result<Option<Box<dyn Read>>>;
    fn metadata(&self, key: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let Some(reader) = self.open(key)? else {
            return Ok(None);
        };
        let mut buf = Vec::new();
        reader.take(limit + 1).read_to_end(&mut buf)?;
        ensure!(buf.len() as u64 <= limit, "Слишком большой документ");
        Ok(Some(buf))
    }
    fn required(&self, key: &str, limit: u64) -> Result<Vec<u8>> {
        self.metadata(key, limit)?
            .with_context(|| format!("На сервере нет {key}"))
    }
}
pub struct Cdn {
    client: reqwest::blocking::Client,
    base: reqwest::Url,
}
impl Cdn {
    pub fn configured() -> bool {
        CDN.is_some() && PUBLIC.is_some()
    }
    pub fn connect() -> Result<(Self, VerifyingKey)> {
        let mut base = reqwest::Url::parse(CDN.context("Адрес обновлений не настроен")?)?;
        ensure!(
            base.scheme() == "https"
                && base.host().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "Нужен HTTPS-адрес раздачи"
        );
        if !base.path().ends_with('/') {
            base.path_segments_mut()
                .map_err(|_| anyhow::anyhow!("CDN"))?
                .push("");
        }
        let raw = PUBLIC.context("Нет ключа Publisher")?.trim();
        ensure!(raw.len() == 64 && raw.is_ascii(), "Неверный ключ Publisher");
        let mut bytes = [0; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16)?;
        }
        let key = VerifyingKey::from_bytes(&bytes)?;
        let client = reqwest::blocking::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(7200))
            .build()?;
        Ok((Self { client, base }, key))
    }
}
impl Source for Cdn {
    fn open(&self, key: &str) -> Result<Option<Box<dyn Read>>> {
        let url = self.base.join(key)?;
        ensure!(
            url.as_str().starts_with(self.base.as_str()),
            "Недопустимый адрес"
        );
        let mut request = self.client.get(url);
        if key.starts_with("channels/") || key.contains("/manifest.") {
            request = request.timeout(Duration::from_secs(40));
        }
        let response = request
            .send()
            .context("Нет соединения с сервером обновлений")?;
        if response.status() == 404 {
            return Ok(None);
        }
        ensure!(
            response.status() == 200,
            "Сервер вернул HTTP {}",
            response.status()
        );
        Ok(Some(Box::new(response)))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pointer {
    pub product: String,
    pub channel: String,
    pub release: String,
    pub sequence: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub pointer: Pointer,
    pub signature: Vec<u8>,
}
#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Mark {
    pub sequence: u64,
    pub identity: String,
}
impl Mark {
    fn advance(&mut self, sequence: u64, identity: String) -> Result<()> {
        ensure!(
            sequence > 0
                && (sequence > self.sequence
                    || (sequence == self.sequence && identity == self.identity)),
            "Версия канала устарела или подменена"
        );
        *self = Self { sequence, identity };
        Ok(())
    }
}
#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Trust {
    pub core: Mark,
    pub catalog: Mark,
}

fn manifest(
    source: &impl Source,
    key: &VerifyingKey,
    component: &str,
    id: &str,
) -> Result<Manifest> {
    ensure!(
        uuid::Uuid::parse_str(id)?.to_string() == id,
        "Неверный идентификатор версии"
    );
    let prefix = format!("{}releases/{id}/manifest", scope(component));
    let raw = source.required(&format!("{prefix}.json"), 32 << 20)?;
    let sig = Signature::from_slice(&source.required(&format!("{prefix}.sig"), 64)?)?;
    let m = Manifest::verify(&raw, &sig, key, PRODUCT).context("Не удалось проверить манифест")?;
    ensure!(
        m.component == component && m.release_id == id && m.game_build == BUILD,
        "Неверная сборка или компонент"
    );
    ensure!(
        semver::Version::parse(&m.min_launcher_version)?
            <= semver::Version::parse(env!("CARGO_PKG_VERSION"))?,
        "Обновите Frostgate Launcher"
    );
    Ok(m)
}
pub fn scope(component: &str) -> String {
    if component.is_empty() {
        String::new()
    } else {
        format!("components/{component}")
    }
}

pub fn resolve(
    source: &impl Source,
    key: &VerifyingKey,
    trust: &mut Trust,
) -> Result<Vec<Manifest>> {
    let record: Signed = serde_json::from_slice(&source.required("channels/stable.json", 65536)?)?;
    let p = record.pointer;
    key.verify_strict(
        &serde_json::to_vec(&p)?,
        &Signature::from_slice(&record.signature)?,
    )
    .context("Неверная подпись канала")?;
    ensure!(
        p.product == PRODUCT && p.channel == "stable",
        "Неверный канал"
    );
    trust.core.advance(p.sequence, p.release.clone())?;
    let core = manifest(source, key, "", &p.release)?;
    ensure!(
        core.files
            .iter()
            .any(|f| f.path.eq_ignore_ascii_case("Wow.exe")),
        "В выпуске нет Wow.exe"
    );
    let mut manifests = vec![core];
    let Some(raw) = source.metadata("channels/stable.catalog.json", 4 << 20)? else {
        ensure!(
            trust.catalog.sequence == 0,
            "Нет ранее опубликованного каталога"
        );
        return Ok(manifests);
    };
    let catalog = Catalog::verify(&raw, key, PRODUCT, "stable", BUILD)?;
    let signed: frostgate_contracts::catalog::SignedCatalog = serde_json::from_slice(&raw)?;
    trust
        .catalog
        .advance(catalog.sequence, serde_json::to_string(&signed.signature)?)?;
    let packages = catalog.packages;
    let mut selected = BTreeSet::new();
    for locale in ["Data/ruRU/", "Data/enUS/"]
        .into_iter()
        .chain(packages.keys().map(String::as_str))
    {
        if locale.starts_with("Data/") && packages.contains_key(locale) {
            selected.insert(locale.to_owned());
            break;
        }
    }
    selected.extend(
        packages
            .iter()
            .filter(|(_, p)| p.metadata.required)
            .map(|(name, _)| name.clone()),
    );
    loop {
        let n = selected.len();
        for name in selected.clone() {
            for dep in &packages[&name].metadata.dependencies {
                selected.insert(format!(
                    "Interface/AddOns/{}/",
                    dep.split('@').next().unwrap_or_default()
                ));
            }
        }
        if n == selected.len() {
            break;
        }
    }
    for name in selected {
        let entry = &packages[&name];
        let m = manifest(source, key, &name, &entry.release_id)?;
        ensure!(
            m.metadata.as_ref() == Some(&entry.metadata)
                && m.version == entry.version
                && m.files.len() == entry.file_count
                && m.files.iter().map(|f| f.size).sum::<u64>() == entry.size,
            "Пакет расходится с каталогом"
        );
        manifests.push(m);
    }
    Ok(manifests)
}
