use anyhow::{Result, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use tauri::Url;
pub const HOME: &str = "https://pub-6bd14c1dd45e47b39a4afc68fe0a9c0d.r2.dev/frostgate-game/";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct List {
    pub product: String,
    pub sequence: u64,
    pub mirrors: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedList {
    pub list: List,
    pub signature: Vec<u8>,
}
pub fn normalize(items: &[String]) -> Result<Vec<String>> {
    ensure!((1..=12).contains(&items.len()), "Нужно от 1 до 12 зеркал");
    let mut out = vec![];
    for item in items {
        let raw = item.trim();
        ensure!(
            raw.len() <= 512
                && !raw.contains(['@', '\\', '%'])
                && !raw.chars().any(char::is_whitespace),
            "Проверьте адрес зеркала"
        );
        let mut url = Url::parse(raw)?;
        ensure!(
            url.scheme() == "https"
                && url.domain().is_some_and(|d| d.contains('.')
                    && !d.ends_with(".local")
                    && !d.ends_with(".localhost"))
                && url.port().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url
                    .path()
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c)),
            "Нужен публичный HTTPS-адрес без параметров и порта"
        );
        if url.path() == "/" {
            url.set_path("/frostgate-game/");
        }
        if !url.path().ends_with('/') {
            url.path_segments_mut().unwrap().push("");
        }
        let value = url.to_string();
        ensure!(!out.contains(&value), "Зеркало указано дважды");
        out.push(value);
    }
    Ok(out)
}
impl SignedList {
    pub fn verify(&self, key: &VerifyingKey) -> Result<()> {
        key.verify_strict(
            &serde_json::to_vec(&self.list)?,
            &Signature::from_slice(&self.signature)?,
        )?;
        ensure!(
            self.list.product == "frostgate-game"
                && self.list.sequence > 0
                && self.list.mirrors == normalize(&self.list.mirrors)?,
            "Некорректный список зеркал"
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn signed_order_and_urls() -> Result<()> {
        let key = SigningKey::from_bytes(&[3; 32]);
        let mirrors = normalize(&[
            "https://pub-6bd14c1dd45e47b39a4afc68fe0a9c0d.r2.dev".into(),
            "https://other.example/files".into(),
        ])?;
        assert_eq!(mirrors, [HOME, "https://other.example/files/"]);
        for bad in [
            "http://bad.example",
            "https://user:pass@bad.example",
            "https://127.0.0.1",
            "https://bad.example/?key=s",
        ] {
            assert!(normalize(&[bad.into()]).is_err());
        }
        assert!(normalize(&[HOME.into(), HOME.into()]).is_err());
        let list = List {
            product: "frostgate-game".into(),
            sequence: 1,
            mirrors,
        };
        let signature = key.sign(&serde_json::to_vec(&list)?).to_bytes().to_vec();
        let mut signed = SignedList { list, signature };
        signed.verify(&key.verifying_key())?;
        signed.list.mirrors.reverse();
        assert!(signed.verify(&key.verifying_key()).is_err());
        Ok(())
    }
}
