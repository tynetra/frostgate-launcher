use crate::{
    mirrors::{SignedList, normalize},
    source::{self, Source, Trust},
};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
use frostgate_contracts::Manifest;
use reqwest::{
    Url,
    blocking::{Client, Response},
};
use std::{cell::Cell, io::Read, time::Duration};

const REGISTRY: &str = "https://raw.githubusercontent.com/tynetra/frostgate-launcher/mirrors/";
const CDN: Option<&str> = option_env!("FROSTGATE_CDN");
const PUBLIC: Option<&str> = option_env!("FROSTGATE_PUBLIC_KEY");
pub struct Cdn {
    servers: Vec<Server>,
    preferred: Cell<usize>,
}
struct Server {
    client: Client,
    base: Url,
}

fn discover(repo: &impl Source, home: &impl Source, has_cache: bool) -> Result<Option<Vec<u8>>> {
    match repo.metadata("mirrors.json", 16384) {
        Ok(Some(value)) => Ok(Some(value)),
        _ if has_cache => Ok(None),
        _ => Ok(home
            .metadata("channels/mirrors.json", 16384)
            .unwrap_or_default()),
    }
}
fn select(
    home: &str,
    cached: &mut Option<SignedList>,
    raw: Option<Vec<u8>>,
    key: &VerifyingKey,
) -> Result<Vec<String>> {
    if let Some(old) = cached.as_ref() {
        old.verify(key)?;
    }
    if let Some(bytes) = raw {
        let next: SignedList = serde_json::from_slice(&bytes)?;
        next.verify(key).context("Неверная подпись списка зеркал")?;
        if let Some(old) = cached.as_ref() {
            ensure!(
                next.list.sequence > old.list.sequence || next == *old,
                "Подмена или откат списка зеркал"
            );
        }
        *cached = Some(next);
    }
    Ok(cached
        .as_ref()
        .map(|s| s.list.mirrors.clone())
        .unwrap_or_else(|| vec![home.into()]))
}
impl Cdn {
    pub fn configured() -> bool {
        PUBLIC.is_some()
    }
    pub fn connect(cached: &mut Option<SignedList>, refresh: bool) -> Result<(Self, VerifyingKey)> {
        let raw = PUBLIC.context("Нет ключа Publisher")?.trim();
        ensure!(raw.len() == 64 && raw.is_ascii(), "Неверный ключ Publisher");
        let mut bytes = [0; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16)?;
        }
        let key = VerifyingKey::from_bytes(&bytes)?;
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(45))
            .build()?;
        let home = Server {
            client: client.clone(),
            base: Url::parse(&normalize(&[CDN.unwrap_or(crate::mirrors::HOME).into()])?[0])?,
        };
        let data = if refresh {
            let registry = Server {
                client: client.clone(),
                base: Url::parse(REGISTRY)?,
            };
            discover(&registry, &home, cached.is_some())?
        } else {
            None
        };
        let servers = select(home.base.as_str(), cached, data, &key)?
            .iter()
            .map(|s| {
                Ok(Server {
                    client: client.clone(),
                    base: Url::parse(s)?,
                })
            })
            .collect::<Result<_>>()?;
        Ok((
            Self {
                servers,
                preferred: Cell::new(0),
            },
            key,
        ))
    }
    pub fn resolve(&self, key: &VerifyingKey, trust: &mut Trust) -> Result<Vec<Manifest>> {
        let mut error = anyhow::anyhow!("Нет серверов");
        for server in &self.servers {
            let mut candidate = trust.clone();
            match source::resolve(server, key, &mut candidate) {
                Ok(ms) => {
                    *trust = candidate;
                    return Ok(ms);
                }
                Err(e) => error = e,
            }
        }
        Err(error.context("Не удалось проверить выпуск на зеркалах"))
    }
}
impl Server {
    fn fetch(&self, key: &str, offset: u64) -> Result<Option<(Response, u64)>> {
        let url = self.base.join(key)?;
        ensure!(
            url.as_str().starts_with(self.base.as_str()),
            "Недопустимый адрес"
        );
        let mut request = self.client.get(url);
        if key == "mirrors.json" || key.starts_with("channels/") || key.contains("/manifest.") {
            request = request.timeout(Duration::from_secs(15));
        }
        if offset > 0 {
            request = request.header("Range", format!("bytes={offset}-"));
        }
        let response = request.send()?;
        match response.status().as_u16() {
            404 => Ok(None),
            200 => Ok(Some((response, 0))),
            206 if offset > 0 => {
                ensure!(
                    response
                        .headers()
                        .get("Content-Range")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|s| s.starts_with(&format!("bytes {offset}-"))),
                    "Неверное смещение"
                );
                Ok(Some((response, offset)))
            }
            _ => anyhow::bail!("Сервер вернул HTTP {}", response.status()),
        }
    }
}
impl Source for Server {
    fn open(&self, key: &str) -> Result<Option<Box<dyn Read>>> {
        Ok(self
            .fetch(key, 0)?
            .map(|(r, _)| Box::new(r) as Box<dyn Read>))
    }
}
impl Source for Cdn {
    fn open(&self, key: &str) -> Result<Option<Box<dyn Read>>> {
        self.servers[0].open(key)
    }
    fn verified(&self, index: usize) {
        self.preferred
            .set((self.preferred.get() + index) % self.servers.len())
    }
    fn count(&self) -> usize {
        self.servers.len()
    }
    fn stream(&self, key: &str, index: usize, offset: u64) -> Result<(Box<dyn Read>, u64)> {
        let slot = (self.preferred.get() + index) % self.servers.len();
        let (r, start) = self.servers[slot]
            .fetch(key, offset)?
            .context("Объект не найден")?;
        Ok((Box::new(r), start))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mirrors::List;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn registry_precedence_and_outage() -> Result<()> {
        struct Endpoint(&'static str);
        impl Source for Endpoint {
            fn open(&self, key: &str) -> Result<Option<Box<dyn Read>>> {
                if self.0 == "offline" {
                    anyhow::bail!("offline")
                }
                if self.0 == "unused" {
                    panic!("unexpected request")
                }
                Ok(Some(Box::new(std::io::Cursor::new(
                    key.as_bytes().to_vec(),
                ))))
            }
        }
        let repo = Endpoint("github");
        let unreachable = Endpoint("offline");
        let unused = Endpoint("unused");
        assert_eq!(discover(&repo, &unused, true)?.unwrap(), b"mirrors.json");
        assert!(discover(&unreachable, &unused, true)?.is_none());
        assert_eq!(
            discover(&unreachable, &repo, false)?.unwrap(),
            b"channels/mirrors.json"
        );
        assert!(discover(&unreachable, &unreachable, false)?.is_none());
        Ok(())
    }
    #[test]
    fn range_response_is_checked() -> Result<()> {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let base = Url::parse(&format!("http://{}/", listener.local_addr()?))?;
        let worker = std::thread::spawn(move || {
            for start in [1, 3] {
                let (mut socket, _) = listener.accept().unwrap();
                let headers = BufReader::new(&socket)
                    .lines()
                    .map_while(Result::ok)
                    .take_while(|l| !l.is_empty())
                    .collect::<Vec<_>>();
                assert!(
                    headers
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case("range: bytes=3-"))
                );
                write!(socket,"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-5/6\r\nContent-Length: 3\r\nConnection: close\r\n\r\ndef").unwrap();
            }
        });
        let server = Server {
            base,
            client: Client::builder().no_proxy().build()?,
        };
        assert!(server.fetch("object", 3).is_err());
        let (response, start) = server.fetch("object", 3)?.unwrap();
        assert_eq!(start, 3);
        assert_eq!(response.bytes()?.as_ref(), b"def");
        worker.join().unwrap();
        Ok(())
    }
    #[test]
    fn cache_and_rollback() -> Result<()> {
        let k = SigningKey::from_bytes(&[9; 32]);
        let key = k.verifying_key();
        let signed = |sequence| {
            let list = List {
                product: "frostgate-game".into(),
                sequence,
                mirrors: vec!["https://b.example/files/".into()],
            };
            let signature = k
                .sign(&serde_json::to_vec(&list).unwrap())
                .to_bytes()
                .to_vec();
            Some(serde_json::to_vec(&SignedList { list, signature }).unwrap())
        };
        let mut cache = None;
        assert_eq!(
            select(crate::mirrors::HOME, &mut cache, None, &key)?,
            [crate::mirrors::HOME]
        );
        let urls = select(crate::mirrors::HOME, &mut cache, signed(2), &key)?;
        assert_eq!(select(crate::mirrors::HOME, &mut cache, None, &key)?, urls);
        assert!(select(crate::mirrors::HOME, &mut cache, signed(1), &key).is_err());
        assert!(select(crate::mirrors::HOME, &mut cache, Some(vec![0]), &key).is_err());
        assert_eq!(select(crate::mirrors::HOME, &mut cache, None, &key)?, urls);
        Ok(())
    }
}
