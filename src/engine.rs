use crate::source::{Source, Trust, scope};
use anyhow::{Context, Result, ensure};
use frostgate_contracts::{Delta, Entry, Manifest, safe_path};
use frostgate_delta::{Blocks, Engine, Patch, checksum};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Install {
    pub trust: Trust,
    pub version: String,
    pub pending: bool,
    pub files: BTreeMap<String, String>,
}
#[derive(Serialize, Default)]
pub struct Preview {
    pub version: String,
    pub notes: String,
    pub bytes: u64,
    pub count: usize,
}
pub struct Plan {
    pub info: Preview,
    pub next: Install,
    changes: Vec<Change>,
}
struct Change {
    path: String,
    old: Option<String>,
    prefix: String,
    file: Option<Entry>,
}
impl Change {
    fn delta(&self) -> Option<&Delta> {
        self.file
            .as_ref()?
            .deltas
            .iter()
            .find(|d| d.algorithm == "fg-block" && Some(&d.from_sha256) == self.old.as_ref())
    }
}
pub fn checked(root: &Path, rel: &str) -> Result<PathBuf> {
    safe_path(rel)?;
    ensure!(
        !rel.to_ascii_lowercase().starts_with(".frostgate-"),
        "Служебное имя"
    );
    let mut path = root.to_owned();
    for part in std::iter::once("").chain(rel.split('/')) {
        path.push(part);
        match path.symlink_metadata() {
            Ok(m) => ensure!(m.file_attributes() & 0x400 == 0, "Ссылка в пути {rel}"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(path)
}
pub fn hash(p: &Path) -> Result<Option<String>> {
    if !p.try_exists()? {
        return Ok(None);
    }
    ensure!(p.is_file(), "Ожидался файл {}", p.display());
    Ok(Some(checksum(p, &|_, _| true)?))
}
pub fn plan(
    root: &Path,
    prev: &Install,
    ms: Vec<Manifest>,
    progress: impl Fn(usize, usize),
) -> Result<Plan> {
    let mut next = Install {
        version: ms[0].version.clone(),
        trust: prev.trust.clone(),
        ..Default::default()
    };
    let mut info = Preview {
        version: next.version.clone(),
        notes: ms[0].release_notes.clone(),
        ..Default::default()
    };
    let mut changes = vec![];
    let total = ms.iter().map(|m| m.files.len()).sum();
    for m in ms {
        for f in m.files {
            progress(next.files.len() + 1, total);
            ensure!(
                next.files
                    .insert(f.path.to_ascii_lowercase(), f.sha256.clone())
                    .is_none(),
                "Конфликт имён"
            );
            let old = hash(&checked(root, &f.path)?)?;
            if old.as_ref() != Some(&f.sha256) {
                let size = f.size;
                let c = Change {
                    path: f.path.clone(),
                    prefix: scope(&m.component),
                    old,
                    file: Some(f),
                };
                info.bytes = info
                    .bytes
                    .checked_add(c.delta().map_or(size, |d| d.size))
                    .context("Объём")?;
                changes.push(c);
            }
        }
    }
    for (path, h) in &prev.files {
        if !next.files.contains_key(path) && hash(&checked(root, path)?)?.as_ref() == Some(h) {
            changes.push(Change {
                path: path.clone(),
                prefix: String::new(),
                old: Some(h.clone()),
                file: None,
            });
        }
    }
    info.count = changes.len();
    Ok(Plan {
        info,
        next,
        changes,
    })
}
fn download(src: &impl Source, dir: &Path, key: &str, size: u64, h: &str) -> Result<NamedTempFile> {
    use std::io::{Read, Seek, SeekFrom};
    let mut tmp = NamedTempFile::new_in(dir)?;
    let mut offset = 0;
    let mut last = anyhow::anyhow!("Нет доступных зеркал");
    for index in 0..src.count() {
        for attempt in 0..2 {
            let requested = offset;
            let (reader, start) = match src.stream(key, index, requested) {
                Ok(pair) => pair,
                Err(e) => {
                    last = e;
                    break;
                }
            };
            ensure!(start == 0 || start == offset, "Неверное смещение");
            tmp.as_file_mut().set_len(start)?;
            tmp.seek(SeekFrom::Start(start))?;
            let result = std::io::copy(&mut reader.take(size - start + 1), &mut tmp);
            offset = tmp.as_file().metadata()?.len();
            if offset == size && checksum(tmp.path(), &|_, _| true)? == h {
                tmp.as_file().sync_all()?;
                src.verified(index);
                return Ok(tmp);
            }
            last = result
                .err()
                .map(anyhow::Error::from)
                .unwrap_or_else(|| anyhow::anyhow!("Ошибка проверки файла"));
            if offset < size {
                break;
            }
            offset = 0;
            if start == 0 || attempt == 1 {
                break;
            }
        }
    }
    Err(last.context("Не удалось скачать файл с зеркал"))
}
fn stage(
    src: &impl Source,
    dir: &Path,
    local: &Path,
    c: &Change,
    f: &Entry,
) -> Result<NamedTempFile> {
    let fetch = |obj: &str, n, h: &str| download(src, dir, &format!("{}{obj}", c.prefix), n, h);
    let restore = |d: &Delta| -> Result<NamedTempFile> {
        let patch = Patch {
            file: fetch(&d.object, d.size, &d.sha256)?,
            size: d.size,
            hash: d.sha256.clone(),
            from: d.from_sha256.clone(),
            to: d.to_sha256.clone(),
        };
        let restored = Blocks(Default::default()).restore(local, &patch, f.size, &|_, _| true)?;
        let result = NamedTempFile::new_in(dir)?;
        fs::copy(restored.path(), result.path())?;
        ensure!(
            checksum(result.path(), &|_, _| true)? == f.sha256,
            "Патч повреждён"
        );
        result.as_file().sync_all()?;
        Ok(result)
    };
    if let Some(d) = c.delta()
        && let Ok(tmp) = restore(d)
    {
        return Ok(tmp);
    }
    fetch(&f.object, f.size, &f.sha256)
}
pub fn apply(
    src: &impl Source,
    root: &Path,
    p: &Plan,
    progress: impl Fn(usize, usize),
    begin: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let need = p
        .changes
        .iter()
        .filter_map(|c| c.file.as_ref())
        .try_fold(0u64, |n, f| n.checked_add(f.size))
        .context("Объём")?;
    ensure!(fs2::available_space(root)? >= need, "Недостаточно места");
    let stage_dir = tempfile::Builder::new()
        .prefix(".frostgate-stage-")
        .tempdir_in(root)?;
    let mut ready = Vec::new();
    for c in &p.changes {
        progress(ready.len() + 1, p.changes.len());
        let dest = checked(root, &c.path)?;
        let tmp = c
            .file
            .as_ref()
            .map(|f| stage(src, stage_dir.path(), &dest, c, f))
            .transpose()?;
        ready.push((c, tmp));
    }
    begin()?;
    let backup = tempfile::Builder::new()
        .prefix(".frostgate-backup-")
        .tempdir_in(root)?;
    let mut undo = Vec::new();
    let swap = (|| -> Result<()> {
        for (c, tmp) in ready {
            let dest = checked(root, &c.path)?;
            ensure!(hash(&dest)? == c.old, "Файл изменился. Повторите проверку");
            fs::create_dir_all(dest.parent().unwrap())?;
            let mut saved = None;
            if c.old.is_some() {
                let b = backup.path().join(&c.path);
                fs::create_dir_all(b.parent().unwrap())?;
                fs::rename(&dest, &b)?;
                saved = Some(b);
            }
            undo.push((dest.clone(), saved, false));
            if let Some(file) = tmp {
                file.persist_noclobber(&dest)?;
                undo.last_mut().unwrap().2 = true;
            }
        }
        Ok(())
    })();
    if undo.iter().any(|(_, b, _)| b.is_some()) {
        let _ = backup.keep();
    }
    if swap.is_err() {
        for (dest, saved, written) in undo.into_iter().rev() {
            if written {
                let _ = fs::remove_file(&dest);
            }
            if let Some(b) = saved
                && !dest.exists()
            {
                let _ = fs::rename(b, dest);
            }
        }
    }
    swap
}
