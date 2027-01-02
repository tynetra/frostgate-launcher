use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
};
use tempfile::NamedTempFile;
const BLOCK: usize = 65536;
pub struct Policy {
    pub min_size: u64,
    pub max_percent: u8,
    pub previous: usize,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            min_size: 16 << 20,
            max_percent: 70,
            previous: 3,
        }
    }
}
pub struct Patch {
    pub file: NamedTempFile,
    pub size: u64,
    pub hash: String,
    pub from: String,
    pub to: String,
}
pub type Progress<'a> = &'a dyn Fn(u64, u64) -> bool;
pub trait Engine {
    fn create(
        &self,
        base: &Path,
        target: &Path,
        from: &str,
        to: &str,
        progress: Progress,
    ) -> Result<Option<Patch>>;
    fn restore(
        &self,
        base: &Path,
        patch: &Patch,
        size: u64,
        progress: Progress,
    ) -> Result<NamedTempFile>;
}
pub struct Blocks(pub Policy);
pub fn checksum(file: &Path, progress: Progress) -> Result<String> {
    let mut input = File::open(file)?;
    let size = input.metadata()?.len();
    let mut buf = vec![0; 1 << 20];
    let mut digest = Sha256::new();
    let mut n = 0;
    loop {
        ensure!(progress(n, size), "Cancelled");
        let count = input.read(&mut buf)?;
        if count == 0 {
            break;
        }
        digest.update(&buf[..count]);
        n += count as u64;
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
impl Engine for Blocks {
    fn create(
        &self,
        base: &Path,
        target: &Path,
        from: &str,
        to: &str,
        progress: Progress,
    ) -> Result<Option<Patch>> {
        ensure!(self.0.max_percent < 100, "Invalid threshold");
        let mut new = File::open(target)?;
        let size = new.metadata()?.len();
        if size < self.0.min_size || from == to {
            return Ok(None);
        }
        ensure!(
            checksum(base, progress)? == from && checksum(target, progress)? == to,
            "Invalid inputs"
        );
        let mut old = File::open(base)?;
        let old_size = old.metadata()?.len();
        let mut patch = NamedTempFile::new()?;
        patch.write_all(b"FGB1")?;
        let mut a = vec![0; BLOCK];
        let mut b = vec![0; BLOCK];
        let mut offset = 0;
        while offset < size {
            ensure!(progress(offset, size), "Cancelled");
            let n = (size - offset).min(BLOCK as u64) as usize;
            new.read_exact(&mut b[..n])?;
            let copy = if offset + n as u64 <= old_size {
                old.read_exact(&mut a[..n])?;
                a[..n] == b[..n]
            } else {
                false
            };
            if copy {
                patch.write_all(&[0])?
            } else {
                patch.write_all(&[1])?;
                patch.write_all(&b[..n])?
            }
            if patch.stream_position()? as u128 * 100 > size as u128 * self.0.max_percent as u128 {
                return Ok(None);
            }
            offset += n as u64;
        }
        patch.flush()?;
        let result = Patch {
            size: patch.stream_position()?,
            hash: checksum(patch.path(), progress)?,
            file: patch,
            from: from.into(),
            to: to.into(),
        };
        self.restore(base, &result, size, progress)?;
        Ok(Some(result))
    }
    fn restore(
        &self,
        base: &Path,
        patch: &Patch,
        size: u64,
        progress: Progress,
    ) -> Result<NamedTempFile> {
        ensure!(
            checksum(base, progress)? == patch.from
                && checksum(patch.file.path(), progress)? == patch.hash,
            "Invalid base or patch"
        );
        let mut old = File::open(base)?;
        let mut delta = patch.file.reopen()?;
        let mut out = NamedTempFile::new()?;
        ensure!(delta.metadata()?.len() == patch.size, "Invalid length");
        let mut magic = [0; 4];
        delta.read_exact(&mut magic)?;
        ensure!(&magic == b"FGB1", "Invalid format");
        let mut buf = vec![0; BLOCK];
        let mut op = [0];
        let mut offset = 0;
        while offset < size {
            ensure!(progress(offset, size), "Cancelled");
            let n = (size - offset).min(BLOCK as u64) as usize;
            delta.read_exact(&mut op)?;
            match op[0] {
                0 => {
                    old.seek(std::io::SeekFrom::Start(offset))?;
                    old.read_exact(&mut buf[..n])?
                }
                1 => delta.read_exact(&mut buf[..n])?,
                _ => anyhow::bail!("Unknown opcode"),
            }
            out.write_all(&buf[..n])?;
            offset += n as u64;
        }
        ensure!(delta.stream_position()? == patch.size, "Trailing data");
        out.flush()?;
        ensure!(
            checksum(out.path(), progress)? == patch.to,
            "Invalid output"
        );
        out.rewind()?;
        Ok(out)
    }
}
#[test]
fn roundtrip() -> Result<()> {
    let mut base = NamedTempFile::new()?;
    let mut target = NamedTempFile::new()?;
    let mut data = vec![1; BLOCK * 4 + 32];
    base.write_all(&data)?;
    data[BLOCK + 3] = 2;
    target.write_all(&data)?;
    let p = &|_, _| true;
    let a = checksum(base.path(), p)?;
    let b = checksum(target.path(), p)?;
    let engine = Blocks(Policy {
        min_size: 0,
        ..Default::default()
    });
    let mut patch = engine
        .create(base.path(), target.path(), &a, &b, p)?
        .unwrap();
    assert_eq!(patch.size, BLOCK as u64 + 9);
    assert!(
        engine
            .create(base.path(), target.path(), &a, &b, &|_, _| false)
            .is_err()
    );
    patch.file.write_all(b"x")?;
    assert!(
        engine
            .restore(base.path(), &patch, data.len() as u64, p)
            .is_err()
    );
    assert!(
        Blocks(Policy {
            min_size: 0,
            max_percent: 10,
            previous: 1
        })
        .create(base.path(), target.path(), &a, &b, p)?
        .is_none()
    );
    Ok(())
}
