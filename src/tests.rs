use super::*;
use ed25519_dalek::{Signer, SigningKey};
use frostgate_contracts::{Category, Delta, Entry, Manifest};
use frostgate_delta::{Blocks, Engine, Policy};
use source::*;
use std::io::{Cursor, Read};
#[derive(Default)]
struct Fake(BTreeMap<String, Vec<u8>>);
impl Source for Fake {
    fn open(&self, key: &str) -> Result<Option<Box<dyn Read>>> {
        Ok(self
            .0
            .get(key)
            .map(|v| Box::new(Cursor::new(v.clone())) as Box<dyn Read>))
    }
}
fn digest(data: &[u8]) -> String {
    let f = tempfile::NamedTempFile::new().unwrap();
    fs::write(f.path(), data).unwrap();
    engine::hash(f.path()).unwrap().unwrap()
}
fn entry(src: &mut Fake, name: &str, data: &[u8]) -> Entry {
    let h = digest(data);
    let object = format!("objects/sha256/{}/{h}", &h[..2]);
    src.0.insert(object.clone(), data.to_vec());
    Entry {
        path: name.into(),
        object,
        sha256: h,
        size: data.len() as u64,
        category: Category::GameCore,
        deltas: vec![],
    }
}
fn publish(
    src: &mut Fake,
    files: Vec<Entry>,
    sequence: u64,
) -> Result<ed25519_dalek::VerifyingKey> {
    let key = SigningKey::from_bytes(&[5; 32]);
    let release = format!("12345678-1234-4234-9234-{sequence:012}");
    let pointer = Pointer {
        product: PRODUCT.into(),
        channel: "stable".into(),
        sequence,
        release: release.clone(),
    };
    let signature = key.sign(&serde_json::to_vec(&pointer)?).to_bytes().to_vec();
    src.0.insert(
        "channels/stable.json".into(),
        serde_json::to_vec(&Signed { pointer, signature })?,
    );
    let mut m = Manifest {
        files,
        schema_version: 1,
        component: String::new(),
        metadata: None,
        product_id: PRODUCT.into(),
        release_id: release.clone(),
        version: "1.2.3".into(),
        game_build: BUILD,
        created_at: "2026-01-01T00:00:00Z".into(),
        min_launcher_version: "1.0.0".into(),
        release_notes: String::new(),
    };
    let (data, sig) = m.sign(&key)?;
    src.0
        .insert(format!("releases/{release}/manifest.json"), data);
    src.0.insert(
        format!("releases/{release}/manifest.sig"),
        sig.to_bytes().to_vec(),
    );
    Ok(key.verifying_key())
}
#[test]
fn install_repair_preserve_and_reject_rollback() -> Result<()> {
    let mut s = Fake::default();
    let mut game = Install::default();
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let exe = entry(&mut s, "Wow.exe", b"fixture");
    let object = exe.object.clone();
    let key = publish(&mut s, vec![exe], 5)?;
    let ms = resolve(&s, &key, &mut game.trust)?;
    let p = engine::plan(root, &game, ms, |_, _| {})?;
    engine::apply(&s, root, &p, |_, _| {}, || Ok(()))?;
    let mut game = p.next;
    let ms = resolve(&s, &key, &mut game.trust)?;
    assert_eq!(engine::plan(root, &game, ms, |_, _| {})?.info.count, 0);
    fs::write(root.join("Wow.exe"), b"broken")?;
    fs::write(root.join("personal"), b"keep")?;
    let ms = resolve(&s, &key, &mut game.trust)?;
    let p = engine::plan(root, &game, ms, |_, _| {})?;
    let orig = s.0.insert(object.clone(), b"corrupt".to_vec()).unwrap();
    assert!(engine::apply(&s, root, &p, |_, _| {}, || Ok(())).is_err());
    assert_eq!(fs::read(root.join("Wow.exe"))?, b"broken");
    s.0.insert(object, orig);
    engine::apply(&s, root, &p, |_, _| {}, || Ok(()))?;
    assert_eq!(fs::read(root.join("Wow.exe"))?, b"fixture");
    assert_eq!(fs::read(root.join("personal"))?, b"keep");
    let exe = entry(&mut s, "Wow.exe", b"old");
    publish(&mut s, vec![exe], 2)?;
    assert!(resolve(&s, &key, &mut game.trust).is_err());
    let bad = SigningKey::from_bytes(&[4; 32]).verifying_key();
    assert!(resolve(&s, &bad, &mut Trust::default()).is_err());
    Ok(())
}
#[test]
fn patch_and_full_fallback() -> Result<()> {
    let mut s = Fake::default();
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let base = root.join("Wow.exe");
    let target = root.join("sample");
    let mut bytes = vec![7; 262144];
    fs::write(&base, &bytes)?;
    let from = digest(&bytes);
    bytes[12] = 1;
    fs::write(&target, &bytes)?;
    let mut exe = entry(&mut s, "Wow.exe", &bytes);
    let patch = Blocks(Policy {
        min_size: 1,
        ..Default::default()
    })
    .create(&base, &target, &from, &exe.sha256, &|_, _| true)?
    .unwrap();
    let obj = format!("deltas/sha256/{}/{}", &patch.hash[..2], patch.hash);
    s.0.insert(obj.clone(), fs::read(patch.file.path())?);
    exe.deltas.push(Delta {
        algorithm: "fg-block".into(),
        format_version: 1,
        from_sha256: from,
        to_sha256: exe.sha256.clone(),
        object: obj.clone(),
        size: patch.size,
        sha256: patch.hash,
    });
    let full = exe.object.clone();
    let key = publish(&mut s, vec![exe], 1)?;
    let ms = resolve(&s, &key, &mut Trust::default())?;
    let p = engine::plan(root, &Install::default(), ms, |_, _| {})?;
    assert_eq!(p.info.bytes, patch.size);
    let data = s.0.remove(&full).unwrap();
    engine::apply(&s, root, &p, |_, _| {}, || Ok(()))?;
    assert_eq!(fs::read(&base)?, bytes);
    fs::write(&base, vec![7; 262144])?;
    s.0.remove(&obj);
    s.0.insert(full, data);
    engine::apply(&s, root, &p, |_, _| {}, || Ok(()))?;
    assert_eq!(fs::read(&base)?, bytes);
    Ok(())
}
#[test]
fn rollback_if_second_file_changes() -> Result<()> {
    let mut s = Fake::default();
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let exe = entry(&mut s, "Wow.exe", b"new");
    let second = entry(&mut s, "z.txt", b"second");
    fs::write(root.join("Wow.exe"), b"old")?;
    let key = publish(&mut s, vec![exe, second], 1)?;
    let ms = resolve(&s, &key, &mut Trust::default())?;
    let p = engine::plan(root, &Install::default(), ms, |_, _| {})?;
    fs::write(root.join("z.txt"), b"mine")?;
    assert!(engine::apply(&s, root, &p, |_, _| {}, || Ok(())).is_err());
    assert_eq!(fs::read(root.join("Wow.exe"))?, b"old");
    assert_eq!(fs::read(root.join("z.txt"))?, b"mine");
    assert!(checked(root, "../bad").is_err());
    Ok(())
}
#[test]
fn signed_locale_and_catalog_continuity() -> Result<()> {
    use frostgate_contracts::catalog::{Catalog, Metadata, Package};
    let mut s = Fake::default();
    let exe = entry(&mut s, "Wow.exe", b"fixture");
    let key = publish(&mut s, vec![exe], 1)?;
    let signing = SigningKey::from_bytes(&[5; 32]);
    let mut trust = Trust::default();
    let mut locale = resolve(&s, &key, &mut trust)?.remove(0);
    let name = "Data/ruRU/";
    let metadata = Metadata {
        display_name: "Russian".into(),
        native_name: "Русский".into(),
        required: false,
        dependencies: vec![],
    };
    locale.metadata = Some(metadata.clone());
    locale.component = name.into();
    let mut file = entry(&mut s, "Data/ruRU/test.mpq", b"1234");
    file.category = Category::Localization;
    let data = s.0.remove(&file.object).unwrap();
    s.0.insert(format!("components/{name}{}", file.object), data);
    locale.files = vec![file];
    let (raw, sig) = locale.sign(&signing)?;
    let prefix = format!("components/{name}releases/{}/manifest", locale.release_id);
    s.0.insert(format!("{prefix}.json"), raw);
    s.0.insert(format!("{prefix}.sig"), sig.to_bytes().to_vec());
    let package = Package {
        metadata,
        version: locale.version,
        release_id: locale.release_id,
        size: 4,
        file_count: 1,
    };
    let catalog = Catalog {
        schema_version: 1,
        product: PRODUCT.into(),
        channel: "stable".into(),
        build: BUILD,
        sequence: 1,
        packages: BTreeMap::from([(name.into(), package)]),
    };
    s.0.insert(
        "channels/stable.catalog.json".into(),
        catalog.sign(&signing)?,
    );
    let ms = resolve(&s, &key, &mut trust)?;
    let dir = tempfile::tempdir()?;
    let p = engine::plan(dir.path(), &Install::default(), ms, |_, _| {})?;
    engine::apply(&s, dir.path(), &p, |_, _| {}, || Ok(()))?;
    assert_eq!(fs::read(dir.path().join("Data/ruRU/test.mpq"))?, b"1234");
    s.0.remove("channels/stable.catalog.json");
    assert!(resolve(&s, &key, &mut trust).is_err());
    Ok(())
}
#[test]
fn resume_and_recover_corrupt_mirror() -> Result<()> {
    struct Replicas(bool);
    impl Source for Replicas {
        fn open(&self, _: &str) -> Result<Option<Box<dyn Read>>> {
            unreachable!()
        }
        fn count(&self) -> usize {
            3
        }
        fn stream(&self, _: &str, i: usize, offset: u64) -> Result<(Box<dyn Read>, u64)> {
            let data = match i {
                0 => anyhow::bail!("offline"),
                1 if self.0 => b"abc".to_vec(),
                1 => b"broken".to_vec(),
                _ => {
                    assert_eq!(offset, if self.0 { 3 } else { 0 });
                    b"abcdef"[offset as usize..].to_vec()
                }
            };
            Ok((Box::new(Cursor::new(data)), offset))
        }
    }
    for partial in [true, false] {
        let mut s = Fake::default();
        let f = entry(&mut s, "Wow.exe", b"abcdef");
        let key = publish(&mut s, vec![f], 1)?;
        let ms = resolve(&s, &key, &mut Trust::default())?;
        let dir = tempfile::tempdir()?;
        let p = engine::plan(dir.path(), &Install::default(), ms, |_, _| {})?;
        engine::apply(&Replicas(partial), dir.path(), &p, |_, _| {}, || Ok(()))?;
        assert_eq!(fs::read(dir.path().join("Wow.exe"))?, b"abcdef");
    }
    Ok(())
}
