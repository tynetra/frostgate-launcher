//! Plan only over previously verified manifests for the same product and path.
use super::*;
use std::collections::BTreeMap;
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Route {
    pub bytes: u64,
    pub objects: Vec<String>,
    pub full: bool,
}
pub fn choose(
    installed: Option<&str>,
    target: &Entry,
    history: &[&Entry],
    free: u64,
    limit: usize,
    available: impl Fn(&str) -> bool,
) -> Result<Route> {
    if installed == Some(&target.sha256) {
        return Ok(Route {
            bytes: 0,
            objects: vec![],
            full: false,
        });
    }
    ensure!(free >= target.size, "Недостаточно места для целевого файла");
    let mut best = available(&target.object).then(|| Route {
        bytes: target.size,
        objects: vec![target.object.clone()],
        full: true,
    });
    if let Some(source) = installed.filter(|s| digest(s)) {
        let mut frontier = BTreeMap::from([(source, (0u64, 0u64, Vec::<String>::new()))]);
        for _ in 0..limit.min(16) {
            let mut next = BTreeMap::new();
            for file in history
                .iter()
                .copied()
                .chain(std::iter::once(target))
                .filter(|f| f.path == target.path)
            {
                for d in &file.deltas {
                    if d.algorithm != "fg-block"
                        || d.format_version != 1
                        || d.to_sha256 != file.sha256
                        || !available(&d.object)
                    {
                        continue;
                    }
                    let Some((used, temp, route)) = frontier.get(d.from_sha256.as_str()) else {
                        continue;
                    };
                    if *temp as u128 + file.size as u128 + d.size as u128 > free as u128 {
                        continue;
                    }
                    let Some(cost) = used.checked_add(d.size) else {
                        continue;
                    };
                    if best.as_ref().is_some_and(|r| r.bytes <= cost) {
                        continue;
                    }
                    let mut keys = route.clone();
                    keys.push(d.object.clone());
                    if file.sha256 == target.sha256 {
                        best = Some(Route {
                            bytes: cost,
                            objects: keys,
                            full: false,
                        })
                    } else {
                        let entry = next
                            .entry(file.sha256.as_str())
                            .or_insert_with(|| (u64::MAX, file.size, Vec::new()));
                        if cost < entry.0 {
                            entry.0 = cost;
                            entry.2 = keys
                        }
                    }
                }
            }
            frontier = next;
            if frontier.is_empty() {
                break;
            }
        }
    }
    best.ok_or_else(|| anyhow::anyhow!("Нет доступного маршрута"))
}
#[test]
fn routes() -> Result<()> {
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let c = "c".repeat(64);
    let make = |from: &str, to: &str, n: u64| Delta {
        algorithm: "fg-block".into(),
        format_version: 1,
        from_sha256: from.into(),
        to_sha256: to.into(),
        size: n,
        sha256: String::new(),
        object: format!("patch{n}"),
    };
    let file = |sha: &str, deltas| Entry {
        path: "Data/file".into(),
        size: 100,
        sha256: sha.into(),
        object: "full".into(),
        category: Category::GameCore,
        deltas,
    };
    let middle = file(&b, vec![make(&a, &b, 10)]);
    let end = file(&c, vec![make(&a, &c, 50), make(&b, &c, 20)]);
    assert_eq!(
        choose(Some(&a), &end, &[&middle], 300, 3, |_| true)?.bytes,
        30
    );
    assert_eq!(
        choose(Some(&a), &end, &[&middle], 300, 1, |_| true)?.bytes,
        50
    );
    assert_eq!(
        choose(Some(&a), &end, &[&middle], 180, 3, |_| true)?.bytes,
        50
    );
    assert!(choose(Some(&a), &end, &[&middle], 300, 3, |k| k == "full")?.full);
    assert!(choose(None, &end, &[], 99, 3, |_| true).is_err());
    Ok(())
}
