use super::*;

pub fn message(product: &str, generation: usize, stamp: &[u8], next: &VerifyingKey) -> Vec<u8> {
    [
        b"Frostgate rotation v1\0".as_slice(),
        product.as_bytes(),
        b"\0",
        &(generation as u32).to_be_bytes(),
        stamp,
        next.as_bytes(),
    ]
    .concat()
}
/// Pin the original key out of band. Persist both generation and key after success.
pub fn verify_chain(
    product: &str,
    chain: &[u8],
    anchor: &VerifyingKey,
    min_generation: usize,
) -> Result<VerifyingKey> {
    ensure!(
        chain.starts_with(b"FGK1")
            && (36..=2532).contains(&chain.len())
            && (chain.len() - 36).is_multiple_of(104),
        "Invalid chain"
    );
    ensure!((chain.len() - 36) / 104 >= min_generation, "Key rollback");
    let active = VerifyingKey::from_bytes(chain[4..36].try_into()?)?;
    ensure!(!active.is_weak(), "Invalid key");
    let mut next = active;
    let mut seen = BTreeSet::from([active.to_bytes()]);
    for (i, r) in chain[36..].as_chunks::<104>().0.iter().enumerate().rev() {
        let old = VerifyingKey::from_bytes(r[..32].try_into()?)?;
        ensure!(
            !old.is_weak() && seen.insert(old.to_bytes()),
            "Invalid rotation"
        );
        old.verify_strict(
            &message(product, i + 1, &r[32..40], &next),
            &Signature::from_slice(&r[40..])?,
        )?;
        next = old;
    }
    ensure!(&next == anchor, "Untrusted signing root");
    Ok(active)
}
