//! Images pulled before Kiri kept manifests (DESIGN.md 2.2): their records
//! name the manifest and index digests, the bytes were never stored. A
//! minute after start, each such manifest is fetched once, by digest, from
//! the image's own registry and verified, so the containerd view gives the
//! image its real target. A registry that is gone, offline or private
//! leaves the image as it was: Docker runs it as before, and containerd
//! clients see a target of size 0 until it is pulled again.

use std::sync::Arc;
use std::time::Duration;

use kiri_image::Reference;

use super::engine::Engine;

pub fn start(engine: Arc<Engine>) {
    let _ = std::thread::Builder::new().name("kiri-manifests".into()).spawn(move || {
        std::thread::sleep(Duration::from_secs(60));
        let (got, failed) = refetch(&engine);
        if got + failed > 0 {
            crate::diag::info!("manifests of older images", fetched = got, failed = failed);
        }
    });
}

/// The digests an image's record names that are not in the store.
fn missing(store: &kiri_image::Store, i: &kiri_image::Image) -> Vec<String> {
    // Built, committed or loaded images have a manifest made for them; a
    // record whose digest is the config's has no registry manifest.
    let mut out = Vec::new();
    if i.digest != i.config_digest && store.blob_size(&i.digest).is_none() {
        out.push(i.digest.clone());
    }
    if let Some(d) = &i.index_digest
        && store.blob_size(d).is_none()
    {
        out.push(d.clone());
    }
    out
}

fn refetch(engine: &Engine) -> (usize, usize) {
    let Ok(images) = engine.store.images() else { return (0, 0) };
    let (mut got, mut failed) = (0, 0);
    let mut seen = std::collections::HashSet::new();
    for i in images {
        let digests = missing(&engine.store, &i);
        if digests.is_empty() || i.name.starts_with("sha256:") {
            continue;
        }
        let Ok(reference) = Reference::parse(&i.name) else { continue };
        let client = kiri_image::Client::new();
        for d in digests {
            if !seen.insert(d.clone()) {
                continue;
            }
            match client.fetch_manifest(&engine.store, &reference, &d) {
                Ok(()) => got += 1,
                Err(e) => {
                    failed += 1;
                    crate::diag::debug!("manifest not fetched", image = i.name, digest = d, error = crate::diag::redact::patterns(&e.to_string()));
                }
            }
        }
    }
    (got, failed)
}
