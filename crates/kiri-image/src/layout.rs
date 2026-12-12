//! OCI image layout archives (`index.json`, `oci-layout`, `blobs/`), as
//! `ctr images import` and `ctr images export` send and expect them through
//! containerd's Transfer service; Docker's `manifest.json` archives are
//! read too, and written beside the OCI index for `docker load`.
//!
//! Everything is streamed. Each blob goes into the store as it is read and
//! is verified against the digest it is named by, so a crafted archive can
//! not put bytes under a digest they do not have. Nothing is decompressed
//! here: a layer is stored as it came, and only unpacked in the engine,
//! where the agent's expansion cap applies.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read, Write};

use crate::oci::{self, Descriptor, Manifest};
use crate::reference::Reference;
use crate::store::{Store, digest_hex, sha256_digest};

/// The annotation containerd names an exported image by, and OCI's tag.
pub const IMAGE_NAME: &str = "io.containerd.image.name";
pub const REF_NAME: &str = "org.opencontainers.image.ref.name";

/// Largest JSON file kept in memory while reading an archive.
const MAX_JSON: u64 = 4 << 20;
/// Most files an archive may hold: a few per layer of a few images.
const MAX_ENTRIES: usize = 100_000;
/// Total descriptor visits allowed across an archive's manifest/index DAG
/// during import verification, preventing exponential DAG amplification.
const MAX_VERIFY_STEPS: usize = 1024;

fn bad(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}

/// What an import found: the top-level descriptors (each an image manifest
/// or an index, with the names its annotations give) and every blob it
/// wrote, so the caller can record them.
#[derive(Debug, Default)]
pub struct Imported {
    /// The archive's index, stored as a blob (for Docker archives, one made
    /// of their manifests): what `--index-name` names.
    pub index: Option<Descriptor>,
    pub images: Vec<Descriptor>,
    pub blobs: Vec<(String, u64)>,
}

/// Reads an OCI layout or Docker archive into the store.
pub fn import(store: &Store, archive: impl Read) -> io::Result<Imported> {
    let mut tar = tar::Archive::new(archive);
    let mut files: HashMap<String, (String, u64)> = HashMap::new();
    let mut index: Option<Vec<u8>> = None;
    let mut docker: Option<Vec<u8>> = None;
    let mut out = Imported::default();
    for (n, entry) in tar.entries()?.enumerate() {
        if n >= MAX_ENTRIES {
            return Err(bad(format!("more than {MAX_ENTRIES} files in the archive")));
        }
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().trim_start_matches("./").to_owned();
        let small_json = |e: &mut tar::Entry<_>| -> io::Result<Vec<u8>> {
            if e.size() > MAX_JSON {
                return Err(bad(format!("{path} is {} bytes; the limit is {MAX_JSON}", e.size())));
            }
            let mut buf = Vec::new();
            e.take(MAX_JSON).read_to_end(&mut buf)?;
            Ok(buf)
        };
        match path.as_str() {
            "index.json" => index = Some(small_json(&mut entry)?),
            "manifest.json" => docker = Some(small_json(&mut entry)?),
            "oci-layout" | "repositories" => {
                io::copy(&mut entry, &mut io::sink())?;
            }
            p => {
                // blobs/sha256/<hex> must hash to <hex>.
                let named = p.strip_prefix("blobs/").and_then(|r| r.split_once('/')).map(|(alg, hex)| format!("{alg}:{hex}"));
                let (digest, size) = match named {
                    Some(d) => {
                        digest_hex(&d).map_err(|_| bad(format!("{p}: not a sha256 blob")))?;
                        let mut w = store.blob_writer(&d)?;
                        let size = io::copy(&mut entry, &mut w)?;
                        w.finish().map_err(|e| bad(format!("{p}: {e}")))?;
                        (d, size)
                    }
                    None => {
                        let mut w = store.ingest()?;
                        io::copy(&mut entry, &mut w)?;
                        w.finish()?
                    }
                };
                out.blobs.push((digest.clone(), size));
                files.insert(p.to_owned(), (digest, size));
            }
        }
    }
    if let Some(bytes) = index {
        let idx = Manifest::parse(&bytes)?;
        let mut steps = 0usize;
        let mut seen = HashSet::new();
        for d in idx.manifests {
            if !store.has_blob(&d.digest, d.size as u64) {
                return Err(bad(format!("index.json names {} which the archive does not hold", d.digest)));
            }
            verify(store, &d, 0, &mut steps, &mut seen)?;
            out.images.push(d);
        }
        let digest = store.put_blob(&bytes)?;
        out.index = Some(Descriptor { media_type: oci::OCI_INDEX.into(), digest, size: bytes.len() as i64, ..Default::default() });
        return Ok(out);
    }
    let Some(bytes) = docker else { return Err(bad("not an image archive: no index.json or manifest.json")) };
    let entries: Vec<serde_json::Value> = serde_json::from_slice(&bytes).map_err(|e| bad(format!("manifest.json: {e}")))?;
    let lookup = |p: &str| files.get(p.trim_start_matches("./")).cloned().ok_or_else(|| bad(format!("archive is missing {p}")));
    for m in entries.iter().take(oci::MAX_CHILDREN) {
        let (config, config_size) = lookup(m["Config"].as_str().unwrap_or_default())?;
        let mut layers = Vec::new();
        for l in m["Layers"].as_array().into_iter().flatten().take(oci::MAX_CHILDREN) {
            let (digest, size) = lookup(l.as_str().unwrap_or_default())?;
            layers.push(crate::store::Layer {
                digest: digest.clone(),
                size,
                media_type: crate::archive::layer_media_type(&store.blob_path(&digest)?)?.into(),
                diff_id: None,
                unpacked_bytes: None,
            });
        }
        let manifest = oci::synthesise(store, &config, &layers)?;
        let size = store.blob_size(&manifest).unwrap_or(0) as i64;
        out.blobs.push((manifest.clone(), size as u64));
        let _ = config_size;
        let tags: Vec<&str> = m["RepoTags"].as_array().into_iter().flatten().filter_map(|t| t.as_str()).collect();
        let desc = Descriptor { media_type: oci::OCI_MANIFEST.into(), digest: manifest, size, ..Default::default() };
        if tags.is_empty() {
            out.images.push(desc.clone());
        }
        for t in tags {
            let mut d = desc.clone();
            let Ok(r) = Reference::parse(t) else { continue };
            d.annotations.insert(IMAGE_NAME.into(), r.full());
            d.annotations.insert(REF_NAME.into(), r.reference.clone());
            out.images.push(d);
        }
    }
    let idx = serde_json::json!({"schemaVersion": 2, "mediaType": oci::OCI_INDEX, "manifests": out.images});
    let bytes = serde_json::to_vec(&idx).map_err(io::Error::other)?;
    let digest = store.put_blob(&bytes)?;
    out.index = Some(Descriptor { media_type: oci::OCI_INDEX.into(), digest, size: bytes.len() as i64, ..Default::default() });
    Ok(out)
}

/// An imported image must be whole: a manifest's config and layers in the
/// store at their declared sizes, within the limits [`Manifest::parse`]
/// keeps; an index's children whole if present (other platforms may be
/// left out of an archive, as `ctr images export` does).
fn verify(store: &Store, d: &Descriptor, depth: usize, steps: &mut usize, seen: &mut HashSet<(String, i64)>) -> io::Result<()> {
    *steps = steps.saturating_add(1);
    if *steps > MAX_VERIFY_STEPS {
        return Err(bad(format!("archive index graph exceeds {MAX_VERIFY_STEPS} descriptor verifications")));
    }
    if depth > 4 {
        return Err(bad("indexes nested more than 4 deep"));
    }
    if d.size < 0 || !store.has_blob(&d.digest, d.size as u64) {
        return Err(bad(format!("{} is not in the archive at {} bytes", d.digest, d.size)));
    }
    if !seen.insert((d.digest.clone(), d.size)) {
        return Ok(());
    }
    if !(oci::is_manifest(&d.media_type) || oci::is_index(&d.media_type)) {
        return Ok(());
    }
    let m = Manifest::parse(&store.read_manifest(&d.digest)?)?;
    if m.is_index() {
        let mut found = 0;
        for c in m.manifests.iter().filter(|c| store.blob_size(&c.digest).is_some()) {
            verify(store, c, depth + 1, steps, seen)?;
            found += 1;
        }
        return if found > 0 { Ok(()) } else { Err(bad(format!("index {} holds none of its manifests", d.digest))) };
    }
    for c in m.config.iter().chain(m.layers.iter()) {
        if c.size < 0 || !store.has_blob(&c.digest, c.size as u64) {
            return Err(bad(format!("manifest {} names {} which the archive does not hold", d.digest, c.digest)));
        }
    }
    Ok(())
}

/// The name an imported descriptor gets under a `--base-name` prefix,
/// containerd's way: its `io.containerd.image.name` if that is a full
/// reference (and, without `overwrite`, starts with `prefix`), else its OCI
/// ref name, a bare tag joined to `prefix`. No prefix: no name.
pub fn import_name(d: &Descriptor, prefix: &str, overwrite: bool) -> Option<String> {
    let translate = |r: &str| -> String {
        if prefix.is_empty() {
            return String::new();
        }
        if r.contains(['/', ':', '@']) {
            let prefixed = r.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', ':', '@']));
            return if overwrite || prefixed { r.to_owned() } else { String::new() };
        }
        format!("{prefix}:{r}")
    };
    if let Some(n) = d.annotations.get(IMAGE_NAME).filter(|n| !n.is_empty()) {
        return (translate(n) == *n).then(|| n.clone());
    }
    let r = d.annotations.get(REF_NAME).filter(|n| !n.is_empty())?;
    Some(translate(r)).filter(|n| !n.is_empty())
}

/// What to put in an export.
#[derive(Debug, Clone, Default)]
pub struct ExportOptions {
    /// `os/arch` pairs wanted; empty with `all_platforms` false means the
    /// engine's own.
    pub platforms: Vec<(String, String)>,
    pub all_platforms: bool,
    /// No `manifest.json` for `docker load`.
    pub skip_docker_manifest: bool,
}

/// Writes `images` (name, top-level descriptor) as an OCI layout archive,
/// with a Docker `manifest.json` beside it. Children of an index that are
/// not wanted, or not in the store (other platforms a pull did not fetch),
/// are left out; a wanted blob that is missing is an error.
pub fn export(store: &Store, images: &[(String, Descriptor)], opts: &ExportOptions, out: impl Write) -> io::Result<()> {
    let mut tar = tar::Builder::new(out);
    let mut written: Vec<String> = Vec::new();
    let mut index = Vec::new();
    let mut docker = Vec::new();
    let host = crate::registry::Platform::host_linux();
    let wanted = |p: Option<&oci::Platform>| {
        if opts.all_platforms {
            return true;
        }
        let Some(p) = p else { return false };
        if opts.platforms.is_empty() {
            return oci::platform_matches(p, &host.os, &host.architecture);
        }
        opts.platforms.iter().any(|(os, arch)| oci::platform_matches(p, os, arch))
    };
    let mut put = |tar: &mut tar::Builder<_>, digest: &str| -> io::Result<()> {
        if written.iter().any(|w| w == digest) {
            return Ok(());
        }
        let path = store.blob_path(digest)?;
        let mut f = std::fs::File::open(&path).map_err(|e| io::Error::new(e.kind(), format!("{digest}: {e}")))?;
        let mut h = tar::Header::new_ustar();
        h.set_size(f.metadata()?.len());
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut h, format!("blobs/sha256/{}", digest_hex(digest)?), &mut f)?;
        written.push(digest.to_owned());
        Ok(())
    };
    for (name, top) in images {
        let bytes = store.read_manifest(&top.digest)?;
        let m = Manifest::parse(&bytes)?;
        let mut manifests: Vec<(String, Manifest)> = Vec::new();
        if m.is_index() {
            let mut any = false;
            for child in &m.manifests {
                if !wanted(child.platform.as_ref()) || !store.has_blob(&child.digest, child.size as u64) {
                    continue;
                }
                let cm = Manifest::parse(&store.read_manifest(&child.digest)?)?;
                if cm.is_index() {
                    continue;
                }
                manifests.push((child.digest.clone(), cm));
                any = true;
            }
            if !any {
                return Err(bad(format!("{name}: no manifest for the platforms asked for")));
            }
        } else {
            manifests.push((top.digest.clone(), m));
        }
        for (digest, man) in &manifests {
            for c in man.config.iter().chain(man.layers.iter()) {
                put(&mut tar, &c.digest)?;
            }
            put(&mut tar, digest)?;
            if !opts.skip_docker_manifest {
                let layers: Vec<String> = man.layers.iter().map(|l| format!("blobs/sha256/{}", l.digest.trim_start_matches("sha256:"))).collect();
                let config = man.config.as_ref().map(|c| format!("blobs/sha256/{}", c.digest.trim_start_matches("sha256:"))).unwrap_or_default();
                let tag = Reference::parse(name).ok().filter(|r| !r.is_digest()).map(|r| r.short());
                docker.push(serde_json::json!({"Config": config, "RepoTags": tag.map(|t| vec![t]).unwrap_or_default(), "Layers": layers}));
            }
        }
        put(&mut tar, &top.digest)?;
        let mut d = Descriptor { media_type: top.media_type.clone(), digest: top.digest.clone(), size: top.size, annotations: BTreeMap::new(), platform: None };
        d.annotations.insert(IMAGE_NAME.into(), name.clone());
        if let Ok(r) = Reference::parse(name)
            && !r.is_digest()
        {
            d.annotations.insert(REF_NAME.into(), r.reference.clone());
        }
        index.push(d);
    }
    let file = |tar: &mut tar::Builder<_>, path: &str, bytes: &[u8]| -> io::Result<()> {
        let mut h = tar::Header::new_ustar();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut h, path, bytes)
    };
    file(&mut tar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#)?;
    let idx = Manifest { schema_version: 2, media_type: oci::OCI_INDEX.into(), manifests: index, ..Default::default() };
    file(&mut tar, "index.json", &serde_json::to_vec(&idx).map_err(io::Error::other)?)?;
    if !opts.skip_docker_manifest {
        file(&mut tar, "manifest.json", &serde_json::to_vec(&docker).map_err(io::Error::other)?)?;
    }
    tar.into_inner()?.flush()
}

/// The digest of bytes, for tests and callers that build blobs.
pub fn digest_of(bytes: &[u8]) -> String {
    sha256_digest(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-layout-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (p, data) in files {
            let mut h = tar::Header::new_old();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            // Written by hand: the builder refuses `..`, a crafted archive need not.
            h.as_old_mut().name[..p.len()].copy_from_slice(p.as_bytes());
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn export_then_import_round_trips() {
        let dir = scratch("rt");
        let store = Store::open(&dir).unwrap();
        let config = br#"{"os":"linux","architecture":"arm64","config":{}}"#;
        let cfg = store.put_blob(config).unwrap();
        let layer = store.put_blob(b"\x1f\x8bnot really gzip").unwrap();
        let layers = vec![crate::store::Layer {
            digest: layer.clone(),
            size: 17,
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            diff_id: None,
            unpacked_bytes: None,
        }];
        let man = oci::synthesise(&store, &cfg, &layers).unwrap();
        let desc = Descriptor { media_type: oci::OCI_MANIFEST.into(), digest: man.clone(), size: store.blob_size(&man).unwrap() as i64, ..Default::default() };
        let mut tarball = Vec::new();
        export(&store, &[("docker.io/library/demo:1".into(), desc)], &ExportOptions::default(), &mut tarball).unwrap();

        let other = Store::open(dir.join("other")).unwrap();
        let got = import(&other, tarball.as_slice()).unwrap();
        assert_eq!(got.images.len(), 1);
        assert_eq!(got.images[0].digest, man);
        assert_eq!(import_name(&got.images[0], "import-x", true).as_deref(), Some("docker.io/library/demo:1"));
        assert_eq!(import_name(&got.images[0], "", false), None, "no prefix, no name: containerd's way");
        assert!(got.index.is_some_and(|i| other.has_blob(&i.digest, i.size as u64)));
        assert!(other.has_blob(&layer, 17) && other.has_blob(&cfg, config.len() as u64));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_blob_under_the_wrong_digest_is_refused() {
        let dir = scratch("bad");
        let store = Store::open(&dir).unwrap();
        let lie = format!("blobs/sha256/{}", "0".repeat(64));
        let t = tar_of(&[(lie.as_str(), b"not zeros")]);
        assert!(import(&store, t.as_slice()).is_err());
        assert!(store.blobs().unwrap().is_empty(), "nothing kept");
        for p in ["blobs/sha256/../../x", "blobs/sha512/abc"] {
            let t = tar_of(&[(p, b"x")]);
            assert!(import(&store, t.as_slice()).is_err(), "{p}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_index_naming_absent_blobs_is_refused() {
        let dir = scratch("absent");
        let store = Store::open(&dir).unwrap();
        let idx = format!(r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"{}","digest":"sha256:{}","size":3}}]}}"#, oci::OCI_MANIFEST, "a".repeat(64));
        let t = tar_of(&[("index.json", idx.as_bytes())]);
        assert!(import(&store, t.as_slice()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn names_from_annotations() {
        let mut d = Descriptor::default();
        d.annotations.insert(REF_NAME.into(), "v1".into());
        assert_eq!(import_name(&d, "import-2026", true).as_deref(), Some("import-2026:v1"));
        assert_eq!(import_name(&d, "", true), None);
        d.annotations.insert(REF_NAME.into(), "docker.io/x/y:1".into());
        assert_eq!(import_name(&d, "docker.io/x", false).as_deref(), Some("docker.io/x/y:1"));
        assert_eq!(import_name(&d, "other", false), None);
        d.annotations.insert(IMAGE_NAME.into(), "docker.io/library/n:1".into());
        assert_eq!(import_name(&d, "other", false), None, "a full name outside the prefix");
        assert_eq!(import_name(&d, "other", true).as_deref(), Some("docker.io/library/n:1"));
        assert_eq!(import_name(&d, "docker.io/library/n", false).as_deref(), Some("docker.io/library/n:1"));
    }

    #[test]
    fn caps_exponential_index_dag_verification() {
        let dir = scratch("dag");
        let store = Store::open(&dir).unwrap();
        let cfg_bytes = br#"{"os":"linux","architecture":"arm64","config":{}}"#;
        let cfg_d = sha256_digest(cfg_bytes);
        let leaf_json = format!(
            r#"{{"schemaVersion":2,"mediaType":"{}","config":{{"mediaType":"{}","digest":"{}","size":{}}},"layers":[]}}"#,
            oci::OCI_MANIFEST,
            oci::OCI_CONFIG,
            cfg_d,
            cfg_bytes.len()
        );
        let leaf_bytes = leaf_json.into_bytes();
        let leaf_d = sha256_digest(&leaf_bytes);
        let mut files: Vec<(String, Vec<u8>)> = vec![
            (format!("blobs/sha256/{}", cfg_d.strip_prefix("sha256:").unwrap()), cfg_bytes.to_vec()),
            (format!("blobs/sha256/{}", leaf_d.strip_prefix("sha256:").unwrap()), leaf_bytes.clone()),
        ];
        // 1. 3-level 20-way diamond DAG (20^3 = 8000 logical paths) finishes
        // instantaneously because `seen` memoizes each visited node once.
        let mut child_d = leaf_d.clone();
        let mut child_sz = leaf_bytes.len();
        let mut child_mt = oci::OCI_MANIFEST;
        for _ in 0..3 {
            let entry = format!(r#"{{"mediaType":"{child_mt}","digest":"{child_d}","size":{child_sz}}}"#);
            let list = std::iter::repeat_n(entry, 20).collect::<Vec<_>>().join(",");
            let idx_bytes = format!(r#"{{"schemaVersion":2,"mediaType":"{}","manifests":[{list}]}}"#, oci::OCI_INDEX).into_bytes();
            let idx_d = sha256_digest(&idx_bytes);
            files.push((format!("blobs/sha256/{}", idx_d.strip_prefix("sha256:").unwrap()), idx_bytes.clone()));
            child_d = idx_d;
            child_sz = idx_bytes.len();
            child_mt = oci::OCI_INDEX;
        }
        let top = format!(
            r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"{}","digest":"{child_d}","size":{child_sz}}}]}}"#,
            oci::OCI_INDEX
        );
        files.push(("index.json".into(), top.into_bytes()));
        let refs: Vec<(&str, &[u8])> = files.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
        let t = tar_of(&refs);
        let t0 = std::time::Instant::now();
        assert!(import(&store, t.as_slice()).is_ok());
        assert!(t0.elapsed() < std::time::Duration::from_secs(2), "diamond DAG took {:?}", t0.elapsed());

        // 2. An index whose edge visits exceed MAX_VERIFY_STEPS is rejected.
        let store2 = Store::open(dir.join("cap")).unwrap();
        let entry = format!(r#"{{"mediaType":"{}","digest":"{}","size":{}}}"#, oci::OCI_MANIFEST, leaf_d, leaf_bytes.len());
        let list = std::iter::repeat_n(entry, 600).collect::<Vec<_>>().join(",");
        let mid_bytes = format!(r#"{{"schemaVersion":2,"mediaType":"{}","manifests":[{list}]}}"#, oci::OCI_INDEX).into_bytes();
        let mid_d = sha256_digest(&mid_bytes);
        let mid_entry = format!(r#"{{"mediaType":"{}","digest":"{mid_d}","size":{}}}"#, oci::OCI_INDEX, mid_bytes.len());
        let top2 = format!(r#"{{"schemaVersion":2,"manifests":[{mid_entry},{mid_entry}]}}"#);
        let mut files2: Vec<(String, Vec<u8>)> = vec![
            (format!("blobs/sha256/{}", cfg_d.strip_prefix("sha256:").unwrap()), cfg_bytes.to_vec()),
            (format!("blobs/sha256/{}", leaf_d.strip_prefix("sha256:").unwrap()), leaf_bytes.clone()),
            (format!("blobs/sha256/{}", mid_d.strip_prefix("sha256:").unwrap()), mid_bytes.clone()),
        ];
        // Build 3 distinct mid indexes each with 400 entries -> 1200 edge visits > MAX_VERIFY_STEPS.
        let mut top_entries = Vec::new();
        for i in 0..3 {
            let e = format!(
                r#"{{"mediaType":"{}","digest":"{}","size":{},"annotations":{{"k":"{i}"}}}}"#,
                oci::OCI_MANIFEST,
                leaf_d,
                leaf_bytes.len()
            );
            let l = std::iter::repeat_n(e, 400).collect::<Vec<_>>().join(",");
            let mb = format!(r#"{{"schemaVersion":2,"mediaType":"{}","manifests":[{l}]}}"#, oci::OCI_INDEX).into_bytes();
            let md = sha256_digest(&mb);
            top_entries.push(format!(r#"{{"mediaType":"{}","digest":"{md}","size":{}}}"#, oci::OCI_INDEX, mb.len()));
            files2.push((format!("blobs/sha256/{}", md.strip_prefix("sha256:").unwrap()), mb));
        }
        let _ = top2;
        let top_cap = format!(r#"{{"schemaVersion":2,"manifests":[{}]}}"#, top_entries.join(","));
        files2.push(("index.json".into(), top_cap.into_bytes()));
        let refs2: Vec<(&str, &[u8])> = files2.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
        let t2 = tar_of(&refs2);
        let err = import(&store2, t2.as_slice()).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
