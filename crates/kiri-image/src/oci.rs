//! OCI and Docker manifests, indexes and descriptors, as stored in the blob
//! store and read back by containerd clients (`Content.Read`), the
//! collector (which follows them), push and export.
//!
//! Every manifest a pull fetches is kept, byte for byte, under its digest.
//! An image with no registry manifest (loaded, committed or built here)
//! keeps its config's digest as its own, so Docker shows no repository
//! digest for it; containerd clients are shown one written for it
//! ([`manifest_digest`], [`synthesise`]), as they expect a manifest.

use std::collections::BTreeMap;
use std::io;

use serde::{Deserialize, Serialize};

use crate::store::{Image, Layer, RunConfig, Store, digest_hex};

pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
pub const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const DOCKER_CONFIG: &str = "application/vnd.docker.container.image.v1+json";

/// The largest manifest or index read into memory. Real ones are a few KB;
/// registries are refused bigger ones at pull too.
pub const MAX_MANIFEST: u64 = 4 << 20;
/// Children an index or layers a manifest may list. Docker's own limit for
/// layers is 127; indexes with attestations run to a few dozen entries.
pub const MAX_CHILDREN: usize = 1024;
/// The largest blob a manifest may declare: anything bigger is refused
/// before a byte is fetched (a disk-filling or overflowing size).
pub const MAX_BLOB: u64 = 1 << 40;

pub fn is_index(media_type: &str) -> bool {
    media_type == OCI_INDEX || media_type == DOCKER_LIST
}

pub fn is_manifest(media_type: &str) -> bool {
    media_type == OCI_MANIFEST || media_type == DOCKER_MANIFEST
}

pub fn is_config(media_type: &str) -> bool {
    media_type == OCI_CONFIG || media_type == DOCKER_CONFIG
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Platform {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub architecture: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub variant: String,
    #[serde(rename = "os.version", default, skip_serializing_if = "String::is_empty")]
    pub os_version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Descriptor {
    #[serde(rename = "mediaType", default)]
    pub media_type: String,
    pub digest: String,
    pub size: i64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
}

/// An index (`manifests`) or an image manifest (`config`, `layers`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(rename = "schemaVersion", default)]
    pub schema_version: u32,
    #[serde(rename = "mediaType", default, skip_serializing_if = "String::is_empty")]
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Descriptor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifests: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

fn bad(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}

impl Manifest {
    /// Parses and checks a manifest or index: digests well formed, sizes
    /// sane, child counts bounded.
    pub fn parse(bytes: &[u8]) -> io::Result<Manifest> {
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err(bad(format!("manifest of {} bytes: the limit is {MAX_MANIFEST}", bytes.len())));
        }
        let m: Manifest = serde_json::from_slice(bytes).map_err(|e| bad(format!("manifest: {e}")))?;
        if m.layers.len() > MAX_CHILDREN || m.manifests.len() > MAX_CHILDREN {
            return Err(bad(format!("manifest lists more than {MAX_CHILDREN} children")));
        }
        for d in m.children() {
            check(d)?;
        }
        if m.manifests.is_empty() && m.config.is_none() {
            return Err(bad("neither an index nor an image manifest"));
        }
        Ok(m)
    }

    pub fn is_index(&self) -> bool {
        self.config.is_none()
    }

    /// The media type, from the document or, for Docker's v2 documents that
    /// may leave it out, from what it holds.
    pub fn kind(&self) -> &str {
        if !self.media_type.is_empty() {
            return &self.media_type;
        }
        if self.is_index() { OCI_INDEX } else { OCI_MANIFEST }
    }

    /// What it points at: an index's manifests, a manifest's config and layers.
    pub fn children(&self) -> impl Iterator<Item = &Descriptor> {
        self.manifests.iter().chain(self.config.iter()).chain(self.layers.iter())
    }
}

/// A descriptor's digest and size are what the store can hold.
pub fn check(d: &Descriptor) -> io::Result<()> {
    digest_hex(&d.digest)?;
    if d.size < 0 || d.size as u64 > MAX_BLOB {
        return Err(bad(format!("{}: size {} out of range", d.digest, d.size)));
    }
    Ok(())
}

/// The media type of a stored manifest or index, read from the blob.
pub fn media_type_of(store: &Store, digest: &str) -> io::Result<String> {
    Ok(Manifest::parse(&store.read_manifest(digest)?)?.kind().to_owned())
}

/// An OCI image manifest for an image that has none (loaded, committed,
/// built here), written into the store. Returns its digest. The same image
/// always gets the same bytes, so the same digest.
pub fn synthesise(store: &Store, config_digest: &str, layers: &[Layer]) -> io::Result<String> {
    store.put_blob(&synthesised(store, config_digest, layers)?)
}

/// The bytes [`synthesise`] writes.
fn synthesised(store: &Store, config_digest: &str, layers: &[Layer]) -> io::Result<Vec<u8>> {
    let config_size = std::fs::metadata(store.blob_path(config_digest)?)?.len();
    let m = Manifest {
        schema_version: 2,
        media_type: OCI_MANIFEST.into(),
        config: Some(Descriptor { media_type: OCI_CONFIG.into(), digest: config_digest.into(), size: config_size as i64, ..Default::default() }),
        layers: layers.iter().map(|l| Descriptor { media_type: oci_layer_type(&l.media_type).into(), digest: l.digest.clone(), size: l.size as i64, ..Default::default() }).collect(),
        ..Default::default()
    };
    serde_json::to_vec(&m).map_err(io::Error::other)
}

/// Whether `image` has no registry manifest: its digest is its config's.
pub fn is_local(image: &Image) -> bool {
    image.digest == image.config_digest
}

/// The manifest digest containerd clients see for a Docker image: its own,
/// or for an image with none ([`is_local`]) the one [`synthesise`] writes.
pub fn manifest_digest(store: &Store, image: &Image) -> io::Result<String> {
    if is_local(image) { synthesise(store, &image.config_digest, &image.layers) } else { Ok(image.digest.clone()) }
}

/// [`manifest_digest`] without writing anything: for the collector, which
/// keeps that manifest with the image.
pub fn manifest_digest_of(store: &Store, image: &Image) -> io::Result<String> {
    if is_local(image) { Ok(crate::store::sha256_digest(&synthesised(store, &image.config_digest, &image.layers)?)) } else { Ok(image.digest.clone()) }
}

/// Docker layer media types, spelled the OCI way for an OCI manifest.
pub fn oci_layer_type(media_type: &str) -> &str {
    match media_type {
        "application/vnd.docker.image.rootfs.diff.tar.gzip" => "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.docker.image.rootfs.diff.tar" => "application/vnd.oci.image.layer.v1.tar",
        other => other,
    }
}

/// True if `p` (an index entry's platform) is `os/arch`. A Mac or Windows
/// client asking for its own OS gets Linux: Kiri runs Linux containers.
pub fn platform_matches(p: &Platform, os: &str, arch: &str) -> bool {
    let os = if os == "darwin" || os == "windows" { "linux" } else { os };
    p.os == os && p.architecture == arch
}

/// The image record for a manifest already in the store, with its config
/// and layers (`Images.Create` in `moby`, a containerd import or pull into
/// Docker's store). `index` is the index it was picked from, if any.
pub fn image_from_manifest(store: &Store, name: String, digest: &str, index: Option<String>) -> io::Result<Image> {
    let m = Manifest::parse(&store.read_manifest(digest)?)?;
    let Some(config) = m.config else { return Err(bad(format!("{digest} is an index, not an image manifest"))) };
    let cfg: serde_json::Value = serde_json::from_slice(&store.read_config(&config.digest)?).map_err(|e| bad(format!("image config: {e}")))?;
    let diff_ids = cfg["rootfs"]["diff_ids"].as_array();
    let layers: Vec<Layer> = m
        .layers
        .iter()
        .enumerate()
        .map(|(i, l)| Layer {
            digest: l.digest.clone(),
            size: l.size as u64,
            media_type: l.media_type.clone(),
            diff_id: diff_ids.and_then(|d| d.get(i)).and_then(|v| v.as_str()).map(str::to_owned),
            unpacked_bytes: None,
        })
        .collect();
    let c = &cfg["config"];
    let strings = |v: &serde_json::Value| v.as_array().map(|a| a.iter().filter_map(|s| s.as_str()).map(str::to_owned).collect()).unwrap_or_default();
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    Ok(Image {
        name,
        digest: digest.to_owned(),
        index_digest: index,
        config_digest: config.digest,
        size: layers.iter().map(|l| l.size).sum(),
        layers,
        platform: format!("{}/{}", cfg["os"].as_str().unwrap_or("linux"), cfg["architecture"].as_str().unwrap_or_default()),
        created: text(&cfg["created"]),
        pulled_at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        config: RunConfig { env: strings(&c["Env"]), entrypoint: strings(&c["Entrypoint"]), cmd: strings(&c["Cmd"]), working_dir: text(&c["WorkingDir"]), user: text(&c["User"]) },
        mirror: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: char) -> String {
        format!("sha256:{}", n.to_string().repeat(64))
    }

    #[test]
    fn parses_an_index_and_a_manifest() {
        let idx = format!(r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{{"mediaType":"{OCI_MANIFEST}","digest":"{}","size":10,"platform":{{"os":"linux","architecture":"arm64"}}}}]}}"#, d('a'));
        let m = Manifest::parse(idx.as_bytes()).unwrap();
        assert!(m.is_index());
        assert_eq!(m.kind(), OCI_INDEX);
        assert!(platform_matches(m.manifests[0].platform.as_ref().unwrap(), "darwin", "arm64"));
        let man = format!(r#"{{"schemaVersion":2,"config":{{"mediaType":"{OCI_CONFIG}","digest":"{}","size":5}},"layers":[{{"mediaType":"x","digest":"{}","size":7}}]}}"#, d('b'), d('c'));
        let m = Manifest::parse(man.as_bytes()).unwrap();
        assert_eq!(m.kind(), OCI_MANIFEST);
        assert_eq!(m.children().count(), 2);
    }

    #[test]
    fn refuses_crafted_manifests() {
        // A digest that is a path, a negative or huge size, too many layers,
        // something that is neither, and a manifest too big to read.
        for bad in [
            r#"{"config":{"digest":"sha256:../../etc/passwd","size":1}}"#.to_owned(),
            format!(r#"{{"config":{{"digest":"{}","size":-1}}}}"#, d('a')),
            format!(r#"{{"config":{{"digest":"{}","size":1}},"layers":[{{"digest":"{}","size":1152921504606846976}}]}}"#, d('a'), d('b')),
            format!(r#"{{"config":{{"digest":"{}","size":1}},"layers":[{}]}}"#, d('a'), vec![format!(r#"{{"digest":"{}","size":1}}"#, d('b')); MAX_CHILDREN + 1].join(",")),
            r#"{"schemaVersion":2}"#.to_owned(),
            format!(r#"{{"config":{{"digest":"{}","size":1}},"annotations":{{"x":"{}"}}}}"#, d('a'), "y".repeat(MAX_MANIFEST as usize)),
        ] {
            assert!(Manifest::parse(bad.as_bytes()).is_err(), "{}", &bad[..bad.len().min(120)]);
        }
    }
}
