//! The image part of `check-payload`. The payload holds the image as the OCI archive that BuildKit
//! exports with `--output type=oci`: a tar of an OCI image layout. `index.json` names one image
//! index, and the digest of that descriptor is the digest that GHCR must report, not the digest of
//! `index.json`. The image index names the images of linux/amd64 and linux/arm64 alone, every blob
//! has the digest and the size that its descriptor names, and each layer has the diff ID that the
//! config names. The last layer of each image holds `/usr/bin/tadoru` alone: the binary of the
//! archive of its architecture, byte for byte, with `cap_net_bind_service=+ep` (`layer.rs`).
//!
//! An attestation manifest of BuildKit is refused, not skipped. It is an entry of the image index,
//! so it is part of the digest that the release publishes, and that index names the two
//! platforms alone. The provenance statements of a release stay with GitHub, outside the index. The
//! build turns the manifest off with `--provenance=false`
//! and `--sbom=false`. Layers are gzip or plain tar: BuildKit writes gzip by default, and a zstd
//! layer is refused rather than read with a new dependency of the helper.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::build::Arch;
use crate::error::Error;
use crate::layer::{self, Role};

/// The name of the image in the payload.
pub fn file(version: &str) -> String {
    format!("tadoru-{version}-image.tar")
}

const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    schema_version: u64,
    media_type: Option<String>,
    manifests: Vec<Descriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    platform: Option<Platform>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
    variant: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u64,
    media_type: Option<String>,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct Config {
    os: String,
    architecture: String,
    rootfs: Option<Rootfs>,
}

#[derive(Deserialize)]
struct Rootfs {
    #[serde(rename = "type")]
    kind: String,
    diff_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Layout {
    image_layout_version: String,
}

/// Checks the OCI archive `bytes` against the binary of each archive, and gives the digest of the
/// image index that `index.json` names.
pub fn check(bytes: &[u8], binaries: &[(Arch, &[u8])]) -> Result<String, Error> {
    let (top, blobs) = read_layout(bytes)?;
    let descriptor = &named_index(&top)?;
    let mut named = BTreeSet::new();
    let digest = descriptor.digest.clone();
    let index: Index = json(&digest, blob(&blobs, &mut named, descriptor, &[INDEX])?)?;
    schema(&digest, index.schema_version)?;
    of_type(&digest, index.media_type.as_deref(), INDEX)?;
    if let Some(entry) = index
        .manifests
        .iter()
        .find(|entry| entry.annotations.contains_key("vnd.docker.reference.type"))
    {
        return Err(Error::ImageAttestation {
            digest: entry.digest.clone(),
        });
    }
    let mut platforms: Vec<String> = index.manifests.iter().map(platform).collect();
    platforms.sort_unstable();
    if platforms != ["linux/amd64", "linux/arm64"] {
        return Err(Error::ImagePlatforms {
            found: platforms.join(", "),
        });
    }
    for &(arch, archive_binary) in binaries {
        let wanted = format!("linux/{}", arch.name());
        let Some(descriptor) = index
            .manifests
            .iter()
            .find(|entry| platform(entry) == wanted)
        else {
            return Err(Error::ImagePlatforms { found: wanted });
        };
        let manifest: Manifest = json(
            &descriptor.digest,
            blob(&blobs, &mut named, descriptor, &[MANIFEST])?,
        )?;
        schema(&descriptor.digest, manifest.schema_version)?;
        of_type(&descriptor.digest, manifest.media_type.as_deref(), MANIFEST)?;
        let config = &manifest.config;
        let config: Config = json(&config.digest, blob(&blobs, &mut named, config, &[CONFIG])?)?;
        if (config.os.as_str(), config.architecture.as_str()) != ("linux", arch.name()) {
            return Err(Error::ImageConfig {
                arch: arch.name(),
                found: format!("{}/{}", config.os, config.architecture),
            });
        }
        let rootfs = |why: String| Error::ImageRootfs {
            arch: arch.name(),
            why,
        };
        let diff_ids = match config.rootfs {
            None => return Err(rootfs("the config has none".to_owned())),
            Some(found) if found.kind != "layers" => {
                return Err(rootfs(format!("its type is {:?}", found.kind)));
            }
            Some(found) if found.diff_ids.len() != manifest.layers.len() => {
                return Err(rootfs(format!(
                    "it names {} layers, and the manifest {}",
                    found.diff_ids.len(),
                    manifest.layers.len()
                )));
            }
            Some(found) => found.diff_ids,
        };
        let last = manifest.layers.len().checked_sub(1);
        for (index, (layer, expected)) in manifest.layers.iter().zip(diff_ids).enumerate() {
            let bytes = blob(&blobs, &mut named, layer, &[LAYER_GZIP, LAYER_TAR])?;
            let role = if Some(index) == last {
                Role::Binary(archive_binary)
            } else {
                Role::Lower
            };
            let gzip = layer.media_type == LAYER_GZIP;
            let found = layer::read(arch, index, gzip, bytes, role)?;
            if found != expected {
                return Err(Error::ImageDiffId {
                    arch: arch.name(),
                    layer: index,
                    found,
                    expected,
                });
            }
        }
        if last.is_none() {
            return Err(Error::ImageBinaryLayer {
                arch: arch.name(),
                found: "no layer".to_owned(),
            });
        }
    }
    if let Some(unnamed) = blobs.keys().find(|digest| !named.contains(*digest)) {
        return Err(Error::ImageBlobUnnamed {
            digest: unnamed.clone(),
        });
    }
    Ok(digest)
}

/// The descriptor of the one image index that `index.json` of the layout names.
fn named_index(top: &Files) -> Result<Descriptor, Error> {
    let top_file = |name: &'static str| top.get(name).ok_or(Error::ImageMissing { name });
    let layout: Layout = json("oci-layout", top_file("oci-layout")?)?;
    if layout.image_layout_version != "1.0.0" {
        return Err(Error::ImageLayout {
            found: layout.image_layout_version,
        });
    }
    let mut named_by_top: Index = json("index.json", top_file("index.json")?)?;
    schema("index.json", named_by_top.schema_version)?;
    of_type("index.json", named_by_top.media_type.as_deref(), INDEX)?;
    let count = named_by_top.manifests.len();
    let (1, Some(descriptor)) = (count, named_by_top.manifests.pop()) else {
        return Err(Error::ImageTopCount { count });
    };
    if descriptor.media_type != INDEX {
        return Err(Error::ImageTop {
            found: descriptor.media_type,
        });
    }
    Ok(descriptor)
}

/// The digest of the image index that the OCI archive `bytes` names. It reads the name alone:
/// `check` holds the contents of the archive to it.
pub fn digest(bytes: &[u8]) -> Result<String, Error> {
    let (top, _) = read_layout(bytes)?;
    Ok(named_index(&top)?.digest)
}

/// A schema version of an index or a manifest is 2.
fn schema(name: &str, found: u64) -> Result<(), Error> {
    if found == 2 {
        return Ok(());
    }
    Err(Error::ImageSchema {
        name: name.to_owned(),
        found,
    })
}

/// The files `oci-layout` and `index.json`, and the blobs by digest, each blob checked against its
/// name. Any other entry but the two directories of the blobs is refused.
type Files = BTreeMap<String, Vec<u8>>;
fn read_layout(bytes: &[u8]) -> Result<(Files, Files), Error> {
    let broken = |source| Error::ImageRead {
        what: "the image archive".to_owned(),
        source,
    };
    let (mut top, mut blobs) = (Files::new(), Files::new());
    let mut tar = tar::Archive::new(bytes);
    for entry in tar.entries().map_err(broken)? {
        let mut entry = entry.map_err(broken)?;
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let kind = entry.header().entry_type();
        if kind.is_dir() && ["blobs/", "blobs/sha256/"].contains(&name.as_str()) {
            continue;
        }
        if kind != tar::EntryType::Regular {
            return Err(Error::ImageEntry { name });
        }
        let mut content = Vec::new();
        entry.read_to_end(&mut content).map_err(broken)?;
        let (files, key) = match name.strip_prefix("blobs/sha256/") {
            Some(hex) if format!("{:x}", Sha256::digest(&content)) == hex => {
                (&mut blobs, format!("sha256:{hex}"))
            }
            Some(_) => return Err(Error::ImageBlobDigest { name }),
            None if ["index.json", "oci-layout"].contains(&name.as_str()) => {
                (&mut top, name.clone())
            }
            None => return Err(Error::ImageEntry { name }),
        };
        if files.insert(key, content).is_some() {
            return Err(Error::ImageEntry { name });
        }
    }
    Ok((top, blobs))
}

/// The blob of `descriptor`, which has one of the media types `types` and the size of the blob.
fn blob<'a>(
    blobs: &'a Files,
    named: &mut BTreeSet<String>,
    descriptor: &Descriptor,
    types: &[&'static str],
) -> Result<&'a [u8], Error> {
    let digest = &descriptor.digest;
    if !types.contains(&descriptor.media_type.as_str()) {
        return Err(Error::ImageMediaType {
            digest: digest.clone(),
            found: descriptor.media_type.clone(),
            expected: types.join(" or "),
        });
    }
    let bytes = blobs.get(digest).ok_or_else(|| Error::ImageBlobMissing {
        digest: digest.clone(),
    })?;
    if bytes.len() as u64 != descriptor.size {
        return Err(Error::ImageBlobSize {
            digest: digest.clone(),
            size: descriptor.size,
            found: bytes.len(),
        });
    }
    named.insert(digest.clone());
    Ok(bytes)
}

/// The `mediaType` inside the blob `digest` is `expected`.
fn of_type(digest: &str, found: Option<&str>, expected: &'static str) -> Result<(), Error> {
    if found == Some(expected) {
        return Ok(());
    }
    Err(Error::ImageMediaType {
        digest: digest.to_owned(),
        found: found.unwrap_or("none").to_owned(),
        expected: expected.to_owned(),
    })
}

fn json<T: DeserializeOwned>(name: &str, bytes: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(bytes).map_err(|source| Error::ImageJson {
        name: name.to_owned(),
        source,
    })
}

/// `os/architecture`, with a variant other than the `v8` of arm64.
fn platform(descriptor: &Descriptor) -> String {
    let Some(platform) = &descriptor.platform else {
        return "no platform".to_owned();
    };
    let name = format!("{}/{}", platform.os, platform.architecture);
    match (platform.architecture.as_str(), platform.variant.as_deref()) {
        (_, None) | ("arm64", Some("v8")) => name,
        (_, Some(variant)) => format!("{name}/{variant}"),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::layer::tests::{binary_layer, hiding_dir, mixed_names, tar_of};

    type Value = serde_json::Value;

    /// The binaries of the archives, as `tests/oci/make.sh` writes them into the images.
    const BINARIES: [(Arch, &[u8]); 2] = [
        (Arch::Amd64, b"fake tadoru of amd64\n"),
        (Arch::Arm64, b"fake tadoru of arm64\n"),
    ];

    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/oci/{name}.tar", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).expect("fixture")
    }

    /// The files of the OCI archive `bytes`, in their order, without the directories.
    fn files(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut tar = tar::Archive::new(bytes);
        let mut found = Vec::new();
        for entry in tar.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let mut content = Vec::new();
            entry.read_to_end(&mut content).expect("content");
            if !name.ends_with('/') {
                found.push((name, content));
            }
        }
        found
    }

    /// The OCI archive of `files`.
    fn archive(files: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut out = tar::Builder::new(Vec::new());
        for (name, bytes) in files {
            let mut header = tar::Header::new_ustar();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o444);
            out.append_data(&mut header, name, bytes.as_slice())
                .expect("entry");
        }
        out.into_inner().expect("archive")
    }

    /// The archive `bytes` with the file `name` replaced by `change` of it.
    fn rewritten(bytes: &[u8], name: &str, change: impl FnOnce(Vec<u8>) -> Vec<u8>) -> Vec<u8> {
        let mut files = files(bytes);
        let file = files.iter_mut().find(|file| file.0 == name).expect("file");
        file.1 = change(std::mem::take(&mut file.1));
        archive(&files)
    }

    fn file_of(bytes: &[u8], name: &str) -> Vec<u8> {
        let files = files(bytes);
        files
            .into_iter()
            .find(|file| file.0 == name)
            .expect("file")
            .1
    }

    /// `good.tar` with `index.json` changed by `change`.
    fn top_changed(change: impl FnOnce(&mut Value)) -> Vec<u8> {
        rewritten(&fixture("good"), "index.json", |content| {
            let mut top: Value = serde_json::from_slice(&content).expect("json");
            change(&mut top);
            top.to_string().into_bytes()
        })
    }

    #[test]
    fn the_digest_is_the_digest_of_the_image_index_that_index_json_names() {
        let good = fixture("good");
        let digest = check(&good, &BINARIES).expect("passes");
        let index_json = file_of(&good, "index.json");
        let top: Value = serde_json::from_slice(&index_json).expect("json");
        assert_eq!(top["manifests"][0]["digest"], digest.as_str());
        let hex = digest.strip_prefix("sha256:").expect("sha256");
        let blob = file_of(&good, &format!("blobs/sha256/{hex}"));
        assert_eq!(format!("{:x}", Sha256::digest(&blob)), hex);
        assert_ne!(format!("{:x}", Sha256::digest(&index_json)), hex);
        // index.json naming another digest, and a blob one byte off its name.
        let other = "0".repeat(64);
        let moved =
            top_changed(|top| top["manifests"][0]["digest"] = format!("sha256:{other}").into());
        let refused = check(&moved, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageBlobMissing { digest }) if digest.ends_with(&other)),
            "{refused:?}"
        );
        let changed = rewritten(&good, &format!("blobs/sha256/{hex}"), |mut content| {
            content.push(b'\n');
            content
        });
        let refused = check(&changed, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageBlobDigest { name }) if name.ends_with(hex)),
            "{refused:?}"
        );
    }

    #[test]
    fn one_or_three_platforms_are_refused() {
        let one = check(&fixture("one"), &BINARIES);
        assert!(
            matches!(&one, Err(Error::ImageTop { found }) if found == MANIFEST),
            "{one:?}"
        );
        let three = check(&fixture("three"), &BINARIES);
        assert!(
            matches!(&three, Err(Error::ImagePlatforms { found }) if found == "linux/amd64, linux/arm64, linux/riscv64"),
            "{three:?}"
        );
    }

    #[test]
    fn an_attestation_manifest_is_refused() {
        let refused = check(&fixture("attest"), &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageAttestation { .. })),
            "{refused:?}"
        );
    }

    /// Takes the blob that `digest` names out of `files`.
    fn take(files: &mut Vec<(String, Vec<u8>)>, digest: &Value) -> Vec<u8> {
        let hex = digest
            .as_str()
            .and_then(|digest| digest.strip_prefix("sha256:"));
        let name = format!("blobs/sha256/{}", hex.expect("digest"));
        let at = files.iter().position(|file| file.0 == name).expect("blob");
        files.remove(at).1
    }

    /// Puts `bytes` into `files` as a blob, once, and gives its descriptor.
    fn put(files: &mut Vec<(String, Vec<u8>)>, kind: &str, bytes: Vec<u8>) -> Value {
        let hex = format!("{:x}", Sha256::digest(&bytes));
        let descriptor = serde_json::json!({
            "mediaType": kind, "digest": format!("sha256:{hex}"), "size": bytes.len()
        });
        let name = format!("blobs/sha256/{hex}");
        if !files.iter().any(|file| file.0 == name) {
            files.push((name, bytes));
        }
        descriptor
    }

    /// The amd64 image of `good.tar`, to change: its layers are `(media type, bytes)`.
    struct Image {
        manifest: Value,
        config: Value,
        layers: Vec<(String, Vec<u8>)>,
    }

    type Change = fn(&mut Image);

    /// The diff ID of a layer.
    fn diff_id((kind, bytes): &(String, Vec<u8>)) -> Value {
        let mut inflated = Vec::new();
        if kind.ends_with("+gzip") {
            let mut decoder = flate2::read::GzDecoder::new(bytes.as_slice());
            decoder.read_to_end(&mut inflated).expect("gzip");
        } else {
            inflated.clone_from(bytes);
        }
        format!("sha256:{:x}", Sha256::digest(&inflated)).into()
    }

    /// `good.tar` with the amd64 image changed by `change`, and the manifest, the image index and
    /// `index.json` written again over it. Where the layers change, so do the diff IDs.
    fn edited(change: impl FnOnce(&mut Image)) -> Vec<u8> {
        let mut files = files(&fixture("good"));
        let parse = |bytes: Vec<u8>| -> Value { serde_json::from_slice(&bytes).expect("json") };
        let mut top = parse(file_of(&fixture("good"), "index.json"));
        let mut index = parse(take(&mut files, &top["manifests"][0]["digest"]));
        let at = (0..2).find(|at| index["manifests"][*at]["platform"]["architecture"] == "amd64");
        let at = at.expect("amd64");
        let manifest = parse(take(&mut files, &index["manifests"][at]["digest"]));
        let config = parse(take(&mut files, &manifest["config"]["digest"]));
        let mut layers = Vec::new();
        for layer in manifest["layers"].as_array().expect("layers") {
            let kind = layer["mediaType"].as_str().expect("type").to_owned();
            layers.push((kind, take(&mut files, &layer["digest"])));
        }
        let before = layers.clone();
        let mut image = Image {
            manifest,
            config,
            layers,
        };
        change(&mut image);
        if image.layers != before {
            image.config["rootfs"]["diff_ids"] = image.layers.iter().map(diff_id).collect();
        }
        let Image {
            mut manifest,
            config,
            layers,
        } = image;
        manifest["config"] = put(&mut files, CONFIG, config.to_string().into_bytes());
        let layers: Vec<Value> = layers
            .into_iter()
            .map(|(kind, bytes)| put(&mut files, &kind, bytes))
            .collect();
        manifest["layers"] = layers.into();
        let platform = index["manifests"][at]["platform"].clone();
        index["manifests"][at] = put(&mut files, MANIFEST, manifest.to_string().into_bytes());
        index["manifests"][at]["platform"] = platform;
        top["manifests"][0] = put(&mut files, INDEX, index.to_string().into_bytes());
        let file = files.iter_mut().find(|file| file.0 == "index.json");
        file.expect("index.json").1 = top.to_string().into_bytes();
        archive(&files)
    }

    #[test]
    fn the_schema_versions_and_index_json_are_checked() {
        assert!(check(&edited(|_| ()), &BINARIES).is_ok());
        let old = top_changed(|top| top["schemaVersion"] = 1.into());
        let refused = check(&old, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageSchema { name, found: 1 }) if name == "index.json"),
            "{refused:?}"
        );
        let other = top_changed(|top| top["mediaType"] = MANIFEST.into());
        let refused = check(&other, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageMediaType { digest, .. }) if digest == "index.json"),
            "{refused:?}"
        );
        let two = top_changed(|top| {
            let first = top["manifests"][0].clone();
            top["manifests"] = vec![first.clone(), first].into();
        });
        let refused = check(&two, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageTopCount { count: 2 })),
            "{refused:?}"
        );
        let manifest = edited(|image| image.manifest["schemaVersion"] = 1.into());
        let refused = check(&manifest, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageSchema { found: 1, .. })),
            "{refused:?}"
        );
    }

    #[test]
    fn a_blob_that_nothing_names_or_of_another_size_is_refused() {
        let mut more = files(&fixture("good"));
        let extra = b"extra".to_vec();
        let hex = format!("{:x}", Sha256::digest(&extra));
        more.push((format!("blobs/sha256/{hex}"), extra));
        let refused = check(&archive(&more), &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageBlobUnnamed { digest }) if digest.ends_with(&hex)),
            "{refused:?}"
        );
        let larger = top_changed(|top| {
            let size = top["manifests"][0]["size"].as_u64().expect("size");
            top["manifests"][0]["size"] = (size + 1).into();
        });
        let refused = check(&larger, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageBlobSize { size, found, .. }) if *size == *found as u64 + 1),
            "{refused:?}"
        );
    }

    #[test]
    fn a_config_of_another_platform_a_zstd_layer_or_another_layout_version_is_refused() {
        let other = edited(|image| image.config["architecture"] = "arm64".into());
        let refused = check(&other, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageConfig { arch: "amd64", found }) if found == "linux/arm64"),
            "{refused:?}"
        );
        let zstd = edited(|image| image.layers[0].0 = format!("{LAYER_TAR}+zstd"));
        let refused = check(&zstd, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageMediaType { found, .. }) if found.ends_with("+zstd")),
            "{refused:?}"
        );
        let newer = rewritten(&fixture("good"), "oci-layout", |_| {
            br#"{"imageLayoutVersion":"1.1.0"}"#.to_vec()
        });
        let refused = check(&newer, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageLayout { found }) if found == "1.1.0"),
            "{refused:?}"
        );
    }

    #[test]
    fn the_layers_must_have_the_diff_ids_of_the_config() {
        let zero = format!("sha256:{}", "0".repeat(64));
        let wrong = edited(|image| image.config["rootfs"]["diff_ids"][0] = zero.clone().into());
        let refused = check(&wrong, &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageDiffId { arch: "amd64", layer: 0, expected, .. }) if *expected == zero),
            "{refused:?}"
        );
        let changes: [(Change, &str); 3] = [
            (|image| image.config["rootfs"] = Value::Null, "none"),
            (
                |image| image.config["rootfs"]["type"] = "other".into(),
                "type",
            ),
            (
                |image| {
                    let ids = image.config["rootfs"]["diff_ids"].as_array_mut();
                    ids.expect("ids").pop();
                },
                "names 3 layers",
            ),
        ];
        for (change, why) in changes {
            let refused = check(&edited(change), &BINARIES);
            assert!(
                matches!(&refused, Err(Error::ImageRootfs { arch: "amd64", why: text }) if text.contains(why)),
                "{why}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_lower_layer_with_a_pax_name_and_a_gnu_long_name_is_refused() {
        let layer = (LAYER_TAR.to_owned(), tar_of(&mixed_names()));
        let refused = check(&edited(|image| image.layers.insert(0, layer)), &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageTar { arch: "amd64", layer: 0, why }) if why.contains("both")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_binary_without_the_capability_is_refused() {
        let refused = check(&fixture("nocap"), &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageCapability { arch: "arm64", found }) if found == "none"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_binary_that_differs_from_its_archive_is_refused() {
        let refused = check(&fixture("differ"), &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageBinaryDiffers { arch: "arm64" })),
            "{refused:?}"
        );
        let swapped = [(Arch::Amd64, BINARIES[1].1), (Arch::Arm64, BINARIES[0].1)];
        let refused = check(&fixture("good"), &swapped);
        assert!(
            matches!(&refused, Err(Error::ImageBinaryDiffers { arch: "amd64" })),
            "{refused:?}"
        );
    }

    #[test]
    fn a_layer_after_the_binary_layer_is_refused() {
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_size(1);
        header.set_mode(0o644);
        tar.append_data(&mut header, "etc/x", &b"x"[..])
            .expect("entry");
        let later = (LAYER_TAR.to_owned(), tar.into_inner().expect("layer"));
        let refused = check(&edited(|image| image.layers.push(later)), &BINARIES);
        assert!(
            matches!(&refused, Err(Error::ImageBinaryLayer { arch: "amd64", found }) if found.starts_with("etc/x")),
            "{refused:?}"
        );
        let none = check(&edited(|image| image.layers.clear()), &BINARIES);
        assert!(
            matches!(&none, Err(Error::ImageBinaryLayer { arch: "amd64", found }) if found == "no layer"),
            "{none:?}"
        );
    }

    #[test]
    fn a_directory_that_hides_a_header_in_the_binary_layer_is_refused() {
        let mut entries = binary_layer();
        entries[1] = hiding_dir("usr/bin/");
        let layer = (LAYER_TAR.to_owned(), tar_of(&entries));
        let refused = check(
            &edited(|image| *image.layers.last_mut().expect("layer") = layer),
            &BINARIES,
        );
        assert!(
            matches!(&refused, Err(Error::ImageTar { arch: "amd64", layer: 3, why }) if why.contains("has a size")),
            "{refused:?}"
        );
    }
}
