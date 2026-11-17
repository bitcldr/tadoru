//! The release archive and `SHA256SUMS`, step 4 of "The build" in
//! `docs/18-ops-polish/01-packaging-final.md`. The bytes follow from the files and the commit time
//! alone: sorted names, owner 0, fixed modes, the commit time on each entry, and a gzip header
//! with no name and no time. So a second build of the same files gives the same archive.

use flate2::{Compression, GzBuilder};
use sha2::{Digest, Sha256};

use crate::error::Error;

/// The mode of a file in the archive. A file has one of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A program: `0755`.
    Program,
    /// A file that is read: `0644`.
    Text,
}

impl Mode {
    pub fn bits(self) -> u32 {
        match self {
            Self::Program => 0o755,
            Self::Text => 0o644,
        }
    }
}

/// One file of the archive, at its top level.
pub struct Entry {
    pub name: &'static str,
    pub mode: Mode,
    pub bytes: Vec<u8>,
}

/// The `.tar.gz` of `entries`, in the order of their names, with `mtime` (seconds since 1970) on
/// each.
pub fn tar_gz(mut entries: Vec<Entry>, mtime: u64) -> Result<Vec<u8>, Error> {
    entries.sort_by(|a, b| a.name.cmp(b.name));
    // No file name and a time of 0 in the gzip header, as `gzip -n` writes it.
    let gzip = GzBuilder::new().write(Vec::new(), Compression::best());
    let mut tar = tar::Builder::new(gzip);
    for entry in &entries {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(entry.bytes.len() as u64);
        header.set_mode(entry.mode.bits());
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(mtime);
        tar.append_data(&mut header, entry.name, entry.bytes.as_slice())
            .map_err(|source| Error::ArchiveEntry {
                name: entry.name.to_owned(),
                source,
            })?;
    }
    let finished = tar.into_inner().and_then(flate2::write::GzEncoder::finish);
    finished.map_err(|source| Error::ArchiveFinish { source })
}

/// `SHA256SUMS`: a line per file, `<hex>  <name>`, in the order of the names, as `sha256sum`
/// writes and `sha256sum --check` reads it.
pub fn sums(files: &[(String, Vec<u8>)]) -> String {
    let mut sorted: Vec<_> = files.iter().collect();
    sorted.sort_by_key(|(name, _)| name);
    sorted
        .into_iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::io::Read;

    use super::*;

    const TIME: u64 = 1_700_000_000;

    fn entries() -> Vec<Entry> {
        vec![
            Entry {
                name: "tadoru",
                mode: Mode::Program,
                bytes: b"binary".to_vec(),
            },
            Entry {
                name: "LICENSE",
                mode: Mode::Text,
                bytes: b"license".to_vec(),
            },
            Entry {
                name: "install.sh",
                mode: Mode::Program,
                bytes: b"#!/bin/sh\n".to_vec(),
            },
        ]
    }

    #[test]
    fn the_archive_holds_the_files_sorted_with_owner_0_their_modes_and_the_time() {
        let bytes = tar_gz(entries(), TIME).expect("archive");
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes.as_slice()));
        let mut found = Vec::new();
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let header = entry.header();
            let name = header.path().expect("path").display().to_string();
            let facts = (
                header.mode().expect("mode"),
                header.uid().expect("uid"),
                header.gid().expect("gid"),
                header.mtime().expect("mtime"),
                header.entry_type(),
            );
            let mut content = Vec::new();
            entry.read_to_end(&mut content).expect("content");
            found.push((name, facts, content));
        }
        let file = tar::EntryType::Regular;
        let expected = [
            ("LICENSE", (0o644, 0, 0, TIME, file), &b"license"[..]),
            ("install.sh", (0o755, 0, 0, TIME, file), b"#!/bin/sh\n"),
            ("tadoru", (0o755, 0, 0, TIME, file), b"binary"),
        ];
        assert_eq!(found.len(), expected.len(), "{found:?}");
        for (found, expected) in found.iter().zip(expected) {
            assert_eq!((found.0.as_str(), found.1, found.2.as_slice()), expected);
        }
    }

    #[test]
    fn the_same_files_in_any_order_give_the_same_bytes() {
        let first = tar_gz(entries(), TIME).expect("archive");
        let mut reversed = entries();
        reversed.reverse();
        assert_eq!(first, tar_gz(reversed, TIME).expect("again"));
        assert_ne!(first, tar_gz(entries(), TIME + 1).expect("later"));
        // The gzip header: no flags, so no file name, and a time of 0.
        assert_eq!(&first[..2], [0x1f, 0x8b]);
        assert_eq!(first[3], 0, "flags");
        assert_eq!(&first[4..8], [0, 0, 0, 0], "time");
    }

    #[test]
    fn sha256sums_lists_each_file_in_the_order_of_the_names() {
        let files = [
            ("b.tar.gz".to_owned(), b"b".to_vec()),
            ("a.tar.gz".to_owned(), b"a".to_vec()),
        ];
        assert_eq!(
            sums(&files),
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb  a.tar.gz\n\
             3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d  b.tar.gz\n"
        );
    }
}
