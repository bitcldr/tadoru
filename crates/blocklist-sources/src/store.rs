//! The two files a source keeps in the state root, written and read.
//!
//! `blocklists/<id>.body` is the body, as this server read it.
//! `blocklists/<id>.bin` is the compiled set and the record of the body it came from. The format
//! of the second one is `blocklist::artifact`, and this module is what puts it on a disk
//! (`02-atomic-list-compilation.md`).
//!
//! The artifact is the commit point and the body beside it is a cache. That is what makes two
//! files safe. A pass writes the body first and the artifact second, and the artifact is written
//! only after the gates pass. The artifact names the checksum of the body it was compiled from, so
//! a body that is not that one is dropped: compiling it would publish content no gate ever saw.
//! The artifact is still used, because it holds the compiled set already.
//!
//! So a crash between the two writes leaves a new body beside an old artifact, and what serves is
//! the old artifact with no body. The first version of this refused the pair, which threw away
//! working content because the cache beside it was half written. Found by review.
//!
//! Keeping the body is what makes a change to the reader cost a sort rather than a fetch of every
//! source. A body is a few megabytes against fifty for the compiled form. It is kept decoded, so
//! nothing here decompresses anything and the checksum over it compares content rather than
//! compression (`02-atomic-list-compilation.md`).

use std::path::{Path, PathBuf};

use blocklist::artifact::{self, Artifact, Record};
use blocklist::{Compiled, SourceId};

use crate::fetch::Problem;

/// The directory under the state root that holds both files of every source.
pub const DIRECTORY: &str = "blocklists";

/// The most a stored body can be, which is the gate on a fetched one.
///
/// A body on disk is one this server wrote, so it passed that gate already. The bound is here
/// again because a file on disk is a file anything can have changed.
const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Where one source's two files live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub body: PathBuf,
    pub artifact: PathBuf,
}

impl Paths {
    /// The two paths for this source under this state root.
    ///
    /// The id decides the file name, which is why an id is checked like a name rather than taken
    /// as a string: lower case letters, digits and hyphens, and nothing else
    /// (`01-blocklist-engine.md`). Without that check a source called `../../etc` would name
    /// where a file is written.
    pub fn of(state_root: &Path, id: &SourceId) -> Self {
        let directory = state_root.join(DIRECTORY);
        Self {
            body: directory.join(format!("{}.body", id.as_str())),
            artifact: directory.join(format!("{}.bin", id.as_str())),
        }
    }
}

/// What a source held when it was last read, as it comes off the disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The compiled set and the record, as the artifact holds them. This is what serves.
    pub artifact: Artifact,
    /// The body it was compiled from, where the body on disk is that one.
    ///
    /// `None` where the body is missing, unreadable, or not the one the artifact names. The set
    /// still serves: what the body buys is a compile with no fetch after a change to the reader.
    pub body: Option<Vec<u8>>,
}

/// Write the body and then the artifact, both durably.
///
/// The artifact is written second because it is the commit point. A restart part way through finds
/// the old artifact, and the new body beside it is dropped for not being the one that artifact
/// names. So a crash costs a fetch and never serves content no gate saw.
pub fn publish(
    state_root: &Path,
    compiled: &Compiled,
    record: &Record,
    body: &[u8],
) -> Result<Paths, Problem> {
    let paths = Paths::of(state_root, &compiled.id);
    let directory = state_root.join(DIRECTORY);
    std::fs::create_dir_all(&directory).map_err(|error| {
        Problem::Unreachable(format!(
            "{} is not a directory this server can make: {error}",
            directory.display()
        ))
    })?;

    write_durably(&paths.body, body)?;
    write_durably(&paths.artifact, &artifact::encode(compiled, record))?;
    Ok(paths)
}

/// What this source has on disk.
///
/// A refusal covers every way there is no compiled set to use: no artifact, an artifact this build
/// does not read, and one written for another source. None of those is an error the caller handles
/// differently, because the answer is the same: fetch it. What comes back instead of an error is
/// the reason, as a line for the log.
///
/// A body that is missing or does not match is not one of those. The artifact holds the compiled
/// set, so it serves either way.
pub fn held(state_root: &Path, id: &SourceId) -> Result<Held, Missing> {
    let paths = Paths::of(state_root, id);

    let bytes = read_bounded(&paths.artifact, artifact::MAX_BYTES)?;
    let artifact = artifact::decode(&bytes).map_err(|problem| Missing::Unreadable {
        path: paths.artifact.clone(),
        why: problem.to_string(),
    })?;
    if &artifact.id != id {
        return Err(Missing::Unreadable {
            path: paths.artifact.clone(),
            why: format!(
                "names the source {}, and it is the file of {}",
                artifact.id.as_str(),
                id.as_str()
            ),
        });
    }

    // The body is a cache, so every way it is not there gives a set with no body rather than
    // nothing at all. A body whose checksum is not the one the artifact names is dropped whatever
    // it holds, because compiling it would publish content the gates never saw.
    let body = match read_bounded(&paths.body, MAX_BODY_BYTES) {
        Ok(body) => {
            let found = blocklist::Checksum::new(*blake3::hash(&body).as_bytes());
            match found == artifact.record.body {
                true => Some(body),
                false => {
                    tracing::debug!(
                        path = %paths.body.display(),
                        named = %artifact.record.body,
                        found = %found,
                        "the stored body is not the one the artifact names, so it was dropped"
                    );
                    None
                }
            }
        }
        Err(missing) => {
            tracing::debug!(reason = %missing, "the stored body was not used");
            None
        }
    };

    Ok(Held { artifact, body })
}

/// Why there is nothing on disk to use.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Missing {
    /// Nothing has been written for this source yet, which is every first pass.
    #[error("{path} is not there yet")]
    Absent { path: PathBuf },
    /// Something is there and this build cannot use it.
    #[error("{path} {why}")]
    Unreadable { path: PathBuf, why: String },
}

impl Missing {
    /// Whether this is worth a line in the log.
    ///
    /// A first pass finds nothing, and saying so per source per start is noise. Everything else
    /// is a file that is there and unusable, which an operator wants to know about.
    pub fn worth_saying(&self) -> bool {
        !matches!(self, Self::Absent { .. })
    }
}

/// One file, read whole up to a cap, without allocating from a number in it.
///
/// The size is asked for before the read, because the point of a cap is to refuse before the
/// bytes are in memory. A file that grew between the two is cut off by `take`, and then the
/// artifact's own checksum refuses it.
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, Missing> {
    use std::io::Read as _;

    let found = std::fs::metadata(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => Missing::Absent {
            path: path.to_path_buf(),
        },
        _ => Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("does not read: {error}"),
        },
    })?;
    if found.len() > limit {
        return Err(Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("is {} bytes, and this build reads {limit}", found.len()),
        });
    }

    let file = std::fs::File::open(path).map_err(|error| Missing::Unreadable {
        path: path.to_path_buf(),
        why: format!("does not read: {error}"),
    })?;
    let mut bytes = Vec::with_capacity(usize::try_from(found.len()).unwrap_or(0));
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("does not read: {error}"),
        })?;
    Ok(bytes)
}

/// Write these bytes to this path, all of them or none, and durably.
///
/// The same temporary file and rename as `config::atomic::write`, with one difference: the flush
/// of the directory entry is returned rather than warned about. For a config file, readers can
/// see the rename already, so a failure after it lies about what happened. Here the only reader
/// is this server after a restart, and what it does depends on whether this file survives. A
/// pass that believes it published and finds nothing later would send the validators of a body
/// it does not have (`02-atomic-list-compilation.md`).
fn write_durably(path: &Path, bytes: &[u8]) -> Result<(), Problem> {
    use std::io::Write as _;

    let unwritable = |what: &Path, error: &std::io::Error| {
        Problem::Unreachable(format!("{} does not write: {error}", what.display()))
    };

    let parent = path.parent().unwrap_or(Path::new("."));
    // Beside the target, so the rename stays inside one filesystem. A temporary file elsewhere
    // makes the rename a copy, which is not atomic.
    //
    // The name carries the process and a count, so two writers cannot truncate each other's file.
    // One pass at a time is a task in `02-atomic-list-compilation.md` and not built yet, and a
    // shared name would make the manual refresh route that task adds a way to corrupt a pair.
    // Found by review.
    static WRITING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = WRITING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temporary = parent.join(format!(
        "{}.writing.{}.{count}",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("artifact")),
        std::process::id()
    ));

    let written = (|| {
        let mut file = std::fs::File::create(&temporary).map_err(|e| unwritable(&temporary, &e))?;
        file.write_all(bytes)
            .map_err(|e| unwritable(&temporary, &e))?;
        // Before the rename, so the rename can only publish bytes that are on the disk.
        file.sync_all().map_err(|e| unwritable(&temporary, &e))?;
        std::fs::rename(&temporary, path).map_err(|e| unwritable(path, &e))
    })();
    if let Err(problem) = written {
        // Up to the rename a failure leaves nothing behind: the caller is being told the write did
        // not happen, and a stray temporary file would contradict that.
        let _ = std::fs::remove_file(&temporary);
        return Err(problem);
    }

    let directory = std::fs::File::open(parent).map_err(|e| unwritable(parent, &e))?;
    directory.sync_all().map_err(|e| unwritable(parent, &e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use blocklist::{Checksum, Compiler, Exceptions, Line, Name, Reading};

    /// A compiled set holding these names.
    fn compiled(id: &str, names: &[&str]) -> Compiled {
        let mut compiler = Compiler::new(Reading::default());
        for name in names {
            compiler
                .add(Line::Block {
                    name: Name::new(name.as_bytes()).unwrap(),
                    subtree: true,
                })
                .unwrap();
        }
        let (rules, counts) = compiler.finish();
        Compiled {
            id: SourceId::new(id).unwrap(),
            rules,
            scope: Exceptions::Source,
            counts,
            inputs: Checksum::new([3u8; 32]),
        }
    }

    /// The record of a body, with the checksum of the bytes beside it.
    fn record(body: &[u8]) -> Record {
        Record {
            url: String::from("https://lists.example.com/names.txt"),
            etag: Some(String::from("\"abc\"")),
            fetched: 1_789_000_000,
            body: Checksum::new(*blake3::hash(body).as_bytes()),
            ..Record::default()
        }
    }

    /// What was published reads back as the same set and the same body.
    #[test]
    fn a_published_pair_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"ads.example.com\nmore.example.net\n";
        let compiled = compiled("ours", &["ads.example.com", "more.example.net"]);
        let record = record(body);

        let paths = publish(dir.path(), &compiled, &record, body).unwrap();
        assert!(paths.body.ends_with("blocklists/ours.body"));
        assert!(paths.artifact.ends_with("blocklists/ours.bin"));
        // Nothing is left behind by the write.
        let left: Vec<String> = std::fs::read_dir(dir.path().join(DIRECTORY))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left.len(), 2, "{left:?}");

        let held = held(dir.path(), &compiled.id).expect("a matched pair");
        assert_eq!(held.body, Some(body.to_vec()));
        assert_eq!(held.artifact.rules, compiled.rules);
        assert_eq!(held.artifact.record, record);
        assert_eq!(held.artifact.counts, compiled.counts);
    }

    /// A body that is not the one the artifact names is dropped, and the set still serves.
    ///
    /// This is the crash between the two writes: a new body beside an old artifact. Compiling that
    /// body would publish content no gate ever saw, and refusing the artifact with it would throw
    /// away working content because the cache beside it was half written. The first version of this
    /// refused both. Found by review.
    #[test]
    fn a_body_the_artifact_does_not_name_is_dropped_and_the_set_serves() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"ads.example.com\n";
        let compiled = compiled("ours", &["ads.example.com"]);
        let paths = publish(dir.path(), &compiled, &record(body), body).unwrap();

        // The body a crash left behind, which is a real list and the wrong one.
        std::fs::write(&paths.body, b"somebody.else\n").unwrap();
        let found = held(dir.path(), &compiled.id).expect("the artifact still serves");
        assert_eq!(found.body, None, "the body that does not match is not used");
        assert_eq!(found.artifact.rules, compiled.rules);

        // And the same where the body is gone altogether.
        std::fs::remove_file(&paths.body).unwrap();
        let found = held(dir.path(), &compiled.id).expect("the artifact still serves");
        assert_eq!(found.body, None);
        assert_eq!(found.artifact.rules, compiled.rules);
    }

    /// Nothing written yet is not an error worth a line in the log.
    #[test]
    fn a_source_with_nothing_on_disk_says_so_quietly() {
        let dir = tempfile::tempdir().unwrap();
        let id = SourceId::new("ours").unwrap();
        let missing = held(dir.path(), &id).expect_err("nothing is there");
        assert!(matches!(missing, Missing::Absent { .. }), "{missing:?}");
        assert!(
            !missing.worth_saying(),
            "a first pass finds nothing, and saying so per source per start is noise"
        );
    }

    /// An artifact this build cannot read is a body to compile again, and it says why.
    #[test]
    fn an_artifact_that_does_not_read_names_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"ads.example.com\n";
        let compiled = compiled("ours", &["ads.example.com"]);
        let paths = publish(dir.path(), &compiled, &record(body), body).unwrap();

        // One byte of the artifact, changed.
        let mut bytes = std::fs::read(&paths.artifact).unwrap();
        let at = bytes.len() / 2;
        bytes[at] ^= 0xff;
        std::fs::write(&paths.artifact, &bytes).unwrap();

        let missing = held(dir.path(), &compiled.id).expect_err("a changed file");
        assert!(matches!(missing, Missing::Unreadable { .. }), "{missing:?}");
        assert!(missing.to_string().contains("checksum"), "{missing}");
        assert!(missing.worth_saying());
    }

    /// An artifact under another source's name is refused.
    ///
    /// Two files whose names were swapped would otherwise serve one source's content under the
    /// other's id, and a log row would name the wrong list.
    #[test]
    fn an_artifact_of_another_source_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"ads.example.com\n";
        let theirs = compiled("theirs", &["ads.example.com"]);
        publish(dir.path(), &theirs, &record(body), body).unwrap();

        let ours = Paths::of(dir.path(), &SourceId::new("ours").unwrap());
        let theirs_paths = Paths::of(dir.path(), &theirs.id);
        std::fs::rename(&theirs_paths.artifact, &ours.artifact).unwrap();
        std::fs::rename(&theirs_paths.body, &ours.body).unwrap();

        let missing = held(dir.path(), &SourceId::new("ours").unwrap())
            .expect_err("the file of another source");
        assert!(
            missing.to_string().contains("names the source theirs"),
            "{missing}"
        );
    }

    /// A file bigger than this build reads is refused before it is read.
    #[test]
    fn a_file_past_the_cap_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("ours.body");
        std::fs::write(&path, b"x").unwrap();

        let missing = read_bounded(&path, 0).expect_err("past the cap");
        assert!(
            missing.to_string().contains("and this build reads 0"),
            "{missing}"
        );
    }
}
