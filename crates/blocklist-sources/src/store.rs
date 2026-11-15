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

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use blocklist::artifact::{self, Artifact, Record};
use blocklist::record::Attempt;
use blocklist::{Compiled, SourceId};

use crate::fetch::Problem;

/// The directory under the state root that holds both files of every source.
pub const DIRECTORY: &str = "blocklists";

/// The file holding what the last pass over each source did.
///
/// One file for every source rather than one each. A source checked every hour and refused every
/// hour writes 24 records a day, and rewriting its 50 megabytes of compiled set for each of them is
/// work nobody asked for (`02-atomic-list-compilation.md`).
pub const ATTEMPTS: &str = "attempts.toml";

/// The most sources one record file names.
///
/// The same bound `blocking.toml` puts on how many sources there are, so a file naming more is one
/// this build did not write.
const MAX_RECORDS: usize = 64;

/// The most `attempts.toml` can be.
///
/// One record is a few hundred bytes and a file names 64 sources, so this is room for all of them
/// with a refusal message each. A file past it is one this build did not write.
const MAX_ATTEMPTS_BYTES: u64 = 256 * 1024;

/// The most a stored body can be, which is the most a fetched one may be allowed to be.
///
/// A body on disk is one this server wrote, so it passed the gate on its size already. The bound is
/// here again because a file on disk is a file anything can have changed.
///
/// It is the ceiling on `max_source_bytes` rather than that setting's default, because a source
/// allowed to be bigger than the default writes a body this would then refuse to read. That costs a
/// fetch of that source at every start, and the log line for it says the body was unusable rather
/// than too big for this constant. Found by review.
const MAX_BODY_BYTES: u64 = blocklist::gate::Limits::BYTES_CEILING;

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

/// Make the directory both files live in, and flush the entry for it.
///
/// `create_dir_all` leaves the state root's own entry for this directory in the page cache, so a
/// crash can lose the directory and every file this pass wrote into it. `write_durably` flushes the
/// directory the file is in, which is this one, and nothing flushed the one above it. Found by
/// review.
fn make_directory(state_root: &Path) -> Result<PathBuf, Problem> {
    let directory = state_root.join(DIRECTORY);
    let fresh = !directory.exists();
    std::fs::create_dir_all(&directory).map_err(|error| {
        Problem::Unreachable(format!(
            "{} is not a directory this server can make: {error}",
            directory.display()
        ))
    })?;
    if fresh && let Ok(root) = std::fs::File::open(state_root) {
        // A flush that fails here costs the directory entry after a crash, which costs a fetch. The
        // write itself has not happened yet, so this is not the caller's answer.
        let _ = root.sync_all();
    }
    Ok(directory)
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
    make_directory(state_root)?;

    write_durably(&paths.body, body)?;
    write_durably(&paths.artifact, &artifact::encode(compiled, record))?;
    Ok(paths)
}

/// The body and the artifact of a set, written durably under temporary names beside their own,
/// and not yet named. For a pass whose disk output may only replace the pair under a condition
/// that its caller checks later, such as the accept of an upload pinned to its revision
/// (`11-console-parity/02-allow-and-block-lists.md`, "A smaller list", review UA-P-002).
///
/// [`Prepared::commit`] renames the body, then the artifact, so the commit point is the artifact,
/// as for [`publish`]. A prepared pair that is not committed removes its two files as it drops.
#[derive(Debug)]
pub struct Prepared {
    paths: Paths,
    body: Option<PathBuf>,
    artifact: Option<PathBuf>,
}

/// Write the body and the artifact of `compiled` under temporary names, durably, and name neither.
pub fn prepare(
    state_root: &Path,
    compiled: &Compiled,
    record: &Record,
    body: &[u8],
) -> Result<Prepared, Problem> {
    let paths = Paths::of(state_root, &compiled.id);
    make_directory(state_root)?;
    let mut prepared = Prepared {
        paths,
        body: None,
        artifact: None,
    };
    prepared.body = Some(write_temporary(&prepared.paths.body, body)?);
    prepared.artifact = Some(write_temporary(
        &prepared.paths.artifact,
        &artifact::encode(compiled, record),
    )?);
    Ok(prepared)
}

impl Prepared {
    /// Name the body, then the artifact, and flush their directory.
    ///
    /// The renames and the flush are file IO, so a caller on the runtime runs this on a blocking
    /// thread, never under a lock that a runtime thread waits for (review UA2-001). Each temporary
    /// file stays in `self` until its own rename: a rename that fails removes its file, and the
    /// drop removes the one that was not reached (review UA2-002).
    pub fn commit(mut self) -> Result<Paths, Problem> {
        let unwritable = |what: &Path, error: &std::io::Error| {
            Problem::Unreachable(format!("{} does not write: {error}", what.display()))
        };
        if let Some(temporary) = self.body.take()
            && let Err(error) = std::fs::rename(&temporary, &self.paths.body)
        {
            let _ = std::fs::remove_file(&temporary);
            return Err(unwritable(&self.paths.body, &error));
        }
        if let Some(temporary) = self.artifact.take()
            && let Err(error) = std::fs::rename(&temporary, &self.paths.artifact)
        {
            let _ = std::fs::remove_file(&temporary);
            return Err(unwritable(&self.paths.artifact, &error));
        }
        let parent = self.paths.artifact.parent().unwrap_or(Path::new("."));
        let directory = std::fs::File::open(parent).map_err(|e| unwritable(parent, &e))?;
        directory.sync_all().map_err(|e| unwritable(parent, &e))?;
        Ok(self.paths.clone())
    }
}

impl Drop for Prepared {
    /// A pair that was not committed leaves no file behind.
    fn drop(&mut self) {
        for temporary in [self.body.take(), self.artifact.take()]
            .into_iter()
            .flatten()
        {
            let _ = std::fs::remove_file(temporary);
        }
    }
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

/// Delete the files of a source the configuration no longer names.
///
/// Generated state that nothing names is a file somebody has to explain later, and this is the pass
/// that notices (`02-atomic-list-compilation.md`). A file that is already gone is not an error: the
/// point is that it is not there afterwards.
///
/// The answer says whether every file of this source went. A caller reporting a source as forgotten
/// after one of the two files survived reports a deletion that did not happen, and the next pass
/// finds the other file and says the same thing again. Found by review.
///
/// A disabled source keeps its files. Disabling is how an operator turns a list off for an
/// afternoon, and making that a refetch punishes the source's host for an operator's experiment.
/// This build has no switch for it, so nothing here is disabled yet.
pub fn forget(state_root: &Path, id: &SourceId) -> Forgotten {
    let mut forgotten = Forgotten::default();
    let directory = match open_directory(&state_root.join(DIRECTORY)) {
        Ok(directory) => directory,
        Err(missing) => {
            if !matches!(missing, Missing::Absent { .. }) {
                tracing::warn!(
                    reason = %missing,
                    "the directory of blocklist files did not open, so nothing was deleted"
                );
                forgotten.left_behind = true;
            }
            return forgotten;
        }
    };
    for name in [
        format!("{}.body", id.as_str()),
        format!("{}.bin", id.as_str()),
    ] {
        match unlink_inside(&directory, &name) {
            Ok(true) => forgotten.gone.push(state_root.join(DIRECTORY).join(&name)),
            // Already not there, which is the state this asks for.
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    file = %name,
                    reason = %error,
                    "a blocklist file of a source nobody names any more did not go"
                );
                forgotten.left_behind = true;
            }
        }
    }
    forgotten
}

/// What one source's deletion did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Forgotten {
    /// The files this deleted.
    pub gone: Vec<PathBuf>,
    /// Whether a file of this source is still there because a deletion failed.
    pub left_behind: bool,
}

/// Delete the files of every source the configuration no longer names.
///
/// What is on disk decides, not what this process has seen. A source removed while the server was
/// stopped is never in a running pass's own memory, so a version of this that asked memory left
/// those files for ever. Found by running it.
///
/// A file whose name is not an id this build accepts is left alone. It is not a file this server
/// wrote, and deleting somebody else's file out of a directory is not this function's business. The
/// temporary file of a write in flight is left alone by the same rule: its name ends in neither
/// suffix.
///
/// The temporary file of another process is not in flight, though. The name of a temporary file
/// carries the process that writes it, one server holds a state root, and a server that stopped
/// between the write of a temporary file and its rename leaves it for ever. So a temporary file of
/// a source id whose process is not this one goes, whether or not the source is named (review
/// UA2-A-003). A process that reuses the number of a dead one leaves that file for its successor.
///
/// The answer names only the sources whose files all went. A source whose deletion half worked is
/// left for the next pass to try again, and the log carries the reason.
pub fn forget_unnamed(state_root: &Path, named: &[SourceId]) -> Vec<SourceId> {
    let path = state_root.join(DIRECTORY);
    let directory = match open_directory(&path) {
        Ok(directory) => directory,
        Err(missing) => {
            // A directory that is not there is a state root where no source ever published, which
            // is every first start. Anything else is a directory this server cannot read, and
            // saying nothing about that would hide it for ever. Found by review.
            if !matches!(missing, Missing::Absent { .. }) {
                tracing::warn!(
                    reason = %missing,
                    "the directory of blocklist files did not open, so nothing left over was deleted"
                );
            }
            return Vec::new();
        }
    };

    let mut found: std::collections::BTreeSet<SourceId> = std::collections::BTreeSet::new();
    for name in names_inside(&directory) {
        if left_by_another_process(&name) {
            if let Err(error) = unlink_inside(&directory, &name) {
                tracing::warn!(
                    file = %name,
                    reason = %error,
                    "a temporary blocklist file of a server that stopped did not go"
                );
            }
            continue;
        }
        let Some(stem) = name
            .strip_suffix(".bin")
            .or_else(|| name.strip_suffix(".body"))
        else {
            continue;
        };
        let Ok(id) = SourceId::new(stem) else {
            continue;
        };
        if !named.contains(&id) {
            found.insert(id);
        }
    }

    let mut gone = Vec::new();
    for id in found {
        let forgotten = forget(state_root, &id);
        if !forgotten.gone.is_empty() && !forgotten.left_behind {
            gone.push(id);
        }
    }
    gone
}

/// Whether `name` is the temporary file of [`write_temporary`] for a source id, written by a process
/// other than this one: `<id>.body.writing.<pid>.<count>` or `<id>.bin.writing.<pid>.<count>`.
fn left_by_another_process(name: &str) -> bool {
    let mut parts = name.rsplitn(4, '.');
    let (Some(count), Some(pid), Some("writing"), Some(file)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (Ok(_), Ok(pid)) = (count.parse::<u64>(), pid.parse::<u32>()) else {
        return false;
    };
    let Some(stem) = file
        .strip_suffix(".bin")
        .or_else(|| file.strip_suffix(".body"))
    else {
        return false;
    };
    SourceId::new(stem).is_ok() && pid != std::process::id()
}

/// A directory this holds open, so a deletion inside it walks no path.
///
/// Two shapes, because only Unix has the flags this wants. On Unix it is a descriptor opened with
/// `O_NOFOLLOW`, and every deletion is relative to it. Elsewhere it is the path, and the deletion
/// is an ordinary one.
#[cfg(unix)]
struct Directory(std::fs::File);

/// The same, on a platform without those flags.
#[cfg(not(unix))]
struct Directory(PathBuf);

/// The names in a directory, whatever this build can read of them.
#[cfg(unix)]
fn names_inside(directory: &Directory) -> Vec<String> {
    let mut names = Vec::new();
    let Ok(reading) = rustix::fs::Dir::read_from(&directory.0) else {
        return names;
    };
    for entry in reading.flatten() {
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        names.push(String::from(name));
    }
    names
}

/// One file inside a directory this already holds open, deleted without a path walk.
///
/// The answer says whether it was there. `false` is a file that was already gone, which is the
/// state this asks for rather than a failure.
#[cfg(unix)]
fn unlink_inside(directory: &Directory, name: &str) -> Result<bool, std::io::Error> {
    match rustix::fs::unlinkat(&directory.0, name, rustix::fs::AtFlags::empty()) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(other) => Err(std::io::Error::from(other)),
    }
}

/// The same, on a platform without those flags.
#[cfg(not(unix))]
fn unlink_inside(directory: &Directory, name: &str) -> Result<bool, std::io::Error> {
    match std::fs::remove_file(directory.0.join(name)) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// The same, on a platform without those flags.
#[cfg(not(unix))]
fn names_inside(directory: &Directory) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(&directory.0) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

/// One directory, opened without following a link.
///
/// Deleting by path walks the path again for every file, and a link swapped in at any step of it
/// points the delete somewhere else. Here the directory is opened once, with `O_NOFOLLOW`, and
/// every deletion is relative to that descriptor. The rest of this crate reads a path the same way
/// (ADR-030). Found by review, which pointed out that a link at `blocklists` sent the deletes
/// outside the state root.
#[cfg(unix)]
fn open_directory(path: &Path) -> Result<Directory, Missing> {
    use rustix::fs::{Mode, OFlags};

    let open = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| match error {
        rustix::io::Errno::NOENT => Missing::Absent {
            path: path.to_path_buf(),
        },
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => Missing::Unreadable {
            path: path.to_path_buf(),
            why: String::from("is a link or not a directory, and a directory belongs here"),
        },
        other => Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("does not open: {other}"),
        },
    })?;
    Ok(Directory(std::fs::File::from(open)))
}

/// The same, on a platform without those flags.
#[cfg(not(unix))]
fn open_directory(path: &Path) -> Result<Directory, Missing> {
    match std::fs::metadata(path) {
        Ok(found) if found.is_dir() => Ok(Directory(path.to_path_buf())),
        Ok(_) => Err(Missing::Unreadable {
            path: path.to_path_buf(),
            why: String::from("is not a directory, and this server made a directory here"),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Missing::Absent {
            path: path.to_path_buf(),
        }),
        Err(error) => Err(Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("does not open: {error}"),
        }),
    }
}

/// What the last pass over every source did, for a reader outside this crate.
///
/// The command line with no server running reads the same record the API reports, so
/// `tadoru blocklist status` says the same thing either way. It is a read of one small file and it
/// takes no lock: the caller holds the state root, or it is reading what a running server wrote
/// (`04-blocking-and-first-deploy/02-atomic-list-compilation.md`).
#[must_use]
pub fn recorded(state_root: &Path) -> BTreeMap<SourceId, Attempt> {
    attempts(state_root)
}

/// The compiled set one source has on disk, for the same reader.
///
/// `None` where there is none to read, or where what is there is not usable. The reason is in the
/// log rather than in the answer: a command that says "this source has nothing stored" has said what
/// its reader needs.
#[must_use]
pub fn stored(state_root: &Path, id: &SourceId) -> Option<Artifact> {
    stored_with_body(state_root, id).map(|found| found.artifact)
}

/// [`stored`], with the stored body beside it where the body on disk is the one the artifact names:
/// what a start holds a stored set of a list file to ([`crate::RevisionFiles`]).
#[must_use]
pub fn stored_with_body(state_root: &Path, id: &SourceId) -> Option<Held> {
    match held(state_root, id) {
        Ok(found) => Some(found),
        Err(missing) => {
            if missing.worth_saying() {
                tracing::debug!(reason = %missing, "a stored blocklist was not read");
            }
            None
        }
    }
}

/// What the last pass over every source did, read from the state root.
///
/// A file that is not there is no records, which is every first start. A file this build cannot
/// read is also no records, with a line in the log: the records are a report rather than something
/// the server needs, so a damaged one is replaced by the next pass rather than stopping anything.
pub fn attempts(state_root: &Path) -> BTreeMap<SourceId, Attempt> {
    let path = state_root.join(DIRECTORY).join(ATTEMPTS);
    let bytes = match read_bounded(&path, MAX_ATTEMPTS_BYTES) {
        Ok(bytes) => bytes,
        Err(missing) => {
            if missing.worth_saying() {
                tracing::warn!(reason = %missing, "the record of blocklist attempts was not read");
            }
            return BTreeMap::new();
        }
    };
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                reason = %error,
                "the record of blocklist attempts is not text"
            );
            return BTreeMap::new();
        }
    };
    // Record by record, so one this build cannot read costs that record rather than the file. A
    // newer build writing a gate or a state this one does not know would otherwise take the whole
    // history with it. Found by review.
    let held: toml::Value = match toml::from_str(&text) {
        Ok(held) => held,
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                reason = %config::error::unread_at(&text, &error),
                "the record of blocklist attempts is not TOML, so the next pass writes it again"
            );
            return BTreeMap::new();
        }
    };
    let rows = held
        .get("source")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    if rows.len() > MAX_RECORDS {
        tracing::warn!(
            path = %path.display(),
            records = rows.len(),
            limit = MAX_RECORDS,
            "the record of blocklist attempts names more sources than this server carries"
        );
        return BTreeMap::new();
    }

    let now = unix_time();
    let mut records = BTreeMap::new();
    for row in rows {
        let attempt: Attempt = match row.clone().try_into() {
            Ok(attempt) => attempt,
            // The error of a record has no span in the file, and its text can quote a value, so
            // the line names no reason (task 8s).
            Err(_) => {
                tracing::warn!("one blocklist attempt record does not read, and the rest are kept");
                continue;
            }
        };
        // A record whose fields disagree with its state says two things, and a report would show
        // both. Found by review.
        if !attempt.consistent() {
            tracing::warn!(
                source = attempt.id.as_str(),
                state = ?attempt.state,
                "a blocklist attempt record disagrees with itself, so it was dropped"
            );
            continue;
        }
        // A record from ahead of this clock is a record whose times mean nothing here. Keeping it
        // would suppress staleness for as long as the wall clock takes to catch up, which is what
        // an alert reads. Found by review.
        if attempt.from_the_future(now) {
            tracing::warn!(
                source = attempt.id.as_str(),
                checked_at = attempt.checked_at,
                now,
                "a blocklist attempt record is dated ahead of this clock, so it was dropped"
            );
            continue;
        }
        // Two records for one source is a file nobody should have written, and taking the last
        // silently is how the wrong one wins. Found by review.
        if records.insert(attempt.id.clone(), attempt).is_some() {
            tracing::warn!(
                path = %path.display(),
                "the record of blocklist attempts names one source twice, so none of it was used"
            );
            return BTreeMap::new();
        }
    }
    records
}

/// Seconds since the epoch. A clock before 1970 gives zero rather than a panic.
fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Write what the last pass over every source did.
///
/// The whole file each time, durably, in the order of the ids. It is small, it is read by a person
/// and by the API, and one order makes two writes of the same state the same bytes.
pub fn write_attempts(
    state_root: &Path,
    records: &BTreeMap<SourceId, Attempt>,
) -> Result<(), Problem> {
    let directory = make_directory(state_root)?;

    let file = Attempts {
        source: records.values().cloned().collect(),
    };
    let text = toml::to_string_pretty(&file).map_err(|error| {
        Problem::Unreachable(format!(
            "the record of blocklist attempts does not write: {error}"
        ))
    })?;
    write_durably(&directory.join(ATTEMPTS), text.as_bytes())
}

/// `attempts.toml` as the file holds it: one array of records.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Attempts {
    /// One `[[source]]` per source, the same word `blocking.toml` uses for one.
    #[serde(default)]
    source: Vec<Attempt>,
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

    // No link, and no waiting. These are files this server wrote in a directory it owns, and a
    // named pipe called `attempts.toml` would otherwise hold the refresh task open for ever
    // waiting for a writer that never comes. The same rule the config root's own walk follows
    // (ADR-030). Found by review.
    let file = open_plainly(path)?;
    let found = file.metadata().map_err(|error| Missing::Unreadable {
        path: path.to_path_buf(),
        why: format!("does not read: {error}"),
    })?;
    if !found.is_file() {
        return Err(Missing::Unreadable {
            path: path.to_path_buf(),
            why: String::from("is not a regular file"),
        });
    }
    if found.len() > limit {
        return Err(Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("is {} bytes, and this build reads {limit}", found.len()),
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(found.len()).unwrap_or(0));
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("does not read: {error}"),
        })?;
    Ok(bytes)
}

/// One file, opened without following a link and without waiting for a writer.
#[cfg(unix)]
fn open_plainly(path: &Path) -> Result<std::fs::File, Missing> {
    use rustix::fs::{Mode, OFlags};

    let open = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| match error {
        rustix::io::Errno::NOENT => Missing::Absent {
            path: path.to_path_buf(),
        },
        rustix::io::Errno::LOOP => Missing::Unreadable {
            path: path.to_path_buf(),
            why: String::from("is a symbolic link, and this server wrote a file here"),
        },
        other => Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("does not read: {other}"),
        },
    })?;
    Ok(std::fs::File::from(open))
}

/// The same, on a platform without those flags.
#[cfg(not(unix))]
fn open_plainly(path: &Path) -> Result<std::fs::File, Missing> {
    std::fs::File::open(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => Missing::Absent {
            path: path.to_path_buf(),
        },
        _ => Missing::Unreadable {
            path: path.to_path_buf(),
            why: format!("does not read: {error}"),
        },
    })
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
    let unwritable = |what: &Path, error: &std::io::Error| {
        Problem::Unreachable(format!("{} does not write: {error}", what.display()))
    };
    let parent = path.parent().unwrap_or(Path::new("."));
    let temporary = write_temporary(path, bytes)?;
    if let Err(error) = std::fs::rename(&temporary, path) {
        // Up to the rename a failure leaves nothing behind: the caller is being told the write did
        // not happen, and a stray temporary file would contradict that.
        let _ = std::fs::remove_file(&temporary);
        return Err(unwritable(path, &error));
    }

    let directory = std::fs::File::open(parent).map_err(|e| unwritable(parent, &e))?;
    directory.sync_all().map_err(|e| unwritable(parent, &e))
}

/// Write `bytes` durably to a temporary file beside `path`, and give its name. Nothing names it
/// `path` yet. A failure leaves no file.
fn write_temporary(path: &Path, bytes: &[u8]) -> Result<PathBuf, Problem> {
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
        // Before any rename, so a rename can only publish bytes that are on the disk.
        file.sync_all().map_err(|e| unwritable(&temporary, &e))
    })();
    if let Err(problem) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(problem);
    }
    Ok(temporary)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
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

    /// The names of the files under the directory of the sets.
    fn files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir.join(DIRECTORY))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A prepared pair names nothing until its commit, and then reads back as the new pair, with
    /// no file left behind (review UA-P-002).
    #[test]
    fn a_prepared_pair_replaces_the_old_one_only_at_its_commit() {
        let dir = tempfile::tempdir().unwrap();
        let old = b"old.example.com\n";
        publish(
            dir.path(),
            &compiled("ours", &["old.example.com"]),
            &record(old),
            old,
        )
        .unwrap();
        let body = b"ads.example.com\nmore.example.net\n";
        let new = compiled("ours", &["ads.example.com", "more.example.net"]);
        let prepared = prepare(dir.path(), &new, &record(body), body).unwrap();
        assert_eq!(
            held(dir.path(), &new.id).unwrap().body,
            Some(old.to_vec()),
            "the old pair until the commit"
        );
        assert_eq!(files_in(dir.path()).len(), 4, "{:?}", files_in(dir.path()));
        prepared.commit().unwrap();
        assert_eq!(files_in(dir.path()), ["ours.bin", "ours.body"]);
        let held = held(dir.path(), &new.id).unwrap();
        assert_eq!(held.body, Some(body.to_vec()));
        assert_eq!(held.artifact.rules, new.rules);
    }

    /// A prepared pair that is dropped leaves the old pair and no file of its own.
    #[test]
    fn a_prepared_pair_that_is_dropped_leaves_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let old = b"old.example.com\n";
        publish(
            dir.path(),
            &compiled("ours", &["old.example.com"]),
            &record(old),
            old,
        )
        .unwrap();
        let body = b"ads.example.com\n";
        let prepared = prepare(
            dir.path(),
            &compiled("ours", &["ads.example.com"]),
            &record(body),
            body,
        )
        .unwrap();
        drop(prepared);
        assert_eq!(files_in(dir.path()), ["ours.bin", "ours.body"]);
        let id = SourceId::new("ours").unwrap();
        assert_eq!(held(dir.path(), &id).unwrap().body, Some(old.to_vec()));
    }

    /// A body rename that fails leaves the old pair and neither temporary file: the artifact's
    /// file goes as the pair drops, though its rename was never tried (review UA2-002).
    #[test]
    fn a_commit_whose_body_does_not_rename_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let old = b"old.example.com\n";
        let paths = publish(
            dir.path(),
            &compiled("ours", &["old.example.com"]),
            &record(old),
            old,
        )
        .unwrap();
        let body = b"ads.example.com\n";
        let prepared = prepare(
            dir.path(),
            &compiled("ours", &["ads.example.com"]),
            &record(body),
            body,
        )
        .unwrap();
        // A directory with a file in it where the body goes: no rename replaces it.
        std::fs::remove_file(&paths.body).unwrap();
        std::fs::create_dir(&paths.body).unwrap();
        std::fs::write(paths.body.join("inside"), b"x").unwrap();
        assert!(prepared.commit().is_err());
        assert_eq!(files_in(dir.path()), ["ours.bin", "ours.body"]);
        let id = SourceId::new("ours").unwrap();
        assert_eq!(
            held(dir.path(), &id).unwrap().artifact.rules,
            compiled("ours", &["old.example.com"]).rules,
            "the old artifact serves"
        );
    }

    /// The temporary files of another process go, and those of this process, of a name that is
    /// not a source id, or of another shape stay (review UA2-A-003).
    #[test]
    fn temporary_files_of_another_process_go() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"ads.example.com\n";
        publish(
            dir.path(),
            &compiled("ours", &["ads.example.com"]),
            &record(body),
            body,
        )
        .unwrap();
        let other = std::process::id().wrapping_add(1);
        let ours = std::process::id();
        let inside = dir.path().join(DIRECTORY);
        let stale = [
            format!("ours.body.writing.{other}.0"),
            format!("ours.bin.writing.{other}.1"),
            format!("gone.bin.writing.{other}.7"),
        ];
        let kept = [
            format!("ours.body.writing.{ours}.2"),
            format!("ours.txt.writing.{other}.3"),
            format!("ours.bin.writing.{other}.x"),
            format!("Not An Id.bin.writing.{other}.4"),
            String::from("notes.txt"),
        ];
        for name in stale.iter().chain(&kept) {
            std::fs::write(inside.join(name), b"x").unwrap();
        }
        let id = SourceId::new("ours").unwrap();
        assert!(forget_unnamed(dir.path(), std::slice::from_ref(&id)).is_empty());
        let mut wanted: Vec<String> = kept
            .iter()
            .cloned()
            .chain([String::from("ours.bin"), String::from("ours.body")])
            .collect();
        wanted.sort();
        assert_eq!(files_in(dir.path()), wanted);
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

    /// The bytes that a log of a test writes.
    #[derive(Clone, Default)]
    pub(crate) struct Kept(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl Kept {
        /// What the log wrote so far, as text.
        pub(crate) fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    /// Keep a second subscriber registered for the whole run of the tests, once.
    ///
    /// `tracing` keeps one interest per log line for the whole process. Where one subscriber alone
    /// is registered, the first thread that meets a line decides that interest by its own
    /// subscriber. A thread of another test has none, so it decides "never", and the capture of a
    /// test on its own thread then loses the line. Under the load of the whole suite, that lost the
    /// warning of a damaged list file (task 30 of `02-allow-and-block-lists.md`). With a second
    /// subscriber that never goes, every live subscriber, the capture included, decides each line
    /// met after the first capture registers. `capture` in the tests of `crates/config/src/zones.rs`
    /// does the same.
    fn registered_beside() {
        static BESIDE: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        BESIDE.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new()));
    }

    /// The log under `f`, in the text form or the JSON form.
    pub(crate) fn logged_as(json: bool, f: impl FnOnce()) -> String {
        registered_beside();
        let kept = Kept::default();
        let builder = tracing_subscriber::fmt()
            .with_writer(kept.clone())
            .with_max_level(tracing::Level::INFO);
        match json {
            true => tracing::subscriber::with_default(builder.json().finish(), f),
            false => tracing::subscriber::with_default(builder.finish(), f),
        }
        kept.text()
    }

    /// The log, in the text form, of what runs on this thread while the guard lives, such as the
    /// tasks of a test on a runtime of one thread.
    pub(crate) fn logging() -> (Kept, tracing::subscriber::DefaultGuard) {
        registered_beside();
        let kept = Kept::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(kept.clone())
            .with_max_level(tracing::Level::INFO)
            .finish();
        (kept, tracing::subscriber::set_default(subscriber))
    }

    /// A capture holds a line that a thread with no subscriber met first, and not the line of that
    /// thread (task 30 of `02-allow-and-block-lists.md`). The line is this test's own, and the body
    /// runs in a child process of this binary with one test thread, so its capture is the first
    /// subscriber that the child registers, whatever other tests of this run hold. Break: take
    /// `registered_beside` out of `logging`.
    #[test]
    fn a_capture_holds_a_line_that_another_thread_met_first() {
        const CHILD: &str = "TADORU_TEST_CAPTURE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            fn warn() {
                tracing::warn!("a line that another thread met first");
            }
            let (kept, _logging) = logging();
            std::thread::spawn(warn).join().unwrap();
            warn();
            let text = kept.text();
            assert_eq!(
                text.matches("a line that another thread met first").count(),
                1,
                "{text}"
            );
            return;
        }
        let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
        let test = format!("{module}::a_capture_holds_a_line_that_another_thread_met_first");
        // One handle for both streams, so they share its offset rather than overwrite each other.
        let said = tempfile::NamedTempFile::new().unwrap();
        let out = said.reopen().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child of {test} did not end within a minute");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let text = std::fs::read_to_string(said.path()).unwrap();
        assert!(status.success(), "{status}: {text}");
        // The child ran the test, rather than a filter that matched nothing.
        assert!(text.contains("1 passed; 0 failed"), "{text}");
    }

    /// A record of attempts that does not read is logged by its line, and a record of one source
    /// that does not read with no reason, never by a value of the file, in both forms (review
    /// LR-8S-006). The line of each is there, so the capture reads it. Break: the error of the
    /// parser logged as the reason.
    #[test]
    fn a_damaged_record_of_attempts_quotes_no_value() {
        // A record that this build wrote, with its state changed to a word that no build knows,
        // so the error of the record quotes the word.
        let dir = tempfile::tempdir().unwrap();
        let id = SourceId::new("home").unwrap();
        let mut records = BTreeMap::new();
        records.insert(
            id.clone(),
            Attempt::worked(id, blocklist::record::State::Read, 1_789_000_000),
        );
        write_attempts(dir.path(), &records).unwrap();
        let written = std::fs::read_to_string(dir.path().join(DIRECTORY).join(ATTEMPTS)).unwrap();
        let unknown: String = written
            .lines()
            .map(|line| match line.split_once("state = ") {
                Some((key, _)) => format!("{key}state = \"hunter2-state\"\n"),
                None => format!("{line}\n"),
            })
            .collect();
        assert!(unknown.contains("hunter2-state"), "{written}");
        let typed: toml::Value = toml::from_str(&unknown).unwrap();
        let row = typed["source"][0].clone();
        let error = row.try_into::<Attempt>().unwrap_err().to_string();
        assert!(
            error.contains("hunter2"),
            "the error quotes the word: {error}"
        );
        // A line of TOML that does not read, whose error quotes the line.
        let broken = "[[source]]\nid = hunter2\n";
        let error = toml::from_str::<toml::Value>(broken)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("hunter2"),
            "the error quotes the line: {error}"
        );
        let cases = [
            (broken.to_owned(), "is not TOML"),
            (unknown, "does not read, and the rest are kept"),
        ];
        for json in [false, true] {
            for (text, line) in &cases {
                let dir = tempfile::tempdir().unwrap();
                std::fs::create_dir_all(dir.path().join(DIRECTORY)).unwrap();
                std::fs::write(dir.path().join(DIRECTORY).join(ATTEMPTS), text).unwrap();
                let said = logged_as(json, || assert!(attempts(dir.path()).is_empty()));
                assert!(said.contains(line), "{json}: {said}");
                assert!(!said.contains("hunter2"), "{json}: {said}");
            }
        }
    }

    /// The record of every source reads back as what was written.
    #[test]
    fn the_record_of_a_pass_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            attempts(dir.path()).is_empty(),
            "a first start has no records, and that is not an error"
        );

        let mut records = BTreeMap::new();
        records.insert(
            SourceId::new("good").unwrap(),
            Attempt::worked(
                SourceId::new("good").unwrap(),
                blocklist::record::State::Read,
                1_789_000_000,
            ),
        );
        records.insert(
            SourceId::new("cut-short").unwrap(),
            Attempt::refused(
                SourceId::new("cut-short").unwrap(),
                1_789_000_001,
                blocklist::gate::Refusal::Drifted {
                    declared: 1000,
                    rules: 200,
                    short: 80,
                    limit: 5,
                },
                Some(blocklist::Checksum::new([4u8; 32])),
            ),
        );
        write_attempts(dir.path(), &records).unwrap();

        let read = attempts(dir.path());
        assert_eq!(read, records);

        // It is a file a person reads, so the numbers are in it as numbers.
        let text =
            std::fs::read_to_string(dir.path().join(DIRECTORY).join(ATTEMPTS)).expect("the file");
        assert!(text.contains("id = \"cut-short\""), "{text}");
        assert!(text.contains("declared = 1000"), "{text}");
        assert!(
            text.contains(&blocklist::Checksum::new([4u8; 32]).to_string()),
            "{text}"
        );
    }

    /// A record file this build cannot read is replaced rather than fatal.
    ///
    /// The records are a report. A damaged one costs the history of what was refused, and the next
    /// pass writes it again, so nothing about it is worth stopping a server for.
    #[test]
    fn a_record_file_that_does_not_read_is_no_records() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(ATTEMPTS), b"this is not toml { ][").unwrap();
        assert!(attempts(dir.path()).is_empty());

        // And one naming an id this build refuses is the same answer, because an id names a file.
        std::fs::write(
            directory.join(ATTEMPTS),
            b"[[source]]\nid = \"../../etc\"\nchecked_at = 1\nstate = \"read\"\n",
        )
        .unwrap();
        assert!(
            attempts(dir.path()).is_empty(),
            "an id that names a path is not an id"
        );
    }

    /// A record for a source nobody configured is not written again.
    ///
    /// The pass narrows the records to the sources the revision names, the same way it narrows the
    /// content map. Tested here because the file is what shows it. Found by review.
    #[test]
    fn a_record_is_only_as_long_as_the_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let mut records = BTreeMap::new();
        for id in ["one", "two"] {
            records.insert(
                SourceId::new(id).unwrap(),
                Attempt::worked(
                    SourceId::new(id).unwrap(),
                    blocklist::record::State::Read,
                    1000,
                ),
            );
        }
        write_attempts(dir.path(), &records).unwrap();

        // The pass keeps what the configuration names.
        records.retain(|id, _| id.as_str() == "one");
        write_attempts(dir.path(), &records).unwrap();

        let read = attempts(dir.path());
        assert_eq!(read.len(), 1);
        assert!(read.contains_key(&SourceId::new("one").unwrap()));
        let text =
            std::fs::read_to_string(dir.path().join(DIRECTORY).join(ATTEMPTS)).expect("the file");
        assert!(!text.contains("two"), "{text}");
    }

    /// One record this build cannot read costs that record and not the file.
    ///
    /// A newer build writing a gate or a state this one does not know would otherwise take the whole
    /// history with it. Found by review.
    #[test]
    fn one_record_that_does_not_read_leaves_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(ATTEMPTS),
            b"[[source]]\nid = \"good\"\nchecked_at = 1000\nstate = \"read\"\n\
              succeeded_at = 1000\n\n\
              [[source]]\nid = \"newer\"\nchecked_at = 1000\nstate = \"whatever-comes-next\"\n",
        )
        .unwrap();

        let read = attempts(dir.path());
        assert_eq!(read.len(), 1, "the record this build knows is kept");
        assert!(read.contains_key(&SourceId::new("good").unwrap()));
    }

    /// A record file that says two things about one source is not used at all.
    ///
    /// Taking the last one silently is how the wrong one wins. Found by review.
    #[test]
    fn a_record_file_naming_one_source_twice_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(ATTEMPTS),
            b"[[source]]\nid = \"one\"\nchecked_at = 1000\nstate = \"read\"\n\n\
              [[source]]\nid = \"one\"\nchecked_at = 2000\nstate = \"unreachable\"\n\
              unreachable = \"down\"\n",
        )
        .unwrap();
        assert!(attempts(dir.path()).is_empty());
    }

    /// A record dated ahead of this clock is dropped rather than trusted.
    #[test]
    fn a_record_from_the_future_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(ATTEMPTS),
            b"[[source]]\nid = \"ahead\"\nchecked_at = 99999999999\nstate = \"read\"\n\
              succeeded_at = 99999999999\n",
        )
        .unwrap();
        assert!(
            attempts(dir.path()).is_empty(),
            "a success in the future would hold staleness at zero"
        );
    }

    /// A named pipe where a record should be does not hold the refresh task open.
    ///
    /// Opening one the ordinary way waits for a writer that never comes, and the pass waits with
    /// it. Found by review.
    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_not_a_record() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(directory.join(ATTEMPTS))
            .status()
            .expect("mkfifo runs on every Unix");
        assert!(made.success(), "mkfifo said {made}");

        // The test itself is the assertion: with a blocking open this never returns.
        assert!(attempts(dir.path()).is_empty());
    }

    /// A record reached through a symbolic link is not read.
    #[cfg(unix)]
    #[test]
    fn a_record_behind_a_link_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("somebody.toml"),
            b"[[source]]\nid = \"theirs\"\nchecked_at = 1000\nstate = \"read\"\n",
        )
        .unwrap();
        let directory = dir.path().join(DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("somebody.toml"),
            directory.join(ATTEMPTS),
        )
        .unwrap();

        assert!(attempts(dir.path()).is_empty());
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
