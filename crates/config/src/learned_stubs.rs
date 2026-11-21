//! The file of a stub zone that learns its servers: `STATE_ROOT/zones/<zone-id>/stub.zone`
//! (`docs/09-authoritative-zones/07-zone-types.md`).
//!
//! The refresh task of the binary is its one writer, through [`write`], [`remove`] and
//! [`remove_all_but`]. The text is the one of [`zone::LearnedStub`]: the line of the refresh,
//! with the primaries that the servers came from, then the servers as the `records.zone` of a
//! static stub holds them. A start reads it with [`read`], so a restart does not wait for a
//! primary. The file is generated state of one node: no cluster converges on it, and deleting it
//! costs one refresh (`docs/00-project/05-storage-layout.md`).

use std::path::{Path, PathBuf};

use crate::file_error::FileError;

/// The name of the file in the directory of its zone under the state root.
pub const FILE: &str = "stub.zone";

/// Where the file of the stub zone `id` is, under `state_root`.
pub fn path(state_root: &Path, id: &zone::ZoneId) -> PathBuf {
    state_root
        .join(crate::zones::DIR)
        .join(id.as_str())
        .join(FILE)
}

/// The stub that the file of `id` holds for the stub zone at `apex` with `primaries`, or `None`
/// where there is no file.
///
/// A file that is there and does not load is an error, so the caller logs it and asks a primary:
/// its first line is missing or does not read, a timer is outside its bounds, the servers break a
/// rule of a static stub, or the servers came from other primaries than `primaries`, compared as
/// a set. The primaries of a stub can change while the server is stopped, by a hand edit or a
/// restore, and servers that other primaries gave are no answer of these. A file past its expire
/// loads, and its state says so.
pub fn read(
    state_root: &Path,
    id: &zone::ZoneId,
    apex: &dns_proto::Name<'_>,
    primaries: &[std::net::SocketAddr],
) -> Result<Option<zone::LearnedStub>, FileError> {
    let path = path(state_root, id);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(FileError::unreadable(&path, &error)),
    };
    let learned = zone::LearnedStub::read(apex, &text)
        .map_err(|error| FileError::invalid(&path, "stub.zone", error.to_string()))?;
    if !learned.from_primaries(primaries) {
        return Err(FileError::invalid(
            &path,
            "primaries",
            "holds the servers that other primaries gave, so the stub asks its own",
        ));
    }
    Ok(Some(learned))
}

/// Write the file of `id`, all of it or none of it: a temporary file beside it, `fsync`, a rename
/// and a sync of the directory ([`crate::atomic`]). The directories up to the zone are made where
/// they are missing, each with a sync of the directory above it, so a crash after the write keeps
/// the name of each.
pub fn write(
    state_root: &Path,
    id: &zone::ZoneId,
    stub: &zone::LearnedStub,
) -> Result<(), FileError> {
    let path = path(state_root, id);
    if let Some(directory) = path.parent() {
        make_directory(directory)?;
    }
    // The write of `atomic` still names the error of the configuration, which is the same file and
    // problem. It gives this error itself once it moves to the crate of file helpers.
    crate::atomic::write(&path, &stub.to_text(), 0o644).map_err(|error| FileError {
        file: error.file,
        setting: error.setting,
        line: error.line,
        problem: error.problem,
    })
}

/// Delete the file of `id`, where the stub left the revision or its primaries changed, and sync
/// its directory, so a crash after the delete does not bring the file back. A file that is gone
/// already is no error. The caller forgets the servers only after this succeeded.
pub fn remove(state_root: &Path, id: &zone::ZoneId) -> Result<(), FileError> {
    let path = path(state_root, id);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(FileError::unwritable(&path, &error)),
    }
    if let Some(directory) = path.parent() {
        crate::atomic::sync_directory(directory);
    }
    Ok(())
}

/// Delete the file of each zone under `state_root` whose id is not in `kept`, the stubs that learn
/// their servers in the revision a start serves. A stub that left the configuration while the
/// server was stopped leaves its file behind, and it must not load if the id comes back with
/// other primaries. The ids whose file was deleted, in order.
pub fn remove_all_but(
    state_root: &Path,
    kept: &std::collections::BTreeSet<zone::ZoneId>,
) -> Result<Vec<zone::ZoneId>, FileError> {
    let zones = state_root.join(crate::zones::DIR);
    let entries = match std::fs::read_dir(&zones) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(FileError::unreadable(&zones, &error)),
    };
    let mut removed = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| FileError::unreadable(&zones, &error))?;
        let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(|name| zone::ZoneId::new(name).ok())
        else {
            continue;
        };
        if kept.contains(&id) || !path(state_root, &id).exists() {
            continue;
        }
        remove(state_root, &id)?;
        removed.push(id);
    }
    removed.sort();
    Ok(removed)
}

/// Make `directory` and each missing directory above it, one at a time, each with a sync of the
/// directory that holds it.
fn make_directory(directory: &Path) -> Result<(), FileError> {
    if directory.is_dir() {
        return Ok(());
    }
    if let Some(parent) = directory.parent() {
        make_directory(parent)?;
    }
    match std::fs::create_dir(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(error) => return Err(FileError::unwritable(directory, &error)),
    }
    if let Some(parent) = directory.parent() {
        crate::atomic::sync_directory(parent);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn apex() -> dns_proto::Name<'static> {
        dns_proto::Name::from_text("corp.example").unwrap()
    }

    fn id() -> zone::ZoneId {
        zone::ZoneId::new("corp").unwrap()
    }

    fn primaries() -> Vec<std::net::SocketAddr> {
        vec![
            "192.0.2.54:53".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
        ]
    }

    /// A stub refreshed at `refreshed`, with the timers of a common SOA.
    fn stub(refreshed: SystemTime) -> zone::LearnedStub {
        let servers = zone::StubServers::read(
            &apex(),
            "$TTL 300\n@ IN NS dc1\n@ IN NS ns.elsewhere.example.\ndc1 IN A 10.0.0.53\n",
        )
        .unwrap();
        let soa = dns_proto::Soa {
            mname: dns_proto::Name::from_text("dc1.corp.example").unwrap(),
            rname: dns_proto::Name::from_text("admin.corp.example").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        };
        zone::LearnedStub::new(
            servers,
            refreshed,
            zone::StubTimers::of_soa(&soa),
            &primaries(),
        )
    }

    fn noon() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_792_152_000)
    }

    /// The file reads back as the stub that was written, in zone directories that the write
    /// made, with its primaries in another order too, and a second write replaces the first.
    #[test]
    fn a_written_stub_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("state");
        let read_back =
            |primaries: &[std::net::SocketAddr]| read(&root, &id(), &apex(), primaries).unwrap();
        assert_eq!(read_back(&primaries()), None, "no file");
        write(&root, &id(), &stub(noon())).unwrap();
        let mut reversed = primaries();
        reversed.reverse();
        assert_eq!(read_back(&reversed), Some(stub(noon())));
        let later = noon() + Duration::from_secs(60);
        write(&root, &id(), &stub(later)).unwrap();
        assert_eq!(read_back(&primaries()), Some(stub(later)));
        assert_eq!(
            path(&root, &id()),
            root.join("zones").join("corp").join("stub.zone")
        );
    }

    /// A file that is there and does not load is an error that names it: no first line, a timer
    /// outside its bounds, servers that break a rule of a static stub, or servers that other
    /// primaries gave.
    #[test]
    fn a_file_that_does_not_load_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &id(), &stub(noon())).unwrap();
        let text = std::fs::read_to_string(path(dir.path(), &id())).unwrap();
        let (line, body) = text.split_once('\n').unwrap();
        for broken in [
            body.to_string(),
            format!("{}\n{body}", line.replace("expire=86400", "expire=9")),
            format!("{line}\n{body}dc1 IN A 127.0.0.1\n"),
        ] {
            std::fs::write(path(dir.path(), &id()), &broken).unwrap();
            let refused = read(dir.path(), &id(), &apex(), &primaries()).expect_err(&broken);
            assert_eq!(refused.file, path(dir.path(), &id()), "{refused}");
        }
        std::fs::write(path(dir.path(), &id()), &text).unwrap();
        let other = ["192.0.2.99:53".parse().unwrap()];
        let refused = read(dir.path(), &id(), &apex(), &other).expect_err("other primaries");
        assert_eq!(refused.setting.as_deref(), Some("primaries"), "{refused}");
    }

    /// A file past its expire loads, as expired, so a restart keeps the stub expired.
    #[test]
    fn a_file_past_its_expire_loads_as_expired() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &id(), &stub(noon())).unwrap();
        let read = read(dir.path(), &id(), &apex(), &primaries())
            .unwrap()
            .unwrap();
        let week = noon() + Duration::from_secs(7 * 86_400);
        assert_eq!(read.state(week), zone::StubState::Expired);
        assert_eq!(read.state(noon()), zone::StubState::Fresh);
    }

    /// The delete takes the file away, and a second delete is no error. A file that cannot be
    /// deleted is an error, so the caller keeps the servers and tries again.
    #[test]
    fn a_removed_file_is_gone_twice() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &id(), &stub(noon())).unwrap();
        remove(dir.path(), &id()).unwrap();
        assert_eq!(
            read(dir.path(), &id(), &apex(), &primaries()).unwrap(),
            None
        );
        remove(dir.path(), &id()).unwrap();
        // A directory where the file was, with something in it, which no delete of a file takes.
        std::fs::create_dir_all(path(dir.path(), &id()).join("held")).unwrap();
        remove(dir.path(), &id()).expect_err("a directory in the way");
    }

    /// A start deletes the file of each stub that is not in its revision, and keeps the others.
    #[test]
    fn the_files_of_other_stubs_go() {
        let dir = tempfile::tempdir().unwrap();
        let gone = zone::ZoneId::new("gone").unwrap();
        write(dir.path(), &id(), &stub(noon())).unwrap();
        write(dir.path(), &gone, &stub(noon())).unwrap();
        std::fs::create_dir_all(dir.path().join("zones").join("home-arpa")).unwrap();
        let kept: std::collections::BTreeSet<zone::ZoneId> = [id()].into_iter().collect();
        assert_eq!(
            remove_all_but(dir.path(), &kept).unwrap(),
            std::slice::from_ref(&gone)
        );
        assert!(path(dir.path(), &id()).exists());
        assert!(!path(dir.path(), &gone).exists());
        assert!(dir.path().join("zones").join("home-arpa").is_dir());
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(remove_all_but(empty.path(), &kept).unwrap(), []);
    }
}
