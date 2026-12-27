//! Whether the server can run on a staged archive: its generations, their records and their
//! files, read before a restore replaces anything.

use super::restore::carries_ledger;
use super::{Path, PathBuf};

/// The pointer of a staged archive, `generations/current`, held to its manifest: it must read as a
/// revision number, and name the revision that the manifest restores. The thaws, the witness and
/// the stubs of a restore judge `Manifest::revision`, and the start serves the revision of the
/// pointer, so the two must be one. An archive whose manifest lists no pointer is refused here
/// too, with the words of [`usable`] and the version that wrote it. Read after the checksums, so
/// it reads the bytes of the archive.
pub(super) fn pointer_checked(staged: &state::backup::Staged) -> Result<(), String> {
    let pointer = Path::new("generations").join("current");
    if !staged
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path == pointer)
    {
        return Err(format!(
            "this archive names no active configuration, generations/current, so there would be \
             nothing to serve after it replaced this state root. The server it came from had \
             adopted none. Nothing was written. This archive was written by version {}",
            staged.manifest.version
        ));
    }
    let restored = staged.manifest.revision.value();
    let found = config::Generations::new(&staged.directory.path().join("state")).current();
    let why = match found {
        Ok(Some(revision)) if revision == restored => return Ok(()),
        Ok(Some(revision)) => format!("names revision {revision}"),
        Ok(None) => String::from("is not in the archive"),
        Err(error) => format!("does not read: {error}"),
    };
    Err(format!(
        "the pointer of this archive, generations/current, {why}, and its manifest says \
         revision {restored}, so a restore would serve another revision than the one that it \
         judges. Nothing was replaced. This archive was written by version {}",
        staged.manifest.version
    ))
}

/// Check that a staged restore is one this server can run on.
///
/// The configuration files go through the same reader the write path uses, and each
/// database is opened, which is what runs its migrations and refuses a schema from a
/// newer build. Both happen on the staged copies, so nothing has been replaced when
/// this refuses.
/// The warnings of the archive, which the restore prints in its report: a forwarder under onion
/// with addresses that the active generation holds. Each check runs before anything
/// is replaced.
pub(super) fn usable(staged: &state::backup::Staged) -> Result<Vec<settings::KeptOnion>, String> {
    let mut kept = Vec::new();
    // An archive with no active generation cannot be restored, and finding that out
    // afterwards is the worst way: the restore replaces the databases, then has no
    // configuration to serve, and the mark it wrote stays. A backup taken before a
    // server ever started is one way to get such an archive. Found by review.
    let pointer = Path::new("generations").join("current");
    if !staged
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path == pointer)
    {
        return Err(String::from(
            "this archive names no active configuration, so there would be nothing to \
             serve after it replaced this state root. The server it came from had \
             adopted none. Nothing was written",
        ));
    }

    // Every configuration file in the archive, which now means every file in the
    // generations it carries. They go through the same reader the write path uses, so an
    // archive this build cannot run on is refused before it replaces anything. A
    // generation file is never sealed: only the secret directories are encrypted, so a
    // sealed one means a crafted or damaged archive, and reading its ciphertext here
    // fails to parse, which is the refusal we want.
    //
    // Then each generation as a whole set. A file that reads on its own can still name
    // something another file in the same generation does not define, and the write path
    // refuses that. Meeting it after the restore replaced the state root leaves the mark
    // behind and an archive whose revision cannot be recorded, which is what this
    // function exists to prevent. Found by review.
    //
    // The order of the two steps here is the reverse of the write path, which runs the
    // cross-file checks before it builds the pattern program. A bad archive is refused
    // either way, because both steps run before anything is replaced. What differs is
    // which message an operator reads first when an archive fails both steps. Review
    // asked for this to be written down rather than left to the reader.
    let refuse = |error: String| {
        format!(
            "this archive holds a configuration this server cannot use, so nothing was \
             replaced: {error}"
        )
    };

    // Every generation in the archive, read the way the write path reads a config root. That
    // applies the four bounds a config root carries in one place: the count, the depth, one
    // file's size and the total. A version of this bounded the bytes and nothing else, so an
    // archive of twenty thousand files replaced a working installation with one that refused
    // every change. Review found it.
    //
    // The files on disk rather than the archive's own list of them. The list is what the archive
    // says it holds, and the disk is what the server reads after the restore.
    //
    // One generation at a time, read, checked and dropped before the next, with its text borrowed
    // from the set rather than copied. A generation holds up to `MAX_TOTAL_BYTES`, and an archive
    // carries every kept generation, so holding them all at once was gigabytes. Review found it. So
    // the refusal an operator reads is the first fault of the earliest generation that has one, and
    // a fault of a later generation shows on the next attempt.
    // The generation that the restore makes active gets the whole check, and each other one the
    // check of a generation of the history, which a rollback completes against the zones served
    // at its time (`settings::check_set_of_history`).
    let active_revision = config::Generations::new(&staged.directory.path().join("state"))
        .current()
        .map_err(|error| refuse(error.to_string()))?;
    let active =
        active_revision.map(|revision| Path::new("generations").join(revision.to_string()));
    // What the ledger of the archive records for the generation that it makes active, for the count
    // and the moves of the adoption (`config::command::admit_restored`), read once and held to that
    // generation below. An archive with no ledger has no record, and the count of a new set holds.
    // By the entry of the manifest, which is what the restore puts in place.
    let active_record = match carries_ledger(&staged.manifest) {
        true => Some(staged_record(&staged.directory.path().join("state"))?),
        false => None,
    };
    for generation in generations_in(&staged.directory.path().join("state"))? {
        let files = config::command::read_set(&generation.path)
            .map_err(|error| refuse(error.to_string()))?;
        let history = active.as_ref() != Some(&generation.name);
        // The generation that the restore makes active is a new set: the count of a new
        // configuration, or of one that its own record holds, and the record of the adoption that
        // follows, before the mark and before anything is replaced. A refusal after the replacement
        // left the mark behind. A generation of the history keeps the count of a set already
        // recorded, and a rollback to it meets the room of a command.
        if !history {
            config::command::admit_restored(&generation.name, &files, active_record.as_ref())
                .map_err(|error| refuse(error.to_string()))?;
        }
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        for (inside, (bytes, _)) in files.iter() {
            // Where the path sits, first, and for every file whatever is in it. This is the
            // rule the write path applies before it reads any bytes
            // (`config::command::validate`). Running it after the text check below let a
            // crafted archive carry `zones/home-arpa/junk` as bytes: not text, so skipped, so
            // never judged, and the write path refuses that path. Found by review.
            settings::zones::placement_of(inside).map_err(|error| refuse(error.to_string()))?;
            let Some(key) = inside.to_str() else {
                continue;
            };
            // A file that is not text is not a file this build reads, so it is left out rather
            // than refused: a config root can hold a note or a picture beside the settings, and
            // the write path carries it without reading it. A file this build parses is the
            // exception. Leaving one out makes a later check answer about a file that is not
            // there, which reads as a missing file rather than a damaged one: a zone says "half
            // a zone", and `blocking.toml` says nothing at all and takes its defaults. Review
            // found the second one.
            let text = match std::str::from_utf8(bytes) {
                Ok(text) => text,
                // A rollback to a generation of the history refuses such a file. A build from before
                // the file had a meaning kept any bytes under its name.
                Err(_) if history && key == settings::sign_in::FILE => continue,
                Err(_) if parsed_here(inside) => {
                    return Err(refuse(format!(
                        "{}/{key} is not text, and this server reads that file",
                        generation.name.display()
                    )));
                }
                Err(_) => continue,
            };
            // Only the files the write path itself parses by name, because `check_file` reads
            // the name and a name repeats. `notes/server.toml` is somebody's notes, and parsing
            // it as the server's settings refuses an archive the write path accepts. A path of
            // one component is not the rule either: `check_file` parses any name of `zone.toml`,
            // and the write path reads a top-level `zone.toml` as an ordinary note. The files
            // inside a zone are checked by the set, which knows where they sit. Review found
            // both.
            //
            // A generation of the history is not refused for a list of proxies that trusts a whole
            // family, which an earlier build took in `http_trust`. A rollback to it refuses it. The
            // refusal names the generation, so an operator knows which of the history it is.
            //
            // The generation that the restore makes active is read as the one that runs, which the
            // start after the restore reads it as. So a forwarder under onion with addresses, which
            // an earlier build took, is not refused, and logs its warning.
            if settings::ConfigFile::ALL
                .iter()
                .any(|file| file.name() == key)
            {
                let checked = match history {
                    true => settings::check_file_of_history(inside, text),
                    false => settings::check_file_of_running(inside, text),
                };
                checked.map_err(|mut error| {
                    error.file = generation.name.join(&error.file);
                    refuse(error.to_string())
                })?;
            }
            pairs.push((key, text));
        }
        // A generation the write path would never have committed. `check_set` reads what is
        // there and says nothing about what is absent, so an archive whose generation lost
        // `server.toml` passes every check above, starts on the defaults, and then refuses every
        // change an operator makes, because the write path wants both files in the set. Found by
        // review.
        for wanted in [settings::ConfigFile::Node, settings::ConfigFile::Server] {
            let name = wanted.name();
            if !pairs.iter().any(|(key, _)| *key == name) {
                return Err(refuse(format!(
                    "{} has no {name}, and every configuration has one",
                    generation.name.display()
                )));
            }
        }
        match history {
            false => kept.extend(
                settings::check_set_of_running(&generation.name, &pairs)
                    .map_err(|error| refuse(error.to_string()))?,
            ),
            true => settings::check_set_of_history(&generation.name, &pairs)
                .map_err(|error| refuse(error.to_string()))?,
        }
        // The paths of the list files of the generation that the restore makes active, against the
        // whole set: a path that names a file of the set in another case is refused by the check of
        // a generation, which runs only after the restore replaced the state root. A generation of
        // the history passes, and a rollback to it refuses it.
        if !history {
            settings::check_list_paths(&generation.name.join(settings::blocking::FILE), &files)
                .map_err(|error| refuse(error.to_string()))?;
        }
    }

    let state_root = staged.directory.path().join("state");
    // By the entry of the manifest, which is what the restore puts in place, and not by a file that
    // the staged directory happens to hold. Review found a staged ledger checked that the restore
    // then did not install.
    if carries_ledger(&staged.manifest) {
        #[cfg(all(test, debug_assertions))]
        let _on_open = STAGED_LEDGER_ON_OPEN
            .with(|sql| sql.borrow().clone())
            .map(|sql| state::ControlStore::on_each_open_for_tests(&state_root, &sql));
        let control = state::ControlStore::open(&state_root).map_err(|error| {
            format!("this archive's command log is not one this build can read: {error}")
        })?;
        // The rule of the era of record changes, on the staged copy after its migrations: a
        // restore closes every stored answer of the archive by a move of the era up, which
        // only a ledger that holds its own eras and takes the move allows. The same file is put
        // in place, and the move holds it to the same rule, so a copy that passes here passes
        // there.
        control.check_record_change_era().map_err(|error| {
            format!(
                "{error}, in the ledger of this archive. Nothing was replaced. Restore another \
                 archive"
            )
        })?;
        // And the generation the archive points at has to match what the archive's own
        // command log recorded for it, the record read above. Checking the files parse is not
        // the same check: a start verifies the generation against its record and refuses when
        // they differ, so an archive that fails that check replaces a
        // working installation with one that cannot start, and the mark stays behind. This is
        // the same check, run on the staged copy while nothing has been written. Found by
        // review.
        if let Some(record) = &active_record {
            verifiable(&state_root, record)?;
        }
    }
    // The accounts of the archive, where this run opened them: a copy of the part into a new
    // file in a scratch folder, by the same copy that puts them in place after the mark, so
    // accounts that would not go in refuse while nothing is replaced. A sealed part that no
    // passphrase opened stays in the archive, and the accounts here stay, so it is not read.
    if let Some(accounts) = staged.accounts() {
        state::state_file::accounts_can_restore(&accounts).map_err(|error| {
            format!("this archive's credentials are not ones this build can read: {error}")
        })?;
    }

    Ok(kept)
}

/// Whether this build parses the file at this path inside a generation.
///
/// For a file in an archive that is not text. One this build parses cannot be skipped, because
/// skipping it turns a damaged file into an absent one, and absent is either a default or a
/// missing half. One this build does not parse is carried as bytes and never read, so it is
/// skipped: a config root can hold a note or a picture beside the settings.
fn parsed_here(inside: &Path) -> bool {
    if matches!(
        settings::zones::placement_of(inside),
        Ok(settings::zones::Placement::Part(..))
    ) {
        return true;
    }
    let Some(name) = inside.to_str() else {
        return false;
    };
    settings::ConfigFile::ALL
        .iter()
        .any(|file| file.name() == name)
}

/// One generation directory in a staged archive.
struct StagedGeneration {
    /// What a refusal calls it, which is `generations/<revision>`.
    name: PathBuf,
    /// Where it is on disk, inside the staging directory.
    path: PathBuf,
}

/// Every generation directory a staged archive holds.
///
/// A generation is `generations/<revision>/`, and each one is a whole config root: a zone is
/// `zones/<zone-id>/zone.toml` inside it. So each is checked as one set rather than one set per
/// directory. A version of this keyed a set by a file's name and grouped by its parent, which
/// made a zone's two files two sets of one file. Neither set was a zone, so nothing read the
/// records and an archive holding a master file this build cannot read replaced a working
/// installation. Review found it.
///
/// A name that is not a revision number is left out. The pointer beside them is a file, so it is
/// left out as well.
fn generations_in(state_root: &Path) -> Result<Vec<StagedGeneration>, String> {
    let directory = state_root.join("generations");
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        // An archive with no generations at all is refused above, by the check for the pointer.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", directory.display())),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", directory.display()))?;
        let name = entry.file_name();
        let Some(revision) = name.to_str() else {
            continue;
        };
        // The name the generation store would write, and no other spelling of the number.
        // `01` parses as 1, and the store ignores a directory it cannot name from the number
        // (`config::Generations::revisions`). So reading one here refused an archive over a
        // directory that no start and no rollback would ever open. Found by review.
        let Ok(number) = revision.parse::<u64>() else {
            continue;
        };
        if number.to_string() != revision {
            continue;
        }
        if !entry
            .path()
            .symlink_metadata()
            .map_err(|error| format!("{}: {error}", entry.path().display()))?
            .is_dir()
        {
            continue;
        }
        found.push((
            number,
            StagedGeneration {
                name: Path::new("generations").join(revision),
                path: entry.path(),
            },
        ));
    }
    // By the number of the revision, not by the name: `10` sorts before `2` as text, and the
    // restore refuses with the first fault of the earliest generation. Review found it.
    found.sort_by_key(|(number, _)| *number);
    Ok(found
        .into_iter()
        .map(|(_, generation)| generation)
        .collect())
}

/// The record that the ledger of a staged archive holds for the generation that its pointer names,
/// where the archive carries a ledger. The revision that it names must be the pointer's.
///
/// `usable` reads the record once, here, and judges by it both the room of a larger set and the
/// moves that the adoption carries (`config::command::admit_restored`), and then holds the
/// generation to the same record ([`verifiable`]). So a read that fails is a refusal, never a
/// record that is not there, and a record of another revision under the row of the
/// pointer is refused before it can give room or verify another directory.
fn staged_record(staged_state: &Path) -> Result<config::ConfigGeneration, String> {
    let generations = config::Generations::new(staged_state);
    let Some(revision) = generations
        .current()
        .map_err(|error| format!("this archive's pointer cannot be read: {error}"))?
    else {
        return Err(String::from(
            "this archive names no active configuration, so there would be nothing to \
             serve after it replaced this state root. Nothing was written",
        ));
    };
    let unread = |error: String| format!("this archive's command log cannot be read: {error}");
    #[cfg(test)]
    if LEDGER_READ_FAILS.with(|fails| fails.replace(false)) {
        return Err(unread(String::from("a test failed the read")));
    }
    let control =
        state::ControlStore::open(staged_state).map_err(|error| unread(error.to_string()))?;
    let recorded = control
        .by_revision(revision)
        .map_err(|error| unread(error.to_string()))?
        .and_then(|row| row.generation);
    let Some(bytes) = recorded else {
        return Err(format!(
            "this archive points at revision {revision} and its command log has no \
             record of what that revision held, so a server restored from it could not \
             verify what it serves. Nothing was written"
        ));
    };
    let generation = config::ConfigGeneration::from_bytes(&bytes).map_err(|error| {
        format!("this archive's record of revision {revision} is not readable: {error}")
    })?;
    if generation.revision != revision {
        return Err(format!(
            "this archive points at revision {revision} and its command log records revision {} \
             in its place, so a server restored from it could not verify what it serves. Nothing \
             was written",
            generation.revision
        ));
    }
    Ok(generation)
}

/// Whether the generation a staged archive points at matches its own record, the one that
/// [`staged_record`] read. A start does the same thing to the real state root.
fn verifiable(staged_state: &Path, record: &config::ConfigGeneration) -> Result<(), String> {
    config::Generations::new(staged_state)
        .verify(record)
        .map_err(|error| {
            format!(
                "this archive's revision {} does not match what its own command log \
                 recorded for it, so a server restored from it would refuse to start: \
                 {error}. Nothing was written",
                record.revision
            )
        })
}

/// [`usable`] as a run of the restore reaches it, after the copy of the ledger of the archive into
/// the stage, for a test that stages an archive by hand. A stage that holds the copy keeps it.
#[cfg(test)]
pub(super) fn usable_staged(
    staged: &state::backup::Staged,
) -> Result<Vec<settings::KeptOnion>, String> {
    if !staged
        .directory
        .path()
        .join("state")
        .join(state::STATE_FILE)
        .exists()
    {
        super::restore::archive_ledger_staged(staged)?;
    }
    usable(staged)
}

#[cfg(test)]
thread_local! {
    /// Whether the next read of the record of a staged archive on this thread fails, as a read of
    /// the ledger that fails once and then works.
    pub(super) static LEDGER_READ_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, debug_assertions))]
thread_local! {
    /// The statements that the open of the staged ledger runs on this thread, after its check, at
    /// the check of the era, such as a `TEMP` trigger that the check of the schema does not see.
    pub(super) static STAGED_LEDGER_ON_OPEN: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/restore_usable.rs"]
mod tests;
