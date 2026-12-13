//! What `tadoru restore` says of the query log of an archive that does not open in the staging
//! directory. The restore goes on, because the server starts without its log, and the note says what
//! the restored server does with the file.

use std::path::Path;

/// What a restore says of the query log in the staged `state_root`, where it does not open.
///
/// `Ok(None)` where there is no query log, or where it opens, which includes an upgrade that ran.
/// The probe can leave frames in the write-ahead log of the staged file, and the install copies the
/// main file alone. So the frames are folded in after the probe, whatever its outcome, and where
/// some remain this refuses: the restore must not install a file that mixes versions.
pub(super) fn query_log_warning(state_root: &Path) -> Result<Option<String>, String> {
    if !state_root.join(query_log::FILE).exists() {
        return Ok(None);
    }
    let note = query_log::TelemetryStore::open(state_root, query_log::Retention::default())
        .err()
        .map(|error| query_log_note(&error));
    query_log::settle(state_root).map_err(|error| {
        format!(
            "the query log of this archive could not be written whole in the staging directory, \
             a folder in the state root that the restore removes ({error}). Nothing was replaced. \
             Free space on the disk of the state root, and run it again"
        )
    })?;
    Ok(note)
}

/// What a restore says of a query log in the archive that did not open.
///
/// A query log of an older build is upgraded at this open. The open runs on the staged copy, in a
/// folder of the state root that the restore removes, so the room it measures is the
/// room there. A step that fails leaves the archive's file whole at the last step that committed.
/// Six cases differ in what the operator does next:
///
/// - No room for a step that writes much of the log, the copy, the fold of the names or the index
///   of the sort: the restored server needs the room on the state root at its start.
/// - A step that did not finish: the restored server tries again at its start.
/// - A step that found a schema that is not its own: a retry fails again, so the file is replaced.
/// - A file that the check before a copy found damaged: the restored server sets it aside at its
///   start, and records into a new log.
/// - A file this build cannot read: a newer schema, not a database, or damaged.
/// - Any other failure of the open: it is said to be a failure of the open, not a verdict.
pub(super) fn query_log_note(error: &state::StoreError) -> String {
    let staging = |path: &Path| path.parent().unwrap_or(path).display().to_string();
    match error {
        state::StoreError::NoRoom { path, needed, free } => format!(
            "this archive's query log comes from an older build, and its upgrade writes much of \
             it: it copies the log, writes its names in lower case, or builds an index. The \
             upgrade needs {needed} bytes free and had {free} in the staging directory {}, \
             a folder in the state root that the restore removes, so it did not run here. The \
             restored server upgrades it at its start, and needs that space free on the state \
             root then. Until it does, it records no queries",
            staging(path)
        ),
        state::StoreError::MigrationFailed {
            path,
            version,
            schema: true,
            ..
        } => format!(
            "the upgrade of this archive's query log to version {version} found a schema that is \
             not the one its version names, in the staging directory {}: {error}. A new try \
             fails the same way, so the restored server records no queries until you replace \
             that file",
            staging(path)
        ),
        state::StoreError::MigrationFailed { path, version, .. } => format!(
            "the upgrade of this archive's query log did not finish in the staging directory {}, \
             a folder in the state root that the restore removes: {error}. The file is whole at the \
             last step that committed, version {}. The restored server tries the upgrade again \
             at its start, and records no queries until an upgrade succeeds",
            staging(path),
            version.saturating_sub(1)
        ),
        state::StoreError::Unopenable { path, .. } => format!(
            "the open of this archive's query log failed in the staging directory {}, a folder \
             in the state root that the restore removes: {error}. The restored server tries to open \
             it at its start, and records no queries until it does",
            staging(path)
        ),
        state::StoreError::NotADatabase { problem, .. } if query_log::found_damaged(error) => {
            format!(
                "this archive's query log {problem}. The restored server sets this file aside at \
                 its start and records into a new log"
            )
        }
        error => format!(
            "this archive's query log is not one this build can read, so the restored \
             server records no queries until that file is replaced: {error}"
        ),
    }
}

/// The job file of a tree of the query log, as a backup copies it.
pub(super) const JOB_FILE: &str = "redaction.pending";

/// The lines of the tree of the query log of the archive, `telemetry/`, which the preview and the
/// run say: the count, the job that the archive holds, a torn tail of its newest segment, and a
/// segment of a later version. None where the restore puts no entry of the tree in place.
pub(super) fn tree_lines(staged: &state::backup::Staged) -> Vec<String> {
    use query_log::backup::{Kind, kind_of};
    if !staged.places_tree() {
        return Vec::new();
    }
    let kinds: Vec<Kind> = staged
        .manifest
        .entries
        .iter()
        .filter_map(|entry| kind_of(&entry.path.to_string_lossy()))
        .collect();
    let count = |kind: Kind| kinds.iter().filter(|found| **found == kind).count();
    let counted = |kind: Kind, one: &str, many: &str| match count(kind) {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    };
    let mut lines = vec![format!(
        "the archive carries the tree of the query log, telemetry/, which takes the place of the \
         tree here: {}, {} and {}",
        counted(Kind::Segment, "segment", "segments"),
        counted(Kind::Month, "month file", "month files"),
        counted(Kind::Job, "job file", "job files"),
    )];
    lines.push(String::from(match staged.query_log_part() {
        Some(_) => {
            "the archive carries the part of the query log, which takes the place of the part \
             here: the end of its ids and its records of redactions"
        }
        None => "the archive carries no part of the query log, so it comes back empty",
    }));
    if count(Kind::Job) > 0 {
        lines.push(String::from(
            "the archive holds a redaction job that had not ended. The restored server runs it at \
             its start, before its query log is ready",
        ));
    }
    let staged_state = staged.directory.path().join("state");
    let out: std::sync::Arc<dyn query_log::KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as query_log::Hold)));
    let surveyed = query_log::durable::Tree::make(&staged_state, query_log::backup::TREE, out)
        .map_err(|error| error.to_string())
        .and_then(|tree| query_log::segment::survey(&tree).map_err(|error| error.to_string()));
    match surveyed {
        Ok(segments) => {
            let newest = segments.iter().rev().find(|known| known.number.is_some());
            if newest.is_some_and(|known| {
                known.shape == query_log::segment::Shape::Unsealed && !known.input_known
            }) {
                lines.push(String::from(
                    "the newest segment of the archive ends in a torn tail, half of a frame that \
                     the backup caught while it was written. The restored server cuts it at its \
                     start and records a gap of an unknown count of rows",
                ));
            }
            let later = segments.iter().filter(|known| {
                known.shape == query_log::segment::Shape::Kept(query_log::segment::Kept::Later)
            });
            for known in later {
                lines.push(format!(
                    "the segment telemetry/{} of the archive holds a frame of a later version, which this \
                     build does not read. The restored server keeps it, and counts its rows as \
                     unreadable",
                    known.place.path()
                ));
            }
        }
        Err(error) => lines.push(format!(
            "the segments of the archive could not be surveyed in the staging folder: {error}. The \
             restored server reads them at its start"
        )),
    }
    lines
}

/// Where the build of a restore takes the part `query_log` from, for the run and the dry run
/// alike: by whether the restore places the tree of the archive, `places_tree`, and the database
/// of the part alone that the archive carries, `part`. Never by the plan of the place of the log,
/// so an archive with `telemetry.sqlite` alone, which places no tree, keeps the part of the node.
pub(super) fn query_log_source(
    places_tree: bool,
    part: Option<&Path>,
) -> state::state_file::QueryLogSource<'_> {
    use state::state_file::QueryLogSource;
    match (places_tree, part) {
        (true, Some(part)) => QueryLogSource::Archive(part),
        (true, None) => QueryLogSource::Empty,
        (false, _) => QueryLogSource::Node,
    }
}

/// The list of the redactions of this node whose values the restore of the tree brings back, by
/// the redactions of the target: the part in the state file of the state root, and the
/// job file of the tree at the place of `telemetry.place`, with the runtime root `runtime_root`.
/// Every retained record, with no look at a clock, each marked where an equal record is in the
/// part of the archive. The parts are read from checked copies in a scratch of the staging
/// directory, made first and gone after: the report never opens the state file of the node, and
/// never reads the part of the archive as it stands.
///
/// # Errors
///
/// The scratch that cannot be made, such as for want of room, with the words of a refusal.
pub(super) fn redaction_lines(
    staged: &state::backup::Staged,
    state_root: &Path,
    runtime_root: &Path,
) -> Result<Vec<String>, String> {
    use query_log::backup::TREE;
    let manifest = &staged.manifest;
    let node = written_by(manifest.node.as_deref());
    let copied = manifest
        .telemetry_copied_at
        .map_or_else(|| String::from("an unknown time"), shown_time);
    let mut lines = vec![
        format!("This archive was written by {node} and copied its query log at {copied}."),
        String::from(
            "This restore replaces the query log of this node, with its records of redactions and \
             its pending job. A value cleared after that copy comes back.",
        ),
    ];
    let archive_part = staged.query_log_part();
    let scratch = state::state_file::query_log_scratch(
        staged.directory.path(),
        state_root,
        archive_part.as_deref(),
    )
    .map_err(|error| format!("{error}. Nothing was replaced"))?;
    // The job of the target, in the tree at its place: the restore removes a job of the state
    // root, and the restored server runs no job of a tree in the runtime root.
    let (job, job_fate) = match query_log::place_file::read(state_root) {
        query_log::place_file::PlaceFile::Missing => (Some(state_root.join(TREE)), REMOVED),
        query_log::place_file::PlaceFile::Read(recorded) => match recorded.place.root() {
            query_log::Root::State => (Some(state_root.join(TREE)), REMOVED),
            query_log::Root::Runtime => (
                Some(recorded.place.directory(state_root, runtime_root)),
                NOT_RUN,
            ),
        },
        query_log::place_file::PlaceFile::Unread(_) => (None, REMOVED),
    };
    let job = job.map(|tree| tree.join(JOB_FILE));
    // A state root with no tree and no state file, as on a new machine, holds no redaction.
    let none_here = [state_root.join(TREE), state_root.join(state::STATE_FILE)]
        .iter()
        .all(|path| {
            matches!(
                std::fs::symlink_metadata(path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        });
    let archive_root = scratch.archive_root();
    let mut found = query_log::backup::target_redactions(
        &scratch.node_root(),
        job.as_deref(),
        archive_root.as_ref().and_then(|root| root.as_deref().ok()),
    );
    // A copy that did not recover, or a part of the archive that does not read, says why.
    if let Some(problem) = scratch.node_unread() {
        found.records = Err(problem.to_owned());
    }
    if let Some(Err(problem)) = archive_root {
        found.no_mark = Some(problem.to_owned());
    }
    let unknown = "values of unknown redactions can come back";
    match found.records {
        Ok(records) if records.is_empty() => {
            lines.push(String::from("This node holds no record of a redaction."));
        }
        Ok(records) => {
            lines.push(String::from(
                "The archive does not hold these redactions of this node, so their values come \
                 back, but where an equal record is in the archive:",
            ));
            for (record, equal) in records {
                lines.push(format!(
                    "- {} {}, {} rows, asked by {}, purge not recorded{}",
                    shown_time(record.at_ms),
                    record.column.label(),
                    record.rows,
                    record.who.escape_debug(),
                    match equal {
                        true => ", an equal record is in the archive",
                        false => "",
                    }
                ));
            }
            if let Some(why) = &found.no_mark {
                lines.push(format!(
                    "No record carries the mark of an equal one in the archive: {why}."
                ));
            }
        }
        Err(_) if none_here => lines.push(String::from(
            "This node holds no query log, so no redaction of it comes back.",
        )),
        Err(why) => lines.push(format!(
            "The redactions of this node cannot be read: {why}. So {unknown}."
        )),
    }
    match found.job {
        Ok(None) => {}
        Ok(Some(job)) => {
            lines.push(format!(
                "This node has a pending redaction job, {job_fate}:"
            ));
            let next = job.next.iter().flat_map(|next| &next.requests);
            for request in job.requests.iter().chain(next) {
                lines.push(format!(
                    "- {} {}, purge {}, asked by {}",
                    shown_time(request.at),
                    request.column.label(),
                    match request.purge {
                        true => "yes",
                        false => "no",
                    },
                    request.who.escape_debug()
                ));
            }
        }
        Err(why) => lines.push(format!(
            "The pending redaction job of this node cannot be read: {why}. So {unknown}."
        )),
    }
    lines.push(String::from(
        "Run these redactions again after the restore.",
    ));
    Ok(lines)
}

/// The fate of a pending job of the target in the tree of the state root.
const REMOVED: &str = "which the restore removes";

/// The fate of a pending job of the target in a tree of the runtime root, in memory mode.
const NOT_RUN: &str =
    "which the restored server does not run, because its query log is the tree of the archive";

/// The node that wrote an archive, by the `node` of its manifest: this node where it is the name of
/// this host, as a manifest holds it.
pub(super) fn written_by(node: Option<&str>) -> String {
    match node {
        Some(node) if state::backup::staging::claimed_host().as_deref() == Some(node) => {
            String::from("this node")
        }
        Some(node) => node.to_owned(),
        None => String::from("the node that wrote this archive"),
    }
}

/// A time in milliseconds since the Unix epoch, in UTC to the second.
fn shown_time(at_ms: i64) -> String {
    let seconds = u64::try_from(at_ms.div_euclid(1000)).unwrap_or(0);
    file_io::moment::to_datetime(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
        .to_string()
}

/// The list of the redactions, said in `report` and flushed before any change of a run: by the
/// target on a first run, and kept whole and durable before any change where the run has `--yes`.
/// A run again where a mark stands reads the kept list in place of the target, which is then the
/// part of the archive. A kept list that is missing or does not read refuses that run before any
/// change, but where it has no bytes: a person wrote it so, and the run warns and goes on. Whether
/// this run kept a new list.
pub(super) fn redactions_reported(
    staged: &state::backup::Staged,
    pinned: &state::backup::PinnedRoot,
    runtime_root: &Path,
    (yes, retry): (bool, bool),
    report: &mut dyn std::io::Write,
) -> Result<bool, String> {
    let said = |report: &mut dyn std::io::Write, lines: &[String]| {
        lines
            .iter()
            .try_for_each(|line| writeln!(report, "{line}"))
            .and_then(|()| report.flush())
            .map_err(|error| format!("the report failed: {error}. Nothing was replaced"))
    };
    if !staged.places_tree() {
        // A list that a cut left with no mark goes before the first change of a run.
        if yes && !retry {
            state::backup::kept_list::removed(pinned).map_err(|error| error.to_string())?;
        }
        return Ok(false);
    }
    if retry {
        let path = state::backup::kept_list::path(pinned.path());
        return match state::backup::kept_list::read(pinned) {
            Ok(state::backup::kept_list::Kept::Lines(lines)) => {
                let mut lines = lines;
                lines.insert(
                    0,
                    format!(
                        "a restore of this archive started here, and its list of the redactions of \
                         this node, kept in {}, says:",
                        path.display()
                    ),
                );
                said(report, &lines).map(|()| false)
            }
            Ok(state::backup::kept_list::Kept::GivenUp) => said(
                report,
                &[format!(
                    "{} is empty, as a person writes it where the list of the redactions of this \
                     node was lost. So values of unknown redactions can come back. Run the \
                     redactions that you know of again after the restore",
                    path.display()
                )],
            )
            .map(|()| false),
            Err(error) => {
                let refusal = format!(
                    "a restore of this archive started here, and its list of the redactions of \
                     this node does not read: {error}. So this run cannot say which values of \
                     redactions come back, and changes nothing. Where that list is lost, write an \
                     empty file at {} and run the same archive again: the run then says that \
                     values of unknown redactions can come back, and goes on",
                    path.display()
                );
                match yes {
                    true => Err(refusal),
                    false => said(report, &[format!("with --yes, {refusal}")]).map(|()| false),
                }
            }
        };
    }
    let lines = redaction_lines(staged, pinned.path(), runtime_root)?;
    said(report, &lines)?;
    if yes {
        state::backup::kept_list::keep(pinned, &lines)
            .map_err(|error| format!("{error}. Nothing was replaced"))?;
    }
    Ok(yes)
}
