//! What `tadoru restore` says of the query log of an archive: the file of an older build that it
//! holds back, the tree that it puts in place, and the redactions whose values come back.

use std::path::Path;

/// What a restore says of `telemetry.sqlite`, the query log of an older build, where the archive
/// holds one: the stage holds it back, so it is never put in place and never opened as a database,
/// and the file of this node at that name stays as it is. `None` where the archive holds none. It
/// comes whatever the plan of the query log, also where that plan leaves the tree out.
pub(super) fn old_log_line(staged: &state::backup::Staged) -> Option<String> {
    staged.holds_old_log().then(|| {
        format!(
            "this archive holds {}, the query log of an older build, which this server no longer \
             reads. The restore leaves it in the archive, and the file of this node at that name \
             stays as it is",
            query_log::FILE
        )
    })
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
    match query_log::backup::staged_segments(&staged_state) {
        Ok(segments) => {
            if segments.torn_newest {
                lines.push(String::from(
                    "the newest segment of the archive ends in a torn tail, half of a frame that \
                     the backup caught while it was written. The restored server cuts it at its \
                     start and records a gap of an unknown count of rows",
                ));
            }
            for path in segments.later {
                lines.push(format!(
                    "the segment telemetry/{path} of the archive holds a frame of a later version, \
                     which this build does not read. The restored server keeps it, and counts its \
                     rows as unreadable",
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
            lines.push(String::from(LEAD));
            for (record, equal) in records {
                lines.push(format!(
                    "- {} {}, {} rows, asked by {}, purge not recorded{}",
                    shown_time(record.at_ms),
                    record.column.label(),
                    record.rows,
                    record.who.escape_debug(),
                    match equal {
                        true => EQUAL,
                        false => "",
                    }
                ));
            }
            if let Some(why) = &found.no_mark {
                lines.push(format!("{NO_MARK} {why}."));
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

/// What the mark of this run holds of the list of the redactions: a mark of the newer form with
/// its list, or the mark of today with its list beside it, where that list stands and does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Keep {
    Mark(state::backup::MarkList),
    Legacy,
    /// The mark of today with no list beside it, or with one that does not read, where its archive
    /// carries the tree of the query log: an earlier run may have placed that tree, and no list of
    /// it is at hand. The end warns of it.
    LegacyLost,
}

/// The texts that a fresh list holds and the strip takes out or puts in its place.
const LEAD: &str = "The archive does not hold these redactions of this node, so their values come \
                    back, but where an equal record is in the archive:";
const EQUAL: &str = ", an equal record is in the archive";
const NO_MARK: &str = "No record carries the mark of an equal one in the archive:";

/// The list of the redactions, said in `report` and flushed before any change of a run, and the
/// value that the mark of this run holds of it. A first run reads the redactions of the target, and
/// with `--yes` first removes a kept list that a cut left with no mark. A run again reads the list
/// that `mark`, read once by the check of the mark, holds, or, under a mark of an older form, the
/// list beside it, as the first run of its chain read it: word for word where that run judged it
/// against this archive, else with its marks of an equal record taken out. Under a mark of an older
/// form, a list that is missing or does not read refuses a run again that places a tree, until a
/// person writes an empty file there. A list is said by its lines as they stand in its bytes, and no
/// line is copied.
pub(super) fn redactions_reported(
    staged: &state::backup::Staged,
    (pinned, mark): (&state::backup::PinnedRoot, Option<state::backup::Mark>),
    runtime_root: &Path,
    (yes, run): (bool, super::restore::Run),
    report: &mut dyn std::io::Write,
) -> Result<Keep, String> {
    use state::backup::MarkList;
    let this = state::backup::fingerprint(&staged.manifest);
    let tree = staged.places_tree();
    // A run that replaces the restore of another archive judges the list of that restore as it
    // was judged against that archive.
    let over = match run {
        super::restore::Run::Takeover => mark.as_ref().map(|mark| mark.fingerprint().to_owned()),
        super::restore::Run::First | super::restore::Run::Again => None,
    };
    let fresh = |report: &mut dyn std::io::Write| -> Result<Keep, String> {
        let lines = redaction_lines(staged, pinned.path(), runtime_root)?;
        let list = state::backup::kept_list::encoded(&lines);
        if list.len() as u64 > state::backup::kept_list::MOST_BYTES {
            return Err(format!(
                "this restore is refused: the list of the redactions of this node is longer than \
                 {} bytes, which a restore keeps. Nothing was replaced.",
                state::backup::kept_list::MOST_BYTES
            ));
        }
        said(report, None, lines.iter().map(String::as_str))?;
        Ok(Keep::Mark(MarkList::By {
            compared: this.clone(),
            list,
        }))
    };
    if !run.marked() {
        // A list that a cut left with no mark goes before the first change of a run, after a sync
        // of the root that found no mark.
        if yes {
            state::backup::kept_list::removed_with_no_mark(pinned)
                .map_err(|error| error.to_string())?;
        }
        return match tree {
            true => fresh(report),
            false => Ok(Keep::Mark(MarkList::None)),
        };
    }
    match mark.and_then(state::backup::Mark::into_list) {
        Some(MarkList::By { compared, list }) => {
            if tree {
                said_from_bytes(report, &list, (compared == this, pinned.path()))?;
            }
            Ok(Keep::Mark(MarkList::By { compared, list }))
        }
        Some(MarkList::GivenUp) => {
            if tree {
                let words = format!(
                    "the mark {} says that a person gave up the list of the redactions of this \
                     node, where it was lost. So values of unknown redactions can come back. Run \
                     the redactions that you know of again after the restore",
                    state::backup::unfinished_path(pinned.path()).display()
                );
                said(report, None, std::iter::once(words.as_str()))?;
            }
            Ok(Keep::Mark(MarkList::GivenUp))
        }
        Some(MarkList::None) => match tree {
            true => fresh(report),
            false => Ok(Keep::Mark(MarkList::None)),
        },
        // An older mark with no list beside it, which no build leaves where it placed a tree: no
        // run of the chain placed one, so a run that replaces it reads the node as a first run.
        None if over.is_some()
            && tree
            && matches!(state::backup::kept_list::seen_bytes(pinned), Ok(None)) =>
        {
            fresh(report)
        }
        None => legacy(
            staged,
            pinned,
            (&this, over.as_deref()),
            (yes, tree),
            report,
        ),
    }
}

/// The refusals of a run that replaces the restore of another archive that its mark alone makes,
/// before the run finishes a publication of that restore or reads a list. The rule of the query
/// log: where the run places no tree, `why` says why, and that restore may have started to place
/// one, since its list says so or an older list stands beside its mark, the query log could end part
/// one archive and part another, so the run is refused. A mark whose list says that no tree was
/// placed sets no rule. Where the run places a tree over an older mark whose list stands and does
/// not read, it is refused with the way out of an empty file.
pub(super) fn takeover_checked(
    staged: &state::backup::Staged,
    pinned: &state::backup::PinnedRoot,
    (mark, why): (Option<&state::backup::Mark>, &str),
) -> Result<(), String> {
    use state::backup::MarkList;
    let list = mark.and_then(state::backup::Mark::list);
    let beside = || state::backup::kept_list::seen_bytes(pinned);
    if staged.places_tree() {
        // An older list beside the mark is read only where the mark holds none.
        if list.is_none()
            && let Err(error) = beside()
        {
            return Err(format!(
                "this restore is refused: {}",
                unread_list(pinned, &error.to_string(), true)
            ));
        }
        return Ok(());
    }
    let may_have_placed = match list {
        Some(MarkList::By { .. } | MarkList::GivenUp) => true,
        Some(MarkList::None) => false,
        None => !matches!(beside(), Ok(None)),
    };
    if !may_have_placed {
        return Ok(());
    }
    Err(format!(
        "this restore is refused: a restore of another archive started here, and it may have \
         started to replace the query log, and this run leaves the query log out: {why}. Then \
         the query log could be part one archive and part another. Only a run that places the \
         query log can replace that restore: where the words above name a cause that you can \
         mend, mend it and run this again, or use an archive of tadoru backup \
         --include-telemetry whose configuration keeps the query log on disk. Where neither \
         works, move the state root aside with the server stopped, keep it, make an empty one, \
         and restore this archive into it. {}",
        super::restore_takeover::TAKEOVER_STAYS
    ))
}

/// The refusal of an older list beside the mark that does not read, `error`, with its way out of
/// an empty file there. `over` says that the run replaces the restore of another archive.
fn unread_list(pinned: &state::backup::PinnedRoot, error: &str, over: bool) -> String {
    let (whose, again) = match over {
        true => ("another archive", "this again"),
        false => ("this archive", "the same archive again"),
    };
    format!(
        "a restore of {whose} started here, and its list of the redactions of this node does \
         not read: {error}. So this run cannot say which values of redactions come back, and \
         changes nothing. Where that list is lost, write an empty file at {} and run {again}: \
         the run then says that values of unknown redactions can come back, and goes on",
        state::backup::kept_list::path(pinned.path()).display()
    )
}

/// Say `lines` in `report`, after `head` where one is given, and flush it.
fn said<'a>(
    report: &mut dyn std::io::Write,
    head: Option<&str>,
    lines: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
    let failed =
        |error: std::io::Error| format!("the report failed: {error}. Nothing was replaced");
    if let Some(head) = head {
        writeln!(report, "{head}").map_err(failed)?;
    }
    for line in lines {
        writeln!(report, "{line}").map_err(failed)?;
    }
    report.flush().map_err(failed)
}

/// Say the kept list of the bytes `list`, a whole list, by its borrowed lines: word for word, after
/// the line that names where it is kept, `kept`, where the run that read it judged it against this
/// archive, else stripped.
fn said_from_bytes(
    report: &mut dyn std::io::Write,
    list: &[u8],
    (own, state_root): (bool, &Path),
) -> Result<(), String> {
    let lines = state::backup::kept_list::lines(list)
        .map_err(|why| format!("the list of the redactions does not read: {why}"))?;
    match own {
        true => {
            let head = format!(
                "a restore of this archive started here, and its list of the redactions of this \
                 node, kept in {}, says:",
                state::backup::unfinished_path(state_root).display()
            );
            said(report, Some(&head), lines)
        }
        false => {
            let mut body = lines
                .skip(2)
                .filter(|line| !line.starts_with(NO_MARK))
                .map(|line| match line == LEAD {
                    true => {
                        "These are the records of redactions of this node from before the \
                         restore that did not finish:"
                    }
                    false => line.strip_suffix(EQUAL).unwrap_or(line),
                });
            said(report, Some(STRIPPED_BEFORE), &mut body)?;
            said(report, None, std::iter::once(STRIPPED_AFTER))
        }
    }
}

/// The lines around a list that a run judged against another archive.
const STRIPPED_BEFORE: &str = "A restore of another archive started here, and it may have started \
                               to replace the query log. Its list of the redactions of this node \
                               says the redactions below. This run cannot prove that the list was \
                               judged against this archive, so it cannot tell which of these \
                               records this archive holds:";
const STRIPPED_AFTER: &str = "Take each record above as one whose value comes back, and run each \
                              of those redactions again after the restore.";

/// The list of a run again under a mark of an older form, from the list beside it, as the build of
/// today reads it, with the value of the mark that this run writes in its place. The bytes of that
/// list go into the new mark as they stand.
fn legacy(
    staged: &state::backup::Staged,
    pinned: &state::backup::PinnedRoot,
    (this, over): (&str, Option<&str>),
    (yes, tree): (bool, bool),
    report: &mut dyn std::io::Write,
) -> Result<Keep, String> {
    use state::backup::MarkList;
    let path = state::backup::kept_list::path(pinned.path());
    let seen = state::backup::kept_list::seen_bytes(pinned);
    // The list beside the mark of a restore that this run replaces was judged against the archive
    // of that restore.
    let by = |list: Vec<u8>| MarkList::By {
        compared: over.unwrap_or(this).to_owned(),
        list,
    };
    if !tree {
        // The run places no tree, so it says nothing of the list, as today, and carries it on in
        // its mark. A list that stands and does not read stays beside a mark of the older form, and
        // so does a missing one where the archive carries a tree: a run of it may have placed the
        // tree, so the loss of its list is not taken for no list, and the end warns of both.
        let carries_tree = staged
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path.starts_with(query_log::backup::TREE));
        return Ok(match seen {
            Ok(Some(list)) if list.is_empty() => Keep::Mark(MarkList::GivenUp),
            Ok(Some(list)) => Keep::Mark(by(list)),
            Ok(None) if !carries_tree => Keep::Mark(MarkList::None),
            Ok(None) | Err(_) if carries_tree => Keep::LegacyLost,
            Ok(None) | Err(_) => Keep::Legacy,
        });
    }
    let error = match seen {
        Ok(Some(list)) if list.is_empty() => {
            let words = format!(
                "{} was empty, as a person writes it where the list of the redactions of this node \
                 was lost. So values of unknown redactions can come back. Run the redactions that \
                 you know of again after the restore",
                path.display()
            );
            said(report, None, std::iter::once(words.as_str()))?;
            return Ok(Keep::Mark(MarkList::GivenUp));
        }
        Ok(Some(list)) if over.is_some() => {
            said_from_bytes(report, &list, (false, pinned.path()))?;
            return Ok(Keep::Mark(by(list)));
        }
        Ok(Some(list)) => {
            let head = format!(
                "a restore of this archive started here, and its list of the redactions of this \
                 node, kept in {}, says:",
                path.display()
            );
            let lines = state::backup::kept_list::lines(&list)
                .map_err(|why| format!("the list of the redactions does not read: {why}"))?;
            said(report, Some(&head), lines)?;
            return Ok(Keep::Mark(by(list)));
        }
        Ok(None) => format!("{}: it is missing", path.display()),
        Err(error) => error.to_string(),
    };
    let refusal = unread_list(pinned, &error, over.is_some());
    match yes {
        true => Err(refusal),
        false => said(
            report,
            None,
            std::iter::once(format!("with --yes, {refusal}").as_str()),
        )
        .map(|()| Keep::Legacy),
    }
}
