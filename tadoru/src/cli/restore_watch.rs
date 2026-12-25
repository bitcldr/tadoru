//! The watch of the state root over one run of a restore, and what an error says after a move: what
//! the run did, which mark stands, and which run comes next.

use std::cell::{Cell, OnceCell};
use std::rc::Rc;

use state::root_watch::RootWatch;

use super::restore::Run;
use super::restore_lines::MARK_STAYS;
use super::restore_takeover::TAKEOVER_STAYS;
use super::watched::{Command, Watched};
use super::{Path, PathBuf, Roots};

/// The first sentence of a refusal that changed nothing of the node.
const NOTHING_REPLACED: &str = "Nothing was replaced";

/// What each sentence of the mark of the restore that a run replaces says.
const OTHER_STAYS: &str = "of another archive stays";

/// The watch of a run, with how far the run came. The watch begins before the first lock, or right
/// after the run made the state root.
pub(super) struct Watching {
    watched: OnceCell<Watched>,
    /// Whether the operator gave `--replace-unfinished`.
    takeover: bool,
    /// Which run this is, once the mark that stands told it.
    run: Cell<Option<Run>>,
    /// Whether the run finished the publication of a state file that a stop cut short.
    finished: Cell<bool>,
    /// Whether the mark of this run stands.
    marked: Cell<bool>,
    /// Whether the write of the mark failed and no read tells which mark stands.
    unread: Cell<bool>,
    /// Whether the refusal names a restore into another state root as the one way out.
    elsewhere: Cell<bool>,
}

impl Watching {
    pub(super) fn of(takeover: bool) -> Self {
        Self {
            watched: OnceCell::new(),
            takeover,
            run: Cell::new(None),
            finished: Cell::new(false),
            marked: Cell::new(false),
            unread: Cell::new(false),
            elsewhere: Cell::new(false),
        }
    }

    /// Begin the watch of the state root at `path`, where none runs yet.
    pub(super) fn begin(&self, path: &Path) -> Result<&Watched, String> {
        if let Some(watched) = self.watched.get() {
            return Ok(watched);
        }
        let begun = Watched::begin(path, Command::Restore).map_err(|error| error.to_string())?;
        Ok(self.watched.get_or_init(|| begun))
    }

    /// The watch, once it began.
    pub(super) fn watch(&self) -> Option<&Rc<RootWatch>> {
        self.watched.get().map(Watched::watch)
    }

    pub(super) fn runs_as(&self, run: Run) {
        self.run.set(Some(run));
    }

    pub(super) fn has_finished(&self) {
        self.finished.set(true);
    }

    /// What a sentence that names a run after the mark of this one adds, where the operator gave
    /// the flag: from then on the flag refuses.
    pub(super) fn without_the_flag(&self) -> &'static str {
        match self.takeover {
            true => ", without --replace-unfinished",
            false => "",
        }
    }

    pub(super) fn has_marked(&self) {
        self.marked.set(true);
    }

    pub(super) fn reads_no_mark(&self) {
        self.unread.set(true);
    }

    pub(super) fn has_no_run_here(&self) {
        self.elsewhere.set(true);
    }

    /// Whether a look found a move before the last one.
    pub(super) fn has_moved(&self) -> bool {
        self.watched
            .get()
            .is_some_and(|watched| watched.moved().is_some())
    }

    /// The run that comes next, by the mark that stands: the mark of this run names this archive,
    /// so the flag refuses from then on.
    pub(super) fn again(&self) -> String {
        match (self.unread.get(), self.marked.get(), self.takeover) {
            (true, _, true) => String::from(
                "run this again: with --replace-unfinished where the mark is of the other \
                 archive, and without --replace-unfinished where it is of this archive",
            ),
            (_, true, _) => format!("run the same archive again{}", self.without_the_flag()),
            (_, false, true) => String::from("run this again, with --replace-unfinished"),
            (_, false, false) => String::from("run this again"),
        }
    }

    /// The last look, right before the mark goes.
    pub(super) fn last(&self) -> Result<(), String> {
        match self.watched.get() {
            Some(watched) => watched.last().map_err(|moved| moved.to_string()),
            None => Err(String::from("no watch of the state root began")),
        }
    }

    /// `error`, and where the state root moved before the last look, the sentence of the move, what
    /// the run did, what the mark does, and the run that comes next. It says nothing twice.
    pub(super) fn said(&self, error: String) -> String {
        let Some(watched) = self.watched.get() else {
            return error;
        };
        if watched.moved().is_none() {
            return error;
        }
        let mut said = watched.said(error);
        if self.elsewhere.get() {
            // The error says what the run did, and a run here meets the same refusal.
            return said;
        }
        if self.finished.get() && !said.contains("This run finished") {
            add(
                &mut said,
                "This run finished the publication of a new state file that a stop cut short \
                 first, in the state root or in a directory that took its place",
            );
        }
        let path = watched.watch().path().display();
        let right = format!("Make sure that the right directory is at {path}");
        if self.unread.get() {
            // The error says that no mark reads, and names the next run.
            add(&mut said, &format!("{right} first"));
            return said;
        }
        let stays = match (self.marked.get(), self.run.get()) {
            (true, _) | (false, Some(Run::Again)) => MARK_STAYS,
            (false, Some(Run::Takeover)) => TAKEOVER_STAYS,
            (false, Some(Run::First)) => "Nothing of this archive was placed",
            (false, None) => {
                "Nothing was replaced. A mark of a restore that stands in the state root stays"
            }
        };
        // Some of these words start with the sentence that a refusal can hold already.
        let nothing = [NOTHING_REPLACED, "Nothing was changed", "replaced nothing"]
            .iter()
            .any(|words| said.contains(words));
        let stays = match nothing || self.finished.get() {
            true => stays
                .strip_prefix(NOTHING_REPLACED)
                .map_or(stays, |rest| rest.trim_start_matches(['.', ' '])),
            false => stays,
        };
        let first = self.run.get() == Some(Run::First) && !self.marked.get();
        // The refusal of a finish that failed says it in its own words, and not that nothing was
        // replaced, since the finish can have moved a file.
        let other = stays.contains(OTHER_STAYS) && said.contains(OTHER_STAYS);
        if !said.contains(stays) && !other && !(first && nothing) {
            add(&mut said, stays);
        }
        add(&mut said, &format!("{right}, and {}", self.again()));
        said
    }
}

/// Add `sentence` to `said`, with one full stop before it.
fn add(said: &mut String, sentence: &str) {
    let end = said.trim_end_matches('.').len();
    said.truncate(end);
    said.push_str(". ");
    said.push_str(sentence);
}

/// `roots` with each link above the state root and the config root followed once, here, so a link
/// that changes later leads neither root to another installation. Two roots in one directory, as
/// `--data-dir` gives them, take that directory from one look. The name of a root itself stays as
/// it is: a root that is a link still refuses where it opens.
///
/// A link above a root that leads nowhere refuses, since a program that corrects it during the run
/// could lead the two roots to two installations. A directory that is only missing is no link, and
/// the step that makes the roots decides on it.
pub(super) fn links_followed(roots: &Roots) -> Result<Roots, String> {
    let mut real = roots.clone();
    real.state.path = above_followed(&roots.state.path)?;
    super::restore::restore_step("between the two roots")?;
    let (state, config) = (&roots.state.path, &roots.config.path);
    real.config.path = match (real.state.path.parent(), config.file_name()) {
        (Some(folder), Some(name)) if state.parent() == config.parent() => folder.join(name),
        _ => above_followed(config)?,
    };
    Ok(real)
}

/// `path` with the real path of the nearest directory above it that is there.
fn above_followed(path: &Path) -> Result<PathBuf, String> {
    // With no slash and no `/.` at its end, which would make the last name a directory above.
    let given: PathBuf = path.components().collect();
    for above in given.ancestors().skip(1) {
        let at = match above.as_os_str().is_empty() {
            true => Path::new("."),
            false => above,
        };
        match (at.canonicalize(), given.strip_prefix(above)) {
            (Ok(real), Ok(rest)) => return Ok(real.join(rest)),
            (Err(error), _) if at.is_symlink() => {
                return Err(format!(
                    "this restore is refused: {}, above {}, is a link that leads to no directory: \
                     {error}. Nothing was changed. Correct the link, and run this again",
                    at.display(),
                    path.display()
                ));
            }
            _ => {}
        }
    }
    Ok(given)
}

/// The directory where a run by the path worked while the state root moved. The look tells no
/// more: the state root can be back.
pub(super) const SOME_ROOT: &str = "the state root or in a directory that took its place";

/// The refusal of a restore where the state root moved around the finish of a publication by the
/// path, `error`, with what `finished` did, in the state root or in the other directory. The
/// marker of a start or of a salvage there is finished as a start there would finish it. The marker
/// of a restore of this archive there is one that a start refuses: its finish published a state
/// file that an earlier run built from this archive, and the mark of that run there still stands.
pub(super) fn swapped_after_the_finish(
    error: &str,
    finished: &state::publish::RestoreFinished,
    run: Run,
) -> String {
    use state::publish::RestoreFinished;
    match finished {
        RestoreFinished::Nothing => format!("{error}. Nothing was replaced"),
        RestoreFinished::Other(_) => format!(
            "{error}. This run finished, in {SOME_ROOT}, the publication of a new state file that \
             a start or a salvage there began, as a start there would finish it. Nothing of this \
             archive was placed"
        ),
        RestoreFinished::Same(_) | RestoreFinished::Reselected { .. } if run == Run::First => {
            format!(
                "{error}. This run finished, in {SOME_ROOT}, the publication of a state file that \
                 an earlier restore of this archive there began, and that a stop cut short. No \
                 mark of a restore was there when this run started, so a start may not refuse. \
                 Keep the server stopped until a restore finishes"
            )
        }
        RestoreFinished::Same(_) | RestoreFinished::Reselected { .. } => format!(
            "{error}. This run finished, in {SOME_ROOT}, the \
             publication of a state file that an earlier restore of this archive there built, \
             and that a stop cut short. A start refuses that publication. The mark of that \
             restore there still stands, so a start there refuses until a restore there finishes"
        ),
    }
}
