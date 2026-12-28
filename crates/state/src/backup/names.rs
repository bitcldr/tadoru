//! The names of an archive. One check of the paths of a manifest, which a restore runs before it
//! makes its staging folder and a backup runs before it renames its archive into place, and the
//! fold that finds two entries that a volume that ignores ASCII case takes for one.
//!
//! Each part of a path has a kind: its last part is a file, and each part before it a directory.
//! Two entries clash in three ways. A case clash: two parts at one place fold to one name and
//! differ in spelling, whatever their kinds, as `Zones/a.md` beside `zones/b.md`. An exact
//! conflict of kind: one spelling is a file and a directory, as `notes` beside `notes/a.md`. An
//! exact conflict of name: one path twice. The fold stays ASCII, as the fold of the config root
//! does.
//!
//! The fold sorts one vector of indices in place, twice, and compares neighbours: so its memory is
//! four bytes for each entry, and no comparison and no check of an entry makes a copy of a path.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::path::Path;

use super::{Manifest, Message, StoreError, accounts_entry_is, check_path, in_secret_directory};

/// The operation of every refusal of an archive by its names, its pointer or the path of an entry
/// of its `tar` stream: a restore of this build cannot take the archive as it is. A caller tells
/// such a refusal apart by this field, never by its words ([`unrestorable`]).
pub const UNRESTORABLE: &str = "checking the names of the archive";

/// The operation of a refusal of an archive by a clash of names in the revision that it restores,
/// which no restore of this build takes on any volume ([`in_restored_revision`]).
pub const RESTORED_REVISION: &str = "checking the names of the revision that the archive restores";

/// Whether `error` is a refusal of an archive by its names, its pointer or the path of an entry of
/// its stream ([`UNRESTORABLE`], [`RESTORED_REVISION`]).
pub fn unrestorable(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::Failed { operation, .. }
            if *operation == UNRESTORABLE || *operation == RESTORED_REVISION
    )
}

/// Whether `error` is a refusal of an archive by a clash of names in the revision that it restores
/// ([`RESTORED_REVISION`]).
pub fn in_restored_revision(error: &StoreError) -> bool {
    matches!(error, StoreError::Failed { operation, .. } if *operation == RESTORED_REVISION)
}

/// A refusal of the kind [`UNRESTORABLE`], with `problem` as its words.
pub(super) fn refusal(problem: String) -> StoreError {
    StoreError::failed(UNRESTORABLE, &Message(problem))
}

/// How two entries clash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Two files whose paths differ in case alone, as `A.md` beside `a.md`.
    CaseFiles,
    /// A file beside a directory of the same name in another case, as `notes` beside `NOTES/a.md`.
    CaseFileAndDirectory,
    /// Two spellings of one directory, as `Zones/a.md` beside `zones/b.md`.
    CaseDirectories,
    /// One spelling as a file and as a directory, as `notes` beside `notes/a.md`.
    FileAndDirectory,
    /// One path twice.
    Twice,
}

impl Kind {
    /// Whether the two differ in case: a volume that tells case apart holds both.
    pub fn in_case(self) -> bool {
        matches!(
            self,
            Self::CaseFiles | Self::CaseFileAndDirectory | Self::CaseDirectories
        )
    }

    /// What the two are, in words.
    fn said(self) -> &'static str {
        match self {
            Self::CaseFiles => "name one file in two cases",
            Self::CaseFileAndDirectory => "name a file and a directory in two cases",
            Self::CaseDirectories => "name one directory in two cases",
            Self::FileAndDirectory => "name one path as a file and as a directory",
            Self::Twice => "are one path named twice",
        }
    }
}

/// Two entries that clash: their paths, the index of the part where they meet, counted from 0, the
/// kind, and the revision where both lie below `generations/<n>/` of one canonical number with the
/// clash below that part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clash<'a> {
    pub first: &'a Path,
    pub second: &'a Path,
    pub part: usize,
    pub kind: Kind,
    pub revision: Option<u64>,
}

impl Clash<'_> {
    /// The words of the clash: the two paths and how they clash.
    pub fn said(&self) -> String {
        self.said_under(Path::new(""))
    }

    /// [`Clash::said`] with the two paths below `prefix`, for a fold over paths relative to it.
    pub fn said_under(&self, prefix: &Path) -> String {
        format!(
            "{} and {} {}, and a volume that ignores case takes them for one",
            prefix.join(self.first).display(),
            prefix.join(self.second).display(),
            self.kind.said()
        )
    }
}

/// The parts of `path`, as its bytes split on `/`, with no copy.
fn parts(path: &Path) -> std::slice::Split<'_, u8, impl FnMut(&u8) -> bool> {
    path.as_os_str()
        .as_encoded_bytes()
        .split(|byte| *byte == b'/')
}

/// The order of two parts by their bytes folded to lowercase one byte at a time.
fn folded_order(one: &[u8], other: &[u8]) -> Ordering {
    one.iter()
        .map(u8::to_ascii_lowercase)
        .cmp(other.iter().map(u8::to_ascii_lowercase))
}

/// The order of two paths part by part, each part by `order`, where a path whose parts are a
/// prefix of the other comes first.
fn by_parts(one: &Path, other: &Path, order: impl Fn(&[u8], &[u8]) -> Ordering) -> Ordering {
    let mut one = parts(one);
    let mut other = parts(other);
    loop {
        match (one.next(), other.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(a), Some(b)) => match order(a, b) {
                Ordering::Equal => {}
                found => return found,
            },
        }
    }
}

/// The canonical number of the revision of `path`, where its first part is `generations` and its
/// second the number as the generation store writes it, with more parts below it.
pub(super) fn revision_of(path: &Path) -> Option<u64> {
    let mut parts = parts(path);
    if parts.next()? != b"generations" {
        return None;
    }
    let number = std::str::from_utf8(parts.next()?).ok()?;
    parts.next()?;
    let revision: u64 = number.parse().ok()?;
    (revision.to_string() == number).then_some(revision)
}

/// The count of the parts of `path`.
fn count(path: &Path) -> usize {
    parts(path).count()
}

/// Find each clash among `items`, by the path that `path` gives of each, and give at least one
/// pair of each group of entries that clash to `on_clash`, which stops the fold where it answers
/// `Break`.
///
/// Pass 1 sorts by the folded parts, with the exact bytes of the whole path to break a tie, and a
/// pair of neighbours that fold alike in their first k parts and differ in spelling there is a
/// case clash. Pass 2 sorts by the exact parts: equal neighbours are one path twice, and a
/// neighbour whose parts are a prefix of the next is one spelling as a file and a directory. A
/// sort that is stable, or that compares only some parts, can keep two spellings apart that a
/// whole compare puts side by side, so both sorts are unstable and compare every part.
pub fn fold<'a, T>(
    items: &'a [T],
    path: impl Fn(&'a T) -> &'a Path,
    mut on_clash: impl FnMut(Clash<'a>) -> ControlFlow<()>,
) {
    let total = u32::try_from(items.len()).unwrap_or(u32::MAX);
    let mut order: Vec<u32> = (0..total).collect();
    let at = |index: u32| path(&items[index as usize]);

    order.sort_unstable_by(|one, other| {
        let (one, other) = (at(*one), at(*other));
        by_parts(one, other, folded_order).then_with(|| {
            one.as_os_str()
                .as_encoded_bytes()
                .cmp(other.as_os_str().as_encoded_bytes())
        })
    });
    for pair in order.windows(2) {
        let (one, other) = (at(pair[0]), at(pair[1]));
        let mut alike = 0;
        let mut differs = None;
        for (a, b) in parts(one).zip(parts(other)) {
            if !a.eq_ignore_ascii_case(b) {
                break;
            }
            if a != b && differs.is_none() {
                differs = Some(alike);
            }
            alike += 1;
        }
        let Some(part) = differs else {
            continue;
        };
        let kind = match (count(one) == alike, count(other) == alike) {
            (true, true) => Kind::CaseFiles,
            (true, false) | (false, true) => Kind::CaseFileAndDirectory,
            (false, false) => Kind::CaseDirectories,
        };
        let revision = match part >= 2 {
            true => revision_of(one).filter(|revision| revision_of(other) == Some(*revision)),
            false => None,
        };
        let clash = Clash {
            first: one,
            second: other,
            part,
            kind,
            revision,
        };
        if on_clash(clash).is_break() {
            return;
        }
    }

    order.sort_unstable_by(|one, other| by_parts(at(*one), at(*other), <[u8]>::cmp));
    for pair in order.windows(2) {
        let (one, other) = (at(pair[0]), at(pair[1]));
        let length = count(one);
        let prefix = parts(one).zip(parts(other)).all(|(a, b)| a == b);
        if !prefix || count(other) < length {
            continue;
        }
        let kind = match count(other) == length {
            true => Kind::Twice,
            false => Kind::FileAndDirectory,
        };
        let clash = Clash {
            first: one,
            second: other,
            part: length - 1,
            kind,
            revision: None,
        };
        if on_clash(clash).is_break() {
            return;
        }
    }
}

/// What a restore does with an older revision that holds a case clash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leave {
    /// It refuses the archive.
    Refuse,
    /// It leaves that revision out, `--leave-out-clashing-revisions`.
    Clashing,
}

/// What the check of the names leaves out: the older revisions with a case clash, by their
/// canonical numbers, under [`Leave::Clashing`]. Empty under [`Leave::Refuse`].
pub type LeftOut = BTreeSet<u64>;

/// The checks of the names of `manifest` that read the manifest alone: each path by
/// `written_part` and `check_path`, the flag of each secret by the layout, and the fold. A restore
/// runs it before it makes its staging folder, and a backup before it renames its archive. Its
/// refusals are of the kind [`UNRESTORABLE`].
///
/// A clash in the restored revision, outside a revision, or of an exact kind refuses. A case clash
/// in an older revision refuses under [`Leave::Refuse`], and goes into the set that this answers
/// under [`Leave::Clashing`]. The restored revision must hold a file strictly below its directory.
///
/// # Errors
///
/// The refusal of the first fault that it finds.
pub fn checked(manifest: &Manifest, leave: Leave) -> Result<LeftOut, StoreError> {
    entries_checked(manifest)?;
    let restored = manifest.revision.value();
    let left_out = match super::hooks::names::whole_path() {
        true => whole_paths(manifest)?,
        false => clashes_judged(manifest, leave, restored)?,
    };
    let below = |path: &Path| revision_of(path) == Some(restored);
    if !manifest.entries.iter().any(|entry| below(&entry.path)) {
        return Err(refusal(format!(
            "this archive holds no file of revision {restored}, the revision that its manifest \
             restores, so a restore would have no configuration to serve. This archive was \
             written by version {}",
            manifest.version
        )));
    }
    Ok(left_out)
}

/// The checks of [`checked`] of each entry of `manifest` alone, before the fold: its path by
/// `written_part` and `check_path`, and its flag of a secret by the layout. None of them copies a
/// path, so a manifest of deep paths takes no memory past its own.
///
/// # Errors
///
/// The refusal of the first entry that fails one.
pub fn entries_checked(manifest: &Manifest) -> Result<(), StoreError> {
    for entry in &manifest.entries {
        // The parts of the state file that a backup of this build writes, and no file of the
        // accounts, of the ledger or of the part of the query log of an older build. First, so the
        // file of an older build under the tree of the query log is refused with those words.
        super::parts::written_part(&entry.path)?;
        check_path(&entry.path)?;
        let too_long = super::secret_file::too_long(entry).then_some(super::secret_file::TOO_LONG);
        let name = super::server_secrets::refused_in_an_archive(&entry.path)
            .or_else(|| super::seal_key::refused_in_an_archive(&entry.path));
        if let Some(why) = name.or(too_long) {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!("{} {why}", entry.path.display())),
            ));
        }
        // The flag says how the file is held in the archive, and the layout says which files are
        // secrets. A secret marked as plain would be restored as it stands, and a plain file marked
        // as sealed would stay in the archive. The part `auth` is either, by whether the backup had
        // a passphrase. Review found the mode of a restored secret taken from the flag.
        let secret = in_secret_directory(&entry.path);
        if entry.encrypted != secret && !accounts_entry_is(&entry.path) {
            let (said, is) = match secret {
                true => ("plain", "a secret"),
                false => ("encrypted", "no secret"),
            };
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is {is} by the layout of a state root, and the manifest says it is \
                     {said}, so the archive is not one that a backup writes",
                    entry.path.display()
                )),
            ));
        }
    }
    Ok(())
}

/// The fold over the entries of `manifest`, judged: the first clash that refuses, or the older
/// revisions that `leave` leaves out. The fold runs to its end where a clash refuses, so the words of
/// a clash in the restored revision name a build of before this check only where no pair stands
/// that such a build refuses too: two files in two cases, which it took for one path, or an exact
/// conflict.
fn clashes_judged(manifest: &Manifest, leave: Leave, restored: u64) -> Result<LeftOut, StoreError> {
    let mut left_out = LeftOut::new();
    let mut refused: Option<Owned> = None;
    let mut no_older_build = false;
    fold(
        &manifest.entries,
        |entry| entry.path.as_path(),
        |clash| {
            no_older_build |= matches!(
                clash.kind,
                Kind::CaseFiles | Kind::Twice | Kind::FileAndDirectory
            );
            match (clash.kind.in_case(), clash.revision) {
                (true, Some(revision)) if revision != restored && leave == Leave::Clashing => {
                    left_out.insert(revision);
                }
                // The refusal to report: a clash of the restored revision, or of an exact kind or
                // outside a revision, comes before a clash of an older revision, since no flag
                // takes it, and the words must not send the operator to the flag first.
                _ => {
                    let fatal = |clash: &Clash<'_>| {
                        !clash.kind.in_case()
                            || clash.revision.is_none_or(|revision| revision == restored)
                    };
                    match &refused {
                        None => refused = Some(Owned::of(&clash)),
                        Some(kept) if !fatal(&kept.clash()) && fatal(&clash) => {
                            refused = Some(Owned::of(&clash));
                        }
                        Some(_) => {}
                    }
                }
            }
            ControlFlow::Continue(())
        },
    );
    match refused {
        Some(owned) => Err(clash_refusal(
            &owned.clash(),
            restored,
            &manifest.version,
            no_older_build,
        )),
        None => Ok(left_out),
    }
}

/// A clash that the fold gave, kept past the fold.
struct Owned {
    first: std::path::PathBuf,
    second: std::path::PathBuf,
    part: usize,
    kind: Kind,
    revision: Option<u64>,
}

impl Owned {
    fn of(clash: &Clash<'_>) -> Self {
        Self {
            first: clash.first.to_path_buf(),
            second: clash.second.to_path_buf(),
            part: clash.part,
            kind: clash.kind,
            revision: clash.revision,
        }
    }

    fn clash(&self) -> Clash<'_> {
        Clash {
            first: &self.first,
            second: &self.second,
            part: self.part,
            kind: self.kind,
            revision: self.revision,
        }
    }
}

/// The refusal of `clash` in an archive that restores revision `restored`, written by `version`.
/// `no_older_build` says that the archive also holds a pair that a build before this check refuses,
/// so no build takes it. A clash in the restored revision is a refusal of the kind
/// [`RESTORED_REVISION`].
fn clash_refusal(
    clash: &Clash<'_>,
    restored: u64,
    version: &str,
    no_older_build: bool,
) -> StoreError {
    let said = clash.said();
    let at = clash.part + 1;
    let in_restored = clash.kind.in_case() && clash.revision == Some(restored);
    let words = match (clash.kind, clash.revision) {
        (kind, Some(revision)) if kind.in_case() && revision != restored => format!(
            "{said}, at part {at} of the path. This build cannot restore revision {revision} of \
             this archive as it is, an older revision of it. Run the restore again with \
             --leave-out-clashing-revisions, which leaves that revision out, so a rollback to it \
             is refused after the restore. This archive was written by version {version}"
        ),
        (kind, Some(_)) if kind.in_case() && no_older_build => format!(
            "{said}, at part {at} of the path, in revision {restored}, the revision that this \
             archive restores. No restore of this build takes this archive, and the builds \
             before this check refuse it too, since it also holds two paths that they took for \
             one, or one path as a file and a directory. Restore another archive. This archive \
             was written by version {version}"
        ),
        (Kind::CaseFileAndDirectory | Kind::CaseDirectories, Some(_)) => format!(
            "{said}, at part {at} of the path, in revision {restored}, the revision that this \
             archive restores. No restore of this build takes this archive. A build of version \
             {version}, which wrote it, takes it on a volume that tells case apart: one version \
             names several builds, so check that build first with a preview of the restore. Then \
             rename one of the two in its config root, back up, and restore that backup with \
             this build"
        ),
        _ => format!(
            "{said}, at part {at} of the path, which no backup writes, so this archive is not one \
             to restore. This archive was written by version {version}"
        ),
    };
    match in_restored {
        true => StoreError::failed(RESTORED_REVISION, &Message(words)),
        false => refusal(words),
    }
}

/// The check of a build before the fold, for a test that makes what such a build makes: one
/// identity for each path, the whole path folded to lowercase, so only a path twice in any case
/// refuses, and no revision is left out.
fn whole_paths(manifest: &Manifest) -> Result<LeftOut, StoreError> {
    let mut seen = BTreeSet::new();
    for entry in &manifest.entries {
        if !seen.insert(entry.path.to_string_lossy().to_ascii_lowercase()) {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is in the manifest twice, so what it holds depends on the order it is \
                     read in",
                    entry.path.display()
                )),
            ));
        }
    }
    Ok(LeftOut::new())
}
