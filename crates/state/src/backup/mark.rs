//! The mark of a restore that did not finish, `restore-unfinished`: its one reader, which every
//! check of a restore reads it through, its writer, and the check of an archive against it.
//!
//! A mark has one of these forms. The first, of the builds before the sealed line: the fingerprint,
//! the archive line and the advice. The second: the fingerprint, `sealed: <json>`, the archive line
//! and the advice. The third, which this build writes: the second with `node witness: <value>` as
//! line 3. Each is read as leniently as the builds that wrote it read it: the fingerprint is line
//! 1, the sealed list is line 2 where it starts `sealed: ` and parses, the node line is line 3
//! where it starts `node witness: `, and the archive is the first line of any number that starts
//! `A restore of `. A mark whose line 1 starts with [`TAG`] is of a newer build, which keeps the
//! list of the redactions inside it, and this build refuses it.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use super::{
    MAX_MANIFEST_BYTES, Manifest, Message, PinnedRoot, StoreError, UNFINISHED, failed_at,
    fingerprint, unfinished_path,
};

/// The start of the line of the mark that names the files a run left sealed, as a JSON list.
pub(super) const SEALED: &str = "sealed: ";

/// The start of line 1 of a mark of the form of a newer build, before its fingerprint. Line 1 of
/// every older form is the fingerprint alone, 64 hex, so no older mark starts with it.
pub(super) const TAG: &str = "tadoru-restore-mark-4 ";

/// The most bytes of the list of the redactions that a mark of the newer form holds: the base64 of
/// the 32 MiB that the reader of a kept list takes, 4 bytes for each 3.
const LIST_MOST_BYTES: u64 = 44_739_244;

/// The most bytes of a mark that [`Mark::read`] reads: the sealed line, which names paths of the
/// manifest and so is never longer than the manifest, the list of a newer form, and 64 KiB for the
/// rest. Every mark that a build wrote fits, and a longer one is an error, not a cut mark.
pub(super) const MOST_BYTES: u64 = MAX_MANIFEST_BYTES + LIST_MOST_BYTES + 64 * 1024;

/// The mark of a restore that did not finish, read once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    /// Line 1, trimmed: the fingerprint of the archive of the restore.
    fingerprint: String,
    /// The files that the run left sealed, where line 2 names them in a form that reads. `None` for
    /// a mark of a build before that line, or a line that does not read: it names no file.
    sealed: Option<Vec<String>>,
    /// The value of line 3, where it starts `node witness: `.
    node: Option<String>,
    /// The archive that the mark names, where its line is whole and its path absolute.
    hint: Option<PathBuf>,
}

impl Mark {
    /// The mark in `root`, read through the pinned root with no link followed and no wait: `None`
    /// where no mark stands.
    ///
    /// # Errors
    ///
    /// Where the mark is no regular file, does not read, is longer than [`MOST_BYTES`], is no text,
    /// or is of the form of a newer build.
    pub fn read(root: &PinnedRoot) -> Result<Option<Self>, StoreError> {
        use rustix::fs::{FileType, Mode, OFlags};
        let shown = unfinished_path(root.path());
        let unread = |why: String| {
            StoreError::failed(
                "reading the mark a restore left",
                &Message(format!("{}: {why}", shown.display())),
            )
        };
        let opened = match rustix::fs::openat(
            root.handle(),
            UNFINISHED,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(opened) => opened,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(failed_at("reading the mark a restore left", &shown, error)),
        };
        let stat = rustix::fs::fstat(&opened)
            .map_err(|error| failed_at("reading the mark a restore left", &shown, error))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(unread(String::from("it is no regular file")));
        }
        let mut bytes = Vec::new();
        std::fs::File::from(opened)
            .take(MOST_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| unread(error.to_string()))?;
        if bytes.len() as u64 > MOST_BYTES {
            return Err(unread(format!("it holds more than {MOST_BYTES} bytes")));
        }
        let text = String::from_utf8(bytes).map_err(|_| unread(String::from("it is no text")))?;
        Self::parsed(&text, &shown).map(Some)
    }

    /// The mark of `text`, which `shown` names in a refusal.
    fn parsed(text: &str, shown: &Path) -> Result<Self, StoreError> {
        if text.starts_with(TAG) {
            return Err(StoreError::failed(
                "reading the mark a restore left",
                &Message(format!(
                    "{} comes from a newer build of tadoru, which keeps the list of the \
                     redactions inside the mark. Finish that restore with that build or a later \
                     one",
                    shown.display()
                )),
            ));
        }
        let mut lines = text.lines();
        let fingerprint = lines.next().unwrap_or_default().trim().to_owned();
        let sealed = lines
            .next()
            .and_then(|line| line.strip_prefix(SEALED))
            .and_then(|list| serde_json::from_str(list).ok());
        let node = text
            .lines()
            .nth(2)
            .and_then(|line| line.strip_prefix(super::node_witness::NODE_WITNESS))
            .map(str::to_owned);
        let hint = text
            .lines()
            .find_map(|line| {
                line.strip_prefix("A restore of ")?
                    .strip_suffix(" started and did not finish.")
            })
            .map(PathBuf::from)
            .filter(|archive| archive.is_absolute());
        Ok(Self {
            fingerprint,
            sealed,
            node,
            hint,
        })
    }

    /// Line 1 of the mark, trimmed: the fingerprint of the archive of the restore.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The value of the node line, where the mark holds one.
    pub(super) fn node(&self) -> Option<&str> {
        self.node.as_deref()
    }

    /// The archive that the mark names, as a hint for the words of a refusal: the path as the first
    /// run showed it, where its line is whole and the path absolute. A relative path can name
    /// another archive from another working directory.
    pub fn hint(&self) -> Option<&Path> {
        self.hint.as_deref()
    }
}

/// Say that a restore is under way, before anything is replaced.
///
/// The text is for the person who finds it. The file's existence is what a start
/// reads, and the fingerprint is what a second restore reads: an archive that is not
/// the one that left the mark must not be able to clear it, because the two carry
/// different files and a mixture of both is not either of them. Found by review.
///
/// Written through the pinned state root, as the files are, so the mark is always in the directory
/// whose files it guards. Review found it written by the path while the files went through the
/// handle.
///
/// The second line names the files that this run leaves in the archive, because no passphrase
/// opened them ([`Staged::sealed`]), so a run after it cannot restore fewer ([`mark_allows`]). The
/// third holds `node`, the node mark of the first preflight, which a run again takes.
pub fn mark_unfinished(
    root: &PinnedRoot,
    archive: &Path,
    manifest: &Manifest,
    sealed: &[PathBuf],
    node: crate::control::NodeMark,
) -> Result<(), StoreError> {
    use rustix::fs::{AtFlags, OFlags};
    use std::io::Write as _;
    let sealed: Vec<String> = sealed
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let text = format!(
        "{}\n{SEALED}{}\n{}\nA restore of {} started and did not finish.\nRun the same \
         archive again to finish it, with the passphrase file of the first run where it had one. \
         This server will not serve until it is gone.\n",
        fingerprint(manifest),
        serde_json::to_string(&sealed).unwrap_or_default(),
        super::node_witness::line(node),
        archive.display()
    );
    let shown = unfinished_path(root.path());
    // Written beside the mark and renamed on, so the mark is whole or absent and never
    // half of one. Writing in place truncates a mark that is already there, and a crash
    // in the middle leaves a fingerprint that matches no archive: the retry then reports
    // a different archive and refuses the restore that would have finished. Found by
    // review.
    // Created fresh, for the reason the archive's own temporary is: the name is
    // predictable and a link at it would send the mark somewhere else.
    let partial = Path::new(UNFINISHED).with_extension("partial");
    match rustix::fs::unlinkat(root.handle(), partial.as_os_str(), AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(failed_at("clearing a leftover mark", &shown, error)),
    }
    let fresh = rustix::fs::openat(
        root.handle(),
        partial.as_os_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        crate::open::rustix_mode(crate::open::DATABASE_MODE),
    )
    .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    // The mode on the open file, before its sync: `open` takes the umask off the mode it asked for,
    // and a mark that nobody can read stops the run that finishes the restore. Review found it
    // under a umask of 0777.
    rustix::fs::fchmod(&fresh, crate::open::rustix_mode(crate::open::DATABASE_MODE))
        .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    let mut fresh = std::fs::File::from(fresh);
    fresh
        .write_all(text.as_bytes())
        .and_then(|()| fresh.sync_all())
        .map_err(|error| StoreError::failed("marking a restore as started", &error))?;
    drop(fresh);
    rustix::fs::renameat(
        root.handle(),
        partial.as_os_str(),
        root.handle(),
        UNFINISHED,
    )
    .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    rustix::fs::fsync(root.handle())
        .map_err(|error| failed_at("marking a restore as started", &shown, error))
}

/// Refuse when a mark from a different archive is there, or from a run of this archive that
/// restored files that this run leaves sealed.
///
/// Called before a restore replaces anything. Finishing restore A with archive B
/// leaves the files of B and whatever of A that B does not carry, and clears the
/// mark that said so. Found by review. Read through the pinned state root, with no link
/// followed, as the mark is written.
///
/// A run with a passphrase that stopped among its files, and a run of the same archive without it,
/// left the secrets and the credentials that the first run had not reached as they were, and
/// cleared the mark over that mixture. So every file that this run leaves sealed must have been
/// sealed in the run that left the mark: a run can restore more than that run, never less. A mark
/// from a build before this rule names no sealed files, so a run after it must seal none. The plan
/// pass found it, a defect older than this rule.
pub fn mark_allows(
    root: &PinnedRoot,
    manifest: &Manifest,
    sealed: &[PathBuf],
) -> Result<(), StoreError> {
    let shown = unfinished_path(root.path());
    let Some(mark) = Mark::read(root)? else {
        return Ok(());
    };
    let held = mark.fingerprint();
    if held == fingerprint(manifest) {
        // `None` for a mark of a build before the rule, which has no such line, or one that does
        // not read: it names no file, so only a run that seals none finishes it.
        let sealed_then = mark.sealed.as_ref();
        let fewer: Vec<&PathBuf> = sealed
            .iter()
            .filter(|path| {
                !sealed_then
                    .into_iter()
                    .flatten()
                    .any(|then| Path::new(then) == path.as_path())
            })
            .collect();
        let Some(first) = fewer.first() else {
            return Ok(());
        };
        // A mark of an older build cannot say whether its run had the passphrase, so the way out is
        // a run that opens every file. Review found the text of a new mark here.
        let way_out = match sealed_then {
            Some(_) => "Run it again with the passphrase file of the first run",
            None => {
                "The mark comes from an older build, which did not note which files its run \
                 restored, so only a run that opens them all finishes it. Run it again with the \
                 passphrase file of the archive"
            }
        };
        return Err(StoreError::failed(
            "checking the mark a restore left",
            &Message(format!(
                "a restore of this archive started here and can have restored files that this run \
                 cannot open, such as {} ({} in all), so this run would leave them as they were \
                 and clear the mark over part of one installation and part of another. {way_out}. \
                 The mark is {}",
                first.display(),
                fewer.len(),
                shown.display()
            )),
        ));
    }
    Err(StoreError::failed(
        "checking the mark a restore left",
        &Message(format!(
            "a restore of another archive started here and did not finish, so this \
             state root is part one installation and part another. Finish that one \
             first, with the archive it names in {}",
            shown.display()
        )),
    ))
}
