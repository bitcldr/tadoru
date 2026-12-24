//! The mark of a restore that did not finish, `restore-unfinished`: its one reader, which every
//! check of a restore reads it through, its writer, and the check of an archive against it.
//!
//! A mark has one of these forms. The first, of the builds before the sealed line: the fingerprint,
//! the archive line and the advice. The second: the fingerprint, `sealed: <json>`, the archive line
//! and the advice. The third, which this build writes: the second with `node witness: <value>` as
//! line 3. Each is read as leniently as the builds that wrote it read it: the fingerprint is line
//! 1, the sealed list is line 2 where it starts `sealed: ` and parses, the node line is line 3
//! where it starts `node witness: `, and the archive is the first line of any number that starts
//! `A restore of `.
//!
//! This build writes the fourth form, whose line 1 is [`TAG`] and the fingerprint, so a build before
//! it refuses the mark as one of another archive, before it reads or writes a list. Its lines: the
//! fingerprint, `sealed: <json>`, `node witness: <value>`, `kept list: <value>` with the list of the
//! redactions of this node inside it ([`MarkList`]), `archive: <base64 of the path>` or `absent`,
//! the archive line for a person, and the advice. It is read strictly, line by line, since only this
//! build writes it. One rename writes the whole mark, so the mark and its list never disagree.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use super::{
    MAX_MANIFEST_BYTES, Manifest, Message, PinnedRoot, StoreError, UNFINISHED, failed_at,
    fingerprint, unfinished_path,
};

/// The start of the line of the mark that names the files a run left sealed, as a JSON list.
pub(super) const SEALED: &str = "sealed: ";

/// The start of line 1 of a mark of the fourth form, before its fingerprint. Line 1 of every older
/// form is the fingerprint alone, 64 hex, so no older mark starts with it.
pub(super) const TAG: &str = "tadoru-restore-mark-4 ";

/// The most bytes of the list of the redactions that a mark of the fourth form holds: the base64 of
/// the 32 MiB that the reader of a kept list takes ([`super::kept_list::MOST_BYTES`]), 4 bytes for
/// each 3, rounded up.
const LIST_MOST_BYTES: u64 = 44_739_244;

/// The most bytes of a mark that [`Mark::read`] reads: the sealed line, which names paths of the
/// manifest and so is never longer than the manifest, the list of the fourth form, and 64 KiB for
/// the rest, which holds the path of the archive twice at most and short lines. Every mark that a build wrote fits, and a longer one is an error, not a cut mark.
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
    /// The list of the redactions, in a mark of the fourth form. `None` in an older mark, whose
    /// list is the file beside it ([`super::kept_list`]).
    list: Option<MarkList>,
}

impl Mark {
    /// The mark in `root`, read through the pinned root with no link followed and no wait: `None`
    /// where no mark stands.
    ///
    /// # Errors
    ///
    /// Where the mark is no regular file, does not read, is longer than [`MOST_BYTES`], is no text,
    /// or is of the fourth form with a line that does not read.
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
        if let Some(rest) = text.strip_prefix(TAG) {
            return Self::fourth(rest, shown);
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
            list: None,
        })
    }

    /// The mark of the fourth form whose text after [`TAG`] is `rest`, line by line.
    fn fourth(rest: &str, shown: &Path) -> Result<Self, StoreError> {
        let unread = |why: &str| {
            StoreError::failed(
                "reading the mark a restore left",
                &Message(format!("{} does not read: {why}", shown.display())),
            )
        };
        let mut lines = rest.split('\n');
        let fingerprint = lines
            .next()
            .filter(|fingerprint| is_fingerprint(fingerprint))
            .ok_or_else(|| unread("its first line names no archive"))?;
        let sealed = lines
            .next()
            .and_then(|line| line.strip_prefix(SEALED))
            .and_then(|list| serde_json::from_str(list).ok())
            .ok_or_else(|| unread("its line of the sealed files does not read"))?;
        let node = lines
            .next()
            .and_then(|line| line.strip_prefix(super::node_witness::NODE_WITNESS))
            .ok_or_else(|| unread("it has no line of the witness of the node"))?;
        let list = lines
            .next()
            .and_then(|line| line.strip_prefix(KEPT))
            .and_then(MarkList::of)
            .ok_or_else(|| unread("its line of the list of the redactions does not read"))?;
        let hint = lines
            .next()
            .and_then(|line| line.strip_prefix(ARCHIVE))
            .and_then(archive_hint)
            .ok_or_else(|| unread("its line of the archive does not read"))?;
        lines
            .next()
            .filter(|line| line.starts_with("A restore of "))
            .ok_or_else(|| unread("it has no line that names the archive for a person"))?;
        Ok(Self {
            fingerprint: fingerprint.to_owned(),
            sealed: Some(sealed),
            node: Some(node.to_owned()),
            hint,
            list: Some(list),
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

    /// The list of the redactions that a mark of the fourth form holds. `None` for an older mark,
    /// whose list is the file beside it.
    pub fn list(&self) -> Option<&MarkList> {
        self.list.as_ref()
    }
}
/// The start of line 4 of a mark of the newer form, which holds its list of the redactions.
pub(super) const KEPT: &str = "kept list: ";

/// The start of line 5 of a mark of the newer form, which holds the bytes of the path of its
/// archive in base64, or `absent`.
pub(super) const ARCHIVE: &str = "archive: ";

/// The most bytes of the path of an archive that a mark names. A longer path is written as
/// `absent`, so the hint is not there and a takeover looks for the archive in the roots.
const PATH_MOST_BYTES: usize = 4096;

/// The list of the redactions of this node that a mark of the newer form holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkList {
    /// No run of the chain read a list, since none placed a tree of the query log.
    None,
    /// A person gave the list up: values of unknown redactions can come back.
    GivenUp,
    /// The bytes of a kept list of format 1 ([`super::kept_list::encoded`]), as the first fresh
    /// read of the chain made them, judged against the archive of the fingerprint `compared`.
    By { compared: String, list: Vec<u8> },
}

impl MarkList {
    /// The value of line 4.
    fn line(&self) -> String {
        use base64::Engine as _;
        match self {
            Self::None => format!("{KEPT}none"),
            Self::GivenUp => format!("{KEPT}given up"),
            Self::By { compared, list } => format!(
                "{KEPT}by {compared} {}",
                base64::engine::general_purpose::STANDARD.encode(list)
            ),
        }
    }

    /// The value of line 4 from its text after [`KEPT`], or `None` where it does not read.
    fn of(value: &str) -> Option<Self> {
        use base64::Engine as _;
        match value {
            "none" => Some(Self::None),
            "given up" => Some(Self::GivenUp),
            _ => {
                let (compared, encoded) = value.strip_prefix("by ")?.split_once(' ')?;
                if !is_fingerprint(compared) || encoded.len() as u64 > LIST_MOST_BYTES {
                    return None;
                }
                let list = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .ok()?;
                Some(Self::By {
                    compared: compared.to_owned(),
                    list,
                })
            }
        }
    }
}

/// Whether `text` is a fingerprint: 64 lowercase hex.
fn is_fingerprint(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The value of line 5 for `archive`: the bytes of its absolute path in base64, or `absent` where
/// that path is longer than [`PATH_MOST_BYTES`] or cannot be made.
fn archive_line(archive: &Path) -> String {
    use base64::Engine as _;
    use std::os::unix::ffi::OsStrExt as _;
    let absolute = std::fs::canonicalize(archive).or_else(|_| std::path::absolute(archive));
    match absolute {
        Ok(path) if path.as_os_str().len() <= PATH_MOST_BYTES => format!(
            "{ARCHIVE}{}",
            base64::engine::general_purpose::STANDARD.encode(path.as_os_str().as_bytes())
        ),
        _ => format!("{ARCHIVE}absent"),
    }
}

/// The hint of line 5 from its text after [`ARCHIVE`]: `Some(None)` for `absent` or a path that
/// is not absolute, and `None` where the line does not read.
fn archive_hint(value: &str) -> Option<Option<PathBuf>> {
    use base64::Engine as _;
    use std::os::unix::ffi::OsStringExt as _;
    if value == "absent" {
        return Some(None);
    }
    if value.len() > PATH_MOST_BYTES * 2 {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?;
    let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
    Some(path.is_absolute().then_some(path))
}

/// The path of `archive` for a person, cut to its first [`PATH_MOST_BYTES`] bytes on the boundary
/// of a character, with `...` where it was cut.
fn shown_archive(archive: &Path) -> String {
    let shown = archive.display().to_string();
    if shown.len() <= PATH_MOST_BYTES {
        return shown;
    }
    let mut end = PATH_MOST_BYTES;
    while !shown.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &shown[..end])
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
    written(root, &text)
}

/// [`mark_unfinished`] in the fourth form, which holds `list`, the list of the redactions of this
/// node, and the bytes of the absolute path of `archive`, or `absent` where that path is longer than
/// 4,096 bytes. A build before this one refuses it as the mark of another archive, before it reads
/// or writes a list.
///
/// # Errors
///
/// Where the text of the mark would pass [`MOST_BYTES`], with nothing written, and the errors of
/// the write.
pub fn mark_unfinished_holding(
    root: &PinnedRoot,
    archive: &Path,
    (manifest, sealed): (&Manifest, &[PathBuf]),
    node: crate::control::NodeMark,
    list: &MarkList,
) -> Result<(), StoreError> {
    let sealed: Vec<String> = sealed
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let text = format!(
        "{TAG}{}\n{SEALED}{}\n{}\n{}\n{}\nA restore of {} started and did not finish.\nRun the \
         same archive again to finish it, with the passphrase file of the first run where it had \
         one. This server will not serve until it is gone. A build older than the one that wrote \
         this mark refuses it: finish it with this build or a later one.\n",
        fingerprint(manifest),
        serde_json::to_string(&sealed).unwrap_or_default(),
        super::node_witness::line(node),
        list.line(),
        archive_line(archive),
        shown_archive(archive)
    );
    if text.len() as u64 > MOST_BYTES {
        return Err(StoreError::failed(
            "marking a restore as started",
            &Message(format!(
                "the mark would hold {} bytes, more than the {MOST_BYTES} that a restore reads. \
                 Nothing was replaced",
                text.len()
            )),
        ));
    }
    written(root, &text)
}

/// Write `text` as the mark in `root`, whole: a fresh temporary, its sync, the rename over the mark,
/// and the sync of the root, which makes the rename durable before the caller goes on.
fn written(root: &PinnedRoot, text: &str) -> Result<(), StoreError> {
    use rustix::fs::{AtFlags, OFlags};
    use std::io::Write as _;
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
    super::hooks::stops::abort_at("mark:renamed");
    super::kept_list::before_the_sync(root)
        .and_then(|()| rustix::fs::fsync(root.handle()))
        .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    super::kept_list::reached("the mark synced");
    Ok(())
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
