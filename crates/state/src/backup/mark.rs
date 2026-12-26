//! The mark of a restore that did not finish, `restore-unfinished`: its one reader, which every
//! check of a restore reads it through, its writer, and the check of an archive against it.
//!
//! A mark has one of these forms. The first, of the builds before the sealed line: the fingerprint,
//! the archive line and the advice. The second: the fingerprint, `sealed: <json>`, the archive line
//! and the advice. The third, which this build writes: the second with `node witness: <value>` as
//! line 3, and `node pointer: <value>` as line 4 from a build that writes one. Each is read as leniently as the builds that wrote it read it: the fingerprint is line
//! 1, the sealed list is line 2 where it starts `sealed: ` and parses, the node line is line 3
//! where it starts `node witness: `, and the archive is the first line of any number that starts
//! `A restore of `.
//!
//! This build writes the fourth form, whose line 1 is [`TAG`] and the fingerprint, so a build before
//! it refuses the mark as one of another archive, before it reads or writes a list. Its lines: the
//! fingerprint, `sealed: <json>`, `node witness: <value>`, `node pointer: <value>`, which a mark of an
//! older build of this form lacks, `kept list: <value>` with the list of the
//! redactions of this node inside it ([`MarkList`]), `archive: <base64 of the path>` or `absent`,
//! the archive line for a person, and the advice. It is read strictly, line by line, since only this
//! build writes it. One rename writes the whole mark, so the mark and its list never disagree.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use super::node_witness::{NODE_POINTER, pointer_line, pointer_of};
use super::{
    MAX_MANIFEST_BYTES, Manifest, Message, PinnedRoot, StoreError, UNFINISHED, failed_at,
    fingerprint, unfinished_path,
};
use crate::witness::RanPointer;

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

/// The most names of the sealed line of a mark: a run seals only entries of its manifest, and each
/// entry takes at least 51 bytes of the JSON of a manifest, which a restore reads to
/// [`MAX_MANIFEST_BYTES`].
pub(super) const SEALED_MOST_NAMES: u64 = MAX_MANIFEST_BYTES / 51;

/// The names of the sealed line `list`, where it parses and is no longer than a manifest can make
/// it: at most [`MAX_MANIFEST_BYTES`] bytes and [`SEALED_MOST_NAMES`] names, which its quotes
/// count before any name is made. A damaged line of many short names takes no memory past it.
fn sealed_names(list: &str) -> Option<Vec<String>> {
    let (mut quotes, mut escaped) = (0_u64, false);
    for byte in list.bytes() {
        (quotes, escaped) = match (escaped, byte) {
            (false, b'\\') => (quotes, true),
            (false, b'"') => (quotes.saturating_add(1), false),
            _ => (quotes, false),
        };
    }
    let fits = list.len() as u64 <= MAX_MANIFEST_BYTES && quotes / 2 <= SEALED_MOST_NAMES;
    fits.then(|| serde_json::from_str(list).ok()).flatten()
}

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
    /// The revision that the pointer of the node named before the restore placed a file.
    pointer: RanPointer,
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
        Self::read_with_bytes(root).map(|read| read.map(|(mark, _)| mark))
    }

    /// [`Mark::read`], with the bytes of the mark that it parsed, so a caller that compares two
    /// reads compares every byte, the words of the advice too, and goes on with the mark of the
    /// bytes that it compared.
    ///
    /// # Errors
    ///
    /// As [`Mark::read`].
    pub fn read_with_bytes(root: &PinnedRoot) -> Result<Option<(Self, Vec<u8>)>, StoreError> {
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
        // A mark of the fourth form that does not read gives the one way on, also where it is too
        // long or is no text.
        let fourth = bytes.starts_with(TAG.as_bytes());
        if bytes.len() as u64 > MOST_BYTES {
            let why = format!("it holds more than {MOST_BYTES} bytes");
            return Err(match fourth {
                true => damaged(&shown, &why),
                false => unread(why),
            });
        }
        let text = String::from_utf8(bytes).map_err(|_| match fourth {
            true => damaged(&shown, "it is no text"),
            false => unread(String::from("it is no text")),
        })?;
        super::kept_list::reached("the mark read");
        let mark = Self::parsed(&text, &shown)?;
        Ok(Some((mark, text.into_bytes())))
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
            .and_then(sealed_names);
        let node = text
            .lines()
            .nth(2)
            .and_then(|line| line.strip_prefix(super::node_witness::NODE_WITNESS))
            .map(str::to_owned);
        // Line 4 of a mark without both lines before it belongs to the path of its archive, which can
        // hold a line break.
        let has_both = sealed.is_some() && node.as_deref().is_some_and(known_node);
        let pointer = match text
            .lines()
            .nth(3)
            .filter(|_| has_both)
            .and_then(|line| line.strip_prefix(NODE_POINTER))
        {
            Some(value) => pointer_of(value).ok_or_else(|| {
                StoreError::failed(
                    "reading the mark a restore left",
                    &Message(format!(
                        "{} names the pointer of the node as {value:?}, which this build does not \
                         read",
                        shown.display()
                    )),
                )
            })?,
            None => RanPointer::Unknown,
        };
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
            pointer,
            hint,
            list: None,
        })
    }

    /// The mark of the fourth form whose text after [`TAG`] is `rest`, line by line. It takes only
    /// what [`mark_unfinished_holding`] writes: eight whole lines, each in its place, a node line and
    /// a pointer line of a value that it knows, where a mark of an older build has no pointer line, a list of the redactions that reads, an absolute path of at most 4,096
    /// bytes with no NUL or `absent`, the line for a person, and a line of advice that is not empty
    /// and holds no control character, with the last line break and nothing after it. The words of
    /// the advice are not compared, so a later build that words it otherwise still reads the mark.
    /// It reads the lines one by one and refuses one more, with no list of the lines made.
    fn fourth(rest: &str, shown: &Path) -> Result<Self, StoreError> {
        let unread = |why: &str| damaged(shown, why);
        let mut lines = rest
            .strip_suffix('\n')
            .ok_or_else(|| unread("it ends with no line break"))?
            .split('\n');
        let mut next = || {
            lines
                .next()
                .ok_or_else(|| unread("it does not hold each line of its form"))
        };
        let (fingerprint, sealed, node, after) = (next()?, next()?, next()?, next()?);
        let (pointer, list) = match after.strip_prefix(NODE_POINTER) {
            Some(value) => (
                pointer_of(value)
                    .ok_or_else(|| unread("its line of the pointer of the node does not read"))?,
                next()?,
            ),
            None => (RanPointer::Unknown, after),
        };
        let (archive, person, advice) = (next()?, next()?, next()?);
        if lines.next().is_some() {
            return Err(unread("it holds more than the lines of its form"));
        }
        if !is_fingerprint(fingerprint) {
            return Err(unread("its first line names no archive"));
        }
        let sealed = sealed
            .strip_prefix(SEALED)
            .and_then(sealed_names)
            .ok_or_else(|| unread("its line of the sealed files does not read"))?;
        let node = node
            .strip_prefix(super::node_witness::NODE_WITNESS)
            .filter(|value| known_node(value))
            .ok_or_else(|| unread("its line of the witness of the node does not read"))?;
        let list = list
            .strip_prefix(KEPT)
            .and_then(MarkList::of)
            .ok_or_else(|| unread("its line of the list of the redactions does not read"))?;
        let hint = archive
            .strip_prefix(ARCHIVE)
            .and_then(archive_hint)
            .ok_or_else(|| unread("its line of the archive does not read"))?;
        let whole_person = person
            .strip_prefix("A restore of ")
            .and_then(|line| line.strip_suffix(" started and did not finish."))
            .is_some_and(|shown| !shown.chars().any(char::is_control));
        if !whole_person {
            return Err(unread(
                "its line that names the archive for a person does not read",
            ));
        }
        if advice.is_empty() || advice.chars().any(char::is_control) {
            return Err(unread("its line of advice does not read"));
        }
        Ok(Self {
            fingerprint: fingerprint.to_owned(),
            sealed: Some(sealed),
            node: Some(node.to_owned()),
            pointer,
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

    /// The revision that the pointer of the node named before the restore placed a file. A mark of an
    /// older build does not say it: [`RanPointer::Unknown`].
    pub fn pointer(&self) -> RanPointer {
        self.pointer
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

    /// The list of a mark of the fourth form, moved out of the mark.
    pub fn into_list(self) -> Option<MarkList> {
        self.list
    }
}

/// The advice that this build writes as the last line of a mark of the fourth form. The reader does
/// not compare it.
pub(super) const ADVICE: &str = "Run the same archive again to finish it, with the passphrase file of the first \
                      run where it had one. This server will not serve until it is gone. A build \
                      older than the one that wrote this mark refuses it: finish it with this \
                      build or a later one. Where it cannot finish, replace it with another \
                      archive: tadoru restore <archive> --replace-unfinished, first without --yes.";

/// What a refusal says of a mark of the fourth form that does not read, with the way on.
pub(super) const DAMAGED: &str = "Nothing was replaced. Keep the server stopped. Put back a copy of \
                                  the mark if you have one. Else keep the state root as it is, \
                                  make a separate empty directory, and restore an archive into it \
                                  with tadoru restore <archive> --state-dir <that directory>, \
                                  first without --yes, with its own --config-dir where the config \
                                  root here must stay.";

/// The refusal of a mark of the fourth form at `shown` that does not read for `why`.
fn damaged(shown: &Path, why: &str) -> StoreError {
    StoreError::failed(
        "reading the mark a restore left",
        &Message(format!(
            "{} does not read: {why}. {DAMAGED}",
            shown.display()
        )),
    )
}

/// Whether `value` is a value of the node line that [`super::node_witness::line`] writes.
fn known_node(value: &str) -> bool {
    match value {
        "first start" | "unknown" => true,
        _ => value
            .strip_prefix("since ")
            .is_some_and(|at| at.parse::<i64>().is_ok()),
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
                // A list that a run read is a whole list of the form of the old file, never empty:
                // `given up` is the one way to say that no list is there.
                super::kept_list::framed(&list).ok()?;
                Some(Self::By {
                    compared: compared.to_owned(),
                    list,
                })
            }
        }
    }
}

/// Whether `text` is a fingerprint: 64 lowercase hex.
pub(super) fn is_fingerprint(text: &str) -> bool {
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

/// The hint of line 5 from its text after [`ARCHIVE`]: `Some(None)` for `absent`, and `None` where
/// the line does not read, also for a path that the writer cannot make: one that is not absolute,
/// that is longer than [`PATH_MOST_BYTES`], or that holds a NUL.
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
    if bytes.len() > PATH_MOST_BYTES || bytes.contains(&0) {
        return None;
    }
    let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
    path.is_absolute().then_some(Some(path))
}

/// The path of `archive` for a person, with each control character escaped, so the line is one
/// line and the reader can check it whole, and cut to its first [`PATH_MOST_BYTES`] bytes on the
/// boundary of a character, with `...` where it was cut.
fn shown_archive(archive: &Path) -> String {
    let mut shown = String::new();
    for letter in archive.display().to_string().chars() {
        match letter.is_control() {
            true => shown.extend(letter.escape_default()),
            false => shown.push(letter),
        }
    }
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
/// third holds the node mark of the first preflight, and the fourth the pointer of the node from
/// before the restore, which a run again takes from `node`.
pub fn mark_unfinished(
    root: &PinnedRoot,
    archive: &Path,
    manifest: &Manifest,
    sealed: &[PathBuf],
    node: impl Into<super::MarkedNode>,
) -> Result<(), StoreError> {
    let node = node.into();
    let sealed: Vec<String> = sealed
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let text = format!(
        "{}\n{SEALED}{}\n{}\n{}\nA restore of {} started and did not finish.\nRun the same \
         archive again to finish it, with the passphrase file of the first run where it had one. \
         This server will not serve until it is gone.\n",
        fingerprint(manifest),
        serde_json::to_string(&sealed).unwrap_or_default(),
        super::node_witness::line(node.mark),
        pointer_line(node.pointer),
        archive.display()
    );
    written(root, &text)
}

/// [`mark_unfinished`] in the fourth form, which holds `list`, the list of the redactions of this
/// node, and the bytes of the absolute path of `archive`, or `absent` where that path is longer than
/// 4,096 bytes. A build before the fourth form refuses it as the mark of another archive, before it
/// reads or writes a list. A build of the fourth form that does not know the line of the pointer
/// refuses it as a mark that does not read. The build that wrote the mark, or a later one, finishes
/// the restore.
///
/// # Errors
///
/// Where the text of the mark would pass [`MOST_BYTES`], with nothing written, and the errors of
/// the write.
pub fn mark_unfinished_holding(
    root: &PinnedRoot,
    archive: &Path,
    (manifest, sealed): (&Manifest, &[PathBuf]),
    node: impl Into<super::MarkedNode>,
    list: &MarkList,
) -> Result<(), StoreError> {
    let node = node.into();
    let sealed: Vec<String> = sealed
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let text = format!(
        "{TAG}{}\n{SEALED}{}\n{}\n{}\n{}\n{}\nA restore of {} started and did not finish.\n{ADVICE}\n",
        fingerprint(manifest),
        serde_json::to_string(&sealed).unwrap_or_default(),
        super::node_witness::line(node.mark),
        pointer_line(node.pointer),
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
    super::hooks::stops::abort_at("mark:partial");
    rustix::fs::renameat(
        root.handle(),
        partial.as_os_str(),
        root.handle(),
        UNFINISHED,
    )
    .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    super::hooks::stops::abort_at("mark:renamed");
    super::kept_list::before_the_sync(root)
        .and_then(|()| file_io::sync::full(root.handle()))
        .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    super::kept_list::reached("the mark synced");
    super::hooks::stops::abort_at("mark:synced");
    Ok(())
}

/// Remove a temporary of the mark, `restore-unfinished.partial`, that a run left where it stopped
/// before its rename, and sync the root where one went. The mark and the lists stay. It holds the
/// list of the redactions and the path of an archive, and its room counts against a run again, so a
/// restore removes it before its checks of room, under its claim, and a start removes it too.
/// Whether one stood.
///
/// # Errors
///
/// Where the removal or the sync fails.
pub fn partial_removed(root: &PinnedRoot) -> Result<bool, StoreError> {
    let partial = Path::new(UNFINISHED).with_extension("partial");
    let shown = root.path().join(&partial);
    match rustix::fs::unlinkat(
        root.handle(),
        partial.as_os_str(),
        rustix::fs::AtFlags::empty(),
    ) {
        Ok(()) => {}
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(error) => return Err(failed_at("removing a leftover mark", &shown, error)),
    }
    file_io::sync::full(root.handle())
        .map_err(|error| failed_at("removing a leftover mark", &shown, error))?;
    Ok(true)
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
    match Mark::read(root)? {
        Some(mark) => mark.allows(root, manifest, sealed),
        None => Ok(()),
    }
}

impl Mark {
    /// [`mark_allows`] with this mark, read already, of the state root `root`.
    ///
    /// # Errors
    ///
    /// As [`mark_allows`].
    pub fn allows(
        &self,
        root: &PinnedRoot,
        manifest: &Manifest,
        sealed: &[PathBuf],
    ) -> Result<(), StoreError> {
        let shown = unfinished_path(root.path());
        let mark = self;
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
            let way_out = format!(
                "{way_out}. Where that passphrase is lost, replace this restore with another \
                 archive: tadoru restore <archive> --replace-unfinished, first without --yes"
            );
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
             first, with the archive it names in {}, or, where it cannot finish, replace it with \
             this archive: run this again with --replace-unfinished, first without --yes",
                shown.display()
            )),
        ))
    }
}
