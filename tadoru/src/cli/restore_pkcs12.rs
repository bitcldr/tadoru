//! The check of a restore that it does not replace the only password that opens the PKCS #12 file
//! of the restored revision. A restore with the passphrase puts back the secrets of the archive, so
//! an older archive can put back an older `tls_pkcs12_password` beside a PKCS #12 file that changed
//! since, and the next start stops. Before its mark, the restore reads the file that the next start
//! reads, as the restore leaves it, and tries the password of the archive and the password here on
//! the same bytes. It refuses where only the password here opens that file. Where the check cannot
//! tell what the next start reads, and a password here is at stake, it asks for
//! `--replace-pkcs12-password`. It also refuses every proven mismatch of that file and the password
//! that the restore leaves, a kept one or an empty one included, because the next start then
//! stops: `--restore-needs-pkcs12-password` lets the run go on, and its words say that the start
//! stops until the password is set.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use front::certificates::{FileFault, FileRead, Tried, pkcs12_tried};
use front::secrets::{Held, PlacedRead};
use state::backup::{Left, PinnedRoot, Root, Setup, Staged, Why};
use tadoru_core::{NodeSecret, SecretFault};

/// Whether the restore replaces the password here where the check asks for consent, as
/// `--replace-pkcs12-password` says, and whether it goes on where the password that it leaves is
/// proven not to open the restored file, as `--restore-needs-pkcs12-password` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pkcs12Password {
    Keep,
    Replace,
    /// The node needs its password set before it starts.
    Repair,
    ReplaceAndRepair,
}

impl Pkcs12Password {
    /// The answer of the two flags.
    pub(crate) fn of(replace: bool, repair: bool) -> Self {
        match (replace, repair) {
            (false, false) => Self::Keep,
            (true, false) => Self::Replace,
            (false, true) => Self::Repair,
            (true, true) => Self::ReplaceAndRepair,
        }
    }

    fn replaces(self) -> bool {
        matches!(self, Self::Replace | Self::ReplaceAndRepair)
    }

    fn repairs(self) -> bool {
        matches!(self, Self::Repair | Self::ReplaceAndRepair)
    }
}

/// The most links that the walk of the path follows: the lower of the bounds of Linux and macOS.
const MOST_LINKS: usize = 32;

/// The bit of a directory that folds case of its own on Linux, `FS_CASEFOLD_FL`.
#[cfg(target_os = "linux")]
const CASEFOLD: u32 = 0x4000_0000;

/// What a run reads for the check.
pub(super) struct Pkcs12Checked<'a> {
    pub(super) staged: &'a Staged,
    pub(super) pinned: &'a PinnedRoot,
    pub(super) config_root: &'a Path,
    pub(super) setup: &'a Setup,
}

/// How bad what the check found is. The worst over the files decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank {
    Nothing,
    Line,
    Consent,
    /// A consent where the password of the archive was tried and does not open the file: a proven
    /// mismatch too, so the run needs `--restore-needs-pkcs12-password` as well.
    ConsentAndRepair,
    Refused,
    /// The password that the restore leaves is proven not to open the file, so the next start
    /// stops. Only `--restore-needs-pkcs12-password` lets the run go on. A refusal is such a
    /// mismatch too, as the password of the archive does not open the file.
    Repair,
}

/// What one password did to one file, for the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Try {
    Accepted,
    Refused,
    Malformed,
    /// The password does not read.
    Unreadable,
    /// What the restore leaves of the password cannot be told.
    Unknown,
}

/// The row of the rule for a file that reads, the first that fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Row {
    /// The password of the archive opens it.
    Opens,
    /// Only the password here opens it.
    OnlyHere,
    /// What the restore leaves of the password cannot be told.
    CannotTell,
    /// The password here does not read.
    HereUnreadable,
    /// Neither password opens it.
    Neither,
}

/// The row of a file that reads, by the try of the password that the restore leaves, `r`, and of
/// the password here, `l`.
pub(super) fn row(r: Try, l: Try) -> Row {
    match (r, l) {
        (Try::Accepted, _) => Row::Opens,
        (Try::Refused | Try::Malformed | Try::Unreadable, Try::Accepted) => Row::OnlyHere,
        (Try::Unknown, _) => Row::CannotTell,
        (_, Try::Unreadable) => Row::HereUnreadable,
        _ => Row::Neither,
    }
}

impl Row {
    /// The rank of the row, where `stake` says that a password is set here, or does not read.
    pub(super) fn rank(self, stake: bool) -> Rank {
        match (self, stake) {
            (Self::Opens, _) => Rank::Nothing,
            (Self::OnlyHere, true) => Rank::Refused,
            (Self::OnlyHere, false) | (Self::Neither, _) => Rank::Repair,
            (Self::CannotTell | Self::HereUnreadable, true) => Rank::Consent,
            _ => Rank::Line,
        }
    }
}

/// Why the check cannot tell what the next start reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cannot {
    Links,
    Unread,
    Process,
    OtherPath,
    Moves,
    /// Read from the flags of a directory, which the check does on Linux alone.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code))]
    FoldsCase,
    NormalForms,
    SideEffect,
    NotAFile,
    Skipped,
    Directories(SecretFault),
}

impl Cannot {
    fn said(self) -> String {
        match self {
            Self::Links => String::from("its path passes more than 32 links, or a loop"),
            Self::Unread => String::from("a part of its path does not read"),
            Self::Process => String::from(
                "its path depends on the process that reads it, as /proc and /dev/fd do",
            ),
            Self::OtherPath => String::from(
                "a directory of a root is reached by another path, as a bind mount does",
            ),
            Self::Moves => {
                String::from("a link or `..` lies inside a root, which the restore can change")
            }
            Self::FoldsCase => String::from("a directory on its way folds case"),
            Self::NormalForms => {
                String::from("the volume of its root can take a name outside ASCII for another")
            }
            Self::SideEffect => {
                String::from("a step of the restore writes, moves or deletes that name")
            }
            Self::NotAFile => {
                String::from("a link, or an entry that is no file, stands on its way")
            }
            Self::Skipped => String::from(
                "the walk of the config root skips the name, so the restore leaves whatever is there",
            ),
            Self::Directories(fault) => format!(
                "the directories of the secrets, as the restore leaves them, fail a start: {fault}"
            ),
        }
    }
}

impl From<Why> for Cannot {
    fn from(why: Why) -> Self {
        match why {
            Why::SideEffect => Self::SideEffect,
            Why::NotAFile => Self::NotAFile,
            Why::Unread => Self::Unread,
        }
    }
}

/// Where the walk of the path ends, as the next start resolves it after the restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Walked {
    /// A path outside both roots, with no link on it.
    Outside(PathBuf),
    InState(PathBuf),
    InConfig(PathBuf),
    /// A part outside both roots is missing, and the restore makes nothing there.
    Missing,
    Unknown(Cannot),
}

/// The state root and the config root as the walk knows them, the state root first.
pub(super) type Identities = [RootId; 2];

/// A root as the walk knows it: the device and the inode of its directory, and on Linux the ID of
/// the mount that holds the directory where the restore opened it. The same directory in another
/// mount is a view of the root by another path, as a bind mount of the whole root gives, and can
/// show mounts below it that the view of the restore lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RootId {
    device: u64,
    inode: u64,
    #[cfg(target_os = "linux")]
    mount: u64,
}

impl RootId {
    /// The root opened as `directory`.
    pub(super) fn of(directory: std::os::fd::BorrowedFd<'_>) -> std::io::Result<Self> {
        let found = rustix::fs::fstat(directory)?;
        #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
        Ok(Self {
            device: found.st_dev as u64,
            inode: found.st_ino as u64,
            #[cfg(target_os = "linux")]
            mount: mount_id(directory, Path::new(""), rustix::fs::AtFlags::EMPTY_PATH)?,
        })
    }

    /// The root at `path`, its links followed.
    pub(super) fn at(path: &Path) -> std::io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        let opened = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Self::of(std::os::fd::AsFd::as_fd(&opened))
    }

    /// Whether the directory at the real path `real`, read as `found` with no link followed, is
    /// this directory: `Some(true)` in the mount of the root, `Some(false)` in another mount, and
    /// `None` where it is another directory.
    fn is(&self, real: &Path, found: &std::fs::Metadata) -> std::io::Result<Option<bool>> {
        if (found.dev(), found.ino()) != (self.device, self.inode) {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        let same =
            mount_id(rustix::fs::CWD, real, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)? == self.mount;
        #[cfg(not(target_os = "linux"))]
        let same = {
            let _ = real;
            true
        };
        Ok(Some(same))
    }
}

/// The ID of the mount of `path` from `at`, by `statx`.
#[cfg(target_os = "linux")]
fn mount_id(
    at: std::os::fd::BorrowedFd<'_>,
    path: &Path,
    flags: rustix::fs::AtFlags,
) -> std::io::Result<u64> {
    let found = rustix::fs::statx(at, path, flags, rustix::fs::StatxFlags::MNT_ID)?;
    match found.stx_mask & rustix::fs::StatxFlags::MNT_ID.bits() != 0 {
        true => Ok(found.stx_mnt_id),
        false => Err(std::io::Error::other("the kernel gives no mount ID")),
    }
}

/// Whether the directory at the real path `real` lies on a procfs, wherever it is mounted: its
/// names and links give what the process that reads them holds, as `/proc` does.
fn on_procfs(real: &Path) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags};
        let opened = rustix::fs::open(
            real,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(rustix::fs::fstatfs(&opened)?.f_type == rustix::fs::PROC_SUPER_MAGIC)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = real;
        Ok(false)
    }
}

/// Resolve `file` one part at a time from `/`, as the kernel resolves it, up to the first
/// directory that is a root: the restore changes nothing outside the roots, so the parts there are
/// read as they are now. The parts inside a root go to the rules of that root. A directory on a
/// procfs, wherever it is mounted, depends on the process that reads it, and so does a root seen
/// in another mount than the one that the restore holds.
pub(super) fn walked(file: &Path, roots: &Identities, setup: &Setup) -> Walked {
    if !file.is_absolute() {
        return Walked::Unknown(Cannot::Process);
    }
    let mut rest = parts(file);
    let mut real = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = rest.pop_front() {
        if part == ".." {
            real.pop();
            continue;
        }
        let next = real.join(&part);
        if by_process(&next) {
            return Walked::Unknown(Cannot::Process);
        }
        let found = match std::fs::symlink_metadata(&next) {
            Ok(found) => found,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Walked::Missing,
            Err(_) => return Walked::Unknown(Cannot::Unread),
        };
        if found.file_type().is_symlink() {
            links += 1;
            let Ok(target) = std::fs::read_link(&next) else {
                return Walked::Unknown(Cannot::Unread);
            };
            if links > MOST_LINKS {
                return Walked::Unknown(Cannot::Links);
            }
            if target.is_absolute() {
                real = PathBuf::from("/");
            }
            for part in parts(&target).into_iter().rev() {
                rest.push_front(part);
            }
            continue;
        }
        if !found.is_dir() {
            return Walked::Outside(rest.iter().fold(next, |path, part| path.join(part)));
        }
        real = next;
        match on_procfs(&real) {
            Ok(false) => {}
            Ok(true) => return Walked::Unknown(Cannot::Process),
            Err(_) => return Walked::Unknown(Cannot::Unread),
        }
        for (root, at) in [Root::State, Root::Config].into_iter().zip(roots) {
            match at.is(&real, &found) {
                Ok(None) => {}
                Ok(Some(true)) => return inside(root, rest),
                Ok(Some(false)) => return Walked::Unknown(Cannot::OtherPath),
                Err(_) => return Walked::Unknown(Cannot::Unread),
            }
        }
        match setup.inside_a_root(&real) {
            Ok(None) => {}
            Ok(Some(_)) => return Walked::Unknown(Cannot::OtherPath),
            Err(_) => return Walked::Unknown(Cannot::Unread),
        }
    }
    Walked::Outside(real)
}

/// The parts of `path`, with `..` as it is and `.` left out.
fn parts(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

/// Whether a path depends on the process that reads it: each path under `/proc`, and the names of
/// `/dev` that give the descriptors of the reader.
fn by_process(path: &Path) -> bool {
    path.starts_with("/proc")
        || ["/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr"]
            .iter()
            .any(|named| path.starts_with(named))
}

/// The rest of a path inside `root`: plain names alone, since the restore can change a link or a
/// directory that a `..` leaves.
fn inside(root: Root, rest: VecDeque<OsString>) -> Walked {
    if rest.iter().any(|part| part == "..") {
        return Walked::Unknown(Cannot::Moves);
    }
    let relative: PathBuf = rest.iter().collect();
    match root {
        Root::State => Walked::InState(relative),
        Root::Config => Walked::InConfig(relative),
    }
}

/// Which file a candidate is, for the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// The file there now, which the restore leaves.
    Now,
    /// The file of the archive that the restore puts there.
    Archive,
    /// The file of the config root there now, which stays where the projection stops first.
    ConfigNow,
    /// The file that the projection of the restored configuration writes there.
    Projected,
}

/// A file that the next start can read at the path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Candidate {
    /// The file at `path`, judged with the mode `placed` of a placement where it has one.
    File {
        path: PathBuf,
        placed: Option<u32>,
        what: What,
    },
    /// No file is there, and the restore puts none there.
    Absent,
    /// The restore deletes the file at `path`, or can (`certain` false).
    Deleted {
        path: PathBuf,
        certain: bool,
    },
    Unknown(Cannot),
}

/// What the restore leaves of the password, or why it cannot be told.
enum Password {
    /// The restore leaves the file of the password as it is.
    Stays,
    Read(Held),
    Unknown(Cannot),
}

/// The relative path of the password in the state root.
fn password_path() -> PathBuf {
    Path::new("secrets")
        .join("node")
        .join(NodeSecret::TlsPkcs12Password.name())
}

/// What the check found: each reason with its rank, the worst first.
pub(super) struct Found {
    reasons: Vec<(Rank, String)>,
    file: Option<PathBuf>,
}

/// The PKCS #12 file that the restored revision names, from the `node.toml` of its generation in
/// the stage. Only a `node.toml` that is not there names none.
pub(super) fn restored_file(staged: &Staged) -> Result<Option<PathBuf>, String> {
    let node = staged
        .directory
        .path()
        .join("state/generations")
        .join(staged.manifest.revision.value().to_string())
        .join("node.toml");
    node_named(&node)
}

/// The PKCS #12 file that the `node.toml` at `node` names: none where no file is there, and a
/// refusal where it does not read.
pub(super) fn node_named(node: &Path) -> Result<Option<PathBuf>, String> {
    match std::fs::symlink_metadata(node) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "the node.toml of the restored revision does not read: {error}. Nothing was \
                 replaced"
            ));
        }
    }
    let read = settings::Node::read_regular(node).map_err(|error| {
        format!(
            "the node.toml of the restored revision does not read: {error}. Nothing was replaced"
        )
    })?;
    Ok(read.tls_pkcs12_file().map(Path::to_path_buf))
}

/// A path with every byte as it is, escaped for a line.
fn shown(path: &Path) -> String {
    path.display().to_string().escape_debug().to_string()
}

/// Whether a path holds a byte of 0x80 or more.
fn outside_ascii(path: &Path) -> bool {
    !path.as_os_str().as_bytes().is_ascii()
}

/// A second handle of the pinned state root.
fn root_handle(pinned: &PinnedRoot) -> Result<OwnedFd, String> {
    pinned.descriptor().try_clone_to_owned().map_err(|error| {
        format!("the state root does not open again: {error}. Nothing was replaced")
    })
}

/// Run the check over what `checked` reads: the PKCS #12 file of the restored revision, what the
/// restore leaves of the password, and the password here.
pub(super) fn found(checked: &Pkcs12Checked<'_>) -> Result<Found, String> {
    let file = restored_file(checked.staged)?;
    let here =
        front::secrets::Files::at(root_handle(checked.pinned)?).read(NodeSecret::TlsPkcs12Password);
    // A password of the archive equal to the password here leaves the same password, as one that
    // stays does.
    let left = match left_password(checked)? {
        Password::Read(restored) if same(&restored, &here) => Password::Stays,
        left => left,
    };
    let stake = matches!(here, Held::Set { .. } | Held::Unreadable(_));
    let shown_file = file.as_deref().map(shown).unwrap_or_default();
    // The password stays, set or not. A file that the next start reads and that the password here
    // does not open is a proven mismatch: the start stops. A file that the restore changes and
    // that does not read gives a line.
    if let Password::Stays = left {
        let Some(path) = file.as_deref() else {
            return Ok(finished(Vec::new(), file));
        };
        let candidates = candidates(checked, path);
        let sealed = checked.staged.sealed.contains(&password_path());
        let reasons: Vec<(Rank, String)> = candidates
            .iter()
            .filter_map(
                |candidate| match kept_reason(candidate, &here, &shown_file, sealed) {
                    Some(reason) => Some((Rank::Repair, reason)),
                    None => {
                        changed_line(candidate, &here, &shown_file).map(|line| (Rank::Line, line))
                    }
                },
            )
            .collect();
        return Ok(finished(reasons, file));
    }
    let Some(path) = file.as_deref() else {
        let reasons = match stake {
            true => vec![(
                Rank::Line,
                String::from(
                    "the restored revision names no PKCS #12 file, so no file was checked, and \
                     the restore replaces the password tls_pkcs12_password here",
                ),
            )],
            false => Vec::new(),
        };
        return Ok(finished(reasons, file));
    };
    let reasons = candidates(checked, path)
        .iter()
        .map(|candidate| judged(candidate, (&left, &here), stake, &shown_file))
        .filter(|(rank, _)| *rank != Rank::Nothing)
        .collect();
    Ok(finished(reasons, file))
}

/// The reasons, the worst first.
fn finished(mut reasons: Vec<(Rank, String)>, file: Option<PathBuf>) -> Found {
    reasons.sort_by_key(|one| std::cmp::Reverse(one.0));
    reasons.dedup();
    Found { reasons, file }
}

/// Whether two reads of the password hold the same value, or are both unset.
fn same(one: &Held, other: &Held) -> bool {
    match (one, other) {
        (Held::Unset, Held::Unset) => true,
        (Held::Set { value: one, .. }, Held::Set { value: other, .. }) => one == other,
        _ => false,
    }
}

/// What the restore leaves at the path of the password.
fn left_password(checked: &Pkcs12Checked<'_>) -> Result<Password, String> {
    let relative = password_path();
    let manifest = &checked.staged.manifest;
    if checked.setup.folds_normal_forms(Root::State)
        && manifest
            .entries
            .iter()
            .any(|entry| entry.path.starts_with("secrets") && outside_ascii(&entry.path))
    {
        return Ok(Password::Unknown(Cannot::NormalForms));
    }
    let root = checked.pinned.path();
    for directory in [root.join("secrets"), root.join("secrets/node")] {
        if let Some(cannot) = folds_case(&directory) {
            return Ok(Password::Unknown(cannot));
        }
    }
    let root_handle = root_handle(checked.pinned)?;
    Ok(
        match state::backup::left_at(checked.staged, checked.pinned, &relative) {
            Left::Stays => Password::Stays,
            Left::Placed { staged, mode } => {
                match front::secrets::read_placed(
                    &root_handle,
                    &staged,
                    mode,
                    NodeSecret::TlsPkcs12Password,
                ) {
                    PlacedRead::Held(held) => Password::Read(held),
                    PlacedRead::Directory(fault) => Password::Unknown(Cannot::Directories(fault)),
                }
            }
            Left::Removed => Password::Read(Held::Unset),
            Left::Unknown(why) => Password::Unknown(why.into()),
        },
    )
}

/// `Some` where the directory at `directory` folds case of its own, or its flags do not read. A
/// directory that is not there, or is no directory, folds nothing.
fn folds_case(directory: &Path) -> Option<Cannot> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags};
        use rustix::io::Errno;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let opened = match rustix::fs::open(directory, flags, Mode::empty()) {
            Ok(opened) => opened,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return None,
            Err(_) => return Some(Cannot::Unread),
        };
        match rustix::fs::ioctl_getflags(&opened) {
            Ok(found) if found.bits() & CASEFOLD != 0 => Some(Cannot::FoldsCase),
            Ok(_) | Err(Errno::NOTTY | Errno::OPNOTSUPP) => None,
            Err(_) => Some(Cannot::Unread),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = directory;
        None
    }
}

/// The first directory of `relative` below `root`, the root included, that folds case.
fn folds_case_on_the_way(root: &Path, relative: &Path) -> Option<Cannot> {
    let mut at = root.to_path_buf();
    if let Some(cannot) = folds_case(&at) {
        return Some(cannot);
    }
    for part in relative.parent().into_iter().flat_map(Path::components) {
        at.push(part);
        if let Some(cannot) = folds_case(&at) {
            return Some(cannot);
        }
    }
    None
}

/// The files that the next start can read at `file`.
fn candidates(checked: &Pkcs12Checked<'_>, file: &Path) -> Vec<Candidate> {
    let (Ok(state), Ok(config)) = (
        RootId::of(checked.pinned.descriptor()),
        RootId::at(checked.config_root),
    ) else {
        return vec![Candidate::Unknown(Cannot::Unread)];
    };
    match walked(file, &[state, config], checked.setup) {
        Walked::Outside(path) => vec![Candidate::File {
            path,
            placed: None,
            what: What::Now,
        }],
        Walked::Missing => vec![Candidate::Absent],
        Walked::Unknown(cannot) => vec![Candidate::Unknown(cannot)],
        Walked::InState(relative) => vec![in_state(checked, &relative)],
        Walked::InConfig(relative) => in_config(checked, &relative),
    }
}

/// The file that the restore leaves at `relative` in the state root.
fn in_state(checked: &Pkcs12Checked<'_>, relative: &Path) -> Candidate {
    let staged = checked.staged;
    let mut parts = relative.components();
    // A restore deletes the copies of the secondary zones in the directory of each zone.
    if parts
        .next()
        .is_some_and(|first| first.as_os_str() == zone_store::zones::DIR)
        && parts.count() >= 2
    {
        return Candidate::Unknown(Cannot::SideEffect);
    }
    if checked.setup.folds_normal_forms(Root::State)
        && (outside_ascii(relative)
            || staged
                .manifest
                .entries
                .iter()
                .any(|entry| outside_ascii(&entry.path)))
    {
        return Candidate::Unknown(Cannot::NormalForms);
    }
    let root = checked.pinned.path();
    if let Some(cannot) = folds_case_on_the_way(root, relative) {
        return Candidate::Unknown(cannot);
    }
    match state::backup::left_at(staged, checked.pinned, relative) {
        Left::Stays => Candidate::File {
            path: root.join(relative),
            placed: None,
            what: What::Now,
        },
        // The placement refuses a link, or an entry that is neither a file nor a directory, at the
        // name or on the way, after the mark and the sweep: the staged file is not what the next
        // start reads then.
        Left::Placed { staged, mode } => match placeable(checked.pinned, relative) {
            Ok(()) => Candidate::File {
                path: staged,
                placed: Some(mode),
                what: What::Archive,
            },
            Err(cannot) => Candidate::Unknown(cannot),
        },
        Left::Removed => Candidate::Deleted {
            path: root.join(relative),
            certain: true,
        },
        Left::Unknown(why) => Candidate::Unknown(why.into()),
    }
}

/// Whether the restore can place a file at `relative` in the pinned state root: each part on the
/// way is a directory or missing, and the entry at the name a regular file or missing, each read
/// through directories opened from the handle of the root with no link followed.
fn placeable(pinned: &PinnedRoot, relative: &Path) -> Result<(), Cannot> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut opened = rustix::fs::openat(pinned.descriptor(), ".", flags, Mode::empty())
        .map_err(|_| Cannot::Unread)?;
    let parts: Vec<_> = relative.components().collect();
    let Some((last, way)) = parts.split_last() else {
        return Err(Cannot::NotAFile);
    };
    for part in way {
        opened = match rustix::fs::openat(&opened, part.as_os_str(), flags, Mode::empty()) {
            Ok(next) => next,
            Err(Errno::NOENT) => return Ok(()),
            Err(Errno::NOTDIR | Errno::LOOP) => return Err(Cannot::NotAFile),
            Err(_) => return Err(Cannot::Unread),
        };
    }
    match rustix::fs::statat(&opened, last.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(found) if FileType::from_raw_mode(found.st_mode) == FileType::RegularFile => Ok(()),
        Ok(_) => Err(Cannot::NotAFile),
        Err(Errno::NOENT) => Ok(()),
        Err(_) => Err(Cannot::Unread),
    }
}

/// The most bytes of a file of the config root that the check compares with the file of the
/// generation: those of a PKCS #12 file that a start reads.
const MOST_COMPARED: u64 = 64 * 1024;

/// Whether the files at `one` and `other` hold the same bytes. Each must be a regular file of at
/// most 64 KiB, opened with no link followed and with no wait on a pipe, and read whole. Any other
/// entry, or a read that fails, is not the same: two reads that fail never count as equal.
pub(super) fn same_bytes(one: &Path, other: &Path) -> bool {
    match (small_file(one), small_file(other)) {
        (Some(one), Some(other)) => *one == *other,
        _ => false,
    }
}

/// The bytes of the regular file at `path` of at most [`MOST_COMPARED`] bytes, in a buffer that is
/// wiped when it drops.
fn small_file(path: &Path) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read as _;
    let (opened, found) = front::certificates::regular_open(
        path,
        front::certificates::Follow::NoLink,
        front::certificates::Pinning::Required,
    )
    .ok()?;
    if found.len() > MOST_COMPARED {
        return None;
    }
    // Room for the whole read up front, so no copy of the bytes is left behind by a growth.
    let mut bytes =
        zeroize::Zeroizing::new(Vec::with_capacity(usize::try_from(MOST_COMPARED + 1).ok()?));
    opened
        .take(MOST_COMPARED + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (u64::try_from(bytes.len()).ok()? <= MOST_COMPARED).then_some(bytes)
}

/// The files that the restore can leave at `relative` in the config root: the file there now, as a
/// projection that stops before it leaves it, and the file that the projection leaves.
fn in_config(checked: &Pkcs12Checked<'_>, relative: &Path) -> Vec<Candidate> {
    let root = checked.config_root;
    if config::check_file_name(relative, root).is_err() {
        return vec![Candidate::Unknown(Cannot::Skipped)];
    }
    let generation = checked
        .staged
        .directory
        .path()
        .join("state/generations")
        .join(checked.staged.manifest.revision.value().to_string());
    if checked.setup.folds_normal_forms(Root::Config)
        && (outside_ascii(relative) || names_outside_ascii(&generation))
    {
        return vec![Candidate::Unknown(Cannot::NormalForms)];
    }
    let mut at = root.to_path_buf();
    for part in relative.components() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(found) if found.file_type().is_symlink() => {
                return vec![Candidate::Unknown(Cannot::Moves)];
            }
            Ok(found) if found.is_dir() => {}
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return vec![Candidate::Unknown(Cannot::Unread)],
        }
    }
    if let Some(cannot) = folds_case_on_the_way(root, relative) {
        return vec![Candidate::Unknown(cannot)];
    }
    let here = root.join(relative);
    let now = std::fs::symlink_metadata(&here).ok();
    let carried = generation.join(relative);
    match (std::fs::symlink_metadata(&carried).ok(), now) {
        (Some(_), Some(now)) => match same_bytes(&carried, &here) {
            true => vec![Candidate::File {
                path: here,
                placed: None,
                what: What::Now,
            }],
            false => vec![
                Candidate::File {
                    path: here,
                    placed: None,
                    what: What::ConfigNow,
                },
                Candidate::File {
                    path: carried,
                    placed: Some(zone_store::CONFIG_FILE_MODE & now.mode() & 0o777),
                    what: What::Projected,
                },
            ],
        },
        (Some(_), None) => vec![
            Candidate::Absent,
            Candidate::File {
                path: carried,
                placed: Some(zone_store::CONFIG_FILE_MODE),
                what: What::Projected,
            },
        ],
        (None, Some(_)) => vec![
            Candidate::File {
                path: here.clone(),
                placed: None,
                what: What::ConfigNow,
            },
            Candidate::Deleted {
                path: here,
                certain: false,
            },
        ],
        (None, None) => vec![Candidate::Absent],
    }
}

/// Whether a name under `directory` holds a byte of 0x80 or more, or the directory does not read.
fn names_outside_ascii(directory: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return true;
    };
    entries.into_iter().any(|entry| {
        let Ok(entry) = entry else {
            return true;
        };
        outside_ascii(Path::new(&entry.file_name()))
            || entry
                .file_type()
                .is_ok_and(|kind| kind.is_dir() && names_outside_ascii(&entry.path()))
    })
}

/// The try of the password that the restore leaves, and of the password here.
fn tries(read: [Tried; 2], left: &Password) -> (Try, Try) {
    let of = |tried: Tried| match tried {
        Tried::Accepted => Try::Accepted,
        Tried::Refused => Try::Refused,
        Tried::Malformed => Try::Malformed,
        Tried::NotTried => Try::Unreadable,
    };
    let [restored, now] = read;
    let restored = match left {
        Password::Unknown(_) => Try::Unknown,
        Password::Stays | Password::Read(_) => of(restored),
    };
    (restored, of(now))
}

/// The two passwords tried on a file: the one that the restore leaves, or an unreadable one where
/// it cannot be told, and the one here.
fn read_with(
    path: &Path,
    placed: Option<u32>,
    (left, here): (&Password, &Held),
    unknown: &Held,
) -> FileRead {
    let restored = match left {
        Password::Read(held) => held,
        Password::Stays => here,
        Password::Unknown(_) => unknown,
    };
    pkcs12_tried(path, placed, [restored, here])
}

/// The words of one result of a try, with the fault of a password that does not read or the
/// reason of one that cannot be told.
fn try_said(tried: Try, fault: Option<SecretFault>, cannot: Option<Cannot>) -> String {
    match (tried, fault, cannot) {
        (Try::Accepted, ..) => String::from("opens it"),
        (Try::Refused, ..) => String::from("does not open it"),
        (Try::Malformed, ..) => {
            String::from("meets a file that does not open for a cause other than a password")
        }
        (Try::Unreadable, Some(fault), _) => format!("does not read ({fault})"),
        (Try::Unreadable, None, _) => String::from("does not read"),
        (Try::Unknown, _, Some(cannot)) => format!("cannot be told ({})", cannot.said()),
        (Try::Unknown, _, None) => String::from("cannot be told"),
    }
}

/// The words of the try of the password that the restore leaves.
fn restored_said(tried: Try, left: &Password) -> String {
    match left {
        Password::Read(Held::Unreadable(fault)) => try_said(tried, Some(*fault), None),
        Password::Unknown(cannot) => try_said(tried, None, Some(*cannot)),
        _ => try_said(tried, None, None),
    }
}

/// The words of the try of the password here.
fn here_said(tried: Try, here: &Held) -> String {
    match here {
        Held::Unreadable(fault) => try_said(tried, Some(*fault), None),
        _ => try_said(tried, None, None),
    }
}

/// The words of a fault of the file.
fn fault_said(fault: FileFault) -> &'static str {
    match fault {
        FileFault::NotAFile => "it is not a regular file",
        FileFault::Owner => "its owner is not the user that runs the server, or root",
        FileFault::Mode => "its mode gives it to other users, or a write to its group",
        FileFault::TooLarge => "it is larger than 64 KiB",
        FileFault::Unread => "it does not read",
    }
}

/// The words of a candidate.
fn what_said(what: What) -> &'static str {
    match what {
        What::Now => "the file there now, which the restore leaves",
        What::Archive => "the file of the archive, which the restore puts there",
        What::ConfigNow => "the file there now in the config root",
        What::Projected => {
            "the file that the projection of the restored configuration writes there"
        }
    }
}

/// The line of a candidate that the restore changes, where the password stays and does not open
/// it.
fn changed_line(candidate: &Candidate, here: &Held, file: &str) -> Option<String> {
    match candidate {
        Candidate::File {
            path,
            placed,
            what: what @ (What::Archive | What::Projected),
        } => {
            if matches!(here, Held::Unreadable(_)) {
                return None;
            }
            match pkcs12_tried(path, *placed, [here, here]) {
                FileRead::Read { .. } => None,
                _ => Some(format!(
                    "the restore puts {} at the PKCS #12 file {file}, and the password here does \
                     not open it",
                    what_said(*what)
                )),
            }
        }
        Candidate::Deleted { certain, .. } => Some(format!(
            "the restore {} the PKCS #12 file {file}, which the archive does not carry",
            match certain {
                true => "deletes",
                false => "can delete",
            }
        )),
        _ => None,
    }
}

/// The reason of a candidate that reads, where the restore keeps the password here and it does
/// not open the candidate.
fn kept_reason(candidate: &Candidate, here: &Held, file: &str, sealed: bool) -> Option<String> {
    let Candidate::File { path, placed, what } = candidate else {
        return None;
    };
    let FileRead::Read {
        tries: [_, Tried::Refused | Tried::Malformed],
    } = pkcs12_tried(path, *placed, [here, here])
    else {
        return None;
    };
    let kept = match here {
        Held::Set { .. } => "the restore keeps the password here, which does not open",
        _ => "no password is set here, and the empty password does not open",
    };
    let sealed = match sealed {
        true => ", and the restore leaves the password of the archive sealed",
        false => "",
    };
    Some(format!(
        "{kept} {} at the PKCS #12 file {file}{sealed}",
        what_said(*what)
    ))
}

/// The rank of one candidate and its reason.
fn judged(
    candidate: &Candidate,
    (left, here): (&Password, &Held),
    stake: bool,
    file: &str,
) -> (Rank, String) {
    let unknown = Held::Unreadable(SecretFault::Unread);
    let at_stake = |rank: Rank| match stake {
        true => rank,
        false => Rank::Line,
    };
    match candidate {
        Candidate::Absent => (
            Rank::Line,
            format!(
                "no file is at the PKCS #12 file {file} after the restore: put the file there \
                 before the start, with a password that opens it"
            ),
        ),
        Candidate::Unknown(cannot) => (
            at_stake(Rank::Consent),
            format!(
                "the path of the PKCS #12 file {file} cannot be told: {}",
                cannot.said()
            ),
        ),
        Candidate::Deleted { path, certain } => {
            let verb = match certain {
                true => "deletes",
                false => "can delete",
            };
            let read = read_with(path, None, (left, here), &unknown);
            let opens_here = matches!(
                read,
                FileRead::Read {
                    tries: [_, Tried::Accepted]
                }
            );
            let asks = opens_here
                || matches!(here, Held::Unreadable(_))
                || matches!(read, FileRead::Unread(_));
            match (read, asks && stake) {
                (FileRead::Absent, _) => judged(&Candidate::Absent, (left, here), stake, file),
                (_, true) => (
                    Rank::Consent,
                    format!(
                        "the restore {verb} the PKCS #12 file {file}, which the archive does not \
                         carry, so save both the file and the password here"
                    ),
                ),
                _ => (
                    Rank::Line,
                    format!(
                        "the restore {verb} the PKCS #12 file {file}, which the archive does not \
                         carry"
                    ),
                ),
            }
        }
        Candidate::File { path, placed, what } => {
            match read_with(path, *placed, (left, here), &unknown) {
                FileRead::Absent => judged(&Candidate::Absent, (left, here), stake, file),
                FileRead::Unread(fault) => (
                    at_stake(Rank::Consent),
                    format!(
                        "the PKCS #12 file {file} does not read as a start reads it: {} ({})",
                        fault_said(fault),
                        what_said(*what)
                    ),
                ),
                FileRead::Read { tries: read } => {
                    let (restored, now) = tries(read, left);
                    let row = row(restored, now);
                    (
                        tried_rank(row.rank(stake), restored),
                        row_said(row, (restored, now), (left, here), *what, file),
                    )
                }
            }
        }
    }
}

/// The reason of a row, for `what` at `file`.
fn row_said(
    row: Row,
    (restored, now): (Try, Try),
    (left, here): (&Password, &Held),
    what: What,
    file: &str,
) -> String {
    let which = what_said(what);
    match (row, matches!(here, Held::Unset)) {
        (Row::Opens, _) => String::new(),
        (Row::OnlyHere, true) => format!(
            "only the empty password opens the PKCS #12 file {file} ({which}), and the restore \
             leaves a password that does not open it: clear it with `tadoru secret clear \
             tls_pkcs12_password` after the restore"
        ),
        (Row::OnlyHere, false) => match what {
            What::ConfigNow => format!(
                "the projection of the restored configuration can stop before it reaches the \
                 PKCS #12 file {file} in the config root. Then the file there now stays, and only \
                 the password here opens it, and the restore replaces that password. If the \
                 projection replaces the file there, it can keep a copy of it in overwritten/ of \
                 the state root. It keeps none of a file that the server wrote"
            ),
            _ => format!(
                "the password of the archive does not open {which} at the PKCS #12 file {file}. \
                 The password here opens it, and the restore replaces it"
            ),
        },
        (Row::CannotTell, _) => format!(
            "what the restore leaves of the password cannot be told ({}), and the password here \
             {} the PKCS #12 file {file} ({which})",
            match left {
                Password::Unknown(cannot) => cannot.said(),
                _ => String::new(),
            },
            here_said(now, here)
        ),
        (Row::HereUnreadable, _) => format!(
            "the password here {}, and the password of the archive {} the PKCS #12 file {file} \
             ({which})",
            here_said(now, here),
            restored_said(restored, left)
        ),
        (Row::Neither, _) => format!(
            "neither password opens the PKCS #12 file {file} ({which}): the password of the \
             archive {}, and the password here {}",
            restored_said(restored, left),
            here_said(now, here)
        ),
    }
}

/// The ways on of a refusal or a consent, chosen by the mark that stands.
fn ways_on(checked: &Pkcs12Checked<'_>, password: &str, file: &str) -> String {
    let marked = state::backup::unfinished(checked.pinned.path());
    let manifest = &checked.staged.manifest;
    let mut ways = String::new();
    if manifest.entries.iter().any(|entry| entry.encrypted)
        && checked.staged.sealed.is_empty()
        && state::backup::passphrase_can_be_left_out(checked.pinned, manifest)
    {
        ways.push_str(
            " Restore without --passphrase-file: the secrets here stay, and so does this password",
        );
        if marked {
            ways.push_str(", as the first run of this restore did");
        }
        ways.push_str(". Or");
    } else {
        ways.push_str(" Or");
    }
    ways.push_str(&format!(
        " save a copy of {password}, and of {file}, in a directory that only you can read, with \
         mode 0600 on each file. Then run again with --replace-pkcs12-password."
    ));
    if marked {
        ways.push(' ');
        ways.push_str(super::restore_lines::mark_stays(
            checked.pinned,
            Some(checked.staged),
        ));
    }
    ways
}

/// The reasons of `found` whose rank `keep` takes, joined.
fn joined(found: &Found, keep: impl Fn(Rank) -> bool) -> String {
    let reasons: Vec<&str> = found
        .reasons
        .iter()
        .filter(|(rank, _)| keep(*rank))
        .map(|(_, reason)| reason.as_str())
        .collect();
    reasons.join(". ")
}

/// Whether a reason of this rank needs `--replace-pkcs12-password`.
fn asks_replace(rank: Rank) -> bool {
    matches!(rank, Rank::Consent | Rank::ConsentAndRepair | Rank::Refused)
}

/// Whether a reason of this rank is a proven mismatch, which needs
/// `--restore-needs-pkcs12-password`: the password that the restore leaves does not open the file.
fn asks_repair(rank: Rank) -> bool {
    matches!(rank, Rank::ConsentAndRepair | Rank::Refused | Rank::Repair)
}

/// The rank of a row whose file reads, where `restored` is what the password that the restore
/// leaves did: a consent where that password was tried and refused is a proven mismatch too.
fn tried_rank(rank: Rank, restored: Try) -> Rank {
    match (rank, restored) {
        (Rank::Consent, Try::Refused | Try::Malformed) => Rank::ConsentAndRepair,
        (rank, _) => rank,
    }
}

/// The words of what the check found, where it refuses or asks for `--replace-pkcs12-password`,
/// from every reason but those of a proven mismatch.
fn stop_said(checked: &Pkcs12Checked<'_>, found: &Found) -> String {
    let file = found.file.as_deref().map(shown).unwrap_or_default();
    let password = shown(&checked.pinned.path().join(password_path()));
    let reasons = joined(found, |rank| rank != Rank::Repair);
    let ways = ways_on(checked, &password, &file);
    let worst = found
        .reasons
        .iter()
        .map(|(rank, _)| *rank)
        .filter(|rank| *rank != Rank::Repair)
        .max();
    let said = match worst {
        Some(Rank::Refused) => format!(
            "this restore is refused: the restored revision names the PKCS #12 file {file}, and \
             the password here, {password}, is the only one that opens it: {reasons}. Nothing \
             was replaced.{ways}"
        ),
        _ => format!(
            "this restore asks for --replace-pkcs12-password: the restore cannot tell whether \
             the password here, {password}, which it replaces, is the only one that opens the \
             PKCS #12 file {file}: {reasons}. Nothing was replaced.{ways}"
        ),
    };
    let mismatches = joined(found, |rank| rank == Rank::Repair);
    match (
        found.reasons.iter().any(|(rank, _)| asks_repair(*rank)),
        mismatches.is_empty(),
    ) {
        (true, true) => format!(
            "{said} The next start then stops until the password is set, so a run also needs \
             --restore-needs-pkcs12-password."
        ),
        (true, false) => format!(
            "{said} The next start then stops until the password is set, so a run also needs \
             --restore-needs-pkcs12-password: {mismatches}."
        ),
        (false, _) => said,
    }
}

/// The words of a refusal of a proven mismatch: the password that the restore leaves does not open
/// a file that the next start reads.
fn repair_stop_said(checked: &Pkcs12Checked<'_>, found: &Found) -> String {
    let file = found.file.as_deref().map(shown).unwrap_or_default();
    let password = shown(&checked.pinned.path().join(password_path()));
    let reasons = joined(found, asks_repair);
    let passphrase = match checked.staged.sealed.contains(&password_path()) {
        true => {
            " Run again with --passphrase-file, so the restore puts back the password of the \
             archive with the file. Or"
        }
        false => " To go on,",
    };
    let marked = match state::backup::unfinished(checked.pinned.path()) {
        true => format!(
            " {}",
            super::restore_lines::mark_stays(checked.pinned, Some(checked.staged))
        ),
        false => String::new(),
    };
    format!(
        "this restore is refused: the restored revision names the PKCS #12 file {file}, and the \
         password that the restore leaves at {password} does not open it, so the next start stops \
         until the password is set: {reasons}. Nothing was replaced.{passphrase} run again with \
         --restore-needs-pkcs12-password, and set the password that opens {file} with `tadoru \
         secret set tls_pkcs12_password`, or clear it with `tadoru secret clear \
         tls_pkcs12_password` where the file has none, before the start.{marked}"
    )
}

/// The line of a run with `--replace-pkcs12-password`, where the check refused or asked.
fn replaced_said(checked: &Pkcs12Checked<'_>, found: &Found) -> String {
    let file = found.file.as_deref().map(shown).unwrap_or_default();
    let password = shown(&checked.pinned.path().join(password_path()));
    format!(
        "as --replace-pkcs12-password asks, the restore replaces the password here, {password} \
         ({}). Once the restore finishes, start the server. If the start stops because no \
         password opens {file}, put your saved copy of {file} back at {file}. Then set your saved \
         password with `tadoru secret set tls_pkcs12_password`, and start the server again. \
         `tadoru secret set` does not check the file",
        joined(found, |rank| rank != Rank::Repair)
    )
}

/// The line of a run with `--restore-needs-pkcs12-password`, where the check found a proven
/// mismatch.
fn repaired_said(found: &Found) -> String {
    let file = found.file.as_deref().map(shown).unwrap_or_default();
    format!(
        "as --restore-needs-pkcs12-password asks, the restore goes on, and the next start stops \
         until the password that opens {file} is set with `tadoru secret set \
         tls_pkcs12_password`, or cleared where the file has none ({})",
        joined(found, asks_repair)
    )
}

/// What the check says to a run with `flag`: the refusal that stops it, or the lines that it
/// writes and goes on.
fn said(
    checked: &Pkcs12Checked<'_>,
    found: &Found,
    flag: Pkcs12Password,
) -> Result<Vec<String>, String> {
    let replace = found.reasons.iter().any(|(rank, _)| asks_replace(*rank));
    let repair = found.reasons.iter().any(|(rank, _)| asks_repair(*rank));
    if replace && !flag.replaces() {
        return Err(stop_said(checked, found));
    }
    if repair && !flag.repairs() {
        return Err(repair_stop_said(checked, found));
    }
    let mut lines: Vec<String> = match replace {
        true => vec![replaced_said(checked, found)],
        false => lines(found).map(str::to_owned).collect(),
    };
    if repair {
        lines.push(repaired_said(found));
    }
    Ok(lines)
}

/// The lines of what the check found that does not stop a run.
fn lines(found: &Found) -> impl Iterator<Item = &str> {
    found
        .reasons
        .iter()
        .filter(|(rank, _)| *rank == Rank::Line)
        .map(|(_, reason)| reason.as_str())
}

/// The check early in a run, right after the warnings of the archive. A preview says what a run
/// with `--yes` does, where no marker of a publication stands. A run with `--yes` stops here where
/// the check refuses or asks and no flag says to go on, before it waits for the lock of the prune,
/// and says nothing else: the check before the mark says it. Where a marker stands, the run first
/// finishes the publication, so only the check before the mark decides.
pub(super) fn checked_early(
    checked: &Pkcs12Checked<'_>,
    (yes, flag): (bool, Pkcs12Password),
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let root = checked.pinned.path();
    match yes {
        false => {
            if !matches!(state::publish::pending(root), Ok(None)) {
                return Ok(());
            }
        }
        true => {
            let restored = state::publish::Restored {
                fingerprint: state::backup::fingerprint(&checked.staged.manifest),
                selection: checked.staged.selection(),
            };
            if !matches!(
                state::publish::restore_marker_seen(root, &restored),
                Ok(state::publish::Seen::Nothing)
            ) {
                return Ok(());
            }
        }
    }
    let found = found(checked)?;
    let said = said(checked, &found, flag);
    if yes {
        return said.map(drop);
    }
    let lines = match said {
        Ok(said) => said
            .into_iter()
            .map(|line| format!("with --yes, {line}"))
            .collect(),
        Err(stop) => vec![super::restore_lines::refusal_with_yes(&stop)],
    };
    for line in lines {
        writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))?;
    }
    Ok(())
}

/// The check right before the mark of a run with `--yes`, under the lock of the prune. It reads
/// everything again, and decides. Its lines are written and flushed before the mark.
pub(super) fn checked_before_mark(
    checked: &Pkcs12Checked<'_>,
    flag: Pkcs12Password,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let found = found(checked)?;
    let failed =
        |error: std::io::Error| format!("the report failed: {error}. Nothing was replaced");
    for line in said(checked, &found, flag)? {
        writeln!(report, "{line}").map_err(failed)?;
    }
    report.flush().map_err(failed)
}
