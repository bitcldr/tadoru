//! The setup that a restore supports, checked before the restore changes anything: no mount point
//! below the state root or the config root, two roots that do not overlap, and volumes that tell
//! case apart. A restore judges the files that it leaves by their paths under the two roots. A
//! mount below a root, a root inside the other, or a volume that takes two spellings for one name
//! makes one file answer to two paths, and the judgement of one path no longer holds for the file.
//! So the restore refuses such a setup at its start, and the check needs no model of them.
//!
//! Each step fails closed: where the check cannot read what it needs, the setup is refused.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;

use super::PinnedRoot;
use super::inputs::{Inputs, StartRefused};
#[cfg(target_os = "linux")]
use super::inputs::{looked_at, searched};
#[cfg(not(target_os = "linux"))]
use super::mount_walk;
#[cfg(target_os = "linux")]
use super::mounts;

/// One of the two roots of a restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    State,
    Config,
}

impl Root {
    fn index(self) -> usize {
        match self {
            Self::State => 0,
            Self::Config => 1,
        }
    }

    pub(in crate::backup) fn words(self) -> &'static str {
        match self {
            Self::State => "the state root",
            Self::Config => "the config root",
        }
    }
}

/// Why a restore refuses the setup that it found. No variant holds a byte of a file.
#[derive(Debug)]
pub enum Unsupported {
    /// A root is no longer the directory at its path that the check holds: the state root that
    /// the restore pinned, or the config root that the check opened.
    Moved { root: Root, path: PathBuf },
    /// A mount point lies below a root.
    MountUnder {
        root: Root,
        path: PathBuf,
        mount_point: PathBuf,
    },
    /// One root is the other, lies inside it, or holds it, by path or through a mount.
    Overlap { state: PathBuf, config: PathBuf },
    /// The volume of a root takes `a` and `A` for one name.
    FoldsCase { root: Root, path: PathBuf },
    /// Another user than the user of the restore can change the names in a root: it owns the
    /// root, the mode of the root lets it write there, or the volume of the root has no owners.
    Shared {
        root: Root,
        path: PathBuf,
        why: Shared,
    },
    /// The check cannot tell on this system whether only the user of the restore can change the
    /// names in a root. Off Linux a root can carry an access control list, and no safe call reads
    /// it from the open root. On Linux the mode bits of the root tell it.
    NotSupportedHere { root: Root, path: PathBuf },
    /// A probe of the check did not go, so the check left it: each path, with the error of its
    /// removal.
    ProbeStays(Vec<String>),
    /// What the check needs did not read.
    Unreadable {
        what: &'static str,
        source: std::io::Error,
    },
}

/// Why another user than the user of the restore can change the names in a root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shared {
    /// The root is owned by the user of this ID, not by the user of the restore, `me`.
    Owner { owner: u32, me: u32 },
    /// Its group or other users can write it: the bits of 0o7777 of its mode.
    Mode(u32),
    /// Its volume is mounted with no owners, so each user is its owner.
    NoOwners,
}

/// `path` for the words of a refusal, with a control character written as its escape.
pub(in crate::backup) fn shown(path: &Path) -> String {
    path.display().to_string().escape_debug().to_string()
}

impl std::fmt::Display for Unsupported {
    /// The reason, then the sentence of the supported setup. The caller says what the restore
    /// changed, after this.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Moved { root, path } => write!(
                formatter,
                "{} {} moved during the restore",
                root.words(),
                shown(path)
            ),
            Self::MountUnder {
                root,
                path,
                mount_point,
            } => write!(
                formatter,
                "{} is a mount point under {} {}",
                shown(mount_point),
                root.words(),
                shown(path)
            ),
            Self::Overlap { state, config } => write!(
                formatter,
                "the config root {} overlaps the state root {}",
                shown(config),
                shown(state)
            ),
            Self::FoldsCase { root, path } => write!(
                formatter,
                "the volume of {} {} takes `a` and `A` for one name",
                root.words(),
                shown(path)
            ),
            Self::Shared { root, path, why } => {
                write!(formatter, "{} {} ", root.words(), shown(path))?;
                match why {
                    Shared::Owner { owner, me } => write!(
                        formatter,
                        "is owned by the user {owner}, not by the user of the restore, {me}"
                    ),
                    Shared::Mode(mode) => {
                        write!(
                            formatter,
                            "has the mode {mode:04o}, which lets others write it"
                        )
                    }
                    Shared::NoOwners => formatter.write_str(
                        "is on a volume mounted with no owners, where each user owns each file",
                    ),
                }
            }
            Self::NotSupportedHere { root, path } => write!(
                formatter,
                "a restore on this system is not supported yet: it cannot read the access control \
                 list of {} {} from the open root, so it cannot tell whether another user can \
                 change it. See \"The supported setup\" in docs/server/backup.md",
                root.words(),
                shown(path)
            ),
            Self::ProbeStays(left) => write!(
                formatter,
                "the check could not remove its probe, which stays: {}",
                left.join(", ").escape_debug()
            ),
            Self::Unreadable { what, source } => write!(
                formatter,
                "{what} did not read ({})",
                source.to_string().escape_debug()
            ),
        }?;
        formatter.write_str(
            ". A restore supports this setup: two roots that the user of the restore owns and \
             others cannot write, no mount point below the state root or the config root, two \
             roots that do not overlap, and volumes that tell case apart.",
        )
    }
}

impl std::error::Error for Unsupported {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// The device and the inode of a directory.
pub(in crate::backup) type Identity = (u64, u64);

/// What the check found of a supported setup.
#[derive(Debug)]
pub struct Setup {
    /// Whether the volume of each root takes two Unicode forms of one name for one name, as a
    /// case-sensitive APFS volume does: the state root first.
    pub(in crate::backup) folds_normal_forms: [bool; 2],
    /// The identities of the two roots, or none in a setup that a test made.
    pub(in crate::backup) identities: Option<[Identity; 2]>,
    /// The places of the roots in the mount table.
    #[cfg(target_os = "linux")]
    pub(in crate::backup) places: Option<mounts::Places>,
}

impl Setup {
    /// Whether the volume of `root` takes two Unicode forms of one name for one name. Such a
    /// volume tells case apart, so it is supported, and a check that compares names outside ASCII
    /// takes this into account.
    pub fn folds_normal_forms(&self, root: Root) -> bool {
        self.folds_normal_forms
            .get(root.index())
            .copied()
            .unwrap_or(true)
    }

    /// The root whose tree holds the directory at the real path `real`, a path with no link in it,
    /// where it is reached by another path than through the root: through a bind mount of a
    /// directory of a root, or as a directory below a root. `None` where it lies outside both.
    ///
    /// # Errors
    ///
    /// Where the directory or its mount does not read, or its mount is not in the table that the
    /// check read, as a mount made since.
    pub fn inside_a_root(&self, real: &Path) -> std::io::Result<Option<Root>> {
        #[cfg(target_os = "linux")]
        if let Some(places) = &self.places
            && let Some(index) = places.inside(real)?
        {
            return Ok(Some(match index {
                0 => Root::State,
                _ => Root::Config,
            }));
        }
        let Some(identities) = self.identities else {
            return Ok(None);
        };
        for root in [Root::State, Root::Config] {
            if let Some(identity) = identities.get(root.index())
                && holds(real, *identity)?
            {
                return Ok(Some(root));
            }
        }
        Ok(None)
    }
}

/// Check that a restore of the state root pinned as `pinned` and the config root at `config_root`
/// runs in a setup that it supports, in this order, the first step that fails refusing:
///
/// 1. Each root is held: the state root that the restore pinned, and the config root opened with
///    no link followed. Each requested path must still name the held directory, by its identity
///    and, on Linux, by its mount ID, so a mount over the path, even of the same directory, is a
///    root that moved. Each root is judged by the path that the kernel gives its handle, never by a
///    spelling that a volume which folds case would take as well.
/// 2. On Linux, the mount table `/proc/self/mountinfo` reads whole.
/// 3. No mount point lies strictly below either root, by parts: on Linux by the table, elsewhere by
///    a walk of the directories of the root from held descriptors, each on the device of the root.
///    A mount point equal to a root passes: a root on a volume of its own is a supported setup.
/// 4. The roots do not overlap: by their paths, by their identities up the tree, and on Linux by
///    their places in the mount table, through the mount ID of each held root, so a bind mount of
///    a directory of one root as the other counts too.
/// 5. Each root is held again, as in step 1.
/// 6. Each root tells case apart. A private directory `.tadoru-probe-<16 hex>` is made in the
///    root, and its name in upper case is looked up. The same directory is a volume that folds
///    case.
/// 7. A file in that directory tells whether the volume takes two Unicode forms of one name for
///    one name. That is a fact of the [`Setup`], not a refusal.
/// 8. Each root is held again, as in step 1, before the check passes.
///
/// No probe has a name that the removal could take from another file: the file of the forms is
/// removed through the private directory, which this call made, and the directory is removed as
/// an empty directory alone, so anything put in it stays. Each probe that does not go is named in a
/// refusal. A crash between the make and the removal leaves a directory whose name starts with `.`
/// at the top of a root, which the walk of the config root skips.
///
/// A test can set the answer of the next call on its thread with `set_setup_for_tests`, in a build
/// with debug assertions and `test-support`: the call then reads and makes nothing.
///
/// # Errors
///
/// The [`Unsupported`] of the first step that fails.
pub fn supported_setup(pinned: &PinnedRoot, config_root: &Path) -> Result<Setup, Unsupported> {
    if let Some(answer) = super::hooks::setup::taken() {
        return answer;
    }
    checked(pinned, config_root, &looked_up)
}

/// [`supported_setup`] with `lookup` reading a name with no link followed, for the probes.
pub(in crate::backup) fn checked(
    pinned: &PinnedRoot,
    config_root: &Path,
    lookup: &dyn Fn(BorrowedFd<'_>, &str) -> rustix::io::Result<Identity>,
) -> Result<Setup, Unsupported> {
    pinned.still_at_its_path().map_err(|_| Unsupported::Moved {
        root: Root::State,
        path: pinned.path().to_path_buf(),
    })?;
    let config_handle = rustix::fs::openat(
        rustix::fs::CWD,
        &std::fs::canonicalize(config_root).map_err(unreadable("the config root"))?,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| unreadable("the config root")(errno.into()))?;
    let state = Held::of(Root::State, pinned.path(), pinned.descriptor())?;
    let config = Held::of(Root::Config, config_root, config_handle.as_fd())?;
    state.owned()?;
    config.owned()?;
    if cfg!(not(target_os = "linux")) {
        return Err(not_supported_here(&state));
    }
    let (real_state, real_config) = (&state.kernel, &config.kernel);

    #[cfg(target_os = "linux")]
    let places = {
        let table = mounts::table().map_err(table_unreadable)?;
        mounts_under(
            table.iter().map(|mount| mount.point.as_path()),
            [real_state, real_config],
        )?;
        overlapping_paths(real_state, real_config)?;
        let places = mounts::Places::of(
            table,
            [
                (real_state.as_path(), state.mount),
                (real_config.as_path(), config.mount),
            ],
        )
        .map_err(table_unreadable)?;
        if places.overlap() {
            return Err(overlap(real_state, real_config));
        }
        places
    };
    #[cfg(not(target_os = "linux"))]
    {
        for held in [&state, &config] {
            if let Some(point) = mount_walk::mount_below(held.descriptor, &held.kernel)
                .map_err(unreadable("a directory below a root"))?
            {
                return Err(Unsupported::MountUnder {
                    root: held.root,
                    path: held.kernel.clone(),
                    mount_point: point,
                });
            }
        }
        overlapping_paths(real_state, real_config)?;
    }
    let held = holds(real_config, state.identity)
        .and_then(|config_in_state| Ok(config_in_state || holds(real_state, config.identity)?));
    if held.map_err(unreadable("the tree above a root"))? {
        return Err(overlap(real_state, real_config));
    }

    state.still()?;
    config.still()?;
    let folds_normal_forms = [
        probed(state.descriptor, Root::State, real_state, lookup)?,
        probed(config.descriptor, Root::Config, real_config, lookup)?,
    ];
    state.still()?;
    config.still()?;
    Ok(Setup {
        folds_normal_forms,
        identities: Some([state.identity, config.identity]),
        #[cfg(target_os = "linux")]
        places: Some(places),
    })
}

/// The refusal off Linux, after both roots passed the tests of their owner, mode and volume. A root
/// there can carry an access control list that grants a change, and no safe call reads the list
/// from the open root: a read by path could be sent to another directory. So a restore there is
/// refused, until it can read the list of the held root.
fn not_supported_here(held: &Held<'_>) -> Unsupported {
    Unsupported::NotSupportedHere {
        root: held.root,
        path: held.kernel.clone(),
    }
}

/// The refusal of a step whose read failed, `what` naming what it read.
fn unreadable(what: &'static str) -> impl Fn(std::io::Error) -> Unsupported {
    move |source| Unsupported::Unreadable { what, source }
}

/// The refusal of a mount table that does not read or does not say where a root is.
#[cfg(target_os = "linux")]
pub(in crate::backup) fn table_unreadable(source: std::io::Error) -> Unsupported {
    Unsupported::Unreadable {
        what: "the mount table /proc/self/mountinfo",
        source,
    }
}

/// The identity of the entry `name` in `directory`, with no link followed.
pub(in crate::backup) fn looked_up(
    directory: BorrowedFd<'_>,
    name: &str,
) -> rustix::io::Result<Identity> {
    rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map(|found| identity(&found))
}

/// A root as the check holds it: the path that the restore was given, its open handle, the path
/// that the kernel gives the handle, its identity and, on Linux, its mount ID.
struct Held<'a> {
    root: Root,
    requested: &'a Path,
    descriptor: BorrowedFd<'a>,
    kernel: PathBuf,
    identity: Identity,
    #[cfg(target_os = "linux")]
    mount: u64,
}

impl<'a> Held<'a> {
    fn of(
        root: Root,
        requested: &'a Path,
        descriptor: BorrowedFd<'a>,
    ) -> Result<Self, Unsupported> {
        let what = match root {
            Root::State => "the state root",
            Root::Config => "the config root",
        };
        let identity = identity_of(descriptor)
            .ok_or_else(|| unreadable(what)(std::io::Error::other("no identity")))?;
        let held = Self {
            root,
            requested,
            descriptor,
            kernel: kernel_path(descriptor, identity).map_err(unreadable(what))?,
            identity,
            #[cfg(target_os = "linux")]
            mount: mounts::mount_id_of(descriptor).map_err(table_unreadable)?,
        };
        held.still()?;
        Ok(held)
    }

    /// Whether only the user of the restore can change the names in the root, as the probes need:
    /// it owns the root, by the `fstat` of the held handle, and its group and others cannot write
    /// it. On macOS a volume mounted with no owners refuses with its own reason, by `fstatfs` of the
    /// held handle.
    fn owned(&self) -> Result<(), Unsupported> {
        let what = match self.root {
            Root::State => "the state root",
            Root::Config => "the config root",
        };
        let shared = |why| Unsupported::Shared {
            root: self.root,
            path: self.kernel.clone(),
            why,
        };
        let found =
            rustix::fs::fstat(self.descriptor).map_err(|errno| unreadable(what)(errno.into()))?;
        // A volume of macOS mounted with no owners shows each user as the owner of each file.
        #[cfg(target_os = "macos")]
        {
            let volume = rustix::fs::fstatfs(self.descriptor)
                .map_err(|errno| unreadable(what)(errno.into()))?;
            if u64::from(volume.f_flags) & MNT_IGNORE_OWNERSHIP != 0 {
                return Err(shared(Shared::NoOwners));
            }
        }
        let me = rustix::process::geteuid().as_raw();
        if found.st_uid != me {
            return Err(shared(Shared::Owner {
                owner: found.st_uid,
                me,
            }));
        }
        #[allow(
            clippy::useless_conversion,
            reason = "the type of the mode differs by platform"
        )]
        let mode = u32::from(found.st_mode) & 0o7777;
        if mode & 0o022 != 0 {
            return Err(shared(Shared::Mode(mode)));
        }
        Ok(())
    }

    fn moved(&self) -> Unsupported {
        Unsupported::Moved {
            root: self.root,
            path: self.requested.to_path_buf(),
        }
    }

    /// Whether the root is still the held directory: the requested path and the path that the
    /// kernel gives the handle both name it, by identity and, on Linux, by mount ID, and the kernel
    /// gives the handle the same path as before.
    fn still(&self) -> Result<(), Unsupported> {
        let moved = || self.moved();
        let spelled = std::fs::canonicalize(self.requested).map_err(|_| moved())?;
        for path in [spelled.as_path(), self.kernel.as_path()] {
            if identity_at(path).ok() != Some(self.identity) {
                return Err(moved());
            }
            #[cfg(target_os = "linux")]
            if mounts::mount_id_at(path).ok() != Some(self.mount) {
                return Err(moved());
            }
        }
        match kernel_path(self.descriptor, self.identity) {
            Ok(kernel) if kernel == self.kernel => Ok(()),
            _ => Err(moved()),
        }
    }
}

/// Check by their paths that a restore of `inputs` into the state root `state_root` and the config
/// root `config_root` runs in a setup that it supports, before the restore makes, narrows or locks
/// anything: the rules of [`supported_setup`], for each root that stands. A root that is not there
/// holds nothing yet, so only the path where the restore would make it is judged: it must not lie
/// in the other root, by its path, by `..` from the directory above it that stands, or by its
/// place in the mount table, the place of that directory with the rest of the path. So two
/// missing roots that the restore would make as one directory, below two bind mounts of it, refuse.
///
/// Before the probes of the volumes, which are its first write, it looks for each input of the
/// restore in the roots that stand. The answer is the directories that this user may not open, where
/// it did not look.
///
/// Off Linux the check refuses at once, by the path of the state root, before it opens or makes
/// anything: [`supported_setup`] refuses every root there, so a restore there is not supported.
///
/// The answers that a test gives with `set_setup_for_tests` answer this call too, in the same
/// queue as the calls of [`supported_setup`].
///
/// # Errors
///
/// The [`Unsupported`] of the first rule that fails, and an input that is a file of a root, or an
/// entry of a root that does not read.
pub fn supported_setup_at(
    state_root: &Path,
    config_root: &Path,
    inputs: &Inputs,
) -> Result<Vec<PathBuf>, StartRefused> {
    if let Some(answer) = super::hooks::setup::taken() {
        return Ok(answer.map(|_| Vec::new())?);
    }
    checked_at(state_root, config_root, inputs)
}

/// [`supported_setup_at`] off Linux: refused by the path alone.
#[cfg(not(target_os = "linux"))]
fn checked_at(
    state_root: &Path,
    _config_root: &Path,
    _inputs: &Inputs,
) -> Result<Vec<PathBuf>, StartRefused> {
    Err(StartRefused::Setup(Unsupported::NotSupportedHere {
        root: Root::State,
        path: state_root.to_path_buf(),
    }))
}

/// [`supported_setup_at`] on Linux, with no answer of a test.
#[cfg(target_os = "linux")]
fn checked_at(
    state_root: &Path,
    config_root: &Path,
    inputs: &Inputs,
) -> Result<Vec<PathBuf>, StartRefused> {
    let found = [
        At::of(Root::State, state_root)?,
        At::of(Root::Config, config_root)?,
    ];
    let held = [Root::State, Root::Config].map(|root| match found.get(root.index()) {
        Some(At::Standing { requested, handle }) => {
            Held::of(root, requested, handle.as_fd()).map(Some)
        }
        _ => Ok(None),
    });
    let [state, config] = held;
    let (state, config) = (state?, config?);
    let [state_at, config_at] = &found;
    let path = |held: &Option<Held<'_>>, at: &At<'_>| match (held, at) {
        (Some(held), _) => held.kernel.clone(),
        (None, At::Absent { would_be, .. }) => would_be.clone(),
        (None, At::Standing { requested, .. }) => requested.to_path_buf(),
    };
    let paths = [path(&state, state_at), path(&config, config_at)];
    let [real_state, real_config] = &paths;
    let refused = || overlap(real_state, real_config);
    let standing: Vec<&Held<'_>> = [&state, &config].into_iter().flatten().collect();
    for held in &standing {
        held.owned()?;
    }
    let table = mounts::table().map_err(table_unreadable)?;
    mounts_under(
        table.iter().map(|mount| mount.point.as_path()),
        [real_state, real_config],
    )?;
    overlapping_paths(real_state, real_config)?;
    // The place of each root: where it stands, or where the restore would make it, below the
    // directory above it that stands. Also where neither root stands.
    let place = |held: &Option<Held<'_>>, at: &At<'_>| match (held, at) {
        (Some(held), _) => Ok::<_, Unsupported>((held.kernel.clone(), held.mount, PathBuf::new())),
        (
            None,
            At::Absent {
                would_be,
                above,
                handle,
            },
        ) => {
            let id = mounts::mount_id_of(handle.as_fd()).map_err(table_unreadable)?;
            let rest = would_be.strip_prefix(above).map_err(|_| {
                table_unreadable(std::io::Error::other(
                    "the path of a root does not lie below the directory above it",
                ))
            })?;
            Ok((above.clone(), id, rest.to_path_buf()))
        }
        (None, At::Standing { requested, .. }) => Ok((
            requested.to_path_buf(),
            mounts::mount_id_at(requested).map_err(table_unreadable)?,
            PathBuf::new(),
        )),
    };
    let (state_place, config_place) = (place(&state, state_at)?, place(&config, config_at)?);
    let places =
        [&state_place, &config_place].map(|(real, id, rest)| (real.as_path(), *id, rest.as_path()));
    if mounts::places_overlap(&table, places).map_err(table_unreadable)? {
        return Err(refused().into());
    }
    let above = |held: &Option<Held<'_>>, at: &At<'_>| match (held, at) {
        (Some(held), _) => held.kernel.clone(),
        (None, At::Absent { above, .. }) => above.clone(),
        (None, At::Standing { requested, .. }) => requested.to_path_buf(),
    };
    for (one, other) in [
        (above(&state, state_at), &config),
        (above(&config, config_at), &state),
    ] {
        if let Some(other) = other
            && holds(&one, other.identity).map_err(unreadable("the tree above a root"))?
        {
            return Err(refused().into());
        }
    }
    for held in &standing {
        held.still()?;
    }
    // The last read before the first write: the probes make and remove names in the roots.
    let mut passed_over = Vec::new();
    for held in &standing {
        let place = (held.root, held.descriptor, held.kernel.as_path());
        passed_over.extend(searched(place, inputs, &looked_at)?);
    }
    for held in &standing {
        probed(held.descriptor, held.root, &held.kernel, &looked_up)?;
    }
    for held in &standing {
        held.still()?;
    }
    Ok(passed_over)
}

/// A root as the check by path finds it.
#[cfg(target_os = "linux")]
enum At<'a> {
    /// There, at `requested`, opened with no link followed.
    Standing {
        requested: &'a Path,
        handle: OwnedFd,
    },
    /// Not there: `would_be` is the path where the restore makes it, below `above`, the directory
    /// above it that stands, held as `handle` and named by the path that the kernel gives it.
    Absent {
        would_be: PathBuf,
        above: PathBuf,
        handle: OwnedFd,
    },
}

#[cfg(target_os = "linux")]
impl<'a> At<'a> {
    fn of(root: Root, path: &'a Path) -> Result<Self, Unsupported> {
        let what = match root {
            Root::State => "the state root",
            Root::Config => "the config root",
        };
        let opened = |spelled: &Path| {
            rustix::fs::openat(
                rustix::fs::CWD,
                spelled,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|errno| unreadable(what)(errno.into()))
        };
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(unreadable(what)(error)),
            Ok(_) => {
                let spelled = std::fs::canonicalize(path).map_err(unreadable(what))?;
                return Ok(Self::Standing {
                    requested: path,
                    handle: opened(&spelled)?,
                });
            }
        }
        for above in path.ancestors().skip(1) {
            let named = match above.as_os_str().is_empty() {
                true => Path::new("."),
                false => above,
            };
            let spelled = match std::fs::canonicalize(named) {
                Ok(spelled) => spelled,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(unreadable(what)(error)),
            };
            let rest = path.strip_prefix(above).unwrap_or(path);
            if rest
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
            {
                return Err(unreadable(what)(std::io::Error::other(
                    "its path holds `.` or `..` below the directories that stand",
                )));
            }
            let handle = opened(&spelled)?;
            let identity = identity_of(handle.as_fd())
                .ok_or_else(|| unreadable(what)(std::io::Error::other("no identity")))?;
            let real = kernel_path(handle.as_fd(), identity).map_err(unreadable(what))?;
            return Ok(Self::Absent {
                would_be: real.join(rest),
                above: real,
                handle,
            });
        }
        Err(unreadable(what)(std::io::Error::other(
            "no directory above it stands",
        )))
    }
}

pub(in crate::backup) fn overlap(state: &Path, config: &Path) -> Unsupported {
    Unsupported::Overlap {
        state: state.to_path_buf(),
        config: config.to_path_buf(),
    }
}

/// The first mount point of `points` that lies strictly below one of `roots`, by parts, the state
/// root first.
#[cfg(target_os = "linux")]
pub(in crate::backup) fn mounts_under<'a>(
    points: impl Iterator<Item = &'a Path> + Clone,
    roots: [&Path; 2],
) -> Result<(), Unsupported> {
    for (root, path) in [Root::State, Root::Config].into_iter().zip(roots) {
        if let Some(point) = points
            .clone()
            .find(|point| point.starts_with(path) && *point != path)
        {
            return Err(Unsupported::MountUnder {
                root,
                path: path.to_path_buf(),
                mount_point: point.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// Whether one real path is the other or lies below it, by parts.
pub(in crate::backup) fn overlapping_paths(state: &Path, config: &Path) -> Result<(), Unsupported> {
    match state.starts_with(config) || config.starts_with(state) {
        true => Err(overlap(state, config)),
        false => Ok(()),
    }
}

#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
pub(in crate::backup) fn identity(stat: &rustix::fs::Stat) -> Identity {
    (stat.st_dev as u64, stat.st_ino as u64)
}

fn identity_of(directory: BorrowedFd<'_>) -> Option<Identity> {
    rustix::fs::fstat(directory)
        .ok()
        .map(|found| identity(&found))
}

fn identity_at(path: &Path) -> std::io::Result<Identity> {
    Ok(identity(&rustix::fs::stat(path)?))
}

/// The most steps up the tree that [`holds`] takes.
const MOST_STEPS_UP: usize = 1024;

/// Whether the directory `identity` is the directory at `real` or one above it, by `..` from `real`
/// up to the top of the tree. A `..` is the parent that the kernel keeps, whatever path named the
/// directory, so a second name of a directory, as a firmlink of macOS gives, is no way around it.
fn holds(real: &Path, identity: Identity) -> std::io::Result<bool> {
    let mut at = real.to_path_buf();
    let mut last = None;
    for _ in 0..MOST_STEPS_UP {
        let found = identity_at(&at)?;
        if found == identity {
            return Ok(true);
        }
        if last == Some(found) {
            return Ok(false);
        }
        last = Some(found);
        at.push("..");
    }
    Err(std::io::Error::other(
        "the tree is deeper than the check reads",
    ))
}

/// The prefix of the name of each private directory of a probe.
const PROBE_PREFIX: &str = ".tadoru-probe-";

/// The name of the file of the probe of the normal forms, in its private directory, in the form
/// that it is made with, and in the other form.
const FORMS: (&str, &str) = ("\u{e9}", "e\u{301}");

/// The probes of the case and of the normal forms in the open root `directory`, which `path` names,
/// with `lookup` reading a name with no link followed. The answer is whether the volume takes two
/// Unicode forms of one name for one name. A name that the volume refuses as no valid form counts
/// as one that it folds, so the check fails closed. Every removal of a probe is tried, on every
/// way out, and each probe that does not go refuses with its name.
fn probed(
    directory: BorrowedFd<'_>,
    root: Root,
    path: &Path,
    lookup: &dyn Fn(BorrowedFd<'_>, &str) -> rustix::io::Result<Identity>,
) -> Result<bool, Unsupported> {
    let name = format!("{PROBE_PREFIX}{:016x}", rand::random::<u64>());
    let unreadable = |errno: Errno| Unsupported::Unreadable {
        what: match root {
            Root::State => "the probe of the state root",
            Root::Config => "the probe of the config root",
        },
        source: errno.into(),
    };
    rustix::fs::mkdirat(directory, name.as_str(), Mode::from_raw_mode(0o700))
        .map_err(unreadable)?;
    let mut made = Made {
        private: None,
        forms: false,
    };
    let found = probes_found(directory, (root, path), lookup, &name, &mut made);
    let mut stays = Vec::new();
    if made.forms {
        let removed = match &made.private {
            Some(private) => rustix::fs::unlinkat(private, FORMS.0, AtFlags::empty()),
            None => Err(Errno::BADF),
        };
        if let Err(errno) = removed {
            stays.push(format!(
                "{} ({errno})",
                path.join(&name).join(FORMS.0).display()
            ));
        }
    }
    drop(made.private);
    if let Err(errno) = rustix::fs::unlinkat(directory, name.as_str(), AtFlags::REMOVEDIR) {
        stays.push(format!("{} ({errno})", path.join(&name).display()));
    }
    match stays.is_empty() {
        true => found,
        false => Err(Unsupported::ProbeStays(stays)),
    }
}

/// What the probes made in their private directory.
struct Made {
    /// The private directory, held open.
    private: Option<OwnedFd>,
    /// Whether the file of the forms was made in it.
    forms: bool,
}

/// The two probes of [`probed`], in the private directory `name` that it made in `directory`.
fn probes_found(
    directory: BorrowedFd<'_>,
    (root, path): (Root, &Path),
    lookup: &dyn Fn(BorrowedFd<'_>, &str) -> rustix::io::Result<Identity>,
    name: &str,
    made: &mut Made,
) -> Result<bool, Unsupported> {
    let unreadable = |errno: Errno| Unsupported::Unreadable {
        what: match root {
            Root::State => "the probe of the state root",
            Root::Config => "the probe of the config root",
        },
        source: errno.into(),
    };
    let private = rustix::fs::openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(unreadable)?;
    let case = identity(&rustix::fs::fstat(&private).map_err(unreadable)?);
    let private = made.private.insert(private);
    match lookup(directory, &name.to_ascii_uppercase()) {
        Ok(found) if found == case => {
            return Err(Unsupported::FoldsCase {
                root,
                path: path.to_path_buf(),
            });
        }
        Ok(_) | Err(Errno::NOENT) => {}
        Err(errno) => return Err(unreadable(errno)),
    }
    let forms = match rustix::fs::openat(
        &*private,
        FORMS.0,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Err(Errno::ILSEQ | Errno::INVAL) => return Ok(true),
        Err(errno) => return Err(unreadable(errno)),
        Ok(forms) => forms,
    };
    made.forms = true;
    let forms = identity(&rustix::fs::fstat(&forms).map_err(unreadable)?);
    match lookup(private.as_fd(), FORMS.1) {
        Ok(found) => Ok(found == forms),
        Err(Errno::NOENT) => Ok(false),
        Err(Errno::ILSEQ | Errno::INVAL) => Ok(true),
        Err(errno) => Err(unreadable(errno)),
    }
}

/// The flag of `sys/mount.h` of a volume of macOS that ignores the owners of its files.
#[cfg(target_os = "macos")]
pub(crate) const MNT_IGNORE_OWNERSHIP: u64 = 0x0020_0000;

/// The path that the kernel gives the open directory `directory`, whose identity is `identity`:
/// the link of its descriptor under `/proc/self/fd` on Linux, `F_GETPATH` on macOS. It must still
/// name that directory.
pub(crate) fn kernel_path(
    directory: BorrowedFd<'_>,
    identity: Identity,
) -> std::io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    let path = {
        use std::os::fd::AsRawFd as _;
        std::fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd()))?
    };
    #[cfg(target_vendor = "apple")]
    let path = {
        use std::os::unix::ffi::OsStringExt as _;
        PathBuf::from(std::ffi::OsString::from_vec(
            rustix::fs::getpath(directory)?.into_bytes(),
        ))
    };
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    let path: PathBuf = {
        let _ = directory;
        return Err(std::io::Error::other(
            "this system gives no path of an open directory",
        ));
    };
    match path.is_absolute() && identity_at(&path)? == identity {
        true => Ok(path),
        false => Err(std::io::Error::other(
            "the path that the kernel gives the root names another directory",
        )),
    }
}

// Its tests use the seam of the tests, which only a build with debug assertions has.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "setup_tests.rs"]
mod tests;
