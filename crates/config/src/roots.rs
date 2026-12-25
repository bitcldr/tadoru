//! Where every file lives, decided once at startup.
//!
//! Two roots: a config root holding text a person edits, and a state root
//! holding data the machine manages. The split is what makes the rest of the
//! rules statable, because "do not hand-edit the state root" is a sentence an
//! operator can follow and "do not hand-edit some of these files" is not.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use settings::error::ConfigError;

/// What `bootstrap.toml` can say.
///
/// Every field is optional, because the file itself is. It answers only "where
/// is everything and how do I start", so that a broken API or a broken database
/// can never stop the server booting far enough to be fixed.
///
/// There is no `config_dir` here, and that is deliberate. This file lives in the
/// config root, so a setting moving that root would leave the resolved root
/// holding no bootstrap file while the old one still controlled startup: two
/// files, one of them silently ignored. Only a flag moves the config root,
/// because a flag is read before anything is looked for. Found by review.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub state_dir: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
}

impl Bootstrap {
    /// The name this file always has, inside the config root.
    pub const FILE: &'static str = settings::skipped::BOOTSTRAP;

    /// Read it, or return the empty one when it is not there.
    ///
    /// Absent is ordinary and unreadable is not: a file that exists and will not
    /// parse is somebody's mistake, and starting on defaults would hide it.
    ///
    /// Where the effective user is root, the file must also be a regular file of
    /// root that its group and others cannot write, opened without following a
    /// link. The account of the service owns the config root around the file, so
    /// it can put a file of its own in its place, and that file would choose where
    /// a command of root reads and writes. A user who is not root reads it as
    /// before, because such a user reads and writes only what that user can.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        Self::read_as(path, root_of_this_process())
    }

    /// The most bytes that [`Bootstrap::read_for_report`] reads.
    const MAX_REPORT_BYTES: u64 = 1024 * 1024;

    /// [`Bootstrap::read`] for a report of a bug, which goes on where the file does
    /// not read. A pipe or a device at the path, or behind a link there, is an error
    /// at once and never a wait, and so is a file past 1 MiB.
    ///
    /// # Errors
    ///
    /// Those of [`Bootstrap::read`], and the two above.
    pub fn read_for_report(path: &Path) -> Result<Self, ConfigError> {
        Self::read_up_to(path, root_of_this_process(), Some(Self::MAX_REPORT_BYTES))
    }

    /// [`Bootstrap::read`] for a reader that is root where `root` is the uid of
    /// root, and for one that is not where it is `None`.
    ///
    /// A seam: the tests give their own uid as the uid of root, so they make the
    /// files of root and of another owner as a normal user.
    fn read_as(path: &Path, root: Option<u32>) -> Result<Self, ConfigError> {
        Self::read_up_to(path, root, None)
    }

    /// [`Bootstrap::read_as`], with `limit` as the most bytes where there is one.
    fn read_up_to(path: &Path, root: Option<u32>, limit: Option<u64>) -> Result<Self, ConfigError> {
        let plain = || match limit {
            Some(limit) => crate::known_files::text_of(path, limit),
            None => std::fs::read_to_string(path),
        };
        let read = match root {
            None => match plain() {
                Ok(text) => Some(text),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(source) => return Err(ConfigError::unreadable(path, &source)),
            },
            Some(root) => read_of_root(path, root, limit)?,
        };
        let Some(text) = read else {
            return Ok(Self::default());
        };
        toml::from_str(&text).map_err(|source| ConfigError::unparsable(path, &source, &text))
    }
}

/// The uid of root where this process runs as root, and `None` where it does not.
#[cfg(unix)]
fn root_of_this_process() -> Option<u32> {
    let euid = rustix::process::geteuid();
    euid.is_root().then(|| euid.as_raw())
}

/// Where no shipped build runs. A development build there reads the file as a
/// user who is not root does.
#[cfg(not(unix))]
fn root_of_this_process() -> Option<u32> {
    None
}

/// The text of `path` for a reader that is root, whose uid is `root`, or `None`
/// where nothing is there.
///
/// The open does not follow a link at the name, and the checks read the open
/// file, so no name changes between the look and the read.
#[cfg(unix)]
fn read_of_root(path: &Path, root: u32, limit: Option<u64>) -> Result<Option<String>, ConfigError> {
    use std::io::Read as _;

    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    // `O_NONBLOCK` too, so a named pipe in the place of the file is refused below
    // and does not hold the command until something writes to it. The flag does
    // nothing to a regular file.
    let opened = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(opened) => std::fs::File::from(opened),
        Err(Errno::NOENT) => return Ok(None),
        // A link at the name: the open refused to follow it. The owner and the mode
        // of the link itself are what the refusal can name.
        Err(Errno::LOOP) => {
            return match std::fs::symlink_metadata(path) {
                Ok(link) if link.file_type().is_symlink() => {
                    Err(untrusted_file(path, Seen::of(Kind::Link, &link)))
                }
                _ => Err(ConfigError::unreadable(
                    path,
                    &std::io::Error::from(Errno::LOOP),
                )),
            };
        }
        Err(error) => return Err(ConfigError::unreadable(path, &std::io::Error::from(error))),
    };
    let held = opened
        .metadata()
        .map_err(|error| ConfigError::unreadable(path, &error))?;
    let seen = Seen::of(Kind::of(&held), &held);
    if !trusted(seen, root) {
        return Err(untrusted_file(path, seen));
    }
    #[cfg(target_os = "macos")]
    refuse_an_acl(path, &opened, &held, seen)?;
    let mut text = String::new();
    let read = match limit {
        Some(limit) => crate::known_files::text_up_to(&opened, limit).map(|bounded| text = bounded),
        None => (&opened).read_to_string(&mut text).map(|_| ()),
    };
    read.map_err(|error| ConfigError::unreadable(path, &error))?;
    Ok(Some(text))
}

/// Refuse a file that holds an access control list, on macOS, where an entry of
/// the list can let another user write a file of root at 0644.
#[cfg(target_os = "macos")]
fn refuse_an_acl(
    path: &Path,
    opened: &std::fs::File,
    held: &std::fs::Metadata,
    seen: Seen,
) -> Result<(), ConfigError> {
    refuse_an_acl_with(path, opened, held, seen, |path| {
        exacl::getfacl(path, exacl::AclOption::SYMLINK_ACL).map(|entries| entries.len())
    })
}

/// [`refuse_an_acl`] with the reader of the list, which gives the number of its
/// entries. A seam: the tests give a reader that fails or that swaps the name.
///
/// The list is read by the path, as no safe call reads it from a descriptor, and
/// the read does not follow a link. So around each of two reads, the path and a
/// new look at the descriptor must both show the device, the inode and the time of
/// the last change of the open file as the open saw them. A rename changes that
/// time on a file system that keeps it, so a swap of the name to another file and
/// back shows. The reader of `exacl` also answers an empty list where the name was
/// gone during its read and is there again after it, and the checks after the read
/// catch that too.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn refuse_an_acl_with(
    path: &Path,
    opened: &std::fs::File,
    held: &std::fs::Metadata,
    seen: Seen,
    read: impl Fn(&Path) -> std::io::Result<usize>,
) -> Result<(), ConfigError> {
    let opened_as = Identity::of(held);
    let same_file = || -> Result<(), ConfigError> {
        let named = std::fs::symlink_metadata(path)
            .map_err(|error| ConfigError::unreadable(path, &error))?;
        let again = opened
            .metadata()
            .map_err(|error| ConfigError::unreadable(path, &error))?;
        if Identity::of(&named) == opened_as && Identity::of(&again) == opened_as {
            Ok(())
        } else {
            Err(moved_file(path))
        }
    };
    let mut entries = 0;
    for _ in 0..2 {
        same_file()?;
        entries = entries.max(read(path).map_err(|error| ConfigError::unreadable(path, &error))?);
        same_file()?;
    }
    if entries == 0 {
        Ok(())
    } else {
        Err(file_with_an_acl(path, seen, entries))
    }
}

/// What tells one file from another at a name: the device, the inode, and the
/// time of the last change of the inode to the nanosecond.
#[cfg(any(target_os = "macos", all(test, unix)))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
}

#[cfg(any(target_os = "macos", all(test, unix)))]
impl Identity {
    fn of(held: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;

        Self {
            dev: held.dev(),
            ino: held.ino(),
            ctime: held.ctime(),
            ctime_nsec: held.ctime_nsec(),
        }
    }
}

/// The refusal of a file that holds an access control list. It names the number
/// of its entries, `ls -le` that shows them, and `chmod -N` that removes them
/// from the new file that passes.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn file_with_an_acl(path: &Path, seen: Seen, entries: usize) -> ConfigError {
    ConfigError {
        file: path.to_path_buf(),
        setting: None,
        line: None,
        problem: format!(
            "a command that runs as root reads this file only where it holds no access control \
             list, because an entry of the list can let another user write a file of root. It is \
             a regular file of uid {owner} with mode {mode:04o} and an access control list of \
             {entries} {word}, which ls -le shows. Put a new file of root in its place, which \
             passes: write the text that you checked to a new file in a directory of root on the \
             same file system, give the new file to root with mode 0644, remove any list from it \
             with chmod -N, move it onto this path with mv -fh, then run the command again, which \
             checks the file",
            owner = seen.owner,
            mode = seen.mode & 0o7777,
            word = if entries == 1 { "entry" } else { "entries" },
        ),
        rule: None,
        reads: settings::error::Reads::Unknown,
    }
}

/// The refusal of a path whose file changed while its access control list was
/// read: something swaps the name.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn moved_file(path: &Path) -> ConfigError {
    ConfigError {
        file: path.to_path_buf(),
        setting: None,
        line: None,
        problem: "a command that runs as root found another file at this path while it read the \
                  access control list of the file, so something replaces the file as it is read. \
                  Find what writes in the config root, then run the command again"
            .to_owned(),
        rule: None,
        reads: settings::error::Reads::Unknown,
    }
}

#[cfg(not(unix))]
fn read_of_root(
    path: &Path,
    _root: u32,
    _limit: Option<u64>,
) -> Result<Option<String>, ConfigError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(ConfigError::unreadable(path, &source)),
    }
}

/// What stands at the name of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Regular,
    Link,
    Directory,
    /// A named pipe, a device or a socket.
    Other,
}

impl Kind {
    fn of(held: &std::fs::Metadata) -> Self {
        if held.is_file() {
            Self::Regular
        } else if held.is_dir() {
            Self::Directory
        } else {
            Self::Other
        }
    }
}

/// What the open file, or the link at the name, is: its kind, its owner, its mode
/// and the number of its names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    kind: Kind,
    owner: u32,
    mode: u32,
    links: u64,
}

impl Seen {
    #[cfg(unix)]
    fn of(kind: Kind, held: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;

        Self {
            kind,
            owner: held.uid(),
            mode: held.mode(),
            links: held.nlink(),
        }
    }
}

/// Whether a reader that is root, whose uid is `root`, takes what it saw: a
/// regular file of root with one name that its group and others cannot write.
///
/// One name, because a second name of the same file can stand in a directory that
/// another user owns, and the file at this name is then also a file at that one.
fn trusted(seen: Seen, root: u32) -> bool {
    seen.kind == Kind::Regular && seen.owner == root && seen.mode & 0o022 == 0 && seen.links == 1
}

/// The refusal of a file that a reader that is root does not take. It names the
/// owner, the mode and the names, and the file that passes.
///
/// The way out is a new file moved onto the name. A change of the owner or of the
/// mode in place leaves a writer that holds the file open able to write it, and
/// `chown` or `chmod` by the path follows a link that the owner of the directory
/// can put there in the meantime.
fn untrusted_file(path: &Path, seen: Seen) -> ConfigError {
    let what = match seen.kind {
        Kind::Regular => "a regular file",
        Kind::Link => "a link",
        Kind::Directory => "a directory",
        Kind::Other => "neither a regular file nor a directory",
    };
    let names = match seen.links {
        1 => "one name".to_owned(),
        links => format!("{links} names"),
    };
    ConfigError {
        file: path.to_path_buf(),
        setting: None,
        line: None,
        problem: format!(
            "a command that runs as root reads this file only where it is a regular file of root \
             with one name that its group and others cannot write, because the file names the \
             roots that the command reads and writes. It is {what}, of uid {owner} with mode \
             {mode:04o} and {names}. Put a new file of root in its place, which passes: write the \
             text that you checked to a new file in a directory of root on the same file system, \
             give the new file to root with mode 0644, move it onto this path with mv -fT on Linux \
             or mv -fh on macOS, then run the command again, which checks the file",
            owner = seen.owner,
            mode = seen.mode & 0o7777,
        ),
        rule: None,
        reads: settings::error::Reads::Unknown,
    }
}

/// What the command line said about the roots.
///
/// Separate from the parser so this crate does not depend on `clap`: the binary
/// owns the argument definitions and hands the answers here.
#[derive(Debug, Default, Clone)]
pub struct RootArgs {
    /// Sets both roots underneath one directory, which is what the container
    /// image uses: one volume, two subdirectories.
    pub data_dir: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
}

/// Where a path came from, so the startup log can say more than the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Compiled in for this platform.
    Default,
    /// From `bootstrap.toml`.
    Bootstrap,
    /// From `--data-dir`.
    DataDir,
    /// From the flag for this root alone.
    Flag,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Default => "the platform default",
            Self::Bootstrap => "bootstrap.toml",
            Self::DataDir => "--data-dir",
            Self::Flag => "a command-line flag",
        };
        f.write_str(name)
    }
}

/// One root, and how it was decided.
#[derive(Debug, Clone)]
pub struct Decided {
    pub path: PathBuf,
    pub source: Source,
}

impl fmt::Display for Decided {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (from {})", self.path.display(), self.source)
    }
}

/// `path` without the `/` and `/.` at its end, which name the same directory.
///
/// A look at `link/` or `link/.` follows the link, and one at `link` does not. A `..` stays,
/// because the name before it can be a link.
pub(crate) fn without_end(path: &Path) -> &Path {
    path.components().as_path()
}

/// The three roots.
#[derive(Debug, Clone)]
pub struct Roots {
    pub config: Decided,
    pub state: Decided,
    pub runtime: Decided,
}

impl Roots {
    /// Decide where everything lives.
    ///
    /// Later beats earlier: the platform defaults, then `bootstrap.toml`, then
    /// `--data-dir`, then the flag for one root. A flag beating a file is what
    /// lets somebody start a broken installation from a shell without editing
    /// anything.
    ///
    /// Each path is kept without a `/` or a `/.` at its end ([`without_end`]),
    /// so every command that looks at a root sees a link there.
    pub fn resolve(args: &RootArgs, bootstrap: &Bootstrap) -> Self {
        let mut roots = Self::platform_defaults();

        for (field, from) in [
            (&mut roots.state, bootstrap.state_dir.as_ref()),
            (&mut roots.runtime, bootstrap.runtime_dir.as_ref()),
        ] {
            if let Some(path) = from {
                *field = Decided {
                    path: path.clone(),
                    source: Source::Bootstrap,
                };
            }
        }

        // One directory holding both roots, which is what a container mounts.
        if let Some(data) = &args.data_dir {
            roots.config = Decided {
                path: data.join("config"),
                source: Source::DataDir,
            };
            roots.state = Decided {
                path: data.join("state"),
                source: Source::DataDir,
            };
        }

        for (field, from) in [
            (&mut roots.config, args.config_dir.as_ref()),
            (&mut roots.state, args.state_dir.as_ref()),
            (&mut roots.runtime, args.runtime_dir.as_ref()),
        ] {
            if let Some(path) = from {
                *field = Decided {
                    path: path.clone(),
                    source: Source::Flag,
                };
            }
        }

        for root in [&mut roots.config, &mut roots.state, &mut roots.runtime] {
            root.path = without_end(&root.path).to_path_buf();
        }
        roots
    }

    /// Where to look for `bootstrap.toml` before the roots are decided.
    ///
    /// The flags that name a config root, then the platform default. The file
    /// itself cannot move the config root, so this is the whole of the search
    /// and there is no second place to look.
    pub fn bootstrap_path(args: &RootArgs) -> PathBuf {
        let root = args
            .config_dir
            .clone()
            .or_else(|| args.data_dir.as_ref().map(|data| data.join("config")))
            .unwrap_or_else(|| Self::platform_defaults().config.path);
        root.join(Bootstrap::FILE)
    }

    /// The compiled-in answer for this platform.
    ///
    /// Public because a command that reads no configuration still has to be
    /// given roots, and the platform's are the honest ones to give it.
    pub fn platform_defaults() -> Self {
        Self::defaults_for(std::env::consts::OS)
    }

    /// The compiled-in answer for the system that `os` names, in the words of
    /// `std::env::consts::OS`, which is the `target_os` of the build.
    ///
    /// Linux and macOS get the paths of an installed server, so the service and
    /// every command of the CLI find the server with no flag. Any other
    /// system gets the working directory, because nothing installs the server
    /// there and somebody who runs it from a checkout does not need root to try
    /// it. A checkout on Linux or macOS names its own directory with
    /// `--data-dir` and `--runtime-dir`.
    ///
    /// The system is an argument, so a test on one system holds the answer of
    /// each. Each arm names its paths in the order config, state, runtime, in
    /// one array, because a test of the packaging reads the arms as text.
    fn defaults_for(os: &str) -> Self {
        let [config, state, runtime] = match os {
            "linux" => ["/etc/tadoru", "/var/lib/tadoru", "/run/tadoru"],
            "macos" => [
                "/usr/local/etc/tadoru",
                "/usr/local/var/lib/tadoru",
                "/usr/local/var/run/tadoru",
            ],
            _ => ["./data/config", "./data/state", "./data/run"],
        };
        Self {
            config: Decided {
                path: PathBuf::from(config),
                source: Source::Default,
            },
            state: Decided {
                path: PathBuf::from(state),
                source: Source::Default,
            },
            runtime: Decided {
                path: PathBuf::from(runtime),
                source: Source::Default,
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn args() -> RootArgs {
        RootArgs::default()
    }

    #[test]
    fn nothing_said_gives_the_platform_default() {
        let roots = Roots::resolve(&args(), &Bootstrap::default());
        assert_eq!(roots.config.source, Source::Default);
        assert_eq!(roots.state.source, Source::Default);
        let installed = cfg!(any(target_os = "linux", target_os = "macos"));
        assert_eq!(roots.config.path.is_absolute(), installed);
    }

    /// The three roots of the answer for `os`, as text, in the order config,
    /// state, runtime.
    fn roots_of(os: &str) -> [String; 3] {
        let roots = Roots::defaults_for(os);
        [roots.config, roots.state, roots.runtime].map(|root| {
            assert_eq!(root.source, Source::Default, "{os}");
            root.path.display().to_string()
        })
    }

    /// Linux and macOS get the paths of an installed server, and every other
    /// system keeps the working directory. Each answer is held here on one
    /// system, because the build of a system compiles only its own.
    #[test]
    fn each_system_gets_its_own_roots() {
        assert_eq!(
            roots_of("linux"),
            ["/etc/tadoru", "/var/lib/tadoru", "/run/tadoru"]
        );
        assert_eq!(
            roots_of("macos"),
            [
                "/usr/local/etc/tadoru",
                "/usr/local/var/lib/tadoru",
                "/usr/local/var/run/tadoru",
            ]
        );
        // The other names that `std::env::consts::OS` gives, a name in another
        // case, and no name at all.
        for os in [
            "freebsd",
            "openbsd",
            "netbsd",
            "dragonfly",
            "illumos",
            "solaris",
            "android",
            "ios",
            "windows",
            "macOS",
            "Linux",
            "",
        ] {
            assert_eq!(
                roots_of(os),
                ["./data/config", "./data/state", "./data/run"],
                "{os:?} gets the working directory"
            );
        }
    }

    /// The roots of macOS are all under `/usr/local`, which outlives a boot.
    /// macOS empties `/var/run` at boot, and launchd makes no directory for a
    /// service, so the runtime root is not there. No root holds a space, so a
    /// command needs no quotes for one.
    #[test]
    fn the_roots_of_macos_outlive_a_boot() {
        for root in roots_of("macos") {
            assert!(root.starts_with("/usr/local/"), "{root}");
            assert!(!root.contains(' '), "{root}");
        }
    }

    /// The build answers for the system that it was compiled for, which is
    /// what the service and the CLI read.
    #[test]
    fn this_build_answers_for_its_own_system() {
        let mine = Roots::platform_defaults();
        let said = [mine.config, mine.state, mine.runtime].map(|root| root.path);
        let expected = roots_of(std::env::consts::OS).map(PathBuf::from);
        assert_eq!(said, expected);
        #[cfg(target_os = "linux")]
        assert_eq!(said[0], PathBuf::from("/etc/tadoru"));
        #[cfg(target_os = "macos")]
        assert_eq!(said[0], PathBuf::from("/usr/local/etc/tadoru"));
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        assert_eq!(said[0], PathBuf::from("./data/config"));
        assert_eq!(
            Roots::bootstrap_path(&args()),
            said[0].join(Bootstrap::FILE),
            "the bootstrap file is looked for in the default config root"
        );
    }

    #[test]
    fn bootstrap_beats_the_default() {
        let bootstrap = Bootstrap {
            state_dir: Some("/opt/state".into()),
            ..Bootstrap::default()
        };
        let roots = Roots::resolve(&args(), &bootstrap);
        assert_eq!(roots.state.path, PathBuf::from("/opt/state"));
        assert_eq!(roots.state.source, Source::Bootstrap);
        assert_eq!(roots.config.source, Source::Default, "config was not named");
    }

    /// The file cannot move the directory it lives in. A `config_dir` setting
    /// would leave the resolved root holding no bootstrap file while the old
    /// one still controlled startup, so it is not a setting at all.
    #[test]
    fn bootstrap_cannot_move_the_config_root() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bootstrap.toml");
        std::fs::write(&path, "config_dir = \"/opt/conf\"\n").unwrap();

        let error = Bootstrap::read(&path).expect_err("there is no such setting");
        assert!(error.to_string().contains("config_dir"), "{error}");
    }

    #[test]
    fn data_dir_beats_bootstrap_and_sets_both() {
        let bootstrap = Bootstrap {
            state_dir: Some("/opt/state".into()),
            ..Bootstrap::default()
        };
        let args = RootArgs {
            data_dir: Some("/data".into()),
            ..args()
        };
        let roots = Roots::resolve(&args, &bootstrap);
        assert_eq!(roots.config.path, PathBuf::from("/data/config"));
        assert_eq!(roots.state.path, PathBuf::from("/data/state"));
        assert_eq!(roots.config.source, Source::DataDir);
    }

    /// Every command looks at a root by the path that is decided here, so a path given with an end
    /// of `/` or `/.` is kept without it. The rest of the path stays as it was given, a `..` too,
    /// because the name before it can be a link.
    #[test]
    fn a_root_is_kept_without_the_slash_or_the_dot_at_its_end() {
        for (given, kept) in [
            ("/srv/state", "/srv/state"),
            ("/srv/state/", "/srv/state"),
            ("/srv/state//", "/srv/state"),
            ("/srv/state/.", "/srv/state"),
            ("/srv/state/./", "/srv/state"),
            ("/srv/state/./.", "/srv/state"),
            ("/srv/state/..", "/srv/state/.."),
            ("/srv/state/../", "/srv/state/.."),
            ("./state/", "./state"),
            ("/", "/"),
            ("/.", "/"),
            (".", "."),
            ("./", "."),
        ] {
            let args = RootArgs {
                config_dir: Some(given.into()),
                runtime_dir: Some(given.into()),
                ..args()
            };
            let bootstrap = Bootstrap {
                state_dir: Some(given.into()),
                ..Bootstrap::default()
            };
            let roots = Roots::resolve(&args, &bootstrap);
            for root in [roots.config, roots.state, roots.runtime] {
                // As text: two paths compare as equal whatever their ends are.
                assert_eq!(root.path.as_os_str(), kept, "{given}");
            }
        }
    }

    /// The one that lets somebody start a broken installation from a shell.
    #[test]
    fn a_flag_beats_everything() {
        let bootstrap = Bootstrap {
            state_dir: Some("/opt/state".into()),
            ..Bootstrap::default()
        };
        let args = RootArgs {
            data_dir: Some("/data".into()),
            config_dir: Some("/tmp/rescue".into()),
            ..args()
        };
        let roots = Roots::resolve(&args, &bootstrap);
        assert_eq!(roots.config.path, PathBuf::from("/tmp/rescue"));
        assert_eq!(roots.config.source, Source::Flag);
        // And it moved only the root it named.
        assert_eq!(roots.state.path, PathBuf::from("/data/state"));
    }

    /// `--data-dir` sets the two roots and leaves the runtime directory alone,
    /// because a container's sockets do not belong in its data volume.
    #[test]
    fn data_dir_does_not_move_the_runtime_directory() {
        let args = RootArgs {
            data_dir: Some("/data".into()),
            ..args()
        };
        let roots = Roots::resolve(&args, &Bootstrap::default());
        assert_eq!(roots.runtime.source, Source::Default);
    }

    /// The search uses the flags and the platform default. Nothing in the file
    /// can move the directory the file is looked for in.
    #[test]
    fn the_bootstrap_file_is_looked_for_before_it_is_read() {
        let args = RootArgs {
            config_dir: Some("/tmp/rescue".into()),
            ..args()
        };
        assert_eq!(
            Roots::bootstrap_path(&args),
            PathBuf::from("/tmp/rescue/bootstrap.toml")
        );

        let args = RootArgs {
            data_dir: Some("/data".into()),
            ..RootArgs::default()
        };
        assert_eq!(
            Roots::bootstrap_path(&args),
            PathBuf::from("/data/config/bootstrap.toml")
        );
    }

    #[test]
    fn a_missing_bootstrap_file_is_ordinary() {
        let bootstrap = Bootstrap::read(Path::new("/nonexistent/bootstrap.toml")).unwrap();
        assert!(bootstrap.state_dir.is_none());
    }

    /// Absent is ordinary; unparsable is somebody's mistake, and starting on
    /// defaults would hide it.
    #[test]
    fn a_damaged_bootstrap_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bootstrap.toml");
        std::fs::write(&path, "state_dir = ").unwrap();

        let error = Bootstrap::read(&path).expect_err("half a line is not TOML");
        assert!(error.to_string().contains("bootstrap.toml"), "{error}");
    }

    /// The uid of this test, which the tests of a reader that is root give as the
    /// uid of root, so a file that the test makes is a file of root.
    #[cfg(unix)]
    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// A `bootstrap.toml` in a new directory, with `mode`.
    #[cfg(unix)]
    fn file_with_mode(text: &str, mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(Bootstrap::FILE);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        (dir, path)
    }

    /// The refusal of a reader that is root names the path, the owner, the mode
    /// and the names, and the file that passes.
    #[cfg(unix)]
    fn assert_refused(error: &ConfigError, path: &Path, owner: u32, mode: &str, what: &str) {
        let said = error.to_string();
        assert_eq!(error.file, path, "{said}");
        assert!(said.starts_with(&path.display().to_string()), "{said}");
        assert!(
            said.contains(&format!("It is {what}, of uid {owner} with mode {mode}")),
            "{said}"
        );
        assert!(
            said.contains("Put a new file of root in its place, which passes: "),
            "{said}"
        );
        assert!(error.line.is_none() && error.setting.is_none(), "{error:?}");
    }

    /// A file of root at 0644, read by root, passes and says what it says. Break:
    /// the owner compared with a uid that is not the uid of root.
    #[cfg(unix)]
    #[test]
    fn root_reads_a_file_of_root_with_mode_0644() {
        let (_dir, path) = file_with_mode("state_dir = \"/opt/state\"\n", 0o644);
        let bootstrap = Bootstrap::read_as(&path, Some(me())).unwrap();
        assert_eq!(bootstrap.state_dir, Some(PathBuf::from("/opt/state")));

        // 0600 and 0400 hold no write of the group or of others either.
        for mode in [0o600, 0o400, 0o640] {
            let (_dir, path) = file_with_mode("", mode);
            Bootstrap::read_as(&path, Some(me())).unwrap();
        }
    }

    /// A file of another owner is refused to root: that owner chooses where the
    /// command of root reads and writes. Break: the check of the owner dropped.
    #[cfg(unix)]
    #[test]
    fn root_refuses_a_file_of_another_owner() {
        let (_dir, path) = file_with_mode("state_dir = \"/opt/state\"\n", 0o644);
        let root = me().wrapping_add(1);
        let error = Bootstrap::read_as(&path, Some(root)).expect_err("another owner");
        assert_refused(&error, &path, me(), "0644", "a regular file");
        assert!(error.to_string().contains(" and one name. "), "{error}");
        assert!(
            error.to_string().ends_with(
                "mode 0644, move it onto this path with mv -fT on Linux or mv -fh on macOS, \
                     then run the command again, which checks the file"
            ),
            "{error}"
        );
    }

    /// A file that its group can write is refused to root, and one that others can
    /// write too. Break: the mask of the mode without the bit of the group.
    #[cfg(unix)]
    #[test]
    fn root_refuses_a_file_that_its_group_or_others_can_write() {
        for (mode, shown) in [(0o664, "0664"), (0o646, "0646"), (0o666, "0666")] {
            let (_dir, path) = file_with_mode("", mode);
            let error = Bootstrap::read_as(&path, Some(me())).expect_err(shown);
            assert_refused(&error, &path, me(), shown, "a regular file");
        }
    }

    /// A link is refused to root, even to a file of root at 0644: the open does not
    /// follow it, so the place of the link cannot choose the file. A link that
    /// points nowhere is refused too, and is not a missing file. Break: the open
    /// without `O_NOFOLLOW`.
    #[cfg(unix)]
    #[test]
    fn root_refuses_a_link_even_to_a_file_of_root() {
        let (dir, target) = file_with_mode("state_dir = \"/opt/state\"\n", 0o644);
        Bootstrap::read_as(&target, Some(me())).unwrap();
        let link = dir.path().join("linked.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = Bootstrap::read_as(&link, Some(me())).expect_err("a link");
        let owner = std::os::unix::fs::MetadataExt::uid(&std::fs::symlink_metadata(&link).unwrap());
        assert!(
            error
                .to_string()
                .contains(&format!("It is a link, of uid {owner} with mode ")),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains("Put a new file of root in its place, which passes: "),
            "{error}"
        );

        let dangling = dir.path().join("nowhere.toml");
        std::os::unix::fs::symlink(dir.path().join("absent"), &dangling).unwrap();
        let error = Bootstrap::read_as(&dangling, Some(me())).expect_err("a link to nothing");
        assert!(error.to_string().contains("It is a link"), "{error}");
    }

    /// A directory at the name is refused to root, named as one. Break: the kind
    /// of the open file not checked.
    #[cfg(unix)]
    #[test]
    fn root_refuses_a_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(Bootstrap::FILE);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = Bootstrap::read_as(&path, Some(me())).expect_err("a directory");
        assert_refused(&error, &path, me(), "0755", "a directory");
    }

    /// A named pipe at the name is refused to root at once, and does not wait for
    /// a writer. Break: the open without `O_NONBLOCK`, which waits here for good.
    #[cfg(unix)]
    #[test]
    fn root_refuses_a_named_pipe_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(Bootstrap::FILE);
        // rustix offers no `mkfifoat` on every Unix, so the tool makes the pipe.
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo runs on every Unix");
        assert!(made.success(), "mkfifo said {made}");

        let (sent, got) = std::sync::mpsc::channel();
        let reading = path.clone();
        std::thread::spawn(move || {
            let _ = sent.send(Bootstrap::read_as(&reading, Some(me())).map(|_| ()));
        });
        let error = got
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the read waited on the pipe")
            .expect_err("a named pipe");
        assert!(
            error
                .to_string()
                .contains("It is neither a regular file nor a directory"),
            "{error}"
        );
    }

    /// A missing file stays the ordinary case for root. Break: a missing file
    /// refused, or read as a link.
    #[cfg(unix)]
    #[test]
    fn root_reads_no_file_as_the_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(Bootstrap::FILE);
        let bootstrap = Bootstrap::read_as(&path, Some(me())).unwrap();
        assert!(bootstrap.state_dir.is_none() && bootstrap.runtime_dir.is_none());
    }

    /// A damaged file of root is still a parse error with its line for root, so
    /// `tadoru health` takes it as it takes any damaged file.
    #[cfg(unix)]
    #[test]
    fn root_reads_a_damaged_file_of_root_as_damaged() {
        let (_dir, path) = file_with_mode("\nstate_dir = ", 0o644);
        let error = Bootstrap::read_as(&path, Some(me())).expect_err("half a line");
        assert_eq!(error.line, Some(2), "{error}");
    }

    /// A user who is not root reads a file of another owner, a file that its group
    /// can write and a link, as before. Break: the checks of root for every reader.
    #[cfg(unix)]
    #[test]
    fn a_user_who_is_not_root_reads_as_before() {
        let (dir, path) = file_with_mode("state_dir = \"/opt/state\"\n", 0o664);
        let read = Bootstrap::read_as(&path, None).unwrap();
        assert_eq!(read.state_dir, Some(PathBuf::from("/opt/state")));
        let link = dir.path().join("linked.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Bootstrap::read_as(&link, None).unwrap().state_dir.is_some());
    }

    /// A report of a bug gets no wait at a named pipe, one behind a link too, and no
    /// memory full of a file that never ends, as root and as another user. The start
    /// takes a longer file and an empty device as it did. Breaks: a plain read in the
    /// report, no bound for root, the bound of the report in the start.
    #[cfg(unix)]
    #[test]
    fn a_report_reads_with_a_bound_and_the_start_as_it_is() {
        let limit = Some(Bootstrap::MAX_REPORT_BYTES);
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .expect("mkfifo runs on every Unix");
        assert!(made.success(), "mkfifo said {made}");
        let link = dir.path().join("linked.toml");
        std::os::unix::fs::symlink(&pipe, &link).unwrap();
        for path in [pipe, link] {
            let (sent, got) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = sent.send(Bootstrap::read_up_to(&path, None, limit).map(|_| ()));
            });
            let error = got
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("the read waited on the pipe")
                .expect_err("a named pipe");
            assert!(error.to_string().contains("not a regular file"), "{error}");
        }

        let most = usize::try_from(Bootstrap::MAX_REPORT_BYTES).unwrap();
        let (_dir, path) = file_with_mode(&"#".repeat(most), 0o644);
        let (_more, past) = file_with_mode(&"#".repeat(most + 1), 0o644);
        for reader in [None, Some(me())] {
            assert!(Bootstrap::read_up_to(&path, reader, limit).is_ok());
            let error = Bootstrap::read_up_to(&past, reader, limit).expect_err("too large");
            assert!(error.to_string().contains("more than"), "{error}");
            assert!(Bootstrap::read_as(&past, reader).is_ok());
        }
        let null = dir.path().join("null.toml");
        std::os::unix::fs::symlink("/dev/null", &null).unwrap();
        assert!(Bootstrap::read_as(&null, None).is_ok());
    }

    /// `read` asks the effective user of the process: as a user who is not root, a
    /// file of mode 0664 passes; as root, where the test runs so, it is refused.
    /// Break: the question of root turned round.
    #[cfg(unix)]
    #[test]
    fn read_asks_the_effective_user() {
        let (_dir, path) = file_with_mode("", 0o664);
        let read = Bootstrap::read(&path);
        if rustix::process::geteuid().is_root() {
            assert_refused(&read.unwrap_err(), &path, 0, "0664", "a regular file");
        } else {
            read.unwrap();
        }
    }

    /// On macOS, a file of root at 0644 with an entry of an access control list is
    /// refused to root, and the refusal names `ls -le` and `chmod -N`. Break: the
    /// list not read.
    #[cfg(target_os = "macos")]
    #[test]
    fn root_refuses_a_file_with_an_access_control_list() {
        let (_dir, path) = file_with_mode("", 0o644);
        Bootstrap::read_as(&path, Some(me())).unwrap();
        let entry = exacl::AclEntry::allow_group("everyone", exacl::Perm::WRITE, None);
        exacl::setfacl(&[&path], &[entry], None).unwrap();
        let error = Bootstrap::read_as(&path, Some(me())).expect_err("an access control list");
        let said = error.to_string();
        assert_eq!(error.file, path, "{said}");
        assert!(
            said.contains("an access control list of 1 entry, which ls -le shows"),
            "{said}"
        );
        assert!(
            said.contains("remove any list from it with chmod -N"),
            "{said}"
        );
    }

    /// The open file of `path` and what its open saw, for the seam of the list.
    #[cfg(unix)]
    fn opened(path: &Path) -> (std::fs::File, std::fs::Metadata, Seen) {
        let opened = std::fs::File::open(path).unwrap();
        let held = opened.metadata().unwrap();
        let seen = Seen::of(Kind::of(&held), &held);
        (opened, held, seen)
    }

    /// A list with no entry in two reads passes, and an entry in either read is
    /// refused with its count. Break: one read of the list.
    #[cfg(unix)]
    #[test]
    fn the_list_is_read_twice_and_any_entry_refuses() {
        let (_dir, path) = file_with_mode("", 0o644);
        let (file, held, seen) = opened(&path);
        let reads = std::cell::Cell::new(0);
        refuse_an_acl_with(&path, &file, &held, seen, |_| {
            reads.set(reads.get() + 1);
            Ok(0)
        })
        .unwrap();
        assert_eq!(reads.get(), 2);

        let reads = std::cell::Cell::new(0);
        let error = refuse_an_acl_with(&path, &file, &held, seen, |_| {
            reads.set(reads.get() + 1);
            Ok(if reads.get() == 2 { 2 } else { 0 })
        })
        .expect_err("an entry in the second read");
        assert_eq!(
            error.to_string(),
            file_with_an_acl(&path, seen, 2).to_string()
        );

        // An entry in the first read and none in the second is refused too, with
        // the count of the first.
        let reads = std::cell::Cell::new(0);
        let error = refuse_an_acl_with(&path, &file, &held, seen, |_| {
            reads.set(reads.get() + 1);
            Ok(if reads.get() == 1 { 1 } else { 0 })
        })
        .expect_err("an entry in the first read");
        assert_eq!(
            error.to_string(),
            file_with_an_acl(&path, seen, 1).to_string()
        );
    }

    /// A path that names another file than the open one is refused before the
    /// list is read, so the reader never runs. Break: the look at the path dropped.
    #[cfg(unix)]
    #[test]
    fn a_path_of_another_file_is_refused_before_the_read() {
        let (dir, path) = file_with_mode("", 0o644);
        let (file, held, seen) = opened(&path);
        let other = dir.path().join("other.toml");
        std::fs::write(&other, "").unwrap();
        let error = refuse_an_acl_with(&other, &file, &held, seen, |_| {
            panic!("the list of another file was read")
        })
        .expect_err("another file at the path");
        assert_eq!(error.to_string(), moved_file(&other).to_string());
    }

    /// Two files of one directory have one device and two inodes, as the identity
    /// tells them. Break: the inode left out of the identity.
    #[cfg(unix)]
    #[test]
    fn two_files_have_two_identities() {
        let (dir, path) = file_with_mode("", 0o644);
        let other = dir.path().join("other.toml");
        std::fs::write(&other, "").unwrap();
        let one = Identity::of(&std::fs::symlink_metadata(&path).unwrap());
        let two = Identity::of(&std::fs::symlink_metadata(&other).unwrap());
        assert_eq!(one.dev, two.dev);
        assert_ne!(one.ino, two.ino);
    }

    /// A reader of the list that fails gives the refusal of a file that does not
    /// read, with the error of the reader. Break: the error read as an empty list.
    #[cfg(unix)]
    #[test]
    fn a_list_that_does_not_read_is_refused() {
        let (_dir, path) = file_with_mode("", 0o644);
        let (file, held, seen) = opened(&path);
        let error = refuse_an_acl_with(&path, &file, &held, seen, |_| {
            Err(std::io::Error::other("the list is gone"))
        })
        .expect_err("a reader that fails");
        assert_eq!(error.file, path);
        assert_eq!(error.problem, "the list is gone");
    }

    /// Another file put at the name during the last read of the list is refused as
    /// a file that something replaces. Break: the path not looked at after the read.
    #[cfg(unix)]
    #[test]
    fn a_name_swapped_during_the_read_is_refused() {
        let (dir, path) = file_with_mode("", 0o644);
        let (file, held, seen) = opened(&path);
        let reads = std::cell::Cell::new(0);
        let error = refuse_an_acl_with(&path, &file, &held, seen, |path| {
            reads.set(reads.get() + 1);
            if reads.get() == 2 {
                std::fs::rename(path, dir.path().join("away.toml"))?;
                std::fs::write(path, "")?;
            }
            Ok(0)
        })
        .expect_err("another file at the name");
        assert_eq!(error.to_string(), moved_file(&path).to_string());
    }

    /// The same file at the name with a new time of change, as a rename away and
    /// back leaves it, is refused too. In its last read, the reader changes the time
    /// and waits, up to 5 seconds, for the clock of the file system to move it.
    /// Break: the time of change not compared.
    #[cfg(unix)]
    #[test]
    fn a_name_with_a_new_time_of_change_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_dir, path) = file_with_mode("", 0o644);
        let (file, held, seen) = opened(&path);
        let first = Identity::of(&held);
        let reads = std::cell::Cell::new(0);
        let error = refuse_an_acl_with(&path, &file, &held, seen, |path| {
            reads.set(reads.get() + 1);
            if reads.get() < 2 {
                return Ok(0);
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
                let now = Identity::of(&std::fs::symlink_metadata(path)?);
                if now != first {
                    assert_eq!((now.dev, now.ino), (first.dev, first.ino));
                    return Ok(0);
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the time of change never moved"
                );
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        })
        .expect_err("a new time of change");
        assert_eq!(error.to_string(), moved_file(&path).to_string());
    }

    /// A second name of the file is refused to root, even for a file of root at
    /// 0644, and the refusal counts the names. Break: the count of the names not
    /// checked.
    #[cfg(unix)]
    #[test]
    fn root_refuses_a_file_with_a_second_name() {
        let (dir, path) = file_with_mode("state_dir = \"/opt/state\"\n", 0o644);
        std::fs::hard_link(&path, dir.path().join("second.toml")).unwrap();
        let error = Bootstrap::read_as(&path, Some(me())).expect_err("two names");
        assert_refused(&error, &path, me(), "0644 and 2 names", "a regular file");
    }

    /// The rule over every owner, mode and count of names: root takes a regular
    /// file exactly where root owns it, it has one name, and neither its group nor
    /// others can write it, and nothing that is not a regular file. Break: the
    /// special bits read as the bits of a write.
    #[test]
    fn root_takes_exactly_a_regular_file_of_root_that_no_other_writes() {
        let seen = |kind, owner, mode, links| Seen {
            kind,
            owner,
            mode,
            links,
        };
        for mode in 0..=0o7777 {
            for owner in [0, 1, 1000] {
                for links in [0, 1, 2, 3] {
                    let expected = owner == 0 && mode & 0o022 == 0 && links == 1;
                    assert_eq!(
                        trusted(seen(Kind::Regular, owner, mode, links), 0),
                        expected,
                        "{mode:o} {owner} {links}"
                    );
                    for kind in [Kind::Link, Kind::Directory, Kind::Other] {
                        assert!(
                            !trusted(seen(kind, owner, mode, links), 0),
                            "{kind:?} {mode:o}"
                        );
                    }
                }
            }
        }
        // The kind bits of `st_mode` above the mode do not change the answer.
        assert!(trusted(seen(Kind::Regular, 0, 0o100_644, 1), 0));
    }

    /// The troubleshooting page quotes the refusal as the binary prints it, and the
    /// refusal of a regular file asks for a new file, not a change in place. Break: a
    /// word of the refusal changed and the page not.
    #[test]
    fn the_troubleshooting_page_quotes_the_refusal() {
        let page =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/server/troubleshooting.md");
        let page = std::fs::read_to_string(page).unwrap();
        let path = Path::new("/etc/tadoru/bootstrap.toml");
        let seen = Seen {
            kind: Kind::Regular,
            owner: 998,
            mode: 0o100_644,
            links: 1,
        };
        let refusal = untrusted_file(path, seen);
        let line = format!("tadoru secret: {refusal}\n");
        assert!(page.contains(&line), "the page does not quote {line}");
        let said = refusal.to_string();
        assert!(!said.contains("chown") && !said.contains("chmod"), "{said}");

        // The refusal of an access control list, which a build for Unix holds.
        #[cfg(unix)]
        {
            let path = Path::new("/usr/local/etc/tadoru/bootstrap.toml");
            let seen = Seen { owner: 0, ..seen };
            let line = format!("tadoru secret: {}\n", file_with_an_acl(path, seen, 1));
            assert!(page.contains(&line), "the page does not quote {line}");
        }
    }

    #[test]
    fn an_unknown_key_in_bootstrap_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bootstrap.toml");
        std::fs::write(&path, "config_dirs = \"/opt\"\n").unwrap();

        let error = Bootstrap::read(&path).expect_err("a misspelled key is a mistake");
        assert!(error.to_string().contains("config_dirs"), "{error}");
    }
}
