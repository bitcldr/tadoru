//! Where every file lives, decided once at startup.
//!
//! Two roots: a config root holding text a person edits, and a state root
//! holding data the machine manages. The split is what makes the rest of the
//! rules statable, because "do not hand-edit the state root" is a sentence an
//! operator can follow and "do not hand-edit some of these files" is not.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::ConfigError;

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
    pub const FILE: &'static str = "bootstrap.toml";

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

    /// [`Bootstrap::read`] for a reader that is root where `root` is the uid of
    /// root, and for one that is not where it is `None`.
    ///
    /// A seam: the tests give their own uid as the uid of root, so they make the
    /// files of root and of another owner as a normal user.
    fn read_as(path: &Path, root: Option<u32>) -> Result<Self, ConfigError> {
        let read = match root {
            None => match std::fs::read_to_string(path) {
                Ok(text) => Some(text),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(source) => return Err(ConfigError::unreadable(path, &source)),
            },
            Some(root) => read_of_root(path, root)?,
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
fn read_of_root(path: &Path, root: u32) -> Result<Option<String>, ConfigError> {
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
    let mut text = String::new();
    (&opened)
        .read_to_string(&mut text)
        .map_err(|error| ConfigError::unreadable(path, &error))?;
    Ok(Some(text))
}

#[cfg(not(unix))]
fn read_of_root(path: &Path, _root: u32) -> Result<Option<String>, ConfigError> {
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
    /// Development on macOS uses the working directory, because somebody
    /// running the binary from a checkout does not need root to try it.
    ///
    /// Public because a command that reads no configuration still has to be
    /// given roots, and the platform's are the honest ones to give it.
    pub fn platform_defaults() -> Self {
        let (config, state, runtime) = if cfg!(target_os = "linux") {
            ("/etc/tadoru", "/var/lib/tadoru", "/run/tadoru")
        } else {
            ("./data/config", "./data/state", "./data/run")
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
        assert!(roots.config.path.is_absolute() || cfg!(not(target_os = "linux")));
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
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../manual/server/troubleshooting.md");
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
