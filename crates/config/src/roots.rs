//! Where every file lives, decided once at startup.
//!
//! Two roots: a config root holding text a person edits, and a state root
//! holding data the machine manages. The split is what makes the rest of the
//! rules statable, because "do not hand-edit the state root" is a sentence an
//! operator can follow and "do not hand-edit some of these files" is not.
//!
//! See `docs/03-config-store-and-api/01-storage-roots.md`.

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
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => return Err(ConfigError::unreadable(path, &source)),
        };
        toml::from_str(&text).map_err(|source| ConfigError::unparsable(path, &source, &text))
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
    /// given roots, and the platform's are the honest ones to give it
    /// (`06-config-cli.md`).
    pub fn platform_defaults() -> Self {
        let (config, state, runtime) = if cfg!(target_os = "linux") {
            ("/etc/ariadne", "/var/lib/ariadne", "/run/ariadne")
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

    #[test]
    fn an_unknown_key_in_bootstrap_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bootstrap.toml");
        std::fs::write(&path, "config_dirs = \"/opt\"\n").unwrap();

        let error = Bootstrap::read(&path).expect_err("a misspelled key is a mistake");
        assert!(error.to_string().contains("config_dirs"), "{error}");
    }
}
