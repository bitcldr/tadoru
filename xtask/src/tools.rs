//! What the release build runs and with which variables. The tools are the pins of the planned
//! commit: the channel of `rust-toolchain.toml`, and zig and cargo-zigbuild of
//! `mise.toml`. The helper resolves each through mise, checks the version it reports, and
//! starts the builds with an empty environment and an allowlist, so nothing of the runner but
//! the places of its files reaches the bytes of a release.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::run::{self, Vars};

/// What the console build and every call of mise take from the runner. Each one says where a
/// program or its files are, and none changes the bytes of the console: the programs (`PATH`),
/// the home and temporary directories, where mise keeps its tools, cache and trust records
/// (`XDG_*_HOME` and `MISE_*_DIR`), and the configuration files that the runner trusts
/// (`MISE_TRUSTED_CONFIG_PATHS`), without which `mise exec` refuses the checkout. No variable
/// that names a configuration of mise passes: `Mise` sets those.
const CONSOLE_VARIABLES: [&str; 10] = [
    "PATH",
    "HOME",
    "TMPDIR",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "MISE_DATA_DIR",
    "MISE_CACHE_DIR",
    "MISE_STATE_DIR",
    "MISE_TRUSTED_CONFIG_PATHS",
];

/// What the server build takes from the runner: the programs, the home and temporary
/// directories, the stores of cargo and rustup, and the configuration files that the runner
/// trusts. Where `cargo` on `PATH` is a shim of mise, the shim reads `mise.toml` of the
/// checkout, and mise refuses that file without `MISE_TRUSTED_CONFIG_PATHS` because it has a
/// `[settings]` table. The rest it gets from the helper. Cargo still reads its configuration
/// files, so `refuse_cargo_configs` refuses every one outside the repository first.
const SERVER_VARIABLES: [&str; 6] = [
    "PATH",
    "HOME",
    "TMPDIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "MISE_TRUSTED_CONFIG_PATHS",
];

/// The key of cargo-zigbuild in `mise.toml`.
const ZIGBUILD_KEY: &str = "\"aqua:rust-cross/cargo-zigbuild\"";

/// Every call of mise reads the configuration of the checkout alone: no global or system file,
/// no file of the configuration directory, and none in a directory above the checkout, whose
/// `[env]` could set a variable that the allowlist keeps out, such as `NODE_ENV`. The files it
/// names are in a new directory that holds nothing, removed when the build ends.
pub struct Mise {
    dir: PathBuf,
    ceiling: PathBuf,
}

impl Mise {
    /// A new empty directory in the temporary directory, for the checkout whose top level is
    /// `top`.
    pub fn new(top: &Path) -> Result<Self, Error> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.subsec_nanos());
        let name = format!("tadoru-release-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).map_err(|source| Error::BuildFile {
            path: dir.clone(),
            source,
        })?;
        let ceiling = top.parent().unwrap_or(top).to_owned();
        Ok(Self { dir, ceiling })
    }

    fn vars(&self) -> [(&'static str, OsString); 4] {
        [
            (
                "MISE_GLOBAL_CONFIG_FILE",
                self.dir.join("global.toml").into(),
            ),
            (
                "MISE_SYSTEM_CONFIG_FILE",
                self.dir.join("system.toml").into(),
            ),
            ("MISE_CONFIG_DIR", self.dir.join("config").into()),
            ("MISE_CEILING_PATHS", self.ceiling.clone().into()),
        ]
    }

    /// The variables of the console build: the allowlist and the configuration of the checkout
    /// alone. Not `MISE_LOCKED`: mise.lock holds linux-x64 and macos-arm64 only, so a local build
    /// on another platform has no entry, and a locked install would fail there.
    pub fn console_vars(&self) -> Vec<(&'static str, OsString)> {
        let mut vars = passed(&CONSOLE_VARIABLES);
        vars.extend(self.vars());
        vars
    }

    /// The path of a tool of `mise.toml`, as mise resolves it in `dir`, with the lock of
    /// mise.lock required, whatever `MISE_LOCKFILE` the runner sets.
    fn which(&self, dir: &Path, tool: &str) -> Result<PathBuf, Error> {
        let mut vars = self.console_vars();
        vars.extend([
            ("MISE_LOCKFILE", "true".into()),
            ("MISE_LOCKED", "true".into()),
        ]);
        let found = run::output_with(dir, "mise", &["which", tool], Vars::Only(&vars))?;
        Ok(PathBuf::from(found.trim_end()))
    }
}

impl Drop for Mise {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn passed(names: &[&'static str]) -> Vec<(&'static str, OsString)> {
    names
        .iter()
        .filter_map(|&name| std::env::var_os(name).map(|value| (name, value)))
        .collect()
}

/// The release of one commit: its time and its commit. The binary names the version of its
/// Cargo.toml, which the plan checked.
pub struct Release<'a> {
    pub time: u64,
    pub sha: &'a str,
}

/// The server build: cargo-zigbuild, and the variables it starts with.
pub struct Server {
    pub zigbuild: PathBuf,
    pub vars: Vec<(&'static str, OsString)>,
}

impl Server {
    /// Reads the pins at `HEAD` of `dir`, whose top level is `top`, resolves zig and
    /// cargo-zigbuild through mise, and refuses any tool that reports another version than its
    /// pin, cargo and rustc included, before anything is built.
    pub fn prepare(
        dir: &Path,
        top: &Path,
        release: &Release<'_>,
        mise: &Mise,
    ) -> Result<Self, Error> {
        let channel = pin(dir, "rust-toolchain.toml", "[toolchain]", "channel")?;
        let zig_pin = pin(dir, "mise.toml", "[tools]", "zig")?;
        let zigbuild_pin = pin(dir, "mise.toml", "[tools]", ZIGBUILD_KEY)?;
        let zig = mise.which(dir, "zig")?;
        let zigbuild = mise.which(dir, "cargo-zigbuild")?;
        let home =
            PathBuf::from(std::env::var_os("HOME").ok_or(Error::MissingVariable { name: "HOME" })?);
        let store = |name: &str, default: &str| {
            std::env::var_os(name).map_or_else(|| home.join(default), PathBuf::from)
        };
        let cargo_home = store("CARGO_HOME", ".cargo");
        refuse_cargo_configs(&cargo_home, top)?;
        let rustflags = remap(&[
            (cargo_home, "/cargo"),
            (store("RUSTUP_HOME", ".rustup"), "/rustup"),
            (top.to_owned(), "/src"),
        ])?;
        let mut vars = passed(&SERVER_VARIABLES);
        vars.extend([
            ("CARGO_ZIGBUILD_ZIG_PATH", zig.clone().into_os_string()),
            ("RUSTUP_TOOLCHAIN", channel.clone().into()),
            ("SOURCE_DATE_EPOCH", release.time.to_string().into()),
            ("TADORU_COMMIT", release.sha.into()),
            ("CARGO_BUILD_JOBS", "2".into()),
            ("CARGO_INCREMENTAL", "0".into()),
            ("RUSTFLAGS", rustflags.into()),
        ]);
        let only = Vars::Only(&vars);
        let checks = [
            (zig.as_path(), "version", zig_pin.clone()),
            (
                zigbuild.as_path(),
                "--version",
                format!("cargo-zigbuild {zigbuild_pin}"),
            ),
            (Path::new("cargo"), "--version", format!("cargo {channel}")),
            (Path::new("rustc"), "--version", format!("rustc {channel}")),
        ];
        for (program, flag, pinned) in checks {
            let program = program.to_string_lossy();
            let found = run::output_with(dir, &program, &[flag], only)?;
            let found = found.trim_end();
            // cargo and rustc add their commit and date after a space.
            if found != pinned && !found.starts_with(&format!("{pinned} ")) {
                return Err(Error::ToolVersion {
                    program: program.into_owned(),
                    found: found.to_owned(),
                    pinned,
                });
            }
        }
        Ok(Self { zigbuild, vars })
    }

    /// The binaries embed the console in `dir`, in place of `console/out` of the checkout. The
    /// build script of the crate that embeds it reads the variable.
    pub fn console(&mut self, dir: &Path) -> Result<(), Error> {
        let dir = std::fs::canonicalize(dir).map_err(|source| Error::BuildFile {
            path: dir.to_owned(),
            source,
        })?;
        self.vars.push(("TADORU_CONSOLE_DIR", dir.into()));
        Ok(())
    }
}

/// The value of `key` in `table` of the file `name` at `HEAD`.
fn pin(dir: &Path, name: &'static str, table: &str, key: &'static str) -> Result<String, Error> {
    let text = String::from_utf8_lossy(&file_at_head(dir, name)?).into_owned();
    value(&text, table, key)
        .map(str::to_owned)
        .ok_or(Error::MissingPin { file: name, key })
}

/// A file as the commit at `HEAD` holds it, not as the work tree does after a build step ran.
pub fn file_at_head(dir: &Path, path: &str) -> Result<Vec<u8>, Error> {
    file_at(dir, "HEAD", path)
}

/// A file as the commit `commit` holds it.
pub fn file_at(dir: &Path, commit: &str, path: &str) -> Result<Vec<u8>, Error> {
    run::bytes(
        dir,
        "git",
        &["cat-file", "blob", &format!("{commit}:{path}")],
    )
}

/// The quoted value of `key = "..."` in `table`, such as `[toolchain]`, of a TOML file that
/// writes one key per line.
fn value<'a>(text: &'a str, table: &str, key: &str) -> Option<&'a str> {
    let mut current = "";
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            current = line;
        } else if current == table
            && let Some((name, value)) = line.split_once('=')
            && name.trim() == key
        {
            return value.trim().strip_prefix('"')?.strip_suffix('"');
        }
    }
    None
}

/// Refuses every configuration file of cargo outside the repository: in `cargo_home`, and in a
/// directory above the checkout whose top level is `top`. An `[env]`, a `[profile]` or a
/// `rustflags` there would change a release. `.cargo/config.toml` of the repository is committed,
/// so it is part of the release.
fn refuse_cargo_configs(cargo_home: &Path, top: &Path) -> Result<(), Error> {
    let above = top.ancestors().skip(1).map(|dir| dir.join(".cargo"));
    for dir in std::iter::once(cargo_home.to_owned()).chain(above) {
        for name in ["config", "config.toml"] {
            let path = dir.join(name);
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(Error::CargoConfig { path });
            }
        }
    }
    Ok(())
}

/// `RUSTFLAGS` that write each path as its short name in the binaries, so no path of the
/// machine that built them reaches a release. RUSTFLAGS splits at spaces, so a path with one is
/// refused.
fn remap(paths: &[(PathBuf, &str)]) -> Result<String, Error> {
    let mut flags = Vec::new();
    for (path, short) in paths {
        let text = path.to_string_lossy();
        if text.chars().any(char::is_whitespace) {
            return Err(Error::SpaceInPath { path: path.clone() });
        }
        flags.push(format!("--remap-path-prefix={text}={short}"));
    }
    Ok(flags.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_is_read_from_its_table() {
        let file = "# a pin\n[toolchain]\nchannel = \"1.100.0\"\nprofile = \"minimal\"\n";
        assert_eq!(value(file, "[toolchain]", "channel"), Some("1.100.0"));
        assert_eq!(
            value("[other]\nchannel = \"1.0.0\"\n", "[toolchain]", "channel"),
            None
        );
        assert_eq!(
            value("[toolchain]\nchannel = 1\n", "[toolchain]", "channel"),
            None
        );
        let tools = "[tools]\nzig = \"0.17.0\"\n\"aqua:rust-cross/cargo-zigbuild\" = \"0.24.0\"\n";
        assert_eq!(value(tools, "[tools]", ZIGBUILD_KEY), Some("0.24.0"));
    }

    #[test]
    fn a_path_with_a_space_is_not_remapped() {
        let found = remap(&[(PathBuf::from("/a b"), "/src")]);
        assert!(matches!(found, Err(Error::SpaceInPath { .. })));
    }
}
