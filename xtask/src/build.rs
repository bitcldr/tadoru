//! `release build`: in the checkout of the planned commit, after `check-plan` proved it. The
//! console once, or the console that `release console` built in an earlier job, the server once for
//! both Linux targets with `cargo zigbuild`, then the archives, the install script, `SHA256SUMS` and
//! the copy of the plan in the output directory. The binary of the macOS archive comes from a job on
//! macOS, where the plan names that archive: a link for macOS needs the SDK of Apple. The archives
//! take every file but the binary from the commit, and so does the script, not from the work tree
//! that the build steps ran in.

use std::path::{Path, PathBuf};

use crate::archive::{self, Entry, Mode};
use crate::binary;
use crate::checkout;
use crate::dev;
use crate::error::Error;
use crate::plan::{self, PAYLOAD_COPY};
use crate::run;
use crate::tools::{self, Mise, Server};

/// The two Linux targets of a release, which are the platforms of the image too.
#[derive(Debug, Clone, Copy)]
pub enum Arch {
    Amd64,
    Arm64,
}

impl Arch {
    pub const ALL: [Self; 2] = [Self::Amd64, Self::Arm64];

    /// The name in the image index.
    pub fn name(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    /// The Rust target, which names the directory of its build.
    pub fn triple(self) -> &'static str {
        match self {
            Self::Amd64 => "x86_64-unknown-linux-gnu",
            Self::Arm64 => "aarch64-unknown-linux-gnu",
        }
    }

    /// The binary of this target, under `dir`.
    pub fn binary(self, dir: &Path) -> PathBuf {
        dir.join(TARGET_DIR)
            .join(self.triple())
            .join("release/tadoru")
    }
}

/// A target of a release: each has one archive.
#[derive(Debug, Clone, Copy)]
pub enum Target {
    Linux(Arch),
    /// macOS on Apple silicon. No release has a build for an Intel Mac.
    Macos,
}

impl Target {
    /// The targets of a release, with macOS or without it, in the order of the names of their
    /// archives.
    pub fn all(macos: bool) -> Vec<Self> {
        let linux = Arch::ALL.map(Self::Linux);
        linux
            .into_iter()
            .chain(macos.then_some(Self::Macos))
            .collect()
    }

    /// The name in the archive name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Linux(Arch::Amd64) => "linux-amd64",
            Self::Linux(Arch::Arm64) => "linux-arm64",
            Self::Macos => "macos-arm64",
        }
    }

    /// The name of the archive of this target.
    pub fn archive(self, version: &str) -> String {
        format!("tadoru-{version}-{}.tar.gz", self.name())
    }

    /// The files of the archive of this target, in the order of their names: `LICENSE` and the
    /// binary, and on Linux the files of `PACKAGING`, which install a unit of systemd.
    pub fn files(self) -> Vec<(&'static str, Mode)> {
        let mut files = vec![("LICENSE", Mode::Text), (BINARY, Mode::Program)];
        if let Self::Linux(_) = self {
            files.extend(PACKAGING);
        }
        files.sort_unstable_by_key(|(name, _)| *name);
        files
    }
}

/// The oldest glibc the binaries run on: Debian 11 and the 64-bit Raspberry Pi OS 11.
pub const GLIBC: &str = "2.31";

/// Named on the command line, so a `target-dir` of the runner's configuration moves nothing.
const TARGET_DIR: &str = "target";

/// The files of `packaging/` in a Linux archive: `install.sh` and every file it copies from beside
/// itself, which is the unit `tadoru.service` alone (`tadoru-clock-chrony.service` is not one).
pub const PACKAGING: [(&str, Mode); 2] = [
    ("install.sh", Mode::Program),
    ("tadoru.service", Mode::Text),
];

/// The name of the binary in the archive.
pub const BINARY: &str = "tadoru";

/// The name of the install script in the payload, beside the archives, and its path in the commit.
pub const SCRIPT: &str = "tadoru-install.sh";
pub const SCRIPT_SOURCE: &str = "packaging/tadoru-install.sh";

/// The path in the commit of a file of the archive, and none for the binary, which the build
/// makes.
pub fn source(name: &str) -> Option<String> {
    match name {
        BINARY => None,
        "LICENSE" => Some(name.to_owned()),
        _ => Some(format!("packaging/{name}")),
    }
}

/// Refuses to run anywhere but at the top level of the checkout, which is the checkout the build
/// reads, and gives that top level.
pub fn at_top(dir: &Path) -> Result<PathBuf, Error> {
    let top = checkout::top_level(dir)?;
    if std::fs::canonicalize(dir).ok().as_ref() != Some(&top) {
        return Err(Error::BuildNotTop { top });
    }
    Ok(top)
}

/// Makes the output directory, outside the checkout whose top level is `top`, and refuses one that
/// holds files already, so no stale file joins the payload.
pub fn prepare_out(out: &Path, top: &Path) -> Result<(), Error> {
    let refused = |_| Error::OutPath {
        path: out.to_owned(),
    };
    if plan::inside(out, top).map_err(refused)? {
        return Err(Error::OutInSource {
            path: out.to_owned(),
        });
    }
    std::fs::create_dir_all(out).map_err(|error| file_error(out, error))?;
    let mut names = std::fs::read_dir(out).map_err(|error| file_error(out, error))?;
    if names.next().is_some() {
        return Err(Error::OutNotEmpty {
            path: out.to_owned(),
        });
    }
    Ok(())
}

/// The commit time of `HEAD`, in seconds since 1970: the time of the committer, which a rebase
/// sets, not of the author.
pub fn commit_time(dir: &Path, now: u64) -> Result<u64, Error> {
    let args = ["log", "-1", "--no-show-signature", "--format=%ct", "HEAD"];
    let text = run::output(dir, "git", &args)?;
    let text = text.trim_end();
    let time: u64 = text.parse().map_err(|_| Error::CommitTime {
        text: text.to_owned(),
    })?;
    not_ahead(time, now)?;
    Ok(time)
}

/// Refuses a commit time past `now`, by any amount: the clock floor of `tadoru/build.rs` is the
/// earlier of the commit time and the time of the build, so such a commit gives other bytes at
/// each build until the clock passes it.
fn not_ahead(time: u64, now: u64) -> Result<(), Error> {
    if time > now {
        return Err(Error::CommitInFuture { time, now });
    }
    Ok(())
}

/// Deletes any `console/out/`, then builds the console once, with the steps of `build-console`
/// and the variables of `mise` alone.
pub fn console(dir: &Path, mise: &Mise) -> Result<(), Error> {
    let out = dir.join("console/out");
    match std::fs::remove_dir_all(&out) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(file_error(&out, error));
        }
        _ => {}
    }
    dev::run(
        dir,
        &dev::build_console(),
        false,
        Some(&mise.console_vars()),
    )
}

/// One `cargo zigbuild` for both targets, with the tools and variables of `server`.
pub fn binaries(dir: &Path, server: &Server) -> Result<(), Error> {
    let targets: Vec<String> = Arch::ALL
        .iter()
        .flat_map(|arch| ["--target".to_owned(), format!("{}.{GLIBC}", arch.triple())])
        .collect();
    let mut args = vec!["zigbuild", "--release", "--locked", "-p", "tadoru"];
    args.extend(["--bin", "tadoru", "--features", "console"]);
    args.extend(targets.iter().map(String::as_str));
    args.extend(["--target-dir", TARGET_DIR]);
    let program = server.zigbuild.to_string_lossy();
    run::inherit(dir, &program, &args, &server.vars)
}

/// The console and the macOS binary that earlier jobs of the run built.
pub struct Built<'a> {
    /// The console, and none where this build makes its own.
    pub console: Option<&'a Path>,
    /// The macOS binary, where the plan names a macOS archive and only there.
    pub macos: Option<&'a Path>,
}

impl Built<'_> {
    /// Refuses a macOS binary that the plan does not name, and a plan whose macOS binary is
    /// missing, before anything is built. The binary must be a program of macOS on Apple silicon.
    pub fn check(&self, planned: bool) -> Result<(), Error> {
        match self.macos {
            None if planned => Err(Error::MacosMissing),
            Some(_) if !planned => Err(Error::MacosNotPlanned),
            Some(path) => {
                let bytes = std::fs::read(path).map_err(|error| file_error(path, error))?;
                binary::check_macos(&bytes)
            }
            None => Ok(()),
        }
    }
}

/// The archive of each target, the install script, `SHA256SUMS` of those, and the plan byte for
/// byte, into `out`. `macos` is the macOS binary, where the release has a macOS archive.
pub fn payload(
    dir: &Path,
    version: &str,
    time: u64,
    plan_bytes: &[u8],
    macos: Option<&Path>,
    out: &Path,
) -> Result<(), Error> {
    let linux = Arch::ALL.map(|arch| (Target::Linux(arch), arch.binary(dir)));
    let macos = macos.map(|path| (Target::Macos, path.to_owned()));
    let mut archives = Vec::new();
    for (target, binary) in linux.into_iter().chain(macos) {
        let mut entries = Vec::new();
        for (name, mode) in target.files() {
            let bytes = match source(name) {
                Some(path) => tools::file_at_head(dir, &path)?,
                None => std::fs::read(&binary).map_err(|error| file_error(&binary, error))?,
            };
            entries.push(Entry { name, mode, bytes });
        }
        let name = target.archive(version);
        let bytes = archive::tar_gz(entries, time)?;
        write_new(&out.join(&name), &bytes)?;
        archives.push((name, bytes));
    }
    let script = tools::file_at_head(dir, SCRIPT_SOURCE)?;
    write_new(&out.join(SCRIPT), &script)?;
    archives.push((SCRIPT.to_owned(), script));
    write_new(&out.join("SHA256SUMS"), archive::sums(&archives).as_bytes())?;
    write_new(&out.join(PAYLOAD_COPY), plan_bytes)
}

/// Writes a new file: one that is there already is an error, not replaced.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|error| file_error(path, error))
}

fn file_error(path: &Path, source: std::io::Error) -> Error {
    Error::BuildFile {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commit_time_one_second_past_the_clock_is_refused() {
        assert!(not_ahead(100, 100).is_ok());
        assert!(not_ahead(99, 100).is_ok());
        let ahead = not_ahead(101, 100);
        assert!(matches!(
            ahead,
            Err(Error::CommitInFuture {
                time: 101,
                now: 100
            })
        ));
    }

    /// The file at `name` of a new directory, with `bytes`.
    fn file(name: &str, bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap_or_else(|error| panic!("{error}"));
        (dir, path)
    }

    /// The build takes the macOS binary exactly where the plan names one, and no Linux program in
    /// its place.
    #[test]
    fn the_macos_binary_and_the_plan_must_agree() {
        let built = |macos| Built {
            console: None,
            macos,
        };
        let (_dir, good) = file("tadoru", binary::MACOS_HEADER);
        assert!(built(None).check(false).is_ok());
        assert!(built(Some(&good)).check(true).is_ok());
        assert!(matches!(built(None).check(true), Err(Error::MacosMissing)));
        assert!(matches!(
            built(Some(&good)).check(false),
            Err(Error::MacosNotPlanned)
        ));
        let (_dir, linux) = file("tadoru", b"\x7fELF\x02\x01\x01");
        assert!(matches!(
            built(Some(&linux)).check(true),
            Err(Error::MacosBinary { .. })
        ));
    }

    #[test]
    fn a_macos_archive_holds_the_license_and_the_binary_alone() {
        let names = |target: Target| -> Vec<&str> {
            target.files().into_iter().map(|(name, _)| name).collect()
        };
        assert_eq!(names(Target::Macos), ["LICENSE", "tadoru"]);
        for arch in Arch::ALL {
            assert_eq!(
                names(Target::Linux(arch)),
                ["LICENSE", "install.sh", "tadoru", "tadoru.service"]
            );
        }
        let archives = |macos| -> Vec<String> {
            let targets = Target::all(macos).into_iter();
            targets.map(|target| target.archive("1.0.0")).collect()
        };
        let linux = [
            "tadoru-1.0.0-linux-amd64.tar.gz",
            "tadoru-1.0.0-linux-arm64.tar.gz",
        ];
        assert_eq!(archives(false), linux);
        assert_eq!(archives(true)[..2], linux);
        assert_eq!(archives(true)[2..], ["tadoru-1.0.0-macos-arm64.tar.gz"]);
    }

    #[test]
    fn the_archive_carries_every_file_that_install_sh_copies() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let script = std::fs::read_to_string(root.join("packaging/install.sh")).unwrap_or_default();
        let mut copied: Vec<&str> = script
            .split("$script_dir/")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .chain(["install.sh"])
            .collect();
        copied.sort_unstable();
        copied.dedup();
        let packed: Vec<&str> = PACKAGING.iter().map(|(name, _)| *name).collect();
        assert_eq!(copied, packed);
    }
}
