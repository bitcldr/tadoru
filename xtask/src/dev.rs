//! The commands of a developer: the builds and the checks of the server and of the console, as
//! `cargo xtask build-all`. Each command is a list of steps, run one after the other at the top
//! of the repository, and the first step that fails ends the run. `--dry-run` prints the steps and
//! runs none.
//!
//! `cargo build` never builds the console. `--features console` embeds what `console/out/` holds
//! at that moment, so after a pull `cargo xtask build-all` is the way to a server with the console
//! of the checkout.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::Error;

/// A program, its arguments and its variables, run in `dir` below the top of the repository.
#[derive(Debug, PartialEq, Eq)]
pub struct Step {
    /// The directory, relative to the top: empty for the top itself.
    pub dir: &'static str,
    pub env: Vec<(&'static str, &'static str)>,
    pub program: &'static str,
    pub args: Vec<OsString>,
}

impl Step {
    fn new(dir: &'static str, program: &'static str, args: &[&str]) -> Self {
        Self {
            dir,
            env: Vec::new(),
            program,
            args: args.iter().map(OsString::from).collect(),
        }
    }

    fn at_top(program: &'static str, args: &[&str]) -> Self {
        Self::new("", program, args)
    }

    /// A step of the console: `mise exec -- pnpm`, so Node and pnpm are the pins of `mise.toml`.
    fn pnpm(args: &[&str]) -> Self {
        let mut all = vec!["exec", "--", "pnpm"];
        all.extend(args);
        Self::new("console", "mise", &all)
    }

    fn with_env(mut self, env: &[(&'static str, &'static str)]) -> Self {
        self.env.extend(env);
        self
    }
}

impl std::fmt::Display for Step {
    /// The step as a shell line, which is for the reader: `cd console && mise exec -- pnpm build`.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.dir.is_empty() {
            write!(out, "cd {} && ", self.dir)?;
        }
        for (name, value) in &self.env {
            if value.contains(' ') {
                write!(out, "{name}=\"{value}\" ")?;
            } else {
                write!(out, "{name}={value} ")?;
            }
        }
        write!(out, "{}", self.program)?;
        for arg in &self.args {
            write!(out, " {}", arg.to_string_lossy())?;
        }
        Ok(())
    }
}

/// The commands that have no argument.
#[derive(Debug, Clone, Copy)]
pub enum Task {
    BuildConsole,
    BuildServer,
    BuildAll,
    CheckConsole,
    CheckServer,
    CheckAll,
}

impl Task {
    pub fn steps(self) -> Vec<Step> {
        match self {
            Self::BuildConsole => build_console(),
            Self::BuildServer => vec![Step::at_top("cargo", &["build", "--release"])],
            Self::BuildAll => {
                let mut steps = build_console();
                steps.push(Step::at_top(
                    "cargo",
                    &[
                        "build",
                        "--release",
                        "-p",
                        "tadoru",
                        "--features",
                        "console",
                    ],
                ));
                steps
            }
            Self::CheckConsole => check_console(),
            Self::CheckServer => check_server(),
            Self::CheckAll => {
                let mut steps = check_server();
                steps.extend(check_console());
                steps
            }
        }
    }
}

/// Install the packages of the console as its lock file says, then build it into `console/out/`.
pub fn build_console() -> Vec<Step> {
    vec![
        Step::pnpm(&["install", "--frozen-lockfile"]),
        Step::pnpm(&["build"]),
    ]
}

/// Types, lint, format, tests and the build of the console.
fn check_console() -> Vec<Step> {
    vec![
        Step::pnpm(&["install", "--frozen-lockfile"]),
        Step::pnpm(&["type-check"]),
        Step::pnpm(&["lint"]),
        Step::pnpm(&["format:check"]),
        Step::pnpm(&["test:run"]),
        Step::pnpm(&["build"]),
    ]
}

/// Tests, clippy with warnings as errors, and the format.
fn check_server() -> Vec<Step> {
    vec![
        Step::at_top("cargo", &["test"]),
        Step::at_top("cargo", &["clippy", "--all-targets"])
            .with_env(&[("RUSTFLAGS", "-D warnings")]),
        Step::at_top("cargo", &["fmt", "--all", "--", "--check"]),
    ]
}

/// A release payload from `plan`, built into `out` at the top of a clean checkout of its commit.
/// It needs GNU binutils `readelf` on `PATH`, which reads each binary before the archives are
/// written. Both paths are made absolute against the directory where the command runs.
pub fn release_build(plan: &Path, out: &Path) -> Result<Vec<Step>, Error> {
    let plan = absolute(plan)?;
    let out = absolute(out)?;
    let mut build = Step::at_top(
        "mise",
        &["exec", "--", "cargo", "xtask", "release", "build"],
    );
    build.args.extend([
        OsString::from("--plan"),
        plan.into_os_string(),
        OsString::from("--out"),
        out.into_os_string(),
    ]);
    Ok(vec![
        Step::at_top(
            "mise",
            &["install", "zig", "aqua:rust-cross/cargo-zigbuild"],
        )
        .with_env(&[("MISE_LOCKFILE", "true"), ("MISE_LOCKED", "true")]),
        build,
    ])
}

fn absolute(path: &Path) -> Result<PathBuf, Error> {
    std::path::absolute(path).map_err(|source| Error::BuildFile {
        path: path.to_owned(),
        source,
    })
}

/// The top of the repository: the parent of this crate.
pub fn top() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// A step that ended with a status other than 0.
pub struct Failed {
    pub step: String,
    pub status: String,
    /// The exit code of the step, which the helper exits with too. A step that a signal ended,
    /// and a code that does not fit a byte, give 1.
    pub code: u8,
}

impl Failed {
    pub fn into_error(self) -> Error {
        Error::Command {
            command: self.step,
            status: self.status,
            stderr: "its output is above".to_owned(),
        }
    }
}

/// Runs `steps` below `top`, or prints them, and gives the first step that failed. With `only`, a
/// step starts with those variables and its own alone: nothing else of the environment reaches
/// it. Without it, a step gets the environment of the helper and its own variables.
pub fn execute(
    top: &Path,
    steps: &[Step],
    dry_run: bool,
    only: Option<&[(&'static str, OsString)]>,
) -> Result<Option<Failed>, Error> {
    for step in steps {
        if dry_run {
            println!("{step}");
            continue;
        }
        let mut command = Command::new(step.program);
        if let Some(only) = only {
            command.env_clear().envs(only.iter().map(|(n, v)| (n, v)));
        }
        command
            .envs(step.env.iter().copied())
            .args(&step.args)
            .current_dir(top.join(step.dir));
        let status = command.status().map_err(|source| Error::Start {
            program: step.program.to_owned(),
            source,
        })?;
        if !status.success() {
            let code = status.code().and_then(|code| u8::try_from(code).ok());
            return Ok(Some(Failed {
                step: step.to_string(),
                status: status.to_string(),
                code: code.filter(|code| *code != 0).unwrap_or(1),
            }));
        }
    }
    Ok(None)
}

/// As [`execute`], with a failed step as an error.
pub fn run(
    top: &Path,
    steps: &[Step],
    dry_run: bool,
    only: Option<&[(&'static str, OsString)]>,
) -> Result<(), Error> {
    match execute(top, steps, dry_run, only)? {
        None => Ok(()),
        Some(failed) => Err(failed.into_error()),
    }
}
