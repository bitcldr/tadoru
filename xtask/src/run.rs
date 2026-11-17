//! The one module that starts other programs. The rest of the crate is pure and takes what these
//! return. Nothing here reads a token: `gh` reads `GH_TOKEN` itself. A program never waits at a
//! prompt for a password: git fails at once where it has no credential.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Output};

use serde::de::DeserializeOwned;

use crate::error::Error;

/// Asks the REST API of GitHub through `gh`, every page, and reads the JSON values that the `jq`
/// filter gives, one after another, such as `.[]` for each item of a list.
pub fn gh_api<T: DeserializeOwned>(endpoint: &str, jq: &str) -> Result<Vec<T>, Error> {
    let args = ["api", "--paginate", endpoint, "--jq", jq];
    let text = output(Path::new("."), "gh", &args)?;
    serde_json::Deserializer::from_str(&text)
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|source| Error::GhJson {
            endpoint: endpoint.to_owned(),
            source,
        })
}

/// Runs a program in `dir` and returns what it wrote to standard output. Any exit status but 0 is
/// an error.
pub fn output(dir: &Path, program: &str, args: &[&str]) -> Result<String, Error> {
    output_with(dir, program, args, Vars::Add(&[]))
}

/// As `output`, with the variables `vars`.
pub fn output_with(
    dir: &Path,
    program: &str,
    args: &[&str],
    vars: Vars<'_>,
) -> Result<String, Error> {
    let done = bytes_with(dir, program, args, vars)?;
    Ok(String::from_utf8_lossy(&done).into_owned())
}

/// As `output`, and the bytes as they came, such as a file that git prints.
pub fn bytes(dir: &Path, program: &str, args: &[&str]) -> Result<Vec<u8>, Error> {
    bytes_with(dir, program, args, Vars::Add(&[]))
}

fn bytes_with(dir: &Path, program: &str, args: &[&str], vars: Vars<'_>) -> Result<Vec<u8>, Error> {
    let done = start(dir, program, args, vars)?;
    if !done.status.success() {
        return Err(failed(program, args, &done));
    }
    Ok(done.stdout)
}

/// The variables a program starts with.
#[derive(Clone, Copy)]
pub enum Vars<'a> {
    /// The variables of the helper, with these added.
    Add(&'a [(&'a str, &'a str)]),
    /// These alone. Nothing of the environment of the helper reaches the program.
    Only(&'a [(&'static str, OsString)]),
}

/// Runs a program in `dir` that answers with its exit status: 0 is yes and 1 is no. Any other
/// status, or a signal, is an error, so a crash is never read as a no.
pub fn answer(dir: &Path, program: &str, args: &[&str]) -> Result<bool, Error> {
    let done = start(dir, program, args, Vars::Add(&[]))?;
    match done.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(failed(program, args, &done)),
    }
}

/// The variables that make git read another repository, work tree, index or object store than
/// the one of the directory it runs in. A program starts without them, so `dir` alone decides.
const GIT_REPOSITORY_VARIABLES: [&str; 13] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_NAMESPACE",
    "GIT_SHALLOW_FILE",
    "GIT_GRAFT_FILE",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
];

/// Runs a program in `dir` with its output on the terminal, for a long step such as a build,
/// with the variables `vars` alone. Any exit status but 0 is an error.
#[expect(dead_code, reason = "a later commit of task 10 calls it")]
pub fn inherit(
    dir: &Path,
    program: &str,
    args: &[&str],
    vars: &[(&'static str, OsString)],
) -> Result<(), Error> {
    let mut command = command(dir, program, args, Vars::Only(vars));
    let status = command.status().map_err(|source| Error::Start {
        program: program.to_owned(),
        source,
    })?;
    if status.success() {
        return Ok(());
    }
    Err(Error::Command {
        command: format!("{program} {}", args.join(" ")),
        status: status.to_string(),
        stderr: "its output is above".to_owned(),
    })
}

fn command(dir: &Path, program: &str, args: &[&str], vars: Vars<'_>) -> Command {
    let mut command = Command::new(program);
    match vars {
        Vars::Add(added) => {
            for name in GIT_REPOSITORY_VARIABLES {
                command.env_remove(name);
            }
            command
                .env("GIT_TERMINAL_PROMPT", "0")
                .envs(added.iter().copied());
        }
        Vars::Only(only) => {
            command
                .env_clear()
                .envs(only.iter().map(|(name, value)| (name, value)));
        }
    }
    command.args(args).current_dir(dir);
    command
}

fn start(dir: &Path, program: &str, args: &[&str], vars: Vars<'_>) -> Result<Output, Error> {
    command(dir, program, args, vars)
        .output()
        .map_err(|source| Error::Start {
            program: program.to_owned(),
            source,
        })
}

fn failed(program: &str, args: &[&str], done: &Output) -> Error {
    Error::Command {
        command: format!("{program} {}", args.join(" ")),
        status: done.status.to_string(),
        stderr: String::from_utf8_lossy(&done.stderr).trim().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Result<bool, Error> {
        answer(Path::new("."), "sh", &["-c", script])
    }

    #[test]
    fn an_answer_is_yes_on_0_and_no_on_1() {
        assert!(matches!(shell("exit 0"), Ok(true)));
        assert!(matches!(shell("exit 1"), Ok(false)));
    }

    #[test]
    fn an_answer_with_another_status_or_a_signal_is_an_error() {
        let two = shell("exit 2");
        assert!(matches!(two, Err(Error::Command { status, .. }) if status.contains('2')));
        assert!(matches!(shell("kill -9 $$"), Err(Error::Command { .. })));
    }

    #[test]
    fn a_program_that_is_not_there_is_an_error() {
        let found = output(Path::new("."), "xtask-no-such-program", &[]);
        assert!(
            matches!(found, Err(Error::Start { program, .. }) if program == "xtask-no-such-program")
        );
    }
}
