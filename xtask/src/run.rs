//! The one module that starts other programs. The rest of the crate is pure and takes what these
//! return. Nothing here reads a token: `gh` reads `GH_TOKEN` itself. A program never waits at a
//! prompt for a password: git fails at once where it has no credential.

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
    let done = start(dir, program, args)?;
    if !done.status.success() {
        return Err(failed(program, args, &done));
    }
    Ok(String::from_utf8_lossy(&done.stdout).into_owned())
}

/// Runs a program in `dir` that answers with its exit status: 0 is yes and 1 is no. Any other
/// status, or a signal, is an error, so a crash is never read as a no.
pub fn answer(dir: &Path, program: &str, args: &[&str]) -> Result<bool, Error> {
    let done = start(dir, program, args)?;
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

fn start(dir: &Path, program: &str, args: &[&str]) -> Result<Output, Error> {
    let mut command = Command::new(program);
    for name in GIT_REPOSITORY_VARIABLES {
        command.env_remove(name);
    }
    command
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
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
