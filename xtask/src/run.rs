//! The one module that starts other programs. The rest of the crate is pure and takes what these
//! return. Nothing here reads a token: `gh` reads `GH_TOKEN` itself. A program never waits at a
//! prompt for a password: git fails at once where it has no credential.

use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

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

/// How a program run by `attempt` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attempt {
    /// It ended by itself within the deadline, and its output ended too. `code` is none where a
    /// signal ended it.
    Ended {
        code: Option<i32>,
        stdout: Vec<u8>,
        stderr: String,
    },
    /// It, or a program it started that holds its output, did not end within the deadline.
    TimedOut { after: Duration },
    /// It wrote more than `limit` bytes to `stream`.
    TooLong { stream: Stream, limit: usize },
}

/// An output of a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

impl std::fmt::Display for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        })
    }
}

/// The most bytes that `attempt` keeps of each output.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub stdout: usize,
    pub stderr: usize,
}

/// An output of a program, for its reader.
type Pipe = Box<dyn std::io::Read + Send>;

/// How a reader of an output ended.
enum Collected {
    Done(Vec<u8>),
    TooLong,
    Failed(std::io::Error),
}

/// Runs `command`, and gives how it ended, whatever its exit status. One deadline holds the
/// program and the read of its output: a program that a child of it outlives, holding the output
/// open, has not ended. At the deadline, or when an output passes its limit, the program is killed.
/// Before it returns, the program is reaped, and each reader that reported is joined. A reader
/// still blocked on an output that a child of the program holds is left behind, never joined, and
/// the attempt is refused: it ends with that child, or with the xtask, which is a short process. A
/// program that cannot start, a reader that cannot start or fails, and a wait that fails are
/// errors.
pub fn attempt(mut command: Command, deadline: Duration, limits: Limits) -> Result<Attempt, Error> {
    let program = command.get_program().to_string_lossy().into_owned();
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| Error::Start {
            program: program.clone(),
            source,
        })?;
    // From here on, every way out kills and reaps the program.
    let mut child = Reaped(child);
    let started = Instant::now();
    let (sender, receiver) = mpsc::channel();
    let pipes: [(Stream, Option<Pipe>, usize); 2] = [
        (
            Stream::Stdout,
            child.0.stdout.take().map(|pipe| Box::new(pipe) as _),
            limits.stdout,
        ),
        (
            Stream::Stderr,
            child.0.stderr.take().map(|pipe| Box::new(pipe) as _),
            limits.stderr,
        ),
    ];
    let mut readers = Vec::new();
    for (stream, pipe, limit) in pipes {
        let sender = sender.clone();
        let reader = std::thread::Builder::new()
            .name(format!("{stream} of {program}"))
            .spawn(move || {
                let _ = sender.send((stream, read(pipe, limit)));
            })
            .map_err(|source| Error::Output {
                program: program.clone(),
                detail: format!("no reader of its {stream} could start: {source}"),
            })?;
        readers.push((stream, reader));
    }
    drop(sender);
    let mut status = None;
    let mut outputs: Vec<(Stream, Collected)> = Vec::new();
    let mut reported: Vec<Stream> = Vec::new();
    let mut all_ended = false;
    let outcome = loop {
        if status.is_none() {
            match child.0.try_wait() {
                Ok(found) => status = found,
                Err(source) => {
                    break Err(Error::Wait {
                        program: program.clone(),
                        source,
                    });
                }
            }
        }
        let elapsed = started.elapsed();
        if elapsed > deadline {
            break Ok(Attempt::TimedOut { after: deadline });
        }
        if let Some(code) = status.filter(|_| outputs.len() == 2) {
            break Ok(ended(code.code(), &mut outputs));
        }
        let wait = (deadline - elapsed).min(Duration::from_millis(10));
        match receiver.recv_timeout(wait) {
            Ok((stream, collected)) => {
                reported.push(stream);
                match collected {
                    Collected::TooLong => {
                        let limit = match stream {
                            Stream::Stdout => limits.stdout,
                            Stream::Stderr => limits.stderr,
                        };
                        break Ok(Attempt::TooLong { stream, limit });
                    }
                    Collected::Failed(source) => {
                        break Err(Error::Output {
                            program: program.clone(),
                            detail: format!("cannot read its {stream}: {source}"),
                        });
                    }
                    done => outputs.push((stream, done)),
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // Every reader has ended, and one ended without its report: it panicked.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                all_ended = true;
                if outputs.len() < 2 {
                    break Err(Error::Output {
                        program: program.clone(),
                        detail: "a reader of its output stopped".to_owned(),
                    });
                }
            }
        }
    };
    drop(child);
    // A reader that reported, or that ended with all others, is joined. Any other may still be
    // blocked on an output that a child of the program holds, and is left behind.
    let mut panicked = false;
    for (stream, reader) in readers {
        if all_ended || reported.contains(&stream) {
            panicked |= reader.join().is_err();
        }
    }
    match outcome {
        Ok(_) if panicked => Err(Error::Output {
            program,
            detail: "a reader of its output stopped".to_owned(),
        }),
        outcome => outcome,
    }
}

/// A running program that is killed and reaped when it drops. `Child::kill` signals only a program
/// that is not yet reaped, so its number cannot belong to another program.
struct Reaped(std::process::Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The outcome of a program that ended with `code`, with both outputs read to their end.
fn ended(code: Option<i32>, outputs: &mut Vec<(Stream, Collected)>) -> Attempt {
    let mut take = |wanted: Stream| {
        let at = outputs.iter().position(|(stream, _)| *stream == wanted);
        match at.map(|at| outputs.swap_remove(at).1) {
            Some(Collected::Done(bytes)) => bytes,
            _ => Vec::new(),
        }
    };
    let stdout = take(Stream::Stdout);
    let stderr = take(Stream::Stderr);
    Attempt::Ended {
        code,
        stdout,
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

/// Reads `pipe` to its end, and stops past `limit` bytes.
fn read(pipe: Option<Pipe>, limit: usize) -> Collected {
    let Some(mut pipe) = pipe else {
        return Collected::Done(Vec::new());
    };
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return Collected::Done(bytes),
            Ok(count) => {
                bytes.extend_from_slice(&chunk[..count]);
                if bytes.len() > limit {
                    return Collected::TooLong;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Collected::Failed(error),
        }
    }
}

/// `text` with each control character written as an escape, so no terminal code reaches a message.
pub fn escaped(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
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

pub fn command(dir: &Path, program: impl AsRef<OsStr>, args: &[&str], vars: Vars<'_>) -> Command {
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

    fn sh(script: &str, deadline: Duration, limits: Limits) -> Result<Attempt, Error> {
        let command = command(Path::new("."), "sh", &["-c", script], Vars::Add(&[]));
        attempt(command, deadline, limits)
    }

    const ROOMY: Limits = Limits {
        stdout: 1 << 20,
        stderr: 1 << 20,
    };

    #[test]
    fn an_attempt_gives_both_outputs_and_the_exit() {
        let found = sh(
            "printf out; printf err >&2; exit 3",
            Duration::from_secs(10),
            ROOMY,
        );
        let expected = Attempt::Ended {
            code: Some(3),
            stdout: b"out".to_vec(),
            stderr: "err".to_owned(),
        };
        assert_eq!(found.ok(), Some(expected));
    }

    #[test]
    fn a_child_that_holds_the_output_after_the_program_ends_times_out() {
        // The program ends at once, and its child keeps stdout open for 10 seconds: in its group,
        // and in a session of its own, which no kill of the group would reach.
        for script in [
            "sleep 10 & printf '{}'; exit 0",
            "perl -MPOSIX -e 'POSIX::setsid(); exec \"sleep\", 10' & printf '{}'; exit 0",
        ] {
            let started = Instant::now();
            let found = sh(script, Duration::from_millis(300), ROOMY);
            assert!(
                matches!(found, Ok(Attempt::TimedOut { .. })),
                "{script}: {found:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "{script}: the deadline held"
            );
        }
        // The control: a child that does not hold the output does not stop the attempt.
        let found = sh(
            "sleep 10 >/dev/null 2>&1 & printf '{}'; exit 0",
            Duration::from_secs(5),
            ROOMY,
        );
        assert!(
            matches!(&found, Ok(Attempt::Ended { code: Some(0), stdout, .. }) if stdout == b"{}"),
            "{found:?}"
        );
    }

    #[test]
    fn a_program_that_ends_just_past_the_deadline_times_out() {
        let found = sh("sleep 0.2; exit 0", Duration::from_millis(50), ROOMY);
        assert!(matches!(found, Ok(Attempt::TimedOut { .. })), "{found:?}");
        let found = sh("exit 0", Duration::from_secs(10), ROOMY);
        assert!(
            matches!(found, Ok(Attempt::Ended { code: Some(0), .. })),
            "the control: {found:?}"
        );
    }

    #[test]
    fn an_output_past_its_limit_stops_the_attempt() {
        let limits = Limits {
            stdout: 100,
            stderr: 10,
        };
        let deadline = Duration::from_secs(10);
        let started = Instant::now();
        // Each would write for ever: the limit, not the end, stops it.
        let found = sh("yes", deadline, limits);
        assert_eq!(
            found.ok(),
            Some(Attempt::TooLong {
                stream: Stream::Stdout,
                limit: 100
            })
        );
        let found = sh("yes >&2", deadline, limits);
        assert_eq!(
            found.ok(),
            Some(Attempt::TooLong {
                stream: Stream::Stderr,
                limit: 10
            })
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        // The control: exactly the limit is kept.
        let found = sh("printf 0123456789 >&2", deadline, limits);
        assert!(
            matches!(&found, Ok(Attempt::Ended { stderr, .. }) if stderr == "0123456789"),
            "{found:?}"
        );
    }

    /// A pipe that gives some bytes, then fails.
    struct Broken(bool);

    impl std::io::Read for Broken {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if std::mem::replace(&mut self.0, true) {
                return Err(std::io::Error::other("broken"));
            }
            buffer[..2].copy_from_slice(b"{}");
            Ok(2)
        }
    }

    #[test]
    fn a_read_that_fails_after_some_bytes_keeps_no_bytes() {
        let found = read(Some(Box::new(Broken(false))), 100);
        assert!(matches!(found, Collected::Failed(_)));
        let whole = read(Some(Box::new(&b"{}"[..])), 100);
        assert!(matches!(whole, Collected::Done(bytes) if bytes == b"{}"));
    }
}
