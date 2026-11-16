//! `cargo xtask`: the release tasks of the repository. The release workflow runs them, and a
//! developer can run them by hand with the variables of a run set.

mod checkout;
mod error;
mod event;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "a later commit of task 8 calls it")
)]
mod gate;
mod run;

use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::error::Error;
use crate::event::{Env, Trigger};

#[derive(Parser)]
#[command(
    name = "xtask",
    bin_name = "cargo xtask",
    about = "The release tasks of the repository"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// The steps of a release.
    #[command(subcommand)]
    Release(Release),
}

#[derive(Subcommand)]
enum Release {
    /// Read the event of the run and decide which commit it releases. It reads GITHUB_EVENT_NAME,
    /// GITHUB_EVENT_PATH, GITHUB_REF, GITHUB_SHA and GITHUB_REPOSITORY, and refuses a run that may
    /// not release. Run it in a full checkout of the source commit: git fetches main, and the
    /// tag of a tag run, from origin.
    Plan,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let done = match cli.command {
        Command::Release(Release::Plan) => plan(),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn plan() -> Result<(), Error> {
    let env = Env {
        event_name: variable("GITHUB_EVENT_NAME")?,
        git_ref: variable("GITHUB_REF")?,
        sha: variable("GITHUB_SHA")?,
        repository: variable("GITHUB_REPOSITORY")?,
    };
    let path = std::path::PathBuf::from(variable("GITHUB_EVENT_PATH")?);
    let json =
        std::fs::read_to_string(&path).map_err(|source| Error::EventFile { path, source })?;
    let source = event::source(&env, &json)?;
    checkout::confirm(Path::new("."), &source)?;
    println!("sha={}", source.sha.as_str());
    println!("kind={}", source.trigger.kind());
    if let Trigger::Tag(tag) = &source.trigger {
        println!("tag={tag}");
    }
    println!("image={}", source.image);
    Ok(())
}

fn variable(name: &'static str) -> Result<String, Error> {
    std::env::var(name).map_err(|_| Error::MissingVariable { name })
}
