//! `cargo xtask`: the release tasks of the repository. The release workflow runs them, and a
//! developer can run them by hand with the variables of a run set.

mod checkout;
mod error;
mod event;
mod gate;
mod run;

use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::error::Error;
use tadoru_core::{Version, dev_version};

use crate::event::{Env, Source, Trigger};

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
    /// Read the event of the run and decide which commit and version it releases. It reads
    /// GITHUB_EVENT_NAME, GITHUB_EVENT_PATH, GITHUB_REF, GITHUB_SHA, GITHUB_REPOSITORY and, for a
    /// build of main, GITHUB_RUN_NUMBER, and refuses a run that may not release. Run it in a full
    /// checkout of the source commit: git fetches main, and the tag of a tag run, from origin, and
    /// `gh` reads the CI runs, releases and tags of the repository with GH_TOKEN.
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
    let dir = Path::new(".");
    checkout::confirm(dir, &source)?;
    let repository = &env.repository;
    check_ci(&source, repository)?;
    let declared = checkout::declared_version(dir)?;
    let releases: Vec<gate::GhRelease> =
        run::gh_api(&format!("repos/{repository}/releases?per_page=100"), ".[]")?;
    let version = match &source.trigger {
        Trigger::Tag(tag) => gate::tag_version(tag, &declared)?,
        Trigger::Main => {
            let version =
                Version::parse(&dev_version(&declared, &variable("GITHUB_RUN_NUMBER")?)?)?;
            if let Some(newest) = gate::newest_dev(&releases) {
                checkout::not_older(dir, &source.sha, newest, &format!("v{version}"))?;
            }
            version
        }
    };
    let tags: Vec<gate::Tag> =
        run::gh_api(&format!("repos/{repository}/tags?per_page=100"), ".[]")?;
    gate::order(&version, &tags)?;
    println!("sha={}", source.sha.as_str());
    println!("kind={}", source.trigger.kind());
    if let Trigger::Tag(tag) = &source.trigger {
        println!("tag={tag}");
    }
    println!("image={}", source.image);
    println!("version={version}");
    println!(
        "notes_from={}",
        gate::notes_base(&version, &releases).unwrap_or_default()
    );
    Ok(())
}

/// G5: a push run of ci.yml for the commit, the run of the event where there is one, passed with
/// its job `ci passed`. Where none passed, the refusal is of the newest run, which comes first.
fn check_ci(source: &Source, repository: &str) -> Result<(), Error> {
    let sha = source.sha.as_str();
    let runs: Vec<gate::CiRun> = match source.ci_run {
        Some(id) => run::gh_api(&format!("repos/{repository}/actions/runs/{id}"), ".")?,
        None => run::gh_api(
            &format!(
                "repos/{repository}/actions/workflows/ci.yml/runs?event=push&head_sha={sha}&per_page=100"
            ),
            ".workflow_runs[]",
        )?,
    };
    let mut refused = None;
    for ci in &runs {
        let endpoint = format!(
            "repos/{repository}/actions/runs/{}/jobs?per_page=100",
            ci.id
        );
        let jobs: Vec<gate::Job> = run::gh_api(&endpoint, ".jobs[]")?;
        match gate::ci_passed(&source.sha, ci, &jobs) {
            Ok(()) => return Ok(()),
            Err(error) => {
                refused.get_or_insert(error);
            }
        }
    }
    Err(refused.unwrap_or(Error::NoCiRun {
        sha: sha.to_owned(),
    }))
}

fn variable(name: &'static str) -> Result<String, Error> {
    std::env::var(name).map_err(|_| Error::MissingVariable { name })
}
