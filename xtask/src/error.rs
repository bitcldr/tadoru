//! Why a task stopped. Each message says what was wrong and what to do about it.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "the variable {name} is not set; run this task from the release workflow, or set it by hand"
    )]
    MissingVariable { name: &'static str },

    #[error("cannot read the event file {path}: {source}")]
    EventFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("the event file is not the JSON of a {event} event: {source}")]
    EventJson {
        event: &'static str,
        source: serde_json::Error,
    },

    #[error(
        "a release starts from a CI run on main, a tag v*, or a dispatch on main; this run came from the event {name}"
    )]
    UnknownEvent { name: String },

    #[error("{field} is {value:?}, and a commit is named by 40 lower-case hexadecimal digits")]
    BadSha { field: &'static str, value: String },

    #[error("the CI run came from the event {event:?}; only a push to main releases")]
    RunNotPush { event: String },

    #[error("the CI run is of the branch {branch:?}; only main releases")]
    RunNotMain { branch: String },

    #[error("the CI run ended with {conclusion:?}; only a run that passed releases")]
    RunNotPassed { conclusion: String },

    #[error("the run is of the workflow {path:?}; only .github/workflows/ci.yml starts a release")]
    RunOtherWorkflow { path: String },

    #[error(
        "the CI run is of a commit of {head:?}, not of {repository:?}; a branch of a fork never releases"
    )]
    RunFromFork { head: String, repository: String },

    #[error("GITHUB_REF is {git_ref:?}; a tag run needs a tag named v and a version")]
    TagRef { git_ref: String },

    #[error("this push deleted {git_ref}; a deleted tag never releases")]
    TagDeleted { git_ref: String },

    #[error(
        "the push event is of {event_ref:?}, and GITHUB_REF is {git_ref:?}; they must be the same"
    )]
    EventRef { event_ref: String, git_ref: String },

    #[error("a dispatch releases only from main, and this one ran on {git_ref:?}")]
    DispatchNotMain { git_ref: String },

    #[error(
        "GITHUB_REPOSITORY is {value:?}, and it must be owner/name with letters, digits and hyphens in the owner"
    )]
    Repository { value: String },
}
