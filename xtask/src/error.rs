//! Why a task stopped. Each message says what was wrong and what to do about it.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "the variable {name} is not set; run this task from the release workflow, or set it by hand"
    )]
    MissingVariable { name: &'static str },

    #[error("a release starts from a dispatch on main; this run came from the event {name}")]
    UnknownEvent { name: String },

    #[error("{field} is {value:?}, and a commit is named by 40 lower-case hexadecimal digits")]
    BadSha { field: &'static str, value: String },

    #[error("a dispatch releases only from main, and this one ran on {git_ref:?}")]
    DispatchNotMain { git_ref: String },

    #[error(
        "GITHUB_REPOSITORY is {value:?}, and it must be owner/name with letters, digits and hyphens in the owner"
    )]
    Repository { value: String },
}
