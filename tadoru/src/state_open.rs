//! The open of the state file at a start, and the lines that the start logs of it.

/// The part of the times of records that the start opens from the open of the state file.
pub(crate) type Times = Result<state::TimesStart, state::StoreError>;

/// The open of the state file, right after the claim of the state root and before any part has a
/// connection or any task starts: it finishes a publication that a stop cut short, makes the file
/// on a first start, checks each part that it can make again, and salvages a damaged one. Only its
/// result opens a part. It logs each wait and what it finished.
pub(crate) fn opened(
    roots: &config::Roots,
) -> Result<state::state_file::OpenedState, Box<dyn std::error::Error>> {
    let file = roots.state.path.join(state::publish::FILE);
    let opened =
        state::state_file::open_at_start(&roots.state.path, &mut |waiting| match waiting {
            state::state_file::Waiting::Accounts => tracing::info!(
                file = %file.display(),
                "the start waits for an account command to end before it opens the state file"
            ),
            state::state_file::Waiting::Backup { waited } => tracing::warn!(
                file = %file.display(),
                waited_seconds = waited.as_secs(),
                "the start waits for a backup that reads the state file to end, before it replaces \
                 the file"
            ),
        })
        .map_err(|error| format!("the state file does not open: {error}"))?;
    for cleared in &opened.at_start().cleared {
        tracing::warn!(
            file = %cleared.display(),
            "deleted a file that a publication of the state file staged, which never took its place"
        );
    }
    if let Some(finished) = &opened.at_start().finished {
        tracing::warn!(
            finished = ?finished,
            "finished a publication of the state file that a stop cut short"
        );
    }
    crate::start_step("state");
    Ok(opened)
}
