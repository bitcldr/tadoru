//! The open of the state file and of the serial witness at a start, with the lines that it logs.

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

/// The serial witness, opened and settled before the recovery.
pub(crate) fn open_serial_witness(
    manager: &config::ConfigManager,
    state_opened: &mut state::state_file::OpenedState,
) -> Result<(), Box<dyn std::error::Error>> {
    // Before the recovery and before anything publishes a zone, from the part `serials` that the
    // step of the state file made, checked or made again with the mark of a lost history. Each
    // command of `tadoru zone witness` that the last run did not finish is settled. A read that
    // fails for another cause than damage refuses the start, and the error names the stage.
    let witness = manager.witness().open_started(
        state_opened,
        tadoru_core::UnixSeconds::new(crate::unix_time()),
    )?;
    tracing::info!(
        found = ?witness.found,
        rows = witness.rows,
        past_bound = witness.past_bound,
        settled = witness.settled.len(),
        pruned = witness.pruned,
        pruned_quarantine = witness.pruned_quarantine,
        history_lost = witness.history_lost,
        "opened the serial witness"
    );
    crate::start_step("witness");
    Ok(())
}
