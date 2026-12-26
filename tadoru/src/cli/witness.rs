//! `tadoru zone witness` and `tadoru zone journal settle-freeze`, with the server stopped.
//!
//! Each command holds the lock of the state root, so it refuses while a server runs, and each
//! refuses while the mark of a restore that did not finish stands: its ledger can be the archive's,
//! and an audit row that a command wrote there would settle `unknown` at the next run of the
//! restore. The words of every line come from `config`, which its tests hold.

use super::zone_command::{ZONE_JOURNAL_WAY_OUT, ZoneWitnessCommand, restore_finished, zone_id};
use super::{Roots, open};
use dns_proto::Serial;
use tadoru_core::UnixSeconds;

/// The actor of an audited command of the command line: the real uid of the process, as the
/// kernel gives it, and no name that the environment of the shell can set.
pub(super) fn actor() -> String {
    format!("uid:{}", rustix::process::getuid().as_raw())
}

/// The time of a command: seconds since 1970.
fn now() -> i64 {
    state::backup::now().value()
}

/// Run one command of `tadoru zone witness`, and print its lines. `accept` gives an error where
/// it left a zone out, and `reset` where the copy of a secondary zone was not deleted, so the
/// command exits 1.
pub(super) fn run(roots: &Roots, command: ZoneWitnessCommand) -> Result<(), String> {
    if let ZoneWitnessCommand::List = command {
        super::print_lines(&list(roots)?);
        return Ok(());
    }
    let word = match &command {
        ZoneWitnessCommand::List | ZoneWitnessCommand::Accept { .. } => "accept",
        ZoneWitnessCommand::Raise { .. } => "raise",
        ZoneWitnessCommand::Reset { .. } => "reset",
    };
    let (manager, claim) = claimed(roots, || {
        config::WitnessCommandError::NotMade(word).to_string()
    })?;
    // `accept` asks for the key files after a loss of the facts of the signing.
    let keys = front::secrets::DnssecFiles::opener(std::sync::Arc::new(claim));
    let manager = config::with_key_files(manager, keys);
    let (actor, at) = (actor(), now());
    let said = |error: config::WitnessCommandError| error.to_string();
    let lines = match command {
        // Listed above, with no claim of its own.
        ZoneWitnessCommand::List => Vec::new(),
        ZoneWitnessCommand::Accept { max_expire } => {
            let accepted = manager
                .witness()
                .accept_witness(max_expire, &actor, UnixSeconds::new(at))
                .map_err(said)?;
            super::print_lines(&accepted.lines());
            return match accepted.exit() {
                0 => Ok(()),
                _ => Err(format!(
                    "left out {} of the zones that the serial witness stops, as the lines above \
                     say",
                    accepted.left_out.len()
                )),
            };
        }
        ZoneWitnessCommand::Raise {
            apex,
            serial,
            max_expire,
            old_serials,
        } => manager
            .witness()
            .raise_witness(
                &apex,
                Serial::new(serial),
                max_expire,
                old_serials,
                &actor,
                UnixSeconds::new(at),
            )
            .map_err(said)?
            .lines(),
        ZoneWitnessCommand::Reset { apex } => {
            let done = manager
                .witness()
                .reset_witness(&apex, &actor, UnixSeconds::new(at))
                .map_err(said)?;
            super::print_lines(&done.lines());
            return match done.exit() {
                0 => Ok(()),
                _ => Err(String::from(
                    "the copy of the secondary zone was not deleted, as the line above says",
                )),
            };
        }
    };
    super::print_lines(&lines);
    Ok(())
}

/// `list`: the lines of what the witness holds. It takes the lock of the state root itself, with
/// no file made ([`config::witness_list`]), so the mark of a restore is checked before and after
/// it: a restore holds the lock while it writes, and one that stopped leaves the mark.
fn list(roots: &Roots) -> Result<Vec<String>, String> {
    restore_finished(roots)?;
    let listing = config::witness_list(roots).map_err(|error| error.to_string())?;
    restore_finished(roots)?;
    Ok(listing.lines())
}

/// The manager of the command `word`, with the lock of the state root that it holds, after the
/// check of the mark of a restore under that lock. The lock comes first and with no file made, so a
/// refusal makes no root, no file and no mode: only a start of the server makes the lock file, and
/// a state root with none had no start, so no witness either. The roots are made only once the
/// command goes on.
fn claimed(
    roots: &Roots,
    no_lock: impl FnOnce() -> String,
) -> Result<(config::ConfigManager, config::Owner), String> {
    let claim = match crate::cli::take_existing(&roots.state.path) {
        Ok(claim) => claim,
        Err(error @ state::StoreError::Owned { .. }) => {
            return Err(format!(
                "{error}\nthis needs the state root to itself. {ZONE_JOURNAL_WAY_OUT}"
            ));
        }
        Err(_) if state::owner::never_taken(&roots.state.path) => {
            return Err(no_lock());
        }
        Err(error) => return Err(error.to_string()),
    };
    restore_finished(roots)?;
    Ok((open(roots)?, claim))
}

/// `zone journal settle-freeze`: decide the statement `stated` of zone `zone` and make it, with
/// the server stopped, and give its lines. A run that finds the statement of an earlier run
/// settles it and makes no other.
pub(super) fn settle_freeze(
    roots: &Roots,
    zone: &str,
    stated: config::Stated,
) -> Result<Vec<String>, String> {
    let id = zone_id(zone)?;
    let (manager, claim) = claimed(roots, || {
        String::from(
            "the state root has no lock file, so no server ran on it yet, and no zone waits for \
             a statement of its freeze state",
        )
    })?;
    // The next start asks for the key files after a loss of the facts of the signing, so the report
    // does too.
    let keys = front::secrets::DnssecFiles::opener(std::sync::Arc::new(claim));
    let manager = config::with_key_files(manager, keys);
    let at = now();
    let statement = match manager
        .stopped()
        .decide_statement(&id, stated, UnixSeconds::new(at))
        .map_err(|error| error.to_string())?
    {
        config::StatementDecision::Finished { command, stated } => {
            return Ok(vec![config::statement_finished_line(&id, &command, stated)]);
        }
        config::StatementDecision::Statement(statement) => statement,
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let command =
        config::CommandId::new(format!("zone-journal-settle-freeze:{id}:{at}.{nanos:09}"))
            .ok_or_else(|| String::from("could not name the command that records the statement"))?;
    let made = manager
        .stopped()
        .make_statement(
            statement,
            &command,
            (&actor(), &super::acting()),
            UnixSeconds::new(at),
        )
        .map_err(|error| error.to_string())?;
    Ok(made.lines())
}
