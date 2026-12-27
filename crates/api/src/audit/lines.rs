//! One line of the log for each entry of the audit, so a machine that collects the log has a copy that
//! nobody on this one can change.
//!
//! It reads the ledgers after the writes, and no writer calls it. So a change that rolled back has no
//! line, and a slow log holds no write up.

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use config::ConfigManager;
use config::command::parts::Parts;
use settings::changes::Changes;
use state::{AuthStore, StoreError};
use tadoru_core::CommandId;

use super::merge::LEDGERS;
use super::rows::{AuditLedger, AuditOutcome, AuditRow, Viewer};
use super::{Filter, changed_of, read_entry, read_ledger};

#[cfg(test)]
mod tests;

/// The target of the lines. It is no crate of the server, so the page of the logs and the debug bundle,
/// which an operator reads, leave the lines out: they hold what an admin alone reads in the audit.
const TARGET: &str = "audit";

/// The time between two looks. A look that finds nothing is one step in an index of each ledger.
const EVERY: Duration = Duration::from_secs(2);

/// How many rows one read takes, and the most rows of one ledger that one look takes.
const CHUNK: usize = 256;
const MOST: usize = 4_096;

/// How long an entry with no end waits for it, and how many wait. Past either one its line says
/// `started`.
const WAIT: Duration = Duration::from_secs(10 * 60);
const WAITING: usize = 1_000;

/// The task that writes the lines, until the server drops the manager. It holds weak handles, so it
/// keeps neither store alive. The entries of before its first look have no line.
pub fn follow(
    manager: &Arc<ConfigManager>,
    auth: &Arc<AuthStore>,
) -> impl Future<Output = ()> + Send + use<> {
    let lines = Lines::from_now(manager, auth);
    followed(Arc::downgrade(manager), Arc::downgrade(auth), lines)
}

async fn followed(manager: Weak<ConfigManager>, auth: Weak<AuthStore>, lines: Lines) {
    let lines = Arc::new(Mutex::new(lines));
    let mut failing = false;
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let (Some(manager), Some(auth)) = (manager.upgrade(), auth.upgrade()) else {
            return;
        };
        let lines = Arc::clone(&lines);
        let looked = tokio::task::spawn_blocking(move || {
            let mut lines = lines.lock().unwrap_or_else(PoisonError::into_inner);
            lines.look(&manager, &auth, Instant::now(), &mut write)
        })
        .await;
        let problem = match looked {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error.to_string()),
            Err(_) => Some(String::from("the task that reads the audit ended early")),
        };
        // One warning for each time that it begins to fail. The next look goes on where this one stopped.
        if let Some(problem) = problem.as_deref().filter(|_| !failing) {
            tracing::warn!(
                target: "api::audit",
                problem,
                "the entries of the audit get no line in the log, because the audit does not read. The \
                 server tries again every two seconds"
            );
        }
        failing = problem.is_some();
    }
}

/// An entry whose end is not known yet.
struct Open {
    row: AuditRow,
    since: Instant,
}

/// The last row of a ledger that was read: its place, 0 with no row, and its name where it shows. A
/// clean-up can take the newest change of records, and the next change then gets its place again under
/// another name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Last {
    place: i64,
    row: Option<String>,
}

impl Last {
    fn of(place: i64, row: Option<&AuditRow>) -> Self {
        let row = row.map(|row| row.row.clone());
        Self { place, row }
    }

    fn is_past(&self, place: i64, row: Option<&AuditRow>) -> bool {
        let another =
            place == self.place && row.is_some_and(|row| Some(&row.row) != self.row.as_ref());
        place <= self.place && !another
    }
}

/// Up to where the lines are written.
struct Lines {
    viewer: Viewer,
    /// `None` where the ledger did not read yet. Its first read says where its lines begin.
    last: [Option<Last>; LEDGERS],
    open: VecDeque<Open>,
}

impl Lines {
    /// Behind each entry that stands now.
    fn from_now(config: &ConfigManager, store: &AuthStore) -> Self {
        let mut lines = Self {
            viewer: Viewer::of_the_server(),
            last: Default::default(),
            open: VecDeque::new(),
        };
        for ledger in AuditLedger::ALL {
            // The first look reads one that failed again, and says so where it fails too.
            lines.last[ledger as usize] = lines.newest(config, store, ledger).ok();
        }
        lines
    }

    fn newest(
        &self,
        config: &ConfigManager,
        store: &AuthStore,
        ledger: AuditLedger,
    ) -> Result<Last, StoreError> {
        let top = self.read(config, store, ledger, i64::MAX, 1)?;
        let last = top
            .first()
            .map(|(place, row)| Last::of(*place, row.as_ref()));
        Ok(last.unwrap_or_default())
    }

    /// Give each entry that came or ended since the last look to `line`, once.
    fn look(
        &mut self,
        config: &ConfigManager,
        store: &AuthStore,
        now: Instant,
        line: &mut dyn FnMut(&AuditRow),
    ) -> Result<(), StoreError> {
        // A ledger that does not read holds no other one up.
        let mut looked = self.ended(config, store, now, line);
        for ledger in AuditLedger::ALL {
            let (rows, left_out) = match self.newer(config, store, ledger) {
                Ok(newer) => newer,
                Err(error) => {
                    looked = Err(error);
                    continue;
                }
            };
            if left_out {
                tracing::warn!(
                    target: TARGET,
                    ledger = ledger.label(),
                    "more entries came at once than the log takes, and the oldest of them have no line. \
                     The audit has them"
                );
            }
            for (place, row) in rows.into_iter().rev() {
                self.last[ledger as usize] = Some(Last::of(place, row.as_ref()));
                match row {
                    Some(row) if row.outcome == AuditOutcome::Started => {
                        self.open.push_back(Open { row, since: now });
                    }
                    Some(row) => line(&for_the_log(config, row)),
                    None => {}
                }
            }
        }
        looked
    }

    /// The entries that waited for their end, and have it now or wait no longer.
    fn ended(
        &mut self,
        config: &ConfigManager,
        store: &AuthStore,
        now: Instant,
        line: &mut dyn FnMut(&AuditRow),
    ) -> Result<(), StoreError> {
        let mut looked = Ok(());
        for _ in 0..self.open.len() {
            let over_many = self.open.len() > WAITING;
            let Some(open) = self.open.pop_front() else {
                break;
            };
            let over = over_many || now.duration_since(open.since) >= WAIT;
            let entry =
                match read_entry(config, store, &self.viewer, open.row.ledger, &open.row.row) {
                    Ok(entry) => entry,
                    // It holds none of the others up.
                    Err(error) => {
                        looked = Err(error);
                        if !over {
                            self.open.push_back(open);
                            continue;
                        }
                        None
                    }
                };
            // A clean-up can take a row between two looks. Its line then says what was known of it.
            let row = match entry {
                Some(entry) if entry.row.outcome == AuditOutcome::Started && !over => {
                    self.open.push_back(open);
                    continue;
                }
                Some(entry) => entry.row,
                None => open.row,
            };
            line(&for_the_log(config, row));
        }
        looked
    }

    /// The rows above the last one, the newest first, and whether older ones were left out.
    #[allow(clippy::type_complexity)]
    fn newer(
        &mut self,
        config: &ConfigManager,
        store: &AuthStore,
        ledger: AuditLedger,
    ) -> Result<(Vec<(i64, Option<AuditRow>)>, bool), StoreError> {
        let Some(last) = self.last[ledger as usize].clone() else {
            self.last[ledger as usize] = Some(self.newest(config, store, ledger)?);
            return Ok((Vec::new(), false));
        };
        let mut rows = Vec::new();
        // One row says whether anything came, and most looks end there.
        let (mut below, mut most) = (i64::MAX, 1);
        while rows.len() < MOST {
            let read = self.read(config, store, ledger, below, most)?;
            let full = read.len() == most;
            for (place, row) in read {
                if last.is_past(place, row.as_ref()) {
                    // Where the newest row went, the next one can come at a lower place.
                    if rows.is_empty() {
                        self.last[ledger as usize] = Some(Last::of(place, row.as_ref()));
                    }
                    return Ok((rows, false));
                }
                below = place;
                rows.push((place, row));
            }
            if !full {
                if rows.is_empty() {
                    self.last[ledger as usize] = Some(Last::default());
                }
                return Ok((rows, false));
            }
            most = CHUNK;
        }
        let older = self.read(config, store, ledger, below, 1)?;
        let left_out = older.first().is_some_and(|(place, _)| *place > last.place);
        Ok((rows, left_out))
    }

    fn read(
        &self,
        config: &ConfigManager,
        store: &AuthStore,
        ledger: AuditLedger,
        below: i64,
        most: usize,
    ) -> Result<Vec<(i64, Option<AuditRow>)>, StoreError> {
        let rows = read_ledger(
            config,
            store,
            &self.viewer,
            &Filter::default(),
            &mut Parts::of(config),
            &Cell::new(0),
            ledger,
            below,
            most,
        )?;
        Ok(rows
            .into_iter()
            .map(|read| (read.place, read.row))
            .collect())
    }
}

/// The entry as its line gives it. The words and the reason of a change of the configuration can hold a
/// value, such as the address of a private list. So the line names the files and the settings instead.
fn for_the_log(config: &ConfigManager, mut row: AuditRow) -> AuditRow {
    if row.ledger == AuditLedger::Configuration {
        let id = row.command.as_deref().and_then(CommandId::new);
        let changed = id.and_then(|id| changed_of(config, &id, &Cell::new(0)));
        // A file that was refused can hold anything in the place of a name.
        let refused = row.outcome != AuditOutcome::Done;
        row.detail = changed.as_ref().map(|changed| named(changed, refused));
        row.problem = None;
    }
    row
}

/// The files of a change with the names of their settings, up to 2 KiB and one more file.
fn named(changes: &Changes, files_alone: bool) -> String {
    let mut words = String::new();
    let mut left = changes.more;
    for file in &changes.files {
        if words.len() > 2_048 {
            left += 1;
            continue;
        }
        if !words.is_empty() {
            words.push_str("; ");
        }
        words.push_str(&file.file.display().to_string());
        if files_alone {
            continue;
        }
        for (at, setting) in file.settings.iter().flatten().enumerate() {
            words.push_str(if at == 0 { ": " } else { ", " });
            words.push_str(setting);
        }
    }
    if left > 0 {
        words.push_str(&format!("; and {left} more files"));
    }
    words
}

/// The line of one entry. Each text is a field, which the log writes in quotes with its control
/// characters escaped, because a name or a reason can hold what a stranger sent.
fn write(row: &AuditRow) {
    tracing::info!(
        target: TARGET,
        ledger = row.ledger.label(),
        entry = row.row.as_str(),
        at = row.at.value(),
        action = row.action.as_str(),
        object = row.object.as_deref(),
        name = row.name.as_deref(),
        detail = row.detail.as_deref(),
        actor = row.actor.as_deref(),
        actor_name = row.actor_name.as_deref(),
        how = row.how.as_deref(),
        credential = row.credential.as_deref(),
        client = row.client.as_deref(),
        outcome = row.outcome.label(),
        problem = row.problem.as_deref(),
        revision = row.revision,
        "an entry of the audit"
    );
}
