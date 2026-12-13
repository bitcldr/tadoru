//! The stores that the rewrite rewrites, in its order, and what it knows of each.

use std::path::Path;

use super::{
    Check, Look, Rewritten, Root, Spec, Swept, Versions, aside_names, look_at, rewrite_spec,
    sweep_copies,
};
use crate::error::StoreError;

/// A store that `tadoru rewrite` rewrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Store {
    State,
    Telemetry,
}

/// The newest schema of the query log. Its migrations are private to the crate `query-log`, so
/// this is held to them by a test (`rewrite::store_tests`), which fails when a migration is added.
const TELEMETRY_NEWEST: u32 = 22;

/// The files of the state root named like a store that the rewrite leaves, each for its reason.
/// None today: the lock of the root, which the claim holds, is `owner.lock`, and no store. A change
/// that makes a new store file puts it in [`Store::ALL`] or here, and a test fails until it does.
pub const LEFT: [&str; 0] = [];

impl Store {
    /// Every store, in the order of a rewrite: the state file first, and the largest last, so a
    /// short store is done before the long one. The files that an older build kept for the
    /// accounts, the ledger, the serial witness and the times of records are no store of this
    /// build: a rewrite never opens them.
    pub const ALL: [Self; 2] = [Self::State, Self::Telemetry];

    /// The name of its file under the state root.
    pub const fn file(self) -> &'static str {
        match self {
            Self::State => sqlite_base::part::FILE,
            Self::Telemetry => query_log::FILE,
        }
    }

    /// Whether the file holds the accounts: a rewrite of it, and the sweep of a publication of
    /// one that it held aside, hold `auth.gate` and `auth.lock` exclusive. Every rewrite of the
    /// state file replaces each part with the file.
    pub const fn holds_accounts(self) -> bool {
        matches!(self, Self::State)
    }

    /// The word that names it after `--only`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Telemetry => "telemetry",
        }
    }

    pub(crate) fn spec(self) -> Spec {
        let file = self.file();
        match self {
            Self::State => Spec {
                file,
                versions: Versions::Parts(&crate::state_file::PARTS),
                tables: &[
                    "schema_parts",
                    "accounts",
                    "tokens",
                    "sessions",
                    "account_changes",
                    "points",
                    "times",
                    "witness",
                    "store",
                    "applied",
                    "quarantine",
                    "uncovered",
                    "commands",
                    "journal_places",
                    "journal_highest",
                    "journal_first_revision",
                    "journals",
                    "command_zones",
                    "journal_links",
                    "acme_records",
                    "record_changes",
                    "record_change_era",
                    "record_audit",
                    "witness_commands",
                    "witness_command_rows",
                    "witness_since",
                    "freeze_statements",
                    "query_log_store",
                    "query_log_ids",
                    "query_log_redactions",
                ],
                application_id: i64::from(sqlite_base::part::APPLICATION_ID),
                check: Check::Integrity,
                lists: false,
                // A start or a restore that did not finish a publication or a build of the file
                // would then act on the rewritten file.
                blockers: &[
                    crate::publish::NEW_FILE,
                    crate::publish::RESTORE_FILE,
                    sqlite_base::part::MARKER,
                    sqlite_base::part::MARKER_NEW,
                ],
            },
            Self::Telemetry => Spec {
                file,
                versions: Versions::Store(TELEMETRY_NEWEST),
                tables: TELEMETRY_TABLES,
                application_id: 0,
                // A full check of a large log reads each index once per row. The row comparison
                // holds the rows.
                check: Check::Quick,
                lists: true,
                blockers: &[],
            },
        }
    }
}

/// The tables of `telemetry.sqlite` at its newest schema.
const TELEMETRY_TABLES: &[&str] = &[
    "queries",
    "drops",
    "redactions",
    "stats_hourly",
    "stats_clients",
    "stats_domains",
    "stats_watermark",
    "stats_kept",
    "stats_qtypes",
    "stats_rcodes",
    "stats_blocked",
    "stats_lists_pages",
    "queries_counted",
    "counted_watermark",
    "sample_runs",
    "stats_sampled",
];

/// Delete what a rewrite of `store` that stopped left, the copy and its side files, whether the
/// store is there or not, and put back a file of another process that its publication held aside.
/// What it did with each.
pub fn sweep(root: &Root, store: Store) -> Result<Vec<Swept>, StoreError> {
    sweep_copies(root, store.file())
}

/// [`sweep`] for every store, for the start of the server under its claim of the root: a copy of
/// the state file that a rewrite left holds verifiers. What it did with each file.
///
/// The query log is swept only where `telemetry.place` names the state root, or is missing. Where
/// it names the runtime root, the files of the query log in the state root are an old copy, which
/// the server never deletes or changes. Where it does not read, the
/// place is not known, and nothing of the query log is touched.
///
/// The sweep of the state file runs under the gate and the lock of the accounts, exclusive, where
/// its publication left a file aside, as the command takes them: an account command can be writing
/// the copy that it would discard.
pub fn sweep_all(state_root: &Path) -> Result<Vec<Swept>, StoreError> {
    let Some(root) = Root::open(state_root)? else {
        return Ok(Vec::new());
    };
    let mut deleted = Vec::new();
    let telemetry_here = query_log::place_file::query_log_root(state_root)
        == query_log::place_file::QueryLogRoot::State;
    for store in Store::ALL {
        if store == Store::Telemetry && !telemetry_here {
            continue;
        }
        let _accounts = match store.holds_accounts() && root.holds_aside(store.file())? {
            true => Some(root.take_accounts_waiting(|| {})?),
            false => None,
        };
        deleted.extend(sweep(&root, store)?);
    }
    Ok(deleted)
}

/// The names of the files that a publication of a rewrite of `store` held aside in `state_root`,
/// sorted, with no write and no lock. Empty where the state root is not there. The start asks it
/// where it takes the state root as the place of the query log while `telemetry.place` names the
/// runtime root or does not read, the case that [`sweep_all`] leaves alone: an aside there was
/// never sorted out, and a store with an unresolved publication stays closed.
pub fn asides(state_root: &Path, store: Store) -> Result<Vec<String>, StoreError> {
    let Some(root) = Root::open(state_root)? else {
        return Ok(Vec::new());
    };
    aside_names(&root, store.file()).map_err(|problem| StoreError::Failed {
        operation: "looking for the files that a rewrite held aside",
        problem,
    })
}

/// Look at `store` before any write: its figures, with no SQLite connection. `None` where it has no
/// file. A start that did not finish with it refuses it here.
pub fn look(root: &Root, store: Store) -> Result<Option<Look>, StoreError> {
    look_at(root, &store.spec())
}

/// Rewrite `store`, which [`look`] looked at, under the claim of the state root, and, for the
/// state file, the exclusive lock of the accounts.
pub fn rewrite(root: &Root, store: Store, look: &Look) -> Result<Rewritten, StoreError> {
    rewrite_spec(root, &store.spec(), look)
}
