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
}

/// The files of the state root named like a store that the rewrite leaves, each for its reason.
/// `telemetry.sqlite` is the query log of an older build, which no build reads: the query log of
/// this build is a log of segments. The lock of the root, which the claim holds, is `owner.lock`,
/// and no store. A change that makes a new store file puts it in [`Store::ALL`] or here, and a
/// test fails until it does.
pub const LEFT: [&str; 1] = [query_log::FILE];

impl Store {
    /// Every store: the state file alone. The files that an older build kept for the accounts,
    /// the ledger, the serial witness, the times of records and the query log are no store of
    /// this build: a rewrite never opens them.
    pub const ALL: [Self; 1] = [Self::State];

    /// The stores that the start sweeps and that a bare `tadoru rewrite` takes: the state file
    /// alone. The query log is a log of segments, which needs no rewrite, so the files of the old
    /// store, `telemetry.sqlite` with its copies and its side files, stay as they are.
    pub const SWEPT: [Self; 1] = [Self::State];

    /// The name of its file under the state root.
    pub const fn file(self) -> &'static str {
        match self {
            Self::State => sqlite_base::part::FILE,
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
                    "account_groups",
                    "group_members",
                    "section_rights",
                    "zone_rights",
                    "session_acts",
                    "second_factors",
                    "recovery_codes",
                    "sign_in_state",
                    "outside_identities",
                    "group_map",
                    "outside_members",
                    "points",
                    "times",
                    "witness",
                    "store",
                    "applied",
                    "quarantine",
                    "uncovered",
                    "rekey_pending",
                    "signing_targets",
                    "signing_decisions",
                    "signing_waits",
                    "signing_parent",
                    "signing_servers",
                    "signing_rollovers",
                    "signing_facts",
                    "signing_lists",
                    "signing_holds",
                    "served_signed",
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
                    "signing_cleared",
                    "signing_overrides",
                    "acts",
                    "command_values",
                    "audit_clock",
                    "query_log_store",
                    "query_log_ids",
                    "query_log_redactions",
                ],
                application_id: i64::from(sqlite_base::part::APPLICATION_ID),
                check: Check::Integrity,
                // A start or a restore that did not finish a publication or a build of the file
                // would then act on the rewritten file.
                blockers: &[
                    crate::publish::NEW_FILE,
                    crate::publish::RESTORE_FILE,
                    sqlite_base::part::MARKER,
                    sqlite_base::part::MARKER_NEW,
                ],
            },
        }
    }
}

/// Delete what a rewrite of `store` that stopped left, the copy and its side files, whether the
/// store is there or not, and put back a file of another process that its publication held aside.
/// What it did with each.
pub fn sweep(root: &Root, store: Store) -> Result<Vec<Swept>, StoreError> {
    sweep_copies(root, store.file())
}

/// [`sweep`] for each store of [`Store::SWEPT`], for the start of the server under its claim of
/// the root: a copy of the state file that a rewrite left holds verifiers. What it did with each
/// file. No name of the old query log is touched.
///
/// The sweep of the state file runs under the gate and the lock of the accounts, exclusive, where
/// its publication left a file aside, as the command takes them: an account command can be writing
/// the copy that it would discard.
pub fn sweep_all(state_root: &Path) -> Result<Vec<Swept>, StoreError> {
    let Some(root) = Root::open(state_root)? else {
        return Ok(Vec::new());
    };
    let mut deleted = Vec::new();
    for store in Store::SWEPT {
        let _accounts = match store.holds_accounts() && root.holds_aside(store.file())? {
            true => Some(root.take_accounts_waiting(|| {})?),
            false => None,
        };
        deleted.extend(sweep(&root, store)?);
    }
    Ok(deleted)
}

/// The names of the files that a publication of a rewrite of `store` held aside in `state_root`,
/// sorted, with no write and no lock. Empty where the state root is not there.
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
