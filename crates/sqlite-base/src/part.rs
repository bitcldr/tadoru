//! The one state file of the state root, `state.sqlite`, and its parts.
//!
//! A part is a fixed set of tables, with one owner type, one connection and one schema version,
//! its row of `schema_parts`. The list of the parts and of their tables is here, so that every
//! store crate reads the same list. Each connection of a part carries an authorizer that denies
//! by default, so no statement on the connection of one part reaches the tables of another part.
//! The authorizer is a wall in SQL alone: a holder of the raw connection can take it off, or copy
//! the whole file through the backup of SQLite. So only the owner type of each part and the
//! administrators may hold a connection.
//!
//! Only the start of the server and a restore make the file ([`make`]), and they reach every part
//! as administrators ([`migrate_part`]). Every other opener opens a part of a file that stands
//! ([`open_part`]), and never makes one.

mod authorizer;
#[cfg(test)]
mod authorizer_tests;
mod file;
mod header;

pub use file::{
    Busy, make, migrate_part, open_administrator, open_part, open_part_made, open_part_read_only,
    version_of,
};

use crate::open::Durability;

/// The name of the state file under the state root.
pub const FILE: &str = "state.sqlite";

/// The marker of a publication of a new state file, which stands from before its first move to
/// after its last. While it stands, no ordinary open runs.
pub const MARKER: &str = "state.sqlite.aside";

/// The name under which a publication writes its marker before the rename that makes it stand.
pub const MARKER_NEW: &str = "state.sqlite.aside.new";

/// The application id in the header of the state file, the octets "TDST", so a database of
/// another program under the name is not taken for it.
pub const APPLICATION_ID: u32 = 0x5444_5354;

/// The size of a page of the state file. A larger page doubled the bytes that each command wrote.
pub const PAGE_SIZE: i64 = 4096;

/// The largest size that the write-ahead log keeps after a reset, on every connection, whichever
/// connection resets it.
pub const JOURNAL_SIZE_LIMIT: i64 = 1 << 20;

/// The table of the version of each part, which every part reads and only a migration writes.
pub const SCHEMA_PARTS: &str = "schema_parts";

/// The tables that every part may read and none may write by name: the versions of the parts, the
/// schema, and the largest key of each table with `AUTOINCREMENT`.
const SHARED_READS: [&str; 3] = [SCHEMA_PARTS, "sqlite_master", "sqlite_sequence"];

/// A part of the state file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Part {
    /// The accounts, their tokens, their sessions and the record of their changes.
    Auth,
    /// The ledger: the commands, the journals, ACME, the changes of records, the audit of the
    /// witness and the freezes.
    Control,
    /// The serial witness.
    Serials,
    /// The times of the records of each zone.
    RecordTimes,
    /// The small state of the query log.
    QueryLog,
}

impl Part {
    /// Every part: the accounts, the ledger, the witness, the times and the query log.
    pub const ALL: [Self; 5] = [
        Self::Auth,
        Self::Control,
        Self::Serials,
        Self::RecordTimes,
        Self::QueryLog,
    ];

    /// The name of the part: its row of `schema_parts`, and the name in a message.
    pub fn name(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Control => "control",
            Self::Serials => "serials",
            Self::RecordTimes => "record_times",
            Self::QueryLog => "query_log",
        }
    }

    /// The tables of the part. The tables of the four stores before the one file keep their names,
    /// so their statements do not change. Each table of a new part starts with the name of the part.
    pub fn tables(self) -> &'static [&'static str] {
        match self {
            Self::Auth => &[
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
            ],
            Self::Control => &[
                "commands",
                "command_zones",
                "journals",
                "journal_places",
                "journal_links",
                "journal_highest",
                "journal_first_revision",
                "acme_records",
                "record_changes",
                "record_change_era",
                "record_audit",
                "witness_commands",
                "witness_command_rows",
                "witness_commands_next",
                "witness_since",
                "freeze_statements",
                // Before the table that it refers to.
                "signing_cleared",
                "signing_overrides",
                "acts",
                "command_values",
                "audit_clock",
            ],
            Self::Serials => &[
                "store",
                "witness",
                "applied",
                "quarantine",
                "uncovered",
                "rekey_pending",
                // A table that refers to another comes before it, so a drop of the part meets no
                // row that refers to a table that is gone.
                "signing_targets",
                "signing_decisions",
                "signing_waits",
                "signing_servers",
                "signing_parent",
                "signing_rollovers",
                "signing_facts",
                "signing_lists",
                "signing_holds",
                "served_signed",
            ],
            Self::RecordTimes => &["points", "times"],
            Self::QueryLog => &["query_log_store", "query_log_ids", "query_log_redactions"],
        }
    }

    /// Whether `table` is a table of the part. SQLite reads a name with no regard to the case of
    /// its ASCII letters, so this does too.
    pub fn holds(self, table: &str) -> bool {
        self.tables()
            .iter()
            .any(|own| own.eq_ignore_ascii_case(table))
    }

    /// The part that holds `table`, if any does.
    pub fn of_table(table: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|part| part.holds(table))
    }

    /// How much a connection of the part is willing to lose in a power failure. The times of the
    /// records are mended or dropped at the next start. A lost account change, revision, serial or
    /// id of the query log is a wrong answer.
    pub fn durability(self) -> Durability {
        match self {
            Self::RecordTimes => Durability::Relaxed,
            Self::Auth | Self::Control | Self::Serials | Self::QueryLog => Durability::Flush,
        }
    }

    /// Install the authorizer of the part on `connection`, in place of any that it held. From then
    /// on, a statement of the connection that reaches outside the part fails at its prepare.
    ///
    /// # Errors
    ///
    /// The error of SQLite where it does not take the authorizer.
    pub fn guard(self, connection: &mut rusqlite::Connection) -> rusqlite::Result<()> {
        connection.authorizer(Some(move |context: rusqlite::hooks::AuthContext<'_>| {
            authorizer::decide(self, &context)
        }))
    }

    /// Whether the part runs the acts of maintenance of the file: the checkpoints that the helper
    /// of maintenance runs, and `incremental_vacuum`.
    fn maintains(self) -> bool {
        matches!(self, Self::Auth | Self::Control)
    }
}

impl std::fmt::Display for Part {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Whether `table` is one that every part may read: the versions of the parts, the schema, or the
/// keys of `AUTOINCREMENT`.
fn shared_read(table: &str) -> bool {
    SHARED_READS
        .iter()
        .any(|shared| shared.eq_ignore_ascii_case(table))
}
