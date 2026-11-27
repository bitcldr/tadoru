//! The redaction of a column of the query log, which the writer runs in a transaction of its own.

use std::path::Path;

use rusqlite::{Connection, params};

use crate::error::StoreError;
use crate::fold::fold_pending;
use crate::{HOUR_MS, Switches, counted, pages, room};

/// What a column holds, for a redaction that clears it.
///
/// An enum and not a column name, so a caller cannot ask this store to write a
/// statement of their own choosing.
///
/// One variant covers every database column that holds the same fact. `Client` is who
/// asked, which is the address, the name `clients.toml` gives it and the group that name
/// is in. An operator who turns off one of them and keeps the other keeps the answer to
/// "which machine".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    /// The name that was asked for, and every column that names part of it: the rule, the name
    /// and the chain of a block, the upstream that answered, and the path of the answer.
    Name,
    /// Who asked: the address, the client the operator named, and that client's group.
    Client,
}

impl Column {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Client => "client",
        }
    }

    /// The rows that carry a value that a redaction of this column clears, as the `WHERE` of its
    /// `UPDATE`.
    pub(crate) const fn carried(self) -> &'static str {
        match self {
            Self::Name => {
                "name IS NOT NULL
                 OR block_rule IS NOT NULL
                 OR block_name IS NOT NULL
                 OR chain IS NOT NULL
                 OR upstream IS NOT NULL
                 OR path IS NOT NULL"
            }
            Self::Client => {
                "client IS NOT NULL
                 OR client_name IS NOT NULL
                 OR via IS NOT NULL
                 OR block_group IS NOT NULL
                 OR client_group IS NOT NULL
                 OR transport IS NOT NULL"
            }
        }
    }

    /// The column a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "name" => Some(Self::Name),
            "client" => Some(Self::Client),
            _ => None,
        }
    }
}

/// Clear one column in every row that has it, and write down that it happened.
pub(crate) fn redact_column(
    connection: &mut Connection,
    path: &Path,
    column: Column,
    purge: bool,
    who: &str,
    at: i64,
    privacy: &Switches,
) -> Result<usize, StoreError> {
    // One transaction, so the rows and the record of the redaction cannot disagree about whether it
    // happened. Clearing the name clears every column that holds one. The rule a block matched, the
    // name a chain matched and the chain itself are all names, and leaving them behind left the
    // value an operator asked to be gone readable in another column. Found by review. The upstream
    // and the path go too, because the servers of a `[[forward]]` name the suffix that the name is
    // under, and the steps of a walk name its zones.
    //
    // Clearing the client clears the name of the client for the same reason. An address gone
    // and `kids-tablet` left behind still says which machine asked. The relay in `via` goes too,
    // because its address can name one machine as well. The group goes with them,
    // because a group of one machine is that machine's name.
    // Found by review: the write path
    // held the group to `store_clients` and these two did not. The transport goes too, because
    // on a network with one client of DNS over HTTPS it names that machine.
    let cleared_columns = match column {
        Column::Name => {
            "name = NULL, block_rule = NULL, block_name = NULL, chain = NULL, upstream = NULL,
             path = NULL"
        }
        Column::Client => {
            "client = NULL, client_name = NULL, via = NULL, block_group = NULL,
             client_group = NULL, transport = NULL"
        }
    };
    let statement = format!(
        "UPDATE queries SET {cleared_columns} WHERE {}",
        column.carried()
    );
    // The write-ahead log is folded in before the transaction, so the room that the check reads
    // does not count the log of earlier writes that a checkpoint can give back.
    room::checkpoint_now(connection, path);
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting a redaction", &error))?;
    // The room of the whole redaction, before its first write: the fold of `client` below writes
    // too. A refusal writes nothing.
    let refused = room::redaction::room_of(connection, path, column, purge)
        .map(|room| room.refusal(path, column));
    match refused {
        Ok(None) => {}
        Ok(Some(error)) | Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(error);
        }
    }
    #[cfg(test)]
    redaction_steps::run(redaction_steps::Step::Fold);
    if column == Column::Client
        && let Err(error) = keep_counts(connection, privacy)
    {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(error);
    }
    #[cfg(test)]
    redaction_steps::run(redaction_steps::Step::Update);
    let cleared = match connection.execute(&statement, []) {
        Ok(cleared) => cleared,
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(StoreError::failed("clearing a column", &error));
        }
    };
    // The transports of the counts go with those of the rows: `keep_counts` kept them, and on a
    // network with one client of DNS over HTTPS a transport names that machine.
    if column == Column::Client
        && let Err(error) = counted::clear_transports(connection)
    {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(error);
    }
    // The aggregates built from that column, when asked for. Clearing the rows and
    // leaving the top list would leave the value readable in the list. Found by
    // review: the flag was accepted and did nothing.
    //
    // A purge of `name` drops the blocked names too. The types and the codes name nothing, so no
    // purge drops them.
    if purge && let Err(error) = purge_lists(connection, column) {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(error);
    }

    if let Err(error) = connection.execute(
        "INSERT INTO redactions (at, column_name, rows, who) VALUES (?1, ?2, ?3, ?4)",
        params![at, column.label(), cleared as i64, who],
    ) {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(StoreError::failed("recording a redaction", &error));
    }
    if let Err(error) = connection.execute_batch("COMMIT") {
        // A commit that failed can leave the transaction open, and every `BEGIN`
        // after it then fails as well: one failure would stop the writer for good.
        // Found by review.
        let _ = connection.execute_batch("ROLLBACK");
        return Err(StoreError::failed("finishing a redaction", &error));
    }
    Ok(cleared)
}

/// The lists that a purge of `column` drops, in the transaction of the redaction. They count the
/// pages they give back.
pub(crate) fn purge_lists(connection: &Connection, column: Column) -> Result<(), StoreError> {
    let tables: &[&str] = match column {
        Column::Name => &["stats_domains", "stats_blocked"],
        Column::Client => &["stats_clients"],
    };
    let mut pages = pages::ListPages::begin(connection)?;
    for table in tables {
        pages.measure(connection, || {
            connection
                .execute(&format!("DELETE FROM {table}"), [])
                .map(drop)
                .map_err(|error| StoreError::failed("dropping the aggregates", &error))
        })?;
    }
    pages.record(connection)
}

/// Keep the device and transport counts of each hour whose rows a redaction of `client` is about
/// to clear, inside its transaction. The rows that wait are folded first, so the counts hold every
/// row that the redaction clears. A fold after it adds them to what the rows carry then, and so
/// never lowers them. The maintainer chose to keep them,
/// because they name no machine.
pub(crate) fn keep_counts(connection: &Connection, privacy: &Switches) -> Result<(), StoreError> {
    fold_pending(connection, privacy)?;
    connection
        .execute(
            "INSERT INTO stats_kept (hour, devices, udp, tcp, tls, https, quic, h3)
             SELECT hour, devices, udp, tcp, tls, https, quic, COALESCE(h3, 0) FROM stats_hourly
              WHERE udp IS NOT NULL
                AND hour IN (SELECT at / ?1 * ?1 FROM queries
                              WHERE kind = 'query'
                                AND (client IS NOT NULL OR client_name IS NOT NULL
                                     OR transport IS NOT NULL)
                             UNION SELECT hour FROM queries_counted WHERE facet = ?2)
             ON CONFLICT (hour) DO UPDATE SET
                 devices = excluded.devices,
                 udp = excluded.udp,
                 tcp = excluded.tcp,
                 tls = excluded.tls,
                 https = excluded.https,
                 quic = excluded.quic,
                 h3 = excluded.h3",
            params![HOUR_MS, counted::Facet::Transport.number()],
        )
        .map_err(|error| StoreError::failed("keeping the counts of a redaction", &error))?;
    Ok(())
}

/// The steps of a redaction that a test watches or holds: the start of its `UPDATE`, and the
/// moment between the measure of its room and the decision.
#[cfg(test)]
pub(crate) mod redaction_steps {
    use std::cell::RefCell;

    /// A step of a redaction.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        /// The measure of the room is done, and the free space is read once more for the decision.
        Decision,
        /// The room is checked, and the fold of a redaction of `client` comes next.
        Fold,
        /// The `UPDATE` that clears the column starts.
        Update,
    }

    type Hook = Box<dyn Fn(Step)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set(hook: impl Fn(Step) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub(crate) fn run(step: Step) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook(step);
            }
        });
    }
}
