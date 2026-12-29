//! The reads of the tables of the signing. Each stored value is held to its type, its words and its
//! bounds, and a value that does not hold is [`StoreError::Unreadable`]: the part does not read, and
//! no zone runs on a fact that is not known.
//!
//! [`read`] is the read of every reload of the witness. It takes no frames and no evidence, which
//! can be 64 MiB. [`check`] reads each target whole, for a start and for the check of a copy.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use dns_proto::Serial;
use rusqlite::types::{FromSql, ValueRef};
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use tadoru_core::{CommandId, UnixSeconds};

use super::decide::{NO_PERMISSION, parts_fit};
use super::{
    ActiveZsk, BaseRow, Cleanup, DecisionEnd, DecisionHead, DecisionKind, DecisionResult, DsReady,
    DsTtlSeen, EndedLine, Frames, FramesOf, GoalChoice, HoldWord, JournalEnd, KeyBrought,
    MAX_ALL_FRAMES, MAX_DECISIONS, MAX_EVIDENCE, MAX_FACTS, MAX_FRAMES, MAX_KEY_NOTE, MAX_PROBLEM,
    MAX_RETIRED_NAME, MAX_SERVER_ROWS, MAX_SIGNED_ROWS, MAX_TARGETS, MAX_WAITS, MAX_ZONE_ID,
    NewRow, Permission, PermissionEvidence, RestoreId, RunningWait, SaidFact, ServedSigned,
    SignedFact, SigningDecision, SigningFact, SigningHold, SigningParent, SigningRollover,
    SigningRows, SigningServer, SigningTarget, SigningWait, StatedList, StoredTarget, TargetLine,
    TargetRollover, TargetRow, TargetState, WaitKind, lists,
};
use crate::error::StoreError;
use crate::witness::{apex_text, hex, read_failed};

pub(super) const SERVED: &str = "apex, name, since, key, ds_ready, ds_ready_at, \
                                 brought, brought_at, zsk, zsk_since, started";
pub(super) const HOLDS: &str = "apex, name, word, restore_id, since";
pub(super) const WAITS: &str = "apex, name, kind, restore_id, key_identity, serial, needed_ms, \
                                proved_ms, boot_id, boot_ms, goal, revision";
pub(super) const PARENTS: &str = "apex, name, largest_ds_ttl, lost_restore_id, lost_proved_ms, \
                                  lost_boot_id, lost_boot_ms, ttl_unknown";
pub(super) const SERVERS: &str = "apex, address, port, restore_id, proved_ms, boot_id, boot_ms";
pub(super) const ROLLOVERS: &str = "apex, name, choice, goal, since";
pub(super) const FACTS: &str = "apex, fact, address, port, key_identity, serial, goal, number, \
                                stated_at, names_servers";
pub(super) const LISTS: &str = "apex, servers, number, stated_at, void";
pub(super) const DECISIONS: &str = "command, kind, restore_id, revision, revision_before, \
                                    decided_at, result, problem, ended_at, made";
pub(super) const TARGETS: &str = "command, apex, name, zone_id, base_serial, base_digest, \
                                  base_version, row, serial, digest, digest_version, max_expire, \
                                  fact, ends_hold, hold_restore, source, key_before, key_after, \
                                  journal, first_sequence, frames, frame_checksum, evidence, \
                                  evidence_at, audit, retired_name, cleanup, state, problem, \
                                  key_note, end_sequence, end_checksum, rollover, ready_key";

/// The cleanup of a target once nothing goes on with it. The key file of a signing that ended stays: a
/// record names it by its identity, or by the reason that it stays.
macro_rules! cleanup_over {
    () => {
        "CASE WHEN cleanup <> 'left' THEN cleanup \
              WHEN state = 'done' AND (key_before IS NOT NULL OR key_note IS NOT NULL) THEN 'stays' \
              ELSE 'none' END"
    };
}
pub(super) const CLEANUP_OVER: &str = cleanup_over!();

/// The reason of the key file that [`CLEANUP_OVER`] says.
macro_rules! key_note_over {
    () => {
        "CASE WHEN cleanup <> 'left' THEN key_note \
              WHEN state <> 'done' THEN NULL \
              WHEN key_before IS NULL THEN key_note \
              ELSE COALESCE(key_note, 'a restore cancelled its cleanup') END"
    };
}
pub(super) const KEY_NOTE_OVER: &str = key_note_over!();

/// [`TARGETS`] of a target as a receipt: what is left is over, and the frames and the evidence, which
/// can be 64 MiB, are not read. The id of the audit row stays: a start settles that row by it. The
/// journal stays with its end, and the reason of a key file with the cleanup that says that it stays.
const RECEIPTS: &str = concat!(
    "command, apex, name, zone_id, base_serial, base_digest, base_version, row, \
                        serial, digest, digest_version, max_expire, fact, ends_hold, \
                        hold_restore, source, key_before, key_after, \
                        CASE WHEN end_sequence IS NULL THEN NULL ELSE journal END, \
                        NULL, NULL, NULL, NULL, NULL, audit, retired_name, ",
    cleanup_over!(),
    ", \
                        CASE state WHEN 'owed' THEN 'failed' ELSE state END, problem, ",
    key_note_over!(),
    ", end_sequence, \
                        end_checksum, NULL, NULL"
);

/// The octets of the longest name in wire form, and of the longest word of a column with room.
const MAX_APEX: usize = 255;
const MAX_WORD: usize = 16;

/// The operation of each read, for its error.
const READING: &str = "reading the tables of the signing";

/// One row of `table`, whose key as text is `id`, for the words of an error.
struct Cells<'a, 'r> {
    row: &'a Row<'r>,
    table: &'static str,
    id: String,
}

impl<'a, 'r> Cells<'a, 'r> {
    /// The row of a table whose apex is column `at`, with that apex.
    fn of_apex(
        row: &'a Row<'r>,
        table: &'static str,
        at: usize,
    ) -> Result<(Self, Vec<u8>), StoreError> {
        let mut cells = Self {
            row,
            table,
            id: String::from("?"),
        };
        let apex = cells.blob(at, MAX_APEX)?.unwrap_or_default().to_vec();
        cells.id = apex_text(&apex).ok_or_else(|| {
            StoreError::unreadable(
                table,
                hex(&apex),
                "an apex that is no lowercased name in wire form",
            )
        })?;
        Ok((cells, apex))
    }

    fn bad(&self, problem: impl Into<String>) -> StoreError {
        StoreError::unreadable(self.table, self.id.clone(), problem)
    }

    /// The value of column `at`. The step read the row already, so an error here is a value of
    /// another type or a text that is not UTF-8: damage, and never a disk that fails.
    fn get<T: FromSql>(&self, at: usize) -> Result<T, StoreError> {
        self.row
            .get(at)
            .map_err(|error| self.bad(error.to_string()))
    }

    /// The octets of a blob of `most` at most, in the memory of SQLite. So a cell past its limit
    /// is not copied.
    fn blob(&self, at: usize, most: usize) -> Result<Option<&[u8]>, StoreError> {
        match self.row.get_ref(at) {
            Ok(ValueRef::Null) => Ok(None),
            Ok(ValueRef::Blob(octets)) if octets.len() <= most => Ok(Some(octets)),
            Ok(ValueRef::Blob(_)) => Err(self.bad(format!("a value of more than {most} octets"))),
            Ok(_) => Err(self.bad("a value that is no blob")),
            Err(error) => Err(self.bad(error.to_string())),
        }
    }

    fn octets<const N: usize>(&self, at: usize) -> Result<Option<[u8; N]>, StoreError> {
        self.blob(at, N)?
            .map(<[u8; N]>::try_from)
            .transpose()
            .map_err(|_| self.bad(format!("a value of another size than {N} octets")))
    }

    fn number<T: TryFrom<i64>>(&self, at: usize) -> Result<Option<T>, StoreError> {
        self.get::<Option<i64>>(at)?
            .map(T::try_from)
            .transpose()
            .map_err(|_| self.bad("a number out of range"))
    }

    fn word<T>(&self, at: usize, of: fn(&str) -> Option<T>) -> Result<T, StoreError> {
        let word = self.present(self.text(at, MAX_WORD)?)?;
        of(&word).ok_or_else(|| self.bad("an unknown word"))
    }

    /// A text of `most` octets at most. A longer one is not copied.
    fn text(&self, at: usize, most: usize) -> Result<Option<String>, StoreError> {
        match self.row.get_ref(at) {
            Ok(ValueRef::Null) => Ok(None),
            Ok(ValueRef::Text(text)) if text.len() <= most => std::str::from_utf8(text)
                .map(|text| Some(text.to_owned()))
                .map_err(|_| self.bad("a text that is not UTF-8")),
            Ok(ValueRef::Text(_)) => Err(self.bad(format!("a text of more than {most} octets"))),
            Ok(_) => Err(self.bad("a value that is no text")),
            Err(error) => Err(self.bad(error.to_string())),
        }
    }

    /// The id of the command in column `at`.
    fn command(&self, at: usize) -> Result<String, StoreError> {
        self.present(self.text(at, CommandId::MAX_LEN)?)
    }

    /// The address in column `at` with the port in column `port`.
    fn server(&self, at: usize, port: usize) -> Result<SocketAddr, StoreError> {
        let address = self.present(self.blob(at, 16)?)?;
        let address = match (<[u8; 4]>::try_from(address), <[u8; 16]>::try_from(address)) {
            (Ok(octets), _) => IpAddr::from(octets),
            (_, Ok(octets)) => IpAddr::from(octets),
            _ => return Err(self.bad("an address of another size")),
        };
        Ok(SocketAddr::new(address, self.present(self.number(port)?)?))
    }

    fn flag(&self, at: usize) -> Result<bool, StoreError> {
        match self.get::<i64>(at)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(self.bad("a number that is no answer")),
        }
    }

    fn restore_id(&self, at: usize) -> Result<Option<RestoreId>, StoreError> {
        Ok(self.octets(at)?.map(RestoreId::new))
    }

    fn time(&self, at: usize) -> Result<UnixSeconds, StoreError> {
        self.get(at).map(UnixSeconds::new)
    }

    /// `value` with its time in column `at`. The two are there together, or neither is.
    fn with_time<T>(
        &self,
        value: Option<T>,
        at: usize,
    ) -> Result<Option<(T, UnixSeconds)>, StoreError> {
        match (value, self.number::<i64>(at)?) {
            (Some(value), Some(time)) => Ok(Some((value, UnixSeconds::new(time)))),
            (None, None) => Ok(None),
            _ => Err(self.bad("a value and its time are not both there")),
        }
    }

    /// `value`, where a rule of the table says that it is there.
    fn present<T>(&self, value: Option<T>) -> Result<T, StoreError> {
        value.ok_or_else(|| self.bad("a value is missing"))
    }
}

/// Every row of `select`, a statement over `table`, each by `read`, with at most `most` of them.
fn every<T>(
    connection: &Connection,
    limit: (&'static str, usize),
    select: &str,
    read: impl FnMut(&Row<'_>) -> Result<T, StoreError>,
) -> Result<Vec<T>, StoreError> {
    every_of(connection, limit, (select, []), read)
}

/// [`every`] with the values of `select`.
fn every_of<T>(
    connection: &Connection,
    (table, most): (&'static str, usize),
    (select, values): (&str, impl rusqlite::Params),
    mut read: impl FnMut(&Row<'_>) -> Result<T, StoreError>,
) -> Result<Vec<T>, StoreError> {
    let failed = |error: rusqlite::Error| read_failed(READING, table, &error);
    let mut statement = connection.prepare(select).map_err(failed)?;
    let mut rows = statement.query(values).map_err(failed)?;
    let mut found = Vec::new();
    while let Some(row) = rows.next().map_err(failed)? {
        if found.len() == most {
            return Err(StoreError::unreadable(
                table,
                format!("{}", most + 1),
                format!("a row past the limit of {most}, which no write makes"),
            ));
        }
        found.push(read(row)?);
    }
    Ok(found)
}

fn parent_of(row: &Row<'_>) -> Result<SigningParent, StoreError> {
    let (cells, apex) = Cells::of_apex(row, "signing_parent", 0)?;
    let lost = match cells.number::<u64>(4)? {
        Some(proved_ms) => Some(RunningWait {
            restore: cells.restore_id(3)?,
            proved_ms,
            boot_id: cells.present(cells.octets(5)?)?,
            boot_ms: cells.present(cells.number(6)?)?,
        }),
        None => None,
    };
    Ok(SigningParent {
        apex,
        ds_ttl: DsTtlSeen {
            largest: cells.number(2)?,
            is_unknown: cells.flag(7)?,
        },
        lost,
    })
}

fn server_of(row: &Row<'_>) -> Result<SigningServer, StoreError> {
    let (cells, apex) = Cells::of_apex(row, "signing_servers", 0)?;
    Ok(SigningServer {
        apex,
        server: cells.server(1, 2)?,
        wait: RunningWait {
            restore: cells.restore_id(3)?,
            proved_ms: cells.present(cells.number(4)?)?,
            boot_id: cells.present(cells.octets(5)?)?,
            boot_ms: cells.present(cells.number(6)?)?,
        },
    })
}

fn rollover_of(row: &Row<'_>) -> Result<SigningRollover, StoreError> {
    let (cells, apex) = Cells::of_apex(row, "signing_rollovers", 0)?;
    let word = cells.present(cells.text(2, MAX_WORD)?)?;
    let choice = match word.as_str() {
        "finish" => GoalChoice::Finish,
        "cancel" => GoalChoice::Cancel,
        _ => return Err(cells.bad("an unknown choice")),
    };
    Ok(SigningRollover {
        apex,
        choice,
        goal: cells.present(cells.number(3)?)?,
        since: cells.time(4)?,
    })
}

fn fact_of(row: &Row<'_>) -> Result<SigningFact, StoreError> {
    let (cells, apex) = Cells::of_apex(row, "signing_facts", 0)?;
    let word = cells.present(cells.text(1, MAX_WORD)?)?;
    let fact = match word.as_str() {
        "server" => SaidFact::Server(cells.server(2, 3)?),
        "parent" => SaidFact::Parent {
            names_servers: cells.flag(9)?,
        },
        _ => return Err(cells.bad("an unknown fact")),
    };
    Ok(SigningFact {
        apex,
        fact,
        key_identity: cells.present(cells.octets(4)?)?,
        serial: cells.present(cells.number(5)?)?,
        goal: cells.present(cells.number(6)?)?,
        number: cells.present(cells.number(7)?)?,
        at: cells.time(8)?,
    })
}

/// The list in `row`, whose last column is the last number that the store gave.
fn list_of(row: &Row<'_>) -> Result<StatedList, StoreError> {
    let (cells, apex) = Cells::of_apex(row, "signing_lists", 0)?;
    let text = cells.present(cells.text(1, lists::MAX_LIST)?)?;
    let (number, last): (u64, u64) = (
        cells.present(cells.number(2)?)?,
        cells.present(cells.number(5)?)?,
    );
    if number == 0 || number > last {
        return Err(cells.bad("a number that the store did not give"));
    }
    Ok(StatedList {
        apex,
        servers: lists::servers_in(&text).ok_or_else(|| cells.bad("no list of servers"))?,
        number,
        at: cells.time(3)?,
        is_void: cells.flag(4)?,
    })
}

/// What a person stated about the rollover of `apex`.
pub(super) fn facts(connection: &Connection, apex: &[u8]) -> Result<Vec<SigningFact>, StoreError> {
    every_of(
        connection,
        ("signing_facts", MAX_FACTS),
        (
            &format!("SELECT {FACTS} FROM signing_facts WHERE apex = ?1"),
            [apex],
        ),
        fact_of,
    )
}

/// The TTL of the DS sets of `apex` that were seen.
pub(super) fn ds_ttl(connection: &Connection, apex: &[u8]) -> Result<DsTtlSeen, StoreError> {
    let found = every_of(
        connection,
        ("signing_parent", 1),
        (
            &format!("SELECT {PARENTS} FROM signing_parent WHERE apex = ?1"),
            [apex],
        ),
        parent_of,
    )?;
    Ok(found.first().map(|row| row.ds_ttl).unwrap_or_default())
}

/// The id of the last restore and the mark of lost facts, from the store row.
pub(super) fn store_row(
    connection: &Connection,
) -> Result<(Option<RestoreId>, Option<UnixSeconds>), StoreError> {
    let rows = every(
        connection,
        ("store", 1),
        "SELECT last_restore, signing_lost FROM store WHERE one = 1",
        |row| {
            let cells = Cells {
                row,
                table: "store",
                id: String::from("1"),
            };
            Ok((
                cells.restore_id(0)?,
                cells.get::<Option<i64>>(1)?.map(UnixSeconds::new),
            ))
        },
    )?;
    rows.into_iter()
        .next()
        .ok_or_else(|| StoreError::unreadable("store", "1", "no row"))
}

/// What the witness keeps of the signing, with no frames and no evidence. The caller holds the read
/// transaction.
///
/// # Errors
///
/// [`StoreError::Unreadable`] for a value that does not hold, for a table past its limit, and for a
/// decision whose result does not agree with what is left of its targets.
pub(in crate::witness) fn read(connection: &Connection) -> Result<SigningRows, StoreError> {
    let (last_restore, lost) = store_row(connection)?;
    let served_signed = every(
        connection,
        ("served_signed", MAX_SIGNED_ROWS),
        &format!("SELECT {SERVED} FROM served_signed ORDER BY apex"),
        |row| {
            let (cells, apex) = Cells::of_apex(row, "served_signed", 0)?;
            Ok(ServedSigned {
                apex,
                since: cells.time(2)?,
                key: cells.octets(3)?,
                ds_ready: cells
                    .with_time(cells.octets(4)?, 5)?
                    .map(|(key, at)| DsReady { key, at }),
                brought: cells
                    .with_time(cells.number::<u32>(6)?, 7)?
                    .map(|(serial, at)| KeyBrought {
                        serial: Serial::new(serial),
                        at,
                    }),
                zsk: cells
                    .with_time(cells.octets(8)?, 9)?
                    .map(|(key, since)| ActiveZsk { key, since }),
                started: cells.octets(10)?,
            })
        },
    )?;
    let holds = every(
        connection,
        ("signing_holds", MAX_SIGNED_ROWS),
        &format!("SELECT {HOLDS} FROM signing_holds ORDER BY apex"),
        hold_of,
    )?;
    let waits = every(
        connection,
        ("signing_waits", MAX_WAITS),
        &format!("SELECT {WAITS} FROM signing_waits ORDER BY apex, kind"),
        |row| {
            let (cells, apex) = Cells::of_apex(row, "signing_waits", 0)?;
            Ok(SigningWait {
                apex,
                kind: cells.word(2, WaitKind::of_word)?,
                restore: cells.restore_id(3)?,
                key_identity: cells.octets(4)?,
                serial: cells.number(5)?,
                needed_ms: cells.present(cells.number(6)?)?,
                proved_ms: cells.present(cells.number(7)?)?,
                boot_id: cells.present(cells.octets(8)?)?,
                boot_ms: cells.present(cells.number(9)?)?,
                goal: cells.present(cells.number(10)?)?,
                revision: cells.present(cells.number(11)?)?,
            })
        },
    )?;
    let parents = every(
        connection,
        ("signing_parent", MAX_SIGNED_ROWS),
        &format!("SELECT {PARENTS} FROM signing_parent ORDER BY apex"),
        parent_of,
    )?;
    let servers = every(
        connection,
        ("signing_servers", MAX_SERVER_ROWS),
        &format!("SELECT {SERVERS} FROM signing_servers ORDER BY apex, address, port"),
        server_of,
    )?;
    let rollovers = every(
        connection,
        ("signing_rollovers", MAX_SIGNED_ROWS),
        &format!("SELECT {ROLLOVERS} FROM signing_rollovers ORDER BY apex"),
        rollover_of,
    )?;
    let facts = every(
        connection,
        ("signing_facts", MAX_FACTS),
        &format!("SELECT {FACTS} FROM signing_facts ORDER BY apex, fact, address, port"),
        fact_of,
    )?;
    let lists = every(
        connection,
        ("signing_lists", MAX_SIGNED_ROWS),
        &format!(
            "SELECT {LISTS}, (SELECT rollover_goal FROM store WHERE one = 1)
                 FROM signing_lists ORDER BY apex"
        ),
        list_of,
    )?;
    let decisions = every(
        connection,
        ("signing_decisions", MAX_DECISIONS),
        &format!("SELECT {DECISIONS} FROM signing_decisions ORDER BY command"),
        head_of,
    )?;
    // The first half is that of the partial index. The second one goes by the few decisions.
    let mut targets = every(
        connection,
        ("signing_targets", MAX_TARGETS),
        "SELECT command, apex, zone_id, state, cleanup, row, fact, source IS NULL,
                 key_after IS NOT NULL AND key_after IS NOT key_before FROM signing_targets
             WHERE state = 'owed' OR cleanup = 'left'
         UNION ALL
         SELECT t.command, t.apex, t.zone_id, t.state, t.cleanup, t.row, t.fact,
                 t.source IS NULL, t.key_after IS NOT NULL AND t.key_after IS NOT t.key_before
             FROM signing_decisions AS d JOIN signing_targets AS t ON t.command = d.command
             WHERE d.kind = 'keys' AND NOT (t.state = 'owed' OR t.cleanup = 'left')",
        line_of,
    )?;
    targets.sort_by(|one, other| (&one.apex, &one.command).cmp(&(&other.apex, &other.command)));
    // The state of a target lies behind its frames, so the two short columns before them come first. The
    // second half goes by the few decisions, and a target that is in both halves comes once.
    let ended = every(
        connection,
        ("signing_targets", MAX_TARGETS),
        "SELECT command, apex, fact FROM signing_targets
             WHERE (fact = 'end' OR ends_hold = 1) AND state = 'done'
         UNION
         SELECT t.command, t.apex, t.fact
             FROM signing_decisions AS d JOIN signing_targets AS t ON t.command = d.command
             WHERE d.kind IN ('release', 'said')
         ORDER BY command, apex",
        |row| {
            let (cells, apex) = Cells::of_apex(row, "signing_targets", 1)?;
            let command = CommandId::new(cells.command(0)?);
            Ok(EndedLine {
                command: command.ok_or_else(|| cells.bad("no id of a command"))?,
                apex,
                is_of_signing: cells.word(2, SignedFact::of_word)? == SignedFact::End,
            })
        },
    )?;
    // A decision is open exactly while something of it is left.
    let open = targets.iter().filter(|line| line.is_open());
    let mut left: BTreeSet<&str> = open.map(|line| line.command.as_str()).collect();
    for head in &decisions {
        let is_left = left.remove(head.command.as_str());
        let problem = match (&head.end, is_left) {
            (Some(_), true) => "an ended decision with a target or a cleanup that is left",
            (None, false) => "an open decision with nothing left",
            // A restore ends every open one, and no write carries out one of another restore.
            (None, true) if head.restore != last_restore => "an open decision of another restore",
            _ => continue,
        };
        return Err(StoreError::unreadable(
            "signing_decisions",
            head.command.as_str(),
            problem,
        ));
    }
    // The mark takes a cause away, so it counts only in the one kind of decision that a write gives it.
    let marked = targets.iter().filter(|line| line.is_key_alone);
    for line in marked {
        let of =
            decisions.binary_search_by(|head| head.command.as_str().cmp(line.command.as_str()));
        if of.is_ok_and(|at| decisions[at].kind != DecisionKind::Keys) {
            return Err(StoreError::unreadable(
                "signing_targets",
                line.command.as_str(),
                "a key file alone in a decision that is no change of keys",
            ));
        }
    }
    let orphaned = left.into_iter().next().map(str::to_owned);
    match orphaned {
        Some(command) => Err(orphan(command)),
        None => Ok(SigningRows {
            last_restore,
            lost,
            served_signed,
            holds,
            waits,
            parents,
            servers,
            rollovers,
            facts,
            lists,
            decisions,
            targets,
            ended,
        }),
    }
}

fn line_of(row: &Row<'_>) -> Result<TargetLine, StoreError> {
    let (cells, apex) = Cells::of_apex(row, "signing_targets", 1)?;
    let command = CommandId::new(cells.command(0)?);
    let stays = match cells.present(cells.text(5, MAX_WORD)?)?.as_str() {
        "stays" => true,
        "signed" | "unsigned" => false,
        _ => return Err(cells.bad("an unknown row")),
    };
    let keeps = cells.word(6, SignedFact::of_word)? == SignedFact::Keep;
    let (no_source, other_key) = (cells.get::<bool>(7)?, cells.get::<bool>(8)?);
    Ok(TargetLine {
        command: command.ok_or_else(|| cells.bad("no id of a command"))?,
        apex,
        zone_id: cells.text(2, MAX_ZONE_ID)?,
        state: cells.word(3, TargetState::of_word)?,
        cleanup: cells.word(4, Cleanup::of_word)?,
        is_key_alone: stays && keeps && no_source && other_key,
    })
}

/// Whether a target of `command` that moves after the pointer is settled or failed. Only such a
/// target fails alone, so one that failed proves the move as one that is done does.
pub(super) fn passed_the_pointer(
    connection: &Connection,
    command: &CommandId,
) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_targets WHERE command = ?1
                 AND state <> 'owed' AND NOT (row = 'unsigned' AND fact = 'keep'))",
            [command.as_str()],
            |row| row.get(0),
        )
        .map_err(|error| read_failed(READING, "signing_targets", &error))
}

fn orphan(command: String) -> StoreError {
    StoreError::unreadable("signing_targets", command, "a target with no decision")
}

/// Every target whole, one at a time, with none kept: its values, its decision, the limits of the
/// number of the targets and of the octets of their frames, and for one of an open decision what
/// each write of it holds. So a decision that no call can end is damage. `rows` is what [`read`] gave in the
/// same transaction.
///
/// # Errors
///
/// As [`read`].
pub(in crate::witness) fn check(
    connection: &Connection,
    rows: &SigningRows,
) -> Result<(), StoreError> {
    let decisions: BTreeMap<&str, &DecisionHead> = rows
        .decisions
        .iter()
        .map(|head| (head.command.as_str(), head))
        .collect();
    let mut octets = 0_usize;
    let mut generation: Option<String> = None;
    let mut keys = BTreeSet::new();
    every(
        connection,
        ("signing_targets", MAX_TARGETS),
        &format!("SELECT {TARGETS} FROM signing_targets"),
        |row| {
            let (command, stored) = target_of(row)?;
            let Some(head) = decisions.get(command.as_str()) else {
                return Err(orphan(command));
            };
            count_frames(&mut octets, &command, &stored.target)?;
            if head.end.is_some() {
                return Ok(());
            }
            let is_owed = stored.state == TargetState::Owed;
            let target = &stored.target;
            let problem = match head.kind {
                DecisionKind::Release => Some("an open end of a hold"),
                DecisionKind::Said => Some("an open statement of a person"),
                DecisionKind::Keys if !keys.insert(command.clone()) => {
                    Some("a change of keys of two zones")
                }
                DecisionKind::Generation { .. }
                    if is_owed && *generation.get_or_insert_with(|| command.clone()) != command =>
                {
                    Some("a second generation that is not settled")
                }
                _ if !is_owed => None,
                kind if target.fact == SignedFact::End && target.permission.is_none() => {
                    let is_signed = rows
                        .served_signed
                        .binary_search_by(|served| served.apex.cmp(&target.apex))
                        .is_ok();
                    match is_signed {
                        true => Some(NO_PERMISSION),
                        false => parts_fit(kind, target).err(),
                    }
                }
                kind => parts_fit(kind, target).err(),
            };
            match problem {
                Some(problem) => Err(StoreError::unreadable("signing_targets", command, problem)),
                None => Ok(()),
            }
        },
    )
    .map(drop)
}

/// Add the octets of the frames of `target` to `octets`, up to the limit of all of them.
fn count_frames(
    octets: &mut usize,
    command: &str,
    target: &SigningTarget,
) -> Result<(), StoreError> {
    *octets = octets.saturating_add(frame_octets(target));
    match *octets > MAX_ALL_FRAMES {
        true => Err(StoreError::unreadable(
            "signing_targets",
            command,
            format!("frames past the limit of {MAX_ALL_FRAMES} octets"),
        )),
        false => Ok(()),
    }
}

/// The octets of the frames that `target` stores.
pub(super) fn frame_octets(target: &SigningTarget) -> usize {
    match target.frames.as_ref().map(|frames| &frames.what) {
        Some(FramesOf::Octets(octets)) => octets.len(),
        Some(FramesOf::Checksum(_)) | None => 0,
    }
}

/// The hold of `apex`, or `None`.
pub(super) fn hold(
    connection: &Connection,
    apex: &[u8],
) -> Result<Option<SigningHold>, StoreError> {
    let failed = |error: rusqlite::Error| read_failed(READING, "signing_holds", &error);
    let mut statement = connection
        .prepare(&format!(
            "SELECT {HOLDS} FROM signing_holds WHERE apex = ?1"
        ))
        .map_err(failed)?;
    let mut rows = statement.query([apex]).map_err(failed)?;
    rows.next().map_err(failed)?.map(hold_of).transpose()
}

/// Whether `apex` is served signed.
pub(super) fn is_served_signed(connection: &Connection, apex: &[u8]) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT 1 FROM served_signed WHERE apex = ?1",
            [apex],
            |_| Ok(()),
        )
        .optional()
        .map(|found| found.is_some())
        .map_err(|error| read_failed(READING, "served_signed", &error))
}

/// The key file with which `apex` is served signed: `None` for an apex that is not, and
/// `Some(None)` for one that only an archive says was.
pub(super) fn served_signed_with(
    connection: &Connection,
    apex: &[u8],
) -> Result<Option<Option<[u8; 32]>>, StoreError> {
    let failed = |error| read_failed(READING, "served_signed", &error);
    let mut statement = connection
        .prepare_cached("SELECT apex, key FROM served_signed WHERE apex = ?1")
        .map_err(failed)?;
    let mut rows = statement.query([apex]).map_err(failed)?;
    rows.next()
        .map_err(failed)?
        .map(|row| Cells::of_apex(row, "served_signed", 0)?.0.octets(1))
        .transpose()
}

/// The decision `command` without its targets, or `None`.
pub(super) fn head(
    connection: &Connection,
    command: &CommandId,
) -> Result<Option<DecisionHead>, StoreError> {
    let failed = |error: rusqlite::Error| read_failed(READING, "signing_decisions", &error);
    let mut statement = connection
        .prepare(&format!(
            "SELECT {DECISIONS} FROM signing_decisions WHERE command = ?1"
        ))
        .map_err(failed)?;
    let mut rows = statement.query([command.as_str()]).map_err(failed)?;
    rows.next().map_err(failed)?.map(head_of).transpose()
}

/// Each void decision of the kinds that no generation and no change of keys makes.
pub(super) fn voided(connection: &Connection) -> Result<Vec<DecisionHead>, StoreError> {
    every(
        connection,
        ("signing_decisions", MAX_DECISIONS),
        &format!(
            "SELECT {DECISIONS} FROM signing_decisions
             WHERE result = 'void' AND kind IN ('release', 'leave', 'said') ORDER BY command"
        ),
        head_of,
    )
}

/// The target of `apex` in the decision `command`, or `None`.
pub(super) fn target(
    connection: &Connection,
    command: &CommandId,
    apex: &[u8],
) -> Result<Option<StoredTarget>, StoreError> {
    let failed = |error: rusqlite::Error| read_failed(READING, "signing_targets", &error);
    let mut statement = connection
        .prepare_cached(&format!(
            "SELECT {TARGETS} FROM signing_targets WHERE command = ?1 AND apex = ?2"
        ))
        .map_err(failed)?;
    let mut rows = statement
        .query(params![command.as_str(), apex])
        .map_err(failed)?;
    Ok(rows
        .next()
        .map_err(failed)?
        .map(target_of)
        .transpose()?
        .map(|(_, target)| target))
}

/// A zone whose key file changes: its apex, the identity of the file of after, and the step of a
/// rollover that the change is.
pub(super) struct ChangedKey {
    pub(super) apex: Vec<u8>,
    pub(super) after: [u8; 32],
    pub(super) rollover: Option<TargetRollover>,
}

/// The key file of after of each owed target of `command` that signs its zone with
/// another key file than before, or of the one at `only`. A zone can hold a frame of many octets, and
/// this reads none.
pub(super) fn changed_keys(
    connection: &Connection,
    command: &CommandId,
    only: Option<&[u8]>,
) -> Result<Vec<ChangedKey>, StoreError> {
    let changed = "SELECT apex, key_after, rollover, ready_key FROM signing_targets
                   WHERE command = ?1 AND state = 'owed' AND row = 'signed'
                   AND key_after IS NOT key_before";
    let read = |row: &Row<'_>| {
        let (cells, apex) = Cells::of_apex(row, "signing_targets", 0)?;
        Ok(ChangedKey {
            apex,
            after: cells.present(cells.octets(1)?)?,
            rollover: rollover_of_target(&cells, 2)?,
        })
    };
    let most = ("signing_targets", MAX_TARGETS);
    match only {
        None => every_of(connection, most, (changed, [command.as_str()]), read),
        Some(apex) => {
            let one = format!("{changed} AND apex = ?2");
            every_of(
                connection,
                most,
                (&one, params![command.as_str(), apex]),
                read,
            )
        }
    }
}

/// The decision `command` whole, or `None`.
pub(super) fn decision(
    connection: &Connection,
    command: &CommandId,
) -> Result<Option<SigningDecision>, StoreError> {
    let Some(head) = head(connection, command)? else {
        return Ok(None);
    };
    let mut octets = 0_usize;
    let targets = every_of(
        connection,
        ("signing_targets", MAX_TARGETS),
        (
            &format!("SELECT {TARGETS} FROM signing_targets WHERE command = ?1 ORDER BY apex"),
            [command.as_str()],
        ),
        |row| {
            let (command, stored) = target_of(row)?;
            count_frames(&mut octets, &command, &stored.target)?;
            Ok(stored)
        },
    )?;
    Ok(Some(SigningDecision { head, targets }))
}

/// Every target as a receipt, with the id of its decision.
pub(super) fn receipts(connection: &Connection) -> Result<Vec<(String, StoredTarget)>, StoreError> {
    every(
        connection,
        ("signing_targets", MAX_TARGETS),
        &format!("SELECT {RECEIPTS} FROM signing_targets"),
        target_of,
    )
}

/// Each target of the decision `command` whose key file stays at its place, as a receipt.
pub(super) fn kept(
    connection: &Connection,
    command: &CommandId,
) -> Result<Vec<StoredTarget>, StoreError> {
    let found = every_of(
        connection,
        ("signing_targets", MAX_TARGETS),
        (
            &format!(
                "SELECT {RECEIPTS} FROM signing_targets WHERE command = ?1 AND cleanup = 'stays'"
            ),
            [command.as_str()],
        ),
        target_of,
    )?;
    Ok(found.into_iter().map(|(_, stored)| stored).collect())
}

/// The target that is owed at `apex`, with the id of its decision, or `None`.
pub(super) fn owed(
    connection: &Connection,
    apex: &[u8],
) -> Result<Option<(String, StoredTarget)>, StoreError> {
    // The first condition is that of the index of the targets that are open.
    every_of(
        connection,
        ("signing_targets", 1),
        (
            &format!(
                "SELECT {TARGETS} FROM signing_targets
                 WHERE (state = 'owed' OR cleanup = 'left') AND state = 'owed' AND apex = ?1"
            ),
            [apex],
        ),
        target_of,
    )
    .map(|mut found| found.pop())
}

/// Whether a generation owes a target.
pub(super) fn owes_generation(connection: &Connection) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_targets AS t
                 JOIN signing_decisions AS d ON d.command = t.command
                 WHERE (t.state = 'owed' OR t.cleanup = 'left')
                 AND t.state = 'owed' AND d.kind = 'generation')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| read_failed(READING, "signing_targets", &error))
}

fn hold_of(row: &Row<'_>) -> Result<SigningHold, StoreError> {
    let (cells, apex) = Cells::of_apex(row, "signing_holds", 0)?;
    Ok(SigningHold {
        apex,
        word: cells.word(2, HoldWord::of_word)?,
        restore: cells.restore_id(3)?,
        since: cells.time(4)?,
    })
}

fn head_of(row: &Row<'_>) -> Result<DecisionHead, StoreError> {
    let mut cells = Cells {
        row,
        table: "signing_decisions",
        id: String::from("?"),
    };
    let command = cells.command(0)?;
    cells.id.clone_from(&command);
    let command = CommandId::new(command).ok_or_else(|| cells.bad("no id of a command"))?;
    let kind = cells.present(cells.text(1, MAX_WORD)?)?;
    let (revision, before): (Option<u64>, Option<u64>) = (cells.number(3)?, cells.number(4)?);
    let kind = match (kind.as_str(), revision) {
        ("generation", Some(revision)) => DecisionKind::Generation { revision, before },
        ("keys", None) => DecisionKind::Keys,
        ("leave", None) => DecisionKind::Leave,
        ("release", None) => DecisionKind::Release,
        ("said", None) => DecisionKind::Said,
        _ => return Err(cells.bad("an unknown kind, or a revision that does not fit it")),
    };
    let result = cells.text(6, MAX_WORD)?;
    let problem = cells.text(7, 4 * MAX_PROBLEM)?;
    let made = match cells.get::<Option<i64>>(9)? {
        None => None,
        Some(0) => Some(false),
        Some(1) => Some(true),
        Some(_) => return Err(cells.bad("a number that is no answer")),
    };
    let end = match (result, cells.get::<Option<i64>>(8)?) {
        (Some(word), Some(at)) => {
            let result = DecisionResult::of_word(&word);
            let result = result.ok_or_else(|| cells.bad("an unknown result"))?;
            if made.is_some() && result != DecisionResult::Void {
                return Err(cells.bad("a word on a change that no restore ended"));
            }
            Some(DecisionEnd {
                result,
                at: UnixSeconds::new(at),
                problem,
                made,
            })
        }
        (None, None) if problem.is_none() && made.is_none() => None,
        _ => return Err(cells.bad("a result, its time and its problem that do not agree")),
    };
    Ok(DecisionHead {
        command,
        kind,
        restore: cells.restore_id(2)?,
        decided_at: cells.time(5)?,
        end,
    })
}

/// The step of a rollover in column `at`, with its ready key in the one after it.
fn rollover_of_target(
    cells: &Cells<'_, '_>,
    at: usize,
) -> Result<Option<TargetRollover>, StoreError> {
    let bad = || cells.bad("a step of a rollover that does not hold together");
    match (cells.text(at, MAX_WORD)?, cells.octets(at + 1)?) {
        (Some(word), ready) => TargetRollover::of(&word, ready).ok_or_else(bad).map(Some),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(bad()),
    }
}

/// A target with the id of its decision, from a row of [`TARGETS`].
fn target_of(row: &Row<'_>) -> Result<(String, StoredTarget), StoreError> {
    let (cells, apex) = Cells::of_apex(row, "signing_targets", 1)?;
    let command = cells.command(0)?;
    let base = match (cells.number::<u32>(4)?, cells.number::<u16>(6)?) {
        (Some(serial), Some(digest_version)) => Some(BaseRow {
            serial: Serial::new(serial),
            digest: cells.octets(5)?,
            digest_version,
        }),
        (None, None) => None,
        _ => return Err(cells.bad("a base with a part missing")),
    };
    let new = match cells.number::<u32>(8)? {
        Some(serial) => Some(NewRow {
            serial: Serial::new(serial),
            digest: cells.present(cells.octets(9)?)?,
            digest_version: cells.present(cells.number(10)?)?,
            expire: cells.present(cells.number(11)?)?,
        }),
        None => None,
    };
    let word = cells.present(cells.text(7, MAX_WORD)?)?;
    let row = match (word.as_str(), new) {
        ("signed", Some(new)) => TargetRow::Signed(new),
        ("unsigned", Some(new)) => TargetRow::Unsigned(new),
        ("stays", None) => TargetRow::Stays,
        _ => return Err(cells.bad("an unknown row, or a serial that does not fit it")),
    };
    let hold = cells.restore_id(14)?;
    let ends_hold = match cells.get::<i64>(13)? {
        1 => Some(hold),
        0 if hold.is_none() => None,
        _ => return Err(cells.bad("an end of a hold that does not hold together")),
    };
    let what = match (cells.blob(20, MAX_FRAMES)?, cells.octets(21)?) {
        (Some(octets), None) if !octets.is_empty() => Some(FramesOf::Octets(octets.to_vec())),
        (None, Some(checksum)) => Some(FramesOf::Checksum(checksum)),
        (None, None) => None,
        _ => return Err(cells.bad("frames that are empty, or beside a checksum")),
    };
    let journal = cells.octets(18)?;
    let end = match (cells.number(30)?, cells.octets(31)?) {
        (Some(sequence), Some(checksum)) => Some(JournalEnd {
            journal: cells.present(journal)?,
            sequence,
            checksum,
        }),
        (None, None) => None,
        _ => return Err(cells.bad("an end of a journal with a part missing")),
    };
    let frames = match (journal, cells.number(19)?, what) {
        (Some(journal), Some(first_sequence), Some(what)) => Some(Frames {
            journal,
            first_sequence,
            what,
        }),
        (journal, None, None) if journal.is_some() == end.is_some() => None,
        _ => return Err(cells.bad("frames with a part missing")),
    };
    let evidence = cells.text(22, MAX_EVIDENCE)?;
    let evidence = match (evidence, cells.get::<Option<i64>>(23)?) {
        (Some(text), Some(at)) => Some(PermissionEvidence {
            text,
            at: UnixSeconds::new(at),
        }),
        (None, None) => None,
        _ => return Err(cells.bad("evidence with no time, or a time with no evidence")),
    };
    let permission = Permission::of(evidence, cells.octets(24)?);
    let zone_id = cells.text(3, MAX_ZONE_ID)?;
    let cleanup = cells.word(26, Cleanup::of_word)?;
    let key_note = cells.text(29, MAX_KEY_NOTE)?;
    let has_reason = match cleanup {
        Cleanup::Stays => key_note.is_some(),
        Cleanup::Left => true,
        Cleanup::None | Cleanup::Done | Cleanup::Missing => key_note.is_none(),
    };
    if !has_reason {
        return Err(cells.bad("a reason of a key file that does not fit the cleanup"));
    }
    if zone_id.is_none() && (row, cleanup) != (TargetRow::Stays, Cleanup::None) {
        return Err(cells.bad("a target with no zone that has a row or files"));
    }
    let rollover = rollover_of_target(&cells, 32)?;
    Ok((
        command,
        StoredTarget {
            state: cells.word(27, TargetState::of_word)?,
            cleanup,
            problem: cells.text(28, 4 * MAX_PROBLEM)?,
            target: SigningTarget {
                zone_id,
                base,
                row,
                fact: cells.word(12, SignedFact::of_word)?,
                ends_hold,
                source: cells.octets(15)?,
                key_before: cells.octets(16)?,
                key_after: cells.octets(17)?,
                frames,
                end,
                permission,
                retired_name: cells.text(25, MAX_RETIRED_NAME)?,
                key_note,
                rollover,
                apex,
            },
        },
    ))
}
