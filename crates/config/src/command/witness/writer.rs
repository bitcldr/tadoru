//! The serial witness of the journal writers (ADR-194 Decision 7,
//! `docs/12-zone-replication/01-serial-witness.md`, "Every writer of a serial", task 11).
//!
//! An update, the record of an ACME challenge and a change of records count their serial from the
//! row of their apex, not from the serial of the zone before. Each judges the zone that its change
//! builds right after its engine, before anything counts the change, and writes the row last
//! before its append. A journal transaction goes one frame from its head, as a thaw goes from the
//! frozen head, so a writer takes the judgment of a thaw with its head at the serial of the zone
//! before. A change that keeps that serial changes the times of aging alone, which the digest
//! leaves out: it serves no new content, so it is `Same`, and writes no row (W11-001, ADR-156).

use state::{WitnessRow, WitnessWrite};
use zone::MoveReason;

use super::super::ConfigManager;
use super::gate::{BoundLine, served_row};
use super::thaw::{ThawCause, ThawJudged};
use super::{STOP_WAITS, apex_of};

/// The step of an update after which a test makes the process crash (task 11d).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum WriterCrash {
    /// The row of the witness, before the append.
    Row,
    /// The append, before the publish.
    Append,
}

#[cfg(test)]
thread_local! {
    /// Set by a test to stop the next update of this thread after a step, as a crash there does.
    pub(in crate::command) static WRITER_CRASH: std::cell::Cell<Option<WriterCrash>> =
        const { std::cell::Cell::new(None) };
}

/// Whether a test stops the update after `step`. The crash is spent.
#[cfg(test)]
pub(in crate::command) fn crashes_after(step: WriterCrash) -> bool {
    WRITER_CRASH.with(|crash| match crash.get() {
        Some(at) if at == step => {
            crash.set(None);
            true
        }
        _ => false,
    })
}

/// What the serial witness says of the change of a journal writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum Written {
    /// The process holds no witness, or the witness does not cover the zone: the rules of phase 09.
    Unjudged,
    /// The change serves no new content under a serial that the row holds: a change of the times
    /// of aging alone, or the content of the row at its serial. No row is written.
    Same,
    /// The change serves with `row`, which the writer writes last before its append. Where its
    /// serial moved past the row, `moved` holds the serial of the row and the reason, for the line
    /// of the log after the publish.
    Row {
        row: WitnessRow,
        moved: Option<Moved>,
    },
}

/// A serial of a journal writer that moved past the row of its apex, for the line of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct Moved {
    pub(in crate::command) apex: dns_proto::Name<'static>,
    /// The serial of the zone before the change.
    pub(in crate::command) from: u32,
    /// The serial of the row that the change moved past.
    pub(in crate::command) witness: u32,
    pub(in crate::command) reason: MoveReason,
}

impl ConfigManager {
    /// The judgment of `applied`, the change of a journal writer of the zone `before`, by
    /// `scheme` at the time of the serial `serial_at`, with `now` for the row. Gives the change to
    /// write, moved past the row where the row needs it ([`zone::Applied::with_serial`]), and what
    /// the witness writes. Nothing is written.
    ///
    /// # Errors
    ///
    /// The reason of a change that no serial can take: no next serial inside the bound, a row out
    /// of reach of one frame, a stop of the witness at the apex, a change that keeps its serial
    /// with other content, or a move that does not replay.
    pub(in crate::command) fn judge_writer(
        &self,
        before: &zone::Zone,
        applied: zone::Applied,
        scheme: zone::SerialScheme,
        (serial_at, now): (i64, i64),
    ) -> Result<(zone::Applied, Written), String> {
        let (held, row) = {
            let witness = self.witness_lock();
            match witness.as_ref() {
                None => (false, None),
                Some(held) => (true, held.rows.get(&apex_of(&applied.zone)).cloned()),
            }
        };
        if !held {
            return Ok((applied, Written::Unjudged));
        }
        let id = before.id();
        let from = before.soa().serial;
        // The replay takes an equal serial only for a change of times alone (ADR-156 point 3),
        // which the digest leaves out: the content served stays (W11-001).
        if applied.zone.soa().serial == from {
            if applied.zone.digest() == before.digest() {
                return Ok((applied, Written::Same));
            }
            return Err(format!(
                "the change of zone {id} keeps serial {from} and changes its records, which is a \
                 defect of this server"
            ));
        }
        let serial = applied.zone.soa().serial;
        let unreplayable = |error: zone::UpdateError| error.to_string();
        match self.judge_thaw(&applied.zone, false, from, scheme, serial_at) {
            ThawJudged::Unjudged => Ok((applied, Written::Unjudged)),
            ThawJudged::Held { reason } => Err(reason),
            ThawJudged::AsWritten => {
                let written = served_row(&applied.zone, row.as_ref(), now);
                let same = row.as_ref().is_some_and(|row| {
                    row.serial == written.serial
                        && row.digest == written.digest
                        && row.digest_version == written.digest_version
                        && row.state == written.state
                });
                match same {
                    true => Ok((applied, Written::Same)),
                    false => Ok((
                        applied,
                        Written::Row {
                            row: written,
                            moved: None,
                        },
                    )),
                }
            }
            ThawJudged::Move { to, witness, cause } => {
                let moved = applied.with_serial(before, to).map_err(unreplayable)?;
                let written = served_row(&moved.zone, row.as_ref(), now);
                let moved_past = match cause {
                    ThawCause::Row(reason) => Some(Moved {
                        apex: before.apex().clone(),
                        from,
                        witness: witness.unwrap_or(serial),
                        reason,
                    }),
                    ThawCause::Bound { .. } | ThawCause::Head => None,
                };
                Ok((
                    moved,
                    Written::Row {
                        row: written,
                        moved: moved_past,
                    },
                ))
            }
            // No serial serves in one frame: the change is refused, and the zone stops for as
            // long as the process runs, with `witness-bound` where the history of the apex has no
            // next serial (ADR-194 Decision 1, W11-002).
            ThawJudged::Stopped {
                stop,
                first,
                witness,
            } => {
                let reason = self.writer_stop(before, stop, (first, witness));
                match stop {
                    // The history of the apex is spent: the stop holds the apex, whichever zone
                    // serves it, and not this zone id (R-W11-001).
                    zone::ThawStop::Exhausted => {
                        self.spend(id, &applied.zone, &reason, now);
                        BoundLine::new(before, first, witness).log();
                    }
                    zone::ThawStop::OutOfReach => self.stop_zone(id, &reason),
                }
                Err(reason)
            }
        }
    }

    /// Hold the apex of `zone`, the zone `id` of a writer, as spent for `reason`, and publish the
    /// zone stopped. Each later publish stops whichever zone serves the apex
    /// ([`ConfigManager::witness_spent_of`]).
    ///
    /// First it writes the mark of a spent history into the store at `now`, so the next start
    /// stops the apex too (ADR-308, task 11g2). The mark comes before the publish of the stop: a
    /// crash between the two leaves a mark, and the next start stops the zone. A write that fails
    /// can be on the disk all the same, so the rows read back from the store. The stop of this
    /// process stands either way: it never waits for the disk. Where the rows do not read back
    /// either, nothing says what the store holds, so the apex stops until the process ends with one
    /// reason, the spent history and the failed read together (R-SPA-001). That reason too is kept
    /// by the apex and never by the zone id, so an id moved to another apex serves there, and
    /// another id at the spent apex stops (R-BAT3-001, decision 94).
    fn spend(&self, id: &zone::ZoneId, zone: &zone::Zone, reason: &str, now: i64) {
        let apex = apex_of(zone);
        let mut reason = reason.to_owned();
        if let Some(held) = self.witness_lock().as_mut() {
            let write = WitnessWrite::Spend {
                apex: apex.clone(),
                at: now,
            };
            match held.store.record(&[write]) {
                Ok(()) => {
                    if let Some(row) = held.rows.get_mut(&apex) {
                        row.spent_at.get_or_insert(now);
                    }
                }
                Err(error) => {
                    let reloaded = held.reload();
                    tracing::error!(
                        zone = %id,
                        serial = zone.soa().serial,
                        %error,
                        read_back = reloaded.is_ok(),
                        "a write of the serial witness failed, so the change of a zone is refused"
                    );
                    if let Err(read) = reloaded {
                        reason = format!("{reason}. {}", super::unread_reason(&read));
                    }
                }
            }
            held.spent.insert(apex, reason.clone());
        }
        tracing::error!(zone = %id, %reason, "the zone is stopped");
        if let Some(live) = &self.live {
            let published = live.snapshot();
            let stop = [(id.clone(), std::sync::Arc::from(reason.as_str()))];
            live.publish_zones(
                std::sync::Arc::new(published.zones.with_stopped(&stop)),
                |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit(zones);
                    }
                },
            );
        }
    }

    /// The reason of a writer of the zone `before` that no serial serves in one frame, for
    /// `stop`, with the first serial and the serial of the row.
    fn writer_stop(
        &self,
        before: &zone::Zone,
        stop: zone::ThawStop,
        (first, witness): (u32, u32),
    ) -> String {
        let (id, apex, serial) = (before.id(), before.apex(), before.soa().serial);
        match stop {
            zone::ThawStop::Exhausted => format!(
                "{}: zone {id} serves serial {serial}, and the serial witness holds the first \
                 serial {first} and the serial {witness} for {apex}: no next serial lies inside \
                 2^31 from the first serial, so the zone takes no change and serves nothing. \
                 Stop the server, and run `tadoru zone witness reset {apex}` to start its \
                 history again on purpose",
                super::STOP_BOUND
            ),
            zone::ThawStop::OutOfReach => format!(
                "{STOP_WAITS}: the serial witness holds serial {witness} for {apex}, too far past \
                 serial {serial} of zone {id} for one change to pass it, so the zone serves \
                 nothing in this process. Restart the server: the start moves the serial past \
                 the row"
            ),
        }
    }

    /// Write `row`, the row of the change of zone `id`, last before its append, and sync. A write
    /// that fails can be on the disk all the same, so the rows read back from the store, and the
    /// next writer counts from what the store holds. Where they do not read back, the zone stops
    /// until the process ends, as for a generation.
    ///
    /// # Errors
    ///
    /// The failed write.
    pub(in crate::command) fn write_writer_row(
        &self,
        id: &zone::ZoneId,
        row: &WitnessRow,
    ) -> Result<(), String> {
        let mut witness = self.witness_lock();
        let Some(held) = witness.as_mut() else {
            return Err(String::from("the serial witness is not open"));
        };
        let Err(error) = held.store.record(&[WitnessWrite::Serve(row.clone())]) else {
            held.take_written([row]);
            return Ok(());
        };
        let reloaded = held.reload();
        drop(witness);
        tracing::error!(
            zone = %id,
            serial = row.serial,
            %error,
            read_back = reloaded.is_ok(),
            "a write of the serial witness failed, so the change of a zone is refused"
        );
        if let Err(read) = reloaded {
            self.stop_zone(id, &super::unread_reason(&read));
        }
        Err(error.to_string())
    }
}

/// The line of the log of the change of zone `id` whose serial moved to `to`, as `moved` says.
/// It comes once the change is published.
pub(in crate::command) fn log_moved(id: &zone::ZoneId, moved: &Moved, to: u32) {
    tracing::warn!(
        zone = %id,
        apex = %moved.apex,
        from = moved.from,
        to,
        witness = moved.witness,
        reason = super::gate::reason_word(moved.reason),
        "moved the serial of a zone past the serial it served"
    );
    super::gate::count_move(moved.reason);
}
