//! The serial witness of the copy of a secondary zone.
//!
//! A secondary keeps the two rules of the witness for its own secondaries by the refusal of a load,
//! never by a move of its serial: the serial of a copy is its primary's, and the next IXFR names
//! it. So the judgment of a copy differs from that of a zone file at an equal serial and behind the
//! row. A digest that this node cannot compare, a row that `raise` wrote or a digest of another
//! version of the rules, takes the digest of the copy. Another digest of this version, a serial
//! behind the row, and a serial 2^31 from it are refused. A stop of the witness refuses too.

use dns_proto::Serial;
use state::{WitnessRow, WitnessState, WitnessWrite};
use tadoru_core::UnixSeconds;
use zone::ContentDigest;

use super::{STOP_BOUND, Stop};
use crate::command::copies::LoadRefused;
use crate::command::signing::guard::Candidate;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// What the witness says of a copy against the row of its apex, before anything of the load is
/// written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum CopyJudged {
    /// The process holds no witness, as for the command line: the load writes no row.
    Unjudged,
    /// The serial and the digest of the row, of the version of this build. `expire` is the write
    /// that raises the largest EXPIRE of the row to the expire of the copy, where that is larger.
    Same { expire: Option<CopyRow> },
    /// The row takes the copy: a serve where no row stands or the copy is ahead of it, or the
    /// digest of the copy at the serial of a row that cannot compare one.
    Row(CopyRow),
}

/// The write of the row of a copy: a serve, or the digest of the copy into its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct CopyRow {
    row: WitnessRow,
    adopt: bool,
    /// The row moves to the copy whatever it held: the first whole copy that a new TSIG key of
    /// the primaries signed, behind the row, at its serial with another digest, or past the bound.
    rekey: bool,
    /// The serials of the row before a rekey, from its first serial to its last, which a
    /// secondary of this one can still hold: the quarantine row that the write of the rekey
    /// writes, and the whole-zone time of the apex.
    old: Option<state::OldSerials>,
}

impl CopyRow {
    /// Whether the row takes the digest of the copy at its serial, rather than serve the copy.
    pub(in crate::command) fn adopts(&self) -> bool {
        self.adopt
    }

    /// The apex of the row, in lowercased wire form, and the serials that a rekey leaves behind,
    /// where the write is a rekey.
    pub(in crate::command) fn rekeyed(&self) -> Option<(&[u8], state::OldSerials)> {
        self.old.map(|old| (self.row.apex.as_slice(), old))
    }

    /// The largest EXPIRE of the row, which the deadline of a quarantine row counts.
    pub(in crate::command) fn max_expire(&self) -> Option<u32> {
        self.row.max_expire
    }

    fn write(&self) -> WitnessWrite {
        match (self.rekey, self.adopt) {
            (true, _) => WitnessWrite::Rekey(self.row.clone()),
            (false, true) => WitnessWrite::AdoptDigest(self.row.clone()),
            (false, false) => WitnessWrite::Serve(self.row.clone()),
        }
    }
}

/// The verdict of the serial and the digest of a copy against `row`, the row of its apex that the
/// witness holds served, with no stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Verdict {
    /// No row, or a serial ahead of the row and inside the bound from its first serial.
    Ahead,
    /// The serial and the digest of the row, of this version.
    Same,
    /// The serial of the row, which holds no digest, or a digest of another version.
    Adopt,
    /// The serial of the row, with another digest of this version.
    SameSerial,
    /// A serial behind the row, or exactly 2^31 from it, which RFC 1982 leaves without an order.
    Behind,
    /// A serial ahead of the row, at or past 2^31 from its first serial.
    Bound,
}

/// The verdict of the copy at `serial` with `digest` against `row`.
pub(in crate::command) fn verdict(
    row: Option<&WitnessRow>,
    serial: Serial,
    digest: ContentDigest,
) -> Verdict {
    let Some(row) = row else {
        return Verdict::Ahead;
    };
    if serial == row.serial {
        return match row.digest {
            None => Verdict::Adopt,
            Some(_) if row.digest_version != ContentDigest::VERSION => Verdict::Adopt,
            Some(held) if held == digest.octets() => Verdict::Same,
            Some(_) => Verdict::SameSerial,
        };
    }
    if serial.is_ahead_of(row.serial) {
        return match zone::is_inside_bound(serial, row.first) {
            true => Verdict::Ahead,
            false => Verdict::Bound,
        };
    }
    Verdict::Behind
}

/// What the serial witness reads of a copy: the zone that it is of, its apex and its serial. A
/// copy of a secondary gives them from its zone, and a copy of the root, which has no zone, gives
/// them itself.
#[derive(Debug, Clone)]
pub(in crate::command) struct CopyAt<'a> {
    pub(in crate::command) id: &'a zone::ZoneId,
    pub(in crate::command) apex: dns_proto::Name<'static>,
    pub(in crate::command) serial: Serial,
}

impl<'a> CopyAt<'a> {
    /// What the witness reads of `zone`, the zone of a copy.
    pub(in crate::command) fn of(zone: &'a zone::Zone) -> Self {
        Self {
            id: zone.id(),
            apex: zone.apex().clone(),
            serial: zone.soa().serial,
        }
    }
}

impl crate::command::Locked<'_> {
    /// [`Locked::judge_copy_at`] for `zone`, the zone of a copy.
    ///
    /// # Errors
    ///
    /// As [`Locked::judge_copy_at`].
    pub(in crate::command) fn judge_copy(
        &self,
        zone: &zone::Zone,
        digest: ContentDigest,
        expire: u32,
        now: i64,
    ) -> Result<CopyJudged, LoadRefused> {
        self.judge_copy_at(CopyAt::of(zone), digest, expire, now)
    }

    /// [`Locked::judge_copy`] for the first whole copy under a `primary_key` that did not sign the
    /// copy before: a serial behind the row, another digest at its serial, and a serial past the
    /// bound from its first serial each move the row to the copy, whose history starts there. The
    /// copy that the row covered came unsigned or under another key, so its history proves
    /// nothing. The write of that row writes a quarantine row of the old serials, so no IXFR
    /// answer sends a difference across the change. A serial ahead of the row, or the serial and
    /// the digest of the row, are judged as for any copy, and the history goes on. A stop of the
    /// witness at the apex still refuses the copy.
    pub(in crate::command) fn judge_rekeyed_copy(
        &self,
        zone: &zone::Zone,
        digest: ContentDigest,
        expire: u32,
        now: i64,
    ) -> Result<CopyJudged, LoadRefused> {
        self.judge_copy_with(CopyAt::of(zone), digest, expire, now, true)
    }

    /// The judgment of `copy`, a copy whose digest is `digest`, against the row of its
    /// apex, with `expire`, the expire of the copy after the clamp of its zone, and `now` for the
    /// time of the row.
    ///
    /// # Errors
    ///
    /// The refusal of the copy: a stop of the witness at the apex, another digest at the serial of
    /// the row, and a serial behind the row, 2^31 from it, or past the bound from its first serial.
    pub(in crate::command) fn judge_copy_at(
        &self,
        copy: CopyAt<'_>,
        digest: ContentDigest,
        expire: u32,
        now: i64,
    ) -> Result<CopyJudged, LoadRefused> {
        self.judge_copy_with(copy, digest, expire, now, false)
    }

    /// [`Locked::judge_copy_at`], or [`Locked::judge_rekeyed_copy`] where `rekey` is set.
    fn judge_copy_with(
        &self,
        copy: CopyAt<'_>,
        digest: ContentDigest,
        expire: u32,
        now: i64,
        rekey: bool,
    ) -> Result<CopyJudged, LoadRefused> {
        let witness = self.witness_lock();
        let Some(held) = witness.as_ref() else {
            return Ok(CopyJudged::Unjudged);
        };
        if let Some(stop) = held.stop_at(&copy.apex, Candidate::Copy) {
            let (Stop::Lasting(reason)
            | Stop::Spent(reason)
            | Stop::Signing(reason)
            | Stop::Waits(reason)) = stop;
            return Err(LoadRefused::Witness { reason });
        }
        let key = super::apex_key(&copy.apex);
        let row = held.rows.get(&key);
        let serial = copy.serial;
        let written = |adopt: bool| CopyRow {
            row: WitnessRow {
                spent_at: None,
                apex: key.clone(),
                first: row.map_or(serial, |row| row.first),
                serial,
                digest: Some(digest.octets()),
                digest_version: ContentDigest::VERSION,
                state: WitnessState::Served,
                zone_id: Some(copy.id.to_string()),
                served_at: UnixSeconds::new(now),
                max_expire: row.and_then(|row| row.max_expire).max(Some(expire)),
            },
            adopt,
            rekey: false,
            old: None,
        };
        let verdict = verdict(row, serial, digest);
        if rekey
            && matches!(
                verdict,
                Verdict::SameSerial | Verdict::Behind | Verdict::Bound
            )
        {
            let moved = written(false);
            return Ok(CopyJudged::Row(CopyRow {
                row: WitnessRow {
                    first: serial,
                    ..moved.row
                },
                adopt: false,
                rekey: true,
                old: row.map(|row| state::OldSerials::new(row.first, row.serial)),
            }));
        }
        match verdict {
            Verdict::Ahead => Ok(CopyJudged::Row(written(false))),
            Verdict::Adopt => Ok(CopyJudged::Row(written(true))),
            Verdict::Same => Ok(CopyJudged::Same {
                expire: row
                    .filter(|row| row.max_expire < Some(expire))
                    .map(|row| CopyRow {
                        row: WitnessRow {
                            max_expire: Some(expire),
                            ..row.clone()
                        },
                        adopt: false,
                        rekey: false,
                        old: None,
                    }),
            }),
            Verdict::SameSerial => Err(LoadRefused::SameSerial { serial }),
            Verdict::Behind => Err(LoadRefused::Behind {
                serial,
                witness: row.map_or(serial, |row| row.serial),
            }),
            Verdict::Bound => Err(LoadRefused::Witness {
                reason: format!(
                    "{STOP_BOUND}: the copy of zone {} holds serial {serial}, at or past 2^31 from \
                     the first serial {} that the serial witness holds for {}. Stop the server, \
                     and run `tadoru zone witness reset {}` to start its history again on purpose",
                    copy.id,
                    row.map_or(serial, |row| row.first),
                    copy.apex,
                    copy.apex,
                ),
            }),
        }
    }

    /// The reason of the stop that the witness gives the apex of `zone`, the zone of a copy, or
    /// `None`: a row past the bound, a spent or fenced row, or no row in a lost history. A start
    /// asks it before any other reason, so another stop never hides one that lasts.
    pub(in crate::command) fn copy_witness_stop(&self, zone: &zone::Zone) -> Option<String> {
        self.copy_witness_stop_at(zone.apex())
    }

    /// [`Locked::copy_witness_stop`] for a copy at the apex `apex`, such as the copy of a local
    /// root at the root.
    pub(in crate::command) fn copy_witness_stop_at(
        &self,
        apex: &dns_proto::Name<'static>,
    ) -> Option<String> {
        let witness = self.witness_lock();
        let (Stop::Lasting(reason)
        | Stop::Spent(reason)
        | Stop::Signing(reason)
        | Stop::Waits(reason)) = witness.as_ref()?.stop_at(apex, Candidate::Copy)?;
        Some(reason)
    }

    /// Whether the apex `apex` holds the mark of a rekey that its batch has not written: a crash
    /// came after the load marked it and before the batch of its row. The copy of such an apex
    /// proves nothing under its key yet. `false` where the process holds no witness.
    pub(in crate::command) fn rekey_pending_at(&self, apex: &dns_proto::Name<'static>) -> bool {
        self.witness_lock().as_ref().is_some_and(|held| {
            held.rekey_pending
                .contains(&apex.wire().to_ascii_lowercase())
        })
    }

    /// Mark `apex`, the apex of zone `id`, before the load of a rekey puts its copy in place, and
    /// sync. The batch of the rekey takes the mark out with its row. A write that fails reads the
    /// marks back from the store, and the load stops, so no copy of a rekey stands without its
    /// mark.
    ///
    /// # Errors
    ///
    /// The failed write.
    pub(in crate::command) fn write_rekey_pending(
        &self,
        id: &zone::ZoneId,
        apex: &[u8],
    ) -> Result<(), state::StoreError> {
        let mut witness = self.witness_lock();
        let Some(held) = witness.as_mut() else {
            return Ok(());
        };
        // A mark that stands, of a rekey of this apex that did not end, covers this one too.
        if held.rekey_pending.contains(apex) {
            return Ok(());
        }
        let write = WitnessWrite::RekeyPending {
            apex: apex.to_vec(),
        };
        let Err(error) = held.store.record(&[write]) else {
            held.rekey_pending.insert(apex.to_vec());
            return Ok(());
        };
        let reloaded = held.reload();
        drop(witness);
        tracing::error!(
            zone = %id,
            %error,
            read_back = reloaded.is_ok(),
            "the mark of a rekey of a secondary zone was not written, so its copy does not load"
        );
        Err(error)
    }

    /// Take out the mark of a rekey of `apex`, the apex of zone `id`, in a batch of its own, where
    /// one stands: the load of a zone whose copy the key did not sign wrote no row, as for a copy
    /// that the zone serves already. It runs after the copy is in place.
    ///
    /// # Errors
    ///
    /// The failed write, after which the marks read back from the store.
    pub(in crate::command) fn clear_rekey_pending(
        &self,
        id: &zone::ZoneId,
        apex: &dns_proto::Name<'static>,
    ) -> Result<(), state::StoreError> {
        let apex = apex.wire().to_ascii_lowercase();
        let mut witness = self.witness_lock();
        let Some(held) = witness.as_mut() else {
            return Ok(());
        };
        if !held.rekey_pending.contains(&apex) {
            return Ok(());
        }
        let write = WitnessWrite::RekeyCleared { apex: apex.clone() };
        let Err(error) = held.store.record(&[write]) else {
            held.rekey_pending.remove(&apex);
            return Ok(());
        };
        let reloaded = held.reload();
        drop(witness);
        tracing::error!(
            zone = %id,
            %error,
            read_back = reloaded.is_ok(),
            "the mark of a rekey of a secondary zone was not taken out, so a start holds its copy \
             with no key"
        );
        Err(error)
    }

    /// Write `row`, the row of the copy of zone `id`, and sync. A write that fails can be on the
    /// disk all the same, so the rows read back from the store, and the next judgment counts from
    /// what the store holds. The zone serves the copy before the load either way: its row covers
    /// that copy, and the store refuses a later write that would go back.
    ///
    /// # Errors
    ///
    /// The failed write.
    pub(in crate::command) fn write_copy_row(
        &self,
        id: &zone::ZoneId,
        row: &CopyRow,
    ) -> Result<(), state::StoreError> {
        self.write_copy_row_clearing(id, row, false)
    }

    /// [`Locked::write_copy_row`] for the load of a zone whose copy the key in force did not sign
    /// yet, where `clears` is set: the batch of the row also takes out the mark of a rekey of its
    /// apex, where one stands. So a copy that a whole transfer under the key proved holds no mark,
    /// also where the row is a serve or the digest of the copy. A rekey takes the mark out in its
    /// own write.
    ///
    /// # Errors
    ///
    /// As [`Locked::write_copy_row`].
    pub(in crate::command) fn write_copy_row_clearing(
        &self,
        id: &zone::ZoneId,
        row: &CopyRow,
        clears: bool,
    ) -> Result<(), state::StoreError> {
        let mut witness = self.witness_lock();
        let Some(held) = witness.as_mut() else {
            return Ok(());
        };
        let mut writes = vec![row.write()];
        let clears = clears || row.rekey;
        if clears && !row.rekey && held.rekey_pending.contains(&row.row.apex) {
            writes.push(WitnessWrite::RekeyCleared {
                apex: row.row.apex.clone(),
            });
        }
        let Err(error) = held.store.record(&writes) else {
            held.take_written([&row.row]);
            // The batch took the mark of a rekey out with the row.
            if clears {
                held.rekey_pending.remove(&row.row.apex);
            }
            // The quarantine row that the rekey wrote is the whole-zone time of its apex from now
            // on, as the next start reads it from the store.
            let quarantine = row
                .rekeyed()
                .map(|(apex, _)| (apex.to_vec(), held.store.quarantine_of(apex)));
            drop(witness);
            match quarantine {
                Some((_, Ok(Some(quarantine)))) => {
                    self.witness_book().hold_whole_zone_time(quarantine);
                }
                Some((apex, read)) => {
                    let error = read.err().map(|error| error.to_string());
                    tracing::warn!(
                        zone = %id,
                        error = error.as_deref().unwrap_or("no row"),
                        "the quarantine row of a rekey of a secondary zone did not read back, so \
                         each IXFR of its apex gets the whole zone until the next start"
                    );
                    self.witness_book()
                        .hold_whole_zone_time(unknown_quarantine(apex, &row.row));
                }
                None => {}
            }
            return Ok(());
        };
        let reloaded = held.reload();
        drop(witness);
        // A write that failed can be on the disk all the same, with a quarantine row wider than
        // the one that the load put in place. So each IXFR of the apex gets the whole zone until
        // the next start reads the row of the store.
        if let Some((apex, _)) = row.rekeyed() {
            self.witness_book()
                .hold_whole_zone_time(unknown_quarantine(apex.to_vec(), &row.row));
        }
        tracing::error!(
            zone = %id,
            serial = row.row.serial.value(),
            %error,
            read_back = reloaded.is_ok(),
            "a write of the serial witness failed, so the copy of a secondary zone does not load"
        );
        Err(error)
    }
}

/// The whole-zone time of `apex` where the quarantine row that a rekey wrote is not known: a write
/// that failed and can be on the disk all the same, or a row that did not read back. It covers
/// every serial, until the time of `row` plus the largest EXPIRE of the field, so each IXFR of the
/// apex gets the whole zone until the next start reads the row of the store.
fn unknown_quarantine(apex: Vec<u8>, row: &WitnessRow) -> state::QuarantineRow {
    state::QuarantineRow {
        apex,
        until: UnixSeconds::new(
            row.served_at
                .value()
                .saturating_add(i64::from(state::UNKNOWN_EXPIRE)),
        ),
        max_expire: None,
        command: [0; 16],
        old: state::OldSerials::EVERY,
    }
}
