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
}

impl CopyRow {
    /// Whether the row takes the digest of the copy at its serial, rather than serve the copy.
    pub(in crate::command) fn adopts(&self) -> bool {
        self.adopt
    }

    fn write(&self) -> WitnessWrite {
        match self.adopt {
            true => WitnessWrite::AdoptDigest(self.row.clone()),
            false => WitnessWrite::Serve(self.row.clone()),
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
        let witness = self.witness_lock();
        let Some(held) = witness.as_ref() else {
            return Ok(CopyJudged::Unjudged);
        };
        if let Some(stop) = held.stop_at(&copy.apex) {
            let (Stop::Lasting(reason) | Stop::Spent(reason) | Stop::Waits(reason)) = stop;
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
        };
        match verdict(row, serial, digest) {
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
        let (Stop::Lasting(reason) | Stop::Spent(reason) | Stop::Waits(reason)) =
            witness.as_ref()?.stop_at(apex)?;
        Some(reason)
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
        let mut witness = self.witness_lock();
        let Some(held) = witness.as_mut() else {
            return Ok(());
        };
        let Err(error) = held.store.record(&[row.write()]) else {
            held.take_written([&row.row]);
            return Ok(());
        };
        let reloaded = held.reload();
        drop(witness);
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
