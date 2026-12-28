//! The serials that a signed zone keeps for its later versions. A renewal takes one too, so a zone with
//! no serial left inside the bound of its witness loses its signatures at their end.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use dns_proto::{Name, Serial};
use zone::{SIGNED_ROOM, ZoneId};

use super::renew::Read;
use super::write::{NotWritten, SignedWrite};
use crate::command::ConfigManager;
use crate::command::witness::{apex_key, witnessed_of};

/// The time between two lines of one zone. A client can send an update as often as it wants.
const LINE_EVERY: Duration = Duration::from_secs(60);

/// The serial of a zone that leaves too few for the later versions of a signed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerialsShort {
    serial: Serial,
    left: u32,
    /// The last serial of the zone, where `serial` is the one of its records and is ahead of it.
    ahead_of: Option<Serial>,
}

/// What signs the zone once its serials are enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Signs {
    /// The change that was refused, sent again.
    Change,
    /// The server by itself, because the zone waits for its first signature.
    Server,
}

impl SerialsShort {
    /// The words of a refusal to sign the zone at `apex`, with the way out and with what `signs` it then.
    pub(super) fn says(self, apex: &Name<'_>, signs: Signs) -> String {
        let Self { serial, left, .. } = self;
        let whose = match self.ahead_of {
            None => "last serial",
            Some(_) => "serial in the records",
        };
        let short = format!(
            "the {whose} of {apex} is {serial}, which leaves {left} serials for later changes, and a \
             signed zone needs {SIGNED_ROOM} for its signatures"
        );
        let then = match signs {
            Signs::Change => "Then turn the signing on",
            Signs::Server => "Then the server signs the zone",
        };
        match self.ahead_of {
            None => format!(
                "{short}. Start its serial history again first: stop the server, run tadoru zone \
                 witness reset {apex}, which says what each secondary needs, and start the server. \
                 {then}"
            ),
            // A new history would begin at the last serial, so this one would leave as few.
            Some(last) => format!(
                "{short}. The last serial of the zone is {last}: write one closer to it into the SOA \
                 record. {then}"
            ),
        }
    }
}

/// The refusals of each zone since its last line in the log.
#[derive(Debug, Default)]
pub(super) struct Refusals(BTreeMap<ZoneId, Since>);

#[derive(Debug)]
struct Since {
    line: Instant,
    refused: u64,
}

impl Refusals {
    /// Count a refusal for the zone `id` at `now`. It gives the refusals that the line of now stands for,
    /// or `None` where the last line is not a minute old.
    pub(super) fn count(&mut self, id: &ZoneId, now: Instant) -> Option<u64> {
        let Some(since) = self.0.get_mut(id) else {
            let first = Since {
                line: now,
                refused: 0,
            };
            self.0.insert(id.clone(), first);
            return Some(1);
        };
        since.refused = since.refused.saturating_add(1);
        if now.saturating_duration_since(since.line) < LINE_EVERY {
            return None;
        }
        since.line = now;
        Some(std::mem::take(&mut since.refused))
    }

    pub(super) fn keep(&mut self, is_there: impl Fn(&ZoneId) -> bool) {
        self.0.retain(|id, _| is_there(id));
    }
}

impl ConfigManager {
    /// The serial from which the first version of the zone at `apex` would start, where it leaves too
    /// few for the later versions: the last one of the zone, or `source`, the one of its records, where
    /// a version keeps that. An apex with no row begins its history with the first version, so it has
    /// them all.
    pub(super) fn serials_short(
        &self,
        apex: &Name<'_>,
        source: Option<Serial>,
    ) -> Option<SerialsShort> {
        let held = self.witness_lock();
        let row = held.as_ref()?.row_at(&apex_key(apex));
        let row = row.and_then(witnessed_of)?;
        let last = row.serial();
        let short = |serial, ahead_of| {
            (!row.has_signed_room(serial)).then(|| SerialsShort {
                serial,
                left: row.room_after(serial),
                ahead_of,
            })
        };
        // The last serial first, because a lower one in the records gives no room back.
        let kept = source.filter(|source| row.keeps(*source));
        short(last, None).or_else(|| short(kept?, Some(last)))
    }

    /// Refuse `write` where its SOA asks for a serial that leaves the zone of `read` too few serials for
    /// its later versions.
    pub(super) fn keeps_room(
        &self,
        read: &Read,
        write: &SignedWrite<'_>,
    ) -> Result<(), NotWritten> {
        // A row that reads as damaged is refused with the version.
        let row = read.row.as_ref().and_then(witnessed_of);
        let (Some((asked, at)), Some(row)) = (write.asked, row) else {
            return Ok(());
        };
        if !row.takes_room(asked, write.scheme, at) {
            return Ok(());
        }
        let (id, left) = (read.zone.id(), row.room_after(asked));
        let refused = self.renewal_marks.refused_serial(id, Instant::now());
        if let Some(refused) = refused {
            tracing::warn!(
                zone = %id,
                asked = asked.value(),
                serial = row.serial().value(),
                left,
                needed = SIGNED_ROOM,
                refused,
                "an update of a signed zone is refused, because its SOA serial leaves too few serials \
                 for later signatures"
            );
        }
        Err(NotWritten::Serial(reason(asked, left, row.serial())))
    }
}

fn reason(asked: Serial, left: u32, serial: Serial) -> String {
    format!(
        "the SOA of the update asks for serial {asked}, which leaves {left} serials for later changes, and \
         a signed zone keeps {SIGNED_ROOM} for its signatures. The zone serves serial {serial}. Send a \
         serial closer to that one, or no SOA"
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The first refusal has its line, and each later line comes a minute or more after the last one,
    /// with the count since then. Each zone counts alone.
    /// Breaks: each refusal has a line. The count goes on over a line. One count is for all zones.
    #[test]
    fn a_zone_has_one_line_a_minute() {
        let [a, b] = ["a-test", "b-test"].map(|id| ZoneId::new(id).unwrap());
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut refusals = Refusals::default();
        assert_eq!(refusals.count(&a, at(0)), Some(1));
        for second in 1..60 {
            assert_eq!(refusals.count(&a, at(second)), None, "{second}");
        }
        assert_eq!(refusals.count(&b, at(59)), Some(1));
        assert_eq!(refusals.count(&a, at(60)), Some(60));
        assert_eq!(refusals.count(&a, at(119)), None);
        assert_eq!(refusals.count(&a, at(500)), Some(2));
        refusals.keep(|id| *id == b);
        assert_eq!(refusals.count(&a, at(501)), Some(1));
    }
}
