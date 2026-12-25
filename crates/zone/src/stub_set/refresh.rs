//! A refresh of a stub zone that learns its servers, asked for now, and the report of its tries.
//!
//! Plain data alone. The refresh task of the binary keeps the floor and the tries, and the API
//! asks and reads. A boxed function carries the answer back, so this crate names no runtime.

use core::fmt;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use crate::ZoneId;

/// How long after the start of a try, whatever started it, an ask can start another. The timers
/// keep their own bounds: the floor holds for an ask alone.
pub const REFRESH_FLOOR: Duration = Duration::from_secs(60);

/// The most bytes of the words of one try.
pub const MAX_TRY_DETAIL: usize = 512;

/// An ask to refresh `zone` now: a stub zone that learns its servers, or a secondary zone.
pub struct RefreshAsk {
    /// The zone to refresh.
    pub zone: ZoneId,
    /// Whether the ask wants a whole transfer, with no check of the serial first. The refresh of
    /// a learned stub never reads it.
    pub full: bool,
    /// The token of the local root that the asker found at `zone`, the revision since which it is
    /// at its id, and `None` for an ask of a secondary zone or of a stub. The task answers
    /// [`RefreshAsked::NotFollowed`] where the zone it follows at the id is not that one: a local
    /// root with another token, a secondary in place of the local root, or the local root in place
    /// of a secondary.
    pub root: Option<u64>,
    /// The apex of the zone that the asker was judged for, or `None` for an asker that no zone is
    /// judged for. The task answers [`RefreshAsked::NotFollowed`] where the zone that it follows at the
    /// id has another apex, so a revision between the judgment and the ask starts nothing. A zone that
    /// gets another apex later is followed anew, with no mark of an ask before it.
    pub apex: Option<dns_proto::Name<'static>>,
    /// Takes what the task did with the ask, and gives whether the asker took it. Where it gives
    /// `false` the asker gave up, so the task starts and marks nothing for this ask.
    pub reply: Box<dyn FnOnce(RefreshAsked) -> bool + Send>,
}

impl fmt::Debug for RefreshAsk {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("RefreshAsk")
            .field("zone", &self.zone)
            .field("full", &self.full)
            .field("root", &self.root)
            .field("apex", &self.apex)
            .finish_non_exhaustive()
    }
}

/// What the refresh task did with an ask. `next_refresh_at` is the first time from which an ask
/// can start a refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshAsked {
    /// The ask started a try now.
    Started { next_refresh_at: SystemTime },
    /// A try of the zone runs, so the ask started nothing.
    Running { next_refresh_at: SystemTime },
    /// The last try started less than [`REFRESH_FLOOR`] ago, so the ask started nothing.
    InsideFloor { next_refresh_at: SystemTime },
    /// Every place of the task is taken. The zone starts at the next free place.
    Waiting,
    /// The task does not follow the zone as a learned stub of its revision, or waits to forget
    /// it. The ask started nothing.
    NotFollowed,
}

/// What the refresh task knows of the tries of each learned stub that it follows, by the id of
/// its zone. It lives in memory, so a start holds nothing until its first try.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StubTries {
    pub stubs: BTreeMap<ZoneId, StubTry>,
}

/// The tries of one learned stub.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StubTry {
    /// The last try that ended.
    pub last_try: Option<LastTry>,
    /// Whether a try runs.
    pub running: bool,
    /// The wall time of the start of the last try, whatever started it.
    pub started: Option<SystemTime>,
}

impl StubTry {
    /// The first time from which an ask can start a refresh, as the wall clock reads it at `now`:
    /// the start of the last try plus [`REFRESH_FLOOR`]. A start ahead of `now`, after the clock
    /// moved back, counts as past the floor, so this gives `now`. The task judges an ask by its
    /// own monotonic clock, so for up to a floor after the clock moved back an ask can still meet
    /// the floor while this reads `now`.
    pub fn next_refresh_at(&self, now: SystemTime) -> Option<SystemTime> {
        self.started.map(|started| match started > now {
            true => now,
            false => started + REFRESH_FLOOR,
        })
    }
}

/// How a try ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TryOutcome {
    /// A primary answered, and the stub keeps what it learned.
    Succeeded,
    /// No primary taught the stub anything, or what it learned was not kept.
    Failed,
}

/// The last try of a stub that ended: when, how, and the words of the server about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastTry {
    at: SystemTime,
    outcome: TryOutcome,
    detail: String,
}

impl LastTry {
    /// A try that ended at `at`, with the words `detail` cut to [`MAX_TRY_DETAIL`] bytes at a
    /// character.
    pub fn new(at: SystemTime, outcome: TryOutcome, detail: &str) -> Self {
        let mut end = detail.len().min(MAX_TRY_DETAIL);
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            at,
            outcome,
            detail: detail[..end].to_owned(),
        }
    }

    /// When the try ended.
    pub fn at(&self) -> SystemTime {
        self.at
    }

    /// How the try ended.
    pub fn outcome(&self) -> TryOutcome {
        self.outcome
    }

    /// The words of the server: the primary that answered and what it learned, or each primary
    /// and why it failed.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A detail of 512 bytes stays whole, and one of 513 loses its last byte. A character of two,
    /// three or four bytes that crosses the bound at any offset goes whole, and what stays is the
    /// start of the words. Break: cut at 512 bytes without the walk to a character, which panics.
    #[test]
    fn the_words_of_a_try_are_cut_at_a_character() {
        let at = SystemTime::UNIX_EPOCH;
        let full = "a".repeat(512);
        assert_eq!(LastTry::new(at, TryOutcome::Failed, &full).detail(), full);
        let over = "b".repeat(513);
        assert_eq!(
            LastTry::new(at, TryOutcome::Failed, &over).detail(),
            "b".repeat(512)
        );
        for wide in ["é", "€", "𝄞"] {
            for lead in 505..=512 {
                let text = format!("{}{wide}{wide}", "a".repeat(lead));
                let cut = LastTry::new(at, TryOutcome::Succeeded, &text);
                let kept = cut.detail();
                assert!(kept.len() <= 512, "{lead} {wide}");
                assert!(text.starts_with(kept), "{lead} {wide}");
                // No more of the words fits: the next character would pass the bound.
                assert!(
                    kept.len() == text.len() || kept.len() + wide.len() > 512,
                    "{lead} {wide}: {}",
                    kept.len()
                );
            }
        }
    }

    /// The next time an ask can start: 60 seconds after the start, the time asked about where the
    /// start is ahead of it, and none before the first try.
    #[test]
    fn the_next_refresh_is_a_minute_after_the_start() {
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_680_000);
        let tried = StubTry {
            started: Some(start),
            ..StubTry::default()
        };
        assert_eq!(
            tried.next_refresh_at(start + Duration::from_secs(5)),
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_680_060))
        );
        let back = start - Duration::from_secs(3600);
        assert_eq!(tried.next_refresh_at(back), Some(back));
        assert_eq!(StubTry::default().next_refresh_at(start), None);
    }
}
