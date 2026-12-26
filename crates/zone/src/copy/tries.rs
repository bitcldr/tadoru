//! The report of the tries of the secondary zones: what the refresh task of the binary knows of
//! each secondary that it follows, and the state that it puts each one in.
//!
//! Plain data alone. The task publishes the report at the start and the end of each try, and at
//! each change of a state, and the API reads it without a lock.

use std::collections::BTreeMap;
use std::time::SystemTime;

use dns_proto::Serial;

use crate::{MAX_TRY_DETAIL, REFRESH_FLOOR, ZoneId};

/// The state of a secondary zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyState {
    /// The zone holds no copy: it answers SERVFAIL for every name.
    Unloaded,
    /// A load or a check worked, inside the refresh of the copy.
    Fresh,
    /// The refresh passed, and a try waits for a place or runs.
    Due,
    /// The last try failed with every primary, and the next one waits for the retry.
    Retrying,
    /// The deadline of the copy passed: the zone answers SERVFAIL for every name. The copy stays
    /// on the disk and in memory.
    Expired,
    /// The task does not follow the zone yet, as for a moment after a revision: it answers as the
    /// zone in force answers.
    Pending,
}

impl CopyState {
    /// The word of the state, as the API and the health report name it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unloaded => "unloaded",
            Self::Fresh => "fresh",
            Self::Due => "due",
            Self::Retrying => "retrying",
            Self::Expired => "expired",
            Self::Pending => "pending",
        }
    }
}

/// How a try of a secondary ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOutcome {
    /// A new copy loaded.
    Loaded,
    /// A primary holds the serial of the copy, so the copy is current, and its deadline moved.
    Current,
    /// Every primary failed, or the try ended before one answered.
    Failed,
}

/// The transfer of a try: none where the try only checked the serial, else the last one it
/// asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyTransferKind {
    None,
    Ixfr,
    Axfr,
}

/// What the last ZONEMD verification of a copy decided, in the words of `verification.outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// A record of a supported pair verified the copy.
    Verified,
    /// The apex holds no ZONEMD record, and the value of `zonemd` lets the copy load.
    Absent,
    /// Every apex ZONEMD record holds a pair that this build does not support, and the value of
    /// `zonemd` lets the copy load.
    Unsupported,
    /// The copy was refused, for `reason`: a word of the table of the reasons of a refusal, such
    /// as `digest` ([`crate::zonemd::ZonemdFailure::reason`]), one of the `REASON_` constants of
    /// [`crate::zonemd`], or a word of the DNSSEC part.
    Refused { reason: &'static str },
}

impl VerificationOutcome {
    /// The word of the outcome: `verified`, `absent`, `unsupported` or `refused`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Absent => "absent",
            Self::Unsupported => "unsupported",
            Self::Refused { .. } => "refused",
        }
    }

    /// The word of the reason of a refusal, and `None` for a copy that loaded.
    pub const fn reason(self) -> Option<&'static str> {
        match self {
            Self::Refused { reason } => Some(reason),
            Self::Verified | Self::Absent | Self::Unsupported => None,
        }
    }
}

/// The last ZONEMD verification of a copy of a secondary: when it ran, the serial of the copy,
/// what it decided, the pair of the record that decided, whether DNSSEC proved the apex, and the
/// words of the server about it, such as `the SHA-384 digest of 4,210 records matches`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyVerification {
    pub at: SystemTime,
    pub serial: Serial,
    pub outcome: VerificationOutcome,
    /// The numbers of the scheme and of the algorithm of the record that decided, where one did.
    pub pair: Option<(u8, u8)>,
    /// Whether the DNSSEC part of the verification ran and proved the apex: for the root zone from
    /// its trust anchors, and for a copy that `zonemd` checks against its parent from the DS set.
    pub dnssec: bool,
    pub detail: String,
}

/// The last try of a secondary that ended: when, how, by which transfer, and the words of the
/// server about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyLastTry {
    at: SystemTime,
    outcome: CopyOutcome,
    transfer: CopyTransferKind,
    detail: String,
}

impl CopyLastTry {
    /// A try that ended at `at`, with the words `detail` cut to [`MAX_TRY_DETAIL`] bytes at a
    /// character.
    pub fn new(
        at: SystemTime,
        outcome: CopyOutcome,
        transfer: CopyTransferKind,
        detail: &str,
    ) -> Self {
        let mut end = detail.len().min(MAX_TRY_DETAIL);
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            at,
            outcome,
            transfer,
            detail: detail[..end].to_owned(),
        }
    }

    /// When the try ended.
    pub fn at(&self) -> SystemTime {
        self.at
    }

    pub fn outcome(&self) -> CopyOutcome {
        self.outcome
    }

    pub fn transfer(&self) -> CopyTransferKind {
        self.transfer
    }

    /// The words of the server: the primary and the serial, and the reason of each primary that
    /// failed, such as `behind 2026112901 < 2026112905`.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// What the refresh task knows of the tries of each secondary that it follows, by the id of its
/// zone. It lives in memory, so a start holds nothing until the task follows its zones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopyTries {
    pub zones: BTreeMap<ZoneId, CopyTry>,
    /// The local root that the task follows, where it follows one: the row of `zones` at its id is
    /// of that local root, and of no zone that held the id before. `None` where the task follows
    /// none, as while the local root is off or idle.
    pub root: Option<RootFollowed>,
}

/// The local root that the refresh task follows: its id, and the token of the revision since which
/// it is at that id, so a local root made again at the same id is another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootFollowed {
    pub id: ZoneId,
    pub since: u64,
}

impl CopyTries {
    /// The state of the secondary `id`: the one of the report, or [`CopyState::Pending`] where the
    /// task does not follow it.
    pub fn state_of(&self, id: &ZoneId) -> CopyState {
        self.zones
            .get(id)
            .map_or(CopyState::Pending, |tried| tried.state)
    }
}

/// The tries of one secondary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyTry {
    pub state: CopyState,
    /// The last try that ended.
    pub last_try: Option<CopyLastTry>,
    /// Whether a try runs.
    pub running: bool,
    /// When the timers start the next try, where no try runs. A time that passed means that the
    /// try waits for a place.
    pub next_check_at: Option<SystemTime>,
    /// The wall time of the start of the last try, whatever started it.
    pub started: Option<SystemTime>,
    /// The last ZONEMD verification of a copy of the zone, or `None` before the first and where
    /// the value of `zonemd` in force is `off`.
    pub verification: Option<CopyVerification>,
}

impl CopyTry {
    /// The first time from which an ask can start a try, as the wall clock reads it at `now`: the
    /// start of the last try plus [`REFRESH_FLOOR`]. A start ahead of `now`, after the clock moved
    /// back, counts as past the floor, so this gives `now`.
    pub fn next_refresh_at(&self, now: SystemTime) -> Option<SystemTime> {
        self.started.map(|started| match started > now {
            true => now,
            false => started + REFRESH_FLOOR,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The words of a try stay whole at 512 bytes, and lose the character that crosses the bound.
    /// Break: cut at 512 bytes without the walk to a character, which panics.
    #[test]
    fn the_words_of_a_try_are_cut_at_a_character() {
        let at = SystemTime::UNIX_EPOCH;
        let tried = |text: &str| {
            CopyLastTry::new(at, CopyOutcome::Failed, CopyTransferKind::Ixfr, text)
                .detail()
                .to_owned()
        };
        assert_eq!(tried(&"a".repeat(512)), "a".repeat(512));
        assert_eq!(tried(&"b".repeat(513)), "b".repeat(512));
        let wide = format!("{}€", "a".repeat(511));
        assert_eq!(tried(&wide), "a".repeat(511));
    }

    /// A zone that the report does not hold is `pending`, and one that it holds has its state.
    /// Break: `state_of` gives `unloaded` for a zone it lacks.
    #[test]
    fn a_zone_the_task_does_not_follow_is_pending() {
        let id = ZoneId::new("copy").unwrap();
        let mut tries = CopyTries::default();
        assert_eq!(tries.state_of(&id), CopyState::Pending);
        tries.zones.insert(
            id.clone(),
            CopyTry {
                state: CopyState::Retrying,
                last_try: None,
                running: false,
                next_check_at: None,
                started: None,
                verification: None,
            },
        );
        assert_eq!(tries.state_of(&id), CopyState::Retrying);
        assert_eq!(CopyState::Retrying.as_str(), "retrying");
    }

    /// The floor of an ask is a minute after the start, and the time asked about where the start
    /// is ahead of it. Break: no turn of a start ahead of now.
    #[test]
    fn the_floor_of_an_ask_is_a_minute_after_the_start() {
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_680_000);
        let tried = CopyTry {
            state: CopyState::Due,
            last_try: None,
            running: true,
            next_check_at: None,
            started: Some(start),
            verification: None,
        };
        assert_eq!(
            tried.next_refresh_at(start),
            Some(start + Duration::from_secs(60))
        );
        let back = start - Duration::from_secs(3600);
        assert_eq!(tried.next_refresh_at(back), Some(back));
    }
}
