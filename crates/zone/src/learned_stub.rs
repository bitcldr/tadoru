//! A stub zone that learns its servers from its primaries: the timers of a refresh, and the file
//! `stub.zone` that keeps what the last refresh learned (`09-authoritative-zones/07-zone-types.md`,
//! ADR-072).
//!
//! Pure: [`StubTimers::of_soa`] holds the timers of the SOA of a primary to their bounds, and
//! [`LearnedStub::state`] says whether a refresh is due or the servers have expired. The file
//! `stub.zone` that keeps them follows in its own commit, and a later task runs the refresh.

use std::time::{Duration, SystemTime};

use dns_proto::Soa;

use crate::stub::StubServers;

/// The shortest refresh, five minutes. A primary that asks for less would make every stub ask it
/// all the time.
pub const MIN_STUB_REFRESH: Duration = Duration::from_secs(300);

/// The longest refresh, one day, so a change of the servers reaches the stub within a day.
pub const MAX_STUB_REFRESH: Duration = Duration::from_secs(86_400);

/// The shortest retry after a failed refresh, one minute.
pub const MIN_STUB_RETRY: Duration = Duration::from_secs(60);

/// The longest retry after a failed refresh, one hour.
pub const MAX_STUB_RETRY: Duration = Duration::from_secs(3_600);

/// The longest expire, four weeks, for the reason that `09-authoritative-zones/07-zone-types.md`
/// gives: past it, servers that no refresh confirmed are likely gone or moved, and a walk that asks
/// them only waits on timeouts. Four weeks is the top of the common range of the SOA expire.
pub const MAX_STUB_EXPIRE: Duration = Duration::from_secs(2_419_200);

/// The timers of a learned stub: how long its servers are good, how long it waits after a failed
/// refresh, and how long its servers stay usable without a successful one (RFC 1034 section
/// 4.3.5). Each is held to its bounds, retry at most the refresh, and expire at least the refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StubTimers {
    refresh: Duration,
    retry: Duration,
    expire: Duration,
}

impl StubTimers {
    /// The timers of the SOA of a primary, held to their bounds.
    pub fn of_soa(soa: &Soa<'_>) -> Self {
        let seconds = |value: u32| Duration::from_secs(u64::from(value));
        Self::bounded(
            seconds(soa.refresh),
            seconds(soa.retry),
            seconds(soa.expire),
        )
    }

    /// The timers held to their bounds: refresh between [`MIN_STUB_REFRESH`] and
    /// [`MAX_STUB_REFRESH`], retry between [`MIN_STUB_RETRY`] and [`MAX_STUB_RETRY`] and at most the
    /// refresh, and expire between the refresh and [`MAX_STUB_EXPIRE`].
    fn bounded(refresh: Duration, retry: Duration, expire: Duration) -> Self {
        let refresh = refresh.clamp(MIN_STUB_REFRESH, MAX_STUB_REFRESH);
        Self {
            refresh,
            retry: retry.clamp(MIN_STUB_RETRY, MAX_STUB_RETRY).min(refresh),
            expire: expire.clamp(refresh, MAX_STUB_EXPIRE),
        }
    }

    /// How long the servers of a refresh are good.
    pub fn refresh(&self) -> Duration {
        self.refresh
    }

    /// How long the stub waits after a failed refresh before the next one.
    pub fn retry(&self) -> Duration {
        self.retry
    }

    /// How long the servers of a refresh stay usable without a successful refresh.
    pub fn expire(&self) -> Duration {
        self.expire
    }
}

/// Where a learned stub stands at one time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubState {
    /// Within the refresh of its last refresh.
    Fresh,
    /// Past the refresh and within the expire, so a refresh is due. The servers are still used.
    Due,
    /// Past the expire. The walk gets SERVFAIL under the stub until a refresh succeeds.
    Expired,
}

/// What the last successful refresh of a stub learned: its servers, when, and its timers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedStub {
    servers: StubServers,
    /// Whole seconds since 1970, the precision of the file.
    refreshed: SystemTime,
    timers: StubTimers,
}

/// The last moment that the line writes, 9999-12-31T23:59:59Z, in seconds since 1970. A refresh
/// later than it is kept as it, as `config` keeps its moments, so a wrong clock writes a file that
/// reads again.
const LAST_MOMENT: u64 = 253_402_300_799;

impl LearnedStub {
    /// What a refresh at `refreshed` learned, with the timers of the SOA of its primary. The time
    /// keeps whole seconds, as the file does, and stays between 1970 and the end of 9999, which the
    /// line can write, so the stub reads back from its text equal.
    pub fn new(servers: StubServers, refreshed: SystemTime, timers: StubTimers) -> Self {
        let whole = refreshed
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(Duration::ZERO, |since| {
                Duration::from_secs(since.as_secs().min(LAST_MOMENT))
            });
        Self {
            servers,
            refreshed: SystemTime::UNIX_EPOCH + whole,
            timers,
        }
    }

    /// The servers that the refresh learned.
    pub fn servers(&self) -> &StubServers {
        &self.servers
    }

    /// When the refresh was, in whole seconds.
    pub fn refreshed(&self) -> SystemTime {
        self.refreshed
    }

    /// The timers of the refresh.
    pub fn timers(&self) -> StubTimers {
        self.timers
    }

    /// Where the stub stands at `now`. A refresh in the future of `now`, after the clock moved
    /// back, is due at once and not expired: the servers it learned are as good as ever, and only
    /// the time of the refresh is wrong.
    pub fn state(&self, now: SystemTime) -> StubState {
        let Ok(age) = now.duration_since(self.refreshed) else {
            return StubState::Due;
        };
        if age >= self.timers.expire {
            StubState::Expired
        } else if age >= self.timers.refresh {
            StubState::Due
        } else {
            StubState::Fresh
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::Name;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    fn soa(refresh: u32, retry: u32, expire: u32) -> Soa<'static> {
        Soa {
            mname: name("dc1.corp.example"),
            rname: name("admin.corp.example"),
            serial: 1,
            refresh,
            retry,
            expire,
            minimum: 300,
        }
    }

    fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// 2026-10-16 12:00:00 UTC.
    fn noon() -> SystemTime {
        SystemTime::UNIX_EPOCH + secs(1_792_152_000)
    }

    fn servers() -> StubServers {
        StubServers::read(
            &name("corp.example"),
            "$TTL 300\n@ IN NS dc1\n@ IN NS ns.elsewhere.example.\ndc1 IN A 10.0.0.53\n\
             dc1 IN AAAA 2001:db8::53\n",
        )
        .expect("the servers of a stub")
    }

    fn learned() -> LearnedStub {
        LearnedStub::new(
            servers(),
            noon(),
            StubTimers::of_soa(&soa(3_600, 600, 604_800)),
        )
    }

    /// Each timer is held to its bounds, at each edge: refresh from five minutes to one day, retry
    /// from one minute to one hour and at most the refresh, and expire from the refresh to four
    /// weeks.
    #[test]
    fn the_timers_are_held_to_their_bounds() {
        let held = |refresh, retry, expire| {
            let timers = StubTimers::of_soa(&soa(refresh, retry, expire));
            (
                timers.refresh().as_secs(),
                timers.retry().as_secs(),
                timers.expire().as_secs(),
            )
        };
        assert_eq!(held(3_600, 600, 604_800), (3_600, 600, 604_800));
        assert_eq!(held(299, 600, 604_800), (300, 300, 604_800));
        assert_eq!(held(300, 59, 300), (300, 60, 300));
        assert_eq!(held(86_401, 3_601, 0), (86_400, 3_600, 86_400));
        assert_eq!(held(86_400, 3_600, 2_419_201), (86_400, 3_600, 2_419_200));
        assert_eq!(held(0, 0, 0), (300, 60, 300));
        assert_eq!(
            held(u32::MAX, u32::MAX, u32::MAX),
            (86_400, 3_600, 2_419_200)
        );
        assert_eq!(
            held(600, 900, 1_000),
            (600, 600, 1_000),
            "retry at most the refresh"
        );
    }

    /// A refresh before 1970 is kept as 1970, and one past the end of 9999 as the end of 9999, the
    /// last moment that the line writes, so the file of a wrong clock reads again.
    #[test]
    fn the_time_of_a_refresh_stays_where_the_line_can_write_it() {
        let timers = StubTimers::of_soa(&soa(3_600, 600, 604_800));
        let last = SystemTime::UNIX_EPOCH + secs(253_402_300_799);
        for (refreshed, kept) in [
            (SystemTime::UNIX_EPOCH - secs(1), SystemTime::UNIX_EPOCH),
            (SystemTime::UNIX_EPOCH, SystemTime::UNIX_EPOCH),
            (last, last),
            (last + secs(1), last),
            (
                SystemTime::UNIX_EPOCH + secs(253_402_300_800 + 86_400 * 400),
                last,
            ),
        ] {
            let stub = LearnedStub::new(servers(), refreshed, timers);
            assert_eq!(stub.refreshed(), kept, "{refreshed:?}");
        }
    }

    /// Fresh within the refresh, due past it, and expired past the expire, at each edge. A refresh
    /// in the future, after the clock moved back, is due and not expired.
    #[test]
    fn a_learned_stub_is_fresh_then_due_then_expired() {
        let stub = learned();
        assert_eq!(stub.state(noon()), StubState::Fresh);
        assert_eq!(stub.state(noon() + secs(3_599)), StubState::Fresh);
        assert_eq!(stub.state(noon() + secs(3_600)), StubState::Due);
        assert_eq!(stub.state(noon() + secs(604_799)), StubState::Due);
        assert_eq!(stub.state(noon() + secs(604_800)), StubState::Expired);
        assert_eq!(stub.state(noon() + secs(10 * 604_800)), StubState::Expired);
        assert_eq!(stub.state(noon() - secs(1)), StubState::Due);
        assert_eq!(stub.state(SystemTime::UNIX_EPOCH), StubState::Due);
    }
}
