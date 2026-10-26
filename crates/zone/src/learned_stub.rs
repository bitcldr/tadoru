//! A stub zone that learns its servers from its primaries: the timers of a refresh, and the file
//! `stub.zone` that keeps what the last refresh learned (`09-authoritative-zones/07-zone-types.md`,
//! ADR-072).
//!
//! Pure: [`LearnedStub::read`] takes the text of the file and gives the servers, the time of the
//! refresh and its timers, and [`LearnedStub::to_text`] writes them back. The refresh task writes
//! the file and a start reads it, as `docs/00-project/05-storage-layout.md` says, and neither runs
//! here. The servers follow the rules of a static stub ([`StubServers`]), so the body of the file
//! reads as the `records.zone` of one would.

use core::fmt;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use dns_proto::Soa;

use crate::civil::{moment_of, moment_text};
use crate::stub::{StubError, StubServers};

/// The name of the file of a stub that learns its servers, which a warning about its lines names.
const FILE: &str = "stub.zone";

/// The shortest refresh, five minutes. A primary that asks for less would make every stub ask it
/// all the time.
pub const MIN_STUB_REFRESH: Duration = Duration::from_secs(300);

/// The longest refresh, one day, so a change of the servers reaches the stub within a day.
pub const MAX_STUB_REFRESH: Duration = Duration::from_secs(86_400);

/// The shortest retry after a failed refresh, one minute.
pub const MIN_STUB_RETRY: Duration = Duration::from_secs(60);

/// The most primaries of a stub, as `zone.toml` holds them.
pub const MAX_STUB_PRIMARIES: usize = 8;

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
    /// The primaries of the stub when it learned them, sorted and each once, at most
    /// [`MAX_STUB_PRIMARIES`]. A start loads the file only for a stub with the same primaries,
    /// because servers that other primaries gave are no answer of these.
    primaries: Vec<SocketAddr>,
    /// Whole seconds since 1970, the precision of the file.
    refreshed: SystemTime,
    timers: StubTimers,
}

/// A field of the first line of a `stub.zone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshField {
    Refreshed,
    Refresh,
    Retry,
    Expire,
    Primaries,
}

impl RefreshField {
    /// The word of the field in the line.
    pub fn word(self) -> &'static str {
        match self {
            Self::Refreshed => "refreshed",
            Self::Refresh => "refresh",
            Self::Retry => "retry",
            Self::Expire => "expire",
            Self::Primaries => "primaries",
        }
    }
}

/// Why the text of a `stub.zone` is not loaded.
///
/// A detail enum beside the crate error, [`crate::ZoneError`], as [`crate::ReplayError`] is
/// (`06-rust-style.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LearnedStubError {
    /// The first line is not the line of a refresh. A file without it is not loaded.
    NoRefreshLine,
    /// The line of a refresh, with a field that does not read.
    RefreshField { field: RefreshField },
    /// More on the line of a refresh after its last field.
    RefreshTail,
    /// A timer of the line outside its bounds, which no refresh writes.
    Bounds { field: RefreshField },
    /// The servers of the file, which follow the rules of a static stub.
    Servers(StubError),
}

impl fmt::Display for LearnedStubError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRefreshLine => write!(
                out,
                "the first line of stub.zone is not ;refreshed=<time> refresh=<s> retry=<s> \
                 expire=<s> primaries=<address>,..., so the file is not loaded"
            ),
            Self::RefreshField { field } => write!(
                out,
                "the field {} of the first line of stub.zone does not read, so the file is not \
                 loaded",
                field.word()
            ),
            Self::RefreshTail => write!(
                out,
                "the first line of stub.zone holds more after primaries, so the file is not \
                 loaded"
            ),
            Self::Bounds { field } => write!(
                out,
                "the {} of the first line of stub.zone is outside its bounds, so the file is not \
                 loaded",
                field.word()
            ),
            Self::Servers(error) => write!(out, "stub.zone, {error}"),
        }
    }
}

impl std::error::Error for LearnedStubError {}

/// `primaries` sorted, each once, the first [`MAX_STUB_PRIMARIES`] of them.
fn primaries_of(primaries: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut sorted = primaries.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.truncate(MAX_STUB_PRIMARIES);
    sorted
}

/// The last moment that the line writes, 9999-12-31T23:59:59Z, in seconds since 1970. A refresh
/// later than it is kept as it, as `config` keeps its moments, so a wrong clock writes a file that
/// reads again.
const LAST_MOMENT: u64 = 253_402_300_799;

/// The mark at the start of the first line of a `stub.zone`.
const REFRESHED: &str = ";refreshed=";

impl LearnedStub {
    /// What a refresh at `refreshed` learned, with the timers of the SOA of its primary, for the
    /// stub with `primaries`. The time keeps whole seconds, as the file does, and stays between
    /// 1970 and the end of 9999, which the line can write. The primaries are kept sorted and each
    /// once, the first [`MAX_STUB_PRIMARIES`] of them, so the stub reads back from its text equal.
    pub fn new(
        servers: StubServers,
        refreshed: SystemTime,
        timers: StubTimers,
        primaries: &[SocketAddr],
    ) -> Self {
        let whole = refreshed
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(Duration::ZERO, |since| {
                Duration::from_secs(since.as_secs().min(LAST_MOMENT))
            });
        Self {
            servers,
            primaries: primaries_of(primaries),
            refreshed: SystemTime::UNIX_EPOCH + whole,
            timers,
        }
    }

    /// Whether the stub learned its servers from `primaries`, compared as a set: the same
    /// addresses, in any order, each counted once.
    pub fn from_primaries(&self, primaries: &[SocketAddr]) -> bool {
        self.primaries == primaries_of(primaries)
    }

    /// The primaries of the stub when it learned its servers, sorted.
    pub fn primaries(&self) -> &[SocketAddr] {
        &self.primaries
    }

    /// The stub at `apex` from the text of its `stub.zone`. The first line is
    /// `;refreshed=<time> refresh=<s> retry=<s> expire=<s> primaries=<address>,...`, the time as
    /// `YYYY-MM-DDTHH:MM:SSZ` of RFC 3339 in UTC, which [`Self::to_text`] writes. Each number of
    /// seconds is digits with no leading zero. The primaries are one to [`MAX_STUB_PRIMARIES`]
    /// addresses with their ports, sorted, each once, joined by commas. The rest reads as the
    /// `records.zone` of a static stub, at the lines of the file. The master reader gets the body
    /// with its first line blank, so the line of the refresh is never a comment to it: ADR-069
    /// plans a `;refreshed=` mark of another grammar there. A timer outside its bounds is refused
    /// rather than held, because no refresh writes one.
    pub fn read(apex: &dns_proto::Name<'_>, text: &str) -> Result<Self, LearnedStubError> {
        let (first, body) = text.split_once('\n').unwrap_or((text, ""));
        let first = first.strip_suffix('\r').unwrap_or(first);
        let rest = first
            .strip_prefix(REFRESHED)
            .ok_or(LearnedStubError::NoRefreshLine)?;
        let mut words = rest.split(' ');
        let time = words.next().unwrap_or_default();
        let refreshed = time_of(time).ok_or(LearnedStubError::RefreshField {
            field: RefreshField::Refreshed,
        })?;
        let mut timer = |field: RefreshField| {
            words
                .next()
                .and_then(|word| word.strip_prefix(field.word()))
                .and_then(|word| word.strip_prefix('='))
                .and_then(seconds_of)
                .ok_or(LearnedStubError::RefreshField { field })
        };
        let refresh = timer(RefreshField::Refresh)?;
        let retry = timer(RefreshField::Retry)?;
        let expire = timer(RefreshField::Expire)?;
        let primaries = words
            .next()
            .and_then(|word| word.strip_prefix("primaries="))
            .and_then(|list| {
                list.split(',')
                    .map(|address| address.parse::<SocketAddr>().ok())
                    .collect::<Option<Vec<SocketAddr>>>()
            })
            .filter(|primaries| {
                (1..=MAX_STUB_PRIMARIES).contains(&primaries.len())
                    && primaries.windows(2).all(|pair| pair[0] < pair[1])
            })
            .ok_or(LearnedStubError::RefreshField {
                field: RefreshField::Primaries,
            })?;
        if words.next().is_some() {
            return Err(LearnedStubError::RefreshTail);
        }
        let timers = StubTimers::bounded(refresh, retry, expire);
        for (field, read, held) in [
            (RefreshField::Refresh, refresh, timers.refresh),
            (RefreshField::Retry, retry, timers.retry),
            (RefreshField::Expire, expire, timers.expire),
        ] {
            if read != held {
                return Err(LearnedStubError::Bounds { field });
            }
        }
        let servers = StubServers::read_file(apex, &format!("\n{body}"), FILE)
            .map_err(LearnedStubError::Servers)?;
        Ok(Self {
            servers,
            primaries,
            refreshed,
            timers,
        })
    }

    /// The text of the `stub.zone` of the stub: the line of the refresh, and then the NS records of
    /// the apex and the addresses of each server, every name whole, which [`Self::read`] reads back
    /// equal. The lifetimes are 0, because a stub keeps none. A stub read from a text that ends in a
    /// backslash that escapes nothing, or with a backslash right before a CRLF line end, is the
    /// exception (ADR-173, ADR-174): this text holds no such backslash, and writes a CR in a name as
    /// `\013`. So it reads back with the same servers, timers and primaries, and without the
    /// warning of the backslash.
    pub fn to_text(&self) -> String {
        let since = self
            .refreshed
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let primaries: Vec<String> = self.primaries.iter().map(ToString::to_string).collect();
        let mut text = format!(
            "{REFRESHED}{} refresh={} retry={} expire={} primaries={}\n$TTL 0\n",
            moment_text(since),
            self.timers.refresh.as_secs(),
            self.timers.retry.as_secs(),
            self.timers.expire.as_secs(),
            primaries.join(","),
        );
        let apex = self.servers.apex();
        for server in self.servers.servers() {
            text.push_str(&format!("{apex} IN NS {}\n", server.name()));
        }
        for server in self.servers.servers() {
            for address in server.addresses() {
                let rtype = if address.is_ipv4() { "A" } else { "AAAA" };
                text.push_str(&format!("{} IN {rtype} {address}\n", server.name()));
            }
        }
        text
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

/// Seconds as the line writes them: digits alone, with no sign and no unit.
fn seconds_of(text: &str) -> Option<Duration> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // One way to write each number, as the line writes it, so a hand edit with `0300` is no file
    // of a refresh.
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    text.parse().ok().map(Duration::from_secs)
}

/// The time of `YYYY-MM-DDTHH:MM:SSZ` in UTC, from 1970 to 9999, and nothing else: the one form
/// that [`moment_text`] writes.
fn time_of(text: &str) -> Option<SystemTime> {
    moment_of(text).map(|since| SystemTime::UNIX_EPOCH + Duration::from_secs(since))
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
            &[primary()],
        )
    }

    /// The primary of the stubs of these tests.
    fn primary() -> SocketAddr {
        "192.0.2.53:53".parse().expect("an address")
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

    /// A `stub.zone` whose body ends in a backslash that escapes nothing reads as before, and the
    /// warning names `stub.zone`, which the server writes, and not `records.zone` (review
    /// RBSA-001). Its own text holds no backslash, so it reads back with the same servers and no
    /// warning.
    #[test]
    fn a_learned_stub_that_ends_in_a_lone_backslash_warns_of_its_file() {
        let text = format!("{}\\", learned().to_text().trim_end_matches('\n'));
        let stub = LearnedStub::read(&name("corp.example"), &text).expect("it loads");
        let line = text.lines().count();
        let warned: Vec<String> = stub
            .servers()
            .warnings()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            warned,
            [format!(
                "the stub corp.example. ends its stub.zone on line {line} in a backslash that \
                 escapes nothing, so the server drops it. A refresh of the stub writes the file \
                 again without it"
            )]
        );
        assert_eq!(stub.servers().servers(), learned().servers().servers());
        let again = LearnedStub::read(&name("corp.example"), &stub.to_text()).expect("its text");
        assert!(again.servers().warnings().is_empty());
        assert_eq!(again, learned());
    }

    /// A `stub.zone` with a backslash right before a CRLF line end reads as before, with the CR in
    /// the name of a server, and the warning names `stub.zone` (ADR-174). Its own text writes the CR
    /// as `\013`, so it reads back with the same servers and no warning.
    #[test]
    fn a_learned_stub_with_a_backslash_before_a_crlf_line_end_warns_of_its_file() {
        let base = learned().to_text();
        let line = base.lines().count() + 1;
        let text = format!("{base}corp.example. IN NS ns\\\r\nns\\013 IN A 10.0.0.9\r\n");
        let stub = LearnedStub::read(&name("corp.example"), &text).expect("it loads");
        let warned: Vec<String> = stub
            .servers()
            .warnings()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            warned,
            [format!(
                "the stub corp.example. has a backslash right before a CRLF line end on line \
                 {line} of its stub.zone, so the server keeps the CR in the word. A refresh of \
                 the stub writes the file again without it"
            )]
        );
        let servers = stub.servers().servers();
        assert_eq!(servers.len(), learned().servers().servers().len() + 1);
        assert_eq!(
            servers[servers.len() - 1].name().labels().next(),
            Some(&b"ns\r"[..])
        );
        let again = LearnedStub::read(&name("corp.example"), &stub.to_text()).expect("its text");
        assert!(again.servers().warnings().is_empty());
        assert_eq!(again.servers().servers(), servers);
        // Two such lines are one warning, with the first line and the count (review REC-004).
        let two = format!(
            "{base}corp.example. IN NS ns\\\r\ncorp.example. IN NS ns2\\\r\n\
             ns\\013.corp.example. IN A 10.0.0.9\r\nns2\\013.corp.example. IN A 10.0.0.10\r\n"
        );
        let stub = LearnedStub::read(&name("corp.example"), &two).expect("it loads");
        assert_eq!(
            stub.servers().warnings(),
            [crate::StubWarning::EscapedCrlf {
                apex: name("corp.example"),
                file: String::from("stub.zone"),
                line,
                lines: 2,
            }]
        );
    }

    /// The text reads back into the same stub: the servers in order with their addresses, the time
    /// in whole seconds, and the timers.
    #[test]
    fn a_learned_stub_reads_back_from_its_text() {
        let stub = learned();
        let text = stub.to_text();
        assert!(
            text.starts_with(
                ";refreshed=2026-10-16T12:00:00Z refresh=3600 retry=600 expire=604800 \
                 primaries=192.0.2.53:53\n"
            ),
            "{text}"
        );
        let again = LearnedStub::read(&name("corp.example"), &text).expect("its own text");
        assert_eq!(again, stub, "{text}");
        assert_eq!(again.to_text(), text);

        let late = LearnedStub::new(
            servers(),
            noon() + Duration::from_millis(999),
            stub.timers(),
            &[primary()],
        );
        assert_eq!(late, stub, "the time keeps whole seconds");
        let ten: Vec<SocketAddr> = (1..=10)
            .rev()
            .map(|at| SocketAddr::from(([192, 0, 2, at], 53)))
            .chain([primary()])
            .collect();
        let many = LearnedStub::new(servers(), noon(), stub.timers(), &ten);
        assert_eq!(many.primaries().len(), MAX_STUB_PRIMARIES);
        assert!(many.primaries().windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(
            LearnedStub::read(&name("corp.example"), &many.to_text()),
            Ok(many)
        );
        assert!(stub.from_primaries(&[primary(), primary()]));
        assert!(!stub.from_primaries(&["192.0.2.54:53".parse().unwrap()]));
        let crlf = text.replace('\n', "\r\n");
        assert_eq!(LearnedStub::read(&name("corp.example"), &crlf), Ok(stub));
    }

    /// A file whose first line is not the line of a refresh is not loaded, and so is one with a
    /// field that does not read, a field out of its order, a word too many, a list of primaries
    /// that is empty, too long, out of order or repeated, or a timer outside its bounds. A body
    /// that breaks the rules of a stub is refused at its line.
    #[test]
    fn a_file_without_its_refresh_line_is_not_loaded() {
        use crate::learned_stub::RefreshField::{Expire, Primaries, Refresh, Refreshed, Retry};
        let body = "$TTL 0\ncorp.example. IN NS ns.elsewhere.example.\n";
        let read =
            |line: &str| LearnedStub::read(&name("corp.example"), &format!("{line}\n{body}"));
        let good = "refresh=3600 retry=600 expire=604800 primaries=192.0.2.53:53";
        let at = |rest: &str| format!(";refreshed=2026-10-16T12:00:00Z {rest}");
        assert!(read(&at(good)).is_ok());
        for line in [
            "",
            "; refreshed=2026-10-16T12:00:00Z",
            "$TTL 0",
            ";REFRESHED=x",
        ] {
            assert_eq!(read(line), Err(LearnedStubError::NoRefreshLine), "{line:?}");
        }
        for (line, field) in [
            (format!(";refreshed=2026-10-16 12:00:00Z {good}"), Refreshed),
            (format!(";refreshed=2026-02-30T12:00:00Z {good}"), Refreshed),
            (format!(";refreshed=1969-12-31T23:59:59Z {good}"), Refreshed),
            (format!(";refreshed=2026-10-16T24:00:00Z {good}"), Refreshed),
            (format!(";refreshed=2026-10-16T12:60:00Z {good}"), Refreshed),
            (format!(";refreshed=2026-10-16T12:00:60Z {good}"), Refreshed),
            (
                format!(";refreshed=2026-10-16T12:00:00+00:00 {good}"),
                Refreshed,
            ),
            (
                format!(";refreshed=10000-01-01T00:00:00Z {good}"),
                Refreshed,
            ),
            (at("retry=600 refresh=3600 expire=604800"), Refresh),
            (at("refresh=1h retry=600 expire=604800"), Refresh),
            (at("refresh=03600 retry=600 expire=604800"), Refresh),
            (at("refresh=3600 retry=-1 expire=604800"), Retry),
            (at("refresh=3600 retry=600"), Expire),
            (at("refresh=3600 retry=600 expire=604800"), Primaries),
            (
                at("refresh=3600 retry=600 expire=604800 primaries="),
                Primaries,
            ),
            (
                at("refresh=3600 retry=600 expire=604800 primaries=192.0.2.53"),
                Primaries,
            ),
            (
                at("refresh=3600 retry=600 expire=604800 primaries=192.0.2.54:53,192.0.2.53:53"),
                Primaries,
            ),
            (
                at("refresh=3600 retry=600 expire=604800 primaries=192.0.2.53:53,192.0.2.53:53"),
                Primaries,
            ),
            (
                at(&format!(
                    "refresh=3600 retry=600 expire=604800 primaries={}",
                    (1..=9)
                        .map(|at| format!("192.0.2.{at}:53"))
                        .collect::<Vec<_>>()
                        .join(",")
                )),
                Primaries,
            ),
        ] {
            assert_eq!(
                read(&line),
                Err(LearnedStubError::RefreshField { field }),
                "{line}"
            );
        }
        assert_eq!(
            read(&at(&format!("{good} serial=1"))),
            Err(LearnedStubError::RefreshTail)
        );
        for (timers, field) in [
            ("refresh=299 retry=60 expire=604800", Refresh),
            ("refresh=3600 retry=3601 expire=604800", Retry),
            ("refresh=3600 retry=600 expire=2419201", Expire),
            ("refresh=3600 retry=600 expire=3599", Expire),
        ] {
            let line = at(&format!("{timers} primaries=192.0.2.53:53"));
            assert_eq!(
                read(&line),
                Err(LearnedStubError::Bounds { field }),
                "{line}"
            );
        }

        // A body that breaks a rule of a stub is refused at its line of the file, CRLF or not, and
        // the message names `stub.zone` and no other file.
        for end in ["\n", "\r\n"] {
            let text = format!("{}{end}{body}www.corp.example. IN TXT x{end}", at(good));
            let refused = LearnedStub::read(&name("corp.example"), &text).expect_err("a TXT");
            assert!(
                matches!(&refused, LearnedStubError::Servers(error) if error.line() == Some(4)),
                "{refused}"
            );
        }
        let text = format!(
            "{}\n$TTL 0\ncorp.example. IN NS dc1.corp.example.\n",
            at(good)
        );
        let refused = LearnedStub::read(&name("corp.example"), &text).expect_err("nobody to ask");
        assert!(
            matches!(
                &refused,
                LearnedStubError::Servers(StubError::Unreachable { .. })
            ),
            "{refused}"
        );
        let said = refused.to_string();
        assert!(
            said.starts_with("stub.zone, every server of the stub"),
            "{said}"
        );
        assert!(!said.contains("records.zone"), "{said}");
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
            let stub = LearnedStub::new(servers(), refreshed, timers, &[primary()]);
            assert_eq!(stub.refreshed(), kept, "{refreshed:?}");
            let again = LearnedStub::read(&name("corp.example"), &stub.to_text());
            assert_eq!(again, Ok(stub), "{refreshed:?}");
        }
        assert!(time_of("9999-12-31T23:59:59Z").is_some());
        assert_eq!(time_of("9999-12-31T23:59:59Z"), Some(last));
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

    /// The time of the line reads and writes as the one form of RFC 3339 that the file holds, for
    /// every day of a span that crosses leap years and the turn of a century.
    #[test]
    fn the_time_of_the_line_reads_back_for_every_day() {
        assert_eq!(moment_text(0), "1970-01-01T00:00:00Z");
        assert_eq!(moment_text(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(moment_text(4_107_542_399), "2100-02-28T23:59:59Z");
        for day in 0..60_000u64 {
            let seconds = day * 86_400 + day % 86_400;
            let text = moment_text(seconds);
            assert_eq!(
                time_of(&text),
                Some(SystemTime::UNIX_EPOCH + secs(seconds)),
                "{text}"
            );
        }
        assert_eq!(time_of("2100-02-29T00:00:00Z"), None, "no leap day in 2100");
        assert!(
            time_of("2000-02-29T00:00:00Z").is_some(),
            "a leap day in 2000"
        );
    }
}
