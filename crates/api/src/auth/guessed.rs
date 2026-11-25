//! The failed logins of each account over every address together, in a sliding hour.
//!
//! The keys of [`super::Attempts`] count one name from one address, so that no stranger can lock
//! an account out for everybody. A botnet then gets ten guesses a minute at one account from each
//! of its addresses, and no key sees them together. This count does. Past
//! [`ACCOUNT_FAILURES`] in an hour, it writes one line and counts one alarm, and it delays and
//! refuses nothing.
//!
//! The key is the id of the stored account. Every name with no account counts in one shared
//! entry, so a stranger adds no entry. The counter, read together with one's own failed logins,
//! can still tell whether a name has an account: while the shared entry is quiet, 50 failures at
//! a name move the counter only where the name has an account of its own. That is one more
//! reason to keep `metrics_listen` private.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The failed logins at one account in an hour, over every address, that raise the alarm.
pub(crate) const ACCOUNT_FAILURES: u32 = 50;

/// The length of one bucket of the sliding hour.
const BUCKET: Duration = Duration::from_secs(10 * 60);

/// The buckets of the sliding hour. The count reads the bucket of now and the five before it.
const BUCKETS: u64 = 6;

/// The hour that the line names, and the quiet after a line.
const HOUR: Duration = Duration::from_secs(BUCKET.as_secs() * BUCKETS);

/// The most entries at once. Only an account that exists has an entry, and every name with no
/// account shares one, so only a server with more accounts than this reaches it.
pub(crate) const ACCOUNTS_TRACKED: usize = 1024;

/// The key of every name with no account. No account id holds a NUL.
const UNKNOWN: &str = "\0unknown";

/// What the line says of a name with no account, as the line of a failed login does.
const UNKNOWN_NAME: &str = "an unknown name";

/// The failed logins of each account in the buckets of its sliding hour.
#[derive(Debug)]
pub(crate) struct Accounts {
    /// The moment that bucket 0 starts at.
    origin: Instant,
    counted: Mutex<HashMap<String, Count>>,
}

impl Default for Accounts {
    fn default() -> Self {
        Self::since(Instant::now())
    }
}

/// The buckets of one account, and the bucket of its last line.
#[derive(Debug, Default, Clone)]
struct Count {
    /// Each bucket by its number, with its failures. Bucket `n` holds the failures from
    /// `origin + n * BUCKET` on, in the slot `n % BUCKETS`.
    buckets: [(u64, u32); BUCKETS as usize],
    /// The moment of the last line, so that a whole hour passes between two lines.
    warned: Option<Instant>,
}

impl Count {
    /// The failures in the bucket `now` and the five before it.
    fn failures(&self, now: u64) -> u32 {
        self.buckets
            .iter()
            .filter(|(bucket, _)| bucket + BUCKETS > now)
            .map(|(_, failures)| *failures)
            .fold(0, u32::saturating_add)
    }

    /// The newest bucket that holds a failure.
    fn newest(&self) -> u64 {
        self.buckets
            .iter()
            .filter(|(_, failures)| *failures > 0)
            .map(|(bucket, _)| *bucket)
            .max()
            .unwrap_or_default()
    }

    /// Whether nothing of this entry is inside the hour of `now`, so it can go.
    fn passed(&self, now: u64) -> bool {
        self.failures(now) == 0
    }
}

/// The line and the alarm of an account that passed the threshold, written after the lock.
struct Alarm {
    account: String,
    failures: u32,
}

impl Accounts {
    /// No failure yet, with bucket 0 at `origin`.
    pub(crate) fn since(origin: Instant) -> Self {
        Self {
            origin,
            counted: Mutex::new(HashMap::new()),
        }
    }

    /// A failed login at `account`, its id and its stored name, or at a name with no account, at
    /// `now`. The count that reaches [`ACCOUNT_FAILURES`] in the sliding hour writes one line at
    /// `warn` and counts one alarm, and no other line comes for that account in the hour after.
    pub(crate) fn failed(&self, account: Option<(&str, &str)>, now: Instant) {
        let (key, name) = account.unwrap_or((UNKNOWN, UNKNOWN_NAME));
        let bucket = self.bucket(now);
        // The lock is released at the end of this block, before the line is written.
        let alarm = {
            let mut counted = self.locked();
            if !counted.contains_key(key) {
                make_room(&mut counted, bucket);
            }
            let count = counted.entry(key.to_owned()).or_default();
            let slot = &mut count.buckets[(bucket % BUCKETS) as usize];
            if slot.0 != bucket {
                *slot = (bucket, 0);
            }
            slot.1 = slot.1.saturating_add(1);
            let failures = count.failures(bucket);
            let quiet = count.warned.is_some_and(|warned| now < warned + HOUR);
            (failures >= ACCOUNT_FAILURES && !quiet).then(|| {
                count.warned = Some(now);
                Alarm {
                    account: name.to_owned(),
                    failures,
                }
            })
        };
        if let Some(Alarm { account, failures }) = alarm {
            tracing::warn!(
                %account,
                failures,
                window_seconds = HOUR.as_secs(),
                "the failed logins at one account reached the threshold of an hour, from every \
                 address together"
            );
            metrics::counter!(crate::telemetry::ACCOUNTS_GUESSED).increment(1);
        }
    }

    /// The number of the bucket that holds `now`.
    fn bucket(&self, now: Instant) -> u64 {
        let since = now.saturating_duration_since(self.origin);
        since.as_secs() / BUCKET.as_secs()
    }

    /// The entries held now, and whether one is the entry of every name with no account, for a
    /// test.
    #[cfg(test)]
    pub(super) fn counted(&self) -> (usize, bool) {
        let counted = self.locked();
        (counted.len(), counted.contains_key(UNKNOWN))
    }

    /// The entries held now, for a test.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.locked().len()
    }

    /// Whether `key` has an entry, for a test.
    #[cfg(test)]
    fn holds(&self, key: &str) -> bool {
        self.locked().contains_key(key)
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<String, Count>> {
        self.counted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Room for one more entry: the entries whose hour passed go, and where the map is still full,
/// the entry with the fewest failures in its hour, and of those the one with the oldest failure.
fn make_room(counted: &mut HashMap<String, Count>, bucket: u64) {
    if counted.len() < ACCOUNTS_TRACKED {
        return;
    }
    counted.retain(|_, count| !count.passed(bucket));
    while counted.len() >= ACCOUNTS_TRACKED {
        let Some(least) = counted
            .iter()
            .min_by_key(|(_, count)| (count.failures(bucket), count.newest()))
            .map(|(key, _)| key.clone())
        else {
            return;
        };
        counted.remove(&least);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// `minutes` after `start`.
    fn at(start: Instant, minutes: u64) -> Instant {
        start + Duration::from_secs(minutes * 60)
    }

    /// The lines of the threshold in what `kept` holds.
    fn alarms(kept: &crate::testing::Kept) -> Vec<String> {
        kept.text()
            .lines()
            .filter(|line| line.contains("reached the threshold of an hour"))
            .map(str::to_owned)
            .collect()
    }

    /// Run `test` with a recorder, and give the alarms it counted.
    fn counted(test: impl FnOnce()) -> u64 {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, test);
        let rendered = handle.render();
        rendered
            .lines()
            .find_map(|line| line.strip_prefix("dns_api_accounts_guessed_total "))
            .map_or(0, |value| value.trim().parse().unwrap())
    }

    /// 49 failures at one account write nothing. The 50th writes one line, which names the
    /// account, and counts one alarm. 150 more in the hour of the line add nothing. Two hours
    /// on, 50 more write a second one. Break: a line for each failure past the threshold, or none
    /// after the first.
    #[test]
    fn failures_at_one_account_pass_the_threshold_once_an_hour() {
        let (kept, _logging) = crate::testing::capture();
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let alice = Some(("b470dfe3a6d01b92", "alice"));
        let alarmed = counted(|| {
            for _ in 0..ACCOUNT_FAILURES - 1 {
                accounts.failed(alice, at(start, 1));
            }
            assert!(alarms(&kept).is_empty(), "{}", kept.text());
            accounts.failed(alice, at(start, 2));
            for _ in 0..100 {
                accounts.failed(alice, at(start, 30));
            }
            let lines = alarms(&kept);
            assert_eq!(lines.len(), 1, "{}", kept.text());
            assert!(lines[0].contains("WARN") && lines[0].contains("account=alice"));
            assert!(lines[0].contains("failures=50"), "{}", lines[0]);
            for _ in 0..ACCOUNT_FAILURES {
                accounts.failed(alice, at(start, 55));
            }
        });
        assert_eq!(alarms(&kept).len(), 1, "a second line inside the hour");
        assert_eq!(alarmed, 1, "the alarm inside the hour");
        let later = counted(|| {
            for _ in 0..ACCOUNT_FAILURES {
                accounts.failed(alice, at(start, 125));
            }
        });
        assert_eq!(alarms(&kept).len(), 2, "{}", kept.text());
        assert_eq!(later, 1);
    }

    /// The hour slides: 49 failures at 59 minutes and 49 at 61 minutes are inside one hour, and
    /// write one line, which a fixed hour from 0 to 60 never writes. Break: a fixed window.
    #[test]
    fn the_hour_slides_across_its_buckets() {
        let (kept, _logging) = crate::testing::capture();
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let alice = Some(("b470dfe3a6d01b92", "alice"));
        for _ in 0..49 {
            accounts.failed(alice, at(start, 59));
        }
        for _ in 0..49 {
            accounts.failed(alice, at(start, 61));
        }
        assert_eq!(alarms(&kept).len(), 1, "{}", kept.text());
        // Failures more than an hour apart do not add up.
        let bob = Some(("c581e0f4b7e12ca3", "bob"));
        for minute in [0, 70] {
            for _ in 0..49 {
                accounts.failed(bob, at(start, minute));
            }
        }
        assert!(!kept.text().contains("account=bob"), "{}", kept.text());
    }

    /// The quiet after a line is a whole hour from the line, not from the start of its bucket: a
    /// line at minute 9, then 50 failures at minute 61, write no second line, and a failure at
    /// minute 70 writes it. Break: a quiet counted in buckets, which ends at minute 60.
    #[test]
    fn the_quiet_after_a_line_lasts_an_hour() {
        let (kept, _logging) = crate::testing::capture();
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let alice = Some(("b470dfe3a6d01b92", "alice"));
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(alice, at(start, 9));
        }
        assert_eq!(alarms(&kept).len(), 1, "{}", kept.text());
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(alice, at(start, 61));
        }
        assert_eq!(alarms(&kept).len(), 1, "a second line inside the hour");
        accounts.failed(alice, at(start, 70));
        assert_eq!(alarms(&kept).len(), 2, "{}", kept.text());
    }

    /// 49 failures at each of 30 accounts, as one address could spread them, raise no alarm: the
    /// count is per account. Break: one count for every account.
    #[test]
    fn failures_at_many_accounts_do_not_add_up() {
        let (kept, _logging) = crate::testing::capture();
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let ids: Vec<String> = (0..30).map(|n| format!("{n:016x}")).collect();
        for id in &ids {
            for _ in 0..ACCOUNT_FAILURES - 1 {
                accounts.failed(Some((id, "someone")), at(start, 5));
            }
        }
        assert!(alarms(&kept).is_empty(), "{}", kept.text());
    }

    /// Every name with no account counts in one entry, and its line says "an unknown name", so
    /// the alarm tells nothing of which names exist. Break: an entry for each name.
    #[test]
    fn names_with_no_account_share_one_count() {
        let (kept, _logging) = crate::testing::capture();
        let start = Instant::now();
        let accounts = Accounts::since(start);
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(None, at(start, 1));
        }
        assert_eq!(accounts.len(), 1);
        assert!(accounts.holds(UNKNOWN));
        let lines = alarms(&kept);
        assert_eq!(lines.len(), 1, "{}", kept.text());
        assert!(lines[0].contains("account=an unknown name"), "{}", lines[0]);
    }

    /// The map never holds more than its bound. An account at 49 failures stays while single
    /// failures at a thousand other ids flush the map, and then still raises the alarm at its
    /// 50th. Break: no bound, or a drop of the oldest entry first.
    #[test]
    fn the_accounts_are_bounded() {
        let (kept, _logging) = crate::testing::capture();
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let victim = Some(("b470dfe3a6d01b92", "alice"));
        for _ in 0..ACCOUNT_FAILURES - 1 {
            accounts.failed(victim, at(start, 0));
        }
        for n in 0..ACCOUNTS_TRACKED * 2 {
            let id = format!("{n:016x}");
            accounts.failed(Some((&id, "someone")), at(start, 1));
            assert!(accounts.len() <= ACCOUNTS_TRACKED);
        }
        assert!(accounts.holds("b470dfe3a6d01b92"), "the victim was dropped");
        accounts.failed(victim, at(start, 2));
        assert_eq!(alarms(&kept).len(), 1, "{}", kept.text());
        // An entry whose hour passed goes first.
        let later = Accounts::since(start);
        for n in 0..ACCOUNTS_TRACKED {
            later.failed(Some((&format!("{n:016x}"), "someone")), at(start, 0));
        }
        later.failed(victim, at(start, 61));
        assert_eq!(later.len(), 1, "the entries of a passed hour stayed");
    }
}
