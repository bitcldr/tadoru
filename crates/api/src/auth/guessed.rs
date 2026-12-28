//! The failed logins of each account over every address together, in a sliding hour, and the
//! prefixes that logged in to each account lately.
//!
//! The keys of [`super::Attempts`] count one name from one address, so that no stranger can lock
//! an account out for everybody. A botnet then gets ten guesses a minute at one account from each
//! of its addresses, and no key sees them together. This count does. Past [`ACCOUNT_FAILURES`] in
//! an hour, a login of that account waits, unless it comes from a prefix that logged in to the
//! account in the last 30 days. So a guess from a new address waits, and the owner still logs in
//! from a network that they use. Once an hour at most while the account is past the count, the
//! count writes one line and counts one alarm. The socket has no address, so a login there never
//! waits for this count.
//!
//! The key of an account is the id of the stored account. A name with no account waits in the
//! same way, by a count of its own, so a 429 tells a stranger nothing of which names are real.
//! Those counts are apart from the counts of the accounts, so names that a stranger chooses never
//! push an account out. For the line and the alarm, every name with no account counts in one
//! shared entry, so a stranger adds no line. The counter, read together with one's own failed
//! logins, can still tell whether a name has an account: while the shared entry is quiet, 100
//! failures at a name move the counter only where the name has an account of its own. That is one
//! more reason to keep `metrics_listen` private.
//!
//! The successes live in memory alone, so a restart forgets them. A success clears no failure, so
//! a stranger with an account of their own cannot clear the count of another.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::Prefix;

/// The failed logins at one account in an hour, over every address, past which a login from a
/// prefix with no recent success waits, and which raise the alarm.
pub(crate) const ACCOUNT_FAILURES: u32 = 100;

/// The length of one bucket of the sliding hour.
const BUCKET: Duration = Duration::from_secs(10 * 60);

/// The buckets of the sliding hour. The count reads the bucket of now and the five before it.
const BUCKETS: u64 = 6;

/// The hour that the line names, and the quiet after a line.
const HOUR: Duration = Duration::from_secs(BUCKET.as_secs() * BUCKETS);

/// How long a success lets its prefix log in to its account past the count.
const RECENT: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The most entries kept for one account, each a prefix with the verifier that it logged in with.
/// Past it, the entry of the oldest success goes.
pub(crate) const PREFIXES_KEPT: usize = 64;

/// The most entries of failures, and the most accounts with successes kept. Only an account that
/// exists has an entry, and every name with no account shares one, so only a server with more
/// accounts than this reaches it.
pub(crate) const ACCOUNTS_TRACKED: usize = 1024;

/// The most names with no account that hold a count of their own. A stranger chooses these names,
/// so this is the part that a stranger can fill.
pub(crate) const NAMES_TRACKED: usize = 4096;

/// The key of every name with no account, for the line and the alarm. No account id holds a NUL.
const UNKNOWN: &str = "\0unknown";

/// What the line says of a name with no account, as the line of a failed login does.
const UNKNOWN_NAME: &str = "an unknown name";

/// The key of every typed name that no account can have, such as a name in upper case or longer
/// than 64 characters. No name of an account holds a NUL.
const NOT_A_NAME: &str = "\0not-a-name";

/// Whom a login names.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Named<'a> {
    /// A stored account, by its id, with the verifier of its password as the login read it.
    Account {
        id: &'a str,
        verifier: Option<&'a str>,
    },
    /// A name that no account has, as the login typed it.
    Nobody(&'a str),
}

/// The failed logins of each account in the buckets of its sliding hour, and the prefixes that
/// logged in to each account.
#[derive(Debug)]
pub(crate) struct Accounts {
    /// The moment that bucket 0 starts at.
    origin: Instant,
    books: Mutex<Books>,
    /// The keys of the digests of verifiers, random for each process.
    digests: std::hash::RandomState,
}

impl Default for Accounts {
    fn default() -> Self {
        Self::since(Instant::now())
    }
}

/// What the count holds, under one lock.
#[derive(Debug, Default)]
struct Books {
    /// The failures of each stored account by its id, and of every name with no account in the
    /// entry [`UNKNOWN`].
    accounts: HashMap<String, Guessed>,
    /// The failures of each name with no account, by the name.
    names: HashMap<String, Hour>,
    /// The prefixes that logged in to each account, by its id.
    known: HashMap<String, Known>,
}

/// The failures in the buckets of one sliding hour.
#[derive(Debug, Default, Clone)]
struct Hour {
    /// Each bucket by its number, with its failures. Bucket `n` holds the failures from
    /// `origin + n * BUCKET` on, in the slot `n % BUCKETS`.
    buckets: [(u64, u32); BUCKETS as usize],
}

impl Hour {
    /// One more failure in the bucket `now`.
    fn add(&mut self, now: u64) {
        let slot = &mut self.buckets[(now % BUCKETS) as usize];
        if slot.0 != now {
            *slot = (now, 0);
        }
        slot.1 = slot.1.saturating_add(1);
    }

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

    /// Whether nothing of this hour is inside the hour of `now`, so it can go.
    fn passed(&self, now: u64) -> bool {
        self.failures(now) == 0
    }

    /// Whether the failures of the hour of `now` passed the count.
    fn past(&self, now: u64) -> bool {
        self.failures(now) >= ACCOUNT_FAILURES
    }
}

/// The hour of one account, its name, and the moment of its last line.
#[derive(Debug, Default, Clone)]
struct Guessed {
    hour: Hour,
    /// The stored name at the last failure, which the line and `GET /api/health` give.
    name: String,
    /// The moment of the last line, so that a whole hour passes between two lines.
    warned: Option<Instant>,
}

/// The prefixes that logged in to one account, each with the digest of the verifier that its login
/// checked and the moment of its last success, the oldest first.
///
/// A prefix counts only for the verifier that it logged in with. So a new password, set by the API,
/// by `tadoru accounts` beside the server, or by a restore, leaves no prefix known for it, and a
/// login that commits its session just before a reset keeps nothing that counts after it. No write
/// path has to reach this map for that.
#[derive(Debug, Default)]
struct Known {
    prefixes: Vec<(Prefix, u64, Instant)>,
    /// The digest of a verifier and the one of the verifier that took its place with no change of the
    /// password, so what logged in with the first counts for the second.
    renewed: Option<(u64, u64)>,
}

impl Known {
    /// A success from `prefix` with the verifier of `digest` at `now`. The entry of that prefix and
    /// that verifier moves to the end, and the oldest entry goes past [`PREFIXES_KEPT`]. An entry of
    /// the prefix with another verifier stays, so a login with an old password that records late
    /// never takes the place of a newer login with the new one.
    fn add(&mut self, prefix: Prefix, digest: u64, now: Instant) {
        self.prefixes
            .retain(|(kept, checked, _)| (*kept, *checked) != (prefix, digest));
        self.prefixes.push((prefix, digest, now));
        if self.prefixes.len() > PREFIXES_KEPT {
            self.prefixes.remove(0);
        }
    }

    /// Whether `prefix` logged in with the verifier of `digest`, or with the one that it renewed, within
    /// [`RECENT`] of `now`.
    fn holds(&self, prefix: Prefix, digest: u64, now: Instant) -> bool {
        self.prefixes.iter().any(|(kept, checked, at)| {
            let is_of = *checked == digest || self.renewed == Some((*checked, digest));
            *kept == prefix && is_of && now.saturating_duration_since(*at) < RECENT
        })
    }

    /// The moment of the newest success.
    fn newest(&self) -> Option<Instant> {
        self.prefixes.last().map(|(_, _, at)| *at)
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
            books: Mutex::new(Books::default()),
            digests: std::hash::RandomState::new(),
        }
    }

    /// A failed login at `account`, its id and its stored name, or at a name with no account, at
    /// `now`. The count that is at [`ACCOUNT_FAILURES`] or more in the sliding hour writes one line
    /// at `warn` and counts one alarm, and no other line comes for that account in the hour after.
    /// With the alarm of an account, it gives the failures, for the row of the audit.
    pub(crate) fn failed(&self, account: Option<(&str, &str)>, now: Instant) -> Option<u32> {
        let known = account.is_some();
        let (key, name) = account.unwrap_or((UNKNOWN, UNKNOWN_NAME));
        let bucket = self.bucket(now);
        // The lock is released at the end of this block, before the line is written.
        let alarm = {
            let mut books = self.locked();
            let accounts = &mut books.accounts;
            if !accounts.contains_key(key) {
                make_room(accounts, ACCOUNTS_TRACKED, bucket, |count| &count.hour);
            }
            let count = accounts.entry(key.to_owned()).or_default();
            count.hour.add(bucket);
            name.clone_into(&mut count.name);
            let failures = count.hour.failures(bucket);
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
            // The names with no account share one count, and no account has a row for it.
            return known.then_some(failures);
        }
        None
    }

    /// A failed login at `typed`, a name that no account has, at `now`, in the count of that name.
    /// It writes no line: [`Accounts::failed`] counts the same login in the shared entry.
    pub(crate) fn name_failed(&self, typed: &str, now: Instant) {
        let key = name_key(typed);
        let bucket = self.bucket(now);
        let mut books = self.locked();
        let names = &mut books.names;
        if !names.contains_key(key) {
            make_room(names, NAMES_TRACKED, bucket, |hour| hour);
        }
        names.entry(key.to_owned()).or_default().add(bucket);
    }

    /// Whether a login that names `named` from `prefix` may go on at `now`: the count of its
    /// account or of its name is under [`ACCOUNT_FAILURES`], or its prefix logged in to that
    /// account within 30 days with the verifier that the account has now. A login with no prefix,
    /// which is the socket, always goes on.
    pub(crate) fn open(&self, named: Named<'_>, prefix: Option<Prefix>, now: Instant) -> bool {
        let Some(prefix) = prefix else {
            return true;
        };
        let bucket = self.bucket(now);
        let books = self.locked();
        match named {
            Named::Account { id, verifier } => {
                let past = books
                    .accounts
                    .get(id)
                    .is_some_and(|count| count.hour.past(bucket));
                let digest = verifier.map(|verifier| self.digest(verifier));
                !past
                    || books.known.get(id).is_some_and(|known| {
                        digest.is_some_and(|digest| known.holds(prefix, digest, now))
                    })
            }
            Named::Nobody(typed) => books
                .names
                .get(name_key(typed))
                .is_none_or(|hour| !hour.past(bucket)),
        }
    }

    /// A good login at the account `id` from `prefix` at `now`, which checked the password against
    /// `verifier`. It clears no failure. A login with no prefix, which is the socket, is kept
    /// nowhere.
    pub(crate) fn succeeded(&self, id: &str, verifier: &str, prefix: Option<Prefix>, now: Instant) {
        let Some(prefix) = prefix else {
            return;
        };
        let digest = self.digest(verifier);
        let mut books = self.locked();
        let known = &mut books.known;
        if !known.contains_key(id) {
            make_room_known(known, now);
        }
        known
            .entry(id.to_owned())
            .or_default()
            .add(prefix, digest, now);
    }

    /// The verifier `after` took the place of `before` at the account `id`, and the password is the same. A
    /// login that checked `before` and records late counts for `after` too. Only for a write that is done.
    pub(crate) fn renewed(&self, id: &str, before: &str, after: &str) {
        let renewed = (self.digest(before), self.digest(after));
        if let Some(known) = self.locked().known.get_mut(id) {
            known.renewed = Some(renewed);
        }
    }

    /// A digest of `verifier` with the keys of this process. It tells one verifier from another
    /// and is kept in memory alone, so it needs no strength against a chosen verifier: each
    /// verifier holds a salt that the server made.
    fn digest(&self, verifier: &str) -> u64 {
        use std::hash::BuildHasher as _;
        self.digests.hash_one(verifier)
    }

    /// The name and the failures of each account whose failures passed the count in the hour of
    /// `now`, by name. A name with no account is not listed.
    pub(crate) fn past(&self, now: Instant) -> Vec<(String, u32)> {
        let bucket = self.bucket(now);
        let books = self.locked();
        let mut past: Vec<(String, u32)> = books
            .accounts
            .iter()
            .filter(|(key, count)| key.as_str() != UNKNOWN && count.hour.past(bucket))
            .map(|(_, count)| (count.name.clone(), count.hour.failures(bucket)))
            .collect();
        past.sort_unstable();
        past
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
        let books = self.locked();
        (books.accounts.len(), books.accounts.contains_key(UNKNOWN))
    }

    /// The entries of failures held now, for a test.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.locked().accounts.len()
    }

    /// Whether `key` has an entry of failures, for a test.
    #[cfg(test)]
    fn holds(&self, key: &str) -> bool {
        self.locked().accounts.contains_key(key)
    }

    /// The prefixes kept for the account `id`, for a test.
    #[cfg(test)]
    pub(super) fn kept(&self, id: &str) -> usize {
        self.locked()
            .known
            .get(id)
            .map_or(0, |known| known.prefixes.len())
    }

    /// The accounts with successes kept now, for a test.
    #[cfg(test)]
    fn known_len(&self) -> usize {
        self.locked().known.len()
    }

    /// The names with no account that hold a count now, for a test.
    #[cfg(test)]
    fn names_len(&self) -> usize {
        self.locked().names.len()
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, Books> {
        self.books
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The key that the failures of `typed`, a name with no account, count under: the name, or the
/// one key of every name that no account can have. So a stranger cannot make an entry with a key
/// longer than a name.
fn name_key(typed: &str) -> &str {
    match tadoru_core::check_name(typed) {
        Ok(()) => typed,
        Err(_) => NOT_A_NAME,
    }
}

/// Room for one more entry of at most `bound`: the entries whose hour passed go, and where the
/// map is still full, the entry with the fewest failures in its hour, and of those the one with the
/// oldest failure.
fn make_room<T>(
    counted: &mut HashMap<String, T>,
    bound: usize,
    bucket: u64,
    hour: impl Fn(&T) -> &Hour,
) {
    if counted.len() < bound {
        return;
    }
    counted.retain(|_, count| !hour(count).passed(bucket));
    while counted.len() >= bound {
        let Some(least) = counted
            .iter()
            .min_by_key(|(_, count)| (hour(count).failures(bucket), hour(count).newest()))
            .map(|(key, _)| key.clone())
        else {
            return;
        };
        counted.remove(&least);
    }
}

/// Room for one more account with successes: the accounts whose every success is older than
/// [`RECENT`] go, and where the map is still full, the account whose newest success is the oldest.
fn make_room_known(known: &mut HashMap<String, Known>, now: Instant) {
    if known.len() < ACCOUNTS_TRACKED {
        return;
    }
    known.retain(|_, kept| {
        kept.newest()
            .is_some_and(|at| now.saturating_duration_since(at) < RECENT)
    });
    while known.len() >= ACCOUNTS_TRACKED {
        let Some(least) = known
            .iter()
            .min_by_key(|(_, kept)| kept.newest())
            .map(|(key, _)| key.clone())
        else {
            return;
        };
        known.remove(&least);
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

    /// 99 failures at one account write nothing. The 100th writes one line, which names the
    /// account, and counts one alarm. 100 more in the hour of the line add nothing. Two hours
    /// on, 100 more write a second one. Break: a line for each failure past the threshold, or none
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
            assert!(lines[0].contains("failures=100"), "{}", lines[0]);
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

    /// The hour slides: 50 failures at 59 minutes and 50 at 61 minutes are inside one hour, and
    /// write one line, which a fixed hour from 0 to 60 never writes. Break: a fixed window.
    #[test]
    fn the_hour_slides_across_its_buckets() {
        let (kept, _logging) = crate::testing::capture();
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let alice = Some(("b470dfe3a6d01b92", "alice"));
        for _ in 0..50 {
            accounts.failed(alice, at(start, 59));
        }
        for _ in 0..50 {
            accounts.failed(alice, at(start, 61));
        }
        assert_eq!(alarms(&kept).len(), 1, "{}", kept.text());
        // Failures more than an hour apart do not add up.
        let bob = Some(("c581e0f4b7e12ca3", "bob"));
        for minute in [0, 70] {
            for _ in 0..99 {
                accounts.failed(bob, at(start, minute));
            }
        }
        assert!(!kept.text().contains("account=bob"), "{}", kept.text());
    }

    /// The quiet after a line is a whole hour from the line, not from the start of its bucket: a
    /// line at minute 9, then 100 failures at minute 61, write no second line, and a failure at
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

    /// 99 failures at each of 30 accounts, as one address could spread them, raise no alarm: the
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

    /// The map never holds more than its bound. An account at 99 failures stays while single
    /// failures at a thousand other ids flush the map, and then still raises the alarm at its
    /// 100th. Break: no bound, or a drop of the oldest entry first.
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

    /// The verifier of the accounts of these tests.
    const VERIFIER: &str = "$argon2id$v=19$the-first";

    /// The account `id` with the password of [`VERIFIER`].
    fn account(id: &str) -> Named<'_> {
        Named::Account {
            id,
            verifier: Some(VERIFIER),
        }
    }

    /// The prefix of the IPv4 address `text`.
    fn prefix(text: &str) -> Option<Prefix> {
        Some(Prefix::of(text.parse().unwrap()))
    }

    /// The prefix of the `n`th address of a test network of IPv4.
    fn nth(n: usize) -> Option<Prefix> {
        prefix(&format!("10.0.{}.{}", n / 256, n % 256))
    }

    /// 99 failures at an account leave a new prefix open, and the 100th closes it. A prefix with a
    /// success 29 days before stays open, and the same prefix 31 days after its success is closed.
    /// Break: `>` for `>=` in `Hour::past`, no read of the known prefixes, or no bound of 30 days.
    #[test]
    fn past_the_count_a_new_prefix_waits_and_a_known_one_logs_in() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let id = "b470dfe3a6d01b92";
        let alice = Some((id, "alice"));
        let day = 24 * 60;
        let (owner, stranger) = (prefix("198.51.100.1"), prefix("203.0.113.7"));
        accounts.succeeded(id, VERIFIER, owner, start);
        for _ in 0..ACCOUNT_FAILURES - 1 {
            accounts.failed(alice, at(start, 29 * day));
        }
        let open = |from, minutes| accounts.open(account(id), from, at(start, minutes));
        assert!(open(stranger, 29 * day), "closed at 99 failures");
        accounts.failed(alice, at(start, 29 * day));
        assert!(!open(stranger, 29 * day), "open at 100 failures");
        assert!(
            open(owner, 29 * day),
            "the owner waits 29 days after a success"
        );
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(alice, at(start, 31 * day));
        }
        assert!(
            !open(owner, 31 * day),
            "a success of 31 days before still counts"
        );
        // The hour passes, and the account is open from every prefix again.
        assert!(
            open(stranger, 31 * day + 70),
            "the count did not pass with its hour"
        );
    }

    /// A prefix counts only for the verifier that it logged in with: past the count, the same
    /// prefix waits once the account has another verifier, and an account with no verifier keeps
    /// none. Break: a match of the prefix alone.
    #[test]
    fn a_prefix_counts_for_the_verifier_it_logged_in_with() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let id = "b470dfe3a6d01b92";
        let owner = prefix("198.51.100.1");
        accounts.succeeded(id, VERIFIER, owner, start);
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(Some((id, "alice")), at(start, 1));
        }
        let open = |verifier| accounts.open(Named::Account { id, verifier }, owner, at(start, 2));
        assert!(
            open(Some(VERIFIER)),
            "the owner waits with the same password"
        );
        assert!(!open(Some("$argon2id$v=19$the-second")));
        assert!(!open(None));
    }

    /// A success clears no failure: past the count, a good login at the account from one prefix,
    /// and a good login at another account from a second prefix, leave the second prefix closed at
    /// the first account. Break: a success that clears the hour, or the prefixes of every account
    /// in one list.
    #[test]
    fn a_success_clears_no_count() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let (alice, mallory) = ("b470dfe3a6d01b92", "c581e0f4b7e12ca3");
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(Some((alice, "alice")), at(start, 1));
        }
        let stranger = prefix("203.0.113.7");
        accounts.succeeded(alice, VERIFIER, prefix("198.51.100.1"), at(start, 2));
        accounts.succeeded(mallory, VERIFIER, stranger, at(start, 2));
        assert!(!accounts.open(account(alice), stranger, at(start, 3)));
        assert!(accounts.open(account(mallory), stranger, at(start, 3)));
        assert_eq!(
            accounts.past(at(start, 3)),
            vec![(String::from("alice"), 100)]
        );
    }

    /// One account keeps 64 prefixes at most: after successes from 200 prefixes, the newest 64 log
    /// in past the count and the 136 before them wait. A new success from a kept prefix makes it
    /// the newest, so it stays. Break: no bound, the newest dropped first, or a prefix kept twice.
    #[test]
    fn one_account_keeps_64_prefixes_at_most() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let id = "b470dfe3a6d01b92";
        let second = |n: u64| start + Duration::from_secs(n);
        accounts.succeeded(id, VERIFIER, nth(0), second(0));
        for n in 1..200 {
            accounts.succeeded(id, VERIFIER, nth(n), second(n as u64));
            assert!(accounts.kept(id) <= PREFIXES_KEPT, "{}", accounts.kept(id));
        }
        // The first prefix again, as the newest: it stays, and the 137th goes in its place.
        accounts.succeeded(id, VERIFIER, nth(0), second(200));
        assert_eq!(accounts.kept(id), PREFIXES_KEPT);
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(Some((id, "alice")), at(start, 5));
        }
        let open: Vec<usize> = (0..200)
            .filter(|n| accounts.open(account(id), nth(*n), at(start, 5)))
            .collect();
        let mut expected = vec![0];
        expected.extend(137..200);
        assert_eq!(open, expected);
    }

    /// A prefix that logged in with a verifier keeps its place under the one that renewed it, also where its
    /// success is recorded after the renewal. The verifier of a new password gives it no place, and another
    /// account gets nothing.
    /// Breaks: the renewal is not kept. Every verifier counts for the new one. The renewal counts for each
    /// verifier that comes later. The renewal is kept for another account.
    #[test]
    fn a_renewed_verifier_keeps_the_prefixes_of_the_one_before() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let (id, other) = ("b470dfe3a6d01b92", "c581e0f4b7e12ca3");
        let (early, late) = (prefix("198.51.100.1"), prefix("198.51.100.2"));
        let of = |id, verifier| Named::Account {
            id,
            verifier: Some(verifier),
        };
        let (renewed, changed) = ("$argon2id$v=19$renewed", "$argon2id$v=19$changed");
        accounts.succeeded(id, "$argon2id$v=19$older", late, at(start, 1));
        for id in [id, other] {
            accounts.succeeded(id, VERIFIER, early, at(start, 1));
            for _ in 0..ACCOUNT_FAILURES {
                accounts.failed(Some((id, "alice")), at(start, 5));
            }
        }
        let open = |id, verifier, from| accounts.open(of(id, verifier), from, at(start, 5));
        assert!(!open(id, renewed, early));
        accounts.renewed(id, VERIFIER, renewed);
        assert!(open(id, renewed, early));
        // This one logged in with an older password alone.
        assert!(!open(id, renewed, late));
        accounts.succeeded(id, VERIFIER, late, at(start, 5));
        assert!(open(id, renewed, late));
        assert!(!open(id, changed, early) && !open(other, renewed, early));
    }

    /// A late success with an old verifier keeps the newer success of the same prefix with the new
    /// one: past the count, the prefix logs in with the new verifier after the old one recorded.
    /// The two entries count as two against the bound of 64. Break: an entry of a prefix that
    /// another verifier replaces.
    #[test]
    fn a_late_success_with_an_old_password_keeps_the_new_one() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let id = "b470dfe3a6d01b92";
        let owner = prefix("198.51.100.1");
        let newer = "$argon2id$v=19$the-second";
        accounts.succeeded(id, newer, owner, at(start, 1));
        accounts.succeeded(id, VERIFIER, owner, at(start, 2));
        assert_eq!(accounts.kept(id), 2);
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(Some((id, "alice")), at(start, 3));
        }
        let verifier = Some(newer);
        assert!(accounts.open(Named::Account { id, verifier }, owner, at(start, 4)));
    }

    /// The accounts with successes are bounded: successes at 2,048 accounts keep 1,024 of them,
    /// and the account whose newest success is the oldest goes first. Break: no bound, or the
    /// newest dropped first.
    #[test]
    fn the_accounts_with_successes_are_bounded() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let ids: Vec<String> = (0..ACCOUNTS_TRACKED * 2)
            .map(|n| format!("{n:016x}"))
            .collect();
        for (n, id) in ids.iter().enumerate() {
            accounts.succeeded(id, VERIFIER, nth(n), start + Duration::from_secs(n as u64));
            assert!(accounts.known_len() <= ACCOUNTS_TRACKED);
        }
        assert_eq!(accounts.kept(&ids[0]), 0, "the oldest account stayed");
        assert_eq!(accounts.kept(&ids[ACCOUNTS_TRACKED * 2 - 1]), 1);
    }

    /// A name with no account waits past the count as an account does, so a 429 tells nothing of
    /// which names are real. Another name stays open. Every name that no account can have, such as
    /// one in upper case, shares one count. Break: no count of the names, or one count for every
    /// name.
    #[test]
    fn a_name_with_no_account_waits_as_an_account_does() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let from = prefix("203.0.113.7");
        let open = |typed| accounts.open(Named::Nobody(typed), from, at(start, 2));
        for _ in 0..ACCOUNT_FAILURES - 1 {
            accounts.name_failed("mallory", at(start, 1));
        }
        assert!(open("mallory"), "closed at 99 failures");
        accounts.name_failed("mallory", at(start, 1));
        assert!(!open("mallory"));
        assert!(open("trudy"));
        for _ in 0..ACCOUNT_FAILURES {
            accounts.name_failed("Mallory", at(start, 1));
        }
        assert!(
            !open("EVE"),
            "the names out of the rule have counts of their own"
        );
        assert!(open("eve"));
        assert!(
            accounts.past(at(start, 2)).is_empty(),
            "a name with no account was listed"
        );
    }

    /// The names with no account are bounded, and apart from the accounts: single failures at
    /// 8,192 names keep 4,096 of them, push out no count of an account, and leave a name at 100
    /// failures closed. Break: the names and the accounts in one map, or no bound.
    #[test]
    fn the_names_are_bounded_apart_from_the_accounts() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let id = "b470dfe3a6d01b92";
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(Some((id, "alice")), at(start, 1));
            accounts.name_failed("mallory", at(start, 1));
        }
        for n in 0..NAMES_TRACKED * 2 {
            accounts.name_failed(&format!("name{n}"), at(start, 2));
            assert!(accounts.names_len() <= NAMES_TRACKED);
        }
        let from = prefix("203.0.113.7");
        assert!(!accounts.open(account(id), from, at(start, 3)));
        assert!(!accounts.open(Named::Nobody("mallory"), from, at(start, 3)));
    }

    /// The socket has no prefix, so a login there goes on past the count, and its success is kept
    /// nowhere. Break: the socket held to the count.
    #[test]
    fn the_socket_never_waits() {
        let start = Instant::now();
        let accounts = Accounts::since(start);
        let id = "b470dfe3a6d01b92";
        for _ in 0..ACCOUNT_FAILURES {
            accounts.failed(Some((id, "alice")), at(start, 1));
            accounts.name_failed("mallory", at(start, 1));
        }
        assert!(accounts.open(account(id), None, at(start, 2)));
        assert!(accounts.open(Named::Nobody("mallory"), None, at(start, 2)));
        accounts.succeeded(id, VERIFIER, None, at(start, 2));
        assert_eq!(accounts.known_len(), 0);
    }
}
