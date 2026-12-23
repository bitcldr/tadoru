//! The renewal task: it decides when an order runs, asks the authority for renewal information (RFC
//! 9773), waits after a failure, and waits while the wall clock is not trusted.
//!
//! The decision is [`next`], a function of the time, the plan and the certificate that serves. It
//! touches no socket and no clock. [`Task::turn`] reads the facts, acts on the decision, and says
//! when to wake. [`Task::run`] is the loop of turns that the binary spawns.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ring::rand::SecureRandom;
use tadoru_core::clock::{Clock, ClockGate};
use tokio::sync::Notify;

use crate::client::Client;
use crate::jws::base64url;
use crate::order::{Method, Plan, Problem, Request};
use crate::run::{Limits, Outcome, Run, RunError, Sinks};
pub use crate::seams::{Report, Source};
use crate::store::{Renewal, Store, Stored, Window};

/// The longest sleep. The task wakes at least this often, whatever it planned.
pub const WAKE: Duration = Duration::from_secs(12 * 60 * 60);

/// The wait after the first failed order. It doubles after each failure, up to [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_secs(60 * 60);
const MAX_BACKOFF: Duration = Duration::from_secs(24 * 60 * 60);

/// The longest wait a `rateLimited` problem can ask for.
const MAX_RATE_LIMIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The bounds of the `Retry-After` of a renewal information answer.
const MIN_ASK: Duration = Duration::from_secs(60 * 60);
const MAX_ASK: Duration = MAX_BACKOFF;

/// The time to ask again after an answer without `Retry-After`, or after a failed request.
const ASK_AFTER: Duration = Duration::from_secs(6 * 60 * 60);

/// The longest random delay in front of an order that a timer starts. Let's Encrypt asks clients
/// not to arrive together at the top of an hour.
const MAX_DELAY: Duration = Duration::from_secs(60 * 60);

/// How often the task reads the clock gate again while the clock is not trusted.
const CLOCK_POLL: Duration = Duration::from_secs(60);

/// How often the task tries the lines of `challenges.toml` again while lines stay.
pub const SWEEP_EVERY: Duration = Duration::from_secs(10 * 60);

/// What the task orders: the plan of the running source, and the source generation that the binary
/// read together with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub generation: u64,
    pub plan: Plan,
}

/// Reads the wall clock. A test sets it.
pub type Wall = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// What the task tells the binary, for the health report and the metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// An order served its certificate.
    Issued,
    /// An order of the source generation `generation` failed. `rate_limited` is set where the
    /// authority answered with a rate limit.
    Failed {
        generation: u64,
        problem: String,
        rate_limited: bool,
    },
    /// The plan changed, so a problem of the old plan no longer holds.
    PlanChanged,
    /// The time of the next planned order or renewal information request, in seconds since 1970.
    /// `None` while the task plans nothing: the clock is not trusted, or the source is not ACME.
    NextAttempt(Option<i64>),
}

/// What the task does at a wake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Order a certificate now. `timed` is set where the renewal time started the order, rather
    /// than a missing certificate or a change of names or directory.
    Order {
        replaces: Option<String>,
        timed: bool,
    },
    /// Ask the authority for the renewal window of the certificate with this ID.
    AskRenewalInfo { id: String },
    /// Do nothing until this time, in seconds since 1970.
    Sleep { until: i64 },
}

/// The decision at `now`, in seconds since 1970, for `plan`, with `current` as the certificate
/// that serves, and `retry_at` as the end of the wait after a failed order.
///
/// The rules, in order. A wait after a failure holds every order. No certificate, or one for
/// other names or another directory, orders at once. The renewal time then orders: the moment
/// picked in the window of the authority, or two thirds of the lifetime without a window. Before
/// it, the task asks for renewal information when the last answer said to ask again.
pub fn next(now: i64, plan: &Plan, current: Option<&Stored>, retry_at: Option<i64>) -> Next {
    if let Some(at) = retry_at.filter(|at| now < *at) {
        return Next::Sleep { until: at };
    }
    let Some(current) = current.filter(|current| {
        current.order.directory == plan.directory && same_names(&current.order.names, &plan.names)
    }) else {
        return Next::Order {
            replaces: None,
            timed: false,
        };
    };
    // An expired certificate orders at once, with no delay and no question about it (RFC 9773
    // section 4.3).
    if now >= current.leaf.not_after {
        return Next::Order {
            replaces: None,
            timed: false,
        };
    }
    let id = certificate_id(current);
    // A certificate the task never asked about asks first, even past its fallback time, so a
    // renewal after a long stop still gets the window and `replaces`.
    if let (Some(id), None) = (&id, current.order.renewal) {
        return Next::AskRenewalInfo { id: id.clone() };
    }
    let window = current.order.renewal.and_then(|renewal| renewal.window);
    let due = match window {
        // A window that the authority put late still renews with a sixth of the lifetime left,
        // so a certificate never expires waiting for it. The task asks only before `due`, so it
        // never asks about a certificate that expired (RFC 9773 section 4.3).
        Some(window) => window.renew_at.min(latest(current)),
        None => share_of_life(current),
    };
    if now >= due {
        return Next::Order {
            // A renewal names what it replaces where the authority gave a window for it, which
            // says that the authority knows ARI (RFC 9773 section 5).
            replaces: window.and(id),
            timed: true,
        };
    }
    let ask_again = current.order.renewal.map(|renewal| renewal.ask_again);
    match id {
        Some(id) if ask_again.is_none_or(|at| now >= at) => Next::AskRenewalInfo { id },
        Some(_) => Next::Sleep {
            until: ask_again.map_or(due, |at| at.min(due)),
        },
        None => Next::Sleep { until: due },
    }
}

/// Whether two lists of names hold the same names, whatever their order.
fn same_names(stored: &[String], planned: &[String]) -> bool {
    let mut stored = stored.to_vec();
    let mut planned = planned.to_vec();
    stored.sort();
    planned.sort();
    stored == planned
}

/// The certificate ID of RFC 9773 section 4.1: the key identifier of the Authority Key Identifier
/// and the serial number, each in base64url, with a period between. `None` for a leaf without the
/// key identifier, which then renews by its lifetime alone.
pub fn certificate_id(current: &Stored) -> Option<String> {
    let key_id = current.leaf.authority_key_id.as_ref()?;
    Some(format!(
        "{}.{}",
        base64url(key_id),
        base64url(&current.leaf.serial)
    ))
}

/// Five sixths of the way from `notBefore` to `notAfter`: the latest renewal that a window can set.
fn latest(current: &Stored) -> i64 {
    let (start, end) = (current.leaf.not_before, current.leaf.not_after);
    end.saturating_sub(end.saturating_sub(start) / 6)
}

/// Two thirds of the way from `notBefore` to `notAfter`. For 90 days that is 30 days before the
/// end, and a shorter certificate gets the same share.
fn share_of_life(current: &Stored) -> i64 {
    let (start, end) = (current.leaf.not_before, current.leaf.not_after);
    start.saturating_add(end.saturating_sub(start) / 3 * 2)
}

/// What the task remembers between turns. It lives in memory: a restart starts with no wait.
#[derive(Debug, Default)]
pub struct State {
    /// The plan the rest belongs to. A new plan clears the rest, because new names or a new
    /// directory can fix what failed. A revision that leaves the plan alone keeps the wait.
    plan: Option<Plan>,
    failures: u32,
    retry_at: Option<i64>,
    /// The time an order that a timer started runs, after its random delay.
    order_at: Option<i64>,
    /// When the last order of this plan served.
    served_at: Option<i64>,
    /// Renewal information that the store could not write, and the certificate it belongs to.
    /// The task reads it in place of the record, so a failed write does not ask again at once.
    unsaved: Option<(String, Renewal)>,
    /// Whether the last turn planned an attempt, rather than waiting for the clock or for an ACME
    /// source.
    planning: bool,
    /// When the lines of `challenges.toml` are tried again, where lines stayed. `None` sweeps at
    /// the next turn, as at the first turn after a start.
    sweep_at: Option<i64>,
    /// The adds whose kept line was warned of already, so a repeat logs at debug.
    warned: std::collections::HashSet<String>,
}

/// The renewal task of one node.
pub struct Task {
    pub client: Client,
    pub store: Store,
    pub sinks: Sinks,
    pub source: Arc<dyn Source>,
    pub gate: Arc<ClockGate>,
    /// A revision notifies it, so the task decides again at once.
    pub wake: Arc<Notify>,
    pub wall: Wall,
    pub report: Arc<dyn Report>,
}

impl Task {
    /// Run turns until the task is aborted. Between two turns it sleeps until the time the turn
    /// named, or until a revision wakes it.
    pub async fn run(self) {
        let mut state = State::default();
        loop {
            let wake = self.turn(&mut state).await;
            let wait = wake.saturating_sub(unix(&(self.wall)())).max(1);
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(wait.unsigned_abs())) => {}
                () = self.wake.notified() => {}
            }
        }
    }

    /// One wake: read the facts, act on [`next`], and return the time to wake again, in seconds
    /// since 1970. At most [`WAKE`] from now.
    pub async fn turn(&self, state: &mut State) -> i64 {
        self.turn_limited(state, Limits::default()).await
    }

    /// [`Task::turn`] within `limits`, which a test makes short.
    pub(crate) async fn turn_limited(&self, state: &mut State, limits: Limits) -> i64 {
        let now = unix(&(self.wall)());
        // Before the order of this turn, and never during it, so the sweep never takes a line of
        // the order that runs.
        let swept = self.sweep(state, limits.removal).await;
        let wake = self.act(state, limits).await;
        self.report
            .report(Event::NextAttempt(state.planning.then_some(wake)));
        let wake = match swept {
            // The sweep before the order found work left, and its own time holds: a time set here
            // would put off a sweep that waits only for the clock.
            Some(at) => wake.min(at),
            // An order of this turn can leave a line that it could not remove, or a file that does
            // not read, which the next sweep tries in 10 minutes.
            None if !self.store.challenges().is_ok_and(|lines| lines.is_empty()) => {
                let at = unix(&(self.wall)()).saturating_add(secs(SWEEP_EVERY));
                state.sweep_at = Some(at);
                wake.min(at)
            }
            None => wake,
        };
        wake.min(now.saturating_add(secs(WAKE)))
    }

    /// Try every line of `challenges.toml` where its time came, and give the time to try again
    /// while lines stay, or `None` where none stays. It waits for the clock gate, as an order
    /// does, because a removal moves the serial of a zone by the clock.
    async fn sweep(&self, state: &mut State, limit: Duration) -> Option<i64> {
        let wall = (self.wall)();
        let now = unix(&wall);
        match self.store.challenges() {
            Ok(lines) if lines.is_empty() => {
                state.sweep_at = None;
                return None;
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(%error, "the lines of the DNS-01 records cannot be read");
                let at = now.saturating_add(secs(SWEEP_EVERY));
                state.sweep_at = Some(at);
                return Some(at);
            }
        }
        // The clock first, so a time of the sweep that a wrong clock gave holds nothing.
        let clock = self
            .gate
            .clock(wall, tokio::time::Instant::now().into_std());
        if !matches!(clock, Clock::Synchronized | Clock::Assumed) {
            return Some(now.saturating_add(secs(CLOCK_POLL)));
        }
        if let Some(at) = state.sweep_at.filter(|at| now < *at) {
            return Some(at);
        }
        let run = Run {
            client: &self.client,
            store: &self.store,
            sinks: &self.sinks,
        };
        let kept = match run.sweep_dns01_limited(limit, &mut state.warned).await {
            Ok(kept) => kept,
            Err(error) => {
                tracing::warn!(%error, "the lines of the DNS-01 records cannot be read");
                1
            }
        };
        state.sweep_at = (kept > 0).then(|| now.saturating_add(secs(SWEEP_EVERY)));
        state.sweep_at
    }

    /// The body of [`Task::turn`], without the bound.
    async fn act(&self, state: &mut State, limits: Limits) -> i64 {
        let wall = (self.wall)();
        let now = unix(&wall);
        let Some(target) = self.source.target() else {
            state.planning = false;
            return now.saturating_add(secs(WAKE));
        };
        // The plan before the clock, so a new plan clears the problem of the old one even while
        // the clock holds the task.
        if state.plan.as_ref() != Some(&target.plan) {
            if state.plan.is_some() {
                self.report.report(Event::PlanChanged);
            }
            // The sweep belongs to the lines, not to the plan, so it keeps its time.
            *state = State {
                plan: Some(target.plan.clone()),
                sweep_at: state.sweep_at,
                warned: std::mem::take(&mut state.warned),
                ..State::default()
            };
        }
        let clock = self
            .gate
            .clock(wall, tokio::time::Instant::now().into_std());
        if !matches!(clock, Clock::Synchronized | Clock::Assumed) {
            // A clock that runs years ahead reads every certificate as expired, and would order in
            // a loop.
            state.planning = false;
            return now.saturating_add(secs(CLOCK_POLL));
        }
        state.planning = true;
        let mut current = match self.store.current() {
            Ok(current) => current,
            Err(error) => {
                // An unreadable `current` serves nothing, so a new order is the repair.
                tracing::warn!(%error, "the ACME certificate that serves could not be read");
                None
            }
        };
        match (&mut current, &state.unsaved) {
            (Some(current), Some((serial, renewal))) if current.serial == *serial => {
                current.order.renewal = Some(*renewal);
            }
            _ => state.unsaved = None,
        }
        match next(now, &target.plan, current.as_ref(), state.retry_at) {
            Next::Sleep { until } => until,
            Next::AskRenewalInfo { id } => match &current {
                Some(current) => {
                    self.ask(state, &target.plan.directory, &id, now, current)
                        .await
                }
                None => now,
            },
            Next::Order { replaces, timed } => {
                // A certificate that is due, or expired, as soon as it serves means a wall clock
                // that runs ahead of the authority. An order at once would order again at once. The hold is
                // a sixth of the lifetime, at most a day, so a short certificate still renews in
                // time.
                let hold = current.as_ref().map_or(secs(MAX_BACKOFF), |current| {
                    (current
                        .leaf
                        .not_after
                        .saturating_sub(current.leaf.not_before)
                        / 6)
                    .clamp(0, secs(MAX_BACKOFF))
                });
                if let Some(at) = state
                    .served_at
                    .map(|served| served.saturating_add(hold))
                    .filter(|at| now < *at)
                {
                    tracing::warn!(
                        "the new ACME certificate is due for renewal at once: is the clock ahead?"
                    );
                    return at;
                }
                if timed {
                    match state.order_at {
                        None => {
                            let at = now.saturating_add(random_below(secs(MAX_DELAY)));
                            state.order_at = Some(at);
                            return at;
                        }
                        Some(at) if now < at => return at,
                        Some(_) => {}
                    }
                }
                state.order_at = None;
                let plan = Plan {
                    replaces,
                    ..target.plan
                };
                self.order(state, target.generation, plan, current.as_ref(), limits)
                    .await
            }
        }
    }

    /// Run one order, and return the time to decide again.
    async fn order(
        &self,
        state: &mut State,
        generation: u64,
        plan: Plan,
        current: Option<&Stored>,
        limits: Limits,
    ) -> i64 {
        let directory = plan.directory.clone();
        let run = Run {
            client: &self.client,
            store: &self.store,
            sinks: &self.sinks,
        };
        let ordered = run
            .order_limited(generation, plan, limits, &mut state.warned)
            .await;
        let now = unix(&(self.wall)());
        match ordered.outcome {
            Ok(Outcome::Served { serial }) => {
                state.failures = 0;
                state.retry_at = None;
                state.served_at = Some(now);
                tracing::info!(
                    %serial,
                    directory = %tadoru_core::redact::shown(&directory),
                    "an ACME certificate serves"
                );
                self.report.report(Event::Issued);
                // The directory that served last stays, so an operator can go back to it.
                let previous = current.map(|current| current.serial.as_str());
                if let Err(error) = self.store.prune(&serial, previous) {
                    tracing::warn!(%error, "old ACME certificates could not be deleted");
                }
                now
            }
            // The source changed while the order ran. The next turn reads the new one.
            Ok(Outcome::Stale) => now,
            Err(error) => {
                state.failures = state.failures.saturating_add(1);
                let mut wait = backoff(state.failures, &error);
                // A resolver of the authority that asked before a record stood can keep its denial
                // for the negative lifetime of the zone, so the next record waits it out.
                if let Some(denial) = ordered.negative_ttl.filter(|denial| *denial > wait) {
                    tracing::warn!(
                        backoff = wait.as_secs(),
                        negative_ttl = denial.as_secs(),
                        "the retry of a DNS-01 order waits the negative lifetime of its zone, \
                         because a resolver of the authority can keep a denial of the record that \
                         long"
                    );
                    wait = denial;
                }
                let at = now.saturating_add(secs(wait));
                state.retry_at = Some(at);
                // The directory by its scheme and its host alone.
                tracing::warn!(
                    %error,
                    directory = %tadoru_core::redact::shown(&directory),
                    retry_in = wait.as_secs(),
                    "an ACME order failed"
                );
                // A plan that changed while the order ran, such as another challenge, keeps the
                // generation. Its problem belongs to the old plan, so the health report does not
                // get it, and the next turn starts the new plan.
                let unchanged = self.source.target().is_some_and(|target| {
                    target.generation == generation && Some(&target.plan) == state.plan.as_ref()
                });
                if unchanged {
                    self.report.report(Event::Failed {
                        generation,
                        problem: error.to_string(),
                        rate_limited: matches!(
                            &error,
                            RunError::Problem(problem) if problem.is(Problem::RATE_LIMITED)
                        ),
                    });
                }
                at
            }
        }
    }

    /// Ask for the renewal window of `current`, write what the answer says into its `order.toml`,
    /// and return the time to decide again.
    async fn ask(
        &self,
        state: &mut State,
        directory: &str,
        id: &str,
        now: i64,
        current: &Stored,
    ) -> i64 {
        let old = current.order.renewal.and_then(|renewal| renewal.window);
        let renewal = match self.renewal_info(directory, id).await {
            Ok(Some((start, end, retry_after))) => {
                let renew_at = moment(now, start, end, old, random_below);
                Renewal {
                    window: Some(Window {
                        start,
                        end,
                        renew_at,
                    }),
                    ask_again: now.saturating_add(secs(
                        retry_after.unwrap_or(ASK_AFTER).clamp(MIN_ASK, MAX_ASK),
                    )),
                }
            }
            Ok(None) => Renewal {
                window: None,
                ask_again: now.saturating_add(secs(MAX_ASK)),
            },
            Err(error) => {
                tracing::warn!(
                    %error,
                    directory = %tadoru_core::redact::shown(directory),
                    "the ACME renewal information could not be read"
                );
                // A window the authority gave before stays, so a failed request does not lose
                // an early renewal that the authority asked for.
                Renewal {
                    window: old,
                    ask_again: now.saturating_add(secs(ASK_AFTER)),
                }
            }
        };
        state.unsaved = match self.store.save_renewal(&current.serial, &renewal) {
            Ok(()) => None,
            Err(error) => {
                // The state stays in memory, so the next turn reads it and does not ask again at
                // once.
                tracing::warn!(%error, "the ACME renewal information could not be written");
                Some((current.serial.clone(), renewal))
            }
        };
        now
    }

    /// The suggested window of the certificate `id` and the `Retry-After` of the answer, or `None`
    /// where the directory names no `renewalInfo` (RFC 9773 section 4.2).
    async fn renewal_info(
        &self,
        directory: &str,
        id: &str,
    ) -> Result<Option<(i64, i64, Option<Duration>)>, String> {
        let get = |url: String| Request {
            method: Method::Get,
            url,
            body: None,
        };
        let answer = self
            .client
            .send(&get(directory.to_owned()))
            .await
            .map_err(|error| error.to_string())?;
        let index: serde_json::Value = json_of(answer.status, &answer.body, "the directory")?;
        let index = index
            .as_object()
            .ok_or("the directory is not a JSON object")?;
        let base = match index.get("renewalInfo") {
            None => return Ok(None),
            Some(url) => url
                .as_str()
                .ok_or("the renewalInfo of the directory is not a URL")?,
        };
        let url = format!("{}/{id}", base.trim_end_matches('/'));
        let answer = self
            .client
            .send(&get(url))
            .await
            .map_err(|error| error.to_string())?;
        let info = json_of(answer.status, &answer.body, "the renewal information")?;
        let time = |field: &str| {
            info.get("suggestedWindow")
                .and_then(|window| window.get(field))
                .and_then(|time| time.as_str())
                .and_then(rfc3339)
                .ok_or_else(|| format!("the renewal information has no {field} time"))
        };
        let (start, end) = (time("start")?, time("end")?);
        // RFC 9773 section 4.2 refuses a window that ends at or before its start. The times
        // drop their fractions, so a window shorter than a second is refused as well.
        if end <= start {
            return Err(String::from("the renewal window ends before it starts"));
        }
        Ok(Some((start, end, answer.retry_after)))
    }
}

/// The moment to renew inside the window from `start` to `end` (RFC 9773 section 4.2): the moment
/// of `old` where the window is the same, so each ask does not pick again, and otherwise a random
/// moment in the part of the window that is still ahead. A window that ended renews now. That is
/// how an authority asks for an early renewal before a revocation.
fn moment(
    now: i64,
    start: i64,
    end: i64,
    old: Option<Window>,
    random_below: impl Fn(i64) -> i64,
) -> i64 {
    match old {
        Some(old) if old.start == start && old.end == end => old.renew_at,
        _ if end <= now => now,
        _ => {
            let from = start.max(now);
            from.saturating_add(random_below(end.saturating_sub(from)))
        }
    }
}

/// The JSON of an answer of status 200.
fn json_of(status: u16, body: &[u8], what: &str) -> Result<serde_json::Value, String> {
    if status != 200 {
        return Err(format!("{what} answered {status}"));
    }
    // The place of the error alone: the message of `serde_json` can quote a value of the authority.
    serde_json::from_slice(body).map_err(|error| {
        format!(
            "{what} is not JSON, at line {} column {}",
            error.line(),
            error.column()
        )
    })
}

/// The wait after the `failures`-th failed order in a row: 1 hour, doubled after each failure, up
/// to 24 hours. A rate limit waits for its `Retry-After` where that is longer, up to 7 days. So a
/// `Retry-After` of zero, or a date in the past, never orders again at once.
pub fn backoff(failures: u32, error: &RunError) -> Duration {
    let doubled = FIRST_BACKOFF
        .saturating_mul(2u32.saturating_pow(failures.saturating_sub(1)))
        .min(MAX_BACKOFF);
    match error {
        RunError::Problem(problem) if problem.is(Problem::RATE_LIMITED) => problem
            .retry_after
            .map_or(doubled, |wait| wait.max(doubled).min(MAX_RATE_LIMIT)),
        _ => doubled,
    }
}

/// An RFC 3339 time in seconds since 1970, such as `2025-01-02T04:00:00Z` or
/// `2025-01-02T04:00:00.5+02:00`. Fractions of a second are dropped.
pub fn rfc3339(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let digits = |from: usize, count: usize| -> Option<i64> {
        let part = bytes.get(from..from + count)?;
        part.iter().all(u8::is_ascii_digit).then_some(())?;
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    let at = |index: usize, expected: &[u8]| bytes.get(index).is_some_and(|b| expected.contains(b));
    if !(at(4, b"-") && at(7, b"-") && at(10, b"Tt") && at(13, b":") && at(16, b":")) {
        return None;
    }
    let (year, month, day) = (digits(0, 4)?, digits(5, 2)?, digits(8, 2)?);
    let (hour, minute, second) = (digits(11, 2)?, digits(14, 2)?, digits(17, 2)?);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return None,
    };
    // A leap second ends a minute, and reads as the first second of the next one.
    if day < 1
        || day > days_in_month
        || hour > 23
        || minute > 59
        || second > 60
        || (second == 60 && minute != 59)
    {
        return None;
    }
    let mut rest = 19;
    if at(rest, b".") {
        rest += 1;
        let start = rest;
        while bytes.get(rest).is_some_and(u8::is_ascii_digit) {
            rest += 1;
        }
        if rest == start {
            return None;
        }
    }
    let offset = match bytes.get(rest..)? {
        b"Z" | b"z" => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (hours, minutes) = (digits(rest + 1, 2)?, digits(rest + 4, 2)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let offset = hours * 3600 + minutes * 60;
            if *sign == b'+' { offset } else { -offset }
        }
        _ => return None,
    };
    let days = tadoru_core::retry::days_from_civil(year, month, day)?;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// A random number of seconds in `0..bound`, or 0 where `bound` is not positive.
fn random_below(bound: i64) -> i64 {
    let Ok(bound) = u64::try_from(bound) else {
        return 0;
    };
    if bound == 0 {
        return 0;
    }
    let mut octets = [0u8; 8];
    // A failed read of the system random source leaves no delay, which costs nothing but the
    // spread of the clients.
    if ring::rand::SystemRandom::new().fill(&mut octets).is_err() {
        return 0;
    }
    i64::try_from(u64::from_le_bytes(octets) % bound).unwrap_or(0)
}

fn secs(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// Seconds since 1970 of `wall`, negative before it.
fn unix(wall: &SystemTime) -> i64 {
    match wall.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => secs(since),
        Err(before) => secs(before.duration()).saturating_neg(),
    }
}

#[cfg(test)]
mod tests;
