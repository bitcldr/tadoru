//! The renewal task: it decides when an order runs, asks the authority for renewal information
//! (RFC 9773), waits after a failure, and waits while the wall clock is not trusted
//! (`08-encrypted-transports/06-acme.md`, When the server renews).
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

/// How often the task tries the lines of `challenges.toml` again while lines stay (ADR-082).
pub const SWEEP_EVERY: Duration = Duration::from_secs(10 * 60);

/// What the task orders: the plan of the running source, and the source generation that the binary
/// read together with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub generation: u64,
    pub plan: Plan,
}

/// Reads the target of the running source, or `None` where the source is not ACME.
pub type Source = Arc<dyn Fn() -> Option<Target> + Send + Sync>;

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

/// Takes the events of the task.
pub type Report = Arc<dyn Fn(Event) + Send + Sync>;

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
    pub source: Source,
    pub gate: Arc<ClockGate>,
    /// A revision notifies it, so the task decides again at once.
    pub wake: Arc<Notify>,
    pub wall: Wall,
    pub report: Report,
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
        (self.report)(Event::NextAttempt(state.planning.then_some(wake)));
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
        let Some(target) = (self.source)() else {
            state.planning = false;
            return now.saturating_add(secs(WAKE));
        };
        // The plan before the clock, so a new plan clears the problem of the old one even while
        // the clock holds the task.
        if state.plan.as_ref() != Some(&target.plan) {
            if state.plan.is_some() {
                (self.report)(Event::PlanChanged);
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
                    directory = %config::url::shown(&directory),
                    "an ACME certificate serves"
                );
                (self.report)(Event::Issued);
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
                // The directory by its scheme and its host alone (decision 478).
                tracing::warn!(
                    %error,
                    directory = %config::url::shown(&directory),
                    retry_in = wait.as_secs(),
                    "an ACME order failed"
                );
                // A plan that changed while the order ran, such as another challenge, keeps the
                // generation. Its problem belongs to the old plan, so the health report does not
                // get it, and the next turn starts the new plan.
                let unchanged = (self.source)().is_some_and(|target| {
                    target.generation == generation && Some(&target.plan) == state.plan.as_ref()
                });
                if unchanged {
                    (self.report)(Event::Failed {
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
                    directory = %config::url::shown(directory),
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
    // The place of the error alone: the message of `serde_json` can quote a value of the
    // authority (task 8s, review LS2-003).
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::order::ChallengeKind;
    use crate::store::OrderRecord;
    use crate::testing::{
        Authority, Canned, Fixture, answers, canned, decode, fixture, hook, plan,
    };
    use config::command::acme::AcmeOutcome;
    use serde_json::{Value, json};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::Instant;

    mod proxied;

    /// 2026-01-01, the `notBefore` of the certificate of a test.
    const JANUARY: i64 = 1_767_225_600;
    const DAY: i64 = 86_400;

    /// A certificate for `dns.example.net` from 2026-01-01 to 2026-04-01, with an Authority Key
    /// Identifier, written and made current.
    fn serve_certificate(store: &Store, directory: &str) -> Stored {
        let (_, key) = crate::der::CertificateKey::generate().unwrap();
        let issuer_params = rcgen::CertificateParams::new(vec!["issuer.test".to_owned()]).unwrap();
        let issuer = rcgen::Issuer::new(issuer_params, rcgen::KeyPair::generate().unwrap());
        let mut params = rcgen::CertificateParams::new(vec!["dns.example.net".to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2026, 4, 1);
        params.use_authority_key_identifier_extension = true;
        let leaf_key = rcgen::KeyPair::try_from(key.as_slice()).unwrap();
        let chain = params.signed_by(&leaf_key, &issuer).unwrap().pem();
        let order = OrderRecord {
            names: vec!["dns.example.net".to_owned()],
            directory: directory.to_owned(),
            order: String::from("https://ca.test/order/0"),
            renewal: None,
        };
        let serial = store
            .write_certificate(chain.as_bytes(), &key, &order)
            .unwrap();
        store.make_current(&serial).unwrap();
        store.current().unwrap().unwrap()
    }

    /// A task against `authority`, with the wall clock at `wall` and a clock gate whose floor is
    /// 2026-01-01 and whose grace window has ended.
    fn task(
        authority: &Authority,
        dir: &std::path::Path,
        wall: &Arc<AtomicI64>,
    ) -> (Task, Fixture) {
        let fixture = fixture();
        let generation = Arc::clone(&fixture.generation);
        let planned = plan(authority, ChallengeKind::Http01);
        let read = Arc::clone(wall);
        let events = Arc::clone(&fixture.events);
        let task = Task {
            client: authority.client(),
            store: Store::new(dir),
            sinks: fixture.sinks.clone(),
            source: Arc::new(move || {
                Some(Target {
                    generation: generation.load(Ordering::SeqCst),
                    plan: planned.clone(),
                })
            }),
            gate: Arc::new(ClockGate::new(
                SystemTime::UNIX_EPOCH + Duration::from_secs(JANUARY.unsigned_abs()),
                Instant::now(),
                Duration::ZERO,
            )),
            wake: Arc::default(),
            wall: Arc::new(move || {
                SystemTime::UNIX_EPOCH
                    + Duration::from_secs(read.load(Ordering::SeqCst).unsigned_abs())
            }),
            report: Arc::new(move |event| events.lock().unwrap().push(event)),
        };
        (task, fixture)
    }

    fn stored(renewal: Option<Renewal>) -> Stored {
        Stored {
            serial: String::from("01-aa"),
            chain: Vec::new(),
            key: Vec::new(),
            order: OrderRecord {
                names: vec!["dns.example.net".to_owned()],
                directory: String::from("https://ca.test/dir"),
                order: String::from("https://ca.test/order/0"),
                renewal,
            },
            leaf: crate::der::Leaf {
                serial: vec![0x00, 0x87, 0x65],
                not_before: JANUARY,
                not_after: JANUARY + 90 * DAY,
                authority_key_id: Some(vec![0x69, 0x88, 0x5b]),
                public_key: Vec::new(),
                dns_names: vec!["dns.example.net".to_owned()],
                other_names: 0,
            },
        }
    }

    fn the_plan() -> Plan {
        Plan {
            directory: String::from("https://ca.test/dir"),
            names: vec!["dns.example.net".to_owned()],
            contact: Vec::new(),
            challenge: ChallengeKind::Http01,
            replaces: None,
            dns01_skip: Vec::new(),
        }
    }

    /// The certificate ID is the key identifier and the serial number, each in base64url, the
    /// leading zero of the serial number kept (RFC 9773 section 4.1).
    #[test]
    fn the_certificate_id_follows_rfc_9773() {
        assert_eq!(certificate_id(&stored(None)).as_deref(), Some("aYhb.AIdl"));
        let mut without = stored(None);
        without.leaf.authority_key_id = None;
        assert_eq!(certificate_id(&without), None);
    }

    /// No certificate, other names, or another directory orders at once, and a wait after a
    /// failure holds even that.
    #[test]
    fn a_missing_or_changed_certificate_orders_at_once() {
        let now = JANUARY + DAY;
        let order = Next::Order {
            replaces: None,
            timed: false,
        };
        assert_eq!(next(now, &the_plan(), None, None), order);
        let mut other = stored(None);
        other.order.names = vec!["doh.example.net".to_owned()];
        assert_eq!(next(now, &the_plan(), Some(&other), None), order);
        let mut moved = stored(None);
        moved.order.directory = String::from("https://other.test/dir");
        assert_eq!(next(now, &the_plan(), Some(&moved), None), order);
        assert_eq!(
            next(now, &the_plan(), None, Some(now + 60)),
            Next::Sleep { until: now + 60 }
        );
        // A wait that ended holds nothing.
        assert_eq!(next(now, &the_plan(), None, Some(now)), order);
    }

    /// Without a window, the certificate renews at two thirds of its life, 60 days into 90, and
    /// names nothing it replaces. The task first asks for renewal information when it never
    /// asked, and sleeps until the earlier of the two times when it did.
    #[test]
    fn without_a_window_the_share_of_life_decides() {
        let asked = Renewal {
            window: None,
            ask_again: JANUARY + 70 * DAY,
        };
        assert_eq!(
            next(JANUARY + DAY, &the_plan(), Some(&stored(None)), None),
            Next::AskRenewalInfo {
                id: String::from("aYhb.AIdl")
            }
        );
        assert_eq!(
            next(JANUARY + DAY, &the_plan(), Some(&stored(Some(asked))), None),
            Next::Sleep {
                until: JANUARY + 60 * DAY
            }
        );
        assert_eq!(
            next(
                JANUARY + 60 * DAY,
                &the_plan(),
                Some(&stored(Some(asked))),
                None
            ),
            Next::Order {
                replaces: None,
                timed: true
            }
        );
        let mut without = stored(None);
        without.leaf.authority_key_id = None;
        assert_eq!(
            next(JANUARY + DAY, &the_plan(), Some(&without), None),
            Next::Sleep {
                until: JANUARY + 60 * DAY
            }
        );
        // A certificate never asked about asks first, also past two thirds of its lifetime. An
        // expired one orders at once.
        assert_eq!(
            next(JANUARY + 65 * DAY, &the_plan(), Some(&stored(None)), None),
            Next::AskRenewalInfo {
                id: String::from("aYhb.AIdl")
            }
        );
        assert_eq!(
            next(JANUARY + 90 * DAY, &the_plan(), Some(&stored(None)), None),
            Next::Order {
                replaces: None,
                timed: false
            }
        );
    }

    /// With a window, the moment picked in it decides, earlier or later than two thirds, up to five
    /// sixths of the lifetime. The order names the certificate it replaces.
    #[test]
    fn a_window_decides_and_the_order_names_what_it_replaces() {
        let renewal = |renew_at| Renewal {
            window: Some(Window {
                start: renew_at,
                end: renew_at + DAY,
                renew_at,
            }),
            ask_again: JANUARY + 80 * DAY,
        };
        let early = stored(Some(renewal(JANUARY + 10 * DAY)));
        assert_eq!(
            next(JANUARY + 10 * DAY, &the_plan(), Some(&early), None),
            Next::Order {
                replaces: Some(String::from("aYhb.AIdl")),
                timed: true
            }
        );
        let late = stored(Some(renewal(JANUARY + 70 * DAY)));
        assert_eq!(
            next(JANUARY + 61 * DAY, &the_plan(), Some(&late), None),
            Next::Sleep {
                until: JANUARY + 70 * DAY
            }
        );
        // A window past five sixths of the lifetime renews at five sixths, 75 days into 90.
        let too_late = stored(Some(renewal(JANUARY + 89 * DAY)));
        assert_eq!(
            next(JANUARY + 74 * DAY, &the_plan(), Some(&too_late), None),
            Next::Sleep {
                until: JANUARY + 75 * DAY
            }
        );
        assert_eq!(
            next(JANUARY + 75 * DAY, &the_plan(), Some(&too_late), None),
            Next::Order {
                replaces: Some(String::from("aYhb.AIdl")),
                timed: true
            }
        );
    }

    /// The wait after a failure doubles from 1 hour up to 24 hours. A rate limit waits for its
    /// `Retry-After`, up to 7 days, and never less than the doubled wait.
    #[test]
    fn the_backoff_doubles_and_a_rate_limit_waits_its_time() {
        let failed = RunError::TimedOut;
        let hours = |failures| backoff(failures, &failed).as_secs() / 3600;
        assert_eq!(
            [hours(1), hours(2), hours(3), hours(5), hours(6), hours(40)],
            [1, 2, 4, 16, 24, 24]
        );
        let limited = |retry_after| {
            RunError::Problem(Problem::of_kind(
                "newOrder",
                Problem::RATE_LIMITED,
                retry_after,
            ))
        };
        assert_eq!(
            backoff(1, &limited(Some(Duration::from_secs(3 * 86_400)))),
            Duration::from_secs(3 * 86_400)
        );
        assert_eq!(
            backoff(1, &limited(Some(Duration::from_secs(30 * 86_400)))),
            MAX_RATE_LIMIT
        );
        assert_eq!(backoff(2, &limited(None)), Duration::from_secs(2 * 3600));
        assert_eq!(backoff(1, &limited(Some(Duration::ZERO))), FIRST_BACKOFF);
    }

    /// The times of a renewal window read with an offset and a fraction, and a malformed one is
    /// refused.
    #[test]
    fn rfc3339_times_read() {
        assert_eq!(rfc3339("2026-01-01T00:00:00Z"), Some(JANUARY));
        assert_eq!(rfc3339("2026-01-01T02:00:00.123+02:00"), Some(JANUARY));
        assert_eq!(rfc3339("2025-12-31t23:30:00-00:30"), Some(JANUARY));
        assert_eq!(rfc3339("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        assert_eq!(rfc3339("2025-12-31T23:59:60Z"), Some(JANUARY));
        for bad in [
            "2026-01-01T00:00:00",
            "2026-01-01 00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00+2:00",
            "2026-01-01T00:00:00Zjunk",
            "2026-01-01T00:30:60Z",
            "２026-01-01T00:00:00Z",
            "",
        ] {
            assert_eq!(rfc3339(bad), None, "{bad}");
        }
    }

    /// The moment keeps the pick of the same window, picks in the part still ahead of a window
    /// that started, and is now for a window that ended.
    #[test]
    fn the_moment_falls_in_the_rest_of_the_window() {
        let now = JANUARY + 10 * DAY;
        let top = |bound: i64| bound - 1;
        let old = Window {
            start: now - DAY,
            end: now + DAY,
            renew_at: now - 3600,
        };
        assert_eq!(
            moment(now, now - DAY, now + DAY, Some(old), top),
            now - 3600
        );
        assert_eq!(moment(now, now - DAY, now + DAY, None, |_| 0), now);
        assert_eq!(moment(now, now - DAY, now + DAY, None, top), now + DAY - 1);
        assert_eq!(
            moment(now, now + DAY, now + 2 * DAY, None, |_| 0),
            now + DAY
        );
        assert_eq!(moment(now, now - 2 * DAY, now - DAY, None, top), now);
        // A changed window picks again.
        assert_eq!(moment(now, now - DAY, now + 2 * DAY, Some(old), |_| 0), now);
    }

    /// A restart inside the renewal time, with renewal information that is not due, sends no
    /// request to the authority. It sleeps until the time to ask again.
    #[tokio::test]
    async fn a_restart_inside_the_renewal_time_sends_nothing() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + 14 * DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, _fixture) = task(&authority, dir.path(), &wall);
        let current = serve_certificate(&task.store, &authority.url("/dir"));
        let renewal = Renewal {
            window: None,
            ask_again: now + 3600,
        };
        task.store.save_renewal(&current.serial, &renewal).unwrap();
        let wake = task.turn(&mut State::default()).await;
        assert_eq!(wake, now + 3600);
        assert!(authority.seen().is_empty(), "{:?}", authority.seen());
    }

    /// A directory or renewal information that is not JSON is logged by its line and column
    /// through the real warning, in the text form and the JSON form, and no text of the answer
    /// shows (review LS2-003). The line is there, so the capture reads it. Break: the message of
    /// the parser kept.
    #[tokio::test(flavor = "current_thread")]
    async fn renewal_information_that_is_not_json_is_logged_by_its_place() {
        for json in [false, true] {
            for (at, said) in [
                (0, "the directory is not JSON, at line 1 column"),
                (1, "the renewal information is not JSON, at line 1 column"),
            ] {
                let authority = Authority::start(Vec::new()).await;
                let dir = tempfile::tempdir().unwrap();
                let now = JANUARY + 14 * DAY;
                let wall = Arc::new(AtomicI64::new(now));
                let (task, _fixture) = task(&authority, dir.path(), &wall);
                serve_certificate(&task.store, &authority.url("/dir"));
                let mut index = canned(
                    200,
                    json!({ "renewalInfo": authority.url("/renewal-info/") }),
                );
                index.headers.clear();
                let broken = Canned {
                    status: 200,
                    headers: Vec::new(),
                    body: b"{\"hunter2\": hunter2-value}".to_vec(),
                };
                *authority.answers.lock().unwrap() = match at {
                    0 => vec![broken],
                    _ => vec![index, broken],
                };
                let (guard, log) = crate::testing::captured_as(json);
                task.turn(&mut State::default()).await;
                drop(guard);
                let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
                assert!(
                    log.contains("the ACME renewal information could not be read"),
                    "{json}: {log}"
                );
                assert!(log.contains(said), "{json}: {log}");
                assert!(!log.contains("hunter2"), "{json}: {log}");
                // The message of the parser, which reads "expected value at ..." here, is not in
                // the line, though this parser quotes no input (review LS2-003).
                assert!(!log.contains("expected"), "{json}: {log}");
            }
        }
    }

    /// A renewal window that ended renews now. The task asks for the window, writes it, picks a
    /// random delay of less than one hour, keeps it at the next turn, and then orders with
    /// `replaces`. A new certificate that is due at once does not order again for a day.
    #[tokio::test]
    async fn a_window_in_the_past_orders_with_replaces() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + 14 * DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fixture) = task(&authority, dir.path(), &wall);
        let current = serve_certificate(&task.store, &authority.url("/dir"));
        let id = certificate_id(&current).unwrap();
        let mut index = canned(
            200,
            json!({ "renewalInfo": authority.url("/renewal-info/") }),
        );
        index.headers.clear();
        let mut info = canned(
            200,
            json!({ "suggestedWindow": {
                "start": "2026-01-10T00:00:00Z", "end": "2026-01-12T00:00:00Z" } }),
        )
        .with("retry-after", "3600");
        info.headers.retain(|(name, _)| *name != "replay-nonce");
        *authority.answers.lock().unwrap() = vec![index, info];

        let mut state = State::default();
        assert_eq!(
            task.turn(&mut state).await,
            now,
            "the window is written, and read at once"
        );
        let seen = authority.seen();
        assert_eq!(seen[1].path, format!("/renewal-info/{id}"));
        let renewal = task
            .store
            .current()
            .unwrap()
            .unwrap()
            .order
            .renewal
            .unwrap();
        assert_eq!(renewal.window.unwrap().renew_at, now);
        assert_eq!(renewal.ask_again, now + 3600);

        let at = task.turn(&mut state).await;
        assert!(
            (now..now + 3600).contains(&at),
            "the delay is under one hour: {}",
            at - now
        );
        assert_eq!(task.turn(&mut state).await, at, "the delay is picked once");
        assert_eq!(authority.seen().len(), 2, "the delay sends nothing");

        *authority.answers.lock().unwrap() = answers(&authority, "http-01");
        hook(&authority, |_| {});
        wall.store(at, Ordering::SeqCst);
        assert_eq!(task.turn(&mut state).await, at);
        let new_order = authority
            .seen()
            .into_iter()
            .find(|seen| seen.path == "/order")
            .unwrap();
        let body: Value = serde_json::from_slice(&new_order.body).unwrap();
        let payload: Value =
            serde_json::from_slice(&decode(body["payload"].as_str().unwrap())).unwrap();
        assert_eq!(payload["replaces"], id.as_str());
        let new = task.store.current().unwrap().unwrap();
        assert_ne!(new.serial, current.serial);
        assert_eq!(fixture.published.lock().unwrap().len(), 1);
        assert!(fixture.events.lock().unwrap().contains(&Event::Issued));

        // The authority says at once that the new certificate is due. The task waits a day.
        let due = Renewal {
            window: Some(Window {
                start: at - DAY,
                end: at - 1,
                renew_at: at,
            }),
            ask_again: at + 7 * DAY,
        };
        task.store.save_renewal(&new.serial, &due).unwrap();
        let sent = authority.seen().len();
        assert_eq!(task.turn(&mut state).await, at + secs(WAKE));
        wall.store(at + secs(WAKE), Ordering::SeqCst);
        assert_eq!(task.turn(&mut state).await, at + DAY);
        assert_eq!(
            authority.seen().len(),
            sent,
            "the new certificate ordered again"
        );
    }

    /// Renewal information that the store cannot write stays in memory, so the next turn does not
    /// ask again.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unwritten_renewal_state_is_not_asked_again() {
        use std::os::unix::fs::PermissionsExt;
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + 14 * DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, _fixture) = task(&authority, dir.path(), &wall);
        let current = serve_certificate(&task.store, &authority.url("/dir"));
        let certificate = dir
            .path()
            .join("pki/acme/certificates")
            .join(&current.serial);
        std::fs::set_permissions(&certificate, std::fs::Permissions::from_mode(0o500)).unwrap();
        let mut index = canned(200, json!({ "directory": "without renewalInfo" }));
        index.headers.clear();
        *authority.answers.lock().unwrap() = vec![index];
        let mut state = State::default();
        assert_eq!(task.turn(&mut state).await, now);
        assert_eq!(task.store.current().unwrap().unwrap().order.renewal, None);
        assert_eq!(task.turn(&mut state).await, now + secs(WAKE));
        assert_eq!(authority.seen().len(), 1, "the task asked again");

        // Once the store writes again, a new answer replaces the state in memory.
        std::fs::set_permissions(&certificate, std::fs::Permissions::from_mode(0o700)).unwrap();
        let later = now + 25 * 3600;
        wall.store(later, Ordering::SeqCst);
        let mut index = canned(200, json!({ "directory": "without renewalInfo" }));
        index.headers.clear();
        *authority.answers.lock().unwrap() = vec![index];
        assert_eq!(task.turn(&mut state).await, later);
        let renewal = task
            .store
            .current()
            .unwrap()
            .unwrap()
            .order
            .renewal
            .unwrap();
        assert_eq!(renewal.ask_again, later + 24 * 3600);
        assert_eq!(task.turn(&mut state).await, later + secs(WAKE));
        assert_eq!(
            authority.seen().len(),
            2,
            "the old state in memory asked again"
        );
    }

    /// A `rateLimited` answer with `Retry-After: 3600` schedules the next attempt one hour later.
    /// A turn before then sends nothing, also after a revision that leaves the plan alone.
    #[tokio::test]
    async fn a_rate_limit_schedules_the_next_attempt_after_its_retry_after() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fixture) = task(&authority, dir.path(), &wall);
        let mut first = answers(&authority, "http-01");
        first.truncate(2);
        first.push(
            canned(
                429,
                json!({ "type": Problem::RATE_LIMITED, "detail": "too many new orders" }),
            )
            .with("retry-after", "3600")
            .with("content-type", "application/problem+json"),
        );
        *authority.answers.lock().unwrap() = first;
        let mut state = State::default();
        assert_eq!(task.turn(&mut state).await, now + 3600);
        let sent = authority.seen().len();
        wall.store(now + 1800, Ordering::SeqCst);
        assert_eq!(task.turn(&mut state).await, now + 3600);
        fixture.generation.fetch_add(1, Ordering::SeqCst);
        assert_eq!(task.turn(&mut state).await, now + 3600);
        let events = fixture.events.lock().unwrap().clone();
        assert!(
            matches!(
                &events[0],
                Event::Failed { generation: 1, rate_limited: true, problem }
                    if problem.contains("rateLimited")
            ),
            "{events:?}"
        );
        assert_eq!(events[1..], vec![Event::NextAttempt(Some(now + 3600)); 3]);
        assert_eq!(authority.seen().len(), sent, "the wait sent a request");
    }

    /// An order that the authority refuses is logged by its step and a category, in the text form
    /// and the JSON form, and so is the problem of the health report. Each answer holds a detail
    /// with a URL of its own and a user and a password, which never shows (task 8s, kind K4). A
    /// known type shows by its name. A type that no list names, the type of this client sent by
    /// the authority, a status that the authority names as a type, and a document with no type all
    /// read as a problem that this server does not know, at the account, the challenge, the
    /// authorization and the finalize (reviews LS2-001, LS2-002). An answer with no document shows
    /// its own status. The line is there, so the capture reads it. Breaks: the detail in the text
    /// of a problem; a type of this client that the authority sends read as one; a status read
    /// from the type.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refusal_of_the_authority_is_logged_by_its_category() {
        const DETAIL: &str = "hunter2-detail at https://user:hunter2@ca.test/x";
        let refused = |kind: &'static str| -> Box<dyn Fn() -> Canned> {
            Box::new(move || {
                canned(403, json!({ "type": kind, "detail": DETAIL }))
                    .with("content-type", "application/problem+json")
            })
        };
        let at_account = |answer: Box<dyn Fn() -> Canned>| {
            move |authority: &Authority| {
                let mut answers = answers(authority, "http-01");
                answers.truncate(2);
                answers.push(answer());
                answers
            }
        };
        let replaced = |at: usize, body: Value| {
            move |authority: &Authority| {
                let mut answers = answers(authority, "http-01");
                answers[at] = canned(200, body.clone());
                answers
            }
        };
        let unknown = "a problem that this server does not know";
        /// The answers of the authority for one case.
        type Answered = Box<dyn Fn(&Authority) -> Vec<Canned>>;
        let cases: Vec<(Answered, String)> = vec![
            (
                Box::new(at_account(refused(
                    "urn:ietf:params:acme:error:unauthorized",
                ))),
                String::from(
                    "the account step failed with the problem unauthorized of the authority",
                ),
            ),
            (
                Box::new(at_account(refused("urn:hunter2:kind"))),
                format!("the account step failed with {unknown}"),
            ),
            (
                Box::new(at_account(refused("tadoru:acme:client"))),
                format!("the account step failed with {unknown}"),
            ),
            (
                Box::new(at_account(refused("http:12345678901234567890"))),
                format!("the account step failed with {unknown}"),
            ),
            (
                Box::new(at_account(refused("http:200"))),
                format!("the account step failed with {unknown}"),
            ),
            (
                Box::new(at_account(Box::new(|| Canned {
                    status: 403,
                    headers: Vec::new(),
                    body: format!("not a document: {DETAIL}").into_bytes(),
                }))),
                String::from("the account step failed with HTTP 403 and no problem document"),
            ),
            (
                Box::new(replaced(
                    5,
                    json!({ "status": "invalid", "error": { "detail": DETAIL } }),
                )),
                format!("the challenge step failed with {unknown}"),
            ),
            (
                Box::new(replaced(
                    6,
                    json!({
                        "status": "invalid",
                        "identifier": { "type": "dns", "value": "dns.example.net" },
                        "challenges": [{
                            "type": "http-01",
                            "url": "https://ca.test/chall/1",
                            "token": "tok_1",
                            "error": { "detail": DETAIL },
                        }],
                    }),
                )),
                format!("the authorization step failed with {unknown}"),
            ),
            (
                Box::new(replaced(
                    8,
                    json!({ "status": "invalid", "error": { "detail": DETAIL } }),
                )),
                format!("the finalize step failed with {unknown}"),
            ),
        ];
        for json in [false, true] {
            for (answered, said) in &cases {
                let authority = Authority::start(Vec::new()).await;
                let dir = tempfile::tempdir().unwrap();
                let wall = Arc::new(AtomicI64::new(JANUARY + DAY));
                let (task, fixture) = task(&authority, dir.path(), &wall);
                *authority.answers.lock().unwrap() = answered(&authority);
                let (guard, log) = crate::testing::captured_as(json);
                task.turn(&mut State::default()).await;
                drop(guard);
                let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
                assert!(log.contains("an ACME order failed"), "{json}: {log}");
                assert!(log.contains(said.as_str()), "{json}: {said}: {log}");
                assert!(!log.contains("hunter2"), "{json}: {log}");
                let events = fixture.events.lock().unwrap().clone();
                assert!(
                    events.iter().any(|event| matches!(
                        event,
                        Event::Failed { problem, .. }
                            if problem.contains(said.as_str()) && !problem.contains("hunter2")
                    )),
                    "{said}: {events:?}"
                );
            }
        }
    }

    /// A wall clock earlier than the floor holds the task: it sends nothing and looks again in a
    /// minute. Once the clock reads past the floor, the task orders.
    #[tokio::test]
    async fn an_untrusted_clock_holds_the_task() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let before = JANUARY - 365 * DAY;
        let wall = Arc::new(AtomicI64::new(before));
        let (task, fixture) = task(&authority, dir.path(), &wall);
        *authority.answers.lock().unwrap() = answers(&authority, "http-01");
        hook(&authority, |_| {});
        let mut state = State::default();
        assert_eq!(task.turn(&mut state).await, before + 60);
        assert!(authority.seen().is_empty(), "the held task sent a request");
        assert_eq!(
            *fixture.events.lock().unwrap(),
            [Event::NextAttempt(None)],
            "a held task planned an attempt"
        );
        wall.store(JANUARY + DAY, Ordering::SeqCst);
        task.turn(&mut state).await;
        assert!(
            task.store.current().unwrap().is_some(),
            "the released task did not order"
        );
    }

    /// A plan whose skip list changed after a failed order is a new plan: the next turn orders
    /// again at once rather than after the backoff.
    #[tokio::test]
    async fn a_new_skip_list_orders_again_at_once() {
        let authority = Authority::start(Vec::new()).await;
        let failing = || {
            let mut answered = crate::testing::dns01_answers(&authority);
            answered[6] = canned(
                403,
                json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT" }),
            );
            answered
        };
        // The first order stops at its failed check, so the second takes the answers after it.
        let mut answered = failing();
        answered.truncate(7);
        answered.extend(failing());
        *authority.answers.lock().unwrap() = answered;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
        let mut planned = plan(&authority, ChallengeKind::Dns01);
        planned.names = vec!["example.net".to_owned(), "*.example.net".to_owned()];
        let current = Arc::new(Mutex::new(planned));
        let read = Arc::clone(&current);
        let task = Task {
            source: Arc::new(move || {
                Some(Target {
                    generation: 1,
                    plan: read.lock().unwrap().clone(),
                })
            }),
            ..task
        };
        let adds = || {
            requests(&fake)
                .iter()
                .filter(|(kind, _)| kind == "add")
                .count()
        };
        let mut state = State::default();
        task.turn(&mut state).await;
        assert_eq!(adds(), 2);
        assert!(state.retry_at.is_some_and(|at| at > now));
        current.lock().unwrap().dns01_skip = vec![std::net::IpAddr::from([192, 0, 2, 53])];
        wall.store(now + 60, Ordering::SeqCst);
        task.turn(&mut state).await;
        assert_eq!(
            adds(),
            4,
            "the new plan waited for the backoff of the old one"
        );
    }

    /// A task with the applier of [`crate::testing::Dns01Fake`], with the wall clock at `wall`.
    /// With `ordering`, its source plans a DNS-01 order of `example.net` and its wildcard against
    /// `authority`. Without, it plans nothing, so a turn sweeps alone.
    fn dns01_task(
        authority: &Authority,
        dir: &std::path::Path,
        wall: &Arc<AtomicI64>,
        ordering: bool,
    ) -> (Task, Arc<Mutex<crate::testing::Dns01Fake>>) {
        let (base, _) = task(authority, dir, wall);
        let (fixture, fake) = crate::testing::dns01_fixture(dir);
        let mut planned = plan(authority, ChallengeKind::Dns01);
        planned.names = vec!["example.net".to_owned(), "*.example.net".to_owned()];
        let task = Task {
            sinks: fixture.sinks.clone(),
            source: Arc::new(move || {
                ordering.then(|| Target {
                    generation: 1,
                    plan: planned.clone(),
                })
            }),
            ..base
        };
        (task, fake)
    }

    /// A line that an order left, as a stop after its add leaves it.
    fn left_line(store: &Store, add: &str, value: &str) -> crate::store::ChallengeLine {
        let line = crate::store::ChallengeLine {
            name: Some(String::from("example.net")),
            zone: String::from("example-net"),
            owner: String::from("_acme-challenge.example.net."),
            value: value.to_owned(),
            placement: None,
            add: add.to_owned(),
            removal: None,
        };
        store.push_challenge(line.clone()).unwrap();
        line
    }

    /// The kind of each request of the fake, and the add a removal names.
    fn requests(fake: &Mutex<crate::testing::Dns01Fake>) -> Vec<(String, String)> {
        use crate::run::Dns01Change;
        fake.lock()
            .unwrap()
            .requests
            .iter()
            .map(|(request, _)| match &request.change {
                Dns01Change::Add { .. } => ("add".to_owned(), request.id.as_str().to_owned()),
                Dns01Change::Remove { add, .. } => ("remove".to_owned(), add.as_str().to_owned()),
            })
            .collect()
    }

    /// The first turn after a start removes the record of each line that a stopped order left, and
    /// its line. With no line left, the task plans no sweep.
    #[tokio::test]
    async fn a_start_sweeps_the_lines_that_an_order_left() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, false);
        let store = Store::new(dir.path());
        let line = left_line(&store, "acme:left", "left-value");
        fake.lock()
            .unwrap()
            .records
            .push((line.owner.clone(), line.value.clone()));
        let mut state = State::default();
        assert_eq!(task.turn(&mut state).await, now + secs(WAKE));
        assert_eq!(
            requests(&fake),
            [("remove".to_owned(), "acme:left".to_owned())]
        );
        assert!(fake.lock().unwrap().records.is_empty());
        assert!(store.challenges().unwrap().is_empty());
        assert_eq!(task.turn(&mut state).await, now + secs(WAKE));
        assert_eq!(requests(&fake).len(), 1, "no line, no sweep");
    }

    /// A line whose removal is refused for now stays, and the task wakes 10 minutes later to try it
    /// again with a new id, not before. A final refusal lets its line go at once.
    #[tokio::test]
    async fn a_kept_line_is_tried_again_every_ten_minutes() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, false);
        let store = Store::new(dir.path());
        left_line(&store, "acme:frozen", "frozen-value");
        left_line(&store, "acme:deleted", "deleted-value");
        fake.lock().unwrap().script.extend([
            AcmeOutcome::RefusedRetry(String::from("zone example-net is frozen")),
            AcmeOutcome::RefusedFinal(String::from(
                "zone example-net is not one this server holds",
            )),
        ]);
        let mut state = State::default();
        let again = now + secs(SWEEP_EVERY);
        assert_eq!(task.turn(&mut state).await, again);
        let left = store.challenges().unwrap();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].add, "acme:frozen");
        let first = left[0].removal.clone().unwrap();

        wall.store(now + 300, Ordering::SeqCst);
        assert_eq!(task.turn(&mut state).await, again);
        assert_eq!(requests(&fake).len(), 2, "not before its time");

        wall.store(again, Ordering::SeqCst);
        assert_eq!(task.turn(&mut state).await, again + secs(WAKE));
        let ids: Vec<String> = fake.lock().unwrap().requests[2..]
            .iter()
            .map(|(request, _)| request.id.as_str().to_owned())
            .collect();
        assert_eq!(ids.len(), 1);
        assert_ne!(ids[0], first, "a new id for the next try");
        assert!(store.challenges().unwrap().is_empty());
    }

    /// The sweep waits for the clock gate, as an order does: it removes nothing while the clock is
    /// not trusted, and looks again in a minute.
    #[tokio::test]
    async fn the_sweep_waits_for_a_trusted_clock() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let before = JANUARY - 365 * DAY;
        let wall = Arc::new(AtomicI64::new(before));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, false);
        let store = Store::new(dir.path());
        left_line(&store, "acme:left", "left-value");
        let mut state = State::default();
        assert_eq!(task.turn(&mut state).await, before + 60);
        assert!(requests(&fake).is_empty(), "a sweep before the clock");
        wall.store(JANUARY + DAY, Ordering::SeqCst);
        task.turn(&mut state).await;
        assert!(store.challenges().unwrap().is_empty());
    }

    /// The sweep runs before the order of its turn, and never during it: it takes the line that a
    /// stopped order left, and then the order adds its two records, which both stand at the first
    /// check, and removes them itself after.
    #[tokio::test]
    async fn the_sweep_never_takes_a_line_of_the_order_that_runs() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = crate::testing::dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
        let store = Store::new(dir.path());
        left_line(&store, "acme:left", "left-value");
        let at_check = Arc::new(Mutex::new(None));
        let (seen, standing) = (Arc::clone(&at_check), Arc::clone(&fake));
        let answers = Arc::clone(&authority.answers);
        *authority.on_request.lock().unwrap() = Some(Box::new(move |request| {
            if request.path == "/chall/1" {
                *seen.lock().unwrap() = Some(standing.lock().unwrap().records.len());
            }
            if request.path.ends_with("/finalize") {
                let chain = crate::testing::issue(request, &["example.net", "*.example.net"]);
                if let Some(last) = answers.lock().unwrap().last_mut() {
                    last.body = chain;
                }
            }
        }));
        task.turn(&mut State::default()).await;
        assert!(task.store.current().unwrap().is_some(), "the order served");
        assert_eq!(
            *at_check.lock().unwrap(),
            Some(2),
            "both records at the check"
        );
        let kinds: Vec<String> = requests(&fake).into_iter().map(|(kind, _)| kind).collect();
        assert_eq!(kinds, ["remove", "add", "add", "remove", "remove"]);
        assert_eq!(requests(&fake)[0].1, "acme:left");
        assert!(store.challenges().unwrap().is_empty());
    }

    /// An order whose step 5 keeps a line wakes the task for a sweep in 10 minutes, though the
    /// order failed and its backoff is an hour.
    #[tokio::test]
    async fn an_order_that_keeps_a_line_wakes_for_a_sweep() {
        let authority = Authority::start(Vec::new()).await;
        let mut answered = crate::testing::dns01_answers(&authority);
        answered[6] = canned(
            403,
            json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT" }),
        );
        *authority.answers.lock().unwrap() = answered;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
        fake.lock().unwrap().script.extend([
            AcmeOutcome::Applied,
            AcmeOutcome::Applied,
            AcmeOutcome::RefusedRetry(String::from("zone example-net is frozen")),
            AcmeOutcome::Applied,
        ]);
        let mut state = State::default();
        let wake = task.turn(&mut state).await;
        assert_eq!(task.store.challenges().unwrap().len(), 1);
        assert!(wake <= now + secs(SWEEP_EVERY), "{wake} is past the sweep");
    }

    /// A time of the sweep that the task stored holds nothing while the clock is not trusted: the
    /// sweep looks at the clock first.
    #[tokio::test]
    async fn the_sweep_reads_the_clock_before_its_stored_time() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let before = JANUARY - 365 * DAY;
        let wall = Arc::new(AtomicI64::new(before));
        let (task, _fake) = dns01_task(&authority, dir.path(), &wall, false);
        left_line(&task.store, "acme:left", "left-value");
        let mut state = State {
            sweep_at: Some(before + 3_600),
            ..State::default()
        };
        assert_eq!(
            task.sweep(&mut state, Limits::default().removal).await,
            Some(before + secs(CLOCK_POLL))
        );
    }

    /// A line that step 5 of an order kept warns once: the sweep 10 minutes later that keeps it
    /// again says so at the debug level alone.
    #[tokio::test(flavor = "current_thread")]
    async fn a_kept_line_warns_once_from_the_order_to_the_sweep() {
        let authority = Authority::start(Vec::new()).await;
        let mut answered = crate::testing::dns01_answers(&authority);
        answered[6] = canned(
            403,
            json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT" }),
        );
        *authority.answers.lock().unwrap() = answered;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
        let frozen = || AcmeOutcome::RefusedRetry(String::from("zone example-net is frozen"));
        fake.lock().unwrap().script.extend([
            AcmeOutcome::Applied,
            AcmeOutcome::Applied,
            frozen(),
            AcmeOutcome::Applied,
            frozen(),
        ]);
        let (guard, log) = crate::testing::captured();
        let mut state = State::default();
        task.turn(&mut state).await;
        wall.store(now + secs(SWEEP_EVERY), Ordering::SeqCst);
        task.sweep(&mut state, Limits::default().removal).await;
        drop(guard);
        let said = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        let warnings = said
            .lines()
            .filter(|line| line.contains("cannot be removed now"))
            .count();
        assert_eq!(warnings, 1, "{said}");
        assert_eq!(fake.lock().unwrap().requests.len(), 5);
    }

    /// A store whose files do not read gives its warning through the real lines of the task, in
    /// the text form and the JSON form, and the warning quotes no value of the files (reviews
    /// LS1-001, LS1-A-007, LS1F-001). Each case has its own sentinel: a pointer `current` at no
    /// certificate, an `order.toml` with a string where a list goes, an `account.toml` of
    /// another directory with a user, a password, a path and a query, and an `order.toml` that
    /// reads and names other names than the leaf. The line of each is there,
    /// so the capture reads it. Breaks: the text of the pointer in the path of its error;
    /// `unread_at` with the message of the parser; the stored directory shown whole.
    #[tokio::test(flavor = "current_thread")]
    async fn a_store_that_does_not_read_is_logged_with_no_value_of_it() {
        for json in [false, true] {
            for case in 0..4 {
                let authority = Authority::start(Vec::new()).await;
                let dir = tempfile::tempdir().unwrap();
                let wall = Arc::new(AtomicI64::new(JANUARY + 14 * DAY));
                let (task, _fixture) = task(&authority, dir.path(), &wall);
                let directory = authority.url("/dir");
                let acme = dir.path().join("pki").join("acme");
                let said = match case {
                    0 => {
                        std::fs::create_dir_all(&acme).unwrap();
                        std::fs::write(acme.join("current"), "hunter2-pointer\n").unwrap();
                        "the ACME certificate that serves could not be read"
                    }
                    1 => {
                        let current = serve_certificate(&task.store, &directory);
                        let order = acme
                            .join("certificates")
                            .join(&current.serial)
                            .join("order.toml");
                        std::fs::write(order, "names = \"hunter2-names\"\n").unwrap();
                        "the ACME certificate that serves could not be read"
                    }
                    // An `order.toml` that reads, whose names are not those of the leaf, so the
                    // check of the leaf refuses it (review LS1F-001).
                    3 => {
                        let current = serve_certificate(&task.store, &directory);
                        let order = acme
                            .join("certificates")
                            .join(&current.serial)
                            .join("order.toml");
                        std::fs::write(
                            order,
                            format!(
                                "names = [\"hunter2-secret.example\"]\ndirectory = {directory:?}\n\
                                 order = \"https://ca.test/order/0\"\n"
                            ),
                        )
                        .unwrap();
                        "the leaf names other names than the order"
                    }
                    _ => {
                        let (_, pkcs8) = crate::jws::AccountKey::generate().unwrap();
                        task.store.save_account_key(&directory, &pkcs8).unwrap();
                        std::fs::write(
                            task.store.account_dir(&directory).join("account.toml"),
                            "directory = \"https://user:hunter2-user@other.test/hunter2-path?\
                             t=hunter2-query\"\naccount = \"https://ca.test/acct/1\"\n\
                             created = 0\n",
                        )
                        .unwrap();
                        "an ACME order failed"
                    }
                };
                let (guard, log) = crate::testing::captured_as(json);
                task.turn(&mut State::default()).await;
                drop(guard);
                let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
                assert!(log.contains(said), "{json} {case}: {log}");
                assert!(
                    log.contains("does not read") || log.contains("names no"),
                    "{log}"
                );
                assert!(!log.contains("hunter2"), "{json} {case}: {log}");
            }
        }
    }

    /// A removal that never ends holds the sweep for its limit alone: the line stays, and the
    /// order of the same turn runs and serves.
    #[tokio::test]
    async fn a_hung_removal_does_not_stop_the_turn() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = crate::testing::dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
        left_line(&task.store, "acme:hung", "hung-value");
        let answers = Arc::clone(&authority.answers);
        *authority.on_request.lock().unwrap() = Some(Box::new(move |request| {
            if request.path.ends_with("/finalize") {
                let chain = crate::testing::issue(request, &["example.net", "*.example.net"]);
                if let Some(last) = answers.lock().unwrap().last_mut() {
                    last.body = chain;
                }
            }
        }));
        fake.lock()
            .unwrap()
            .delays
            .push_back(Duration::from_secs(3_600));
        let limits = Limits {
            removal: Duration::from_secs(1),
            ..Limits::default()
        };
        let mut state = State::default();
        let wake = tokio::time::timeout(
            Duration::from_secs(60),
            task.turn_limited(&mut state, limits),
        )
        .await
        .expect("a hung removal held the turn");
        assert!(
            task.store.current().unwrap().is_some(),
            "the order did not serve"
        );
        let left = task.store.challenges().unwrap();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].add, "acme:hung");
        assert!(wake <= now + secs(SWEEP_EVERY), "{wake} is past the sweep");
    }

    /// A turn whose sweep waits for the clock leaves no time of its own for the sweep, so the turn
    /// after the clock is trusted sweeps at once rather than 10 minutes later.
    #[tokio::test]
    async fn a_sweep_held_by_the_clock_runs_once_the_clock_is_trusted() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, false);
        let task = Task {
            gate: Arc::new(ClockGate::new(
                SystemTime::UNIX_EPOCH + Duration::from_secs(JANUARY.unsigned_abs()),
                Instant::now(),
                Duration::from_secs(3_600),
            )),
            ..task
        };
        left_line(&task.store, "acme:left", "left-value");
        let mut state = State::default();
        let wake = task.turn(&mut state).await;
        assert_eq!(wake, now + secs(CLOCK_POLL));
        assert!(fake.lock().unwrap().requests.is_empty());
        task.gate.witness();
        wall.store(now + 60, Ordering::SeqCst);
        task.turn(&mut state).await;
        assert_eq!(fake.lock().unwrap().requests.len(), 1, "the sweep waited");
        assert!(task.store.challenges().unwrap().is_empty());
    }

    /// A file of the lines that does not read after the order counts as work left: the task wakes
    /// for a sweep in 10 minutes, though the order failed and its backoff is an hour.
    #[tokio::test]
    async fn an_unreadable_file_after_the_order_wakes_for_a_sweep() {
        let authority = Authority::start(Vec::new()).await;
        let mut answered = crate::testing::dns01_answers(&authority);
        answered[6] = canned(
            403,
            json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT" }),
        );
        *authority.answers.lock().unwrap() = answered;
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
        fake.lock().unwrap().break_lines_at = Some(2);
        let mut state = State::default();
        let wake = task.turn(&mut state).await;
        assert!(task.store.challenges().is_err());
        assert_eq!(state.sweep_at, Some(now + secs(SWEEP_EVERY)));
        assert!(wake <= now + secs(SWEEP_EVERY), "{wake} is past the sweep");
    }

    /// A failed DNS-01 order retries after the negative lifetime of its zone where that is longer
    /// than the backoff, with a warning that says why. A shorter lifetime leaves the backoff.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_dns01_order_waits_the_negative_lifetime_of_its_zone() {
        for (lifetime, waits) in [(300, FIRST_BACKOFF.as_secs()), (3 * 3_600, 3 * 3_600)] {
            let authority = Authority::start(Vec::new()).await;
            let mut answered = crate::testing::dns01_answers(&authority);
            answered[6] = canned(
                403,
                json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT" }),
            );
            *authority.answers.lock().unwrap() = answered;
            let dir = tempfile::tempdir().unwrap();
            let now = JANUARY + DAY;
            let wall = Arc::new(AtomicI64::new(now));
            let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
            fake.lock().unwrap().negative_ttl = Duration::from_secs(lifetime);
            let (guard, log) = crate::testing::captured();
            let mut state = State::default();
            task.turn(&mut state).await;
            drop(guard);
            let waited = i64::try_from(waits).unwrap();
            assert_eq!(
                state.retry_at,
                Some(now + waited),
                "a lifetime of {lifetime}"
            );
            let said = String::from_utf8(log.lock().unwrap().clone()).unwrap();
            let warned = said.contains("waits the negative lifetime of its zone");
            assert_eq!(warned, lifetime > FIRST_BACKOFF.as_secs(), "{said}");
        }
    }

    /// A DNS-01 order refused before the POST to its challenge keeps the plain backoff, whatever
    /// the negative lifetime of its zone: no authority asked for the record.
    #[tokio::test]
    async fn a_dns01_order_that_fails_before_its_post_keeps_the_backoff() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = crate::testing::dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let now = JANUARY + DAY;
        let wall = Arc::new(AtomicI64::new(now));
        let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
        {
            let mut fake = fake.lock().unwrap();
            fake.negative_ttl = Duration::from_secs(3 * 3_600);
            fake.script
                .push_back(AcmeOutcome::RefusedRetry(String::from(
                    "zone example-net is frozen",
                )));
        }
        let mut state = State::default();
        task.turn(&mut state).await;
        assert_eq!(state.retry_at, Some(now + secs(FIRST_BACKOFF)));
    }

    /// A POST to the challenge that never left keeps the plain backoff, whatever the negative
    /// lifetime of the zone: a challenge URL that does not read, and an authority that takes no
    /// connection. The records went in and the wait passed first.
    #[tokio::test]
    async fn a_post_that_never_left_keeps_the_backoff() {
        for challenge in ["https://", "https://127.0.0.1:1/chall/1"] {
            let authority = Authority::start(Vec::new()).await;
            let mut answered = crate::testing::dns01_answers(&authority);
            answered[4] = canned(
                200,
                json!({
                    "status": "pending",
                    "identifier": { "type": "dns", "value": "example.net" },
                    "challenges": [{ "type": "dns-01", "url": challenge, "token": "tok_1" }],
                }),
            );
            *authority.answers.lock().unwrap() = answered;
            let dir = tempfile::tempdir().unwrap();
            let now = JANUARY + DAY;
            let wall = Arc::new(AtomicI64::new(now));
            let (task, fake) = dns01_task(&authority, dir.path(), &wall, true);
            fake.lock().unwrap().negative_ttl = Duration::from_secs(3 * 3_600);
            let mut state = State::default();
            task.turn(&mut state).await;
            let kinds: Vec<String> = requests(&fake).into_iter().map(|(kind, _)| kind).collect();
            assert_eq!(kinds, ["add", "add", "remove", "remove"], "{challenge}");
            assert_eq!(
                state.retry_at,
                Some(now + secs(FIRST_BACKOFF)),
                "{challenge}"
            );
        }
    }
}
