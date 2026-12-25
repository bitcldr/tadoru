//! The refresh of the stub zones that learn their servers from primaries.
//!
//! A refresh asks one primary, with recursion clear, the questions that `zone::Learning` gives it
//! in order: the SOA of the apex, the NS set, then the addresses of each server inside the zone.
//! A question that times out is asked again, twice at most. A failure at any step ends the refresh
//! with that primary, and the next one is asked from the start. The client is the one of the walk,
//! built from the settings of the revision in force, so a refresh goes out from the source
//! addresses and the ports of the node, under the socket budget of the run.
//!
//! What a refresh learned is kept with the revision held still, and only for a stub that is still
//! in force with the same apex and primaries. It goes to `stub.zone` first, through
//! `zone_store::learned_stubs`, and only then to the query path, so a crash after the rename starts on
//! the new servers.
//!
//! Each commit of the start loads what the stubs of its revision kept in `stub.zone`, before the
//! pipeline reloads ([`Start`]), and the task takes over from the last of them.
//!
//! An ask of the API starts a try now ([`Asks`]), at most once in [`zone::REFRESH_FLOOR`] from the
//! start of the last try, whatever started it. The task publishes what it knows of the tries of
//! each stub that it follows as [`zone::StubTries`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::learned";

/// The most questions one refresh asks one primary: the SOA, the NS set, and A and AAAA for each of
/// eight servers. One more is a primary that never lets the exchange end.
const MOST_QUESTIONS: usize = 2 + 2 * zone::MAX_STUB_SERVERS;

/// How often one question is asked of one primary where it gets no reply.
const QUESTION_TRIES: usize = 3;

/// How long one refresh of one stub runs at most, over every primary.
const REFRESH_LIMIT: Duration = Duration::from_secs(60);

/// How many refreshes run at once.
const AT_ONCE: usize = 4;

/// The longest the task sleeps before it reads the wall clock again, so a clock that jumps
/// forward wakes it within this, and a refresh is not a day late.
const LONGEST_SLEEP: Duration = Duration::from_secs(300);

/// How long the task waits before it tries again to delete a `stub.zone`.
const REMOVAL_RETRY: Duration = Duration::from_secs(60);

/// How many asks to refresh now wait for the task at most: the bound of the channel that the
/// binary makes.
pub const ASKS: usize = 16;

/// The end of the refresh on demand that the task keeps: the asks of the API, and the report of the
/// tries that the API reads.
pub struct Asks {
    asks: tokio::sync::mpsc::Receiver<zone::RefreshAsk>,
    tries: Arc<arc_swap::ArcSwap<zone::StubTries>>,
}

impl Asks {
    /// The task's end: it takes the asks from `asks`, and stores its report in `tries`.
    pub fn new(
        asks: tokio::sync::mpsc::Receiver<zone::RefreshAsk>,
        tries: Arc<arc_swap::ArcSwap<zone::StubTries>>,
    ) -> Self {
        Self { asks, tries }
    }
}

/// One reading of the two clocks: the wall clock for the timers and the report, and the monotonic
/// one for the floor of an ask, which a wall clock that jumps does not move.
#[derive(Debug, Clone, Copy)]
struct Now {
    wall: SystemTime,
    instant: tokio::time::Instant,
}

impl Now {
    fn read() -> Self {
        Self {
            wall: SystemTime::now(),
            instant: tokio::time::Instant::now(),
        }
    }
}

/// The start of a try, on both clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Started {
    at: tokio::time::Instant,
    wall: SystemTime,
}

/// What an ask does after its reply was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Nothing,
    Mark,
    Start,
}

/// What makes the servers of a stub its own: its apex and its primaries, sorted, each once.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    apex: dns_proto::Name<'static>,
    primaries: Vec<SocketAddr>,
}

/// The stub zones of `stubs` that learn their servers, on or off, by the id of their zone, with
/// what makes their servers their own and whether they are on.
fn learning_in(stubs: &zone::Stubs) -> BTreeMap<zone::ZoneId, (Identity, bool)> {
    stubs
        .iter()
        .filter_map(|stub| match stub.source() {
            zone::StubSource::Learned { primaries } => {
                let mut primaries = primaries.clone();
                primaries.sort_unstable();
                primaries.dedup();
                let identity = Identity {
                    apex: stub.apex().clone(),
                    primaries,
                };
                Some((stub.id().clone(), (identity, stub.enabled())))
            }
            zone::StubSource::Static(_) => None,
        })
        .collect()
}

/// What one refresh of the stub at `apex` learned, and the primary that taught it, from the first
/// of `primaries` that answers every question before `until`, or why each one failed.
pub(crate) async fn refresh(
    client: &resolver::UpstreamClient,
    apex: &dns_proto::Name<'_>,
    primaries: &[SocketAddr],
    until: tokio::time::Instant,
) -> Result<(SocketAddr, zone::LearnedStub), String> {
    let mut failures = Vec::with_capacity(primaries.len());
    for primary in primaries {
        if tokio::time::Instant::now() >= until {
            failures.push(String::from("the refresh ran out of its time"));
            break;
        }
        match ask(client, apex, primaries, *primary, until).await {
            Ok(learned) => return Ok((*primary, learned)),
            Err(failure) => failures.push(format!("{primary}: {failure}")),
        }
    }
    Err(failures.join("; "))
}

/// The exchange of a refresh with one primary.
async fn ask(
    client: &resolver::UpstreamClient,
    apex: &dns_proto::Name<'_>,
    primaries: &[SocketAddr],
    primary: SocketAddr,
    until: tokio::time::Instant,
) -> Result<zone::LearnedStub, String> {
    let mut learning = zone::Learning::new(apex, primaries);
    for _ in 0..MOST_QUESTIONS {
        let request = resolver::Request::new(learning.question());
        let mut reply = Err(String::from("no question asked"));
        // The client checks the ID, the source and the question of each reply, and asks again over
        // TCP where a datagram came back truncated. A question with no reply is asked again, as a
        // walk asks a server again, because one lost datagram is no reason to give up a primary.
        // The tries are one question to one address, so they share one allowance: three queries
        // over each transport (RFC 9520 section 3.1). Each try could otherwise send five.
        // They share one offer too, so a try after a lost datagram of more than 1232 bytes offers
        // 1232. An offer for each try
        // asked the same size again, and a path that drops fragments lost each try.
        let mut allowance = resolver::Allowance::FULL;
        let offer = resolver::Offer::default();
        for _ in 0..QUESTION_TRIES {
            if allowance.left(resolver::UpstreamProtocol::Udp) == 0 {
                resolver::BoundStep::Initial.refused();
                break;
            }
            // Each copy waits the timeout of the client, the `upstream_timeout` of the revision,
            // and the refresh as a whole waits no longer than `until`. Only a copy whose wait
            // `until` did not cut can mark its primary as losing large datagrams.
            let whole = tokio::time::Instant::now() + client.timeout();
            let attempt = until.min(whole);
            let sends = resolver::client::Sends::within(allowance)
                .offering(&offer)
                .uncut(attempt == whole);
            let exchange = client
                .exchange_counted(
                    resolver::Ask {
                        request: &request,
                        protocol: resolver::UpstreamProtocol::Udp,
                        address: &resolver::UpstreamAddress::plain(primary),
                        deadline: attempt,
                        recursion: resolver::Recursion::Clear,
                        on_mismatch: resolver::client::OnMismatch::Escalate,
                    },
                    &sends,
                )
                .await;
            allowance = allowance.after(exchange.used);
            reply = exchange.reply.map_err(|error| error.to_string());
            if reply.is_ok() || tokio::time::Instant::now() >= until {
                break;
            }
        }
        match learning
            .take(&reply?, SystemTime::now())
            .map_err(|error| error.to_string())?
        {
            zone::Learned::Ask(next) => learning = next,
            zone::Learned::Done(learned) => return Ok(learned),
        }
    }
    Err(format!(
        "asked {MOST_QUESTIONS} questions and learned no set of servers"
    ))
}

/// When the next refresh of a stub is due, from what it holds and from the last failure since it
/// last learned anything. A stub with nothing learned is due at once, and after a failure it waits
/// the retry of its timers, or the shortest retry where it holds none. A stub holds its servers
/// until the refresh of its timers ends. A time of refresh later than `now`, after the clock moved
/// back, is due at once, and a failure later than `now` counts as one at `now`.
pub(crate) fn next_refresh(
    held: Option<&zone::LearnedStub>,
    failed_at: Option<SystemTime>,
    now: SystemTime,
) -> SystemTime {
    if let Some(failed_at) = failed_at {
        let retry = held.map_or(zone::MIN_STUB_RETRY, |held| held.timers().retry());
        return failed_at.min(now) + retry;
    }
    match held {
        Some(held) if held.refreshed() <= now => held.refreshed() + held.timers().refresh(),
        Some(_) | None => now,
    }
}

/// Keep what a refresh of the stub zone `id` learned, with the revision held still, and only where
/// the revision in force still holds the stub with `identity`: `stub.zone` first, then the servers
/// of the query path, in one swap. A revision can land while a refresh runs, and what other
/// primaries gave is no answer of the stub as it is now, so such a refresh writes no file and
/// leaves the one there as it was. Review found the file written before the check. The write
/// holds the publishing lock for the time of its `fsync`, which a revision waits for.
/// `Ok(false)` where the stub moved on.
fn settle(
    state_root: &Path,
    id: &zone::ZoneId,
    identity: &Identity,
    learned: zone::LearnedStub,
    held: &pipeline::LearnedStubs,
    service: &pipeline::DnsService,
    live: &settings::Live,
) -> Result<bool, String> {
    live.while_current(|snapshot| {
        let current = learning_in(&snapshot.stubs);
        if current.get(id).is_none_or(|(now, _)| now != identity) {
            return Ok(false);
        }
        zone_store::learned_stubs::write(state_root, id, &learned)
            .map_err(|error| error.to_string())?;
        held.put(id.clone(), learned);
        service.reload_learned_stubs();
        Ok(true)
    })
}

/// Put what the stubs learned in force on `service`, with the revision held still, as the publish
/// of zones is.
pub(crate) fn publish(service: &pipeline::DnsService, live: &settings::Live) {
    live.while_current(|_| service.reload_learned_stubs());
}

/// The stubs of a revision that learn their servers, on or off, by the id of their zone, with
/// what makes their servers their own and whether they are on.
type Known = BTreeMap<zone::ZoneId, (Identity, bool)>;

/// Hold what each stub zone of `stubs` that learns its servers kept in its `stub.zone`, on or off,
/// so a start serves those servers without waiting for a primary, and delete the file of each
/// zone that is no such stub of the revision. A file that does not load is logged and left out,
/// and one from other primaries is deleted, because the primaries of the stub changed while the
/// server was stopped. Gives the stubs and the ids of those whose file loaded.
fn load(
    state_root: &Path,
    stubs: &zone::Stubs,
    held: &pipeline::LearnedStubs,
) -> (Known, BTreeSet<zone::ZoneId>) {
    let learning = learning_in(stubs);
    let mut loaded = BTreeSet::new();
    for (id, (identity, _)) in &learning {
        match zone_store::learned_stubs::read(state_root, id, &identity.apex, &identity.primaries) {
            Ok(Some(learned)) => {
                held.put(id.clone(), learned);
                loaded.insert(id.clone());
            }
            Ok(None) => {}
            Err(error) => {
                // The summary, which names the line: the file holds what the primaries answered.
                tracing::warn!(
                    target: TARGET,
                    zone = %id,
                    error = %error.logged(),
                    "the stub zone did not load its stub.zone, and asks its primaries"
                );
                if error.setting.as_deref() == Some("primaries")
                    && let Err(error) = zone_store::learned_stubs::remove(state_root, id)
                {
                    tracing::warn!(target: TARGET, zone = %id, %error, "the stub.zone of other primaries stays");
                }
            }
        }
    }
    let kept: BTreeSet<zone::ZoneId> = learning.keys().cloned().collect();
    if let Err(error) = zone_store::learned_stubs::remove_all_but(state_root, &kept) {
        tracing::warn!(target: TARGET, %error, "the stub.zone of a stub zone that left the configuration stays");
    }
    (learning, loaded)
}

/// The load of what the stubs learned at a start, from the first commit of the start until the
/// refresh task takes over. A commit of the start can come before the binary reaches the task: a
/// command that the recovery finishes, the reconcile of the files edited while the server was
/// stopped, and the publish of the replay of the journals. Each loads the files for its revision
/// before the pipeline reloads, so no revision of the start is served without the servers that
/// its stubs kept. Review found the load after the reconcile, which can start the listeners.
pub struct Start {
    state_root: PathBuf,
    held: Arc<pipeline::LearnedStubs>,
    state: Mutex<Loading>,
}

/// Where the load of a start stands.
#[derive(Debug)]
enum Loading {
    /// The stubs and the loaded ids of the last commit, or `None` before the first commit.
    Commits(Option<(Known, BTreeSet<zone::ZoneId>)>),
    /// The task follows the revisions, and a commit loads nothing.
    Taken,
}

impl Start {
    /// The load of the files under `state_root` into `held`, which the pipeline routes from.
    pub fn new(state_root: PathBuf, held: Arc<pipeline::LearnedStubs>) -> Self {
        Self {
            state_root,
            held,
            state: Mutex::new(Loading::Commits(None)),
        }
    }

    /// Load the files for the stubs of a revision that a commit of the start puts in force,
    /// inside the publishing lock and before the pipeline reloads. A stub whose file an earlier
    /// commit loaded, and that this revision does not load, forgets its servers.
    pub fn commit(&self, stubs: &zone::Stubs) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Loading::Commits(before) = &*state else {
            return;
        };
        let (known, loaded) = load(&self.state_root, stubs, &self.held);
        if let Some((_, earlier)) = before {
            for id in earlier.difference(&loaded) {
                self.held.remove(id);
            }
        }
        *state = Loading::Commits(Some((known, loaded)));
    }

    /// The stubs of the last commit, for the task, which follows every revision after them. The
    /// caller holds the publishing lock, so no commit lands between the two.
    fn take(&self) -> Known {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match std::mem::replace(&mut *state, Loading::Taken) {
            Loading::Commits(last) => last.map(|(known, _)| known).unwrap_or_default(),
            Loading::Taken => Known::new(),
        }
    }
}

/// One stub zone of the revision in force that is on and learns its servers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Followed {
    identity: Identity,
    /// When the last refresh failed, since the stub last learned anything.
    failed_at: Option<SystemTime>,
    /// Whether this run of the task asked about the stub yet. The first refresh of each stub is
    /// due at once, so a start does not serve old servers for a whole refresh while a primary
    /// answers.
    asked: bool,
    /// The start of the last try, whatever started it: the timers, a revision or an ask. The
    /// floor of an ask counts from it.
    started: Option<Started>,
    /// An ask found every place taken, so the next free place starts this stub.
    marked: bool,
    /// The last try that ended.
    last_try: Option<zone::LastTry>,
}

/// What one refresh gave: the stub, what made its servers its own when it started, and what it
/// learned and from which primary, or why it failed.
type Refreshed = (
    zone::ZoneId,
    Identity,
    Result<(SocketAddr, zone::LearnedStub), String>,
);

/// The state of the refresh task between two of its turns.
#[derive(Debug, Default)]
struct Task {
    /// Each stub of the revision in force that learns its servers, on or off.
    known: Known,
    /// Each of those that is on: a stub that is off keeps its file and its servers, and is neither
    /// refreshed nor routed until it is on again.
    followed: BTreeMap<zone::ZoneId, Followed>,
    /// The stubs whose file and servers are to be forgotten, because they left the revision or
    /// their apex or primaries changed. The servers are forgotten only after the file is deleted.
    /// A delete that fails is tried again, and no refresh of the stub runs until it succeeds.
    removals: BTreeSet<zone::ZoneId>,
    running: tokio::task::JoinSet<Refreshed>,
    /// The stub of each refresh that runs, and what made its servers its own when it started, by
    /// its task.
    in_flight: HashMap<tokio::task::Id, (zone::ZoneId, Identity)>,
    /// The client of the revision it was built for.
    client: Option<(u64, resolver::UpstreamClient)>,
    /// The revision that the task followed last. An ask judged against another revision, as for a
    /// moment after a revision lands, is not followed yet.
    revision: Option<u64>,
}

impl Task {
    /// Follow the revision of `snapshot`: each stub that left it, or whose apex or primaries
    /// changed, is to be forgotten, a stub that is off pauses, and a stub that is new, or on
    /// again, is due at once.
    fn follow(&mut self, snapshot: &settings::Snapshot) {
        let configured = learning_in(&snapshot.stubs);
        for (id, (identity, _)) in &self.known {
            if configured.get(id).is_none_or(|(now, _)| now != identity) {
                self.removals.insert(id.clone());
            }
        }
        self.followed.retain(|id, followed| {
            configured
                .get(id)
                .is_some_and(|(identity, on)| *on && *identity == followed.identity)
        });
        for (id, (identity, on)) in &configured {
            if *on && !self.followed.contains_key(id) {
                self.followed.insert(
                    id.clone(),
                    Followed {
                        identity: identity.clone(),
                        failed_at: None,
                        asked: false,
                        started: None,
                        marked: false,
                        last_try: None,
                    },
                );
            }
        }
        self.known = configured;
        self.revision = Some(snapshot.revision.value());
    }

    /// Delete the file of each stub to be forgotten, and forget its servers where that worked.
    fn remove(&mut self, state_root: &Path, held: &pipeline::LearnedStubs) -> bool {
        let mut forgot = false;
        self.removals.retain(
            |id| match zone_store::learned_stubs::remove(state_root, id) {
                Ok(()) => {
                    held.remove(id);
                    forgot = true;
                    false
                }
                Err(error) => {
                    tracing::warn!(
                        target: TARGET,
                        zone = %id,
                        %error,
                        "the stub.zone of a stub zone that changed stays, and the task tries again"
                    );
                    true
                }
            },
        );
        forgot
    }

    /// Start the refresh of each stub that is due and not under way, up to [`AT_ONCE`] at once. A
    /// stub that an ask marked starts first, so a stub that is due does not take its place.
    fn start_due(&mut self, held: &pipeline::LearnedStubs, now: Now) {
        let mut due: Vec<zone::ZoneId> = self
            .followed
            .iter()
            .filter(|(id, followed)| {
                !self.runs(id)
                    && !self.removals.contains(*id)
                    && (followed.marked
                        || !followed.asked
                        || next_refresh(held.get(id).as_deref(), followed.failed_at, now.wall)
                            <= now.wall)
            })
            .map(|(id, _)| id.clone())
            .collect();
        // A stable sort: the marked stubs first, each part in the order of the ids.
        due.sort_by_key(|id| {
            !self
                .followed
                .get(id)
                .is_some_and(|followed| followed.marked)
        });
        for id in due {
            if self.in_flight.len() >= AT_ONCE {
                return;
            }
            self.start(&id, now);
        }
    }

    /// Start a try of the stub `id` now, whatever asked for it, and count the floor from it.
    fn start(&mut self, id: &zone::ZoneId, now: Now) {
        let Some((_, client)) = self.client.clone() else {
            return;
        };
        let Some(followed) = self.followed.get_mut(id) else {
            return;
        };
        followed.started = Some(Started {
            at: now.instant,
            wall: now.wall,
        });
        followed.marked = false;
        let (id, identity) = (id.clone(), followed.identity.clone());
        let (stub, identity_kept) = (id.clone(), identity.clone());
        let handle = self.running.spawn(async move {
            let until = tokio::time::Instant::now() + REFRESH_LIMIT;
            let refreshed = tokio::time::timeout_at(
                until,
                refresh(&client, &identity.apex, &identity.primaries, until),
            )
            .await
            .unwrap_or_else(|_| Err(String::from("the refresh ran out of its time")));
            (id, identity, refreshed)
        });
        self.in_flight.insert(handle.id(), (stub, identity_kept));
    }

    /// Whether a try of the stub `id` runs.
    fn runs(&self, id: &zone::ZoneId) -> bool {
        self.in_flight.values().any(|(running, _)| running == id)
    }

    /// What an ask for `id` gets at `now`, where the revision in force is `revision`, and what the
    /// task does once the reply is taken.
    fn decide(
        &self,
        id: &zone::ZoneId,
        now: Now,
        revision: u64,
        apex: Option<&dns_proto::Name<'static>>,
    ) -> (zone::RefreshAsked, Act) {
        let followed = match self.followed.get(id) {
            Some(followed)
                if !self.removals.contains(id)
                    && self.client.is_some()
                    && self.revision == Some(revision)
                    && apex.is_none_or(|apex| *apex == followed.identity.apex) =>
            {
                followed
            }
            _ => return (zone::RefreshAsked::NotFollowed, Act::Nothing),
        };
        // What is left of the floor on the monotonic clock, added to the wall clock of now, so it
        // is ahead of now inside the floor whatever the wall clock did.
        let floor_end = followed
            .started
            .map(|started| started.at + zone::REFRESH_FLOOR);
        let left = |end: Option<tokio::time::Instant>| {
            now.wall
                + end.map_or(Duration::ZERO, |end| {
                    end.saturating_duration_since(now.instant)
                })
        };
        if self.runs(id) {
            // A try of a stub that a revision changed has no start of the new stub yet: its floor
            // has not begun.
            let next_refresh_at = left(floor_end);
            return (
                zone::RefreshAsked::Running { next_refresh_at },
                Act::Nothing,
            );
        }
        if floor_end.is_some_and(|end| now.instant < end) {
            let next_refresh_at = left(floor_end);
            return (
                zone::RefreshAsked::InsideFloor { next_refresh_at },
                Act::Nothing,
            );
        }
        if self.in_flight.len() >= AT_ONCE {
            return (zone::RefreshAsked::Waiting, Act::Mark);
        }
        let next_refresh_at = now.wall + zone::REFRESH_FLOOR;
        (zone::RefreshAsked::Started { next_refresh_at }, Act::Start)
    }

    /// Answer `ask` at `now`, where the revision in force is `revision`: decide, give the answer
    /// to the reply, and act only where the reply took it. An asker that gave up starts and marks
    /// nothing.
    fn ask(&mut self, ask: zone::RefreshAsk, now: Now, revision: u64) {
        let (answer, act) = self.decide(&ask.zone, now, revision, ask.apex.as_ref());
        if !(ask.reply)(answer) {
            return;
        }
        match act {
            Act::Nothing => {}
            Act::Mark => {
                if let Some(followed) = self.followed.get_mut(&ask.zone) {
                    followed.marked = true;
                }
            }
            Act::Start => self.start(&ask.zone, now),
        }
    }

    /// The report of the tries of each stub that the task follows.
    fn report(&self) -> zone::StubTries {
        let stubs = self
            .followed
            .iter()
            .map(|(id, followed)| {
                let tried = zone::StubTry {
                    last_try: followed.last_try.clone(),
                    running: self.runs(id),
                    started: followed.started.map(|started| started.wall),
                };
                (id.clone(), tried)
            })
            .collect();
        zone::StubTries { stubs }
    }

    /// How long to sleep: until the next stub is due that [`Task::start_due`] can start, a marked
    /// one at once, at most [`LONGEST_SLEEP`], and at most [`REMOVAL_RETRY`] while a delete waits. With [`AT_ONCE`]
    /// refreshes under way no stub can start, so the task waits for one of them to end, which
    /// wakes it. A stub whose old file waits for its delete starts no refresh, so it waits for
    /// the retry of the delete. Review found both read as due at once, so the task turned with no
    /// pause.
    fn sleep(&self, held: &pipeline::LearnedStubs, now: SystemTime) -> Duration {
        let full = self.in_flight.len() >= AT_ONCE;
        let due = self
            .followed
            .iter()
            .filter(|(id, _)| !full && !self.removals.contains(*id) && !self.runs(id))
            .map(|(id, followed)| match followed.asked && !followed.marked {
                true => next_refresh(held.get(id).as_deref(), followed.failed_at, now),
                false => now,
            })
            .min()
            .map_or(LONGEST_SLEEP, |at| {
                at.duration_since(now).unwrap_or_default()
            });
        match self.removals.is_empty() {
            true => due.min(LONGEST_SLEEP),
            false => due.min(REMOVAL_RETRY),
        }
    }
}

/// The refresh task: each stub of the revision in force that is on and learns its servers is
/// refreshed when [`next_refresh`] says, [`AT_ONCE`] at most at once, each within
/// [`REFRESH_LIMIT`], and what it learned is settled with [`settle`]. A revision wakes the task,
/// so a new stub is refreshed at once, and the client is built again for it with `client_of`.
/// The client reads and writes the servers that lost a large datagram that `service` keeps, so a
/// primary that the walk of its stub asks too is offered 1232 by both.
/// The task takes over from `start` with the stubs of the last commit, so a revision that lands
/// after it is followed from what the start loaded. It answers each ask of `asks` at once, and
/// stores the report of the tries after each turn that changes it. Gives the count of the
/// refreshes that ended, which a test waits on.
///
/// The task holds `live` weakly, so the signal of revisions closes when the last owner drops it.
/// The task then ends, and the refreshes in flight go with it, because the end drops their set.
/// A strong hold would own the sender of the signal, and the arm for a closed signal could never
/// run. The asks still queued then drop with their replies, so each asker sees no answer.
pub fn watch(
    service: pipeline::DnsService,
    live: &Arc<settings::Live>,
    start: &Start,
    asks: Asks,
    client_of: impl Fn(&settings::Snapshot) -> resolver::UpstreamClient + Send + 'static,
) -> Arc<AtomicUsize> {
    let ended = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&ended);
    let mut revisions = live.changed();
    let known = live.while_current(|_| start.take());
    let live = Arc::downgrade(live);
    let (held, state_root) = (Arc::clone(&start.held), start.state_root.clone());
    let Asks {
        asks: mut asking,
        tries,
    } = asks;
    tokio::spawn(async move {
        let mut task = Task {
            known,
            ..Task::default()
        };
        loop {
            // Held for this turn and let go before the wait, so the task never keeps `Live`.
            let Some(owner) = live.upgrade() else {
                tracing::info!(
                    target: TARGET,
                    "the refresh task of the stub zones stopped: the revisions are gone"
                );
                return;
            };
            let snapshot = owner.snapshot();
            task.follow(&snapshot);
            if task.remove(&state_root, &held) {
                publish(&service, &owner);
            }
            if task
                .client
                .as_ref()
                .is_none_or(|(revision, _)| *revision != snapshot.revision)
            {
                let client = client_of(&snapshot).with_payload_marks(service.payload_marks());
                task.client = Some((snapshot.revision.value(), client));
            }
            let now = Now::read();
            task.start_due(&held, now);
            let report = task.report();
            if **tries.load() != report {
                tries.store(Arc::new(report));
            }
            let sleep = task.sleep(&held, now.wall);
            drop(owner);
            tokio::select! {
                () = tokio::time::sleep(sleep) => {}
                Some(joined) = task.running.join_next_with_id(), if !task.running.is_empty() => {
                    task.joined(joined, |id, identity, learned| {
                        let owner = live
                            .upgrade()
                            .ok_or_else(|| String::from("the revisions are gone"))?;
                        settle(&state_root, id, identity, learned, &held, &service, &owner)
                    });
                    counted.fetch_add(1, Ordering::SeqCst);
                }
                Some(ask) = asking.recv() => {
                    // The revisions are gone, so the task ends at its next turn. The ask goes with
                    // no reply, so the asker reads that no task runs.
                    let Some(owner) = live.upgrade() else {
                        drop(ask);
                        continue;
                    };
                    // A fresh reading, because the turn's one can be a whole sleep old, and the
                    // revision in force, which the task may not have followed yet.
                    let revision = owner.snapshot().revision;
                    drop(owner);
                    task.ask(ask, Now::read(), revision.value());
                }
                changed = revisions.changed() => {
                    if changed.is_err() {
                        tracing::info!(
                            target: TARGET,
                            "the refresh task of the stub zones stopped: no revision can follow"
                        );
                        return;
                    }
                }
            }
        }
    });
    ended
}

/// How a try ended: what it learned, and from which primary, kept with `keep`, or why it failed.
/// A failure to keep what it learned is logged with its error, which names a file, and the words of
/// the try say only that, because a viewer of the zone reads them.
fn tried(
    id: &zone::ZoneId,
    refreshed: Result<(SocketAddr, zone::LearnedStub), String>,
    keep: impl FnOnce(zone::LearnedStub) -> Result<bool, String>,
) -> Result<String, String> {
    let (primary, learned) = refreshed?;
    let names: Vec<String> = learned
        .servers()
        .servers()
        .iter()
        .map(|server| server.name().to_string())
        .collect();
    let servers = match names.len() {
        1 => String::from("1 server"),
        count => format!("{count} servers"),
    };
    let words = format!("{primary} answered with {servers}: {}", names.join(", "));
    match keep(learned) {
        Ok(_) => Ok(words),
        Err(why) => {
            tracing::warn!(
                target: TARGET,
                zone = %id,
                %why,
                "the servers that a stub zone learned were not kept"
            );
            Err(String::from(
                "the servers were learned, and stub.zone did not write. The log says why",
            ))
        }
    }
}

impl Task {
    /// Take the end of a try as the join of the set of the tries gives it, and keep what it
    /// learned with `keep`. A try that panicked fails as any failure does, for the stub that it
    /// started for, so its timer of a retry holds it back.
    fn joined(
        &mut self,
        joined: Result<(tokio::task::Id, Refreshed), tokio::task::JoinError>,
        keep: impl FnOnce(&zone::ZoneId, &Identity, zone::LearnedStub) -> Result<bool, String>,
    ) {
        let (task_id, outcome) = match joined {
            Ok((task_id, outcome)) => (task_id, Some(outcome)),
            Err(error) => (error.id(), None),
        };
        let stub = self.in_flight.remove(&task_id);
        match (outcome, stub) {
            (Some((id, identity, refreshed)), _) => {
                let tried = tried(&id, refreshed, |learned| keep(&id, &identity, learned));
                self.ended(&id, &identity, tried);
            }
            // The refresh panicked, and the log of the runtime says where.
            (None, Some((id, identity))) => {
                let words = String::from("the refresh stopped without an answer");
                self.ended(&id, &identity, Err(words));
            }
            (None, None) => {}
        }
    }

    /// Note the end of a try of the stub `id` that started for `identity`: the next timer, as a
    /// try of the timer sets it, and the last try of the report. A try of a stub that changed
    /// since it started leaves the new stub as it is.
    fn ended(&mut self, id: &zone::ZoneId, identity: &Identity, tried: Result<String, String>) {
        let Some(followed) = self
            .followed
            .get_mut(id)
            .filter(|followed| followed.identity == *identity)
        else {
            return;
        };
        followed.asked = true;
        let at = SystemTime::now();
        let last = match tried {
            Ok(words) => {
                followed.failed_at = None;
                zone::LastTry::new(at, zone::TryOutcome::Succeeded, &words)
            }
            Err(why) => {
                tracing::warn!(
                    target: TARGET,
                    zone = %id,
                    %why,
                    "a stub zone did not learn its servers, and keeps what it held"
                );
                followed.failed_at = Some(at);
                zone::LastTry::new(at, zone::TryOutcome::Failed, &why)
            }
        };
        followed.last_try = Some(last);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod testing {
    use super::*;
    use dns_proto::{Name, Serial};
    use tadoru_core::Revision;

    pub fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    pub fn corp() -> zone::ZoneId {
        zone::ZoneId::new("corp").unwrap()
    }

    /// One stub of a revision: its id, its apex, its primaries, and whether it is on.
    pub(crate) type Wanted<'a> = (&'a str, &'a str, &'a [SocketAddr], bool);

    /// The revision `revision` with the stubs of `stubs`.
    pub fn revision(revision: u64, stubs: &[Wanted<'_>]) -> settings::Snapshot {
        let stubs = stubs
            .iter()
            .map(|(id, apex, primaries, on)| {
                zone::StubZone::new(
                    zone::ZoneId::new(id).unwrap(),
                    name(apex),
                    *on,
                    zone::StubSource::Learned {
                        primaries: primaries.to_vec(),
                    },
                )
                .unwrap()
            })
            .collect();
        settings::Snapshot::new(
            Revision::new(revision),
            settings::Node::default(),
            settings::Server::default(),
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
        .with_stubs(
            Arc::new(zone::Stubs::without_zones(stubs).unwrap()),
            Vec::new(),
        )
    }

    /// What `corp.example` learned at `refreshed` from `primaries`: `dc1` at 10.0.0.54.
    pub fn learned_at(refreshed: SystemTime, primaries: &[SocketAddr]) -> zone::LearnedStub {
        let servers = zone::StubServers::read(
            &name("corp.example"),
            "$TTL 300\n@ IN NS dc1\ndc1 IN A 10.0.0.54\n",
        )
        .unwrap();
        zone::LearnedStub::new(
            servers,
            refreshed,
            zone::StubTimers::of_soa(&soa()),
            primaries,
        )
    }

    pub(crate) fn soa() -> dns_proto::Soa<'static> {
        dns_proto::Soa {
            mname: name("dc1.corp.example"),
            rname: name("admin.corp.example"),
            serial: Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::testing::{Wanted, corp, learned_at, name, revision, soa};
    use super::*;
    use dns_proto::{Class, Message, Name, RData, Rcode, Record, RecordType, Ttl};
    use tadoru_core::Revision;

    /// A primary of `corp.example` on loopback that holds `dc1.corp.example` at `address`. It
    /// drops the first `drops` copies of each question, and a silent one answers nothing. It
    /// counts the questions and keeps the source address of the last one.
    pub(super) struct Primary {
        pub(super) socket: SocketAddr,
        pub(super) asked: Arc<AtomicUsize>,
        from: Arc<Mutex<Option<std::net::IpAddr>>>,
        /// The type of each question that came, and the size its OPT record offered, in order.
        offers: Arc<Mutex<Vec<Offered>>>,
    }

    /// The type of a question, and the size that the OPT record of its query offered.
    type Offered = (RecordType, Option<u16>);

    async fn primary_with(silent: bool, drops: usize, address: [u8; 4]) -> Primary {
        primary_through(silent, drops, address, u16::MAX).await
    }

    /// The same, behind a path that drops the reply to each query that offers more than `carries`
    /// bytes, as a path that drops fragments loses a large answer.
    async fn primary_through(
        silent: bool,
        drops: usize,
        address: [u8; 4],
        carries: u16,
    ) -> Primary {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let from = Arc::new(Mutex::new(None));
        let offers = Arc::new(Mutex::new(Vec::new()));
        let (counted, seen, offered) = (Arc::clone(&asked), Arc::clone(&from), Arc::clone(&offers));
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            let mut copies: HashMap<(Name<'static>, RecordType), usize> = HashMap::new();
            while let Ok((len, sender)) = socket.recv_from(&mut buffer).await {
                counted.fetch_add(1, Ordering::SeqCst);
                *seen.lock().unwrap() = Some(sender.ip());
                if silent {
                    continue;
                }
                let query = Message::parse(&buffer[..len]).unwrap();
                let question = query.questions[0].clone().into_owned();
                let size = query.edns.as_ref().map(|edns| edns.payload_size);
                offered.lock().unwrap().push((question.qtype, size));
                if size.is_some_and(|size| size > carries) {
                    continue;
                }
                let copy = copies
                    .entry((question.name.clone(), question.qtype))
                    .or_default();
                *copy += 1;
                if *copy <= drops {
                    continue;
                }
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.flags = reply.flags.with_authoritative(true);
                let ttl = Ttl::new(300).unwrap();
                let record =
                    |data: RData<'static>| Record::new(question.name.clone(), Class::IN, ttl, data);
                match (question.name.to_string().as_str(), question.qtype) {
                    ("corp.example.", RecordType::SOA) => {
                        reply.answers.push(record(RData::Soa(soa())));
                    }
                    ("corp.example.", RecordType::NS) => {
                        reply
                            .answers
                            .push(record(RData::Ns(name("dc1.corp.example"))));
                    }
                    ("dc1.corp.example.", RecordType::A) => {
                        reply.answers.push(record(RData::A(address.into())));
                    }
                    ("dc1.corp.example.", RecordType::AAAA) => {}
                    _ => reply.set_rcode(Rcode::REFUSED),
                }
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, sender).await;
            }
        });
        Primary {
            socket: local,
            asked,
            from,
            offers,
        }
    }

    pub(super) async fn primary(silent: bool) -> Primary {
        primary_with(silent, 0, [10, 0, 0, 53]).await
    }

    pub(super) fn client() -> resolver::UpstreamClient {
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200))
    }

    fn until() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(10)
    }

    /// A start over `dir`, in the order of the binary: the load, the publish, then the task, with
    /// `client_of`.
    fn started(
        dir: &Path,
        live: &Arc<settings::Live>,
        client_of: impl Fn(&settings::Snapshot) -> resolver::UpstreamClient + Send + 'static,
    ) -> (Arc<pipeline::LearnedStubs>, Arc<AtomicUsize>) {
        started_on(pipeline::DnsService::new(), dir, live, client_of)
    }

    /// The same, for `service`.
    fn started_on(
        service: pipeline::DnsService,
        dir: &Path,
        live: &Arc<settings::Live>,
        client_of: impl Fn(&settings::Snapshot) -> resolver::UpstreamClient + Send + 'static,
    ) -> (Arc<pipeline::LearnedStubs>, Arc<AtomicUsize>) {
        let (held, ended, _, _) = asking(service, dir, live, client_of);
        (held, ended)
    }

    /// The report of the tries that the task stores.
    pub(super) type Tries = Arc<arc_swap::ArcSwap<zone::StubTries>>;

    /// The same, with the sender of the asks and the report of the tries, as the binary gives them
    /// to the API.
    pub(super) fn asking(
        service: pipeline::DnsService,
        dir: &Path,
        live: &Arc<settings::Live>,
        client_of: impl Fn(&settings::Snapshot) -> resolver::UpstreamClient + Send + 'static,
    ) -> (
        Arc<pipeline::LearnedStubs>,
        Arc<AtomicUsize>,
        tokio::sync::mpsc::Sender<zone::RefreshAsk>,
        Tries,
    ) {
        let (sender, asks) = tokio::sync::mpsc::channel(ASKS);
        let tries = Tries::default();
        let held = Arc::new(pipeline::LearnedStubs::default());
        let start = Start::new(dir.to_path_buf(), Arc::clone(&held));
        let service = service.with_learned_stubs(Arc::clone(&held));
        let snapshot = settings::Snapshot::clone(&live.snapshot());
        live.publish_after(snapshot, |snapshot| {
            start.commit(&snapshot.stubs);
            service.reload_learned_stubs();
        });
        let ended = watch(
            service,
            live,
            &start,
            Asks::new(asks, Arc::clone(&tries)),
            client_of,
        );
        (held, ended, sender, tries)
    }

    /// Wait up to five seconds for `done`.
    pub(super) async fn until_done(done: impl Fn() -> bool) {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !done() && std::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A refresh learns the servers, the timers of the SOA of its primary, and its primaries.
    /// Where the first primary is silent, the next one is asked from the start, and the failure of
    /// each names it.
    #[tokio::test]
    async fn a_refresh_asks_the_next_primary_where_one_fails() {
        let silent = primary(true).await;
        let answering = primary(false).await;
        let primaries = [silent.socket, answering.socket];
        let (from, learned) = refresh(&client(), &name("corp.example"), &primaries, until())
            .await
            .expect("the second primary answers");
        assert_eq!(from, answering.socket, "the primary that taught it");
        assert!(silent.asked.load(Ordering::SeqCst) >= 1);
        assert!(learned.from_primaries(&primaries));
        let servers: Vec<_> = learned
            .servers()
            .servers()
            .iter()
            .map(|server| (server.name().clone(), server.addresses().to_vec()))
            .collect();
        assert_eq!(
            servers,
            [(
                name("dc1.corp.example"),
                vec![std::net::IpAddr::from([10, 0, 0, 53])]
            )]
        );
        let failed = refresh(&client(), &name("corp.example"), &[silent.socket], until())
            .await
            .expect_err("nobody answers");
        assert!(failed.contains(&silent.socket.to_string()), "{failed}");
    }

    /// A question that gets no reply is asked again, twice at most, before the primary is given up:
    /// a primary that drops the first two copies of each question still teaches the stub, and one
    /// that drops three does not.
    #[tokio::test]
    async fn a_question_with_no_reply_is_asked_again() {
        let dropping = primary_with(false, 2, [10, 0, 0, 53]).await;
        let (_, learned) = refresh(
            &client(),
            &name("corp.example"),
            &[dropping.socket],
            until(),
        )
        .await
        .expect("the third copy of each question gets its reply");
        assert_eq!(learned.servers().servers().len(), 1);
        let stubborn = primary_with(false, 3, [10, 0, 0, 53]).await;
        refresh(
            &client(),
            &name("corp.example"),
            &[stubborn.socket],
            until(),
        )
        .await
        .expect_err("three copies at most");
    }

    /// Behind a path that drops each answer to a query that offers more than 1232 bytes, the first
    /// try of each question offers 4096 and is lost, and the second offers 1232 and is answered:
    /// the tries of a question share one offer. The client keeps no memory of servers,
    /// so only the offer of the question can lower the second try. The next question starts at
    /// 4096 again. The control, a path that carries 4096, hears each question once at 4096.
    /// Break: an offer for each try, and every try offers 4096, is lost, and the refresh fails.
    #[tokio::test]
    async fn the_tries_of_a_question_share_one_offer() {
        let client = client().with_payload_size(4096);
        let fragile = primary_through(false, 0, [10, 0, 0, 53], 1232).await;
        let (_, learned) = refresh(&client, &name("corp.example"), &[fragile.socket], until())
            .await
            .expect("the second try of each question offers 1232");
        assert_eq!(learned.servers().servers().len(), 1);
        let questions = [
            RecordType::SOA,
            RecordType::NS,
            RecordType::A,
            RecordType::AAAA,
        ];
        let twice: Vec<_> = questions
            .iter()
            .flat_map(|qtype| [(*qtype, Some(4096)), (*qtype, Some(1232))])
            .collect();
        assert_eq!(*fragile.offers.lock().unwrap(), twice);

        let carrying = primary_through(false, 0, [10, 0, 0, 53], 4096).await;
        refresh(&client, &name("corp.example"), &[carrying.socket], until())
            .await
            .expect("a path that carries 4096");
        let once: Vec<_> = questions.iter().map(|qtype| (*qtype, Some(4096))).collect();
        assert_eq!(*carrying.offers.lock().unwrap(), once);
    }

    /// A primary on one port for UDP and TCP that refuses the OPT record, truncates the question
    /// without it, and never answers over TCP. Each try of a question then wants two datagrams
    /// and a stream. Answers the address and the queries that came over UDP and over TCP.
    async fn refusing_primary() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (socket, listener) = 'pair: {
            for _ in 0..20 {
                let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
                let port = socket.local_addr().unwrap().port();
                if let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                    break 'pair (socket, listener);
                }
            }
            panic!("no port was free for both UDP and TCP");
        };
        let address = socket.local_addr().unwrap();
        let (udp, tcp) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let counted = Arc::clone(&udp);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, sender)) = socket.recv_from(&mut buffer).await {
                counted.fetch_add(1, Ordering::SeqCst);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                match query.edns.is_some() {
                    true => {
                        reply.edns = None;
                        reply.set_rcode(Rcode::FORMERR);
                    }
                    false => reply.flags = reply.flags.with_truncated(true),
                }
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, sender).await;
            }
        });
        let counted = Arc::clone(&tcp);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });
        (address, udp, tcp)
    }

    /// The tries of one question to one primary share one allowance of three queries over each
    /// transport (RFC 9520 section 3.1). The first try spends two datagrams and a stream that never
    /// answers. The second has one datagram left: its refusal of the OPT record ends the question.
    /// With an allowance for each try, the primary received six datagrams and three streams.
    /// Found by review.
    #[tokio::test]
    async fn the_tries_of_a_question_share_one_allowance() {
        let (address, udp, tcp) = refusing_primary().await;
        let failed = refresh(&client(), &name("corp.example"), &[address], until()).await;
        assert!(failed.is_err(), "{failed:?}");
        assert_eq!(
            (udp.load(Ordering::SeqCst), tcp.load(Ordering::SeqCst)),
            (3, 1)
        );
    }

    /// The next refresh: at once with nothing learned, at the end of the refresh of the timers
    /// after a refresh, at once where the time of the refresh is past the clock, and the retry
    /// after a failure, the shortest one where nothing was learned. A failure later than the clock
    /// counts as one now, so a clock that moved back does not hold the retry off.
    #[test]
    fn the_next_refresh_follows_the_timers() {
        let noon = SystemTime::UNIX_EPOCH + Duration::from_secs(1_792_152_000);
        let held = learned_at(noon, &["192.0.2.53:53".parse().unwrap()]);
        let hour = Duration::from_secs(3600);
        let retry = Duration::from_secs(600);
        assert_eq!(next_refresh(None, None, noon), noon);
        assert_eq!(next_refresh(Some(&held), None, noon), noon + hour);
        assert_eq!(next_refresh(Some(&held), None, noon - hour), noon - hour);
        let failed = noon + 2 * hour;
        assert_eq!(
            next_refresh(Some(&held), Some(failed), failed),
            failed + retry
        );
        assert_eq!(
            next_refresh(None, Some(failed), failed),
            failed + zone::MIN_STUB_RETRY
        );
        assert_eq!(
            next_refresh(Some(&held), Some(noon + 30 * hour), noon + 2 * hour),
            noon + 2 * hour + retry
        );
    }

    /// A refresh settles only where the revision in force still holds the stub with the apex and
    /// the primaries it was asked for: a revision that changed them while it ran gets nothing, and
    /// the `stub.zone` there stays as it was.
    #[tokio::test]
    async fn a_refresh_settles_only_for_the_stub_as_it_is() {
        let ours: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let theirs: SocketAddr = "192.0.2.99:53".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let live = Arc::new(settings::Live::starting());
        live.publish(revision(1, &[("corp", "corp.example", &[ours], true)]));
        let held = pipeline::LearnedStubs::default();
        let service = pipeline::DnsService::new();
        let before = learned_at(SystemTime::now() - Duration::from_secs(3600), &[ours]);
        zone_store::learned_stubs::write(dir.path(), &corp(), &before).unwrap();
        let stale = Identity {
            apex: name("corp.example"),
            primaries: vec![theirs],
        };
        let kept = settle(
            dir.path(),
            &corp(),
            &stale,
            learned_at(SystemTime::now(), &[theirs]),
            &held,
            &service,
            &live,
        );
        assert_eq!(kept, Ok(false));
        assert!(
            held.get(&corp()).is_none(),
            "the servers of other primaries"
        );
        let apex = name("corp.example");
        let read = zone_store::learned_stubs::read(dir.path(), &corp(), &apex, &[ours]);
        assert_eq!(
            read.unwrap(),
            Some(before),
            "the overtaken refresh wrote its file"
        );
        let current = Identity {
            apex: apex.clone(),
            primaries: vec![ours],
        };
        let learned = learned_at(SystemTime::now(), &[ours]);
        let kept = settle(
            dir.path(),
            &corp(),
            &current,
            learned.clone(),
            &held,
            &service,
            &live,
        );
        assert_eq!(kept, Ok(true));
        assert_eq!(held.get(&corp()).as_deref(), Some(&learned));
        let read = zone_store::learned_stubs::read(dir.path(), &corp(), &apex, &[ours]);
        assert_eq!(read.unwrap(), Some(learned));
    }

    /// The task refreshes each stub of the revision in force that learns its servers, at once, with
    /// the client that `client_of` gives for the revision, and keeps what it learned in `stub.zone`
    /// and for the query path. A start refreshes at once even where its `stub.zone` is fresh. The
    /// client goes out from the source address it was given, and a new revision gets a new client.
    #[tokio::test]
    async fn the_task_refreshes_a_learned_stub_of_the_revision() {
        let answering = primary(false).await;
        let dir = tempfile::tempdir().unwrap();
        let primaries = [answering.socket];
        let fresh = learned_at(SystemTime::now(), &primaries);
        zone_store::learned_stubs::write(dir.path(), &corp(), &fresh).unwrap();
        let live = Arc::new(settings::Live::starting());
        live.publish(revision(1, &[("corp", "corp.example", &primaries, true)]));
        let built = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&built);
        let source: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        let (held, _) = started(dir.path(), &live, move |snapshot| {
            record.lock().unwrap().push(snapshot.revision);
            client().with_sources(&[source])
        });
        let dc1 = std::net::IpAddr::from([10, 0, 0, 53]);
        let learned_dc1 = || {
            held.get(&corp())
                .is_some_and(|stub| stub.servers().servers()[0].addresses() == [dc1])
        };
        until_done(learned_dc1).await;
        assert!(learned_dc1(), "the start waited");
        assert_eq!(*answering.from.lock().unwrap(), Some(source));
        let apex = name("corp.example");
        let read = zone_store::learned_stubs::read(dir.path(), &corp(), &apex, &primaries).unwrap();
        assert_eq!(read.as_ref(), held.get(&corp()).as_deref());
        live.publish(revision(2, &[("corp", "corp.example", &primaries, true)]));
        until_done(|| built.lock().unwrap().contains(&Revision::new(2))).await;
        assert_eq!(*built.lock().unwrap(), [1, 2], "a client per revision");
    }

    /// A refresh whose time ends before the timeout of its client cuts the wait of its first try,
    /// so its loss marks no primary, though it turns the offer of its question. A refresh with the
    /// time for a whole wait marks the primary. Break: give each
    /// try `uncut` whatever `until` leaves, and the cut refresh marks the primary.
    #[tokio::test]
    async fn a_refresh_whose_time_cuts_the_wait_marks_no_primary() {
        let fragile = primary_through(false, 0, [10, 0, 0, 53], 1232).await;
        let marks = Arc::new(resolver::PayloadMarks::default());
        let client = client()
            .with_payload_size(4096)
            .with_payload_marks(Arc::clone(&marks));
        let apex = name("corp.example");
        let short = tokio::time::Instant::now() + Duration::from_millis(100);
        refresh(&client, &apex, &[fragile.socket], short)
            .await
            .expect_err("the time ends in the first wait");
        until_done(|| !fragile.offers.lock().unwrap().is_empty()).await;
        assert_eq!(
            *fragile.offers.lock().unwrap(),
            [(RecordType::SOA, Some(4096))]
        );
        assert!(!marks.smaller(fragile.socket, std::time::Instant::now()));
        refresh(&client, &apex, &[fragile.socket], until())
            .await
            .expect("a whole refresh learns");
        assert!(marks.smaller(fragile.socket, std::time::Instant::now()));
    }

    /// The client of the task reads and writes the servers that lost a large datagram that the
    /// service keeps. Behind a path that drops each answer to a query that offers more
    /// than 1232, the first try of the SOA is lost at 4096 and marks the primary, and every later
    /// question of the refresh offers 1232 at once. The mark is in the table of the service.
    /// Break: build the client of the task without the table, and each question is lost at 4096
    /// first.
    #[tokio::test]
    async fn the_task_marks_a_primary_in_the_table_of_the_service() {
        let fragile = primary_through(false, 0, [10, 0, 0, 53], 1232).await;
        let dir = tempfile::tempdir().unwrap();
        let primaries = [fragile.socket];
        let live = Arc::new(settings::Live::starting());
        live.publish(revision(1, &[("corp", "corp.example", &primaries, true)]));
        // The table follows the size of the forwarding client, and the binary builds it and the
        // client of the refresh from one setting.
        let service = pipeline::DnsService::new();
        let mut settings = service.settings();
        settings.forwarding.resolution = resolver::Resolution::new(
            resolver::UpstreamClient::new().with_payload_size(4096),
            resolver::RetryPolicy::default(),
        );
        service.reload(tadoru_core::Revision::new(1), settings);
        let marks = service.payload_marks();
        let (held, _) = started_on(service, dir.path(), &live, |_| {
            client().with_payload_size(4096)
        });
        until_done(|| held.get(&corp()).is_some()).await;
        assert!(held.get(&corp()).is_some(), "the refresh learned nothing");
        assert!(marks.smaller(fragile.socket, std::time::Instant::now()));
        assert_eq!(
            *fragile.offers.lock().unwrap(),
            [
                (RecordType::SOA, Some(4096)),
                (RecordType::SOA, Some(1232)),
                (RecordType::NS, Some(1232)),
                (RecordType::A, Some(1232)),
                (RecordType::AAAA, Some(1232)),
            ]
        );
    }

    /// A stub survives a restart without its primary: the start serves the servers of its
    /// `stub.zone`, and a failed refresh keeps them, which the test reads after the refresh ended.
    /// A file past its expire stays expired.
    #[tokio::test]
    async fn a_start_keeps_the_servers_of_its_own_file() {
        let silent = primary(true).await;
        let primaries = [silent.socket];
        for refreshed in [
            SystemTime::now(),
            SystemTime::now() - Duration::from_secs(2 * 86_400),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let file = learned_at(refreshed, &primaries);
            zone_store::learned_stubs::write(dir.path(), &corp(), &file).unwrap();
            let live = Arc::new(settings::Live::starting());
            live.publish(revision(1, &[("corp", "corp.example", &primaries, true)]));
            let (held, ended) = started(dir.path(), &live, |_| client());
            let loaded = held.get(&corp()).expect("the start loaded the file");
            until_done(|| ended.load(Ordering::SeqCst) >= 1).await;
            assert!(ended.load(Ordering::SeqCst) >= 1, "the refresh did not end");
            assert_eq!(
                held.get(&corp()),
                Some(loaded),
                "the failed refresh kept the servers"
            );
        }
    }

    /// A start loads a `stub.zone` only for the primaries that wrote it. A file of other primaries
    /// is not loaded, and is deleted, and the file of a zone that is no learned stub of the
    /// revision goes too.
    #[test]
    fn a_start_loads_only_the_file_of_its_primaries() {
        let primaries: [SocketAddr; 1] = ["192.0.2.53:53".parse().unwrap()];
        let dir = tempfile::tempdir().unwrap();
        let other: SocketAddr = "192.0.2.99:53".parse().unwrap();
        let gone = zone::ZoneId::new("gone").unwrap();
        let snapshot = revision(1, &[("corp", "corp.example", &primaries, true)]);
        let own = learned_at(SystemTime::now(), &primaries);
        zone_store::learned_stubs::write(dir.path(), &corp(), &own).unwrap();
        let held = pipeline::LearnedStubs::default();
        load(dir.path(), &snapshot.stubs, &held);
        assert!(
            held.get(&corp()).is_some(),
            "the file of its primaries did not load"
        );
        let theirs = learned_at(SystemTime::now(), &[other]);
        zone_store::learned_stubs::write(dir.path(), &corp(), &theirs).unwrap();
        let left = learned_at(SystemTime::now(), &primaries);
        zone_store::learned_stubs::write(dir.path(), &gone, &left).unwrap();
        let held = pipeline::LearnedStubs::default();
        load(dir.path(), &snapshot.stubs, &held);
        assert!(
            held.get(&corp()).is_none(),
            "the file of other primaries loaded"
        );
        assert!(!zone_store::learned_stubs::path(dir.path(), &corp()).exists());
        assert!(!zone_store::learned_stubs::path(dir.path(), &gone).exists());
    }

    /// Each commit of the start loads the files for its revision. A stub whose file an earlier
    /// commit loaded, and whose primaries the next revision changed, forgets its servers, and the
    /// task takes over with the stubs of the last commit, after which a commit loads nothing.
    #[test]
    fn each_commit_of_the_start_loads_its_revision() {
        let ours: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let theirs: SocketAddr = "192.0.2.99:53".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let held = Arc::new(pipeline::LearnedStubs::default());
        let start = Start::new(dir.path().to_path_buf(), Arc::clone(&held));
        let file = learned_at(SystemTime::now(), &[ours]);
        zone_store::learned_stubs::write(dir.path(), &corp(), &file).unwrap();
        start.commit(&revision(1, &[("corp", "corp.example", &[ours], true)]).stubs);
        assert!(
            held.get(&corp()).is_some(),
            "the first commit loaded nothing"
        );
        let moved = revision(2, &[("corp", "corp.example", &[theirs], true)]);
        start.commit(&moved.stubs);
        assert!(
            held.get(&corp()).is_none(),
            "the servers of other primaries"
        );
        let known = start.take();
        assert_eq!(known, learning_in(&moved.stubs));
        zone_store::learned_stubs::write(dir.path(), &corp(), &file).unwrap();
        start.commit(&revision(3, &[("corp", "corp.example", &[ours], true)]).stubs);
        assert!(
            held.get(&corp()).is_none(),
            "a commit after the take loaded"
        );
    }

    /// The task sleeps on work that it can start. With [`AT_ONCE`] refreshes under way, a fifth
    /// stub that is due waits for one of them to end, and a stub whose old file did not go waits
    /// for the retry of the delete.
    #[tokio::test]
    async fn the_task_sleeps_on_work_that_it_can_start() {
        let held = pipeline::LearnedStubs::default();
        let now = SystemTime::now();
        let id = |at: usize| zone::ZoneId::new(&format!("stub{at}")).unwrap();
        let followed = |at: usize| Followed {
            identity: Identity {
                apex: name(&format!("stub{at}.example")),
                primaries: vec!["192.0.2.53:53".parse().unwrap()],
            },
            failed_at: None,
            asked: false,
            started: None,
            marked: false,
            last_try: None,
        };
        let mut stalled = Task::default();
        for at in 0..=AT_ONCE {
            stalled.followed.insert(id(at), followed(at));
        }
        for at in 0..AT_ONCE {
            let handle = stalled.running.spawn(std::future::pending::<Refreshed>());
            stalled
                .in_flight
                .insert(handle.id(), (id(at), followed(at).identity));
        }
        assert_eq!(stalled.sleep(&held, now), LONGEST_SLEEP);
        let mut changed = Task::default();
        changed.followed.insert(id(0), followed(0));
        changed.removals.insert(id(0));
        assert_eq!(changed.sleep(&held, now), REMOVAL_RETRY);
        changed.followed.insert(id(1), followed(1));
        assert_eq!(
            changed.sleep(&held, now),
            Duration::ZERO,
            "a stub that can start"
        );
    }

    /// The task follows on from the last commit of the start: a revision that lands before its
    /// first turn, and that changes the primaries of a stub, makes it forget the servers that the
    /// start loaded, although its new primaries never answer.
    #[tokio::test]
    async fn the_task_follows_on_from_the_last_commit_of_the_start() {
        let silent = primary(true).await;
        let ours: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = learned_at(SystemTime::now(), &[ours]);
        zone_store::learned_stubs::write(dir.path(), &corp(), &file).unwrap();
        let held = Arc::new(pipeline::LearnedStubs::default());
        let start = Start::new(dir.path().to_path_buf(), Arc::clone(&held));
        let service = pipeline::DnsService::new().with_learned_stubs(Arc::clone(&held));
        let live = Arc::new(settings::Live::starting());
        live.publish_after(
            revision(1, &[("corp", "corp.example", &[ours], true)]),
            |s| {
                start.commit(&s.stubs);
                service.reload_learned_stubs();
            },
        );
        assert!(held.get(&corp()).is_some());
        let primaries = [silent.socket];
        live.publish(revision(2, &[("corp", "corp.example", &primaries, true)]));
        let (_, asks) = tokio::sync::mpsc::channel(ASKS);
        let ended = watch(
            service,
            &live,
            &start,
            Asks::new(asks, Arc::default()),
            |_| client(),
        );
        until_done(|| ended.load(Ordering::SeqCst) >= 1).await;
        assert!(held.get(&corp()).is_none(), "the start's servers stayed");
        assert!(!zone_store::learned_stubs::path(dir.path(), &corp()).exists());
    }

    /// The task ends when the last `Live` goes, because it holds `Live` weakly. The count that
    /// `watch` gives is shared with the task, so it is the only holder once the task has ended.
    /// Control: while `Live` stays, the task runs. Break: hold `Live` strongly in `watch`, and the
    /// task owns the sender of its own wake signal and never ends.
    #[tokio::test]
    async fn the_task_ends_when_the_last_live_goes() {
        let dir = tempfile::tempdir().unwrap();
        let live = Arc::new(settings::Live::starting());
        let (_held, ended) = started(dir.path(), &live, |_| client());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            Arc::strong_count(&ended),
            2,
            "the task stopped with Live held"
        );
        live.publish(revision(2, &[]));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            Arc::strong_count(&ended),
            2,
            "the task stopped on a revision"
        );
        drop(live);
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(&ended) > 1 && std::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            Arc::strong_count(&ended),
            1,
            "the task outlived the last Live"
        );
    }

    /// A stub that leaves the revision, whose primaries change, or whose apex changes, loses its
    /// `stub.zone` and its servers on the query path.
    #[tokio::test]
    async fn a_stub_that_changes_forgets_its_servers() {
        let answering = primary(false).await;
        let silent = primary(true).await;
        let ours = [answering.socket];
        let theirs = [silent.socket];
        let nexts: [&[Wanted<'_>]; 3] = [
            &[],
            &[("corp", "corp.example", &theirs, true)],
            &[("corp", "lab.example", &ours, true)],
        ];
        for next in nexts {
            let dir = tempfile::tempdir().unwrap();
            let live = Arc::new(settings::Live::starting());
            live.publish(revision(1, &[("corp", "corp.example", &ours, true)]));
            let (held, _) = started(dir.path(), &live, |_| client());
            until_done(|| held.get(&corp()).is_some()).await;
            let file = zone_store::learned_stubs::path(dir.path(), &corp());
            assert!(file.exists());
            let first = held.get(&corp());
            live.publish(revision(2, next));
            until_done(|| held.get(&corp()) != first).await;
            assert_ne!(held.get(&corp()), first, "{next:?}");
            match next.first() {
                Some((_, apex, _, _)) if *apex == "lab.example" => {}
                _ => assert!(!file.exists(), "{next:?}"),
            }
        }
    }

    /// A stub turned off keeps its `stub.zone` and its servers, and is not refreshed. Turned on
    /// again, it is refreshed at once, and holds its servers meanwhile.
    #[tokio::test]
    async fn a_stub_turned_off_keeps_its_servers() {
        let answering = primary(false).await;
        let ours = [answering.socket];
        let dir = tempfile::tempdir().unwrap();
        let live = Arc::new(settings::Live::starting());
        live.publish(revision(1, &[("corp", "corp.example", &ours, true)]));
        let (held, ended) = started(dir.path(), &live, |_| client());
        until_done(|| held.get(&corp()).is_some()).await;
        let learned = held.get(&corp()).expect("the servers");
        live.publish(revision(2, &[("corp", "corp.example", &ours, false)]));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(held.get(&corp()), Some(Arc::clone(&learned)));
        assert!(zone_store::learned_stubs::path(dir.path(), &corp()).exists());
        let asked = answering.asked.load(Ordering::SeqCst);
        let before = ended.load(Ordering::SeqCst);
        live.publish(revision(3, &[("corp", "corp.example", &ours, true)]));
        until_done(|| ended.load(Ordering::SeqCst) > before).await;
        assert!(
            answering.asked.load(Ordering::SeqCst) > asked,
            "on again refreshes at once"
        );
        assert!(held.get(&corp()).is_some());
    }

    /// A `stub.zone` that cannot be deleted keeps the servers, and the delete is tried again at the
    /// next turn of the task, which then forgets them.
    #[tokio::test]
    async fn a_delete_that_fails_is_tried_again() {
        let answering = primary(false).await;
        let ours = [answering.socket];
        let dir = tempfile::tempdir().unwrap();
        let live = Arc::new(settings::Live::starting());
        live.publish(revision(1, &[("corp", "corp.example", &ours, true)]));
        let (held, _) = started(dir.path(), &live, |_| client());
        until_done(|| held.get(&corp()).is_some()).await;
        // A directory in the place of the file, with something in it, which no delete of a file
        // takes.
        let file = zone_store::learned_stubs::path(dir.path(), &corp());
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir_all(file.join("held")).unwrap();
        live.publish(revision(2, &[]));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            held.get(&corp()).is_some(),
            "the servers went before the file"
        );
        std::fs::remove_dir_all(&file).unwrap();
        live.publish(revision(3, &[]));
        until_done(|| held.get(&corp()).is_none()).await;
        assert!(
            held.get(&corp()).is_none(),
            "the delete was not tried again"
        );
    }

    /// A stub added while refreshes of others stall is refreshed at once, because a revision wakes
    /// the task, which starts each stub that is due beside those under way.
    #[tokio::test]
    async fn a_new_stub_does_not_wait_behind_stalled_refreshes() {
        let silent = primary(true).await;
        let answering = primary(false).await;
        let (stalled, ours) = ([silent.socket], [answering.socket]);
        let dir = tempfile::tempdir().unwrap();
        let live = Arc::new(settings::Live::starting());
        let both: [Wanted<'_>; 2] = [
            ("a", "a.example", &stalled, true),
            ("b", "b.example", &stalled, true),
        ];
        live.publish(revision(1, &both));
        let (held, ended) = started(dir.path(), &live, |_| client());
        until_done(|| silent.asked.load(Ordering::SeqCst) >= 2).await;
        let mut three = both.to_vec();
        three.push(("corp", "corp.example", &ours, true));
        live.publish(revision(2, &three));
        until_done(|| held.get(&corp()).is_some()).await;
        assert!(held.get(&corp()).is_some());
        assert_eq!(
            ended.load(Ordering::SeqCst),
            1,
            "the new stub waited for the others"
        );
    }
}

#[cfg(test)]
mod ask_tests;
