//! The admission of the DNS client and the channel to the task of the binary that asks
//! (`11-console-parity/03-dns-client.md`, "Admission, time and size", ADR-338 point 3).
//!
//! One query runs at a time, and 60 run in any 60 seconds, for the whole server: every account,
//! every token and every listener of the API shares one [`DnsClientControl`], whose clones share
//! one permit and one window. The steps, in order:
//!
//! 1. The handler checks the body ([`super::DnsClientQuery::check`]). A refusal charges nothing.
//! 2. It takes the permit, or answers [`NotAsked::Busy`] and charges nothing.
//! 3. It looks at the window, or answers [`NotAsked::Rate`] with the wait, and the permit goes
//!    back at once.
//! 4. It sends the request and the permit to the task, as a [`DnsClientAsk`], and waits
//!    [`DnsClientControl::ACCEPT_WAIT`] for the task to decide. The ask and the handler share the
//!    permit in a claim: where the handler stops waiting first, it takes the permit and drops it,
//!    and the task finds the ask [`Expired`].
//! 5. The task runs the rule of the target on the addresses of the request. Where none passes, it
//!    calls [`DnsClientAsk::refuse`], and nothing is charged.
//! 6. Otherwise it calls [`DnsClientAsk::accept`], which charges the window and sets the deadline,
//!    [`DnsClientControl::QUERY_TIME`] after that moment. The handler then waits for the reply
//!    until the deadline and [`DnsClientControl::WAIT_PAST`] more.
//!
//! Only the holder of the one permit reads or charges the window, so no other query charges it
//! between the look and the charge. A charge consumes the [`Admitted`] of the ask, so a refused
//! ask cannot have been charged, and an accepted one always is.

use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tadoru_core::destination::Refusal;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::time::Instant;

use super::{DnsClientRequest, Unconverted};

/// The API's end of the channel to the task of the binary that asks a server.
///
/// Cheap to clone, and every clone shares the one permit and the one window, so each listener
/// holds a clone of the one control that the binary makes.
#[derive(Debug, Clone)]
pub struct DnsClientControl {
    asks: mpsc::Sender<DnsClientAsk>,
    admission: Arc<Admission>,
}

/// The one permit and the one window of the server.
#[derive(Debug)]
struct Admission {
    running: Arc<Semaphore>,
    window: Mutex<Window>,
}

impl Admission {
    /// The window. It is read and written only by the holder of the one permit, and nothing panics
    /// while the lock is held, so a poisoned lock still holds a whole window.
    fn window(&self) -> MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The moments of the queries that the task accepted in the last
/// [`DnsClientControl::SPAN`], oldest first. It slides with each query: no minute of the clock
/// empties it.
#[derive(Debug, Default)]
struct Window {
    charged: VecDeque<Instant>,
}

impl Window {
    /// Forget each charge that is [`DnsClientControl::SPAN`] old or older at `now`.
    fn prune(&mut self, now: Instant) {
        while let Some(&at) = self.charged.front() {
            if now < at + DnsClientControl::SPAN {
                break;
            }
            self.charged.pop_front();
        }
    }

    /// Whether a query can be charged at `now`, or the wait until the oldest charge frees its
    /// place.
    fn room(&mut self, now: Instant) -> Result<(), Duration> {
        self.prune(now);
        match self.charged.front() {
            Some(&oldest) if self.charged.len() >= DnsClientControl::PLACES => {
                Err(oldest + DnsClientControl::SPAN - now)
            }
            _ => Ok(()),
        }
    }

    /// Charge a query at `now`. Only an [`Admitted`] does it, after a look that found room under
    /// the same permit, and the clock only moves on, so the window is never full here. Were it
    /// full, the oldest charge goes first, so the window never holds more than its places.
    fn charge(&mut self, now: Instant) {
        self.prune(now);
        if self.charged.len() >= DnsClientControl::PLACES {
            self.charged.pop_front();
        }
        self.charged.push_back(now);
    }
}

/// The one permit, taken for a request whose window had room, and not yet charged. Only the
/// control makes one, and [`DnsClientAsk::accept`] alone charges it.
#[derive(Debug)]
pub struct Admitted {
    permit: OwnedSemaphorePermit,
    admission: Arc<Admission>,
}

/// The one permit of a query that the task accepted and charged. The handler and the cleanup task
/// of the query share it in an `Arc`, and it goes back when the later of the two drops it
/// (`11-console-parity/03-dns-client.md`, "The path of the permit").
#[derive(Debug)]
pub struct Charged {
    _permit: OwnedSemaphorePermit,
}

/// Who asked: the account name, or `token:` and the identifier of the token, 64 octets at most,
/// for the log line of the task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsClientActor(String);

impl DnsClientActor {
    /// The most octets of an actor.
    pub const MOST: usize = 64;

    /// The actor of a session of the account `name`.
    #[must_use]
    pub fn account(name: &str) -> Self {
        Self(cut(name))
    }

    /// The actor of the API token `id`, as `token:<id>`.
    #[must_use]
    pub fn token(id: &str) -> Self {
        Self(cut(&format!("token:{id}")))
    }

    /// The actor as the log line writes it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `text` within [`DnsClientActor::MOST`] octets, cut at the boundary of a character.
fn cut(text: &str) -> String {
    let mut end = text.len().min(DnsClientActor::MOST);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// An address of the request that the rule of the target refuses, with the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedAddress {
    pub address: IpAddr,
    pub refusal: Refusal,
}

impl fmt::Display for RefusedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.address, self.refusal)
    }
}

/// One request, for the task of the binary. The task decides it with [`DnsClientAsk::refuse`] or
/// [`DnsClientAsk::accept`]. Dropping it charges nothing, and the handler frees the permit.
#[derive(Debug)]
pub struct DnsClientAsk {
    request: DnsClientRequest,
    actor: DnsClientActor,
    claim: Arc<Claim>,
    decided: oneshot::Sender<Decided>,
    answer: oneshot::Sender<Asked>,
}

/// The permit of an ask that is not decided yet, which the ask and its handler share. The task
/// takes it to decide, and the handler takes it when it stops waiting for the decision. Whoever
/// takes it first owns it, so the task cannot accept a query that the handler answered
/// `NotAccepted`, and a task that never reads its asks holds no permit past the wait of the
/// handler (reviews CC-A-002 and CC-A-003). The claim also holds the end of that wait, which
/// `accept` reads under the lock, so an ask that is overdue is never charged, even where the
/// handler has not yet run its own timer (review CC-C-001, Zeus decision 585).
#[derive(Debug)]
struct Claim {
    held: Mutex<Option<Admitted>>,
    accept_by: Instant,
}

impl Claim {
    fn new(admitted: Admitted, accept_by: Instant) -> Self {
        Self {
            held: Mutex::new(Some(admitted)),
            accept_by,
        }
    }

    /// The permit, if nobody took it. Nothing panics while the lock is held, so a poisoned lock
    /// still holds a whole value.
    fn lock(&self) -> MutexGuard<'_, Option<Admitted>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The handler's hold on the claim. When the handler stops waiting for the decision, or its future
/// goes away, it takes a permit that the task did not take, and drops it.
struct Release(Arc<Claim>);

impl Release {
    /// The end of the wait for a decision: `NotAccepted`, with the permit dropped, where no task
    /// took it. Otherwise the decision, which the task sends while it holds the claim, so it is in
    /// the channel by now, or `Failed` where the task went away first.
    fn expire(&self, decision: &mut oneshot::Receiver<Decided>) -> Result<Decided, NotAsked> {
        let mut held = self.0.lock();
        match held.take() {
            Some(admitted) => {
                drop(held);
                drop(admitted);
                Err(NotAsked::NotAccepted)
            }
            None => {
                drop(held);
                decision.try_recv().map_err(|_| NotAsked::Failed)
            }
        }
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        let left = self.0.lock().take();
        drop(left);
    }
}

/// What the task decided, for the handler.
#[derive(Debug)]
enum Decided {
    Refused(Vec<RefusedAddress>),
    Accepted {
        deadline: Instant,
    },
    /// The task came to the ask after the end of the wait, before the handler took the claim.
    Expired,
}

/// The reply of an accepted query, with the handler's share of the permit.
#[derive(Debug)]
struct Asked {
    reply: Unconverted,
    permit: Arc<Charged>,
}

/// An ask whose handler stopped waiting for the decision before the task came to it, at the end of
/// [`DnsClientControl::ACCEPT_WAIT`] or because it went away. Nothing is charged, and the handler
/// freed the permit.
#[derive(Debug)]
pub struct Expired {
    pub request: DnsClientRequest,
    pub actor: DnsClientActor,
}

/// A query that the task accepted: the request, the deadline, the cleanup task's share of the
/// permit, and the way back to the handler.
#[derive(Debug)]
pub struct Accepted {
    pub request: DnsClientRequest,
    pub actor: DnsClientActor,
    /// The one deadline of the query, [`DnsClientControl::QUERY_TIME`] after the acceptance.
    pub deadline: Instant,
    /// The share that the cleanup task keeps until no socket of the query is open.
    pub permit: Arc<Charged>,
    pub reply: Reply,
}

/// The way back to the handler, with the handler's share of the permit.
#[derive(Debug)]
pub struct Reply {
    answer: oneshot::Sender<Asked>,
    permit: Arc<Charged>,
}

impl Reply {
    /// Send `reply` with the handler's share of the permit. Where the handler is gone, the share
    /// drops here.
    pub fn send(self, reply: Unconverted) {
        // A handler that is gone is no failure of the query: the task still writes its line.
        let _ = self.answer.send(Asked {
            reply,
            permit: self.permit,
        });
    }
}

impl DnsClientAsk {
    /// The request.
    #[must_use]
    pub fn request(&self) -> &DnsClientRequest {
        &self.request
    }

    /// Who asked.
    #[must_use]
    pub fn actor(&self) -> &DnsClientActor {
        &self.actor
    }

    /// Step 5: the rule of the target refused every address of the request. Nothing is charged,
    /// and the permit is free again before the handler hears of it. Where the handler stopped
    /// waiting, it freed the permit itself.
    pub fn refuse(self, addresses: Vec<RefusedAddress>) {
        let Self { claim, decided, .. } = self;
        let mut held = claim.lock();
        if let Some(admitted) = held.take() {
            drop(admitted);
            // Sent while the claim is held, so a handler that finds it taken finds this too.
            let _ = decided.send(Decided::Refused(addresses));
        }
    }

    /// Step 6: accept the query. It charges the window and sets the deadline, now and
    /// [`DnsClientControl::QUERY_TIME`]. An ask whose handler stopped waiting for the decision, or
    /// that comes after [`DnsClientControl::ACCEPT_WAIT`] has passed, is [`Expired`]: it charges
    /// nothing, and the permit goes back.
    pub fn accept(self) -> Result<Accepted, Expired> {
        let Self {
            request,
            actor,
            claim,
            decided,
            answer,
        } = self;
        let mut held = claim.lock();
        let Some(admitted) = held.take() else {
            return Err(Expired { request, actor });
        };
        let now = Instant::now();
        if now >= claim.accept_by {
            drop(admitted);
            // Sent while the claim is held, as every decision is.
            let _ = decided.send(Decided::Expired);
            return Err(Expired { request, actor });
        }
        let Admitted { permit, admission } = admitted;
        admission.window().charge(now);
        let permit = Arc::new(Charged { _permit: permit });
        let deadline = now + DnsClientControl::QUERY_TIME;
        // Sent while the claim is held, so a handler that finds it taken finds this too. A handler
        // that went away after the decision leaves the query charged: the task accepted it.
        let _ = decided.send(Decided::Accepted { deadline });
        drop(held);
        Ok(Accepted {
            request,
            actor,
            deadline,
            permit: Arc::clone(&permit),
            reply: Reply { answer, permit },
        })
    }
}

/// What the task answered.
#[derive(Debug)]
pub enum Answered {
    /// The rule of the target refused every address of the request: `422 target-refused`.
    Refused(Vec<RefusedAddress>),
    /// The task asked. The handler converts `reply` by `deadline`, under its share of the permit
    /// ([`Unconverted::convert`]).
    Asked {
        reply: Unconverted,
        permit: Arc<Charged>,
        deadline: Instant,
    },
}

/// Why a request got no answer of the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAsked {
    /// Another query holds the one permit: `429 dns-client-busy`.
    Busy,
    /// The window holds 60 queries of the last 60 seconds: `429 dns-client-rate`. `wait` is the
    /// time until its oldest charge frees a place.
    Rate { wait: Duration },
    /// Nothing receives the asks: the task that answers them has stopped.
    Gone,
    /// The task dropped the ask or the reply, as a panic does.
    Failed,
    /// The task did not decide within [`DnsClientControl::ACCEPT_WAIT`].
    NotAccepted,
    /// The task did not answer by the deadline and [`DnsClientControl::WAIT_PAST`] more.
    Late,
}

impl NotAsked {
    /// The seconds of `Retry-After`: 1 for a busy server, and the wait of the window rounded up, 1
    /// at least, for the rate. `None` for the others, which no wait mends.
    #[must_use]
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Busy => Some(1),
            Self::Rate { wait } => {
                Some((wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1))
            }
            Self::Gone | Self::Failed | Self::NotAccepted | Self::Late => None,
        }
    }
}

impl DnsClientControl {
    /// The queries that a window takes.
    pub const PLACES: usize = 60;
    /// How long a query holds its place in the window.
    pub const SPAN: Duration = Duration::from_secs(60);
    /// How long the handler waits for the task to decide.
    pub const ACCEPT_WAIT: Duration = Duration::from_secs(1);
    /// The time of a query, from its acceptance to its deadline.
    pub const QUERY_TIME: Duration = Duration::from_secs(15);
    /// How long the handler waits past the deadline for the reply.
    pub const WAIT_PAST: Duration = Duration::from_secs(1);

    /// The API's end and the task's end of a new channel.
    #[must_use]
    pub fn channel() -> (Self, mpsc::Receiver<DnsClientAsk>) {
        // Room for one ask, which is all the one permit lets in at once.
        let (asks, received) = mpsc::channel(1);
        let control = Self {
            asks,
            admission: Arc::new(Admission {
                running: Arc::new(Semaphore::new(1)),
                window: Mutex::new(Window {
                    charged: VecDeque::with_capacity(Self::PLACES),
                }),
            }),
        };
        (control, received)
    }

    /// Steps 2 and 3: the permit, and a look at the window under it.
    fn admit(&self) -> Result<Admitted, NotAsked> {
        let permit = Arc::clone(&self.admission.running)
            .try_acquire_owned()
            .map_err(|_| NotAsked::Busy)?;
        self.admission
            .window()
            .room(Instant::now())
            .map_err(|wait| NotAsked::Rate { wait })?;
        Ok(Admitted {
            permit,
            admission: Arc::clone(&self.admission),
        })
    }

    /// Ask the task for `request`, as steps 2 to 6 say, and wait for its answer.
    pub async fn ask(
        &self,
        request: DnsClientRequest,
        actor: DnsClientActor,
    ) -> Result<Answered, NotAsked> {
        let accept_by = Instant::now() + Self::ACCEPT_WAIT;
        let claim = Arc::new(Claim::new(self.admit()?, accept_by));
        let release = Release(Arc::clone(&claim));
        let (decided, mut decision) = oneshot::channel();
        let (answer, reply) = oneshot::channel();
        let asked = DnsClientAsk {
            request,
            actor,
            claim,
            decided,
            answer,
        };
        let waited = tokio::time::timeout_at(accept_by, async {
            // A task that reads its asks leaves room in the channel, so this does not wait. A task
            // that has stalled leaves an old ask there, and the wait ends at `accept_by`.
            self.asks.send(asked).await.map_err(|_| NotAsked::Gone)?;
            (&mut decision).await.map_err(|_| NotAsked::Failed)
        })
        .await;
        let decided = match waited {
            Ok(decided) => decided?,
            Err(_) => release.expire(&mut decision)?,
        };
        let deadline = match decided {
            Decided::Refused(addresses) => return Ok(Answered::Refused(addresses)),
            Decided::Expired => return Err(NotAsked::NotAccepted),
            Decided::Accepted { deadline } => deadline,
        };
        match tokio::time::timeout_at(deadline + Self::WAIT_PAST, reply).await {
            Ok(Ok(Asked { reply, permit })) => Ok(Answered::Asked {
                reply,
                permit,
                deadline,
            }),
            Ok(Err(_)) => Err(NotAsked::Failed),
            Err(_) => Err(NotAsked::Late),
        }
    }

    /// How many queries may start now: one, or none while a query holds the permit.
    #[cfg(test)]
    fn free(&self) -> usize {
        self.admission.running.available_permits()
    }

    /// How many queries the window holds at `now`.
    #[cfg(test)]
    fn charged(&self, now: Instant) -> usize {
        let mut window = self.admission.window();
        window.prune(now);
        window.charged.len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
