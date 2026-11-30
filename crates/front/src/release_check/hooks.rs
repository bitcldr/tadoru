//! The hooks of the update check that its tests set: a lookup fixture that records each lookup and
//! each socket in place of the network of this machine, a script of the results of the checks, a
//! probe of the deadlines that the task arms, and a pause at a point of a check.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use tadoru_core::{Release, ReleaseFlags};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::testing::*;
use crate::release_check::feed::Net;
use crate::release_check::{Failure, Reason};

/// The seconds since the Unix epoch of a wall clock that a test sets, which `Wall::Set` reads.
pub type SetWall = Arc<AtomicU64>;

/// The bits of each draw of the time of a check, which a test fixes for `Draws::Fixed`.
pub type FixedDraw = u64;

/// The lookups and the sockets of a check, from a table of the test, each one recorded.
pub struct Lookups {
    table: HashMap<String, Vec<IpAddr>>,
    /// The hosts whose lookup never answers.
    stalls: Vec<String>,
    /// The addresses whose socket is refused at once, with no IO, as by a host that is down.
    refusing: Vec<IpAddr>,
    /// The addresses whose socket never opens and never fails.
    hanging: Vec<IpAddr>,
    asked: Mutex<Vec<String>>,
    opened: Mutex<Vec<SocketAddr>>,
    /// Told when a lookup reached its stall.
    stalled: tokio::sync::Notify,
    /// The count of sockets asked for, for a test that waits for one.
    count: tokio::sync::watch::Sender<usize>,
    /// Where a lookup runs on the blocking pool and waits there for the test.
    held: Option<Held>,
    /// A pause after each socket opens, at [`Point::Opened`].
    pause: Option<Arc<Pause>>,
}

/// A lookup that runs on the blocking pool, as the one of the system does, and waits there until
/// the test opens its gate. No cancel stops it there.
struct Held {
    started: Arc<tokio::sync::Notify>,
    gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
    /// The lookup ran to its end on the blocking pool.
    finished: Arc<std::sync::atomic::AtomicBool>,
    /// The check read the result of the lookup.
    read: std::sync::atomic::AtomicBool,
}

impl Default for Lookups {
    fn default() -> Self {
        Self {
            table: HashMap::new(),
            stalls: Vec::new(),
            refusing: Vec::new(),
            hanging: Vec::new(),
            asked: Mutex::default(),
            opened: Mutex::default(),
            stalled: tokio::sync::Notify::new(),
            count: tokio::sync::watch::Sender::new(0),
            held: None,
            pause: None,
        }
    }
}

impl Lookups {
    /// A fixture where each host of `table` has its addresses, in the order of the table.
    pub fn new(table: &[(&str, IpAddr)]) -> Arc<Self> {
        Arc::new(Self::with(table))
    }

    fn with(table: &[(&str, IpAddr)]) -> Self {
        let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (host, address) in table {
            map.entry(String::from(*host)).or_default().push(*address);
        }
        Self {
            table: map,
            ..Self::default()
        }
    }

    /// A fixture where `host` has no address at all.
    pub fn empty_for(host: &str) -> Arc<Self> {
        let mut fixture = Self::default();
        fixture.table.insert(String::from(host), Vec::new());
        Arc::new(fixture)
    }

    /// A fixture whose lookup of `host` never answers.
    pub fn stalling(host: &str) -> Arc<Self> {
        Arc::new(Self {
            stalls: vec![String::from(host)],
            ..Self::default()
        })
    }

    /// A fixture where each lookup runs on the blocking pool and waits there for
    /// [`Lookups::open_gate`].
    pub fn held(table: &[(&str, IpAddr)]) -> Arc<Self> {
        Arc::new(Self {
            held: Some(Held {
                started: Arc::new(tokio::sync::Notify::new()),
                gate: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
                finished: Arc::default(),
                read: std::sync::atomic::AtomicBool::new(false),
            }),
            ..Self::with(table)
        })
    }

    /// Wait until a held lookup started on the blocking pool, within [`BOUND`].
    pub async fn started(&self) {
        let held = self.held.as_ref().expect("a held fixture");
        tokio::time::timeout(BOUND, held.started.notified())
            .await
            .expect("the lookup did not start");
    }

    /// Let a held lookup end.
    pub fn open_gate(&self) {
        let held = self.held.as_ref().expect("a held fixture");
        *held.gate.0.lock().unwrap() = true;
        held.gate.1.notify_all();
    }

    /// Whether a held lookup ran to its end, and whether the check read its result.
    pub fn ends(&self) -> (bool, bool) {
        let held = self.held.as_ref().expect("a held fixture");
        let ordering = std::sync::atomic::Ordering::SeqCst;
        (held.finished.load(ordering), held.read.load(ordering))
    }

    /// A fixture with no host, whose sockets stop in `pause` once they open.
    pub fn paused(pause: Arc<Pause>) -> Arc<Self> {
        Arc::new(Self {
            pause: Some(pause),
            ..Self::default()
        })
    }

    /// A fixture where each host of `table` has its addresses, and each socket to an address of
    /// `refusing` is refused.
    pub fn refusing(table: &[(&str, IpAddr)], refusing: &[IpAddr]) -> Arc<Self> {
        Arc::new(Self {
            refusing: refusing.to_vec(),
            ..Self::with(table)
        })
    }

    /// A fixture where each host of `table` has its addresses, and each socket to an address of
    /// `hanging` never opens.
    pub fn hanging(table: &[(&str, IpAddr)], hanging: &[IpAddr]) -> Arc<Self> {
        Arc::new(Self {
            hanging: hanging.to_vec(),
            ..Self::with(table)
        })
    }

    /// Wait until `count` sockets were asked for, within `bound` of the clock of tokio.
    pub async fn sockets(&self, count: usize, bound: Duration) {
        let mut seen = self.count.subscribe();
        tokio::time::timeout(bound, seen.wait_for(|opened| *opened >= count))
            .await
            .expect("the socket was not asked for")
            .unwrap();
    }

    /// The `Net` of a feed that uses this fixture.
    pub fn net(self: &Arc<Self>) -> Net {
        Net::Fixture(Arc::clone(self))
    }

    /// The addresses of `host`, or a failure where the table has none.
    pub async fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.asked.lock().unwrap().push(String::from(host));
        if let Some(held) = &self.held {
            let found = self.addresses(host, port);
            let (started, gate, finished) = (
                Arc::clone(&held.started),
                Arc::clone(&held.gate),
                Arc::clone(&held.finished),
            );
            let job = tokio::task::spawn_blocking(move || {
                started.notify_one();
                let (open, wakeup) = &*gate;
                let open = wakeup
                    .wait_timeout_while(open.lock().unwrap(), BOUND, |open| !*open)
                    .unwrap();
                drop(open);
                finished.store(true, std::sync::atomic::Ordering::SeqCst);
                found
            });
            let found = job.await.unwrap();
            held.read.store(true, std::sync::atomic::Ordering::SeqCst);
            return found;
        }
        if self.stalls.iter().any(|stall| stall == host) {
            self.stalled.notify_one();
            std::future::pending::<()>().await;
        }
        self.addresses(host, port)
    }

    fn addresses(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.table
            .get(host)
            .map(|found| found.iter().map(|at| SocketAddr::new(*at, port)).collect())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not in the fixture"))
    }

    /// A socket to `address`, recorded before it opens.
    pub async fn open(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.opened.lock().unwrap().push(address);
        self.count.send_modify(|count| *count += 1);
        if self.hanging.contains(&address.ip()) {
            std::future::pending::<()>().await;
        }
        if self.refusing.contains(&address.ip()) {
            return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        }
        let socket = TcpStream::connect(address).await;
        if let Some(pause) = &self.pause {
            // One yield first, so the pause is never in the first poll of the open, which is the
            // one that runs under the gate, whatever that poll of tokio does.
            tokio::task::yield_now().await;
            pause.here(Point::Opened);
        }
        socket
    }

    /// Each host that the check looked up, in order.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// Each address that the check opened a socket to, in order.
    pub fn opened(&self) -> Vec<SocketAddr> {
        self.opened.lock().unwrap().clone()
    }

    /// Wait until a lookup reached its stall.
    pub async fn stalled(&self) {
        tokio::time::timeout(BOUND, self.stalled.notified())
            .await
            .expect("the lookup did not reach its stall");
    }
}

/// One step of a [`Script`].
pub enum Step {
    /// The check reads these releases.
    Found(Vec<Release>),
    /// The check fails.
    Fails(Failure),
    /// The check panics.
    Panics,
}

/// A good check of `tags`, each with neither flag.
pub fn found(tags: &[&str]) -> Step {
    flagged(&tags.iter().map(|tag| (*tag, false)).collect::<Vec<_>>())
}

/// A good check of each tag with its flag `prerelease`.
pub fn flagged(tags: &[(&str, bool)]) -> Step {
    Step::Found(
        tags.iter()
            .map(|(tag, prerelease)| {
                let flags = ReleaseFlags {
                    draft: false,
                    prerelease: *prerelease,
                };
                Release::new(tag, flags).unwrap()
            })
            .collect(),
    )
}

/// A check that fails with `reason`.
pub fn fails(reason: Reason) -> Step {
    Step::Fails(Failure::new(reason, "a failure of the script"))
}

/// The checks of a test, in order, with no IO. Past its last step, a check never ends.
pub struct Script {
    steps: Mutex<VecDeque<Step>>,
    checks: AtomicUsize,
}

impl Script {
    pub fn new(steps: Vec<Step>) -> Arc<Self> {
        Arc::new(Self {
            steps: Mutex::new(steps.into()),
            checks: AtomicUsize::new(0),
        })
    }

    pub async fn check(&self) -> Result<Vec<Release>, Failure> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        let step = self.steps.lock().unwrap().pop_front();
        match step {
            Some(Step::Found(releases)) => Ok(releases),
            Some(Step::Fails(failure)) => Err(failure),
            Some(Step::Panics) => panic!("the script panics, as a defect would"),
            None => std::future::pending().await,
        }
    }

    /// The checks that started.
    pub fn checks(&self) -> usize {
        self.checks.load(Ordering::SeqCst)
    }
}

/// The deadlines that the task arms, each before it sleeps.
#[derive(Default)]
pub struct Probe {
    armed: Mutex<Vec<Instant>>,
}

impl Probe {
    pub fn armed(&self, at: Instant) {
        self.armed.lock().unwrap().push(at);
    }

    /// Each deadline armed so far, in order.
    pub fn deadlines(&self) -> Vec<Instant> {
        self.armed.lock().unwrap().clone()
    }

    /// Wait until `count` deadlines were armed.
    pub async fn wait(&self, count: usize) {
        yielding(|| self.armed.lock().unwrap().len() >= count, "the deadline").await;
    }
}

/// Where a [`Pause`] stops the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// In the lookup fixture, after a socket opens and before the connect goes on with it.
    Opened,
    /// In the feed, after TLS and before the hand-off of the request to hyper.
    Request,
    /// In the task, after the check and before the publish takes the lock.
    Publish,
}

/// A synchronous pause of the task at its point, once. The thread of the runtime waits there, so
/// an abort cannot cut the task: it runs on from the pause to its next `.await`. A thread of the
/// test acts in the pause and then releases it. Each wait is bounded by [`BOUND`] of the real
/// clock.
pub struct Pause {
    point: Point,
    used: AtomicBool,
    reached: (Mutex<mpsc::Sender<()>>, Mutex<mpsc::Receiver<()>>),
    release: (Mutex<mpsc::Sender<()>>, Mutex<mpsc::Receiver<()>>),
}

impl Pause {
    pub fn at(point: Point) -> Arc<Self> {
        let (reached, seen) = mpsc::channel();
        let (release, waits) = mpsc::channel();
        Arc::new(Self {
            point,
            used: AtomicBool::new(false),
            reached: (Mutex::new(reached), Mutex::new(seen)),
            release: (Mutex::new(release), Mutex::new(waits)),
        })
    }

    /// The task at `point`: the first time at the point of the pause, wait for the release.
    pub fn here(&self, point: Point) {
        if point != self.point || self.used.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.reached.0.lock().unwrap().send(());
        let released = self.release.1.lock().unwrap().recv_timeout(BOUND);
        assert!(released.is_ok(), "nobody released the pause");
    }

    /// Wait, on a thread of the test, until the task is in the pause.
    pub fn reached(&self) {
        self.reached
            .1
            .lock()
            .unwrap()
            .recv_timeout(BOUND)
            .expect("the task did not reach the pause");
    }

    /// Let the task run on.
    pub fn release(&self) {
        let _ = self.release.0.lock().unwrap().send(());
    }
}
