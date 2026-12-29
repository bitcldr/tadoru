//! How long the wait before a zone goes unsigned is, by the TTLs of the DS records that the looks saw.

use super::*;

const DAY: u32 = 24 * 60 * 60;

/// The part of a look at the parent that a test sets.
#[derive(Debug, Clone, Copy, PartialEq)]
enum At {
    /// No DS record, from each server.
    Absent,
    Silent,
    /// Two servers answer in this order. Each shows a DS record with a TTL of so many days, or with one that did
    /// not read.
    Shows([Option<u32>; 2]),
    /// The same, where the store takes no write that can make a wait shorter.
    ShowsAtStop([Option<u32>; 2]),
    /// The same, where the store takes no write.
    ShowsUnstored([Option<u32>; 2]),
    /// The server with this number shows a DS record with a TTL of 1 day, and nobody judged the answer of the other.
    ShowsByUnjudged(usize),
}

impl At {
    fn ttls(self) -> Option<[Option<u32>; 2]> {
        match self {
            Self::Absent | Self::Silent | Self::ShowsByUnjudged(_) => None,
            Self::Shows(ttls) | Self::ShowsAtStop(ttls) | Self::ShowsUnstored(ttls) => Some(ttls),
        }
    }

    /// What the server with the number `of` says.
    fn says(self, of: usize) -> (DsAnswer, DsTtl) {
        let shown = match self {
            Self::ShowsByUnjudged(shows) => (shows == of).then_some(Some(1)),
            _ => self.ttls().map(|ttls| ttls[of]),
        };
        let answer = match (shown, self) {
            (Some(_), _) => DsAnswer::TooMany,
            (None, Self::Silent) => DsAnswer::Silent,
            (None, Self::ShowsByUnjudged(_)) => DsAnswer::Unjudged,
            (None, _) => DsAnswer::Absent,
        };
        let largest = shown.flatten();
        let ttl = DsTtl {
            largest: largest.and_then(|days| dns_proto::Ttl::new(days * DAY)),
            not_known: shown == Some(None),
        };
        (answer, ttl)
    }

    fn refuses(self) -> Refuses {
        match self {
            Self::ShowsAtStop(_) => Refuses::Adds,
            Self::ShowsUnstored(_) => Refuses::All,
            _ => Refuses::Nothing,
        }
    }
}

struct Looks {
    dir: tempfile::TempDir,
    host: Host,
    network: Arc<Net>,
    store: Arc<Disk>,
    /// The days of each TTL that a server showed, and whether one did not read.
    largest: Option<u32>,
    is_unread: bool,
}

impl Looks {
    fn new() -> Self {
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        let mut parent = network.parent.lock().unwrap();
        let second = ParentReply {
            address: ip(101),
            ..parent[0].clone()
        };
        parent.push(second);
        drop(parent);
        Self {
            dir: tempfile::tempdir().unwrap(),
            host: Host::new(),
            network,
            store: Disk::new(Some(held(file))),
            largest: None,
            is_unread: false,
        }
    }

    /// One look, and the row after it.
    async fn see(&mut self, clock: &Arc<SharedClock>, at: At) -> Option<SigningWait> {
        for (of, reply) in self.network.parent.lock().unwrap().iter_mut().enumerate() {
            (reply.ds, reply.ttl) = at.says(of);
        }
        for shown in at.ttls().into_iter().flatten() {
            self.largest = self.largest.max(shown);
            self.is_unread |= shown.is_none();
        }
        if let At::ShowsByUnjudged(_) = at {
            self.largest = self.largest.max(Some(1));
        }
        *self.store.refuses.lock().unwrap() = at.refuses();
        let hour = Duration::from_secs(60 * 60);
        look_once(&self.network, &self.store, &self.host, clock, hour).await;
        *self.store.refuses.lock().unwrap() = Refuses::Nothing;
        gone_wait(&self.store)
    }

    /// The days that no copy in a resolver outlives.
    fn days(&self) -> u32 {
        let least = match (self.largest, self.is_unread) {
            (Some(_), false) => 7,
            _ => 10,
        };
        least.max(self.largest.unwrap_or(0) + 3)
    }
}

fn days(count: u32) -> u64 {
    millis(Duration::from_secs(u64::from(count * DAY)))
}

/// A zone is signed before its DS record is at the parent, so its wait begins with 10 days. The first look that shows
/// the record with a TTL that reads gives the wait its length: 7 days, or 3 days past a TTL that is longer. The largest
/// TTL of all looks counts, and one that did not read keeps the 10 days for good, in each order.
/// Breaks: the row keeps its first length. The TTL of this look alone counts. The mark of a TTL that did not read is
/// not asked.
#[tokio::test]
async fn a_ds_record_gives_the_wait_its_length() {
    let one = At::Shows([Some(1); 2]);
    let cases: [(&[At], u32); 9] = [
        (&[one], 7),
        (&[At::Shows([Some(30); 2])], 33),
        (&[At::Shows([Some(30); 2]), one], 33),
        (&[At::Shows([Some(30), Some(1)])], 33),
        (&[At::Shows([Some(1), Some(30)])], 33),
        (&[At::Shows([None; 2]), one], 10),
        (&[one, At::Shows([None; 2]), one], 10),
        (&[At::Shows([None, Some(1)])], 10),
        (&[At::Shows([Some(1), None])], 10),
    ];
    for (looks, expected) in cases {
        let mut of = Looks::new();
        let clock = of.host.clock(of.dir.path());
        assert_eq!(
            of.see(&clock, At::Absent).await.unwrap().needed_ms,
            days(10)
        );
        let mut row = None;
        for &at in looks {
            row = of.see(&clock, at).await;
        }
        let row = row.unwrap();
        assert_eq!(
            (row.needed_ms, row.proved_ms),
            (days(expected), 0),
            "{looks:?}"
        );
    }
}

/// A wait gets shorter at a DS record alone. A row that has the 10 days with a known TTL, as an older version left it,
/// keeps them while it counts and through a silence, and takes the 7 days when the record shows again.
/// Breaks: each look makes the wait shorter. A row with no time keeps its length.
#[tokio::test]
async fn a_wait_that_counts_keeps_its_length() {
    let mut of = Looks::new();
    let clock = of.host.clock(of.dir.path());
    of.see(&clock, At::Absent).await;
    of.store
        .held
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .ds_ttl
        .largest = Some(DAY);
    of.store.prove(Duration::from_secs(u64::from(8 * DAY)));
    for at in [At::Absent, At::Silent, At::Absent] {
        let row = of.see(&clock, at).await.unwrap();
        assert_eq!(row.needed_ms, days(10), "{at:?}");
        assert!(row.proved_ms >= days(8), "{at:?}");
    }
    of.store.prove(Duration::ZERO);
    let row = of.see(&clock, At::Shows([Some(1); 2])).await.unwrap();
    assert_eq!((row.needed_ms, row.proved_ms), (days(7), 0));
}

/// A DS record whose TTL did not read says nothing of a length, so a longer one than the store knows a reason for stays.
/// Break: a TTL that did not read makes the wait shorter.
#[tokio::test]
async fn a_ttl_that_did_not_read_makes_no_wait_shorter() {
    let mut of = Looks::new();
    let clock = of.host.clock(of.dir.path());
    of.see(&clock, At::Absent).await;
    of.store
        .held
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .waits
        .iter_mut()
        .for_each(|wait| wait.needed_ms = days(33));
    let row = of.see(&clock, At::Shows([None, Some(1)])).await.unwrap();
    assert_eq!((row.needed_ms, row.proved_ms), (days(33), 0));
}

/// A zone that stopped takes no write that makes a wait shorter. The new start of its wait is written all the same, with
/// the longer length, and a later look at the record makes it shorter.
/// Break: the later look keeps the longer length.
#[tokio::test]
async fn a_refused_shorter_length_loses_no_new_start() {
    let mut of = Looks::new();
    let clock = of.host.clock(of.dir.path());
    of.see(&clock, At::Absent).await;
    of.store.prove(Duration::from_secs(u64::from(3 * DAY)));
    let row = of.see(&clock, At::ShowsAtStop([Some(1); 2])).await.unwrap();
    assert_eq!((row.needed_ms, row.proved_ms), (days(10), 0));
    assert_eq!(row.boot_id, [0; 16]);
    let row = of.see(&clock, At::Shows([Some(1); 2])).await.unwrap();
    assert_eq!((row.needed_ms, row.proved_ms), (days(7), 0));
}

/// The writes of the new start of a wait fail, and then the zone is stopped or held, so the store takes no write that
/// makes a wait shorter. The last write of the look makes the start again with the longer length, however many failed
/// before it, and no time from before the DS record stays. A later look at the record gives the shorter length.
/// Break: the shorter length does not ask whether the new start is stored.
#[tokio::test]
async fn a_new_start_that_failed_is_made_again_with_the_longer_length() {
    // Each of the two servers makes a write of the start, and one of the TTL alone where that failed.
    for failed in 1..=4 {
        let mut of = Looks::new();
        let clock = of.host.clock(of.dir.path());
        of.see(&clock, At::Absent).await;
        of.store.prove(Duration::from_secs(u64::from(9 * DAY)));
        of.store.refuses_ttl.store(failed, Ordering::SeqCst);
        let row = of.see(&clock, At::ShowsAtStop([Some(1); 2])).await.unwrap();
        assert_eq!(of.store.refuses_ttl.load(Ordering::SeqCst), 0, "{failed}");
        let time = (row.needed_ms, row.proved_ms, row.boot_id);
        assert_eq!(time, (days(10), 0, [0; 16]), "{failed}");
        let largest = of.store.held.lock().unwrap().as_ref().unwrap().ds_ttl;
        assert_eq!(largest.largest, Some(DAY), "{failed}");
        let row = of.see(&clock, At::Shows([Some(1); 2])).await.unwrap();
        assert_eq!((row.needed_ms, row.proved_ms), (days(7), 0), "{failed}");
    }
}

/// An answer that nobody judged can hold a DS record with a longer TTL, so the wait keeps its length in that look,
/// whichever server gave it. A look where each answer was judged makes it shorter.
/// Break: an answer that nobody judged is not asked.
#[tokio::test]
async fn an_answer_that_nobody_judged_makes_no_wait_shorter() {
    for shows in [0, 1] {
        let mut of = Looks::new();
        let clock = of.host.clock(of.dir.path());
        of.see(&clock, At::Absent).await;
        let row = of.see(&clock, At::ShowsByUnjudged(shows)).await.unwrap();
        assert_eq!((row.needed_ms, row.proved_ms), (days(10), 0), "{shows}");
        let row = of.see(&clock, At::Shows([Some(1); 2])).await.unwrap();
        assert_eq!((row.needed_ms, row.proved_ms), (days(7), 0), "{shows}");
    }
}

/// In each order of three looks, after each look whose writes the store took: the wait is as long as each TTL so far
/// asks, a wait with time behind it did not get shorter, and one that a DS record started again has the length of the
/// TTLs and no more. A TTL that the store did not take counts too.
/// Breaks: a TTL that was not stored is forgotten. Each one of the tests above.
#[tokio::test]
async fn no_order_of_looks_makes_the_wait_too_short() {
    let kinds = [
        At::Absent,
        At::Silent,
        At::Shows([Some(1); 2]),
        At::Shows([Some(30), Some(1)]),
        At::Shows([None, Some(1)]),
        At::ShowsAtStop([Some(1); 2]),
        At::ShowsUnstored([Some(30); 2]),
        At::ShowsUnstored([None; 2]),
        At::ShowsByUnjudged(1),
    ];
    for order in 0..kinds.len().pow(3) {
        let looks = [order, order / kinds.len(), order / kinds.len().pow(2)];
        let looks = looks.map(|at| kinds[at % kinds.len()]);
        let mut of = Looks::new();
        let clock = of.host.clock(of.dir.path());
        let mut before = of.see(&clock, At::Absent).await.unwrap();
        for at in looks {
            of.store.prove(Duration::from_secs(u64::from(3 * DAY)));
            let row = of.see(&clock, at).await.unwrap();
            if at.refuses() != Refuses::All {
                let needed = days(of.days());
                assert!(row.needed_ms >= needed, "{looks:?} {at:?} {row:?}");
                if row.proved_ms > 0 || matches!(at, At::ShowsByUnjudged(_)) {
                    assert!(
                        row.needed_ms >= before.needed_ms,
                        "{looks:?} {at:?} {row:?}"
                    );
                }
                if matches!(at, At::Shows(_)) {
                    let row = (row.needed_ms, row.proved_ms);
                    assert_eq!(row, (needed, 0), "{looks:?} {at:?}");
                }
            }
            before = row;
        }
    }
}
