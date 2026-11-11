//! The members of the first exchange with a zone, polled in the one task of the walk: the hedge
//! and the race of two families of today, and the group of `recursion_parallel` after them
//! (`11-console-parity/05-resolver-and-forwarders.md`, "The group").
//!
//! The engine holds no rule of the walk. It starts each member at its time, stamps each member
//! once when its future ends, picks the member that the walk reads, and keeps the members of a
//! grace until its deadline. The caller says which reply is useful, and books each member after.
//!
//! Nothing here outlives the walk. A drop of the group drops every future it holds, and so gives
//! back each query that was taken and not sent, and each socket.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

use crate::client::Exchange;

/// The place of a member among the members of one exchange. The members start in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Member(usize);

impl Member {
    /// The lead, which starts first.
    pub(super) const LEAD: Self = Self(0);

    /// The member at `place`, from 0.
    pub(super) const fn at(place: usize) -> Self {
        Self(place)
    }

    /// Its place, from 0.
    pub(super) const fn place(self) -> usize {
        self.0
    }
}

/// What a member that is still out at the read gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dropped {
    /// It drops at once, and the wait is its sample, as a failure: the lead of a hedge, whose
    /// reply is at least that late.
    Waited,
    /// It stays out until the one grace deadline of the group ([`grace_deadline`]), and is
    /// measured where it ends by then: the second of the race of two families.
    Grace,
    /// It drops at once, with no sample: the second of a hedge, which was only just asked.
    Unmeasured,
}

/// One member whose future ended, as the engine stamped it at that moment.
#[derive(Debug)]
pub(super) struct Ended {
    pub(super) exchange: Exchange,
    /// When the future ended, on the clock of tokio, which the grace reads.
    pub(super) completed: Instant,
    /// The same moment on the clock of the system, which the age of the data of the reply runs
    /// from.
    pub(super) arrived: std::time::Instant,
    /// How long the member ran, from its start to its end.
    pub(super) took: Duration,
    /// Whether it ended in the grace, after the read.
    pub(super) in_grace: bool,
}

/// What became of one member, when the caller takes it.
#[derive(Debug)]
pub(super) enum Fate {
    Ended(Box<Ended>),
    /// Dropped while it waited, after it ran for `elapsed`.
    Dropped {
        elapsed: Duration,
    },
    /// It never started.
    Unstarted,
}

/// The deadline of the grace that a read reply gives the members of [`Dropped::Grace`]: three
/// times the time of the reply, and at least 10 ms, from its end (ADR-341 point 3). One deadline
/// for every such member, so none gets more than another.
pub(super) fn grace_deadline(read: &Ended) -> Instant {
    read.completed + read.took.saturating_mul(3).max(Duration::from_millis(10))
}

enum Slot<F> {
    /// It starts `after` the group did, where nothing was read by then.
    Waiting {
        after: Duration,
    },
    Out {
        future: Pin<Box<F>>,
        started: Instant,
    },
    Ended(Box<Ended>),
    Dropped {
        elapsed: Duration,
    },
    Unstarted,
    /// Taken by the caller.
    Taken,
}

/// The members of one exchange. `start` builds the future of a member at the moment it starts, and
/// a tag the caller keeps for it, such as its count of sends.
pub(super) struct Group<F, T, S> {
    slots: Vec<Slot<F>>,
    tags: Vec<Option<T>>,
    dropped: Vec<Dropped>,
    /// The members that ended, in the order their futures ended.
    arrivals: Vec<Member>,
    begun: Instant,
    /// No member starts at or past this.
    until: Instant,
    timer: Option<Pin<Box<Sleep>>>,
    start: S,
}

impl<F, T, S> Group<F, T, S>
where
    F: Future<Output = Exchange>,
    S: FnMut(Member) -> (F, T),
{
    /// A group of the lead, which starts here and gets `lead` where it is still out at the read,
    /// and of `others`, each with how long after the group it starts and what it gets. A member of
    /// `others` that starts at once starts here too. The lead always starts, so a group always has
    /// a member to read.
    pub(super) fn new(
        lead: Dropped,
        others: &[(Duration, Dropped)],
        until: Instant,
        start: S,
    ) -> Self {
        let members: Vec<(Duration, Dropped)> = std::iter::once((Duration::ZERO, lead))
            .chain(others.iter().copied())
            .collect();
        let mut group = Self {
            slots: members
                .iter()
                .map(|(after, _)| Slot::Waiting { after: *after })
                .collect(),
            tags: members.iter().map(|_| None).collect(),
            dropped: members.iter().map(|(_, dropped)| *dropped).collect(),
            arrivals: Vec::with_capacity(members.len()),
            begun: Instant::now(),
            until,
            timer: None,
            start,
        };
        for (place, (after, _)) in members.iter().enumerate() {
            if after.is_zero() {
                group.begin(Member(place));
            }
        }
        group
    }

    fn begin(&mut self, member: Member) {
        let (future, tag) = (self.start)(member);
        let started = Instant::now();
        self.slots[member.0] = Slot::Out {
            future: Box::pin(future),
            started,
        };
        self.tags[member.0] = Some(tag);
    }

    /// The member that the walk reads, with its end. The first member whose reply is `useful`, in
    /// the order the futures ended, and in member order among those that end in one poll. Where
    /// every member that started ended and none is useful, the lead. A member still to start then
    /// never starts.
    ///
    /// Each poll polls the members that are out in member order, and stops at the first useful
    /// end, so a member after it is not polled in that poll.
    ///
    /// It consumes the group, and answers the [`Read`] that settles and gives the other members.
    /// So a group reads once, and nothing is taken from it before its read (review 9B-V2-01).
    pub(super) async fn read(mut self, mut useful: impl FnMut(&Exchange) -> bool) -> Read<F, T, S> {
        let (member, ended) = std::future::poll_fn(|cx| self.poll_read(cx, &mut useful)).await;
        Read {
            member,
            ended,
            rest: self,
        }
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        useful: &mut impl FnMut(&Exchange) -> bool,
    ) -> Poll<(Member, Box<Ended>)> {
        loop {
            for place in 0..self.slots.len() {
                match self.poll_member(place, cx, false) {
                    Some(ended) if useful(&ended.exchange) => {
                        return Poll::Ready((Member(place), ended));
                    }
                    Some(ended) => self.slots[place] = Slot::Ended(ended),
                    None => {}
                }
            }
            if !self
                .slots
                .iter()
                .any(|slot| matches!(slot, Slot::Out { .. }))
            {
                for slot in &mut self.slots {
                    if matches!(slot, Slot::Waiting { .. }) {
                        *slot = Slot::Unstarted;
                    }
                }
                self.timer = None;
                // The lead started in `new` and is no longer out, so it ended.
                if let Slot::Ended(lead) = std::mem::replace(&mut self.slots[0], Slot::Taken) {
                    return Poll::Ready((Member::LEAD, lead));
                }
            }
            let Some((place, after)) =
                self.slots
                    .iter()
                    .enumerate()
                    .find_map(|(place, slot)| match slot {
                        Slot::Waiting { after } => Some((place, *after)),
                        _ => None,
                    })
            else {
                return Poll::Pending;
            };
            let at = self.begun + after;
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.timer = None;
            match Instant::now() >= self.until {
                true => self.slots[place] = Slot::Unstarted,
                false => self.begin(Member(place)),
            }
        }
    }

    /// Poll the member at `place` where it is out, and answer its end, stamped, where it ended in
    /// this poll. Its future goes then, so it is never polled again. The caller keeps the end.
    fn poll_member(
        &mut self,
        place: usize,
        cx: &mut Context<'_>,
        in_grace: bool,
    ) -> Option<Box<Ended>> {
        let Slot::Out { future, started } = &mut self.slots[place] else {
            return None;
        };
        let Poll::Ready(exchange) = future.as_mut().poll(cx) else {
            return None;
        };
        let completed = Instant::now();
        let took = completed.saturating_duration_since(*started);
        self.slots[place] = Slot::Taken;
        self.arrivals.push(Member(place));
        Some(Box::new(Ended {
            exchange,
            completed,
            arrived: std::time::Instant::now(),
            took,
            in_grace,
        }))
    }

    /// Settle the group after the read: each other member still out drops, unless it is of
    /// [`Dropped::Grace`], and a member still to start never starts. Then the members of the grace
    /// stay out until `grace`, the deadline that the read gives them ([`grace_deadline`]).
    async fn settle(&mut self, end: impl Future<Output = ()>) {
        self.timer = None;
        for place in 0..self.slots.len() {
            match &self.slots[place] {
                Slot::Waiting { .. } => self.slots[place] = Slot::Unstarted,
                Slot::Out { started, .. } if self.dropped[place] != Dropped::Grace => {
                    let elapsed = started.elapsed();
                    self.slots[place] = Slot::Dropped { elapsed };
                }
                _ => {}
            }
        }
        if !self
            .slots
            .iter()
            .any(|slot| matches!(slot, Slot::Out { .. }))
        {
            return;
        }
        self.hold(end).await;
    }

    /// Poll the members of the grace until each ended or `grace` fired, and drop those still out
    /// then.
    async fn hold(&mut self, grace: impl Future<Output = ()>) {
        let mut grace = std::pin::pin!(grace);
        std::future::poll_fn(|cx| {
            for place in 0..self.slots.len() {
                if let Some(ended) = self.poll_member(place, cx, true) {
                    self.slots[place] = Slot::Ended(ended);
                }
            }
            match self
                .slots
                .iter()
                .any(|slot| matches!(slot, Slot::Out { .. }))
            {
                false => Poll::Ready(()),
                true => grace.as_mut().poll(cx),
            }
        })
        .await;
        for slot in &mut self.slots {
            if let Slot::Out { started, .. } = slot {
                let elapsed = started.elapsed();
                *slot = Slot::Dropped { elapsed };
            }
        }
    }

    /// Take what became of `member`, and its tag where it started.
    fn take(&mut self, member: Member) -> (Fate, Option<T>) {
        let fate = match std::mem::replace(&mut self.slots[member.0], Slot::Taken) {
            Slot::Ended(ended) => Fate::Ended(ended),
            Slot::Dropped { elapsed } => Fate::Dropped { elapsed },
            Slot::Out { started, .. } => Fate::Dropped {
                elapsed: started.elapsed(),
            },
            Slot::Waiting { .. } | Slot::Unstarted | Slot::Taken => Fate::Unstarted,
        };
        (fate, self.tags[member.0].take())
    }
}

/// A group after its read: the member read, with its end, and the other members, which the
/// caller settles and then takes one by one.
pub(super) struct Read<F, T, S> {
    pub(super) member: Member,
    pub(super) ended: Box<Ended>,
    rest: Group<F, T, S>,
}

impl<F, T, S> Read<F, T, S>
where
    F: Future<Output = Exchange>,
    S: FnMut(Member) -> (F, T),
{
    /// Settle the other members: each one still out drops, unless it is of [`Dropped::Grace`],
    /// and a member still to start never starts. Then the members of the grace stay out until the
    /// deadline that the read gives them ([`grace_deadline`]).
    pub(super) async fn settle(&mut self) {
        let grace = grace_deadline(&self.ended);
        self.rest.settle(tokio::time::sleep_until(grace)).await;
    }

    /// [`Read::settle`], with a grace that ends when `end` does, for tests alone: a test then ends
    /// the grace when it says, and not at a moment of the clock.
    #[cfg(test)]
    pub(super) async fn settle_until(&mut self, end: impl Future<Output = ()>) {
        self.rest.settle(end).await;
    }

    /// The members that ended, in the order their futures ended, the member read among them.
    pub(super) fn arrivals(&self) -> &[Member] {
        &self.rest.arrivals
    }

    /// Take what became of `member`, another member than the one read, and its tag where it
    /// started.
    pub(super) fn take(&mut self, member: Member) -> (Fate, Option<T>) {
        self.rest.take(member)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::allowance::Used;
    use crate::error::UpstreamError;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// The exchange of member `place`, marked with its place in `queries`, so a test tells the
    /// exchanges apart. The reply says nothing: usefulness is the test's to say.
    fn exchange(place: usize) -> Exchange {
        Exchange {
            queries: u32::try_from(place).unwrap() + 1,
            used: Used::default(),
            reply: Err(UpstreamError::NoAddresses),
            replied: false,
            lost_large: false,
        }
    }

    type Boxed = Pin<Box<dyn Future<Output = Exchange> + Send>>;

    /// A member future that ends at its `ready`-th poll, or never, and counts its polls and its
    /// drop. One that ends later wakes itself to be polled again. One that never ends does not, so
    /// a runtime with paused time can move its clock.
    struct Scripted {
        place: usize,
        ready: Option<usize>,
        polls: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }

    impl Future for Scripted {
        type Output = Exchange;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Exchange> {
            let polls = self.polls.fetch_add(1, Ordering::SeqCst) + 1;
            match self.ready {
                Some(ready) if polls >= ready => Poll::Ready(exchange(self.place)),
                Some(_) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                None => Poll::Pending,
            }
        }
    }

    impl Drop for Scripted {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    /// What a test reads of each member.
    struct Watch {
        polls: Vec<Arc<AtomicUsize>>,
        dropped: Vec<Arc<AtomicBool>>,
        starts: Arc<AtomicUsize>,
    }

    impl Watch {
        fn new(members: usize) -> Self {
            Self {
                polls: (0..members).map(|_| Arc::default()).collect(),
                dropped: (0..members).map(|_| Arc::default()).collect(),
                starts: Arc::default(),
            }
        }

        fn polls(&self) -> Vec<usize> {
            self.polls
                .iter()
                .map(|polls| polls.load(Ordering::SeqCst))
                .collect()
        }

        fn dropped(&self) -> Vec<bool> {
            self.dropped
                .iter()
                .map(|dropped| dropped.load(Ordering::SeqCst))
                .collect()
        }

        /// The start closure of a group whose member `place` ends at its poll `ready[place]`.
        fn start(&self, ready: Vec<Option<usize>>) -> impl FnMut(Member) -> (Boxed, ()) + use<> {
            let polls = self.polls.clone();
            let dropped = self.dropped.clone();
            let starts = Arc::clone(&self.starts);
            move |member: Member| {
                starts.fetch_add(1, Ordering::SeqCst);
                let place = member.0;
                let future: Boxed = Box::pin(Scripted {
                    place,
                    ready: ready[place],
                    polls: Arc::clone(&polls[place]),
                    dropped: Arc::clone(&dropped[place]),
                });
                (future, ())
            }
        }
    }

    /// Useful where the place of the exchange is in `places`.
    fn useful_at(places: &[usize]) -> impl FnMut(&Exchange) -> bool + '_ {
        move |exchange: &Exchange| places.contains(&(exchange.queries as usize - 1))
    }

    fn until() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// Two members that are ready in one poll, both useful: the lead is read, and the second is
    /// not polled at all, because the poll stops at the read (C1, reviews WG-03, WG2-06). Breaks:
    /// poll the members in reverse order (the second is read). Poll every member before the read
    /// (the second is polled once).
    #[tokio::test]
    async fn a_tie_goes_to_the_lead_and_the_poll_stops_at_the_read() {
        let watch = Watch::new(2);
        let members = [
            (Duration::ZERO, Dropped::Waited),
            (Duration::ZERO, Dropped::Unmeasured),
        ];
        let group = Group::new(
            members[0].1,
            &members[1..],
            until(),
            watch.start(vec![Some(1), Some(1)]),
        );
        let mut group = group.read(useful_at(&[0, 1])).await;
        let read = group.member;
        assert_eq!(read, Member::LEAD);
        assert_eq!(watch.polls(), vec![1, 0]);
        group.settle().await;
        assert_eq!(watch.dropped(), vec![true, true]);
        assert!(matches!(group.take(Member::at(1)).0, Fate::Dropped { .. }));
    }

    /// Three members: the lead never ends, the second ends useful, and the third is ready too. The
    /// second is read, the third is never polled after it and drops at the read with the lead, and
    /// neither has a reply (review WG2-04). Break: poll every member before the read.
    #[tokio::test]
    async fn a_member_after_the_read_is_not_polled_and_drops() {
        let watch = Watch::new(3);
        let members = [(Duration::ZERO, Dropped::Waited); 3];
        let group = Group::new(
            members[0].1,
            &members[1..],
            until(),
            watch.start(vec![None, Some(2), Some(1)]),
        );
        // The second ends at its second poll, and the third at its first, so the third is read.
        let group = group.read(useful_at(&[1, 2])).await;
        let read = group.member;
        assert_eq!(read, Member::at(2));
        assert_eq!(watch.polls(), vec![1, 1, 1]);
        let watch = Watch::new(3);
        let group = Group::new(
            members[0].1,
            &members[1..],
            until(),
            watch.start(vec![None, Some(1), Some(1)]),
        );
        let mut group = group.read(useful_at(&[1, 2])).await;
        let read = group.member;
        assert_eq!(read, Member::at(1));
        assert_eq!(watch.polls(), vec![1, 1, 0]);
        // The lead and the third are still out, and drop at the read. The future of the second
        // went when it ended.
        assert_eq!(watch.dropped(), vec![false, true, false]);
        group.settle().await;
        assert_eq!(watch.dropped(), vec![true, true, true]);
        assert!(matches!(group.take(Member::at(2)).0, Fate::Dropped { .. }));
        assert!(matches!(group.take(Member::LEAD).0, Fate::Dropped { .. }));
    }

    /// Where every member ended and none is useful, the lead is read, though another ended first,
    /// and the order of the ends is kept. Break: read the first member that ended.
    #[tokio::test]
    async fn with_no_useful_member_the_lead_is_read() {
        let watch = Watch::new(2);
        let members = [
            (Duration::ZERO, Dropped::Waited),
            (Duration::ZERO, Dropped::Unmeasured),
        ];
        let group = Group::new(
            members[0].1,
            &members[1..],
            until(),
            watch.start(vec![Some(3), Some(1)]),
        );
        let group = group.read(useful_at(&[])).await;
        let read = group.member;
        assert_eq!(read, Member::LEAD);
        assert_eq!(group.arrivals(), &[Member::at(1), Member::LEAD]);
        assert_eq!(group.ended.exchange.queries, 1);
    }

    /// Any end of the lead before the delayed second starts is the read, useful or not, and the
    /// second never starts. That holds where the timer of the second fires in the same poll as the
    /// end of the lead (review WG-02). Breaks: wait for the second where the lead is not useful.
    /// Poll the timer before the members.
    #[tokio::test(start_paused = true)]
    async fn an_end_of_the_lead_before_the_delay_starts_no_second() {
        for useful in [&[0][..], &[][..]] {
            let watch = Watch::new(2);
            let members = [
                (Duration::ZERO, Dropped::Waited),
                (Duration::from_secs(1), Dropped::Unmeasured),
            ];
            let group = Group::new(
                members[0].1,
                &members[1..],
                until(),
                watch.start(vec![Some(1), Some(1)]),
            );
            let mut group = group.read(useful_at(useful)).await;
            assert_eq!(group.member, Member::LEAD);
            assert_eq!(watch.starts.load(Ordering::SeqCst), 1, "useful {useful:?}");
            assert!(matches!(group.take(Member::at(1)).0, Fate::Unstarted));
        }
        // The lead ends at the moment the timer fires.
        let starts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&starts);
        let members = [
            (Duration::ZERO, Dropped::Waited),
            (Duration::from_millis(50), Dropped::Unmeasured),
        ];
        let group = Group::new(
            members[0].1,
            &members[1..],
            until(),
            move |member: Member| {
                counted.fetch_add(1, Ordering::SeqCst);
                let future: Boxed = Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    exchange(member.0)
                });
                (future, ())
            },
        );
        let group = group.read(useful_at(&[])).await;
        assert_eq!(group.member, Member::LEAD);
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    /// The delayed second starts at its time where the lead is still out, and the read is its
    /// useful reply. Control of the test above.
    #[tokio::test(start_paused = true)]
    async fn a_delayed_second_starts_where_the_lead_is_out() {
        let watch = Watch::new(2);
        let members = [
            (Duration::ZERO, Dropped::Waited),
            (Duration::from_millis(30), Dropped::Unmeasured),
        ];
        let group = Group::new(
            members[0].1,
            &members[1..],
            until(),
            watch.start(vec![None, Some(1)]),
        );
        let group = group.read(useful_at(&[1])).await;
        assert_eq!(group.member, Member::at(1));
        assert_eq!(watch.starts.load(Ordering::SeqCst), 2);
    }

    /// The stamp of a member is the moment its future ended, and the grace keeps it: the read ends
    /// at 10 ms, a member of the grace ends at 25 ms, and another stays out to the deadline of the
    /// grace at 40 ms. The stamps still say 10 and 25 ms after the grace. Breaks: stamp a member of
    /// the grace when the caller takes it. Drop the members of the grace at the read.
    #[tokio::test(start_paused = true)]
    async fn the_stamps_are_the_ends_and_the_grace_keeps_them() {
        let begun = Instant::now();
        let members = [
            (Duration::ZERO, Dropped::Waited),
            (Duration::ZERO, Dropped::Grace),
            (Duration::ZERO, Dropped::Grace),
        ];
        let group = Group::new(members[0].1, &members[1..], until(), |member: Member| {
            let future: Boxed = Box::pin(async move {
                match member.0 {
                    0 => tokio::time::sleep(Duration::from_millis(10)).await,
                    1 => tokio::time::sleep(Duration::from_millis(25)).await,
                    _ => std::future::pending::<()>().await,
                }
                exchange(member.0)
            });
            (future, ())
        });
        let mut group = group.read(useful_at(&[0])).await;
        let read = group.member;
        assert_eq!(read, Member::LEAD);
        group.settle().await;
        assert_eq!(Instant::now() - begun, Duration::from_millis(40));
        let (Fate::Ended(second), _) = group.take(Member::at(1)) else {
            panic!("the second ended in the grace");
        };
        assert_eq!(group.ended.completed - begun, Duration::from_millis(10));
        assert_eq!(group.ended.took, Duration::from_millis(10));
        assert!(!group.ended.in_grace);
        assert_eq!(second.completed - begun, Duration::from_millis(25));
        assert_eq!(second.took, Duration::from_millis(25));
        assert!(second.in_grace);
    }

    /// One deadline of the grace for the group, from the end of the read: a member that ended in
    /// the grace does not move it, and a member still out drops at it, with what it ran. Break: a
    /// deadline from the end of each member of the grace.
    #[tokio::test(start_paused = true)]
    async fn a_member_still_out_drops_at_the_one_deadline_of_the_grace() {
        let begun = Instant::now();
        let members = [
            (Duration::ZERO, Dropped::Waited),
            (Duration::ZERO, Dropped::Grace),
            (Duration::ZERO, Dropped::Grace),
        ];
        let group = Group::new(members[0].1, &members[1..], until(), |member: Member| {
            let future: Boxed = Box::pin(async move {
                match member.0 {
                    0 => tokio::time::sleep(Duration::from_millis(10)).await,
                    1 => tokio::time::sleep(Duration::from_millis(20)).await,
                    _ => std::future::pending::<()>().await,
                }
                exchange(member.0)
            });
            (future, ())
        });
        let mut group = group.read(useful_at(&[0])).await;
        let read = group.member;
        assert_eq!(read, Member::LEAD);
        group.settle().await;
        assert_eq!(Instant::now() - begun, Duration::from_millis(40));
        assert!(matches!(group.take(Member::at(1)).0, Fate::Ended(_)));
        let Fate::Dropped { elapsed } = group.take(Member::at(2)).0 else {
            panic!("the third was still out");
        };
        assert_eq!(elapsed, Duration::from_millis(40));
    }

    /// A member that drops at the read drops before the grace runs, so its socket is free while
    /// the members of the grace wait. Break: drop every member at the end of the grace.
    #[tokio::test(start_paused = true)]
    async fn a_member_that_drops_at_the_read_drops_before_the_grace() {
        let dropped = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(AtomicBool::new(false));
        let (flag, sees) = (Arc::clone(&dropped), Arc::clone(&seen));
        let members = [
            (Duration::ZERO, Dropped::Waited),
            (Duration::ZERO, Dropped::Unmeasured),
            (Duration::ZERO, Dropped::Grace),
        ];
        let group = Group::new(
            members[0].1,
            &members[1..],
            until(),
            move |member: Member| {
                let (flag, sees) = (Arc::clone(&flag), Arc::clone(&sees));
                let future: Boxed = match member.0 {
                    0 => Box::pin(async move {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        exchange(0)
                    }),
                    1 => Box::pin(Scripted {
                        place: 1,
                        ready: None,
                        polls: Arc::default(),
                        dropped: flag,
                    }),
                    _ => Box::pin(async move {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        sees.store(flag.load(Ordering::SeqCst), Ordering::SeqCst);
                        exchange(2)
                    }),
                };
                (future, ())
            },
        );
        let mut group = group.read(useful_at(&[0])).await;
        let read = group.member;
        assert_eq!(read, Member::LEAD);
        group.settle().await;
        assert!(dropped.load(Ordering::SeqCst));
        assert!(
            seen.load(Ordering::SeqCst),
            "the member of the grace saw the drop"
        );
    }

    /// The deadline of the grace is three times the time of the read, and at least 10 ms, from its
    /// end (ADR-341 point 3). Breaks: drop the floor. Twice the time.
    #[test]
    fn the_grace_is_three_times_the_read_and_at_least_ten_milliseconds() {
        let completed = Instant::now();
        let read = |took: Duration| Ended {
            exchange: exchange(0),
            completed,
            arrived: std::time::Instant::now(),
            took,
            in_grace: false,
        };
        for (took, grace) in [(0, 10), (1, 10), (3, 10), (4, 12), (5, 15), (100, 300)] {
            assert_eq!(
                grace_deadline(&read(Duration::from_millis(took))) - completed,
                Duration::from_millis(grace),
                "took {took} ms"
            );
        }
    }
}
