//! The path of an answer: the exchanges that one resolution had, for the query log.
//!
//! One resolution of a query can start others: the lookup of the address of a name server, a
//! question of the chain of trust, the resolution over the forwarders of a stub. Each records into
//! the path of the query, so the path travels by argument. A nested resolution records into a
//! child, which [`Path::absorb`] appends to its parent.
//!
//! A caller that writes no row passes [`Path::off`], which records nothing and allocates nothing.
//! A step is built in a closure that [`Path::record`] calls only where the path records, so a path
//! that is off clones no name.
//!
//! See `docs/10-web-console/06-query-log.md`, "The path of an answer".

use std::borrow::Cow;
use std::time::Duration;

use dns_proto::{Name, Rcode, RecordType};
use tadoru_core::Destination;

use crate::upstream::UpstreamProtocol;

/// The most steps one path keeps, its children included: the bound on the queries of one walk
/// (`Limits::queries`). The forwarding mode has fewer, one attempt per upstream or the retry count
/// plus one.
pub const MAX_STEPS: usize = 64;

/// The exchanges that one resolution had, in the order it started them.
///
/// Invariant: `steps.len() <= room <= MAX_STEPS`, and each step that this path or one of its
/// children recorded is kept once or counted once in `left_out`.
///
/// `Clone` for the answer of a chase across two routes, which joins the paths of both while each
/// half's own answer keeps its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    steps: Vec<Step>,
    /// Steps past the room, counted and not kept.
    left_out: u32,
    /// The steps this path can still keep: [`MAX_STEPS`] for the path of a query, and what the
    /// parent had left for a child.
    room: usize,
    /// Whether it records. `false` for [`Path::off`].
    on: bool,
}

/// One exchange with one address: one `Exchange` of the upstream client, or one half of a hedge.
/// Not one packet: a second send inside one exchange shows as `queries` of 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The server: its address and port, the form of the query log, or the name and port of an
    /// upstream that a proxy reaches by its name (`11-console-parity/08-outbound-proxy.md`). The
    /// address is the one the upstream was built with, never a canonical form of it.
    pub server: Destination,
    pub protocol: UpstreamProtocol,
    /// The zone that the walk asked. `None` in the forwarding mode.
    pub zone: Option<Name<'static>>,
    /// The name that went out, which is the shortened one where the walk minimised it.
    pub name: Name<'static>,
    pub qtype: RecordType,
    pub outcome: Outcome,
    /// The queries that this exchange charged, as `Exchange::queries` counts them.
    pub queries: u32,
    pub elapsed: Duration,
    pub purpose: Purpose,
}

/// What the reply of one exchange was to the resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Records of the type asked for, or an alias the walk followed.
    Answer,
    Referral,
    NoData,
    NxDomain,
    /// A reply with a code other than NOERROR and NXDOMAIN, such as SERVFAIL or REFUSED. Built
    /// from a reply through [`Outcome::of_reply`], so one reply has one word.
    Code(Rcode),
    /// A reply that the rules of the reader refused, such as a lame referral.
    Unusable,
    /// No reply in time.
    Timeout,
    /// A connection that failed.
    Failed,
    /// The half of a hedge that the walk did not read: dropped while it waited, or a reply that
    /// came after the other half won.
    Lost,
}

impl Outcome {
    /// What a reply with `rcode` says, where it is no referral: NOERROR is an answer with records
    /// and no data without them, NXDOMAIN is its own word, and every other code is
    /// [`Outcome::Code`]. The one way a reply becomes an outcome, so NOERROR and NXDOMAIN never
    /// show as a code.
    pub const fn of_reply(rcode: Rcode, has_answers: bool) -> Self {
        match rcode {
            Rcode::NOERROR if has_answers => Self::Answer,
            Rcode::NOERROR => Self::NoData,
            Rcode::NXDOMAIN => Self::NxDomain,
            code => Self::Code(code),
        }
    }

    /// Whether a server replied: an answer, a referral, a denial, or a code. The outcomes that
    /// [`Path::answered`] reads.
    const fn is_reply(self) -> bool {
        matches!(
            self,
            Self::Answer | Self::Referral | Self::NoData | Self::NxDomain | Self::Code(_)
        )
    }

    /// A stable label for the query log: lower case, and the name of the code for
    /// [`Outcome::Code`], such as `SERVFAIL`.
    pub fn label(self) -> Cow<'static, str> {
        Cow::Borrowed(match self {
            Self::Answer => "answer",
            Self::Referral => "referral",
            Self::NoData => "nodata",
            Self::NxDomain => "nxdomain",
            Self::Code(rcode) => return Cow::Owned(rcode.to_string()),
            Self::Unusable => "unusable",
            Self::Timeout => "timeout",
            Self::Failed => "failed",
            Self::Lost => "lost",
        })
    }
}

/// Why the resolution asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The question being resolved.
    Answer,
    /// The address of a name server.
    Lookup,
    /// A question of the chain of trust (`07-dnssec-validation/01-chain-of-trust.md`).
    Chain,
    /// The server's own question to an upstream at rest, sent before the question of the client
    /// (`02-forwarder-and-cache/05-latency-based-selection.md`).
    Probe,
}

impl Purpose {
    /// A stable label for the query log.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::Lookup => "lookup",
            Self::Chain => "chain",
            Self::Probe => "probe",
        }
    }
}

impl Path {
    /// A path that records, for a query that writes a row.
    ///
    /// No `Default`: a default that records would be the wrong path for a caller that writes no
    /// row, and one that records nothing would lose the path of a caller that does. Each caller
    /// names the one it means, and a take of a path leaves [`Path::off`] behind with
    /// `std::mem::replace`.
    #[allow(
        clippy::new_without_default,
        reason = "a path that records and one that does not are both plausible defaults"
    )]
    pub const fn new() -> Self {
        Self {
            steps: Vec::new(),
            left_out: 0,
            room: MAX_STEPS,
            on: true,
        }
    }

    /// A path that records nothing and allocates nothing, for a caller that writes no row.
    pub const fn off() -> Self {
        Self {
            steps: Vec::new(),
            left_out: 0,
            room: 0,
            on: false,
        }
    }

    /// Record one step, built by `step` only where this path records. Past the room, the step is
    /// counted in `left_out` and not built.
    pub fn record(&mut self, step: impl FnOnce() -> Step) {
        if !self.on {
            return;
        }
        if self.steps.len() < self.room {
            self.steps.push(step());
        } else {
            self.left_out = self.left_out.saturating_add(1);
        }
    }

    /// The path of a resolution that this one starts, with the room this one has left. Off where
    /// this is off.
    pub fn nested(&self) -> Self {
        match self.on {
            true => Self {
                room: self.room.saturating_sub(self.steps.len()),
                ..Self::new()
            },
            false => Self::off(),
        }
    }

    /// Append the steps of `child`. Each step of it with the purpose `Answer` takes `purpose`, and
    /// the others keep theirs, so a lookup inside a chain question stays a lookup. The room of this
    /// path is checked again, so it keeps [`MAX_STEPS`] at most whatever it recorded since
    /// [`Path::nested`]. Steps past it, and the `left_out` of the child, go to `left_out`.
    ///
    /// With `Purpose::Answer`, this joins two paths: the answer of a chase across two routes
    /// carries both, the first route first (ADR-179).
    pub fn absorb(&mut self, child: Self, purpose: Purpose) {
        if !self.on {
            return;
        }
        self.left_out = self.left_out.saturating_add(child.left_out);
        for mut step in child.steps {
            if self.steps.len() < self.room {
                if step.purpose == Purpose::Answer {
                    step.purpose = purpose;
                }
                self.steps.push(step);
            } else {
                self.left_out = self.left_out.saturating_add(1);
            }
        }
    }

    /// [`Path::absorb`], keeping `spare` places of the room free, so a step that must be kept comes
    /// after. A step that would take one of them goes to `left_out`. A race joins the paths of
    /// its losers so, and keeps a place for the step of the reply that went out
    /// (`11-console-parity/05-resolver-and-forwarders.md`, "The path of a race").
    pub(crate) fn absorb_leaving(&mut self, child: Self, purpose: Purpose, spare: usize) {
        if !self.on {
            return;
        }
        self.left_out = self.left_out.saturating_add(child.left_out);
        for mut step in child.steps {
            if self.steps.len().saturating_add(spare) < self.room {
                if step.purpose == Purpose::Answer {
                    step.purpose = purpose;
                }
                self.steps.push(step);
            } else {
                self.left_out = self.left_out.saturating_add(1);
            }
        }
    }

    /// Mark each step that [`Path::answered`] could read as [`Outcome::Lost`]: a step with the
    /// purpose `Answer` that a server replied to. A race marks so the step of a candidate whose
    /// reply did not go out. A timeout, a failure of a connection and a step of another purpose
    /// keep their outcome.
    pub(crate) fn lose_replies(&mut self) {
        for step in &mut self.steps {
            if step.purpose == Purpose::Answer && step.outcome.is_reply() {
                step.outcome = Outcome::Lost;
            }
        }
    }

    /// The steps kept, in the order they started.
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// How many steps were counted and not kept.
    pub const fn left_out(&self) -> u32 {
        self.left_out
    }

    /// The step whose reply the resolution answered with: the last one with the purpose `Answer`
    /// that a server replied to, a failure code included. A later timeout does not hide it, and a
    /// lookup, a chain question or a probe is never it. `None` where no such step was kept.
    pub fn answered(&self) -> Option<&Step> {
        self.steps
            .iter()
            .rev()
            .find(|step| step.purpose == Purpose::Answer && step.outcome.is_reply())
    }
}

#[cfg(test)]
impl Step {
    /// The address of the server, for a test whose servers all have one.
    pub(crate) fn socket(&self) -> std::net::SocketAddr {
        match &self.server {
            Destination::Address(socket) => *socket,
            Destination::Name { .. } => panic!("a step to {} has no address", self.server),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    /// A step to the server at `192.0.2.<last>`, so a test tells steps apart by their address.
    fn step(last: u8, outcome: Outcome, purpose: Purpose) -> Step {
        Step {
            server: Destination::Address(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)),
                53,
            )),
            protocol: UpstreamProtocol::Udp,
            zone: None,
            name: Name::from_text("example.com.").unwrap(),
            qtype: RecordType::A,
            outcome,
            queries: 1,
            elapsed: Duration::from_millis(5),
            purpose,
        }
    }

    /// `absorb_leaving` keeps `spare` places of the room free and counts each step past them in
    /// `left_out`, the `left_out` of the child included. A path that is off keeps nothing.
    /// `lose_replies` marks a reply to the question lost, and leaves a timeout and a chain question
    /// as they are. Breaks: ignore `spare` (the parent keeps 64); mark every step lost.
    #[test]
    fn a_join_keeps_its_spare_places_and_loses_only_replies() {
        let mut child = Path::new();
        for last in 0..70 {
            child.record(|| step(last, Outcome::Answer, Purpose::Answer));
        }
        assert_eq!(child.left_out(), 6);
        let mut parent = Path::new();
        parent.absorb_leaving(child.clone(), Purpose::Answer, 2);
        assert_eq!(parent.steps().len(), MAX_STEPS - 2);
        assert_eq!(parent.left_out(), 6 + 2);
        let mut off = Path::off();
        off.absorb_leaving(child, Purpose::Answer, 0);
        assert_eq!((off.steps().len(), off.left_out()), (0, 0));

        let mut path = Path::new();
        path.record(|| step(1, Outcome::Code(Rcode::SERVFAIL), Purpose::Answer));
        path.record(|| step(2, Outcome::Timeout, Purpose::Answer));
        path.record(|| step(3, Outcome::Answer, Purpose::Chain));
        path.record(|| step(4, Outcome::NxDomain, Purpose::Answer));
        path.lose_replies();
        let outcomes: Vec<Outcome> = path.steps().iter().map(|step| step.outcome).collect();
        assert_eq!(
            outcomes,
            [
                Outcome::Lost,
                Outcome::Timeout,
                Outcome::Answer,
                Outcome::Lost
            ]
        );
    }

    /// `absorb_leaving` gives the purpose of the call to each step of the child with the purpose
    /// `Answer`, and leaves the others as they are, as `absorb` does: a judgement joined as `Chain`
    /// keeps a lookup a lookup, and its answer step is a chain question (review R5C-01). Break:
    /// delete the re-tag in `absorb_leaving`, and the answer step stays `Answer`.
    #[test]
    fn a_join_gives_its_purpose_to_the_answer_steps_alone() {
        let mut child = Path::new();
        child.record(|| step(1, Outcome::Answer, Purpose::Answer));
        child.record(|| step(2, Outcome::Answer, Purpose::Lookup));
        let mut parent = Path::new();
        parent.absorb_leaving(child, Purpose::Chain, 0);
        assert_eq!(kept(&parent), [(1, Purpose::Chain), (2, Purpose::Lookup)]);
        assert_eq!(parent.answered(), None);
    }

    /// The last byte of the address of each step, and its purpose, in order.
    fn kept(path: &Path) -> Vec<(u8, Purpose)> {
        path.steps()
            .iter()
            .map(|step| match step.socket().ip() {
                IpAddr::V4(address) => (address.octets()[3], step.purpose),
                IpAddr::V6(_) => unreachable!("the tests use IPv4"),
            })
            .collect()
    }

    /// Record `count` steps numbered from `first`.
    fn fill(path: &mut Path, first: u8, count: u8) {
        for last in first..first + count {
            path.record(|| step(last, Outcome::Answer, Purpose::Answer));
        }
    }

    /// A path that is off never builds a step, and counts nothing. The control is a path that
    /// records, which builds it. Break: drop the check of `on` in `record`.
    #[test]
    fn a_path_that_is_off_never_builds_a_step() {
        let mut off = Path::off();
        let mut built = 0;
        off.record(|| {
            built += 1;
            step(1, Outcome::Answer, Purpose::Answer)
        });
        assert_eq!(built, 0);
        assert!(off.steps().is_empty());
        assert_eq!(off.left_out(), 0);

        let mut on = Path::new();
        on.record(|| {
            built += 1;
            step(1, Outcome::Answer, Purpose::Answer)
        });
        assert_eq!(built, 1);
        assert_eq!(kept(&on), vec![(1, Purpose::Answer)]);
    }

    /// A path keeps 64 steps, the first 64, and counts the rest without building them. Break: let
    /// `record` compare with `<=`.
    #[test]
    fn a_path_keeps_sixty_four_steps_and_counts_the_rest() {
        let mut path = Path::new();
        fill(&mut path, 1, 64);
        let mut built = false;
        for _ in 0..6 {
            path.record(|| {
                built = true;
                step(200, Outcome::Answer, Purpose::Answer)
            });
        }
        assert!(!built);
        assert_eq!(path.steps().len(), 64);
        assert_eq!(kept(&path).last(), Some(&(64, Purpose::Answer)));
        assert_eq!(path.left_out(), 6);
    }

    /// A step of the child with the purpose `Answer` takes the purpose of the call, and the others
    /// keep theirs. Break: give every step of the child the purpose of the call.
    #[test]
    fn only_the_answer_steps_of_a_child_take_the_purpose_of_the_call() {
        let mut parent = Path::new();
        parent.record(|| step(1, Outcome::Referral, Purpose::Answer));
        let mut child = parent.nested();
        child.record(|| step(2, Outcome::Answer, Purpose::Answer));
        child.record(|| step(3, Outcome::Answer, Purpose::Lookup));
        child.record(|| step(4, Outcome::Answer, Purpose::Probe));
        parent.absorb(child, Purpose::Chain);
        assert_eq!(
            kept(&parent),
            vec![
                (1, Purpose::Answer),
                (2, Purpose::Chain),
                (3, Purpose::Lookup),
                (4, Purpose::Probe),
            ]
        );
        assert_eq!(parent.left_out(), 0);
    }

    /// Three children in turn after a parent is partly full share what it has left: 60 steps, then
    /// a child of 2 (room 4), a child of 5 (room 2: 2 kept, 3 counted), and a child with a step and
    /// no room. Each step is kept or counted once: 64 kept and 4 counted of 68. Break: give each
    /// child `MAX_STEPS` of room, and drop the check of the room in `absorb`.
    #[test]
    fn children_in_turn_share_the_room_their_parent_has_left() {
        let mut parent = Path::new();
        fill(&mut parent, 1, 60);

        let mut first = parent.nested();
        fill(&mut first, 61, 2);
        parent.absorb(first, Purpose::Lookup);
        assert_eq!(parent.steps().len(), 62);
        assert_eq!(parent.left_out(), 0);

        let mut second = parent.nested();
        fill(&mut second, 63, 5);
        assert_eq!(second.steps().len(), 2);
        assert_eq!(second.left_out(), 3);
        parent.absorb(second, Purpose::Chain);
        assert_eq!(parent.steps().len(), 64);
        assert_eq!(parent.left_out(), 3);

        let mut third = parent.nested();
        fill(&mut third, 100, 1);
        assert!(third.steps().is_empty());
        parent.absorb(third, Purpose::Chain);

        assert_eq!(parent.steps().len(), 64);
        assert_eq!(parent.left_out(), 4);
        let tail: Vec<_> = kept(&parent).into_iter().skip(59).collect();
        assert_eq!(
            tail,
            vec![
                (60, Purpose::Answer),
                (61, Purpose::Lookup),
                (62, Purpose::Lookup),
                (63, Purpose::Chain),
                (64, Purpose::Chain),
            ]
        );
    }

    /// A grandchild shares the room of its parent and of the path above it. A parent of 60 has a
    /// child (room 4) that records one step and starts a grandchild (room 3), which records 4: 3
    /// kept, 1 counted. The lookup steps of the grandchild stay lookups when the child is absorbed
    /// as a chain question. Break: make `nested` read the room of the path of the query.
    #[test]
    fn a_grandchild_shares_the_room_of_every_path_above_it() {
        let mut parent = Path::new();
        fill(&mut parent, 1, 60);
        let mut child = parent.nested();
        fill(&mut child, 61, 1);
        let mut grandchild = child.nested();
        fill(&mut grandchild, 62, 4);
        assert_eq!(grandchild.steps().len(), 3);
        child.absorb(grandchild, Purpose::Lookup);
        assert_eq!(child.left_out(), 1);
        parent.absorb(child, Purpose::Chain);

        assert_eq!(parent.steps().len(), 64);
        assert_eq!(parent.left_out(), 1);
        let tail: Vec<_> = kept(&parent).into_iter().skip(60).collect();
        assert_eq!(
            tail,
            vec![
                (61, Purpose::Chain),
                (62, Purpose::Lookup),
                (63, Purpose::Lookup),
                (64, Purpose::Lookup),
            ]
        );
    }

    /// A parent that records after it made a child still keeps 64 steps at most: the child's room
    /// was read before, and `absorb` reads the room again. Break: drop the check of the room in
    /// `absorb`.
    #[test]
    fn a_parent_that_records_after_it_made_a_child_keeps_sixty_four() {
        let mut parent = Path::new();
        fill(&mut parent, 1, 62);
        let mut child = parent.nested();
        fill(&mut parent, 63, 2);
        fill(&mut child, 65, 2);
        assert_eq!(child.steps().len(), 2);
        parent.absorb(child, Purpose::Lookup);
        assert_eq!(parent.steps().len(), 64);
        assert_eq!(kept(&parent).last(), Some(&(64, Purpose::Answer)));
        assert_eq!(parent.left_out(), 2);
    }

    /// The paths of the two routes of a chase join, the first route first, under one bound: 40 and
    /// 30 steps keep 64 and count 6. Break: let `absorb` push past the room.
    #[test]
    fn two_paths_join_under_one_bound() {
        let mut first = Path::new();
        fill(&mut first, 1, 40);
        let mut second = Path::new();
        fill(&mut second, 101, 30);
        first.absorb(second, Purpose::Answer);
        assert_eq!(first.steps().len(), 64);
        assert_eq!(first.left_out(), 6);
        assert_eq!(kept(&first)[40], (101, Purpose::Answer));
        assert_eq!(kept(&first)[63], (124, Purpose::Answer));
    }

    /// A path that is off makes children that are off, and keeps nothing it absorbs, nor counts it.
    /// Break: let `nested` of an off path make a path that records.
    #[test]
    fn a_path_that_is_off_keeps_nothing_of_its_children() {
        let mut parent = Path::off();
        let mut child = parent.nested();
        fill(&mut child, 1, 3);
        assert!(child.steps().is_empty());

        let mut recording = Path::new();
        fill(&mut recording, 1, 3);
        parent.absorb(recording, Purpose::Lookup);
        assert!(parent.steps().is_empty());
        assert_eq!(parent.left_out(), 0);
    }

    /// The answered step is the last step of the question that a server replied to: past a later
    /// timeout, past a chain question and a probe, and a failure code counts. Break: drop the check
    /// of the purpose, or of the outcome.
    #[test]
    fn the_answered_step_is_the_last_reply_to_the_question() {
        let mut path = Path::new();
        path.record(|| step(1, Outcome::Code(Rcode::SERVFAIL), Purpose::Answer));
        path.record(|| step(2, Outcome::Answer, Purpose::Answer));
        path.record(|| step(3, Outcome::Timeout, Purpose::Answer));
        path.record(|| step(4, Outcome::Answer, Purpose::Chain));
        path.record(|| step(5, Outcome::Answer, Purpose::Probe));
        path.record(|| step(6, Outcome::Unusable, Purpose::Answer));
        let answered = path.answered().map(|step| step.socket().ip());
        assert_eq!(answered, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))));

        let mut failed = Path::new();
        failed.record(|| step(1, Outcome::Code(Rcode::SERVFAIL), Purpose::Answer));
        failed.record(|| step(2, Outcome::Timeout, Purpose::Answer));
        let answered = failed.answered().map(|step| step.socket().ip());
        assert_eq!(answered, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        let mut silent = Path::new();
        silent.record(|| step(1, Outcome::Timeout, Purpose::Answer));
        silent.record(|| step(2, Outcome::Lost, Purpose::Answer));
        assert_eq!(silent.answered(), None);
    }

    /// A reply becomes one word: NOERROR and NXDOMAIN are never a code, over every code there is.
    /// Break: drop the arm of NXDOMAIN in `of_reply`.
    #[test]
    fn a_reply_is_a_code_only_where_it_is_not_noerror_or_nxdomain() {
        for value in 0..=Rcode::MAX {
            let rcode = Rcode::new(value).unwrap();
            for has_answers in [false, true] {
                let outcome = Outcome::of_reply(rcode, has_answers);
                let expected = match (value, has_answers) {
                    (0, true) => Outcome::Answer,
                    (0, false) => Outcome::NoData,
                    (3, _) => Outcome::NxDomain,
                    _ => Outcome::Code(rcode),
                };
                assert_eq!(outcome, expected, "code {value}, answers {has_answers}");
            }
        }
    }

    /// The bound of a path is the bound of the queries of one walk, so a walk that spends its
    /// budget fits in its path. The two live apart, and this holds them together.
    #[test]
    fn a_path_holds_as_many_steps_as_a_walk_sends_queries() {
        assert_eq!(
            u32::try_from(MAX_STEPS).unwrap(),
            crate::walk::Limits::default().queries
        );
    }

    /// The words the query log stores, written out by hand from the design.
    #[test]
    fn each_outcome_and_purpose_has_its_word() {
        let outcomes = [
            (Outcome::Answer, "answer"),
            (Outcome::Referral, "referral"),
            (Outcome::NoData, "nodata"),
            (Outcome::NxDomain, "nxdomain"),
            (Outcome::Code(Rcode::SERVFAIL), "SERVFAIL"),
            (Outcome::Code(Rcode::REFUSED), "REFUSED"),
            (Outcome::Code(Rcode::new(42).unwrap()), "RCODE42"),
            (Outcome::Unusable, "unusable"),
            (Outcome::Timeout, "timeout"),
            (Outcome::Failed, "failed"),
            (Outcome::Lost, "lost"),
        ];
        for (outcome, word) in outcomes {
            assert_eq!(outcome.label(), word);
        }
        let purposes = [
            (Purpose::Answer, "answer"),
            (Purpose::Lookup, "lookup"),
            (Purpose::Chain, "chain"),
            (Purpose::Probe, "probe"),
        ];
        for (purpose, word) in purposes {
            assert_eq!(purpose.label(), word);
        }
    }
}
