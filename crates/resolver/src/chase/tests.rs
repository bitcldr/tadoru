#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::chain::ChainReply;
use crate::delegation::{Delegation, Known, Source};
use crate::signature::CryptoLimits;
use dns_proto::{DigestType, Ds, Nsec, Nsec3, Nsec3Hash, Opcode, Soa, TypeBitmap};
use std::time::UNIX_EPOCH;
use tadoru_core::NegativeAnchor;

use super::testing::{NOW, Signed};

mod copy;

const HOUR: Duration = Duration::from_secs(3_600);

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(3_600).unwrap(), rdata)
}

fn a(owner: &str) -> Record<'static> {
    record(owner, RData::A([192, 0, 2, 1].into()))
}

fn soa(apex: &str) -> Record<'static> {
    record(
        apex,
        RData::Soa(Soa {
            mname: name("ns1.example"),
            rname: name("hostmaster.example"),
            serial: dns_proto::Serial::new(1),
            refresh: 3_600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }),
    )
}

fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    let mut all = types.to_vec();
    all.extend([RecordType::NSEC, RecordType::RRSIG]);
    record(
        owner,
        RData::Nsec(Nsec {
            next_domain_name: name(next),
            type_bit_maps: TypeBitmap::from_types(&all),
        }),
    )
}

/// An NSEC3 record of `zone`, with a TTL of 60 seconds. `owner` and `next` are hashes in
/// base32hex.
fn nsec3_at(
    zone: &str,
    flags: u8,
    owner: &str,
    next: &str,
    types: &[RecordType],
) -> Record<'static> {
    nsec3_of(zone, flags, 12, owner, next, types)
}

/// [`nsec3_at`] with `iterations` in place of 12.
fn nsec3_of(
    zone: &str,
    flags: u8,
    iterations: u16,
    owner: &str,
    next: &str,
    types: &[RecordType],
) -> Record<'static> {
    let next = Nsec3::hash_from_base32hex(next.as_bytes()).unwrap();
    let data = Nsec3::new(
        Nsec3Hash::SHA1,
        flags,
        iterations,
        vec![0xAA, 0xBB, 0xCC, 0xDD],
        next,
        TypeBitmap::from_types(types),
    )
    .unwrap();
    let owner = if zone == "." {
        name(owner)
    } else {
        name(&format!("{owner}.{zone}"))
    };
    Record::new(owner, Class::IN, Ttl::new(60).unwrap(), RData::Nsec3(data))
}

/// An NSEC3 record of the RFC 5155 appendix A zone, with a TTL of 60 seconds. `owner` and
/// `next` are hashes in base32hex.
fn nsec3(flags: u8, owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    nsec3_at("example", flags, owner, next, types)
}

fn dname(owner: &str, target: &str) -> Record<'static> {
    record(owner, RData::Dname(name(target)))
}

/// A zone signed for the test, with one key that signs everything.
fn message(
    qname: &str,
    qtype: RecordType,
    rcode: Rcode,
    answers: Vec<Record<'static>>,
    authorities: Vec<Record<'static>>,
) -> Message<'static> {
    let query = Message::query(
        1,
        Opcode::QUERY,
        Question {
            name: name(qname),
            qtype,
            qclass: Class::IN,
        },
    );
    let mut reply = Message::response_to(&query, 4096).into_owned();
    reply.set_rcode(rcode);
    reply.answers = answers;
    reply.authorities = authorities;
    reply
}

fn question(qname: &str, qtype: RecordType) -> Question<'static> {
    Question {
        name: name(qname),
        qtype,
        qclass: Class::IN,
    }
}

/// A signed root, `example` signed below it, and the replies to the chain questions.
struct World {
    root: Signed,
    example: Signed,
    replies: HashMap<(Name<'static>, RecordType), Message<'static>>,
    /// The reply to any question the map does not hold, where there is one.
    fallback: Option<Message<'static>>,
    chain: Chain,
    anchors: TrustAnchors,
    negative: NegativeAnchors,
    /// The apex of a zone this server holds as primary, where there is one. A chain question
    /// goes there by the route `Policy::chain_route` reads: a DS question by the parent of
    /// its name, every other by its name.
    local: Option<Name<'static>>,
    wall: Wall,
}

impl World {
    fn new() -> Self {
        let root = Signed::new(".");
        let example = Signed::new("example");
        let mut world = Self {
            anchors: root.anchor(),
            root,
            example,
            replies: HashMap::new(),
            fallback: None,
            chain: Chain::default(),
            negative: NegativeAnchors::default(),
            local: None,
            wall: Wall::Checked(SerialTime::from_unix(u64::from(NOW))),
        };
        let root_keys = world.root.key_set();
        world.answer(".", RecordType::DNSKEY, root_keys);
        let ds = world.root.sign(vec![world.example.ds()]);
        world.answer("example", RecordType::DS, ds);
        let keys = world.example.key_set();
        world.answer("example", RecordType::DNSKEY, keys);
        world
    }

    fn answer(&mut self, owner: &str, qtype: RecordType, answers: Vec<Record<'static>>) {
        let reply = message(owner, qtype, Rcode::NOERROR, answers, vec![]);
        self.replies.insert((name(owner), qtype), reply);
    }

    fn reply(&mut self, owner: &str, qtype: RecordType, reply: Message<'static>) {
        self.replies.insert((name(owner), qtype), reply);
    }

    /// Drive the chase to its end, as a driver does, and answer what it ended with and the
    /// questions it asked.
    fn run(
        &self,
        chase: &mut Chase,
        cuts: Option<&Delegations>,
    ) -> (Chased, Vec<Question<'static>>) {
        let lookup = |_: &Name<'_>| &self.chain;
        let trust = Trust {
            anchors: &self.anchors,
            chains: &lookup,
            cuts,
            wall: self.wall,
            negative: &self.negative,
            system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
            read_at: std::time::Instant::now(),
            support: Support::default(),
            failure_ttl: Duration::from_secs(60),
            seen: None,
        };
        let now = Instant::now();
        let mut asked = Vec::new();
        loop {
            match chase.next(&trust, now) {
                Chased::Ask(question) => {
                    if self.routes_locally(&question) {
                        chase.hear_local(&question);
                        asked.push(question);
                        continue;
                    }
                    let key = (question.name.clone(), question.qtype);
                    let reply = self.replies.get(&key).or(self.fallback.as_ref());
                    chase.hear(&question, reply, None);
                    asked.push(question);
                    assert!(asked.len() <= MOST_QUESTIONS, "the budget holds");
                }
                other => return (other, asked),
            }
        }
    }

    /// Whether the route of a chain question is the local zone.
    fn routes_locally(&self, question: &Question<'_>) -> bool {
        let Some(apex) = &self.local else {
            return false;
        };
        let routed = match question.qtype == RecordType::DS {
            true => question
                .name
                .parent()
                .map_or_else(Name::root, Name::into_owned),
            false => question.name.clone().into_owned(),
        };
        routed.is_subdomain_of(apex)
    }

    /// [`World::run`], with each reply heard with `bound` and each step at `now`, as a driver
    /// that read the replies earlier than it steps.
    fn run_heard(&self, chase: &mut Chase, now: Instant, bound: Option<ReplyBound>) -> Chased {
        let lookup = |_: &Name<'_>| &self.chain;
        let trust = Trust {
            anchors: &self.anchors,
            chains: &lookup,
            cuts: None,
            wall: self.wall,
            negative: &self.negative,
            system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
            read_at: std::time::Instant::now(),
            support: Support::default(),
            failure_ttl: Duration::from_secs(60),
            seen: None,
        };
        loop {
            match chase.next(&trust, now) {
                Chased::Ask(question) => {
                    let key = (question.name.clone(), question.qtype);
                    chase.hear(&question, self.replies.get(&key), bound.clone());
                }
                other => return other,
            }
        }
    }

    /// Drive `chase` to its end at `now` under `trust`, hearing each reply of this world with
    /// the bound that `bound` gives its question. `between` sees each question before its
    /// reply is heard, which is where a test changes the store under the chase.
    fn drive(
        &self,
        chase: &mut Chase,
        trust: &Trust<'_>,
        now: Instant,
        bound: impl Fn(&Question<'_>) -> Option<ReplyBound>,
        mut between: impl FnMut(&Question<'static>),
    ) -> Chased {
        loop {
            match chase.next(trust, now) {
                Chased::Ask(asked) => {
                    between(&asked);
                    let key = (asked.name.clone(), asked.qtype);
                    chase.hear(&asked, self.replies.get(&key), bound(&asked));
                }
                other => return other,
            }
        }
    }

    /// The trust of [`World::run`], with the store of this world, on `wall`.
    fn trust<'a>(&'a self, lookup: &'a dyn Fn(&Name<'_>) -> &'a Chain, wall: Wall) -> Trust<'a> {
        Trust {
            anchors: &self.anchors,
            chains: lookup,
            cuts: None,
            wall,
            negative: &self.negative,
            system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
            read_at: std::time::Instant::now(),
            support: Support::default(),
            failure_ttl: Duration::from_secs(60),
            seen: None,
        }
    }

    /// The verdict on `reply` to `qname qtype`, and the questions asked.
    fn judge(&self, reply: &Message<'_>, speaker: Speaker) -> (Verdict, Vec<Question<'static>>) {
        let asked = &reply.questions[0];
        let mut chase = Chase::new(reply, asked, speaker);
        match self.run(&mut chase, None) {
            (Chased::Done(verdict), questions) => (verdict, questions),
            (other, _) => panic!("the chase ended with {other:?}"),
        }
    }
}

/// A link lives no longer than the TTL of the replies it rests on, counted from their receipt,
/// however late the step that proves it runs. The key sets of the test world
/// give a link of 3600 seconds. Heard to run out 5 seconds after the step, both links end then.
/// Heard to have run out before the step, or with a TTL of 0 (run out at the step itself),
/// neither link is stored. The verdict is Secure in every case: the chase uses what it heard.
/// Control: no end given, and the links live their TTL. Break: drop the cap in `establish`,
/// and the links live 3600 seconds in every case.
#[test]
fn a_link_lives_no_longer_than_the_replies_it_rests_on() {
    let now = Instant::now();
    let five = Duration::from_secs(5);
    let cases = [
        (None, Some(now + Duration::from_secs(3600))),
        (Some(now + five), Some(now + five)),
        (Some(now - five), None),
        (Some(now), None),
    ];
    for (expires_at, link_ends) in cases {
        let world = World::new();
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let bound = expires_at.map(|end| ReplyBound::new(end, &world.chain));
        let ended = world.run_heard(&mut chase, now, bound);
        let Chased::Done(verdict) = ended else {
            panic!("{expires_at:?}: the chase ended with {ended:?}");
        };
        assert_eq!(verdict.validation, Validation::Secure, "{expires_at:?}");
        for apex in [".", "example"] {
            assert_eq!(
                world
                    .chain
                    .get(&name(apex), now)
                    .map(|proved| proved.expires_at()),
                link_ends,
                "{expires_at:?}: the link of {apex}"
            );
        }
    }
}

/// A link is not stored where the store of a reply it rests on was flushed since the reply's
/// leader began to ask, as the probe of a negative trust anchor flushes the links below its
/// name. The verdict is Secure: the chase uses what it heard.
/// Control: no flush, and both links are stored. Break: drop the check of the epoch at the
/// write in `establish`, and the links are stored after the flush.
#[test]
fn a_link_is_not_stored_from_evidence_of_before_a_flush_of_its_store() {
    let now = Instant::now();
    for flushed in [false, true] {
        let world = World::new();
        let bound = ReplyBound::new(now + Duration::from_secs(300), &world.chain);
        if flushed {
            world
                .chain
                .flush(&tadoru_core::cached::Flush::Below(name("elsewhere")));
        }
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let ended = world.run_heard(&mut chase, now, Some(bound));
        let Chased::Done(verdict) = ended else {
            panic!("{flushed}: the chase ended with {ended:?}");
        };
        assert_eq!(verdict.validation, Validation::Secure, "{flushed}");
        for apex in [".", "example"] {
            assert_eq!(
                world.chain.get(&name(apex), now).is_some(),
                !flushed,
                "{flushed}: the link of {apex}"
            );
        }
    }
}

/// A child is not stored from a parent state that the chase read before a flush of its store,
/// where the flush puts the parent back before the write. The store holds `example` Insecure,
/// and the chase reads it for the first set of the answer. At the SOA question of the second
/// set, between that read and the write of `sub.example`, the test flushes `example` as the
/// probe of a negative trust anchor does, and puts `example` back: Insecure, or Secure as a
/// probe that proved it finds it. The flush moves the epoch of the store alone, or the count of
/// the server too. The chase proves `sub.example` Insecure from the state it kept, and the
/// store holds no link of `sub.example`. Control: no flush, and the link is stored. Break: give
/// a state that the chase read from the store an empty fence (`kept_of`), and the cases with
/// the epoch alone store it.
#[test]
fn a_child_of_a_parent_flushed_and_proved_again_is_not_stored() {
    let now = Instant::now();
    let cases = [
        (None, false),
        (Some(false), false),
        (Some(true), false),
        (Some(false), true),
        (Some(true), true),
    ];
    for (flushed, secure) in cases {
        let mut world = World::new();
        for (owner, apex) in [("a.example", "example"), ("b.sub.example", "sub.example")] {
            let reply = message(
                owner,
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa(apex)],
            );
            world.reply(owner, RecordType::SOA, reply);
        }
        let world = world;
        let put = |secure: bool| {
            let link = match secure {
                true => secure_link(&world.example),
                false => Link::Insecure(Unsigned::Proved),
            };
            let lives = Duration::from_secs(300);
            let under = Above::Anchor;
            assert!(
                world
                    .chain
                    .insert(name("example"), link, lives, under, Grounds::NONE, now)
            );
        };
        put(false);
        let reply = message(
            "a.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("a.example"), a("b.sub.example")],
            vec![],
        );
        let flushes = tadoru_core::Flushes::default();
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = Trust {
            seen: Some((flushes.seen(), &flushes)),
            ..world.trust(&lookup, world.wall)
        };
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let barrier = question("b.sub.example", RecordType::SOA);
        let mut crossed = false;
        let ended = world.drive(
            &mut chase,
            &trust,
            now,
            |_| None,
            |asked| {
                let Some(counted) = flushed.filter(|_| *asked == barrier) else {
                    return;
                };
                let running = counted.then(|| flushes.begin());
                world
                    .chain
                    .flush(&tadoru_core::cached::Flush::Below(name("example")));
                drop(running);
                put(secure);
                crossed = true;
            },
        );
        let case = format!("{flushed:?} {secure}");
        assert!(matches!(ended, Chased::Done(_)), "{case}: {ended:?}");
        assert_eq!(
            crossed,
            flushed.is_some(),
            "{case}: the barrier was crossed"
        );
        assert_eq!(
            world.chain.get(&name("sub.example"), now).is_some(),
            flushed.is_none(),
            "{case}: the link of sub.example"
        );
    }
}

/// The DNSKEY set of `signed`, as a Secure link holds it.
fn secure_link(signed: &Signed) -> Link {
    let keys = sets_of(&signed.key_set())
        .into_iter()
        .find(|set| set.rtype() == RecordType::DNSKEY)
        .unwrap();
    Link::Secure { keys }
}

/// A Bogus link that DS evidence signed across a cut makes is not stored where the store that
/// says the cut is there was flushed between the read of the cut and the write. The cut,
/// `sub.example` Secure, is in a store of its own, and every other link in the store of the
/// world. The DS set of `x.sub.example` is signed by `example`, a replay across the cut. The
/// chase runs on a thread and pauses before the write of `x.sub.example`. There the test
/// flushes the store of the cut and puts the cut back, which leaves the store of the write and
/// its epoch as they were. The verdict is Bogus, and the store holds no link of
/// `x.sub.example`. Control: no flush, and the Bogus link is stored. Break: `cut_at` gives an
/// empty fence for a link of a store, and the Bogus link is stored after the flush.
#[test]
fn a_bogus_link_from_a_cut_of_before_a_flush_is_not_stored() {
    let now = Instant::now();
    let deep = name("x.sub.example");
    for flushed in [false, true] {
        let mut world = World::new();
        let sub = Signed::new("sub.example");
        let target = Signed::new("x.sub.example");
        let replayed = world.example.sign(vec![target.ds()]);
        world.answer("x.sub.example", RecordType::DS, replayed);
        world.answer("x.sub.example", RecordType::DNSKEY, target.key_set());
        let world = world;
        let cuts = Chain::default();
        let put = || {
            let link = secure_link(&sub);
            let under = Above::Anchor;
            assert!(cuts.insert(name("sub.example"), link, HOUR, under, Grounds::NONE, now));
        };
        put();
        let reply = message(
            "www.x.sub.example",
            RecordType::A,
            Rcode::NOERROR,
            target.sign(vec![a("www.x.sub.example")]),
            vec![],
        );
        let ended = std::thread::scope(|scope| {
            let pause = crate::chain::pause::Pause::before_write(&world.chain, &deep);
            let chasing = scope.spawn(|| {
                let sub_example = name("sub.example");
                let lookup = |zone: &Name<'_>| match *zone == sub_example {
                    true => &cuts,
                    false => &world.chain,
                };
                let trust = world.trust(&lookup, world.wall);
                let mut chase =
                    Chase::new(&reply, &reply.questions[0], Speaker::Zone(deep.clone()));
                world.drive(&mut chase, &trust, now, |_| None, |_| {})
            });
            pause.reached();
            if flushed {
                cuts.flush(&tadoru_core::cached::Flush::Below(name("sub.example")));
                put();
            }
            pause.release();
            chasing.join().unwrap()
        });
        let Chased::Done(verdict) = ended else {
            panic!("{flushed}: the chase ended with {ended:?}");
        };
        assert_eq!(verdict.validation, Validation::Bogus(Fault::SignerOutside));
        assert_eq!(
            world
                .chain
                .get(&deep, now)
                .map(|proved| proved.link().clone()),
            (!flushed).then_some(Link::Bogus(Fault::SignerOutside)),
            "{flushed}: the link of x.sub.example"
        );
    }
}

/// The DS evidence of `x.sub.example` in [`under_a_kept_inside`].
#[derive(Debug, Clone, Copy)]
enum Below {
    /// A DS set signed by `sub.example`.
    Signed,
    /// An NSEC denial signed by `sub.example`.
    Denied,
    /// A NODATA reply with no proof, judged under the zone above it.
    Unproved,
}

/// A chase that keeps `sub.example` as `Inside` `example`, read from the store, and then proves
/// `x.sub.example` from DS evidence that it hears after the question, as `below` says. Where
/// `flushed`, the test flushes `example` at that question, as the probe of a negative trust
/// anchor does, and puts `example` back Secure, as a probe that proved it finds it. The bound
/// of each reply is read when the chase hears it, after the flush, so the evidence of the child
/// itself is fresh. Answers the link that the store holds at `x.sub.example`.
fn under_a_kept_inside(below: Below, flushed: bool) -> Option<Link> {
    let now = Instant::now();
    let mut world = World::new();
    let sub = Signed::new("sub.example");
    let deep = Signed::new("x.sub.example");
    let evidence = match below {
        Below::Signed => message(
            "x.sub.example",
            RecordType::DS,
            Rcode::NOERROR,
            sub.sign(vec![deep.ds()]),
            vec![],
        ),
        Below::Denied => message(
            "x.sub.example",
            RecordType::DS,
            Rcode::NOERROR,
            vec![],
            sub.sign(vec![nsec(
                "x.sub.example",
                "z.sub.example",
                &[RecordType::NS],
            )]),
        ),
        Below::Unproved => message(
            "x.sub.example",
            RecordType::DS,
            Rcode::NOERROR,
            vec![],
            vec![],
        ),
    };
    world.reply("x.sub.example", RecordType::DS, evidence);
    let world = world;
    let example = || {
        let link = secure_link(&world.example);
        assert!(world.chain.insert(
            name("example"),
            link,
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
    };
    example();
    let inside = Link::Inside {
        apex: name("example"),
    };
    let under = Above::Zone(&name("example"));
    assert!(
        world
            .chain
            .insert(name("sub.example"), inside, HOUR, under, Grounds::NONE, now)
    );
    let mut answers = sub.sign(vec![a("a.sub.example")]);
    answers.extend(deep.sign(vec![a("www.x.sub.example")]));
    let reply = message(
        "a.sub.example",
        RecordType::A,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
    let lookup = |_: &Name<'_>| &world.chain;
    let trust = world.trust(&lookup, world.wall);
    let barrier = question("x.sub.example", RecordType::DS);
    let mut crossed = false;
    let bound = |_: &Question<'_>| Some(ReplyBound::new(now + HOUR, &world.chain));
    let ended = world.drive(&mut chase, &trust, now, bound, |asked| {
        if flushed && *asked == barrier {
            world
                .chain
                .flush(&tadoru_core::cached::Flush::Below(name("example")));
            example();
            crossed = true;
        }
    });
    assert!(
        matches!(ended, Chased::Done(_)),
        "{below:?} {flushed}: {ended:?}"
    );
    assert_eq!(crossed, flushed, "{below:?}: the barrier was crossed");
    world
        .chain
        .get(&name("x.sub.example"), now)
        .map(|proved| proved.link().clone())
}

/// A Bogus child of a parent that the chase kept as `Inside` is not stored where a flush came
/// between the read of the parent and the write, though the evidence of the child is fresh.
/// The DS set of `x.sub.example` is signed by `sub.example`,
/// which the chase read from the store as no zone, so `by_ds` makes the child Bogus. Control: no
/// flush, and the Bogus link is stored. Break: give that Bogus no fence (`Established::alone`
/// in the `Inside` arm of `by_ds`), and it is stored after the flush.
#[test]
fn a_bogus_child_by_ds_of_a_kept_inside_parent_is_not_stored_after_a_flush() {
    let bogus = Some(Link::Bogus(Fault::SignerOutside));
    assert_eq!(under_a_kept_inside(Below::Signed, false), bogus, "control");
    assert_eq!(
        under_a_kept_inside(Below::Signed, true),
        None,
        "after the flush"
    );
}

/// The same for a denial: the NSEC proof of no DS at `x.sub.example` is signed by `sub.example`,
/// so `by_denial` makes the child Bogus. Control: no flush, and the Bogus
/// link is stored. Break: `Established::alone` in the `Inside` arm of `by_denial`.
#[test]
fn a_bogus_child_by_denial_of_a_kept_inside_parent_is_not_stored_after_a_flush() {
    let bogus = Some(Link::Bogus(Fault::SignerOutside));
    assert_eq!(under_a_kept_inside(Below::Denied, false), bogus, "control");
    assert_eq!(
        under_a_kept_inside(Below::Denied, true),
        None,
        "after the flush"
    );
}

/// A child judged under the zone that `establish_apex` reaches through a kept `Inside` state
/// rests on that state too. The DS reply of `x.sub.example`
/// holds no proof, so the chase judges it under the zone above, `sub.example`, which it kept as
/// `Inside` `example`, and reads `example` from the store after the flush: Secure, so the child
/// is Bogus. Control: no flush, and the Bogus link is stored. Break: drop the join of the fences
/// of the `Inside` states followed in `establish_apex`, and it is stored after the flush.
#[test]
fn a_bogus_child_under_a_followed_inside_state_is_not_stored_after_a_flush() {
    let bogus = Some(Link::Bogus(Fault::RrsigsMissing));
    assert_eq!(
        under_a_kept_inside(Below::Unproved, false),
        bogus,
        "control"
    );
    assert_eq!(
        under_a_kept_inside(Below::Unproved, true),
        None,
        "after the flush"
    );
}

/// A child ends by the parent proof that the chase used, whatever parent link the store holds
/// when the chase writes the child.
///
/// Case a, Secure by DS. The reply to `. DNSKEY` runs out in 60 seconds (T1), and every other in
/// an hour. At the question for the keys of `example`, the root is stored and `example` is not
/// yet. There the test stores another root link, of an hour (T2). `example` ends at T1, and the
/// answer under it lives 60 seconds.
///
/// Case b, Insecure from a kept parent. The chase reads `example` Insecure from the store, for
/// 30 seconds (T1). At the SOA question of a name in `sub.example`, the test stores another such
/// link, of an hour. `sub.example` ends at T1, not at `failure_ttl` (60 seconds).
///
/// Control: no other link, and the same ends. Break: drop the cap by the parent state in
/// `establish_kept`. Case a then ends at T2, and case b at 60 seconds.
#[test]
fn a_child_ends_by_the_parent_keys_that_proved_it() {
    let now = Instant::now();
    let after = |seconds: u64| now + Duration::from_secs(seconds);
    for replaced in [false, true] {
        let world = World::new();
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = world.trust(&lookup, world.wall);
        let root_keys = question(".", RecordType::DNSKEY);
        let example_keys = question("example", RecordType::DNSKEY);
        let bound = |asked: &Question<'_>| {
            let lives = if *asked == root_keys { 60 } else { 3_600 };
            Some(ReplyBound::new(after(lives), &world.chain))
        };
        let mut crossed = false;
        let ended = world.drive(&mut chase, &trust, now, bound, |asked| {
            if replaced && *asked == example_keys {
                let link = secure_link(&world.root);
                assert!(world.chain.insert(
                    Name::root(),
                    link,
                    HOUR,
                    Above::Anchor,
                    Grounds::NONE,
                    now
                ));
                crossed = true;
            }
        });
        assert_eq!(crossed, replaced, "the barrier was crossed");
        let Chased::Done(verdict) = ended else {
            panic!("{replaced}: the chase ended with {ended:?}");
        };
        assert_eq!(verdict.validation, Validation::Secure, "{replaced}");
        assert_eq!(
            verdict.sets[0].ttl,
            Some(Ttl::new(60).unwrap()),
            "{replaced}"
        );
        let ends = |apex: &str| world.chain.get(&name(apex), now).map(|p| p.expires_at());
        let root = if replaced { after(3_600) } else { after(60) };
        assert_eq!(ends("."), Some(root), "{replaced}: the root link");
        assert_eq!(ends("example"), Some(after(60)), "{replaced}: case a");
    }
    for replaced in [false, true] {
        let mut world = World::new();
        for (owner, apex) in [("a.example", "example"), ("b.sub.example", "sub.example")] {
            let soa = message(
                owner,
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa(apex)],
            );
            world.reply(owner, RecordType::SOA, soa);
        }
        let world = world;
        let insecure = |lives: Duration| {
            let link = Link::Insecure(Unsigned::Proved);
            assert!(world.chain.insert(
                name("example"),
                link,
                lives,
                Above::Anchor,
                Grounds::NONE,
                now
            ));
        };
        insecure(Duration::from_secs(30));
        let answers = vec![a("a.example"), a("b.sub.example")];
        let reply = message("a.example", RecordType::A, Rcode::NOERROR, answers, vec![]);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = world.trust(&lookup, world.wall);
        let barrier = question("b.sub.example", RecordType::SOA);
        let ended = world.drive(
            &mut chase,
            &trust,
            now,
            |_| None,
            |asked| {
                if replaced && *asked == barrier {
                    insecure(HOUR);
                }
            },
        );
        assert!(matches!(ended, Chased::Done(_)), "{replaced}: {ended:?}");
        assert_eq!(
            world
                .chain
                .get(&name("sub.example"), now)
                .map(|p| p.expires_at()),
            Some(after(30)),
            "{replaced}: case b"
        );
    }
}

/// A Secure state that the store refused ends with the lifetime the chase gave it, after every
/// cap, so the state that judges the answers ends with the link that the chase would store.
/// The store is flushed after the replies were heard, so it refuses
/// every link. On a clock nobody confirmed, `example` then ends in `INDETERMINATE_TTL`, 30
/// seconds. Control: on a checked clock it ends in an hour, the TTL of its replies. Break: drop
/// the last cap of the Secure end in `establish_kept`, and the unconfirmed case ends in an hour.
#[test]
fn a_refused_secure_state_ends_with_its_lifetime() {
    let now = Instant::now();
    let serial = SerialTime::from_unix(u64::from(NOW));
    for (wall, lives) in [
        (Wall::Checked(serial), 3_600),
        (Wall::Unconfirmed(serial), 30),
    ] {
        let world = World::new();
        let bound = ReplyBound::new(now + HOUR, &world.chain);
        world
            .chain
            .flush(&tadoru_core::cached::Flush::Below(name("elsewhere")));
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = world.trust(&lookup, wall);
        let ended = world.drive(&mut chase, &trust, now, |_| Some(bound.clone()), |_| {});
        assert!(matches!(ended, Chased::Done(_)), "{wall:?}: {ended:?}");
        assert!(world.chain.get(&name("example"), now).is_none(), "{wall:?}");
        let kept = chase.zones.get(&name("example")).unwrap();
        let end = now + Duration::from_secs(lives);
        assert!(
            matches!(kept.zone, Zone::Secure { expires_at, .. } if expires_at == end),
            "{wall:?}: {:?}",
            kept.zone
        );
        assert_eq!(kept.basis.ends, Some(end), "{wall:?}");
    }
}

fn www(world: &World) -> Message<'static> {
    let answers = world.example.sign(vec![a("www.example")]);
    message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        answers,
        vec![],
    )
}

/// A zone this server holds at a signed public name takes the place of the signed zone. An
/// unsigned answer below its apex reads Insecure as an operator's choice: the question for the
/// owner's SOA goes to the local zone, which answers no chain question. Without the local zone,
/// the same answer has no SOA to read and stays unresolved.
#[test]
fn an_unsigned_answer_in_a_local_zone_reads_insecure() {
    let reply = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.example")],
        vec![],
    );
    let mut world = World::new();
    world.local = Some(name("example"));
    let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
    assert_eq!(asked, [question("www.example", RecordType::SOA)]);

    world.local = None;
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
    let (ended, _) = world.run(&mut chase, None);
    assert!(matches!(ended, Chased::Unresolvable), "{ended:?}");
}

/// A child below a local zone, answered by a forward at the cut: the DS question for the child
/// goes by its parent to the local zone, so the child reads Insecure as an operator's choice.
#[test]
fn a_child_of_a_local_zone_reads_insecure() {
    let reply = message(
        "www.sub.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.sub.example")],
        vec![],
    );
    let mut world = World::new();
    world.local = Some(name("example"));
    let (verdict, asked) = world.judge(&reply, Speaker::Zone(name("sub.example")));
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
    assert!(
        asked.contains(&question("sub.example", RecordType::DS)),
        "{asked:?}"
    );
}

/// The DS set of a name is data of the zone above it. An unsigned DS answer at the apex of a
/// local zone is judged under the parent, here the signed root, where a denial with no proof
/// is Bogus. Review found an upstream DS answer for such an apex taken out of validation.
#[test]
fn a_ds_answer_at_a_local_apex_is_judged_under_the_parent() {
    let reply = message("example", RecordType::DS, Rcode::NOERROR, vec![], vec![]);
    let mut world = World::new();
    let root_soa = world.root.sign(vec![soa(".")]);
    world.answer(".", RecordType::SOA, root_soa);
    world.local = Some(name("example"));
    let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
    assert!(
        matches!(verdict.validation, Validation::Bogus(_)),
        "{verdict:?}"
    );
    assert!(asked.contains(&question(".", RecordType::SOA)), "{asked:?}");
}

/// The same for an NXDOMAIN, whose denial carries no type of its own. Review found it read
/// Insecure through the local zone.
#[test]
fn an_nxdomain_for_a_ds_question_at_a_local_apex_is_judged_under_the_parent() {
    let reply = message("example", RecordType::DS, Rcode::NXDOMAIN, vec![], vec![]);
    let mut world = World::new();
    let root_soa = world.root.sign(vec![soa(".")]);
    world.answer(".", RecordType::SOA, root_soa);
    world.local = Some(name("example"));
    let (verdict, _) = world.judge(&reply, Speaker::Resolver);
    assert!(
        matches!(verdict.validation, Validation::Bogus(_)),
        "{verdict:?}"
    );
}

/// The same where the reply carries an SOA at the apex itself, which names the zone below the
/// DS data rather than the zone that holds it. Found by review.
#[test]
fn a_ds_denial_with_an_soa_at_a_local_apex_is_judged_under_the_parent() {
    let reply = message(
        "example",
        RecordType::DS,
        Rcode::NXDOMAIN,
        vec![],
        vec![soa("example")],
    );
    let mut world = World::new();
    let root_soa = world.root.sign(vec![soa(".")]);
    world.answer(".", RecordType::SOA, root_soa);
    world.local = Some(name("example"));
    let (verdict, _) = world.judge(&reply, Speaker::Resolver);
    assert!(
        matches!(verdict.validation, Validation::Bogus(_)),
        "{verdict:?}"
    );
}

/// DS data is data of the zone above its owner, with no local zone involved too. An unproved
/// DS denial for a child of a signed zone is judged under that zone, where it is Bogus, and
/// the SOA of the child is never asked. Review found it judged under the child, which reads
/// Insecure where the child is unsigned.
#[test]
fn a_ds_denial_is_judged_under_the_zone_above_its_owner() {
    let reply = message(
        "child.example",
        RecordType::DS,
        Rcode::NOERROR,
        vec![],
        vec![],
    );
    let mut world = World::new();
    let example_soa = world.example.sign(vec![soa("example")]);
    world.answer("example", RecordType::SOA, example_soa);
    let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
    assert!(
        matches!(verdict.validation, Validation::Bogus(_)),
        "{verdict:?}"
    );
    assert!(
        !asked.contains(&question("child.example", RecordType::SOA)),
        "{asked:?}"
    );
}

/// DS data below the apex of a local zone is data of that zone, which reads Insecure as an
/// operator's choice. Review found it left unresolved.
#[test]
fn a_ds_answer_below_a_local_apex_reads_insecure() {
    let reply = message(
        "x.sub.example",
        RecordType::DS,
        Rcode::NOERROR,
        vec![],
        vec![],
    );
    let mut world = World::new();
    world.local = Some(name("example"));
    let (verdict, _) = world.judge(&reply, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
}

/// A flush since this chase started keeps its links out of the store, the rule every other
/// store keeps. The verdict still stands, so the clients that asked get the answer.
#[test]
fn a_flush_since_the_start_keeps_the_links_out() {
    let world = World::new();
    let flushes = tadoru_core::Flushes::default();
    let seen = flushes.seen();
    drop(flushes.begin());
    let reply = www(&world);
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
    let lookup = |_: &Name<'_>| &world.chain;
    let trust = Trust {
        anchors: &world.anchors,
        chains: &lookup,
        cuts: None,
        wall: world.wall,
        negative: &world.negative,
        system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
        read_at: std::time::Instant::now(),
        support: Support::default(),
        failure_ttl: Duration::from_secs(60),
        seen: Some((seen, &flushes)),
    };
    let now = Instant::now();
    loop {
        match chase.next(&trust, now) {
            Chased::Ask(question) => {
                let heard = world.replies.get(&(question.name.clone(), question.qtype));
                chase.hear(&question, heard, None);
            }
            Chased::Done(verdict) => {
                assert_eq!(verdict.validation, Validation::Secure);
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(world.chain.is_empty(), "no link was stored");
}

/// A signed answer, cold: the root's keys by the anchor, the DS set of `example` by the root's
/// keys, and the keys of `example` by the DS set. A second chase finds every link in the store.
#[test]
fn a_signed_answer_is_secure_and_the_store_keeps_the_chain() {
    let world = World::new();
    let (verdict, asked) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Secure);
    let ttl = verdict.sets[0].ttl.expect("a Secure set has a TTL");
    assert!(ttl.seconds() <= 3_600, "{ttl:?}");
    let asked: Vec<(String, RecordType)> = asked
        .iter()
        .map(|q| (q.name.to_string(), q.qtype))
        .collect();
    assert_eq!(
        asked,
        [
            ("example.".to_string(), RecordType::DS),
            (".".to_string(), RecordType::DNSKEY),
            ("example.".to_string(), RecordType::DNSKEY),
        ]
    );
    let (again, asked) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(again.validation, Validation::Secure);
    assert!(asked.is_empty(), "the store holds the chain: {asked:?}");
}

/// A set that the signature does not cover any more is Bogus with the fault of the signature.
#[test]
fn a_changed_record_is_bogus() {
    let world = World::new();
    let mut reply = www(&world);
    reply.answers[0] = record("www.example", RData::A([192, 0, 2, 99].into()));
    let (verdict, _) = world.judge(&reply, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::Signature));
}

/// An unsigned set in a Secure zone is Bogus, and a set signed by a zone that cannot hold it is
/// Bogus before any question.
#[test]
fn an_unsigned_set_or_an_outside_signer_is_bogus() {
    let mut world = World::new();
    let apex = message(
        "www.example",
        RecordType::SOA,
        Rcode::NOERROR,
        vec![],
        vec![soa("example")],
    );
    world.reply("www.example", RecordType::SOA, apex);
    let unsigned = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.example")],
        vec![],
    );
    let (verdict, asked) = world.judge(&unsigned, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Bogus(Fault::RrsigsMissing));
    assert!(asked.contains(&question("www.example", RecordType::SOA)));

    let other = Signed::new("other");
    let outside = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        other.sign(vec![a("www.example")]),
        vec![],
    );
    let (verdict, asked) = world.judge(&outside, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::SignerOutside));
    assert!(asked.is_empty());

    // In the walk, the signer is the zone asked or below it.
    let (verdict, asked) = world.judge(&www(&world), Speaker::Zone(name("sub.example")));
    assert_eq!(verdict.validation, Validation::Bogus(Fault::SignerOutside));
    assert!(asked.is_empty());
}

/// A signature past its end is Bogus by a checked clock, and Indeterminate by an unconfirmed
/// one. A Secure set lives 30 seconds at most by an unconfirmed clock.
#[test]
fn a_failure_on_the_times_follows_the_clock() {
    let mut world = World::new();
    let expired = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        world
            .example
            .sign_within(vec![a("www.example")], (NOW - 7_200, NOW - 3_600)),
        vec![],
    );
    let (verdict, _) = world.judge(&expired, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::Expired));

    world.wall = Wall::Unconfirmed(SerialTime::from_unix(u64::from(NOW)));
    let (verdict, _) = world.judge(&expired, Speaker::Resolver);
    assert_eq!(
        verdict.validation,
        Validation::Indeterminate(Undecided::Clock)
    );

    // A store the checked clock never filled.
    let mut world = World::new();
    world.wall = Wall::Unconfirmed(SerialTime::from_unix(u64::from(NOW)));
    let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Secure);
    assert_eq!(verdict.sets[0].ttl, Ttl::new(30));
    // The links that clock proved live no longer than the answer.
    let now = Instant::now();
    let link = world.chain.get(&name("example"), now).unwrap();
    assert!(link.expires_at() <= now + INDETERMINATE_TTL);
}

/// An empty list of anchors is not a deleted trust point. It trusts no key, so the root's key
/// set does not validate and the answer is bogus.
#[test]
fn an_empty_list_of_anchors_is_bogus() {
    let mut world = World::new();
    world.anchors = TrustAnchors::keys(Vec::new());
    let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
    assert!(
        matches!(verdict.validation, Validation::Bogus(_)),
        "{:?}",
        verdict.validation
    );
}

/// Three causes judge nothing and ask nothing: an implausible clock, a deleted trust point and
/// a negative trust anchor.
#[test]
fn three_causes_ask_nothing() {
    let mut world = World::new();
    world.wall = Wall::Implausible;
    let (verdict, asked) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(
        verdict.validation,
        Validation::Indeterminate(Undecided::Clock)
    );
    assert!(asked.is_empty());

    let mut world = World::new();
    world.anchors = TrustAnchors::deleted();
    let (verdict, asked) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(
        verdict.validation,
        Validation::Indeterminate(Undecided::Anchor)
    );
    assert!(asked.is_empty());

    let mut world = World::new();
    let until = UNIX_EPOCH + Duration::from_secs(u64::from(NOW) + 3_600);
    let entry = NegativeAnchor::new(name("example"), until, None, true);
    world.negative = NegativeAnchors::new(vec![entry.clone()]);
    let (verdict, asked) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
    assert!(asked.is_empty());
    // The verdict names the entry once, for code 33, however many sets it covered.
    assert_eq!(verdict.sets[0].negative.as_ref(), Some(&entry));
    let twice = Verdict::of(vec![verdict.sets[0].clone(), verdict.sets[0].clone()]);
    assert_eq!(twice.passed(), vec![&entry]);
}

/// The root proves `example` has no DS set, so its unsigned answer is Insecure. The forwarding
/// mode finds the zone of the unsigned set by asking for its SOA.
#[test]
fn a_proven_unsigned_delegation_is_insecure() {
    let mut world = World::new();
    let mut authority = world.root.sign(vec![soa(".")]);
    authority.extend(
        world
            .root
            .sign(vec![nsec("example", ".", &[RecordType::NS])]),
    );
    world.reply(
        "example",
        RecordType::DS,
        message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
    );
    world.reply(
        "www.example",
        RecordType::SOA,
        message(
            "www.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("example")],
        ),
    );
    let unsigned = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.example")],
        vec![],
    );
    let (verdict, asked) = world.judge(&unsigned, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
    assert_eq!(asked[0], question("www.example", RecordType::SOA));
}

/// The same delegation as above, but the root denies the DS with an opt-out NSEC3 closest
/// encloser proof (RFC 5155 appendix B.3) rather than a plain NSEC. A real unsigned delegation
/// this shape, such as a large TLD's opt-out span, must read the same as the NSEC case: Insecure.
#[test]
fn a_proven_unsigned_delegation_by_nsec3_opt_out_is_insecure() {
    let mut world = World::new();
    let mut authority = world.root.sign(vec![soa(".")]);
    // The closest encloser of `example` at the root is the root itself, matched exactly.
    authority.extend(world.root.sign(vec![nsec3_at(
        ".",
        0,
        "4R3GVORKL1BFIJHFMC84GRAMDFULIRPB",
        "4R3GVORKL1BFIJHFMC84GRAMDFULIRPC",
        &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
    )]));
    // The next closer name, `example`, is covered by an opt-out span rather than matched: the
    // root never signed a denial for this one delegation, the way a large TLD does not.
    authority.extend(world.root.sign(vec![nsec3_at(
        ".",
        1,
        "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOL",
        "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON",
        &[],
    )]));
    world.reply(
        "example",
        RecordType::DS,
        message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
    );
    world.reply(
        "www.example",
        RecordType::SOA,
        message(
            "www.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("example")],
        ),
    );
    let unsigned = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.example")],
        vec![],
    );
    let (verdict, asked) = world.judge(&unsigned, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::OptOut));
    assert_eq!(asked[0], question("www.example", RecordType::SOA));
}

/// An unsigned CNAME in forwarding mode. The forwarder follows the alias for `owner SOA`, so
/// that reply holds the chain and the SOA of the zone at its end, which is not above the owner.
/// No CNAME owner is a zone apex, so the chase asks one label up, and finds `example`.
#[test]
fn an_unsigned_alias_finds_its_zone_one_label_up() {
    let mut world = World::new();
    let mut authority = world.root.sign(vec![soa(".")]);
    authority.extend(
        world
            .root
            .sign(vec![nsec("example", ".", &[RecordType::NS])]),
    );
    world.reply(
        "example",
        RecordType::DS,
        message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
    );
    let alias = record("www.example", RData::Cname(name("www.elsewhere")));
    world.reply(
        "www.example",
        RecordType::SOA,
        message(
            "www.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![alias.clone()],
            vec![soa("elsewhere")],
        ),
    );
    world.reply(
        "example",
        RecordType::SOA,
        message(
            "example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![soa("example")],
            vec![],
        ),
    );
    let mut chase = Chase::sets(&[alias], Evidence::default(), Speaker::Resolver);
    let (Chased::Done(verdict), asked) = world.run(&mut chase, None) else {
        panic!("the chase ends")
    };
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
    assert_eq!(asked[0], question("www.example", RecordType::SOA));
    assert_eq!(asked[1], question("example", RecordType::SOA));
}

/// The shape of `www.msn.com`, as a whole forwarded answer: an unsigned alias in `example` that
/// leads to an unsigned name in `elsewhere`. The root proves both zones unsigned. Each set finds
/// its own zone, so the answer is Insecure rather than unresolvable.
#[test]
fn a_forwarded_alias_into_another_unsigned_zone_is_insecure() {
    let mut world = World::new();
    for (zone, next) in [("example", "."), ("elsewhere", "example")] {
        let mut authority = world.root.sign(vec![soa(".")]);
        authority.extend(world.root.sign(vec![nsec(zone, next, &[RecordType::NS])]));
        world.reply(
            zone,
            RecordType::DS,
            message(zone, RecordType::DS, Rcode::NOERROR, vec![], authority),
        );
    }
    let alias = record("www.example", RData::Cname(name("www.elsewhere")));
    let replies = [
        ("www.example", vec![alias.clone()], vec![soa("elsewhere")]),
        ("example", vec![soa("example")], vec![]),
        ("www.elsewhere", vec![], vec![soa("elsewhere")]),
    ];
    for (owner, answers, authorities) in replies {
        world.reply(
            owner,
            RecordType::SOA,
            message(owner, RecordType::SOA, Rcode::NOERROR, answers, authorities),
        );
    }
    let unsigned = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![alias, a("www.elsewhere")],
        vec![],
    );
    let (verdict, asked) = world.judge(&unsigned, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
    assert!(asked.contains(&question("example", RecordType::SOA)));
}

/// A forwarder that puts a CNAME into the reply to `owner SOA` gains nothing. The walk goes up
/// to `example`, which is Secure, so its unsigned data stays Bogus.
#[test]
fn a_forged_alias_in_the_soa_reply_does_not_make_signed_data_insecure() {
    let mut world = World::new();
    world.reply(
        "www.example",
        RecordType::SOA,
        message(
            "www.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![record("www.example", RData::Cname(name("www.elsewhere")))],
            vec![soa("elsewhere")],
        ),
    );
    world.reply(
        "example",
        RecordType::SOA,
        message(
            "example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![soa("example")],
            vec![],
        ),
    );
    let unsigned = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.example")],
        vec![],
    );
    let (verdict, _) = world.judge(&unsigned, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::RrsigsMissing));
}

/// A wildcard alias deep below its zone. The reply to `owner SOA` holds the alias and the SOA
/// of `example`, which is above the owner, so the chase takes it and asks no more. Walking up
/// label by label would spend the question budget on the wildcard's names.
#[test]
fn an_alias_whose_soa_reply_names_its_zone_asks_once() {
    let mut world = World::new();
    let mut authority = world.root.sign(vec![soa(".")]);
    authority.extend(
        world
            .root
            .sign(vec![nsec("example", ".", &[RecordType::NS])]),
    );
    world.reply(
        "example",
        RecordType::DS,
        message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
    );
    let deep: Vec<String> = (0..30).map(|n| format!("l{n}")).collect();
    let owner = format!("{}.example", deep.join("."));
    let alias = record(&owner, RData::Cname(name("target.example")));
    world.reply(
        &owner,
        RecordType::SOA,
        message(
            &owner,
            RecordType::SOA,
            Rcode::NOERROR,
            vec![alias.clone()],
            vec![soa("example")],
        ),
    );
    let mut chase = Chase::sets(&[alias], Evidence::default(), Speaker::Resolver);
    let (Chased::Done(verdict), asked) = world.run(&mut chase, None) else {
        panic!("the chase ends")
    };
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
    let soa_questions = asked
        .iter()
        .filter(|asked| asked.qtype == RecordType::SOA)
        .count();
    assert_eq!(soa_questions, 1, "{asked:?}");
}

/// Two hops below the anchor, the shape of a real unsigned leaf such as a CDN's edge zone below
/// a signed TLD: the root establishes `example` Secure by DS, and `example` itself then proves
/// `leaf.example` an opt-out insecure delegation. `establish` must recurse through the Secure
/// hop rather than stop at it, or the leaf is checked against the wrong zone's state.
#[test]
fn an_opt_out_leaf_two_hops_below_the_anchor_is_insecure() {
    let mut world = World::new();
    let mut authority = world.example.sign(vec![soa("example")]);
    // The closest encloser of `leaf.example` at `example` is `example` itself, matched.
    authority.extend(world.example.sign(vec![nsec3(
        0,
        "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM",
        "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON",
        &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
    )]));
    // The next closer name, `leaf.example`, is covered by an opt-out span rather than matched.
    authority.extend(world.example.sign(vec![nsec3(
        1,
        "4MQILD6ILHT9I78H1C2DMCH1RD72A4FE",
        "4MQILD6ILHT9I78H1C2DMCH1RD72A4FG",
        &[],
    )]));
    world.reply(
        "leaf.example",
        RecordType::DS,
        message(
            "leaf.example",
            RecordType::DS,
            Rcode::NOERROR,
            vec![],
            authority,
        ),
    );
    world.reply(
        "www.leaf.example",
        RecordType::SOA,
        message(
            "www.leaf.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("leaf.example")],
        ),
    );
    let unsigned = message(
        "www.leaf.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.leaf.example")],
        vec![],
    );
    let (verdict, asked) = world.judge(&unsigned, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::OptOut));
    assert_eq!(asked[0], question("www.leaf.example", RecordType::SOA));
}

/// A server of the signed `example` also serves the unsigned child `child.example`, and it
/// answers for the child with AA set. The reply to `owner SOA` names the child's apex, and the
/// parent proves the child unsigned, so the set is Insecure rather than Bogus.
#[test]
fn a_parent_server_answering_for_an_unsigned_child() {
    let mut world = World::new();
    world.reply(
        "www.child.example",
        RecordType::SOA,
        message(
            "www.child.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("child.example")],
        ),
    );
    let proof = world.example.sign(vec![nsec(
        "child.example",
        "www.example",
        &[RecordType::NS],
    )]);
    world.reply(
        "child.example",
        RecordType::DS,
        message(
            "child.example",
            RecordType::DS,
            Rcode::NOERROR,
            vec![],
            proof,
        ),
    );
    let unsigned = message(
        "www.child.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.child.example")],
        vec![],
    );
    let (verdict, _) = world.judge(&unsigned, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
}

/// A false apex proves nothing. The parent proves that `sub.example` is no cut, so the chase
/// goes up to `example`, which is Secure, and the unsigned set is Bogus.
#[test]
fn a_name_that_is_no_cut_is_inside_its_parent() {
    let mut world = World::new();
    let proof = world
        .example
        .sign(vec![nsec("sub.example", "www.example", &[RecordType::A])]);
    world.reply(
        "sub.example",
        RecordType::DS,
        message("sub.example", RecordType::DS, Rcode::NOERROR, vec![], proof),
    );
    world.reply(
        "x.sub.example",
        RecordType::SOA,
        message(
            "x.sub.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("sub.example")],
        ),
    );
    let unsigned = message(
        "x.sub.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("x.sub.example")],
        vec![],
    );
    let (verdict, _) = world.judge(&unsigned, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::RrsigsMissing));
    let now = Instant::now();
    assert!(matches!(
        world.chain.get(&name("sub.example"), now).map(|proved| proved.link().clone()),
        Some(Link::Inside { apex }) if apex == name("example")
    ));
}

/// A DS set that names no key of the zone is Bogus, and one of a digest this server does not
/// compute is Insecure.
#[test]
fn the_ds_match_decides() {
    let mut world = World::new();
    let wrong = Signed::new("example").ds();
    let ds = world.root.sign(vec![wrong]);
    world.answer("example", RecordType::DS, ds);
    let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(
        verdict.validation,
        Validation::Bogus(Fault::DnskeyMissing),
        "no key has the tag of the DS"
    );

    let mut world = World::new();
    let RData::Ds(good) = world.example.ds().rdata else {
        unreachable!()
    };
    let mut digest = good.digest().to_vec();
    digest[0] ^= 0xFF;
    let changed = Ds::new(good.key_tag(), good.algorithm(), good.digest_type(), digest);
    let ds = world.root.sign(vec![record("example", RData::Ds(changed))]);
    world.answer("example", RecordType::DS, ds);
    let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(
        verdict.validation,
        Validation::Bogus(Fault::DsMismatch),
        "a key has the tag, and not the digest"
    );

    let mut world = World::new();
    let RData::Ds(good) = world.example.ds().rdata else {
        unreachable!()
    };
    let unknown = Ds::new(
        good.key_tag(),
        good.algorithm(),
        DigestType::new(200),
        good.digest().to_vec(),
    );
    let ds = world.root.sign(vec![record("example", RData::Ds(unknown))]);
    world.answer("example", RecordType::DS, ds);
    let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Digest));
}

/// A DS record of `example` with the tag of its key, `algorithm`, `digest_type` and a digest
/// that names no key.
fn ds_of(world: &World, algorithm: u8, digest_type: u8) -> Record<'static> {
    use dns_proto::Algorithm;
    let ds = Ds::new(
        world.example.dnskey.key_tag(),
        Algorithm::new(algorithm),
        DigestType::new(digest_type),
        vec![0; 32],
    );
    record("example", RData::Ds(ds))
}

/// Ed448 (algorithm 16) with SHA-256: the algorithm is unsupported.
const ED448: (u8, u8) = (16, 2);
/// Ed25519 (algorithm 15) with digest type 200: the digest is unsupported.
const DIGEST_200: (u8, u8) = (15, 200);

/// What the DNSKEY question of `example` meets.
#[derive(Debug, Clone, Copy)]
enum KeyAnswer {
    /// An answer with no DNSKEY set.
    Empty,
    /// No reply: the question fails.
    Failed,
    /// The key set of `example`, whose key the good DS names.
    Good,
    /// A key set of another key, signed by it.
    Other,
}

impl World {
    fn keys(&mut self, keys: KeyAnswer) {
        match keys {
            KeyAnswer::Empty => self.answer("example", RecordType::DNSKEY, vec![]),
            KeyAnswer::Failed => {
                self.replies.remove(&(name("example"), RecordType::DNSKEY));
            }
            KeyAnswer::Good => {}
            KeyAnswer::Other => {
                let other = Signed::new("example").key_set();
                self.answer("example", RecordType::DNSKEY, other);
            }
        }
    }

    /// The state of `www.example` (`None` where the chase is unresolvable), and the questions.
    fn www_state(&self) -> (Option<Validation>, Vec<Question<'static>>) {
        let reply = www(self);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        match self.run(&mut chase, None) {
            (Chased::Done(verdict), asked) => (Some(verdict.validation), asked),
            (Chased::Unresolvable, asked) => (None, asked),
            (other, _) => panic!("the chase ended with {other:?}"),
        }
    }

    fn link_of(&self, apex: &str) -> Option<Link> {
        self.chain
            .get(&name(apex), Instant::now())
            .map(|proved| proved.link().clone())
    }
}

/// A DS set in which no record has a supported algorithm and digest type makes the zone
/// Insecure from the DS set alone (RFC 4035 section 5.2, RFC 6840 section 5.2). The DNSKEY
/// question is not asked, so an empty or failed DNSKEY answer cannot turn it Bogus or
/// unresolvable. The store keeps the Insecure link. The first record gives the reason.
#[test]
fn a_ds_set_of_unsupported_records_alone_is_insecure_without_the_key_set() {
    let cases = [
        (vec![ED448], Unsigned::Algorithm),
        (vec![DIGEST_200], Unsigned::Digest),
        (vec![ED448, DIGEST_200], Unsigned::Algorithm),
        (vec![DIGEST_200, ED448], Unsigned::Digest),
    ];
    for (records, reason) in cases {
        for keys in [KeyAnswer::Empty, KeyAnswer::Failed, KeyAnswer::Good] {
            let mut world = World::new();
            let ds = records
                .iter()
                .map(|(algorithm, digest)| ds_of(&world, *algorithm, *digest))
                .collect();
            world.answer("example", RecordType::DS, world.root.sign(ds));
            world.keys(keys);
            let (state, asked) = world.www_state();
            let case = format!("{records:?} {keys:?}");
            assert_eq!(state, Some(Validation::Insecure(reason)), "{case}");
            assert!(
                !asked.contains(&question("example", RecordType::DNSKEY)),
                "{case}: {asked:?}"
            );
            assert_eq!(
                world.link_of("example"),
                Some(Link::Insecure(reason)),
                "{case}"
            );
        }
    }
}

/// A DS set of unsupported records makes the zone Insecure only once the keys of the parent
/// check it. A set with no signature, one whose record changed under its signature, and a
/// signed mixed set whose supported record a reply stripped are each Bogus, with no DNSKEY
/// question and no Insecure link. A mixed set whose unsupported record was stripped checks its
/// signature after the DNSKEY question, as before.
#[test]
fn an_unsupported_ds_set_is_checked_before_it_makes_the_zone_insecure() {
    let unsigned = |world: &World| vec![ds_of(world, ED448.0, ED448.1)];
    // The signature is over Ed448 with SHA-256, and the record says SHA-384.
    let changed = |world: &World| {
        let mut signed = world.root.sign(vec![ds_of(world, ED448.0, ED448.1)]);
        signed[0] = ds_of(world, ED448.0, 4);
        signed
    };
    let without = |world: &World, kept: (u8, u8)| {
        let dropped = match kept == ED448 {
            true => world.example.ds(),
            false => ds_of(world, ED448.0, ED448.1),
        };
        let both = vec![ds_of(world, ED448.0, ED448.1), world.example.ds()];
        let mut signed = world.root.sign(both);
        signed.retain(|record| record.rdata != dropped.rdata);
        signed
    };
    type Make = Box<dyn Fn(&World) -> Vec<Record<'static>>>;
    let cases: [(&str, Make, Fault); 3] = [
        ("no signature", Box::new(unsigned), Fault::RrsigsMissing),
        ("a changed record", Box::new(changed), Fault::Signature),
        (
            "the supported record stripped",
            Box::new(move |world: &World| without(world, ED448)),
            Fault::Signature,
        ),
    ];
    for (case, make, fault) in cases {
        let mut world = World::new();
        world.answer("example", RecordType::DS, make(&world));
        world.keys(KeyAnswer::Failed);
        let (state, asked) = world.www_state();
        assert_eq!(state, Some(Validation::Bogus(fault)), "{case}");
        assert!(
            !asked.contains(&question("example", RecordType::DNSKEY)),
            "{case}: {asked:?}"
        );
        assert!(
            !matches!(world.link_of("example"), Some(Link::Insecure(_))),
            "{case}"
        );
    }
    let mut world = World::new();
    world.answer("example", RecordType::DS, without(&world, (15, 2)));
    let (state, asked) = world.www_state();
    assert_eq!(state, Some(Validation::Bogus(Fault::Signature)));
    assert!(asked.contains(&question("example", RecordType::DNSKEY)));
}

/// A mixed DS set still needs its supported key: beside the good DS of `example`, a DS of an
/// unsupported algorithm or an unsupported digest, in either order, changes nothing. A key set
/// without the key, an empty one or a failed question stays Bogus or unresolvable, and the good
/// key set is Secure. The DNSKEY question is asked in each case.
#[test]
fn a_mixed_ds_set_still_needs_its_supported_key() {
    let cases = [
        (
            KeyAnswer::Other,
            Some(Validation::Bogus(Fault::DnskeyMissing)),
        ),
        (
            KeyAnswer::Empty,
            Some(Validation::Bogus(Fault::DnskeyMissing)),
        ),
        (KeyAnswer::Failed, None),
        (KeyAnswer::Good, Some(Validation::Secure)),
    ];
    for unsupported in [ED448, DIGEST_200] {
        for first in [false, true] {
            for (keys, expected) in cases {
                let mut world = World::new();
                let beside = ds_of(&world, unsupported.0, unsupported.1);
                let ds = match first {
                    true => vec![beside, world.example.ds()],
                    false => vec![world.example.ds(), beside],
                };
                world.answer("example", RecordType::DS, world.root.sign(ds));
                world.keys(keys);
                let (state, asked) = world.www_state();
                let case = format!("{unsupported:?} first {first} {keys:?}");
                assert_eq!(state, expected, "{case}");
                assert!(
                    asked.contains(&question("example", RecordType::DNSKEY)),
                    "{case}"
                );
                if expected != Some(Validation::Secure) {
                    assert!(
                        !matches!(world.link_of("example"), Some(Link::Insecure(_))),
                        "{case}"
                    );
                }
            }
        }
    }
}

/// The Insecure link of an unsupported DS set lives no longer than the DS reply, the signature
/// over the DS set, and the parent state it rests on. A DNSKEY reply that ends early changes
/// nothing, because the chase never asks for it. A DS reply that has run out at the step
/// leaves no link. Control: the TTL of the DS set, an hour.
#[test]
fn an_unsupported_ds_link_lives_by_its_ds_reply_its_signature_and_its_parent() {
    let now = Instant::now();
    let after = |seconds: u64| now + Duration::from_secs(seconds);
    let ds_reply = question("example", RecordType::DS);
    let root_keys = question(".", RecordType::DNSKEY);
    let example_keys = question("example", RecordType::DNSKEY);
    // The question whose reply ends early, when it ends, the end of the signature over the DS
    // set after `NOW`, and the end of the link.
    let cases = [
        (None, 86_400, Some(after(3_600))),
        (Some((&ds_reply, after(5))), 86_400, Some(after(5))),
        (Some((&ds_reply, now)), 86_400, None),
        (Some((&root_keys, after(60))), 86_400, Some(after(60))),
        (Some((&example_keys, after(5))), 86_400, Some(after(3_600))),
        (None, 100, Some(after(100))),
    ];
    for (early, signature_ends, link_ends) in cases {
        let mut world = World::new();
        let ds = vec![ds_of(&world, ED448.0, ED448.1)];
        let signed = world
            .root
            .sign_within(ds, (NOW - 3_600, NOW + signature_ends));
        world.answer("example", RecordType::DS, signed);
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = world.trust(&lookup, world.wall);
        let bound = |asked: &Question<'_>| {
            let end = match early {
                Some((question, end)) if question == asked => end,
                _ => after(3_600),
            };
            Some(ReplyBound::new(end, &world.chain))
        };
        let ended = world.drive(&mut chase, &trust, now, bound, |_| {});
        let case = format!("{early:?} {signature_ends}");
        let Chased::Done(verdict) = ended else {
            panic!("{case}: the chase ended with {ended:?}");
        };
        assert_eq!(
            verdict.validation,
            Validation::Insecure(Unsigned::Algorithm),
            "{case}"
        );
        assert_eq!(
            world
                .chain
                .get(&name("example"), now)
                .map(|proved| proved.expires_at()),
            link_ends,
            "{case}"
        );
    }
}

/// The Insecure link of an unsupported DS set rests on the epoch of its DS reply. The store is
/// flushed after the DS reply was heard and before the question for the root's keys, so the
/// root's link, heard after the flush, is stored, and the link of `example` is not. The verdict
/// stands. Control: no flush, and both links are stored.
#[test]
fn an_unsupported_ds_link_is_not_stored_after_a_flush_since_its_ds_reply() {
    let now = Instant::now();
    let root_keys = question(".", RecordType::DNSKEY);
    for flushed in [false, true] {
        let mut world = World::new();
        let ds = vec![ds_of(&world, ED448.0, ED448.1)];
        world.answer("example", RecordType::DS, world.root.sign(ds));
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = world.trust(&lookup, world.wall);
        let bound = |_: &Question<'_>| Some(ReplyBound::new(now + HOUR, &world.chain));
        let mut crossed = false;
        let ended = world.drive(&mut chase, &trust, now, bound, |asked| {
            if flushed && *asked == root_keys {
                world
                    .chain
                    .flush(&tadoru_core::cached::Flush::Below(name("elsewhere")));
                crossed = true;
            }
        });
        assert_eq!(
            crossed, flushed,
            "the root's keys are asked after the DS reply"
        );
        let Chased::Done(verdict) = ended else {
            panic!("{flushed}: the chase ended with {ended:?}");
        };
        assert_eq!(
            verdict.validation,
            Validation::Insecure(Unsigned::Algorithm),
            "{flushed}"
        );
        assert!(world.chain.get(&Name::root(), now).is_some(), "{flushed}");
        assert_eq!(
            world.chain.get(&name("example"), now).is_some(),
            !flushed,
            "{flushed}"
        );
    }
}

/// The Insecure link of an unsupported DS set rests on the parent state that the chase read,
/// not on the parent link that the store holds at the write. The store holds `example` Secure
/// for 300 seconds, and the first set of the answer reads it. At the DS question of
/// `x.example`, the test puts `example` back for an hour, or flushes the store and then puts
/// it back, as the probe of a negative trust anchor does. The link of `x.example` then ends
/// with the state read, in 300 seconds, or is not stored after the flush. Control: nothing
/// changes at the question, and the link ends in 300 seconds.
#[test]
fn an_unsupported_ds_link_rests_on_the_parent_state_the_chase_read() {
    let now = Instant::now();
    let after = |seconds: u64| now + Duration::from_secs(seconds);
    for (replaced, flushed, link_ends) in [
        (false, false, Some(after(300))),
        (true, false, Some(after(300))),
        (true, true, None),
    ] {
        let mut world = World::new();
        let deep = Signed::new("x.example");
        let ds = Ds::new(
            deep.dnskey.key_tag(),
            dns_proto::Algorithm::new(ED448.0),
            DigestType::new(ED448.1),
            vec![0; 32],
        );
        let ds = world.example.sign(vec![record("x.example", RData::Ds(ds))]);
        world.answer("x.example", RecordType::DS, ds);
        let world = world;
        let put = |lives: Duration| {
            let link = secure_link(&world.example);
            let under = Above::Anchor;
            assert!(
                world
                    .chain
                    .insert(name("example"), link, lives, under, Grounds::NONE, now)
            );
        };
        put(Duration::from_secs(300));
        let mut answers = world.example.sign(vec![a("a.example")]);
        answers.extend(deep.sign(vec![a("www.x.example")]));
        let reply = message("a.example", RecordType::A, Rcode::NOERROR, answers, vec![]);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = world.trust(&lookup, world.wall);
        let barrier = question("x.example", RecordType::DS);
        let bound = |_: &Question<'_>| Some(ReplyBound::new(now + HOUR, &world.chain));
        let mut crossed = false;
        let ended = world.drive(&mut chase, &trust, now, bound, |asked| {
            if replaced && *asked == barrier {
                if flushed {
                    world
                        .chain
                        .flush(&tadoru_core::cached::Flush::Below(name("example")));
                }
                put(HOUR);
                crossed = true;
            }
        });
        let case = format!("replaced {replaced} flushed {flushed}");
        assert_eq!(crossed, replaced, "{case}: the barrier was crossed");
        let Chased::Done(verdict) = ended else {
            panic!("{case}: the chase ended with {ended:?}");
        };
        let states: Vec<Validation> = verdict.sets.iter().map(|set| set.validation).collect();
        assert_eq!(
            states,
            [
                Validation::Secure,
                Validation::Insecure(Unsigned::Algorithm)
            ],
            "{case}"
        );
        assert_eq!(
            world
                .chain
                .get(&name("x.example"), now)
                .map(|proved| proved.expires_at()),
            link_ends,
            "{case}"
        );
    }
}

/// The DNSKEY question of `example` would go to a zone this server holds, but a DS set of
/// unsupported records alone asks no DNSKEY question. So the zone reads Insecure by the
/// algorithm from the signed DS set of the root, and the store keeps it. Control: the good DS
/// set asks the local zone, and reads Insecure as an operator's choice, with no link. A DS
/// question that goes to the local zone still reads Insecure as an operator's choice.
#[test]
fn a_local_route_of_the_key_set_does_not_change_an_unsupported_ds_set() {
    let mut world = World::new();
    let ds = vec![ds_of(&world, ED448.0, ED448.1)];
    world.answer("example", RecordType::DS, world.root.sign(ds));
    world.local = Some(name("example"));
    let (state, asked) = world.www_state();
    assert_eq!(state, Some(Validation::Insecure(Unsigned::Algorithm)));
    assert!(!asked.contains(&question("example", RecordType::DNSKEY)));
    assert_eq!(
        world.link_of("example"),
        Some(Link::Insecure(Unsigned::Algorithm))
    );

    let mut world = World::new();
    world.local = Some(name("example"));
    let (state, asked) = world.www_state();
    assert_eq!(state, Some(Validation::Insecure(Unsigned::Operator)));
    assert!(asked.contains(&question("example", RecordType::DNSKEY)));
    assert_eq!(world.link_of("example"), None);

    let mut world = World::new();
    let child = Signed::new("sub.example");
    let ds = Ds::new(
        child.dnskey.key_tag(),
        dns_proto::Algorithm::new(ED448.0),
        DigestType::new(ED448.1),
        vec![0; 32],
    );
    let ds = world
        .example
        .sign(vec![record("sub.example", RData::Ds(ds))]);
    world.answer("sub.example", RecordType::DS, ds);
    world.local = Some(name("example"));
    let reply = message(
        "www.sub.example",
        RecordType::A,
        Rcode::NOERROR,
        child.sign(vec![a("www.sub.example")]),
        vec![],
    );
    let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
    assert!(asked.contains(&question("sub.example", RecordType::DS)));
}

/// A DS set of another class than IN is not the DS set the chase asked for. It takes the path
/// of a DS set with a usable record: the DNSKEY question, and a DS match that fails closed as
/// Bogus. Control: the same records of class IN read Insecure with no DNSKEY question.
#[test]
fn a_ds_set_of_another_class_takes_the_key_set_path() {
    let mut world = World::new();
    let Record { rdata, ttl, .. } = ds_of(&world, ED448.0, ED448.1);
    let chaos = Record::new(name("example"), Class::CH, ttl, rdata);
    world.answer("example", RecordType::DS, world.root.sign(vec![chaos]));
    let (state, asked) = world.www_state();
    assert_eq!(state, Some(Validation::Bogus(Fault::DnskeyMissing)));
    assert!(asked.contains(&question("example", RecordType::DNSKEY)));
}

/// A state proved from the walk's cut lives no longer than the cut keeps its DS evidence, though
/// the records live an hour. The cut keeps the evidence of `example` for 5 more seconds: a DS
/// set of Ed448 alone (Insecure), the good DS set (Secure), or the root's NSEC that proves
/// `example` has no DS (Insecure). Each link ends with the evidence, and no DS question is
/// asked. Control: the cut keeps the evidence for an hour, and each link ends in an hour.
#[test]
fn a_state_from_the_cut_ends_with_its_evidence() {
    let now = Instant::now();
    let cases = [
        ("Ed448 alone", Validation::Insecure(Unsigned::Algorithm)),
        ("the good DS", Validation::Secure),
        ("a denial", Validation::Insecure(Unsigned::Proved)),
    ];
    let mut wrong = Vec::new();
    for held in [Duration::from_secs(5), HOUR] {
        for (case, expected) in cases {
            let world = World::new();
            let signed = |ds: Record<'static>| {
                let reply = message(
                    "example",
                    RecordType::DS,
                    Rcode::NOERROR,
                    world.root.sign(vec![ds]),
                    vec![],
                );
                let set = answer_set(&reply, &name("example"), RecordType::DS).unwrap();
                Signer::Signed {
                    ds: Known::new(set, now + held, Source::Parent),
                }
            };
            let signer = match case {
                "Ed448 alone" => signed(ds_of(&world, ED448.0, ED448.1)),
                "the good DS" => signed(world.example.ds()),
                _ => {
                    let nsec = nsec("example", ".", &[RecordType::NS]);
                    let denial = sets_of(&world.root.sign(vec![nsec]));
                    let evidence = Evidence::new(denial, vec![]).unwrap();
                    Signer::Unsigned {
                        evidence: Known::new(evidence, now + held, Source::Parent),
                    }
                }
            };
            let cuts = Delegations::new(1 << 20);
            let servers =
                RecordSet::new(vec![record("example", RData::Ns(name("ns1.example")))]).unwrap();
            let address = RecordSet::new(vec![a("ns1.example")]).unwrap();
            let delegation = Delegation::new(
                name("example"),
                Known::new(servers, now + HOUR, Source::Parent),
                vec![Known::new(address, now + HOUR, Source::Additional)],
            )
            .unwrap()
            .with_signer(signer)
            .unwrap();
            assert!(cuts.insert(delegation, &Name::root(), now));
            let reply = www(&world);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Zone(name("example")));
            let lookup = |_: &Name<'_>| &world.chain;
            let trust = Trust {
                cuts: Some(&cuts),
                ..world.trust(&lookup, world.wall)
            };
            let mut asked = Vec::new();
            let ended = world.drive(
                &mut chase,
                &trust,
                now,
                |_| None,
                |question| {
                    asked.push(question.clone());
                },
            );
            let case = format!("{case}, held {held:?}");
            let Chased::Done(verdict) = ended else {
                panic!("{case}: the chase ended with {ended:?}");
            };
            assert_eq!(verdict.validation, expected, "{case}");
            assert!(
                !asked.contains(&question("example", RecordType::DS)),
                "{case}: {asked:?}"
            );
            let ends = world
                .chain
                .get(&name("example"), now)
                .map(|proved| proved.expires_at());
            if ends != Some(now + held) {
                wrong.push(format!("{case}: ends {:?}", ends.map(|end| end - now)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The check of an unsupported DS set follows the clock where it fails on the times. A
/// signature that ended an hour ago is Bogus on a checked clock. On a clock nobody confirmed it
/// is Indeterminate, and the store keeps no link. Neither asks for the DNSKEY set.
#[test]
fn an_expired_unsupported_ds_set_follows_the_clock() {
    let serial = SerialTime::from_unix(u64::from(NOW));
    let cases = [
        (
            Wall::Checked(serial),
            Validation::Bogus(Fault::Expired),
            Some(Link::Bogus(Fault::Expired)),
        ),
        (
            Wall::Unconfirmed(serial),
            Validation::Indeterminate(Undecided::Clock),
            None,
        ),
    ];
    for (wall, expected, link) in cases {
        let mut world = World::new();
        world.wall = wall;
        let ds = vec![ds_of(&world, ED448.0, ED448.1)];
        let signed = world.root.sign_within(ds, (NOW - 7_200, NOW - 3_600));
        world.answer("example", RecordType::DS, signed);
        let (state, asked) = world.www_state();
        assert_eq!(state, Some(expected), "{wall:?}");
        assert!(
            !asked.contains(&question("example", RecordType::DNSKEY)),
            "{wall:?}: {asked:?}"
        );
        assert_eq!(world.link_of("example"), link, "{wall:?}");
    }
}

/// A DS that names an RSA key of 768 bits makes the zone Bogus with its own fault, so the
/// Extended DNS Error can name the size. The first version gave `DsMismatch`, which says
/// nothing of the size. Found by the troubleshooting task.
#[test]
fn a_ds_that_names_a_short_rsa_key_is_key_size() {
    use crate::crypto::digest;
    use dns_proto::{Algorithm, Dnskey, DnskeyFlags};

    let mut world = World::new();
    let short = Dnskey::new(
        DnskeyFlags::new(257),
        3,
        Algorithm::RSASHA256,
        [&[3, 1, 0, 1][..], &[0xFF; 96]].concat(),
    );
    let key = record("example", RData::Dnskey(short.clone()));
    let mut data = Vec::new();
    name("example").write_canonical(&mut data);
    key.rdata.write(&mut data);
    let computed = digest(DigestType::SHA256, &data).unwrap();
    let ds = Ds::new(
        short.key_tag(),
        Algorithm::RSASHA256,
        DigestType::SHA256,
        computed.as_ref().to_vec(),
    );
    let signed = world.root.sign(vec![record("example", RData::Ds(ds))]);
    world.answer("example", RecordType::DS, signed);
    world.answer("example", RecordType::DNSKEY, vec![key]);
    let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::KeySize(768)));
}

/// NXDOMAIN proved by one NSEC that covers the name and the wildcard, with the SOA checked. The
/// lifetime is the least of the proof's and the RFC 2308 one, 300 seconds.
#[test]
fn a_proven_denial_is_secure() {
    let world = World::new();
    // An SOA of a zone further up comes first, and the deepest one is still the one read.
    let mut authority = vec![soa(".")];
    authority.extend(world.example.sign(vec![soa("example")]));
    authority.extend(world.example.sign(vec![nsec(
        "example",
        "www.example",
        &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
    )]));
    let denial = message(
        "nx.example",
        RecordType::A,
        Rcode::NXDOMAIN,
        vec![],
        authority,
    );
    let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Secure);
    assert_eq!(verdict.sets[0].rtype, None, "the whole name");
    assert_eq!(verdict.sets[0].ttl, Ttl::new(300));

    // The same denial with no NSEC proves nothing.
    let bare = message(
        "nx.example",
        RecordType::A,
        Rcode::NXDOMAIN,
        vec![],
        world.example.sign(vec![soa("example")]),
    );
    let (verdict, _) = world.judge(&bare, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
}

/// Each proof checked against a zone's keys counts once, by its records and its outcome. A cut
/// that the records do not prove counts only the second claim, the one that decides.
#[test]
fn a_checked_proof_counts_by_its_records_and_outcome() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let count = |record: &str, outcome: &str| {
        let labels = format!("{{record=\"{record}\",outcome=\"{outcome}\"}}");
        handle
            .render()
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{}{labels} ", telemetry::DNSSEC_PROOFS)))
            .map_or(0, |value| value.parse::<u64>().unwrap())
    };
    metrics::with_local_recorder(&recorder, || {
        let mut world = World::new();
        let mut authority = world.example.sign(vec![soa("example")]);
        authority.extend(world.example.sign(vec![nsec(
            "example",
            "www.example",
            &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        )]));
        let denial = message(
            "nx.example",
            RecordType::A,
            Rcode::NXDOMAIN,
            vec![],
            authority,
        );
        world.judge(&denial, Speaker::Zone(name("example")));
        assert_eq!(count("nsec", "proven"), 1);

        let bare = message(
            "nx.example",
            RecordType::A,
            Rcode::NXDOMAIN,
            vec![],
            world.example.sign(vec![soa("example")]),
        );
        world.judge(&bare, Speaker::Zone(name("example")));
        assert_eq!(count("none", "missing"), 1);

        // The NXDOMAIN of RFC 5155 appendix B.1, with the opt-out flag on its records.
        let mut authority = world.example.sign(vec![soa("example")]);
        for (owner, next, types) in [
            (
                "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
                &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY][..],
            ),
            (
                "35mthgpgcu1qg68fab165klnsnk3dpvl",
                "b4um86eghhds6nea196smvmlo4ors995",
                &[RecordType::NS, RecordType::DS][..],
            ),
            (
                "b4um86eghhds6nea196smvmlo4ors995",
                "gjeqe526plbf1g8mklp59enfd789njgi",
                &[RecordType::MX][..],
            ),
        ] {
            authority.extend(world.example.sign(vec![nsec3(1, owner, next, types)]));
        }
        let opt_out = message(
            "a.c.x.w.example",
            RecordType::A,
            Rcode::NXDOMAIN,
            vec![],
            authority,
        );
        world.judge(&opt_out, Speaker::Zone(name("example")));
        assert_eq!(count("nsec3", "opt_out"), 1);

        // `sub.example` is no cut. The NSEC there proves no unsigned cut, and it proves that
        // the name holds no DS.
        let proof = world
            .example
            .sign(vec![nsec("sub.example", "www.example", &[RecordType::A])]);
        world.reply(
            "sub.example",
            RecordType::DS,
            message("sub.example", RecordType::DS, Rcode::NOERROR, vec![], proof),
        );
        world.reply(
            "x.sub.example",
            RecordType::SOA,
            message(
                "x.sub.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa("sub.example")],
            ),
        );
        let unsigned = message(
            "x.sub.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("x.sub.example")],
            vec![],
        );
        world.judge(&unsigned, Speaker::Resolver);
        assert_eq!(count("nsec", "proven"), 2, "the second claim decides");
        let text = handle.render();
        let series = text
            .lines()
            .filter(|line| line.starts_with(telemetry::DNSSEC_PROOFS))
            .count();
        assert_eq!(
            series, 3,
            "the first claim of the cut is not counted: {text}"
        );
    });
}

/// A proven denial gives the span store the sets its proof used, its zone and its SOA. An
/// NSEC the proof did not use stays out. Under a clock the gate does not trust, and for a
/// denial that proves nothing, the store gets nothing.
#[test]
fn a_proven_denial_gives_its_spans_under_a_trusted_clock() {
    let mut world = World::new();
    let mut authority = world.example.sign(vec![soa("example")]);
    authority.extend(world.example.sign(vec![nsec(
        "example",
        "www.example",
        &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
    )]));
    authority.extend(
        world
            .example
            .sign(vec![nsec("zz.example", "example", &[RecordType::A])]),
    );
    let denial = message(
        "nx.example",
        RecordType::A,
        Rcode::NXDOMAIN,
        vec![],
        authority,
    );
    let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Secure);
    let spans = verdict.sets[0]
        .spans
        .as_deref()
        .expect("the sets of the proof");
    assert_eq!(spans.apex, name("example"));
    let owners: Vec<&Name<'_>> = spans.sets.iter().map(|set| set.name()).collect();
    assert_eq!(owners, [&name("example")], "only the set the proof used");
    assert!(spans.sets.iter().all(|set| !set.signatures().is_empty()));
    let soa_owner = spans.soa.as_ref().map(|soa| soa.name());
    assert_eq!(soa_owner, Some(&name("example")));
    assert_eq!(spans.wall, NOW);

    world.wall = Wall::Unconfirmed(SerialTime::from_unix(u64::from(NOW)));
    let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Secure);
    assert_eq!(verdict.sets[0].spans, None, "an unconfirmed clock");

    // A checked time that is not the one `system_time` reads gives no seconds to trust.
    world.wall = Wall::Checked(SerialTime::from_unix(u64::from(NOW) + 1));
    let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Secure);
    assert_eq!(verdict.sets[0].spans, None, "two clocks that disagree");

    world.wall = Wall::Checked(SerialTime::from_unix(u64::from(NOW)));
    let mut unproven = denial;
    unproven.authorities.retain(|record| record.name != name("example")
        || record.record_type() == RecordType::SOA
        || matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::SOA));
    let (verdict, _) = world.judge(&unproven, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
    assert_eq!(verdict.sets[0].spans, None, "a proof that failed");
}

/// The NXDOMAIN of RFC 5155 appendix B.1, with NSEC3 records that live 60 seconds, less than
/// the 300 of the SOA. The denial lives 60 seconds with opt-out and without it.
#[test]
fn an_opt_out_denial_lives_as_long_as_its_proof() {
    let world = World::new();
    for (flags, state) in [
        (1, Validation::Insecure(Unsigned::OptOut)),
        (0, Validation::Secure),
    ] {
        let mut authority = world.example.sign(vec![soa("example")]);
        for (owner, next, types) in [
            (
                "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
                &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY][..],
            ),
            (
                "35mthgpgcu1qg68fab165klnsnk3dpvl",
                "b4um86eghhds6nea196smvmlo4ors995",
                &[RecordType::NS, RecordType::DS][..],
            ),
            (
                "b4um86eghhds6nea196smvmlo4ors995",
                "gjeqe526plbf1g8mklp59enfd789njgi",
                &[RecordType::MX][..],
            ),
        ] {
            authority.extend(world.example.sign(vec![nsec3(flags, owner, next, types)]));
        }
        let denial = message(
            "a.c.x.w.example",
            RecordType::A,
            Rcode::NXDOMAIN,
            vec![],
            authority,
        );
        let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, state, "flags {flags}");
        assert_eq!(verdict.sets[0].rtype, None, "the whole name");
        assert_eq!(verdict.sets[0].ttl, Ttl::new(60), "flags {flags}");
        // The three records of the proof go to the span store with the flag they carry, so an
        // opt-out cover there answers no name.
        let spans = verdict.sets[0].spans.as_deref().expect("flags {flags}");
        assert_eq!(spans.sets.len(), 3, "flags {flags}");
        let flagged = spans.sets.iter().all(|set| {
            matches!(set.rdata().first(), Some(RData::Nsec3(record)) if record.opt_out() == (flags == 1))
        });
        assert!(flagged, "flags {flags}");

        // An SOA that its signature does not cover makes the denial Bogus, opt-out or not.
        let mut changed = denial;
        if let RData::Soa(data) = &mut changed.authorities[0].rdata {
            data.serial = dns_proto::Serial::new(2);
        }
        let (verdict, _) = world.judge(&changed, Speaker::Zone(name("example")));
        assert_eq!(
            verdict.validation,
            Validation::Bogus(Fault::Signature),
            "flags {flags}"
        );
    }
}

/// A wildcard set that two zones signed, with no proof, counts one missing proof. The root signs
/// first, so the second signer needs a question after the first judged its proof, and the
/// chase goes on. The proof counts when the set is stored, and only the proof that decides.
#[test]
fn a_wildcard_proof_counts_once_for_its_set() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        let world = World::new();
        let mut signed = world.root.sign(vec![a("*.example")]);
        signed.extend(
            world
                .example
                .sign(vec![a("*.example")])
                .into_iter()
                .filter(|record| record.record_type() == RecordType::RRSIG),
        );
        let expanded = signed
            .into_iter()
            .map(|mut record| {
                record.name = name("www2.example");
                record
            })
            .collect();
        let bare = message(
            "www2.example",
            RecordType::A,
            Rcode::NOERROR,
            expanded,
            vec![],
        );
        let (verdict, _) = world.judge(&bare, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
        let rendered = handle.render();
        let proofs: Vec<&str> = rendered
            .lines()
            .filter(|line| line.starts_with(telemetry::DNSSEC_PROOFS))
            .collect();
        assert_eq!(
            proofs,
            [format!(
                "{}{{record=\"none\",outcome=\"missing\"}} 1",
                telemetry::DNSSEC_PROOFS
            )]
        );
    });
}

/// A signature of the root that fails is checked once, although the chase goes on after each question
/// for the chain of the second signer, whose good signature makes the set Secure. The controls: the
/// good signature alone fails no check, and the bad one alone fails one. Break: the failure is not
/// kept, which checks the bad signature again after each question.
#[test]
fn a_failed_signer_is_checked_once() {
    let mut world = World::new();
    let bad = || {
        signatures_of(
            &world.root,
            vec![record("www.example", RData::A([192, 0, 2, 99].into()))],
        )
    };
    let good = || world.example.sign(vec![a("www.example")]);
    let unsigned = || vec![a("www.example")];
    let cases = [
        (
            "bad, then good",
            [unsigned(), bad(), signatures_of(&world.example, unsigned())].concat(),
            1,
            true,
        ),
        ("good alone", good(), 0, true),
        ("bad alone", [unsigned(), bad()].concat(), 1, false),
    ];
    for (case, answers, failures, secure) in cases {
        let reply = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let asked = question("www.example", RecordType::A);
        // Each case has a store of its own, which knows no zone yet.
        world.chain = Chain::default();
        let mut chase = Chase::new(&reply, &asked, Speaker::Resolver);
        let (Chased::Done(verdict), asked) = world.run(&mut chase, None) else {
            panic!("{case}: the chase did not end");
        };
        // The second signer needs the DS set and the keys of its zone.
        assert_eq!(asked.len(), if secure { 3 } else { 1 }, "{case}: {asked:?}");
        assert_eq!(
            verdict.validation == Validation::Secure,
            secure,
            "{case}: {verdict:?}"
        );
        assert_eq!(chase.into_budget().failures(), failures, "{case}");
    }
}

/// A wildcard answer is Secure only with the proof that no closer name exists.
#[test]
fn a_wildcard_answer_needs_its_proof() {
    let world = World::new();
    let expanded: Vec<Record<'static>> = world
        .example
        .sign(vec![a("*.example")])
        .into_iter()
        .map(|mut record| {
            record.name = name("www2.example");
            record
        })
        .collect();
    let bare = message(
        "www2.example",
        RecordType::A,
        Rcode::NOERROR,
        expanded.clone(),
        vec![],
    );
    let (verdict, _) = world.judge(&bare, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));

    let proof = world
        .example
        .sign(vec![nsec("www.example", "example", &[RecordType::A])]);
    let proved = message(
        "www2.example",
        RecordType::A,
        Rcode::NOERROR,
        expanded,
        proof,
    );
    let (verdict, _) = world.judge(&proved, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Secure);
    // The set carries the NSEC set that proved it, for a client with DO.
    let proof = &verdict.sets[0].proof;
    assert_eq!(proof.sets().len(), 1);
    assert_eq!(proof.sets()[0].name(), &name("www.example"));
    assert_eq!(proof.sets()[0].signatures().len(), 1);
}

/// The signatures alone of `signed` over `records`.
fn signatures_of(signed: &Signed, records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    let mut all = signed.sign(records);
    all.retain(|record| record.record_type() == RecordType::RRSIG);
    all
}

/// The proof of a wildcard answer is one of the zone that signed the answer. A foreign signature on
/// the denial set that names an unsigned zone below picks no other zone: the answer stays Bogus with
/// no proof, and with one it stays Secure, in both orders of the signatures. The chase asks nothing
/// about the foreign signer. Each case has a store of its own, because a store that knows the cut
/// refuses the answer before its proof. Break: the zone of the proof taken from the evidence, which
/// gives Insecure with no proof.
#[test]
fn a_foreign_signer_picks_no_zone_for_a_wildcard_proof() {
    // What the denial set says: a cut above the name, which proves no wildcard, or its absence.
    let cut = || nsec("sub.example", "z.example", &[RecordType::NS]);
    let gap = || nsec("a.example", "z.example", &[RecordType::A]);
    let missing = Validation::Bogus(Fault::NsecMissing);
    let cases = [
        ("foreign alone", true, false, None),
        ("foreign first", true, true, Some(true)),
        ("foreign last", true, true, Some(false)),
        ("no foreign", false, true, None),
    ];
    for speaker in [Speaker::Resolver, Speaker::Zone(name("example"))] {
        for (case, foreign, ours, foreign_first) in cases {
            for proves in [false, true] {
                let mut world = World::new();
                let sub = Signed::new("sub.example");
                let mut denial = world.example.sign(vec![cut()]);
                denial.extend(world.example.sign(vec![soa("example")]));
                let reply = message(
                    "sub.example",
                    RecordType::DS,
                    Rcode::NOERROR,
                    vec![],
                    denial,
                );
                world.reply("sub.example", RecordType::DS, reply);
                let expanded = world
                    .example
                    .sign(vec![a("*.example")])
                    .into_iter()
                    .map(|mut record| {
                        record.name = name("www.sub.example");
                        record
                    })
                    .collect();
                let set = if proves { gap() } else { cut() };
                let mut signed = Vec::new();
                if ours {
                    signed.push(signatures_of(&world.example, vec![set.clone()]));
                }
                if foreign {
                    let at = if foreign_first == Some(false) { 1 } else { 0 };
                    signed.insert(at, signatures_of(&sub, vec![set.clone()]));
                }
                let mut authority = vec![set];
                authority.extend(signed.into_iter().flatten());
                let reply = message(
                    "www.sub.example",
                    RecordType::A,
                    Rcode::NOERROR,
                    expanded,
                    authority,
                );
                let (verdict, asked) = world.judge(&reply, speaker.clone());
                let case = format!("{case}, proves {proves}, {speaker:?}");
                match proves && ours {
                    true => assert_eq!(verdict.validation, Validation::Secure, "{case}"),
                    false => assert!(
                        matches!(verdict.validation, Validation::Bogus(_)),
                        "{case}: {:?}",
                        verdict.validation
                    ),
                }
                if !ours {
                    assert_eq!(verdict.validation, missing, "{case}");
                }
                assert!(
                    asked
                        .iter()
                        .all(|question| question.name != name("sub.example")),
                    "{case}: {asked:?}"
                );
            }
        }
    }
}

/// The wildcard answer of RFC 5155 appendix B.4: a.z.w.example from *.w.example. An opt-out
/// record covers the next closer name, so the answer is Insecure. It lives 60 seconds, as its
/// proof does, and not the 3600 of its A record.
#[test]
fn an_opt_out_wildcard_answer_lives_as_long_as_its_proof() {
    let world = World::new();
    let expanded: Vec<Record<'static>> = world
        .example
        .sign(vec![a("*.w.example")])
        .into_iter()
        .map(|mut record| {
            record.name = name("a.z.w.example");
            record
        })
        .collect();
    let proof = world.example.sign(vec![nsec3(
        1,
        "q04jkcevqvmu85r014c7dkba38o0ji5r",
        "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
        &[RecordType::A],
    )]);
    let reply = message(
        "a.z.w.example",
        RecordType::A,
        Rcode::NOERROR,
        expanded,
        proof,
    );
    let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Insecure(Unsigned::OptOut));
    assert_eq!(verdict.sets.len(), 1);
    assert_eq!(verdict.sets[0].ttl, Ttl::new(60));
    assert_eq!(verdict.sets[0].proof.sets().len(), 1);
}

/// A CNAME that a signed DNAME made carries no signature, and takes the DNAME's state.
#[test]
fn a_synthesized_alias_takes_the_state_of_its_dname() {
    let world = World::new();
    let mut answers = world
        .example
        .sign(vec![dname("d.example", "other.example")]);
    answers.push(record("x.d.example", RData::Cname(name("x.other.example"))));
    answers.extend(world.example.sign(vec![a("x.other.example")]));
    let reply = message(
        "x.d.example",
        RecordType::A,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Secure);
    assert_eq!(verdict.sets.len(), 3);
}

/// A signed DNAME with no CNAME beside it leads to its target, where the answer is (RFC 6672
/// section 5.3.1). So the reply is Secure, and no denial is added at the asked name. The first
/// reader of the chain followed only a CNAME. Found by review.
#[test]
fn a_dname_without_its_cname_leads_to_the_answer() {
    let world = World::new();
    let mut answers = world
        .example
        .sign(vec![dname("d.example", "other.example")]);
    answers.extend(world.example.sign(vec![a("x.other.example")]));
    let reply = message(
        "x.d.example",
        RecordType::A,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Secure);
    let judged: Vec<_> = verdict
        .sets
        .iter()
        .map(|judged| (judged.owner.clone(), judged.rtype))
        .collect();
    assert_eq!(
        judged,
        [
            (name("d.example"), Some(RecordType::DNAME)),
            (name("x.other.example"), Some(RecordType::A)),
        ]
    );
}

/// A set of another class is not judged. Here an unsigned CHAOS record sits beside a signed
/// answer in class IN, and the answer stays Secure. Judging it made the answer Bogus. Found by
/// review.
#[test]
fn a_set_of_another_class_is_not_judged() {
    let world = World::new();
    let mut answers = world.example.sign(vec![a("www.example")]);
    answers.push(Record::new(
        name("www.example"),
        Class::CH,
        Ttl::new(3_600).unwrap(),
        RData::A([192, 0, 2, 9].into()),
    ));
    let reply = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
    assert_eq!(verdict.validation, Validation::Secure);
    let judged: Vec<_> = verdict.sets.iter().map(|judged| judged.class).collect();
    assert_eq!(judged, [Class::IN]);
}

/// The aliases of a restart are judged as sets alone: no denial is added for the name they
/// lead to.
#[test]
fn the_aliases_of_a_restart_add_no_denial() {
    let world = World::new();
    let records = world.example.sign(vec![record(
        "www.example",
        RData::Cname(name("www.elsewhere")),
    )]);
    let mut chase = Chase::sets(
        &records,
        Evidence::default(),
        Speaker::Zone(name("example")),
    );
    let Chased::Done(verdict) = world.run(&mut chase, None).0 else {
        panic!("the chase ends")
    };
    assert_eq!(verdict.sets.len(), 1);
    assert_eq!(verdict.validation, Validation::Secure);
}

/// An RRSIG question judges nothing, and its answer stays `Unchecked`.
#[test]
fn an_rrsig_question_judges_nothing() {
    let world = World::new();
    let answers = world.example.sign(vec![a("www.example")]);
    let reply = message(
        "www.example",
        RecordType::RRSIG,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Unchecked);
    assert!(verdict.sets.is_empty() && asked.is_empty());
}

/// A chain question with no reply, or a failure code, makes the chase unresolvable.
#[test]
fn no_reply_is_unresolvable() {
    let mut world = World::new();
    world.replies.remove(&(name("example"), RecordType::DS));
    let reply = www(&world);
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
    assert_eq!(world.run(&mut chase, None).0, Chased::Unresolvable);

    let failed = message("example", RecordType::DS, Rcode::SERVFAIL, vec![], vec![]);
    world.reply("example", RecordType::DS, failed);
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
    assert_eq!(world.run(&mut chase, None).0, Chased::Unresolvable);
}

/// A chain that needs more than 24 questions is unresolvable after the 24th, and a question
/// asked again before its reply counts once.
#[test]
fn the_question_budget_holds() {
    let mut world = World::new();
    world.fallback = Some(message(".", RecordType::DS, Rcode::NOERROR, vec![], vec![]));
    let deep: Vec<String> = (0..30).map(|n| format!("l{n}")).collect();
    let zone = format!("{}.example", deep.join("."));
    let owner = format!("www.{zone}");
    let unsigned = message(
        &owner,
        RecordType::A,
        Rcode::NOERROR,
        vec![a(&owner)],
        vec![],
    );
    let mut chase = Chase::new(
        &unsigned,
        &unsigned.questions[0],
        Speaker::Zone(name(&zone)),
    );
    let (end, asked) = world.run(&mut chase, None);
    assert_eq!(end, Chased::Unresolvable);
    assert_eq!(asked.len(), MOST_QUESTIONS);

    let reply = www(&world);
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
    let lookup = |_: &Name<'_>| &world.chain;
    let trust = Trust {
        anchors: &world.anchors,
        chains: &lookup,
        cuts: None,
        wall: world.wall,
        negative: &world.negative,
        system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
        read_at: std::time::Instant::now(),
        support: Support::default(),
        failure_ttl: Duration::from_secs(60),
        seen: None,
    };
    let now = Instant::now();
    let first = chase.next(&trust, now);
    assert_eq!(
        first,
        chase.next(&trust, now),
        "asked again, the same question"
    );
    assert_eq!(chase.asked, 1);
}

/// A chase that takes the count of an earlier one asks only what is left of the one budget, and
/// gives back the count it reached.
#[test]
fn a_chase_spends_what_is_left_of_the_count() {
    let mut world = World::new();
    world.fallback = Some(message(".", RecordType::DS, Rcode::NOERROR, vec![], vec![]));
    let deep: Vec<String> = (0..30).map(|n| format!("l{n}")).collect();
    let zone = format!("{}.example", deep.join("."));
    let owner = format!("www.{zone}");
    let unsigned = message(
        &owner,
        RecordType::A,
        Rcode::NOERROR,
        vec![a(&owner)],
        vec![],
    );
    let mut chase = Chase::new(
        &unsigned,
        &unsigned.questions[0],
        Speaker::Zone(name(&zone)),
    )
    .with_asked(MOST_QUESTIONS - 3);
    let (end, asked) = world.run(&mut chase, None);
    assert_eq!(end, Chased::Unresolvable);
    assert_eq!(asked.len(), 3);
    assert_eq!(chase.asked(), MOST_QUESTIONS);
    let spent = Chase::new(&unsigned, &unsigned.questions[0], Speaker::Resolver)
        .with_asked(MOST_QUESTIONS + 5);
    assert_eq!(spent.asked(), MOST_QUESTIONS);
    // A share that a chase spent from reads as reduced, by its count or by its budget.
    assert!(!Share::default().is_reduced());
    let counted = Share {
        asked: 1,
        ..Share::default()
    };
    assert!(counted.is_reduced());
    let budgeted = Share {
        budget: CryptoBudget::spent(),
        ..Share::default()
    };
    assert!(budgeted.is_reduced());
}

/// DS evidence on the walk's cut that fails its check is dropped from the store, and the
/// parent is asked. The real DS set then proves the zone.
#[test]
fn a_forged_cut_is_dropped_and_the_parent_asked() {
    let world = World::new();
    let now = Instant::now();
    let cuts = Delegations::new(1 << 20);
    let servers = RecordSet::new(vec![record("example", RData::Ns(name("ns1.example")))]).unwrap();
    let address = RecordSet::new(vec![a("ns1.example")]).unwrap();
    let forged = RecordSet::new(vec![Signed::new("example").ds()]).unwrap();
    let delegation = Delegation::new(
        name("example"),
        Known::new(servers, now + HOUR, Source::Parent),
        vec![Known::new(address, now + HOUR, Source::Additional)],
    )
    .unwrap()
    .with_signer(Signer::Signed {
        ds: Known::new(forged, now + HOUR, Source::Parent),
    })
    .unwrap();
    assert!(cuts.insert(delegation, &Name::root(), now));

    let reply = www(&world);
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Zone(name("example")));
    let (end, asked) = world.run(&mut chase, Some(&cuts));
    let Chased::Done(verdict) = end else {
        panic!("{end:?}")
    };
    assert_eq!(verdict.validation, Validation::Secure);
    assert!(asked.contains(&question("example", RecordType::DS)));
    let held = cuts.closest(&name("example"), RecordType::NS, now).unwrap();
    assert_eq!(held.signer(), &Signer::Unknown);
}

/// A store whose cut of `example` holds the DS set `ds`.
fn cut_with(ds: Vec<Record<'static>>, now: Instant) -> Delegations {
    let cuts = Delegations::new(1 << 20);
    let servers = RecordSet::new(vec![record("example", RData::Ns(name("ns1.example")))]).unwrap();
    let address = RecordSet::new(vec![a("ns1.example")]).unwrap();
    let delegation = Delegation::new(
        name("example"),
        Known::new(servers, now + HOUR, Source::Parent),
        vec![Known::new(address, now + HOUR, Source::Additional)],
    )
    .unwrap()
    .with_signer(Signer::Signed {
        ds: Known::new(sets_of(&ds).remove(0), now + HOUR, Source::Parent),
    })
    .unwrap();
    assert!(cuts.insert(delegation, &Name::root(), now));
    cuts
}

/// The chase of the answer `keys` to the question for the DNSKEY set of `apex`.
fn chase_of_keys(world: &World, apex: &str, keys: Vec<Record<'static>>) -> Chase {
    let reply = message(apex, RecordType::DNSKEY, Rcode::NOERROR, keys, vec![]);
    let asked = &reply.questions[0];
    let held = ChainReply::new(reply.clone(), Instant::now(), None, world.chain.epoch());
    Chase::new(&reply, asked, Speaker::Zone(name(apex))).holding_keys(asked, &reply, held.bound())
}

/// DS evidence of the cut that the parent did not sign is dropped where the answer is the key set
/// of the zone too, and the DS set of the parent proves it. Break: keep the evidence of the cut for
/// each answer that is a key set.
#[test]
fn a_forged_cut_is_dropped_for_a_key_set_too() {
    let world = World::new();
    let now = Instant::now();
    let cuts = cut_with(vec![Signed::new("example").ds()], now);
    let mut chase = chase_of_keys(&world, "example", world.example.key_set());
    let (end, asked) = world.run(&mut chase, Some(&cuts));
    let Chased::Done(verdict) = end else {
        panic!("{end:?}")
    };
    assert_eq!(verdict.validation, Validation::Secure);
    assert!(asked.contains(&question("example", RecordType::DS)));
    let held = cuts.closest(&name("example"), RecordType::NS, now).unwrap();
    assert_eq!(held.signer(), &Signer::Unknown);
}

/// A DS set of the cut that the parent signed and that names no key of the zone can be an old one,
/// so the chase of other data asks the parent for a newer one, as before. Break: take each failure
/// of the keys as final.
#[test]
fn an_old_ds_set_of_the_cut_asks_the_parent_for_a_newer_one() {
    let world = World::new();
    let old = world.root.sign(vec![Signed::new("example").ds()]);
    let cuts = cut_with(old, Instant::now());
    let reply = www(&world);
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Zone(name("example")));
    let (end, asked) = world.run(&mut chase, Some(&cuts));
    let Chased::Done(verdict) = end else {
        panic!("{end:?}")
    };
    assert_eq!(verdict.validation, Validation::Secure);
    assert!(asked.contains(&question("example", RecordType::DS)));
}

/// A key set that is the answer is checked once: the check that proved the zone is the check of the
/// answer. A budget of one call gives a Secure answer for the keys of the root, with a TTL no
/// longer than that of the set. Break: check the set again for its own judgement.
#[test]
fn a_key_set_that_is_the_answer_is_charged_once() {
    let world = World::new();
    let limits = CryptoLimits {
        calls: 1,
        ..CryptoLimits::default()
    };
    let mut chase =
        chase_of_keys(&world, ".", world.root.key_set()).with_budget(CryptoBudget::new(limits));
    let (end, asked) = world.run(&mut chase, None);
    let Chased::Done(verdict) = end else {
        panic!("{end:?}")
    };
    assert_eq!(asked, []);
    assert_eq!(verdict.validation, Validation::Secure);
    let ttl = verdict.sets[0].ttl.expect("a TTL").seconds();
    assert!(ttl > 0 && ttl <= 3_600, "{ttl}");
    assert_eq!(chase.into_budget().calls(), 1);
}

/// Only the evidence that failed is forgotten, so a chase that read an older copy does not drop
/// newer evidence.
#[test]
fn only_the_failed_evidence_is_forgotten() {
    let world = World::new();
    let now = Instant::now();
    let cuts = Delegations::new(1 << 20);
    let servers = RecordSet::new(vec![record("example", RData::Ns(name("ns1.example")))]).unwrap();
    let address = RecordSet::new(vec![a("ns1.example")]).unwrap();
    let ds = RecordSet::new(vec![world.example.ds()]).unwrap();
    let signer = Signer::Signed {
        ds: Known::new(ds, now + HOUR, Source::Parent),
    };
    let delegation = Delegation::new(
        name("example"),
        Known::new(servers, now + HOUR, Source::Parent),
        vec![Known::new(address, now + HOUR, Source::Additional)],
    )
    .unwrap()
    .with_signer(signer.clone())
    .unwrap();
    assert!(cuts.insert(delegation, &Name::root(), now));
    let older = Signer::Signed {
        ds: Known::new(
            RecordSet::new(vec![Signed::new("example").ds()]).unwrap(),
            now + HOUR,
            Source::Parent,
        ),
    };
    cuts.forget_signer(&name("example"), &older);
    let held = cuts.closest(&name("example"), RecordType::NS, now).unwrap();
    assert_eq!(held.signer(), &signer);
}

/// An ANY question stops at a CNAME, so the CNAME alone answers it and no denial is added.
#[test]
fn an_any_question_stops_at_a_cname() {
    let world = World::new();
    let answers = world.example.sign(vec![record(
        "alias.example",
        RData::Cname(name("www.example")),
    )]);
    let reply = message(
        "alias.example",
        RecordType::ANY,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
    assert_eq!(verdict.sets.len(), 1);
    assert_eq!(verdict.validation, Validation::Secure);
}

/// An ANY question below a DNAME goes on to the target, because the CNAME the DNAME implies is
/// not an alias the question stops at (RFC 6672 section 3.2). The target holds nothing here,
/// so the reply is a denial of the target, which no NSEC proves. The first version let the
/// implied CNAME answer the question, and judged the reply Secure. Found by review.
#[test]
fn an_any_question_below_a_dname_is_a_denial_of_the_target() {
    let mut world = World::new();
    let apex = message(
        "x.other.example",
        RecordType::SOA,
        Rcode::NOERROR,
        vec![],
        vec![soa("example")],
    );
    world.reply("x.other.example", RecordType::SOA, apex);
    let mut answers = world
        .example
        .sign(vec![dname("d.example", "other.example")]);
    answers.push(record("x.d.example", RData::Cname(name("x.other.example"))));
    let reply = message(
        "x.d.example",
        RecordType::ANY,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
    let denied: Vec<_> = verdict
        .sets
        .iter()
        .filter(|judged| judged.rtype == Some(RecordType::ANY))
        .map(|judged| judged.owner.clone())
        .collect();
    assert_eq!(denied, [name("x.other.example")]);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
}

/// Two aliases of one name with two targets fork the chain, and the denial is about the name
/// that forks, in both orders. The first version followed the first alias in the section, so
/// one order was a Secure answer and the other a denial of the second target.
#[test]
fn two_aliases_of_one_name_are_a_denial_at_the_fork_in_both_orders() {
    let mut world = World::new();
    let apex = message(
        "www.example",
        RecordType::SOA,
        Rcode::NOERROR,
        vec![],
        vec![soa("example")],
    );
    world.reply("www.example", RecordType::SOA, apex);
    let aliases = world.example.sign(vec![
        record("www.example", RData::Cname(name("a.example"))),
        record("www.example", RData::Cname(name("b.example"))),
    ]);
    let address = world.example.sign(vec![a("a.example")]);
    let mut swapped = aliases.clone();
    swapped.swap(0, 1);
    for order in [aliases, swapped] {
        let mut answers = order;
        answers.extend(address.clone());
        let reply = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
        let denied: Vec<_> = verdict
            .sets
            .iter()
            .filter(|judged| {
                judged.rtype == Some(RecordType::A) && judged.owner != name("a.example")
            })
            .map(|judged| judged.owner.clone())
            .collect();
        assert_eq!(denied, [name("www.example")]);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
    }
}

/// A set of the type at another name answers nothing, so the reply is judged as a denial too.
#[test]
fn a_set_at_another_name_answers_nothing() {
    let mut world = World::new();
    let apex = message(
        "www.example",
        RecordType::SOA,
        Rcode::NOERROR,
        vec![],
        vec![soa("example")],
    );
    world.reply("www.example", RecordType::SOA, apex);
    let answers = world.example.sign(vec![a("other.example")]);
    let reply = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
    assert_eq!(verdict.sets.len(), 2);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
}

/// A DS set signed by a zone above a cut the store knows is that cut's zone's data, and a
/// signature over it from further up is a replay.
#[test]
fn a_ds_signed_across_a_known_cut_is_bogus() {
    let mut world = World::new();
    let deep = Signed::new("x.sub.example");
    let replayed = world.example.sign(vec![deep.ds()]);
    world.answer("x.sub.example", RecordType::DS, replayed);
    world.answer("x.sub.example", RecordType::DNSKEY, deep.key_set());
    let now = Instant::now();
    let cuts = Delegations::new(1 << 20);
    let servers = RecordSet::new(vec![record(
        "sub.example",
        RData::Ns(name("ns1.sub.example")),
    )])
    .unwrap();
    let address = RecordSet::new(vec![a("ns1.sub.example")]).unwrap();
    let delegation = Delegation::new(
        name("sub.example"),
        Known::new(servers, now + HOUR, Source::Parent),
        vec![Known::new(address, now + HOUR, Source::Additional)],
    )
    .unwrap();
    assert!(cuts.insert(delegation, &name("example"), now));

    let reply = message(
        "www.x.sub.example",
        RecordType::A,
        Rcode::NOERROR,
        deep.sign(vec![a("www.x.sub.example")]),
        vec![],
    );
    let mut chase = Chase::new(
        &reply,
        &reply.questions[0],
        Speaker::Zone(name("x.sub.example")),
    );
    let Chased::Done(verdict) = world.run(&mut chase, Some(&cuts)).0 else {
        panic!("the chase ends")
    };
    assert_eq!(verdict.validation, Validation::Bogus(Fault::SignerOutside));
}

/// A reply to `example DS` that strips the DS set and keeps the root's NSEC of `example`, with
/// NS and DS set, proves no unsigned cut: the NSEC says the DS set exists. Nor does it prove
/// that `example` holds no DS. So the zone is Bogus, never Insecure.
#[test]
fn a_stripped_ds_beside_its_nsec_is_bogus() {
    let mut world = World::new();
    let mut authority = world.root.sign(vec![soa(".")]);
    authority.extend(world.root.sign(vec![nsec(
        "example",
        ".",
        &[RecordType::NS, RecordType::DS],
    )]));
    world.reply(
        "example",
        RecordType::DS,
        message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
    );
    let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
}

/// The hash of `owner` in the parameters of [`nsec3_at`], in base32hex.
fn hashed(owner: &str) -> String {
    const DIGITS: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let hash = crate::nsec3::nsec3_hash(&name(owner), &[0xAA, 0xBB, 0xCC, 0xDD], 12).unwrap();
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for byte in hash {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(DIGITS[((buffer >> bits) & 31) as usize]));
        }
    }
    out
}

/// A chase that does not know the cut `sub.example`, a signed delegation of `example`, asks for
/// the DS of `a.sub.example`. The reply replays the opt-out NSEC3 chain of `example`, whose
/// record of `sub.example` has NS and DS set, and whose other span covers `a.sub.example`. The
/// closest encloser is then the parent side of a cut, which proves nothing below it (RFC 6840
/// section 4.1). So the zone is Bogus, not Insecure by opt-out.
#[test]
fn a_denial_replayed_across_a_cut_the_chase_does_not_know_is_bogus() {
    let mut world = World::new();
    let deep = Signed::new("a.sub.example");
    let mut links = [
        (
            hashed("example"),
            vec![RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        ),
        (hashed("sub.example"), vec![RecordType::NS, RecordType::DS]),
    ];
    links.sort_by(|one, other| one.0.cmp(&other.0));
    let mut authority = world.example.sign(vec![soa("example")]);
    for (at, (owner, types)) in links.iter().enumerate() {
        let next = &links[(at + 1) % links.len()].0;
        authority.extend(world.example.sign(vec![nsec3(1, owner, next, types)]));
    }
    world.reply(
        "a.sub.example",
        RecordType::DS,
        message(
            "a.sub.example",
            RecordType::DS,
            Rcode::NOERROR,
            vec![],
            authority,
        ),
    );
    world.answer("a.sub.example", RecordType::DNSKEY, deep.key_set());
    let reply = message(
        "www.a.sub.example",
        RecordType::A,
        Rcode::NOERROR,
        deep.sign(vec![a("www.a.sub.example")]),
        vec![],
    );
    let (verdict, _) = world.judge(&reply, Speaker::Resolver);
    assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
}

/// A parent whose NSEC3 records take more than 150 iterations makes its child Insecure with
/// the reason of the iterations, once one such record passed its signature (RFC 9276 section
/// 3.2). No hash runs. The same record with no signature, or with a byte changed under its
/// signature, is Bogus: a reply cannot make a signed zone Insecure with a record of its own.
#[test]
fn a_parent_of_too_many_iterations_makes_the_child_insecure() {
    let heavy = |next: &str| {
        nsec3_of(
            "example",
            0,
            200,
            "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM",
            next,
            &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        )
    };
    for case in ["signed", "no signature", "a changed byte"] {
        let mut world = World::new();
        let mut authority = world.example.sign(vec![soa("example")]);
        match case {
            "signed" => authority.extend(
                world
                    .example
                    .sign(vec![heavy("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON")]),
            ),
            "no signature" => authority.push(heavy("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON")),
            _ => {
                let mut signed = world
                    .example
                    .sign(vec![heavy("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON")]);
                // The next hash ends in O, not N, under the signature over N.
                signed[0] = heavy("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOO");
                authority.extend(signed);
            }
        }
        world.reply(
            "leaf.example",
            RecordType::DS,
            message(
                "leaf.example",
                RecordType::DS,
                Rcode::NOERROR,
                vec![],
                authority,
            ),
        );
        world.reply(
            "www.leaf.example",
            RecordType::SOA,
            message(
                "www.leaf.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa("leaf.example")],
            ),
        );
        let unsigned = message(
            "www.leaf.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.leaf.example")],
            vec![],
        );
        let mut chase = Chase::new(&unsigned, &unsigned.questions[0], Speaker::Resolver);
        let (Chased::Done(verdict), _) = world.run(&mut chase, None) else {
            panic!("{case}: the chase ends");
        };
        match case {
            "signed" => {
                assert_eq!(
                    verdict.validation,
                    Validation::Insecure(Unsigned::Iterations)
                );
                assert_eq!(chase.budget.hashes(), 0, "no hash runs");
            }
            _ => assert!(
                matches!(verdict.validation, Validation::Bogus(_)),
                "{case}: {:?}",
                verdict.validation
            ),
        }
    }
}

/// A spent crypto budget is this resolution's, so the store keeps no link of it.
#[test]
fn a_spent_budget_leaves_no_link() {
    let world = World::new();
    let limits = CryptoLimits {
        calls: 2,
        ..CryptoLimits::default()
    };
    let reply = www(&world);
    let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver)
        .with_budget(CryptoBudget::new(limits));
    let Chased::Done(verdict) = world.run(&mut chase, None).0 else {
        panic!("the chase ends")
    };
    assert_eq!(
        verdict.validation,
        Validation::Bogus(Fault::Budget(tadoru_core::CryptoLimit::Calls))
    );
    assert!(world.chain.get(&name("example"), Instant::now()).is_none());
}

/// A step runs on a thread of the blocking pool, not on the worker that waits for it, and the
/// chase comes back with what the step did to it.
#[tokio::test(flavor = "current_thread")]
async fn a_step_runs_off_the_worker() {
    let worker = std::thread::current().id();
    let chase = Chase::sets(&[], Evidence::default(), Speaker::Resolver);
    let far = tokio::time::Instant::now() + Duration::from_secs(60);
    let (chase, chased) = chase
        .next_blocking(far, move |chase| {
            assert_ne!(std::thread::current().id(), worker);
            chase.asked = 7;
            Chased::Unresolvable
        })
        .await
        .unwrap();
    assert_eq!(chased, Chased::Unresolvable);
    assert_eq!(chase.asked, 7, "the chase the step changed came back");
}

/// A panic in a step goes on in the task that waits for it.
#[tokio::test]
async fn a_panic_in_a_step_reaches_the_caller() {
    let waiting = tokio::spawn(async {
        let far = tokio::time::Instant::now() + Duration::from_secs(60);
        Chase::sets(&[], Evidence::default(), Speaker::Resolver)
            .next_blocking(far, |_| panic!("in the step"))
            .await
    });
    // The test reads the payload to show that the panic reached the caller whole.
    #[allow(clippy::disallowed_methods)]
    let panic = waiting.await.unwrap_err().into_panic();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"in the step"));
}

/// A step that is still running at the deadline gives the caller a chase whose budget is
/// spent, so a full pool holds no resolution past its deadline, and nothing goes on with a
/// fresh budget.
#[tokio::test]
async fn a_late_step_leaves_a_spent_budget() {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
    let late = Chase::sets(&[], Evidence::default(), Speaker::Resolver)
        .next_blocking(deadline, move |_| {
            let _ = wait.recv();
            Chased::Unresolvable
        })
        .await
        .unwrap_err();
    release.send(()).unwrap();
    let budget = (*late).into_budget();
    assert_eq!(budget.stopped(), Some(tadoru_core::CryptoLimit::Calls));
    assert_eq!(budget.calls(), 0);
}

/// Each state names what decided it: the keys that checked a set or a denial, and an unsigned zone
/// with the end of its proof, also where the chain store gave that zone. A local zone and a negative
/// trust anchor name none. Breaks: the zone of the first signer kept for a second one, and the end
/// left out for a stored zone.
#[test]
fn each_state_names_what_decided_it() {
    let keys = |apex: &str| Some(DecidedBy::Keys(name(apex)));
    let mut world = World::new();
    let by = |world: &World, reply: &Message<'static>| {
        let chase = Chase::new(reply, &reply.questions[0], Speaker::Resolver);
        match world.run(&mut chase.with_decider(), None).0 {
            Chased::Done(verdict) => verdict.sets[0].by.as_deref().cloned(),
            other => panic!("{other:?}"),
        }
    };
    let signed = www(&world);
    assert_eq!(by(&world, &signed), keys("example"));

    let mut twice = signed.clone();
    let mut outside = world.root.sign(vec![a("www.example")]).split_off(1);
    outside.append(&mut twice.answers.split_off(1));
    twice.answers.append(&mut outside);
    assert_eq!(by(&world, &twice), keys("example"));

    let mut authority = world.example.sign(vec![soa("example")]);
    let types = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
    let cut = nsec("sub.example", "example", &types);
    authority.extend(world.example.sign(vec![cut]));
    let denial = message(
        "sub.example",
        RecordType::DS,
        Rcode::NOERROR,
        vec![],
        authority,
    );
    assert_eq!(by(&world, &denial), keys("example"));

    let mut authority = world.root.sign(vec![soa(".")]);
    let cut = nsec("example", ".", &types);
    authority.extend(world.root.sign(vec![cut]));
    let none = message("example", RecordType::DS, Rcode::NOERROR, vec![], authority);
    world.reply("example", RecordType::DS, none);
    world.chain = Chain::default();
    let found = message(
        "www.example",
        RecordType::SOA,
        Rcode::NOERROR,
        vec![],
        vec![soa("example")],
    );
    world.reply("www.example", RecordType::SOA, found);
    let bare = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![a("www.example")],
        vec![],
    );
    let first = by(&world, &bare);
    assert!(
        matches!(&first, Some(DecidedBy::Zone { name: zone, until: Some(until) })
            if *zone == name("example") && *until > Instant::now()),
        "{first:?}"
    );
    world.replies.remove(&(name("example"), RecordType::DS));
    assert_eq!(by(&world, &bare), first, "the stored zone");

    world.chain = Chain::default();
    world.local = Some(name("example"));
    assert_eq!(by(&world, &bare), None);
}

/// A zone that inherited its state gives the zone above it that decided it, and the end of the proof
/// there: with an empty store, with the zone above in the store, and with both links in it. Where
/// the store lost that zone, nothing decided, also where a zone above that one has the same state.
/// The same for a set under a DNAME of the zone. Breaks: the zone itself named, the decider not kept
/// with the link, and the nearest known zone above named where the decider is not known.
#[test]
fn an_inherited_state_names_the_zone_that_decided_it() {
    let mut world = World::new();
    let sub = Signed::new("sub.example");
    let types = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
    let mut authority = world.root.sign(vec![soa(".")]);
    authority.extend(world.root.sign(vec![nsec("example", ".", &types)]));
    let none = message("example", RecordType::DS, Rcode::NOERROR, vec![], authority);
    world.reply("example", RecordType::DS, none);
    let bare = vec![soa("example")];
    let none = message("sub.example", RecordType::DS, Rcode::NOERROR, vec![], bare);
    world.reply("sub.example", RecordType::DS, none);
    let set = |owner: &str, record| {
        let answers = sub.sign(vec![record]);
        message(owner, RecordType::A, Rcode::NOERROR, answers, vec![])
    };
    let mut alias = set("a.d.sub.example", dname("d.sub.example", "t.example"));
    alias
        .answers
        .push(record("a.d.sub.example", RData::Cname(name("a.t.example"))));
    alias.questions[0].qtype = RecordType::CNAME;
    let by = |world: &World, reply: &Message<'static>| {
        let chase = Chase::new(reply, &reply.questions[0], Speaker::Resolver);
        match world.run(&mut chase.with_decider(), None).0 {
            Chased::Done(verdict) => {
                let state = Validation::Insecure(Unsigned::Proved);
                assert!(verdict.sets.iter().all(|set| set.validation == state));
                let sets = verdict.sets.iter();
                sets.map(|set| set.by.as_deref().cloned()).collect()
            }
            other => panic!("{other:?}"),
        }
    };
    let decided = |by: &Vec<Option<DecidedBy>>| {
        let ends = |by: &Option<DecidedBy>| match by {
            Some(DecidedBy::Zone { name: zone, until }) if *zone == name("example") => *until,
            other => panic!("{other:?}"),
        };
        by.iter().map(ends).collect::<Vec<_>>()
    };
    let www = set("www.sub.example", a("www.sub.example"));
    let cold: Vec<_> = by(&world, &www);
    let end = |world: &World, apex: &str| {
        let link = world.chain.get(&name(apex), Instant::now());
        link.map(|link| link.expires_at())
    };
    assert_eq!(decided(&cold), [end(&world, "sub.example")]);
    assert_eq!(by(&world, &www), cold, "both links in the store");
    assert_eq!(
        decided(&by(&world, &alias)),
        [end(&world, "sub.example"); 2]
    );

    world.chain = Chain::default();
    let owner = "www.example";
    let found = message(
        owner,
        RecordType::SOA,
        Rcode::NOERROR,
        vec![],
        vec![soa("example")],
    );
    world.reply(owner, RecordType::SOA, found);
    let direct = message(
        "www.example",
        RecordType::A,
        Rcode::NOERROR,
        vec![],
        vec![soa("example")],
    );
    let _: Vec<Option<DecidedBy>> = by(&world, &direct);
    assert!(end(&world, "example").is_some() && end(&world, "sub.example").is_none());
    decided(&by(&world, &www));

    let above = Arc::new(name("example"));
    let grounds = Grounds {
        decider: Some(&above),
        ..Grounds::NONE
    };
    let link = || Link::Insecure(Unsigned::Proved);
    let now = Instant::now();
    for root in [false, true] {
        world.chain = Chain::default();
        let store = &world.chain;
        if root {
            let above = (Above::Anchor, Grounds::NONE);
            assert!(store.insert(Name::root(), link(), HOUR, above.0, above.1, now));
        }
        let apex = name("sub.example");
        assert!(store.insert(apex, link(), HOUR, Above::Anchor, grounds, now));
        assert_eq!(by(&world, &www), [None], "{root}");
    }
}

/// The life of a signature counts from the reading of the wall clock, however late the step that
/// checks it: the link of a denial, and the TTL of a set, both with a signature that ends 10 seconds
/// after that reading. A step past that end finds it expired. Break: the time left at the reading
/// counted from the step.
#[test]
fn a_late_step_gives_a_signature_no_longer_life() {
    let at = Instant::now();
    let window = (NOW - 3_600, NOW + 10);
    let late = |world: &World, reply: &Message<'static>, wait: u64| {
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = Trust {
            read_at: at,
            ..world.trust(&lookup, world.wall)
        };
        let mut chase = Chase::new(reply, &reply.questions[0], Speaker::Resolver);
        let first = chase.next(&trust, at);
        let Chased::Ask(asked) = first else {
            panic!("{first:?}");
        };
        chase.hear(
            &asked,
            world.replies.get(&(asked.name.clone(), asked.qtype)),
            None,
        );
        let now = at + Duration::from_secs(wait);
        match world.drive(&mut chase, &trust, now, |_| None, |_| {}) {
            Chased::Done(verdict) => (verdict.sets[0].validation, verdict.sets[0].ttl),
            other => panic!("{other:?}"),
        }
    };
    let expired = Validation::Bogus(Fault::Expired);
    for (wait, left) in [(0, Some(10)), (6, Some(4)), (11, None)] {
        let mut world = World::new();
        let short = world.example.sign_within(vec![a("www.example")], window);
        let reply = message("www.example", RecordType::A, Rcode::NOERROR, short, vec![]);
        let (state, ttl) = late(&world, &reply, wait);
        assert_eq!(
            state,
            left.map_or(expired, |_| Validation::Secure),
            "{wait}"
        );
        assert_eq!(ttl.map(Ttl::seconds), left, "{wait}");

        let types = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
        let mut authority = world.root.sign(vec![soa(".")]);
        let cut = Record {
            ttl: Ttl::new(3_600).unwrap(),
            ..nsec("example", ".", &types)
        };
        authority.extend(world.root.sign_within(vec![cut], window));
        let none = message("example", RecordType::DS, Rcode::NOERROR, vec![], authority);
        world.reply("example", RecordType::DS, none);
        world.chain = Chain::default();
        let (state, _) = late(&world, &www(&world), wait);
        let unsigned = Validation::Insecure(Unsigned::Proved);
        assert_eq!(state, left.map_or(expired, |_| unsigned), "{wait}");
        let link = world.chain.get(&name("example"), at);
        let ends = link
            .filter(|_| left.is_some())
            .map(|link| link.expires_at());
        assert_eq!(ends, left.map(|_| at + Duration::from_secs(10)), "{wait}");
    }
}
