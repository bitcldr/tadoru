use super::*;
use dns_proto::Ttl;
use std::cell::Cell;

mod forwarded;

thread_local! {
    /// The records `link_at` read and the rewrites it made, on this thread.
    static COST: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

pub(super) fn visited() {
    COST.with(|cost| cost.set((cost.get().0 + 1, cost.get().1)));
}

pub(super) fn rewrote() {
    COST.with(|cost| cost.set((cost.get().0, cost.get().1 + 1)));
}

thread_local! {
    /// The probes of the classes an alias is in, on this thread.
    static PROBES: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn probed() {
    PROBES.with(|probes| probes.set(probes.get() + 1));
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name this test wrote")
}

fn record(owner: &str, class: Class, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), class, Ttl::new(300).unwrap(), rdata)
}

fn cname(owner: &str, target: &str) -> Record<'static> {
    record(owner, Class::IN, RData::Cname(name(target)))
}

fn dname(owner: &str, target: &str) -> Record<'static> {
    record(owner, Class::IN, RData::Dname(name(target)))
}

fn a(owner: &str) -> Record<'static> {
    record(owner, Class::IN, RData::A([192, 0, 2, 1].into()))
}

fn end(answers: &[Record<'_>], qname: &str, qtype: RecordType) -> ChainEnd {
    let question = Question {
        name: name(qname),
        qtype,
        qclass: Class::IN,
    };
    ChainEnd::of(answers, &question)
}

fn terminal(text: &str) -> ChainEnd {
    ChainEnd::Terminal(name(text))
}

/// Every order of `records`.
fn orders(records: &[Record<'static>]) -> Vec<Vec<Record<'static>>> {
    if records.len() <= 1 {
        return vec![records.to_vec()];
    }
    let mut out = Vec::new();
    for first in 0..records.len() {
        let mut rest = records.to_vec();
        let head = rest.remove(first);
        for mut tail in orders(&rest) {
            tail.insert(0, head.clone());
            out.push(tail);
        }
    }
    out
}

/// A chain of three aliases ends at its last target in every order of the section, and the
/// records beside it change nothing.
#[test]
fn a_chain_ends_at_its_last_target_in_every_order() {
    let records = [
        cname("a.example", "b.example"),
        cname("b.example", "c.example"),
        cname("c.example", "d.example"),
        a("d.example"),
    ];
    let all = orders(&records);
    assert_eq!(all.len(), 24);
    for order in all {
        assert_eq!(
            end(&order, "a.example", RecordType::A),
            terminal("d.example"),
            "{order:?}"
        );
    }
}

/// No alias at the name ends the chain there.
#[test]
fn a_name_with_no_alias_is_the_end() {
    let records = [a("a.example"), cname("other.example", "a.example")];
    assert_eq!(
        end(&records, "a.example", RecordType::A),
        terminal("a.example")
    );
}

/// Two aliases of one name with two targets fork the chain, in both orders. The first version
/// took the first of them.
#[test]
fn two_targets_at_one_name_are_ambiguous_in_both_orders() {
    let one = [
        cname("www.example", "a.example"),
        cname("www.example", "b.example"),
        a("a.example"),
    ];
    let other = [one[1].clone(), one[0].clone(), one[2].clone()];
    let forked = ChainEnd::Ambiguous {
        at: name("www.example"),
    };
    assert_eq!(end(&one, "www.example", RecordType::A), forked);
    assert_eq!(end(&other, "www.example", RecordType::A), forked);
}

/// The same alias written twice is one alias, and the chain goes on through it.
#[test]
fn the_same_alias_twice_is_one_alias() {
    let records = [
        cname("www.example", "a.example"),
        cname("www.example", "a.example"),
        a("a.example"),
    ];
    assert_eq!(
        end(&records, "www.example", RecordType::A),
        terminal("a.example")
    );
}

/// A chain that comes back to a name it has been to loops, at the name that closes the loop,
/// whichever record comes first. The loop has three names, so the bound alone would stop the
/// chain at another of them.
#[test]
fn a_loop_stops_at_the_name_that_closes_it() {
    let records = [
        cname("a.example", "b.example"),
        cname("b.example", "c.example"),
        cname("c.example", "d.example"),
        cname("d.example", "b.example"),
    ];
    for order in orders(&records) {
        assert_eq!(
            end(&order, "a.example", RecordType::A),
            ChainEnd::Looped {
                at: name("d.example")
            },
            "{order:?}"
        );
    }
    let to_itself = [cname("a.example", "a.example")];
    assert_eq!(
        end(&to_itself, "a.example", RecordType::A),
        ChainEnd::Looped {
            at: name("a.example")
        }
    );
}

/// A chain of exactly [`MOST_ALIASES`] aliases ends, and one more is too long, which is not a
/// loop. Review found the first version calling it one.
#[test]
fn the_bound_on_aliases_holds_at_its_edge() {
    let chain = |links: usize| -> Vec<Record<'static>> {
        (0..links)
            .map(|hop| cname(&format!("h{hop}.example"), &format!("h{}.example", hop + 1)))
            .collect()
    };
    assert_eq!(
        end(&chain(16), "h0.example", RecordType::A),
        terminal("h16.example")
    );
    assert_eq!(
        end(&chain(17), "h0.example", RecordType::A),
        ChainEnd::TooLong {
            at: name("h16.example")
        }
    );
}

/// An ANY question stops at an ordinary CNAME: the alias is what it asks for.
#[test]
fn an_any_question_stops_at_an_ordinary_cname() {
    let records = [cname("www.example", "a.example"), a("a.example")];
    assert_eq!(
        end(&records, "www.example", RecordType::ANY),
        terminal("www.example")
    );
}

/// An ANY question goes on through the CNAME a DNAME above its name explains, and stops at an
/// ordinary CNAME after it, as a server reads it (RFC 6672 section 3.2).
#[test]
fn an_any_question_follows_the_cname_a_dname_explains() {
    let below = [
        dname("old.example", "new.example"),
        cname("www.old.example", "www.new.example"),
    ];
    assert_eq!(
        end(&below, "www.old.example", RecordType::ANY),
        terminal("www.new.example")
    );

    let mut then = below.to_vec();
    then.push(cname("www.new.example", "cdn.example"));
    assert_eq!(
        end(&then, "www.old.example", RecordType::ANY),
        terminal("www.new.example")
    );
}

/// A DNAME above the name decides the link. One that rewrites the name somewhere else than
/// the CNAME says breaks the chain, as `Step::read` reads it. A DNAME at the name itself, one
/// beside it, or one of another class is no link, so the CNAME is ordinary and an ANY question
/// stops there.
#[test]
fn a_dname_explains_only_the_alias_it_implies() {
    let alias = cname("www.old.example", "www.new.example");
    let disagrees = [dname("old.example", "elsewhere.example"), alias.clone()];
    assert_eq!(
        end(&disagrees, "www.old.example", RecordType::ANY),
        ChainEnd::Ambiguous {
            at: name("www.old.example")
        }
    );
    let cases = [
        (
            "at the name itself",
            dname("www.old.example", "new.example"),
        ),
        ("beside the name", dname("new.example", "old.example")),
        (
            "another class",
            record("old.example", Class::CH, RData::Dname(name("new.example"))),
        ),
    ];
    for (case, dname) in cases {
        assert_eq!(
            end(&[dname, alias.clone()], "www.old.example", RecordType::ANY),
            terminal("www.old.example"),
            "{case}"
        );
    }
}

/// A DNAME with no CNAME beside it is a link on its own, for every type and for ANY (RFC 6672
/// section 5.3.1). The first version ended the chain at the asked name.
#[test]
fn a_dname_without_its_cname_is_a_link() {
    let records = [dname("old.example", "new.example"), a("www.new.example")];
    for qtype in [RecordType::A, RecordType::ANY, RecordType::DNAME] {
        assert_eq!(
            end(&records, "www.old.example", qtype),
            terminal("www.new.example"),
            "{qtype}"
        );
    }
}

/// Two DNAMEs above one name that say two things, and a DNAME whose payload is not a name,
/// break the chain. The same DNAME twice is one.
#[test]
fn a_dname_that_cannot_be_read_breaks_the_chain() {
    let broken = ChainEnd::Ambiguous {
        at: name("www.old.example"),
    };
    let two = [
        dname("old.example", "new.example"),
        dname("old.example", "other.example"),
    ];
    assert_eq!(end(&two, "www.old.example", RecordType::A), broken);
    let nested = [
        dname("example", "elsewhere.example"),
        dname("old.example", "new.example"),
    ];
    assert_eq!(end(&nested, "www.old.example", RecordType::A), broken);
    // Only the parser makes an opaque DNAME, from a payload that is not one name, so the
    // record is built on the wire: the target name and one byte after it.
    let mut bytes = Vec::new();
    name("old.example").write(&mut bytes);
    bytes.extend_from_slice(&RecordType::DNAME.value().to_be_bytes());
    bytes.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
    let mut payload = Vec::new();
    name("new.example").write(&mut payload);
    payload.push(0);
    bytes.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(&payload);
    let (opaque, _) = Record::parse(&bytes, 0).unwrap();
    assert!(matches!(opaque.rdata, RData::Unknown(_)), "{opaque:?}");
    assert_eq!(end(&[opaque], "www.old.example", RecordType::A), broken);
    let twice = [
        dname("old.example", "new.example"),
        dname("old.example", "new.example"),
    ];
    assert_eq!(
        end(&twice, "www.old.example", RecordType::A),
        terminal("www.new.example")
    );
}

/// A rewrite past 255 octets ends the chain at the name it would rewrite, and a CNAME beside
/// it breaks the chain (RFC 6672 section 2.2).
#[test]
fn a_rewrite_past_255_octets_ends_the_chain() {
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.example");
    let overflow = dname("example", &format!("{label}.example.net"));
    assert_eq!(
        end(std::slice::from_ref(&overflow), &long, RecordType::A),
        terminal(&long)
    );
    let beside = [overflow, cname(&long, "x.example.net")];
    assert_eq!(
        end(&beside, &long, RecordType::A),
        ChainEnd::Ambiguous { at: name(&long) }
    );
}

/// Only records of the question's class are read: a CNAME of another class is no alias here,
/// and a record of another class at the end is no answer. A question for every class reads
/// every class. The first version read every class for every question.
#[test]
fn only_the_class_of_the_question_is_read() {
    let chaos = |owner: &str, rdata| record(owner, Class::CH, rdata);
    let question = |qclass, qtype| Question {
        name: name("www.example"),
        qtype,
        qclass,
    };
    let records = [
        a("www.example"),
        chaos("www.example", RData::Cname(name("other.example"))),
    ];
    let asked = question(Class::IN, RecordType::A);
    let ended = ChainEnd::of(&records, &asked);
    assert_eq!(ended, terminal("www.example"));
    assert!(ended.is_answered_in(&records, &asked));

    let other = [chaos("www.example", RData::A([192, 0, 2, 1].into()))];
    let ended = ChainEnd::of(&other, &asked);
    assert!(!ended.is_answered_in(&other, &asked));

    let every = question(Class::ANY, RecordType::A);
    assert_eq!(ChainEnd::of(&records, &every), terminal("other.example"));
    let ended = ChainEnd::of(&other, &every);
    assert!(ended.is_answered_in(&other, &every));
}

/// The answer is a record of the type at the end, any record there for ANY alone, and for a
/// question for a CNAME the alias a DNAME implies as well.
#[test]
fn the_answer_is_at_the_end_of_the_chain() {
    let question = |qname: &str, qtype| Question {
        name: name(qname),
        qtype,
        qclass: Class::IN,
    };
    let answered = |records: &[Record<'static>], qname: &str, qtype| {
        let asked = question(qname, qtype);
        ChainEnd::of(records, &asked).is_answered_in(records, &asked)
    };
    let chain = [
        cname("www.example", "a.example"),
        a("a.example"),
        a("x.example"),
    ];
    assert!(answered(&chain, "www.example", RecordType::A));
    assert!(!answered(&chain[..1], "www.example", RecordType::A));
    assert!(!answered(&[a("x.example")], "www.example", RecordType::A));
    assert!(answered(&chain, "www.example", RecordType::ANY));
    assert!(!answered(
        &[a("www.example")],
        "www.example",
        RecordType::new(253)
    ));
    let bare = [dname("old.example", "new.example")];
    assert!(answered(&bare, "www.old.example", RecordType::CNAME));
    assert!(!answered(&bare, "www.old.example", RecordType::A));
    let looped = [cname("www.example", "www.example"), a("www.example")];
    assert!(!answered(&looped, "www.example", RecordType::A));
}

/// Each step reads the section once and rewrites one name at most, however many copies of an
/// alias and however many DNAMEs it holds. The first version read the section again for each
/// copy of the alias. Found by review.
#[test]
fn a_step_reads_the_section_once() {
    let copies = 2_000;
    let mut records: Vec<Record<'static>> = (0..copies)
        .map(|_| cname("www.old.example", "www.new.example"))
        .collect();
    records.extend((0..copies).map(|n| dname(&format!("n{n}.example"), "elsewhere.example")));
    records.push(dname("old.example", "new.example"));
    COST.with(|cost| cost.set((0, 0)));
    let ended = end(&records, "www.old.example", RecordType::ANY);
    let (visits, rewrites) = COST.with(Cell::get);
    assert_eq!(ended, terminal("www.new.example"));
    // Two steps: the alias at the asked name, and the end at its target. Only the first has
    // a DNAME above its name.
    assert_eq!(visits, 2 * records.len());
    assert_eq!(rewrites, 1);
}

/// A question for a CNAME ends at its own name, alias or not.
#[test]
fn a_cname_question_ends_at_its_own_name() {
    let records = [cname("www.example", "a.example"), a("a.example")];
    assert_eq!(
        end(&records, "www.example", RecordType::CNAME),
        terminal("www.example")
    );
}

/// Every other type follows an ordinary alias and one a DNAME explains alike, the query-only
/// types among them.
#[test]
fn every_other_type_follows_every_alias() {
    let records = [
        dname("old.example", "new.example"),
        cname("www.old.example", "www.new.example"),
        cname("www.new.example", "cdn.example"),
    ];
    for qtype in [
        RecordType::A,
        RecordType::DNAME,
        RecordType::RRSIG,
        RecordType::new(253),
        RecordType::new(254),
    ] {
        assert_eq!(
            end(&records, "www.old.example", qtype),
            terminal("cdn.example"),
            "{qtype}"
        );
    }
}

fn rrsig(owner: &str, covered: RecordType) -> Record<'static> {
    let rrsig = dns_proto::Rrsig::new(
        covered,
        dns_proto::Algorithm::ED25519,
        2,
        300,
        9,
        1,
        7,
        name("example"),
        vec![1; 64],
    );
    record(owner, Class::IN, RData::Rrsig(rrsig))
}

fn nsec(owner: &str, next: &str) -> Record<'static> {
    let nsec = dns_proto::Nsec {
        next_domain_name: name(next),
        type_bit_maps: dns_proto::TypeBitmap::from_types(&[
            RecordType::CNAME,
            RecordType::RRSIG,
            RecordType::NSEC,
        ]),
    };
    record(owner, Class::IN, RData::Nsec(nsec))
}

fn mx(owner: &str) -> Record<'static> {
    record(
        owner,
        Class::IN,
        RData::Mx {
            preference: 10,
            exchange: name("mail.example"),
        },
    )
}

fn walked(answers: &[Record<'_>], qname: &str, qtype: RecordType) -> AliasWalk {
    let question = Question {
        name: name(qname),
        qtype,
        qclass: Class::IN,
    };
    AliasWalk::of(answers, &question)
}

fn targets(names: &[&str]) -> Vec<Name<'static>> {
    names.iter().map(|text| name(text)).collect()
}

/// Every record at an alias is read, not only the type asked for. An MX beside the CNAME of an A
/// question, an address beside the CNAME of a CNAME question, and a signature over an address
/// beside a CNAME are each data the alias cannot own. An NSEC and the signatures over the CNAME
/// and the NSEC are what RFC 4035 section 2.5 allows there. Found by review.
#[test]
fn every_record_at_an_alias_is_read() {
    let crowded = [
        (
            vec![
                cname("q.example", "t.example"),
                mx("q.example"),
                a("t.example"),
            ],
            RecordType::A,
        ),
        (
            vec![cname("q.example", "t.example"), a("q.example")],
            RecordType::CNAME,
        ),
        (
            vec![
                cname("q.example", "t.example"),
                rrsig("q.example", RecordType::A),
                a("t.example"),
            ],
            RecordType::A,
        ),
        (
            vec![
                cname("q.example", "t.example"),
                a("q.example"),
                a("t.example"),
            ],
            RecordType::ANY,
        ),
    ];
    for (answers, qtype) in crowded {
        for order in orders(&answers) {
            assert_eq!(
                walked(&order, "q.example", qtype).end,
                WalkEnd::Crowded,
                "{order:?}"
            );
        }
    }
    let allowed = vec![
        cname("q.example", "t.example"),
        rrsig("q.example", RecordType::CNAME),
        nsec("q.example", "z.example"),
        rrsig("q.example", RecordType::NSEC),
        a("t.example"),
    ];
    let walk = walked(&allowed, "q.example", RecordType::A);
    assert_eq!(
        (walk.end, walk.targets),
        (WalkEnd::Ended, targets(&["t.example"]))
    );
}

/// The rule holds at every name the walk reaches, and the case of an owner does not hide it.
/// A record of another class at the name says nothing about an alias in this one.
#[test]
fn a_crowded_target_and_a_crowded_owner_in_capitals_are_read() {
    let at_target = [
        cname("q.example", "t.example"),
        cname("t.example", "u.example"),
        mx("t.example"),
        a("u.example"),
    ];
    assert_eq!(
        walked(&at_target, "q.example", RecordType::A).end,
        WalkEnd::Crowded
    );
    let capitals = [
        cname("q.example", "t.example"),
        a("Q.EXAMPLE"),
        a("t.example"),
    ];
    assert_eq!(
        walked(&capitals, "q.example", RecordType::A).end,
        WalkEnd::Crowded
    );
    let other_class = [
        cname("q.example", "t.example"),
        record("q.example", Class::CH, RData::A([192, 0, 2, 9].into())),
        a("t.example"),
    ];
    assert_eq!(
        walked(&other_class, "q.example", RecordType::A).end,
        WalkEnd::Ended
    );
}

/// A DNAME is a link, sent with its CNAME or not, as `ChainEnd` reads it. So the walk reaches
/// the name it rewrites into. A name below a DNAME owns nothing, so data at it beside the DNAME
/// is crowded (RFC 6672 section 2.4).
#[test]
fn a_dname_is_walked_with_its_cname_or_without_it() {
    let bare = [dname("example", "other.test"), a("www.other.test")];
    let walk = walked(&bare, "www.example", RecordType::A);
    assert_eq!(
        (walk.end, walk.targets.clone()),
        (WalkEnd::Ended, targets(&["www.other.test"]))
    );
    let with_cname = [
        dname("example", "other.test"),
        cname("www.example", "www.other.test"),
        a("www.other.test"),
    ];
    assert_eq!(walked(&with_cname, "www.example", RecordType::A), walk);
    let below = [
        dname("example", "other.test"),
        a("www.example"),
        a("www.other.test"),
    ];
    assert_eq!(
        walked(&below, "www.example", RecordType::A).end,
        WalkEnd::Crowded
    );
    let disagrees = [
        dname("example", "other.test"),
        cname("www.example", "else.test"),
    ];
    assert_eq!(
        walked(&disagrees, "www.example", RecordType::A).end,
        WalkEnd::Ambiguous
    );
}

/// A DNAME that rewrites the name past 255 octets ends the chain there, and the name is still
/// below it, so it owns nothing (RFC 6672 sections 2.2 and 2.4). The DNAME alone ends the walk
/// at the name, and an address beside it crowds the name, in either order. The first version
/// read the overflow as a name with no alias, so the address went to the cache as the direct
/// answer. Found by review.
#[test]
fn an_overflowing_dname_owns_the_name_below_it() {
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.example");
    let overflow = dname("example", &format!("{label}.example.net"));
    let alone = walked(std::slice::from_ref(&overflow), &long, RecordType::A);
    assert_eq!((alone.end, alone.targets), (WalkEnd::Ended, Vec::new()));
    let beside = [overflow.clone(), a(&long)];
    for order in orders(&beside) {
        assert_eq!(walked(&order, &long, RecordType::A).end, WalkEnd::Crowded);
    }
    let elsewhere = [overflow, a("www.example.net")];
    assert_eq!(walked(&elsewhere, &long, RecordType::A).end, WalkEnd::Ended);
}

/// The exceptions of DNSSEC hold beside an ordinary CNAME alone. Below a DNAME, an NSEC and a
/// signature over one crowd the name, for a question of any type, every type and the NSEC type
/// alike, and below a DNAME whose rewrite is too long as well. The CNAME the DNAME implies and a
/// signature over it do not. Beside an ordinary CNAME the NSEC stays allowed. The first version
/// allowed the NSEC below a DNAME, so a signed DNAME and a signed NSEC at the name below it
/// passed. Found by review.
#[test]
fn nothing_of_dnssec_but_the_alias_sits_below_a_dname() {
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.example");
    let overflow = dname("example", &format!("{label}.example.net"));
    let rewrite = dname("example", "other.test");
    let implied = cname("www.example", "www.other.test");
    for qtype in [RecordType::A, RecordType::ANY, RecordType::NSEC] {
        for side in [
            nsec("www.example", "z.example"),
            rrsig("www.example", RecordType::NSEC),
        ] {
            let below = [rewrite.clone(), implied.clone(), side.clone()];
            assert_eq!(
                walked(&below, "www.example", qtype).end,
                WalkEnd::Crowded,
                "{qtype} {side:?}"
            );
            let side = Record {
                name: name(&long),
                ..side
            };
            let past = [overflow.clone(), side.clone()];
            assert_eq!(
                walked(&past, &long, qtype).end,
                WalkEnd::Crowded,
                "{qtype} {side:?}"
            );
        }
        let signed = [
            rewrite.clone(),
            implied.clone(),
            rrsig("www.example", RecordType::CNAME),
        ];
        assert_eq!(
            walked(&signed, "www.example", qtype).end,
            WalkEnd::Ended,
            "{qtype}"
        );
        let ordinary = [
            cname("www.example", "www.other.test"),
            nsec("www.example", "z.example"),
            rrsig("www.example", RecordType::NSEC),
        ];
        assert_eq!(
            walked(&ordinary, "www.example", qtype).end,
            WalkEnd::Ended,
            "{qtype}"
        );
    }
}

/// A question of every class reads every class, and a name is an alias in each class it owns a
/// CNAME in. An answer that gives each record a class of its own costs one probe of the classes
/// per record and pass, not a scan for each. Thousands of aliases of one name to one target, each
/// in another class, crowd the name only where an address shares a class with one of them. The
/// first version scanned a list of classes, which made such an answer cost the square of its
/// records. Found by review.
#[test]
fn a_question_of_every_class_probes_each_record_once() {
    let classes: u16 = 4_000;
    let aliases: Vec<Record<'static>> = (1..=classes)
        .map(|class| {
            record(
                "q.example",
                Class::new(class),
                RData::Cname(name("t.example")),
            )
        })
        .collect();
    let question = Question {
        name: name("q.example"),
        qtype: RecordType::A,
        qclass: Class::ANY,
    };
    let address = |class: u16| {
        record(
            "q.example",
            Class::new(class),
            RData::A([192, 0, 2, 1].into()),
        )
    };
    let mut crowded = aliases.clone();
    crowded.push(address(classes));
    let mut apart = aliases;
    apart.push(address(classes + 1));
    for (answers, end) in [(crowded, WalkEnd::Crowded), (apart, WalkEnd::Ended)] {
        PROBES.with(|probes| probes.set(0));
        let walk = AliasWalk::of(&answers, &question);
        let probes = PROBES.with(Cell::get);
        assert_eq!(walk.end, end);
        // The name asked for and, where it is not crowded, the target: two passes of each.
        assert!(
            probes <= 4 * answers.len(),
            "{probes} probes for {}",
            answers.len()
        );
    }
}

/// Sixteen links are walked, and a seventeenth to a new name is past the bound. A link back to a
/// name the walk read ends it, because every name was read. A CNAME question reads its own name,
/// and an ANY question walks on, where `ChainEnd` stops.
#[test]
fn the_walk_holds_its_bound_and_its_two_question_rules() {
    let hop = |n: usize| format!("h{n}.example");
    let chain = |links: usize| -> Vec<Record<'static>> {
        (0..links).map(|n| cname(&hop(n), &hop(n + 1))).collect()
    };
    let walk = walked(&chain(16), &hop(0), RecordType::A);
    assert_eq!((walk.end, walk.targets.len()), (WalkEnd::Ended, 16));
    let walk = walked(&chain(17), &hop(0), RecordType::A);
    assert_eq!((walk.end, walk.targets.len()), (WalkEnd::TooLong, 16));
    assert_eq!(walk.fault(), Some(Unreadable::TooLong));
    let mut looped = chain(16);
    looped.push(cname(&hop(16), &hop(3)));
    assert_eq!(walked(&looped, &hop(0), RecordType::A).end, WalkEnd::Ended);

    let answers = [cname("q.example", "t.example"), a("t.example")];
    assert!(
        walked(&answers, "q.example", RecordType::CNAME)
            .targets
            .is_empty()
    );
    assert_eq!(
        walked(&answers, "q.example", RecordType::ANY).targets,
        targets(&["t.example"])
    );
    assert_eq!(
        end(&answers, "q.example", RecordType::ANY),
        terminal("q.example")
    );
}

/// The walk of a reply from a server of a zone reads what `Step::read` reads, and each case
/// against [`AliasWalk::of`], which reads on. A target outside the zone is the last name read,
/// so a crowded name there is not read. A DNAME owned above the zone is no link, so it makes no
/// alias of the name. A question for every type reads the name of an ordinary CNAME and stops,
/// and goes on through the alias a DNAME implies. A shortened query reads its first name. The
/// first version read every name for the walk as well. Found by review.
#[test]
fn a_walk_in_a_zone_reads_what_the_reader_reads() {
    let zone = name("example.com");
    let walk_in = |answers: &[Record<'static>], qname: &str, qtype, query| {
        let asked = name(qname);
        AliasWalk::in_zone(
            answers,
            Asked {
                name: &asked,
                qtype,
                zone: &zone,
                query,
            },
        )
    };
    let outside = [
        cname("www.example.com", "www.other.test"),
        cname("www.other.test", "x.test"),
        a("www.other.test"),
    ];
    let walk = walk_in(&outside, "www.example.com", RecordType::A, Query::Whole);
    assert_eq!(
        (walk.end, walk.targets),
        (WalkEnd::Ended, targets(&["www.other.test"]))
    );
    assert_eq!(
        walked(&outside, "www.example.com", RecordType::A).end,
        WalkEnd::Crowded
    );

    let above = [dname("com", "net"), a("www.example.com")];
    let walk = walk_in(&above, "www.example.com", RecordType::A, Query::Whole);
    assert_eq!((walk.end, walk.targets), (WalkEnd::Ended, Vec::new()));
    assert_eq!(
        walked(&above, "www.example.com", RecordType::A).end,
        WalkEnd::Crowded
    );

    let behind = [
        cname("www.example.com", "t.example.com"),
        cname("t.example.com", "u.example.com"),
        a("t.example.com"),
    ];
    let walk = walk_in(&behind, "www.example.com", RecordType::ANY, Query::Whole);
    assert_eq!((walk.end, walk.targets), (WalkEnd::Ended, Vec::new()));
    assert_eq!(
        walked(&behind, "www.example.com", RecordType::ANY).end,
        WalkEnd::Crowded
    );
    let at_name = [
        cname("www.example.com", "t.example.com"),
        a("www.example.com"),
    ];
    assert_eq!(
        walk_in(&at_name, "www.example.com", RecordType::ANY, Query::Whole).end,
        WalkEnd::Crowded
    );
    let implied = [
        dname("old.example.com", "new.example.com"),
        cname("www.new.example.com", "x.example.com"),
        a("www.new.example.com"),
    ];
    assert_eq!(
        walk_in(
            &implied,
            "www.old.example.com",
            RecordType::ANY,
            Query::Whole
        )
        .end,
        WalkEnd::Crowded
    );

    let shortened = [
        cname("sub.example.com", "t.example.com"),
        cname("t.example.com", "u.example.com"),
        mx("t.example.com"),
    ];
    let walk = walk_in(
        &shortened,
        "sub.example.com",
        RecordType::A,
        Query::Shortened,
    );
    assert_eq!((walk.end, walk.targets), (WalkEnd::Ended, Vec::new()));
    assert_eq!(
        walk_in(&shortened, "sub.example.com", RecordType::A, Query::Whole).end,
        WalkEnd::Crowded
    );
}

/// In a zone, two aliases at one name with two targets lead the walk to the target first in the
/// canonical order, in both orders of the section, and the name past it is read. Every other
/// reader still refuses such an answer, and a second alias below a DNAME is refused in a zone
/// too.
#[test]
fn a_walk_in_a_zone_follows_the_first_of_two_aliases() {
    let zone = name("example.com");
    let walk_in = |answers: &[Record<'static>]| {
        let asked = name("www.example.com");
        AliasWalk::in_zone(
            answers,
            Asked {
                name: &asked,
                qtype: RecordType::A,
                zone: &zone,
                query: Query::Whole,
            },
        )
    };
    let mut two = vec![
        cname("www.example.com", "MNZ-efz.www.example.com"),
        cname("www.example.com", "fs.www.other.example.com"),
        a("fs.www.other.example.com"),
    ];
    for _ in 0..2 {
        let walk = walk_in(&two);
        assert_eq!(
            (walk.end, walk.targets),
            (WalkEnd::Ended, targets(&["fs.www.other.example.com"]))
        );
        assert_eq!(
            walked(&two, "www.example.com", RecordType::A).end,
            WalkEnd::Ambiguous
        );
        two.swap(0, 1);
    }

    // The walk goes on past the first target.
    two.pop();
    two.push(cname("fs.www.other.example.com", "end.example.com"));
    let walk = walk_in(&two);
    assert_eq!(
        (walk.end, walk.targets),
        (
            WalkEnd::Ended,
            targets(&["fs.www.other.example.com", "end.example.com"])
        )
    );

    let below = [
        dname("example.com", "example.net"),
        cname("www.example.com", "www.example.net"),
        cname("www.example.com", "a.example.net"),
    ];
    let asked = name("www.example.com");
    let walk = AliasWalk::in_zone(
        &below,
        Asked {
            name: &asked,
            qtype: RecordType::A,
            zone: &name("com"),
            query: Query::Whole,
        },
    );
    assert_eq!(walk.end, WalkEnd::Ambiguous);
}

/// In a zone the walk holds the reader's bound of twelve aliases in one reply. A crowded name
/// past it is not read, and the walk is too long, where [`AliasWalk::of`] reads on to sixteen
/// and finds it crowded. A crowded name inside the bound is read. The first version walked
/// sixteen in a zone as well. Found by review.
#[test]
fn a_walk_in_a_zone_holds_the_bound_of_the_reader() {
    let zone = name("example.com");
    let hop = |n: usize| format!("h{n}.example.com");
    let crowded_at = |at: usize| -> Vec<Record<'static>> {
        let mut records: Vec<Record<'static>> =
            (0..14).map(|n| cname(&hop(n), &hop(n + 1))).collect();
        records.push(mx(&hop(at)));
        records
    };
    let asked = name(&hop(0));
    let in_zone = |records: &[Record<'static>]| {
        AliasWalk::in_zone(
            records,
            Asked {
                name: &asked,
                qtype: RecordType::A,
                zone: &zone,
                query: Query::Whole,
            },
        )
    };
    let past = crowded_at(13);
    let walk = in_zone(&past);
    assert_eq!(
        (walk.end, walk.targets.len()),
        (WalkEnd::TooLong, crate::step::MAX_ALIASES)
    );
    assert_eq!(walked(&past, &hop(0), RecordType::A).end, WalkEnd::Crowded);
    assert_eq!(in_zone(&crowded_at(11)).end, WalkEnd::Crowded);
}

/// Every answer over three names, each record a CNAME to one of them or an address, up to four
/// records, in every order. The walk says the same in every order. Where it ended and no DNAME
/// is in the answer, `ChainEnd` ends where the walk did. And a walk that cannot be read is an
/// answer `cacheable` keeps nothing of, because both read one rule.
#[test]
fn the_walk_agrees_with_itself_the_chain_end_and_the_cache_over_small_answers() {
    let names = ["q.example", "t.example", "u.example"];
    let mut kinds: Vec<Record<'static>> = Vec::new();
    for owner in names {
        kinds.push(a(owner));
        for target in names {
            kinds.push(cname(owner, target));
        }
    }
    let question = Question {
        name: name("q.example"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let mut checked = 0;
    // Each set of up to four distinct record kinds, as a bit mask over the twelve.
    for mask in 0u32..(1 << kinds.len()) {
        if mask.count_ones() > 4 {
            continue;
        }
        let answers: Vec<Record<'static>> = (0..kinds.len())
            .filter(|bit| mask & (1 << bit) != 0)
            .map(|bit| kinds[bit].clone())
            .collect();
        let first = AliasWalk::of(&answers, &question);
        for order in orders(&answers) {
            assert_eq!(AliasWalk::of(&order, &question), first, "{order:?}");
        }
        let last = first
            .targets
            .last()
            .cloned()
            .unwrap_or_else(|| question.name.clone().into_owned());
        match (&first.end, ChainEnd::of(&answers, &question)) {
            (WalkEnd::Ended, ChainEnd::Terminal(at)) => assert_eq!(at, last, "{answers:?}"),
            (WalkEnd::Ended, ChainEnd::Looped { .. }) => {}
            (WalkEnd::Ambiguous, ChainEnd::Ambiguous { .. }) => {}
            // ChainEnd reads no data beside an alias.
            (WalkEnd::Crowded, _) => {}
            (walk, chain) => panic!("{walk:?} against {chain:?} for {answers:?}"),
        }
        if matches!(first.end, WalkEnd::Ambiguous | WalkEnd::Crowded) {
            let query = dns_proto::Message::query(1, dns_proto::Opcode::QUERY, question.clone());
            let mut reply = dns_proto::Message::response_to(&query, 1232).into_owned();
            reply.answers = answers.clone();
            assert!(
                crate::cacheable(&reply, &question).sets.is_empty(),
                "{answers:?}"
            );
        }
        checked += 1;
    }
    assert!(checked > 700, "{checked} answers");
}
