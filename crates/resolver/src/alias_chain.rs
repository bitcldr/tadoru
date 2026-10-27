//! Where the alias chain of an answer section ends.
//!
//! A server that meets a CNAME at the name starts again at its target, and one that meets a DNAME
//! above the name substitutes the name and starts again too (RFC 1034 section 4.3.2 step 3a, RFC
//! 6672 section 3.2). So the records that answer a question are the ones at the name the chain
//! ends at. The DNSSEC check reads that name to know what a denial is about, the forwarder reads
//! it to tell a referral from an answer, and the route of a stub reads it to know whether a chain
//! leaves the stub. `Step::read` holds the same rules for the walk, in its own reader, because it
//! also keeps the records of each link and holds a DNAME to the zone asked. The chase of aliases
//! across routes in the pipeline (`alias_step`) is another reader, for its own purpose.
//!
//! The order of the answer section decides nothing. Each name the chain reaches has one link, or
//! the chain is broken there, so where the chain ends is a function of the records and not of the
//! order they came in. The reader this replaced took the first alias of a name, and a reply with
//! two of them ended where its first record said. Found by review.
//!
//! Each step reads the answer section once, and makes at most one rewrite of a name, so a chain
//! costs its steps times the records. The first version read the section again for each copy of
//! an alias. Found by review.

use dns_proto::{Class, Name, Question, RData, Record, RecordType, Rewrite};

use crate::step::dname_target;

/// The most aliases a chain follows inside one reply. A chain that needs more ends as
/// [`ChainEnd::TooLong`]. A DNAME can lead a chain on without a repeated name, so a loop check
/// alone does not end every chain.
const MOST_ALIASES: usize = 16;

/// Where the chain of aliases from the question's name ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEnd {
    /// The chain ends at this name. The records of the type asked for at it are the answer.
    Terminal(Name<'static>),
    /// The chain comes back to a name it has been to. `at` is the name whose alias closes it.
    Looped { at: Name<'static> },
    /// The chain needs more than [`MOST_ALIASES`] aliases. It may well be finite, so it proves
    /// nothing about the reply: the forwarder does not read it as a referral. `at` is the name it
    /// stopped at, which owns an alias.
    TooLong { at: Name<'static> },
    /// The link at `at` cannot be read: two CNAME records with two targets, two DNAMEs above it
    /// that disagree, a DNAME above it whose payload is not a name, or a CNAME that disagrees with
    /// the one a DNAME implies. A name owns one alias (RFC 1034 section 3.6.2), so which of two
    /// the chain goes on through would be a guess. `Step::read` reads each of these as a broken
    /// chain too.
    Ambiguous { at: Name<'static> },
}

impl ChainEnd {
    /// Where the chain of `answers` from the name of `question` ends.
    ///
    /// Only records of the question's class are read, or of every class where it asks for every
    /// class. An alias in one class does not carry a question in another (RFC 1034 section 3.6.2).
    /// The first version read every class. Found by review.
    ///
    /// A link is a CNAME at the name, or a DNAME strictly above it (RFC 6672 section 2.3). Where
    /// the server sent no CNAME beside the DNAME, the DNAME alone is the link, as `Step::read`
    /// reads it. RFC 6672 section 3.4 has a recursive server make that CNAME, and section 5.3.1
    /// lets a reply leave it out. The first version followed only a CNAME, so it ended such a
    /// chain at the asked name. Found by review.
    ///
    /// The type asked for decides two things. A question for a CNAME ends at its own name, because
    /// the alias there is the answer, whether a DNAME made it or not (RFC 6672 section 3.1). A
    /// question for every type stops at an ordinary CNAME, which is what it asks for (RFC 1034
    /// section 4.3.2 step 3a). A link that a DNAME makes is not ordinary: the server went on to
    /// the target before it looked at the type (RFC 6672 section 3.2). So the chain goes on
    /// there. The first version let that CNAME answer an ANY question. Found by review.
    pub fn of(answers: &[Record<'_>], question: &Question<'_>) -> Self {
        let mut at: Name<'static> = question.name.clone().into_owned();
        if question.qtype == RecordType::CNAME {
            return Self::Terminal(at);
        }
        let mut seen: Vec<Name<'static>> = vec![at.clone()];
        loop {
            let target = match link_at(answers, &at, question.qclass) {
                Link::None => return Self::Terminal(at),
                Link::Broken => return Self::Ambiguous { at },
                Link::Ordinary(_) if question.qtype == RecordType::ANY => {
                    return Self::Terminal(at);
                }
                Link::Ordinary(target) | Link::Implied(target) => target,
            };
            if seen.contains(&target) {
                return Self::Looped { at };
            }
            // `seen` holds the question's name and one name per alias followed.
            if seen.len() > MOST_ALIASES {
                return Self::TooLong { at };
            }
            at = target;
            seen.push(at.clone());
        }
    }

    /// Whether `answers` hold the answer to `question`: a record of its type and class at the end
    /// of the chain, or any record there where it asks for every type. A question for a CNAME is
    /// answered by a DNAME above the name as well, because the CNAME it implies is the answer and
    /// the reply need not carry it (RFC 6672 section 3.1), as `Step::read` reads it. A chain with
    /// no end has nothing at its end.
    ///
    /// ANY alone takes any record. The other query types, MAILA and MAILB among them, take the
    /// ordinary rule, and no record has their type.
    pub fn is_answered_in(&self, answers: &[Record<'_>], question: &Question<'_>) -> bool {
        let Self::Terminal(end) = self else {
            return false;
        };
        let held = answers.iter().any(|record| {
            record.name == *end
                && in_class(record.class, question.qclass)
                && (question.qtype == RecordType::ANY || record.record_type() == question.qtype)
        });
        held || (question.qtype == RecordType::CNAME
            && implies_alias(answers, end, question.qclass))
    }
}

/// Whether a DNAME above `name` makes it an alias, which is the CNAME the DNAME implies.
pub(crate) fn implies_alias(answers: &[Record<'_>], name: &Name<'_>, qclass: Class) -> bool {
    matches!(link_at(answers, name, qclass), Link::Implied(_))
}

/// Whether a record of `class` is read for a question of `qclass`: the same class, or any class
/// where the question asks for every class (RFC 1035 section 3.2.5).
fn in_class(class: Class, qclass: Class) -> bool {
    qclass == Class::ANY || class == qclass
}

/// The link of the chain at one name.
enum Link {
    /// The chain ends here.
    None,
    /// A CNAME at the name, with no DNAME above it.
    Ordinary(Name<'static>),
    /// The alias a DNAME above the name implies, sent as a CNAME or not.
    Implied(Name<'static>),
    /// A link that cannot be read.
    Broken,
}

/// The link at `name`, by the rules of `Step::read`: a DNAME above the name first, then a CNAME
/// at it. The answer section is read once.
fn link_at(answers: &[Record<'_>], name: &Name<'_>, qclass: Class) -> Link {
    let mut alias: Option<&Name<'_>> = None;
    let mut dname: Option<(&Name<'_>, &RData<'_>)> = None;
    for record in answers {
        #[cfg(test)]
        tests::visited();
        if !in_class(record.class, qclass) {
            continue;
        }
        match &record.rdata {
            RData::Cname(target) if record.name == *name => match alias {
                None => alias = Some(target),
                // The same alias twice is one alias, written twice.
                Some(first) if first == target => {}
                Some(_) => return Link::Broken,
            },
            data if record.record_type() == RecordType::DNAME
                && record.name != *name
                && name.is_subdomain_of(&record.name) =>
            {
                match dname {
                    None => dname = Some((&record.name, data)),
                    // The same DNAME twice is one DNAME. Two of them above one name say two
                    // things about it: a DNAME has no names below it (RFC 6672 section 2.4).
                    Some((owner, payload)) if *owner == record.name && payload == data => {}
                    Some(_) => return Link::Broken,
                }
            }
            _ => {}
        }
    }
    let Some((owner, payload)) = dname else {
        return match alias {
            Some(target) => Link::Ordinary(target.clone().into_owned()),
            None => Link::None,
        };
    };
    // A DNAME whose payload is not one name has no target, and following it is a guess.
    let Some(to) = dname_target(payload) else {
        return Link::Broken;
    };
    #[cfg(test)]
    tests::rewrote();
    match (name.rewritten(owner, &to), alias) {
        (Rewrite::Into(target), None) => Link::Implied(target),
        (Rewrite::Into(target), Some(sent)) if *sent == target => Link::Implied(target),
        // A rewrite past 255 octets ends the chain where it is, and a server answers it with
        // YXDOMAIN (RFC 6672 section 2.2). A CNAME beside it, or one that disagrees with the
        // rewrite, is a reply that says two things.
        (Rewrite::TooLong, None) => Link::None,
        _ => Link::Broken,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::Ttl;
    use std::cell::Cell;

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
}
