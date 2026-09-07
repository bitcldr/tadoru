//! Which records from an upstream's answer may be remembered.
//!
//! The rule exists because an upstream can put anything in a reply. An answer
//! for `example.com` that also offers a new address for `bank.example` is the
//! classic cache poisoning attempt, and a resolver that stored the second
//! record would serve it to everybody who asked.
//!
//! The class travels with the question. An alias in one class does not carry a
//! query in another to a name it could not otherwise reach.
//!
//! The obvious rule is wrong. "Only records at or under the queried name"
//! throws away an ordinary alias: `www.example` is a CNAME to `cdn.other`, and
//! the address that answers the question lives under `cdn.other`, outside the
//! queried name. What works is to follow the chain the upstream itself
//! returned, and to accept nothing the chain did not reach.
//!
//! See `docs/02-forwarder-and-cache/02-l1-cache.md`.

use ariadne_core::RecordSet;
use dns_proto::{Class, Message, Name, Question, Rcode, Record, RecordType};

/// The longest alias chain a reply may contain.
///
/// A chain is a list of names in the answer section, so it cannot be longer
/// than the section itself, but a reply that points a name at itself makes a
/// loop rather than a long chain. Both are bounded here.
const MAX_CHAIN: usize = 16;

/// The record sets from `reply` worth remembering for `question`.
///
/// Empty when there is nothing to keep, which is the answer for a query type
/// that must not be cached, for a reply that is not a plain positive answer,
/// and for a reply whose records the question never reached.
///
/// Only the answer section is read. The authority section holds the SOA of a
/// negative answer, which `03-negative-caching.md` stores under a different
/// rule, and the additional section is a forwarder's least trustworthy input
/// and answers nothing it was asked.
pub fn cacheable(reply: &Message<'_>, question: &Question<'_>) -> Vec<RecordSet> {
    // ANY asks for every type at a name, and a cached answer to it cannot say
    // whether it held every type or only the ones we happened to fetch. Serving
    // a subset as though it were complete is a wrong answer, so nothing from
    // such a reply is stored: not the reply, and not the records inside it. An
    // ANY response is not a statement that the absent types are absent.
    if question.qtype.is_query_only() {
        return Vec::new();
    }

    // A truncated reply is part of an answer. The client asks again over a
    // stream rather than returning one, so this is a guard rather than a case
    // that happens.
    if reply.rcode() != Rcode::NOERROR || reply.flags.truncated() {
        return Vec::new();
    }

    let mut sets = Vec::new();
    let mut wanted = question.name.clone();

    for _ in 0..MAX_CHAIN {
        // The records of the type that was asked for, at the name the chain has
        // reached. This is the end of the chain when it is there.
        if let Some(set) = collect(reply, &wanted, question.qtype, question.qclass) {
            if question.qtype == RecordType::CNAME {
                // A CNAME that points at its own name answers nothing and is a
                // loop for whoever follows it. A name with two of them is a
                // reply the DNS does not allow (RFC 1034 section 3.6.2), and
                // storing both would leave whoever reads the set later to guess
                // between them. This branch is the one way into a set of
                // aliases, because it is the only place a query asks for them.
                if set.count() > 1 || points_at_itself(reply, &wanted) {
                    return sets;
                }
            }
            sets.push(set);
            return sets;
        }

        // Otherwise the chain may go on. A CNAME is the only record that can
        // continue it, and RFC 1034 section 3.6.2 allows nothing beside one.
        let aliases: Vec<&Record<'_>> = reply
            .answers
            .iter()
            .filter(|record| {
                record.name == wanted
                    && record.record_type() == RecordType::CNAME
                    && record.class == question.qclass
            })
            .collect();

        // Two aliases at one name is a reply the DNS does not allow. Which of
        // them the chain follows would be a guess, and a cache that guessed
        // would serve both to whoever asked for the alias next.
        let [alias] = aliases[..] else {
            return sets;
        };
        let dns_proto::RData::Cname(target) = &alias.rdata else {
            return sets;
        };

        // A name that points at itself is a loop, and a chain that returns to a
        // name it has already been to is the same thing with more steps.
        if *target == wanted || sets.iter().any(|set: &RecordSet| *set.name() == *target) {
            return sets;
        }

        // One record is always a set, but this code path reads network input
        // and the crate does not panic on network input, whatever it knows.
        let Some(link) = RecordSet::new(vec![alias.clone().into_owned()]) else {
            return sets;
        };
        sets.push(link);
        wanted = target.clone().into_owned();
    }

    sets
}

/// The records at one name, of one type, as a set.
///
/// Records of a type that was neither asked for nor part of the chain are left
/// behind. A name the chain reached is not an invitation to store everything
/// there: an upstream that answers an address query with an address and a mail
/// record has volunteered the second one, and nothing asked for it.
fn collect(
    reply: &Message<'_>,
    name: &Name<'_>,
    rtype: RecordType,
    class: Class,
) -> Option<RecordSet> {
    let records: Vec<Record<'static>> = reply
        .answers
        .iter()
        .filter(|record| {
            record.name == *name && record.record_type() == rtype && record.class == class
        })
        .map(|record| record.clone().into_owned())
        .collect();

    RecordSet::new(records)
}

/// Whether any alias at `name` points back at `name`.
///
/// The class is not checked, because a loop in any class is a loop and this
/// only ever refuses to store something.
fn points_at_itself(reply: &Message<'_>, name: &Name<'_>) -> bool {
    reply.answers.iter().any(|record| {
        record.name == *name
            && matches!(&record.rdata, dns_proto::RData::Cname(target) if target == name)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Opcode, RData, Ttl};
    use std::net::Ipv4Addr;

    fn name(wire: &[u8]) -> Name<'static> {
        Name::parse(wire, 0).unwrap().0.into_owned()
    }

    fn question(wire: &[u8], qtype: RecordType) -> Question<'static> {
        Question {
            name: name(wire),
            qtype,
            qclass: Class::IN,
        }
    }

    /// A reply to `question`, with whatever records the test puts in it.
    fn reply(question: &Question<'static>, answers: Vec<Record<'static>>) -> Message<'static> {
        let query = Message::query(0x1234, Opcode::QUERY, question.clone());
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::NOERROR);
        reply.answers = answers;
        reply
    }

    fn address(wire: &[u8], last: u8) -> Record<'static> {
        Record::new(
            name(wire),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    fn alias(from: &[u8], to: &[u8]) -> Record<'static> {
        Record::new(
            name(from),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name(to)),
        )
    }

    const WWW: &[u8] = b"\x03www\x07example\x03com\x00";
    const CDN: &[u8] = b"\x03cdn\x05other\x03com\x00";
    const BANK: &[u8] = b"\x04bank\x07example\x03com\x00";

    #[test]
    fn a_plain_answer_is_kept() {
        let question = question(WWW, RecordType::A);
        let reply = reply(&question, vec![address(WWW, 1), address(WWW, 2)]);

        let sets = cacheable(&reply, &question);
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].count(), 2);
        assert_eq!(sets[0].rtype(), RecordType::A);
    }

    /// The test the first version of the rule would have failed. The address
    /// that answers the question is at the alias target, outside the queried
    /// name, and throwing it away throws away the answer.
    #[test]
    fn an_alias_chain_is_kept_whole() {
        let question = question(WWW, RecordType::A);
        let reply = reply(&question, vec![alias(WWW, CDN), address(CDN, 1)]);

        let sets = cacheable(&reply, &question);
        assert_eq!(sets.len(), 2, "the chain lost a link");
        assert_eq!(sets[0].rtype(), RecordType::CNAME);
        assert_eq!(*sets[0].name(), name(WWW));
        assert_eq!(sets[1].rtype(), RecordType::A);
        assert_eq!(*sets[1].name(), name(CDN));
    }

    /// The poisoning attempt: an answer to one question that also offers a
    /// record for a name nobody asked about.
    #[test]
    fn a_volunteered_record_is_refused() {
        let question = question(WWW, RecordType::A);
        let reply = reply(&question, vec![address(WWW, 1), address(BANK, 66)]);

        let sets = cacheable(&reply, &question);
        assert_eq!(sets.len(), 1);
        assert_eq!(*sets[0].name(), name(WWW), "a name nobody asked about");
    }

    /// A name the chain reached is not an invitation to store everything there.
    /// The mail record below was volunteered by the upstream, at a name that is
    /// part of the answer, and nothing asked for it.
    #[test]
    fn another_type_at_a_name_the_chain_reached_is_refused() {
        let question = question(WWW, RecordType::A);
        let mail = Record::new(
            name(CDN),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Mx {
                preference: 10,
                exchange: name(BANK),
            },
        );
        let reply = reply(&question, vec![alias(WWW, CDN), address(CDN, 1), mail]);

        let sets = cacheable(&reply, &question);
        assert_eq!(sets.len(), 2);
        assert!(
            sets.iter().all(|set| set.rtype() != RecordType::MX),
            "a type nobody asked for was kept"
        );
    }

    /// A chain the upstream did not finish leaves what it did return. The alias
    /// is true whatever else is missing, and a later query can follow it.
    #[test]
    fn an_unfinished_chain_keeps_what_it_reached() {
        let question = question(WWW, RecordType::A);
        let reply = reply(&question, vec![alias(WWW, CDN)]);

        let sets = cacheable(&reply, &question);
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].rtype(), RecordType::CNAME);
    }

    #[test]
    fn a_name_that_points_at_itself_is_not_followed() {
        let question = question(WWW, RecordType::A);
        let reply = reply(&question, vec![alias(WWW, WWW)]);

        // The loop is refused rather than stored: an alias to itself answers
        // nothing and following it is what the hop limit exists to stop.
        let sets = cacheable(&reply, &question);
        assert!(sets.is_empty(), "a loop was stored as an answer");
    }

    #[test]
    fn a_chain_that_returns_to_a_name_it_visited_stops() {
        let question = question(WWW, RecordType::A);
        let reply = reply(&question, vec![alias(WWW, CDN), alias(CDN, WWW)]);

        let sets = cacheable(&reply, &question);
        assert!(
            sets.len() <= 2,
            "a loop of two names was followed round and round"
        );
    }

    /// The class travels with the question. An alias in one class must not
    /// carry a query in another to a name it could not otherwise reach.
    #[test]
    fn an_alias_in_another_class_does_not_carry_the_chain() {
        let question = question(WWW, RecordType::A);
        let mut chaos = alias(WWW, BANK);
        chaos.class = Class::CH;
        let reply = reply(&question, vec![chaos, address(BANK, 66)]);

        let sets = cacheable(&reply, &question);
        assert!(
            sets.is_empty(),
            "a chain in one class reached a name in another"
        );
    }

    /// And the answer at the end of the chain is read in the question's class.
    #[test]
    fn a_record_in_another_class_is_not_the_answer() {
        let question = question(WWW, RecordType::A);
        let mut chaos = address(WWW, 1);
        chaos.class = Class::CH;
        let reply = reply(&question, vec![chaos]);

        assert!(cacheable(&reply, &question).is_empty());
    }

    /// Two aliases at one name is a reply the DNS does not allow (RFC 1034
    /// section 3.6.2). Which one the chain follows would be a guess, and a
    /// cache that guessed would serve both to whoever asked next.
    #[test]
    fn two_aliases_at_one_name_are_refused() {
        let question = question(WWW, RecordType::A);
        let reply = reply(
            &question,
            vec![alias(WWW, CDN), alias(WWW, BANK), address(CDN, 1)],
        );

        assert!(
            cacheable(&reply, &question).is_empty(),
            "a reply with two aliases at one name was stored anyway"
        );
    }

    /// The same for a query that asks for the alias itself, which is the one
    /// way a set of aliases can be stored at all. A name with two of them is a
    /// reply the DNS does not allow, and whoever read the set later would have
    /// to guess between them.
    #[test]
    fn two_aliases_are_refused_when_the_alias_was_the_question() {
        let asked = question(WWW, RecordType::CNAME);
        let answered = reply(&asked, vec![alias(WWW, CDN), alias(WWW, BANK)]);

        assert!(
            cacheable(&answered, &asked).is_empty(),
            "a name with two aliases was stored"
        );
    }

    /// A query for the alias itself gets the alias, and a loop is still a loop.
    #[test]
    fn an_alias_query_is_answered_but_a_loop_is_not() {
        let asked = question(WWW, RecordType::CNAME);
        let answered = reply(&asked, vec![alias(WWW, CDN)]);
        let sets = cacheable(&answered, &asked);
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].rtype(), RecordType::CNAME);

        let looping = reply(&asked, vec![alias(WWW, WWW)]);
        assert!(
            cacheable(&looping, &asked).is_empty(),
            "a name pointing at itself was stored as an answer"
        );
    }

    /// ANY cannot be cached, and neither can the records inside its response.
    /// A cached ANY answer cannot say whether it held every type, and an ANY
    /// response is not a statement that the absent types are absent.
    ///
    /// The reply carries an alias, because that is a record the chain walk
    /// would otherwise pick up on its own: a response of addresses alone is
    /// refused by the type comparison whether the guard is there or not, so it
    /// tests nothing.
    #[test]
    fn nothing_from_an_any_response_is_kept() {
        let question = question(WWW, RecordType::ANY);
        let reply = reply(&question, vec![alias(WWW, CDN), address(CDN, 1)]);

        assert!(
            cacheable(&reply, &question).is_empty(),
            "an ANY response was harvested through its alias chain"
        );
    }

    #[test]
    fn a_failure_is_not_kept_here() {
        let question = question(WWW, RecordType::A);
        let mut reply = reply(&question, vec![address(WWW, 1)]);
        reply.set_rcode(Rcode::SERVFAIL);

        assert!(cacheable(&reply, &question).is_empty());
    }

    /// A truncated reply is part of an answer. The client asks again over a
    /// stream rather than returning one, so this is a guard.
    #[test]
    fn a_truncated_reply_is_not_kept() {
        let question = question(WWW, RecordType::A);
        let mut reply = reply(&question, vec![address(WWW, 1)]);
        reply.flags = reply.flags.with_truncated(true);

        assert!(cacheable(&reply, &question).is_empty());
    }

    /// The authority and additional sections are not read at all. A forwarder
    /// does not need glue, and the SOA of a negative answer is stored under the
    /// rules in `03-negative-caching.md`.
    #[test]
    fn the_other_sections_are_ignored() {
        let question = question(WWW, RecordType::A);
        let mut reply = reply(&question, vec![address(WWW, 1)]);
        reply.authorities.push(address(BANK, 66));
        reply.additionals.push(address(BANK, 67));

        let sets = cacheable(&reply, &question);
        assert_eq!(sets.len(), 1);
        assert_eq!(*sets[0].name(), name(WWW));
    }
}
