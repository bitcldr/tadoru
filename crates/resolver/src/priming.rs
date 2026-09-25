//! The root's servers, learned by asking one of them.
//!
//! The walk starts at the root, and with an empty store nothing says who the root's servers are.
//! Priming asks one address from a list of hints for the root's NS records, and stores the answer.
//! The hints are a way to reach one root server once. What the store keeps is what that server
//! said, with its own lifetime. See `docs/05-recursive-resolver/02-root-priming.md`, which follows
//! [RFC 9609](https://datatracker.ietf.org/doc/html/rfc9609).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use ariadne_core::RecordSet;
use dns_proto::{Class, Message, Name, RData, Rcode, Record, RecordType};

use crate::delegation::{Delegation, Known, Source};
use crate::delegations::Delegations;
use crate::step::{expiry, glue, is_alias};

/// The addresses of the root servers, as the root zone's operator publishes them.
///
/// Taken from `https://www.internic.net/domain/named.root` on 2026-09-25. That file says it was
/// last updated on 2026-09-24, for root zone version 2026092401. One IPv4 and one IPv6 address for
/// each of the thirteen servers, A to M, in that order.
///
/// These are hints and nothing more. Priming asks one of them once, and the answer it gets is what
/// the walk uses. So an address that went stale costs one failed query at a cold start, and a list
/// a few years old still primes. Refreshing it is a task like refreshing any vendored data: fetch
/// the file, copy the addresses, and change the date above. A test holds the count, so an edit that
/// drops a line fails the build rather than the next cold start.
pub const ROOT_HINTS: [IpAddr; 26] = [
    v4(198, 41, 0, 4),
    v6([0x2001, 0x503, 0xba3e, 0, 0, 0, 0x2, 0x30]),
    v4(170, 247, 170, 2),
    v6([0x2801, 0x1b8, 0x10, 0, 0, 0, 0, 0xb]),
    v4(192, 33, 4, 12),
    v6([0x2001, 0x500, 0x2, 0, 0, 0, 0, 0xc]),
    v4(199, 7, 91, 13),
    v6([0x2001, 0x500, 0x2d, 0, 0, 0, 0, 0xd]),
    v4(192, 203, 230, 10),
    v6([0x2001, 0x500, 0xa8, 0, 0, 0, 0, 0xe]),
    v4(192, 5, 5, 241),
    v6([0x2001, 0x500, 0x2f, 0, 0, 0, 0, 0xf]),
    v4(192, 112, 36, 4),
    v6([0x2001, 0x500, 0x12, 0, 0, 0, 0, 0xd0d]),
    v4(198, 97, 190, 53),
    v6([0x2001, 0x500, 0x1, 0, 0, 0, 0, 0x53]),
    v4(192, 36, 148, 17),
    v6([0x2001, 0x7fe, 0, 0, 0, 0, 0, 0x53]),
    v4(192, 58, 128, 30),
    v6([0x2001, 0x503, 0xc27, 0, 0, 0, 0x2, 0x30]),
    v4(193, 0, 14, 129),
    v6([0x2001, 0x7fd, 0, 0, 0, 0, 0, 0x1]),
    v4(199, 7, 83, 42),
    v6([0x2001, 0x500, 0x9f, 0, 0, 0, 0, 0x42]),
    v4(202, 12, 27, 33),
    v6([0x2001, 0xdc3, 0, 0, 0, 0, 0, 0x35]),
];

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

const fn v6(segments: [u16; 8]) -> IpAddr {
    let [a, b, c, d, e, f, g, h] = segments;
    IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h))
}

/// Why a priming response is not one the walk can use.
///
/// Named rather than a flag, because the log line that says a root server answered something
/// strange has to say what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The question section is not the root, NS and IN.
    OtherQuestion,
    /// A response code other than NOERROR.
    Failed(Rcode),
    /// AA clear, which is somebody other than a root server talking about the root.
    NotAuthoritative,
    /// Something in the authority section, which RFC 9609 section 4.1 says is empty.
    Authority,
    /// The TC bit, which says the response is part of one. The transport asks again over a
    /// stream for a truncated datagram, so this is a guard for a caller that did not.
    Truncated,
    /// NS records owned by another name than the root, which is a reply about another zone.
    OtherZone,
    /// A CNAME at the root beside its NS set, which is a response that says two things about one
    /// name (RFC 2181 section 10.1).
    Contradicts,
    /// No NS record of the root in the answer section, or none that is not an alias.
    NoServers,
    /// More servers or more addresses than the delegation store takes.
    TooLarge,
}

/// The root delegation a priming response carries, or why it is not one.
///
/// The rules of RFC 9609 section 4.1, in one function with no IO. The question first, because a
/// reply to somebody else's query is that whatever else it holds. Then the response code, the AA
/// bit and the empty authority section. Then the NS set, which has to be owned by the root and of
/// class IN. An echoed question proves what the sender read, and the records prove what it said,
/// so both are tested.
///
/// The two halves are ranked apart (RFC 2181 section 5.4.1). The NS set is from the answer section
/// of a reply with AA set, so it is `Source::Answer`. The addresses are from the additional
/// section, so they are `Source::Additional`, the same rank as glue. Only the addresses of names
/// the NS set holds are kept, which is the rule the walk holds for glue. A root server whose name
/// the reply shows to be an alias is dropped (RFC 2181 section 10.3).
///
/// Fewer than thirteen names is not a refusal (section 4.1), and neither is a response with no
/// addresses at all. Section 4.2 has the missing addresses asked for on their own.
pub fn primed(response: &Message<'_>, now: Instant) -> Result<Delegation, Refused> {
    let root = Name::root();
    let asked = match response.questions.as_slice() {
        [question] => {
            question.name.is_root()
                && question.qtype == RecordType::NS
                && question.qclass == Class::IN
        }
        _ => false,
    };
    if !asked {
        return Err(Refused::OtherQuestion);
    }
    if response.flags.truncated() {
        return Err(Refused::Truncated);
    }
    if response.rcode() != Rcode::NOERROR {
        return Err(Refused::Failed(response.rcode()));
    }
    if !response.flags.authoritative() {
        return Err(Refused::NotAuthoritative);
    }
    if !response.authorities.is_empty() {
        return Err(Refused::Authority);
    }

    let servers: Vec<&Record<'_>> = response
        .answers
        .iter()
        .filter(|record| record.class == Class::IN && record.record_type() == RecordType::NS)
        .collect();
    if servers.iter().any(|record| !record.name.is_root()) {
        return Err(Refused::OtherZone);
    }
    let aliased = response.answers.iter().any(|record| {
        record.class == Class::IN
            && record.record_type() == RecordType::CNAME
            && record.name.is_root()
    });
    if aliased {
        return Err(Refused::Contradicts);
    }
    let usable: Vec<Record<'static>> = servers
        .into_iter()
        .filter(|record| matches!(&record.rdata, RData::Ns(target) if !is_alias(response, target)))
        .map(|record| record.clone().into_owned())
        .collect();
    let set = RecordSet::new(usable).ok_or(Refused::NoServers)?;
    let targets: Vec<&Name<'static>> = set
        .rdata()
        .iter()
        .filter_map(|rdata| match rdata {
            RData::Ns(target) => Some(target),
            _ => None,
        })
        .collect();
    let addresses = glue(response, &root, &targets)
        .into_iter()
        .map(|set| Known::new(set.clone(), expiry(now, &set), Source::Additional))
        .collect();
    let servers = Known::new(set.clone(), expiry(now, &set), Source::Answer);
    let delegation = Delegation::new(root, servers, addresses).ok_or(Refused::NoServers)?;
    match Delegations::admits(&delegation) {
        true => Ok(delegation),
        false => Err(Refused::TooLarge),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Opcode, Question, Ttl};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn ttl() -> Ttl {
        Ttl::new(518_400).unwrap()
    }

    fn ns(owner: &str, target: &str) -> Record<'static> {
        Record::new(name(owner), Class::IN, ttl(), RData::Ns(name(target)))
    }

    fn a(owner: &str, last: u8) -> Record<'static> {
        Record::new(
            name(owner),
            Class::IN,
            ttl(),
            RData::A(Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    /// A response to the priming question, with `servers` named in the answer and an address in
    /// the additional section for each.
    fn response(servers: &[&str]) -> Message<'static> {
        let query = Message::query(
            1,
            Opcode::QUERY,
            Question {
                name: Name::root(),
                qtype: RecordType::NS,
                qclass: Class::IN,
            },
        );
        let mut response = Message::response_to(&query, 1232).into_owned();
        response.flags = response.flags.with_authoritative(true);
        for (index, server) in servers.iter().enumerate() {
            response.answers.push(ns(".", server));
            let last = u8::try_from(index + 1).unwrap();
            response.additionals.push(a(server, last));
        }
        response
    }

    fn thirteen() -> Vec<String> {
        (b'a'..=b'm')
            .map(|letter| format!("{}.root-servers.net", char::from(letter)))
            .collect()
    }

    fn named(servers: &[String]) -> Vec<&str> {
        servers.iter().map(String::as_str).collect()
    }

    /// The published list holds one IPv4 and one IPv6 address for each of the thirteen servers.
    /// An edit that drops a line fails here rather than at the next cold start.
    #[test]
    fn the_built_in_hints_hold_both_addresses_of_thirteen_servers() {
        assert_eq!(ROOT_HINTS.len(), 26);
        assert_eq!(
            ROOT_HINTS
                .iter()
                .filter(|address| address.is_ipv4())
                .count(),
            13
        );
        let mut distinct = ROOT_HINTS.to_vec();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), 26, "no address twice");
        assert!(
            ROOT_HINTS
                .iter()
                .all(|address| crate::delegation::sendable(*address)),
            "every hint is an address the walk sends to"
        );
    }

    #[test]
    fn a_good_response_becomes_a_delegation() {
        let servers = thirteen();
        let delegation = primed(&response(&named(&servers)), Instant::now()).unwrap();

        assert!(delegation.apex().is_root());
        assert_eq!(delegation.server_names().count(), 13);
        assert_eq!(delegation.addresses().len(), 13);
        assert_eq!(delegation.servers().source(), Source::Answer);
        assert!(
            delegation
                .addresses()
                .iter()
                .all(|known| known.source() == Source::Additional),
            "an additional record is never an answer"
        );
    }

    #[test]
    fn a_response_without_aa_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.flags = message.flags.with_authoritative(false);
        assert_eq!(
            primed(&message, Instant::now()),
            Err(Refused::NotAuthoritative)
        );
    }

    #[test]
    fn a_response_with_a_failure_code_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.set_rcode(Rcode::SERVFAIL);
        assert_eq!(
            primed(&message, Instant::now()),
            Err(Refused::Failed(Rcode::SERVFAIL))
        );
    }

    #[test]
    fn an_empty_answer_section_is_refused() {
        let mut message = response(&[]);
        message.additionals.push(a("a.root-servers.net", 1));
        assert_eq!(primed(&message, Instant::now()), Err(Refused::NoServers));
    }

    /// RFC 9609 section 4.1 read literally.
    #[test]
    fn a_non_empty_authority_section_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.authorities.push(ns(".", "a.root-servers.net"));
        assert_eq!(primed(&message, Instant::now()), Err(Refused::Authority));
    }

    /// Fewer than thirteen is normal, and the count is reported rather than judged.
    #[test]
    fn eleven_names_are_accepted() {
        let servers: Vec<String> = thirteen().into_iter().take(11).collect();
        let delegation = primed(&response(&named(&servers)), Instant::now()).unwrap();
        assert_eq!(delegation.server_names().count(), 11);
    }

    #[test]
    fn an_address_for_a_name_the_ns_set_does_not_hold_is_dropped() {
        let mut message = response(&["a.root-servers.net"]);
        message.additionals.push(a("bank.example", 66));
        let delegation = primed(&message, Instant::now()).unwrap();
        assert_eq!(delegation.addresses().len(), 1);
    }

    /// Section 4.2 has the missing addresses asked for on their own, so a response with none is
    /// still a delegation.
    #[test]
    fn a_response_with_no_addresses_is_accepted() {
        let mut message = response(&["a.root-servers.net", "b.root-servers.net"]);
        message.additionals.clear();
        let delegation = primed(&message, Instant::now()).unwrap();
        assert_eq!(delegation.server_names().count(), 2);
        assert!(delegation.addresses().is_empty());
    }

    #[test]
    fn a_response_answering_another_question_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.questions[0].name = name("com");
        assert_eq!(
            primed(&message, Instant::now()),
            Err(Refused::OtherQuestion)
        );
        message.questions[0].name = Name::root();
        message.questions[0].qtype = RecordType::A;
        assert_eq!(
            primed(&message, Instant::now()),
            Err(Refused::OtherQuestion)
        );
    }

    #[test]
    fn an_ns_set_owned_by_another_name_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.answers.push(ns("com", "a.gtld-servers.net"));
        assert_eq!(primed(&message, Instant::now()), Err(Refused::OtherZone));
    }

    /// A record of another class is not part of this namespace, in the NS set or in the addresses.
    #[test]
    fn a_record_of_another_class_is_not_read() {
        let mut message = response(&["a.root-servers.net"]);
        let mut chaos_ns = ns(".", "evil.example");
        chaos_ns.class = Class::CH;
        message.answers.push(chaos_ns);
        let mut chaos_address = a("a.root-servers.net", 66);
        chaos_address.class = Class::CH;
        message.additionals.push(chaos_address);

        let delegation = primed(&message, Instant::now()).unwrap();

        assert_eq!(delegation.server_names().count(), 1);
        assert_eq!(delegation.addresses_of(&name("a.root-servers.net")), 1);
    }

    /// A root server whose name the response shows to be an alias is dropped (RFC 2181 section
    /// 10.3).
    #[test]
    fn a_root_server_named_by_an_alias_is_dropped() {
        let mut message = response(&["a.root-servers.net", "b.root-servers.net"]);
        message.additionals.push(Record::new(
            name("b.root-servers.net"),
            Class::IN,
            ttl(),
            RData::Cname(name("elsewhere.example")),
        ));
        let delegation = primed(&message, Instant::now()).unwrap();
        let names: Vec<&Name<'static>> = delegation.server_names().collect();
        assert_eq!(names, [&name("a.root-servers.net")]);
    }

    /// More servers than the store takes is refused rather than cut.
    #[test]
    fn a_response_past_the_stores_counts_is_refused() {
        let servers: Vec<String> = (0..=Delegations::MAX_SERVERS)
            .map(|index| format!("s{index}.root-servers.net"))
            .collect();
        assert_eq!(
            primed(&response(&named(&servers)), Instant::now()),
            Err(Refused::TooLarge)
        );
    }

    #[test]
    fn a_truncated_response_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.flags = message.flags.with_truncated(true);
        assert_eq!(primed(&message, Instant::now()), Err(Refused::Truncated));
    }

    /// A CNAME at the root beside its NS set says two things about one name. Found by review.
    #[test]
    fn a_cname_at_the_root_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.answers.push(Record::new(
            Name::root(),
            Class::IN,
            ttl(),
            RData::Cname(name("elsewhere.example")),
        ));
        assert_eq!(primed(&message, Instant::now()), Err(Refused::Contradicts));
    }

    /// A server name below a DNAME is an alias of the rewritten name, so it is dropped like one
    /// under a CNAME. Found by review.
    #[test]
    fn a_root_server_below_a_dname_is_dropped() {
        let mut message = response(&["a.root-servers.net", "b.other-servers.net"]);
        let mut wire = Vec::new();
        name("elsewhere.example").write(&mut wire);
        message.additionals.push(Record::new(
            name("other-servers.net"),
            Class::IN,
            ttl(),
            RData::Unknown(
                dns_proto::UnknownRdata::new(RecordType::DNAME, &wire)
                    .unwrap()
                    .into_owned(),
            ),
        ));
        let delegation = primed(&message, Instant::now()).unwrap();
        let names: Vec<&Name<'static>> = delegation.server_names().collect();
        assert_eq!(names, [&name("a.root-servers.net")]);
    }

    /// A repeated record is one record, so a response that repeats itself does not pass the
    /// store's counts for it. Found by review.
    #[test]
    fn repeated_records_count_once() {
        let mut message = response(&["a.root-servers.net"]);
        for _ in 0..Delegations::MAX_SERVERS {
            message.answers.push(ns(".", "a.root-servers.net"));
            message.additionals.push(a("a.root-servers.net", 1));
        }
        let delegation = primed(&message, Instant::now()).unwrap();
        assert_eq!(delegation.server_names().count(), 1);
        assert_eq!(delegation.addresses_of(&name("a.root-servers.net")), 1);
    }
}
