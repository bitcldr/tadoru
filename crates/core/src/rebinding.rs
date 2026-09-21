//! Answers from outside that point at an address inside the house.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dns_proto::{Name, Question, RData, Record, RecordType};

/// Whether an answer from outside may point at a private address, and which names may.
///
/// DNS rebinding turns a name on the internet into a way to reach a machine on the network that
/// asked. The page loads from a public site, the site's name answers `192.168.1.1`, and the
/// browser then treats the router as the site's own server. Nothing about the answer is
/// malformed, so the only defense is to refuse it.
///
/// The addresses this refuses are the ranges no name on the internet can reach: private,
/// loopback, link-local, unique-local, carrier-grade NAT, benchmarking and the locally usable
/// transition range. [`points_inside`] lists them. The recursion access list of
/// [`crate::Recursion`] holds a shorter list, and the two are separate on purpose: one says which
/// clients this server works for, and this one says which addresses an answer from outside must
/// not carry. An operator who widens one has not widened the other.
///
/// `0.0.0.0` and `::` are the one exception inside those ranges. A filtering upstream answers
/// `0.0.0.0` for a name it blocks, which is what this server's own `zero` mode answers, so
/// refusing it would turn every blocked answer from an upstream into a failure. A browser that
/// reads `0.0.0.0` as its own machine makes the exception a way in, and the answer to that is the
/// blocked-answer mode of this server rather than a rule that breaks every upstream filter
/// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
///
/// Only A and AAAA records carry an address this reads. A SVCB or HTTPS record carries address
/// hints, and `dns-proto` keeps those types as opaque bytes, so a private hint passes. The design
/// file holds that gap and the task that closes it.
///
/// In `core` for the reason [`crate::Recursion`] is: `config` checks what an operator wrote, and
/// `pipeline` asks about an answer that arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebinding {
    on: bool,
    allowed: Vec<Name<'static>>,
}

impl Rebinding {
    /// The setting, and the names whose private answers an operator expects.
    #[must_use]
    pub fn new(on: bool, allowed: Vec<Name<'static>>) -> Self {
        Self { on, allowed }
    }

    /// Whether the check runs at all.
    #[must_use]
    pub fn is_on(&self) -> bool {
        self.on
    }

    /// The names an operator named, in the order they were written.
    #[must_use]
    pub fn allowed(&self) -> &[Name<'static>] {
        &self.allowed
    }

    /// Whether an answer for this name may point inside.
    ///
    /// The name asked for, and that name alone. A name under it is a different name, and an
    /// exception that covered a subtree would let a publisher who owns one exception carry every
    /// name below it inside the network. An operator who wants two names writes two entries.
    ///
    /// Read against the question rather than against the record that holds the address. The chain
    /// behind a name is the upstream zone's business, so `nas.example.com` covers the whole chain
    /// that question walks.
    ///
    /// The question is the one that went to the upstream, which is the client's own question
    /// except where an alias in a local zone points outside. There the name to write is the alias
    /// target, because that is the name this server asked about and the name the refusal names.
    #[must_use]
    pub fn allows(&self, question: &Name<'_>) -> bool {
        self.allowed.iter().any(|name| name == question)
    }

    /// The record in this answer that points inside the network, and the address it carries.
    ///
    /// The allow list is not read here, and [`Rebinding::allows`] is the caller's to ask. An
    /// allowed answer reaches the client and must still stay out of a shared cache, so the two
    /// decisions are not one (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    ///
    /// Only records of the type the question asked for are read, and every type for an ANY
    /// question. A record of another type is not stored under this question and no stub resolver
    /// uses it, so an answer refused over one would refuse a name that published a private address
    /// for something else. A client that wants an address asks for an address, and that question
    /// gets this check.
    ///
    /// `reach` says which records the answer's own chain carries. [`Reach`] explains the two cases.
    ///
    /// `None` where the check is off, and where every address in reach is outside the ranges.
    ///
    /// The first offending record rather than all of them. The answer is refused whole, and the
    /// log line names one address for an operator to act on. The address comes back beside the
    /// record so the caller does not read the payload a second time to name it.
    ///
    /// The record's class is not read. An address record outside class IN is a record no resolver
    /// has a use for, and refusing an answer that carries one costs nothing.
    ///
    /// `exempt` decides, per record, whether that name is allowed to point inside. It answers `false`
    /// for every name on an ordinary server.
    ///
    /// A suffix an operator forwards to a resolver on this network is the case it exists for: the
    /// forward is there to answer private addresses for the names that resolver handed out. A record
    /// for a name the exemption does not cover is still refused, so one answer cannot carry a private
    /// address for a name the destination was not asked about, and the cache cannot then hand that
    /// record to a query nobody forwarded (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
    /// Review found the first draft exempting the whole answer.
    ///
    /// A predicate rather than the suffix itself, because the answer needs a fact this crate does not
    /// hold. Two nested forwards can disagree: an unprotected parent for `home.lan` above a protected
    /// child for `secure.home.lan`. Reading the parent's suffix alone exempted a record under the
    /// child, which the child would have refused, and the cache kept it. Only a caller that holds the
    /// forwards can say which one covers a record's own name, and this crate holds none. Review of
    /// the alias rule in `11-first-deploy-safety.md` found it.
    #[must_use]
    pub fn inside<'a>(
        &self,
        question: &Question<'_>,
        reach: Reach<'_>,
        records: &'a [Record<'a>],
        exempt: impl Fn(&Name<'_>) -> bool,
    ) -> Option<(&'a Record<'a>, IpAddr)> {
        if !self.on {
            return None;
        }
        records.iter().find_map(|record| {
            if !asked_for(question.qtype, record.record_type())
                || !reach.holds(&question.name, &record.name)
            {
                return None;
            }
            if exempt(&record.name) {
                return None;
            }
            let address = address_of(&record.rdata)?;
            points_inside(address).then_some((record, address))
        })
    }
}

/// Which records of an answer [`Rebinding::refuses`] reads.
///
/// An answer can carry a record about a name its alias chain never reaches. Refusing the whole
/// answer over one of those refuses it for a reason nobody can see in the answer, so the caller
/// walks the chain and says what it reached.
///
/// A walk that stopped early says [`Reach::Unknown`] instead, and then every address record counts.
/// The record that carries the address is then exactly the one the walk could not get to, so a
/// chain this server cannot follow is the case where reading only the reached names reads nothing.
#[derive(Debug, Clone, Copy)]
pub enum Reach<'a> {
    /// The whole chain, without the question's own name, which [`Rebinding::refuses`] adds.
    Walked(&'a [&'a Name<'a>]),
    /// The walk stopped before the chain ended, so which records belong to it is not known.
    Unknown,
}

impl Reach<'_> {
    /// Whether a record with this owner is one the question's own answer carries.
    fn holds(self, question: &Name<'_>, owner: &Name<'_>) -> bool {
        match self {
            Self::Walked(names) => *owner == *question || names.iter().any(|name| **name == *owner),
            Self::Unknown => true,
        }
    }
}

impl Default for Rebinding {
    /// On, with no exception.
    ///
    /// On because the answers it refuses are answers no name on the internet has a use for, and a
    /// first deploy gets the protection without asking for it.
    fn default() -> Self {
        Self::new(true, Vec::new())
    }
}

/// Whether a record of this type answers this question.
///
/// An ANY question asks for every type, so every type answers it (RFC 1035 section 3.2.3).
fn asked_for(qtype: RecordType, rtype: RecordType) -> bool {
    qtype == rtype || qtype == RecordType::ANY
}

/// The address a record carries, where it carries one.
fn address_of(rdata: &RData<'_>) -> Option<IpAddr> {
    match rdata {
        RData::A(four) => Some(IpAddr::V4(*four)),
        RData::Aaaa(six) => Some(IpAddr::V6(*six)),
        _ => None,
    }
}

/// Whether this address is inside the network rather than on the internet.
///
/// An IPv4 address written as an IPv6 one is read as the IPv4 address it is, in both the mapped
/// form `::ffff:192.168.1.5` and the deprecated compatible form `::192.168.1.5`. An upstream that
/// answers either points at the same router as one that answers `192.168.1.5`, so the three cannot
/// be treated differently here. That is the opposite of what a client's own address gets, where one
/// spelling per listener keeps a client in one family: the client address comes from a socket this
/// operator configured, and this address comes from whoever answered.
///
/// `::1` and `::` pass the IPv4 test as `0.0.0.1` and `0.0.0.0`, so the IPv6 ranges are read first
/// and the loopback one catches `::1` before the embedded form can call it a global address.
///
/// Two families of address are outside this list and need a setting to reach, which the design file
/// holds as later work: the global IPv6 prefix a provider delegates to one house, and the NAT64
/// prefix a network translates IPv4 through. Both are inside for one network and outside for the
/// next, so no constant here can name them.
/// Whether an address belongs to this network rather than to the internet.
///
/// Public because the pipeline asks the same question about a name this server answers itself. An
/// alias from outside into a local zone hands a client a private address one query later, and the
/// rule that refuses it has to mean the same thing by "inside" as the rule here does. A second copy
/// of these ranges is a second copy that drifts
/// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
#[must_use]
pub fn points_inside(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(four) => inside_v4(four),
        IpAddr::V6(six) => inside_v6(six) || six.to_ipv4().is_some_and(inside_v4),
    }
}

/// The IPv4 ranges a name on the internet has no business answering with.
///
/// `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16` are the private ranges (RFC 1918),
/// `127.0.0.0/8` is loopback, `169.254.0.0/16` is link-local, `100.64.0.0/10` is the range a
/// carrier shares between customers (RFC 6598), `198.18.0.0/15` is for benchmarking and appliances
/// use it inside a building (RFC 2544), and `192.0.0.0/29` is the locally usable part of the
/// protocol assignment block (RFC 7335). IANA marks each of the last three as a destination that is
/// not global.
///
/// `0.0.0.0/8` joins them, minus `0.0.0.0` itself. The whole range reaches this host on some
/// systems, and the exact zero address is the one an upstream filter answers with.
fn inside_v4(address: Ipv4Addr) -> bool {
    if address.is_unspecified() {
        return false;
    }
    let [first, second, third, fourth] = address.octets();
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || first == 0
        || (first == 100 && second & 0xc0 == 64)
        || (first == 198 && second & 0xfe == 18)
        || (first == 192 && second == 0 && third == 0 && fourth < 8)
}

/// `::1`, `fe80::/10` and `fc00::/7`, which are loopback, link-local and unique-local.
///
/// The two prefixes are written out because the standard library keeps its own tests for them
/// behind a nightly feature. `config` writes the link-local one the same way.
///
/// `::` is not here, for the reason `0.0.0.0` is not in [`inside_v4`].
fn inside_v6(address: Ipv6Addr) -> bool {
    address.is_loopback()
        || address.segments()[0] & 0xffc0 == 0xfe80
        || address.octets()[0] & 0xfe == 0xfc
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dns_proto::{Class, Ttl};

    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name")
    }

    fn question(text: &str, qtype: RecordType) -> Question<'static> {
        Question {
            name: name(text),
            qtype,
            qclass: Class::IN,
        }
    }

    fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
        Record::new(name(owner), Class::IN, Ttl::new(300).expect("a ttl"), rdata)
    }

    fn address(text: &str) -> RData<'static> {
        match text.parse().expect("an address") {
            IpAddr::V4(four) => RData::A(four),
            IpAddr::V6(six) => RData::Aaaa(six),
        }
    }

    /// Every range the design names is refused, and a public address is not.
    ///
    /// The edge of each range is here beside its middle. A mask written by hand is off by one
    /// range as easily as it is right, and the address one past the end is what says which.
    #[test]
    fn the_ranges_that_point_inside() {
        for inside in [
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "198.18.0.1",
            "198.19.255.254",
            "192.0.0.1",
            "192.0.0.7",
            "0.0.0.1",
            "0.255.255.255",
            "::1",
            "fe80::1",
            "fd00::1",
            "fc00::1",
        ] {
            let address: IpAddr = inside.parse().expect("an address");
            assert!(points_inside(address), "{inside} is inside the network");
        }
        for outside in [
            "203.0.113.5",
            "8.8.8.8",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "192.0.0.8",
            "192.0.2.1",
            "2001:db8::1",
            "0.0.0.0",
            "::",
        ] {
            let address: IpAddr = outside.parse().expect("an address");
            assert!(!points_inside(address), "{outside} is not inside");
        }
    }

    /// An IPv4 address written as an IPv6 one is read as the IPv4 address it is.
    ///
    /// An upstream that answers `::ffff:192.168.1.5` points at the same machine as one that
    /// answers `192.168.1.5`. The deprecated form without `ffff` says the same thing, and review
    /// found that the mapped test alone let it through.
    #[test]
    fn an_ipv4_address_inside_an_ipv6_one_points_inside() {
        for inside in ["::ffff:192.168.1.5", "::192.168.1.5", "::ffff:127.0.0.1"] {
            let address: IpAddr = inside.parse().expect("an address");
            assert!(points_inside(address), "{inside} is inside the network");
        }
        for outside in ["::ffff:8.8.8.8", "::ffff:0.0.0.0", "::8.8.8.8"] {
            let address: IpAddr = outside.parse().expect("an address");
            assert!(!points_inside(address), "{outside} is not inside");
        }
    }

    /// An answer for the question's own name that points inside is found.
    #[test]
    fn an_answer_that_points_inside_is_found() {
        let rebinding = Rebinding::default();
        let question = question("tracker.example.com", RecordType::A);
        let records = vec![record("tracker.example.com", address("192.168.1.1"))];
        let (found, inside) = rebinding
            .inside(&question, Reach::Walked(&[]), &records, |_| false)
            .expect("the answer points inside");
        assert_eq!(found.rdata, address("192.168.1.1"));
        assert_eq!(inside, "192.168.1.1".parse::<IpAddr>().expect("an address"));
    }

    /// An exempt suffix covers its own names and stops at its edge.
    ///
    /// A `[[forward]]` to a resolver on this network answers private addresses for the names that
    /// resolver handed out, so those are allowed. A record for a name outside the suffix is still
    /// refused, whatever the answer it arrived in. Without that edge, one answer from the
    /// destination could carry a private address for any name, and the cache would then hand that
    /// record to a query nobody forwarded.
    #[test]
    fn an_exempt_suffix_covers_its_own_names_and_no_others() {
        let rebinding = Rebinding::default();
        let suffix = Name::from_text("home.lan").expect("a name");

        // Inside the suffix, for a question inside it.
        let question = question("tablet.home.lan", RecordType::A);
        let records = vec![record("tablet.home.lan", address("192.168.1.42"))];
        assert!(
            rebinding
                .inside(&question, Reach::Walked(&[]), &records, |name| name
                    .is_subdomain_of(&suffix))
                .is_none(),
            "the suffix is what the forward is for"
        );
        // The same answer with no exemption is refused, so the exemption is what let it through.
        assert!(
            rebinding
                .inside(&question, Reach::Walked(&[]), &records, |_| false)
                .is_some()
        );

        // Outside the suffix, in an answer the same destination gave. The chain reached the name,
        // which is what an alias out of the suffix looks like.
        let target = Name::from_text("evil.example.com").expect("a name");
        let reached = [&target];
        let records = vec![record("evil.example.com", address("192.168.1.1"))];
        let (found, _) = rebinding
            .inside(&question, Reach::Walked(&reached), &records, |name| {
                name.is_subdomain_of(&suffix)
            })
            .expect("a name outside the suffix is still refused");
        assert_eq!(found.name, target);
    }

    /// A record about a name the chain never reaches is not read.
    ///
    /// An upstream can carry a record about anything. Refusing the whole answer over one of those
    /// refuses it for a reason nobody reading it can see.
    #[test]
    fn an_unrelated_private_record_is_not_read() {
        let rebinding = Rebinding::default();
        let question = question("www.example.com", RecordType::A);
        let records = vec![
            record("www.example.com", address("203.0.113.5")),
            record("other.example.com", address("10.0.0.5")),
        ];
        assert!(
            rebinding
                .inside(&question, Reach::Walked(&[]), &records, |_| false)
                .is_none()
        );
    }

    /// A record the chain does reach is read, whoever owns it.
    #[test]
    fn a_record_at_the_end_of_the_chain_is_read() {
        let rebinding = Rebinding::default();
        let question = question("www.example.com", RecordType::A);
        let target = name("internal.example.net");
        let records = vec![record("internal.example.net", address("10.0.0.5"))];
        let (found, _) = rebinding
            .inside(&question, Reach::Walked(&[&target]), &records, |_| false)
            .expect("the chain ends inside");
        assert_eq!(found.name, target);
    }

    /// A walk that could not finish reads every record of the type asked for.
    ///
    /// The record that carries the address is then the one the walk could not get to, so reading
    /// only the names it reached reads nothing. Review found this open.
    #[test]
    fn an_unknown_chain_reads_every_record() {
        let rebinding = Rebinding::default();
        let question = question("www.example.com", RecordType::A);
        let records = vec![record("past.the.walk.example.net", address("10.0.0.5"))];
        assert!(
            rebinding
                .inside(&question, Reach::Walked(&[]), &records, |_| false)
                .is_none(),
            "the walk reached nothing, so this record belongs to no chain it read"
        );
        let (found, _) = rebinding
            .inside(&question, Reach::Unknown, &records, |_| false)
            .expect("an unknown chain reads every record");
        assert_eq!(found.name, name("past.the.walk.example.net"));
    }

    /// The setting off reads nothing.
    #[test]
    fn the_check_off_reads_nothing() {
        let rebinding = Rebinding::new(false, Vec::new());
        let question = question("tracker.example.com", RecordType::A);
        let records = vec![record("tracker.example.com", address("192.168.1.1"))];
        assert!(
            rebinding
                .inside(&question, Reach::Walked(&[]), &records, |_| false)
                .is_none()
        );
    }

    /// A named exception is allowed, and only that name.
    #[test]
    fn an_exception_covers_one_name() {
        let rebinding = Rebinding::new(true, vec![name("nas.example.com")]);
        assert!(rebinding.allows(&name("nas.example.com")));
        assert!(
            !rebinding.allows(&name("other.nas.example.com")),
            "a name under an exception is a different name"
        );
    }

    /// An exception is read case-insensitively, the way every name comparison is.
    #[test]
    fn an_exception_ignores_case() {
        let rebinding = Rebinding::new(true, vec![name("nas.example.com")]);
        assert!(rebinding.allows(&name("NAS.Example.COM")));
    }

    /// The allow list has no say in what points inside. The caller reads it.
    ///
    /// An allowed answer reaches the client and stays out of the cache, so the caller needs to
    /// know that the answer points inside. Review found the two decisions folded into one.
    #[test]
    fn an_exception_still_points_inside() {
        let rebinding = Rebinding::new(true, vec![name("nas.example.com")]);
        let question = question("nas.example.com", RecordType::A);
        let records = vec![record("nas.example.com", address("192.168.1.5"))];
        assert!(
            rebinding
                .inside(&question, Reach::Walked(&[]), &records, |_| false)
                .is_some()
        );
    }

    /// A record of another type is not read.
    ///
    /// A name that publishes a private address for something else still answers a TXT question.
    /// The address record is not stored under this question and no stub resolver uses it.
    #[test]
    fn a_record_of_another_type_is_not_read() {
        let rebinding = Rebinding::default();
        let records = vec![record("www.example.com", address("192.168.1.1"))];
        let text = question("www.example.com", RecordType::TXT);
        assert!(
            rebinding
                .inside(&text, Reach::Walked(&[]), &records, |_| false)
                .is_none()
        );
        let addresses = question("www.example.com", RecordType::A);
        assert!(
            rebinding
                .inside(&addresses, Reach::Walked(&[]), &records, |_| false)
                .is_some(),
            "the question that asks for the address gets the check"
        );
    }

    /// An ANY question asks for every type, so every type is read.
    #[test]
    fn an_any_question_reads_every_type() {
        let rebinding = Rebinding::default();
        let question = question("www.example.com", RecordType::ANY);
        let records = vec![record("www.example.com", address("fd00::1"))];
        assert!(
            rebinding
                .inside(&question, Reach::Walked(&[]), &records, |_| false)
                .is_some()
        );
    }

    /// A record of the type asked for that carries no address reads nothing.
    #[test]
    fn a_record_with_no_address_reads_nothing() {
        let rebinding = Rebinding::default();
        let question = question("www.example.com", RecordType::CNAME);
        let records = vec![record(
            "www.example.com",
            RData::Cname(name("internal.example.net")),
        )];
        assert!(
            rebinding
                .inside(&question, Reach::Walked(&[]), &records, |_| false)
                .is_none()
        );
    }
}
