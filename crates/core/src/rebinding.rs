//! Answers from outside that point at an address inside the house.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dns_proto::{Name, Question, RData, Record, RecordType, SvcParam};

use crate::IpNet;

/// Whether an answer from outside may point at a private address, and which names may.
///
/// DNS rebinding turns a name on the internet into a way to reach a machine on the network that
/// asked. The page loads from a public site, the site's name answers `192.168.1.1`, and the
/// browser then treats the router as the site's own server. Nothing about the answer is
/// malformed, so the only defense is to refuse it.
///
/// The addresses this refuses are the ranges no name on the internet can reach: private,
/// loopback, link-local, unique-local, carrier-grade NAT, benchmarking and the locally usable
/// transition range. [`Rebinding::points_inside`] lists them, and an operator adds their own
/// prefixes to it. The recursion access list of [`crate::Recursion`] holds a shorter list, and the
/// two are separate on purpose: one says which clients this server works for, and this one says
/// which addresses an answer from outside must not carry. An operator who widens one has not
/// widened the other.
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
/// Whether this address is in the well-known NAT64 prefix, `64:ff9b::/96`.
///
/// Read by [`Rebinding`] whether or not `rebind_nat64` names it, for the reason
/// `embedded_ipv4` gives. Written out rather than parsed, because a prefix this file always
/// reads should not depend on a string being read back correctly.
fn is_well_known_nat64(six: Ipv6Addr) -> bool {
    let parts = six.segments();
    parts[0] == 0x0064 && parts[1] == 0xff9b && parts[2..6] == [0, 0, 0, 0]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebinding {
    on: bool,
    allowed: Vec<Name<'static>>,
    inside: Vec<IpNet>,
    nat64: Vec<IpNet>,
}

impl Rebinding {
    /// The setting, the names whose private answers an operator expects, the prefixes this network
    /// calls its own, and the prefixes it reaches IPv4 through.
    ///
    /// The last two are separate lists because they are separate rules. A prefix in `inside` is
    /// inside. A prefix in `nat64` holds an address that carries another address, and the one it
    /// carries is what decides (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    #[must_use]
    pub fn new(
        on: bool,
        allowed: Vec<Name<'static>>,
        inside: Vec<IpNet>,
        nat64: Vec<IpNet>,
    ) -> Self {
        Self {
            on,
            allowed,
            inside,
            nat64,
        }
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

    /// The prefixes an operator added, in the order they were written.
    #[must_use]
    pub fn inside(&self) -> &[IpNet] {
        &self.inside
    }

    /// The NAT64 prefixes an operator added, in the order they were written.
    #[must_use]
    pub fn nat64(&self) -> &[IpNet] {
        &self.nat64
    }

    /// Whether this address belongs to this network rather than to the internet.
    ///
    /// The built-in ranges this module lists, plus the prefixes an operator wrote. One family of
    /// address needs that second half, because no constant can name it: the global IPv6 prefix a
    /// provider delegates to one house. `2001:db8:1234::/56` is inside that house and outside every
    /// other one.
    ///
    /// The unspecified address is outside whatever the setting says, and that order matters. A
    /// filtering upstream answers `0.0.0.0` for a name it blocks, so an operator prefix that held
    /// `0.0.0.0` or `::` would turn every such answer into a failure. The exception belongs to the
    /// rule rather than to the list, so a setting cannot spell it away.
    ///
    /// An operator's IPv4 prefix reads an IPv4 address written as an IPv6 one, the same as the
    /// built-in ranges do. An upstream that answers `::ffff:10.1.2.3` points at the machine
    /// `10.1.2.3` answers for, and a rule that read one spelling and not the other would be refused
    /// by writing the address the other way. Review found it.
    ///
    /// Public because the pipeline asks the same question about a name this server answers itself.
    /// An alias from outside into a local zone hands a client an address one query later, and the
    /// rule that refuses it has to mean the same thing by "inside" as the address check does. A
    /// second copy of the ranges is a second copy that drifts, and an operator's prefix that
    /// reached one half and not the other is the same defect with a setting behind it
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    #[must_use]
    pub fn points_inside(&self, address: IpAddr) -> bool {
        if unspecified(address) {
            return false;
        }
        // A NAT64 prefix is asked first, and it decides the answer on its own. Such an address is a
        // translated one and nothing else, so the address it carries is the whole question. Asking
        // the ranges first let a delegated prefix in `inside` swallow a NAT64 prefix written inside
        // it, which is where a network-specific prefix lives, and then every translated public
        // address was refused. Review found it.
        if let IpAddr::V6(six) = address
            && let Some(four) = self.embedded_ipv4(six)
        {
            return self.points_inside(IpAddr::V4(four));
        }
        points_inside(address) || self.holds(address)
    }

    /// The IPv4 address a NAT64 address carries, where one of this network's NAT64 prefixes holds
    /// it.
    ///
    /// A translator turns an IPv4 address into an IPv6 one by putting the four octets inside a
    /// prefix, and RFC 6052 section 2.2 says where they go for each of the six prefix lengths it
    /// allows. So the question about such an address is the question about the address it carries.
    /// `64:ff9b::203.0.113.5` carries a global address the translator reaches, and
    /// `64:ff9b::192.168.1.5` carries an address on this network.
    ///
    /// That is why a NAT64 prefix is not an entry in the list above. Calling the whole prefix inside
    /// refuses every IPv4-only site for a client on such a network, which review found in the first
    /// version of the setting.
    ///
    /// Bits 64 to 71 are the octet RFC 6052 reserves and requires to be zero. At the five shorter
    /// lengths that octet sits outside the prefix, and this reads the address whatever it holds,
    /// because an upstream that fills it is the upstream this check exists for. At 96 the octet is
    /// part of the prefix, so an address that fills it is outside the prefix and is not a translated
    /// address at all: no translator answers to it. The configuration refuses a 96 entry that fills
    /// it, so the prefix an operator writes always has it clear.
    ///
    /// A prefix length the document does not allow answers `None`, so a value that walked past the
    /// configuration refuses nothing rather than reading the wrong octets. The configuration also
    /// refuses two prefixes that overlap, because the answer would then depend on which one was
    /// written first.
    fn embedded_ipv4(&self, six: Ipv6Addr) -> Option<Ipv4Addr> {
        // The well-known prefix, whatever the setting says. An address inside it carries an IPv4
        // address by definition (RFC 6052 section 2.1), so reading that address is right on every
        // network: where no translator exists such an address reaches nothing, and refusing an
        // answer that points there costs nothing real. Leaving it to the setting let
        // `64:ff9b::c0a8:105` pass this check on a network with 464XLAT, and the client's own
        // stack then turned it into `192.168.1.5`. Found by review.
        //
        // Section 3.1 forbids the well-known prefix with a non-global IPv4 address, so an answer
        // of that shape is one no translator produces. Reading it and refusing it is the point.
        if is_well_known_nat64(six) {
            let octet = six.octets();
            return Some(Ipv4Addr::from([octet[12], octet[13], octet[14], octet[15]]));
        }
        let prefix = self
            .nat64
            .iter()
            .find(|range| range.contains(IpAddr::V6(six)))?
            .prefix();
        let octet = six.octets();
        let four = match prefix {
            32 => [octet[4], octet[5], octet[6], octet[7]],
            40 => [octet[5], octet[6], octet[7], octet[9]],
            48 => [octet[6], octet[7], octet[9], octet[10]],
            56 => [octet[7], octet[9], octet[10], octet[11]],
            64 => [octet[9], octet[10], octet[11], octet[12]],
            96 => [octet[12], octet[13], octet[14], octet[15]],
            _ => return None,
        };
        Some(Ipv4Addr::from(four))
    }

    /// Whether one of this operator's own prefixes holds the address.
    ///
    /// Both spellings, for the reason [`Rebinding::points_inside`] gives. The IPv6 form is asked
    /// first, so a prefix an operator wrote as an IPv6 range is read as one.
    fn holds(&self, address: IpAddr) -> bool {
        if self.inside.iter().any(|range| range.contains(address)) {
            return true;
        }
        match address {
            IpAddr::V4(_) => false,
            IpAddr::V6(six) => six.to_ipv4().is_some_and(|four| {
                self.inside
                    .iter()
                    .any(|range| range.contains(IpAddr::V4(four)))
            }),
        }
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
    /// The name says what the caller does with it. The caller refuses such an answer whole, unless
    /// the allow list covers the question, and then it serves the answer and caches nothing.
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
    pub fn refuses<'a>(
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
            // A hint of SVCB or HTTPS counts whatever the question asked for: a client connects
            // to it, and an answer for another type can carry one.
            let read = asked_for(question.qtype, record.record_type())
                || carries_hints(record.record_type());
            if !read || !reach.holds(&question.name, &record.name) {
                return None;
            }
            if exempt(&record.name) {
                return None;
            }
            self.address_inside(&record.rdata)
                .map(|address| (record, address))
        })
    }

    /// The first address of `rdata` that points inside, of those a client connects to: the one of
    /// an A or AAAA record, and each `ipv4hint` and `ipv6hint` of an SVCB or HTTPS record in
    /// ServiceMode (RFC 9460 section 7.3).
    #[must_use]
    pub fn address_inside(&self, rdata: &RData<'_>) -> Option<IpAddr> {
        let inside = |address: IpAddr| self.points_inside(address).then_some(address);
        match rdata {
            RData::A(four) => inside(IpAddr::V4(*four)),
            RData::Aaaa(six) => inside(IpAddr::V6(*six)),
            // A client ignores the keys of a record in AliasMode (RFC 9460 section 2.4.2), so its
            // hints are no address it connects to.
            RData::Svcb(binding) | RData::Https(binding) if binding.priority() != 0 => {
                binding.params().iter().find_map(|param| match param {
                    SvcParam::Ipv4Hint(addresses) => {
                        addresses.iter().find_map(|four| inside(IpAddr::V4(*four)))
                    }
                    SvcParam::Ipv6Hint(addresses) => {
                        addresses.iter().find_map(|six| inside(IpAddr::V6(*six)))
                    }
                    _ => None,
                })
            }
            _ => None,
        }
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
        Self::new(true, Vec::new(), Vec::new(), Vec::new())
    }
}

/// Whether a record of this type answers this question.
///
/// An ANY question asks for every type, so every type answers it (RFC 1035 section 3.2.3).
fn asked_for(qtype: RecordType, rtype: RecordType) -> bool {
    qtype == rtype || qtype == RecordType::ANY
}

/// Whether a record of this type carries the address hints of RFC 9460 section 7.3.
fn carries_hints(rtype: RecordType) -> bool {
    matches!(rtype, RecordType::SVCB | RecordType::HTTPS)
}

/// Whether this address is inside the network by a rule this build holds.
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
/// One family of address is outside this list and no constant can name it: the global IPv6 prefix a
/// provider delegates to one house. It is inside for that house and outside for the next.
/// [`Rebinding::points_inside`] adds those prefixes from the configuration, and every caller asks
/// that method rather than this function, so an operator's prefix cannot reach one check and miss
/// the other.
///
/// A NAT64 prefix is a third thing and this list does not hold it. An address inside such a prefix
/// carries an IPv4 address inside it (RFC 6052), and whether it points inside is whatever
/// that embedded address says. `64:ff9b::203.0.113.5` carries a global address a translator reaches,
/// and `64:ff9b::192.168.1.5` carries a private one. Calling the whole prefix inside refuses
/// every IPv4-only site for a client on a NAT64 network, which review found in the first version of
/// the setting. The design file holds the task.
#[must_use]
fn points_inside(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(four) => inside_v4(four),
        IpAddr::V6(six) => inside_v6(six) || six.to_ipv4().is_some_and(inside_v4),
    }
}

/// Whether this address is the unspecified one, in any spelling.
///
/// `0.0.0.0`, `::`, and the two IPv6 forms that hold `0.0.0.0`. A filtering upstream answers one of
/// these for a name it blocks, which is what this server's own `zero` mode answers, so every one of
/// them is served. [`Rebinding::points_inside`] asks this before it asks anything else, so an
/// operator prefix cannot make one of them a refusal.
fn unspecified(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(four) => four.is_unspecified(),
        IpAddr::V6(six) => {
            six.is_unspecified() || six.to_ipv4().is_some_and(|four| four.is_unspecified())
        }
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

    /// A prefix an operator wrote is inside, and the built-in ranges stay inside beside it.
    ///
    /// `2001:db8:1234::/56` is the reason the setting exists: it is what a provider delegates to
    /// one house, so it is a global prefix no constant in this module can name. The IPv4 entry
    /// beside it is there because the setting takes both families.
    #[test]
    fn a_prefix_an_operator_wrote_points_inside() {
        let house = Rebinding::new(
            true,
            Vec::new(),
            vec![
                IpNet::parse("2001:db8:1234::/56").expect("a prefix"),
                IpNet::parse("198.51.7.0/24").expect("a prefix"),
                IpNet::parse("198.51.100.7").expect("an address"),
            ],
            Vec::new(),
        );
        for inside in [
            "2001:db8:1234::1",
            "2001:db8:1234:ff::5",
            "198.51.100.7",
            "198.51.7.7",
            // An IPv4 address an upstream wrote as an IPv6 one is the IPv4 address it is, so an
            // operator's IPv4 prefix reads both spellings. Review found the second one served.
            "::ffff:198.51.7.7",
            "::198.51.7.7",
            // The built-in ranges are still inside. A setting that added and replaced would turn
            // every private answer into a served one.
            "192.168.1.1",
            "::1",
        ] {
            let address: IpAddr = inside.parse().expect("an address");
            assert!(
                house.points_inside(address),
                "{inside} is inside this house"
            );
        }
        for outside in [
            // One bit past the delegated prefix.
            "2001:db8:1235::1",
            "2001:db8::1",
            "198.51.8.1",
            "198.51.100.6",
            "203.0.113.5",
            "::ffff:203.0.113.5",
            // The unspecified address stays served whatever a prefix says, because a filtering
            // upstream answers it for a name it blocks.
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
        ] {
            let address: IpAddr = outside.parse().expect("an address");
            assert!(!house.points_inside(address), "{outside} is not inside");
        }
        // And a server with no setting reads none of them as inside.
        for outside in ["2001:db8:1234::1", "198.51.7.7", "198.51.100.7"] {
            let address: IpAddr = outside.parse().expect("an address");
            assert!(
                !Rebinding::default().points_inside(address),
                "{outside} is outside with no setting"
            );
        }
    }

    /// A NAT64 address is read as the IPv4 address it carries, at every prefix length.
    ///
    /// The six lengths are RFC 6052 section 2.2, and the octets sit in a different place for each
    /// one, so each gets a case. The public column is the example table of section 2.4 of that
    /// document, address for address, because a vector this test wrote itself proves the reading
    /// agrees with itself rather than with the document.
    ///
    /// Each case runs both ways, and the public one is the half that matters most. A translator
    /// carries an IPv4-only website as well as the router, so a rule that called the whole prefix
    /// inside would refuse the internet for every client behind it.
    ///
    /// The private column is this file's own, and it is the same layout with `10.0.0.1` in the
    /// embedded octets. A vector encoded wrong there reads as some other address, which is public,
    /// and the assertion fails. So a mistake in this table cannot pass quietly.
    #[test]
    fn a_nat64_address_is_read_as_the_address_it_carries() {
        for (prefix, public, private) in [
            ("2001:db8::/32", "2001:db8:c000:221::", "2001:db8:a00:1::"),
            (
                "2001:db8:100::/40",
                "2001:db8:1c0:2:21::",
                "2001:db8:10a:0:1::",
            ),
            (
                "2001:db8:122::/48",
                "2001:db8:122:c000:2:2100::",
                "2001:db8:122:a00:0:100::",
            ),
            (
                "2001:db8:122:300::/56",
                "2001:db8:122:3c0:0:221::",
                "2001:db8:122:30a:0:1::",
            ),
            (
                "2001:db8:122:344::/64",
                "2001:db8:122:344:c0:2:2100::",
                "2001:db8:122:344:a:0:100:0",
            ),
            (
                "2001:db8:122:344::/96",
                "2001:db8:122:344::192.0.2.33",
                "2001:db8:122:344::10.0.0.1",
            ),
        ] {
            let translated = Rebinding::new(
                true,
                Vec::new(),
                Vec::new(),
                vec![IpNet::parse(prefix).unwrap_or_else(|| panic!("{prefix} is a prefix"))],
            );
            let public: IpAddr = public.parse().expect("an address");
            let private: IpAddr = private.parse().expect("an address");
            // The address itself rather than the verdict. Two embedded octets swapped give another
            // public address and another private one, so a verdict alone passes on a wrong reading.
            // Review found that.
            for (address, embedded) in [(public, "192.0.2.33"), (private, "10.0.0.1")] {
                let IpAddr::V6(six) = address else {
                    unreachable!("the vectors are IPv6 addresses")
                };
                assert_eq!(
                    translated.embedded_ipv4(six).map(IpAddr::V4),
                    Some(embedded.parse::<IpAddr>().expect("an address")),
                    "{prefix} carries {embedded}"
                );
            }
            assert!(
                !translated.points_inside(public),
                "{prefix} carries 192.0.2.33, which is a global address"
            );
            assert!(
                translated.points_inside(private),
                "{prefix} carries 10.0.0.1, which is on this network"
            );
            // With no setting neither one is read, because these are global addresses.
            assert!(!Rebinding::default().points_inside(public));
            assert!(!Rebinding::default().points_inside(private));
        }

        // The well-known prefix at the length it is defined with, which is what an operator writes,
        // and with nothing written at all. It is read either way: an address inside it carries an
        // IPv4 address by definition, and leaving it to the setting let `64:ff9b::c0a8:105` through
        // on a network with 464XLAT, where the client's own stack turns it into `192.168.1.5`.
        // Found by review.
        let written = Rebinding::new(
            true,
            Vec::new(),
            Vec::new(),
            vec![IpNet::parse("64:ff9b::/96").expect("a prefix")],
        );
        let unwritten = Rebinding::new(true, Vec::new(), Vec::new(), Vec::new());
        for (text, inside) in [
            ("64:ff9b::192.168.1.5", true),
            ("64:ff9b::127.0.0.1", true),
            ("64:ff9b::203.0.113.5", false),
            ("64:ff9b::8.8.8.8", false),
            // One prefix over, which is not the well-known one and which no setting names.
            ("64:ff9c::192.168.1.5", false),
            // The reserved octet filled, which puts the address outside the prefix at this
            // length, so no translator answers to it.
            ("64:ff9b:0:0:0:ff:c0a8:105", false),
        ] {
            let address: IpAddr = text.parse().expect("an address");
            assert_eq!(written.points_inside(address), inside, "written: {text}");
            assert_eq!(
                unwritten.points_inside(address),
                inside,
                "unwritten: {text}"
            );
        }
    }

    /// A NAT64 prefix inside a range this operator calls their own still reads the address.
    ///
    /// Where a provider delegates `2001:db8:1234::/56`, a network-specific NAT64 prefix sits inside
    /// it, which is what RFC 6052 section 2.1 expects an operator to use. So the two settings hold
    /// ranges that nest, and the NAT64 rule has to win. Asking the ranges first refused every
    /// translated address, the public ones included, which is the internet for a client behind that
    /// translator. Review found it.
    #[test]
    fn a_nat64_prefix_inside_a_delegated_one_still_reads_the_address() {
        let house = Rebinding::new(
            true,
            Vec::new(),
            vec![IpNet::parse("2001:db8:1234::/56").expect("a prefix")],
            vec![IpNet::parse("2001:db8:1234:5::/96").expect("a prefix")],
        );
        // Translated, and a global address on the far side.
        let site: IpAddr = "2001:db8:1234:5::203.0.113.5".parse().expect("an address");
        assert!(
            !house.points_inside(site),
            "a translated global address is served, or the client reaches no IPv4 site at all"
        );
        // Translated, and a machine on this network on the far side.
        let router: IpAddr = "2001:db8:1234:5::192.168.1.1".parse().expect("an address");
        assert!(house.points_inside(router), "a translated private address");
        // Not translated, and inside the delegated prefix, so the range decides.
        let machine: IpAddr = "2001:db8:1234:9::10".parse().expect("an address");
        assert!(
            house.points_inside(machine),
            "the delegated prefix holds it"
        );
    }

    /// The octet RFC 6052 reserves is not read, and the embedded address meets the whole rule.
    ///
    /// Section 2.2 requires bits 64 to 71 to be zero, and an upstream that sets them is the upstream
    /// this check exists for. So the address is read whatever that octet holds.
    ///
    /// The embedded address then meets every rule rather than the built-in ranges alone, so an
    /// operator's own `rebind_inside` prefix covers a NAT64 answer that carries an address in it.
    #[test]
    fn a_nat64_address_is_read_whatever_the_reserved_octet_holds() {
        let translated = Rebinding::new(
            true,
            Vec::new(),
            vec![IpNet::parse("198.51.7.0/24").expect("a prefix")],
            vec![IpNet::parse("2001:db8:122:344::/64").expect("a prefix")],
        );
        // `10.0.0.1` in the embedded octets, with `ff` in the reserved one ahead of them.
        let sneaky: IpAddr = "2001:db8:122:344:ff0a:0:100:0".parse().expect("an address");
        assert!(
            translated.points_inside(sneaky),
            "the octet is not a way in"
        );
        // `198.51.7.7`, which only this operator's own prefix calls inside.
        let theirs: IpAddr = "2001:db8:122:344:c6:3307:700:0"
            .parse()
            .expect("an address");
        assert!(
            translated.points_inside(theirs),
            "the embedded address meets the whole rule"
        );
        // And a public one in the same prefix is still served.
        let public: IpAddr = "2001:db8:122:344:c0:2:2100::".parse().expect("an address");
        assert!(!translated.points_inside(public));
    }

    /// A hint of an SVCB or HTTPS record that points inside is refused, in an answer for that type
    /// and in an answer for another type that carries the record, because a client connects to
    /// the hint (RFC 9460 section 7.3). A public hint passes.
    #[test]
    fn a_hint_inside_this_network_is_refused() {
        let binding = |hints: Vec<SvcParam<'static>>| {
            dns_proto::ServiceBinding::new(1, Name::root(), hints).expect("a binding")
        };
        let inside = record(
            "evil.example",
            RData::Https(binding(vec![SvcParam::Ipv4Hint(vec![Ipv4Addr::new(
                192, 168, 1, 1,
            )])])),
        );
        let inside_six = record(
            "evil.example",
            RData::Svcb(binding(vec![SvcParam::Ipv6Hint(vec![
                "fd00::1".parse().expect("an address"),
            ])])),
        );
        let public = record(
            "evil.example",
            RData::Https(binding(vec![SvcParam::Ipv4Hint(vec![Ipv4Addr::new(
                192, 0, 2, 1,
            )])])),
        );
        let check = Rebinding::default();
        for (qtype, found) in [
            (RecordType::HTTPS, &inside),
            (RecordType::A, &inside),
            (RecordType::SVCB, &inside_six),
        ] {
            let records = vec![found.clone()];
            let refused = check.refuses(
                &question("evil.example", qtype),
                Reach::Walked(&[]),
                &records,
                |_| false,
            );
            assert!(refused.is_some(), "{qtype}");
        }
        // A client ignores the keys of a record in AliasMode, so a hint there is no address.
        let alias = record(
            "evil.example",
            RData::Https(
                dns_proto::ServiceBinding::new(
                    0,
                    name("cdn.example.net"),
                    vec![SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 168, 1, 1)])],
                )
                .expect("a binding"),
            ),
        );
        let records = vec![alias];
        assert!(
            check
                .refuses(
                    &question("evil.example", RecordType::HTTPS),
                    Reach::Walked(&[]),
                    &records,
                    |_| false
                )
                .is_none()
        );
        let records = vec![public];
        assert!(
            check
                .refuses(
                    &question("evil.example", RecordType::HTTPS),
                    Reach::Walked(&[]),
                    &records,
                    |_| false
                )
                .is_none()
        );
    }

    /// An answer that carries an address in one of those prefixes is refused.
    ///
    /// The whole point of the setting. A global address that reaches the inside of this house is
    /// refused the way `192.168.1.1` is, and the record comes back so the log can name it.
    #[test]
    fn an_answer_inside_an_operator_prefix_is_refused() {
        let house = Rebinding::new(
            true,
            Vec::new(),
            vec![IpNet::parse("2001:db8:1234::/56").expect("a prefix")],
            Vec::new(),
        );
        let question = question("tracker.example.com", RecordType::AAAA);
        let records = vec![record("tracker.example.com", address("2001:db8:1234::10"))];
        let (found, inside) = house
            .refuses(&question, Reach::Walked(&[]), &records, |_| false)
            .expect("the answer points inside this house");
        assert_eq!(found.rdata, address("2001:db8:1234::10"));
        assert_eq!(
            inside,
            "2001:db8:1234::10".parse::<IpAddr>().expect("an address")
        );
        // The same answer on a server that did not write the prefix is served.
        assert!(
            Rebinding::default()
                .refuses(&question, Reach::Walked(&[]), &records, |_| false)
                .is_none(),
            "no setting, no refusal"
        );
        // And the allow list still covers it, because that list is read against the name.
        let allowed = Rebinding::new(
            true,
            vec![name("tracker.example.com")],
            vec![IpNet::parse("2001:db8:1234::/56").expect("a prefix")],
            Vec::new(),
        );
        assert!(allowed.allows(&question.name), "the name is allowed");
    }

    /// An answer for the question's own name that points inside is found.
    #[test]
    fn an_answer_that_points_inside_is_found() {
        let rebinding = Rebinding::default();
        let question = question("tracker.example.com", RecordType::A);
        let records = vec![record("tracker.example.com", address("192.168.1.1"))];
        let (found, inside) = rebinding
            .refuses(&question, Reach::Walked(&[]), &records, |_| false)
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
                .refuses(&question, Reach::Walked(&[]), &records, |name| name
                    .is_subdomain_of(&suffix))
                .is_none(),
            "the suffix is what the forward is for"
        );
        // The same answer with no exemption is refused, so the exemption is what let it through.
        assert!(
            rebinding
                .refuses(&question, Reach::Walked(&[]), &records, |_| false)
                .is_some()
        );

        // Outside the suffix, in an answer the same destination gave. The chain reached the name,
        // which is what an alias out of the suffix looks like.
        let target = Name::from_text("evil.example.com").expect("a name");
        let reached = [&target];
        let records = vec![record("evil.example.com", address("192.168.1.1"))];
        let (found, _) = rebinding
            .refuses(&question, Reach::Walked(&reached), &records, |name| {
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
                .refuses(&question, Reach::Walked(&[]), &records, |_| false)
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
            .refuses(&question, Reach::Walked(&[&target]), &records, |_| false)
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
                .refuses(&question, Reach::Walked(&[]), &records, |_| false)
                .is_none(),
            "the walk reached nothing, so this record belongs to no chain it read"
        );
        let (found, _) = rebinding
            .refuses(&question, Reach::Unknown, &records, |_| false)
            .expect("an unknown chain reads every record");
        assert_eq!(found.name, name("past.the.walk.example.net"));
    }

    /// The setting off reads nothing.
    #[test]
    fn the_check_off_reads_nothing() {
        let rebinding = Rebinding::new(false, Vec::new(), Vec::new(), Vec::new());
        let question = question("tracker.example.com", RecordType::A);
        let records = vec![record("tracker.example.com", address("192.168.1.1"))];
        assert!(
            rebinding
                .refuses(&question, Reach::Walked(&[]), &records, |_| false)
                .is_none()
        );
    }

    /// A named exception is allowed, and only that name.
    #[test]
    fn an_exception_covers_one_name() {
        let rebinding = Rebinding::new(true, vec![name("nas.example.com")], Vec::new(), Vec::new());
        assert!(rebinding.allows(&name("nas.example.com")));
        assert!(
            !rebinding.allows(&name("other.nas.example.com")),
            "a name under an exception is a different name"
        );
    }

    /// An exception is read case-insensitively, the way every name comparison is.
    #[test]
    fn an_exception_ignores_case() {
        let rebinding = Rebinding::new(true, vec![name("nas.example.com")], Vec::new(), Vec::new());
        assert!(rebinding.allows(&name("NAS.Example.COM")));
    }

    /// The allow list has no say in what points inside. The caller reads it.
    ///
    /// An allowed answer reaches the client and stays out of the cache, so the caller needs to
    /// know that the answer points inside. Review found the two decisions folded into one.
    #[test]
    fn an_exception_still_points_inside() {
        let rebinding = Rebinding::new(true, vec![name("nas.example.com")], Vec::new(), Vec::new());
        let question = question("nas.example.com", RecordType::A);
        let records = vec![record("nas.example.com", address("192.168.1.5"))];
        assert!(
            rebinding
                .refuses(&question, Reach::Walked(&[]), &records, |_| false)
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
                .refuses(&text, Reach::Walked(&[]), &records, |_| false)
                .is_none()
        );
        let addresses = question("www.example.com", RecordType::A);
        assert!(
            rebinding
                .refuses(&addresses, Reach::Walked(&[]), &records, |_| false)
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
                .refuses(&question, Reach::Walked(&[]), &records, |_| false)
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
                .refuses(&question, Reach::Walked(&[]), &records, |_| false)
                .is_none()
        );
    }
}
