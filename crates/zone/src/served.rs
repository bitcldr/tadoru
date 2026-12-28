//! The zones this server answers itself, whatever is upstream.
//!
//! [RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) lists the reverse zones of the
//! addresses that no name on the public internet answers for: the private ranges, loopback,
//! link-local, the documentation ranges and the broadcast address. A query for
//! `10.0.0.5.in-addr.arpa` sent to the root servers tells a stranger the shape of a private network
//! and comes back with nothing, so this server answers it.
//! [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) adds the special names, of which
//! `localhost` is the one every program on the machine depends on.
//!
//! [RFC 7793](https://datatracker.ietf.org/doc/html/rfc7793) adds the shared address space,
//! `100.64.0.0/10`, to that list. A carrier hands those addresses to its own customers, so no name
//! on the public internet answers for one either.
//!
//! The two lists are separate here, because `local_zones` governs one of them and not the other.
//! A reverse zone has a legitimate upstream answer: a router that knows the names of the
//! addresses it handed out. A special name has none, so the seven of them are answered here
//! whatever the setting says.
//!
//! [RFC 8375](https://datatracker.ietf.org/doc/html/rfc8375) adds `home.arpa`, and section 4 says a
//! query for a name inside it must not be forwarded. A home network that writes no zone there gets
//! an empty one, which is the answer that does not leak. One that writes its own wins, because an
//! operator's zone beats a zone this build serves.
//!
//! [RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462) section 6.4 adds `resolver.arpa`, the
//! name a client asks to find the encrypted endpoints of its resolver. A resolver that answers that
//! question must serve the name as a local zone, and answer NODATA for every name under it.
//!
//! That section of RFC 8375 carries one exception, which [`crate::ds_goes_upstream`] holds: a DS query for
//! `home.arpa` with the DNSSEC OK bit set must get the real answer from the global tree.
//!
//! Each zone is a compiled [`Zone`], the same type an operator's own master file becomes. So the
//! query path has one lookup for a name this server holds, and it does not ask which list the zone
//! came from.

use std::sync::OnceLock;

use dns_proto::Name;

use crate::{Shape, Zone, ZoneError, ZoneId};

/// The master file of an empty zone: a start-of-authority record and a name server record at the
/// apex, and nothing else.
///
/// `@` is the apex, so one text builds every zone in the list. The lifetime is an hour, which is
/// long for an answer that never changes and short enough that an operator who turns
/// `local_zones` off sees the difference the same afternoon.
///
/// The mail address is under `invalid`, which resolves nowhere (RFC 6761 section 6.4). Nobody
/// reads mail about a zone this build wrote, and a real address here would be a lie.
const EMPTY: &str = "\
$TTL 3600
@ IN SOA @ nobody.invalid. 1 3600 600 604800 3600
@ IN NS @
";

/// The master file of `resolver.arpa`: the empty zone, with the lifetime of the records of
/// discovery, 300 seconds, in place of an hour.
///
/// A NODATA under the name lives as long as the SOA minimum says (RFC 2308 section 5). A client
/// that asks while no endpoint is named, such as before the first ACME certificate, then sees the
/// endpoints within five minutes of their arrival, as a revision that removes one reaches it
/// within five minutes.
const DISCOVERY: &str = "\
$TTL 300
@ IN SOA @ nobody.invalid. 1 300 300 300 300
@ IN NS @
";

/// The master file of `localhost`: the two loopback addresses beside the empty zone's records.
///
/// Every name under the apex answers these addresses as well, which [`Shape::Addresses`] does.
const LOOPBACK: &str = "\
$TTL 3600
@ IN SOA @ nobody.invalid. 1 3600 600 604800 3600
@ IN NS @
@ IN A 127.0.0.1
@ IN AAAA ::1
";

/// The reverse zones of RFC 6303, less the ones this file builds from a count.
///
/// The order is the order of the sections of that document, so a reader compares the two lists
/// line by line. `zones_are_the_registry` holds the whole list to it.
const REVERSE: [&str; 14] = [
    // Section 4.1, the third RFC 1918 block.
    "168.192.in-addr.arpa",
    // Section 4.2, the ranges that do not appear on the public internet.
    "0.in-addr.arpa",
    "127.in-addr.arpa",
    "254.169.in-addr.arpa",
    "2.0.192.in-addr.arpa",
    "100.51.198.in-addr.arpa",
    "113.0.203.in-addr.arpa",
    "255.255.255.255.in-addr.arpa",
    // Section 4.4, unique local IPv6.
    "d.f.ip6.arpa",
    // Section 4.5, link-local IPv6.
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
    // Section 4.6, the IPv6 documentation prefix.
    "8.b.d.0.1.0.0.2.ip6.arpa",
];

/// The served names whose delegation in the global tree is a question this server cannot answer.
///
/// One name. [`crate::ds_goes_upstream`] says what it is for, and a test below holds it to a name
/// [`special`] serves, because a rule about a name nothing serves does nothing.
pub(crate) const DELEGATED_GLOBALLY: [&str; 1] = ["home.arpa"];

/// How many zones this build can add to an operator's own.
///
/// For the bound on a lookup, which walks every zone in the set. 33 reverse zones of RFC 6303, the
/// 64 of RFC 7793, and seven special names. `the_count_is_the_list` holds it to what [`reverse`]
/// and [`special`] build.
pub(crate) const SERVED_ZONES: usize = 33 + 64 + 7;

/// The reverse zones of RFC 6303, as an apex and the id that names it.
fn reverse() -> Vec<(String, ZoneId)> {
    let mut apexes = vec![String::from("10.in-addr.arpa")];
    // Section 4.1, the second RFC 1918 block. Sixteen networks, and each second octet is a zone.
    apexes.extend((16..=31u8).map(|second| format!("{second}.172.in-addr.arpa")));
    // The shared address space of [RFC 7793](https://datatracker.ietf.org/doc/html/rfc7793), which
    // adds `100.64.0.0/10` to this list. A carrier hands those addresses to its own customers, so
    // no name on the public internet answers for one. Sixty-four zones, because the block is a /10
    // and a reverse zone is a whole octet: the second octet runs from 64 to 127. A single
    // `100.in-addr.arpa` zone would be wrong rather than cheaper, because the rest of `100.0.0.0/8`
    // is ordinary public space.
    apexes.extend((64..=127u8).map(|second| format!("{second}.100.in-addr.arpa")));
    apexes.extend(REVERSE.iter().map(|apex| String::from(*apex)));
    let mut list: Vec<(String, ZoneId)> = apexes
        .into_iter()
        .map(|apex| {
            let id = id_of(&apex);
            (apex, id)
        })
        .collect();
    // Section 4.3 spells out all 32 nibbles of `::` and `::1`. Neither apex fits in
    // `ZoneId::MAX`, so each id says which address it is rather than repeating the apex.
    list.push((nibbles('0'), ZoneId(String::from("served-ip6-unspecified"))));
    list.push((nibbles('1'), ZoneId(String::from("served-ip6-loopback"))));
    list
}

/// One of the two IPv6 reverse zones of RFC 6303 section 4.3: `first`, 31 zeros, then `ip6.arpa`.
///
/// The nibbles are written least significant first, so `1` and 31 zeros is the reverse name of
/// `::1`. A broader zone here would be wrong rather than generous: `0.ip6.arpa` covers all of
/// `0000::/4`, which holds the IPv4-mapped addresses and whatever else that quarter grows.
fn nibbles(first: char) -> String {
    let mut text = String::from(first);
    for _ in 0..31 {
        text.push_str(".0");
    }
    text.push_str(".ip6.arpa");
    text
}

/// The id of a served zone: `served-` and its apex with the dots turned into dashes.
///
/// The id names the zone in a refusal, and nothing else reads it. The private constructor is used
/// because every one of these names comes from this file, so there is no operator mistake for
/// [`ZoneId::new`] to report. The test `every_id_reads` holds the whole list to that rule.
fn id_of(apex: &str) -> ZoneId {
    ZoneId(format!("served-{}", apex.replace('.', "-")))
}

/// The reverse zones of RFC 6303, which `local_zones` turns off.
///
/// A failure here is a defect in this build rather than in anything an operator wrote, and it
/// refuses the revision. That is loud, which is what a broken built-in list deserves: dropping the
/// zone instead would send private reverse queries to the root servers and say nothing.
///
/// Each call gives zones of its own, copied from the ones that [`kept`] holds.
pub(crate) fn reverse_zones() -> Result<Vec<Zone>, ZoneError> {
    static MADE: OnceLock<Vec<Zone>> = OnceLock::new();
    kept(&MADE, made_reverse_zones)
}

/// The zones that `made` holds, as a copy, and those of `make` where it holds none yet. Every set of
/// zones takes the whole list, and a make compiles each zone of it from its text. The lists are code
/// of the build, so one make serves the process. An error is not kept.
fn kept(
    made: &OnceLock<Vec<Zone>>,
    make: impl FnOnce() -> Result<Vec<Zone>, ZoneError>,
) -> Result<Vec<Zone>, ZoneError> {
    if let Some(zones) = made.get() {
        return Ok(zones.clone());
    }
    let zones = make()?;
    Ok(made.get_or_init(|| zones).clone())
}

/// [`reverse_zones`], compiled.
fn made_reverse_zones() -> Result<Vec<Zone>, ZoneError> {
    reverse()
        .into_iter()
        .map(|(apex, id)| one(&apex, id, EMPTY, Shape::Written))
        .collect()
}

/// The apexes of [`special`], in its order. `the_special_apexes_are_the_special_zones` holds the two
/// to one list.
const SPECIAL: [&str; 7] = [
    "localhost",
    "test",
    "invalid",
    "home.arpa",
    "local",
    "onion",
    "resolver.arpa",
];

/// The special names this server answers whatever `local_zones` says.
///
/// `localhost` is loopback to every program on every client, and `test` and `invalid` resolve
/// nowhere by definition (RFC 6761). `home.arpa` is the name a home network uses for itself, and
/// RFC 8375 section 4 says a query inside it must not be forwarded. `local` belongs to multicast DNS
/// and `onion` to Tor, and neither is a name this server can resolve. `resolver.arpa` asks about this
/// server itself, and RFC 9462 section 6.4 makes it a local zone. No upstream holds a true answer
/// for any of the seven, so the setting that sends a reverse query to a router has nothing to say
/// about them.
///
/// `resolver.arpa` is [`Shape::Empty`]: every name under it answers NODATA. The SVCB records of
/// `_dns.resolver.arpa` depend on the listeners and on the client that asks, so the pipeline builds
/// them and this zone holds none.
///
/// `local` and `onion` are the other two, and both RFCs say what to answer. RFC 6762 section 22.1
/// item 4 says a caching server should answer NXDOMAIN for a name under `local` rather than ask
/// anybody, because multicast DNS resolves those names and this server does not speak it. RFC 7686
/// section 2 item 4 is stronger for `onion`: a caching server that is not adapted to Tor must answer
/// NXDOMAIN. A client with a Tor resolver never asks this server, because Tor takes the name first.
///
/// `home.arpa` is the one of the seven an operator commonly writes a zone for, and that zone wins.
/// The empty one here is what a network that wrote none gets, in place of a query walking to the
/// root servers.
///
/// Each call gives zones of its own, copied from the ones that [`kept`] holds.
pub(crate) fn special() -> Result<Vec<Zone>, ZoneError> {
    static MADE: OnceLock<Vec<Zone>> = OnceLock::new();
    kept(&MADE, made_special)
}

/// [`special`], compiled.
fn made_special() -> Result<Vec<Zone>, ZoneError> {
    Ok(vec![
        one("localhost", id_of("localhost"), LOOPBACK, Shape::Addresses)?,
        one("test", id_of("test"), EMPTY, Shape::Nothing)?,
        one("invalid", id_of("invalid"), EMPTY, Shape::Nothing)?,
        one("home.arpa", id_of("home.arpa"), EMPTY, Shape::Written)?,
        one("local", id_of("local"), EMPTY, Shape::Nothing)?,
        one("onion", id_of("onion"), EMPTY, Shape::Nothing)?,
        one(
            "resolver.arpa",
            id_of("resolver.arpa"),
            DISCOVERY,
            Shape::Empty,
        )?,
    ])
}

/// The apex of every zone that this build can serve itself: the special names and the reverse
/// zones, whatever `local_zones` says. The plan of a secondary catalog zone reads them, so a change
/// of that setting never adds or removes a member. The read of such a zone lists them, so a client
/// can count the members that a change of `member_names` removes. A name of the lists that does not
/// read is left out, which the tests of the lists refuse.
pub fn apexes() -> Vec<Name<'static>> {
    SPECIAL
        .iter()
        .copied()
        .map(String::from)
        .chain(reverse().into_iter().map(|(apex, _)| apex))
        .filter_map(|apex| Name::from_text(&apex))
        .collect()
}

/// One served zone, compiled from its apex and its text.
fn one(apex: &str, id: ZoneId, text: &str, shape: Shape) -> Result<Zone, ZoneError> {
    let name = Name::from_text(apex).ok_or_else(|| ZoneError::BuiltIn {
        apex: String::from(apex),
    })?;
    let mut zone = Zone::read(id, name, text)?;
    zone.shape = shape;
    zone.origin = crate::Origin::BuiltIn;
    Ok(zone)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Found, MAX_ZONES};
    use dns_proto::{RData, RecordType};

    #[test]
    fn the_special_apexes_are_the_special_zones() {
        let zones: Vec<Name<'static>> = special()
            .expect("the special zones compile")
            .iter()
            .map(|zone| zone.apex.clone())
            .collect();
        let named: Vec<Name<'static>> = SPECIAL
            .iter()
            .map(|apex| Name::from_text(apex).expect("a special apex reads"))
            .collect();
        assert_eq!(named, zones);
        // Every apex of both lists, once, whatever `local_zones` says.
        let mut all = special().expect("the special zones compile");
        all.extend(reverse_zones().expect("the reverse zones compile"));
        let apexes: Vec<Name<'static>> = all.iter().map(|zone| zone.apex.clone()).collect();
        assert_eq!(super::apexes(), apexes);
    }

    /// Every served zone, both lists, for a test that reads one of them.
    fn built() -> Vec<Zone> {
        let mut zones = reverse_zones().expect("the reverse zones compile");
        zones.extend(special().expect("the special names compile"));
        zones
    }

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    /// A caller that changes its zones changes no other caller's: the next one gets the zones as this
    /// build compiles them, in both lists.
    /// Break: the list that is kept is not the one that compiled.
    #[test]
    fn a_change_of_a_built_in_zone_stays_with_its_caller() {
        type List = fn() -> Result<Vec<Zone>, ZoneError>;
        let lists: [(List, List); 2] =
            [(reverse_zones, made_reverse_zones), (special, made_special)];
        for (list, compiled) in lists {
            let compiled = compiled().expect("the zones compile");
            for _ in 0..2 {
                let mut own = list().expect("the zones compile");
                assert_eq!(own, compiled);
                for zone in &mut own {
                    zone.enabled = false;
                    zone.stopped = Some("a test".into());
                    zone.names.clear();
                    zone.empty.insert(b"added".to_vec());
                }
                assert_ne!(own, compiled);
                own.truncate(1);
            }
            assert_eq!(list().expect("the zones compile"), compiled);
        }
    }

    /// The first list that compiles is kept, and a make that fails is not.
    /// Breaks: every call makes the list again. An error is kept as no zones.
    #[test]
    fn a_list_is_made_once_and_an_error_is_not_kept() {
        let made = OnceLock::new();
        let fails = || {
            Err(ZoneError::BuiltIn {
                apex: String::from("a test"),
            })
        };
        assert!(kept(&made, fails).is_err());
        let zones = kept(&made, made_special).expect("the special zones compile");
        assert_eq!(zones.len(), SPECIAL.len());
        let again = kept(&made, || panic!("the list is made again")).expect("the kept zones");
        assert_eq!(again, zones);
    }

    /// The apexes are the registry of RFC 6303 section 4 and the names of RFC 6761 section 6.
    ///
    /// Written out rather than counted. A count passes on a list with the wrong zone in it, and
    /// review found two of those: `0.0.0.0.in-addr.arpa`, which is in no section of that
    /// document, and `0.ip6.arpa` in place of the two zones of section 4.3.
    #[test]
    fn zones_are_the_registry() {
        const ZERO: &str = "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0\
                            .ip6.arpa";
        const ONE: &str = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0\
                           .ip6.arpa";
        let expected = [
            "10.in-addr.arpa.",
            "16.172.in-addr.arpa.",
            "17.172.in-addr.arpa.",
            "18.172.in-addr.arpa.",
            "19.172.in-addr.arpa.",
            "20.172.in-addr.arpa.",
            "21.172.in-addr.arpa.",
            "22.172.in-addr.arpa.",
            "23.172.in-addr.arpa.",
            "24.172.in-addr.arpa.",
            "25.172.in-addr.arpa.",
            "26.172.in-addr.arpa.",
            "27.172.in-addr.arpa.",
            "28.172.in-addr.arpa.",
            "29.172.in-addr.arpa.",
            "30.172.in-addr.arpa.",
            "31.172.in-addr.arpa.",
            // The 64 of RFC 7793 sit here, and the assertions below cover them. They are written as
            // a range rather than one line each, because they are one contiguous octet run from one
            // document. The irregular list around them is written out, because a count passes on a
            // list with the wrong zone in it.
            "168.192.in-addr.arpa.",
            "0.in-addr.arpa.",
            "127.in-addr.arpa.",
            "254.169.in-addr.arpa.",
            "2.0.192.in-addr.arpa.",
            "100.51.198.in-addr.arpa.",
            "113.0.203.in-addr.arpa.",
            "255.255.255.255.in-addr.arpa.",
            "d.f.ip6.arpa.",
            "8.e.f.ip6.arpa.",
            "9.e.f.ip6.arpa.",
            "a.e.f.ip6.arpa.",
            "b.e.f.ip6.arpa.",
            "8.b.d.0.1.0.0.2.ip6.arpa.",
        ];

        let reverse: Vec<String> = reverse_zones()
            .expect("the reverse zones compile")
            .iter()
            .map(|zone| zone.apex().to_string())
            .collect();

        // The shared address space, checked on its own terms: both ends, the count, and that the
        // run has no gap. A wrong end or a missing zone fails here, which a list generated the same
        // way the code generates it would not.
        let shared: Vec<&String> = reverse
            .iter()
            .filter(|apex| apex.ends_with(".100.in-addr.arpa."))
            .collect();
        assert_eq!(shared.len(), 64, "a /10 is 64 whole octets");
        assert_eq!(shared[0], "64.100.in-addr.arpa.");
        assert_eq!(shared[63], "127.100.in-addr.arpa.");
        for (step, apex) in shared.iter().enumerate() {
            let second = 64 + u8::try_from(step).expect("64 fits");
            assert_eq!(*apex, &format!("{second}.100.in-addr.arpa."));
        }

        let mut wanted: Vec<String> = expected.iter().map(|apex| String::from(*apex)).collect();
        let at = wanted
            .iter()
            .position(|apex| apex == "168.192.in-addr.arpa.")
            .expect("the list holds it");
        for (step, apex) in shared.iter().enumerate() {
            wanted.insert(at + step, String::from(*apex));
        }
        wanted.push(format!("{ZERO}."));
        wanted.push(format!("{ONE}."));
        assert_eq!(reverse, wanted, "the reverse list is not the registry");

        let special: Vec<String> = special()
            .expect("the special names compile")
            .iter()
            .map(|zone| zone.apex().to_string())
            .collect();
        assert_eq!(
            special,
            vec![
                "localhost.",
                "test.",
                "invalid.",
                "home.arpa.",
                "local.",
                "onion.",
                "resolver.arpa."
            ]
        );
    }

    /// Every name whose delegation is a global question is a name this build serves.
    ///
    /// A rule about a name nothing serves does nothing, and the rule sends a DS query off the
    /// machine, so a typo there would send one for a name no zone holds.
    #[test]
    fn every_globally_delegated_name_is_served() {
        let served: Vec<String> = special()
            .expect("the special names compile")
            .iter()
            .map(|zone| zone.apex().to_string())
            .collect();
        for text in DELEGATED_GLOBALLY {
            // `ds_goes_upstream` reads the text as labels between dots.
            assert!(
                !text.contains('\\') && !text.ends_with('.') && !text.is_empty(),
                "{text} is written as plain labels"
            );
            let name = Name::from_text(text).unwrap_or_else(|| panic!("{text} is a name"));
            assert!(
                served.contains(&name.to_string()),
                "{text} is not a name this build serves"
            );
            assert!(crate::ds_goes_upstream(&name), "{text} reads back");
        }
        // And a served name that is not in the list keeps its own DS answer.
        let localhost = Name::from_text("localhost").expect("a name");
        assert!(!crate::ds_goes_upstream(&localhost));
    }

    /// The name of the list in any case, and no name above it, below it or beside it.
    #[test]
    fn the_ds_rule_reads_the_name_alone_in_any_case() {
        for (text, goes) in [
            ("home.arpa", true),
            ("HOME.Arpa", true),
            ("x.home.arpa", false),
            ("arpa", false),
            ("home.arpa.example", false),
            ("home", false),
            ("homes.arpa", false),
            (".", false),
        ] {
            let name = Name::from_text(text).unwrap_or_else(|| panic!("{text} is a name"));
            assert_eq!(crate::ds_goes_upstream(&name), goes, "{text}");
        }
    }

    /// [`SERVED_ZONES`] is what the two lists build, because a lookup bound reads it.
    #[test]
    fn the_count_is_the_list() {
        assert_eq!(built().len(), SERVED_ZONES);
    }

    /// Every id is one [`ZoneId::new`] accepts, which the built list does not check for itself.
    #[test]
    fn every_id_reads() {
        for zone in built() {
            let text = zone.id().as_str();
            ZoneId::new(text).unwrap_or_else(|problem| panic!("id {text}: {problem}"));
        }
    }

    /// No two served zones share an apex, which [`crate::Zones::new`] would refuse.
    #[test]
    fn every_apex_is_its_own() {
        let zones = built();
        for (at, zone) in zones.iter().enumerate() {
            let twin = zones
                .get(at + 1..)
                .unwrap_or_default()
                .iter()
                .find(|other| other.apex() == zone.apex());
            assert!(twin.is_none(), "{} is in the list twice", zone.apex());
        }
    }

    /// The list does not count against the limit an operator's own zones are held to.
    ///
    /// `Zones::new` appends this list after the count check, so the limit is what an operator wrote
    /// and `MAX_SET` is the bound on a lookup. The list was bigger than the first limit once RFC
    /// 7793 brought 64 more, and the limit was then raised past it. The order of the two steps
    /// holds either way.
    #[test]
    fn the_list_does_not_count_against_an_operator_s_own_limit() {
        // The invariant itself, rather than the constant repeated: a full set of an operator's own
        // zones is accepted, and what comes out is every one of them beside this whole list. Review
        // found the earlier version asserting the definition of `MAX_SET` back to itself.
        let mine: Vec<Zone> = (0..MAX_ZONES)
            .map(|at| {
                let id = ZoneId::new(&format!("mine-{at}")).expect("an id this test wrote");
                let apex = Name::from_text(&format!("z{at}.example")).expect("a name");
                one_at(id, apex)
            })
            .collect();
        let full = crate::Zones::new(mine, crate::Served::Locally)
            .expect("the limit of an operator's own zones is the limit rather than past it");
        assert_eq!(full.len(), crate::MAX_SET);
        assert_eq!(full.len(), MAX_ZONES + built().len());
    }

    /// An empty zone at this apex, for a test that needs a zone rather than a particular one.
    fn one_at(id: ZoneId, apex: Name<'static>) -> Zone {
        Zone::read(id, apex, EMPTY).expect("the empty zone compiles at any apex")
    }

    #[test]
    fn an_empty_zone_answers_its_own_soa() {
        let zones = built();
        let zone = zones
            .iter()
            .find(|zone| *zone.apex() == name("10.in-addr.arpa"))
            .expect("the private IPv4 zone");
        let Found::Data(records) = zone.look_up(zone.apex(), RecordType::SOA) else {
            panic!("the apex holds its own SOA");
        };
        assert_eq!(records.len(), 1);
        assert!(matches!(
            zone.look_up(zone.apex(), RecordType::NS),
            Found::Data(_)
        ));
        // A name inside it is not there, which is the answer that keeps the query at home.
        let inside = name("5.0.0.10.in-addr.arpa");
        assert_eq!(zone.look_up(&inside, RecordType::PTR), Found::Missing);
        // The apex itself holds no PTR, and the name exists.
        assert_eq!(zone.look_up(zone.apex(), RecordType::PTR), Found::NoData);
    }

    /// The reverse zone of `::1` is the 32-nibble one, so it covers that address and nothing more.
    #[test]
    fn the_ipv6_loopback_zone_is_one_address() {
        let zones = built();
        let apex = name("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa");
        let zone = zones
            .iter()
            .find(|zone| *zone.apex() == apex)
            .expect("the IPv6 loopback zone");
        assert!(matches!(
            zone.look_up(&apex, RecordType::SOA),
            Found::Data(_)
        ));
        // An IPv4-mapped address is under `0.ip6.arpa` and outside this zone, which is the point
        // of spelling every nibble.
        let mapped =
            name("1.0.0.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa");
        assert!(
            !mapped.is_subdomain_of(&apex),
            "the loopback zone swallowed another address"
        );
    }

    #[test]
    fn localhost_answers_loopback_at_every_name() {
        let zones = built();
        let zone = zones
            .iter()
            .find(|zone| *zone.apex() == name("localhost"))
            .expect("the localhost zone");

        let Found::Data(records) = zone.look_up(zone.apex(), RecordType::A) else {
            panic!("the apex holds its own address");
        };
        assert_eq!(
            records.first().map(|record| &record.rdata),
            Some(&RData::A([127, 0, 0, 1].into()))
        );

        let under = name("db.localhost");
        let Found::Made(records) = zone.look_up(&under, RecordType::A) else {
            panic!("a name under the apex answers the apex's address");
        };
        assert_eq!(records.len(), 1);
        let record = records.first().expect("the one record");
        assert_eq!(
            record.name, under,
            "the owner is the name that was asked for"
        );
        assert_eq!(record.rdata, RData::A([127, 0, 0, 1].into()));

        let Found::Made(records) = zone.look_up(&under, RecordType::AAAA) else {
            panic!("and the apex's IPv6 address");
        };
        assert_eq!(
            records.first().map(|record| &record.rdata),
            Some(&RData::Aaaa("::1".parse().expect("a literal address")))
        );

        // Another type at a name under the apex is NODATA rather than NXDOMAIN. The name exists,
        // and the zone holds the SOA and the NS for the apex alone.
        assert_eq!(zone.look_up(&under, RecordType::MX), Found::NoData);
        assert_eq!(zone.look_up(&under, RecordType::NS), Found::NoData);
        // Two labels down is a loopback name too.
        let deeper = name("a.b.localhost");
        assert!(matches!(
            zone.look_up(&deeper, RecordType::A),
            Found::Made(_)
        ));
    }

    /// ANY at a name under `localhost` answers both addresses, which is what the apex holds of
    /// the types that fold down.
    #[test]
    fn any_under_localhost_answers_both_addresses() {
        let zones = built();
        let zone = zones
            .iter()
            .find(|zone| *zone.apex() == name("localhost"))
            .expect("the localhost zone");
        let Found::Made(records) = zone.look_up(&name("db.localhost"), RecordType::ANY) else {
            panic!("ANY answers what is there");
        };
        assert_eq!(records.len(), 2, "one address of each family");
    }

    /// Nothing exists at `test`, `invalid`, `local` or `onion`, their own apexes included.
    ///
    /// The four names that resolve to nothing anywhere. RFC 6761 asks for an immediate negative answer
    /// for `test` and `invalid`, RFC 6762 section 22.1 item 4 asks a unicast server for NXDOMAIN under
    /// `local`, and RFC 7686 section 2 item 4 requires it for `onion`.
    ///
    /// Every type is asked, the SOA included. The zone holds a SOA for the authority section of the
    /// answer, and a question for it is still a question about a name that is not there.
    #[test]
    fn nothing_exists_at_the_apex_of_the_four_names_that_resolve_nowhere() {
        let zones = built();
        for apex in ["test", "invalid", "local", "onion"] {
            let zone = zones
                .iter()
                .find(|zone| *zone.apex() == name(apex))
                .unwrap_or_else(|| panic!("the {apex} zone"));
            for rtype in [
                RecordType::A,
                RecordType::AAAA,
                RecordType::SOA,
                RecordType::NS,
                RecordType::TXT,
                RecordType::ANY,
            ] {
                assert_eq!(
                    zone.look_up(zone.apex(), rtype),
                    Found::Missing,
                    "{apex} answered something for {rtype} at its own apex"
                );
            }
            // And the zone still holds the SOA that a negative answer carries.
            assert_eq!(zone.negative_soa().name, *zone.apex());
        }
    }

    /// `home.arpa` answers its own apex, because an operator is expected to take it over.
    ///
    /// It is the one name of the six that a home network writes a zone for. The built-in zone is a
    /// placeholder until then, and a placeholder that says the name does not exist is the wrong
    /// placeholder. RFC 8375 reserves the name for this and asks for no negative answer.
    #[test]
    fn the_apex_of_home_arpa_answers_its_own_records() {
        let zones = built();
        let zone = zones
            .iter()
            .find(|zone| *zone.apex() == name("home.arpa"))
            .expect("the home.arpa zone");
        for rtype in [RecordType::SOA, RecordType::NS] {
            assert!(
                matches!(zone.look_up(zone.apex(), rtype), Found::Data(_)),
                "home.arpa stopped answering its own {rtype}"
            );
        }
        assert_eq!(
            zone.look_up(zone.apex(), RecordType::A),
            Found::NoData,
            "home.arpa holds no address"
        );
        assert_eq!(
            zone.look_up(&name("nas.home.arpa"), RecordType::A),
            Found::Missing,
            "home.arpa answered for a name under it"
        );
    }

    /// `localhost` answers addresses, and its own SOA and NS beside them.
    ///
    /// RFC 6761 section 6.3 makes every name under it loopback, so the apex and the names below both
    /// answer addresses. A question for another type is the negative answer that section asks for.
    ///
    /// `localhost. SOA` and `localhost. NS` are the one deviation from that section: it asks for a
    /// negative answer to every question that is not an address, and these two answer their
    /// records. `localhost` resolves to the machine that asks, so its zone holds data, and each
    /// negative answer of a zone carries its SOA: a zone that denied its own SOA would contradict
    /// itself. This test pins it.
    #[test]
    fn localhost_answers_addresses_and_its_own_records() {
        let zones = built();
        let zone = zones
            .iter()
            .find(|zone| *zone.apex() == name("localhost"))
            .expect("the localhost zone");

        for asked in [name("localhost"), name("db.localhost")] {
            for family in [RecordType::A, RecordType::AAAA] {
                assert!(
                    !matches!(zone.look_up(&asked, family), Found::Missing | Found::NoData),
                    "{asked} answered nothing for {family}"
                );
            }
            for other in [RecordType::MX, RecordType::TXT, RecordType::SRV] {
                assert_eq!(
                    zone.look_up(&asked, other),
                    Found::NoData,
                    "{asked} answered something for {other}"
                );
            }
        }

        // The deviation, at the apex alone. A name under it holds no records of its own, so the same
        // two questions there are the negative answer the section asks for.
        for rtype in [RecordType::SOA, RecordType::NS] {
            assert!(
                matches!(zone.look_up(zone.apex(), rtype), Found::Data(_)),
                "localhost stopped answering its own {rtype}"
            );
            assert_eq!(
                zone.look_up(&name("db.localhost"), rtype),
                Found::NoData,
                "db.localhost answered a {rtype} of its own"
            );
        }
    }

    /// `test` and `invalid` are empty zones, so a name under them does not exist.
    #[test]
    fn a_name_under_test_is_missing() {
        let zones = built();
        for apex in ["test", "invalid"] {
            let zone = zones
                .iter()
                .find(|zone| *zone.apex() == name(apex))
                .unwrap_or_else(|| panic!("the {apex} zone"));
            let inside = name(&format!("something.{apex}"));
            assert_eq!(
                zone.look_up(&inside, RecordType::A),
                Found::Missing,
                "{apex} resolves nowhere"
            );
        }
    }
}
