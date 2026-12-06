//! The update of a secondary zone. A secondary takes its records from its primaries alone, so
//! every update of it is refused before the policy, the stop and the freeze: REFUSED with code 18
//! and its text over a connection where the update carried an OPT record. Over UDP, plain REFUSED
//! carries no extended error. A sender that may not ask the zone learns nothing of it.

use super::*;
use std::net::SocketAddr;
use zone::{Notifiers, Overrides};

/// The primary of every secondary of these tests.
const PRIMARY: &str = "192.0.2.53";

/// The sender of these tests, which the rule of each policy names.
const SENDER: &str = "192.0.2.1";

/// The zone at `apex` with an SOA of serial 7.
fn read(apex: &str) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 7 3600 600 604800 300 )\n\
         @ IN NS ns.{apex}.\nns IN A 192.0.2.7\n"
    );
    let id = ZoneId::new(&apex.replace('.', "-")).unwrap();
    Zone::read(id, Name::from_text(apex).unwrap(), &text).unwrap()
}

/// The overrides of a secondary of [`PRIMARY`], with `query_from` where it names one.
fn of_a_secondary(query_from: Option<&[&str]>) -> Overrides {
    let primaries = vec![SocketAddr::new(PRIMARY.parse().unwrap(), 53)];
    let query_from = query_from.map(|nets| {
        nets.iter()
            .map(|net| dns_proto::IpNet::parse(net).unwrap())
            .collect()
    });
    Overrides::new(None, None, query_from).with_notifiers(Notifiers::new(primaries, None))
}

/// A policy that lets [`SENDER`] change the A records of every name below `apex`, as a
/// primary's would, so a test holds that a secondary refuses whatever a policy says.
fn letting_in(apex: &str) -> Option<UpdatePolicy> {
    let rule = UpdateRule::new(
        vec![dns_proto::IpNet::parse(SENDER).unwrap()],
        vec![NamePattern::parse(&format!("*.{apex}")).unwrap()],
        UpdateTypes::Only(vec![RecordType::A]),
        true,
    )
    .unwrap();
    UpdatePolicy::new(vec![rule])
}

/// The secondaries of these tests, each with a policy that names [`SENDER`]: `corp.test`, which
/// holds no copy, `copy.test`, which holds one, `gone.test`, whose copy expired, and `shut.test`,
/// which only `10.0.0.0/8` may ask. Beside them `example.test`, a primary whose policy lets the
/// sender in, the control.
fn secondaries() -> Arc<Zones> {
    let unloaded = Zone::unloaded(
        ZoneId::new("corp-test").unwrap(),
        Name::from_text("corp.test").unwrap(),
    );
    let secondary = |zone: Zone, query_from: Option<&[&str]>| {
        let apex = zone.apex().to_string();
        zone.with_overrides(of_a_secondary(query_from))
            .with_policy(letting_in(apex.trim_end_matches('.')))
    };
    let zones = vec![
        secondary(unloaded, None),
        secondary(read("copy.test"), None),
        secondary(read("gone.test"), None),
        secondary(read("shut.test"), Some(&["10.0.0.0/8"])),
        read("example.test").with_policy(letting_in("example.test")),
    ];
    let set = Zones::new(zones, zone::Served::Upstream).unwrap();
    let expired = [(ZoneId::new("gone-test").unwrap(), Arc::from("expired"))];
    Arc::new(set.with_stopped(&expired))
}

/// An add of an address below the apex of `zone`, which each policy lets [`SENDER`] make, with
/// an OPT record where `edns` says so.
fn adding(zone: &str, edns: bool) -> Vec<u8> {
    let owner = format!("laptop.{zone}");
    update(zone, RecordType::SOA, &[add(&owner, address())], edns)
}

/// Code 18 with the text of a secondary.
fn named() -> Option<Vec<(u16, String)>> {
    Some(vec![(18, String::from(SECONDARY))])
}

/// The update of a secondary at its apex, from a sender that may ask the zone, is REFUSED with
/// code 18 and the text `a secondary zone takes no update` over a connection: the same for a
/// secondary with no copy, with a copy and with an expired copy, never the SERVFAIL of a stopped
/// zone, and over DNS over HTTPS too. It never reaches the channel. Over UDP, plain REFUSED
/// carries no extended error, and without an OPT record there is no code to carry. The control: the primary beside them takes
/// the same update into the channel. Break: the check of a secondary after the stop gives the
/// unloaded and the expired ones SERVFAIL.
#[tokio::test(start_paused = true)]
async fn an_update_of_a_secondary_is_refused_with_code_18_over_a_connection() {
    for zone in ["corp.test", "copy.test", "gone.test"] {
        for transport in [Transport::Tcp, Transport::Tls, Transport::Https] {
            let (_, rcode, errors, reached) =
                answered_by(secondaries(), &adding(zone, true), SENDER, transport).await;
            assert_eq!(
                (rcode, errors),
                (Rcode::REFUSED, named()),
                "{zone} {transport:?}"
            );
            assert!(!reached, "{zone} {transport:?}");
        }
        let (_, rcode, errors, reached) =
            answered_by(secondaries(), &adding(zone, true), SENDER, Transport::Udp).await;
        assert_eq!(
            (rcode, errors),
            (Rcode::REFUSED, Some(Vec::new())),
            "{zone} over UDP"
        );
        assert!(!reached, "{zone}");
        let (_, rcode, errors, reached) =
            answered_by(secondaries(), &adding(zone, false), SENDER, Transport::Tcp).await;
        assert_eq!(
            (rcode, errors),
            (Rcode::REFUSED, None),
            "{zone} with no OPT record"
        );
        assert!(!reached, "{zone}");
    }
    let (_, rcode, _, reached) = answered_by(
        secondaries(),
        &adding("example.test", true),
        SENDER,
        Transport::Tcp,
    )
    .await;
    assert!(reached, "the update of the primary reaches the channel");
    assert_eq!(rcode, Rcode::SERVFAIL, "and waits there for its deadline");
}

/// Who learns that a secondary exists. A sender that may ask it gets NOTAUTH for a zone section
/// below its apex, as for a primary whose rule names it. A sender outside its `query_from` gets
/// the REFUSED of a name outside every zone, with no code, at the apex and below it. The control:
/// the same update from inside `query_from` gets code 18. Break: code 18 to every sender of a
/// secondary gives it to the stranger.
#[tokio::test(start_paused = true)]
async fn a_stranger_learns_nothing_of_a_secondary_and_a_name_below_it_is_notauth() {
    for zone in ["corp.test", "copy.test", "gone.test"] {
        let below = format!("sub.{zone}");
        let (_, rcode, errors, reached) =
            answered_by(secondaries(), &adding(&below, true), SENDER, Transport::Tcp).await;
        assert_eq!(
            (rcode, errors),
            (Rcode::NOTAUTH, Some(Vec::new())),
            "{below}"
        );
        assert!(!reached);
    }
    for zone in ["shut.test", "sub.shut.test"] {
        let (_, rcode, errors, reached) =
            answered_by(secondaries(), &adding(zone, true), SENDER, Transport::Tcp).await;
        assert_eq!(
            (rcode, errors),
            (Rcode::REFUSED, Some(Vec::new())),
            "{zone}"
        );
        assert!(!reached);
    }
    let (_, rcode, errors, _) = answered_by(
        secondaries(),
        &adding("shut.test", true),
        "10.1.2.3",
        Transport::Tcp,
    )
    .await;
    assert_eq!((rcode, errors), (Rcode::REFUSED, named()));
}

/// An update of a secondary whose records do not read is decided by its zone section first: the
/// header alone with REFUSED, never the FORMERR that a sender of a held primary gets. The
/// control: the same update of the primary is FORMERR.
#[tokio::test(start_paused = true)]
async fn an_update_of_a_secondary_that_does_not_read_is_refused() {
    for (zone, rcode) in [
        ("copy.test", Rcode::REFUSED),
        ("corp.test", Rcode::REFUSED),
        ("example.test", Rcode::FORMERR),
    ] {
        let (out, got, errors, reached) =
            answered_by(secondaries(), &broken(zone), SENDER, Transport::Tcp).await;
        assert_eq!(out.len(), 12, "the header alone, {zone}");
        assert_eq!((got, errors), (rcode, None), "{zone}");
        assert!(!reached, "{zone}");
    }
}

/// The refusal of an update of a secondary counts as refused in `dns_updates_total`.
#[test]
fn the_refusal_of_a_secondary_counts_as_refused() {
    assert_eq!(
        result_of(Verdict::Secondary, Rcode::REFUSED),
        UpdateResult::Refused
    );
}
