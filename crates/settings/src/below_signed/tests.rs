use std::path::PathBuf;

use dns_proto::Name;
use zone::signed_file::Denial;
use zone::{Notifiers, Overrides, PolicyAlgorithm, Served, SigningPolicy, Zone, ZoneId};

use super::*;

/// How a zone of a row is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Is {
    Plain,
    Signed,
    /// The copy of a secondary.
    Copy,
    /// Signed, and turned off.
    Off,
}

fn overrides(is: Is) -> Overrides {
    let policy = SigningPolicy::new(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec, 14, false);
    let own = Overrides::default();
    match is {
        Is::Plain => own,
        Is::Signed | Is::Off => own.with_signing(Some(policy)),
        Is::Copy => {
            let primaries = vec!["192.0.2.53:53".parse().unwrap()];
            own.with_notifiers(Notifiers::new(primaries, None))
        }
    }
}

/// The zone at `apex`, whose id is the first label, with `more` after its SOA and NS records.
fn zone(apex: &str, is: Is, more: &str) -> Zone {
    let id = apex.split('.').next().unwrap();
    let text = format!(
        "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
         @ IN NS ns.example.\n{more}"
    );
    let apex = Name::from_text(apex).unwrap();
    let zone = Zone::read(ZoneId::new(id).unwrap(), apex, &text).unwrap();
    zone.with_overrides(overrides(is))
        .with_enabled(is != Is::Off)
}

fn set(zones: Vec<Zone>) -> Zones {
    Zones::new(zones, Served::Upstream).unwrap()
}

/// The two zones of each misfit in `zones`, the zone below first.
fn found(zones: Vec<Zone>) -> Vec<(String, Misfit)> {
    let found = below_signed(&set(zones), has_policy);
    let word = |one: BelowSigned| (format!("{} {}", one.zone, one.above), one.misfit);
    found.into_iter().map(word).collect()
}

const CUT: &str = "low IN NS ns.example.\n";
const WITH_DS: &str = "low IN NS ns.example.\n\
     low IN DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000\n";

/// Each way in which a signed zone stands to a zone below it.
/// Breaks: a missing cut is no misfit. A DS record is one for a signed zone. A copy counts as a zone
/// with no signature.
#[test]
fn each_zone_below_a_signed_one_fits_its_cut() {
    use Misfit::{Copy, NoDelegation, Unsigned};
    let rows = [
        (Is::Plain, [Some(NoDelegation), None, Some(Unsigned)]),
        (Is::Signed, [Some(NoDelegation), None, None]),
        (Is::Copy, [Some(NoDelegation), None, Some(Copy)]),
        (Is::Off, [None, None, None]),
    ];
    for (below, expected) in rows {
        for (cut, misfit) in ["", CUT, WITH_DS].into_iter().zip(expected) {
            let pair = |above| {
                vec![
                    zone("top.test", above, cut),
                    zone("low.top.test", below, ""),
                ]
            };
            let misfit = misfit.map(|misfit| (String::from("low top"), misfit));
            let expected = Vec::from_iter(misfit);
            assert_eq!(found(pair(Is::Signed)), expected, "{below:?}, {cut:?}");
            for above in [Is::Plain, Is::Copy, Is::Off] {
                assert_eq!(found(pair(above)), [], "{above:?}, {below:?}, {cut:?}");
            }
        }
    }
}

/// The nearest zone above counts, also over a name that is no zone. A zone below a cut to another
/// name server is not this server's to prove.
/// Breaks: each signed zone above counts. A cut above the zone is read as no cut.
#[test]
fn only_the_nearest_zone_above_counts() {
    let deep = || zone("a.b.top.test", Is::Plain, "");
    let top = |more| zone("top.test", Is::Signed, more);
    let missing = |pair: &str| [(String::from(pair), Misfit::NoDelegation)];
    let cut = "b IN NS ns.example.\n";
    assert_eq!(found(vec![top(""), deep()]), missing("a top"));
    assert_eq!(found(vec![top(cut), deep()]), []);
    assert_eq!(found(vec![top("a.b IN NS ns.example.\n"), deep()]), []);
    // The zone between is not signed, and it answers for the deep one.
    let between = |is| zone("b.top.test", is, "");
    assert_eq!(found(vec![top(cut), between(Is::Plain), deep()]), []);
    let signed = found(vec![top(cut), between(Is::Signed), deep()]);
    assert_eq!(signed, missing("a b"));
    // One that is off answers nothing.
    let off = found(vec![top(""), between(Is::Off), deep()]);
    assert_eq!(off, missing("a top"));
}

/// A warning is at the file of the zone below, and it names both zones and what helps.
#[test]
fn a_warning_names_both_zones_and_the_way_out() {
    for (below, more, words) in [
        (
            Is::Plain,
            "",
            "Add the NS records of low.top.test. to zone top",
        ),
        (Is::Plain, WITH_DS, "Remove the DS record from zone top"),
        (Is::Copy, WITH_DS, "if its primary does not sign it"),
    ] {
        let zones = set(vec![
            zone("top.test", Is::Signed, more),
            zone("low.top.test", below, ""),
        ]);
        let [(file, warning)] = &warnings(&zones)[..] else {
            panic!("{below:?}, {more:?}");
        };
        assert_eq!(*file, PathBuf::from("zones/low/zone.toml"));
        let text = warning.to_string();
        let both = "zone low at low.top.test. is below the signed zone top at top.test., ";
        assert!(text.starts_with(both), "{text}");
        assert!(text.contains(words), "{text}");
    }
}
