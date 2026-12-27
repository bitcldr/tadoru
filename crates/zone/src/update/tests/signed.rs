//! Updates of a signed zone: its prerequisites read the zone as it is served, and no update touches a
//! record that the signer makes.

use super::*;
use crate::fixtures::{signed_chain, signed_nsec3_chain};
use crate::signed_file::Denial;
use crate::{PolicyAlgorithm, SigningPolicy};
use dns_proto::{Algorithm, Dnskey, DnskeyFlags, Nsec3, Rrsig};

use RecordType as T;

/// The serial of the source, and the one that the clients get.
const SOURCE: u32 = 5;
const SERVED: u32 = 900;

const MADE: [RecordType; 5] = [T::DNSKEY, T::RRSIG, T::NSEC, T::NSEC3, T::NSEC3PARAM];

/// A zone with a wildcard, an empty non-terminal, a delegation with glue, and a signed one.
fn source() -> Zone {
    let text = format!(
        "$TTL 300\n@ SOA ns admin {SOURCE} 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n\
         nas A 192.0.2.10\nnas TXT \"storage\"\n*.wild TXT \"w\"\na.empty A 192.0.2.60\n\
         lab NS ns.lab\nns.lab A 192.0.2.53\n\
         safe NS ns\nsafe DS 1 13 2 {}\n",
        "00".repeat(32)
    );
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap()
}

/// `source` signed with `chain`, at the serial [`SERVED`].
fn signed_with(source: Zone, chain: fn(&Zone, u16, u8) -> Vec<Record<'static>>) -> Zone {
    signed_at(source, chain, SERVED)
}

fn signed_at(source: Zone, chain: fn(&Zone, u16, u8) -> Vec<Record<'static>>, served: u32) -> Zone {
    let apex = source.apex().clone();
    let ttl = Ttl::new(300).unwrap();
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let signature = |covered| {
        RData::Rrsig(Rrsig::new(
            covered,
            Algorithm::ECDSAP256SHA256,
            2,
            300,
            2_000_000_000,
            1_900_000_000,
            1,
            apex.clone(),
            vec![2; 64],
        ))
    };
    let mut records = chain(&source, 1, 3);
    for rdata in [RData::Dnskey(key), signature(T::SOA), signature(T::DNSKEY)] {
        records.push(Record::new(apex.clone(), Class::IN, ttl, rdata));
    }
    let soa = Record::new(apex, Class::IN, ttl, soa_of(served));
    source.with_signed(soa, records).unwrap()
}

/// The zone with an NSEC chain, and the one with an NSEC3 chain.
fn both() -> [Zone; 2] {
    [
        signed_with(source(), signed_chain),
        signed_with(source(), signed_nsec3_chain),
    ]
}

fn change(
    zone: &Zone,
    prerequisites: &[Vec<u8>],
    updates: &[Vec<u8>],
) -> Result<Applied, UpdateError> {
    let bytes = message(prerequisites, updates);
    let update = Update::parse(&bytes).expect("an update that reads");
    zone.update(&update, SerialScheme::Increment, now())
}

/// A record of a section with the class `class` and no lifetime, as a prerequisite with data and a
/// deletion of one record carry it.
fn exact(record: &Record<'static>, class: Class) -> Vec<u8> {
    let mut out = Vec::new();
    let ttl = Ttl::new(0).unwrap();
    Record::new(record.name.clone(), class, ttl, record.rdata.clone())
        .write(&mut out)
        .unwrap();
    out
}

fn code(result: Result<Applied, UpdateError>) -> Rcode {
    result.map_or_else(|error| error.rcode(), |_| Rcode::NOERROR)
}

/// The records of the signer at `owner`.
fn made(zone: &Zone, owner: &str, rtype: RecordType) -> Vec<Record<'static>> {
    let records = zone.signed().unwrap().owners.get(&key_of(&at(owner)));
    let records = records.into_iter().flatten();
    records
        .filter(|record| record.record_type() == rtype)
        .cloned()
        .collect()
}

/// "This set exists" and "this set does not exist" read the zone as it is served, for each type of the
/// signer and each kind of name. A query for the set finds it too, but not at a zone cut: there the
/// query gets a referral, and the condition reads the records that this zone holds.
/// Breaks: the prerequisites read the source alone. A name that only an NSEC3 record owns counts. A
/// cut hides the records of its owner.
#[test]
fn a_prerequisite_reads_the_sets_of_the_served_zone() {
    let [nsec, nsec3] = both();
    let cases: [(&str, RecordType, bool, bool); 22] = [
        ("@", T::DNSKEY, true, true),
        ("@", T::SOA, true, true),
        ("@", T::RRSIG, true, true),
        ("@", T::NSEC, true, false),
        ("@", T::NSEC3PARAM, false, true),
        ("nas", T::NSEC, true, false),
        ("nas", T::RRSIG, true, true),
        ("nas", T::A, true, true),
        ("nas", T::DNSKEY, false, false),
        ("nas", T::AAAA, false, false),
        ("*.wild", T::RRSIG, true, true),
        ("x.wild", T::RRSIG, false, false),
        ("empty", T::NSEC, false, false),
        ("lab", T::NS, true, true),
        ("lab", T::NSEC, true, false),
        ("lab", T::RRSIG, true, false),
        ("safe", T::NSEC, true, false),
        ("safe", T::RRSIG, true, true),
        ("safe", T::NSEC3, false, false),
        ("lab", T::NSEC3, false, false),
        ("ns.lab", T::RRSIG, false, false),
        ("gone", T::NSEC, false, false),
    ];
    for (owner, rtype, by_nsec, by_nsec3) in cases {
        for (zone, exists) in [(&nsec, by_nsec), (&nsec3, by_nsec3)] {
            let shown = match zone.look_up(&at(owner), rtype) {
                Found::Data(_) => Some(true),
                // The wildcard answers for a name that owns nothing, so the condition is false.
                Found::Made(_) => {
                    assert_eq!(owner, "x.wild", "{rtype}");
                    Some(false)
                }
                Found::Referral(_) => {
                    assert!(["lab", "safe", "ns.lab"].contains(&owner), "{owner}");
                    None
                }
                _ => Some(false),
            };
            assert_eq!(shown.unwrap_or(exists), exists, "{owner} {rtype}");
            let cut = ["lab", "safe", "ns.lab"].contains(&owner);
            assert_eq!(shown.is_none(), cut, "{owner} {rtype}");
            let held = change(zone, &[bare(owner, rtype, Class::ANY)], &[]);
            let absent = change(zone, &[bare(owner, rtype, Class::NONE)], &[]);
            let wanted = match exists {
                true => (Rcode::NOERROR, Rcode::YXRRSET),
                false => (Rcode::NXRRSET, Rcode::NOERROR),
            };
            assert_eq!((code(held), code(absent)), wanted, "{owner} {rtype}");
        }
    }

    // Each name of an NSEC3 record is free, though the zone serves records there.
    let owners = &nsec3.signed().unwrap().owners;
    let hashed = owners.values().flatten();
    let hashed: Vec<_> = hashed
        .filter(|record| record.record_type() == T::NSEC3)
        .collect();
    assert_eq!(hashed.len(), 9);
    for record in hashed {
        assert!(Nsec3::hashed_owner(&record.name, nsec3.apex()).is_some());
        let owner = record.name.to_string();
        let owner = owner.strip_suffix(".home.arpa.").unwrap();
        for rtype in [T::NSEC3, T::RRSIG, T::ANY] {
            let free = change(&nsec3, &[bare(owner, rtype, Class::NONE)], &[]);
            assert_eq!(code(free), Rcode::NOERROR, "{owner} {rtype}");
        }
        let used = change(&nsec3, &[bare(owner, T::ANY, Class::ANY)], &[]);
        assert_eq!(code(used), Rcode::NXDOMAIN, "{owner}");
    }
}

/// ANY in the class of the zone names no set, so the condition fails, also at the apex of a signed zone,
/// where a query for ANY has an answer.
/// Break: each type that the overlay answers counts as a set.
#[test]
fn a_condition_on_any_in_the_class_of_the_zone_fails() {
    let [nsec, nsec3] = both();
    for zone in [nsec, nsec3, source()] {
        for owner in ["@", "nas", "lab"] {
            let add = data("new", Class::IN, 300, a(7));
            let found = change(&zone, &[bare(owner, T::ANY, Class::IN)], &[add]);
            assert_eq!(code(found), Rcode::NXRRSET, "{owner}");
        }
    }
}

/// "This set is exactly this" compares the served data: the SOA with the served serial, and each
/// record of a set of the signer.
/// Breaks: the SOA of the source is compared. One record of a set is enough.
#[test]
fn a_prerequisite_with_data_compares_the_served_set() {
    for zone in both() {
        for (serial, wanted) in [(SERVED, Rcode::NOERROR), (SOURCE, Rcode::NXRRSET)] {
            let soa = Record::new(at("@"), Class::IN, Ttl::new(300).unwrap(), soa_of(serial));
            let found = change(&zone, &[exact(&soa, Class::IN)], &[]);
            assert_eq!(code(found), wanted, "{serial}");
        }
        for (owner, rtype) in [("@", T::DNSKEY), ("@", T::RRSIG), ("nas", T::RRSIG)] {
            let set = made(&zone, owner, rtype);
            let all: Vec<_> = set.iter().map(|record| exact(record, Class::IN)).collect();
            assert_eq!(code(change(&zone, &all, &[])), Rcode::NOERROR, "{owner}");
            if owner == "@" && rtype == T::RRSIG {
                assert!(all.len() > 1);
                assert_eq!(
                    code(change(&zone, &all[1..], &[])),
                    Rcode::NXRRSET,
                    "{owner}"
                );
            }
        }
    }
    // A zone that is not signed compares its own records.
    let soa = Record::new(at("@"), Class::IN, Ttl::new(300).unwrap(), soa_of(SOURCE));
    let found = change(&source(), &[exact(&soa, Class::IN)], &[]);
    assert_eq!(code(found), Rcode::NOERROR);
    let key = change(&source(), &[bare("@", T::DNSKEY, Class::ANY)], &[]);
    assert_eq!(code(key), Rcode::NXRRSET);
}

/// A signed zone refuses a deletion of a set and of a record of each type of the signer, also at a name
/// that has none, and nothing of that update applies. A deletion of a whole name takes the records of
/// the source.
/// Breaks: the deletion of one record passes. The refusal comes after the changes before it.
#[test]
fn no_update_deletes_a_record_of_the_signer() {
    for zone in both() {
        let good = data("new", Class::IN, 300, a(7));
        for rtype in MADE {
            for owner in ["@", "nas", "gone"] {
                let refused = change(&zone, &[], &[good.clone(), bare(owner, rtype, Class::ANY)]);
                let refused = refused.expect_err("a deletion of a set of the signer");
                let named = UpdateError::SignedType {
                    name: at(owner),
                    rtype,
                };
                assert_eq!(refused, named);
                assert_eq!(refused.rcode(), Rcode::REFUSED);
            }
        }
        let mut deleted = 0;
        for record in zone.signed().unwrap().owners.values().flatten() {
            let refused = change(&zone, &[], &[good.clone(), exact(record, Class::NONE)]);
            assert!(
                matches!(&refused, Err(UpdateError::SignedType { rtype, .. }) if *rtype == record.record_type()),
                "{record:?} {refused:?}"
            );
            deleted += 1;
        }
        assert!(deleted > 10, "{deleted}");

        for owner in ["nas", "@"] {
            let applied = change(&zone, &[], &[bare(owner, T::ANY, Class::ANY)]).unwrap();
            let removed = applied.change.removed.iter();
            assert!(
                removed
                    .clone()
                    .all(|record| !MADE.contains(&record.record_type()))
            );
            assert_eq!(removed.count() > 0, owner == "nas", "{owner}");
        }
    }
}

/// The SOA of the tests with another MINIMUM where `minimum` says so.
fn soa_with(serial: u32, minimum: u32) -> Vec<u8> {
    let RData::Soa(mut soa) = soa_of(serial) else {
        unreachable!("an SOA");
    };
    soa.minimum = minimum;
    data("@", Class::IN, 300, RData::Soa(soa))
}

/// `source` at `serial`, served at `served`.
fn far(serial: u32, served: u32) -> Zone {
    let text =
        format!("$TTL 300\n@ SOA ns admin {serial} 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n");
    let id = ZoneId::new("home-arpa").unwrap();
    let source = Zone::read(id, name("home.arpa"), &text).unwrap();
    signed_at(source, signed_chain, served)
}

/// An SOA of a client is judged by the serial that the client gets, and asks for the next one of those.
/// The serial of the source moves by its scheme alone, and the frame of each change replays. The served
/// serial is far from the one of the source, on both sides of it.
/// Breaks: the SOA is compared with the source. The source takes the serial of the client.
#[test]
fn an_soa_of_a_client_asks_for_the_served_serial_alone() {
    const HALF: u32 = 1 << 31;
    // The last word: whether the serial of the source is one that a client can ask for.
    let zones = [
        (5, 900, false),
        (5, HALF, false),
        (5, HALF + 100, true),
        (900, 5, true),
        (7, 7, false),
    ];
    for (source, served, source_is_ahead) in zones {
        let zone = far(source, served);
        let ahead = |by: u32| served.wrapping_add(by);
        let cases = [
            (ahead(0), false),
            (served.wrapping_sub(1), false),
            (source, source_is_ahead),
            (ahead(HALF), false),
            (ahead(1), true),
            (ahead(50), true),
            (ahead(HALF - 1), true),
        ];
        for (asked, takes) in cases {
            let bytes = message(&[], &[soa_with(asked, 60)]);
            let update = Update::parse(&bytes).unwrap();
            let wanted = takes.then_some(Serial::new(asked));
            assert_eq!(
                zone.asked_serial(&update),
                wanted,
                "{source} {served} {asked}"
            );
            let applied = zone
                .update(&update, SerialScheme::Increment, now())
                .unwrap();
            assert_eq!(
                applied.change.is_empty(),
                !takes,
                "{source} {served} {asked}"
            );
            let step = u32::from(takes);
            assert_eq!(applied.zone.soa().serial, Serial::new(source + step));
            assert_eq!(applied.zone.soa().minimum, if takes { 60 } else { 300 });
            if takes {
                let replayed = zone.replay(&transaction_of(&zone, &applied)).unwrap();
                assert_eq!(replayed.source_digest(), applied.zone.source_digest());
            }
        }
    }
}

/// An SOA that changes its serial alone is a change of the zone, and strict mode takes it too. The last
/// of two SOAs that each move forward asks. One that moves back is ignored, also behind the first one.
/// Breaks: an SOA with no other new field is no change. Each SOA is compared with the served one alone.
#[test]
fn the_last_soa_that_moves_forward_asks() {
    let zone = far(5, 900);
    let ask = |serials: &[u32]| {
        let adds: Vec<_> = serials.iter().map(|one| soa_with(*one, 300)).collect();
        let bytes = message(&[], &adds);
        let update = Update::parse(&bytes).unwrap();
        let applied = zone
            .update(&update, SerialScheme::Increment, now())
            .unwrap();
        let asked = zone.asked_serial(&update).map(Serial::value);
        (
            asked,
            applied.zone.soa().serial.value(),
            applied.change.is_empty(),
        )
    };
    assert_eq!(ask(&[901]), (Some(901), 6, false));
    assert_eq!(ask(&[901, 950]), (Some(950), 6, false));
    assert_eq!(ask(&[950, 901]), (Some(950), 6, false));
    assert_eq!(ask(&[900]), (None, 5, true));
    // Two steps of nearly half the space each would come round behind the start.
    let far_on = 900 + ((1 << 31) - 2);
    assert_eq!(ask(&[far_on, far_on + 10]), (Some(far_on), 6, false));

    let bytes = message(&[], &[soa_with(901, 300)]);
    let update = Update::parse(&bytes).unwrap();
    assert!(
        zone.update_strict(&update, SerialScheme::Increment, now())
            .is_ok()
    );
    // The same update again, once the zone serves it.
    let again = far(6, 901);
    assert_eq!(again.asked_serial(&update), None);
    let applied = again
        .update(&update, SerialScheme::Increment, now())
        .unwrap();
    assert!(applied.change.is_empty());
    // A zone that is not signed serves the serial of the client as its own.
    let plain = source();
    assert_eq!(plain.asked_serial(&update), None);
    let applied = plain
        .update(&update, SerialScheme::Increment, now())
        .unwrap();
    assert_eq!(applied.zone.soa().serial, Serial::new(901));
}

/// The deletion is ignored in a zone that was never signed, and again in one whose signing ended. A zone
/// that asks for a signature and has no version yet takes no update at all.
/// Break: the refusal reads the types and not the zone.
#[test]
fn a_zone_with_no_signed_form_ignores_the_deletion() {
    let policy = || {
        let algorithm = PolicyAlgorithm::EcdsaP256Sha256;
        Some(SigningPolicy::new(
            algorithm,
            Denial::Nsec,
            SigningPolicy::SIGNATURE_DAYS,
            false,
        ))
    };
    let with = |zone: Zone, policy| {
        let overrides = zone.overrides().clone().with_signing(policy);
        zone.with_overrides(overrides)
    };
    let [signed, _] = both();
    let under_policy = signed_with(with(source(), policy()), signed_chain);
    // The version after a change of the records has no signed form until it is signed.
    let after = change(&under_policy, &[], &[data("new", Class::IN, 300, a(7))]).unwrap();
    let ended = with(after.zone, None);
    for zone in [source(), ended] {
        assert!(zone.signed().is_none() && zone.stopped().is_none());
        for rtype in MADE {
            let applied = change(&zone, &[], &[bare("@", rtype, Class::ANY)]).unwrap();
            assert!(applied.change.is_empty(), "{rtype}");
        }
        for record in signed.signed().unwrap().owners.values().flatten() {
            let applied = change(&zone, &[], &[exact(record, Class::NONE)]).unwrap();
            assert!(applied.change.is_empty(), "{record:?}");
        }
    }

    let waits = with(source(), policy());
    let stopped = change(&waits, &[], &[bare("@", T::DNSKEY, Class::ANY)]).unwrap_err();
    assert!(matches!(stopped, UpdateError::Stopped { .. }), "{stopped}");
    assert_eq!(stopped.rcode(), Rcode::SERVFAIL);
    let refused = change(&under_policy, &[], &[bare("@", T::DNSKEY, Class::ANY)]).unwrap_err();
    assert!(
        matches!(refused, UpdateError::SignedType { .. }),
        "{refused}"
    );
}
