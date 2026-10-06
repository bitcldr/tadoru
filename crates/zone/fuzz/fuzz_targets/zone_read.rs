//! Fuzz the master file reader: any text in, a zone or a refusal out, and never a panic.
//!
//! A master file is text somebody wrote by hand, and a typing mistake in it must not take the
//! server down. That is the rule `dns-proto` follows for bytes off a socket, and the reason
//! here is the same: the input is not under this code's control.
//!
//! What this target holds the reader to:
//!
//! - It answers. Text is a zone or a refusal, and a refusal on a line names that line.
//! - A zone that read holds no more records than the limit, and holds a SOA at its apex.
//! - Every record the zone holds comes back from its owner and its type, record by record. The
//!   expectation comes from [`Zone::holds`], which is the records themselves, rather than from a
//!   second lookup. Review found the earlier oracle read out of `look_up`: a reader that answered
//!   `Missing` for every name agreed with it. Review then found the oracle comparing the type and
//!   the count alone, which a lookup that answered one name's records for another passed.
//! - Every name between an owner and the apex is a name, empty or not.
//! - A name no line wrote is `Missing` rather than `NoData`, and so is a name from another zone.
//! - The zone covers its own apex, which is what makes `Zones::covering` able to find it.
//!
//! `docs/04-blocking-and-first-deploy/10-local-zone-lite.md` has the format and the limits.

#![no_main]

use std::collections::HashMap;

use dns_proto::{Name, RData, Record, RecordType};
use libfuzzer_sys::fuzz_target;
use zone::{Found, MAX_RECORDS, Served, Zone, ZoneError, ZoneId, Zones};

/// How many names above an owner get looked up, across the whole file.
///
/// Every owner is checked record by record, because that cost is the size of the file. The walk up
/// to the apex is not: an owner of 127 labels asks 127 questions, and ten thousand of those make
/// one input take a second. This budget bounds the walk instead of the owners, which review found
/// capped at 64 randomized map entries, where an eleventh record at the wrong owner could go
/// unchecked in one run and fail in the next.
const CLIMBS: usize = 4_096;

/// The types a question asks for. `ANY` is asked on its own, because it answers differently.
const ASKED: [RecordType; 7] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::NS,
    RecordType::PTR,
    RecordType::SOA,
    RecordType::TXT,
];

fuzz_target!(|data: &[u8]| {
    // The first byte chooses the apex, so a short name, a long one and the root are all
    // exercised. The rest is the file.
    let (choice, text) = data.split_first().unwrap_or((&0, &[]));
    let apex = match choice % 3 {
        0 => Name::from_text("home.arpa"),
        1 => Name::from_text("iot.home.arpa"),
        _ => Name::from_text("."),
    }
    .expect("an apex this target writes");
    let text = String::from_utf8_lossy(text);

    let id = ZoneId::new("fuzzed").expect("an id this target writes");
    let zone = match Zone::read(id, apex.clone(), &text) {
        Ok(zone) => zone,
        Err(error) => {
            // A refusal about one line says which line. The rest are about the zone as a
            // whole or about the set of zones, and there is no line to name.
            if let ZoneError::Line { line, .. } = &error {
                assert!(*line > 0, "a refusal names line 0: {error}");
            }
            // Every refusal reads as a sentence, and the formatting must not panic either.
            assert!(!error.to_string().is_empty());
            return;
        }
    };

    assert!(
        zone.records() <= MAX_RECORDS,
        "{} records passed the limit",
        zone.records()
    );
    assert_eq!(zone.apex(), &apex, "the zone moved its own apex");

    // A zone that read holds its SOA at the apex, which is what a negative answer carries.
    match zone.look_up(&apex, RecordType::SOA) {
        Found::Data(records) => assert_eq!(records.len(), 1, "one SOA at the apex"),
        other => panic!("a zone without a SOA at its apex: {other:?}"),
    }
    let negative = zone.negative_soa();
    assert_eq!(negative.name, apex, "the negative answer names another zone");
    assert!(matches!(negative.rdata, RData::Soa(_)));

    // What the zone holds, taken from the records rather than from another lookup. This is the
    // oracle: the lookup has to agree with the file, not with itself.
    let mut owners: HashMap<Name<'static>, Vec<&Record<'static>>> = HashMap::new();
    for record in zone.holds() {
        assert!(
            record.name.is_subdomain_of(&apex),
            "a record at {}, which is outside {apex}",
            record.name
        );
        owners.entry(record.name.clone()).or_default().push(record);
    }

    let mut climbs = 0;
    for (owner, held) in &owners {
        // ANY answers with everything the name holds, record by record. Review found this
        // comparing the counts, which a lookup answering another owner's one record passed.
        match zone.look_up(owner, RecordType::ANY) {
            Found::Data(records) => assert!(
                records.iter().eq(held.iter().copied()),
                "ANY at {owner} answered {records:?} for {held:?}"
            ),
            other => panic!("ANY at {owner}, which holds records, answered {other:?}"),
        }

        let aliased = held.iter().any(|record| record.record_type() == RecordType::CNAME);
        for rtype in ASKED {
            // The records of this type at this owner, in the order the zone holds them. An answer
            // has to equal these, not merely count the same.
            let want: Vec<&Record<'static>> = held
                .iter()
                .copied()
                .filter(|record| record.record_type() == rtype)
                .collect();
            match zone.look_up(owner, rtype) {
                Found::Data(records) => assert!(
                    records.iter().eq(want.iter().copied()),
                    "{rtype} at {owner} answered {records:?} for {want:?}"
                ),
                Found::Alias(record) => {
                    assert!(want.is_empty(), "{rtype} at {owner} was chased, not answered");
                    assert!(aliased, "an alias at {owner}, which holds no CNAME");
                    let alias = held
                        .iter()
                        .find(|held| held.record_type() == RecordType::CNAME)
                        .expect("the CNAME the owner holds");
                    assert_eq!(record, *alias, "an alias that is not the one at {owner}");
                }
                Found::NoData => {
                    assert!(want.is_empty(), "{rtype} at {owner} answered NODATA with records");
                    assert!(!aliased, "{rtype} at {owner} answered NODATA past a CNAME");
                }
                Found::Missing => panic!("{owner} holds records and went missing"),
                // Only a zone this build serves itself makes records for a name, and this one
                // came from a file.
                Found::Made(made) => {
                    panic!("{rtype} at {owner} made {made:?} in a zone read from a file")
                }
                // `owner` is a name the file holds, so it is always the exact match `look_up`
                // finds in `names`, never a name `wildcard_look_up` synthesized one for.
                Found::MadeAlias(made) => {
                    panic!("{rtype} at {owner} made an alias {made:?}, and the owner is in the file")
                }
                // `Zone::read` refuses a cut, and the master file reader takes no DNAME yet. The
                // task of this target that builds zones with both reads these answers.
                other @ (Found::Referral(_) | Found::Rewritten { .. } | Found::TooLong(_)) => {
                    panic!("{rtype} at {owner} answered {other:?}, and the file holds no cut")
                }
            }
        }

        // Every name between the owner and the apex is a name, whether or not it holds records
        // (RFC 1034 section 3.1). NODATA and NXDOMAIN are different answers.
        let mut above = owner.parent().map(Name::into_owned);
        while let Some(name) = above {
            if !name.is_subdomain_of(&apex) || climbs >= CLIMBS {
                break;
            }
            climbs += 1;
            assert_ne!(
                zone.look_up(&name, RecordType::A),
                Found::Missing,
                "{name} is above {owner} and went missing"
            );
            above = name.parent().map(Name::into_owned);
        }
    }

    // A name no line wrote is not in the zone, and `Missing` says so. A reader that answers
    // NODATA everywhere fails here.
    let absent = match apex.is_root() {
        true => String::from("no-line-wrote-this."),
        false => format!("no-line-wrote-this.{apex}"),
    };
    // A wildcard owner can answer a name no line wrote about that name directly, so this check
    // is only safe where the file holds none. Whether a wildcard answers a given name correctly
    // is what the zone crate's own unit tests hold to RFC 4592, not this fuzz target.
    //
    // A `*` label anywhere in an owner counts, not only the first. `a.b.*.iot.home.arpa.` makes
    // `*.iot.home.arpa.` an empty non-terminal, which RFC 4592 section 4.9 makes a wildcard
    // with no data, so a name no line wrote answers NODATA. The scheduled run found it
    // (`regressions/zone_read/wildcard-in-the-middle`).
    let has_wildcard = owners
        .keys()
        .any(|owner| owner.labels().any(|label| label == b"*".as_slice()));
    if let Some(absent) = Name::from_text(&absent) {
        if !has_wildcard && !owners.keys().any(|owner| owner.is_subdomain_of(&absent)) {
            assert_eq!(
                zone.look_up(&absent, RecordType::A),
                Found::Missing,
                "{absent}, which no line wrote"
            );
        }
    }

    // A name from another zone is missing too, whatever this zone holds.
    if let Some(elsewhere) = Name::from_text("elsewhere.invalid") {
        if !elsewhere.is_subdomain_of(&apex) {
            assert_eq!(zone.look_up(&elsewhere, RecordType::A), Found::Missing);
        }
    }

    // A zone at the root is refused by the set rather than by the reader. It holds every name,
    // `localhost` included, so a set cannot take one (`12-reverse-forwarding.md`).
    if apex.is_root() {
        for served in [Served::Upstream, Served::Locally] {
            let refused = Zones::new(vec![zone.clone()], served)
                .expect_err("a zone at the root is not a zone a set takes");
            assert!(
                matches!(refused, ZoneError::RootZone { .. }),
                "a root zone was refused for another reason: {refused}"
            );
        }
        return;
    }

    // One zone is a set of one, and it covers the name it is authoritative for.
    let mine = zone.id().clone();
    let zones = Zones::new(vec![zone.clone()], Served::Upstream)
        .expect("one zone is inside every set limit");
    assert!(
        zones.covering(&apex).is_some(),
        "a zone does not cover its own apex"
    );

    // And the zones this server answers itself never take the apex of a zone an operator wrote,
    // whatever that apex is. A served zone with the same apex is left out, and `covering` reads the
    // class before the apex length, so a deeper served zone loses as well.
    let zones = Zones::new(vec![zone], Served::Locally).expect("one zone beside the served ones");
    assert_eq!(
        zones.covering(&apex).map(Zone::id),
        Some(&mine),
        "a served zone took {apex} from the zone that holds it"
    );
});
