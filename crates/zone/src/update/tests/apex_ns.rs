//! The NS record of the apex with no expiry time through an update of RFC 2136 (ADR-334 point 5,
//! task 11 of `11-console-parity/01-zone-editing.md`). The zone of these tests has the key
//! `record_expiry`, and its NS `ns` has an expiry time, so `ns2` is the last NS record of the apex
//! without one. The control reads the same text without the key, where the mark is a comment.

use super::*;

/// The time of the mark of `ns`, 2027-01-15T08:00:00Z, after the time of every update here.
const LATER: u64 = 1_800_000_000;

/// The zone of these tests, with the mark `;expires=` on the NS `ns` and a TXT record at the apex,
/// read with `record_expiry` where `keyed` says so.
fn timed(keyed: bool) -> Zone {
    let text = ZONE.replacen(
        "@        NS    ns\n",
        "@        NS    ns ;expires=2027-01-15T08:00:00Z\n@        TXT   \"apex\"\n",
        1,
    );
    let files = Files::one(&text).with_record_expiry(keyed);
    Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap()
}

/// The update of `updates` applied to `zone`, in the mode of RFC 2136 or in strict mode.
fn updated(zone: &Zone, updates: &[Vec<u8>], strict: bool) -> Result<Applied, UpdateError> {
    let bytes = message(&[], updates);
    let update = Update::parse(&bytes).unwrap();
    match strict {
        true => zone.update_strict(&update, SerialScheme::Increment, now()),
        false => zone.update(&update, SerialScheme::Increment, now()),
    }
}

/// The deletion of the NS record of the apex that names `server`, a name of the zone.
fn delete_ns(server: &str) -> Vec<u8> {
    data("@", Class::NONE, 0, RData::Ns(at(server)))
}

/// The add of the NS record of the apex that names `server`, a name of the zone, at `ttl`.
fn add_ns(server: &str, ttl: u32) -> Vec<u8> {
    data("@", IN, ttl, RData::Ns(at(server)))
}

/// The names of the servers that the NS set of the apex of `zone` names, sorted.
fn servers(zone: &Zone) -> Vec<String> {
    let mut servers: Vec<String> = set(zone, "@", RecordType::NS)
        .iter()
        .map(|record| record.rdata.to_string().to_ascii_lowercase())
        .collect();
    servers.sort();
    servers
}

/// The expiry time of the NS of the apex that names `server` in `zone`.
fn expiry_of_ns(zone: &Zone, server: &str) -> Option<u64> {
    let ns = Record::new(at("@"), IN, Ttl::new(300).unwrap(), RData::Ns(at(server)));
    zone.expiry_of(&ns).map(crate::Expiry::get)
}

/// A deletion of `ns2`, the last NS record of the apex with no expiry time, is ignored, and the
/// update changes nothing: no record, no serial, and an empty change, so no frame. Strict mode
/// refuses it with its own rule. Break: take the check of `last_untimed` out of
/// `Working::apply`.
#[test]
fn a_delete_of_the_last_ns_without_an_expiry_time_is_ignored() {
    let zone = timed(true);
    assert_eq!(expiry_of_ns(&zone, "ns"), Some(LATER));
    let applied = updated(&zone, &[delete_ns("ns2")], false).unwrap();
    assert!(applied.change.is_empty(), "{:?}", applied.change);
    assert_eq!(applied.zone, zone);
    assert_eq!(servers(&applied.zone), ["ns.home.arpa.", "ns2.home.arpa."]);
    assert_eq!(
        updated(&zone, &[delete_ns("ns2")], true).unwrap_err(),
        UpdateError::Ignored {
            name: at("@"),
            rtype: RecordType::NS,
            rule: Ignored::LastApexNsWithoutExpiry,
        }
    );
}

/// The same deletion beside an add applies the add alone. The change holds the add and the two
/// SOA records, and no removal of `ns2`, and its frame replays to the zone that the update gave.
/// Break: ignore the whole update where one change is ignored.
#[test]
fn the_other_changes_of_the_update_apply_and_the_frame_holds_no_removal_of_the_ns() {
    let zone = timed(true);
    let applied = updated(
        &zone,
        &[delete_ns("ns2"), data("printer", IN, 300, a(20))],
        false,
    )
    .unwrap();
    assert_eq!(set(&applied.zone, "printer", RecordType::A).len(), 1);
    assert_eq!(servers(&applied.zone), ["ns.home.arpa.", "ns2.home.arpa."]);
    assert_eq!(applied.zone.soa().serial, 2);
    let removed: Vec<RecordType> = applied
        .change
        .removed
        .iter()
        .map(Record::record_type)
        .collect();
    assert_eq!(removed, [RecordType::SOA]);
    let replayed = zone.replay(&transaction_of(&zone, &applied)).unwrap();
    assert_eq!(replayed, applied.zone);
    assert_eq!(expiry_of_ns(&replayed, "ns"), Some(LATER));
}

/// The rule follows the order of the update section, against the sets that the changes before it
/// left. A deletion of `ns`, which has an expiry time, applies. An add of `ns3`, then a deletion
/// of `ns2`, applies both. A deletion of `ns2`, then an add of `ns3`, keeps `ns2` and adds `ns3`.
/// Breaks: judge the deletion against the zone before in place of the working sets, and the
/// second case keeps `ns2`; ignore the deletion of any NS of a zone with times, and the first
/// case keeps `ns`.
#[test]
fn the_rule_reads_the_sets_that_the_changes_before_it_left() {
    let zone = timed(true);
    let applied = updated(&zone, &[delete_ns("ns")], false).unwrap();
    assert_eq!(servers(&applied.zone), ["ns2.home.arpa."]);

    let applied = updated(&zone, &[add_ns("ns3", 300), delete_ns("ns2")], false).unwrap();
    assert_eq!(servers(&applied.zone), ["ns.home.arpa.", "ns3.home.arpa."]);
    assert_eq!(expiry_of_ns(&applied.zone, "ns3"), None);

    let applied = updated(&zone, &[delete_ns("ns2"), add_ns("ns3", 300)], false).unwrap();
    assert_eq!(
        servers(&applied.zone),
        ["ns.home.arpa.", "ns2.home.arpa.", "ns3.home.arpa."]
    );
}

/// The rule of RFC 2136 comes first: with `ns` deleted, `ns2` is the last NS record of the apex,
/// and strict mode names `LastApexNs` for it. Break: check the expiry times before the size of
/// the set.
#[test]
fn the_last_ns_of_all_keeps_the_rule_of_rfc_2136() {
    let zone = timed(true);
    let applied = updated(&zone, &[delete_ns("ns"), delete_ns("ns2")], false).unwrap();
    assert_eq!(servers(&applied.zone), ["ns2.home.arpa."]);
    assert_eq!(
        updated(&zone, &[delete_ns("ns"), delete_ns("ns2")], true).unwrap_err(),
        UpdateError::Ignored {
            name: at("@"),
            rtype: RecordType::NS,
            rule: Ignored::LastApexNs,
        }
    );
}

/// A deletion and an add of `ns`, in another case of its name and at another lifetime, keep its
/// identity and so its expiry time, and a deletion of `ns2` after them is still ignored (review
/// NE-P-004). Break: take a deleted record out of the timed set of the working sets.
#[test]
fn a_timed_ns_deleted_and_added_again_keeps_its_time() {
    let zone = timed(true);
    let upper = data("@", IN, 600, RData::Ns(name("NS.Home.Arpa")));
    let applied = updated(&zone, &[delete_ns("ns"), upper, delete_ns("ns2")], false).unwrap();
    assert_eq!(servers(&applied.zone), ["ns.home.arpa.", "ns2.home.arpa."]);
    assert_eq!(expiry_of_ns(&applied.zone, "ns"), Some(LATER));
    assert!(
        set(&applied.zone, "@", RecordType::NS)
            .iter()
            .all(|record| record.ttl.seconds() == 600)
    );
}

/// The controls of the whole set and of the whole name of the apex: both keep the SOA and the NS
/// set, as RFC 2136 sections 3.4.2.3 and 3.4.2.4 say, and the deletion of the name takes the TXT
/// record of the apex (review NE-P-004).
#[test]
fn a_deletion_of_the_ns_set_or_the_apex_name_keeps_both_ns() {
    let zone = timed(true);
    let applied = updated(&zone, &[bare("@", RecordType::NS, Class::ANY)], false).unwrap();
    assert!(applied.change.is_empty());
    let applied = updated(&zone, &[bare("@", RecordType::ANY, Class::ANY)], false).unwrap();
    assert_eq!(servers(&applied.zone), ["ns.home.arpa.", "ns2.home.arpa."]);
    assert!(set(&applied.zone, "@", RecordType::TXT).is_empty());
    assert_eq!(set(&applied.zone, "@", RecordType::SOA).len(), 1);
}

/// The control: the same text read without the key holds no expiry time, so the deletion of
/// `ns2` applies, and the mark is the text of a comment. Break: build the timed set of the
/// working sets from the comments.
#[test]
fn without_the_key_the_delete_applies() {
    let zone = timed(false);
    assert_eq!(expiry_of_ns(&zone, "ns"), None);
    let applied = updated(&zone, &[delete_ns("ns2")], false).unwrap();
    assert_eq!(servers(&applied.zone), ["ns.home.arpa."]);
    assert_eq!(applied.change.removed.len(), 2);
}
