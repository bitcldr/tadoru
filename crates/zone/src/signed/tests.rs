//! A signed zone whose two serials lie far apart, so a place that reads the wrong one shows.

use std::sync::Arc;

use dns_proto::transfer::Difference;
use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Rrsig, Serial, Ttl,
};

use super::{MAX_SIGNED_RECORD, SignedError};
use crate::digest::wire_form;
use crate::fixtures::signed_chain;
use crate::journal::{Noted, Transaction};
use crate::{
    Budget, Change, Found, Notes, Publish, Published, RecordComment, Refreshed, Served, Zone,
    ZoneId, Zones,
};

/// The serial of the source, and a served serial far from it.
const S: u32 = 5;
const N: u32 = 1_000_000;

const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn id() -> ZoneId {
    ZoneId::new("example-test").unwrap()
}

fn read(body: &str) -> Zone {
    read_at(S, 3_600, 300, body)
}

/// The zone of the tests with the serial, the TTL of the SOA and the MINIMUM of its source.
fn read_at(serial: u32, soa_ttl: u32, minimum: u32, body: &str) -> Zone {
    let text = format!(
        "$TTL 300\n@ {soa_ttl} IN SOA ns admin {serial} 3600 600 604800 {minimum}\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n{body}"
    );
    Zone::read(id(), name("example.test"), &text).unwrap()
}

/// The records of the source beside the apex and `ns`, with `www` at `address`.
fn body(address: &str) -> String {
    format!(
        "www IN A {address}\nsub IN NS ns.sub\nsub IN DS 1 13 2 {DIGEST}\nns.sub IN A 192.0.2.2\n\
         self IN NS self\nself IN A 192.0.2.3\n"
    )
}

fn source() -> Zone {
    read(&body("192.0.2.80"))
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(3_600).unwrap(), rdata)
}

fn dnskey(tag: u8) -> Record<'static> {
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![tag; 64],
    );
    record("example.test", RData::Dnskey(key))
}

/// The fields of a signature that a test of a refusal takes away from the ones that fit.
struct Fields {
    ttl: u32,
    original_ttl: u32,
    labels: u8,
    signer: &'static str,
}

/// The fields that fit a signature over `covered` at `owner`.
fn fields(owner: &str, covered: RecordType) -> Fields {
    let ttl = match covered {
        RecordType::SOA | RecordType::DNSKEY => 3_600,
        _ => 300,
    };
    Fields {
        ttl,
        original_ttl: ttl,
        labels: u8::try_from(name(owner).rrsig_label_count()).unwrap(),
        signer: "example.test",
    }
}

fn signature(owner: &str, covered: RecordType, tag: u8, fields: &Fields) -> Record<'static> {
    let signature = Rrsig::new(
        covered,
        Algorithm::ECDSAP256SHA256,
        fields.labels,
        fields.original_ttl,
        2_000_000_000,
        1_900_000_000,
        1,
        name(fields.signer),
        vec![tag; 64],
    );
    let mut record = record(owner, RData::Rrsig(signature));
    record.ttl = Ttl::new(fields.ttl).unwrap();
    record
}

fn rrsig(owner: &str, covered: RecordType, tag: u8) -> Record<'static> {
    signature(owner, covered, tag, &fields(owner, covered))
}

/// The overlay of the tests, whose signatures over the sets of the source carry `tag`.
fn overlay(tag: u8) -> Vec<Record<'static>> {
    overlay_of(&source(), tag)
}

/// [`overlay`] with the chain of `zone`, which comes after the other records.
fn overlay_of(zone: &Zone, tag: u8) -> Vec<Record<'static>> {
    let mut records = vec![
        dnskey(1),
        rrsig("example.test", RecordType::SOA, tag),
        rrsig("example.test", RecordType::DNSKEY, 1),
        rrsig("ns.example.test", RecordType::A, tag),
        rrsig("sub.example.test", RecordType::DS, 1),
    ];
    records.extend(signed_chain(zone, 1, 1));
    records
}

/// The SOA record of `zone` with `serial`.
fn soa(zone: &Zone, serial: u32) -> Record<'static> {
    let mut record = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let RData::Soa(soa) = &mut record.rdata else {
        panic!("no SOA");
    };
    soa.serial = Serial::new(serial);
    record
}

fn sign(zone: Zone, serial: u32, tag: u8) -> Zone {
    let soa = soa(&zone, serial);
    let records = overlay_of(&zone, tag);
    zone.with_signed(soa, records).unwrap()
}

fn serial(record: &Record<'_>) -> u32 {
    match &record.rdata {
        RData::Soa(soa) => soa.serial.value(),
        other => panic!("{other:?} is no SOA"),
    }
}

fn data(found: Found<'_>) -> Vec<Record<'static>> {
    match found {
        Found::Data(records) => records.to_vec(),
        other => panic!("{other:?}"),
    }
}

fn forms<'r>(records: impl IntoIterator<Item = &'r Record<'static>>) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = records.into_iter().map(wire_form).collect();
    forms.sort();
    forms
}

#[test]
fn each_served_place_reads_the_served_form_and_the_source_stays() {
    let unsigned = source();
    let zone = sign(source(), N, 1);
    let apex = name("example.test");

    assert_eq!(zone.soa().serial.value(), S);
    assert_eq!(forms(zone.holds()), forms(unsigned.holds()));
    assert_eq!(zone.records(), unsigned.records());
    assert_eq!(zone.source_digest(), unsigned.digest());

    assert_eq!(zone.served_soa().serial.value(), N);
    assert_eq!(zone.held_soa().unwrap().serial.value(), N);
    let sent: Vec<&Record<'static>> = zone.transfer_order().collect();
    assert_eq!(serial(sent[0]), N);
    assert_eq!(sent.last(), sent.first());
    assert_eq!(sent.len(), unsigned.records() + overlay(1).len() + 1);
    let middle = forms(sent[1..].iter().copied());
    let transferable = zone.transferable();
    assert_eq!(middle, transferable);
    for record in overlay(1) {
        assert!(transferable.contains(&wire_form(&record)), "{record:?}");
    }
    assert_ne!(zone.digest(), unsigned.digest());

    assert_eq!(serial(&data(zone.look_up(&apex, RecordType::SOA))[0]), N);
    let shouted = name("EXAMPLE.test");
    assert_eq!(serial(&data(zone.look_up(&shouted, RecordType::SOA))[0]), N);
    assert_eq!(data(zone.look_up(&apex, RecordType::DNSKEY)), [dnskey(1)]);
    let any = data(zone.look_up(&apex, RecordType::ANY));
    assert_eq!(
        forms(&any),
        forms(
            [&soa(&unsigned, N), &dnskey(1)].into_iter().chain(
                unsigned
                    .holds()
                    .filter(|record| record.name == apex && record.record_type() == RecordType::NS)
            )
        )
    );
    assert_eq!(
        zone.look_up(&name("www.example.test"), RecordType::A),
        unsigned.look_up(&name("www.example.test"), RecordType::A)
    );

    // The lifetime stays the smaller of the TTL and MINIMUM.
    let negative = zone.negative_soa();
    assert_eq!((serial(&negative), negative.ttl.seconds()), (N, 300));
    let short = read_at(S, 60, 300, &body("192.0.2.80"));
    let mut records = overlay_of(&short, 1);
    let mut fitting = fields("example.test", RecordType::SOA);
    (fitting.ttl, fitting.original_ttl) = (60, 60);
    records[1] = signature("example.test", RecordType::SOA, 1, &fitting);
    let short_soa = soa(&short, N);
    let short = short.with_signed(short_soa, records).unwrap();
    let negative = short.negative_soa();
    assert_eq!((serial(&negative), negative.ttl.seconds()), (N, 60));
}

#[test]
fn a_first_signing_can_serve_the_serial_of_the_source() {
    let zone = sign(source(), S, 1);
    assert_eq!(zone.served_soa().serial.value(), S);
    assert_ne!(zone.digest(), zone.source_digest());
}

#[test]
fn a_signature_alone_changes_the_served_digest_and_not_the_source_digest() {
    let old = sign(source(), N, 1);
    // Each signature of the overlay alone, so a digest that leaves one covered type out shows.
    for (at, changed) in [
        (1, rrsig("example.test", RecordType::SOA, 2)),
        (2, rrsig("example.test", RecordType::DNSKEY, 2)),
        (3, rrsig("ns.example.test", RecordType::A, 2)),
        (4, rrsig("sub.example.test", RecordType::DS, 2)),
    ] {
        let mut records = overlay(1);
        records[at] = changed;
        let new = source().with_signed(soa(&source(), N), records).unwrap();
        assert_ne!(old.digest(), new.digest(), "{at}");
        assert_eq!(old.source_digest(), new.source_digest(), "{at}");
        assert_ne!(old, new, "{at}");
    }
    // The order in which the records came does not matter.
    let mut reversed = overlay(1);
    reversed.reverse();
    let same = source().with_signed(soa(&source(), N), reversed).unwrap();
    assert_eq!(same, old);
}

#[test]
fn each_record_that_is_none_of_a_signed_form_is_refused() {
    let soa_of = || soa(&source(), N);
    // Each set of records holds the key of `overlay`, so the refusal is the one of the case.
    let refusal = |records: Vec<Record<'static>>| {
        let records = [dnskey(7)].into_iter().chain(records).collect();
        source().with_signed(soa_of(), records).unwrap_err()
    };
    let mut mname = soa_of();
    let RData::Soa(fields) = &mut mname.rdata else {
        panic!("no SOA");
    };
    fields.mname = name("NS.example.test");
    let mut ttl = soa_of();
    ttl.ttl = Ttl::new(60).unwrap();
    for wrong in [mname, ttl, dnskey(1)] {
        let got = source().with_signed(wrong, Vec::new()).unwrap_err();
        assert_eq!(got, SignedError::Soa);
    }

    let address = record("www.example.test", RData::A([192, 0, 2, 1].into()));
    assert!(matches!(refusal(vec![address]), SignedError::Type { .. }));
    let mut chaos = dnskey(1);
    chaos.class = Class::CH;
    assert!(matches!(refusal(vec![chaos]), SignedError::Class { .. }));
    let mut long = dnskey(1);
    long.rdata = RData::Dnskey(Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![0; MAX_SIGNED_RECORD],
    ));
    assert!(matches!(refusal(vec![long]), SignedError::TooLong { .. }));
    for twice in [
        vec![dnskey(1), dnskey(1)],
        vec![overlay(1)[3].clone(), overlay(1)[3].clone()],
    ] {
        assert!(matches!(refusal(twice), SignedError::Twice { .. }));
    }
    let mut below = dnskey(1);
    below.name = name("www.example.test");
    for owner in [
        below,
        rrsig("none.example.test", RecordType::A, 1),
        rrsig("ns.sub.example.test", RecordType::A, 1),
    ] {
        assert!(matches!(refusal(vec![owner]), SignedError::Owner { .. }));
    }
    for covered in [
        rrsig("sub.example.test", RecordType::NS, 1),
        // The delegation names itself, so its owner holds glue too.
        rrsig("self.example.test", RecordType::A, 1),
        rrsig("self.example.test", RecordType::DS, 1),
        rrsig("www.example.test", RecordType::AAAA, 1),
        rrsig("www.example.test", RecordType::DNSKEY, 1),
        rrsig("example.test", RecordType::MX, 1),
    ] {
        assert!(matches!(
            refusal(vec![covered]),
            SignedError::Covered { .. }
        ));
    }

    for (body, expected) in [
        (
            "b IN ANAME other.test.\nwww IN ANAME other.test.\n",
            SignedError::Aname {
                name: name("b.example.test"),
            },
        ),
        (
            "www IN ZONEMD 5 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n",
            SignedError::Zonemd {
                name: name("www.example.test"),
            },
        ),
    ] {
        let zone = read(body);
        let soa = soa(&zone, N);
        assert_eq!(zone.with_signed(soa, Vec::new()).unwrap_err(), expected);
    }
    let stopped = source().with_stopped(Arc::from("behind"));
    let got = stopped.with_signed(soa_of(), Vec::new()).unwrap_err();
    assert_eq!(got, SignedError::Stopped);
}

#[test]
fn a_served_an_unloaded_and_a_copied_zone_take_no_signature() {
    let set = Zones::new(Vec::new(), Served::Upstream).unwrap();
    let served = set.covering(&name("localhost")).unwrap().clone();
    let unloaded = Zone::unloaded(id(), name("example.test"));
    let held = source();
    let records = held.holds().filter(|record| {
        record.name != name("sub.example.test") && record.name != name("self.example.test")
    });
    let copied = crate::copy::Copy::whole(id(), name("example.test"), records.cloned().collect())
        .unwrap()
        .into_zone();
    for (zone, expected) in [
        (served, SignedError::BuiltIn),
        (unloaded, SignedError::Unloaded),
        (copied, SignedError::Copied),
    ] {
        let got = zone.with_signed(soa(&held, N), overlay(1)).unwrap_err();
        assert_eq!(got, expected);
    }
}

#[test]
fn a_signed_form_holds_a_dnskey_set_of_one_lifetime() {
    let with = |records| source().with_signed(soa(&source(), N), records);
    let mut below = dnskey(1);
    below.name = name("www.example.test");
    for none in [
        Vec::new(),
        vec![rrsig("example.test", RecordType::SOA, 1)],
        vec![below],
    ] {
        assert_eq!(with(none).unwrap_err(), SignedError::NoKeys);
    }
    let mut other = dnskey(2);
    other.ttl = Ttl::new(60).unwrap();
    for two in [
        vec![dnskey(1), other.clone()],
        vec![other.clone(), dnskey(1)],
    ] {
        assert!(matches!(
            with(two).unwrap_err(),
            SignedError::Ttl {
                rtype: RecordType::DNSKEY,
                ..
            }
        ));
    }
    let mut second = dnskey(2);
    second.ttl = dnskey(1).ttl;
    let mut two = vec![dnskey(1), second];
    two.extend(signed_chain(&source(), 1, 1));
    assert!(with(two).is_ok());
}

#[test]
fn each_field_of_a_signature_fits_its_owner_and_the_set_that_it_covers() {
    let zone = || read(&format!("{}*.w IN A 192.0.2.90\n", body("192.0.2.80")));
    let with = |record| {
        let mut records = vec![dnskey(1), record];
        records.extend(signed_chain(&zone(), 1, 1));
        zone().with_signed(soa(&zone(), N), records)
    };
    for (owner, covered) in [
        ("example.test", RecordType::SOA),
        ("example.test", RecordType::NS),
        ("example.test", RecordType::DNSKEY),
        ("www.example.test", RecordType::A),
        ("sub.example.test", RecordType::DS),
        ("*.w.example.test", RecordType::A),
    ] {
        let fitting = || fields(owner, covered);
        // The NS set of the apex has the default TTL of the file.
        let good = signature(owner, covered, 1, &fitting());
        assert!(with(good).is_ok(), "{owner} {covered}");
        let refused = |fields: Fields| with(signature(owner, covered, 1, &fields)).unwrap_err();
        let mut wrong = fitting();
        wrong.ttl += 1;
        assert!(
            matches!(refused(wrong), SignedError::Ttl { .. }),
            "{owner} {covered}"
        );
        let mut wrong = fitting();
        wrong.original_ttl += 1;
        assert!(
            matches!(refused(wrong), SignedError::Ttl { .. }),
            "{owner} {covered}"
        );
        let mut wrong = fitting();
        wrong.signer = "test";
        assert!(
            matches!(refused(wrong), SignedError::Signer { .. }),
            "{owner} {covered}"
        );
        for labels in [fitting().labels - 1, fitting().labels + 1] {
            let mut wrong = fitting();
            wrong.labels = labels;
            assert!(
                matches!(refused(wrong), SignedError::Labels { .. }),
                "{owner} {covered}"
            );
        }
    }
    // A signature with no octets signs nothing.
    let mut empty = rrsig("www.example.test", RecordType::A, 1);
    if let RData::Rrsig(rrsig) = &mut empty.rdata {
        *rrsig = Rrsig::new(
            rrsig.type_covered(),
            rrsig.algorithm(),
            rrsig.labels(),
            rrsig.original_ttl(),
            rrsig.signature_expiration(),
            rrsig.signature_inception(),
            rrsig.key_tag(),
            rrsig.signer_name().clone(),
            Vec::new(),
        );
    }
    let refused = SignedError::EmptySignature {
        name: name("www.example.test"),
        covered: RecordType::A,
    };
    assert_eq!(with(empty).unwrap_err(), refused);
    // The signer is compared as a name, in any case.
    let mut shouted = fields("www.example.test", RecordType::A);
    shouted.signer = "EXAMPLE.test";
    assert!(with(signature("www.example.test", RecordType::A, 1, &shouted)).is_ok());
}

#[test]
fn a_record_of_the_size_limit_is_taken_and_one_octet_over_is_refused() {
    let of_length = |length: usize| {
        let key = |octets: usize| {
            let mut record = dnskey(1);
            record.rdata = RData::Dnskey(Dnskey::new(
                DnskeyFlags::new(257),
                Dnskey::PROTOCOL,
                Algorithm::ECDSAP256SHA256,
                vec![0; octets],
            ));
            record
        };
        let record = key(length - key(0).wire_len());
        assert_eq!(record.wire_len(), length);
        let mut records = vec![record];
        records.extend(signed_chain(&source(), 1, 1));
        source().with_signed(soa(&source(), N), records)
    };
    assert!(of_length(MAX_SIGNED_RECORD).is_ok());
    assert!(matches!(
        of_length(MAX_SIGNED_RECORD + 1).unwrap_err(),
        SignedError::TooLong { .. }
    ));
}

#[test]
fn the_count_of_a_signed_form_takes_the_source_and_its_records_turned_off() {
    let zone = read(&format!("{};off old IN A 192.0.2.99\n", body("192.0.2.80")));
    let count = zone.records() + 1 + overlay(1).len();
    assert_eq!(count, source().records() + 1 + overlay(1).len());
    let under = |limit| {
        zone.clone()
            .with_signed_under(soa(&zone, N), overlay(1), None, limit)
    };
    let signed = under(count).unwrap();
    let mut budget = Budget::default();
    budget.add(&signed).unwrap();
    assert_eq!(budget.records, count);
    assert_eq!(
        under(count - 1).unwrap_err(),
        SignedError::TooMany {
            records: count,
            limit: count - 1,
        }
    );
}

#[test]
fn a_stopped_zone_keeps_both_serials_and_no_record() {
    let stopped = sign(source(), N, 1).with_stopped(Arc::from("behind"));
    assert_eq!(stopped.soa().serial.value(), S);
    assert_eq!(stopped.served_soa().serial.value(), N);
    assert_eq!(stopped.held_soa().unwrap().serial.value(), N);
    assert_eq!(stopped.transfer_order().count(), 0);
    assert!(stopped.transferable().is_empty());
}

#[test]
fn a_difference_is_judged_by_the_served_serial_and_holds_the_signatures() {
    let old = sign(source(), N, 1);
    let new = sign(source(), N + 1, 2);
    let difference = old
        .difference(&new, crate::Owners::All, usize::MAX)
        .unwrap();
    assert_eq!(serial(difference.older()), N);
    assert_eq!(serial(difference.newer()), N + 1);
    let changed = |tag| {
        forms(&[
            rrsig("example.test", RecordType::SOA, tag),
            rrsig("ns.example.test", RecordType::A, tag),
        ])
    };
    assert_eq!(forms(difference.deleted()), changed(1));
    assert_eq!(forms(difference.added()), changed(2));
    // A served serial behind the serial of the source orders its versions all the same.
    let (two, three) = (sign(source(), 2, 1), sign(source(), 3, 2));
    assert!(
        two.difference(&three, crate::Owners::All, usize::MAX)
            .is_ok()
    );
}

/// The served records of `before` with `difference` applied to them.
fn applied(before: &Zone, difference: &Difference) -> Vec<Vec<u8>> {
    let mut held = before.transferable();
    for record in difference.deleted().iter().chain([difference.older()]) {
        let at = held.iter().position(|form| *form == wire_form(record));
        held.remove(at.expect("a deleted record that the zone served"));
    }
    held.extend(forms(difference.added()));
    held.push(wire_form(difference.newer()));
    held.sort();
    held
}

/// A journal command names `www` alone, and the signatures change at other owners: the overlay
/// comes, goes, or is renewed. The difference is the same whole one, asked for directly and at a
/// publish.
#[test]
fn a_difference_and_a_journal_publish_of_a_signed_zone_compare_every_owner() {
    let www = [name("www.example.test")];
    // Enough hosts that a difference of the signatures is smaller than the whole zone, or the
    // list of the publish starts empty at its bound.
    let padded = |serial, www| {
        let hosts: String = (0..60)
            .map(|host| format!("h{host:02} IN TXT \"{}\"\n", "x".repeat(250)))
            .collect();
        read_at(serial, 3_600, 300, &format!("{}{hosts}", body(www)))
    };
    let source = || padded(S, "192.0.2.80");
    let changed = |serial| padded(serial, "192.0.2.81");
    let renewed = || {
        let source = changed(S + 1);
        let mut records = overlay_of(&source, 2);
        records.push(rrsig("www.example.test", RecordType::A, 2));
        let soa = soa(&source, N + 1);
        source.with_signed(soa, records).unwrap()
    };
    for (case, before, after) in [
        ("renewed", sign(source(), N, 1), renewed()),
        // Unpadded: the signatures are more than the zone before, so a limit counted from that
        // zone and the named owners alone refuses the difference.
        ("first signed", read(&body("192.0.2.80")), {
            let source = read_at(S + 1, 3_600, 300, &body("192.0.2.81"));
            let soa = soa(&source, N + 1);
            let records = overlay_of(&source, 2);
            source.with_signed(soa, records).unwrap()
        }),
        ("signing ended", sign(source(), N, 1), changed(N + 1)),
    ] {
        let difference = before
            .difference(&after, crate::Owners::Of(&www), usize::MAX)
            .unwrap();
        assert_eq!(
            applied(&before, &difference),
            after.transferable(),
            "{case}"
        );

        let old = Zones::new(vec![before.clone()], Served::Upstream).unwrap();
        let publish = |set: &Zones, from: &Zones, owners: &[Name<'static>]| {
            set.with_published(
                from,
                &[Published {
                    id: &id(),
                    how: Publish::Journal { owners },
                }],
            )
            .unwrap()
            .zones
        };
        let old = publish(&old, &old, &[]);
        let new = Zones::new(vec![after.clone()], Served::Upstream).unwrap();
        let new = publish(&new, &old, &www);
        let live = new.at_apex(&name("example.test")).expect(case);
        let list = new.differences(live).expect(case);
        assert!(list.ends_at(live), "{case}");
        let run = list
            .since(Serial::new(before.served_soa().serial.value()))
            .expect(case);
        assert_eq!(run.len(), 1, "{case}");
        assert_eq!(applied(&before, &run[0]), after.transferable(), "{case}");
        let whole = crate::differences::whole_octets_of(live).unwrap();
        assert_eq!(list.whole_octets(), whole, "{case}");
    }
}

fn frame(zone: &Zone, to: u32, change: &Change) -> Transaction {
    let from = zone.soa().serial;
    Transaction::change(1, (from, Serial::new(to)), 0, [0; 16], change).unwrap()
}

fn www(zone: &Zone) -> Record<'static> {
    data(zone.look_up(&name("www.example.test"), RecordType::A))[0].clone()
}

fn noted(zone: &Zone, text: &str) -> Change {
    let notes = Notes::new(Some(RecordComment::new(text).unwrap()), None);
    Change::default()
        .with_notes(vec![Noted {
            record: www(zone),
            notes,
        }])
        .unwrap()
}

/// The frame of one drawn change of `zone`, and whether it changes what the source serves.
fn drawn(zone: &Zone, draw: u64, step: u32) -> (Transaction, bool) {
    let serial = zone.soa().serial.value();
    match draw % 4 {
        0 => {
            let time = Refreshed::new(1_700_000_000 + u64::from(step));
            let (change, _) = zone.time_change(vec![(www(zone), time)]).unwrap();
            (frame(zone, serial, &change), false)
        }
        1 => (
            frame(zone, serial, &noted(zone, &format!("step {step}"))),
            false,
        ),
        2 => (Transaction::freeze(1, zone.soa().serial, 0, [0; 16]), false),
        _ => {
            let added = record(
                &format!("h{step}.example.test"),
                RData::A([192, 0, 2, 9].into()),
            );
            let change = Change {
                removed: vec![soa(zone, serial)],
                added: vec![soa(zone, serial + 1), added],
                ..Change::default()
            };
            (frame(zone, serial + 1, &change), true)
        }
    }
}

#[test]
fn a_replay_keeps_the_signed_form_where_and_only_where_the_source_records_stay() {
    let mut zone = sign(source(), N, 1);
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut seen = [0u32; 4];
    for step in 0..200 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let (transaction, changes) = drawn(&zone, state, step);
        seen[usize::try_from(state % 4).unwrap()] += 1;
        let next = zone.replay(&transaction).unwrap();
        let folded = zone.replay_all([&transaction]).unwrap();
        assert_eq!(folded.signed(), next.signed(), "step {step}");
        if changes {
            assert_eq!(next.signed(), None, "step {step}");
            assert_eq!(next.served_soa(), next.soa());
            assert_eq!(next.digest(), next.source_digest());
            zone = sign(next, N + step, 1);
        } else {
            assert_eq!(next.signed(), zone.signed(), "step {step}");
            assert_eq!(next.source_digest(), zone.source_digest(), "step {step}");
            assert_eq!(next.digest(), zone.digest(), "step {step}");
            zone = next;
        }
    }
    assert!(seen.iter().all(|count| *count > 10), "{seen:?}");
}

#[test]
fn the_budget_and_the_footprint_count_the_overlay() {
    let (unsigned, signed) = (source(), sign(source(), N, 1));
    let spent = |zone: &Zone| {
        let mut budget = Budget::default();
        budget.add(zone).unwrap();
        budget.records
    };
    assert_eq!(spent(&signed), spent(&unsigned) + overlay(1).len());
    let held: usize = overlay(1).iter().map(Record::heap_bound).sum();
    assert!(signed.footprint() >= unsigned.footprint() + held);
}
