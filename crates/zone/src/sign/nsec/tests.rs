use std::cell::Cell;
use std::sync::Arc;

use dns_proto::{Algorithm, Serial};

use super::*;
use crate::digest::wire_form;
use crate::sign::tests::{
    FREE, NOW, TestKey, at, changed, check, first, made, name, next, read, rules, same,
};
use crate::sign::{Draft, Reuse, takes_signature};
use crate::signed_file::{Base, Change, Denial, Encoded, Made, Policy, SignedFile};
use crate::{Found, SignedError, ZoneId};

const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn zone(apex: &str, text: &str) -> Arc<Zone> {
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, name(apex), text).unwrap())
}

/// The chain as lines: the owner, the next name and the types.
fn lines(source: &Zone) -> Vec<String> {
    let chain = chain(source, &FREE).unwrap();
    for (key, record) in &chain {
        assert_eq!(*key, key_of(&record.name));
        assert_eq!(record.class, Class::IN);
    }
    let line = |record: &Record<'_>| format!("{} {}", record.name, record.rdata);
    chain.iter().map(|(_, record)| line(record)).collect()
}

/// The records of RFC 4035 appendix A but those that a signer makes, and the NSEC records of that
/// zone. `w.example` and `y.w.example` are empty non-terminals.
#[test]
fn the_zone_of_rfc_4035_gets_the_chain_of_the_rfc() {
    let source = zone(
        "example",
        "$ORIGIN example.\n$TTL 3600\n\
         @ IN SOA ns1 bugs.x.w 1081539377 3600 300 3600000 3600\n\
         @ IN NS ns1\n@ IN NS ns2\n@ IN MX 1 xx\n\
         a IN NS ns1.a\na IN NS ns2.a\n\
         a IN DS 57855 5 1 B6DCD485719ADCA18E5F3D48A2331627FDD3636B\n\
         ns1.a IN A 192.0.2.5\nns2.a IN A 192.0.2.6\n\
         ai IN A 192.0.2.9\nai IN HINFO \"KLH\" \"ITS\"\nai IN AAAA 2001:db8::f00:baa9\n\
         b IN NS ns1.b\nb IN NS ns2.b\nns1.b IN A 192.0.2.7\nns2.b IN A 192.0.2.8\n\
         ns1 IN A 192.0.2.1\nns2 IN A 192.0.2.2\n\
         *.w IN MX 1 ai\nx.w IN MX 1 xx\nx.y.w IN MX 1 xx\n\
         xx IN A 192.0.2.10\nxx IN HINFO \"KLH\" \"TOPS\"\nxx IN AAAA 2001:db8::f00:baaa\n",
    );
    assert_eq!(
        lines(&source),
        [
            "example. a.example. NS SOA MX RRSIG NSEC DNSKEY",
            "a.example. ai.example. NS DS RRSIG NSEC",
            "ai.example. b.example. A HINFO AAAA RRSIG NSEC",
            "b.example. ns1.example. NS RRSIG NSEC",
            "ns1.example. ns2.example. A RRSIG NSEC",
            "ns2.example. *.w.example. A RRSIG NSEC",
            "*.w.example. x.w.example. MX RRSIG NSEC",
            "x.w.example. x.y.w.example. MX RRSIG NSEC",
            "x.y.w.example. xx.example. MX RRSIG NSEC",
            "xx.example. example. A HINFO AAAA RRSIG NSEC",
        ]
    );
}

/// `sub` and `bare` have glue below them, `self` is its own server, and `ns.sub` serves `bare` too.
fn cuts() -> String {
    format!(
        "sub IN NS ns.sub\nsub IN DS 1 13 2 {DIGEST}\nns.sub IN A 192.0.2.2\n\
         bare IN NS ns.bare\nbare IN NS ns.sub\nns.bare IN A 192.0.2.5\n\
         self IN NS self\nself IN A 192.0.2.3\n"
    )
}

#[test]
fn a_cut_a_wildcard_a_dname_and_a_name_turned_off_are_told_apart() {
    let source = read(
        5,
        &format!(
            "{}*.wild IN TXT \"a\"\ntree IN DNAME example.net.\na.b.empty IN AAAA 2001:db8::1\n\
             ;off gone IN A 192.0.2.9\n;off half IN A 192.0.2.9\nx.half IN A 192.0.2.9\n\
             ;off y.wild IN A 192.0.2.9\n",
            cuts()
        ),
    );
    assert_eq!(
        lines(&source),
        [
            "example.test. bare.example.test. NS SOA RRSIG NSEC DNSKEY",
            "bare.example.test. a.b.empty.example.test. NS RRSIG NSEC",
            "a.b.empty.example.test. x.half.example.test. AAAA RRSIG NSEC",
            "x.half.example.test. ns.example.test. A RRSIG NSEC",
            "ns.example.test. self.example.test. A RRSIG NSEC",
            "self.example.test. sub.example.test. NS RRSIG NSEC",
            "sub.example.test. tree.example.test. NS DS RRSIG NSEC",
            "tree.example.test. *.wild.example.test. DNAME RRSIG NSEC",
            "*.wild.example.test. example.test. TXT RRSIG NSEC",
        ]
    );
    // A name turned off is one that no line wrote: not there, empty, or under the wildcard.
    let asked = |owner: &str| source.look_up(&name(owner), RecordType::TXT);
    assert!(matches!(asked("gone.example.test"), Found::Missing));
    assert!(matches!(asked("half.example.test"), Found::NoData));
    assert!(matches!(asked("y.wild.example.test"), Found::Made(_)));
}

/// The names of RFC 4034 section 6.1, whose apex is `example`.
#[test]
fn the_order_is_the_canonical_one() {
    let source = zone(
        "example",
        "$ORIGIN example.\n$TTL 300\n@ IN SOA ns.example.net. a 1 2 3 4 5\n@ IN NS ns.example.net.\n\
         \\200.z IN A 192.0.2.1\n*.z IN A 192.0.2.1\n\\001.z IN A 192.0.2.1\nzABC.a.EXAMPLE. IN A 192.0.2.1\n\
         Z IN A 192.0.2.1\na IN A 192.0.2.1\nyljkjljk.a IN A 192.0.2.1\nZ.a IN A 192.0.2.1\n",
    );
    let chain = chain(&source, &FREE).unwrap();
    let owners: Vec<&[u8]> = chain.iter().map(|(key, _)| key.as_slice()).collect();
    assert_eq!(
        owners,
        [
            &b"\x07example"[..],
            b"\x01a\x07example",
            b"\x08yljkjljk\x01a\x07example",
            b"\x01z\x01a\x07example",
            b"\x04zabc\x01a\x07example",
            b"\x01z\x07example",
            b"\x01\x01\x01z\x07example",
            b"\x01*\x01z\x07example",
            b"\x01\xc8\x01z\x07example",
        ]
    );
}

/// The zone of the apex alone, with a server outside it.
fn apex_alone() -> Arc<Zone> {
    zone(
        "example.test",
        "$TTL 300\n@ IN SOA ns.example.net. a 5 3600 600 604800 300\n@ IN NS ns.example.net.\n",
    )
}

#[test]
fn the_apex_alone_names_itself() {
    let source = apex_alone();
    assert_eq!(
        lines(&source),
        ["example.test. example.test. NS SOA RRSIG NSEC DNSKEY"]
    );
    let keys = [TestKey::csk(1)];
    check(&first(&source, &keys, 6), &keys, NOW);
}

#[test]
fn the_lifetime_is_the_smaller_of_the_soa_ttl_and_the_minimum() {
    let keys = [TestKey::csk(1)];
    for (ttl, minimum, expected) in [
        (3_600, 60, 60),
        (60, 3_600, 60),
        (300, 300, 300),
        (3_600, 0, 0),
    ] {
        let source = zone(
            "example.test",
            &format!(
                "$TTL 900\n@ {ttl} IN SOA ns a 5 3600 600 604800 {minimum}\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\nsub IN NS ns\n"
            ),
        );
        let signed = first(&source, &keys, 6);
        check(&signed, &keys, NOW);
        let of_chain = |record: &&Record<'static>| match &record.rdata {
            RData::Nsec(_) => true,
            RData::Rrsig(rrsig) => rrsig.type_covered() == RecordType::NSEC,
            _ => false,
        };
        let records: Vec<_> = signed.served_records().filter(of_chain).collect();
        assert_eq!(records.len(), 6);
        for record in records {
            assert_eq!(record.ttl.seconds(), expected, "{ttl} {minimum}");
        }
        assert_eq!(signed.negative_soa().ttl.seconds(), expected);
    }
}

/// The served octets change with the spelling, so the version does, but no NSEC record.
#[test]
fn another_spelling_of_a_name_keeps_each_nsec_record_and_its_signature() {
    let keys = [TestKey::csk(1)];
    let source = |host: &str, cut: &str| {
        read(
            5,
            &format!("{host} IN A 192.0.2.7\nHOST IN TXT \"a\"\n{cut} IN NS ns.example.net.\n"),
        )
    };
    let (one, other) = (source("host", "sub"), source("Host", "SUB"));
    let forms = |source: &Zone| -> Vec<Vec<u8>> {
        let chain = chain(source, &FREE).unwrap();
        chain.iter().map(|(_, record)| wire_form(record)).collect()
    };
    assert_eq!(forms(&one), forms(&other));
    let served = first(&one, &keys, 5);
    same(next(&one, &served, &keys, NOW));
    let version = changed(next(&other, &served, &keys, NOW))
        .finish(Serial::new(6), &keys, &FREE)
        .unwrap();
    let of_chain = |zone: &Zone| -> Vec<Vec<u8>> {
        let mut forms: Vec<Vec<u8>> = zone
            .served_records()
            .filter(|record| match &record.rdata {
                RData::Rrsig(rrsig) => rrsig.type_covered() == RecordType::NSEC,
                _ => record.record_type() == RecordType::NSEC,
            })
            .map(wire_form)
            .collect();
        forms.sort();
        forms
    };
    assert_eq!(of_chain(&served), of_chain(version.zone()));
}

/// The chain has small letters whatever the source has, so the version signs, passes its gate and
/// comes back from its file, and the next run changes nothing.
#[test]
fn a_zone_with_capitals_signs_loads_and_stays() {
    let source = zone(
        "Example.TEST",
        "$TTL 300\n@ IN SOA ns a 5 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
         WWW IN A 192.0.2.80\nSub IN NS ns\n",
    );
    assert_eq!(source.apex().wire(), name("Example.TEST").wire());
    assert_eq!(
        lines(&source),
        [
            "example.test. ns.example.test. NS SOA RRSIG NSEC DNSKEY",
            "ns.example.test. sub.example.test. A RRSIG NSEC",
            "sub.example.test. www.example.test. NS RRSIG NSEC",
            "www.example.test. example.test. A RRSIG NSEC",
        ]
    );
    let keys = [TestKey::csk(1)];
    let signed = first(&source, &keys, 6);
    check(&signed, &keys, NOW);
    let made = Made {
        key: [3; 32],
        policy: Policy {
            algorithm: Algorithm::ECDSAP256SHA256,
            split_keys: false,
            denial: Denial::Nsec,
            signature_days: 30,
        },
        base: Base::NoRow,
        change: Change::Renewal,
    };
    let mut file = Vec::new();
    let encoded = Encoded::of(&signed).unwrap();
    encoded.write_to(&made, &mut file).unwrap();
    let read = SignedFile::read_from(source.apex(), file.len() as u64, &mut &file[..]).unwrap();
    let back = Arc::new(read.onto(Zone::clone(&source)).unwrap());
    assert_eq!(back.digest(), signed.digest());
    same(next(&source, &back, &keys, NOW));
}

/// What one change of a source signs again, with one key and signatures that can all stay.
#[test]
fn a_change_signs_its_set_and_the_records_of_the_chain_that_name_it() {
    let body = |more: &str| format!("a IN A 192.0.2.80\nm IN A 192.0.2.81\n{}{more}", cuts());
    let signed = |from: &Arc<Zone>, to: &Arc<Zone>| {
        let keys = [TestKey::csk(1)];
        let served = first(from, &keys, 5);
        let version = changed(next(to, &served, &keys, NOW))
            .finish(Serial::new(6), &keys, &FREE)
            .unwrap();
        check(version.zone(), &keys, NOW);
        version.work().signatures
    };
    let plain = read(5, &body(""));
    let with = |more: &str| read(6, &body(more));
    let ds = format!("bare IN DS 1 13 2 {DIGEST}\n");
    for (what, more, expected) in [
        ("a new name", "b IN A 192.0.2.82\n", 4),
        (
            "a new name above an empty one",
            "x.y.b IN A 192.0.2.82\n",
            4,
        ),
        ("a new type", "m IN TXT \"a\"\n", 3),
        ("new data of an old type", "m IN A 192.0.2.82\n", 2),
        ("a new cut", "b IN NS ns.example.net.\n", 3),
        ("the first DS", ds.as_str(), 3),
        ("glue", "ns.sub IN A 192.0.2.99\n", 1),
    ] {
        assert_eq!(signed(&plain, &with(more)), expected, "{what}");
    }
    assert_eq!(
        signed(&with("b IN A 192.0.2.82\n"), &plain),
        2,
        "a name goes"
    );
    // The apex, `ns`, `a`, `m` and three cuts, and the SOA.
    let text = |minimum: u32| {
        zone(
            "example.test",
            &format!(
                "$TTL 300\n@ IN SOA ns a 5 3600 600 604800 {minimum}\n@ IN NS ns\nns IN A 192.0.2.1\n{}",
                body("")
            ),
        )
    };
    assert_eq!(signed(&text(300), &text(60)), 7 + 1, "the minimum");
}

/// Each record of the source counts for the longest TTL: the SOA, the NS and the DS of a cut, the glue
/// below it, and any other one.
/// Break: the rule asks the records with a signature alone.
#[test]
fn each_record_of_the_source_keeps_the_longest_ttl() {
    let source = |ttl: [u32; 5]| {
        let [soa, ns, ds, glue, plain] = ttl;
        let digest = "00".repeat(32);
        zone(
            "example.test",
            &format!(
                "$TTL 300\n@ {soa} IN SOA ns a 5 3600 600 604800 60\n@ IN NS ns\nns IN A 192.0.2.1\n\
                 sub {ns} IN NS ns.sub\nsub {ds} IN DS 1 13 2 {digest}\n\
                 ns.sub {glue} IN A 192.0.2.2\nwww {plain} IN A 192.0.2.3\n"
            ),
        )
    };
    const LONG: u32 = 345_600;
    for denial in [Denial::Nsec, Denial::Nsec3] {
        assert_eq!(takes_signature(&source([LONG; 5]), denial), Ok(()));
        for at in 0..5 {
            let mut ttl = [300; 5];
            ttl[at] = LONG + 1;
            let refused = takes_signature(&source(ttl), denial);
            assert!(
                matches!(refused, Err(DraftError::LongTtl { .. })),
                "{at}: {refused:?}"
            );
        }
    }
}

#[test]
fn an_empty_wildcard_is_refused_by_name_before_a_signature() {
    let refused = |body: &str| takes_signature(&read(5, body), Denial::Nsec);
    let wildcard = |owner: &str| {
        let name = name(owner);
        Err(DraftError::Signed(SignedError::EmptyWildcard { name }))
    };
    assert_eq!(
        refused("x.*.b IN A 192.0.2.1\nx.*.a IN A 192.0.2.1\n"),
        wildcard("*.a.example.test")
    );
    assert_eq!(refused("x.* IN NS ns\n"), wildcard("*.example.test"));
    for body in [
        "x.*.a IN A 192.0.2.1\n*.a IN TXT \"a\"\n",
        "x.**.a IN A 192.0.2.1\n",
        // It is below a cut, so it is glue.
        "sub IN NS x.*.sub\nx.*.sub IN A 192.0.2.1\n",
    ] {
        assert_eq!(refused(body), Ok(()), "{body}");
    }
    let keys = [TestKey::csk(1)];
    let source = read(5, "x.*.a IN A 192.0.2.1\n");
    let run = Draft::of(source, Reuse::Nothing, rules(30), &keys, at(NOW), &FREE);
    assert_eq!(run.unwrap_err(), wildcard("*.a.example.test").unwrap_err());
    assert_eq!(made(&keys), 0);
}

/// Asked here and not through a run, whose later questions would hide a builder that never asks.
#[test]
fn the_builder_asks_whether_to_stop() {
    // Each of the two loops asks before its first name and before name 4,096.
    let mut text = String::new();
    for host in 0..STRIDE {
        text += &format!("h{host} IN A 192.0.2.80\n");
    }
    let source = read(5, &text);
    for last in 1..=4 {
        let asked = Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() == last
        };
        let limit = Limit {
            stop: &stop,
            ..FREE
        };
        let stopped = DraftError::Stopped(Work::default());
        assert_eq!(chain(&source, &limit).unwrap_err(), stopped, "{last}");
        assert_eq!(asked.get(), last);
    }
}

/// The records that the signed form of a zone adds to its source.
fn overlay(zone: &Zone) -> Vec<Record<'static>> {
    zone.signed()
        .unwrap()
        .owners
        .values()
        .flatten()
        .cloned()
        .collect()
}

fn covers(record: &Record<'_>, rtype: RecordType) -> bool {
    matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == rtype)
}

/// `record` with another next name or other types, where it is the NSEC record at `owner`.
fn alter(records: &mut [Record<'static>], owner: &str, change: impl FnOnce(&mut Nsec<'static>)) {
    let found = records
        .iter_mut()
        .filter(|record| record.name == name(owner))
        .find_map(|record| match &mut record.rdata {
            RData::Nsec(nsec) => Some(nsec),
            _ => None,
        });
    change(found.unwrap());
}

#[test]
fn the_gate_takes_one_whole_chain_that_fits_the_source_and_no_other() {
    let keys = [TestKey::csk(1)];
    let source = read(5, &format!("www IN A 192.0.2.80\n{}", cuts()));
    let signed = first(&source, &keys, 5);
    let judge = |change: &dyn Fn(&mut Vec<Record<'static>>)| {
        let mut records = overlay(&signed);
        change(&mut records);
        let soa = signed.soa_record().unwrap().clone();
        Zone::clone(&source).with_signed(soa, records).map(|_| ())
    };
    let chain = |owner: &str| {
        let name = name(owner);
        Err(SignedError::Chain { name })
    };
    let types = |owner: &str| {
        let name = name(owner);
        Err(SignedError::ChainTypes { name })
    };
    let is_nsec = |record: &Record<'_>| record.record_type() == RecordType::NSEC;
    let at = |record: &Record<'_>, owner: &str| record.name == name(owner);
    let to = |records: &mut Vec<Record<'static>>, owner: &str, next: &str| {
        alter(records, owner, |nsec| nsec.next_domain_name = name(next));
    };
    // In order: the apex, `bare`, `ns`, `self`, `sub` and `www`.
    assert_eq!(judge(&|_| {}), Ok(()));
    let (bare, ns, own) = ("bare.example.test", "ns.example.test", "self.example.test");
    let apex = "example.test";
    let (sub, www) = ("sub.example.test", "www.example.test");

    // A record goes, with its signature and without it, and one comes twice.
    assert_eq!(
        judge(&|records| records.retain(|record| {
            !(at(record, ns) && (is_nsec(record) || covers(record, RecordType::NSEC)))
        })),
        chain(ns)
    );
    assert_eq!(
        judge(&|records| records.retain(|record| !(at(record, ns) && is_nsec(record)))),
        chain(ns)
    );
    assert_eq!(
        judge(&|records| {
            let mut second = records
                .iter()
                .find(|record| at(record, ns) && is_nsec(record))
                .unwrap()
                .clone();
            if let RData::Nsec(nsec) = &mut second.rdata {
                nsec.next_domain_name = name(www);
            }
            records.push(second);
        }),
        chain(ns)
    );
    // Each record and signature stays. The walk leaves one out, closes early, goes back, stands
    // still, and leaves the zone.
    assert_eq!(judge(&|records| to(records, bare, own)), chain(www));
    assert_eq!(judge(&|records| to(records, ns, "example.test")), chain(ns));
    assert_eq!(judge(&|records| to(records, own, bare)), chain(own));
    assert_eq!(judge(&|records| to(records, own, own)), chain(own));
    let outside = "t.example.test";
    assert_eq!(judge(&|records| to(records, sub, outside)), chain(outside));
    // Each name comes once and the walk closes, but not in canonical order.
    assert_eq!(
        judge(&|records| {
            to(records, apex, ns);
            to(records, ns, bare);
            to(records, bare, own);
        }),
        chain(ns)
    );
    // The apex names itself though there are other names.
    assert_eq!(judge(&|records| to(records, apex, apex)), chain(apex));

    // A type goes, and one comes that glue has, or that nothing has.
    use RecordType as T;
    let to_types = |records: &mut Vec<Record<'static>>, owner: &str, types: &[T]| {
        alter(records, owner, |nsec| {
            nsec.type_bit_maps = TypeBitmap::from_types(types);
        });
    };
    for (owner, list) in [
        (sub, &[T::NS, T::RRSIG, T::NSEC][..]),
        (bare, &[T::NS, T::NSEC]),
        (own, &[T::NS, T::A, T::RRSIG, T::NSEC]),
        (www, &[T::A, T::TXT, T::RRSIG, T::NSEC]),
        (www, &[T::RRSIG, T::NSEC]),
        (www, &[]),
        (apex, &[T::NS, T::SOA, T::RRSIG, T::NSEC]),
    ] {
        assert_eq!(
            judge(&|records| to_types(records, owner, list)),
            types(owner),
            "{owner} {list:?}"
        );
    }

    // No signature, also where others stand at the name.
    for owner in [apex, sub, bare, www] {
        let name = name(owner);
        assert_eq!(
            judge(&|records| records
                .retain(|record| { !(at(record, owner) && covers(record, RecordType::NSEC)) })),
            Err(SignedError::ChainUnsigned { name })
        );
    }
    // Signatures over a chain that is not there.
    assert!(matches!(
        judge(&|records| records.retain(|record| !is_nsec(record))),
        Err(SignedError::Covered {
            covered: RecordType::NSEC,
            ..
        })
    ));

    // An owner that needs no record, and another lifetime of the record and of the signature.
    for owner in ["ns.sub.example.test", "gone.example.test"] {
        let name = name(owner);
        let rtype = RecordType::NSEC;
        assert_eq!(
            judge(&|records| {
                let mut more = records
                    .iter()
                    .find(|record| is_nsec(record))
                    .unwrap()
                    .clone();
                more.name = name.clone();
                records.push(more);
            }),
            Err(SignedError::Owner {
                name: name.clone(),
                rtype
            })
        );
    }
    let ttl = |of: &dyn Fn(&Record<'static>) -> bool| {
        judge(&|records| {
            let found = records
                .iter_mut()
                .find(|record| at(record, own) && of(record));
            found.unwrap().ttl = dns_proto::Ttl::new(299).unwrap();
        })
    };
    let failed = |rtype| {
        let name = name(own);
        Err(SignedError::Ttl { name, rtype })
    };
    assert_eq!(ttl(&|record| is_nsec(record)), failed(RecordType::NSEC));
    assert_eq!(
        ttl(&|record| covers(record, RecordType::NSEC)),
        failed(RecordType::RRSIG)
    );
}

/// The signer makes no such chain, so it is written by hand: the gate says no by itself.
#[test]
fn the_gate_refuses_a_chain_over_an_empty_wildcard() {
    let keys = [TestKey::csk(1)];
    // The two sources have the same owners and types, but for the wildcard.
    let body = |owner: &str| read(5, &format!("{owner} IN A 192.0.2.80\n"));
    let signed = first(&body("x.y"), &keys, 5);
    let source = body("x.*");
    let soa = signed.soa_record().unwrap().clone();
    let mut records = overlay(&signed);
    for record in &mut records {
        if record.name == name("x.y.example.test") {
            record.name = name("x.*.example.test");
        }
    }
    // In canonical order `x.*` comes before `ns`.
    for (owner, next) in [
        ("example.test", "x.*.example.test"),
        ("x.*.example.test", "ns.example.test"),
        ("ns.example.test", "example.test"),
    ] {
        alter(&mut records, owner, |nsec| {
            nsec.next_domain_name = name(next);
        });
    }
    let attach = |records| Zone::clone(&source).with_signed(soa.clone(), records);
    let refused = SignedError::EmptyWildcard {
        name: name("*.example.test"),
    };
    assert_eq!(attach(records.clone()).unwrap_err(), refused);
    records.retain(|record| {
        record.record_type() != RecordType::NSEC && !covers(record, RecordType::NSEC)
    });
    assert_eq!(attach(records).unwrap_err(), SignedError::NoChain);
}
