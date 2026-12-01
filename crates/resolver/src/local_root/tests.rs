use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use dns_proto::{
    Algorithm, DigestType, Dnskey, Ds, Nsec, Rrsig, Soa, Ttl, TypeBitmap, UnknownRdata, Zonemd,
};

use super::*;

/// A time of a signature, well inside the circle of serial order.
const BASE: u32 = 1_800_000_000;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(86_400).unwrap(), rdata)
}

fn soa(serial: u32) -> Record<'static> {
    record(
        ".",
        RData::Soa(Soa {
            mname: name("a.root-servers.net"),
            rname: name("nstld.verisign-grs.com"),
            serial: Serial::new(serial),
            refresh: 1_800,
            retry: 900,
            expire: 604_800,
            minimum: 86_400,
        }),
    )
}

fn ns(owner: &str, target: &str) -> Record<'static> {
    record(owner, RData::Ns(name(target)))
}

fn a(owner: &str, address: [u8; 4]) -> Record<'static> {
    record(owner, RData::A(Ipv4Addr::from(address)))
}

fn aaaa(owner: &str, address: &str) -> Record<'static> {
    record(owner, RData::Aaaa(address.parse::<Ipv6Addr>().unwrap()))
}

fn txt(owner: &str) -> Record<'static> {
    let text = dns_proto::TxtData::new(b"\x01x").unwrap().into_owned();
    record(owner, RData::Txt(text))
}

fn dnskey() -> Record<'static> {
    let key = Dnskey::from_text("257 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
    record(".", RData::Dnskey(key))
}

fn ds(owner: &str) -> Record<'static> {
    let ds = Ds::new(20326, Algorithm::ED25519, DigestType::SHA256, vec![7; 32]);
    record(owner, RData::Ds(ds))
}

fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    record(
        owner,
        RData::Nsec(Nsec {
            next_domain_name: name(next),
            type_bit_maps: TypeBitmap::from_types(types),
        }),
    )
}

/// A ZONEMD record of SHA-384 (scheme 1, algorithm 1) at the serial of the root.
fn zonemd() -> Record<'static> {
    let zonemd = Zonemd::new(Serial::new(2_026_113_000), 1, 1, vec![9; 48]);
    record(".", RData::Zonemd(zonemd))
}

/// An RRSIG at `owner` over its set of `covered`, which ends at `expiration`.
fn rrsig(owner: &str, covered: RecordType, expiration: u32) -> Record<'static> {
    let labels = u8::try_from(name(owner).label_count()).unwrap();
    let rrsig = Rrsig::new(
        covered,
        Algorithm::ED25519,
        labels,
        86_400,
        expiration,
        BASE - 1_000_000,
        20326,
        Name::root(),
        vec![1; 64],
    );
    record(owner, RData::Rrsig(rrsig))
}

/// A root of the shape: an apex with SOA, NS, DNSKEY, NSEC and ZONEMD, all signed. A cut `com.`
/// with a DS set, its server `ns1.com.`, and an address `zz.com.` that no NS set names. A cut
/// `net.` with no DS set, under which the two root servers have their addresses.
fn root() -> Vec<Record<'static>> {
    vec![
        soa(2_026_113_000),
        ns(".", "a.root-servers.net"),
        ns(".", "b.root-servers.net"),
        dnskey(),
        nsec(
            ".",
            "com",
            &[
                RecordType::NS,
                RecordType::SOA,
                RecordType::RRSIG,
                RecordType::NSEC,
                RecordType::DNSKEY,
                RecordType::ZONEMD,
            ],
        ),
        zonemd(),
        rrsig(".", RecordType::SOA, BASE + 2_000),
        rrsig(".", RecordType::NS, BASE + 1_000),
        rrsig(".", RecordType::DNSKEY, BASE + 1_500),
        rrsig(".", RecordType::NSEC, BASE + 900),
        rrsig(".", RecordType::ZONEMD, BASE + 1_000),
        ns("com", "ns1.com"),
        ds("com"),
        nsec(
            "com",
            "net",
            &[
                RecordType::NS,
                RecordType::DS,
                RecordType::RRSIG,
                RecordType::NSEC,
            ],
        ),
        rrsig("com", RecordType::DS, BASE + 800),
        rrsig("com", RecordType::NSEC, BASE + 800),
        a("ns1.com", [192, 0, 2, 1]),
        aaaa("zz.com", "2001:db8::1"),
        ns("net", "a.root-servers.net"),
        nsec(
            "net",
            ".",
            &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
        ),
        rrsig("net", RecordType::NSEC, BASE + 800),
        a("a.root-servers.net", [198, 41, 0, 4]),
        aaaa("a.root-servers.net", "2001:503:ba3e::2:30"),
        a("b.root-servers.net", [170, 247, 170, 2]),
    ]
}

fn build(records: &[Record<'static>]) -> Result<RootIndex, RootShapeError> {
    RootIndex::build(records)
}

/// The root with `extra` added.
fn with(extra: Record<'static>) -> Vec<Record<'static>> {
    let mut records = root();
    records.push(extra);
    records
}

/// The root less each record of `rtype` at `owner`, and less each RRSIG there that covers
/// `rtype`.
fn without(owner: &str, rtype: RecordType) -> Vec<Record<'static>> {
    root()
        .into_iter()
        .filter(|record| {
            let covers = match &record.rdata {
                RData::Rrsig(rrsig) => rrsig.type_covered() == rtype,
                _ => record.record_type() == rtype,
            };
            record.name != name(owner) || !covers
        })
        .collect()
}

/// The root less the RRSIG records at `owner` that cover `covered`.
fn unsigned(owner: &str, covered: RecordType) -> Vec<Record<'static>> {
    root()
        .into_iter()
        .filter(|record| !(record.name == name(owner) && super::covered(record) == Some(covered)))
        .collect()
}

/// The root with the RRSIG records over its apex SOA set and DNSKEY set replaced by ones that end
/// at `soa` and at `dnskey`.
fn resigned(soa: &[u32], dnskey: &[u32]) -> Vec<Record<'static>> {
    let mut records: Vec<Record<'static>> = root()
        .into_iter()
        .filter(|record| {
            let covers = super::covered(record);
            !(record.name.is_root()
                && (covers == Some(RecordType::SOA) || covers == Some(RecordType::DNSKEY)))
        })
        .collect();
    records.extend(soa.iter().map(|&end| rrsig(".", RecordType::SOA, end)));
    records.extend(
        dnskey
            .iter()
            .map(|&end| rrsig(".", RecordType::DNSKEY, end)),
    );
    records
}

/// The owner and the next name of an NSEC set.
fn nsec_of(set: &RecordSet) -> (String, String) {
    match set.rdata() {
        [RData::Nsec(nsec)] => (set.name().to_string(), nsec.next_domain_name.to_string()),
        other => panic!("not one NSEC: {other:?}"),
    }
}

#[test]
fn a_root_of_its_shape_builds_with_its_apex_sets() {
    let index = build(&root()).unwrap();

    assert_eq!(index.serial(), Serial::new(2_026_113_000));
    let sets = index.apex_sets();
    assert_eq!(sets.apex, &Name::root());
    assert_eq!(sets.soa.rtype(), RecordType::SOA);
    assert_eq!(sets.soa.count(), 1);
    assert_eq!(sets.soa.signatures().len(), 1);
    assert_eq!(sets.soa.signatures()[0].type_covered(), RecordType::SOA);
    let dnskey = sets.dnskey.unwrap();
    assert_eq!(dnskey.rtype(), RecordType::DNSKEY);
    assert_eq!(dnskey.signatures().len(), 1);
    assert_eq!(dnskey.signatures()[0].signature_expiration(), BASE + 1_500);
    let zonemd = sets.zonemd.unwrap();
    assert_eq!(zonemd.rtype(), RecordType::ZONEMD);
    assert_eq!(zonemd.signatures()[0].type_covered(), RecordType::ZONEMD);
    let nsec = sets.nsec.unwrap();
    assert_eq!(nsec_of(&nsec), (".".to_string(), "com.".to_string()));
    assert_eq!(nsec.signatures().len(), 1);
}

/// A copy with no ZONEMD and no NSEC at its apex still builds: those two belong to the
/// verification, which refuses such a copy with its own words.
#[test]
fn the_apex_sets_of_a_root_with_no_zonemd_and_no_nsec_are_absent() {
    let records: Vec<Record<'static>> = root()
        .into_iter()
        .filter(|record| {
            let rtype = match &record.rdata {
                RData::Rrsig(rrsig) => rrsig.type_covered(),
                _ => record.record_type(),
            };
            !(record.name.is_root() && (rtype == RecordType::ZONEMD || rtype == RecordType::NSEC))
        })
        .collect();
    let index = build(&records).unwrap();

    let sets = index.apex_sets();
    assert_eq!(sets.zonemd, None);
    assert_eq!(sets.nsec, None);
}

#[test]
fn the_root_delegation_holds_the_apex_ns_set_and_the_addresses_of_its_servers() {
    let index = build(&root()).unwrap();
    let at = Instant::now();

    let delegation = index.root_delegation(at).unwrap();

    assert!(delegation.apex().is_root());
    assert_eq!(delegation.servers().source(), Source::Answer);
    assert_eq!(
        delegation.servers().expires_at(),
        at + Duration::from_secs(86_400)
    );
    let servers: Vec<String> = delegation.server_names().map(Name::to_string).collect();
    assert_eq!(servers, ["a.root-servers.net.", "b.root-servers.net."]);
    let addresses: Vec<(String, RecordType, Source)> = delegation
        .addresses()
        .iter()
        .map(|known| {
            let set = known.value();
            (set.name().to_string(), set.rtype(), known.source())
        })
        .collect();
    assert_eq!(
        addresses,
        [
            (
                "a.root-servers.net.".to_string(),
                RecordType::A,
                Source::Additional
            ),
            (
                "a.root-servers.net.".to_string(),
                RecordType::AAAA,
                Source::Additional
            ),
            (
                "b.root-servers.net.".to_string(),
                RecordType::A,
                Source::Additional
            ),
        ]
    );
    assert_eq!(
        delegation.addresses()[2].value().rdata(),
        [RData::A(Ipv4Addr::new(170, 247, 170, 2))]
    );
}

/// Each refusal of the shape, beside the root that builds, with its words.
#[test]
fn each_refusal_of_the_shape_names_its_record_and_its_rule() {
    assert!(build(&root()).is_ok(), "the control builds");
    let misplaced = |owner: &str, rtype, why| RootShapeError::Misplaced {
        name: name(owner),
        rtype,
        why,
    };
    let mut chaos = txt("com");
    chaos.class = Class::CH;
    // Each end is before the next by serial order, and the last before the first.
    let cyclic = resigned(&[0, 1_500_000_000], &[3_000_000_000]);
    let half = with(rrsig(".", RecordType::SOA, BASE + 1_500 + (1 << 31)));
    let other_type = RecordType::new(200);
    let cases: Vec<(Vec<Record<'static>>, RootShapeError, &str)> = vec![
        (
            with(chaos),
            RootShapeError::Class {
                name: name("com"),
                rtype: RecordType::TXT,
                class: Class::CH,
            },
            "com. TXT is of class CH, not IN",
        ),
        (
            with(record(
                "com",
                RData::Unknown(UnknownRdata::new(other_type, &[1]).unwrap().into_owned()),
            )),
            RootShapeError::NotData {
                name: name("com"),
                rtype: other_type,
            },
            "com. TYPE200 is of a type that holds no data of a zone",
        ),
        (
            with(record("alias", RData::Cname(name("com")))),
            misplaced("alias", RecordType::CNAME, Placement::Alias),
            "alias. CNAME is an alias, and a root holds none",
        ),
        (
            with(record(".", RData::Dname(name("com")))),
            misplaced(".", RecordType::DNAME, Placement::Alias),
            ". DNAME is an alias, and a root holds none",
        ),
        (
            with(a("*", [192, 0, 2, 7])),
            misplaced("*", RecordType::A, Placement::Wildcard),
            "*. A is at a wildcard owner, and a root holds none",
        ),
        (
            with(a("*.com", [192, 0, 2, 7])),
            misplaced("*.com", RecordType::A, Placement::Wildcard),
            "*.com. A is at a wildcard owner, and a root holds none",
        ),
        (
            with(ds(".")),
            misplaced(".", RecordType::DS, Placement::DsAtApex),
            ". DS is at the apex, and the root has no parent to hold a DS set",
        ),
        (
            servers(19),
            RootShapeError::Servers {
                count: 21,
                limit: 20,
            },
            "the root names 21 servers at its apex, past the 20 of a delegation",
        ),
        (
            addresses(15),
            RootShapeError::Addresses {
                name: name("a.root-servers.net"),
                count: 17,
                limit: 16,
            },
            "the root holds 17 addresses for a.root-servers.net., past the 16 of one server",
        ),
        (
            with(txt("org")),
            misplaced("org", RecordType::TXT, Placement::NotACut),
            "org. TXT is one label below the root, at an owner with no NS set",
        ),
        (
            with(a("com", [192, 0, 2, 9])),
            misplaced("com", RecordType::A, Placement::AtCut),
            "com. A is at a cut, which holds NS, DS, NSEC and RRSIG sets alone",
        ),
        (
            with(txt("ns1.com")),
            misplaced("ns1.com", RecordType::TXT, Placement::BelowCut),
            "ns1.com. TXT is below a cut, where a root holds A and AAAA sets alone",
        ),
        (
            with(ns("sub.com", "ns1.com")),
            misplaced("sub.com", RecordType::NS, Placement::BelowCut),
            "sub.com. NS is below a cut, where a root holds A and AAAA sets alone",
        ),
        (
            with(rrsig("ns1.com", RecordType::A, BASE)),
            misplaced("ns1.com", RecordType::RRSIG, Placement::BelowCut),
            "ns1.com. RRSIG is below a cut, where a root holds A and AAAA sets alone",
        ),
        (
            with(a("ns.org", [192, 0, 2, 8])),
            misplaced("ns.org", RecordType::A, Placement::UnderNoCut),
            "ns.org. A is under no cut of the root",
        ),
        (
            without(".", RecordType::SOA),
            RootShapeError::NoApexSet {
                rtype: RecordType::SOA,
            },
            "the root holds no SOA set at its apex",
        ),
        (
            without(".", RecordType::NS),
            RootShapeError::NoApexSet {
                rtype: RecordType::NS,
            },
            "the root holds no NS set at its apex",
        ),
        (
            without(".", RecordType::DNSKEY),
            RootShapeError::NoApexSet {
                rtype: RecordType::DNSKEY,
            },
            "the root holds no DNSKEY set at its apex",
        ),
        (
            Vec::new(),
            RootShapeError::NoApexSet {
                rtype: RecordType::SOA,
            },
            "the root holds no SOA set at its apex",
        ),
        (
            with(soa(2_026_113_001)),
            RootShapeError::ApexSoa { count: 2 },
            "the root holds 2 SOA records at its apex, not one",
        ),
        (
            unsigned(".", RecordType::SOA),
            RootShapeError::Unsigned {
                rtype: RecordType::SOA,
            },
            "the SOA set at the apex of the root carries no RRSIG record",
        ),
        (
            unsigned(".", RecordType::DNSKEY),
            RootShapeError::Unsigned {
                rtype: RecordType::DNSKEY,
            },
            "the DNSKEY set at the apex of the root carries no RRSIG record",
        ),
        (
            half,
            RootShapeError::NoEnd,
            "the RRSIG records over the SOA and DNSKEY sets of the root have no earliest end",
        ),
        (
            cyclic,
            RootShapeError::NoEnd,
            "the RRSIG records over the SOA and DNSKEY sets of the root have no earliest end",
        ),
    ];
    for (records, refusal, words) in cases {
        let refused = build(&records).unwrap_err();
        assert_eq!(refused, refusal);
        assert_eq!(refused.to_string(), words);
    }
}

/// Two faults, given in the reverse of canonical order: the refusal names the first in canonical
/// order. `com.` comes before `org.`, and the `A` record of `com.` before its `TXT` record.
#[test]
fn a_refusal_names_the_first_record_in_canonical_order_whatever_the_order_given() {
    let mut records = vec![txt("org"), txt("com"), a("COM", [192, 0, 2, 9])];
    records.extend(root().into_iter().rev());

    let refused = build(&records).unwrap_err();

    assert_eq!(
        refused,
        RootShapeError::Misplaced {
            name: name("com"),
            rtype: RecordType::A,
            why: Placement::AtCut,
        }
    );
}

/// The search of a denial reads the NSEC owners alone. `zz.com.` and `ns1.com.` are glue between
/// `com.` and `com0.` in canonical order, and hold no NSEC.
#[test]
fn the_nsec_that_covers_a_name_just_after_a_tld_with_glue_is_the_nsec_of_the_tld() {
    let index = build(&root()).unwrap();
    assert_eq!(
        name("zz.com").canonical_cmp(&name("com0")),
        Ordering::Less,
        "the glue sorts between the cut and the name asked"
    );
    let covering = |text: &str| index.nsec_covering(&name(text)).map(nsec_of);
    let pair = |owner: &str, next: &str| Some((owner.to_string(), next.to_string()));

    assert_eq!(covering("com0"), pair("com.", "net."));
    assert_eq!(covering("COM0"), pair("com.", "net."));
    assert_eq!(
        covering("com"),
        pair("com.", "net."),
        "the NSEC of the name"
    );
    assert_eq!(covering("aaa"), pair(".", "com."));
    assert_eq!(covering("*"), pair(".", "com."));
    assert_eq!(covering("."), pair(".", "com."));
    assert_eq!(covering("zzz"), pair("net.", "."));
    assert_eq!(covering("x.zzz"), pair("net.", "."));
}

#[test]
fn a_name_before_the_first_cut_has_no_nsec_where_the_apex_holds_none() {
    let index = build(&without(".", RecordType::NSEC)).unwrap();

    assert_eq!(index.nsec_covering(&name("aaa")), None);
    assert_eq!(
        index.nsec_covering(&name("com0")).map(nsec_of),
        Some(("com.".to_string(), "net.".to_string()))
    );
}

/// The RRSIG records over the NS and NSEC sets of the apex and over the DS set of `com.` end
/// earlier, and do not count.
#[test]
fn the_end_of_the_apex_signatures_is_the_earliest_over_the_soa_and_dnskey_sets() {
    assert_eq!(
        build(&root()).unwrap().signatures_end(),
        SerialTime::new(BASE + 1_500),
        "the DNSKEY set ends first"
    );
    assert_eq!(
        build(&with(rrsig(".", RecordType::SOA, BASE + 1_200)))
            .unwrap()
            .signatures_end(),
        SerialTime::new(BASE + 1_200),
        "a second signature over the SOA set ends first"
    );

    // Across the wrap of 2106, the earlier end is the larger number.
    let wrapped = resigned(&[5], &[u32::MAX - 10]);
    assert_eq!(
        build(&wrapped).unwrap().signatures_end(),
        SerialTime::new(u32::MAX - 10)
    );
}

/// An RRSIG record that covers no set at its owner is kept, and refuses nothing.
#[test]
fn a_signature_that_covers_no_set_at_its_owner_is_kept() {
    let base = build(&root()).unwrap();
    let mut records = with(rrsig("com", RecordType::A, BASE));
    records.push(rrsig(".", RecordType::TXT, BASE));

    let index = build(&records).unwrap();

    assert_ne!(index, base, "the stray signatures are held");
    assert_eq!(index.apex_sets(), base.apex_sets());
}

/// A name means the same in any case, so `COM.` and `com.` are one owner: the cut.
#[test]
fn an_owner_in_two_cases_is_one_owner() {
    let records: Vec<Record<'static>> = root()
        .into_iter()
        .map(|mut record| {
            if record.name == name("com") && record.record_type() == RecordType::DS {
                record.name = name("COM");
            }
            record
        })
        .collect();

    let index = build(&records).unwrap();

    assert_eq!(
        index.nsec_covering(&name("com0")).map(nsec_of),
        Some(("com.".to_string(), "net.".to_string()))
    );
}

/// The records in any order give the same index, and a copy that breaks a rule the same
/// refusal.
#[test]
fn the_order_of_the_records_changes_nothing() {
    let shuffled = |mut records: Vec<Record<'static>>, mut state: u64| {
        for at in (1..records.len()).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let other = usize::try_from(state >> 33).unwrap() % (at + 1);
            records.swap(at, other);
        }
        records
    };
    let index = build(&root()).unwrap();
    let mut faulty = with(txt("org"));
    faulty.push(a("ns1.com", [192, 0, 2, 2]));
    faulty.push(txt("zz.com"));
    let refusal = build(&faulty).unwrap_err();
    for seed in 0..64 {
        assert_eq!(
            build(&shuffled(root(), seed)).unwrap(),
            index,
            "seed {seed}"
        );
        assert_eq!(
            build(&shuffled(faulty.clone(), seed)).unwrap_err(),
            refusal,
            "seed {seed}"
        );
    }
}

/// A gap in the NSEC chain: with the NSEC of `net.` gone, the last NSEC before `zzz.` is that of
/// `com.`, whose next name is `net.`. It neither matches nor covers `zzz.`, so no NSEC comes.
#[test]
fn a_name_in_a_gap_of_the_nsec_chain_gets_no_nsec() {
    let whole = build(&root()).unwrap();
    let gapped = build(&without("net", RecordType::NSEC)).unwrap();
    let covering = |index: &RootIndex, text: &str| index.nsec_covering(&name(text)).map(nsec_of);

    assert_eq!(
        covering(&whole, "zzz"),
        Some(("net.".to_string(), ".".to_string()))
    );
    assert_eq!(covering(&gapped, "zzz"), None);
    assert_eq!(
        covering(&gapped, "net"),
        None,
        "the next name is not covered"
    );
    assert_eq!(
        covering(&gapped, "com0"),
        Some(("com.".to_string(), "net.".to_string())),
        "a name inside the span of an NSEC is still covered"
    );

    // The owners and the next names in upper case compare as in lower case.
    let upper = |records: Vec<Record<'static>>| -> Vec<Record<'static>> {
        let shout = |owner: &Name<'static>| match owner.to_string().as_str() {
            "com." => name("COM"),
            "net." => name("NET"),
            _ => owner.clone(),
        };
        records
            .into_iter()
            .map(|mut record| {
                record.name = shout(&record.name);
                if let RData::Nsec(nsec) = &mut record.rdata {
                    nsec.next_domain_name = shout(&nsec.next_domain_name);
                }
                record
            })
            .collect()
    };
    let loud = build(&upper(root())).unwrap();
    let pair = |owner: &str, next: &str| Some((owner.to_string(), next.to_string()));
    assert_eq!(covering(&loud, "net"), pair("NET.", "."));
    assert_eq!(covering(&loud, "dog"), pair("COM.", "NET."));
    let loud_gap = build(&upper(without("net", RecordType::NSEC))).unwrap();
    assert_eq!(covering(&loud_gap, "net"), None);
    assert_eq!(covering(&loud_gap, "dog"), pair("COM.", "NET."));
}

/// The root with `count` more servers in its apex NS set, which has two.
fn servers(count: usize) -> Vec<Record<'static>> {
    let mut records = root();
    records.extend((0..count).map(|at| ns(".", &format!("s{at:02}.root-servers.net"))));
    records
}

/// The root with `count` more addresses for `a.root-servers.net.`, which has one A and one AAAA.
fn addresses(count: u8) -> Vec<Record<'static>> {
    let mut records = root();
    records.extend((0..count).map(|at| a("a.root-servers.net", [192, 0, 2, at])));
    records
}

/// A copy at the counts of the store of delegations builds, and gives its root delegation: 20
/// servers, and 16 addresses for one server. One past each is refused, in the refusals above.
#[test]
fn a_root_at_the_counts_of_the_store_gives_its_root_delegation() {
    for records in [servers(18), addresses(14)] {
        let index = build(&records).unwrap();
        assert!(index.root_delegation(Instant::now()).is_some());
    }
}

/// One owner with many types and many signatures that cover no set: each set takes its own
/// signature, the rest are stray, and the build stays linear in the records. A build that moves
/// the signatures left for each type ran past 900 s here in a debug build, where it was stopped,
/// and this build takes about 1 s.
#[test]
fn an_owner_with_many_types_and_stray_signatures_builds_its_sets_at_once() {
    const TYPES: u16 = 30_000;
    const STRAYS: u32 = 240_000;
    let mut records = root();
    for at in 0..TYPES {
        let rtype = RecordType::new(1_000 + at);
        let data = UnknownRdata::new(rtype, &[1]).unwrap().into_owned();
        records.push(record(".", RData::Unknown(data)));
        records.push(rrsig(".", rtype, BASE + 3_000));
    }
    // Several strays over each type that the apex does not hold, told apart by their ends.
    for at in 0..STRAYS {
        let covered = RecordType::new(40_000 + u16::try_from(at % 20_000).unwrap());
        records.push(rrsig(".", covered, BASE + 3_000 + at));
    }
    let started = Instant::now();

    let index = build(&records).unwrap();

    assert!(
        started.elapsed() < Duration::from_secs(60),
        "{:?}",
        started.elapsed()
    );
    let unknown: Vec<&RecordSet> = index
        .apex
        .other
        .iter()
        .filter(|set| (1_000..1_000 + TYPES).contains(&set.rtype().value()))
        .collect();
    assert_eq!(unknown.len(), usize::from(TYPES));
    for set in unknown {
        assert_eq!(set.signatures().len(), 1);
        assert_eq!(set.signatures()[0].type_covered(), set.rtype());
    }
    assert_eq!(index.apex.stray.len(), usize::try_from(STRAYS).unwrap());
    assert!(
        index
            .apex
            .stray
            .iter()
            .all(|record| { super::covered(record).is_some_and(|rtype| rtype.value() >= 40_000) })
    );
    assert_eq!(index.apex_sets(), build(&root()).unwrap().apex_sets());
}

/// A huge apex NS set of names of one length, each with its glue, is refused on the count of its
/// servers within a bound. The addresses of the root servers are gathered before the count, so
/// a gather in more than linear time shows here. The names differ only at the end of a long first
/// label, so each comparison of two of them reads the whole label. A gather that compared each
/// name with each one before it ran past 900 s here in a debug build, where it was stopped, and
/// this build takes about 5 s.
#[test]
fn a_huge_apex_ns_set_is_refused_in_a_bound() {
    const SERVERS: u32 = 40_000;
    let mut records = root();
    for at in 0..SERVERS {
        let server = format!("{}{at:05}.root-servers.net", "a".repeat(50));
        records.push(ns(".", &server));
        records.push(a(&server, [192, 0, 2, 1]));
    }
    let started = Instant::now();

    let refused = build(&records).unwrap_err();

    assert!(
        started.elapsed() < Duration::from_secs(60),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        refused,
        RootShapeError::Servers {
            count: 40_002,
            limit: 20,
        }
    );
}
