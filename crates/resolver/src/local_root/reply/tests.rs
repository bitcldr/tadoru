use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant, UNIX_EPOCH};

use dns_proto::{Nsec, Serial, Soa, TypeBitmap, Zonemd};
use rand::{Rng, SeedableRng};
use tadoru_core::{NegativeAnchors, Unsigned, Validation};

use super::*;
use crate::chain::Chain;
use crate::chase::testing::{NOW, Signed};
use crate::chase::{Chase, Chased, Speaker, Trust};
use crate::delegation::Signer;
use crate::keys::Support;
use crate::serial_time::SerialTime;
use crate::step::{Asked, DenialKind, Query, Step, Useless};
use crate::wall::Wall;

/// The lifetime of the apex NS set and of the delegations.
const DAYS_2: u32 = 172_800;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(ttl).unwrap(), rdata)
}

fn question(owner: &str, qtype: RecordType) -> Question<'static> {
    Question {
        name: name(owner),
        qtype,
        qclass: Class::IN,
    }
}

/// A scratch root signed by the keys of `test-signing`, and the signed TLD below it.
struct Scratch {
    root: Signed,
    /// The key of `com`, the TLD with a DS set. `net` has none, so it is proven Insecure.
    com: Signed,
    /// The records of the copy, as `build` took them.
    records: Vec<Record<'static>>,
    index: RootIndex,
}

/// The NSEC chain of the scratch root: `.` to `com` to `net` and back to `.`.
fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    let nsec = Nsec {
        next_domain_name: name(next),
        type_bit_maps: TypeBitmap::from_types(types),
    };
    record(owner, 86_400, RData::Nsec(nsec))
}

/// The scratch root, with an SOA of lifetime `soa_ttl` and MINIMUM `minimum`.
///
/// - The apex: SOA, NS for `a.root-servers.net` and `b.root-servers.net`, DNSKEY, NSEC and
///   ZONEMD, each signed by the root. And one RRSIG over TXT, a type that the apex does not hold,
///   which no reply sends.
/// - `com`: NS for `ns1.com` and `a.gtld-servers.net`, the DS set of the key of `com`, and its
///   NSEC, all three signed, the NS set too, which a root never signs and no reply sends. `ns1.com` has an A and an AAAA set.
/// - `net`: NS for `a.gtld-servers.net` and its NSEC, signed. Under it the addresses of
///   `a.gtld-servers.net` and of the two root servers.
fn scratch(soa_ttl: u32, minimum: u32) -> Scratch {
    let root = Signed::new(".");
    let com = Signed::new("com");
    let soa = Soa {
        mname: name("a.root-servers.net"),
        rname: name("nstld.verisign-grs.com"),
        serial: Serial::new(2_026_120_100),
        refresh: 1_800,
        retry: 900,
        expire: 604_800,
        minimum,
    };
    let zonemd = Zonemd::new(Serial::new(2_026_120_100), 1, 1, vec![9; 48]);
    let ns = |owner: &str, target: &str| record(owner, DAYS_2, RData::Ns(name(target)));
    let a =
        |owner: &str, address: [u8; 4]| record(owner, DAYS_2, RData::A(Ipv4Addr::from(address)));
    let aaaa = |owner: &str, address: &str| {
        record(
            owner,
            DAYS_2,
            RData::Aaaa(address.parse::<Ipv6Addr>().unwrap()),
        )
    };
    let mut records = Vec::new();
    records.extend(root.sign(vec![record(".", soa_ttl, RData::Soa(soa))]));
    records.extend(root.sign(vec![
        ns(".", "a.root-servers.net"),
        ns(".", "b.root-servers.net"),
    ]));
    records.extend(root.key_set());
    let apex_types = [
        RecordType::NS,
        RecordType::SOA,
        RecordType::RRSIG,
        RecordType::NSEC,
        RecordType::DNSKEY,
        RecordType::ZONEMD,
    ];
    records.extend(root.sign(vec![nsec(".", "com", &apex_types)]));
    records.extend(root.sign(vec![record(".", 86_400, RData::Zonemd(zonemd))]));
    let text = dns_proto::TxtData::new(b"\x01x").unwrap().into_owned();
    let stray = root.sign(vec![record(".", 86_400, RData::Txt(text))]);
    records.extend(
        stray
            .into_iter()
            .filter(|record| record.record_type() == RecordType::RRSIG),
    );

    // The root never signs the NS set of a cut, but a copy can hold such an RRSIG. The
    // replies never send it.
    records.extend(root.sign(vec![ns("com", "ns1.com"), ns("com", "a.gtld-servers.net")]));
    records.extend(root.sign(vec![com.ds()]));
    let cut_types = [
        RecordType::NS,
        RecordType::DS,
        RecordType::RRSIG,
        RecordType::NSEC,
    ];
    records.extend(root.sign(vec![nsec("com", "net", &cut_types)]));
    records.push(a("ns1.com", [192, 0, 2, 1]));
    records.push(aaaa("ns1.com", "2001:db8::1"));

    records.push(ns("net", "a.gtld-servers.net"));
    let cut_types = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
    records.extend(root.sign(vec![nsec("net", ".", &cut_types)]));
    records.push(a("a.gtld-servers.net", [192, 5, 6, 30]));
    records.push(a("a.root-servers.net", [198, 41, 0, 4]));
    records.push(aaaa("a.root-servers.net", "2001:503:ba3e::2:30"));
    records.push(a("b.root-servers.net", [170, 247, 170, 2]));

    let index = RootIndex::build(&records).unwrap();
    Scratch {
        root,
        com,
        records,
        index,
    }
}

/// The scratch root with the SOA of the root of today: both lifetimes 86,400 seconds.
fn today() -> Scratch {
    scratch(86_400, 86_400)
}

/// Each record of a section as `owner type`, and an RRSIG as `owner RRSIG covered`, in order.
fn shape(section: &[Record<'_>]) -> Vec<String> {
    section
        .iter()
        .map(|record| match &record.rdata {
            RData::Rrsig(rrsig) => format!("{} RRSIG {}", record.name, rrsig.type_covered()),
            _ => format!("{} {}", record.name, record.record_type()),
        })
        .collect()
}

/// The three sections of `reply` as [`shape`] gives them.
fn sections(reply: &Message<'_>) -> [Vec<String>; 3] {
    [
        shape(&reply.answers),
        shape(&reply.authorities),
        shape(&reply.additionals),
    ]
}

/// Three empty sections.
fn nothing() -> [Vec<String>; 3] {
    [Vec::new(), Vec::new(), Vec::new()]
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// The header of every reply: a response, ID 0, RD and RA clear, DO set, no TC, the question as
/// it was given.
fn assert_header(reply: &Message<'_>, asked: &Question<'_>) {
    assert_eq!(reply.id, 0);
    assert_eq!(reply.flags.kind(), MessageKind::Response);
    assert_eq!(reply.flags.opcode(), Opcode::QUERY);
    assert!(!reply.flags.recursion_desired());
    assert!(!reply.flags.recursion_available());
    assert!(!reply.flags.truncated());
    assert!(!reply.flags.authentic_data());
    // DO set, the payload size of 1,232, version 0, and no option.
    let mut edns = Edns::new(Edns::DEFAULT_PAYLOAD_SIZE);
    edns.dnssec_ok = true;
    assert_eq!(reply.edns, Some(edns));
    assert_eq!(reply.questions.len(), 1);
    assert_eq!(reply.questions[0].qtype, asked.qtype);
    assert_eq!(reply.questions[0].qclass, asked.qclass);
    assert!(reply.questions[0].name.eq_exact(&asked.name));
}

/// The reply of the scratch root to `owner qtype`, with its header checked and its AA and code
/// held to `authoritative` and `rcode`.
fn reply_of(
    scratch: &Scratch,
    owner: &str,
    qtype: RecordType,
    authoritative: bool,
    rcode: Rcode,
) -> Message<'static> {
    let asked = question(owner, qtype);
    let reply = scratch.index.reply(&asked);
    assert_header(&reply, &asked);
    assert_eq!(
        reply.flags.authoritative(),
        authoritative,
        "AA of {owner} {qtype}"
    );
    assert_eq!(reply.rcode(), rcode, "the code of {owner} {qtype}");
    reply
}

#[test]
fn the_apex_answers_each_set_that_it_holds_with_its_signature() {
    let scratch = today();
    for rtype in [
        RecordType::SOA,
        RecordType::DNSKEY,
        RecordType::NSEC,
        RecordType::ZONEMD,
    ] {
        let reply = reply_of(&scratch, ".", rtype, true, Rcode::NOERROR);
        let set = format!(". {rtype}");
        let signature = format!(". RRSIG {rtype}");
        assert_eq!(
            sections(&reply),
            [vec![set, signature], vec![], vec![]],
            "{rtype}"
        );
    }
}

/// A priming query: the NS set of the root, and the addresses of its servers that the copy holds,
/// both families, in the order of the NS set.
#[test]
fn the_ns_set_of_the_apex_comes_with_the_addresses_of_the_root_servers() {
    let scratch = today();
    let reply = reply_of(&scratch, ".", RecordType::NS, true, Rcode::NOERROR);

    let [answers, authorities, additionals] = sections(&reply);
    assert_eq!(answers, strings(&[". NS", ". NS", ". RRSIG NS"]));
    assert!(authorities.is_empty());
    assert_eq!(
        additionals,
        strings(&[
            "a.root-servers.net. A",
            "a.root-servers.net. AAAA",
            "b.root-servers.net. A",
        ])
    );
}

/// Every RRSIG at the apex over a set there, and not the one over TXT, which covers no set.
#[test]
fn an_rrsig_question_at_the_apex_gets_each_signature_over_a_set_there() {
    let scratch = today();
    let reply = reply_of(&scratch, ".", RecordType::RRSIG, true, Rcode::NOERROR);

    let [answers, authorities, additionals] = sections(&reply);
    let mut covered: Vec<&str> = answers
        .iter()
        .map(|line| line.trim_start_matches(". RRSIG "))
        .collect();
    covered.sort_unstable();
    assert_eq!(covered, ["DNSKEY", "NS", "NSEC", "SOA", "ZONEMD"]);
    assert!(authorities.is_empty() && additionals.is_empty());
}

#[test]
fn a_type_that_the_apex_does_not_hold_is_a_nodata_with_the_apex_nsec() {
    let scratch = today();
    for rtype in [
        RecordType::A,
        RecordType::TXT,
        RecordType::DS,
        RecordType::CNAME,
    ] {
        let reply = reply_of(&scratch, ".", rtype, true, Rcode::NOERROR);
        assert_eq!(
            sections(&reply),
            [
                vec![],
                strings(&[". SOA", ". RRSIG SOA", ". NSEC", ". RRSIG NSEC"]),
                vec![],
            ],
            "{rtype}"
        );
    }
}

/// ANY at the apex gets the SOA set alone (RFC 8482).
#[test]
fn any_at_the_apex_gets_the_soa_set_alone() {
    let scratch = today();
    let reply = reply_of(&scratch, ".", RecordType::ANY, true, Rcode::NOERROR);
    assert_eq!(
        sections(&reply),
        [strings(&[". SOA", ". RRSIG SOA"]), vec![], vec![]]
    );
}

#[test]
fn a_ds_question_at_a_cut_with_a_ds_set_gets_it_with_aa() {
    let scratch = today();
    let reply = reply_of(&scratch, "com", RecordType::DS, true, Rcode::NOERROR);
    assert_eq!(
        sections(&reply),
        [strings(&["com. DS", "com. RRSIG DS"]), vec![], vec![]]
    );
    assert_eq!(reply.answers[0], scratch.com.ds());
}

/// The NODATA of the parent (RFC 4035 section 3.1.4.1): the SOA of the root and the NSEC of the
/// cut, which proves no DS set there.
#[test]
fn a_ds_question_at_a_cut_without_one_gets_the_nodata_of_the_parent() {
    let scratch = today();
    let reply = reply_of(&scratch, "net", RecordType::DS, true, Rcode::NOERROR);
    assert_eq!(
        sections(&reply),
        [
            vec![],
            strings(&[". SOA", ". RRSIG SOA", "net. NSEC", "net. RRSIG NSEC"]),
            vec![],
        ]
    );
}

#[test]
fn an_nsec_question_at_a_cut_gets_the_nsec_of_the_parent() {
    let scratch = today();
    let reply = reply_of(&scratch, "com", RecordType::NSEC, true, Rcode::NOERROR);
    assert_eq!(
        sections(&reply),
        [strings(&["com. NSEC", "com. RRSIG NSEC"]), vec![], vec![]]
    );
}

#[test]
fn an_rrsig_question_at_a_cut_gets_the_signatures_of_the_parent() {
    let scratch = today();
    // The copy holds an RRSIG over the NS set of `com` too, which is data of the child.
    assert!(signs_the_ns_of_com(&scratch));
    let reply = reply_of(&scratch, "com", RecordType::RRSIG, true, Rcode::NOERROR);
    assert_eq!(
        sections(&reply),
        [
            strings(&["com. RRSIG DS", "com. RRSIG NSEC"]),
            vec![],
            vec![]
        ]
    );
    // `net` holds an RRSIG over its NSEC alone.
    let reply = reply_of(&scratch, "net", RecordType::RRSIG, true, Rcode::NOERROR);
    assert_eq!(
        sections(&reply),
        [strings(&["net. RRSIG NSEC"]), vec![], vec![]]
    );
}

/// Whether the copy holds an RRSIG over the NS set of `com`, which no reply sends.
fn signs_the_ns_of_com(scratch: &Scratch) -> bool {
    scratch.records.iter().any(|record| {
        record.name == name("com")
            && matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::NS)
    })
}

/// The referral to `com`, which has a DS set: the NS set, the DS set and its RRSIG, and the glue of
/// both servers, `a.gtld-servers.net` below `net` and `ns1.com` below the cut, in the order of the
/// NS set, which the index holds in canonical order.
const COM_REFERRAL: [&[&str]; 3] = [
    &[],
    &["com. NS", "com. NS", "com. DS", "com. RRSIG DS"],
    &["a.gtld-servers.net. A", "ns1.com. A", "ns1.com. AAAA"],
];

/// The referral to `net`, which has no DS set: the NS set, then the NSEC that proves it.
const NET_REFERRAL: [&[&str]; 3] = [
    &[],
    &["net. NS", "net. NSEC", "net. RRSIG NSEC"],
    &["a.gtld-servers.net. A"],
];

fn referral(expected: [&[&str]; 3]) -> [Vec<String>; 3] {
    expected.map(strings)
}

#[test]
fn a_cut_with_another_type_is_a_referral_with_its_ds_set() {
    let scratch = today();
    // The NS set of the referral goes without the RRSIG that the copy holds over it.
    assert!(signs_the_ns_of_com(&scratch));
    for rtype in [
        RecordType::A,
        RecordType::NS,
        RecordType::SOA,
        RecordType::DNSKEY,
        RecordType::ANY,
    ] {
        let reply = reply_of(&scratch, "com", rtype, false, Rcode::NOERROR);
        assert_eq!(sections(&reply), referral(COM_REFERRAL), "{rtype}");
    }
}

#[test]
fn a_cut_without_a_ds_set_is_a_referral_with_its_nsec() {
    let scratch = today();
    let reply = reply_of(&scratch, "net", RecordType::A, false, Rcode::NOERROR);
    assert_eq!(sections(&reply), referral(NET_REFERRAL));
}

/// A name below a cut is a referral whatever its type: DS, NSEC and RRSIG included, which the
/// child holds there. The address of a root server is below `net`, so it is one too.
#[test]
fn a_name_below_a_cut_is_a_referral_whatever_the_type() {
    let scratch = today();
    for (owner, expected) in [
        ("www.com", COM_REFERRAL),
        ("ns1.com", COM_REFERRAL),
        ("deep.www.com", COM_REFERRAL),
        ("a.root-servers.net", NET_REFERRAL),
    ] {
        for rtype in [
            RecordType::A,
            RecordType::DS,
            RecordType::NSEC,
            RecordType::RRSIG,
            RecordType::ANY,
        ] {
            let reply = reply_of(&scratch, owner, rtype, false, Rcode::NOERROR);
            assert_eq!(sections(&reply), referral(expected), "{owner} {rtype}");
        }
    }
}

/// `foo.` sorts between `com.` and `net.`, so the NSEC of `com.` covers it. The wildcard `*.`
/// sorts before `com.`, so the NSEC of the apex covers that. Two NSEC.
#[test]
fn an_nxdomain_holds_the_nsec_of_the_name_and_of_the_wildcard() {
    let scratch = today();
    for owner in ["foo", "x.foo", "com0"] {
        let reply = reply_of(&scratch, owner, RecordType::A, true, Rcode::NXDOMAIN);
        assert_eq!(
            sections(&reply),
            [
                vec![],
                strings(&[
                    ". SOA",
                    ". RRSIG SOA",
                    "com. NSEC",
                    "com. RRSIG NSEC",
                    ". NSEC",
                    ". RRSIG NSEC",
                ]),
                vec![],
            ],
            "{owner}"
        );
    }
}

/// `aaa.` and the wildcard `*.` itself both sort between `.` and `com.`, so the NSEC of the apex
/// covers both, and it goes once (RFC 4035 section 3.1.3.2).
#[test]
fn an_nxdomain_whose_two_nsec_are_one_holds_it_once() {
    let scratch = today();
    for owner in ["aaa", "*", "x.aaa"] {
        let reply = reply_of(&scratch, owner, RecordType::A, true, Rcode::NXDOMAIN);
        assert_eq!(
            sections(&reply),
            [
                vec![],
                strings(&[". SOA", ". RRSIG SOA", ". NSEC", ". RRSIG NSEC"]),
                vec![],
            ],
            "{owner}"
        );
    }
}

/// `zzz.` sorts after `net.`, whose NSEC closes the chain at the apex.
#[test]
fn an_nxdomain_after_the_last_cut_is_covered_by_its_nsec() {
    let scratch = today();
    let reply = reply_of(&scratch, "zzz", RecordType::A, true, Rcode::NXDOMAIN);
    assert_eq!(
        shape(&reply.authorities),
        strings(&[
            ". SOA",
            ". RRSIG SOA",
            "net. NSEC",
            "net. RRSIG NSEC",
            ". NSEC",
            ". RRSIG NSEC",
        ])
    );
}

/// A type that holds no data of a zone, and a class other than IN, get REFUSED with no records.
#[test]
fn a_meta_type_or_another_class_is_refused_with_no_records() {
    let scratch = today();
    // 0, OPT (41), every type of 128 to 254 (the question types and the metadata of a message,
    // AXFR and IXFR among them), and 65535. ANY (255) is not among them.
    let meta = [0, 41, u16::MAX]
        .into_iter()
        .chain(128..=254)
        .map(RecordType::new);
    for rtype in meta {
        for owner in [".", "com", "www.com", "foo"] {
            let reply = reply_of(&scratch, owner, rtype, false, Rcode::REFUSED);
            assert_eq!(sections(&reply), nothing(), "{owner} {rtype}");
        }
    }
    for class in [Class::CH, Class::HS, Class::ANY, Class::new(42)] {
        let asked = Question {
            qclass: class,
            ..question(".", RecordType::SOA)
        };
        let reply = scratch.index.reply(&asked);
        assert_header(&reply, &asked);
        assert_eq!(reply.rcode(), Rcode::REFUSED);
        assert!(!reply.flags.authoritative());
        assert_eq!(sections(&reply), nothing(), "{class}");
    }
}

/// The question goes back as it came, its case included, while the records keep the case of the
/// copy.
#[test]
fn the_question_is_echoed_as_given() {
    let scratch = today();
    for (owner, qtype) in [
        ("CoM", RecordType::DS),
        ("wWw.CoM", RecordType::A),
        ("FoO", RecordType::A),
        ("NeT", RecordType::NSEC),
    ] {
        let asked = question(owner, qtype);
        let reply = scratch.index.reply(&asked);
        assert_header(&reply, &asked);
        assert!(
            !reply.questions[0]
                .name
                .eq_exact(&name(&owner.to_lowercase()))
        );
        let lower = scratch.index.reply(&question(&owner.to_lowercase(), qtype));
        assert_eq!(reply.answers, lower.answers, "{owner}");
        assert_eq!(reply.authorities, lower.authorities, "{owner}");
        assert_eq!(reply.additionals, lower.additionals, "{owner}");
    }
}

/// The scratch root with two more cuts: `org` with an NS set alone, and `edu` with an NS set and
/// an NSEC that carries no RRSIG. Neither holds a DS set or a signature.
fn bare_cuts() -> RootIndex {
    let mut records = today().records;
    records.push(record("org", DAYS_2, RData::Ns(name("ns.org"))));
    records.push(record("edu", DAYS_2, RData::Ns(name("ns.edu"))));
    let cut_types = [RecordType::NS, RecordType::NSEC];
    records.push(nsec("edu", "net", &cut_types));
    RootIndex::build(&records).unwrap()
}

/// The reply of `index` to `owner qtype`, with its header checked.
fn bare_reply(index: &RootIndex, owner: &str, qtype: RecordType) -> Message<'static> {
    let asked = question(owner, qtype);
    let reply = index.reply(&asked);
    assert_header(&reply, &asked);
    reply
}

/// A cut that holds no RRSIG over a DS or NSEC set gets a referral for RRSIG, and one with no NSEC
/// gets a referral for NSEC. A DS question at a cut with neither a DS set nor an NSEC is a NODATA
/// with the SOA alone, because the copy holds nothing that proves it.
#[test]
fn a_cut_with_no_signed_ds_or_nsec_set_answers_from_the_rows_after_it() {
    let index = bare_cuts();
    let org = strings(&["org. NS"]);
    for rtype in [RecordType::RRSIG, RecordType::NSEC] {
        let reply = bare_reply(&index, "org", rtype);
        assert!(!reply.flags.authoritative(), "org {rtype}");
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(
            sections(&reply),
            [vec![], org.clone(), vec![]],
            "org {rtype}"
        );
    }
    let reply = bare_reply(&index, "org", RecordType::DS);
    assert!(reply.flags.authoritative());
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        sections(&reply),
        [vec![], strings(&[". SOA", ". RRSIG SOA"]), vec![]]
    );

    // `edu` holds an NSEC, unsigned: RRSIG is a referral that carries it, NSEC answers it.
    let reply = bare_reply(&index, "edu", RecordType::RRSIG);
    assert!(!reply.flags.authoritative());
    assert_eq!(
        sections(&reply),
        [vec![], strings(&["edu. NS", "edu. NSEC"]), vec![]]
    );
    let reply = bare_reply(&index, "edu", RecordType::NSEC);
    assert!(reply.flags.authoritative());
    assert_eq!(sections(&reply), [strings(&["edu. NSEC"]), vec![], vec![]]);
    let reply = bare_reply(&index, "edu", RecordType::DS);
    assert!(reply.flags.authoritative());
    assert_eq!(
        sections(&reply),
        [
            vec![],
            strings(&[". SOA", ". RRSIG SOA", "edu. NSEC"]),
            vec![]
        ]
    );
}

/// The lifetimes of each record of a section, in order.
fn ttls(section: &[Record<'_>]) -> Vec<u32> {
    section.iter().map(|record| record.ttl.seconds()).collect()
}

/// The SOA of a denial and its RRSIG take the lesser of the lifetime of the set and MINIMUM (RFC
/// 2308 section 3), and so does each NSEC of the denial with its RRSIG (RFC 9077 section 3), which
/// keeps its own 86,400 where that is less. An answer for the SOA keeps the lifetime of the set.
#[test]
fn the_soa_and_nsec_of_a_denial_take_the_lesser_of_its_lifetime_and_minimum() {
    for (soa_ttl, minimum, expected) in [
        (86_400, 3_600, 3_600),
        (600, 86_400, 600),
        (86_400, 86_400, 86_400),
        (2 * 86_400, 2 * 86_400, 2 * 86_400),
        // A MINIMUM with the top bit set reads as 0.
        (86_400, 0x8000_0000, 0),
    ] {
        let scratch = scratch(soa_ttl, minimum);
        let nsec = expected.min(86_400);
        let nodata = reply_of(&scratch, ".", RecordType::A, true, Rcode::NOERROR);
        assert_eq!(
            ttls(&nodata.authorities),
            [expected, expected, nsec, nsec],
            "{soa_ttl} {minimum}"
        );
        let ds = reply_of(&scratch, "net", RecordType::DS, true, Rcode::NOERROR);
        assert_eq!(ttls(&ds.authorities), [expected, expected, nsec, nsec]);
        let nxdomain = reply_of(&scratch, "foo", RecordType::A, true, Rcode::NXDOMAIN);
        let mut want = vec![expected, expected];
        want.resize(nxdomain.authorities.len(), nsec);
        assert_eq!(ttls(&nxdomain.authorities), want);
        let soa = reply_of(&scratch, ".", RecordType::SOA, true, Rcode::NOERROR);
        assert_eq!(ttls(&soa.answers), [soa_ttl, soa_ttl], "{minimum}");
    }
}

/// Each NSEC that a reply returns outside a denial, and its RRSIG, takes the lifetime of a denial
/// too (RFC 9077 section 3): in a referral, in the answer to NSEC, and in the answer to RRSIG.
/// Each other set and each RRSIG over it keeps the lifetime of its set.
#[test]
fn each_nsec_that_a_reply_returns_takes_the_lifetime_of_a_denial() {
    let scratch = scratch(7_200, 3_600);
    let of = |section: &[Record<'_>]| -> Vec<(String, u32)> {
        shape(section).into_iter().zip(ttls(section)).collect()
    };
    let pairs = |items: &[(&str, u32)]| -> Vec<(String, u32)> {
        items
            .iter()
            .map(|(shape, ttl)| ((*shape).to_owned(), *ttl))
            .collect()
    };
    let referral = reply_of(&scratch, "www.net", RecordType::A, false, Rcode::NOERROR);
    assert_eq!(
        of(&referral.authorities),
        pairs(&[
            ("net. NS", DAYS_2),
            ("net. NSEC", 3_600),
            ("net. RRSIG NSEC", 3_600)
        ])
    );
    let answer = reply_of(&scratch, "com", RecordType::NSEC, true, Rcode::NOERROR);
    assert_eq!(
        of(&answer.answers),
        pairs(&[("com. NSEC", 3_600), ("com. RRSIG NSEC", 3_600)])
    );
    let answer = reply_of(&scratch, ".", RecordType::NSEC, true, Rcode::NOERROR);
    assert_eq!(
        of(&answer.answers),
        pairs(&[(". NSEC", 3_600), (". RRSIG NSEC", 3_600)])
    );
    let signatures = reply_of(&scratch, "com", RecordType::RRSIG, true, Rcode::NOERROR);
    assert_eq!(
        of(&signatures.answers),
        pairs(&[("com. RRSIG DS", 3_600), ("com. RRSIG NSEC", 3_600)])
    );
    let signatures = reply_of(&scratch, ".", RecordType::RRSIG, true, Rcode::NOERROR);
    for (shape, ttl) in of(&signatures.answers) {
        let want = match shape.as_str() {
            ". RRSIG NSEC" => 3_600,
            ". RRSIG SOA" => 7_200,
            ". RRSIG NS" => DAYS_2,
            ". RRSIG DNSKEY" => 3_600,
            _ => 86_400,
        };
        assert_eq!(ttl, want, "{shape}");
    }
}

/// Each shape of a section with the lifetime of its record, in order.
fn lifetimes(section: &[Record<'_>]) -> Vec<(String, u32)> {
    shape(section).into_iter().zip(ttls(section)).collect()
}

/// An NSEC set shorter than the lifetime of a denial keeps its own in the answer to RRSIG too, at
/// a cut and at the apex, as in a denial and a referral: the clamp never lengthens a record.
#[test]
fn an_rrsig_answer_keeps_the_lifetime_of_an_nsec_shorter_than_a_denial() {
    // A denial of 172,800 seconds, above the 86,400 of each NSEC set.
    let scratch = scratch(2 * 86_400, 2 * 86_400);
    let at_cut = reply_of(&scratch, "net", RecordType::RRSIG, true, Rcode::NOERROR);
    assert_eq!(
        lifetimes(&at_cut.answers),
        [("net. RRSIG NSEC".to_owned(), 86_400)]
    );
    let at_apex = reply_of(&scratch, ".", RecordType::RRSIG, true, Rcode::NOERROR);
    let nsec = lifetimes(&at_apex.answers)
        .into_iter()
        .find(|(shape, _)| shape == ". RRSIG NSEC");
    assert_eq!(nsec, Some((". RRSIG NSEC".to_owned(), 86_400)));
}

/// `record`, an RRSIG, with its Original TTL set to `original`. The signature no longer verifies,
/// which no reply of these tests checks.
fn with_original(record: &Record<'static>, original: u32) -> Record<'static> {
    let RData::Rrsig(sig) = &record.rdata else {
        return record.clone();
    };
    let changed = dns_proto::Rrsig::new(
        sig.type_covered(),
        sig.algorithm(),
        sig.labels(),
        original,
        sig.signature_expiration(),
        sig.signature_inception(),
        sig.key_tag(),
        sig.signer_name().clone(),
        sig.signature().to_vec(),
    );
    Record::new(
        record.name.clone(),
        record.class,
        record.ttl,
        RData::Rrsig(changed),
    )
}

/// Whether `record` is an RRSIG over the NSEC set at `owner`.
fn signs_nsec_at(record: &Record<'_>, owner: &str) -> bool {
    matches!(&record.rdata, RData::Rrsig(sig)
        if record.name == name(owner) && sig.type_covered() == RecordType::NSEC)
}

/// The scratch root where the NSEC of `net` is signed once for each Original TTL of `originals`,
/// in place of its one signature, which differs from the lifetime of the records.
fn with_nsec_original_ttls(soa_ttl: u32, minimum: u32, originals: &[u32]) -> RootIndex {
    let mut records = Vec::new();
    for record in scratch(soa_ttl, minimum).records {
        match signs_nsec_at(&record, "net") {
            true => records.extend(originals.iter().map(|&at| with_original(&record, at))),
            false => records.push(record),
        }
    }
    RootIndex::build(&records).unwrap()
}

fn with_nsec_original_ttl(soa_ttl: u32, minimum: u32, original: u32) -> RootIndex {
    with_nsec_original_ttls(soa_ttl, minimum, &[original])
}

/// An NSEC whose signatures hold an Original TTL below both its lifetime and the lifetime of a
/// denial takes that Original TTL, with its RRSIG, in each reply that returns it: the third bound
/// of the clamp. Its records hold 86,400 seconds, the denial 3,600 and the Original TTL 600.
#[test]
fn an_nsec_never_outlives_the_original_ttl_of_its_signatures() {
    let index = with_nsec_original_ttl(7_200, 3_600, 600);
    let ask = |owner: &str, qtype: RecordType| index.reply(&question(owner, qtype));
    let nsec = [
        ("net. NSEC".to_owned(), 600),
        ("net. RRSIG NSEC".to_owned(), 600),
    ];
    let nodata = ask("net", RecordType::DS);
    assert_eq!(lifetimes(&nodata.authorities)[2..], nsec);
    let referral = ask("www.net", RecordType::A);
    assert_eq!(lifetimes(&referral.authorities)[1..], nsec);
    let answer = ask("net", RecordType::NSEC);
    assert_eq!(lifetimes(&answer.answers), nsec);
    let signatures = ask("net", RecordType::RRSIG);
    assert_eq!(lifetimes(&signatures.answers), nsec[1..]);
    // An NXDOMAIN for a name after `net`: the NSEC of `net` covers it, and the NSEC of the apex,
    // whose signature keeps its Original TTL, covers the wildcard and takes the denial.
    let nxdomain = ask("zzz", RecordType::A);
    assert_eq!(
        lifetimes(&nxdomain.authorities),
        [
            (". SOA".to_owned(), 3_600),
            (". RRSIG SOA".to_owned(), 3_600),
            nsec[0].clone(),
            nsec[1].clone(),
            (". NSEC".to_owned(), 3_600),
            (". RRSIG NSEC".to_owned(), 3_600),
        ]
    );
    // The NSEC of `com`, whose signatures keep their Original TTL of 86,400, takes the denial.
    let other = ask("com", RecordType::NSEC);
    assert_eq!(
        lifetimes(&other.answers),
        [
            ("com. NSEC".to_owned(), 3_600),
            ("com. RRSIG NSEC".to_owned(), 3_600)
        ]
    );
    // Above the lifetime of the denial, the Original TTL bounds nothing.
    let index = with_nsec_original_ttl(7_200, 3_600, 5_000);
    let nodata = index.reply(&question("net", RecordType::DS));
    assert_eq!(ttls(&nodata.authorities)[2..], [3_600, 3_600]);
}

/// Two signatures over the NSEC of `net`, with Original TTLs of 600 and 5,000: the least of them
/// bounds the NSEC and both signatures, not the larger.
#[test]
fn the_least_original_ttl_of_two_signatures_bounds_the_nsec() {
    let index = with_nsec_original_ttls(7_200, 3_600, &[600, 5_000]);
    let nodata = index.reply(&question("net", RecordType::DS));
    assert_eq!(
        lifetimes(&nodata.authorities)[2..],
        [
            ("net. NSEC".to_owned(), 600),
            ("net. RRSIG NSEC".to_owned(), 600),
            ("net. RRSIG NSEC".to_owned(), 600),
        ]
    );
    let signatures = index.reply(&question("net", RecordType::RRSIG));
    assert_eq!(ttls(&signatures.answers), [600, 600]);
}

/// An Original TTL with the top bit set reads as 0 (RFC 2181 section 8), so the NSEC of `net` and
/// its RRSIG go out at 0, whatever the low bits say.
#[test]
fn an_original_ttl_with_the_top_bit_set_bounds_the_nsec_to_zero() {
    for original in [0x8000_0000, 0x8000_0258] {
        let index = with_nsec_original_ttl(7_200, 3_600, original);
        let nodata = index.reply(&question("net", RecordType::DS));
        assert_eq!(ttls(&nodata.authorities)[2..], [0, 0], "{original:#x}");
        let referral = index.reply(&question("www.net", RecordType::A));
        assert_eq!(ttls(&referral.authorities)[1..], [0, 0], "{original:#x}");
    }
}

/// An NSEC set whose records were given a lifetime of 900 after the signing, below the denial
/// lifetime of 3,600 and the Original TTL of 86,400, keeps 900 with its RRSIG, the first bound: in
/// the NODATA, the referral and the answers to NSEC, and in the answers to RRSIG at the cut and at
/// the apex.
#[test]
fn an_nsec_set_shorter_than_both_other_bounds_keeps_its_own_lifetime() {
    let records: Vec<Record<'static>> = scratch(7_200, 3_600)
        .records
        .into_iter()
        .map(|mut record| {
            if record.record_type() == RecordType::NSEC
                && (record.name == name("net") || record.name.is_root())
            {
                record.ttl = Ttl::new(900).unwrap();
            }
            record
        })
        .collect();
    let index = RootIndex::build(&records).unwrap();
    let ask = |owner: &str, qtype: RecordType| index.reply(&question(owner, qtype));
    let nsec = [
        ("net. NSEC".to_owned(), 900),
        ("net. RRSIG NSEC".to_owned(), 900),
    ];
    assert_eq!(
        lifetimes(&ask("net", RecordType::DS).authorities)[2..],
        nsec
    );
    assert_eq!(
        lifetimes(&ask("www.net", RecordType::A).authorities)[1..],
        nsec
    );
    assert_eq!(lifetimes(&ask("net", RecordType::NSEC).answers), nsec);
    assert_eq!(lifetimes(&ask("net", RecordType::RRSIG).answers), nsec[1..]);
    let at_apex = lifetimes(&ask(".", RecordType::RRSIG).answers);
    assert!(
        at_apex.contains(&(". RRSIG NSEC".to_owned(), 900)),
        "{at_apex:?}"
    );
    assert_eq!(
        lifetimes(&ask(".", RecordType::NSEC).answers),
        [(". NSEC".to_owned(), 900), (". RRSIG NSEC".to_owned(), 900)]
    );
}

/// What RFC 1034 section 4.3.2 has a root server answer, written apart from the reply: from the
/// name and type alone, over the names of the scratch root.
#[derive(Debug, PartialEq, Eq)]
enum Expected {
    Refused,
    Answer,
    NoData,
    NoName,
    Referral(&'static str),
}

fn expected(asked: &Question<'_>) -> Expected {
    let qtype = asked.qtype;
    // The types that hold no data of a zone, by value: 0, OPT, 128 to 254 and 65535. ANY (255) is
    // answered.
    let meta = matches!(qtype.value(), 0 | 41 | 128..=254 | u16::MAX);
    if asked.qclass != Class::IN || meta {
        return Expected::Refused;
    }
    let text = asked.name.to_string().to_ascii_lowercase();
    let labels: Vec<&str> = text.trim_end_matches('.').split('.').collect();
    if asked.name.is_root() {
        let held = [
            RecordType::SOA,
            RecordType::NS,
            RecordType::DNSKEY,
            RecordType::NSEC,
            RecordType::ZONEMD,
            RecordType::RRSIG,
            RecordType::ANY,
        ];
        return match held.contains(&qtype) {
            true => Expected::Answer,
            false => Expected::NoData,
        };
    }
    let cut = match labels.last() {
        Some(&"com") => "com",
        Some(&"net") => "net",
        _ => return Expected::NoName,
    };
    match (labels.len(), qtype) {
        (1, RecordType::DS) if cut == "com" => Expected::Answer,
        (1, RecordType::DS) => Expected::NoData,
        (1, RecordType::NSEC | RecordType::RRSIG) => Expected::Answer,
        _ => Expected::Referral(cut),
    }
}

/// A random name near the names of the scratch root: one of them, or one to three labels of the
/// letters of their names, in a random case, under a random TLD.
fn random_name(draw: &mut rand::rngs::StdRng) -> Name<'static> {
    const KNOWN: [&str; 12] = [
        ".",
        "com",
        "net",
        "www.com",
        "ns1.com",
        "a.gtld-servers.net",
        "a.root-servers.net",
        "*",
        "*.com",
        "com0",
        "aaa",
        "zzz",
    ];
    const LETTERS: &[u8] = b"acemnotwz0-*";
    let text = match draw.random_bool(0.6) {
        true => KNOWN[draw.random_range(0..KNOWN.len())].to_owned(),
        false => {
            let mut labels: Vec<String> = (0..draw.random_range(1..=3))
                .map(|_| {
                    (0..draw.random_range(1..=4))
                        .map(|_| char::from(LETTERS[draw.random_range(0..LETTERS.len())]))
                        .collect()
                })
                .collect();
            if draw.random_bool(0.6) {
                let tld = ["com", "net", "org"][draw.random_range(0..3)];
                labels.push(tld.to_owned());
            }
            labels.join(".")
        }
    };
    let cased: String = text
        .chars()
        .map(|letter| match draw.random_bool(0.3) {
            true => letter.to_ascii_uppercase(),
            false => letter,
        })
        .collect();
    name(&cased)
}

fn random_type(draw: &mut rand::rngs::StdRng) -> RecordType {
    const TYPES: [RecordType; 16] = [
        RecordType::A,
        RecordType::AAAA,
        RecordType::NS,
        RecordType::SOA,
        RecordType::DS,
        RecordType::NSEC,
        RecordType::DNSKEY,
        RecordType::RRSIG,
        RecordType::ZONEMD,
        RecordType::TXT,
        RecordType::MX,
        RecordType::CNAME,
        RecordType::ANY,
        RecordType::AXFR,
        RecordType::IXFR,
        RecordType::OPT,
    ];
    match draw.random_bool(0.9) {
        true => TYPES[draw.random_range(0..TYPES.len())],
        false => RecordType::new(draw.random()),
    }
}

/// The scratch root as a validator sees it: its key as the anchor, and the clock at [`NOW`].
struct Judge<'s> {
    scratch: &'s Scratch,
    anchors: crate::anchors::TrustAnchors,
    negative: NegativeAnchors,
}

impl<'s> Judge<'s> {
    fn new(scratch: &'s Scratch) -> Self {
        Self {
            scratch,
            anchors: scratch.root.anchor(),
            negative: NegativeAnchors::default(),
        }
    }

    /// The verdict of the chase on `reply` to `asked` from `speaker`, with each chain question of
    /// the root answered by the copy, and the DNSKEY question of `com` by the key of `com`.
    fn verdict(&self, reply: &Message<'_>, asked: &Question<'_>, speaker: Speaker) -> Validation {
        let chain = Chain::default();
        let lookup = |_: &Name<'_>| &chain;
        let trust = Trust {
            anchors: &self.anchors,
            chains: &lookup,
            cuts: None,
            wall: Wall::Checked(SerialTime::from_unix(u64::from(NOW))),
            negative: &self.negative,
            system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
            read_at: std::time::Instant::now(),
            support: Support::default(),
            failure_ttl: Duration::from_secs(60),
            seen: None,
        };
        let mut chase = Chase::new(reply, asked, speaker);
        let now = Instant::now();
        loop {
            match chase.next(&trust, now) {
                Chased::Ask(chained) => {
                    let heard = match (chained.qtype, chained.name == name("com")) {
                        (RecordType::DNSKEY, true) => {
                            child_answer(&chained, self.scratch.com.key_set())
                        }
                        _ => self.scratch.index.reply(&chained),
                    };
                    chase.hear(&chained, Some(&heard), None);
                }
                Chased::Done(verdict) => return verdict.validation,
                Chased::Unresolvable => panic!("the chase of {asked:?} is unresolvable"),
            }
        }
    }
}

/// An answer of a server of a TLD to `asked`, with AA set.
fn child_answer(asked: &Question<'_>, answers: Vec<Record<'static>>) -> Message<'static> {
    let query = Message::query(1, Opcode::QUERY, asked.clone().into_owned());
    let mut reply = Message::response_to(&query, 4_096).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers = answers;
    reply
}

/// For random names and types, the reader of the walk classifies each reply of the copy as RFC
/// 1034 section 4.3.2 says, by [`expected`], which reads the name and type alone. And the
/// validator finds each answer and each denial Secure, with the keys of the root as the anchor.
/// A referral carries the DS set or the NSEC of its cut as its evidence: an answer from below
/// `com` is Secure through it, and one from below `net` is proven Insecure. An RRSIG question
/// judges nothing, as for any server, so its answer is left `Unchecked`.
///
/// Breaks: send the NSEC of the apex for every NXDOMAIN, and the denial of `foo.` is Bogus. Send
/// the NSEC of `com` in its referral in place of its DS set, and an answer below `com` is no longer
/// Secure. Look up the cut by the whole name, and a name below a cut reads as an NXDOMAIN. A
/// referral with AA set is not among them: the reader reads an NS set with no SOA as a referral
/// whatever AA says, so the tests of the referral rows hold AA.
#[test]
fn property_each_reply_reads_as_a_root_server_and_validates() {
    let scratch = today();
    let judge = Judge::new(&scratch);
    let root = Name::root();
    let mut draw = rand::rngs::StdRng::seed_from_u64(0x0007_2007);
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for _ in 0..2_000 {
        let mut asked = question(".", random_type(&mut draw));
        asked.name = random_name(&mut draw);
        if draw.random_bool(0.05) {
            asked.qclass = Class::CH;
        }
        let reply = scratch.index.reply(&asked);
        assert_header(&reply, &asked);
        let read = Step::read(
            &reply,
            Asked {
                name: &asked.name,
                qtype: asked.qtype,
                zone: &root,
                query: Query::Whole,
            },
            Instant::now(),
        );
        let expect = expected(&asked);
        *seen.entry(format!("{expect:?}")).or_default() += 1;
        let context = format!("{} {} {}", asked.name, asked.qtype, asked.qclass);
        if expect == Expected::Refused {
            assert_eq!(sections(&reply), nothing(), "{context}");
        }
        match (&expect, &read.step) {
            (Expected::Refused, Step::Useless(Useless::Failed(Rcode::REFUSED))) => {}
            // The reader asks for class IN before it reads the code.
            (Expected::Refused, Step::Useless(Useless::OtherQuestion))
                if asked.qclass != Class::IN =>
            {
                assert_eq!(reply.rcode(), Rcode::REFUSED, "{context}");
            }
            (Expected::Answer, Step::Answered { .. }) => {
                let validation = judge.verdict(&reply, &asked, Speaker::Zone(root.clone()));
                match asked.qtype == RecordType::RRSIG {
                    true => assert_eq!(validation, Validation::Unchecked, "{context}"),
                    false => assert_eq!(validation, Validation::Secure, "{context}"),
                }
            }
            (Expected::NoData | Expected::NoName, Step::Denied { denial, .. }) => {
                let kind = match expect {
                    Expected::NoName => DenialKind::NoName,
                    _ => DenialKind::NoData,
                };
                assert_eq!(denial.kind, kind, "{context}");
                // The chase judges nothing for an RRSIG question, so the NXDOMAIN of one, which
                // holds the same records whatever the type, is judged as the denial of a TXT.
                let judged = match asked.qtype == RecordType::RRSIG {
                    true => Question {
                        qtype: RecordType::TXT,
                        ..asked.clone()
                    },
                    false => asked.clone(),
                };
                let validation = judge.verdict(&reply, &judged, Speaker::Zone(root.clone()));
                assert_eq!(validation, Validation::Secure, "{context}");
            }
            (Expected::Referral(cut), Step::Referred(delegation)) => {
                assert_eq!(delegation.apex(), &name(cut), "{context}");
                let zone = name(cut);
                let child = question(&asked.name.to_string(), RecordType::TXT);
                let text = dns_proto::TxtData::new(b"\x02ok").unwrap().into_owned();
                let txt = Record::new(
                    child.name.clone(),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Txt(text),
                );
                let answers = match *cut {
                    "com" => {
                        assert!(
                            matches!(delegation.signer(), Signer::Signed { .. }),
                            "{context}"
                        );
                        scratch.com.sign(vec![txt])
                    }
                    _ => {
                        assert!(
                            matches!(delegation.signer(), Signer::Unsigned { .. }),
                            "{context}"
                        );
                        vec![txt]
                    }
                };
                let answer = child_answer(&child, answers);
                let validation = judge.verdict(&answer, &child, Speaker::Zone(zone));
                let proven = match *cut {
                    "com" => Validation::Secure,
                    _ => Validation::Insecure(Unsigned::Proved),
                };
                assert_eq!(validation, proven, "{context}");
            }
            (expect, step) => panic!("{context}: expected {expect:?}, read {step:?}"),
        }
    }
    // Each kind of reply came up often enough to mean something.
    for kind in [
        "Refused",
        "Answer",
        "NoData",
        "NoName",
        "Referral(\"com\")",
        "Referral(\"net\")",
    ] {
        assert!(
            seen.get(kind).is_some_and(|&count| count >= 30),
            "{kind}: {seen:?}"
        );
    }
}

/// Write the fuzz seeds for `local_root_reply`, where somebody asks for them:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p resolver seeds`. Each seed is one message: its
/// records are the copy, and its questions are asked of it. Without the variable this writes
/// nothing.
#[test]
fn seeds_for_the_local_root_reply() {
    if std::env::var("TADORU_WRITE_FUZZ_SEEDS").is_err() {
        return;
    }
    let to = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/local_root_reply");
    std::fs::create_dir_all(&to).expect("a place for the seeds");
    let scratch = today();
    let records = &scratch.records;
    let questions = [
        (".", RecordType::NS),
        ("com", RecordType::DS),
        ("net", RecordType::DS),
        ("www.com", RecordType::A),
        ("foo", RecordType::A),
        ("aaa", RecordType::A),
        (".", RecordType::RRSIG),
        (".", RecordType::AXFR),
    ];
    for (file, asked) in [("root", &questions[..]), ("priming", &questions[..1])] {
        let mut message = Message::query(0, Opcode::QUERY, question(asked[0].0, asked[0].1));
        message.questions = asked
            .iter()
            .map(|(owner, qtype)| question(owner, *qtype))
            .collect();
        message.answers = records.clone();
        let mut seed = Vec::new();
        message.write(&mut seed).expect("a message this test built");
        std::fs::write(to.join(file), seed).expect("a seed");
    }
}
