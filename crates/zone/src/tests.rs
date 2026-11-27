#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// The home zone, which every test here reads against.
const HOME: &str = "\
$TTL 300
@       IN SOA  ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )
@       IN NS   ns.home.arpa.
ns      IN A    192.168.1.2
nas     IN A    192.168.1.10
nas     IN AAAA 2001:db8::10
printer IN A    192.168.1.11
files   IN CNAME nas
";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap_or_else(|| panic!("a name this test wrote: {text}"))
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).expect("an id this test wrote")
}

fn home() -> Zone {
    Zone::read(id("home-arpa"), name("home.arpa"), HOME).expect("the home zone")
}

fn read(text: &str) -> Result<Zone, ZoneError> {
    Zone::read(id("home-arpa"), name("home.arpa"), text)
}

/// The same zone with one line added, so a test says what it changed and nothing else.
fn with_line(line: &str) -> Result<Zone, ZoneError> {
    read(&format!("{HOME}{line}\n"))
}

#[test]
fn reads_the_home_zone() {
    let zone = home();
    assert_eq!(zone.id().as_str(), "home-arpa");
    assert_eq!(zone.apex(), &name("home.arpa"));
    assert_eq!(zone.records(), 7);
    assert_eq!(zone.soa().serial, 1);
    assert_eq!(zone.soa().mname, name("ns.home.arpa"));
    assert_eq!(zone.soa().rname, name("admin.home.arpa"));
    assert_eq!(zone.soa().refresh, 3600);
    assert_eq!(zone.soa().retry, 600);
    assert_eq!(zone.soa().expire, 604_800);
    assert_eq!(zone.soa().minimum, 300);
}

#[test]
fn answers_with_the_records_of_the_type_asked_for() {
    let zone = home();
    let Found::Data(records) = zone.look_up(&name("nas.home.arpa"), RecordType::A) else {
        panic!("nas holds an A record");
    };
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].rdata,
        RData::A("192.168.1.10".parse().unwrap()),
        "the address of the file, not another record's"
    );
    assert_eq!(records[0].ttl.seconds(), 300, "from $TTL");

    let Found::Data(records) = zone.look_up(&name("nas.home.arpa"), RecordType::AAAA) else {
        panic!("nas holds an AAAA record too");
    };
    assert_eq!(records.len(), 1);
}

#[test]
fn tells_no_data_from_no_name() {
    let zone = home();
    assert_eq!(
        zone.look_up(&name("printer.home.arpa"), RecordType::AAAA),
        Found::NoData,
        "the name is here and holds no AAAA"
    );
    assert_eq!(
        zone.look_up(&name("nothing.home.arpa"), RecordType::A),
        Found::Missing,
        "the name is not here at all"
    );
    assert_eq!(
        zone.look_up(&name("elsewhere.example"), RecordType::A),
        Found::Missing,
        "a name this zone was never authoritative for"
    );
}

#[test]
fn an_empty_non_terminal_holds_nothing_and_is_still_a_name() {
    let zone = with_line("light.kitchen.iot IN A 192.168.1.30").expect("one name three deep");
    assert_eq!(
        zone.look_up(&name("kitchen.iot.home.arpa"), RecordType::A),
        Found::NoData,
        "something below it exists, so the name exists"
    );
    assert_eq!(
        zone.look_up(&name("iot.home.arpa"), RecordType::A),
        Found::NoData,
        "and so does the name above that"
    );
    assert_eq!(
        zone.look_up(&name("other.iot.home.arpa"), RecordType::A),
        Found::Missing,
        "a name with nothing below it is still missing"
    );
}

#[test]
fn a_wildcard_answers_a_name_below_it_at_any_depth() {
    let zone = with_line("*.iot IN A 192.168.1.99").expect("a wildcard owner compiles");
    let Found::Made(records) = zone.look_up(&name("bulb.iot.home.arpa"), RecordType::A) else {
        panic!("the wildcard covers the name directly below it");
    };
    assert_eq!(
        records[0].name,
        name("bulb.iot.home.arpa"),
        "not *.iot.home.arpa"
    );
    assert_eq!(records[0].rdata, RData::A("192.168.1.99".parse().unwrap()));

    let Found::Made(records) = zone.look_up(&name("a.b.iot.home.arpa"), RecordType::A) else {
        panic!("nothing between the wildcard and this name blocks it");
    };
    assert_eq!(records[0].name, name("a.b.iot.home.arpa"));
}

#[test]
fn a_wildcard_does_not_match_a_name_that_exists() {
    let zone = with_line("* IN A 192.168.1.200").expect("a wildcard at the apex");
    let Found::Data(records) = zone.look_up(&name("nas.home.arpa"), RecordType::A) else {
        panic!("an exact name answers its own data, never the wildcard's");
    };
    assert_eq!(records[0].rdata, RData::A("192.168.1.10".parse().unwrap()));
}

#[test]
fn a_wildcard_answers_nodata_for_a_type_it_does_not_hold() {
    let zone = with_line("*.iot IN A 192.168.1.99").expect("a wildcard owner compiles");
    assert_eq!(
        zone.look_up(&name("bulb.iot.home.arpa"), RecordType::AAAA),
        Found::NoData,
        "the wildcard exists as a name, and NODATA says so rather than NXDOMAIN"
    );
}

/// RFC 4592 section 4.9: a wildcard owner can itself be an empty non-terminal, holding no
/// record of its own because a name below it does. Review found this returning NXDOMAIN,
/// the same defect that the "half a wildcard" argument warned against.
#[test]
fn a_wildcard_that_is_only_an_empty_non_terminal_still_answers_nodata() {
    let zone = with_line("x.* IN A 192.168.1.1").expect("a name below an unowned wildcard");
    assert_eq!(
        zone.look_up(&name("foo.home.arpa"), RecordType::A),
        Found::NoData,
        "*.home.arpa exists because x.*.home.arpa does, so it is a source of synthesis"
    );
    // The name actually below the wildcard is unaffected: an exact match, not a synthesis.
    let Found::Data(records) = zone.look_up(&name("x.*.home.arpa"), RecordType::A) else {
        panic!("x.*.home.arpa is a literal name with its own record");
    };
    assert_eq!(records[0].rdata, RData::A("192.168.1.1".parse().unwrap()));
}

#[test]
fn a_closer_empty_non_terminal_blocks_a_wildcard_above_it() {
    let zone = read(&format!(
        "{HOME}* IN A 192.168.1.200\nlight.kitchen.iot IN A 192.168.1.30\n"
    ))
    .expect("a wildcard beside a name three labels deep");
    // The closest encloser of `other.kitchen.iot.home.arpa` is `kitchen.iot.home.arpa`, an
    // empty non-terminal, not the apex. `*.home.arpa` is not that encloser's own wildcard,
    // so RFC 4592 says the name does not exist, even though a wildcard exists higher up.
    assert_eq!(
        zone.look_up(&name("other.kitchen.iot.home.arpa"), RecordType::A),
        Found::Missing,
        "the wildcard at the apex does not reach past a closer name"
    );
    // A name whose closest encloser really is the apex still gets the wildcard.
    let Found::Made(records) = zone.look_up(&name("elsewhere.home.arpa"), RecordType::A) else {
        panic!("the apex is the closest encloser here, and it holds the wildcard");
    };
    assert_eq!(records[0].rdata, RData::A("192.168.1.200".parse().unwrap()));
}

#[test]
fn a_wildcard_can_hold_a_cname() {
    let zone = with_line("*.iot IN CNAME nas").expect("a wildcard alias compiles");
    let Found::MadeAlias(record) = zone.look_up(&name("bulb.iot.home.arpa"), RecordType::A) else {
        panic!("the wildcard's CNAME is the alias to follow");
    };
    assert_eq!(
        record.name,
        name("bulb.iot.home.arpa"),
        "not *.iot.home.arpa"
    );
    assert_eq!(record.rdata, RData::Cname(name("nas.home.arpa")));
}

#[test]
fn the_wildcard_name_itself_is_an_ordinary_name() {
    let zone = with_line("*.iot IN A 192.168.1.99").expect("a wildcard owner compiles");
    let Found::Data(records) = zone.look_up(&name("*.iot.home.arpa"), RecordType::A) else {
        panic!("a literal query for the wildcard name is an exact match, not a synthesis");
    };
    assert_eq!(records[0].name, name("*.iot.home.arpa"));
}

#[test]
fn a_cname_question_is_answered_with_the_cname() {
    let zone = home();
    let Found::Data(records) = zone.look_up(&name("files.home.arpa"), RecordType::CNAME) else {
        panic!("the alias itself is what was asked for");
    };
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].rdata, RData::Cname(name("nas.home.arpa")));
}

#[test]
fn another_type_at_an_alias_is_the_alias_to_follow() {
    let zone = home();
    let Found::Alias(record) = zone.look_up(&name("files.home.arpa"), RecordType::A) else {
        panic!("an A question at an alias gives the alias");
    };
    assert_eq!(record.rdata, RData::Cname(name("nas.home.arpa")));
}

#[test]
fn any_answers_with_everything_the_name_holds() {
    let zone = home();
    let Found::Data(records) = zone.look_up(&name("nas.home.arpa"), RecordType::ANY) else {
        panic!("ANY answers with what is there");
    };
    assert_eq!(records.len(), 2, "the A record and the AAAA record");

    let Found::Data(records) = zone.look_up(&name("files.home.arpa"), RecordType::ANY) else {
        panic!("ANY at an alias answers with the alias");
    };
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].record_type(), RecordType::CNAME);
}

#[test]
fn the_negative_lifetime_is_the_smaller_of_the_two_numbers() {
    // The SOA's own TTL is 60 and its minimum is 300.
    let zone = read("$TTL 300\n@ 60 IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n")
        .expect("a SOA with a lifetime of its own");
    assert_eq!(zone.negative_soa().ttl.seconds(), 60);

    // And the other way round: a minimum of 30 under a TTL of 300.
    let zone = read("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 30 )\n@ IN NS ns\n")
        .expect("a SOA with a small minimum");
    assert_eq!(zone.negative_soa().ttl.seconds(), 30);
    assert_eq!(zone.negative_soa().name, name("home.arpa"));
    assert!(matches!(zone.negative_soa().rdata, RData::Soa(_)));
}

#[test]
fn a_zone_without_a_soa_is_not_a_zone() {
    let refused = read("$TTL 300\nnas IN A 192.168.1.10\n").expect_err("no SOA");
    assert!(matches!(refused, ZoneError::NoSoa { .. }), "{refused}");
    assert!(refused.to_string().contains("home.arpa"), "{refused}");
}

#[test]
fn a_soa_below_the_apex_is_refused() {
    let refused = with_line("iot IN SOA ns admin ( 1 3600 600 604800 300 )")
        .expect_err("a second zone inside the first");
    assert!(matches!(refused, ZoneError::SoaPlace { .. }), "{refused}");
}

#[test]
fn two_soa_records_are_refused() {
    let refused = with_line("@ IN SOA ns admin ( 2 3600 600 604800 300 )")
        .expect_err("two answers to what the zone is");
    assert!(
        matches!(refused, ZoneError::TwoSoa { found: 2, .. }),
        "{refused}"
    );
}

/// The home zone with `lines` added, built through `compile`. `extra` holds records that a test
/// builds in code rather than writes as a line.
fn compiled(lines: &str, extra: Vec<Record<'static>>) -> Result<Zone, ZoneError> {
    let apex = name("home.arpa");
    let file = master::read(&format!("{HOME}{lines}"), &apex).expect("lines that read");
    let mut records = file.records;
    records.extend(extra);
    Zone::compile(id("home-arpa"), apex, records, file.anames)
}

/// One record from the text of its data, built in code beside the master file.
fn record(owner: &str, rtype: RecordType, data: &str) -> Record<'static> {
    let words: Vec<dns_proto::text::Word> = data
        .split(' ')
        .map(|word| dns_proto::text::Word::new(word, false))
        .collect();
    let rdata = RData::from_text(rtype, &words, &name("home.arpa")).expect("data that reads");
    Record::new(
        name(owner),
        dns_proto::Class::IN,
        Ttl::new(300).unwrap(),
        rdata,
    )
}

/// Two cuts, one with its own server below it and one that names the server of the other.
const CUTS: &str = "\
lab        IN NS ns.lab
lab        IN NS ns.iot
lab        IN NS ns
ns.lab     IN A  192.168.5.2
ns.lab     IN AAAA 2001:db8::5:2
iot        IN NS ns.iot
ns.iot     IN A  192.168.6.2
";

fn addresses<'r>(records: impl Iterator<Item = &'r Record<'static>>) -> Vec<String> {
    records
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect()
}

#[test]
fn a_cut_holds_its_ns_set_its_ds_set_and_its_glue() {
    let ds = record(
        "lab.home.arpa",
        RecordType::DS,
        "60485 8 2 3E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566",
    );
    let zone = compiled(CUTS, vec![ds.clone()]).expect("a zone with two cuts");
    let lab = &zone.cuts[&key_of(&name("lab.home.arpa"))];
    assert_eq!(lab.name(), &name("lab.home.arpa"));
    assert_eq!(lab.ns().len(), 3);
    assert_eq!(lab.ds(), [ds]);
    assert_eq!(
        addresses(lab.glue()),
        [
            "ns.lab.home.arpa. 192.168.5.2",
            "ns.lab.home.arpa. 2001:db8::5:2"
        ]
    );
    // `ns.home.arpa` is data of this zone, so it is no glue. `ns.iot` sits below the other cut.
    assert_eq!(
        addresses(lab.sibling_glue()),
        ["ns.iot.home.arpa. 192.168.6.2"]
    );
    let iot = &zone.cuts[&key_of(&name("iot.home.arpa"))];
    assert_eq!(addresses(iot.glue()), ["ns.iot.home.arpa. 192.168.6.2"]);
    assert_eq!(iot.sibling_glue().count(), 0);
    // One set of glue for `ns.iot`, which both cuts share rather than copy.
    assert!(Arc::ptr_eq(&lab.sibling[0], &iot.in_domain[0]));
    assert!(iot.ds().is_empty());
}

/// Two zones compiled from one file are equal, and a change to one glue address makes them
/// differ. The cuts compare the glue by owner, and the zone compares the glue itself.
#[test]
fn a_zone_with_cuts_compares_its_glue_once() {
    let zone = compiled(CUTS, Vec::new()).expect("a zone with two cuts");
    assert_eq!(zone, compiled(CUTS, Vec::new()).expect("the same zone"));
    let moved = CUTS.replace("192.168.6.2", "192.168.6.3");
    let other = compiled(&moved, Vec::new()).expect("one glue address moved");
    assert_eq!(
        zone.cuts[&key_of(&name("lab.home.arpa"))],
        other.cuts[&key_of(&name("lab.home.arpa"))],
        "the cuts name the same owners"
    );
    assert_ne!(zone, other);
}

/// A name at or below a cut is not data of this zone, and each record is held once.
#[test]
fn the_records_of_a_cut_are_not_data_of_the_zone() {
    let zone = compiled(CUTS, Vec::new()).expect("a zone with two cuts");
    for owner in ["lab.home.arpa", "ns.lab.home.arpa", "ns.iot.home.arpa"] {
        assert!(zone.held(&name(owner)).is_none(), "{owner}");
        assert!(
            !zone.empty.contains(&key_of(&name(owner))),
            "{owner} is no empty non-terminal"
        );
    }
    let lines = master::read(&format!("{HOME}{CUTS}"), &name("home.arpa"))
        .unwrap()
        .records;
    assert_eq!(zone.records(), lines.len());
    let mut held: Vec<String> = zone.holds().map(ToString::to_string).collect();
    let mut written: Vec<String> = lines.iter().map(ToString::to_string).collect();
    held.sort();
    written.sort();
    assert_eq!(held, written);
}

/// The names above a cut exist, so a question for one is NODATA rather than NXDOMAIN, as RFC
/// 4592 and BIND have it. NXDOMAIN tells a resolver that follows RFC 8020 that the cut is gone.
#[test]
fn the_names_above_a_cut_exist() {
    let zone = compiled("a.b IN NS ns.a.b\nns.a.b IN A 192.168.7.2\n", Vec::new()).expect("a cut");
    assert_eq!(
        zone.look_up(&name("b.home.arpa"), RecordType::A),
        Found::NoData
    );
}

/// The owner of a cut is an existing name, so a wildcard above it does not cover a name below
/// it.
#[test]
fn the_owner_of_a_cut_is_the_closest_encloser() {
    let zone = compiled(&format!("{CUTS}* IN TXT \"any\"\n"), Vec::new()).expect("a cut");
    assert!(matches!(
        zone.wildcard_source(&name("www.lab.home.arpa")),
        WildcardSource::None
    ));
    assert!(matches!(
        zone.wildcard_source(&name("other.home.arpa")),
        WildcardSource::Data(_)
    ));
    let lab = &zone.cuts[&key_of(&name("lab.home.arpa"))];
    assert_eq!(
        zone.look_up(&name("lab.home.arpa"), RecordType::TXT),
        Found::Referral(lab)
    );
    assert_eq!(
        zone.look_up(&name("www.lab.home.arpa"), RecordType::TXT),
        Found::Referral(lab)
    );
}

/// A SHA-256 digest of the right length, for a DS record that passes.
const SHA256: &str = "3E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566";

fn refusal(lines: &str, extra: Vec<Record<'static>>) -> ZoneError {
    compiled(lines, extra).expect_err("a zone this test expects refused")
}

#[test]
fn a_cut_that_no_resolver_can_follow_is_refused() {
    let refused = refusal("sub IN NS ns1.sub\nsub IN NS ns2.sub\n", Vec::new());
    let ZoneError::NoGlue { cut, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(cut, &name("sub.home.arpa"));
}

/// Two cuts whose servers sit below each other, with no glue, are a loop that no resolver
/// leaves (RFC 9471 section 2.3). Glue at one end, or a server outside the zone at the end of
/// the chain, opens it.
#[test]
fn a_loop_of_sibling_cuts_without_glue_is_refused() {
    let loop_of_two = "a IN NS ns.b\nb IN NS ns.a\n";
    let refused = refusal(loop_of_two, Vec::new());
    let ZoneError::NoGlue { cut, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(
        cut,
        &name("a.home.arpa"),
        "the first cut in the order of the keys"
    );
    // A server inside its own cut does not open the loop either.
    assert!(matches!(
        refusal("a IN NS ns.b\na IN NS ns.a\nb IN NS ns.a\n", Vec::new()),
        ZoneError::NoGlue { .. }
    ));
    let zone = compiled(&format!("{loop_of_two}ns.a IN A 192.168.9.1\n"), Vec::new())
        .expect("glue at one end");
    assert!(zone.warnings().is_empty());
    let zone = compiled("a IN NS ns.b\nb IN NS ns.example.org.\n", Vec::new())
        .expect("a chain that ends outside the zone");
    assert!(zone.warnings().is_empty());
}

#[test]
fn a_cut_is_found_at_its_owner_alone() {
    let zone = compiled(CUTS, Vec::new()).expect("cuts");
    assert!(zone.cut_at(&name("lab.home.arpa")).is_some());
    assert!(zone.cut_at(&name("www.lab.home.arpa")).is_none());
    assert!(zone.cut_at(&name("home.arpa")).is_none());
    assert!(home().cut_at(&name("lab.home.arpa")).is_none());
}

/// A name at a cut or below it gets the referral, the glue owner too, and a wildcard above the
/// cut does not cross it (RFC 4592 section 2.2). The DS question at the cut is data of this
/// zone.
#[test]
fn a_name_at_or_below_a_cut_gets_the_referral() {
    let ds = record(
        "lab.home.arpa",
        RecordType::DS,
        &format!("60485 8 2 {SHA256}"),
    );
    let zone = compiled(&format!("{CUTS}* IN A 192.0.2.1\n"), vec![ds.clone()]).expect("cuts");
    let lab = &zone.cuts[&key_of(&name("lab.home.arpa"))];
    for (owner, rtype) in [
        ("lab.home.arpa", RecordType::NS),
        ("lab.home.arpa", RecordType::A),
        ("lab.home.arpa", RecordType::ANY),
        ("ns.lab.home.arpa", RecordType::A),
        ("deep.www.lab.home.arpa", RecordType::A),
    ] {
        assert_eq!(
            zone.look_up(&name(owner), rtype),
            Found::Referral(lab),
            "{owner}"
        );
    }
    assert_eq!(
        zone.look_up(&name("lab.home.arpa"), RecordType::DS),
        Found::Data(&[ds][..])
    );
    // No DS set at the other cut, so the DS question there is NODATA.
    assert_eq!(
        zone.look_up(&name("iot.home.arpa"), RecordType::DS),
        Found::NoData
    );
    // Below a cut, the DS question is the zone below's.
    assert!(matches!(
        zone.look_up(&name("x.lab.home.arpa"), RecordType::DS),
        Found::Referral(_)
    ));
    // The wildcard still answers outside the cuts.
    assert!(matches!(
        zone.look_up(&name("other.home.arpa"), RecordType::A),
        Found::Made(_)
    ));
}

/// A DNAME maps a name below its owner into a CNAME with the DNAME's lifetime (RFC 6672
/// section 3.1), and the owner answers as any other name.
#[test]
fn a_name_below_a_dname_owner_is_rewritten() {
    let mapping = dname("old.home.arpa", "home.example.");
    let zone = compiled("", vec![mapping.clone()]).expect("a DNAME");
    let Found::Rewritten {
        dname: found,
        alias,
    } = zone.look_up(&name("Nas.old.home.arpa"), RecordType::A)
    else {
        panic!("a rewrite");
    };
    assert_eq!(found, &mapping);
    // Exact, because `Name` compares without case, and the answer keeps the case of the
    // question.
    assert!(
        alias.name.eq_exact(&name("Nas.old.home.arpa")),
        "{}",
        alias.name
    );
    assert_eq!(alias.ttl, mapping.ttl);
    assert_eq!(alias.class, mapping.class);
    let RData::Cname(target) = &alias.rdata else {
        panic!("a CNAME");
    };
    assert!(target.eq_exact(&name("Nas.home.example")), "{target}");
    assert_eq!(
        zone.look_up(&name("old.home.arpa"), RecordType::DNAME),
        Found::Data(&[mapping][..])
    );
    assert_eq!(
        zone.look_up(&name("old.home.arpa"), RecordType::A),
        Found::NoData
    );
}

/// A DNAME at the apex maps every name below it, and the apex answers its own records.
#[test]
fn a_dname_at_the_apex_maps_every_name_below_it() {
    let zone = zone_at("home.arpa", vec![dname("home.arpa", "home.example.")]);
    assert!(matches!(
        zone.look_up(&name("nas.home.arpa"), RecordType::A),
        Found::Rewritten { .. }
    ));
    assert!(matches!(
        zone.look_up(&name("home.arpa"), RecordType::SOA),
        Found::Data(_)
    ));
}

/// A mapping longer than a name can be is YXDOMAIN (RFC 6672 section 2.2).
#[test]
fn a_mapping_past_255_octets_is_too_long() {
    let target = format!(
        "{}.{}.{}.{}.example.",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(40)
    );
    let mapping = dname("old.home.arpa", &target);
    let zone = compiled("", vec![mapping.clone()]).expect("a long target");
    let query = format!("{}.old.home.arpa", "x".repeat(20));
    assert_eq!(
        zone.look_up(&name(&query), RecordType::A),
        Found::TooLong(&mapping)
    );
    assert!(matches!(
        zone.look_up(&name("x.old.home.arpa"), RecordType::A),
        Found::Rewritten { .. }
    ));
}

/// A server inside the cut with no address, beside a server outside it, is a warning.
#[test]
fn a_server_without_glue_beside_a_reachable_one_is_a_warning() {
    let zone = compiled("sub IN NS ns1.sub\nsub IN NS ns.example.org.\n", Vec::new())
        .expect("a cut a resolver can follow");
    assert_eq!(
        zone.warnings(),
        [ZoneWarning::Unreachable {
            id: id("home-arpa"),
            cut: name("sub.home.arpa"),
            server: name("ns1.sub.home.arpa"),
        }]
    );
    assert!(home().warnings().is_empty());
}

/// An SVCB or HTTPS record in AliasMode with keys is served with them, and is a warning (RFC
/// 9460 section 2.4.2). One in ServiceMode, or in AliasMode with no keys, is none.
#[test]
fn an_alias_mode_record_with_keys_is_a_warning() {
    let zone = compiled(
        "www IN HTTPS 0 cdn.example.net. alpn=h2\n\
             @ IN HTTPS 1 . alpn=h2\n\
             svc IN SVCB 0 svc.example.net.\n\
             _8443._foo IN SVCB 0 svc.example.net. port=8443\n",
        Vec::new(),
    )
    .expect("records that a client reads");
    let mut warned: Vec<String> = zone.warnings().iter().map(ToString::to_string).collect();
    warned.sort();
    assert_eq!(
        warned,
        [
            "zone home-arpa holds a HTTPS record at www.home.arpa. in AliasMode with keys. A \
                 client ignores the keys of a record with priority 0",
            "zone home-arpa holds a SVCB record at _8443._foo.home.arpa. in AliasMode with \
                 keys. A client ignores the keys of a record with priority 0",
        ]
    );
    let Found::Data(records) = zone.look_up(&name("www.home.arpa"), RecordType::HTTPS) else {
        panic!("the record is served");
    };
    assert!(matches!(&records[0].rdata, RData::Https(binding) if binding.params().len() == 1));
}

/// A server named by its own cut gets its glue, at the owner of the cut itself.
#[test]
fn a_server_at_its_own_cut_gets_its_glue() {
    let zone = compiled("sub IN NS sub\nsub IN A 192.168.8.2\n", Vec::new())
        .expect("a cut that is its own server");
    let cut = &zone.cuts[&key_of(&name("sub.home.arpa"))];
    assert_eq!(addresses(cut.glue()), ["sub.home.arpa. 192.168.8.2"]);
    assert!(zone.warnings().is_empty());
}

#[test]
fn data_below_a_dname_owner_is_refused() {
    let dname = || record("old.home.arpa", RecordType::DNAME, "home.example.");
    for lines in [
        "x.old IN A 192.168.9.1\n",
        "x.old IN NS ns.example.org.\n",
        "a.b.old IN TXT \"x\"\n",
    ] {
        let refused = refusal(lines, vec![dname()]);
        let ZoneError::BelowDname { dname: owner, .. } = &refused else {
            panic!("{lines}: {refused}");
        };
        assert_eq!(owner, &name("old.home.arpa"));
    }
    // At the apex, a DNAME maps every name below it, so the names of the zone go.
    let apex = record("home.arpa", RecordType::DNAME, "home.example.");
    assert!(matches!(
        refusal("", vec![apex]),
        ZoneError::BelowDname { .. }
    ));
}

#[test]
fn a_name_holds_one_dname_and_no_alias_beside_it() {
    let one = record("old.home.arpa", RecordType::DNAME, "home.example.");
    let two = record("old.home.arpa", RecordType::DNAME, "home.test.");
    assert!(matches!(
        refusal("", vec![one.clone(), two]),
        ZoneError::TwoDnames { .. }
    ));
    assert!(matches!(
        refusal("old IN CNAME nas\n", vec![one]),
        ZoneError::DnameAtAlias { .. }
    ));
}

#[test]
fn a_dname_at_a_cut_or_a_wildcard_is_refused() {
    let at_cut = record("lab.home.arpa", RecordType::DNAME, "home.example.");
    assert!(matches!(
        refusal(CUTS, vec![at_cut]),
        ZoneError::DnameAtCut { .. }
    ));
    let wildcard = record("*.w.home.arpa", RecordType::DNAME, "home.example.");
    assert!(matches!(
        refusal("", vec![wildcard]),
        ZoneError::WildcardDname { .. }
    ));
}

#[test]
fn a_wildcard_cannot_be_a_cut() {
    assert!(matches!(
        refusal("*.w IN NS ns.example.org.\n", Vec::new()),
        ZoneError::WildcardCut {
            rtype: RecordType::NS,
            ..
        }
    ));
    let ds = record("*.w.home.arpa", RecordType::DS, &format!("1 8 2 {SHA256}"));
    assert!(matches!(
        refusal("", vec![ds]),
        ZoneError::WildcardCut {
            rtype: RecordType::DS,
            ..
        }
    ));
}

/// A DS set belongs at a cut. At the apex, it belongs to the parent zone.
#[test]
fn a_ds_record_away_from_a_cut_is_refused() {
    for owner in ["home.arpa", "nas.home.arpa"] {
        let ds = record(owner, RecordType::DS, &format!("1 8 2 {SHA256}"));
        let refused = refusal("", vec![ds]);
        let ZoneError::DsPlace { name: at, .. } = &refused else {
            panic!("{owner}: {refused}");
        };
        assert_eq!(at, &name(owner));
    }
}

/// A digest of the wrong length for its type, and an empty one. A type that fixes no length
/// takes any digest.
#[test]
fn a_ds_digest_of_the_wrong_length_is_refused() {
    for digest in [&SHA256[2..], ""] {
        let ds = record(
            "lab.home.arpa",
            RecordType::DS,
            format!("1 8 2 {digest}").trim_end(),
        );
        let refused = refusal(CUTS, vec![ds]);
        let ZoneError::DsDigestLength {
            bytes, expected, ..
        } = &refused
        else {
            panic!("{digest}: {refused}");
        };
        assert_eq!((*bytes, *expected), (digest.len() / 2, 32));
    }
    let other = record("lab.home.arpa", RecordType::DS, "1 8 200 0A0B");
    assert!(compiled(CUTS, vec![other]).is_ok());
}

/// The zone alone, as `tadoru config validate` reads one, and the set of that one zone refuse
/// the same target with the same refusal.
fn refused_alone_and_in_the_set(lines: &str, extra: Vec<Record<'static>>) -> ZoneError {
    let zone = compiled(lines, extra).expect("a zone that compiles");
    let alone = zone.check_targets().expect_err(lines);
    let set = Zones::new(vec![zone], Served::Upstream).expect_err(lines);
    assert_eq!(alone, set, "{lines}");
    alone
}

/// An NS, MX, SRV or PTR target that is an alias is refused (RFC 2181 sections 10.2 and 10.3),
/// whether a CNAME owns it or a wildcard CNAME covers it, in the zone of the record and in
/// another zone of the set. A target outside the set is not checked.
#[test]
fn a_target_that_is_an_alias_is_refused() {
    for (lines, owner, rtype, target) in [
        (
            "@ IN MX 10 files\n",
            "home.arpa",
            RecordType::MX,
            "files.home.arpa",
        ),
        (
            "_sip._udp IN SRV 0 5 5060 files\n",
            "_sip._udp.home.arpa",
            RecordType::SRV,
            "files.home.arpa",
        ),
        (
            "sub IN NS files\n",
            "sub.home.arpa",
            RecordType::NS,
            "files.home.arpa",
        ),
        (
            "p IN PTR files\n",
            "p.home.arpa",
            RecordType::PTR,
            "files.home.arpa",
        ),
        (
            "*.w IN CNAME nas\n@ IN MX 10 mail.w\n",
            "home.arpa",
            RecordType::MX,
            "mail.w.home.arpa",
        ),
    ] {
        assert_eq!(
            refused_alone_and_in_the_set(lines, Vec::new()),
            ZoneError::TargetIsAlias {
                id: id("home-arpa"),
                name: name(owner),
                rtype,
                target: name(target),
            },
            "{lines}"
        );
    }
    for lines in [
        "@ IN MX 10 nas\n",
        "@ IN MX 10 mx.example.org.\n",
        "@ IN MX 0 .\n",
        // A real name beats the wildcard above it.
        "*.w IN CNAME nas\nmail.w IN A 192.168.1.9\n@ IN MX 10 mail.w\n",
    ] {
        let zone = compiled(lines, Vec::new()).expect(lines);
        assert!(zone.check_targets().is_ok(), "{lines}");
        assert!(Zones::new(vec![zone], Served::Upstream).is_ok(), "{lines}");
    }

    // The alias in another zone of the set.
    let home = compiled("@ IN MX 10 mail.example.test.\n", Vec::new()).expect("home");
    assert!(
        home.check_targets().is_ok(),
        "a target outside the zone alone"
    );
    let other = Zone::read(
        id("example-test"),
        name("example.test"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             mail IN CNAME mx.example.org.\n",
    )
    .expect("a zone with an alias");
    let refused = Zones::new(vec![home, other], Served::Upstream).expect_err("an alias");
    assert!(
        matches!(&refused, ZoneError::TargetIsAlias { target, .. } if *target == name("mail.example.test")),
        "{refused}"
    );

    // A deeper zone of the set holds the target, so the set reads, and the zone alone does
    // not.
    let home = compiled(
        "@ IN MX 10 host.iot.home.arpa.\nhost.iot IN CNAME nas\n",
        Vec::new(),
    )
    .expect("home");
    assert!(home.check_targets().is_err());
    let iot = Zone::read(
        id("iot"),
        name("iot.home.arpa"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             host IN A 192.168.1.20\n",
    )
    .expect("a deeper zone");
    assert!(Zones::new(vec![home, iot], Served::Upstream).is_ok());

    // A record whose owner a deeper zone of the set answers for is never served, so its target
    // is not checked.
    let home = compiled("x.iot IN MX 10 files\n", Vec::new()).expect("home");
    assert!(home.check_targets().is_err());
    let iot = Zone::read(
        id("iot"),
        name("iot.home.arpa"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             x IN MX 10 mx.example.org.\n",
    )
    .expect("a deeper zone");
    assert!(Zones::new(vec![home, iot], Served::Upstream).is_ok());

    // A built-in zone that an operator's zone above it shadows is not checked: its own NS
    // target would read the operator's alias.
    let reverse = Zone::read(
        id("in-addr"),
        name("in-addr.arpa"),
        "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.home.arpa.\n10 IN CNAME ns.home.arpa.\n",
    )
    .expect("an operator's zone above a built-in one");
    assert!(Zones::new(vec![reverse], Served::Locally).is_ok());
}

/// The owners of a zone with ANAME records, each as its name, its lifetime and its targets.
fn aname_owners(zone: &Zone) -> Vec<(String, u32, Vec<String>)> {
    zone.anames()
        .into_iter()
        .map(|owner| {
            (
                owner.name().to_string(),
                owner.ttl().seconds(),
                owner.targets().iter().map(ToString::to_string).collect(),
            )
        })
        .collect()
}

/// The ANAME records of one name read as one set, apart from the records: the smallest lifetime,
/// and each target once in the order of the file. A name that holds an ANAME alone is a name of
/// the zone, and so is each empty name above it.
#[test]
fn an_aname_reads_apart_from_the_records() {
    let zone = compiled(
        "@ IN ANAME lb.example.net.\n@ 60 IN ANAME lb2.example.net.\n\
             @ IN ANAME LB.example.net.\n*.w IN ANAME lb.example.net.\n",
        Vec::new(),
    )
    .expect("a zone with ANAME records");
    assert_eq!(zone.records(), home().records());
    assert_eq!(
        aname_owners(&zone),
        vec![
            (
                String::from("*.w.home.arpa."),
                300,
                vec![String::from("lb.example.net.")]
            ),
            (
                String::from("home.arpa."),
                60,
                vec![
                    String::from("lb.example.net."),
                    String::from("lb2.example.net.")
                ]
            ),
        ]
    );
    // `*.w` and the empty name `w` above it.
    assert_eq!(zone.names(), home().names() + 2);
    assert_eq!(
        zone.look_up(&name("w.home.arpa"), RecordType::A),
        Found::NoData
    );
    assert_eq!(
        zone.look_up(&name("*.w.home.arpa"), RecordType::MX),
        Found::NoData
    );
    assert!(zone.check_targets().is_ok());
    assert!(Zones::new(vec![zone], Served::Upstream).is_ok());
}

/// An A, AAAA or ANY question at an ANAME owner reads the set of the owner, and every other
/// type reads the zone. ANY carries the other records of the owner, and an owner of an ANAME
/// alone carries none. A DNAME at the owner maps the names below it, not the owner.
#[test]
fn an_address_question_at_an_aname_owner_reads_its_set() {
    let dname = record("old.home.arpa", RecordType::DNAME, "home.example.");
    let zone = compiled(
        "@ IN ANAME lb.example.net.\nalone IN ANAME lb.example.net.\n\
             old IN ANAME lb.example.net.\n",
        vec![dname],
    )
    .expect("a zone with ANAME owners");
    let apex = name("home.arpa");
    let held = zone.held(&apex).expect("the apex").records.clone();
    for (asked, rtype, data) in [
        ("home.arpa", RecordType::A, Vec::new()),
        ("home.arpa", RecordType::AAAA, Vec::new()),
        ("home.arpa", RecordType::ANY, held),
        ("alone.home.arpa", RecordType::A, Vec::new()),
        ("alone.home.arpa", RecordType::ANY, Vec::new()),
        ("old.home.arpa", RecordType::AAAA, Vec::new()),
    ] {
        let owner = name(asked);
        assert_eq!(
            zone.look_up(&owner, rtype),
            Found::Flattened {
                owner: &owner,
                data: Cow::Owned(data),
            },
            "{rtype} at {asked}"
        );
    }
    assert!(matches!(
        zone.look_up(&apex, RecordType::SOA),
        Found::Data(_)
    ));
    assert_eq!(
        zone.look_up(&name("alone.home.arpa"), RecordType::MX),
        Found::NoData
    );
    assert!(matches!(
        zone.look_up(&name("x.old.home.arpa"), RecordType::A),
        Found::Rewritten { .. }
    ));
}

/// A name that a wildcard owner of an ANAME covers reads the set of the wildcard owner. ANY
/// carries the other records of the wildcard, named for the name that was asked for, and every
/// other type answers as a wildcard does. A name that exists answers for itself.
#[test]
fn a_name_under_a_wildcard_aname_reads_the_set_of_the_wildcard() {
    let zone = compiled(
        "*.w IN ANAME lb.example.net.\n*.w IN MX 10 nas\nb.w IN A 192.168.1.9\n\
             *.v IN ANAME lb.example.net.\n",
        Vec::new(),
    )
    .expect("a zone with wildcard ANAME owners");
    let asked = name("a.w.home.arpa");
    let wildcard = name("*.w.home.arpa");
    let mx = Record::new(
        asked.clone(),
        dns_proto::Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Mx {
            preference: 10,
            exchange: name("nas.home.arpa"),
        },
    );
    assert_eq!(
        zone.look_up(&asked, RecordType::A),
        Found::Flattened {
            owner: &wildcard,
            data: Cow::Owned(Vec::new()),
        }
    );
    assert_eq!(
        zone.look_up(&asked, RecordType::ANY),
        Found::Flattened {
            owner: &wildcard,
            data: Cow::Owned(vec![mx.clone()]),
        }
    );
    assert_eq!(zone.look_up(&asked, RecordType::MX), Found::Made(vec![mx]));
    assert_eq!(zone.look_up(&asked, RecordType::TXT), Found::NoData);
    assert!(matches!(
        zone.look_up(&name("b.w.home.arpa"), RecordType::A),
        Found::Data(_)
    ));
    let under = name("x.y.v.home.arpa");
    assert_eq!(
        zone.look_up(&under, RecordType::AAAA),
        Found::Flattened {
            owner: &name("*.v.home.arpa"),
            data: Cow::Owned(Vec::new()),
        }
    );
    assert_eq!(zone.look_up(&under, RecordType::MX), Found::NoData);
}

/// An ANAME where the zone cannot hold one is refused: beside an address or an alias, at or
/// below a cut, below a DNAME owner, and past eight records at one name. An ANAME at a DNAME
/// owner and one beside other data reads.
#[test]
fn an_aname_where_the_zone_cannot_hold_one_is_refused() {
    let dname = || record("old.home.arpa", RecordType::DNAME, "home.example.");
    let nine: String = (1..=9)
        .map(|at| format!("many IN ANAME lb{at}.example.net.\n"))
        .collect();
    let doubled: String = (1..=8)
        .map(|at| format!("many IN ANAME lb{at}.example.net.\n"))
        .chain([String::from("many IN ANAME lb1.example.net.\n")])
        .collect();
    for (lines, extra, owner) in [
        ("nas IN ANAME lb.example.net.\n", Vec::new(), "nas"),
        (
            "v6 IN AAAA 2001:db8::1\nv6 IN ANAME lb.example.net.\n",
            Vec::new(),
            "v6",
        ),
        ("files IN ANAME lb.example.net.\n", Vec::new(), "files"),
        (
            "*.w IN A 192.168.1.9\n*.w IN ANAME lb.example.net.\n",
            Vec::new(),
            "*.w",
        ),
        (
            &format!("{CUTS}lab IN ANAME lb.example.net.\n"),
            Vec::new(),
            "lab",
        ),
        (
            &format!("{CUTS}www.lab IN ANAME lb.example.net.\n"),
            Vec::new(),
            "www.lab",
        ),
        ("x.old IN ANAME lb.example.net.\n", vec![dname()], "x.old"),
        (&nine, Vec::new(), "many"),
        (&doubled, Vec::new(), "many"),
    ] {
        let refused = refusal(lines, extra);
        assert!(
            matches!(&refused, ZoneError::AnamePlace { name: found, .. }
                if *found == name(&format!("{owner}.home.arpa"))),
            "{lines}: {refused}"
        );
    }
    let eight: String = (1..=8)
        .map(|at| format!("many IN ANAME lb{at}.example.net.\n"))
        .collect();
    for (lines, extra) in [
        ("old IN ANAME lb.example.net.\n", vec![dname()]),
        ("@ IN ANAME lb.example.net.\n@ IN MX 10 nas\n", Vec::new()),
        (eight.as_str(), Vec::new()),
    ] {
        assert!(compiled(lines, extra).is_ok(), "{lines}");
    }
    // Eight records with one target twice: the limit counts the records, and the set holds
    // the target once.
    let twice: String = (1..=7)
        .map(|at| format!("many IN ANAME lb{at}.example.net.\n"))
        .chain([String::from("many IN ANAME lb1.example.net.\n")])
        .collect();
    let zone = compiled(&twice, Vec::new()).expect("eight records");
    assert_eq!(zone.anames()[0].targets().len(), 7);
    assert!(matches!(
        refusal("lb.example.net. IN ANAME lb2.example.net.\n", Vec::new()),
        ZoneError::Outside { .. }
    ));
}

/// A target that leads to an ANAME owner is refused: another owner, a name that a wildcard
/// owner covers, and an owner at the end of a CNAME or a DNAME. The zone alone and the set refuse
/// it the same way.
#[test]
fn a_target_that_leads_to_an_aname_is_refused() {
    let dname = || record("old.home.arpa", RecordType::DNAME, "home.arpa.");
    for (lines, extra, owner, target) in [
        (
            "@ IN ANAME www\nwww IN ANAME lb.example.net.\n",
            Vec::new(),
            "home.arpa",
            "www.home.arpa",
        ),
        (
            "*.w IN ANAME foo.w\n",
            Vec::new(),
            "*.w.home.arpa",
            "foo.w.home.arpa",
        ),
        (
            "*.home.arpa. IN ANAME foo\n",
            Vec::new(),
            "*.home.arpa",
            "foo.home.arpa",
        ),
        (
            "@ IN ANAME web\nweb IN CNAME www\nwww IN ANAME lb.example.net.\n",
            Vec::new(),
            "home.arpa",
            "web.home.arpa",
        ),
        (
            "@ IN ANAME www.old\nwww IN ANAME lb.example.net.\n",
            vec![dname()],
            "home.arpa",
            "www.old.home.arpa",
        ),
    ] {
        assert_eq!(
            refused_alone_and_in_the_set(lines, extra),
            ZoneError::AnameToAname {
                id: id("home-arpa"),
                name: name(owner),
                target: name(target),
            },
            "{lines}"
        );
    }
    for lines in [
        "@ IN ANAME nas\n",
        "@ IN ANAME files\n",
        "@ IN ANAME lb.example.net.\n",
        // A real name beats the wildcard above it, and so does an empty one.
        "*.w IN ANAME lb.example.net.\nfoo.w IN A 192.168.1.9\n@ IN ANAME foo.w\n",
        "*.w IN ANAME lb.example.net.\nx.foo.w IN A 192.168.1.9\n@ IN ANAME foo.w\n",
        // An empty name above an owner of an ANAME alone, under a wildcard owner.
        "*.home.arpa. IN ANAME lb.example.net.\nx.foo IN ANAME lb.example.net.\n@ IN ANAME foo\n",
    ] {
        let zone = compiled(lines, Vec::new()).expect(lines);
        assert!(zone.check_targets().is_ok(), "{lines}");
        assert!(Zones::new(vec![zone], Served::Upstream).is_ok(), "{lines}");
    }

    // An owner reached through a CNAME in another zone of the set.
    let home = compiled("@ IN ANAME web.example.test.\n", Vec::new()).expect("home");
    assert!(
        home.check_targets().is_ok(),
        "a target outside the zone alone"
    );
    let other = Zone::read(
        id("example-test"),
        name("example.test"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             web IN CNAME www.home.arpa.\n",
    )
    .expect("a zone with an alias");
    let www = compiled(
        "@ IN ANAME web.example.test.\nwww IN ANAME lb.example.net.\n",
        Vec::new(),
    )
    .expect("home with a second owner");
    assert_eq!(
        Zones::new(vec![www, other.clone()], Served::Upstream),
        Err(ZoneError::AnameToAname {
            id: id("home-arpa"),
            name: name("home.arpa"),
            target: name("web.example.test"),
        })
    );
    assert!(Zones::new(vec![home, other], Served::Upstream).is_ok());

    // An owner that a deeper zone of the set answers for is never flattened, so its target is
    // not checked.
    let home = compiled(
        "x.iot IN ANAME www\nwww IN ANAME lb.example.net.\n",
        Vec::new(),
    )
    .expect("home");
    assert!(home.check_targets().is_err());
    let iot = Zone::read(
        id("iot"),
        name("iot.home.arpa"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             x IN A 192.168.1.20\n",
    )
    .expect("a deeper zone");
    assert!(Zones::new(vec![home, iot], Served::Upstream).is_ok());
}

/// The zones of a set hold at most [`MAX_ANAME_OWNERS`] names with an ANAME together.
#[test]
fn the_names_with_an_aname_are_bounded_across_the_set() {
    let lines = |from: usize, to: usize| -> String {
        (from..to)
            .map(|at| format!("host{at} IN ANAME lb.example.net.\n"))
            .collect()
    };
    let half = MAX_ANAME_OWNERS / 2;
    let first = compiled(&lines(0, half), Vec::new()).expect("half the owners");
    let second = Zone::read(
        id("example-test"),
        name("example.test"),
        &format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n{}",
            lines(half, MAX_ANAME_OWNERS + 1)
        ),
    )
    .expect("the other half and one more");
    assert_eq!(
        Zones::new(vec![first.clone(), second.clone()], Served::Upstream),
        Err(ZoneError::TooManyAnameOwners {
            owners: MAX_ANAME_OWNERS + 1,
            limit: MAX_ANAME_OWNERS,
        })
    );
    // The owners of a stopped zone do not count, because it flattens nothing.
    let stopped = second.with_stopped(Arc::from("damaged"));
    assert!(Zones::new(vec![first.clone(), stopped], Served::Upstream).is_ok());
    let fits = Zone::read(
        id("example-test"),
        name("example.test"),
        &format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n{}",
            lines(half, MAX_ANAME_OWNERS)
        ),
    )
    .expect("the other half");
    assert!(Zones::new(vec![first, fits], Served::Upstream).is_ok());
}

/// Where the chain from an ANAME target leaves the zones of a set: at a name of no zone, at or
/// below a cut, and nowhere where a zone ends it.
#[test]
fn the_exit_of_a_chain_is_where_it_leaves_the_zones() {
    let zones = Zones::new(
        vec![
            compiled(
                &format!(
                    "{CUTS}out IN CNAME lb.example.net.\ndown IN CNAME www.lab\n\
                         gone IN CNAME none\n"
                ),
                Vec::new(),
            )
            .expect("home"),
        ],
        Served::Upstream,
    )
    .expect("a set");
    for (asked, exit) in [
        ("lb.example.net", Some("lb.example.net")),
        ("out.home.arpa", Some("lb.example.net")),
        ("lab.home.arpa", Some("lab.home.arpa")),
        ("down.home.arpa", Some("www.lab.home.arpa")),
        ("nas.home.arpa", None),
        ("gone.home.arpa", None),
        ("none.home.arpa", None),
    ] {
        assert_eq!(zones.exit(&name(asked)), exit.map(name), "{asked}");
    }
}

/// A chain that enters a stopped zone ends there, whether its files end it, delegate the name,
/// map it with a DNAME or lead out of the zones. The same names leave where the zone is served.
/// A served child under a stopped parent still answers, and a stopped child ends the chain.
#[test]
fn the_exit_ends_in_a_stopped_zone() {
    let home = compiled(
        &format!("{CUTS}out IN CNAME www.example.test.\nold IN DNAME lab.example.test.\n"),
        Vec::new(),
    )
    .expect("home");
    let zone = |zone: &str, apex: &str, lines: &str| {
        Zone::read(
            id(zone),
            name(apex),
            &format!(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                     @ IN NS ns.example.org.\n{lines}"
            ),
        )
        .expect("a zone this test wrote")
    };
    let test = zone(
        "example-test",
        "example.test",
        "www IN CNAME lb.example.net.\nlab IN NS ns.example.org.\n",
    );
    let kids = zone("kids", "kids.home.arpa", "www IN CNAME lb.example.net.\n");
    let zones = Zones::new(vec![home, test, kids], Served::Upstream).expect("a set");
    let stopped = |zone: &str| zones.with_stopped(&[(id(zone), Arc::from("damaged"))]);
    let asked = [
        "out.home.arpa",
        "www.example.test",
        "lab.example.test",
        "lab.home.arpa",
        "lb.example.net",
        "x.old.home.arpa",
        "www.kids.home.arpa",
    ];
    // The exit of each name asked, in order, with "-" for none.
    let lb = "lb.example.net";
    for (zones, exits) in [
        (
            zones.clone(),
            [
                lb,
                lb,
                "lab.example.test",
                "lab.home.arpa",
                lb,
                "x.lab.example.test",
                lb,
            ],
        ),
        (
            stopped("example-test"),
            ["-", "-", "-", "lab.home.arpa", lb, "-", lb],
        ),
        (
            stopped("home-arpa"),
            ["-", lb, "lab.example.test", "-", lb, "-", lb],
        ),
        (
            stopped("kids"),
            [
                lb,
                lb,
                "lab.example.test",
                "lab.home.arpa",
                lb,
                "x.lab.example.test",
                "-",
            ],
        ),
    ] {
        for (asked, exit) in asked.iter().zip(exits) {
            let exit = (exit != "-").then(|| name(exit));
            assert_eq!(zones.exit(&name(asked)), exit, "{asked}");
        }
    }
}

/// The zones of a test set. The first line of each file names the id and the apex of its zone.
/// The rest are the lines after a SOA and an NS set.
fn set_of(files: &[&str]) -> Vec<Zone> {
    let read = |file: &&str| {
        let (head, lines) = file.split_once('\n').unwrap_or((file, ""));
        let (zone, apex) = head.split_once(' ').expect("an id and an apex");
        let text = format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.example.org.\n{lines}"
        );
        Zone::read(id(zone), name(apex), &text).expect("a zone this test wrote")
    };
    files.iter().map(read).collect()
}

/// A chain of [`MAX_CHAIN`] aliases from a name below `t.example.test`.
const CHAIN_BELOW_T: &str = "example-test example.test\nx.t IN CNAME c1\nc1 IN CNAME c2\n\
        c2 IN CNAME c3\nc3 IN CNAME c4\nc4 IN CNAME c5\nc5 IN CNAME c6\nc6 IN CNAME c7\n\
        c7 IN CNAME c8\n";
/// A DNAME of `home.arpa` that `iot.home.arpa` hides, which leads to that chain.
const HIDDEN_OWNER: &str = "home-arpa home.arpa\nx.iot IN DNAME t.example.test.\n";

/// The set of `zones`, with each zone whose id `stops` names stopped, and every rule of a set
/// run on it, as the check of an update, of a generation and the start run them.
fn stopping(zones: &[Zone], stops: &[&str]) -> Result<Zones, ZoneError> {
    for stop in stops {
        assert!(
            zones.iter().any(|zone| zone.id().as_str() == *stop),
            "no zone {stop}"
        );
    }
    let stop = |zone: &Zone| match stops.contains(&zone.id().as_str()) {
        true => zone.clone().with_stopped(Arc::from("damaged")),
        false => zone.clone(),
    };
    Zones::new(zones.iter().map(stop).collect(), Served::Upstream)
}

/// The set of `zones`, with each zone whose id `offs` names turned off, and every rule of a set
/// run on it.
fn turning_off(zones: &[Zone], offs: &[&str]) -> Result<Zones, ZoneError> {
    let off = |zone: &Zone| match offs.contains(&zone.id().as_str()) {
        true => zone.clone().with_enabled(false),
        false => zone.clone(),
    };
    Zones::new(zones.iter().map(off).collect(), Served::Upstream)
}

/// Hold that the set of `files` is refused where every zone is served, with a refusal whose
/// `Debug` starts with `kind`, and that it passes once the zones of `stops` stop.
fn lifted(files: &[&str], stops: &[&str], kind: &str) {
    let zones = set_of(files);
    let refused = stopping(&zones, &[]).expect_err(kind);
    assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
    let stopped = stopping(&zones, stops);
    assert!(
        stopped.is_ok(),
        "{files:?} with {stops:?} stopped: {stopped:?}"
    );
}

const HOME_FILES: &str = "home-arpa home.arpa\nfiles IN CNAME nas\nnas IN A 192.0.2.1\n";
const CHAIN_LOOP: &[&str] = &[
    "home-arpa home.arpa\na IN CNAME b.example.test.\n",
    "example-test example.test\nb IN CNAME c.iot.home.arpa.\n",
    "iot iot.home.arpa\nc IN CNAME a.home.arpa.\n",
];
const DNAME_LOOP: &[&str] = &[
    "home-arpa home.arpa\na IN DNAME b.example.test.\n",
    "example-test example.test\nb IN DNAME a.home.arpa.\n",
];
const BELOW_DNAME: &[&str] = &[
    "home-arpa home.arpa\nold IN DNAME example.org.\n",
    "inner x.old.home.arpa",
];

/// A DNAME at or below the apex of a deeper zone is not read. The query path answers every name
/// there from the deeper zone. Before, such a DNAME refused a chain that no query follows, and
/// a zone below its owner.
#[test]
fn a_dname_that_a_deeper_zone_hides_is_not_read() {
    for (last, kind) in [
        (CHAIN_BELOW_T, "ChainTooLong"),
        ("deep y.x.iot.home.arpa", "BelowDname"),
    ] {
        let zones = set_of(&[HIDDEN_OWNER, "iot iot.home.arpa", last]);
        assert_eq!(Zones::new(zones, Served::Upstream).err(), None, "{last}");
        // Without the deeper zone, the DNAME answers, and the set is refused.
        let zones = set_of(&[HIDDEN_OWNER, last]);
        let refused = Zones::new(zones, Served::Upstream).expect_err(kind);
        assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
    }
}

/// A loop through a hidden owner is no loop. The deeper zone holds a DNAME at the same owner,
/// and the walk of the hidden owner met it as its own. The ids put the hidden owner first.
#[test]
fn a_dname_loop_through_a_hidden_owner_is_not_refused() {
    let files = [
        "a-home home.arpa\nx.iot IN DNAME a.example.test.\n",
        "example-test example.test\na IN DNAME x.iot.home.arpa.\n",
        "iot iot.home.arpa\nx IN DNAME example.org.\n",
    ];
    assert_eq!(Zones::new(set_of(&files), Served::Upstream).err(), None);
}

/// The query path answers every name under `resolver.arpa` from the built-in zone, ahead of an
/// operator's zone at `arpa`. So the set reads no DNAME and no alias of that zone there. The
/// same records under another name of `arpa` are read, and refused.
#[test]
fn the_rules_read_resolver_arpa_from_the_built_in_zone() {
    for (label, refused) in [("resolver", false), ("other", true)] {
        let dname = format!("arpa arpa\nx.{label} IN DNAME t.example.test.\n");
        let alias = format!("arpa arpa\na.{label} IN CNAME b.example.test.\n");
        let back = format!("example-test example.test\nb IN CNAME a.{label}.arpa.\n");
        let sets = [
            (vec![dname.as_str(), CHAIN_BELOW_T], "ChainTooLong"),
            (vec![alias.as_str(), back.as_str()], "ChainLoops"),
        ];
        for (files, kind) in sets {
            let result = Zones::new(set_of(&files), Served::Upstream);
            match (result, refused) {
                (Ok(_), false) => {}
                (Err(error), true) => {
                    assert!(format!("{error:?}").starts_with(kind), "{error:?}")
                }
                (result, _) => panic!("{files:?}: {:?}", result.err()),
            }
        }
    }
}

/// A built-in zone below a zone of an operator answers nothing, so a DNAME above it refuses
/// nothing. The built-in zone of `resolver.arpa` answers below an operator's `arpa`, and a
/// DNAME above it is refused.
#[test]
fn a_built_in_zone_that_answers_nothing_is_not_below_a_dname() {
    let reverse = set_of(&["in-addr-arpa in-addr.arpa\n192 IN DNAME example.org.\n"]);
    assert_eq!(Zones::new(reverse, Served::Locally).err(), None);
    let arpa = set_of(&["arpa arpa\n@ IN DNAME example.org.\n"]);
    let refused = Zones::new(arpa, Served::Locally).expect_err("resolver.arpa below a DNAME");
    let ZoneError::BelowDname { name: at, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(at, &name("resolver.arpa"));
}

/// An NS, MX, SRV and PTR record, each at `owner` and naming `target`.
fn target_forms(owner: &str, target: &str) -> [String; 4] {
    [
        format!("{owner} IN MX 10 {target}\n"),
        format!("_http._tcp.{owner} IN SRV 0 0 80 {target}\n"),
        format!("{owner} IN PTR {target}\n"),
        format!("{owner} IN NS {target}\n"),
    ]
}

/// The targets read `resolver.arpa` and every name under it from the built-in zone, ahead of
/// an operator's zone at `arpa`. An NS, MX, SRV or PTR target there is no alias, an ANAME
/// target there leads to no owner, and the owners there are not read. The same records under
/// another name of `arpa` are read, and refused.
#[test]
fn the_targets_read_resolver_arpa_from_the_built_in_zone() {
    for (at, refused) in [
        ("resolver", false),
        ("x.resolver", false),
        ("x.other", true),
    ] {
        let mut sets = Vec::new();
        let alias = format!("arpa arpa\n{at} IN CNAME lb.example.net.\n");
        for form in target_forms("www", &format!("{at}.arpa.")) {
            let test = format!("example-test example.test\n{form}");
            sets.push((alias.clone(), test, "TargetIsAlias"));
        }
        for form in target_forms(at, "files") {
            let arpa = format!("arpa arpa\nfiles IN CNAME lb.example.net.\n{form}");
            let test = String::from("example-test example.test");
            sets.push((arpa, test, "TargetIsAlias"));
        }
        sets.push((
            format!("arpa arpa\n{at} IN ANAME lb.example.net.\n"),
            format!("example-test example.test\n@ IN ANAME {at}.arpa.\n"),
            "AnameToAname",
        ));
        sets.push((
            format!("arpa arpa\nweb IN ANAME lb.example.net.\n{at} IN ANAME web\n"),
            String::from("example-test example.test"),
            "AnameToAname",
        ));
        for (arpa, test, kind) in sets {
            let result = Zones::new(set_of(&[&arpa, &test]), Served::Upstream);
            match (result, refused) {
                (Ok(_), false) => {}
                (Err(error), true) => {
                    assert!(format!("{error:?}").starts_with(kind), "{error:?}")
                }
                (result, _) => panic!("{arpa:?}, {test:?}: {:?}", result.err()),
            }
        }
    }
}

/// A chain into `resolver.arpa` ends in the built-in zone, which answers every name there.
/// The alias of an operator's zone at `arpa` there is not read, and needs no route. Under
/// another name of `arpa`, it is read, and the chain leaves at its target.
#[test]
fn the_exit_reads_resolver_arpa_from_the_built_in_zone() {
    let files = [
        "arpa arpa\nresolver IN CNAME lb.example.net.\nx.resolver IN CNAME lb.example.net.\n\
             x.other IN CNAME lb.example.net.\n",
        "example-test example.test\na IN CNAME x.resolver.arpa.\nb IN CNAME x.other.arpa.\n",
    ];
    let zones = Zones::new(set_of(&files), Served::Upstream).expect("a set");
    for (asked, exit) in [
        ("resolver.arpa", None),
        ("x.resolver.arpa", None),
        ("a.example.test", None),
        ("x.other.arpa", Some("lb.example.net")),
        ("b.example.test", Some("lb.example.net")),
    ] {
        assert_eq!(zones.exit(&name(asked)), exit.map(name), "{asked}");
    }
}

/// An NS, MX, SRV or PTR target that lands in a stopped zone is not checked, for an alias at
/// it or a DNAME above it. The zone answers SERVFAIL for the target, whatever its files hold.
#[test]
fn a_target_in_a_stopped_zone_is_not_checked() {
    for (target, test, kind) in [
        ("mail", "mail IN CNAME lb.example.net.\n", "TargetIsAlias"),
        ("x.old", "old IN DNAME example.org.\n", "TargetBelowDname"),
    ] {
        let test = format!("example-test example.test\n{test}");
        for form in target_forms("www", &format!("{target}.example.test.")) {
            let home = format!("home-arpa home.arpa\n{form}");
            lifted(&[&home, &test], &["example-test"], kind);
        }
    }
}

/// Among the owners of a zone, where owners with no NS, PTR, SRV or MX record sort between the
/// owners whose target is an alias, the refusal names the first of them by its key. Each zone is
/// read again, so each holds its owners in a map of its own order, and a check that took them in
/// that order would name another. The cuts come after the owners, in the next test.
#[test]
fn the_first_refused_owner_is_the_first_by_its_key() {
    let mut lines = String::from("example-test example.test\nalias IN CNAME lb.example.net.\n");
    for n in 0..40 {
        match n % 2 {
            0 => lines.push_str(&format!("r{n:02} IN MX 10 alias\n")),
            _ => lines.push_str(&format!("r{n:02} IN A 192.0.2.{n}\n")),
        }
    }
    for _ in 0..8 {
        let zone = set_of(&[&lines]).remove(0);
        let Err(ZoneError::TargetIsAlias { name: owner, .. }) = zone.check_targets() else {
            panic!("an MX to an alias");
        };
        assert_eq!(owner, name("r00.example.test"));
    }
}

/// The alias rule reads the records of the owners before the NS sets of the cuts, whatever their
/// keys: an MX at `z` is refused before the NS of the cut at `a`. The NS set of the apex is a
/// record of an owner, and is refused as one, before `zzzzz`: a key is the name in its wire
/// form, so the label of four octets, `home`, sorts before one of five. A null MX and an SRV
/// target of `.` name no host.
#[test]
fn the_alias_rule_reads_the_owners_before_the_cuts() {
    for (lines, owner, rtype) in [
        (
            "a IN NS files\nz IN MX 10 files\n",
            "z.home.arpa",
            RecordType::MX,
        ),
        ("a IN NS files\n", "a.home.arpa", RecordType::NS),
        (
            "@ IN NS files\nzzzzz IN MX 10 files\n",
            "home.arpa",
            RecordType::NS,
        ),
    ] {
        assert_eq!(
            refused_alone_and_in_the_set(lines, Vec::new()),
            ZoneError::TargetIsAlias {
                id: id("home-arpa"),
                name: name(owner),
                rtype,
                target: name("files.home.arpa"),
            },
            "{lines}"
        );
    }
    let zone = compiled("_x._tcp IN SRV 0 0 0 .\n@ IN MX 0 .\n", Vec::new()).expect("a zone");
    assert_eq!(zone.check_targets(), Ok(()));
}

/// Owners that hold no NS, PTR, SRV or MX record, and that no target names or sits under,
/// never change what the alias rule refuses: not where they are added, and not where they are
/// taken away. The zones are random, with and without targets past the NS set of the apex,
/// with aliases, a DNAME, a wildcard, a cut, a null MX, and a deeper zone. The owners added
/// hold an A, a TXT or a CNAME record, and sort among the other owners.
#[test]
fn owners_with_no_checked_target_change_no_refusal() {
    let mut seed: u64 = 0xa11a_5ca7_7a26_e7a1;
    let mut draw = |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed >> 33).unwrap() % bound
    };
    let owners = ["@", "a", "b", "x.a", "w", "d", "sub", "x.in", "m"];
    let targets = [
        "a",
        "b",
        "x.a",
        "q.w",
        "z.d",
        "x.sub",
        "c",
        "x.in",
        "y.in",
        "host.example.org.",
        ".",
    ];
    // No target is one of these names, or sits above or below one.
    let padding = ["aa", "n", "zz", "e.pad"];
    let soa = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.example.org.\n";
    let (mut alias, mut below, mut passed, mut bare_passed, mut compared) = (0, 0, 0, 0, 0);
    for _ in 0..4_000 {
        // A bare zone names no target past the NS set of its apex.
        let bare = draw(4) == 0;
        let mut lines: Vec<String> = Vec::new();
        for owner in owners {
            let (first, second) = (targets[draw(targets.len())], targets[draw(targets.len())]);
            // The cut, the DNAME and the aliases each take their own owner, so most zones
            // read: data at a cut or beside an alias, and a name below a cut or a DNAME, are
            // refused before this check.
            let alone = match (owner, draw(4)) {
                ("sub", 0..=1) if !bare => vec![
                    format!("sub IN NS {first}\n"),
                    format!("sub IN NS {second}\n"),
                ],
                ("d", 0) => vec![format!("d IN DNAME {first}\n")],
                ("@", _) | ("sub", _) | ("d", _) => Vec::new(),
                (_, 0) if draw(2) == 0 => vec![format!("{owner} IN CNAME {first}\n")],
                _ => Vec::new(),
            };
            if !alone.is_empty() {
                lines.extend(alone);
                continue;
            }
            for n in 0..=draw(3) {
                let target = targets[draw(targets.len())];
                let line = match draw(if bare { 2 } else { 6 }) {
                    0 => format!("{owner} IN A 192.0.2.{n}\n"),
                    1 => format!("{owner} IN TXT \"t{n}\"\n"),
                    2 => format!("{owner} IN MX {n} {target}\n"),
                    3 => format!("{owner} IN SRV 0 0 {n} {target}\n"),
                    4 => format!("{owner} IN PTR {target}\n"),
                    _ if owner == "@" => format!("@ IN NS {target}\n"),
                    _ => format!("{owner} IN MX 9{n} {target}\n"),
                };
                lines.push(line);
            }
        }
        if draw(2) == 0 {
            let target = targets[draw(targets.len())];
            lines.push(format!("*.w IN CNAME {target}\n"));
        }
        // A record twice in a file is refused, and is no case of this check.
        let mut seen = std::collections::BTreeSet::new();
        lines.retain(|line| seen.insert(line.clone()));
        let mut pads = Vec::new();
        for n in 0..draw(12) {
            let owner = format!("{n}{}", padding[draw(padding.len())]);
            pads.push(match draw(3) {
                0 => format!("{owner} IN A 192.0.2.{n}\n"),
                1 => format!("{owner} IN TXT \"p{n}\"\n"),
                _ => format!("{owner} IN CNAME lb.example.net.\n"),
            });
        }
        let inner = match draw(4) {
            0 => None,
            1 => Some("x IN CNAME lb.example.net.\n"),
            2 => Some("y IN DNAME example.net.\n"),
            _ => Some("y IN A 192.0.2.9\nx IN MX 10 y.in.example.test.\n"),
        };
        let inner = inner.and_then(|inner| {
            Zone::read(
                id("inner"),
                name("in.example.test"),
                &format!("{soa}{inner}"),
            )
            .ok()
        });
        // The refusal of the zone of `lines`, in the set with the deeper zone.
        let refusal = |lines: &[String]| {
            let outer = Zone::read(
                id("example-test"),
                name("example.test"),
                &format!("{soa}{}", lines.concat()),
            )
            .ok()?;
            let zones: Vec<&Zone> = std::iter::once(&outer).chain(inner.as_ref()).collect();
            let holding = |target: &Name<'_>| {
                zones
                    .iter()
                    .copied()
                    .filter(|zone| target.is_subdomain_of(&zone.apex))
                    .max_by_key(|zone| zone.apex.label_count())
            };
            Some(check_alias_targets(&outer, holding))
        };
        let Some(alone) = refusal(&lines) else {
            continue;
        };
        let half = pads.len() / 2;
        for added in [&pads[..half], &pads[..]] {
            let padded: Vec<String> = lines.iter().chain(added).cloned().collect();
            let with = refusal(&padded).expect("a zone that read, with owners added");
            assert_eq!(with, alone, "{}", padded.concat());
            compared += 1;
        }
        match (alone, bare) {
            (Err(ZoneError::TargetIsAlias { .. }), _) => alias += 1,
            (Err(ZoneError::TargetBelowDname { .. }), _) => below += 1,
            (Err(other), _) => panic!("{other:?}"),
            (Ok(()), false) => passed += 1,
            (Ok(()), true) => bare_passed += 1,
        }
    }
    assert!(compared > 6_000, "{compared} pairs compared");
    assert!(
        alias > 300 && below > 100 && passed > 300 && bare_passed > 300,
        "{alias} {below} {passed} {bare_passed}"
    );
}

/// A stopped zone keeps the values of its `zone.toml` that win over `[zones]`, as it keeps its
/// policy, so the zone answers the same clients when it is served again.
#[test]
fn a_stopped_zone_keeps_its_overrides() {
    let zone = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    let overrides = Overrides::new(
        Some(60),
        Some(SerialScheme::Date),
        Some(vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()]),
    );
    let stopped = zone
        .with_overrides(overrides.clone())
        .with_stopped(Arc::from("behind its journal"));
    assert!(stopped.stopped().is_some());
    assert_eq!(stopped.overrides(), &overrides);
}

/// The NS, MX, SRV and PTR targets of a stopped zone are not checked, because it serves none.
#[test]
fn the_targets_of_a_stopped_zone_are_not_checked() {
    for line in [
        "@ IN MX 10 files.home.arpa.",
        "_http._tcp IN SRV 0 0 80 files.home.arpa.",
        "1 IN PTR files.home.arpa.",
        "lab IN NS files.home.arpa.",
    ] {
        let test = format!("example-test example.test\n{line}\n");
        let kind = r#"TargetIsAlias { id: ZoneId("example-test")"#;
        lifted(&[HOME_FILES, &test], &["example-test"], kind);
    }
}

/// No chain starts in a stopped zone, and a chain that enters one ends there. So a loop across
/// three zones is gone when any of them stops.
#[test]
fn a_chain_ends_in_a_stopped_zone() {
    for stop in ["home-arpa", "example-test", "iot"] {
        lifted(CHAIN_LOOP, &[stop], "ChainLoops");
    }
}

/// The DNAMEs of a stopped zone are not read. A loop of mappings across zones, a link before a
/// chain in another zone, and a DNAME above the apex of another zone each go.
#[test]
fn the_dnames_of_a_stopped_zone_are_not_read() {
    lifted(DNAME_LOOP, &["home-arpa"], "DnameLoops");
    lifted(DNAME_LOOP, &["example-test"], "DnameLoops");
    let before_chain = [
        "home-arpa home.arpa\na IN DNAME t.example.test.\n",
        CHAIN_BELOW_T,
    ];
    lifted(&before_chain, &["home-arpa"], "ChainTooLong");
    lifted(BELOW_DNAME, &["home-arpa"], "BelowDname");
}

/// A DNAME that a deeper zone hides stays hidden where that zone stops: the stopped zone
/// answers SERVFAIL for every name at and below its apex. That holds where the deeper zone
/// held a DNAME at the same owner too. Without the deeper zone, the DNAME answers, and the set
/// is refused. With it served, its own DNAME answers, and a zone below that is refused.
#[test]
fn a_dname_that_a_stopped_zone_hides_is_not_read() {
    let bare = "iot iot.home.arpa";
    let mapped = "iot iot.home.arpa\nx IN DNAME example.org.\n";
    let deep = "deep y.x.iot.home.arpa";
    // The refusal of the set with the deeper zone served, by hand: only the DNAME of the
    // deeper zone itself answers.
    for (deeper, last, served) in [
        (bare, CHAIN_BELOW_T, None),
        (bare, deep, None),
        (mapped, CHAIN_BELOW_T, None),
        (mapped, deep, Some("iot")),
    ] {
        let zones = set_of(&[HIDDEN_OWNER, deeper, last]);
        let refused = stopping(&zones, &[]).err();
        let refused_by = match &refused {
            Some(ZoneError::BelowDname { id, .. }) => Some(id.as_str()),
            Some(other) => panic!("{deeper:?}, {last:?}: {other:?}"),
            None => None,
        };
        assert_eq!(refused_by, served, "{deeper:?}, {last:?}");
        let stopped = stopping(&zones, &["iot"]).err();
        assert_eq!(stopped, None, "{deeper:?}, {last:?}");
    }
    for (last, kind) in [(CHAIN_BELOW_T, "ChainTooLong"), (deep, "BelowDname")] {
        let refused = stopping(&set_of(&[HIDDEN_OWNER, last]), &[]).expect_err(kind);
        assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
    }
}

/// A stop does not change the apex of a zone. So a stopped zone below a DNAME of a zone that
/// answers is refused as if it answered.
#[test]
fn a_stopped_zone_below_a_dname_is_still_refused() {
    let zones = set_of(BELOW_DNAME);
    let refused = stopping(&zones, &[]).expect_err("an apex below a DNAME");
    assert!(
        matches!(refused, ZoneError::BelowDname { .. }),
        "{refused:?}"
    );
    assert_eq!(stopping(&zones, &["inner"]), Err(refused));
}

/// A chain from an ANAME target that enters a stopped zone ends there, and meets no ANAME:
/// neither one it reaches through the stopped zone nor an owner of the stopped zone. A stop of
/// the zone that holds the ANAME lifts the refusal too. The chain needs no route either: one
/// that leaves through a cut of the zone needs one while it is served, and none once it stops.
#[test]
fn an_aname_that_enters_a_stopped_zone_ends_there() {
    let through_cut = set_of(&[
        "home-arpa home.arpa\n@ IN ANAME www.lab.example.test.\n",
        "example-test example.test\nlab IN NS ns.example.org.\n",
    ]);
    let target = name("www.lab.example.test");
    let served = stopping(&through_cut, &[]).expect("a cut ends no rule");
    assert_eq!(served.exit(&target), Some(target.clone()));
    let stopped = stopping(&through_cut, &["example-test"]).expect("a stop adds no refusal");
    assert_eq!(stopped.exit(&target), None);
    let through_alias = [
        "home-arpa home.arpa\n@ IN ANAME web.example.test.\nwww IN ANAME lb.example.net.\n",
        "example-test example.test\nweb IN CNAME www.home.arpa.\n",
    ];
    let to_owner = [
        "home-arpa home.arpa\n@ IN ANAME www.example.test.\n",
        "example-test example.test\nwww IN ANAME lb.example.net.\n",
    ];
    for (files, target) in [
        (through_alias, "web.example.test"),
        (to_owner, "www.example.test"),
    ] {
        lifted(&files, &["example-test"], "AnameToAname");
        lifted(&files, &["home-arpa"], "AnameToAname");
        let stopped = stopping(&set_of(&files), &["example-test"]).expect(target);
        assert_eq!(stopped.exit(&name(target)), None, "{target}");
    }
}

/// An owner that a stopped deeper zone covers is that zone's, which answers SERVFAIL for it.
/// The outer zone never serves the records there, so their targets are not checked, as where
/// the deeper zone is served. Without the deeper zone, they are read, and refused.
#[test]
fn an_owner_under_a_stopped_deeper_zone_is_not_checked() {
    for (lines, kind) in [
        (
            "files IN CNAME nas\nnas IN A 192.0.2.1\nx.iot IN MX 10 files\n",
            "TargetIsAlias",
        ),
        (
            "www IN ANAME lb.example.net.\ny.iot IN ANAME www\n",
            "AnameToAname",
        ),
    ] {
        let home = format!("home-arpa home.arpa\n{lines}");
        let refused = stopping(&set_of(&[&home]), &[]).expect_err(kind);
        assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
        let zones = set_of(&[&home, "iot iot.home.arpa"]);
        for stops in [&[][..], &["iot"]] {
            assert_eq!(stopping(&zones, stops).err(), None, "{kind} with {stops:?}");
        }
    }
}

/// A stopped zone spends nothing of the budget of a set, because the set reads it by its name
/// alone. A set one record past the budget fits once a zone stops. The target of an ANAME
/// counts as a record, and it is the record past.
#[test]
fn a_stopped_zone_spends_nothing_of_the_budget() {
    let home = home();
    let test = set_of(&["example-test example.test\n@ IN ANAME lb.example.net.\n"])
        .pop()
        .expect("one zone");
    let stopped = test.clone().with_stopped(Arc::from("damaged"));
    // Room for the records of both zones, and none for the target of the ANAME.
    let spend = |zones: [&Zone; 2]| {
        let mut budget = Budget::default();
        budget.spend(MAX_SET_RECORDS - home.records() - test.records(), 0)?;
        for zone in zones {
            budget.add(zone)?;
        }
        Ok::<_, ZoneError>(budget.names)
    };
    let past = ZoneError::TooManySetRecords {
        records: MAX_SET_RECORDS + 1,
        limit: MAX_SET_RECORDS,
    };
    assert_eq!(spend([&home, &test]), Err(past));
    assert_eq!(spend([&home, &stopped]), Ok(home.names()));
}

/// Stopping a zone never adds a refusal of a set: each rule loses what the zone holds, and a
/// stop leaves its apex as it is. Each set here is built with every subset of its zones
/// stopped. A set that passes with some zones stopped passes with more of them stopped, and
/// with all of them. The second column says by hand whether the set as served is refused, so
/// a stop lifts some refusal, and the loop proves something. One set holds exactly
/// [`MAX_ANAME_OWNERS`] owners beside a zone with none, so a stop that counted toward the
/// limit would refuse it.
#[test]
fn stopping_a_zone_never_adds_a_refusal_of_a_set() {
    let hidden_dname = [
        HIDDEN_OWNER,
        "iot iot.home.arpa\nx IN DNAME example.org.\n",
        CHAIN_BELOW_T,
    ];
    let owners: String = (0..MAX_ANAME_OWNERS)
        .map(|at| format!("host{at} IN ANAME lb.example.net.\n"))
        .collect();
    let at_limit = format!("home-arpa home.arpa\n{owners}");
    let at_limit = [at_limit.as_str(), "example-test example.test"];
    let sets: [(&[&str], bool); 14] = [
        (
            &[
                "home-arpa home.arpa\n@ IN MX 10 mail.example.test.\n",
                "example-test example.test\nmail IN CNAME lb.example.net.\n",
            ],
            true,
        ),
        (
            &[
                "home-arpa home.arpa\n@ IN MX 10 x.old.example.test.\n",
                "example-test example.test\nold IN DNAME example.org.\n",
            ],
            true,
        ),
        (
            &[
                HOME_FILES,
                "example-test example.test\n@ IN MX 10 files.home.arpa.\n",
            ],
            true,
        ),
        (CHAIN_LOOP, true),
        (DNAME_LOOP, true),
        (
            &[
                "home-arpa home.arpa\na IN DNAME t.example.test.\n",
                CHAIN_BELOW_T,
            ],
            true,
        ),
        (BELOW_DNAME, true),
        (
            &[
                "home-arpa home.arpa\n@ IN ANAME web.example.test.\nwww IN ANAME lb.example.net.\n",
                "example-test example.test\nweb IN CNAME www.home.arpa.\n",
            ],
            true,
        ),
        (
            &[
                "home-arpa home.arpa\n@ IN ANAME www.example.test.\n",
                "example-test example.test\nwww IN ANAME lb.example.net.\n",
            ],
            true,
        ),
        (
            &[
                "home-arpa home.arpa\nfiles IN CNAME nas\nnas IN A 192.0.2.1\n\
                x.iot IN MX 10 files\nwww IN ANAME lb.example.net.\ny.iot IN ANAME www\n",
                "iot iot.home.arpa",
            ],
            false,
        ),
        (&hidden_dname, false),
        (
            &[
                "arpa arpa\nx.resolver IN CNAME lb.example.net.\n",
                "example-test example.test\n@ IN MX 10 x.resolver.arpa.\n",
            ],
            false,
        ),
        (
            &[
                "arpa arpa\nx.other IN CNAME lb.example.net.\n",
                "example-test example.test\n@ IN MX 10 x.other.arpa.\n",
            ],
            true,
        ),
        (&at_limit, false),
    ];
    for (files, refused) in sets {
        let zones = set_of(files);
        // The ids of the zones that bit `at` of `mask` names.
        let stops = |mask: usize| -> Vec<&str> {
            let ids = zones.iter().enumerate();
            ids.filter(|(at, _)| mask & (1 << at) != 0)
                .map(|(_, zone)| zone.id().as_str())
                .collect()
        };
        let masks = 1usize << files.len();
        let passed: Vec<bool> = (0..masks)
            .map(|mask| {
                let Ok(set) = stopping(&zones, &stops(mask)) else {
                    return false;
                };
                // Each stop took, and no other zone stopped.
                let stopped = set.iter().filter(|zone| zone.stopped().is_some());
                assert!(stopped.map(|zone| zone.id().as_str()).eq(stops(mask)));
                true
            })
            .collect();
        assert_eq!(passed.first(), Some(&!refused), "{files:?} as served");
        assert_eq!(passed.last(), Some(&true), "{files:?} all stopped");
        for fewer in (0..masks).filter(|fewer| passed.get(*fewer) == Some(&true)) {
            for more in (0..masks).filter(|more| fewer & !more == 0) {
                let pair = (stops(fewer), stops(more));
                assert_eq!(passed.get(more), Some(&true), "{files:?}: {pair:?}");
            }
        }
    }
}

/// The rules of a set read a zone turned off as no zone, both ways. Its records break no rule,
/// and its names are no target of one. A zone of an operator above it covers its names again,
/// so the records that the zone turned off hid are read, and the rules hold them. That is the
/// one case where turning a zone off refuses a set that passed.
#[test]
fn the_rules_of_a_set_read_a_zone_turned_off_as_no_zone() {
    // Each case: the files, the zones turned off, and whether the set is refused then.
    let alias_target = [
        "home-arpa home.arpa\n@ IN MX 10 mail.example.test.\n",
        "example-test example.test\nmail IN CNAME lb.example.net.\n",
    ];
    let hidden = [
        "home-arpa home.arpa\nfiles IN CNAME nas\nnas IN A 192.0.2.1\nx.iot IN MX 10 files\n",
        "iot iot.home.arpa",
    ];
    let cases: [(&[&str], &[&str], bool); 6] = [
        (&alias_target, &[], true),
        (&alias_target, &["home-arpa"], false),
        (&alias_target, &["example-test"], false),
        (CHAIN_LOOP, &["home-arpa"], false),
        (&hidden, &[], false),
        (&hidden, &["iot"], true),
    ];
    for (files, offs, refused) in cases {
        let set = turning_off(&set_of(files), offs);
        assert_eq!(
            set.is_err(),
            refused,
            "{files:?} with {offs:?} off: {set:?}"
        );
    }
}

/// A zone turned off stays in its set and answers for no name. The lookup passes over it to
/// the next class: a zone this build serves at the same apex answers again, and a name of no
/// other zone has no zone. Turned on, it answers again.
#[test]
fn a_zone_turned_off_answers_for_no_name() {
    let off = Zones::new(
        vec![
            home().with_enabled(false),
            set_of(&["corp corp.example"]).remove(0).with_enabled(false),
        ],
        Served::Upstream,
    )
    .expect("a set with two zones turned off");
    assert_eq!(
        off.iter()
            .filter(|zone| zone.origin() == Origin::Operator && !zone.enabled())
            .count(),
        2,
        "both stay in the set"
    );
    let nas = name("nas.home.arpa");
    let built_in = off.covering(&nas).expect("the built-in home.arpa");
    assert_eq!(built_in.origin(), Origin::BuiltIn);
    assert_eq!(off.covering_in(&nas, Origin::Operator), None);
    assert_eq!(
        off.covering_query(&nas).map(Zone::origin),
        Some(Origin::BuiltIn)
    );
    assert_eq!(off.covering(&name("www.corp.example")), None);

    let on = Zones::new(vec![home()], Served::Upstream).expect("the zone turned on");
    assert_eq!(on.covering(&nas).map(Zone::origin), Some(Origin::Operator));
    let shadowed = on
        .iter()
        .filter(|zone| zone.apex() == home().apex())
        .count();
    assert_eq!(
        shadowed, 1,
        "the built-in home.arpa leaves the set of a zone turned on"
    );
}

/// The lookup of a set with zones turned off is the lookup of the set without them, for every
/// set of four nested and apart zones turned on or off, at every name of them and below. The
/// built-in `home.arpa` stands in where the zone of an operator there is off.
#[test]
fn a_set_with_zones_turned_off_looks_up_as_the_set_without_them() {
    let files = [
        "example-test example.test",
        "a-example-test a.example.test",
        "b-a-example-test b.a.example.test",
        "home-arpa home.arpa",
    ];
    let zones = set_of(&files);
    let names: Vec<Name<'static>> = [
        "example.test",
        "x.example.test",
        "a.example.test",
        "x.a.example.test",
        "b.a.example.test",
        "x.b.a.example.test",
        "home.arpa",
        "nas.home.arpa",
        "other.test",
    ]
    .into_iter()
    .map(name)
    .collect();
    // Which zone answers a name, by its id and its class.
    let seen = |set: &Zones, at: &Name<'_>| {
        set.covering_query(at)
            .map(|zone| (zone.id().as_str().to_string(), zone.origin()))
    };
    for mask in 0..1usize << zones.len() {
        let off = |at: usize| mask & (1 << at) != 0;
        let with_off: Vec<Zone> = zones
            .iter()
            .enumerate()
            .map(|(at, zone)| zone.clone().with_enabled(!off(at)))
            .collect();
        let without: Vec<Zone> = zones
            .iter()
            .enumerate()
            .filter(|(at, _)| !off(*at))
            .map(|(_, zone)| zone.clone())
            .collect();
        let with_off = Zones::new(with_off, Served::Upstream).expect("the set with zones off");
        let without = Zones::new(without, Served::Upstream).expect("the set without them");
        for at in &names {
            assert_eq!(
                seen(&with_off, at),
                seen(&without, at),
                "{at} with mask {mask:b}"
            );
        }
    }
}

/// `turned_off_at` finds the zone of an operator turned off at a name, and no other.
#[test]
fn a_zone_turned_off_is_found_at_its_apex() {
    let set =
        Zones::new(vec![home(), iot("").with_enabled(false)], Served::Upstream).expect("a set");
    let found = set
        .turned_off_at(&name("iot.home.arpa"))
        .map(|zone| zone.id().as_str());
    assert_eq!(found, Some("iot-home-arpa"));
    assert!(
        set.turned_off_at(&name("home.arpa")).is_none(),
        "home.arpa answers"
    );
    assert!(
        set.turned_off_at(&name("x.iot.home.arpa")).is_none(),
        "not an apex"
    );
}

/// The ANAME owners of a zone turned off count toward [`MAX_ANAME_OWNERS`], as its records count
/// toward the budget. A set at the limit with them is refused whether the zone is on or off,
/// and passes without the zone.
#[test]
fn the_aname_owners_of_a_zone_turned_off_count_toward_the_limit() {
    let owners: String = (0..MAX_ANAME_OWNERS)
        .map(|at| format!("host{at} IN ANAME lb.example.net.\n"))
        .collect();
    let full = format!("example-test example.test\n{owners}");
    let more = "home-arpa home.arpa\nwww IN ANAME lb.example.net.\n";
    let zones = set_of(&[&full, more]);
    for enabled in [true, false] {
        let set: Vec<Zone> = zones
            .iter()
            .map(|zone| match zone.id().as_str() {
                "example-test" => zone.clone().with_enabled(enabled),
                _ => zone.clone(),
            })
            .collect();
        let refused = Zones::new(set, Served::Upstream).expect_err("one owner past the limit");
        assert!(
            matches!(refused, ZoneError::TooManyAnameOwners { .. }),
            "enabled {enabled}: {refused}"
        );
    }
    let alone = zones
        .iter()
        .filter(|zone| zone.id().as_str() == "home-arpa")
        .cloned();
    assert!(Zones::new(alone.collect(), Served::Upstream).is_ok());
}

/// A record turned off does not exist for the lookup: it answers no question, makes
/// no empty non-terminal, satisfies no apex NS rule, and is no cut, no wildcard and no alias.
#[test]
fn a_record_turned_off_does_not_exist_for_the_lookup() {
    let zone = with_line(
        ";off www IN A 192.168.1.80\n\
             ;off a.deep IN A 192.168.1.81\n\
             ;off sub IN NS ns.example.org.\n\
             ;off * IN A 192.168.1.82\n\
             ;off old IN CNAME nas\n\
             ;off @ IN NS ns2.example.org.",
    )
    .expect("a zone with records turned off");
    assert_eq!(zone.turned_off().len(), 6);
    assert_eq!(
        zone.look_up(&name("www.home.arpa"), RecordType::A),
        Found::Missing
    );
    assert_eq!(
        zone.look_up(&name("deep.home.arpa"), RecordType::A),
        Found::Missing
    );
    assert_eq!(
        zone.look_up(&name("x.sub.home.arpa"), RecordType::A),
        Found::Missing
    );
    assert_eq!(
        zone.look_up(&name("any.home.arpa"), RecordType::A),
        Found::Missing
    );
    assert_eq!(
        zone.look_up(&name("old.home.arpa"), RecordType::A),
        Found::Missing
    );
    let Found::Data(ns) = zone.look_up(&name("home.arpa"), RecordType::NS) else {
        panic!("the NS set of the apex");
    };
    assert_eq!(ns.len(), 1, "the NS turned off is not in the set");

    // A target that only a record turned off holds is no alias, so the rule of targets holds.
    let set = |line: &str| Zones::new(vec![with_line(line).expect("a zone")], Served::Upstream);
    assert!(matches!(
        set("@ IN MX 10 old\nold IN CNAME nas"),
        Err(ZoneError::TargetIsAlias { .. })
    ));
    assert!(set("@ IN MX 10 old\n;off old IN CNAME nas").is_ok());
    // The NS of the apex turned off satisfies nothing: a zone with no other NS is refused.
    let text = "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
                    ;off @ IN NS ns.home.arpa.\nns IN A 192.168.1.2\n";
    assert!(
        read(text).is_err(),
        "the NS of the apex turned off is no NS"
    );
}

/// One record served and turned off at once is refused, whatever the case of its owner and its
/// lifetime. Another record at the owner turned off is no such pair.
#[test]
fn a_record_served_and_turned_off_is_refused() {
    let refused = with_line(";off NAS 60 IN A 192.168.1.10").expect_err("one record twice");
    let ZoneError::OffAndServed {
        name: owner, rtype, ..
    } = &refused
    else {
        panic!("{refused}");
    };
    assert_eq!(
        (owner.to_string().as_str(), *rtype),
        ("NAS.home.arpa.", RecordType::A)
    );
    assert!(with_line(";off nas IN A 192.168.1.99").is_ok());
}

/// A record is served or turned off by one identity, the one that tells two records of a set
/// apart: the owner in any case, the type, and the canonical data. A legacy type such as
/// TYPE18 folds the case of its name, so a pair that differs in that case alone is one record,
/// both ways round. The target of HTTPS keeps its case, so such a pair is two records, as two
/// served ones are. Review found the data compared as values instead.
#[test]
fn one_identity_tells_a_record_served_from_one_turned_off() {
    let afsdb = |name: &str| format!("host IN TYPE18 \\# 6 0001 02{name} 00");
    let (upper, lower) = (afsdb("4E53"), afsdb("6E73"));
    for (served, off) in [(&upper, &lower), (&lower, &upper)] {
        let refused = with_line(&format!("{served}\n;off {off}")).expect_err("one record");
        assert!(
            matches!(refused, ZoneError::OffAndServed { .. }),
            "{refused}"
        );
        let twice = with_line(&format!("{served}\n{off}")).expect_err("one record twice");
        assert!(matches!(twice, ZoneError::Duplicate { .. }), "{twice}");
    }
    let https = |target: &str| format!("www IN HTTPS 1 {target}.example.com.");
    let (upper, lower) = (https("Svc"), https("svc"));
    for (served, off) in [(&upper, &lower), (&lower, &upper)] {
        let zone = with_line(&format!("{served}\n;off {off}")).expect("two records");
        assert_eq!(zone.turned_off().len(), 1);
        with_line(&format!("{served}\n{off}")).expect("two served records");
    }
}

/// A record turned off outside the zone is refused, as a served one is, and so is one record
/// turned off twice, by the same identity as two served copies.
#[test]
fn a_record_turned_off_keeps_the_rules_of_its_own_line() {
    let refused = with_line(";off www.example.org. IN A 192.0.2.1").expect_err("outside");
    assert!(matches!(refused, ZoneError::Outside { .. }), "{refused}");
    for second in [";off www IN A 192.0.2.1", ";off WWW 60 IN A 192.0.2.1"] {
        let refused = with_line(&format!(";off www IN A 192.0.2.1\n{second}"))
            .expect_err("one record turned off twice");
        assert!(matches!(refused, ZoneError::Duplicate { .. }), "{refused}");
    }
    assert!(with_line(";off www IN A 192.0.2.1\n;off www IN A 192.0.2.2").is_ok());
}

/// One owner at the limit, half its records served and half turned off, of one type: the check
/// that no record is both computes the key of each record once, and of no pair. On the machine
/// of review, the read took about twice what its served half alone takes, where a check of
/// each pair ran for more than 15 minutes. The count holds the bound and a clock does not, so
/// a loaded machine cannot fail it. Review found the check quadratic.
#[test]
fn the_check_of_records_turned_off_costs_the_records_and_not_their_pairs() {
    let half = (MAX_RECORDS - home().records()) / 2;
    let address =
        |first: usize, at: usize| format!("{first}.{}.{}.{}", at >> 16, (at >> 8) & 255, at & 255);
    let mut served = String::from(HOME);
    for at in 0..half {
        served.push_str(&format!("big IN A {}\n", address(10, at)));
    }
    let mut both = served.clone();
    for at in 0..half {
        both.push_str(&format!(";off big IN A {}\n", address(11, at)));
    }
    let served_a = read(&served)
        .expect("the served half")
        .holds()
        .filter(|record| record.record_type() == RecordType::A)
        .count();
    RECORD_KEYS.with(|count| count.set(0));
    let zone = read(&both).expect("the zone at the limit");
    assert_eq!(zone.turned_off().len(), half);
    assert_eq!(
        RECORD_KEYS.with(core::cell::Cell::get),
        half + served_a,
        "one key for each record turned off and each served A record"
    );
}

/// The records turned off count toward [`MAX_RECORDS`] after an update too, so an add past the
/// limit with them is refused.
#[test]
fn an_update_past_the_limit_with_the_records_turned_off_is_refused() {
    assert!(home().anames.is_empty(), "the count below holds no ANAME");
    let mut text = String::from(HOME);
    for step in 0..MAX_RECORDS - home().records() - 1 {
        text.push_str(&format!("h{step} IN A 192.0.2.1\n"));
    }
    text.push_str(";off www IN A 192.168.1.80\n");
    let zone = read(&text).expect("a zone at the limit");
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    name("home.arpa").write(&mut bytes);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    Record::new(
        name("new.home.arpa"),
        dns_proto::Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
    )
    .write(&mut bytes)
    .expect("a record");
    let update = dns_proto::Update::parse(&bytes).expect("an update");
    let refused = zone
        .update(
            &update,
            SerialScheme::default(),
            std::time::SystemTime::UNIX_EPOCH,
        )
        .expect_err("one record past the limit");
    assert!(
        matches!(
            refused,
            crate::update::UpdateError::Broken(ZoneError::TooManyRecords { .. })
        ),
        "{refused}"
    );
}

/// An update keeps the records turned off as they are, and so do the budget of a set and the
/// equality of two zones, which count them.
#[test]
fn an_update_keeps_the_records_turned_off() {
    let zone = with_line(";off www IN A 192.168.1.80").expect("a zone");
    assert_ne!(zone, home(), "the record turned off is part of the zone");
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    name("home.arpa").write(&mut bytes);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    Record::new(
        name("new.home.arpa"),
        dns_proto::Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
    )
    .write(&mut bytes)
    .expect("a record");
    let update = dns_proto::Update::parse(&bytes).expect("an update");
    let applied = zone
        .update(
            &update,
            SerialScheme::default(),
            std::time::SystemTime::UNIX_EPOCH,
        )
        .expect("the update applies");
    assert_eq!(applied.zone.turned_off(), zone.turned_off());

    let mut budget = Budget::default();
    budget
        .spend(MAX_SET_RECORDS - home().records(), 0)
        .expect("inside the budget");
    assert!(
        matches!(budget.add(&zone), Err(ZoneError::TooManySetRecords { .. })),
        "the record turned off counts"
    );
}

/// One apex holds one zone, turned off or not: a zone turned off and one turned on at one
/// name are two zones at one name.
#[test]
fn a_zone_turned_off_still_holds_its_apex() {
    let copy = Zone::read(id("home-arpa-copy"), name("home.arpa"), HOME).expect("a copy");
    let refused = Zones::new(vec![home().with_enabled(false), copy], Served::Upstream)
        .expect_err("one name, two zones");
    assert!(matches!(refused, ZoneError::TwoZones { .. }), "{refused}");
}

/// A zone turned off spends the budget of its set as any zone does: its records are read and
/// held, and a budget that moved when it turned on would refuse that change for no reason of
/// its own.
#[test]
fn a_zone_turned_off_spends_the_budget() {
    let home = home();
    let test = set_of(&["example-test example.test"]).remove(0);
    let mut budget = Budget::default();
    budget
        .spend(MAX_SET_RECORDS - home.records() - test.records() + 1, 0)
        .expect("inside the budget");
    let unchecked = Zones::unchecked(vec![home.with_enabled(false), test], Served::Upstream)
        .expect("the rules of the names");
    let refused = unchecked
        .0
        .check_from(budget)
        .expect_err("one record past the budget");
    assert!(
        matches!(refused, ZoneError::TooManySetRecords { .. }),
        "{refused}"
    );
}

/// An update and a stop keep a zone turned off as it is. A replay builds its zone the way an
/// update does.
#[test]
fn an_update_keeps_a_zone_turned_off() {
    let off = home().with_enabled(false);
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    name("home.arpa").write(&mut bytes);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    Record::new(
        name("new.home.arpa"),
        dns_proto::Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
    )
    .write(&mut bytes)
    .expect("a record");
    let update = dns_proto::Update::parse(&bytes).expect("an update");
    let applied = off
        .update(
            &update,
            SerialScheme::default(),
            std::time::SystemTime::UNIX_EPOCH,
        )
        .expect("the update applies");
    assert!(!applied.zone.enabled(), "the update kept the zone off");
    let stopped = home()
        .with_enabled(false)
        .with_stopped(Arc::from("damaged"));
    assert!(!stopped.enabled(), "the stop kept the zone off");
}

/// An NS, MX, SRV or PTR target below a DNAME owner is refused (RFC 6672 section 5.1). The
/// owner itself is no alias, so a target at the owner reads.
#[test]
fn a_target_below_a_dname_owner_is_refused() {
    let dname = || record("old.home.arpa", RecordType::DNAME, "home.example.");
    for (lines, rtype) in [
        ("@ IN MX 10 mail.old\n", RecordType::MX),
        ("_sip._udp IN SRV 0 5 5060 sip.old\n", RecordType::SRV),
        ("sub IN NS ns.old\n", RecordType::NS),
        ("p IN PTR host.old\n", RecordType::PTR),
    ] {
        let refused = refused_alone_and_in_the_set(lines, vec![dname()]);
        assert!(
            matches!(&refused, ZoneError::TargetBelowDname { rtype: found, dname, .. }
                if *found == rtype && *dname == name("old.home.arpa")),
            "{lines}: {refused}"
        );
    }
    let zone = compiled("@ IN MX 10 old\n", vec![dname()]).expect("a target at the owner");
    assert!(zone.check_targets().is_ok());
    assert!(Zones::new(vec![zone], Served::Upstream).is_ok());

    // Below a DNAME of another zone of the set.
    let home = compiled("@ IN MX 10 mail.old.example.test.\n", Vec::new()).expect("home");
    let other = Zone::read(
        id("example-test"),
        name("example.test"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             old IN DNAME example.org.\n",
    )
    .expect("a zone with a DNAME");
    assert!(matches!(
        Zones::new(vec![home, other], Served::Upstream),
        Err(ZoneError::TargetBelowDname { .. })
    ));
}

/// A record in AliasMode is the one record of its SVCB or HTTPS set, and a CNAME is the one
/// record of its name, so neither stands beside another (RFC 9460 section 2.4.2).
#[test]
fn a_record_in_alias_mode_stands_alone_in_its_set() {
    for lines in [
        "www IN HTTPS 0 cdn.example.net.\nwww IN HTTPS 1 . alpn=h2\n",
        "www IN HTTPS 0 cdn.example.net.\nwww IN HTTPS 0 cdn.example.org.\n",
        "_x IN SVCB 0 a.example.net.\n_x IN SVCB 1 b.example.net.\n",
    ] {
        assert!(
            matches!(
                compiled(lines, Vec::new()),
                Err(ZoneError::AliasModeBeside { .. })
            ),
            "{lines}"
        );
    }
    assert!(matches!(
        compiled(
            "www IN CNAME nas\nwww IN HTTPS 0 cdn.example.net.\n",
            Vec::new()
        ),
        Err(ZoneError::DataAtAlias { .. })
    ));
    // AliasMode beside other types, and ServiceMode records together, are fine.
    assert!(
        compiled(
            "@ IN HTTPS 0 cdn.example.net.\nsvc IN HTTPS 1 . alpn=h2\nsvc IN HTTPS 2 . alpn=h3\n",
            Vec::new()
        )
        .is_ok()
    );
}

/// One zone cannot see that another has a DNAME above its apex, so the set checks it.
#[test]
fn a_zone_below_a_dname_of_another_zone_is_refused() {
    let dname = record("old.home.arpa", RecordType::DNAME, "home.example.");
    let outer = compiled("", vec![dname]).expect("a zone with a DNAME");
    let inner = Zone::read(
        id("inner"),
        name("x.old.home.arpa"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n",
    )
    .expect("a zone below the owner");
    let refused = Zones::new(vec![outer, inner], Served::Upstream).expect_err("below a DNAME");
    let ZoneError::BelowDname {
        name: at, dname, ..
    } = &refused
    else {
        panic!("{refused}");
    };
    assert_eq!(at, &name("x.old.home.arpa"));
    assert_eq!(dname, &name("old.home.arpa"));
}

fn dname(owner: &str, target: &str) -> Record<'static> {
    record(owner, RecordType::DNAME, target)
}

/// A zone at `apex` with a SOA and an NS set alone, and `extra`.
fn zone_at(apex: &str, extra: Vec<Record<'static>>) -> Zone {
    let apex = name(apex);
    let text = "$TTL 300\n@ IN SOA ns.example.org. admin.example.org. ( 1 3600 600 604800 300 )\n\
                    @ IN NS ns.example.org.\n";
    let file = master::read(text, &apex).expect("lines that read");
    let mut records = file.records;
    records.extend(extra);
    let id = id(&apex.to_string().trim_end_matches('.').replace('.', "-"));
    Zone::compile(id, apex, records, file.anames).expect("a zone that compiles")
}

/// Two owners that map into each other, and one that maps into its own subtree. Each rewrite
/// leads to the next until the name is too long.
#[test]
fn a_loop_of_dname_mappings_is_refused() {
    let refused = refusal(
        "",
        vec![
            dname("a.home.arpa", "b.home.arpa."),
            dname("b.home.arpa", "a.home.arpa."),
        ],
    );
    let ZoneError::DnameLoops { name: at, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(at, &name("a.home.arpa"));
    assert!(matches!(
        refusal("", vec![dname("a.home.arpa", "x.a.home.arpa.")]),
        ZoneError::DnameLoops { .. }
    ));
    compiled(
        "",
        vec![
            dname("a.home.arpa", "b.home.arpa."),
            dname("b.home.arpa", "home.example."),
        ],
    )
    .expect("a chain of mappings that ends");
}

/// A DNAME above a name is a link of a chain, so a loop through an alias and a mapping is
/// refused, and a chain through a mapping ends where the mapped name does.
#[test]
fn a_dname_is_a_link_of_a_chain() {
    let zone = compiled(
        "c IN CNAME x.a\n",
        vec![dname("a.home.arpa", "home.example.")],
    )
    .expect("a chain out of the zone");
    assert_eq!(
        zone.chain_step(&name("x.a.home.arpa")),
        Some(name("x.home.example"))
    );
    assert_eq!(
        zone.chain_step(&name("a.home.arpa")),
        None,
        "not its own owner"
    );
    let refused = refusal(
        "c IN CNAME x.a\nx IN CNAME c\n",
        vec![dname("a.home.arpa", "home.arpa.")],
    );
    assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");
}

/// A chain of DNAME links counts against the bound like a chain of aliases. A query below the
/// first owner meets each owner in turn.
#[test]
fn a_chain_of_dname_links_past_the_bound_is_refused() {
    let chain = |links: usize| -> Vec<Record<'static>> {
        (0..links)
            .map(|n| {
                let target = match n + 1 == links {
                    true => "elsewhere.example.".to_string(),
                    false => format!("a{}.home.arpa.", n + 1),
                };
                dname(&format!("a{n}.home.arpa"), &target)
            })
            .collect()
    };
    let eight = zone_at("home.arpa", chain(MAX_CHAIN));
    Zones::new(vec![eight], Served::Upstream).expect("eight links");
    let nine = zone_at("home.arpa", chain(MAX_CHAIN + 1));
    let refused = Zones::new(vec![nine], Served::Upstream).expect_err("nine links");
    assert!(
        matches!(refused, ZoneError::ChainTooLong { .. }),
        "{refused}"
    );
}

/// Eight DNAME links into a subtree that holds two aliases, `a` and `b`, of one link each. Only
/// the count of the links into a name, the third pass of `Zones::check_chains`, sees the nine
/// links, and it names `a`, whose key comes first, on every build. Breaks: take the first name
/// past the bound in the order of the map, and either name comes back.
#[test]
fn a_dname_chain_into_two_aliases_is_refused_for_the_same_name_on_every_build() {
    let mut records: Vec<Record<'static>> = (0..MAX_CHAIN)
        .map(|n| {
            let target = match n + 1 == MAX_CHAIN {
                true => "s.home.arpa.".to_string(),
                false => format!("d{}.home.arpa.", n + 1),
            };
            dname(&format!("d{n}.home.arpa"), &target)
        })
        .collect();
    for owner in ["b.s.home.arpa", "a.s.home.arpa"] {
        records.push(record(owner, RecordType::CNAME, "elsewhere.example."));
    }
    let one = zone_at("home.arpa", records[..MAX_CHAIN].to_vec());
    Zones::new(vec![one], Served::Upstream).expect("eight links and no alias");
    for _ in 0..32 {
        let zone = zone_at("home.arpa", records.clone());
        let refused = Zones::new(vec![zone], Served::Upstream).expect_err("nine links");
        let ZoneError::ChainTooLong { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("a.s.home.arpa"));
    }
}

/// A query below a DNAME owner can map onto a name that starts a chain of aliases, and the
/// DNAME link counts with the aliases.
#[test]
fn a_dname_link_before_a_chain_of_aliases_counts() {
    let aliases = |count: usize| -> String {
        (0..count)
            .map(|n| match n == 0 {
                true => "x.t IN CNAME c1\n".to_string(),
                false => format!("c{n} IN CNAME c{}\n", n + 1),
            })
            .collect()
    };
    let mapping = || vec![dname("a.home.arpa", "t.home.arpa.")];
    let fits = compiled(&aliases(MAX_CHAIN - 1), mapping()).expect("seven aliases");
    Zones::new(vec![fits], Served::Upstream).expect("one DNAME link and seven aliases");
    let past = compiled(&aliases(MAX_CHAIN), mapping()).expect("eight aliases");
    let refused =
        Zones::new(vec![past], Served::Upstream).expect_err("one DNAME link and eight aliases");
    let ZoneError::ChainTooLong { name: at, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(at, &name("x.t.home.arpa"));
}

/// An owner of 253 octets whose target is one label below it. The shortest name below the
/// owner maps past 255 octets, so every rewrite is YXDOMAIN and nothing loops.
#[test]
fn a_dname_whose_every_rewrite_is_too_long_is_no_loop() {
    let owner = format!(
        "{}.{}.{}.{}.home.arpa",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(49)
    );
    assert_eq!(name(&owner).wire_len(), 253);
    let zone = compiled("", vec![dname(&owner, &format!("x.{owner}."))])
        .expect("no rewrite fits, so no loop");
    Zones::new(vec![zone], Served::Upstream).expect("no chain either");
}

/// Each zone sees one half of the loop, so the set refuses it.
#[test]
fn a_loop_of_dname_mappings_across_zones_is_refused() {
    let home = zone_at("home.arpa", vec![dname("a.home.arpa", "b.example.test.")]);
    let test = zone_at(
        "example.test",
        vec![dname("b.example.test", "a.home.arpa.")],
    );
    let refused = Zones::new(vec![home, test], Served::Upstream).expect_err("a loop");
    let ZoneError::DnameLoops { name: at, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(
        at,
        &name("b.example.test"),
        "the first owner in the order of the ids"
    );
}

/// `read` takes a cut with its DS set, and a DNAME, from the lines of a file.
///
/// Each answers as it does when a test compiles the records: the cut with a referral below it
/// and its DS set at it, and the DNAME with the mapping of a name below its owner.
#[test]
fn read_takes_a_cut_a_ds_set_and_a_dname_from_the_file() {
    let zone = with_line(&format!(
        "lab IN NS ns.lab\nns.lab IN A 192.168.5.2\nlab IN DS 12345 13 2 {SHA256}\n\
             old IN DNAME nas.home.arpa."
    ))
    .expect("a cut, its DS set and a DNAME");
    assert!(matches!(
        zone.look_up(&name("www.lab.home.arpa"), RecordType::A),
        Found::Referral(_)
    ));
    let Found::Data(ds) = zone.look_up(&name("lab.home.arpa"), RecordType::DS) else {
        panic!("the DS set of the cut");
    };
    assert_eq!(ds.len(), 1);
    let Found::Rewritten { alias, .. } = zone.look_up(&name("x.old.home.arpa"), RecordType::A)
    else {
        panic!("the mapping of the DNAME");
    };
    assert_eq!(alias.rdata, RData::Cname(name("x.nas.home.arpa")));
}

/// Two wrong names below one cut: the refusal names the same one on every run.
#[test]
fn a_refusal_below_a_cut_names_one_name_every_time() {
    let lines = format!("{CUTS}b.lab IN TXT \"x\"\na.lab IN TXT \"x\"\n");
    for _ in 0..20 {
        let refused = compiled(&lines, Vec::new()).expect_err("data below a cut");
        let ZoneError::BelowCut { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("a.lab.home.arpa"));
    }
}

/// A chain that reaches a cut leaves the zone there. Without the stop, the wildcard covers the
/// owner of the cut, and the chain reads as a loop through it.
#[test]
fn a_chain_stops_at_a_cut() {
    let lines = format!("{CUTS}* IN CNAME alias\nalias IN CNAME lab\nlate IN CNAME www.lab\n");
    let zone = compiled(&lines, Vec::new()).expect("a chain into a cut is no loop");
    assert!(zone.chain_alias(&name("lab.home.arpa")).is_none());
    assert!(zone.chain_alias(&name("www.lab.home.arpa")).is_none());
    assert!(zone.chain_alias(&name("alias.home.arpa")).is_some());
}

#[test]
fn data_at_a_cut_is_refused() {
    // An address at the cut that its NS set does not name, and data of another type.
    for line in ["lab IN A 192.168.5.9", "lab IN TXT \"x\""] {
        let refused = compiled(&format!("{CUTS}{line}\n"), Vec::new()).expect_err(line);
        let ZoneError::DataAtCut { name: at, .. } = &refused else {
            panic!("{line}: {refused}");
        };
        assert_eq!(at, &name("lab.home.arpa"));
    }
}

#[test]
fn data_below_a_cut_is_refused() {
    // An address no cut names, and a cut below a cut, which is data of the zone below.
    for (line, rtype) in [
        ("www.lab IN A 192.168.5.9", RecordType::A),
        ("deep.lab IN NS ns.lab", RecordType::NS),
    ] {
        let refused = compiled(&format!("{CUTS}{line}\n"), Vec::new()).expect_err(line);
        let ZoneError::BelowCut {
            cut, rtype: found, ..
        } = &refused
        else {
            panic!("{line}: {refused}");
        };
        assert_eq!(cut, &name("lab.home.arpa"));
        assert_eq!(*found, rtype);
    }
}

#[test]
fn a_dname_owner_is_held_beside_its_data() {
    let dname = record("old.home.arpa", RecordType::DNAME, "home.example.");
    let zone = compiled("", vec![dname.clone()]).expect("a DNAME");
    assert_eq!(zone.dnames[&key_of(&name("old.home.arpa"))], dname);
    assert_eq!(
        zone.look_up(&name("old.home.arpa"), RecordType::DNAME),
        Found::Data(&[dname][..])
    );
}

/// The owner of a cut counts against the limit of names, beside the names above it.
#[test]
fn the_owners_of_cuts_count_against_the_names_of_a_zone() {
    let zone = compiled(CUTS, Vec::new()).expect("a zone with two cuts");
    let mut names = zone.names.clone();
    let refused = Zone::empty_names(&zone.id, &names, &zone.cuts, &zone.anames, &zone.apex);
    assert!(refused.is_ok());
    // Fill `names` to the limit less the two cuts, which then pass it.
    let base = names.len();
    for n in 0..(MAX_NAMES - base - 1) {
        let owner = name(&format!("h{n}.home.arpa"));
        names.insert(
            key_of(&owner),
            Held {
                name: owner,
                records: Vec::new(),
            },
        );
    }
    let refused = Zone::empty_names(&zone.id, &names, &zone.cuts, &zone.anames, &zone.apex)
        .expect_err("two cuts past the limit");
    assert!(
        matches!(refused, ZoneError::TooManyNames { .. }),
        "{refused}"
    );
}

#[test]
fn a_zone_without_an_apex_ns_is_refused() {
    let refused = read("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n")
        .expect_err("an apex with no name server");
    let ZoneError::NoApexNs { apex, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(apex, &name("home.arpa"));

    // An NS at another name is not the apex's, so it does not satisfy the rule.
    let refused =
        read("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\nns IN A 192.168.1.2\n")
            .expect_err("still no name server for the zone itself");
    assert!(matches!(refused, ZoneError::NoApexNs { .. }), "{refused}");
}

#[test]
fn the_apex_records_can_come_in_any_order() {
    // The apex NS check looks for one type among the records of one name by binary search, so
    // it needs them sorted. Review found the check running before the sort, which refused this
    // zone for having no name server. Every other test writes the SOA first and missed it.
    let zone = Zone::read(
        id("home-arpa"),
        name("home.arpa"),
        "$TTL 300\n\
             @ IN NS ns\n\
             @ IN A 192.168.1.1\n\
             @ IN SOA ns admin ( 1 3600 600 604800 300 )\n",
    )
    .expect("a zone whose apex records are not in type order");
    assert!(matches!(
        zone.look_up(&name("home.arpa"), RecordType::NS),
        Found::Data(_)
    ));
}

#[test]
fn two_aliases_at_one_name_are_refused() {
    let refused = read(&format!("{HOME}two IN CNAME nas\ntwo IN CNAME printer\n"))
        .expect_err("one name pointing two ways");
    let ZoneError::TwoAliases { name: at, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(at.to_string(), "two.home.arpa.");
}

#[test]
fn one_set_of_records_with_two_lifetimes_is_refused() {
    let refused = read(&format!(
        "{HOME}host 60 IN A 192.168.1.90\nhost 300 IN A 192.168.1.91\n"
    ))
    .expect_err("one set of records, two lifetimes");
    let ZoneError::MixedTtl {
        name: at, rtype, ..
    } = &refused
    else {
        panic!("{refused}");
    };
    assert_eq!(at.to_string(), "host.home.arpa.");
    assert_eq!(*rtype, RecordType::A);

    // Two types at one name keep their own lifetimes, because they are two answers.
    read(&format!(
        "{HOME}host 60 IN A 192.168.1.90\nhost 300 IN AAAA 2001:db8::90\n"
    ))
    .expect("two types, two lifetimes");
}

/// A record written twice at one name is refused, also where a name in its data differs in
/// case alone. The same data in two types, or at two names, is two records.
#[test]
fn a_record_twice_in_one_set_is_refused() {
    for twice in [
        "host IN A 192.168.1.90\nhost IN A 192.168.1.90\n",
        "host IN A 192.168.1.90\nhost IN A 192.168.1.91\nhost IN A 192.168.1.90\n",
        "@ IN MX 10 mail.home.arpa.\n@ IN MX 10 MAIL.home.arpa.\nmail IN A 192.168.1.2\n",
        "note IN TXT \"a\" \"b\"\nnote IN TXT \"a\" \"b\"\n",
    ] {
        let refused = read(&format!("{HOME}{twice}")).expect_err(twice);
        assert!(
            matches!(refused, ZoneError::Duplicate { .. }),
            "{twice}: {refused}"
        );
        assert!(refused.to_string().contains("twice"), "{refused}");
    }
    read(&format!(
        "{HOME}host IN A 192.168.1.90\nother IN A 192.168.1.90\n\
             note IN TXT \"a\"\nnote IN TXT \"A\"\n"
    ))
    .expect("one address at two names, and two strings that differ in case");
}

#[test]
fn a_zone_that_names_more_names_than_the_limit_is_refused() {
    // Every label of an owner names a name above it, so a file well inside the record
    // limit can still name far more names than the zone holds. Each step below names ten.
    // Review found the gap.
    let steps = MAX_NAMES / 10 + 1;
    assert!(steps < MAX_RECORDS, "a file inside the record limit");
    let mut text = String::from(HOME);
    for step in 0..steps {
        text.push_str(&format!("a.b.c.d.e.f.g.h.i.host{step} IN A 192.168.1.10\n"));
    }
    let refused = read(&text).expect_err("more names than the limit");
    let ZoneError::TooManyNames { names, limit, .. } = refused else {
        panic!("{refused}");
    };
    assert!(names > limit, "{names} names past {limit}");
    assert_eq!(limit, MAX_NAMES);
}

#[test]
fn a_name_a_line_wrote_is_counted_once() {
    // A name under the limit stays under it. Review found the count adding a name twice when
    // a line wrote a name that is also above another owner, which refused a zone of about
    // 48,000 names as a zone of about 53,000, under a limit of 50,000. Each step below names
    // eleven of them, and the steps fill nine tenths of the limit.
    let mut text = String::from(HOME);
    for step in 0..MAX_NAMES * 9 / 10 / 11 {
        text.push_str(&format!(
            "a.b.c.d.e.f.g.h.i.j.host{step} IN A 192.168.1.10\nhost{step} IN A 192.168.1.11\n"
        ));
    }
    let zone = read(&text).expect("a zone inside the name limit");
    assert!(matches!(
        zone.look_up(&name("j.host0.home.arpa"), RecordType::A),
        Found::NoData
    ));
}

#[test]
fn a_record_outside_the_apex_is_refused() {
    let refused = with_line("other.example. IN A 192.168.1.50").expect_err("another zone");
    assert!(matches!(refused, ZoneError::Outside { .. }), "{refused}");
    assert!(refused.to_string().contains("other.example."), "{refused}");
}

#[test]
fn an_ns_below_the_apex_makes_a_cut_and_one_at_it_does_not() {
    let zone = with_line("iot IN NS ns").expect("a delegation");
    assert!(zone.cut_at(&name("iot.home.arpa")).is_some());
    assert!(zone.cut_at(&name("home.arpa")).is_none());

    let zone = with_line("@ IN NS ns2").expect("a second name server for the zone itself");
    let Found::Data(records) = zone.look_up(&name("home.arpa"), RecordType::NS) else {
        panic!("the apex holds NS records");
    };
    assert_eq!(records.len(), 2);
}

/// A CNAME written in the generic form is a CNAME, and the zone holds it to the rules of one:
/// `nas` holds an address, so an alias there is refused.
#[test]
fn a_cname_in_the_generic_form_is_held_to_the_rules_of_a_cname() {
    let refused = with_line(r"nas IN TYPE5 \# 15 036E617304686F6D65046172706100")
        .expect_err("an alias beside an address");
    assert!(
        matches!(refused, ZoneError::DataAtAlias { .. }),
        "{refused}"
    );
}

/// A null MX stands alone at its name (RFC 7505 section 3), and alone it reads.
#[test]
fn a_null_mx_beside_another_mx_is_refused() {
    with_line("nas IN MX 0 .").expect("a null MX alone");
    let refused =
        with_line("nas IN MX 0 .\nnas IN MX 10 mail.example.").expect_err("a null MX and another");
    let ZoneError::NullMxBeside { name: at, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(at, &name("nas.home.arpa"));
    // The host `.` with another preference is no null MX, so the rule does not reach it.
    with_line("nas IN MX 10 .\nnas IN MX 20 mail.example.").expect("two ordinary MX");
}

#[test]
fn other_data_at_an_alias_is_refused() {
    let refused = with_line("files IN A 192.168.1.60").expect_err("data beside a CNAME");
    let ZoneError::DataAtAlias { name, rtype, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(name.to_string(), "files.home.arpa.");
    assert_eq!(*rtype, RecordType::A);
}

#[test]
fn a_loop_of_aliases_is_refused() {
    let refused = read(&format!("{HOME}here IN CNAME there\nthere IN CNAME here\n"))
        .expect_err("two names pointing at each other");
    assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");

    let refused = read(&format!("{HOME}self IN CNAME self\n")).expect_err("a name at itself");
    assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");
}

/// A loop of two aliases is refused for the name whose key comes first, on every read. The
/// check walked the map of names, whose order changes from one map to the next, so a read named
/// either name. Break: walk `self.names.values()` in `Zone::check_chains`.
#[test]
fn a_loop_of_aliases_is_refused_for_the_same_name_on_every_read() {
    for _ in 0..32 {
        let refused = read(&format!(
            "{HOME}loop-b IN CNAME loop-a\nloop-a IN CNAME loop-b\n"
        ))
        .expect_err("two names pointing at each other");
        let ZoneError::ChainLoops { name, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(name.to_string(), "loop-a.home.arpa.");
    }
}

/// Two wildcards whose CNAMEs point into each other loop the same as two ordinary names do.
///
/// Review found this passing validation and looping at query time instead, because
/// `check_chains` only ever followed a literal owner's alias. `q.a.home.arpa` never has one
/// of its own: it synthesizes from `*.a.home.arpa`, to `x.b.home.arpa`, which synthesizes
/// from `*.b.home.arpa`, back to `x.a.home.arpa`, which synthesizes from `*.a.home.arpa`
/// again.
#[test]
fn a_loop_of_wildcard_aliases_is_refused() {
    let refused = read(&format!("{HOME}*.a IN CNAME x.b\n*.b IN CNAME x.a\n"))
        .expect_err("two wildcards pointing into each other");
    assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");
}

/// A wildcard's CNAME target can be an empty non-terminal without that being a loop.
///
/// A second pass of review found `chain_alias` skipping the `empty` check `look_up` already
/// keeps: `q.a.home.arpa` is a real name here, because `z.q.a.home.arpa` holds a record, and
/// a real name with no alias of its own ends a chain. Reading it as covered by `*.a`'s own
/// wildcard instead made this valid zone refuse itself as a false loop.
#[test]
fn a_wildcard_cname_to_an_empty_non_terminal_is_not_a_loop() {
    read(&format!(
        "{HOME}*.a IN CNAME q.a\nz.q.a IN A 192.168.1.40\n"
    ))
    .expect("a wildcard alias to a real, if empty, name");
}

#[test]
fn a_chain_longer_than_the_budget_is_refused() {
    // Eight links is the budget, so a ninth is one too many.
    let chain = |links: usize| {
        let mut text = String::from(HOME);
        for step in 0..links {
            text.push_str(&format!("hop{step} IN CNAME hop{}\n", step + 1));
        }
        text.push_str(&format!("hop{links} IN A 192.168.1.70\n"));
        read(&text)
    };

    let refused = chain(MAX_CHAIN + 1).expect_err("nine links");
    assert!(
        matches!(refused, ZoneError::ChainTooLong { .. }),
        "{refused}"
    );
    chain(MAX_CHAIN).expect("eight links, which is the budget");
}

#[test]
fn a_zone_past_the_record_limit_is_refused() {
    let mut text = String::from("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n");
    for step in 0..MAX_RECORDS {
        text.push_str(&format!("host{step} IN A 192.168.1.10\n"));
    }
    let refused = read(&text).expect_err("one record past the limit");
    // The reader stops at the line that passes the limit, so the records never grow past
    // it in memory. `compile` keeps its own check for anything else that builds records.
    let ZoneError::Line { line, problem, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(*line, MAX_RECORDS + 2, "the line that passes the limit");
    assert_eq!(*problem, Problem::TooManyRecords { limit: MAX_RECORDS });
    assert!(
        refused.to_string().contains(&MAX_RECORDS.to_string()),
        "{refused}"
    );
}

#[test]
fn the_longest_apex_answers() {
    let inner = Zone::read(
        id("iot-home-arpa"),
        name("iot.home.arpa"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nlight IN A 192.168.1.80\n",
    )
    .expect("a zone below the other one");
    let zones =
        Zones::new(vec![home(), inner], Served::Upstream).expect("two zones with two names");

    let found = zones
        .covering(&name("light.iot.home.arpa"))
        .expect("a zone holds it");
    assert_eq!(found.apex(), &name("iot.home.arpa"));

    let found = zones
        .covering(&name("nas.home.arpa"))
        .expect("the other one");
    assert_eq!(found.apex(), &name("home.arpa"));

    assert!(zones.covering(&name("example.com")).is_none());
    // The special names are in every set, so the count is those plus these two, less the
    // built-in `home.arpa` that this operator's own zone replaces.
    let bare = Zones::new(Vec::new(), Served::Upstream).expect("the special names alone");
    assert_eq!(zones.len(), bare.len() + 1);
    assert_eq!(
        zones.covering(&name("nas.home.arpa")).map(Zone::origin),
        Some(Origin::Operator),
        "the operator's zone took the name from the built-in one"
    );
}

/// A zone below `home.arpa`, with the lines this test needs added to it.
fn iot(lines: &str) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.home.arpa.\n{lines}"
    );
    Zone::read(id("iot-home-arpa"), name("iot.home.arpa"), &text).expect("a zone this test wrote")
}

#[test]
fn a_loop_of_aliases_across_two_zones_is_refused() {
    // Each zone passes on its own, because each sees one link of the loop. Review found
    // that the pair reached the query path with only the runtime hop budget to stop it.
    let outer = read(&format!("{HOME}here IN CNAME there.iot.home.arpa.\n"))
        .expect("one link, which this zone cannot see the end of");
    let inner = iot("there IN CNAME here.home.arpa.\n");
    let refused =
        Zones::new(vec![outer, inner], Served::Upstream).expect_err("a loop between the two");
    assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");
}

/// A loop across two zones, with two aliases of it in the first zone, is refused for the alias
/// whose key comes first, on every build of the set. Break: walk `zone.names.values()` in
/// `Zones::check_chains`.
#[test]
fn a_loop_across_two_zones_is_refused_for_the_same_name_on_every_build() {
    for _ in 0..32 {
        let outer = read(&format!(
            "{HOME}loop-c IN CNAME loop-d.iot.home.arpa.\n\
                 loop-a IN CNAME loop-b.iot.home.arpa.\n"
        ))
        .expect("two links, whose ends this zone cannot see");
        let inner = iot("loop-b IN CNAME loop-c.home.arpa.\nloop-d IN CNAME loop-a.home.arpa.\n");
        let refused =
            Zones::new(vec![outer, inner], Served::Upstream).expect_err("a loop between the two");
        let ZoneError::ChainLoops { id, name } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(id.as_str(), "home-arpa");
        assert_eq!(name.to_string(), "loop-a.home.arpa.");
    }
}

#[test]
fn a_chain_across_two_zones_longer_than_the_budget_is_refused() {
    let mut outer = String::from(HOME);
    for step in 0..4 {
        outer.push_str(&format!("hop{step} IN CNAME hop{}\n", step + 1));
    }
    outer.push_str("hop4 IN CNAME x0.iot.home.arpa.\n");

    let mut inner = String::new();
    for step in 0..4 {
        inner.push_str(&format!("x{step} IN CNAME x{}\n", step + 1));
    }
    inner.push_str("x4 IN A 192.168.1.90\n");

    // Five links in one zone and four in the other, which is nine across the set.
    let refused = Zones::new(
        vec![
            read(&outer).expect("five links, under the budget on its own"),
            iot(&inner),
        ],
        Served::Upstream,
    )
    .expect_err("nine links across two zones");
    let ZoneError::ChainTooLong {
        name: at, limit, ..
    } = &refused
    else {
        panic!("{refused}");
    };
    assert_eq!(at.to_string(), "hop0.home.arpa.");
    assert_eq!(*limit, MAX_CHAIN);
}

#[test]
fn a_chain_many_aliases_share_is_counted_from_each_of_them() {
    // The walk remembers how many links are left from a name, because otherwise every alias
    // pointing into one chain walks the whole chain again. The memory has to carry the
    // length, or a start far from the end passes a budget it is over.
    let build = |links: usize| {
        let mut outer = String::from(HOME);
        outer.push_str("hop0 IN CNAME hop1\nhop1 IN CNAME hop2\n");
        outer.push_str("hop2 IN CNAME x0.iot.home.arpa.\n");
        // Aliases into the middle of the chain, which is what the memory is for.
        for step in 0..50 {
            outer.push_str(&format!("spur{step} IN CNAME hop2\n"));
        }

        // Three links in the outer zone, so the rest of the budget sits in this one.
        let mut inner = String::new();
        for step in 0..links - 3 {
            inner.push_str(&format!("x{step} IN CNAME x{}\n", step + 1));
        }
        inner.push_str(&format!("x{} IN A 192.168.1.90\n", links - 3));
        // The inner zone comes first, because the walk takes the zones in order. Every name
        // of the chain below the crossing is in the memory by the time `hop0` is walked, so
        // the sum of the three links and the memory is the only thing that can refuse this.
        Zones::new(
            vec![iot(&inner), read(&outer).expect("a zone under the budget")],
            Served::Upstream,
        )
    };

    build(MAX_CHAIN).expect("eight links across the two zones, which is the budget");
    let refused = build(MAX_CHAIN + 1).expect_err("nine links across the two zones");
    let ZoneError::ChainTooLong { name: at, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(at.to_string(), "hop0.home.arpa.");
}

#[test]
fn two_zones_with_one_name_are_refused() {
    // Two directories, because that is the shape the operator has: one name in two files.
    // The message names both, or they read it and go looking for the other one.
    let second = Zone::read(id("home-arpa-copy"), name("home.arpa"), HOME).expect("a second copy");
    let refused =
        Zones::new(vec![home(), second], Served::Upstream).expect_err("one name, two answers");
    let ZoneError::TwoZones {
        id: first, twin, ..
    } = &refused
    else {
        panic!("{refused}");
    };
    assert_eq!(first.as_str(), "home-arpa");
    assert_eq!(twin.as_str(), "home-arpa-copy");
}

/// The zones of an operator hold one budget of records and one of names together, and one
/// past either is refused. The boundary is held on the counts, because reading a million
/// records costs a test far more than the sum it holds to.
#[test]
fn more_records_or_names_in_all_zones_than_the_budget_are_refused() {
    let mut budget = Budget::default();
    budget
        .spend(MAX_SET_RECORDS - 1, 0)
        .expect("inside the budget");
    budget.spend(1, MAX_SET_NAMES).expect("the budget itself");
    let refused = budget.spend(1, 0).expect_err("one record past the budget");
    let ZoneError::TooManySetRecords { records, limit } = refused else {
        panic!("{refused}");
    };
    assert_eq!((records, limit), (MAX_SET_RECORDS + 1, MAX_SET_RECORDS));
    assert!(refused.to_string().contains("1000000"), "{refused}");

    let refused = Budget::default()
        .spend(1, MAX_SET_NAMES + 1)
        .expect_err("one name past the budget");
    let ZoneError::TooManySetNames { names, limit } = refused else {
        panic!("{refused}");
    };
    assert_eq!((names, limit), (MAX_SET_NAMES + 1, MAX_SET_NAMES));
}

/// `Zone::names` is the count that `MAX_NAMES` bounds: owners, cut owners and the names above
/// them. The budget of a set spends that count.
#[test]
fn a_zone_counts_its_owners_its_cuts_and_the_names_above_them() {
    // The home zone holds the apex, `ns`, `nas`, `printer` and `files`. `a.b` adds `a.b`
    // and `b`, and the cut at `lab` adds itself.
    let zone = with_line("a.b IN A 192.168.1.70\nlab IN NS ns.example.org.")
        .expect("a zone with a deep owner and a cut");
    assert_eq!(zone.names(), 8);
    let mut budget = Budget::default();
    budget.add(&zone).expect("one zone inside the budget");
}

/// The budget of a set counts each target of an ANAME as a record.
#[test]
fn the_budget_counts_the_targets_of_an_aname() {
    let zone = compiled(
        "@ IN ANAME lb1.example.net.\n@ IN ANAME lb2.example.net.\n",
        Vec::new(),
    )
    .expect("a zone with two ANAME records");
    let mut budget = Budget::default();
    budget
        .spend(MAX_SET_RECORDS - zone.records() - 2, 0)
        .expect("inside the budget");
    budget.add(&zone).expect("the budget itself");
    let mut budget = Budget::default();
    budget
        .spend(MAX_SET_RECORDS - zone.records() - 1, 0)
        .expect("inside the budget");
    assert!(matches!(
        budget.add(&zone),
        Err(ZoneError::TooManySetRecords { .. })
    ));
}

#[test]
fn more_zones_than_the_limit_are_refused() {
    let zones = (0..=MAX_ZONES)
        .map(|step| {
            Zone::read(
                id(&format!("z{step}")),
                name(&format!("z{step}.home.arpa")),
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n",
            )
            .expect("a zone with its SOA and its NS")
        })
        .collect();
    let refused = Zones::new(zones, Served::Upstream).expect_err("one zone past the limit");
    let ZoneError::TooManyZones { zones, limit } = refused else {
        panic!("{refused}");
    };
    assert_eq!(zones, MAX_ZONES + 1);
    assert_eq!(limit, MAX_ZONES);
}

#[test]
fn an_id_is_checked_like_a_name() {
    assert_eq!(ZoneId::new("home-arpa").unwrap().as_str(), "home-arpa");
    assert_eq!(ZoneId::new(""), Err(IdProblem::Empty));
    assert!(matches!(
        ZoneId::new("../../etc"),
        Err(IdProblem::Character { .. })
    ));
    assert!(matches!(
        ZoneId::new("Home"),
        Err(IdProblem::Character { byte: b'H' })
    ));
    let long = "a".repeat(ZoneId::MAX + 1);
    assert!(matches!(ZoneId::new(&long), Err(IdProblem::TooLong { .. })));
}

#[test]
fn an_empty_set_of_zones_covers_nothing() {
    let zones = Zones::default();
    assert!(zones.is_empty());
    assert!(zones.covering(&name("home.arpa")).is_none());
}

/// Each zone of a set says who put it there.
///
/// A suffix forward reads this to decide whether it wins: it beats a zone this build serves
/// and loses to a zone an operator wrote. A served zone that claimed to be an operator's would
/// make a forward for a private reverse name unreachable, which is the main use of one.
#[test]
fn every_zone_of_a_set_says_who_put_it_there() {
    let zones = Zones::new(vec![home()], Served::Locally).expect("one zone and the built-in");
    assert_eq!(
        zones.covering(&name("home.arpa")).map(Zone::origin),
        Some(Origin::Operator)
    );
    for built_in in ["5.0.0.10.in-addr.arpa", "localhost", "test", "invalid"] {
        assert_eq!(
            zones.covering(&name(built_in)).map(Zone::origin),
            Some(Origin::BuiltIn),
            "{built_in} is this build's own"
        );
    }
}

/// An operator's zone above a served one still answers the names inside the served one.
///
/// `in-addr.arpa` is two labels and the served `10.in-addr.arpa` is three, so the longest apex
/// alone gave `5.0.0.10.in-addr.arpa` to a zone with nothing in it. Review found that, and the
/// class now comes before the length.
#[test]
fn an_operator_zone_above_a_served_one_wins_inside_it() {
    let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                    5.0.0.10 IN PTR tablet.home.arpa.\n";
    let mine = Zone::read(id("reverse"), name("in-addr.arpa"), text).expect("a reverse zone");
    let zones = Zones::new(vec![mine], Served::Locally).expect("one zone and the built-in ones");

    let holder = zones
        .covering(&name("5.0.0.10.in-addr.arpa"))
        .expect("some zone holds it");
    assert_eq!(
        holder.id(),
        &id("reverse"),
        "the operator's own zone answers"
    );
    assert!(matches!(
        holder.look_up(&name("5.0.0.10.in-addr.arpa"), RecordType::PTR),
        Found::Data(_)
    ));
    // The served zone is still in the set, and asking for that class alone finds it.
    assert_eq!(
        zones
            .covering_in(&name("5.0.0.10.in-addr.arpa"), Origin::BuiltIn)
            .map(Zone::id),
        Some(&id("served-10-in-addr-arpa"))
    );
    assert_eq!(
        zones
            .covering_in(&name("5.0.0.10.in-addr.arpa"), Origin::Operator)
            .map(Zone::id),
        Some(&id("reverse"))
    );
}

/// A server with no zone of its own still answers the private reverse names and `localhost`.
#[test]
fn a_set_with_no_zone_in_it_serves_the_built_in_ones() {
    let zones = Zones::new(Vec::new(), Served::Locally).expect("the built-in zones alone");
    assert_eq!(
        zones.covering(&name("5.0.0.10.in-addr.arpa")).map(Zone::id),
        Some(&id("served-10-in-addr-arpa"))
    );
    assert!(zones.covering(&name("localhost")).is_some());
    assert!(zones.covering(&name("db.localhost")).is_some());
    // A name nothing serves is still nobody's, which is what sends it to the resolver.
    assert!(zones.covering(&name("example.com")).is_none());
}

/// [`Served::Upstream`] drops the reverse zones and keeps the special names.
///
/// A router holds a true answer for a private reverse name, so that setting sends it there.
/// No server holds a true answer for `localhost`, `test`, `invalid` or `home.arpa`, so those
/// four stay here.
#[test]
fn a_set_that_sends_them_upstream_keeps_the_special_names() {
    let zones = Zones::new(Vec::new(), Served::Upstream).expect("the special names alone");
    assert!(zones.covering(&name("5.0.0.10.in-addr.arpa")).is_none());
    for apex in [
        "localhost",
        "db.localhost",
        "test",
        "invalid",
        "home.arpa",
        "nas.home.arpa",
        "local",
        "printer.local",
        "onion",
        "duskgytldkxiuqc6.onion",
        "resolver.arpa",
        "_dns.resolver.arpa",
    ] {
        assert!(zones.covering(&name(apex)).is_some(), "{apex} is served");
    }
    assert_eq!(zones.len(), 7, "the seven special names");
}

/// The `localhost` zone answers loopback for its own names and for no others.
///
/// [`Zones::covering`] only asks a zone about the names it holds, but [`Zone::look_up`] is
/// public. Review found a direct call answering `example.com` with the loopback addresses,
/// because the fold ran on every name the map missed.
#[test]
fn loopback_addresses_stop_at_the_edge_of_the_zone() {
    let zones = Zones::new(Vec::new(), Served::Upstream).expect("the special names alone");
    let zone = zones
        .covering(&name("localhost"))
        .expect("localhost is served");
    assert!(matches!(
        zone.look_up(&name("db.localhost"), RecordType::A),
        Found::Made(_)
    ));
    for outside in ["example.com", "localhost.example.com", "test", "."] {
        assert_eq!(
            zone.look_up(&name(outside), RecordType::A),
            Found::Missing,
            "{outside} is not under localhost"
        );
    }
}

/// `resolver.arpa` and every name under it, in any case, and no other name.
#[test]
fn under_resolver_arpa_reads_the_last_two_labels() {
    for text in ["resolver.arpa", "_dns.resolver.arpa", "a.b.RESOLVER.Arpa"] {
        assert!(under_resolver_arpa(&name(text)), "{text}");
    }
    for text in [
        ".",
        "arpa",
        "resolver",
        "xresolver.arpa",
        "resolver.arpa.example",
        "home.arpa",
    ] {
        assert!(!under_resolver_arpa(&name(text)), "{text}");
    }
}

/// A zone of [`Shape::Empty`] answers NODATA for every type at every name under its apex, and
/// its own records at the apex. A name outside the apex is not its name.
#[test]
fn an_empty_zone_answers_nodata_under_its_apex() {
    let mut zone = Zone::read(
        id("served-resolver-arpa"),
        name("resolver.arpa"),
        "$TTL 3600\n@ IN SOA @ nobody.invalid. 1 3600 600 604800 3600\n@ IN NS @\n",
    )
    .expect("an empty zone");
    zone.shape = Shape::Empty;
    for under in [
        "_dns.resolver.arpa",
        "foo.resolver.arpa",
        "a.b.resolver.arpa",
    ] {
        for rtype in [
            RecordType::SVCB,
            RecordType::A,
            RecordType::AAAA,
            RecordType::SOA,
            RecordType::TXT,
            RecordType::ANY,
        ] {
            assert_eq!(
                zone.look_up(&name(under), rtype),
                Found::NoData,
                "{under} {rtype}"
            );
        }
    }
    assert!(matches!(
        zone.look_up(&name("resolver.arpa"), RecordType::SOA),
        Found::Data([record]) if record.record_type() == RecordType::SOA
    ));
    assert!(matches!(
        zone.look_up(&name("resolver.arpa"), RecordType::NS),
        Found::Data([_])
    ));
    assert_eq!(
        zone.look_up(&name("resolver.arpa"), RecordType::A),
        Found::NoData
    );
    for outside in ["example.com", "resolver.arpa.example.com"] {
        assert_eq!(
            zone.look_up(&name(outside), RecordType::A),
            Found::Missing,
            "{outside} is not under resolver.arpa"
        );
    }
}

/// An operator's own zone answers a name the built-in list also names.
#[test]
fn an_operator_zone_takes_over_a_served_one() {
    let mine = Zone::read(
        id("ten-in-addr-arpa"),
        name("10.in-addr.arpa"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n5.0.0 IN PTR nas.home.arpa.\n",
    )
    .expect("a reverse zone of my own");
    let zones = Zones::new(vec![mine], Served::Locally).expect("mine and the built-in ones");
    let found = zones
        .covering(&name("5.0.0.10.in-addr.arpa"))
        .expect("a zone holds it");
    assert_eq!(
        found.id(),
        &id("ten-in-addr-arpa"),
        "mine, not the built-in"
    );
    assert!(matches!(
        found.look_up(&name("5.0.0.10.in-addr.arpa"), RecordType::PTR),
        Found::Data(_)
    ));
    // The built-in zone is left out rather than refused, so the set is one zone shorter than
    // the list plus mine.
    let twins = zones
        .iter()
        .filter(|zone| *zone.apex() == name("10.in-addr.arpa"))
        .count();
    assert_eq!(twins, 1);
}

/// The built-in zones are added after the limit is checked, so they do not use up an
/// operator's room.
#[test]
fn the_served_zones_do_not_count_against_the_limit() {
    let mine: Vec<Zone> = (0..MAX_ZONES)
        .map(|step| {
            Zone::read(
                id(&format!("z{step}")),
                name(&format!("z{step}.home.arpa")),
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n",
            )
            .expect("a zone with its SOA and its NS")
        })
        .collect();
    let zones = Zones::new(mine, Served::Locally).expect("the limit is what an operator wrote");
    assert!(zones.len() > MAX_ZONES);
    assert!(zones.covering(&name("localhost")).is_some());
}

/// `localhost` is the one name an operator's own zone cannot answer its own way.
#[test]
fn a_zone_that_answers_localhost_with_another_address_is_refused() {
    let refused = Zone::read(
        id("localhost"),
        name("localhost"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN A 192.168.1.5\n",
    )
    .expect_err("an address that is not loopback");
    let ZoneError::NotLoopback {
        name: at, address, ..
    } = &refused
    else {
        panic!("{refused}");
    };
    assert_eq!(at, &name("localhost"));
    assert_eq!(address.to_string(), "192.168.1.5");

    // The same for IPv6, and for a name under the apex.
    let refused = Zone::read(
        id("localhost"),
        name("localhost"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\ndb IN AAAA 2001:db8::5\n",
    )
    .expect_err("an IPv6 address that is not loopback");
    assert!(
        matches!(refused, ZoneError::NotLoopback { .. }),
        "{refused}"
    );

    // A zone under `localhost` is the same rule. The apex is what the last label decides.
    let refused = Zone::read(
        id("db-localhost"),
        name("db.localhost"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN A 10.0.0.1\n",
    )
    .expect_err("a zone under localhost");
    assert!(
        matches!(refused, ZoneError::NotLoopback { .. }),
        "{refused}"
    );

    // An alias is an address by another route.
    let refused = Zone::read(
        id("localhost"),
        name("localhost"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\ndb IN CNAME nas.home.arpa.\n",
    )
    .expect_err("an alias out of localhost");
    let ZoneError::LoopbackAlias { name: at, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(at, &name("db.localhost"));
}

/// An operator's own zone at or under `localhost` is refused, loopback addresses and all.
///
/// An earlier version took the zone over and left the built-in one out. Review found that
/// this breaks the promise RFC 6761 section 6.3 makes: every name under `localhost` resolves
/// to loopback. A file with one address family, or with the apex alone, keeps the promise for
/// some names and drops it for the rest, and no program on a client expects that.
#[test]
fn a_zone_of_an_operators_own_at_localhost_is_refused() {
    for (which, apex) in [
        ("the name itself", "localhost"),
        ("under it", "db.localhost"),
    ] {
        let mine = Zone::read(
            id("my-localhost"),
            name(apex),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN A 127.0.0.2\n",
        )
        .expect("every address in it is loopback");
        for served in [Served::Locally, Served::Upstream] {
            let refused =
                Zones::new(vec![mine.clone()], served).expect_err("localhost is not an operator's");
            let ZoneError::ReservedZone {
                apex: at, reserved, ..
            } = &refused
            else {
                panic!("{which}: {refused}");
            };
            assert_eq!(at, &name(apex));
            assert_eq!(*reserved, "localhost");
        }
    }
}

/// Several zones put back at once are checked as one set: an MX target that one zone adds and
/// another stops being an alias of passes, where a check after each zone refuses the first.
#[test]
fn several_zones_put_back_are_checked_as_one_set() {
    let zone = |id_text: &str, apex: &str, extra: &str| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{extra}"
        );
        Zone::read(id(id_text), name(apex), &text).expect("a zone this test wrote")
    };
    let live = Zones::new(
        vec![
            zone("lab", "lab.test", ""),
            zone("home", "home.arpa", "mail IN CNAME ns\n"),
        ],
        Served::Locally,
    )
    .unwrap();
    let lab = zone("lab", "lab.test", "@ IN MX 10 mail.home.arpa.\n");
    let home = zone("home", "home.arpa", "mail IN A 192.0.2.25\n");
    assert!(matches!(
        live.with_zone(lab.clone()),
        Err(ZoneError::TargetIsAlias { .. })
    ));
    let next = live.with_zones(vec![lab, home]).unwrap();
    assert_eq!(next.len(), live.len());
    assert!(matches!(
        live.with_zones(vec![zone("other", "other.test", "")]),
        Err(ZoneError::NotHeld { .. })
    ));
}

/// A stopped zone keeps its name alone, whatever it held. Its ANAME, DNAME, cut, glue, wildcard
/// and warning go. Its id, apex, SOA, shape, origin and policy stay.
#[test]
fn a_stopped_zone_keeps_its_name_alone() {
    let lines = format!(
        "{CUTS}sub IN NS ns1.sub\nsub IN NS ns.example.org.\n*.w IN TXT \"x\"\n\
             @ IN ANAME lb.example.net.\n"
    );
    let rule = UpdateRule::new(
        vec![dns_proto::IpNet::parse("192.168.1.2").expect("a network")],
        vec![NamePattern::parse("*.home.arpa").expect("a pattern")],
        UpdateTypes::Every,
        false,
    );
    let policy = UpdatePolicy::new(rule.into_iter().collect());
    let full = compiled(&lines, vec![dname("old.home.arpa", "home.example.")])
        .expect("a zone")
        .with_policy(policy);
    let (cut, glue) = (name("lab.home.arpa"), name("ns.lab.home.arpa"));
    let (below, wild) = (name("x.old.home.arpa"), name("a.w.home.arpa"));
    // Each structure is there before the stop.
    assert!(!full.warnings().is_empty() && !full.anames().is_empty());
    assert!(full.policy().is_some());
    assert!(full.cut_at(&cut).is_some_and(|cut| cut.glue().count() > 0));
    assert!(full.types_at(&glue).count() > 0);
    assert!(full.dname_at_or_above(&below).is_some());
    assert!(full.chain_step(&below).is_some());
    let answer = full.look_up(&wild, RecordType::TXT);
    assert!(
        matches!(answer, Found::Data(_) | Found::Made(_)),
        "{answer:?}"
    );
    let stopped = full.clone().with_stopped(Arc::from("damaged"));
    let counts = (stopped.records(), stopped.names(), stopped.holds().count());
    assert_eq!(counts, (0, 0, 0));
    assert!(stopped.warnings().is_empty() && stopped.anames().is_empty());
    assert!(stopped.cut_at(&cut).is_none());
    assert_eq!(stopped.types_at(&glue).count(), 0);
    for asked in [&glue, &below, &wild] {
        assert!(stopped.cut_at_or_above(asked).is_none(), "{asked}");
        assert!(stopped.dname_at_or_above(asked).is_none(), "{asked}");
        assert!(stopped.chain_step(asked).is_none(), "{asked}");
        assert_eq!(
            stopped.look_up(asked, RecordType::TXT),
            Found::Missing,
            "{asked}"
        );
    }
    assert_eq!((stopped.id(), stopped.apex()), (full.id(), full.apex()));
    assert_eq!(
        (stopped.soa(), stopped.origin()),
        (full.soa(), full.origin())
    );
    assert_eq!(
        (stopped.policy(), stopped.shape),
        (full.policy(), full.shape)
    );
    assert_eq!(stopped.negative_soa(), full.negative_soa());
}

/// A set stops the operator's zones it is given, with their reasons, and no other: not a zone
/// this build serves, and not an id it does not hold. A stopped zone keeps its name alone. It
/// holds no record and no name, and a zone made again from records stays stopped and empty.
#[test]
fn a_set_stops_the_zones_it_is_given() {
    let zone = |id_text: &str, apex: &str| {
        let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\n";
        Zone::read(id(id_text), name(apex), text).expect("a zone this test wrote")
    };
    let live = Zones::new(
        vec![zone("lab", "lab.test"), zone("home", "home.arpa")],
        Served::Locally,
    )
    .unwrap();
    let built_in = live
        .iter()
        .find(|zone| zone.origin() == Origin::BuiltIn)
        .expect("a zone this build serves")
        .id()
        .clone();
    let stopped = live.with_stopped(&[
        (id("home"), Arc::from("damaged")),
        (built_in.clone(), Arc::from("never")),
        (id("other"), Arc::from("never")),
    ]);
    assert_eq!(stopped.len(), live.len());
    for zone in stopped.iter() {
        let expected = (zone.id() == &id("home")).then_some("damaged");
        assert_eq!(zone.stopped(), expected, "{}", zone.id());
    }
    let home = stopped
        .iter()
        .find(|zone| zone.id() == &id("home"))
        .expect("the zone stopped above");
    assert_eq!((home.records(), home.names()), (0, 0));
    assert_eq!(
        (home.apex(), home.soa().serial.value()),
        (&name("home.arpa"), 1)
    );
    let served = live.covering(&name("home.arpa")).expect("the zone served");
    assert!(served.records() > 0);
    let again = home
        .with_records(served.holds().cloned().collect(), served.times.clone())
        .expect("the stopped zone");
    assert_eq!((again.stopped(), again.records()), (Some("damaged"), 0));
    assert_eq!(live.with_stopped(&[]), live);
}

/// A set freezes the operator's zones it is given, and no other: not a zone this build serves,
/// and not an id it does not hold. A frozen zone keeps its records and answers as before, and
/// a zone made again from records, or after the replay of its freeze, stays frozen. A stopped
/// zone is never frozen, and a frozen zone that is stopped is thawed.
#[test]
fn a_set_freezes_the_zones_it_is_given() {
    let zone = |id_text: &str, apex: &str| {
        let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\n";
        Zone::read(id(id_text), name(apex), text).expect("a zone this test wrote")
    };
    let live = Zones::new(
        vec![zone("lab", "lab.test"), zone("home", "home.arpa")],
        Served::Locally,
    )
    .unwrap();
    let built_in = live
        .iter()
        .find(|zone| zone.origin() == Origin::BuiltIn)
        .expect("a zone this build serves")
        .id()
        .clone();
    let freeze = journal::Frozen {
        sequence: 7,
        serial: dns_proto::Serial::new(1),
        since: 1_791_374_400,
    };
    let frozen = live.with_frozen(&[
        (id("home"), freeze),
        (built_in, freeze),
        (id("other"), freeze),
    ]);
    assert_eq!(frozen.len(), live.len());
    for zone in frozen.iter() {
        let expected = (zone.id() == &id("home")).then_some(freeze);
        assert_eq!(zone.frozen(), expected, "{}", zone.id());
    }
    let home = frozen
        .covering(&name("home.arpa"))
        .expect("the zone frozen above");
    let served = live.covering(&name("home.arpa")).expect("the zone served");
    assert_eq!(home.holds().count(), served.holds().count());
    assert!(home.records() > 0, "a frozen zone keeps its records");
    let again = home
        .with_records(served.holds().cloned().collect(), served.times.clone())
        .expect("the frozen zone made again");
    assert_eq!(again.frozen(), Some(freeze));
    let replayed = home
        .replay(&journal::Transaction::freeze(
            8,
            dns_proto::Serial::new(1),
            1,
            [1; 16],
        ))
        .expect("the freeze replays");
    assert_eq!(replayed.frozen(), Some(freeze));
    assert_eq!(
        served
            .clone()
            .with_stopped(Arc::from("damaged"))
            .with_frozen(Some(freeze))
            .frozen(),
        None,
        "a stopped zone is never frozen"
    );
    let stopped = frozen.with_stopped(&[(id("home"), Arc::from("damaged"))]);
    assert!(
        stopped.iter().all(|zone| zone.frozen().is_none()),
        "a frozen zone that is stopped is thawed"
    );
    assert_eq!(live.with_frozen(&[]), live);
}

/// A set with one zone changed shares each other zone of an operator, keeps their order and
/// the zones this build serves, and runs every refusal of a set again: an unchanged zone whose
/// MX target the new zone makes an alias is refused. A zone the set lacks, and a zone this build
/// serves, are refused.
#[test]
fn a_new_set_shares_the_zones_that_did_not_change() {
    let zone = |id_text: &str, apex: &str, extra: &str| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{extra}"
        );
        Zone::read(id(id_text), name(apex), &text).expect("a zone this test wrote")
    };
    let home = || zone("home", "home.arpa", "mail IN A 192.0.2.25\n");
    let lab = || zone("lab", "lab.test", "@ IN MX 10 mail.home.arpa.\n");
    for served in [Served::Locally, Served::Upstream] {
        let live = Zones::new(vec![home(), lab()], served).unwrap();
        assert_eq!(
            live.with_zone(home()).unwrap(),
            live,
            "the same zone, the same set"
        );

        let next = live
            .with_zone(zone("home", "home.arpa", "mail IN A 192.0.2.26\n"))
            .unwrap();
        assert_eq!(next.len(), live.len(), "the served zones come back");
        let held = |set: &Zones, which: &str| {
            set.zones
                .iter()
                .position(|zone| zone.id().as_str() == which)
                .map(|at| Arc::clone(&set.zones[at]))
                .unwrap()
        };
        assert!(
            Arc::ptr_eq(&held(&live, "lab"), &held(&next, "lab")),
            "shared"
        );
        let order = |set: &Zones| set.iter().map(|zone| zone.id().clone()).collect::<Vec<_>>();
        assert_eq!(order(&live), order(&next), "in their order");
        let mail = next.covering(&name("mail.home.arpa")).unwrap();
        assert!(
            mail.holds()
                .any(|record| record.rdata.to_string() == "192.0.2.26")
        );

        let alias = zone("home", "home.arpa", "mail IN CNAME ns\n");
        let refused = live.with_zone(alias).unwrap_err();
        let ZoneError::TargetIsAlias { id: blamed, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(
            blamed.as_str(),
            "lab",
            "the zone that did not change is refused"
        );

        let refused = live.with_zone(zone("other", "other.test", "")).unwrap_err();
        assert!(
            matches!(refused, ZoneError::NotHeld { .. }),
            "a zone the set lacks"
        );
        let built_in = live
            .iter()
            .find(|zone| zone.origin() == Origin::BuiltIn)
            .cloned()
            .unwrap();
        let refused = live.with_zone(built_in).unwrap_err();
        assert!(
            matches!(refused, ZoneError::NotHeld { .. }),
            "a zone this build serves"
        );
    }
}

/// The served zones of the tests of `Zones::with_zones_from`.
const SERVED_PAIR: &[&str] = &[
    "home-arpa home.arpa\nmail IN A 192.0.2.25\n",
    "example-test example.test\n@ IN MX 10 mail.home.arpa.\n",
];

/// The `Arc` that `set` holds for the zone `which`.
fn arc_of(set: &Zones, which: &str) -> Arc<Zone> {
    let found = set.zones.iter().find(|zone| zone.id().as_str() == which);
    Arc::clone(found.expect("a zone of the set"))
}

/// A zone taken from another set is the `Arc` that set holds, not a copy, and the zone that
/// was not taken stays the one of this set. The records are the served ones again. The two
/// sets are built apart, in another order and with another `Served`, and the result keeps the
/// order of this set and the zones that it serves itself.
#[test]
fn a_set_takes_zones_from_another_by_their_arc() {
    let served = Zones::new(set_of(SERVED_PAIR), Served::Upstream).unwrap();
    let own = set_of(&[
        "example-test example.test\nwww IN A 192.0.2.80\n",
        "home-arpa home.arpa\nmail IN A 192.0.2.26\n",
    ]);
    let replayed = Zones::new(own.clone(), Served::Locally).unwrap();
    let back = replayed
        .with_zones_from(&served, &[id("home-arpa")])
        .unwrap();
    let home = arc_of(&back, "home-arpa");
    assert!(Arc::ptr_eq(&home, &arc_of(&served, "home-arpa")));
    let test = arc_of(&back, "example-test");
    assert!(Arc::ptr_eq(&test, &arc_of(&replayed, "example-test")));
    let mail = name("mail.home.arpa");
    let held = |set: &Zones| -> Vec<String> {
        let zone = set.covering(&mail).expect("home.arpa");
        let at_mail = zone.holds().filter(|record| record.name == mail);
        at_mail.map(|record| record.rdata.to_string()).collect()
    };
    assert_eq!(held(&replayed), ["192.0.2.26"]);
    assert_eq!(held(&back), ["192.0.2.25"]);
    let order = |set: &Zones| set.iter().map(|zone| zone.id().clone()).collect::<Vec<_>>();
    assert_eq!(
        order(&back),
        order(&replayed),
        "the order and the built-in zones"
    );
    assert!(
        order(&back).len() > order(&served).len(),
        "the reverse zones stay"
    );
    let [test, _] = <[Zone; 2]>::try_from(own).unwrap();
    let home = set_of(&[SERVED_PAIR[0]]).pop().unwrap();
    let expected = Zones::new(vec![test, home], Served::Locally).unwrap();
    assert_eq!(back, expected);
    assert_eq!(replayed.with_zones_from(&served, &[]).unwrap(), replayed);
}

/// The rules of a set run once, on the set with every zone taken. A zone taken alone whose MX
/// names an alias of this set is refused. Taken with the zone that holds the name, it passes,
/// and it comes first: the set with it alone is refused, and no rule runs on that set.
#[test]
fn a_set_with_zones_from_another_runs_the_rules() {
    let served = Zones::new(set_of(SERVED_PAIR), Served::Upstream).unwrap();
    let other = Zones::new(
        set_of(&[
            "home-arpa home.arpa\nmail IN CNAME ns\n",
            "example-test example.test",
        ]),
        Served::Upstream,
    )
    .unwrap();
    let refused = other
        .with_zones_from(&served, &[id("example-test")])
        .unwrap_err();
    let ZoneError::TargetIsAlias { id: blamed, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(blamed.as_str(), "example-test");
    let both = [id("example-test"), id("home-arpa")];
    assert_eq!(other.with_zones_from(&served, &both).unwrap(), served);
}

/// An id that either set does not hold as a zone of an operator is refused with that id: one
/// that neither holds, one that the other set lacks, one that this set lacks, and a zone this
/// build serves.
#[test]
fn a_set_refuses_an_id_that_either_set_lacks() {
    let served = Zones::new(set_of(SERVED_PAIR), Served::Upstream).unwrap();
    let home = Zones::new(set_of(&[SERVED_PAIR[0]]), Served::Upstream).unwrap();
    let built_in = served
        .iter()
        .find(|zone| zone.origin() == Origin::BuiltIn)
        .map(|zone| zone.id().clone())
        .unwrap();
    for (from, missing) in [
        (&served, id("other")),
        (&home, id("example-test")),
        (&served, built_in),
    ] {
        let ids = [id("home-arpa"), missing.clone()];
        let refused = served.with_zones_from(from, &ids);
        assert_eq!(refused, Err(ZoneError::NotHeld { id: missing }));
    }
    let refused = home.with_zones_from(&served, &[id("example-test")]);
    assert_eq!(
        refused,
        Err(ZoneError::NotHeld {
            id: id("example-test")
        })
    );
}

/// A budget with `records` and `names` already spent.
fn spent(records: usize, names: usize) -> Budget {
    let mut budget = Budget::default();
    budget.spend(records, names).map(|()| budget).unwrap()
}

/// The zones, each behind its own `Arc`, as a set built at once takes them.
fn shared(zones: &[Zone]) -> Vec<Arc<Zone>> {
    zones.iter().cloned().map(Arc::new).collect()
}

/// `Zones::unchecked` and then `UncheckedZones::check` give what a set built at once gives:
/// the same set, or the same refusal. The kind of each refusal is written by hand, and so is
/// whether it is a rule of the names, which `unchecked` gives, or a rule of the records, which
/// it passes. The budget comes in already spent, so a set past it needs no million records.
/// So the cases of the budget run through the private `check_from`, which the public `check`
/// calls with an empty budget and nothing else. A public case would need about three million
/// names: some 27,000 records with the longest names, in eleven zones. The one exception, a set
/// past the budget that breaks a rule of the names too, comes last.
#[test]
fn check_gives_each_refusal_that_new_gives() {
    let many: Vec<String> = (0..=MAX_ZONES)
        .map(|at| format!("z{at} z{at}.home.arpa"))
        .collect();
    let owners: String = (0..=MAX_ANAME_OWNERS)
        .map(|at| format!("host{at} IN ANAME lb.example.net.\n"))
        .collect();
    let owners = format!("home-arpa home.arpa\n{owners}");
    let before_chain = [
        "home-arpa home.arpa\na IN DNAME t.example.test.\n",
        CHAIN_BELOW_T,
    ];
    let to_alias = [
        "home-arpa home.arpa\n@ IN MX 10 mail.example.test.\n",
        "example-test example.test\nmail IN CNAME lb.example.net.\n",
    ];
    let to_dname = [
        "home-arpa home.arpa\n@ IN MX 10 x.old.example.test.\n",
        "example-test example.test\nold IN DNAME example.org.\n",
    ];
    let to_owner = [
        "home-arpa home.arpa\n@ IN ANAME www.example.test.\n",
        "example-test example.test\nwww IN ANAME lb.example.net.\n",
    ];
    // `SERVED_PAIR` holds 6 records and 3 names: a SOA and an NS in each zone, the address of
    // mail.home.arpa and the MX of example.test, and the two apexes and mail.home.arpa.
    let full = (MAX_SET_RECORDS - 6, MAX_SET_NAMES - 3);
    let none = (0, 0);
    let pair = SERVED_PAIR.to_vec();
    // The files, what is spent of the budget first, the kind of the refusal, and whether it
    // is a rule of the names.
    let cases = [
        (pair.clone(), none, None, false),
        (pair.clone(), full, None, false),
        (
            pair.clone(),
            (full.0 + 1, 0),
            Some("TooManySetRecords"),
            false,
        ),
        (pair, (0, full.1 + 1), Some("TooManySetNames"), false),
        (
            many.iter().map(String::as_str).collect(),
            none,
            Some("TooManyZones"),
            true,
        ),
        (vec!["root ."], none, Some("RootZone"), true),
        (vec!["db db.localhost"], none, Some("ReservedZone"), true),
        (
            vec!["a home.arpa", "b home.arpa"],
            none,
            Some("TwoZones"),
            true,
        ),
        (BELOW_DNAME.to_vec(), none, Some("BelowDname"), false),
        (DNAME_LOOP.to_vec(), none, Some("DnameLoops"), false),
        (CHAIN_LOOP.to_vec(), none, Some("ChainLoops"), false),
        (before_chain.to_vec(), none, Some("ChainTooLong"), false),
        (to_alias.to_vec(), none, Some("TargetIsAlias"), false),
        (to_dname.to_vec(), none, Some("TargetBelowDname"), false),
        (to_owner.to_vec(), none, Some("AnameToAname"), false),
        (
            vec![owners.as_str()],
            none,
            Some("TooManyAnameOwners"),
            false,
        ),
    ];
    for (files, (records, names), kind, of_names) in cases {
        for served in [Served::Upstream, Served::Locally] {
            let zones = set_of(&files);
            let budget = spent(records, names);
            let whole = Zones::from_shared_after(shared(&zones), served, budget);
            let unchecked = Zones::unchecked(zones.clone(), served);
            let split = unchecked.clone().and_then(|set| set.check_from(budget));
            let refused = whole.as_ref().err().map(|error| format!("{error:?}"));
            let named = refused.as_deref().zip(kind);
            assert!(
                named.is_none_or(|(error, kind)| error.starts_with(kind)),
                "{refused:?}"
            );
            assert_eq!(refused.is_some(), kind.is_some(), "{kind:?}: {refused:?}");
            let by_names = whole.as_ref().err().filter(|_| of_names);
            assert_eq!(unchecked.as_ref().err(), by_names, "{kind:?}");
            assert_eq!(split, whole, "{kind:?}");
            if (records, names) == none {
                assert_eq!(Zones::new(zones.clone(), served), whole, "{kind:?}");
                let checked = Zones::unchecked(zones, served).and_then(UncheckedZones::check);
                assert_eq!(checked, whole, "{kind:?}");
            }
        }
    }
    // A zone at the root holds a SOA and an NS. Past the budget, a set built at once names
    // the budget, which it spends first, and `unchecked` names the root.
    let root = set_of(&["root ."]);
    let budget = spent(MAX_SET_RECORDS - 1, 0);
    let whole = Zones::from_shared_after(shared(&root), Served::Upstream, budget);
    assert!(
        matches!(whole, Err(ZoneError::TooManySetRecords { .. })),
        "{whole:?}"
    );
    let unchecked = Zones::unchecked(root, Served::Upstream);
    assert!(
        matches!(unchecked, Err(ZoneError::RootZone { .. })),
        "{unchecked:?}"
    );
}

/// The budget counts the zones of an operator alone, in a set built at once and in a set
/// checked after the rules of its names. A zone this build serves spends nothing, whether the
/// set adds it or a caller passes a copy of it in. A stop leaves less to spend.
#[test]
fn the_budget_counts_the_zones_of_an_operator_alone() {
    let reverse = Zones::new(Vec::new(), Served::Locally)
        .unwrap()
        .iter()
        .find(|zone| zone.apex() == &name("168.192.in-addr.arpa"))
        .cloned()
        .unwrap();
    assert!(reverse.records() > 0);
    let mut zones = set_of(SERVED_PAIR);
    zones.push(reverse);
    // The 6 records of `SERVED_PAIR` fit, and one more does not.
    let full = spent(MAX_SET_RECORDS - 6, 0);
    let whole = Zones::from_shared_after(shared(&zones), Served::Locally, full);
    let unchecked = Zones::unchecked(zones, Served::Locally);
    let split = unchecked.and_then(|set| set.check_from(full));
    assert_eq!(whole.as_ref().err(), None);
    assert_eq!(split, whole);
    let set = whole.unwrap();
    let past = spent(MAX_SET_RECORDS - 5, 0);
    let refused = ZoneError::TooManySetRecords {
        records: MAX_SET_RECORDS + 1,
        limit: MAX_SET_RECORDS,
    };
    assert_eq!(set.check_from(past), Err(refused));
    let stopped = set.with_stopped(&[(id("home-arpa"), Arc::from("damaged"))]);
    assert_eq!(stopped.check_from(past), Ok(()));
}

/// `home.arpa` at its files, where `mail` is an alias that the MX of `example.test` names.
const HOME_ALIAS: &str = "home-arpa home.arpa\nmail IN CNAME ns\n";

/// The files of a set can break a rule of the records that the set as served keeps: an MX
/// that names an alias, which a replay turns into an address. The unchecked set takes the
/// replay in place, and the check passes on the set as served. The set at its files is
/// refused. The other way round, a replay that adds the alias goes in unchecked, and the
/// check refuses it.
#[test]
fn an_unchecked_set_takes_its_replays_before_the_check() {
    let files = set_of(&[HOME_ALIAS, SERVED_PAIR[1]]);
    let unchecked = Zones::unchecked(files, Served::Locally).unwrap();
    let at_files = unchecked.clone().check();
    let Err(ZoneError::TargetIsAlias { id: blamed, .. }) = &at_files else {
        panic!("{at_files:?}");
    };
    assert_eq!(blamed.as_str(), "example-test");
    let served = unchecked
        .with_zones(set_of(&[SERVED_PAIR[0]]))
        .unwrap()
        .check();
    let expected = Zones::new(set_of(SERVED_PAIR), Served::Locally).unwrap();
    assert_eq!(served, Ok(expected));

    let unchecked = Zones::unchecked(set_of(SERVED_PAIR), Served::Locally).unwrap();
    let replaced = unchecked.with_zones(set_of(&[HOME_ALIAS])).unwrap();
    let refused = replaced.check();
    let Err(ZoneError::TargetIsAlias { id: blamed, .. }) = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(blamed.as_str(), "example-test");
}

/// An unchecked set lists each zone of an operator and each zone this build serves, in the
/// order that the set gives after its check. The zones of an operator come first, in the
/// order of the input, and they are the zones that went in.
#[test]
fn an_unchecked_set_lists_its_zones_as_the_checked_set_does() {
    let files = set_of(&[SERVED_PAIR[1], SERVED_PAIR[0]]);
    let unchecked = Zones::unchecked(files.clone(), Served::Locally).unwrap();
    let listed: Vec<Zone> = unchecked.iter().cloned().collect();
    assert_eq!(listed.get(..2), Some(&files[..]));
    let built_in = listed.iter().skip(2);
    assert!(
        built_in
            .clone()
            .all(|zone| zone.origin() == Origin::BuiltIn)
    );
    assert!(
        built_in.count() > 2,
        "the zones this build serves, the reverse ones included"
    );
    let checked = unchecked.clone().check().unwrap();
    assert!(listed.iter().eq(checked.iter()));
    assert_eq!(unchecked.iter().len(), checked.len());
}

/// An unchecked set stops its zones before the check, as the start stops a zone for its
/// journal. The set at its files is refused, and with the zone stopped, it is the set of the
/// same zones with that zone stopped. An id that the set does not hold is passed over, so
/// the set stays refused.
#[test]
fn an_unchecked_set_stops_its_zones_before_the_check() {
    let files = set_of(&[HOME_ALIAS, SERVED_PAIR[1]]);
    let unchecked = Zones::unchecked(files.clone(), Served::Locally).unwrap();
    let reason: Arc<str> = Arc::from("damaged");
    let stops = [(id("home-arpa"), Arc::clone(&reason))];
    let served = unchecked.with_stopped(&stops).check();
    let mut expected = files;
    expected[0] = expected[0].clone().with_stopped(reason);
    assert_eq!(served, Ok(Zones::new(expected, Served::Locally).unwrap()));
    let other = [(id("other"), Arc::from("damaged"))];
    let refused = unchecked.with_stopped(&other).check();
    assert!(
        matches!(refused, Err(ZoneError::TargetIsAlias { .. })),
        "{refused:?}"
    );
}

/// The rules of the names run again on each zone in place, with the refusal that
/// `Zones::with_zones` gives: a zone at the apex of another, at the root, or at a reserved
/// name. The same id at its own apex passes. A zone that the set does not hold, and a zone
/// this build serves, are refused.
#[test]
fn an_unchecked_set_runs_the_rules_of_the_names_on_each_zone_in_place() {
    let unchecked = Zones::unchecked(set_of(SERVED_PAIR), Served::Upstream).unwrap();
    let served = Zones::new(set_of(SERVED_PAIR), Served::Upstream).unwrap();
    for (file, kind) in [
        ("example-test home.arpa", "TwoZones"),
        ("example-test .", "RootZone"),
        ("example-test db.localhost", "ReservedZone"),
    ] {
        let refused = unchecked.with_zones(set_of(&[file])).unwrap_err();
        assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
        assert_eq!(served.with_zones(set_of(&[file])), Err(refused), "{file}");
    }
    let own = set_of(&["example-test example.test\nwww IN A 192.0.2.80\n"]);
    let checked = unchecked.with_zones(own.clone()).unwrap().check();
    assert_eq!(checked, served.with_zones(own));
    assert!(checked.is_ok(), "{checked:?}");
    let built_in = served
        .iter()
        .find(|zone| zone.origin() == Origin::BuiltIn)
        .cloned()
        .unwrap();
    let missing = set_of(&["other other.test"]);
    for (zones, which) in [
        (missing, id("other")),
        (vec![built_in.clone()], built_in.id),
    ] {
        let refused = unchecked.with_zones(zones);
        assert_eq!(refused.err(), Some(ZoneError::NotHeld { id: which }));
    }
}

/// Two zones at `db.localhost` break two rules, and `localhost` is the one reported.
///
/// A zone at `localhost` is a mistake an operator can act on. Two zones with one name is the
/// same mistake said less usefully here, because the name is the reason both are refused.
/// Review found the two checks in one loop, where the file order decided which came out.
#[test]
fn a_pair_of_localhost_zones_is_refused_for_the_name_first() {
    let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                    @ IN A 127.0.0.1\n";
    let zones: Vec<Zone> = ["first", "second"]
        .into_iter()
        .map(|which| {
            Zone::read(id(which), name("db.localhost"), text).expect("every address is loopback")
        })
        .collect();
    let refused = Zones::new(zones, Served::Locally).expect_err("localhost is not an operator's");
    assert!(
        matches!(refused, ZoneError::ReservedZone { .. }),
        "{refused}"
    );
}

/// A zone of several files names the file of a refused line, and warns about a file that no
/// `$INCLUDE` reads.
#[test]
fn a_zone_of_several_files_names_its_files() {
    let start = format!("{HOME}$INCLUDE iot.zone iot\n");
    let mut files = Files::one(&start);
    files.insert(
        "iot.zone",
        "plug IN A 192.168.2.1\nlamp IN A not-an-address\n",
    );
    let refused = Zone::read_files(id("home-arpa"), name("home.arpa"), &files)
        .expect_err("an address that is not one");
    assert!(
        matches!(&refused, ZoneError::Line { file, line: 2, .. } if file == "iot.zone"),
        "{refused:?}"
    );
    assert!(refused.to_string().contains("iot.zone line 2"), "{refused}");

    files.insert("iot.zone", "plug IN A 192.168.2.1\n");
    files.insert("old.zone", "nas IN A 192.168.1.99\n");
    let zone = Zone::read_files(id("home-arpa"), name("home.arpa"), &files)
        .expect("an unread file is no refusal");
    assert_eq!(
        zone.warnings(),
        [ZoneWarning::Unread {
            id: id("home-arpa"),
            file: String::from("old.zone")
        }]
    );
}

/// A backslash right before a CRLF line end reads as every build read it, with the CR in the
/// word, and the zone warns once for the file, with the first line and the count of such lines.
/// Its warning comes before the one of a backslash at the end of the same file.
#[test]
fn a_backslash_before_a_crlf_line_end_warns_with_its_first_line_and_count() {
    let read = |extra: &str| {
        let text = format!("{HOME}{extra}");
        Zone::read(id("home-arpa"), name("home.arpa"), &text).expect("it loads")
    };
    let zone = read("note IN TXT a\\\r\n");
    assert_eq!(
        zone.warnings(),
        [ZoneWarning::EscapedCrlf {
            id: id("home-arpa"),
            file: String::from("records.zone"),
            line: 9,
            lines: 1,
        }]
    );
    assert_eq!(
        zone.warnings()[0].to_string(),
        "zone home-arpa: the file records.zone has a backslash right before a CRLF line end on \
             line 9, so the server keeps the CR in the word. Remove the backslash if it was not \
             meant, or write \\013 for a CR. A new text of the file that keeps it is refused"
    );
    let Found::Data([record]) = zone.look_up(&name("note.home.arpa"), RecordType::TXT) else {
        panic!("the TXT record");
    };
    let RData::Txt(text) = &record.rdata else {
        panic!("a TXT record: {record:?}");
    };
    assert_eq!(text.strings().collect::<Vec<_>>(), [&b"a\r"[..]]);

    let said =
        |zone: &Zone| -> Vec<String> { zone.warnings().iter().map(ToString::to_string).collect() };
    let two = read("note IN TXT a\\\r\nmore IN TXT b\\\r\n");
    assert_eq!(
        said(&two),
        [
            "zone home-arpa: the file records.zone has a backslash right before a CRLF line \
                 end on line 9, and on 1 more line, so the server keeps the CR in the word. Remove \
                 the backslash if it was not meant, or write \\013 for a CR. A new text of the file \
                 that keeps it is refused"
        ]
    );
    let three = read("note IN TXT a\\\r\nmore IN TXT b\\\r\nlast IN TXT c\\\r\n");
    assert_eq!(
        said(&three),
        [
            "zone home-arpa: the file records.zone has a backslash right before a CRLF line \
                 end on line 9, and on 2 more lines, so the server keeps the CR in the word. Remove \
                 the backslash if it was not meant, or write \\013 for a CR. A new text of the file \
                 that keeps it is refused"
        ]
    );
    let both = read("note IN TXT a\\\r\nend IN TXT b\\");
    assert_eq!(
        both.warnings(),
        [
            ZoneWarning::EscapedCrlf {
                id: id("home-arpa"),
                file: String::from("records.zone"),
                line: 9,
                lines: 1,
            },
            ZoneWarning::DanglingEscape {
                id: id("home-arpa"),
                file: String::from("records.zone"),
                line: 10,
            },
        ]
    );
    // The control: a CRLF line end with no backslash before it.
    assert!(read("note IN TXT a\r\n").warnings().is_empty());
}

/// The check of a new text refuses the first backslash right before a CRLF line end, with the
/// refusal of a backslash before an LF line end, before a backslash at the end of the text and
/// whatever error comes before it. The controls pass: an escaped backslash, a CR
/// before a second CR, a comment and a quoted string.
#[test]
fn a_new_text_with_a_backslash_before_a_crlf_line_end_is_refused() {
    let check = |text: &str| Zone::check_new_text(&id("home-arpa"), "records.zone", text);
    let refused = check(&format!("{HOME}note IN TXT a\\\r\n")).expect_err("such a text");
    assert_eq!(
        refused,
        ZoneError::Line {
            id: id("home-arpa"),
            file: String::from("records.zone"),
            line: 9,
            problem: Problem::EscapedLineEnd,
        }
    );
    assert_eq!(
        refused.to_string(),
        "zone home-arpa records.zone line 9: a backslash escapes the end of the line"
    );
    let both = check(&format!("{HOME}note IN TXT a\\\r\nend IN TXT b\\"));
    assert!(
        matches!(
            both,
            Err(ZoneError::Line {
                line: 9,
                problem: Problem::EscapedLineEnd,
                ..
            })
        ),
        "{both:?}"
    );
    // The line ends come in order: a backslash before an LF on line 9 comes before one before a
    // CRLF on line 10, and the other way round.
    for (text, line) in [
        ("a IN TXT b\\\nc IN TXT d\\\r\n", 9),
        ("a IN TXT b\\\r\nc IN TXT d\\\n", 9),
        ("a IN TXT b\nc IN TXT d\\\n", 10),
    ] {
        let refused = check(&format!("{HOME}{text}"));
        assert_eq!(
            refused,
            Err(ZoneError::Line {
                id: id("home-arpa"),
                file: String::from("records.zone"),
                line,
                problem: Problem::EscapedLineEnd,
            }),
            "{text:?}"
        );
    }
    let earlier = check("bad IN TXT \"open\r\nnote IN TXT ( a\r\n b\\\r\n");
    assert!(
        matches!(
            earlier,
            Err(ZoneError::Line {
                line: 3,
                problem: Problem::EscapedLineEnd,
                ..
            })
        ),
        "{earlier:?}"
    );
    for text in [
        "note IN TXT a\\\\\r\n",
        "note IN TXT a\\\r\r\n",
        "note IN TXT a ; c\\\r\n",
        "note IN TXT \"a\\\r\"\r\n",
        "note IN TXT a\r\n",
        "note IN TXT a\\\\\n",
    ] {
        assert_eq!(check(&format!("{HOME}{text}")), Ok(()), "{text:?}");
    }
}

/// A backslash at the very end of a file reads as every build read it, and the zone warns
/// with the file and the line, in an included file too. The check of a new text
/// refuses the same text at the same line, and passes a text that does not end so.
#[test]
fn a_backslash_at_the_end_of_a_file_warns_and_a_new_text_is_refused() {
    let text = format!("{HOME}note IN TXT a\\");
    let zone = Zone::read(id("home-arpa"), name("home.arpa"), &text).expect("it loads");
    assert_eq!(
        zone.warnings(),
        [ZoneWarning::DanglingEscape {
            id: id("home-arpa"),
            file: String::from("records.zone"),
            line: 9,
        }]
    );
    assert_eq!(
        zone.warnings()[0].to_string(),
        "zone home-arpa: the file records.zone ends on line 9 in a backslash that escapes \
             nothing, so the server drops it. Remove it if it was not meant, or write \"\" for an \
             empty word or \\\\ for a backslash. A new text of the file that keeps it is refused"
    );
    let refused = Zone::check_new_text(&id("home-arpa"), "records.zone", &text)
        .expect_err("a new text that ends so");
    assert_eq!(
        refused,
        ZoneError::Line {
            id: id("home-arpa"),
            file: String::from("records.zone"),
            line: 9,
            problem: Problem::DanglingEscape,
        }
    );
    assert_eq!(
        refused.to_string(),
        "zone home-arpa records.zone line 9: the file ends in a backslash that escapes \
             nothing. Remove it if it was not meant, or write \"\" for an empty word or \\\\ \
             for a backslash"
    );

    let start = format!("{HOME}$INCLUDE iot.zone iot\n");
    let mut files = Files::one(&start);
    files.insert("iot.zone", "plug IN A 192.168.2.1\nnote IN TXT a\\");
    let zone = Zone::read_files(id("home-arpa"), name("home.arpa"), &files).expect("it loads");
    assert_eq!(
        zone.warnings(),
        [ZoneWarning::DanglingEscape {
            id: id("home-arpa"),
            file: String::from("iot.zone"),
            line: 2,
        }]
    );

    // The controls: no warning and no refusal without it.
    let clean = format!("{HOME}note IN TXT a\n");
    let zone = Zone::read(id("home-arpa"), name("home.arpa"), &clean).expect("it loads");
    assert!(zone.warnings().is_empty(), "{:?}", zone.warnings());
    assert_eq!(
        Zone::check_new_text(&id("home-arpa"), "records.zone", &clean),
        Ok(())
    );
}

/// The manual page names every limit this file sets, with the number this file sets it to.
///
/// The phrase around each number is part of the test. A page that holds the bare digits
/// passes a test that reads digits alone, even where the sentence says something else.
#[test]
fn the_manual_names_every_limit() {
    let page = manual::flowed();
    let said = [
        format!("{} zones", manual::number(MAX_ZONES)),
        format!("{} records in one zone", manual::number(MAX_RECORDS)),
        format!("{} names in one zone", manual::number(MAX_NAMES)),
        format!(
            "{} records in all zones together",
            manual::number(MAX_SET_RECORDS)
        ),
        format!(
            "{} names in all zones together",
            manual::number(MAX_SET_NAMES)
        ),
        format!("a chain of {} aliases", manual::number(MAX_CHAIN)),
        format!("follows {} links", manual::number(MAX_CHAIN)),
        format!("nest {} deep", manual::number(MAX_INCLUDE_DEPTH)),
        format!(
            "reads {} files and {} MiB of text",
            manual::number(MAX_FILES),
            MAX_TEXT_BYTES / (1024 * 1024)
        ),
    ];
    let missing: Vec<&String> = said.iter().filter(|text| !page.contains(*text)).collect();
    assert!(
        missing.is_empty(),
        "manual/server/zones.md does not say {missing:?}"
    );
}
