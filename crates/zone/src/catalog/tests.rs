use super::*;
use crate::ZoneId;
use crate::copy::Copy;

/// The SOA and the NS set of a catalog zone at catalog.invalid, before the lines of a test.
const HEAD: &str = "$TTL 0\n@ IN SOA invalid. invalid. 7 3600 600 2419200 0\n@ IN NS invalid.\n";

/// The version that a catalog zone holds.
const VERSION_2: &str = "version IN TXT \"2\"\n";

/// One member, which each control holds beside its version.
const ONE: &str = "m1.zones IN PTR example.com.\n";

fn apex() -> Name<'static> {
    Name::from_text("catalog.invalid").unwrap()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn label(text: &str) -> Label {
    Label::of(text.as_bytes())
}

/// A copy whose primary signs it is broken before each other rule, also with no version, and a
/// stopped one too. The same catalog in a copy with no signature reads, and so does one that this
/// server signs.
#[test]
fn a_signed_copy_is_no_catalog() {
    for body in [format!("{VERSION_2}{ONE}"), String::new()] {
        let id = ZoneId::new("catalog").unwrap();
        let zone = Zone::read(id.clone(), apex(), &format!("{HEAD}{body}")).unwrap();
        let records = crate::fixtures::signed_copy(&zone, &[crate::fixtures::CopyChain::Nsec], 1);
        let copy = Copy::whole_signed(id, apex(), records).unwrap();
        let refused = Err(Broken::Signed { apex: apex() });
        assert_eq!(Catalog::read(copy.zone()), refused, "{body}");
        let stopped = copy.zone().stopped_from(std::sync::Arc::from("expired"));
        assert_eq!(Catalog::read(&stopped), refused, "{body}");

        let plain = Catalog::read(&zone);
        let is_soa = |record: &&Record<'static>| record.record_type() == RecordType::SOA;
        let soa = zone.holds().find(is_soa).unwrap().clone();
        let mut overlay = crate::fixtures::signed_chain(&zone, 1, 2);
        overlay.extend(
            copy.received()
                .filter(|record| record.record_type() == RecordType::DNSKEY)
                .cloned(),
        );
        let own = zone.with_signed(soa, overlay).unwrap();
        assert!(own.signed().is_some());
        assert_eq!(Catalog::read(&own), plain, "{body}");
    }
    let shown = Broken::Signed { apex: apex() }.to_string();
    assert_eq!(
        shown,
        "the copy of the catalog zone catalog.invalid. has signatures, and a catalog zone takes none"
    );
}

/// The catalog that `body` holds below [`HEAD`]. It reads from the zone of a zone file, and from
/// the copy of the records of that zone in reverse order, and the two agree octet for octet, the
/// case of each name included: a zone file holds each record in one form.
fn read(body: &str) -> Result<Catalog, Broken> {
    let text = format!("{HEAD}{body}");
    let id = ZoneId::new("catalog").unwrap();
    let zone = Zone::read(id.clone(), apex(), &text).unwrap();
    let mut records: Vec<Record<'static>> = zone.holds().cloned().collect();
    records.reverse();
    let copy = Copy::whole(id, apex(), records).unwrap();
    let from_file = Catalog::read(&zone);
    assert_eq!(
        format!("{:?}", Catalog::read(copy.zone())),
        format!("{from_file:?}"),
        "{body}"
    );
    from_file
}

/// The members of a catalog in text: the label, the zone, the `coo` and the groups.
fn members(catalog: &Catalog) -> Vec<(String, String, Option<String>, Vec<String>)> {
    catalog
        .members()
        .iter()
        .map(|member| {
            (
                member.label().to_string(),
                member.zone().to_string(),
                member.coo().map(ToString::to_string),
                member.groups().iter().map(ToString::to_string).collect(),
            )
        })
        .collect()
}

/// The one member of the controls.
fn one() -> Vec<(String, String, Option<String>, Vec<String>)> {
    vec![(
        String::from("m1"),
        String::from("example.com."),
        None,
        Vec::new(),
    )]
}

/// Each broken version of RFC 9432 section 4.2.1: none, two records, the version "1", a version of
/// two strings, an empty string and another value. Each beside its control, the version "2",
/// which reads with its member.
/// Break: accept any value of one string in `version`, or return `Ok` for two records.
#[test]
fn a_catalog_without_the_one_version_2_is_broken() {
    let cases: [(&str, Broken); 7] = [
        ("", Broken::NoVersion { apex: apex() }),
        (
            "version IN A 192.0.2.1\n",
            Broken::NoVersion { apex: apex() },
        ),
        (
            "version IN TXT \"2\"\nversion IN TXT \"3\"\n",
            Broken::Versions {
                apex: apex(),
                count: 2,
            },
        ),
        (
            "version IN TXT \"1\"\n",
            Broken::Version {
                apex: apex(),
                value: String::from("\"1\""),
            },
        ),
        (
            "version IN TXT \"2\" \"2\"\n",
            Broken::Version {
                apex: apex(),
                value: String::from("\"2\" \"2\""),
            },
        ),
        (
            "version IN TXT \"\"\n",
            Broken::Version {
                apex: apex(),
                value: String::from("\"\""),
            },
        ),
        (
            "version IN TXT \"02\"\n",
            Broken::Version {
                apex: apex(),
                value: String::from("\"02\""),
            },
        ),
    ];
    for (version, broken) in cases {
        assert_eq!(read(&format!("{version}{ONE}")), Err(broken), "{version}");
    }
    let control = read(&format!("{VERSION_2}{ONE}")).unwrap();
    assert_eq!(members(&control), one());
    assert_eq!(control.apex(), &apex());
    assert_eq!(control.serial(), Serial::new(7));
    // The owner of the version in any case.
    let upper = read(&format!("VERSION IN TXT \"2\"\n{ONE}")).unwrap();
    assert_eq!(members(&upper), one());
}

/// A member node of two PTR records is broken (RFC 9432 section 4.1), beside its control of one.
/// Break: take the first record of a set of two.
#[test]
fn a_member_node_of_two_ptr_records_is_broken() {
    let two = format!("{VERSION_2}{ONE}m1.zones IN PTR example.net.\n");
    assert_eq!(
        read(&two),
        Err(Broken::Targets {
            apex: apex(),
            label: label("m1"),
            count: 2,
        })
    );
    assert_eq!(members(&read(&format!("{VERSION_2}{ONE}")).unwrap()), one());
}

/// Two member nodes of one zone, the target in two cases, are broken (RFC 9432 section 4.1). The
/// control names two zones.
/// Break: compare the targets with `eq_exact`, or drop the check.
#[test]
fn two_member_nodes_of_one_zone_in_two_cases_are_broken() {
    let same = format!("{VERSION_2}{ONE}m2.zones IN PTR EXAMPLE.com.\n");
    let broken = read(&same).unwrap_err();
    assert_eq!(
        broken,
        Broken::SameZone {
            apex: apex(),
            zone: name("example.com"),
            first: label("m1"),
            second: label("m2"),
        }
    );
    // The zone of the reason is the target of the second node, as it is written.
    let Broken::SameZone { zone, .. } = broken else {
        unreachable!()
    };
    assert!(zone.eq_exact(&name("EXAMPLE.com")));
    let other = read(&format!("{VERSION_2}{ONE}m2.zones IN PTR example.net.\n")).unwrap();
    assert_eq!(other.members().len(), 2);
}

/// A `coo` of two records is broken (RFC 9432 section 4.3.1). The control of one reads with its
/// target.
/// Break: take the first record of a `coo` set of two.
#[test]
fn a_coo_of_two_records_is_broken() {
    let two = format!(
        "{VERSION_2}{ONE}coo.m1.zones IN PTR new.invalid.\ncoo.m1.zones IN PTR other.invalid.\n"
    );
    assert_eq!(
        read(&two),
        Err(Broken::Owners {
            apex: apex(),
            label: label("m1"),
            count: 2,
        })
    );
    let control = read(&format!(
        "{VERSION_2}{ONE}coo.m1.zones IN PTR new.invalid.\n"
    ))
    .unwrap();
    assert_eq!(control.members()[0].coo(), Some(&name("new.invalid")));
}

/// A `coo` that names the catalog itself, in any case, is a value that is not valid (RFC 9432
/// section 4.2). The control names another catalog.
/// Break: drop the check, or compare with `eq_exact`.
#[test]
fn a_coo_to_the_catalog_itself_is_broken() {
    for apex_text in ["catalog.invalid.", "CATALOG.Invalid."] {
        let body = format!("{VERSION_2}{ONE}coo.m1.zones IN PTR {apex_text}\n");
        assert_eq!(
            read(&body),
            Err(Broken::OwnSelf {
                apex: apex(),
                label: label("m1"),
            }),
            "{apex_text}"
        );
    }
    let control = read(&format!(
        "{VERSION_2}{ONE}coo.m1.zones IN PTR sub.catalog.invalid.\n"
    ));
    assert_eq!(
        control.unwrap().members()[0].coo(),
        Some(&name("sub.catalog.invalid"))
    );
}

/// The example of Appendix A of RFC 9432, as the RFC writes it: three members, two groups, a `coo`
/// and two custom properties, which are ignored.
/// Break: drop the `coo` or the groups, or keep the members in the order of the zone.
#[test]
fn the_example_of_appendix_a_reads() {
    let text = "\
catalog.invalid.                                0  SOA   invalid. (
                        invalid. 1625079950 3600 600 2147483646 0 )
catalog.invalid.                                0  NS    invalid.
example.vendor.ext.catalog.invalid.             0  CNAME example.net.
version.catalog.invalid.                        0  TXT   \"2\"
nj2xg5b.zones.catalog.invalid.                  0  PTR   example.com.
nvxxezj.zones.catalog.invalid.                  0  PTR   example.net.
group.nvxxezj.zones.catalog.invalid.            0  TXT   (
                        \"operator-x-foo\" )
nfwxa33.zones.catalog.invalid.                  0  PTR   example.org.
coo.nfwxa33.zones.catalog.invalid.              0  PTR   (
                        newcatz.invalid. )
group.nfwxa33.zones.catalog.invalid.            0  TXT   (
                        \"operator-y-bar\" )
metrics.vendor.ext.nfwxa33.zones.catalog.invalid. 0  CNAME (
                        collector.example.net. )
";
    let zone = Zone::read(ZoneId::new("catalog").unwrap(), apex(), text).unwrap();
    let catalog = Catalog::read(&zone).unwrap();
    assert_eq!(catalog.serial(), Serial::new(1_625_079_950));
    let text = |text: &str| String::from(text);
    assert_eq!(
        members(&catalog),
        vec![
            (
                text("nfwxa33"),
                text("example.org."),
                Some(text("newcatz.invalid.")),
                vec![text("operator-y-bar")],
            ),
            (text("nj2xg5b"), text("example.com."), None, Vec::new()),
            (
                text("nvxxezj"),
                text("example.net."),
                None,
                vec![text("operator-x-foo")],
            ),
        ]
    );
}

/// What the reader ignores: `ext` at the apex and below a member node, a PTR deeper than one label
/// below `zones` that is no `coo`, a PTR at `zones` itself, a record of another type at a member
/// node and at a property, a `coo` or a group below a name with no PTR set, and the groups that
/// this server does not understand: two strings, an empty string, a byte outside printable ASCII.
/// The control is the same zone with the member alone.
/// Break: read a member node at any depth, or keep a group of two strings.
#[test]
fn ext_a_deeper_ptr_and_a_group_of_two_strings_are_ignored() {
    let ignored = "\
ext IN PTR example.org.
a.ext IN PTR example.org.
ext.m1.zones IN PTR example.org.
x.ext.m1.zones IN PTR example.org.
deep.m1.zones IN PTR example.org.
a.b.zones IN PTR example.org.
zones IN PTR example.org.
m1.zones IN TXT \"not a property\"
coo.m1.zones IN TXT \"new.invalid.\"
group.m1.zones IN PTR example.org.
coo.m9.zones IN PTR new.invalid.
coo.m9.zones IN PTR other.invalid.
group.m9.zones IN TXT \"lost\"
group.m1.zones IN TXT \"a\" \"b\"
group.m1.zones IN TXT \"\"
group.m1.zones IN TXT \"bell\\007\"
group.m1.zones IN TXT \"tab\\009\"
group.m1.zones IN TXT \"del\\127\"
";
    let catalog = read(&format!("{VERSION_2}{ONE}{ignored}")).unwrap();
    assert_eq!(members(&catalog), one());
    // The control of the deeper rules: the same names one label up are a member and its `coo`.
    let control = read(&format!(
        "{VERSION_2}{ONE}m9.zones IN PTR example.org.\ncoo.m9.zones IN PTR new.invalid.\n"
    ))
    .unwrap();
    assert_eq!(control.members().len(), 2);
    assert_eq!(control.members()[1].coo(), Some(&name("new.invalid")));
    // And the two records of `coo.m9` break the catalog once `m9` is a member node.
    let broken = format!(
        "{VERSION_2}{ONE}m9.zones IN PTR example.org.\ncoo.m9.zones IN PTR new.invalid.\n\
         coo.m9.zones IN PTR other.invalid.\n"
    );
    assert!(matches!(read(&broken), Err(Broken::Owners { .. })));
    // The control of the groups: one string of printable ASCII, a space and the ends included.
    let groups = read(&format!(
        "{VERSION_2}{ONE}group.m1.zones IN TXT \" ~\"\ngroup.m1.zones IN TXT \"a b\"\n"
    ))
    .unwrap();
    assert_eq!(groups.members()[0].groups()[0].as_str(), " ~");
    assert_eq!(groups.members()[0].groups()[1].as_str(), "a b");
}

/// Nine groups keep the first 8 in canonical order, which is the order of their data with the
/// length octet first: the short values come first.
/// Break: sort the values as text, or keep all nine.
#[test]
fn nine_groups_keep_eight_in_canonical_order() {
    let values = ["z", "aa", "b", "operator-x", "c", "d", "e", "f", "g"];
    let lines: String = values
        .iter()
        .map(|value| format!("group.m1.zones IN TXT \"{value}\"\n"))
        .collect();
    let catalog = read(&format!("{VERSION_2}{ONE}{lines}")).unwrap();
    let kept: Vec<&str> = catalog.members()[0]
        .groups()
        .iter()
        .map(GroupValue::as_str)
        .collect();
    assert_eq!(kept, ["b", "c", "d", "e", "f", "g", "z", "aa"]);
    // The control: eight values keep all eight.
    let eight: String = lines
        .lines()
        .take(8)
        .map(|line| format!("{line}\n"))
        .collect();
    let catalog = read(&format!("{VERSION_2}{ONE}{eight}")).unwrap();
    assert_eq!(catalog.members()[0].groups().len(), 8);
}

/// A label is in lower case, and the members come in the canonical order of their labels, a
/// shorter label before a longer one that starts with it. A label with a dot in it is one label.
/// Break: keep the case of the owner, or order the members as the zone holds them.
#[test]
fn the_members_come_in_lower_case_in_canonical_order() {
    let body = "\
B.zones IN PTR b.example.
ab.zones IN PTR ab.example.
A.zones IN PTR a.example.
x\\.y.zones IN PTR dot.example.
";
    let catalog = read(&format!("{VERSION_2}{body}")).unwrap();
    let labels: Vec<String> = catalog
        .members()
        .iter()
        .map(|member| member.label().to_string())
        .collect();
    assert_eq!(labels, ["a", "ab", "b", "x\\.y"]);
    assert_eq!(catalog.members()[0].label().as_bytes(), b"a");
    assert_eq!(catalog.members()[3].label().as_bytes(), b"x.y");
}

/// Groups that this server does not understand do not take the place of a value that it does. An
/// empty string and a value of two strings sort before every value of one string, and the 8 values
/// after them are all kept. The control is the same 8 values alone.
/// Break: take the first 8 records before the values are read.
#[test]
fn the_eight_groups_kept_are_values_that_this_server_understands() {
    let good: String = ["a", "b", "c", "d", "e", "f", "g", "h"]
        .iter()
        .map(|value| format!("group.m1.zones IN TXT \"{value}\"\n"))
        .collect();
    let bad = "group.m1.zones IN TXT \"\"\ngroup.m1.zones IN TXT \"a\" \"b\"\n";
    for lines in [format!("{bad}{good}"), good.clone()] {
        let catalog = read(&format!("{VERSION_2}{ONE}{lines}")).unwrap();
        let kept: Vec<&str> = catalog.members()[0]
            .groups()
            .iter()
            .map(GroupValue::as_str)
            .collect();
        assert_eq!(kept, ["a", "b", "c", "d", "e", "f", "g", "h"], "{lines}");
    }
}

/// `ext.zones.$CATZ` with a PTR set is a member node whose label is `ext`. RFC 9432 section 4.4
/// puts custom properties below `ext` at the apex and below a member node, and `zones` is
/// neither. The control: `ext` at the apex holds no member.
/// Break: ignore a member node whose label is `ext`.
#[test]
fn ext_below_zones_is_a_member_named_ext() {
    let catalog = read(&format!("{VERSION_2}ext.zones IN PTR example.org.\n")).unwrap();
    assert_eq!(
        members(&catalog),
        [(
            String::from("ext"),
            String::from("example.org."),
            None,
            Vec::new()
        )]
    );
    let control = read(&format!("{VERSION_2}ext IN PTR example.org.\n")).unwrap();
    assert!(control.members().is_empty());
}

/// A transfer can send one record in two cases. The copy keeps the form that came first, so the
/// case of a target follows the order of the transfer, and the two orders read as the same
/// catalog in any case.
/// Break: read the target in lower case, or keep the last form.
#[test]
fn the_case_of_a_target_is_the_first_form_of_the_transfer() {
    let text = format!("{HEAD}{VERSION_2}{ONE}");
    let id = ZoneId::new("catalog").unwrap();
    let zone = Zone::read(id.clone(), apex(), &text).unwrap();
    let mut lower: Vec<Record<'static>> = zone.holds().cloned().collect();
    let mut upper = lower.clone();
    for record in upper.iter_mut() {
        if let RData::Ptr(target) = &mut record.rdata {
            *target = name("EXAMPLE.COM");
        }
    }
    let ptr = |records: &[Record<'static>]| {
        records
            .iter()
            .find(|record| record.record_type() == RecordType::PTR)
            .cloned()
            .unwrap()
    };
    let (small, big) = (ptr(&lower), ptr(&upper));
    lower.push(big);
    upper.push(small);
    let first = Catalog::read(Copy::whole(id.clone(), apex(), lower).unwrap().zone()).unwrap();
    let second = Catalog::read(Copy::whole(id, apex(), upper).unwrap().zone()).unwrap();
    assert!(first.members()[0].zone().eq_exact(&name("example.com")));
    assert!(second.members()[0].zone().eq_exact(&name("EXAMPLE.COM")));
    assert_eq!(first, second);
}

/// The reader keeps a target of any name: the root, the catalog itself and a name below it. The
/// plan decides which ones this server takes.
/// Break: drop a member whose target is at or below the apex.
#[test]
fn a_member_target_can_be_any_name() {
    let body = "m1.zones IN PTR .\nm2.zones IN PTR catalog.invalid.\nm3.zones IN PTR m1.zones.catalog.invalid.\n";
    let catalog = read(&format!("{VERSION_2}{body}")).unwrap();
    let zones: Vec<String> = catalog
        .members()
        .iter()
        .map(|member| member.zone().to_string())
        .collect();
    assert_eq!(
        zones,
        [".", "catalog.invalid.", "m1.zones.catalog.invalid."]
    );
}

/// The first reason is the first rule that breaks, in the order of the reader: the version, then
/// two records at a member node, then two nodes of one zone, then the `coo`. Inside a rule, the
/// first label in canonical order.
/// Break: check the `coo` of a member before the targets of every node, or walk the nodes in the
/// order of the zone.
#[test]
fn the_first_reason_is_the_first_rule_then_the_first_label() {
    let targets = "m5.zones IN PTR five.example.\nm5.zones IN PTR five.example.net.\n\
                   m4.zones IN PTR four.example.\nm4.zones IN PTR four.example.net.\n";
    let same = "m1.zones IN PTR one.example.\nm2.zones IN PTR one.example.\n";
    let owners = "m0.zones IN PTR zero.example.\ncoo.m0.zones IN PTR a.invalid.\n\
                  coo.m0.zones IN PTR b.invalid.\n";
    assert_eq!(
        read(&format!("{targets}{same}{owners}")),
        Err(Broken::NoVersion { apex: apex() })
    );
    assert_eq!(
        read(&format!("{VERSION_2}{targets}{same}{owners}")),
        Err(Broken::Targets {
            apex: apex(),
            label: label("m4"),
            count: 2,
        })
    );
    assert!(matches!(
        read(&format!("{VERSION_2}{same}{owners}")),
        Err(Broken::SameZone { .. })
    ));
    assert!(matches!(
        read(&format!("{VERSION_2}{owners}")),
        Err(Broken::Owners { .. })
    ));
}

/// The words of each reason, which the log, the report and the API carry. A long version shows its
/// first 64 characters.
/// Break: change a word of a reason, or show the whole value.
#[test]
fn each_reason_names_its_place() {
    let cases = [
        (
            Broken::NoVersion { apex: apex() },
            "the catalog has no TXT record at version.catalog.invalid., and it must have one",
        ),
        (
            Broken::Versions {
                apex: apex(),
                count: 2,
            },
            "the catalog has 2 TXT records at version.catalog.invalid., and it must have one",
        ),
        (
            Broken::Version {
                apex: apex(),
                value: String::from("\"1\""),
            },
            "the catalog has the version \"1\" at version.catalog.invalid., and this server reads \
             the version \"2\" alone",
        ),
        (
            Broken::Targets {
                apex: apex(),
                label: label("m1"),
                count: 3,
            },
            "the catalog has 3 PTR records at m1.zones.catalog.invalid., and a member node has one",
        ),
        (
            Broken::SameZone {
                apex: apex(),
                zone: name("example.com"),
                first: label("a"),
                second: label("b"),
            },
            "the catalog lists example.com. at a.zones.catalog.invalid. and at \
             b.zones.catalog.invalid., and it lists a zone once",
        ),
        (
            Broken::Owners {
                apex: apex(),
                label: label("m1"),
                count: 2,
            },
            "the catalog has 2 PTR records at coo.m1.zones.catalog.invalid., and a coo property \
             has one",
        ),
        (
            Broken::OwnSelf {
                apex: apex(),
                label: label("m1"),
            },
            "the coo property at coo.m1.zones.catalog.invalid. names the catalog itself, and it \
             must name another catalog",
        ),
    ];
    for (broken, words) in cases {
        assert_eq!(broken.to_string(), words);
    }
    let long = "x".repeat(100);
    let Err(Broken::Version { value, .. }) = read(&format!("version IN TXT \"{long}\"\n")) else {
        panic!("a long version is broken");
    };
    assert_eq!(value, format!("\"{}...", "x".repeat(63)));
    // The control: a value of 64 characters shows whole.
    let short = "x".repeat(62);
    let Err(Broken::Version { value, .. }) = read(&format!("version IN TXT \"{short}\"\n")) else {
        panic!("another version is broken");
    };
    assert_eq!(value, format!("\"{short}\""));
    // Escaped octets: 15 escapes of four characters fit beside the quote, and the 16th is not cut.
    let escaped = "\\200".repeat(30);
    let Err(Broken::Version { value, .. }) = read(&format!("version IN TXT \"{escaped}\"\n"))
    else {
        panic!("an escaped version is broken");
    };
    assert_eq!(value, format!("\"{}...", "\\200".repeat(15)));
    // A version of two strings shows the space between them, and the escapes of a quote and a
    // backslash.
    let Err(Broken::Version { value, .. }) = read("version IN TXT \"a\\\"\" \"b\\\\\"\n") else {
        panic!("a version of two strings is broken");
    };
    assert_eq!(value, "\"a\\\"\" \"b\\\\\"");
}

/// A group value is 1 to 255 octets of printable ASCII.
/// Break: take 256 octets, or 0x7F.
#[test]
fn a_group_value_is_1_to_255_octets_of_printable_ascii() {
    assert_eq!(
        GroupValue::new(&[b'a'; 255]).map(|value| value.as_str().len()),
        Some(255)
    );
    assert_eq!(GroupValue::new(b" ~").unwrap().as_str(), " ~");
    for refused in [&[b'a'; 256][..], b"", b"\x1f", b"\x7f", b"a\xc3\xa9"] {
        assert_eq!(GroupValue::new(refused), None, "{refused:?}");
    }
}

/// The bodies of the tests above, as zone files at catalog.invalid, are the seeds of the fuzz target
/// `catalog_read`: the text of a zone, which it reads as a zone file and then as a catalog. Written
/// by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer here.
#[test]
fn seeds_for_the_catalog_read_target() {
    let seeds: [(&str, String); 10] = [
        ("one", format!("{VERSION_2}{ONE}")),
        ("no-version", String::from(ONE)),
        (
            "versions",
            format!("version IN TXT \"2\"\nversion IN TXT \"1\"\n{ONE}"),
        ),
        ("strings", format!("version IN TXT \"2\" \"2\"\n{ONE}")),
        (
            "targets",
            format!("{VERSION_2}{ONE}m1.zones IN PTR example.net.\n"),
        ),
        (
            "same-zone",
            format!("{VERSION_2}{ONE}m2.zones IN PTR EXAMPLE.com.\n"),
        ),
        (
            "owners",
            format!(
                "{VERSION_2}{ONE}coo.m1.zones IN PTR a.invalid.\ncoo.m1.zones IN PTR b.invalid.\n"
            ),
        ),
        (
            "own-self",
            format!("{VERSION_2}{ONE}coo.m1.zones IN PTR CATALOG.invalid.\n"),
        ),
        (
            "ignored",
            format!(
                "{VERSION_2}{ONE}ext IN PTR example.org.\ndeep.m1.zones IN PTR example.org.\n\
                 group.m1.zones IN TXT \"a\" \"b\"\ncoo.m9.zones IN PTR new.invalid.\n"
            ),
        ),
        (
            "groups",
            format!(
                "{VERSION_2}{ONE}{}",
                ["z", "aa", "b", "operator-x", "c", "d", "e", "f", "g"]
                    .iter()
                    .map(|value| format!("group.m1.zones IN TXT \"{value}\"\n"))
                    .collect::<String>()
            ),
        ),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/catalog_read");
    for (label, body) in seeds {
        let bytes = format!("{HEAD}{body}").into_bytes();
        // Each seed reads as a zone, which `read` unwraps, so the target reaches the reader of a
        // catalog.
        let _reached = read(&body);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}

#[test]
fn a_label_from_a_file_holds_one_to_63_octets_in_lower_case() {
    assert_eq!(Label::new(b""), None);
    assert_eq!(Label::new(&[b'a'; 64]), None);
    // The controls: 1 and 63 octets read, in lower case.
    assert_eq!(Label::new(b"X").unwrap().as_bytes(), b"x");
    assert_eq!(Label::new(&[b'A'; 63]).unwrap().as_bytes(), &[b'a'; 63][..]);
}
