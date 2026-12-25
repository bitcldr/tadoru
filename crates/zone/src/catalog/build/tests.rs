//! The records of a catalog zone of this server, its labels, and its refusals.
//!
//! The labels of the literals come from a BLAKE3 written apart from this crate, from the paper of
//! its authors, and checked against their test vectors: the hash of a fixed context, the lower case
//! wire form of the name, the epoch as two octets and the salt, cut to 40 bits and written in the
//! base32 of RFC 4648 section 6.

use super::*;
use crate::catalog::Catalog;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn apex() -> Name<'static> {
    name("catalog.invalid")
}

fn id() -> ZoneId {
    ZoneId::new("catalog").unwrap()
}

fn group(value: &str) -> GroupValue {
    GroupValue::new(value.as_bytes()).unwrap()
}

fn label(text: &str) -> Label {
    Label(text.as_bytes().to_vec())
}

/// A refresh of one hour and a retry of ten minutes, whose sum is below 28 days.
const TIMERS: Timers = Timers::new(3600, 600);

/// The zone of `members` at catalog.invalid, at the serial 2026113001.
fn built(members: &[Listing]) -> Result<Zone, BuildError> {
    build(id(), apex(), members, Serial::new(2026113001), TIMERS)
}

/// The records of `zone`, one line of a master file each, in a sorted order.
fn lines(zone: &Zone) -> Vec<String> {
    let mut lines: Vec<String> = zone.holds().map(ToString::to_string).collect();
    lines.sort();
    lines
}

/// The members that `zone` reads back as, by label: the zone, the `coo` and the groups.
fn read_back(zone: &Zone) -> Vec<(String, String, Option<String>, Vec<String>)> {
    Catalog::read(zone)
        .unwrap()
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

/// The labels of `zone` by the name of each member.
fn labels(zone: &Zone) -> Vec<(String, String)> {
    let mut labels: Vec<(String, String)> = read_back(zone)
        .into_iter()
        .map(|(label, zone, _, _)| (zone, label))
        .collect();
    labels.sort();
    labels
}

/// A catalog of two members, one with a group and one with a `coo`, holds its records, each
/// at lifetime 0, the SOA of `invalid.` with the expire of 28 days and the minimum 0, the one NS
/// `invalid.` and the version "2". The names of the members come in upper case and leave in lower
/// case, and the zone warns of nothing.
/// Break: write the name as given, drop the `coo` or the groups, take the smaller expire, or a
/// lifetime of 3600.
#[test]
fn a_catalog_of_two_members_holds_its_records() {
    let members = [
        Listing::new(name("Example.COM"), Epoch::default())
            .with_groups(vec![group("operator-x-foo")]),
        Listing::new(name("example.org"), Epoch::new(0)).with_coo(Some(name("Catalog2.Invalid"))),
    ];
    let zone = built(&members).unwrap();
    assert_eq!(
        lines(&zone),
        [
            "catalog.invalid. 0 IN NS invalid.",
            "catalog.invalid. 0 IN SOA invalid. invalid. 2026113001 3600 600 2419200 0",
            "coo.xbvgjr7r.zones.catalog.invalid. 0 IN PTR catalog2.invalid.",
            "group.xcagvnti.zones.catalog.invalid. 0 IN TXT \"operator-x-foo\"",
            "version.catalog.invalid. 0 IN TXT \"2\"",
            "xbvgjr7r.zones.catalog.invalid. 0 IN PTR example.org.",
            "xcagvnti.zones.catalog.invalid. 0 IN PTR example.com.",
        ]
    );
    assert_eq!(zone.id(), &id());
    assert_eq!(zone.apex(), &apex());
    assert!(zone.warnings().is_empty(), "{:?}", zone.warnings());
    assert_eq!(
        read_back(&zone),
        [
            (
                String::from("xbvgjr7r"),
                String::from("example.org."),
                Some(String::from("catalog2.invalid.")),
                Vec::new()
            ),
            (
                String::from("xcagvnti"),
                String::from("example.com."),
                None,
                vec![String::from("operator-x-foo")]
            ),
        ]
    );
    // A catalog with no member is the SOA, the NS and the version.
    assert_eq!(
        lines(&built(&[]).unwrap()),
        [
            "catalog.invalid. 0 IN NS invalid.",
            "catalog.invalid. 0 IN SOA invalid. invalid. 2026113001 3600 600 2419200 0",
            "version.catalog.invalid. 0 IN TXT \"2\"",
        ]
    );
    assert_eq!(read_back(&built(&[]).unwrap()), []);
}

/// Each build says that its records are those of a catalog zone, and the values of a `zone.toml` do not
/// take that away. Breaks: the build leaves the mark out. The values replace it.
#[test]
fn a_build_is_marked_as_a_catalog_zone() {
    let zone = build(id(), apex(), &[], Serial::new(7), TIMERS).unwrap();
    assert!(zone.overrides().is_catalog());
    let given = zone.with_overrides(crate::Overrides::default());
    assert!(given.overrides().is_catalog());
}

/// The expire is the larger of 28 days and the refresh plus the retry: 28 days below it, at it,
/// and the sum above it, and the sum of two large timers saturates rather than wraps.
/// Break: take the smaller of the two, or add with a wrap.
#[test]
fn the_expire_is_28_days_or_the_refresh_plus_the_retry() {
    let cases = [
        (3600, 600, 2_419_200),
        (2_419_000, 200, 2_419_200),
        (2_419_000, 201, 2_419_201),
        (2_000_000, 500_000, 2_500_000),
        (2_147_483_647, 2_147_483_647, 4_294_967_294),
        (u32::MAX, 5, u32::MAX),
    ];
    for (refresh, retry, expire) in cases {
        let timers = Timers::new(refresh, retry);
        assert_eq!(timers.expire(), expire, "{refresh} {retry}");
        let zone = build(id(), apex(), &[], Serial::new(7), timers).unwrap();
        let soa = zone.soa();
        assert_eq!(
            (soa.refresh, soa.retry, soa.expire, soa.minimum),
            (refresh, retry, expire, 0)
        );
        assert_eq!(soa.serial, Serial::new(7));
    }
}

/// The label of a name is its hash, in any case of the name: a new epoch and a new salt each give
/// another label, and an epoch of 65,535 gives one too.
/// Break: hash the name as written, drop the epoch or the salt, write the epoch in another order,
/// or write base32 in upper case.
#[test]
fn a_label_is_the_hash_of_the_lower_case_name_the_epoch_and_the_salt() {
    let cases = [
        ("example.com", 0, 0, "xcagvnti"),
        ("EXAMPLE.COM", 0, 0, "xcagvnti"),
        ("example.com", 1, 0, "ie5boo2a"),
        ("example.com", 0, 1, "jjixltga"),
        ("example.com", 65535, 0, "5cz433yt"),
        ("example.org", 0, 0, "xbvgjr7r"),
        ("example.net", 0, 0, "uvn5x2mn"),
        // A dot inside a label, and the case beside it.
        ("A\\.b.Example", 0, 0, "leqnrajr"),
        ("a\\.b.example", 0, 0, "leqnrajr"),
        // An octet outside ASCII stays as it is, and the letter beside it folds.
        ("\\200X.example", 0, 0, "qxltkl55"),
        ("\\200x.example", 0, 0, "qxltkl55"),
    ];
    for (zone, epoch, salt, expected) in cases {
        assert_eq!(
            label_of(&name(zone), Epoch::new(epoch), salt),
            label(expected),
            "{zone} {epoch} {salt}"
        );
    }
    // A name of 255 octets, the longest that a name can be, in two cases.
    let long = [
        "A".repeat(63),
        "b".repeat(63),
        "C".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    let long = name(&long);
    assert_eq!(long.wire_len(), 255);
    assert_eq!(label_of(&long, Epoch::new(0), 0), label("kpwvtk46"));
    let lower = name(&long.to_string().to_lowercase());
    assert_eq!(label_of(&lower, Epoch::new(0), 0), label("kpwvtk46"));
}

/// A new epoch gives a member a new label, so each consumer resets it, and the same name and
/// epoch give one label in two catalogs that list other members beside it.
/// Break: leave the epoch out of the hash.
#[test]
fn an_epoch_gives_a_new_label_and_a_name_has_one_label_in_two_catalogs() {
    let at = |epoch| Listing::new(name("example.com"), Epoch::new(epoch));
    let first = built(&[at(0)]).unwrap();
    let again = built(&[at(1)]).unwrap();
    assert_eq!(
        labels(&first),
        [(String::from("example.com."), String::from("xcagvnti"))]
    );
    assert_eq!(
        labels(&again),
        [(String::from("example.com."), String::from("ie5boo2a"))]
    );

    let other = [at(0), Listing::new(name("example.net"), Epoch::new(0))];
    let second = build(
        id(),
        name("catalog2.invalid"),
        &other,
        Serial::new(1),
        Timers::new(60, 60),
    )
    .unwrap();
    assert_eq!(
        labels(&second),
        [
            (String::from("example.com."), String::from("xcagvnti")),
            (String::from("example.net."), String::from("uvn5x2mn")),
        ]
    );
}

/// A hash of the tests where every name meets every other at each salt: the label is the salt
/// alone.
fn meeting(_: &Name<'_>, _: Epoch, salt: u8) -> Label {
    label(&format!("s{salt}"))
}

/// The zone of `members` at catalog.invalid with the labels of `hash`.
fn built_by(
    members: &[Listing],
    hash: impl Fn(&Name<'_>, Epoch, u8) -> Label,
) -> Result<Zone, BuildError> {
    build_by(id(), apex(), members, Serial::new(1), TIMERS, hash).map(|(zone, _)| zone)
}

/// Three labels that meet: the member first in canonical order keeps the salt 0, the second takes
/// the salt 1, and the third the salt 2, whatever the order of the input. `z.a.example` comes
/// before `b.example` in canonical order and after it as text. An epoch of 65,535 with a meeting
/// still builds, at the same salts. The control is the hash of the build, where nothing meets.
/// Break: sort the names as text, or keep a label that meets.
#[test]
fn a_label_that_meets_another_takes_the_next_salt() {
    let three = |epoch: u16| {
        vec![
            Listing::new(name("c.example"), Epoch::new(epoch)),
            Listing::new(name("b.example"), Epoch::new(epoch)),
            Listing::new(name("z.a.example"), Epoch::new(epoch)),
        ]
    };
    let expected = [
        (String::from("b.example."), String::from("s1")),
        (String::from("c.example."), String::from("s2")),
        (String::from("z.a.example."), String::from("s0")),
    ];
    for epoch in [0, 65535] {
        let mut members = three(epoch);
        assert_eq!(labels(&built_by(&members, meeting).unwrap()), expected);
        members.reverse();
        assert_eq!(labels(&built_by(&members, meeting).unwrap()), expected);
    }
    // A meeting at the salt 0 alone: the later name takes the salt 1, which meets nothing.
    let once = |zone: &Name<'_>, epoch: Epoch, salt: u8| match salt {
        0 => label("met"),
        _ => label_of(zone, epoch, salt),
    };
    let two = [
        Listing::new(name("example.com"), Epoch::new(0)),
        Listing::new(name("example.org"), Epoch::new(0)),
    ];
    assert_eq!(
        labels(&built_by(&two, once).unwrap()),
        [
            (String::from("example.com."), String::from("met")),
            (
                String::from("example.org."),
                label_of(&name("example.org"), Epoch::new(0), 1).to_string()
            ),
        ]
    );
    // The control: the hash of the build, where the three labels differ at the salt 0.
    let zone = built(&three(65535)).unwrap();
    let plain: Vec<(String, String)> = ["b.example", "c.example", "z.a.example"]
        .iter()
        .map(|zone| {
            (
                format!("{zone}."),
                label_of(&name(zone), Epoch::new(65535), 0).to_string(),
            )
        })
        .collect();
    assert_eq!(labels(&zone), plain);
}

/// Two names whose labels meet by the hash of the build, found by a search of 1.3 million names:
/// `m1335177.example` comes first in canonical order and keeps `dquzhbyv`, and `m161296.example`
/// takes the salt 1, whatever the order and the case of the input. At the epoch 1 the two labels
/// differ, and each keeps the salt 0.
/// Break: keep a label that meets, or give the salt to the earlier name.
#[test]
fn two_names_whose_hashes_meet_take_the_salts_0_and_1() {
    // The premise: the two labels meet at the salt 0 of the epoch 0, and nowhere else here.
    let hash = |text: &str, epoch: u16, salt: u8| label_of(&name(text), Epoch::new(epoch), salt);
    assert_eq!(hash("m1335177.example", 0, 0), label("dquzhbyv"));
    assert_eq!(hash("m161296.example", 0, 0), label("dquzhbyv"));
    assert_eq!(hash("m161296.example", 0, 1), label("gduztvi4"));
    assert_eq!(hash("m1335177.example", 1, 0), label("7wqw5ncx"));
    assert_eq!(hash("m161296.example", 1, 0), label("h4jwjb7p"));
    let at = |text: &str, epoch: u16| Listing::new(name(text), Epoch::new(epoch));
    let met = [
        (String::from("m1335177.example."), String::from("dquzhbyv")),
        (String::from("m161296.example."), String::from("gduztvi4")),
    ];
    let zone = built(&[at("m161296.example", 0), at("M1335177.EXAMPLE", 0)]).unwrap();
    assert_eq!(labels(&zone), met);
    let zone = built(&[at("m1335177.example", 0), at("m161296.example", 0)]).unwrap();
    assert_eq!(labels(&zone), met);
    let apart = built(&[at("m161296.example", 1), at("m1335177.example", 1)]).unwrap();
    assert_eq!(
        labels(&apart),
        [
            (String::from("m1335177.example."), String::from("7wqw5ncx")),
            (String::from("m161296.example."), String::from("h4jwjb7p")),
        ]
    );
}

/// The build names each member that took a salt above 0: `m161296.example`, with the salt 1, and
/// `m1335177.example` as the member whose label it meets, in lower case whatever the case of the
/// input. At the epoch 1, where the two labels differ, it names none. Of three labels that meet at
/// each salt, the second takes the salt 1 and the third the salt 2, and each meets the first at the
/// salt 0. The build of `build` gives the same zone.
/// Break: name a member of the salt 0, name the later member as the one met, or drop the list.
#[test]
fn the_build_names_each_member_with_a_salt() {
    let at = |text: &str, epoch: u16| Listing::new(name(text), Epoch::new(epoch));
    let salted_of = |members: &[Listing]| {
        let (zone, salted) = build_salted(id(), apex(), members, Serial::new(1), TIMERS).unwrap();
        assert_eq!(
            lines(&zone),
            lines(&build(id(), apex(), members, Serial::new(1), TIMERS).unwrap())
        );
        salted
            .iter()
            .map(|one| (one.zone().to_string(), one.salt(), one.meets().to_string()))
            .collect::<Vec<_>>()
    };
    let met = [(
        String::from("m161296.example."),
        1,
        String::from("m1335177.example."),
    )];
    assert_eq!(
        salted_of(&[at("M161296.example", 0), at("m1335177.EXAMPLE", 0)]),
        met
    );
    assert_eq!(
        salted_of(&[at("m1335177.example", 1), at("m161296.example", 1)]),
        []
    );
    let three = [at("c.example", 0), at("b.example", 0), at("z.a.example", 0)];
    let (_, salted) = build_by(id(), apex(), &three, Serial::new(1), TIMERS, meeting).unwrap();
    let named: Vec<(String, u8, String)> = salted
        .iter()
        .map(|one| (one.zone().to_string(), one.salt(), one.meets().to_string()))
        .collect();
    assert_eq!(
        named,
        [
            (String::from("b.example."), 1, String::from("z.a.example.")),
            (String::from("c.example."), 2, String::from("z.a.example.")),
        ]
    );
}

/// Where each of the 256 salts meets, the build refuses rather than write two member nodes at one
/// label, beside its control of one member.
/// Break: stop before the salt 255, or keep a label that meets.
#[test]
fn a_member_with_no_free_label_is_refused() {
    let constant = |_: &Name<'_>, _: Epoch, _: u8| label("same");
    let two = [
        Listing::new(name("example.com"), Epoch::new(0)),
        Listing::new(name("example.org"), Epoch::new(0)),
    ];
    let refused = built_by(&two, constant).unwrap_err();
    assert_eq!(
        refused,
        BuildError::Labels {
            apex: apex(),
            zone: name("example.org"),
        }
    );
    assert_eq!(
        refused.to_string(),
        "no salt gives example.org. a label of its own in the catalog catalog.invalid."
    );
    assert_eq!(
        labels(&built_by(&two[..1], constant).unwrap()),
        [(String::from("example.com."), String::from("same"))]
    );
    // The salt 255 is the last one that a member takes.
    let last = |_: &Name<'_>, _: Epoch, salt: u8| match salt {
        255 => label("last"),
        _ => label("same"),
    };
    assert_eq!(
        labels(&built_by(&two, last).unwrap()),
        [
            (String::from("example.com."), String::from("same")),
            (String::from("example.org."), String::from("last")),
        ]
    );
}

/// The same set of members, in any order, with its groups in any order and its names in any case,
/// gives the same zone.
/// Break: write the names as given.
#[test]
fn the_same_set_in_any_order_gives_the_same_zone() {
    let members = vec![
        Listing::new(name("example.com"), Epoch::new(3)).with_groups(vec![
            group("bb"),
            group("a"),
            group("c"),
        ]),
        Listing::new(name("example.org"), Epoch::new(0)).with_coo(Some(name("other.invalid"))),
        Listing::new(name("z.a.example"), Epoch::new(0)),
        Listing::new(name("b.example"), Epoch::new(65535)).with_groups(vec![group("x")]),
    ];
    let expected = lines(&built(&members).unwrap());
    let mut turned = members.clone();
    turned.reverse();
    turned[0] = Listing::new(name("B.EXAMPLE"), Epoch::new(65535)).with_groups(vec![group("x")]);
    turned[3] = Listing::new(name("Example.Com"), Epoch::new(3)).with_groups(vec![
        group("c"),
        group("bb"),
        group("a"),
    ]);
    assert_eq!(lines(&built(&turned).unwrap()), expected);
    for start in 0..members.len() {
        let mut rotated = members.clone();
        rotated.rotate_left(start);
        assert_eq!(lines(&built(&rotated).unwrap()), expected, "{start}");
    }
    // The meeting hash too: the salts follow the names, not the input.
    let expected = lines(&built_by(&members, meeting).unwrap());
    assert_eq!(lines(&built_by(&turned, meeting).unwrap()), expected);
}

/// A group given twice is one TXT record, and eight values are the most that a member takes, beside
/// the control of eight.
/// Break: drop the dedup, or compare with `>=`.
#[test]
fn a_member_takes_eight_groups_each_once() {
    let values = |count: usize| (0..count).map(|at| group(&format!("g{at}"))).collect();
    let eight = Listing::new(name("example.com"), Epoch::new(0)).with_groups({
        let mut values: Vec<GroupValue> = values(8);
        values.push(group("g3"));
        values
    });
    let zone = built(&[eight]).unwrap();
    let read = read_back(&zone);
    assert_eq!(
        read[0].3,
        ["g0", "g1", "g2", "g3", "g4", "g5", "g6", "g7"].map(String::from)
    );
    assert_eq!(
        lines(&zone)
            .iter()
            .filter(|line| line.contains(" TXT \"g"))
            .count(),
        8
    );

    let nine = Listing::new(name("example.com"), Epoch::new(0)).with_groups(values(9));
    let refused = built(&[nine]).unwrap_err();
    assert_eq!(
        refused,
        BuildError::Groups {
            apex: apex(),
            zone: name("example.com"),
            count: 9,
        }
    );
    assert_eq!(
        refused.to_string(),
        "example.com. has 9 groups in the catalog catalog.invalid., and a member has at most 8"
    );
}

/// Each case that a consumer reads as broken, or that no consumer can tell from a property, is
/// refused, beside its control that builds: one zone twice in two cases, a member at or below the
/// catalog, and a `coo` to the catalog itself.
/// Break: skip the check of one zone twice, test `is_subdomain_of` the other way, or skip the
/// `coo` check.
#[test]
fn a_member_that_a_consumer_reads_as_broken_is_refused() {
    let at = |text: &str| Listing::new(name(text), Epoch::new(0));
    let cases = [
        (
            vec![at("example.com"), at("EXAMPLE.com"), at("example.net")],
            BuildError::SameZone {
                apex: apex(),
                zone: name("example.com"),
            },
            "the catalog catalog.invalid. lists example.com. twice, and it lists a zone once",
        ),
        (
            vec![at("\\065bc.example"), at("abc.example")],
            BuildError::SameZone {
                apex: apex(),
                zone: name("abc.example"),
            },
            "the catalog catalog.invalid. lists abc.example. twice, and it lists a zone once",
        ),
        (
            vec![at("example.org"), at("example.com"), at("EXAMPLE.com")],
            BuildError::SameZone {
                apex: apex(),
                zone: name("example.com"),
            },
            "the catalog catalog.invalid. lists example.com. twice, and it lists a zone once",
        ),
        (
            vec![at("example.com"), at("Catalog.Invalid")],
            BuildError::Inside {
                apex: apex(),
                zone: name("catalog.invalid"),
            },
            "the catalog catalog.invalid. cannot list catalog.invalid., which is at or below its own name",
        ),
        (
            vec![at("x.zones.catalog.invalid")],
            BuildError::Inside {
                apex: apex(),
                zone: name("x.zones.catalog.invalid"),
            },
            "the catalog catalog.invalid. cannot list x.zones.catalog.invalid., which is at or below its own name",
        ),
        (
            vec![at("example.com").with_coo(Some(name("CATALOG.invalid")))],
            BuildError::OwnSelf {
                apex: apex(),
                zone: name("example.com"),
            },
            "the coo property of example.com. in the catalog catalog.invalid. names the catalog itself, and it must name another catalog",
        ),
    ];
    for (members, error, words) in cases {
        let refused = built(&members).unwrap_err();
        assert_eq!(refused, error);
        assert_eq!(refused.to_string(), words);
    }
    // The controls: names beside the catalog and above it, and a `coo` below it.
    let controls = [
        at("example.com"),
        at("catalog.invalid.example"),
        at("xcatalog.invalid"),
        at("invalid"),
        at("example.net").with_coo(Some(name("sub.catalog.invalid"))),
    ];
    let zone = built(&controls).unwrap();
    assert_eq!(read_back(&zone).len(), 5);
}

/// A catalog lists at most 200 members, beside the control of 200, which reads back whole.
/// Break: compare with `>=`.
#[test]
fn a_catalog_lists_at_most_200_members() {
    let members = |count: usize| -> Vec<Listing> {
        (0..count)
            .map(|at| Listing::new(name(&format!("z{at}.example")), Epoch::new(0)))
            .collect()
    };
    assert_eq!(read_back(&built(&members(200)).unwrap()).len(), 200);
    let refused = built(&members(201)).unwrap_err();
    assert_eq!(
        refused,
        BuildError::Members {
            apex: apex(),
            count: 201
        }
    );
    assert_eq!(
        refused.to_string(),
        "the catalog catalog.invalid. lists 201 zones, and it lists at most 200"
    );
}

/// The apex leaves room for its deepest name, `group.<label>.zones.$CATZ`, of 255 octets at most:
/// an apex of 234 octets builds a member with a group, whose name is 255 octets, and one of 235 is
/// refused, even with no member.
/// Break: count one octet less in the room.
#[test]
fn an_apex_with_no_room_for_a_group_property_is_refused() {
    let long = |last: usize| {
        let label = "a".repeat(63);
        name(&format!("{label}.{label}.{label}.{}", "b".repeat(last)))
    };
    let fits = long(40);
    assert_eq!(fits.wire_len(), 234);
    let member = Listing::new(name("example.com"), Epoch::new(0)).with_groups(vec![group("g")]);
    let zone = build(id(), fits, &[member], Serial::new(1), TIMERS).unwrap();
    let deepest = zone
        .holds()
        .map(|record| record.name.wire_len())
        .max()
        .unwrap();
    assert_eq!(deepest, 255);
    assert_eq!(read_back(&zone)[0].3, [String::from("g")]);

    let refused = build(id(), long(41), &[], Serial::new(1), TIMERS).unwrap_err();
    assert_eq!(refused, BuildError::Apex { apex: long(41) });
    assert!(
        refused
            .to_string()
            .ends_with(": the name of a group property below it passes 255 octets"),
        "{refused}"
    );
}

/// The apex is written in lower case too, so a change of the case of the name of a catalog changes
/// no record: two apexes that differ in case alone give the same lines, beside the control of
/// another name, which gives other lines.
/// Break: build the owners from the apex as written.
#[test]
fn the_case_of_the_apex_changes_no_record() {
    let members = [
        Listing::new(name("example.com"), Epoch::new(0)).with_groups(vec![group("g")]),
        Listing::new(name("example.org"), Epoch::new(0)).with_coo(Some(name("other.invalid"))),
    ];
    let at = |text: &str| build(id(), name(text), &members, Serial::new(1), TIMERS).unwrap();
    let lower = lines(&at("catalog.invalid"));
    assert_eq!(lines(&at("Catalog.INVALID")), lower);
    assert!(
        lower
            .iter()
            .all(|line| line.contains("catalog.invalid. 0 IN")),
        "{lower:?}"
    );
    assert_eq!(at("CATALOG.invalid").apex().to_string(), "catalog.invalid.");
    assert_ne!(lines(&at("catalog2.invalid")), lower);
}

/// A wildcard apex is refused by the rules of a zone, as its NS set is a cut at a wildcard, beside
/// the control of an apex below the wildcard label.
/// Break: skip the rules of a zone for the records of a catalog.
#[test]
fn a_wildcard_apex_is_refused_by_the_rules_of_a_zone() {
    let refused = build(id(), name("*.invalid"), &[], Serial::new(1), TIMERS).unwrap_err();
    assert!(
        matches!(
            &refused,
            BuildError::Zone(ZoneError::WildcardCut { rtype, .. }) if *rtype == dns_proto::RecordType::NS
        ),
        "{refused:?}"
    );
    let control = build(id(), name("x.*.invalid"), &[], Serial::new(1), TIMERS).unwrap();
    assert_eq!(control.apex().to_string(), "x.*.invalid.");
}
