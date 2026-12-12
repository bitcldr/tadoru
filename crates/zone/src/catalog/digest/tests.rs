use super::*;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn label(text: &str) -> Label {
    Label::new(text.as_bytes()).unwrap()
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

fn group(text: &str) -> GroupValue {
    GroupValue::new(text.as_bytes()).unwrap()
}

/// The ids of these members come from the BLAKE3 of one chunk that the design docs keep beside
/// the feature (`derive` and `wire` of its reference script), run apart from this crate, with the
/// base32 of the standard library of Python. Each pair is the text of a name in a master file and
/// the octets of a label.
#[test]
fn the_id_of_a_member_is_its_name_and_a_hash_of_its_label_and_name() {
    let long = [
        "A".repeat(63),
        "b".repeat(63),
        "C".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    let cases: [(&str, &str, &str); 6] = [
        ("example.com", "xcagvnti", "example-com-l2i3xp2h"),
        ("example.com", "xbvgjr7r", "example-com-lirbzfci"),
        ("A\\.b.Ex_ample", "lab", "a-b-ex-ample-2vywz5zk"),
        ("\\200X.example", "x", "-x-example-oarpu4yx"),
        (&long, "abc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-iwqxtuuy"),
        ("_dmarc.example.net", "q", "-dmarc-example-net-pt6joi63"),
    ];
    for (text, octets, expected) in cases {
        let made = member_id(&name(text), &label(octets));
        assert_eq!(made.as_str(), expected, "{text} at {octets}");
        assert!(made.as_str().len() <= 39, "{made} is at most 39 bytes");
        assert_eq!(
            ZoneId::new(made.as_str()).unwrap(),
            made,
            "{made} reads as an id"
        );
    }
}

#[test]
fn two_spellings_of_one_member_give_one_id() {
    let id = member_id(&name("example.com"), &label("xcagvnti"));
    assert_eq!(member_id(&name("EXAMPLE.Com."), &label("XCAGVNTI")), id);
    // The control: another label of the same name is another id.
    assert_ne!(member_id(&name("example.com"), &label("xcagvntj")), id);
}

#[test]
fn the_members_digest_reads_neither_the_order_nor_the_case() {
    let (one, two) = (id("example-com-a"), id("example-org-b"));
    let (com, org) = (name("example.com"), name("example.org"));
    let (upper, a, b) = (name("EXAMPLE.ORG"), label("aaaa"), label("bbbb"));
    let digest = MembersDigest::of([(&one, &com, &a), (&two, &org, &b)]);
    assert_eq!(
        MembersDigest::of([(&two, &upper, &b), (&one, &com, &a)]),
        digest
    );
    // The control: each field of a member moves the digest.
    assert_ne!(
        MembersDigest::of([(&one, &com, &a), (&two, &org, &a)]),
        digest
    );
    assert_ne!(
        MembersDigest::of([(&one, &com, &a), (&two, &com, &b)]),
        digest
    );
    let three = id("example-org-c");
    assert_ne!(
        MembersDigest::of([(&one, &com, &a), (&three, &org, &b)]),
        digest
    );
    assert_ne!(MembersDigest::of([(&one, &com, &a)]), digest);
    let back = MembersDigest::from_bytes(*digest.as_bytes());
    assert_eq!(back, digest);
    assert_eq!(digest.to_string().len(), 64);
}

#[test]
fn the_plan_digest_reads_each_part_of_a_change() {
    let (catalog, member, other) = (id("catalog"), id("example-com-a"), id("other"));
    let groups = [group("g")];
    let digest = |catalog_of: Option<&ZoneId>, label_of: Option<&Label>, groups: &[GroupValue]| {
        PlanDigest::of(
            &catalog,
            [],
            [],
            [Changed::new(&member, catalog_of, label_of, groups)],
        )
    };
    let back = label("aaaa");
    let plain = digest(None, None, &groups);
    // A change that writes the label back is another change than one that does not.
    assert_ne!(digest(None, Some(&back), &groups), plain);
    assert_ne!(digest(Some(&other), None, &groups), plain);
    assert_ne!(digest(None, None, &[]), plain);
    // The control: the same change gives the same digest.
    assert_eq!(digest(None, None, &groups), plain);
}

#[test]
fn the_plan_digest_reads_neither_the_order_nor_the_case() {
    let catalog = id("catalog");
    let (one, two, gone) = (id("a-1"), id("b-2"), id("c-3"));
    let (first, second, upper) = (name("a.example"), name("b.example"), name("B.EXAMPLE"));
    let (a, b) = (label("aaaa"), label("bbbb"));
    let groups = [group("g")];
    let digest = PlanDigest::of(
        &catalog,
        [
            Listed::new(&one, &first, &a, &groups),
            Listed::new(&two, &second, &b, &[]),
        ],
        [&gone],
        [],
    );
    let again = PlanDigest::of(
        &catalog,
        [
            Listed::new(&two, &upper, &b, &[]),
            Listed::new(&one, &first, &a, &groups),
        ],
        [&gone],
        [],
    );
    assert_eq!(again, digest);
    // The control: another catalog, one add less, or a removal more is another plan.
    let other = id("other");
    let alone = [Listed::new(&one, &first, &a, &groups)];
    assert_ne!(PlanDigest::of(&other, alone, [&gone], []), digest);
    assert_ne!(PlanDigest::of(&catalog, alone, [&gone], []), digest);
    let both = [
        Listed::new(&one, &first, &a, &groups),
        Listed::new(&two, &second, &b, &[]),
    ];
    assert_ne!(PlanDigest::of(&catalog, both, [&gone, &one], []), digest);
}
