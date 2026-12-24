use super::fixture::*;
use super::*;
use crate::copy::Copy;

fn words(pairs: &[(&str, &'static str)]) -> Vec<(String, &'static str)> {
    pairs
        .iter()
        .map(|(text, word)| (String::from(*text), *word))
        .collect()
}

/// Break: drop the call of `reserved_apex`.
#[test]
fn reserved_names_and_names_of_the_catalog_are_refused() {
    let world = World::new(&["."]);
    let members = [
        ("r", "."),
        ("l", "x.localhost"),
        ("o", "x.onion"),
        ("d", "_dns.resolver.arpa"),
        ("c", "catalog.invalid"),
        ("b", "a.catalog.invalid"),
        ("e", "example.com"),
    ];
    let plan = world.plan(&read(&members, ""));
    let expected = words(&[
        ("a.catalog.invalid.", "reserved"),
        ("catalog.invalid.", "reserved"),
        ("_dns.resolver.arpa.", "reserved"),
        ("x.localhost.", "reserved"),
        ("x.onion.", "reserved"),
        (".", "reserved"),
    ]);
    assert_eq!(refused(&plan), expected);
    // The control: a name of the scope is added.
    assert_eq!(added(&plan), ["example.com."]);
}

/// Break: test the scope by equality, not by "at or below".
#[test]
fn a_name_outside_member_names_is_out_of_scope() {
    let world = World::new(&["example.com"]);
    let plan = world.plan(&read(
        &[
            ("a", "example.org"),
            ("b", "example.com"),
            ("c", "a.EXAMPLE.com"),
        ],
        "",
    ));
    assert_eq!(refused(&plan), words(&[("example.org.", "out-of-scope")]));
    assert_eq!(added(&plan), ["example.com.", "a.example.com."]);
}

/// Break: skip the half of row 3 for a name at or below a zone that this build serves.
#[test]
fn a_name_in_a_zone_that_this_build_serves_needs_a_scope_entry_there() {
    let members = [
        ("a", "home.arpa"),
        ("b", "x.local"),
        ("c", "x.test"),
        ("d", "x.invalid"),
        ("e", "5.10.in-addr.arpa"),
        ("f", "70.100.in-addr.arpa"),
    ];
    let catalog = read(&members, "");
    let plan = World::new(&["."]).plan(&catalog);
    assert!(added(&plan).is_empty(), "{plan:?}");
    assert!(
        refused(&plan)
            .iter()
            .all(|(_, word)| *word == "out-of-scope")
    );
    assert_eq!(refused(&plan).len(), 6);
    // The control: an entry at the apex of home.arpa takes it, and only it.
    let plan = World::new(&[".", "home.arpa"]).plan(&catalog);
    assert_eq!(added(&plan), ["home.arpa."]);
    assert_eq!(refused(&plan).len(), 5);
}

/// Break: skip the half of row 3 for a name above a zone that this build serves.
#[test]
fn a_name_above_a_zone_that_this_build_serves_is_out_of_scope() {
    let members = [
        ("a", "arpa"),
        ("b", "in-addr.arpa"),
        ("c", "172.in-addr.arpa"),
        ("d", "com"),
        ("e", "example.arpa.net"),
    ];
    let plan = World::new(&[".", "arpa"]).plan(&read(&members, ""));
    let expected = words(&[
        ("arpa.", "out-of-scope"),
        ("in-addr.arpa.", "out-of-scope"),
        ("172.in-addr.arpa.", "out-of-scope"),
    ]);
    assert_eq!(refused(&plan), expected);
    assert_eq!(added(&plan), ["com.", "example.arpa.net."]);
}

/// Break: take the last profile that matches.
#[test]
fn the_first_profile_that_matches_decides() {
    let world = World::new(&["."]).profiles(&[("off", false), ("on", true), ("late", false)]);
    let groups = "group.a.zones IN TXT \"on\"\ngroup.a.zones IN TXT \"off\"\n\
                  group.b.zones IN TXT \"on\"\ngroup.b.zones IN TXT \"late\"\n";
    let plan = world.plan(&read(&[("a", "a.example"), ("b", "b.example")], groups));
    assert_eq!(refused(&plan), words(&[("a.example.", "not-taken")]));
    let refusal = planned(&plan).refused()[0].reason().clone();
    assert_eq!(
        refusal,
        Reason::NotTaken {
            profile: group("off")
        }
    );
    // The control: `on` comes before `late`, so b is taken, with both groups stored.
    assert_eq!(added(&plan), ["b.example."]);
    assert_eq!(
        planned(&plan).add()[0].groups(),
        [group("on"), group("late")]
    );
}

/// Break: store the groups in the order of the catalog, or store every group.
#[test]
fn only_the_groups_that_a_profile_names_are_stored_in_its_order() {
    let world = World::new(&["."]).profiles(&[("b", true), ("a", true)]);
    let groups =
        "group.m.zones IN TXT \"a\"\ngroup.m.zones IN TXT \"b\"\ngroup.m.zones IN TXT \"z\"\n";
    let plan = world.plan(&read(&[("m", "m.example")], groups));
    assert_eq!(planned(&plan).add()[0].groups(), [group("b"), group("a")]);
    // A group that no profile names changes nothing of a member in force.
    let world = World::new(&["."])
        .profiles(&[("a", true)])
        .member_in(C, "m.example", "m", &["a"]);
    let plan = world.plan(&read(
        &[("m", "m.example")],
        "group.m.zones IN TXT \"a\"\ngroup.m.zones IN TXT \"z\"\n",
    ));
    assert!(planned(&plan).is_empty(), "{plan:?}");
    // The control: a profile that names the new group makes a change.
    let world = world.profiles(&[("a", true), ("z", true)]);
    let plan = world.plan(&read(
        &[("m", "m.example")],
        "group.m.zones IN TXT \"a\"\ngroup.m.zones IN TXT \"z\"\n",
    ));
    let change = &planned(&plan).change()[0];
    assert_eq!(change.groups(), [group("a"), group("z")]);
}

/// Break: compare the names and not the labels in row 5.
#[test]
fn a_member_in_force_stays_changes_its_groups_or_moves() {
    let world = World::new(&["."])
        .profiles(&[("g", true)])
        .member("m.example", "m1");
    let plan = world.plan(&read(&[("m1", "m.example")], ""));
    assert!(
        planned(&plan).is_empty() && planned(&plan).refused().is_empty(),
        "{plan:?}"
    );
    let plan = world.plan(&read(
        &[("m1", "m.example")],
        "group.m1.zones IN TXT \"g\"\n",
    ));
    let change = &planned(&plan).change()[0];
    assert_eq!(
        (change.id(), change.catalog(), change.label()),
        (&id_of("m.example", "m1"), None, None)
    );
    assert_eq!(change.groups(), [group("g")]);
    let plan = world.plan(&read(
        &[("m1", "m.example")],
        "coo.m1.zones IN PTR other.invalid.\n",
    ));
    let moving = &planned(&plan).moving()[0];
    assert_eq!(
        (moving.id(), moving.to()),
        (&id_of("m.example", "m1"), &name("other.invalid"))
    );
    assert!(planned(&plan).is_empty());
    // The control: another label is a removal of the old id and an add of the new one.
    let plan = world.plan(&read(&[("m2", "m.example")], ""));
    assert_eq!(removed(&plan), [id_of("m.example", "m1")]);
    assert_eq!(planned(&plan).add()[0].id(), &id_of("m.example", "m2"));
}

/// Break: drop the check of the target of the `coo` in row 7.
#[test]
fn a_coo_from_another_catalog_moves_its_member_here() {
    let coo = "coo.a.zones IN PTR catalog.invalid.\n";
    let world = World::new(&["."])
        .member_in(X, "a.example", "a", &[])
        .other(Some(read_at("x.invalid", &[("a", "a.example")], coo)), None);
    let plan = world.plan(&read(&[("a", "a.example")], ""));
    let change = &planned(&plan).change()[0];
    assert_eq!(
        (change.id(), change.catalog()),
        (&id_of("a.example", "a"), Some(&id(C)))
    );
    assert!(planned(&plan).add().is_empty() && removed(&plan).is_empty());
    // With another label, a replacement: the member of X goes, and the new form comes.
    let plan = world.plan(&read(&[("b", "a.example")], ""));
    assert_eq!(removed(&plan), [id_of("a.example", "a")]);
    assert_eq!(planned(&plan).add()[0].id(), &id_of("a.example", "b"));
    // The controls: X not read, X with no `coo`, and X with a `coo` elsewhere each clash.
    let elsewhere = "coo.a.zones IN PTR other.invalid.\n";
    for read_of_x in [
        None,
        Some(read_at("x.invalid", &[("a", "a.example")], "")),
        Some(read_at("x.invalid", &[("a", "a.example")], elsewhere)),
    ] {
        let mut world = World::new(&["."]).member_in(X, "a.example", "a", &[]);
        world = world.other(read_of_x, None);
        let plan = world.plan(&read(&[("a", "a.example")], ""));
        assert_eq!(refused(&plan), words(&[("a.example.", "clash")]));
        assert!(planned(&plan).is_empty());
    }
}

/// Break: let a stub at the name of a member through row 8, or let the local root clash.
#[test]
fn any_other_zone_at_the_name_clashes() {
    let world = World::new(&["."])
        .zone("primary", "p.example", Role::Zone)
        .zone("stub", "s.example", Role::Stub)
        .member_in(X, "x.example", "x", &[]);
    let members = [
        ("p", "p.example"),
        ("s", "s.example"),
        ("x", "x.example"),
        ("n", "n.example"),
    ];
    let plan = world.plan(&read(&members, ""));
    let expected = words(&[
        ("p.example.", "clash"),
        ("s.example.", "clash"),
        ("x.example.", "clash"),
    ]);
    assert_eq!(refused(&plan), expected);
    let reason = planned(&plan).refused()[1].reason().clone();
    assert_eq!(reason, Reason::Clash { zone: id("stub") });
    // The controls: no zone at the name, and the local root, which holds no name of the set.
    assert_eq!(added(&plan), ["n.example."]);
    let world = World::new(&["."]).zone("root", "root.example", Role::LocalRoot);
    assert_eq!(
        added(&world.plan(&read(&[("r", "root.example")], ""))),
        ["root.example."]
    );
}

/// Break: treat a member as `Role::Zone` in row 9.
#[test]
fn a_name_below_a_zone_of_the_operator_is_refused_by_the_deepest() {
    let world = World::new(&["."])
        .zone("outer", "example", Role::Zone)
        .zone("inner", "a.example", Role::Zone)
        .zone("stub", "s.net", Role::Stub)
        .member("m.org", "m")
        .member_in(X, "x.org", "x", &[]);
    let members = [
        ("b", "b.a.example"),
        ("c", "c.s.net"),
        ("m", "m.org"),
        ("d", "d.m.org"),
        ("e", "e.x.org"),
    ];
    let plan = world.plan(&read(&members, ""));
    let expected = words(&[("b.a.example.", "below-zone"), ("c.s.net.", "below-zone")]);
    assert_eq!(refused(&plan), expected);
    let reason = planned(&plan).refused()[0].reason().clone();
    assert_eq!(reason, Reason::BelowZone { zone: id("inner") });
    // The control: below a member of this catalog and of X.
    assert_eq!(added(&plan), ["d.m.org.", "e.x.org."]);
}

/// Break: test "below" a forward with no "at".
#[test]
fn a_name_at_or_below_a_forward_is_refused() {
    let world = World::new(&["."]).forward("corp.example");
    let members = [
        ("a", "corp.example"),
        ("b", "x.corp.example"),
        ("c", "corp2.example"),
    ];
    let plan = world.plan(&read(&members, ""));
    let expected = words(&[
        ("corp.example.", "below-forward"),
        ("x.corp.example.", "below-forward"),
    ]);
    assert_eq!(refused(&plan), expected);
    assert_eq!(added(&plan), ["corp2.example."]);
}

/// Break: skip row 11.
#[test]
fn a_name_above_a_forward_or_a_stub_is_refused() {
    let catalog = read(&[("a", "example")], "");
    let plan = World::new(&["."]).forward("corp.example").plan(&catalog);
    assert_eq!(refused(&plan), words(&[("example.", "above-forward")]));
    let plan = World::new(&["."])
        .zone("stub", "corp.example", Role::Stub)
        .plan(&catalog);
    assert_eq!(refused(&plan), words(&[("example.", "above-stub")]));
    // The controls: a forward beside it, and a primary below it, which answers its own names.
    let plan = World::new(&["."]).forward("corp.other").plan(&catalog);
    assert_eq!(added(&plan), ["example."]);
    let plan = World::new(&["."])
        .zone("primary", "corp.example", Role::Zone)
        .plan(&catalog);
    assert_eq!(added(&plan), ["example."]);
}

/// The copy of a secondary at `apex` that holds a DNAME at `owner`.
fn copy_with_dname(zone: &str, apex: &str, owner: &str) -> Copy {
    let text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. 1 3600 600 2419200 0\n@ IN NS invalid.\n{owner}. IN DNAME target.example.\n"
    );
    let read = Zone::read(id(zone), name(apex), &text).unwrap();
    Copy::whole(id(zone), name(apex), read.holds().cloned().collect()).unwrap()
}

/// Break: test a DNAME owner by "below" with no "at".
#[test]
fn a_name_at_or_below_a_dname_owner_is_refused() {
    let mut world = World::new(&["."]).member_in(X, "x.example", "x", &[]);
    world.copies.push(copy_with_dname(
        &id_of("x.example", "x").to_string(),
        "x.example",
        "d.x.example",
    ));
    let members = [
        ("a", "d.x.example"),
        ("b", "b.d.x.example"),
        ("c", "c.x.example"),
    ];
    let plan = world.plan(&read(&members, ""));
    let expected = words(&[
        ("d.x.example.", "below-dname"),
        ("b.d.x.example.", "below-dname"),
    ]);
    assert_eq!(refused(&plan), expected);
    assert_eq!(added(&plan), ["c.x.example."]);
}

/// Break: count the DNAME owners of the member that a replacement removes.
#[test]
fn a_replacement_reads_no_dname_of_the_member_that_it_replaces() {
    let mut world = World::new(&["."]).member("m.example", "m1");
    world.copies.push(copy_with_dname(
        &id_of("m.example", "m1").to_string(),
        "m.example",
        "m.example",
    ));
    let plan = world.plan(&read(&[("m2", "m.example")], ""));
    assert_eq!(removed(&plan), [id_of("m.example", "m1")]);
    assert_eq!(added(&plan), ["m.example."]);
    // The control: a DNAME of another zone at the same owner still refuses it, before or after
    // the DNAME of the member.
    let other = copy_with_dname("other", "m.example", "m.example");
    world.copies.insert(0, other);
    let plan = world.plan(&read(&[("m2", "m.example")], ""));
    assert_eq!(refused(&plan), words(&[("m.example.", "below-dname")]));
    world.copies.reverse();
    let plan = world.plan(&read(&[("m2", "m.example")], ""));
    assert_eq!(refused(&plan), words(&[("m.example.", "below-dname")]));
}

/// Break: skip the ids of the standing in row 13.
#[test]
fn an_id_that_a_zone_holds_is_refused() {
    let taken = id_of("a.example", "a");
    let world = World::new(&["."]).zone(&taken.to_string(), "elsewhere.example", Role::Zone);
    let plan = world.plan(&read(&[("a", "a.example"), ("b", "b.example")], ""));
    assert_eq!(refused(&plan), words(&[("a.example.", "id-taken")]));
    assert_eq!(
        planned(&plan).refused()[0].reason(),
        &Reason::IdTaken {
            zone: taken.clone()
        }
    );
    assert_eq!(added(&plan), ["b.example."]);
    // A relabel whose new id is taken: refused, and the old member still goes.
    let world = world.member("a.example", "old");
    let plan = world.plan(&read(&[("a", "a.example")], ""));
    assert_eq!(refused(&plan), words(&[("a.example.", "id-taken")]));
    assert_eq!(removed(&plan), [id_of("a.example", "old")]);
}

/// Break: skip the ids of the plan in row 13.
#[test]
fn two_adds_of_one_id_give_one_add_and_one_id_taken() {
    let world = World::new(&["."]);
    let catalog = read(&[("a", "a.example"), ("b", "b.example")], "");
    let one: IdOf = |_, _| ZoneId::new("same").unwrap();
    let plan = world.plan_by(&catalog, one);
    assert_eq!(added(&plan), ["a.example."]);
    assert_eq!(
        planned(&plan).refused()[0].reason(),
        &Reason::IdTaken { zone: id("same") }
    );
    // The control: two ids that differ give two adds.
    assert_eq!(added(&world.plan(&catalog)), ["a.example.", "b.example."]);
}

/// Break: `left` as `free_rows - WITNESS_RESERVE + 1`.
#[test]
fn the_budget_stops_at_the_reserve_and_at_the_window() {
    let catalog = read(&[("a", "a.example"), ("b", "b.example")], "");
    let mut world = World::new(&["."]);
    world.free = WITNESS_RESERVE + 1;
    assert_eq!(
        refused(&world.plan(&catalog)),
        words(&[("b.example.", "witness-budget")])
    );
    world.free = 50_000;
    world.added = NEW_APEXES - 1;
    let plan = world.plan(&catalog);
    assert_eq!(refused(&plan), words(&[("b.example.", "witness-budget")]));
    assert_eq!(planned(&plan).new_names(), 1);
    // The controls: one row more and one name less take both. A name with a row costs nothing.
    world.free = WITNESS_RESERVE + 2;
    world.added = NEW_APEXES - 2;
    assert_eq!(added(&world.plan(&catalog)), ["a.example.", "b.example."]);
    world.free = WITNESS_RESERVE;
    world.rows.insert(key_of(&name("a.example")));
    let plan = world.plan(&catalog);
    assert_eq!(added(&plan), ["a.example."]);
    assert_eq!(planned(&plan).new_names(), 0);
}

/// Break: take the smaller side first and the outstanding rows off it.
#[test]
fn the_outstanding_rows_come_off_the_free_rows_alone() {
    let catalog = read(
        &[("a", "a.example"), ("b", "b.example"), ("c", "c.example")],
        "",
    );
    // One window slot, two free rows past the reserve, and one zone with no row: one add.
    let mut world = World::new(&["."]).zone("loading", "loading.example", Role::Zone);
    world.added = NEW_APEXES - 1;
    world.free = WITNESS_RESERVE + 2 + 1;
    assert_eq!(added(&world.plan(&catalog)), ["a.example."]);
    // A window of 2 under 5 free rows, 3 of them outstanding: the window decides.
    let mut world = World::new(&["."])
        .zone("one", "one.example", Role::Zone)
        .member("two.example", "t")
        .member_in(X, "three.example", "t", &[]);
    world.added = NEW_APEXES - 2;
    world.free = WITNESS_RESERVE + 5 + 3;
    assert_eq!(added(&world.plan(&catalog)), ["a.example.", "b.example."]);
    // The control: a stub and the local root take no row.
    let mut world = World::new(&["."])
        .zone("stub", "stub.example", Role::Stub)
        .zone("root", ".", Role::LocalRoot);
    world.free = WITNESS_RESERVE + 1;
    assert_eq!(added(&world.plan(&catalog)), ["a.example."]);
}

/// Break: leave out the outstanding rows.
#[test]
fn a_member_added_and_not_loaded_holds_its_row() {
    let mut world = World::new(&["."]).member("a.example", "a");
    world.free = WITNESS_RESERVE + 1;
    let catalog = read(&[("a", "a.example"), ("b", "b.example")], "");
    assert_eq!(
        refused(&world.plan(&catalog)),
        words(&[("b.example.", "witness-budget")])
    );
    // The control: one more free row.
    world.free = WITNESS_RESERVE + 2;
    assert_eq!(added(&world.plan(&catalog)), ["b.example."]);
}

/// Break: remove without a check of `member_of`.
#[test]
fn a_member_of_this_catalog_that_it_no_longer_lists_is_removed() {
    let world = World::new(&["."])
        .member("gone.example", "g")
        .member("kept.example", "k")
        .member_in(X, "x.example", "x", &[]);
    let plan = world.plan(&read(&[("k", "kept.example")], ""));
    assert_eq!(removed(&plan), [id_of("gone.example", "g")]);
    assert!(refused(&plan).is_empty() && added(&plan).is_empty());
}

/// Break: skip the removal of rows 1 to 4.
#[test]
fn a_member_that_the_scope_now_refuses_is_removed() {
    let world = World::new(&["example.com"])
        .profiles(&[("off", false)])
        .member("a.example.com", "a")
        .member("b.example.net", "b")
        .member("c.example.com", "c");
    let catalog = read(
        &[
            ("a", "a.example.com"),
            ("b", "b.example.net"),
            ("c", "c.example.com"),
        ],
        "group.c.zones IN TXT \"off\"\n",
    );
    let plan = world.plan(&catalog);
    assert_eq!(
        removed(&plan),
        [id_of("b.example.net", "b"), id_of("c.example.com", "c")]
    );
    let expected = words(&[
        ("b.example.net.", "out-of-scope"),
        ("c.example.com.", "not-taken"),
    ]);
    assert_eq!(refused(&plan), expected);
    // The control: a scope that still covers each member changes nothing.
    let world = World::new(&["."])
        .member("a.example.com", "a")
        .member("b.example.net", "b")
        .member("c.example.com", "c");
    assert!(planned(&world.plan(&catalog)).is_empty());
}

/// A member inside a zone that this build serves stays only where a name of the scope is at or
/// below that zone: a wider name covers it and removes it. Break: skip the half of row 3 for a
/// name at or below a zone that this build serves.
#[test]
fn a_wider_scope_removes_a_member_in_a_zone_that_this_build_serves() {
    let catalog = read(&[("p", "5.10.in-addr.arpa")], "");
    for (scope, stays) in [
        ("5.10.in-addr.arpa", true),
        ("10.in-addr.arpa", true),
        ("in-addr.arpa", false),
        (".", false),
    ] {
        let world = World::new(&[scope]).member("5.10.in-addr.arpa", "p");
        let plan = world.plan(&catalog);
        let gone = [id_of("5.10.in-addr.arpa", "p")];
        assert_eq!(removed(&plan), &gone[usize::from(stays)..], "{scope}");
    }
}

/// The plan refuses a name inside each zone of [`served::apexes`], the list that the API gives, and
/// knows no other such zone. So a client that counts with the list counts as the plan does. Break:
/// leave a name out of the list of the plan, or out of the public one.
#[test]
fn the_plan_reads_the_public_list_of_the_zones_that_this_build_serves() {
    let listed: HashSet<Name<'static>> = served::apexes().into_iter().collect();
    let known: HashSet<Name<'static>> = Index::of(&Standing::default())
        .built_in
        .into_values()
        .collect();
    assert_eq!(known, listed);
    for apex in &listed {
        let inside = format!("x.{apex}");
        let inside = inside.trim_end_matches('.');
        let plan = World::new(&["."]).plan(&read(&[("a", inside)], ""));
        assert!(added(&plan).is_empty(), "{inside}: {plan:?}");
        assert_eq!(refused(&plan).len(), 1, "{inside}");
    }
}

/// Break: run rows 9 to 15 for an add that replaces nothing alone.
#[test]
fn a_relabel_that_is_now_refused_still_removes_the_old_member() {
    let world = World::new(&["."]).member("a.corp.example", "a1");
    let catalog = read(&[("a2", "a.corp.example")], "");
    let primary =
        World::new(&["."])
            .member("a.corp.example", "a1")
            .zone("corp", "corp.example", Role::Zone);
    let plan = primary.plan(&catalog);
    assert_eq!(refused(&plan), words(&[("a.corp.example.", "below-zone")]));
    assert_eq!(removed(&plan), [id_of("a.corp.example", "a1")]);
    // The control: with no primary, a removal and an add.
    let plan = world.plan(&catalog);
    assert_eq!(removed(&plan), [id_of("a.corp.example", "a1")]);
    assert_eq!(added(&plan), ["a.corp.example."]);
    // Two ids, so no reset.
    assert!(planned(&plan).reset().is_empty());
}

/// Break: remove M before the rows of its new form run.
#[test]
fn a_coo_with_a_new_label_that_is_refused_leaves_the_member_in_x() {
    let coo = "coo.a.zones IN PTR catalog.invalid.\n";
    let x = read_at("x.invalid", &[("a", "a.corp.example")], coo);
    let world = World::new(&["."])
        .member_in(X, "a.corp.example", "a", &[])
        .other(Some(x), None);
    let catalog = read(&[("b", "a.corp.example")], "");
    let plan = world.forward("corp.example").plan(&catalog);
    assert_eq!(
        refused(&plan),
        words(&[("a.corp.example.", "below-forward")])
    );
    assert!(removed(&plan).is_empty());
    // The control: with no forward, M is replaced.
    let x = read_at("x.invalid", &[("a", "a.corp.example")], coo);
    let world = World::new(&["."])
        .member_in(X, "a.corp.example", "a", &[])
        .other(Some(x), None);
    let plan = world.plan(&catalog);
    assert_eq!(removed(&plan), [id_of("a.corp.example", "a")]);
    assert_eq!(added(&plan), ["a.corp.example."]);
}

/// Break: treat a member whose id is that of the new label as a replacement.
#[test]
fn a_hand_edit_of_member_label_is_written_back() {
    // The directory took its id from the label `m1`, and an operator wrote `m9` in its file.
    let mut world = World::new(&["."]).member("m.example", "m1");
    world.last_sync = Some(world.digest_of(C));
    if let Role::Member { label: stored, .. } = &mut world.zones[0].role {
        *stored = label("m9");
    }
    let plan = world.plan(&read(&[("m1", "m.example")], ""));
    let CatalogPlan::Held(waits, held) = &plan else {
        panic!("{plan:?} waits");
    };
    assert_eq!(held.reason(), HoldReason::ChangedElsewhere);
    let change = &waits.change()[0];
    assert_eq!(
        (change.id(), change.label()),
        (&id_of("m.example", "m1"), Some(&label("m1")))
    );
    assert!(waits.remove().is_empty() && waits.add().is_empty());
    // The control: a relabel by the catalog is a removal and an add.
    let plan = world.plan(&read(&[("m3", "m.example")], ""));
    assert_eq!(removed(&plan), [id_of("m.example", "m1")]);
    assert_eq!(planned(&plan).add()[0].id(), &id_of("m.example", "m3"));
}

/// Break: write the label back wherever the label of the catalog gives the id.
#[test]
fn a_relabel_between_two_labels_of_one_id_is_no_hand_edit() {
    // Two labels whose ids meet, found by a search with the reference script of the id.
    assert_eq!(id_of("example.com", "x699065"), id("example-com-ojqaajpr"));
    assert_eq!(id_of("example.com", "x903718"), id("example-com-ojqaajpr"));
    let world = World::new(&["."]).member("example.com", "x699065");
    let plan = world.plan(&read(&[("x903718", "example.com")], ""));
    // A reset at the same id: the plan removes it, adds it again, and names it in `reset`.
    assert_eq!(removed(&plan), [id("example-com-ojqaajpr")]);
    assert_eq!(planned(&plan).reset(), [id("example-com-ojqaajpr")]);
    let add = &planned(&plan).add()[0];
    assert_eq!(
        (add.id(), add.label()),
        (&id("example-com-ojqaajpr"), &label("x903718"))
    );
    assert!(planned(&plan).change().is_empty() && planned(&plan).refused().is_empty());
    // The control: a stored label that gives another id is a hand edit, written back.
    let mut world = World::new(&["."]).member("example.com", "x699065");
    if let Role::Member { label: stored, .. } = &mut world.zones[0].role {
        *stored = label("y");
    }
    let plan = world.plan(&read(&[("x903718", "example.com")], ""));
    assert_eq!(planned(&plan).change()[0].label(), Some(&label("x903718")));
    assert!(removed(&plan).is_empty() && planned(&plan).reset().is_empty());
}

/// Break: keep the state of a member that a `coo` brings with the label of this catalog alone.
#[test]
fn a_coo_keeps_the_state_only_where_x_and_this_catalog_agree_on_the_label() {
    // The member was made by X at the label `a`. X now lists it at `b` with a `coo` to this
    // catalog, which lists it at `a`, and this catalog plans first.
    let coo = "coo.b.zones IN PTR catalog.invalid.\n";
    let x = read_at("x.invalid", &[("b", "a.example")], coo);
    let world = World::new(&["."])
        .member_in(X, "a.example", "a", &[])
        .other(Some(x), None);
    let plan = world.plan(&read(&[("a", "a.example")], ""));
    // No state comes over: the member of X goes, and comes again at the same id, as a reset.
    assert!(planned(&plan).change().is_empty(), "{plan:?}");
    assert_eq!(removed(&plan), [id_of("a.example", "a")]);
    assert_eq!(planned(&plan).add()[0].id(), &id_of("a.example", "a"));
    assert_eq!(planned(&plan).reset(), [id_of("a.example", "a")]);
    // The control: all three at `a`, the state comes over.
    let coo = "coo.a.zones IN PTR catalog.invalid.\n";
    let x = read_at("x.invalid", &[("a", "a.example")], coo);
    let world = World::new(&["."])
        .member_in(X, "a.example", "a", &[])
        .other(Some(x), None);
    let plan = world.plan(&read(&[("a", "a.example")], ""));
    assert_eq!(planned(&plan).change()[0].catalog(), Some(&id(C)));
    assert!(removed(&plan).is_empty() && planned(&plan).add().is_empty());
    assert!(planned(&plan).reset().is_empty());
}

/// The plan of `catalog` applied to `world` by the sync: the removals first, then the changes, and
/// the adds as members of `catalog`.
fn apply_as(world: &mut World, plan: &CatalogPlan, catalog: &str) {
    let planned = planned(plan);
    world
        .zones
        .retain(|zone| !planned.remove().contains(&zone.id));
    for change in planned.change() {
        let zone = world.zones.iter_mut().find(|zone| &zone.id == change.id());
        if let Some(InForce {
            role: Role::Member { catalog: of, .. },
            ..
        }) = zone
            && let Some(to) = change.catalog()
        {
            *of = to.clone();
        }
    }
    for add in planned.add() {
        let role = Role::Member {
            catalog: id(catalog),
            label: add.label().clone(),
            groups: add.groups().to_vec(),
        };
        world
            .zones
            .push(InForce::new(add.id().clone(), add.name().clone(), role));
    }
}

/// The world of `world` as X plans it: the scope of X at x.invalid, and the catalog of the tests
/// as the other catalog, read as `read`.
fn as_x(world: &World, read: Catalog) -> World {
    let mut x = World::new(&["."]);
    x.scope = Scope::new(
        id(X),
        name("x.invalid"),
        vec![Name::root()],
        200,
        Vec::new(),
    );
    x.zones = world.zones.clone();
    x.others = vec![(id(C), Some(read), None)];
    x
}

/// Break: refuse an add at the id of the zone that it replaces, so the move never ends, or leave
/// the member of X out of `reset`.
#[test]
fn a_move_by_coo_between_two_labels_of_one_id_ends() {
    // X made example.com at `x699065` and keeps that label, with a `coo` to this catalog, which
    // lists the name at `x903718`. Both labels give one id.
    let x_read = || {
        read_at(
            "x.invalid",
            &[("x699065", "example.com")],
            "coo.x699065.zones IN PTR catalog.invalid.\n",
        )
    };
    let c_read = read(&[("x903718", "example.com")], "");
    let mut world = World::new(&["."])
        .member_in(X, "example.com", "x699065", &[])
        .other(Some(x_read()), None);
    // Each catalog plans in turn, and each plan is applied, until the standing holds still.
    for round in 0..4 {
        let before = world.zones.clone();
        let plan = world.plan(&c_read);
        // The first plan of this catalog moves the member as a reset at its id, and no later one.
        let reset: &[ZoneId] = if round == 0 {
            &[id("example-com-ojqaajpr")][..]
        } else {
            &[]
        };
        assert_eq!(planned(&plan).reset(), reset, "round {round}");
        apply_as(&mut world, &plan, C);
        let mut x = as_x(&world, read(&[("x903718", "example.com")], ""));
        let plan_of_x = x.plan(&x_read());
        apply_as(&mut x, &plan_of_x, X);
        world.zones = x.zones;
        if round > 0 {
            assert_eq!(world.zones, before, "round {round}");
        }
    }
    // The move ended: the member is the one of this catalog, at its label, under the same id.
    assert_eq!(
        world.zones,
        [InForce::new(
            id("example-com-ojqaajpr"),
            name("example.com"),
            Role::Member {
                catalog: id(C),
                label: label("x903718"),
                groups: Vec::new(),
            },
        )]
    );
}

/// Break: test the removals before the members changed elsewhere.
#[test]
fn members_changed_elsewhere_come_before_the_removals() {
    let mut world = in_force(World::new(&["."]), 5);
    world.last_sync = Some(in_force(World::new(&["."]), 6).digest_of(C));
    let plan = world.plan(&many(2, ""));
    let CatalogPlan::Held(_, held) = &plan else {
        panic!("{plan:?} waits");
    };
    assert_eq!(
        (held.reason(), held.removes()),
        (HoldReason::ChangedElsewhere, 3)
    );
    // The control: with the last sync of these members, the same plan waits for its removals.
    world.last_sync = Some(world.digest_of(C));
    let CatalogPlan::Held(_, held) = &world.plan(&many(2, "")) else {
        panic!("waits");
    };
    assert_eq!(held.reason(), HoldReason::Removals);
}

/// The catalog of the tests listing `count` members `n{at}.example` at the labels `n{at}`, with
/// the extra lines.
fn many(count: usize, extra: &str) -> Catalog {
    let names: Vec<(String, String)> = (0..count)
        .map(|at| (format!("n{at}"), format!("n{at}.example")))
        .collect();
    let members: Vec<(&str, &str)> = names
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    read(&members, extra)
}

/// `count` members of the catalog of the tests in force, as [`many`] lists them.
fn in_force(world: World, count: usize) -> World {
    (0..count).fold(world, |world, at| {
        world.member(&format!("n{at}.example"), &format!("n{at}"))
    })
}

fn over(plan: &CatalogPlan) -> Option<(Bound, usize, usize)> {
    match plan {
        CatalogPlan::Over(over) => Some((over.bound(), over.count(), over.limit())),
        CatalogPlan::Ready(_) | CatalogPlan::Held(..) => None,
    }
}

/// Break: count the members of the catalog read in place of those in force.
#[test]
fn a_plan_past_max_members_is_over() {
    let world = in_force(World::new(&["."]).max_members(50), 49);
    assert_eq!(over(&world.plan(&many(50, ""))), None);
    assert_eq!(
        over(&world.plan(&many(51, ""))),
        Some((Bound::MaxMembers, 51, 50))
    );
    // The controls: a removal makes room, and a member that the scope refuses counts for nothing.
    let fewer: Vec<(String, String)> = (1..51)
        .map(|at| (format!("n{at}"), format!("n{at}.example")))
        .collect();
    let members: Vec<(&str, &str)> = fewer
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    assert_eq!(over(&world.plan(&read(&members, ""))), None);
    let refused_five = "a1.zones IN PTR x.localhost.\na2.zones IN PTR y.localhost.\n\
                        a3.zones IN PTR z.localhost.\na4.zones IN PTR v.onion.\na5.zones IN PTR w.onion.\n";
    assert_eq!(over(&world.plan(&many(50, refused_five))), None);
}

/// Break: leave the `coo` changes of row 7 out of the count after.
#[test]
fn a_member_that_a_coo_brings_counts_toward_max_members() {
    let coo = "coo.c.zones IN PTR catalog.invalid.\n";
    let mut world = in_force(World::new(&["."]).max_members(50), 49)
        .member_in(X, "c.example", "c", &[])
        .other(Some(read_at("x.invalid", &[("c", "c.example")], coo)), None);
    let mut catalog_text: Vec<(String, String)> = (0..49)
        .map(|at| (format!("n{at}"), format!("n{at}.example")))
        .collect();
    catalog_text.push((String::from("c"), String::from("c.example")));
    let members: Vec<(&str, &str)> = catalog_text
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    assert_eq!(over(&world.plan(&read(&members, ""))), None);
    catalog_text.push((String::from("d"), String::from("d.example")));
    let members: Vec<(&str, &str)> = catalog_text
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    assert_eq!(
        over(&world.plan(&read(&members, ""))),
        Some((Bound::MaxMembers, 51, 50))
    );
    world.scope.max_members = 51;
    assert_eq!(over(&world.plan(&read(&members, ""))), None);
}

/// Break: `Over` where the count after passes the bound alone.
#[test]
fn a_bound_under_the_members_in_force_lets_a_plan_shrink() {
    let world = in_force(World::new(&["."]).max_members(3), 5);
    // 5 in force under a bound of 3, a plan that removes 1: it applies.
    assert_eq!(over(&world.plan(&many(4, ""))), None);
    // 1 removal and 1 add keep 5: it applies.
    let members = [
        ("n0", "n0.example"),
        ("n1", "n1.example"),
        ("n2", "n2.example"),
        ("n3", "n3.example"),
        ("z", "z.example"),
    ];
    assert_eq!(over(&world.plan(&read(&members, ""))), None);
    // The control: 1 add and no removal grows past the bound.
    assert_eq!(
        over(&world.plan(&many(6, ""))),
        Some((Bound::MaxMembers, 6, 3))
    );
}

/// Break: count the stubs toward `MAX_ZONES`.
#[test]
fn a_plan_past_max_zones_is_over() {
    let zones = (0..MAX_ZONES - 1).fold(World::new(&["."]), |world, at| {
        world.zone(&format!("z{at}"), &format!("z{at}.zone"), Role::Zone)
    });
    assert_eq!(over(&zones.plan(&many(1, ""))), None);
    assert_eq!(
        over(&zones.plan(&many(2, ""))),
        Some((Bound::MaxZones, MAX_ZONES + 1, MAX_ZONES))
    );
    // The control: stubs count for nothing.
    let stubs = (0..5).fold(zones, |world, at| {
        world.zone(&format!("s{at}"), &format!("s{at}.stub"), Role::Stub)
    });
    assert_eq!(over(&stubs.plan(&many(1, ""))), None);
}

/// Break: `>=` half in place of `>` half.
#[test]
fn a_plan_that_removes_most_members_waits() {
    let world = in_force(World::new(&["."]), 5);
    let mut members: Vec<(String, String)> = (3..5)
        .map(|at| (format!("n{at}"), format!("n{at}.example")))
        .collect();
    members.push((String::from("new"), String::from("new.example")));
    let listed: Vec<(&str, &str)> = members
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let plan = world.plan(&read(&listed, ""));
    let CatalogPlan::Held(waits, held) = &plan else {
        panic!("{plan:?} waits");
    };
    assert_eq!(held.reason(), HoldReason::Removals);
    assert_eq!(
        (held.removes(), held.adds(), held.members(), held.serial()),
        (3, 1, 5, Serial::new(7))
    );
    assert_eq!(held.digest(), waits.digest());
    assert_eq!(waits.add()[0].name(), &name("new.example"));
    // The controls: 2 of 3 and 3 of 6 apply.
    let plan = in_force(World::new(&["."]), 3).plan(&many(1, ""));
    assert!(matches!(plan, CatalogPlan::Ready(_)), "{plan:?}");
    let plan = in_force(World::new(&["."]), 6).plan(&read(
        &[
            ("n3", "n3.example"),
            ("n4", "n4.example"),
            ("n5", "n5.example"),
        ],
        "",
    ));
    assert!(matches!(plan, CatalogPlan::Ready(_)), "{plan:?}");
}

/// Break: count the removals of rows 1 to 4 apart from the others.
#[test]
fn a_scope_that_drops_most_members_waits() {
    let world = in_force(World::new(&["n3.example", "n4.example"]), 5);
    let plan = world.plan(&many(5, ""));
    let CatalogPlan::Held(_, held) = &plan else {
        panic!("{plan:?} waits");
    };
    assert_eq!((held.reason(), held.removes()), (HoldReason::Removals, 3));
    // The control: 2 of 5 out of the scope apply, with 2 removals.
    let world = in_force(World::new(&["n2.example", "n3.example", "n4.example"]), 5);
    let plan = world.plan(&many(5, ""));
    assert!(matches!(plan, CatalogPlan::Ready(_)), "{plan:?}");
    assert_eq!(removed(&plan).len(), 2);
}

/// Break: skip the check for an empty plan.
#[test]
fn members_changed_elsewhere_make_a_plan_wait() {
    let mut world = in_force(World::new(&["."]), 2);
    world.last_sync = Some(in_force(World::new(&["."]), 3).digest_of(C));
    let plan = world.plan(&many(3, ""));
    let CatalogPlan::Held(_, held) = &plan else {
        panic!("{plan:?} waits");
    };
    assert_eq!(held.reason(), HoldReason::ChangedElsewhere);
    // The controls: the same digest and no digest apply. An empty plan applies whatever.
    world.last_sync = Some(world.digest_of(C));
    assert!(matches!(world.plan(&many(3, "")), CatalogPlan::Ready(_)));
    world.last_sync = None;
    assert!(matches!(world.plan(&many(3, "")), CatalogPlan::Ready(_)));
    world.last_sync = Some(in_force(World::new(&["."]), 3).digest_of(C));
    let plan = world.plan(&many(2, ""));
    assert!(
        matches!(&plan, CatalogPlan::Ready(planned) if planned.is_empty()),
        "{plan:?}"
    );
}

/// Break: keep the case of the name of the copy in `NewMember`.
#[test]
fn the_digest_of_a_plan_reads_neither_the_case_nor_the_order_of_the_copy() {
    let world = World::new(&["."]).member("gone.example", "g");
    let lower = read(&[("a", "a.example"), ("b", "b.example")], "");
    let upper = read_at(
        "CATALOG.INVALID",
        &[("B", "B.EXAMPLE"), ("A", "A.Example")],
        "",
    );
    let digest = *planned(&world.plan(&lower)).digest();
    assert_eq!(*planned(&world.plan(&upper)).digest(), digest);
    assert_eq!(
        planned(&world.plan(&upper)).add()[1].name().to_string(),
        "b.example."
    );
    // The control: one add more is another plan.
    let more = read(
        &[("a", "a.example"), ("b", "b.example"), ("c", "c.example")],
        "",
    );
    assert_ne!(*planned(&world.plan(&more)).digest(), digest);
}

/// Break: give an `after` for X with no compare of its last sync.
#[test]
fn a_move_from_x_gives_its_after_only_where_x_is_as_its_last_sync_wrote() {
    let coo = "coo.a.zones IN PTR catalog.invalid.\n";
    let synced = World::new(&["."])
        .member_in(X, "a.example", "a", &[])
        .member_in(X, "b.example", "b", &[]);
    let last_sync = synced.digest_of(X);
    let x_read = read_at("x.invalid", &[("a", "a.example"), ("b", "b.example")], coo);
    let x_after = read_at("x.invalid", &[("b", "b.example")], "");
    // The plan of X after the move, with its last sync.
    let plan_of_x = |world: &World, last_sync: Option<MembersDigest>| {
        let mut x = World::new(&["."]);
        x.scope = Scope::new(id(X), name("x.invalid"), vec![name(".")], 200, Vec::new());
        x.zones.clone_from(&world.zones);
        x.last_sync = last_sync;
        x.plan(&x_after)
    };
    // With no hand edit, an `after` for X, and X then plans nothing.
    let world = synced.other(Some(x_read.clone()), Some(last_sync));
    let plan = world.plan(&read(&[("a", "a.example")], ""));
    let after = planned(&plan).after();
    assert_eq!(after.len(), 2, "{after:?}");
    let mut moved = world.member_in(C, "a.example", "a", &[]);
    moved.zones.remove(0);
    let next = plan_of_x(&moved, Some(after[1].1));
    assert!(
        matches!(&next, CatalogPlan::Ready(planned) if planned.is_empty()),
        "{next:?}"
    );
    assert_eq!(after[0].1, moved.digest_of(C));
    // A hand deletion of b from X first: no `after` for X, and X waits.
    let world = World::new(&["."])
        .member_in(X, "a.example", "a", &[])
        .other(Some(x_read), Some(last_sync));
    let plan = world.plan(&read(&[("a", "a.example")], ""));
    assert_eq!(planned(&plan).after().len(), 1);
    let mut moved = world.member_in(C, "a.example", "a", &[]);
    moved.zones.remove(0);
    let next = plan_of_x(&moved, Some(last_sync));
    let CatalogPlan::Held(_, held) = &next else {
        panic!("{next:?} waits");
    };
    assert_eq!(held.reason(), HoldReason::ChangedElsewhere);
}

/// Break: give two reasons one word.
#[test]
fn each_reason_has_its_word() {
    let reasons = [
        (Reason::Reserved, "reserved"),
        (Reason::OutOfScope, "out-of-scope"),
        (
            Reason::NotTaken {
                profile: group("g"),
            },
            "not-taken",
        ),
        (Reason::Clash { zone: id("z") }, "clash"),
        (Reason::BelowZone { zone: id("z") }, "below-zone"),
        (Reason::BelowForward { suffix: name("f") }, "below-forward"),
        (Reason::AboveForward { suffix: name("f") }, "above-forward"),
        (Reason::AboveStub { zone: id("z") }, "above-stub"),
        (Reason::BelowDname { owner: name("d") }, "below-dname"),
        (Reason::IdTaken { zone: id("z") }, "id-taken"),
        (Reason::WitnessBudget, "witness-budget"),
    ];
    for (reason, word) in reasons {
        assert_eq!(reason.word(), word);
    }
    assert_eq!(HoldReason::Removals.word(), "removals");
    assert_eq!(HoldReason::ChangedElsewhere.word(), "changed-elsewhere");
}

/// The listing of `m.example` at the label `m` by the catalog `catalog` of [`CATALOGS`], with a
/// `coo` to the catalog `to` where it is `Some`.
fn listing_of_m(catalog: &str, to: Option<&str>) -> (&'static str, Catalog) {
    let apex = apex_of(catalog);
    let coo = to.map_or_else(String::new, |to| {
        format!("coo.m.zones IN PTR {}.\n", apex_of(to))
    });
    let at = CATALOGS.iter().find(|(id, _)| *id == catalog).unwrap().0;
    (at, read_at(apex, &[("m", "m.example")], &coo))
}

/// A catalog of [`CATALOGS`] that lists `m.example`, and the catalog that its `coo` names.
type Coo<'a> = (&'a str, Option<&'a str>);

/// What the plan of a catalog does with `m.example`: `moving` to its target, `silent`, a
/// refusal by its word, or `moves` where it takes the member.
fn outcome(plan: &CatalogPlan) -> String {
    let planned = planned(plan);
    if !planned.change().is_empty() || !planned.add().is_empty() {
        return String::from("moves");
    }
    assert!(planned.remove().is_empty(), "{plan:?}");
    if let Some(moving) = planned.moving().first() {
        return format!("moving to {}", moving.to());
    }
    match planned.refused().first() {
        Some(refused) => String::from(refused.reason().word()),
        None => String::from("silent"),
    }
}

/// The loop guard of row 7 and the silence after a move, in a loop of two, a ring of three and a
/// chain, with `m.example` a member of X: no plan takes the member. In the loop, the catalog of
/// the tests is silent, because its own `coo` names X, which holds the member. In the ring, it
/// clashes, because its `coo` names Z, and Z is silent. The control: with no `coo` of its own,
/// the catalog of the tests takes the member, and X is then silent. Break: leave the loop guard out
/// of row 7.
#[test]
fn a_ring_of_coo_moves_nothing() {
    let world = catalogs_world().member_in(X, "m.example", "m", &[]);
    let cases: [(&[Coo<'_>], [&str; 3]); 4] = [
        (
            &[(X, Some(C)), (C, Some(X))],
            ["silent", "moving to catalog.invalid.", ""],
        ),
        (
            &[(X, Some(C)), (C, Some(Z)), (Z, Some(X))],
            ["clash", "moving to catalog.invalid.", "silent"],
        ),
        (
            &[(X, Some(C)), (C, Some(Z)), (Z, None)],
            ["clash", "moving to catalog.invalid.", "clash"],
        ),
        (
            &[(X, Some(C)), (C, None)],
            ["moves", "moving to catalog.invalid.", ""],
        ),
    ];
    for (coos, expected) in cases {
        let reads: Vec<_> = coos
            .iter()
            .map(|(catalog, to)| listing_of_m(catalog, *to))
            .collect();
        for ((catalog, _), want) in CATALOGS.iter().zip(expected) {
            if want.is_empty() {
                continue;
            }
            let plan = plan_in(&world, catalog, &reads, &[]);
            assert_eq!(outcome(&plan), want, "{catalog} in {coos:?}: {plan:?}");
        }
    }
    // After the move of the control, X still lists the member with its `coo`, and is silent.
    let moved = catalogs_world().member_in(C, "m.example", "m", &[]);
    let reads = [listing_of_m(X, Some(C)), listing_of_m(C, None)];
    let plan = plan_in(&moved, X, &reads, &[]);
    assert_eq!(outcome(&plan), "silent", "{plan:?}");
    assert!(planned(&plan).moving().is_empty());
}

/// A name that this catalog lists with a `coo` to the catalog that holds it is silent. The
/// controls each clash: a `coo` to a catalog that does not hold it, no `coo`, and a primary at
/// the name. Break: compare the target of the `coo` with the apex of this catalog, not with that
/// of the catalog that holds the member.
#[test]
fn a_member_that_moved_to_the_target_of_the_coo_is_silent() {
    let world = catalogs_world().member_in(X, "m.example", "m", &[]);
    let x_plain = listing_of_m(X, None);
    let silent = [x_plain.clone(), listing_of_m(C, Some(X))];
    let plan = plan_in(&world, C, &silent, &[]);
    assert_eq!(outcome(&plan), "silent", "{plan:?}");
    assert!(planned(&plan).moving().is_empty() && planned(&plan).is_empty());
    let in_x = || catalogs_world().member_in(X, "m.example", "m", &[]);
    for (world, to) in [
        (in_x(), Some(Z)),
        (in_x(), None),
        (
            catalogs_world().zone("primary", "m.example", Role::Zone),
            Some(X),
        ),
    ] {
        let reads = [x_plain.clone(), listing_of_m(C, to)];
        let plan = plan_in(&world, C, &reads, &[]);
        assert_eq!(outcome(&plan), "clash", "{to:?}: {plan:?}");
    }
}

/// Each member that this catalog keeps or adds with a `coo` is moving: an add of row 15, a
/// replacement of row 6 and a hand edit of `member_label`. A refused add with a `coo` is not.
/// Breaks: no `moving` in the branch of the hand edit, and no `moving` after an add.
#[test]
fn each_member_kept_or_added_with_a_coo_is_moving() {
    let coo = |octets: &str| format!("coo.{octets}.zones IN PTR other.invalid.\n");
    let moving = |plan: &CatalogPlan| -> Vec<(ZoneId, Name<'static>, Name<'static>)> {
        planned(plan)
            .moving()
            .iter()
            .map(|moving| {
                (
                    moving.id().clone(),
                    moving.name().clone(),
                    moving.to().clone(),
                )
            })
            .collect()
    };
    let to = name("other.invalid");
    // An add of row 15, its name in lower case.
    let plan = World::new(&["."]).plan(&read(&[("n", "N.example")], &coo("n")));
    assert_eq!(added(&plan), ["n.example."]);
    assert_eq!(
        moving(&plan),
        [(id_of("n.example", "n"), name("n.example"), to.clone())]
    );
    // A replacement of row 6.
    let world = World::new(&["."]).member("r.example", "r1");
    let plan = world.plan(&read(&[("r2", "r.example")], &coo("r2")));
    assert_eq!(removed(&plan), [id_of("r.example", "r1")]);
    assert_eq!(
        moving(&plan),
        [(id_of("r.example", "r2"), name("r.example"), to.clone())]
    );
    // A hand edit of `member_label`, written back.
    let mut world = World::new(&["."]).member("example.com", "x699065");
    if let Role::Member { label: stored, .. } = &mut world.zones[0].role {
        *stored = label("y");
    }
    let plan = world.plan(&read(&[("x903718", "example.com")], &coo("x903718")));
    assert_eq!(planned(&plan).change()[0].label(), Some(&label("x903718")));
    assert_eq!(
        moving(&plan),
        [(id("example-com-ojqaajpr"), name("example.com"), to.clone())]
    );
    // A refused add.
    let world = World::new(&["."]).zone("primary", "p.example", Role::Zone);
    let plan = world.plan(&read(&[("a", "a.p.example")], &coo("a")));
    assert_eq!(refused(&plan), words(&[("a.p.example.", "below-zone")]));
    assert!(moving(&plan).is_empty());
}

/// `arrived` names each move of row 7: with the label kept, as a replacement, and as a reset at
/// one id. A refused replacement gives none. The digest of the plan is that of its adds, removals
/// and changes alone. Break: give a replacement `kept`.
#[test]
fn arrived_names_each_move_of_row_7() {
    let arrived = |plan: &CatalogPlan| -> Vec<(Name<'static>, ZoneId, ZoneId, ZoneId, bool)> {
        planned(plan)
            .arrived()
            .iter()
            .map(|arrived| {
                (
                    arrived.name().clone(),
                    arrived.from().clone(),
                    arrived.was().clone(),
                    arrived.id().clone(),
                    arrived.kept(),
                )
            })
            .collect()
    };
    let digest_of_parts = |plan: &CatalogPlan| {
        let planned = planned(plan);
        PlanDigest::of(
            &id(C),
            planned
                .add()
                .iter()
                .map(|add| Listed::new(add.id(), add.name(), add.label(), add.groups())),
            planned.remove(),
            planned.change().iter().map(|change| {
                Changed::new(
                    change.id(),
                    change.catalog(),
                    change.label(),
                    change.groups(),
                )
            }),
        )
    };
    let x_of = |octets: &str, zone: &str| {
        read_at(
            "x.invalid",
            &[(octets, zone)],
            &format!("coo.{octets}.zones IN PTR catalog.invalid.\n"),
        )
    };
    let world = World::new(&["."])
        .member_in(X, "a.example", "a", &[])
        .other(Some(x_of("a", "a.example")), None);
    let kept = world.plan(&read(&[("a", "a.example")], ""));
    let old = id_of("a.example", "a");
    assert_eq!(
        arrived(&kept),
        [(name("a.example"), id(X), old.clone(), old.clone(), true)]
    );
    assert_eq!(*planned(&kept).digest(), digest_of_parts(&kept));
    let replaced = world.plan(&read(&[("b", "a.example")], ""));
    assert_eq!(
        arrived(&replaced),
        [(
            name("a.example"),
            id(X),
            old,
            id_of("a.example", "b"),
            false
        )]
    );
    assert_eq!(*planned(&replaced).digest(), digest_of_parts(&replaced));
    // Two labels of one id: a reset.
    let world = World::new(&["."])
        .member_in(X, "example.com", "x699065", &[])
        .other(Some(x_of("x699065", "example.com")), None);
    let reset = world.plan(&read(&[("x903718", "example.com")], ""));
    let one = id("example-com-ojqaajpr");
    assert_eq!(
        arrived(&reset),
        [(name("example.com"), id(X), one.clone(), one, false)]
    );
    // A refused replacement.
    let world = World::new(&["."])
        .member_in(X, "a.corp.example", "a", &[])
        .other(Some(x_of("a", "a.corp.example")), None)
        .forward("corp.example");
    let refused_plan = world.plan(&read(&[("b", "a.corp.example")], ""));
    assert!(arrived(&refused_plan).is_empty(), "{refused_plan:?}");
}
