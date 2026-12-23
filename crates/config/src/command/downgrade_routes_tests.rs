//! The routes of a secondary catalog zone in the gate of a weaker channel: the channel that a
//! member of each set of groups gets from the tables. Each weaker change of a route needs a strong
//! tag, a catalog with no member and one that is off included, and each case stands beside its
//! control.

use std::path::PathBuf;
use tadoru_core::UnixSeconds;

use super::*;
use crate::command::tests::{against, command, manager};
use crate::command::{Against, CommandError, Payload};

const META: &str = "zones/catalog/zone.toml";

/// A pin of the tests, quoted for TOML.
fn pin(fill: u8) -> String {
    format!("\"{}\"", dns_proto::KeyPin::new([fill; 32]))
}

/// A pinned TLS list of the address ending in `at`, with the pin of `fill`.
fn pinned(at: u8, fill: u8) -> String {
    format!(
        "primaries = [\"tls://192.0.2.{at}\"]\nprimary_pins = [{}]\n",
        pin(fill)
    )
}

/// A TLS list of the address ending in `at` that the chain checks.
fn chained(at: u8) -> String {
    format!("primaries = [\"tls://ns{at}.partner.example (192.0.2.{at})\"]\n")
}

/// A catalog with no member whose `[member]` writes `member`, then the profiles `profiles`, each
/// a name, a `take`, and the lines of its list.
fn catalog(head: &str, member: &str, profiles: &[(&str, bool, String)]) -> String {
    let mut text = format!(
        "{head}name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n[member]\n{member}"
    );
    for (name, take, lines) in profiles {
        text.push_str(&format!(
            "[[group]]\nname = {name:?}\ntake = {take}\n{lines}"
        ));
    }
    text
}

/// A manager whose running revision holds `meta` as the catalog, with `more` beside it, and that
/// revision.
fn running(meta: &str, more: &[(&str, String)]) -> (tempfile::TempDir, ConfigManager, u64) {
    let (dir, manager) = manager();
    let mut payloads = vec![Payload::CreateFile {
        path: PathBuf::from(META),
        content: meta.to_owned(),
    }];
    for (path, content) in more {
        payloads.push(Payload::CreateFile {
            path: PathBuf::from(path),
            content: content.clone(),
        });
    }
    let applied = manager
        .submit(
            command("make", Payload::Batch(payloads)),
            UnixSeconds::new(100),
        )
        .unwrap();
    (dir, manager, applied.revision.value())
}

/// The whole catalog replaced by `meta`, as a change of the API, with `revision` as its tag.
fn replaced(name: &str, meta: &str, revision: Option<Against>) -> Command {
    let mut change = command(
        name,
        Payload::Set {
            path: PathBuf::from(META),
            setting: String::from("group"),
            value: String::from("[]"),
        },
    );
    // A batch of the two tables, which a `PATCH` of `member` and `group` sends: each table whole,
    // with the protected keys that it leaves out named as taken out, as a `null` of the API names
    // them.
    let raw: toml::Table = toml::from_str(meta).unwrap();
    let with_taken_out = |table: &toml::Value| {
        let mut table = table.as_table().cloned().unwrap_or_default();
        let out: Vec<toml::Value> = settings::PROTECTED
            .iter()
            .filter(|key| !table.contains_key(**key))
            .map(|key| toml::Value::String((*key).to_owned()))
            .collect();
        table.insert(settings::TAKEN_OUT.to_owned(), toml::Value::Array(out));
        toml::Value::Table(table)
    };
    let inline = |value: &toml::Value| value.to_string();
    let mut payloads = Vec::new();
    if let Some(member) = raw.get("member") {
        payloads.push(Payload::Set {
            path: PathBuf::from(META),
            setting: String::from("member"),
            value: inline(&with_taken_out(member)),
        });
    }
    let groups = raw.get("group").map_or_else(
        || String::from("[]"),
        |groups| {
            let list: Vec<toml::Value> = groups
                .as_array()
                .map(|list| list.iter().map(with_taken_out).collect())
                .unwrap_or_default();
            inline(&toml::Value::Array(list))
        },
    );
    payloads.push(Payload::Set {
        path: PathBuf::from(META),
        setting: String::from("group"),
        value: groups,
    });
    change.payload = Payload::Batch(payloads);
    change.revision = revision;
    change
}

/// The outcome of `after`, a new text of the catalog, against the running `before`, with no tag:
/// the words of the gate where it refuses, and `None` where it takes the change. Then the same
/// change with the current tag is taken.
fn judged(before: &str, after: &str) -> Option<String> {
    let (_dir, manager, revision) = running(before, &[]);
    let outcome = manager.submit(replaced("bare", after, None), UnixSeconds::new(200));
    let words = match outcome {
        Err(CommandError::Downgrade { what }) => Some(what),
        Err(other) => panic!("{after}: {other}"),
        Ok(_) => None,
    };
    if words.is_some() {
        let tagged = replaced("tagged", after, Some(against(&manager, revision)));
        manager
            .submit(tagged, UnixSeconds::new(300))
            .unwrap_or_else(|error| panic!("{after}: {error}"));
    }
    words
}

/// An empty catalog with a pinned `[member]`: a change that makes `[member]` take the chain
/// is weaker, for the members of no profile, also where a profile with `take = false` checks its
/// list by the chain. The same change on a catalog that is off is weaker too. The control: other
/// pins in `[member]`. Breaks: the gate on zones alone; the routes of a catalog that is off
/// skipped.
#[test]
fn a_pin_removal_of_member_is_weaker_on_an_empty_catalog() {
    let skipped = [("other", false, chained(80))];
    for head in ["", "enabled = false\n"] {
        let before = catalog(head, &pinned(70, 1), &skipped);
        let after = catalog(head, &chained(70), &skipped);
        let words = judged(&before, &after).expect("weaker");
        assert!(
            words.contains(
                "the members of no profile of the secondary catalog zone catalog from \
                            TLS or QUIC checked by pins to TLS or QUIC checked by the chain"
            ),
            "{words}"
        );
        assert_eq!(
            judged(&before, &catalog(head, &pinned(70, 2), &skipped)),
            None
        );
    }
}

/// A pinned profile that goes, that takes another name, or that drops its list for an
/// unpinned `[member]`, is weaker for the members of its group. A change of a profile with
/// `take = false`, which makes no member, needs no tag. Breaks: a removed profile left out; a
/// route of `take = false` compared.
#[test]
fn a_pinned_profile_that_goes_is_weaker() {
    let member = chained(70);
    let before = catalog("", &member, &[("fast", true, pinned(71, 1))]);
    for after in [
        catalog("", &member, &[]),
        catalog("", &member, &[("quick", true, pinned(71, 1))]),
        catalog("", &member, &[("fast", true, String::new())]),
    ] {
        let words = judged(&before, &after).expect("weaker");
        assert!(
            words.contains("the members of the group \"fast\""),
            "{words}"
        );
    }
    let skipped = catalog("", &member, &[("slow", false, pinned(71, 1))]);
    let changed = catalog("", &member, &[("slow", false, chained(72))]);
    assert_eq!(judged(&skipped, &changed), None);
}

/// A member with two groups takes the first profile of the file. A reorder that puts a
/// profile of the chain before a pinned one, and a new profile of the chain inserted before a
/// pinned one, are weaker for the members of both groups, though each profile keeps its own
/// strength. The control: the new profile after the pinned one. A new profile of the chain beside a
/// pinned `[member]` is weaker for its own group. Break: the gate on single names alone.
#[test]
fn a_reorder_or_an_insertion_before_a_pinned_profile_is_weaker() {
    let member = pinned(70, 9);
    let a = ("a", true, pinned(71, 1));
    let b = ("b", true, chained(72));
    let before = catalog("", &member, &[a.clone(), b.clone()]);
    let words = judged(&before, &catalog("", &member, &[b.clone(), a.clone()])).expect("weaker");
    assert!(words.contains("the members of the groups"), "{words}");
    // With `[member]` of the chain, a new profile of the chain changes nothing for its own group.
    let member = chained(70);
    let alone = catalog("", &member, std::slice::from_ref(&a));
    let c = ("c", true, chained(73));
    let words = judged(&alone, &catalog("", &member, &[c.clone(), a.clone()])).expect("weaker");
    assert!(
        words.contains("the members of the groups \"a\" and \"c\""),
        "{words}"
    );
    assert_eq!(judged(&alone, &catalog("", &member, &[a, c])), None);
    // A new profile of the chain is weaker for its own group where `[member]` is pinned.
    let pinned_member = catalog("", &pinned(70, 9), &[]);
    let words = judged(
        &pinned_member,
        &catalog("", &pinned(70, 9), &[("d", true, chained(74))]),
    )
    .expect("weaker");
    assert!(words.contains("the members of the group \"d\""), "{words}");
}

/// A set of groups whose first profile runs with `take = false` makes no member, so a reorder
/// that gives it a profile of the chain needs no tag. A member that the catalog holds keeps the
/// settings of its first profile until a sync removes it, so a profile that turns to
/// `take = false` with a list of the chain takes the member to the chain: the gate refuses it as a
/// weaker zone. Break: the member compared as a route alone.
#[test]
fn take_false_makes_no_route_and_a_held_member_is_a_zone() {
    let member = pinned(70, 9);
    let off = ("off", false, chained(72));
    let fast = ("fast", true, pinned(71, 1));
    let before = catalog("", &member, &[off.clone(), fast.clone()]);
    let open = ("off", true, chained(72));
    // The pair {off, fast} ran with `take = false` first, and the single name "off" too.
    let words = judged(&before, &catalog("", &member, &[open, fast.clone()]));
    assert_eq!(words, None, "a route that made no member before");

    let shop = String::from(
        "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
         member_label = \"xcagvnti\"\nmember_groups = [\"fast\"]\n",
    );
    let before = catalog("", &member, &[fast]);
    let (_dir, manager, revision) = running(&before, &[("zones/shop/zone.toml", shop)]);
    let after = catalog("", &member, &[("fast", false, chained(71))]);
    let outcome = manager.submit(replaced("held", &after, None), UnixSeconds::new(200));
    let Err(CommandError::Downgrade { what }) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(
        what.contains("zone shop from TLS or QUIC checked by pins"),
        "{what}"
    );
    let tagged = replaced("tagged", &after, Some(against(&manager, revision)));
    manager.submit(tagged, UnixSeconds::new(300)).unwrap();
}

/// A member whose table moves from pins to the chain is a weaker zone. The running
/// side read from the recorded files and the side of the live snapshot give the same strengths, the
/// routes included. Break: the routes of the snapshot left out.
#[test]
fn the_routes_read_alike_from_the_files_and_the_snapshot() {
    let shop = String::from(
        "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
         member_label = \"xcagvnti\"\n",
    );
    let before = catalog("", &pinned(70, 1), &[("fast", true, pinned(71, 2))]);
    let (_dir, manager, revision) = running(&before, &[("zones/shop/zone.toml", shop.clone())]);
    let from_files = manager.running_strengths(revision).expect("the files read");
    assert!(
        from_files
            .zones
            .contains_key(&zone::ZoneId::new("shop").unwrap())
    );
    assert_eq!(from_files.routes.len(), 1);
    let files = manager
        .generations
        .files(tadoru_core::Revision::new(revision))
        .unwrap();
    let parts_files = strengths_of(&manager.roots.config.path, &files).unwrap();
    assert_eq!(from_files, parts_files);
    let snapshot = manager
        .snapshot_of(tadoru_core::Revision::new(revision))
        .unwrap();
    let from_snapshot = strengths_in(
        &snapshot.encrypted_secondaries,
        &snapshot.secondary_catalogs,
    );
    assert_eq!(from_files, from_snapshot);
    let after = catalog("", &chained(70), &[("fast", true, pinned(71, 2))]);
    let outcome = manager.submit(replaced("chain", &after, None), UnixSeconds::new(200));
    let Err(CommandError::Downgrade { what }) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(what.contains("zone shop"), "{what}");
}
