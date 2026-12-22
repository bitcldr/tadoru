//! The places of a revision that name a TSIG key, read from the snapshot in force and from the
//! files of the active generation.

use std::path::PathBuf;
use std::sync::Arc;
use tadoru_core::UnixSeconds;

use dns_proto::Name;

use super::tests::{command, manager};
use crate::Payload;
use crate::tsig_uses::{KeyRole, KeyUse, KeyUses};
use settings::Live;

/// A file of `path` with `content`, created.
fn created(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: PathBuf::from(path),
        content: content.to_owned(),
    }
}

/// The records of a zone at `apex`.
fn records() -> String {
    String::from(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
}

fn named(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn at(zone: Option<&str>, setting: &str) -> KeyUse {
    KeyUse {
        zone: zone.map(|id| zone::ZoneId::new(id).unwrap()),
        setting: setting.to_owned(),
    }
}

/// One revision names a key in `server.toml` and in two zones, one of them turned off, and in a
/// rule of each place but the first. The snapshot in force and the files of its generation give the
/// same places, in the order of the files, each name in any case. Break: the read of the
/// generation that skips `server.toml`, or the zones read in another order.
#[test]
fn the_snapshot_and_the_generation_give_the_same_places() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let batch = Payload::Batch(vec![
        created(
            "zones/zeta/zone.toml",
            "name = \"zeta.test\"\n\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n\n\
             [[transfer.allow]]\nkey = [\"XFR.example.\", \"other.example\"]\n",
        ),
        created("zones/zeta/records.zone", &records()),
        created(
            "zones/alpha/zone.toml",
            "name = \"alpha.test\"\nenabled = false\n\n[[transfer.allow]]\nkey = [\"xfr.example\"]\n",
        ),
        created("zones/alpha/records.zone", &records()),
        created("zones/plain/zone.toml", "name = \"plain.test\"\n"),
        created("zones/plain/records.zone", &records()),
        super::tests::replace(
            "server.toml",
            "[[zones.transfer.allow]]\nfrom = [\"192.0.2.1\"]\n\n\
             [[zones.transfer.allow]]\nfrom = [\"192.0.2.2\"]\nkey = [\"xfr.example\"]\n",
        ),
    ]);
    let applied = manager
        .submit(command("uses", batch), UnixSeconds::new(100))
        .unwrap();
    let of_snapshot = KeyUses::of(&live.snapshot());
    let of_files = KeyUses::of_generation(&manager, applied.revision).unwrap();
    assert_eq!(of_snapshot, of_files);
    assert_eq!(
        of_files.of_key(&named("Xfr.Example")),
        [
            at(None, "zones.transfer.allow[1].key"),
            at(Some("alpha"), "transfer.allow[0].key"),
            at(Some("zeta"), "transfer.allow[1].key"),
        ]
    );
    assert_eq!(
        of_files.of_key(&named("other.example")),
        [at(Some("zeta"), "transfer.allow[1].key")]
    );
    assert!(of_files.of_key(&named("none.example")).is_empty());
}

/// A `zone.toml` of the generation whose `[transfer]` does not read is an error, never no use.
/// Break: a file that does not read taken for one with no rule.
#[test]
fn a_generation_whose_rules_do_not_read_is_an_error() {
    let (_dir, manager) = manager();
    let applied = manager
        .submit(
            command(
                "server",
                super::tests::replace("server.toml", "max_retries = 3\n"),
            ),
            UnixSeconds::new(100),
        )
        .unwrap();
    // The generation as its record names it reads. The same rules through the reader, written
    // wrong, refuse.
    assert!(KeyUses::of_generation(&manager, applied.revision).is_ok());
    let table: toml::Table = toml::from_str("[transfer]\nallow = [{ key = [] }]\n").unwrap();
    let read = super::super::tsig_uses::testing::rules_for_tests(table.get("transfer"));
    assert!(read.is_err(), "{read:?}");
}

/// The readers of the uses give fixed words for a value of a setting of transfers over TLS, and
/// repeat no part of it: a `[transfer]` table of the wrong shape, and a `member` or a `group` with
/// a rule whose `client_certificate` is a string. Control: a `member` with no such setting keeps
/// the words of the parser. Break: no fixed words in `rules_in`, or in `profiles_in`.
#[test]
fn the_readers_of_the_uses_give_fixed_words_for_xot() {
    const S: &str = "tadoru-sentinel-t48d";
    let read = |text: &str| -> toml::Table { toml::from_str(text).unwrap() };
    let testing = &super::super::tsig_uses::testing::rules_for_tests;
    for text in [
        format!("[transfer]\nallow = \"{S}\"\n"),
        format!("[[transfer.allow]]\nclient_certificate = \"{S}\"\n"),
    ] {
        let error = testing(read(&text).get("transfer")).unwrap_err();
        assert_eq!(error.problem, settings::xot_input::WORDS, "{text}");
        assert!(!error.to_string().contains(S), "{error}");
    }
    let profiles = super::super::tsig_uses::testing::profiles_for_tests;
    for (text, place) in [
        (
            format!("[member]\n[[member.transfer.allow]]\nclient_certificate = \"{S}\"\n"),
            "member",
        ),
        (
            format!(
                "[[group]]\nname = \"a\"\n[[group]]\nname = \"b\"\n\
                 [[group.transfer.allow]]\nclient_certificate = \"{S}\"\n"
            ),
            "group[1]",
        ),
    ] {
        let error = profiles(&read(&text)).unwrap_err();
        assert_eq!(error.setting.as_deref(), Some(place), "{text}");
        assert_eq!(error.problem, settings::xot_input::WORDS, "{text}");
        assert!(!error.to_string().contains(S), "{error}");
    }
    let error = profiles(&read(&format!("[member]\nprimaries = \"{S}\"\n"))).unwrap_err();
    assert!(error.problem.contains(S), "{error}");
    let named = profiles(&read("[member]\n[[group]]\nname = \"a\"\n")).unwrap();
    assert_eq!(named, ["member", "group[0]"]);
}

/// The rules of updates name a key at `update.allow[N].key`, after the rules of transfers of the
/// same file, with the index of each rule among all the rules of updates. The snapshot in force and
/// the files of its generation give the same places. Breaks: the read of the snapshot that skips
/// the policy, or the read of the generation that skips `[update]`.
#[test]
fn the_rules_of_updates_name_their_keys_in_both_reads() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let batch = Payload::Batch(vec![
        created(
            "zones/zeta/zone.toml",
            "name = \"zeta.test\"\n\n[[transfer.allow]]\nkey = [\"xfr.example\"]\n\n\
             [[update.allow]]\nfrom = [\"192.0.2.53\"]\nnames = [\"*.zeta.test\"]\ntypes = [\"A\"]\n\n\
             [[update.allow]]\nkey = [\"UP.example\", \"xfr.example\"]\nnames = [\"zeta.test\"]\n\
             types = [\"*\"]\n",
        ),
        created("zones/zeta/records.zone", &records()),
    ]);
    let applied = manager
        .submit(command("updates", batch), UnixSeconds::new(100))
        .unwrap();
    let of_snapshot = KeyUses::of(&live.snapshot());
    let of_files = KeyUses::of_generation(&manager, applied.revision).unwrap();
    assert_eq!(of_snapshot, of_files);
    assert_eq!(
        of_files.of_key(&named("xfr.example")),
        [
            at(Some("zeta"), "transfer.allow[0].key"),
            at(Some("zeta"), "update.allow[1].key"),
        ]
    );
    assert_eq!(
        of_files.of_key(&named("up.example")),
        [at(Some("zeta"), "update.allow[1].key")]
    );
}

/// The rules of `[[update.forward]]` of a secondary name a key at `update.forward[N].key`, after
/// the rules of transfers of the same file, and each such place says so. The snapshot in force and
/// the files of its generation give the same places. Breaks: the read of the snapshot that skips
/// the rules, or the read of the generation that skips them.
#[test]
fn the_rules_of_a_forward_name_their_keys_in_both_reads() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let batch = Payload::Batch(vec![created(
        "zones/corp/zone.toml",
        "name = \"corp.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n\n\
         [[transfer.allow]]\nkey = [\"xfr.example\"]\n\n\
         [[update.forward]]\nfrom = [\"192.0.2.0/24\"]\n\n\
         [[update.forward]]\nfrom = [\"192.0.2.0/24\"]\nkey = [\"CLIENT.example\", \"xfr.example\"]\n",
    )]);
    let applied = manager
        .submit(command("forwards", batch), UnixSeconds::new(100))
        .unwrap();
    let of_snapshot = KeyUses::of(&live.snapshot());
    let of_files = KeyUses::of_generation(&manager, applied.revision).unwrap();
    assert_eq!(of_snapshot, of_files);
    let places = of_files.of_key(&named("xfr.example"));
    assert_eq!(
        places,
        [
            at(Some("corp"), "transfer.allow[0].key"),
            at(Some("corp"), "update.forward[1].key"),
        ]
    );
    // The rule of the second place has `from`, so the name still forwards as a key of a client.
    let snapshot = live.snapshot();
    assert_eq!(places[0].role(&snapshot), KeyRole::Rule);
    assert_eq!(places[1].role(&snapshot), KeyRole::Forward { from: true });
    assert_eq!(
        of_files.of_key(&named("client.example")),
        [at(Some("corp"), "update.forward[1].key")]
    );
    // A generation whose rules do not read is an error, never no use.
    let table: toml::Table = toml::from_str("[update]\nforward = [{ key = [] }]\n").unwrap();
    let read = super::super::tsig_uses::testing::forward_rules_for_tests(table.get("update"));
    assert!(read.is_err(), "{read:?}");
}

/// A `zone.toml` of the generation whose `[update]` does not read, or whose keys break a rule, is
/// an error, never no use. Break: a table that does not read taken for one with no rule.
#[test]
fn a_generation_whose_rules_of_updates_do_not_read_is_an_error() {
    for text in [
        "[update]\nallow = [{ key = [] }]\n",
        "[update]\nallow = [{ key = 3 }]\n",
        "[update]\nallow = [{ keys = [\"a.test\"] }]\n",
    ] {
        let table: toml::Table = toml::from_str(text).unwrap();
        let read = super::super::tsig_uses::testing::update_keys_for_tests(table.get("update"));
        assert!(read.is_err(), "{text}: {read:?}");
    }
    let table: toml::Table =
        toml::from_str("[update]\nallow = [{ key = [\"a.test\"] }, { from = [\"192.0.2.1\"] }]\n")
            .unwrap();
    let read =
        super::super::tsig_uses::testing::update_keys_for_tests(table.get("update")).unwrap();
    assert_eq!(read, [vec![named("a.test")], Vec::new()]);
}

/// The key of a NOTIFY is named at `zones.notify_key` of `server.toml`, after its rules, and at
/// `notify_key` of a `zone.toml`, after the rules of transfers and of updates of the same file, a
/// zone turned off too. The snapshot in force and the files of its generation give the same places,
/// and each place of a NOTIFY says so. Breaks: the read of the snapshot, and the read of the
/// generation, each without the key of a NOTIFY.
#[test]
fn the_key_of_a_notify_is_named_in_both_reads() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let batch = Payload::Batch(vec![
        created(
            "zones/zeta/zone.toml",
            "name = \"zeta.test\"\nnotify_key = \"Notify.Example.\"\n\n[[transfer.allow]]\n\
             key = [\"notify.example\"]\n",
        ),
        created("zones/zeta/records.zone", &records()),
        created(
            "zones/alpha/zone.toml",
            "name = \"alpha.test\"\nenabled = false\nnotify_key = \"own.example\"\n",
        ),
        created("zones/alpha/records.zone", &records()),
        super::tests::replace(
            "server.toml",
            "[zones]\nnotify_key = \"notify.example\"\n\n[[zones.transfer.allow]]\n\
             key = [\"notify.example\"]\n",
        ),
    ]);
    let applied = manager
        .submit(command("notify", batch), UnixSeconds::new(100))
        .unwrap();
    let of_snapshot = KeyUses::of(&live.snapshot());
    let of_files = KeyUses::of_generation(&manager, applied.revision).unwrap();
    assert_eq!(of_snapshot, of_files);
    let places = of_files.of_key(&named("notify.example"));
    assert_eq!(
        places,
        [
            at(None, "zones.transfer.allow[0].key"),
            at(None, "zones.notify_key"),
            at(Some("zeta"), "transfer.allow[0].key"),
            at(Some("zeta"), "notify_key"),
        ]
    );
    assert_eq!(
        places
            .iter()
            .map(|place| place.role(&live.snapshot()) == KeyRole::Notify)
            .collect::<Vec<_>>(),
        [false, true, false, true]
    );
    assert_eq!(
        of_files.of_key(&named("own.example")),
        [at(Some("alpha"), "notify_key")]
    );
}

/// The key of the primaries is named at `primary_key` of a secondary, after the key of its NOTIFY.
/// The one place of a key here is a disabled member of a secondary catalog zone, whose own file
/// names it while it takes the primaries of its catalog. The snapshot in force and the files of
/// its generation give the same places, and each place says its role. Breaks: the read of the
/// snapshot, and the read of the generation, each without the key of the primaries.
#[test]
fn the_key_of_the_primaries_is_named_in_both_reads() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let batch = Payload::Batch(vec![
        created(
            "zones/catalog/zone.toml",
            "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
             primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n",
        ),
        created(
            "zones/shop/zone.toml",
            "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
             member_label = \"xcagvnti\"\nenabled = false\nprimary_key = \"Shop.Key.\"\n",
        ),
        created(
            "zones/corp/zone.toml",
            "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n\
             notify_key = \"both.example\"\nprimary_key = \"both.example\"\n",
        ),
    ]);
    let applied = manager
        .submit(command("primaries", batch), UnixSeconds::new(100))
        .unwrap();
    let of_snapshot = KeyUses::of(&live.snapshot());
    let of_files = KeyUses::of_generation(&manager, applied.revision).unwrap();
    assert_eq!(of_snapshot, of_files);
    assert_eq!(
        of_files.of_key(&named("shop.key")),
        [at(Some("shop"), "primary_key")]
    );
    let both = of_files.of_key(&named("both.example"));
    assert_eq!(
        both,
        [
            at(Some("corp"), "notify_key"),
            at(Some("corp"), "primary_key")
        ]
    );
    assert_eq!(
        both.iter()
            .map(|place| place.role(&live.snapshot()))
            .collect::<Vec<_>>(),
        [KeyRole::Notify, KeyRole::Primaries]
    );
}

/// A secondary catalog zone names the keys of its own copy and those of its tables, each at its
/// place in its file, a profile that makes no member included: its own rules, its `primary_key`,
/// then the rules, `notify_key` and `primary_key` of `[member]`, then of each profile. A member
/// names the keys of its own file alone, and not those that it takes from its catalog. Both reads
/// give the same places, and each place its role. Breaks: the snapshot that lists a taken key at
/// the member, and the read of the generation that skips the profiles.
#[test]
fn the_keys_of_the_tables_of_a_catalog_are_named_in_both_reads() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let catalog = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                   primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
                   primary_key = \"xfr.example\"\n\n[[transfer.allow]]\nkey = [\"xfr.example\"]\n\n\
                   [member]\nprimary_key = \"XFR.example\"\n\n[[member.transfer.allow]]\n\
                   from = [\"192.0.2.1\"]\n\n[[member.transfer.allow]]\nkey = [\"other.example\", \
                   \"xfr.example\"]\n\n[[group]]\nname = \"off\"\ntake = false\n\
                   notify_key = \"xfr.example\"\n";
    let member = |label: &str, own: &str| {
        format!(
            "name = \"{label}.partner.example\"\nkind = \"secondary\"\n\
             member_of = \"catalog\"\nmember_label = \"{label}\"\n{own}"
        )
    };
    let batch = Payload::Batch(vec![
        created("zones/catalog/zone.toml", catalog),
        created("zones/shop/zone.toml", &member("shop", "")),
        created(
            "zones/own/zone.toml",
            &member("own", "primary_key = \"xfr.example\"\n"),
        ),
    ]);
    let applied = manager
        .submit(command("uses", batch), UnixSeconds::new(100))
        .unwrap();
    let of_snapshot = KeyUses::of(&live.snapshot());
    let of_files = KeyUses::of_generation(&manager, applied.revision).unwrap();
    assert_eq!(of_snapshot, of_files);
    let places = of_files.of_key(&named("xfr.example"));
    assert_eq!(
        places,
        [
            at(Some("catalog"), "transfer.allow[0].key"),
            at(Some("catalog"), "primary_key"),
            at(Some("catalog"), "member.transfer.allow[1].key"),
            at(Some("catalog"), "member.primary_key"),
            at(Some("catalog"), "group[0].notify_key"),
            at(Some("own"), "primary_key"),
        ]
    );
    let snapshot = live.snapshot();
    let roles: Vec<(KeyRole, bool)> = places
        .iter()
        .map(|place| (place.role(&snapshot), place.profile()))
        .collect();
    assert_eq!(
        roles,
        [
            (KeyRole::Rule, false),
            (KeyRole::Primaries, false),
            (KeyRole::Rule, true),
            (KeyRole::Primaries, true),
            (KeyRole::Notify, true),
            (KeyRole::Primaries, false),
        ]
    );
    assert_eq!(
        of_files.of_key(&named("other.example")),
        [at(Some("catalog"), "member.transfer.allow[1].key")]
    );
}
