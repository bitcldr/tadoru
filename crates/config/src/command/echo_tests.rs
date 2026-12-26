//! The row of a member sent back: a `Set` of the primaries that a member takes from its catalog
//! changes nothing, judged under the lock on the running files. Each case stands beside its control,
//! a change that writes the member's own list.

use std::path::PathBuf;

use tadoru_core::{ChangeOrigin, Revision, UnixSeconds};

use crate::command::tests::{id, manager};
use crate::command::{Command, CommandError, ConfigManager, Payload};

const NOW: i64 = 1_791_374_400;

/// The catalog `catalog`, whose `[member]` writes `member` and whose own primary is 192.0.2.53.
fn catalog(member: &str) -> String {
    format!(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n[member]\n{member}"
    )
}

const CATALOG: &str = "zones/catalog/zone.toml";
const SHOP: &str = "zones/shop/zone.toml";

/// The `zone.toml` of the member `shop`, which writes no primaries of its own.
const MEMBER: &str = "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \
                      \"catalog\"\nmember_label = \"xcagvnti\"\n";

fn api() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: String::from("operator"),
    }
}

fn from(name: &str, origin: ChangeOrigin, payload: Payload) -> Command {
    Command {
        id: id(name),
        authority: crate::command::tests::word_of(&origin),
        acting: tadoru_core::Acting::server(),
        origin,
        revision: None,
        payload,
    }
}

fn set(path: &str, setting: &str, value: &str) -> Payload {
    Payload::Set {
        path: PathBuf::from(path),
        setting: setting.to_owned(),
        value: value.to_owned(),
    }
}

/// A manager with the catalog of `member` and its member `shop`, and the revision that made them.
fn with_member(member: &str) -> (tempfile::TempDir, ConfigManager, Revision) {
    let (dir, manager) = manager();
    let made = |path: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(path),
        content: content.to_owned(),
    };
    let batch = Payload::Batch(vec![made(CATALOG, &catalog(member)), made(SHOP, MEMBER)]);
    let revision = manager
        .submit(from("made", api(), batch), UnixSeconds::new(NOW))
        .expect("a catalog and its member")
        .revision;
    (dir, manager, revision)
}

/// The `zone.toml` of `shop` in the running revision.
fn shop_file(manager: &ConfigManager) -> String {
    let current = manager.generations.current().unwrap().unwrap();
    let files = manager.generations.files(current).unwrap();
    String::from_utf8(files[&PathBuf::from(SHOP)].0.clone()).unwrap()
}

/// The primaries that the running revision gives `shop`, each an address with its port.
fn shop_primaries(manager: &ConfigManager) -> Vec<String> {
    let current = manager.generations.current().unwrap().unwrap();
    let files = manager.generations.files(current).unwrap();
    let defaults = settings::zone_defaults::ZoneDefaults::default();
    settings::zones::secondaries_in_set(&manager.roots.config.path, &files, &defaults)
        .unwrap()
        .into_iter()
        .find(|zone| zone.id().as_str() == "shop")
        .unwrap()
        .primaries()
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// The list in force of a member, sent back with no key, spends no revision: the save
/// answers that what it writes already runs, and the member's file writes no `primaries`. That
/// holds for the primaries of the catalog itself, for those of `[member]`, and for a list whose
/// port the file leaves out, which reads as the same list. The control: another list writes the
/// member's own list. Break: the step left out, which writes the list into the member's file.
#[test]
fn a_member_sent_its_inherited_primaries_again_changes_nothing() {
    for (member, sent) in [
        ("", "[\"192.0.2.53\"]"),
        ("", "[\"192.0.2.53:53\"]"),
        (
            "primaries = [\"10.0.0.1\", \"10.0.0.2\"]\n",
            "[\"10.0.0.1\", \"10.0.0.2:53\"]",
        ),
    ] {
        let (_dir, manager, made) = with_member(member);
        let echo = from("echo", api(), set(SHOP, "primaries", sent));
        let answer = manager.submit_if_changed(echo, UnixSeconds::new(NOW + 10));
        assert!(
            matches!(&answer, Err(CommandError::AlreadyApplied(applied)) if applied.revision == made),
            "{member:?} {sent}: {answer:?}"
        );
        assert_eq!(shop_file(&manager), MEMBER, "{sent}");
    }
    let (_dir, manager, made) = with_member("");
    let other = from("other", api(), set(SHOP, "primaries", "[\"192.0.2.54\"]"));
    let applied = manager
        .submit_if_changed(other, UnixSeconds::new(NOW + 10))
        .expect("another list is a change");
    assert!(applied.revision > made);
    assert!(shop_file(&manager).contains("primaries = [\"192.0.2.54\"]"));
}

/// After the row went back, a change of `[member].primaries` reaches the member, which
/// takes the new list at the next revision. Break: the echo written into the member's file, which
/// keeps the old list.
#[test]
fn a_member_whose_row_went_back_follows_its_table() {
    let (_dir, manager, _) = with_member("primaries = [\"10.0.0.1\"]\n");
    let echo = from("echo", api(), set(SHOP, "primaries", "[\"10.0.0.1\"]"));
    let answer = manager.submit(echo, UnixSeconds::new(NOW + 10));
    assert!(answer.is_ok(), "a keyed save stands: {answer:?}");
    assert_eq!(shop_file(&manager), MEMBER);
    let moved = from(
        "moved",
        api(),
        set(CATALOG, "member.primaries", "[\"10.0.0.9\"]"),
    );
    manager
        .submit(moved, UnixSeconds::new(NOW + 20))
        .expect("a change of the table");
    assert_eq!(shop_primaries(&manager), ["10.0.0.9:53"]);
}

/// The echo is judged on the files that run under the lock, not on the list that the client
/// read. A list in force that a revision changed since then is no echo: the old list, sent after
/// the change, writes the member's own list. In a batch, the echo alone goes, and the rest of the
/// batch lands. A hand edit writes what it says. Break: the
/// echo of a batch that drops the whole batch, or a step that takes any origin.
#[test]
fn the_echo_is_judged_on_the_running_files_and_for_the_api_alone() {
    let (_dir, manager, _) = with_member("primaries = [\"10.0.0.1\"]\n");
    let moved = from(
        "moved",
        api(),
        set(CATALOG, "member.primaries", "[\"10.0.0.9\"]"),
    );
    manager.submit(moved, UnixSeconds::new(NOW + 10)).unwrap();
    let stale = from("stale", api(), set(SHOP, "primaries", "[\"10.0.0.1\"]"));
    manager
        .submit_if_changed(stale, UnixSeconds::new(NOW + 20))
        .expect("the old list is a change now");
    assert_eq!(shop_primaries(&manager), ["10.0.0.1:53"]);

    let (_dir, manager, _) = with_member("");
    let batch = Payload::Batch(vec![
        set(SHOP, "primaries", "[\"192.0.2.53\"]"),
        set(SHOP, "min_refresh", "600"),
    ]);
    manager
        .submit(from("batch", api(), batch), UnixSeconds::new(NOW + 10))
        .expect("the rest of the batch lands");
    let file = shop_file(&manager);
    assert!(file.contains("min_refresh = 600"), "{file}");
    assert!(!file.contains("primaries"), "{file}");

    let (_dir, manager, _) = with_member("");
    let own = from(
        "edit",
        ChangeOrigin::Filesystem,
        set(SHOP, "primaries", "[\"192.0.2.53\"]"),
    );
    manager
        .submit(own, UnixSeconds::new(NOW + 10))
        .expect("a hand edit writes what it says");
    assert!(shop_file(&manager).contains("primaries = [\"192.0.2.53\"]"));
}

/// A member that writes its own primaries keeps them: a `Set` of another list changes them, and
/// the step reads no catalog for it. The control of the step on a member that writes none.
#[test]
fn a_member_with_its_own_primaries_takes_a_new_list() {
    let (_dir, manager, _) = with_member("");
    let own = from("own", api(), set(SHOP, "primaries", "[\"192.0.2.54\"]"));
    manager.submit(own, UnixSeconds::new(NOW + 10)).unwrap();
    let back = from("back", api(), set(SHOP, "primaries", "[\"192.0.2.53\"]"));
    manager.submit(back, UnixSeconds::new(NOW + 20)).unwrap();
    assert!(shop_file(&manager).contains("primaries = [\"192.0.2.53\"]"));
}

/// A member that takes a pinned TLS list from `[member]` and sends a list of its own with no
/// pins is refused at `primaries` of its file, with words that say how to keep or leave the table,
/// and nothing is written. The control: the same list with pins of its own is taken. Break: the
/// refusal left out.
#[test]
fn a_member_that_leaves_pinned_primaries_names_its_own_pins() {
    let pin = format!("\"{}\"", dns_proto::KeyPin::new([3; 32]));
    let (_dir, manager, made) = with_member(&format!(
        "primaries = [\"tls://192.0.2.60\"]\nprimary_pins = [{pin}]\n"
    ));
    let own = from(
        "own",
        api(),
        set(SHOP, "primaries", "[\"tls://192.0.2.61\"]"),
    );
    let refused = manager
        .submit(own, UnixSeconds::new(NOW + 10))
        .expect_err("no pins of its own");
    let CommandError::Invalid(error) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(error.setting.as_deref(), Some("primaries"));
    assert!(error.file.ends_with(SHOP), "{error}");
    assert!(
        error
            .problem
            .contains("leaves the primaries that pins check"),
        "{error}"
    );
    assert_eq!(manager.generations.current().unwrap().unwrap(), made);
    let pinned = from(
        "pinned",
        api(),
        Payload::Batch(vec![
            set(SHOP, "primaries", "[\"tls://192.0.2.61\"]"),
            set(SHOP, "primary_pins", &format!("[{pin}]")),
        ]),
    );
    manager
        .submit(pinned, UnixSeconds::new(NOW + 20))
        .expect("pins of its own");
    assert!(shop_file(&manager).contains("tls://192.0.2.61"));
}

/// The save with no key reads, for the echo, the running `zone.toml` of the zone of the change and
/// that of the catalog of a member alone, each held to its record, and no other file of the
/// revision. A zone that is no member gives its own file alone. Break: the whole running set read.
#[test]
fn the_echo_of_a_save_with_no_key_reads_the_zone_and_its_catalog_alone() {
    let (_dir, manager, _) = with_member("");
    let other = Payload::CreateFile {
        path: PathBuf::from("zones/other/zone.toml"),
        content: String::from(
            "name = \"other.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n",
        ),
    };
    let revision = manager
        .submit(from("other", api(), other), UnixSeconds::new(NOW + 10))
        .unwrap()
        .revision;
    let generation = manager.verified_base(revision).unwrap();
    let source = manager.generations.directory(revision);
    let read = |path: &str| {
        let touched: std::collections::BTreeSet<PathBuf> =
            [PathBuf::from(path)].into_iter().collect();
        let files =
            super::super::echo_files(&generation, &source, &touched).expect("the files read");
        files
            .keys()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(read(SHOP), [CATALOG, SHOP]);
    assert_eq!(read("zones/other/zone.toml"), ["zones/other/zone.toml"]);
}

/// A member that takes TLS checked by the chain from `[member]`, sent its inherited list with an
/// empty `primary_pins` and another setting, is refused at `primary_pins`: an empty list names no
/// pin, so it is no echo of the pins in force, and the other setting does not land. The control:
/// the same list with no `primary_pins` is an echo, and the other setting lands alone. Break: an
/// empty list taken as the pins in force, which drops the three keys and lands `min_refresh`.
#[test]
fn an_empty_pin_list_is_no_echo_of_a_chain() {
    let tls = "primaries = [\"tls://ns1.partner.example (192.0.2.60)\"]\n";
    let batch = |pins: Option<&str>| {
        let mut members = vec![set(
            SHOP,
            "primaries",
            "[\"tls://ns1.partner.example (192.0.2.60)\"]",
        )];
        if let Some(pins) = pins {
            members.push(set(SHOP, "primary_pins", pins));
        }
        members.push(set(SHOP, "min_refresh", "600"));
        Payload::Batch(members)
    };
    let (_dir, manager, made) = with_member(tls);
    let refused = manager.submit(
        from("empty", api(), batch(Some("[]"))),
        UnixSeconds::new(NOW + 10),
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(error.setting.as_deref(), Some("primary_pins"), "{error}");
    assert_eq!(manager.generations.current().unwrap().unwrap(), made);
    manager
        .submit(from("echo", api(), batch(None)), UnixSeconds::new(NOW + 20))
        .expect("an echo and another setting");
    let file = shop_file(&manager);
    assert!(file.contains("min_refresh = 600"), "{file}");
    assert!(!file.contains("primaries"), "{file}");
}
