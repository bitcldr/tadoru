//! The `primary_key` of a secondary catalog zone and the sync of its members, through a started
//! server: a copy that the key of the revision did not sign plans nothing, also a copy of an older
//! key, a plan read before the key and submitted after it, the release of a plan held before it,
//! and a restart with the mark of a rekey. Then the key turn of a member that takes the key of a
//! table, as a revision of the operator or a sync moves it. Each test names its planted break.

use dns_proto::Name;

use super::fixture::{CATALOG_META, Listed, Server, catalog_copy, catalog_id, name};
use super::tests::{ONE, TWO, applied, ended, id_of, list, meta_path, ready, rows};
use super::{PlanRead, SyncEnded, Unplanned};
use crate::command::Payload;
use crate::command::copies::CopyLoaded;
use zone::catalog::HoldReason;

/// The revision that gives the catalog the lines `lines` after [`CATALOG_META`].
fn catalog_lines(server: &Server, lines: &str) {
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&catalog_id()),
            content: format!("{CATALOG_META}{lines}"),
        })
        .unwrap();
}

/// The ending of a sync with no release, with its count of rows before and after.
fn unproven_sync(server: &Server) {
    let count = rows(server);
    let synced = server.sync_try(None, 1);
    assert_eq!(ended(synced), SyncEnded::Unplanned(Unplanned::Unproven));
    assert_eq!(rows(server), count, "an unproven catalog wrote a row");
}

/// A catalog that gains a key plans nothing from the copy that it held, unsigned: the plan and the
/// sync end `Unproven`, and no member is made. A whole copy signed by the key proves it, and it
/// plans. A revision that names another key leaves the copy of the first key unproven, until a
/// copy of the second loads. The control is each copy that a key signed. Breaks: `read_catalog`
/// with no check of the proof, and a proof that reads the key of the copy alone.
#[test]
fn a_copy_that_the_key_did_not_sign_plans_nothing() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    assert_eq!(super::tests::adds(&ready(server.plan())), [id_of(ONE)]);
    catalog_lines(&server, "primary_key = \"k1.test\"\n");
    assert_eq!(server.plan(), PlanRead::Unplanned(Unplanned::Unproven));
    unproven_sync(&server);
    assert!(server.meta(&id_of(ONE)).is_none());

    let loaded = server.load_keyed(&catalog_id(), catalog_copy(2, &[ONE]), "k1.test");
    assert!(
        matches!(loaded, Ok(CopyLoaded::Served { .. })),
        "{loaded:?}"
    );
    applied(server.sync_as("k1"));
    assert!(server.meta(&id_of(ONE)).is_some());

    catalog_lines(&server, "primary_key = \"k2.test\"\n");
    assert_eq!(server.plan(), PlanRead::Unplanned(Unplanned::Unproven));
    let loaded = server.load_keyed(&catalog_id(), catalog_copy(3, &[ONE, TWO]), "k2.test");
    assert!(loaded.is_ok(), "{loaded:?}");
    let (_, planned) = applied(server.sync_as("k2"));
    assert_eq!(super::tests::adds(&planned), [id_of(TWO)]);
}

/// A plan read before the revision that names the key, and a sync of it submitted after: the step
/// under the lock reads the catalog again, finds it unproven, and writes nothing. Break:
/// `read_catalog` with no check of the proof.
#[test]
fn a_sync_planned_before_the_key_writes_nothing() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    let before = ready(server.plan());
    assert_eq!(super::tests::adds(&before), [id_of(ONE)]);
    catalog_lines(&server, "primary_key = \"k1.test\"\n");
    unproven_sync(&server);
    assert!(server.meta(&id_of(ONE)).is_none());
}

/// A plan that waits for a release, then the key: the release of its digest applies nothing, and
/// every member stays. The control: the same release before the key applies (the test of a held
/// plan). Break: `read_catalog` with no check of the proof.
#[test]
fn a_release_after_the_key_applies_nothing() {
    let server = Server::new("");
    let four: [Listed<'_>; 4] = [
        ONE,
        TWO,
        ("m3", "three.partner.example", &[]),
        ("m4", "four.partner.example", &[]),
    ];
    list(&server, 1, &four);
    applied(server.sync_as("first"));
    list(&server, 2, &[ONE]);
    let held = match ended(server.sync_as("held")) {
        SyncEnded::Held(_, held) => {
            assert_eq!(held.reason(), HoldReason::Removals);
            *held.digest()
        }
        other => panic!("not held: {other:?}"),
    };
    catalog_lines(&server, "primary_key = \"k1.test\"\n");
    let count = rows(&server);
    let released = server.sync_try(Some(held), 1);
    assert_eq!(ended(released), SyncEnded::Unplanned(Unplanned::Unproven));
    assert_eq!(rows(&server), count);
    for listed in four {
        assert!(server.meta(&id_of(listed)).is_some(), "{listed:?} went");
    }
}

/// A crash in the rekey of the catalog after its copy is in place, before the batch of its row,
/// then a restart: the mark holds the copy with no key, so the catalog plans nothing, stopped
/// behind its row or unproven, until a whole copy signed by the key loads. The control: the same rekey with no crash plans. Break: a start
/// that keeps the key of a copy whose apex the mark names.
#[test]
fn a_restart_with_the_mark_of_a_rekey_plans_nothing() {
    let rekey = |crash: bool| {
        let mut server = Server::new("");
        // Unsigned at 5, then the key, then a signed copy behind it at 3: a rekey.
        list(&server, 5, &[ONE]);
        catalog_lines(&server, "primary_key = \"k1.test\"\n");
        if crash {
            crate::command::copies::hooks::crash_next_load_after(
                crate::command::copies::hooks::Step::Source,
            );
        }
        let loaded = server.load_keyed(&catalog_id(), catalog_copy(3, &[ONE, TWO]), "k1.test");
        assert_eq!(loaded.is_err(), crash, "{loaded:?}");
        server.restart();
        server
    };
    let control = rekey(false);
    assert_eq!(
        super::tests::adds(&ready(control.plan())),
        [id_of(ONE), id_of(TWO)]
    );
    // The start holds the copy at 3 with no key, behind the row of 5: it stops it, or holds it
    // unproven, and either way the catalog plans nothing.
    let crashed = rekey(true);
    let read = crashed.plan();
    assert!(
        matches!(
            &read,
            PlanRead::Unplanned(Unplanned::Unproven | Unplanned::Stopped(_))
        ),
        "{read:?}"
    );
    let loaded = crashed.load_keyed(&catalog_id(), catalog_copy(3, &[ONE, TWO]), "k1.test");
    assert!(loaded.is_ok(), "{loaded:?}");
    assert_eq!(
        super::tests::adds(&ready(crashed.plan())),
        [id_of(ONE), id_of(TWO)]
    );
}

/// The key of the primaries of the member `id`, as each reader of the applier takes it: the
/// secondary that `ConfigManager::secondary_of` reads for a load, and the proof that a try reads
/// first, against no copy. The test holds them to one key.
fn readers_key(server: &Server, id: &zone::ZoneId) -> Option<Name<'static>> {
    let snapshot = server.live.snapshot();
    let read = server
        .manager()
        .secondary_of(&snapshot, id)
        .unwrap()
        .expect("the member")
        .primary_key()
        .cloned();
    let (_, proof) = server.manager().zones().held_copy_proof(id);
    assert_eq!(
        proof.whole,
        read.is_some(),
        "{id}: a key with no copy is unproven"
    );
    read
}

/// The key turn of a member that takes the key of a table. A sync that moves the member from the
/// group `a` to the group `b` changes its key from that of `a` to that of `b`, and moves its turn.
/// A revision that changes `[member].primary_key` moves the turn of a member that takes it, and
/// not that of a member whose profile names its own. The readers of the applier take the same key.
/// Breaks: a member that takes no key of its profile in `secondaries_in`, and `note_keys` that
/// reads the key of the member's own file.
#[test]
fn a_member_turns_its_key_with_its_profile() {
    let tables = |member: &str| {
        format!(
            "[member]\nprimary_key = \"{member}\"\n[[group]]\nname = \"a\"\nprimary_key = \
             \"a.key\"\n[[group]]\nname = \"b\"\nprimary_key = \"b.key\"\n"
        )
    };
    let server = Server::new(&tables("m.key"));
    let in_a: Listed<'_> = ("m1", "one.partner.example", &["a"]);
    let in_b: Listed<'_> = ("m1", "one.partner.example", &["b"]);
    list(&server, 1, &[in_a, TWO]);
    applied(server.sync_as("first"));
    let (one, two) = (id_of(ONE), id_of(TWO));
    assert_eq!(readers_key(&server, &one), Some(name("a.key.")));
    assert_eq!(readers_key(&server, &two), Some(name("m.key.")));
    let (one_turn, two_turn) = (server.key_turn(&one), server.key_turn(&two));

    list(&server, 2, &[in_b, TWO]);
    let (revision, _) = applied(server.sync_as("moved"));
    assert!(
        server
            .meta(&one)
            .unwrap()
            .contains("member_groups = [\"b\"]")
    );
    assert_eq!(readers_key(&server, &one), Some(name("b.key.")));
    assert_eq!(server.key_turn(&one), revision);
    assert_eq!(server.key_turn(&two), two_turn);
    assert!(one_turn < revision);

    catalog_lines(&server, &tables("other.key"));
    let changed = server.revision();
    assert_eq!(readers_key(&server, &two), Some(name("other.key.")));
    assert_eq!(server.key_turn(&two), changed);
    assert_eq!(
        server.key_turn(&one),
        revision,
        "the key of b did not change"
    );
}

/// The newest row of a revision of `server`.
fn newest_row(server: &Server) -> state::Recorded {
    server
        .manager()
        .control
        .revisions(None, 1)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

/// The row of a change of `[member]` that takes `primary_key` out names the setting first, then
/// the table without `taken_out`, and the file holds neither the key nor `taken_out`. Break: the
/// summary of the raw value.
#[test]
fn the_row_of_a_change_names_the_key_taken_out() {
    let server = Server::new("[member]\nprimary_key = \"m.key\"\n");
    server
        .revise(Payload::Set {
            path: meta_path(&catalog_id()),
            setting: String::from("member"),
            value: String::from("{ min_refresh = 600, taken_out = [\"primary_key\"] }"),
        })
        .unwrap();
    let row = newest_row(&server);
    assert!(!row.summary.contains("taken_out"), "{}", row.summary);
    assert!(
        row.summary.starts_with(
            "take out member.primary_key in zones/catalog-test/zone.toml, and set member to "
        ),
        "{}",
        row.summary
    );
    let meta = server.meta(&catalog_id()).unwrap();
    assert!(
        !meta.contains("m.key") && !meta.contains("taken_out"),
        "{meta}"
    );
    assert!(meta.contains("min_refresh = 600"), "{meta}");
}

/// A change of 16 profiles, each with 64 networks, takes out the key of the last one: its text
/// passes the 4,096 octets of a row, and the stored row still names the key, before the table. In
/// a batch, where the change comes after the cut of the members that the row shows, the row names
/// the key first too. Breaks: the key after the table, and a batch that names the key of no member
/// past its cut.
#[test]
fn a_long_change_keeps_the_key_taken_out_in_its_row() {
    let profiles = |keyed: bool| -> String {
        (0..16)
            .map(|at| {
                let key = match (keyed, at) {
                    (true, 15) => "primary_key = \"last.key\"\n",
                    _ => "",
                };
                format!("[[group]]\nname = \"g{at}\"\n{key}")
            })
            .collect()
    };
    let networks: Vec<String> = (0..64).map(|at| format!("\"10.{at}.0.0/16\"")).collect();
    let tables: Vec<String> = (0..16)
        .map(|at| {
            let out = match at {
                15 => ", taken_out = [\"primary_key\"]",
                _ => "",
            };
            format!(
                "{{ name = \"g{at}\", query_from = [{}]{out} }}",
                networks.join(", ")
            )
        })
        .collect();
    let value = format!("[{}]", tables.join(", "));
    assert!(value.len() > state::control::MAX_TEXT, "{}", value.len());
    let server = Server::new(&profiles(true));
    let set = |value: &str| Payload::Set {
        path: meta_path(&catalog_id()),
        setting: String::from("group"),
        value: value.to_owned(),
    };
    server.revise(set(&value)).unwrap();
    let row = newest_row(&server);
    assert!(
        row.summary
            .starts_with("take out group[15].primary_key in zones/catalog-test/zone.toml"),
        "{}",
        &row.summary[..200.min(row.summary.len())]
    );
    assert!(!server.meta(&catalog_id()).unwrap().contains("last.key"));

    let server = Server::new(&profiles(true));
    let first = Payload::Set {
        path: meta_path(&catalog_id()),
        setting: String::from("max_members"),
        value: String::from("40"),
    };
    server
        .revise(Payload::Batch(vec![first, set(&value)]))
        .unwrap();
    let row = newest_row(&server);
    assert!(
        row.summary.starts_with(
            "batch of 2, which take out group[15].primary_key in zones/catalog-test/zone.toml: "
        ),
        "{}",
        &row.summary[..200.min(row.summary.len())]
    );
}
