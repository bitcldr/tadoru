//! The guard in a manager that runs: what stands at a name after each way to take a signed zone
//! away, and each step that would change it.

use std::path::PathBuf;
use std::sync::Arc;

use dns_proto::Name;
use settings::live::Live;
use tadoru_core::UnixSeconds;

use super::*;
use crate::command::Payload;
#[cfg(debug_assertions)]
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::journal::updates::tests::{add, command as update, note};
use crate::command::tests::{ZONE_META, ZONE_RECORDS, manager, replace};
use crate::command::witness::tests::{NOW, offline, started, state_root, stop_in, wire};

pub(in crate::command) const META: &str = "zones/example-test/zone.toml";
pub(in crate::command) const RECORDS: &str = "zones/example-test/records.zone";
#[cfg(debug_assertions)]
/// The table that signs a zone, with each value at its default.
const SIGNING: &str = "[signing]\nenabled = true\n";
/// The zone of each fixture.
const ID: &str = "example-test";

#[cfg(debug_assertions)]
pub(in crate::command) fn signed_meta() -> String {
    format!("{ZONE_META}{SIGNING}")
}

pub(in crate::command) fn id() -> ZoneId {
    ZoneId::new(ID).unwrap()
}

/// The line of an owed target of `apex`.
pub(in crate::command) fn open_line(apex: &[u8]) -> state::TargetLine {
    state::TargetLine {
        command: crate::command::CommandId::new("open").unwrap(),
        apex: apex.to_vec(),
        zone_id: None,
        state: state::TargetState::Owed,
        cleanup: state::Cleanup::None,
        is_key_alone: false,
    }
}

pub(in crate::command) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// Run `sql` on the state file of `dir`, as a later build writes it. The build of these tests
/// writes no such row itself.
fn sql(dir: &tempfile::TempDir, sql: &str, apex: &str) {
    drop(state::testing::witness(&state_root(dir)).unwrap());
    let file = state_root(dir).join(state::STATE_FILE);
    let changed = rusqlite::Connection::open(file)
        .unwrap()
        .execute(sql, rusqlite::params![wire(apex), apex])
        .unwrap();
    assert_eq!(changed, 1, "{sql}");
}

/// Write that the server of `dir` served `apex` signed.
pub(in crate::command) fn serve_signed(dir: &tempfile::TempDir, apex: &str) {
    sql(
        dir,
        "INSERT INTO served_signed (apex, name, since) VALUES (?1, ?2, 1)",
        apex,
    );
}

/// Write a hold of `apex` in the state file of `dir`.
pub(in crate::command) fn hold(dir: &tempfile::TempDir, apex: &str) {
    sql(
        dir,
        "INSERT INTO signing_holds (apex, name, word, restore_id, since)
         VALUES (?1, ?2, 'none', NULL, 1)",
        apex,
    );
}

/// Give the zone `zone` of the set that `live` serves the policy of an empty `[signing]`, as a
/// build that opens signing serves it.
pub(in crate::command) fn sign_live(live: &Live, zone: &ZoneId) {
    sign_live_for(live, zone, 30);
}

/// [`sign_live`] with signatures of `days` days.
pub(in crate::command) fn sign_live_for(live: &Live, zone: &ZoneId, days: u16) {
    give_live(live, zone, Some(policy(days)));
}

fn policy(days: u16) -> zone::SigningPolicy {
    zone::SigningPolicy::new(
        zone::PolicyAlgorithm::EcdsaP256Sha256,
        zone::signed_file::Denial::Nsec,
        days,
        false,
    )
}

fn give_live(live: &Live, zone: &ZoneId, policy: Option<zone::SigningPolicy>) {
    let zones = live.snapshot().zones.clone();
    let held = zones.iter().find(|held| held.id() == zone).unwrap().clone();
    let overrides = held.overrides().clone().with_signing(policy);
    let set = zones.with_zone(held.with_overrides(overrides)).unwrap();
    live.publish_zones(Arc::new(set), |_| {});
}

/// A configuration root with `files` beside those of the zone `example.test`, whose `zone.toml` is
/// `meta`, adopted by the first start of a server that then stopped.
pub(in crate::command) fn adopted(meta: &str, files: &[(&str, &str)]) -> tempfile::TempDir {
    adopted_after(meta, files, |_| {})
}

/// [`adopted`], with `before` run on the state root right before that first start.
pub(in crate::command) fn adopted_after(
    meta: &str,
    files: &[(&str, &str)],
    before: impl FnOnce(&tempfile::TempDir),
) -> tempfile::TempDir {
    let (dir, manager) = manager();
    drop(manager);
    let root = dir.path().join("config");
    for (path, text) in [(META, meta), (RECORDS, ZONE_RECORDS)].iter().chain(files) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    before(&dir);
    let (_manager, _live, _witness, replayed) = started(&dir, NOW, |manager| {
        manager.adopt(UnixSeconds::new(NOW)).unwrap();
    });
    replayed.unwrap();
    dir
}

/// A start over `dir` that must end well.
pub(in crate::command) fn start(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>) {
    let (manager, live, _witness, replayed) = started(dir, NOW + 10, |_| {});
    replayed.unwrap();
    (manager, live)
}

/// How the set that `live` serves answers for `name`: the reason that stops it, `serves`, or
/// `nothing`, which sends the name to a wider zone or a resolver.
pub(in crate::command) fn at(live: &Live, text: &str) -> String {
    let zones = live.snapshot().zones.clone();
    match zones.covering_query(&name(text)) {
        Some(zone) => zone.stopped().map_or("serves", |reason| reason).to_owned(),
        None => String::from("nothing"),
    }
}

/// The part of a reason before its colon.
pub(in crate::command) fn word(reason: &str) -> &str {
    reason.split(':').next().unwrap()
}

fn delete() -> Payload {
    Payload::Batch(vec![
        Payload::DeleteFile { path: META.into() },
        Payload::DeleteFile {
            path: RECORDS.into(),
        },
    ])
}

#[cfg(debug_assertions)]
/// Each way to change the zone `example.test` by a generation, by its name.
fn changes() -> Vec<(&'static str, Payload)> {
    let create = |path: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(path),
        content: String::from(content),
    };
    let moved = |more: Vec<Payload>| match delete() {
        Payload::Batch(mut all) => {
            all.extend(more);
            Payload::Batch(all)
        }
        _ => unreachable!("a batch"),
    };
    let kind = |text: &str| {
        Payload::Batch(vec![
            replace(META, text),
            Payload::DeleteFile {
                path: RECORDS.into(),
            },
        ])
    };
    let off = signed_meta().replacen("kind =", "enabled = false\nkind =", 1);
    let other = signed_meta().replacen(
        SIGNING,
        "[signing]\nenabled = true\nsignature_days = 20\n",
        1,
    );
    let plain = format!("{ZONE_META}[signing]\nenabled = false\n");
    vec![
        ("the table is removed", replace(META, ZONE_META.trim_end())),
        ("the table is off", replace(META, &plain)),
        ("another policy", replace(META, &other)),
        ("a zone turned off", replace(META, &off)),
        (
            "other records",
            replace(RECORDS, &format!("{ZONE_RECORDS}new IN A 192.0.2.9\n")),
        ),
        ("the zone is deleted", delete()),
        (
            "another id",
            moved(vec![
                create("zones/other/zone.toml", &signed_meta()),
                create("zones/other/records.zone", ZONE_RECORDS),
            ]),
        ),
        (
            "another name",
            replace(META, &signed_meta().replace("example.test", "renamed.test")),
        ),
        (
            "a secondary",
            kind("name = \"example.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n"),
        ),
        (
            "a stub",
            kind("name = \"example.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.53\"]\n"),
        ),
    ]
}

/// The refusal of a generation that ends the signing of a zone.
const REFUSED: &str = "was served signed or is held. The change ";

/// The refusal of a writer of a journal, and of a generation whose parent does not read.
const BARRED: &str = "this build cannot change a signed zone yet";

/// The refusal of a generation that changes a zone whose name nothing says.
#[cfg(debug_assertions)]
const UNNAMED: &str = "this build cannot end the signing of a zone yet";

/// Each change of a zone with a policy whose name was served signed, by a command of a running server
/// and by one with the server stopped. None takes the name out of the signed state. With no clock
/// and no key none changes its records. The zone waits and gives no answer from its records, before
/// and after. It can be turned off.
/// Breaks: the guard is left out of the judgment. A way out reads as a turn off.
#[cfg(debug_assertions)]
#[test]
fn no_generation_changes_a_signed_zone() {
    let _open = settings::open_signing_for_tests();
    for (number, (change, payload)) in changes().into_iter().enumerate() {
        let dir = adopted(&signed_meta(), &[]);
        serve_signed(&dir, "example.test");
        let submit = |manager: &ConfigManager, at: i64| {
            let before = manager.generations.current().unwrap();
            // Its own id for each, because a command that came before gets its old answer.
            let name = format!("c-{number}-{at}");
            let command = crate::command::tests::command(&name, payload.clone());
            let made = manager.submit(command, UnixSeconds::new(at));
            // The first one takes it, and the second one finds nothing to change.
            if change == "a zone turned off" {
                return;
            }
            let refused = made.unwrap_err().to_string();
            let words = match change {
                "another policy" if at > NOW + 10 => "cannot read that file",
                "another policy" => "no server runs on this configuration",
                "other records" => "takes dynamic updates",
                _ => REFUSED,
            };
            assert!(refused.contains(words), "{change}: {refused}");
            assert_eq!(manager.generations.current().unwrap(), before, "{change}");
        };
        offline(&dir, NOW + 5, |manager| submit(manager, NOW + 5));
        let (manager, live) = start(&dir);
        let word_of = match change {
            "a zone turned off" => STOP_UNSIGNED,
            _ => Zone::WAITS_FOR_SIGNATURE,
        };
        let asked = || at(&live, "www.example.test");
        assert_eq!(word(&asked()), word_of, "{change}");
        submit(&manager, NOW + 11);
        assert_eq!(word(&asked()), word_of, "{change}");
    }
}

/// A name that was served signed or is held, and whose zone is not signed: the zone takes each edit,
/// and it can go or come, because the name serves nothing before and after, over a restart too.
/// Breaks: such a change is refused, so nobody can bring the table back. The zone that comes at the
/// name answers.
#[cfg(debug_assertions)]
#[test]
fn a_name_that_left_stays_stopped_through_each_change() {
    let _open = settings::open_signing_for_tests();
    type Fact = fn(&tempfile::TempDir, &str);
    let facts: [(Fact, &str); 2] = [(serve_signed, STOP_UNSIGNED), (hold, STOP_HELD)];
    for (fact, word_of) in facts {
        for (change, payload) in changes() {
            // Its text is that of the zone.
            if change == "the table is removed" {
                continue;
            }
            let dir = adopted(ZONE_META, &[]);
            fact(&dir, "example.test");
            let (manager, live) = start(&dir);
            let command = crate::command::tests::command("change", payload);
            let made = manager.submit(command, UnixSeconds::new(NOW + 11));
            // This server has no key files. The one name asks for a signature, and the held one asks
            // whether the table fits the key.
            let needs_key = matches!(change, "another policy" | "another id")
                || (word_of == STOP_HELD && change == "a zone turned off");
            let updates = matches!(
                change,
                "other records" | "another name" | "a secondary" | "a stub"
            );
            assert_eq!(
                made.is_err(),
                needs_key || updates,
                "{word_of}, {change}: {made:?}"
            );
            let asked = at(&live, "www.example.test");
            assert_eq!(word(&asked), word_of, "{change}");
            drop((manager, live));
            let (_manager, live) = start(&dir);
            let asked = at(&live, "www.example.test");
            assert_eq!(word(&asked), word_of, "{change}, a restart");
        }
    }
}

/// A swap of two names, another name and another kind each take the name out of the signed state, also
/// where the `zone.toml` of the running generation is damaged: then another generation with the same
/// file says the name, or the set that is served does.
/// Breaks: the pair is made by the id. A name that nothing reads counts as free.
#[cfg(debug_assertions)]
#[test]
fn a_swap_a_rename_or_another_kind_keeps_the_protected_apex() {
    let _open = settings::open_signing_for_tests();
    let plain = "name = \"example.test\"\nkind = \"primary\"\n";
    let signed = format!("{plain}{SIGNING}");
    let wide_meta = "zones/wide-test/zone.toml";
    let wide_records = "zones/wide-test/records.zone";
    let [(_, wide_text), (_, wide_zone)] = wide();
    let kind = |text: &str| {
        Payload::Batch(vec![
            replace(META, text),
            Payload::DeleteFile {
                path: RECORDS.into(),
            },
        ])
    };
    let of_kind = |kind: &str| format!("name = \"example.test\"\nkind = \"{kind}\"\n");
    let changes = [
        (
            "a swap",
            Payload::Batch(vec![
                replace(META, wide_text),
                replace(RECORDS, wide_zone),
                replace(wide_meta, &signed),
                replace(wide_records, ZONE_RECORDS),
            ]),
        ),
        (
            "a rename",
            Payload::Batch(vec![
                replace(META, &signed.replace("example.test", "renamed.test")),
                replace(
                    RECORDS,
                    &ZONE_RECORDS.replace("example.test", "renamed.test"),
                ),
            ]),
        ),
        (
            "a secondary",
            kind(&format!(
                "{}primaries = [\"192.0.2.53\"]\n",
                of_kind("secondary")
            )),
        ),
        ("a catalog", kind(&of_kind("catalog"))),
        (
            "a stub",
            kind(&format!(
                "{}primaries = [\"192.0.2.53\"]\n",
                of_kind("stub")
            )),
        ),
        (
            "a local root",
            kind("name = \".\"\nkind = \"local_root\"\n"),
        ),
    ];
    for (change, payload) in changes {
        for damaged in ["none", "the running one", "each"] {
            let what = format!("{change}, {damaged}");
            let dir = adopted(&signed, &wide());
            let (manager, live) = start(&dir);
            let first = manager.generations.current().unwrap().unwrap();
            let publish = |name: &str, payload: Payload| {
                crate::command::journal::updates::tests::generation(
                    &manager,
                    name,
                    payload,
                    NOW + 11,
                );
                manager.generations.current().unwrap().unwrap()
            };
            // A save needs a parent that reads, and a rollback, the way out of the damage, does not.
            // So the revision of the change is there before the name is served signed.
            let (changed, running) = hooks::with_later_build(|| {
                let changed = publish("changed", payload.clone());
                (changed, publish("back", Payload::Rollback { to: first }))
            });
            serve_signed(&dir, "example.test");
            manager.witness_lock().as_mut().unwrap().reload().unwrap();
            for revision in manager.generations.revisions() {
                let file = manager.generations.directory(revision).join(META);
                let is_hit = match damaged {
                    "each" => revision != changed,
                    "the running one" => revision == running,
                    _ => false,
                };
                if is_hit && file.exists() {
                    std::fs::remove_file(&file).unwrap();
                    std::fs::write(&file, "name = \"other.test\"\nkind = \"primary\"\n").unwrap();
                }
            }
            let mut asked = vec![("roll", Payload::Rollback { to: changed })];
            if damaged == "none" {
                asked.push(("save", payload.clone()));
            }
            for (name, payload) in asked {
                let command = crate::command::tests::command(name, payload);
                let made = manager.submit(command, UnixSeconds::new(NOW + 12));
                let refused = made.expect_err(&what).to_string();
                assert!(refused.contains(REFUSED), "{what}: {refused}");
                let runs = manager.generations.current().unwrap();
                assert_eq!(runs, Some(running), "{what}");
            }
            let asked = at(&live, "example.test");
            assert_eq!(word(&asked), Zone::WAITS_FOR_SIGNATURE, "{what}");
        }
    }
}

/// An edit of the files by hand is refused too, by the pass of a running server and by that of a
/// start, and the zone still gives no answer.
#[cfg(debug_assertions)]
#[test]
fn no_edit_by_hand_changes_a_signed_zone() {
    let _open = settings::open_signing_for_tests();
    let dir = adopted(&signed_meta(), &[]);
    serve_signed(&dir, "example.test");
    let (manager, live) = start(&dir);
    let manager = Arc::new(manager);
    let watcher = crate::watcher::Reconciler::new(Arc::clone(&manager));
    let root = dir.path().join("config");
    for (step, text) in [ZONE_META.to_owned(), signed_meta().replace("true", "false")]
        .iter()
        .enumerate()
    {
        std::fs::write(root.join(META), text).unwrap();
        let now = UnixSeconds::new(NOW + 20 + i64::try_from(step).unwrap());
        let pass = watcher.reconcile(now).unwrap();
        assert!(pass.applied.is_empty(), "{pass:?}");
        assert!(pass.refused[0].1.contains(REFUSED), "{pass:?}");
    }
    std::fs::remove_dir_all(root.join("zones/example-test")).unwrap();
    let pass = watcher.reconcile(UnixSeconds::new(NOW + 30)).unwrap();
    assert!(pass.applied.is_empty(), "{pass:?}");
    assert_eq!(
        word(&at(&live, "example.test")),
        Zone::WAITS_FOR_SIGNATURE,
        "{pass:?}"
    );
}

/// A revision that was staged before the crash of a server is judged again before its flip, so it
/// takes away no zone that was served signed. No decision followed it, so its directory goes before
/// its row says so. Break: the row says that it failed, and the directory stays.
#[cfg(debug_assertions)]
#[test]
fn a_staged_revision_changes_no_signed_zone() {
    use tadoru_core::CommandState;
    for (crash, stands, word_of) in [
        // The pointer did not move: the revision is refused, and the zone before stands stopped.
        (CrashBefore::Flip, true, STOP_UNSIGNED),
        // The pointer moved: nothing can refuse the revision, and the stop holds the name.
        (CrashBefore::Projection, false, STOP_UNSIGNED),
    ] {
        let dir = adopted(ZONE_META, &[]);
        let (manager, _live) = start(&dir);
        CRASH_BEFORE.with(|before| before.set(Some(crash)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit(
                crate::command::tests::command("gone", delete()),
                UnixSeconds::new(NOW + 11),
            )
        }));
        CRASH_BEFORE.with(|before| before.set(None));
        assert!(crashed.is_err(), "the crash came");
        drop(manager);
        serve_signed(&dir, "example.test");
        if stands {
            crate::generation::FAIL_DISCARD.with(|fail| fail.set(true));
        }
        let (manager, live) = start(&dir);
        assert_eq!(stop_in(&live, ID).is_some(), stands, "{crash:?}");
        let gone = tadoru_core::CommandId::new("gone").unwrap();
        let recorded = || manager.control.get(&gone).unwrap().unwrap();
        let directory = manager.generations.directory(recorded().revision.unwrap());
        if stands {
            // Nothing decided it, so its directory goes first. It did not go here, so the row is as
            // it was until a later try.
            assert_eq!(recorded().state, CommandState::Staged);
            assert!(directory.is_dir());
            manager.settle_signing(UnixSeconds::new(NOW + 12));
            let row = recorded();
            assert_eq!(row.state, CommandState::Failed);
            let problem = row.problem.unwrap();
            assert!(problem.contains("before this was decided"), "{problem}");
            assert!(!directory.exists());
            let edit = replace("server.toml", "# a change of no zone\n");
            let edit = crate::command::tests::command("later", edit);
            manager.submit(edit, UnixSeconds::new(NOW + 13)).unwrap();
        } else {
            assert_eq!(recorded().state, CommandState::Activated);
            assert!(directory.is_dir());
        }
        for asked in ["example.test", "ns.example.test", "a.b.example.test"] {
            assert_eq!(word(&at(&live, asked)), word_of, "{crash:?}, {asked}");
        }
    }
}

/// A staged change of a zone that is not signed, beside a name that was served signed, keeps its
/// files where the generation before did not read: nothing says that it needed a decision. Break:
/// each refusal of the guard deletes the directory.
#[cfg(debug_assertions)]
#[test]
fn a_parent_that_does_not_read_deletes_no_staged_revision() {
    use std::os::unix::fs::PermissionsExt;
    use tadoru_core::CommandState;
    let dir = adopted(ZONE_META, &wide());
    let (manager, _live) = start(&dir);
    let before = manager.generations.current().unwrap().unwrap();
    let meta = format!("{}# a change\n", wide()[0].1);
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let edit = replace("zones/wide-test/zone.toml", &meta);
        manager.submit(
            crate::command::tests::command("wide", edit),
            UnixSeconds::new(NOW + 11),
        )
    }));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came");
    drop(manager);
    serve_signed(&dir, "example.test");
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::new(Live::starting()));
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW + 20))
        .unwrap();
    let file = manager
        .generations
        .directory(before)
        .join("zones/wide-test/zone.toml");
    let mode = |mode| {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o000);
    if std::fs::read(&file).is_ok() {
        // A user that no mode stops can not make the fault.
        return;
    }
    let recovered = manager.recover(UnixSeconds::new(NOW + 20));
    mode(0o600);
    let id = tadoru_core::CommandId::new("wide").unwrap();
    let row = manager.control.get(&id).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed, "{recovered:?}");
    let problem = row.problem.unwrap();
    assert!(problem.contains("which name it has"), "{problem}");
    assert!(
        manager
            .generations
            .directory(row.revision.unwrap())
            .is_dir()
    );
}

/// A start writes no row of the serial witness for an unsigned zone at a name that was served
/// signed: the zone is not served, so the row keeps what the clients have. The zone beside it gets
/// its row.
#[test]
fn a_start_moves_no_row_of_a_signed_name() {
    // A zone with no update policy, so its files take an edit.
    let meta = "name = \"example.test\"\nkind = \"primary\"\n";
    let dir = adopted(meta, &wide());
    drop(start(&dir));
    let serials = || {
        let rows = state::testing::witness(&state_root(&dir))
            .unwrap()
            .read_all()
            .unwrap()
            .rows;
        ["example.test", "wide.test"].map(|apex| {
            let row = rows.iter().find(|row| row.apex == wire(apex)).unwrap();
            row.serial.value()
        })
    };
    assert_eq!(serials(), [1, 1]);
    offline(&dir, NOW + 11, |manager| {
        let files = [
            (RECORDS, ZONE_RECORDS),
            ("zones/wide-test/records.zone", wide()[1].1),
        ];
        let newer = files.map(|(path, text)| replace(path, &text.replacen("( 1 ", "( 2 ", 1)));
        let payload = Payload::Batch(newer.to_vec());
        crate::command::journal::updates::tests::generation(manager, "newer", payload, NOW + 11);
    });
    serve_signed(&dir, "example.test");
    let (_manager, live) = start(&dir);
    assert_eq!(word(&at(&live, "example.test")), STOP_UNSIGNED);
    assert_eq!(at(&live, "ns.wide.test"), "serves");
    assert_eq!(serials(), [1, 2]);
}

/// The first start of a serial witness gives a row to each zone that it serves, and none to an
/// unsigned zone at a name that was served signed, because that zone is not served.
/// Break: the seed gets the stops of the replay alone.
#[test]
fn a_first_start_seeds_no_row_of_a_signed_name() {
    let dir = adopted_after(ZONE_META, &wide(), |dir| serve_signed(dir, "example.test"));
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let rows = store.read_all().unwrap().rows;
    let apexes: Vec<_> = rows.into_iter().map(|row| row.apex).collect();
    assert_eq!(apexes, [wire("wide.test")]);
}

/// The wider zone and the files beside it that would answer for `child.wide.test`.
pub(in crate::command) fn wide() -> [(&'static str, &'static str); 2] {
    [
        (
            "zones/wide-test/zone.toml",
            "name = \"wide.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
        (
            "zones/wide-test/records.zone",
            "$TTL 300\n@ IN SOA ns.wide.test. admin.wide.test. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.wide.test.\nns IN A 192.0.2.7\n*.child IN A 192.0.2.8\nchild IN A 192.0.2.8\n",
        ),
    ]
}

/// A held name with no zone answers nothing at it and below it, and the wider zone does not answer
/// for it. A forward, a stub and a zone turned off at the name change nothing. The name stays
/// withheld after a generation and after an update of another zone.
#[test]
fn a_held_name_with_no_zone_answers_nothing() {
    for (case, more) in [
        ("alone", None),
        (
            "a forward",
            Some((
                "server.toml",
                "[[forward]]\nsuffix = \"child.wide.test\"\nto = [\"192.0.2.53\"]\n",
            )),
        ),
        (
            "a stub",
            Some((
                "zones/child/zone.toml",
                "name = \"child.wide.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.53\"]\n",
            )),
        ),
        (
            "a zone turned off",
            Some((
                "zones/child/zone.toml",
                "name = \"child.wide.test\"\nkind = \"primary\"\nenabled = false\n",
            )),
        ),
    ] {
        // A forward and a stub inside a zone are refused, so each stands with no wider zone.
        let is_wide = !matches!(case, "a forward" | "a stub");
        let mut files = match is_wide {
            true => wide().to_vec(),
            false => Vec::new(),
        };
        files.extend(more);
        if case == "a zone turned off" {
            files.push(("zones/child/records.zone", "$TTL 300\n@ IN SOA ns.wide.test. a.wide.test. ( 1 3600 600 604800 300 )\n@ IN NS ns.wide.test.\n"));
        }
        let dir = adopted(ZONE_META, &files);
        hold(&dir, "child.wide.test");
        let (manager, live) = start(&dir);
        let judge = |step: &str| {
            for asked in ["child.wide.test", "WWW.child.wide.test"] {
                assert_eq!(
                    word(&at(&live, asked)),
                    STOP_HELD,
                    "{case}, {step}, {asked}"
                );
            }
            if is_wide {
                assert_eq!(at(&live, "ns.wide.test"), "serves", "{case}, {step}");
            }
            assert_eq!(at(&live, "ns.example.test"), "serves", "{case}, {step}");
        };
        judge("the start");
        manager
            .zones()
            .submit_update(update("u1", add("w", 3)), UnixSeconds::new(NOW + 12))
            .unwrap();
        judge("an update");
        crate::command::journal::updates::tests::generation(&manager, "note", note(), NOW + 13);
        judge("a generation");
    }
}

/// A hold that ended in the store is gone at the next publication, and a new one stands there. So
/// the stop follows the store and is not kept.
#[test]
fn a_hold_that_ends_goes_at_the_next_publication() {
    let dir = adopted(ZONE_META, &[]);
    hold(&dir, "example.test");
    let (manager, live) = start(&dir);
    assert_eq!(word(&at(&live, "ns.example.test")), STOP_HELD);
    let reload = || {
        let mut held = manager.witness_lock();
        held.as_mut().unwrap().reload().unwrap();
    };
    let publish = |at: i64| {
        let name = format!("n-{at}");
        let payload = Payload::CreateFile {
            path: PathBuf::from(format!("notes/{name}.md")),
            content: String::from("x\n"),
        };
        crate::command::journal::updates::tests::generation(&manager, &name, payload, at);
    };
    let file = state_root(&dir).join(state::STATE_FILE);
    rusqlite::Connection::open(file)
        .unwrap()
        .execute("DELETE FROM signing_holds", [])
        .unwrap();
    reload();
    publish(NOW + 11);
    assert_eq!(at(&live, "ns.example.test"), "serves");
    hold(&dir, "example.test");
    reload();
    publish(NOW + 12);
    assert_eq!(word(&at(&live, "ns.example.test")), STOP_HELD);
}

/// A generation that leaves the signed zone alone is taken, and the zone of the new set is the very
/// one that was served, so nothing makes a new version of it.
#[cfg(debug_assertions)]
#[test]
fn a_generation_beside_a_signed_zone_takes_the_zone_over() {
    let _open = settings::open_signing_for_tests();
    let dir = adopted(&signed_meta(), &wide());
    let (manager, live) = start(&dir);
    let before = live.snapshot().zones.clone();
    let records = wide()[1].1.replace("( 1 ", "( 2 ").replace("2.7", "2.9");
    crate::command::journal::updates::tests::generation(
        &manager,
        "wide",
        replace("zones/wide-test/records.zone", &records),
        NOW + 11,
    );
    let after = live.snapshot().zones.clone();
    let of = |zones: &Zones| {
        let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
        std::ptr::from_ref(zone)
    };
    // Both sets are alive, so one address is one zone.
    assert_eq!(of(&before), of(&after));
    assert_eq!(at(&live, "ns.wide.test"), "serves");
}

/// The same rollback with the server stopped, where no set is served: the same file of another
/// generation says the name of the zone. An older file with another text does not, because the zone
/// can have had another name then. Where nothing says it, the rollback is refused as long as the
/// store protects some name. So it is where the record of the running generation is not there.
/// Breaks: the served set alone counts. An older name counts. A zone with no known name counts as
/// unsigned. A parent with no record passes.
#[cfg(debug_assertions)]
#[test]
fn an_offline_rollback_removes_no_protected_zone() {
    let create = |meta: &str| {
        let files = [(META, meta), (RECORDS, ZONE_RECORDS)];
        let create = files.map(|(path, text)| Payload::CreateFile {
            path: PathBuf::from(path),
            content: String::from(text),
        });
        Payload::Batch(create.to_vec())
    };
    // The last changes, before the damage of the running generation.
    let comment = format!("# y\n{ZONE_META}");
    let renamed = ZONE_META.replace("example.test", "renamed.test");
    let named = vec![delete(), create(&renamed)];
    let edited = vec![replace(META, &comment)];
    let same_file = vec![note()];
    for (last, damaged, protected, passes) in [
        // It is not signed, so its name serves nothing before and after.
        (&same_file, "the running one", Some("example.test"), true),
        (&same_file, "the running one", Some("beside.test"), true),
        (&edited, "the running one", Some("beside.test"), false),
        (&named, "the running one", Some("renamed.test"), false),
        (&edited, "each", Some("example.test"), false),
        (&edited, "the record", Some("example.test"), false),
        (&edited, "the running one", None, true),
        (&named, "the running one", None, true),
        (&edited, "each", None, true),
        (&edited, "the record", None, true),
    ] {
        let dir = adopted(ZONE_META, &[]);
        let (manager, _live) = start(&dir);
        let publish = |name: &str, payload: Payload| {
            crate::command::journal::updates::tests::generation(&manager, name, payload, NOW + 10);
        };
        publish("gone", delete());
        let empty = manager.generations.current().unwrap().unwrap();
        publish("zone", create(ZONE_META));
        for (at, change) in last.iter().enumerate() {
            publish(&format!("last-{at}"), change.clone());
        }
        let running = manager.generations.current().unwrap().unwrap();
        for revision in manager.generations.revisions() {
            let file = manager.generations.directory(revision).join(META);
            let is_hit = match damaged {
                "each" => true,
                "the running one" => revision == running,
                _ => false,
            };
            if is_hit && file.exists() {
                std::fs::remove_file(&file).unwrap();
                std::fs::write(&file, "name = \"other.test\"\nkind = \"primary\"\n").unwrap();
            }
        }
        if damaged == "the record" {
            let changed = manager
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE commands SET generation = NULL WHERE revision = ?1",
                    [i64::try_from(running.value()).unwrap()],
                )
                .unwrap();
            assert_eq!(changed, 1);
        }
        drop(manager);
        if let Some(apex) = protected {
            serve_signed(&dir, apex);
        }
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let rolled = manager.submit(
            crate::command::tests::command("back", Payload::Rollback { to: empty }),
            UnixSeconds::new(NOW + 12),
        );
        let what = format!("{damaged}, {protected:?}, after {last:?}");
        match passes {
            true => drop(rolled.expect(&what)),
            false => {
                let refused = rolled.expect_err(&what).to_string().to_lowercase();
                let is_right = [REFUSED, BARRED, UNNAMED]
                    .iter()
                    .any(|words| refused.contains(words));
                assert!(is_right, "{what}: {refused}");
                assert_eq!(
                    manager.generations.current().unwrap(),
                    Some(running),
                    "{what}"
                );
            }
        }
    }
}

/// A start asks again after a `zone.toml` that it could not read, also where the same file of
/// another generation gave the answer. A file that it read and that is damaged is an answer.
/// Breaks: a failed read of the file counts as damage. The answer of the other file is kept.
#[test]
fn a_start_asks_again_after_a_file_that_it_could_not_read() {
    let dir = adopted(ZONE_META, &[]);
    let (manager, _live) = start(&dir);
    crate::command::journal::updates::tests::generation(&manager, "note", note(), NOW + 11);
    drop(manager);
    serve_signed(&dir, "beside.test");
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let files: Vec<PathBuf> = manager
        .generations
        .revisions()
        .into_iter()
        .map(|revision| manager.generations.directory(revision).join(META))
        .collect();
    let own = manager.generations.directory(running).join(META);
    let away = |file: &PathBuf| file.with_file_name("away");
    let kept = |bars: &StartBars<'_>| bars.known.borrow().contains_key(&id());

    // The other file answers, and the read of the own one failed.
    let bars = manager.start_bars();
    std::fs::rename(&own, away(&own)).unwrap();
    assert_eq!(bars.of(&id()), None);
    assert!(!kept(&bars));

    // No file reads, and then each does.
    for file in files.iter().filter(|file| **file != own) {
        std::fs::rename(file, away(file)).unwrap();
    }
    assert!(bars.of(&id()).is_some());
    assert!(!kept(&bars));
    for file in &files {
        std::fs::rename(away(file), file).unwrap();
    }
    assert_eq!(bars.of(&id()), None);
    assert!(kept(&bars));

    // Each file reads, and each is damaged.
    for file in &files {
        std::fs::remove_file(file).unwrap();
        std::fs::write(file, "name = \"other.test\"\n").unwrap();
    }
    let bars = manager.start_bars();
    assert!(bars.of(&id()).is_some());
    assert!(kept(&bars));

    // The own file is damaged, and the other one could not be read.
    for file in files.iter().filter(|file| **file != own) {
        std::fs::remove_file(file).unwrap();
        std::fs::create_dir(file).unwrap();
    }
    let bars = manager.start_bars();
    assert!(bars.of(&id()).is_some());
    assert!(!kept(&bars));
}

/// A command for a zone that is not there says so also where the store protects some name.
/// Break: the bar before the look at the zones of the server.
#[test]
fn a_zone_that_is_not_there_is_not_called_signed() {
    let dir = adopted(ZONE_META, &[]);
    serve_signed(&dir, "beside.test");
    let (manager, _live) = start(&dir);
    let nowhere = ZoneId::new("nowhere").unwrap();
    manager.signing_refusal(&nowhere).unwrap();
    assert!(manager.signing_bar(&nowhere).is_some());
    assert_eq!(manager.signing_bar(&id()), None);
}

/// Another build filled in another default for the same file, so the policy that is served is not the
/// one of the file. The next generation takes the value of the file.
/// Break: the same file counts as no change, so the zone keeps the value of the other build.
#[cfg(debug_assertions)]
#[test]
fn another_default_for_the_same_file_is_a_change() {
    let _open = settings::open_signing_for_tests();
    let dir = adopted(&signed_meta(), &[]);
    let (manager, live) = start(&dir);
    let submit = |name: &str, payload: Payload| {
        let command = crate::command::tests::command(name, payload);
        manager.submit(command, UnixSeconds::new(NOW + 11))
    };
    give_live(&live, &id(), Some(policy(21)));
    submit("note", note()).unwrap();
    let served = manager.served_zone(&id()).unwrap();
    assert_eq!(served.policy, Some(policy(30)));
}

/// Where the `zone.toml` of the running generation does not have the octets of its record, the set
/// that is served says whether the zone is signed, and which name it has. A rollback, the way out
/// of such a damage, is refused where it omits a zone with a policy or its table. A zone with no policy
/// takes it, and at a protected name it stays stopped.
/// Break: the served policy alone counts.
#[test]
fn a_damaged_parent_asks_the_served_set() {
    for (case, back_to_empty) in [
        ("a policy", false),
        ("a protected name", false),
        ("a protected name", true),
        ("unsigned", false),
        ("unsigned", true),
    ] {
        let dir = adopted(ZONE_META, &[]);
        let (manager, live) = start(&dir);
        let publish = |name: &str, payload: Payload| {
            crate::command::journal::updates::tests::generation(&manager, name, payload, NOW + 10);
        };
        if back_to_empty {
            publish("gone", delete());
        }
        let first = manager.generations.current().unwrap().unwrap();
        if back_to_empty {
            let files = [(META, ZONE_META), (RECORDS, ZONE_RECORDS)];
            let create = files.map(|(path, text)| Payload::CreateFile {
                path: PathBuf::from(path),
                content: String::from(text),
            });
            publish("zone", Payload::Batch(create.to_vec()));
        }
        publish("comment", replace(META, &format!("# y\n{ZONE_META}")));
        let running = manager.generations.current().unwrap().unwrap();
        assert_ne!(running, first);
        let file = manager.generations.directory(running).join(META);
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "name = \"other.test\"\nkind = \"primary\"\n").unwrap();
        match case {
            "a policy" => {
                sign_live(&live, &id());
                serve_signed(&dir, "example.test");
                manager.witness_lock().as_mut().unwrap().reload().unwrap();
            }
            "a protected name" => {
                serve_signed(&dir, "example.test");
                manager.witness_lock().as_mut().unwrap().reload().unwrap();
            }
            _ => {}
        }
        let rolled = manager.submit(
            crate::command::tests::command("back", Payload::Rollback { to: first }),
            UnixSeconds::new(NOW + 12),
        );
        let what = format!("{case}, back to an empty set: {back_to_empty}");
        if case == "unsigned" {
            rolled.unwrap();
            assert_eq!(stop_in(&live, ID).is_none(), back_to_empty, "{what}");
            assert_eq!(at(&live, "example.test"), "serves", "{what}");
            continue;
        }
        if case == "a protected name" {
            // The name left the signed state already, and it gives no answer before and after.
            rolled.expect(&what);
            assert_eq!(word(&at(&live, "example.test")), STOP_UNSIGNED, "{what}");
            continue;
        }
        let refused = rolled.expect_err(&what).to_string();
        assert!(refused.contains(REFUSED), "{what}: {refused}");
        assert_eq!(word(&at(&live, "example.test")), Zone::WAITS_FOR_SIGNATURE);
    }
}

/// What the stop says of each candidate at a held name and at one that was served signed. A policy
/// counts only on a primary: a copy and a name with no zone have none.
#[test]
fn a_protected_name_takes_only_a_signed_primary() {
    let zone = Zone::read(id(), name("example.test"), ZONE_RECORDS).unwrap();
    let signed = zone
        .clone()
        .with_overrides(zone.overrides().clone().with_signing(Some(policy(14))));
    let names = |cause: Cause| Protected {
        names: BTreeMap::from([(wire("example.test"), cause)]),
        ..Protected::default()
    };
    let apex = name("EXAMPLE.test");
    let cases = [
        ("a signed zone", Candidate::Zone(&signed), None),
        ("a plain zone", Candidate::Zone(&zone), Some(STOP_UNSIGNED)),
        ("a copy", Candidate::Copy, Some(STOP_UNSIGNED)),
        ("no zone", Candidate::Nothing, Some(STOP_UNSIGNED)),
    ];
    for (case, candidate, stop) in cases {
        let got = names(Cause::Served).stop(&apex, candidate);
        assert_eq!(got.as_deref().map(word), stop, "{case}");
        let got = names(Cause::Owed).stop(&apex, candidate);
        assert_eq!(got.as_deref().map(word), stop.map(|_| STOP_OWED), "{case}");
        let got = names(Cause::Held).stop(&apex, candidate);
        assert_eq!(got.as_deref().map(word), Some(STOP_HELD), "{case}");
        let other = names(Cause::Held).stop(&name("test"), candidate);
        assert_eq!(other, None, "{case}");
        assert_eq!(Protected::default().stop(&apex, candidate), None, "{case}");
    }
}

/// A primary thaws under a hold of its name only where the process knows each name, because lost
/// facts can hide another stop. A restore can leave it with no policy.
/// Breaks: facts that are lost do not count. A held zone with no policy keeps its freeze.
#[test]
fn a_hold_stands_alone_only_where_each_name_is_known() {
    let zone = Zone::read(id(), name("example.test"), ZONE_RECORDS).unwrap();
    let signed = zone
        .clone()
        .with_overrides(zone.overrides().clone().with_signing(Some(policy(14))));
    let names = |cause: Cause| Protected {
        names: BTreeMap::from([(wire("example.test"), cause)]),
        ..Protected::default()
    };
    assert!(names(Cause::Held).is_held_alone(&signed));
    assert!(names(Cause::Held).is_held_alone(&zone));
    assert!(!names(Cause::Served).is_held_alone(&signed));
    let open = Some(Arc::from("the store does not read"));
    assert!(!names(Cause::Held).with_open(open).is_held_alone(&signed));
}

/// The reason of a stop says what the store knows, and names no step that this build refuses. A
/// name that only an open step of its signing protects is not said to be served signed.
/// Break: an open step gives the cause of a served name.
#[test]
fn a_reason_says_what_the_store_knows() {
    let apex = wire("example.test");
    let mut rows = state::SigningRows {
        targets: vec![open_line(&apex)],
        ..state::SigningRows::default()
    };
    let reason = |rows: &state::SigningRows| {
        let stop = Protected::of(rows).stop(&name("example.test"), Candidate::Nothing);
        stop.unwrap()
    };
    let owed = reason(&rows);
    assert_eq!(word(&owed), STOP_OWED);
    assert!(!owed.contains("served example.test signed"), "{owed}");
    rows.served_signed.push(state::ServedSigned {
        apex,
        key: None,
        since: UnixSeconds::new(1),
        ds_ready: None,
        brought: None,
        zsk: None,
        started: None,
    });
    let served = reason(&rows);
    assert_eq!(word(&served), STOP_UNSIGNED);
    for text in [owed, served] {
        assert!(!text.to_lowercase().contains("put the"), "{text}");
        assert!(text.contains("no step of this build ends that"), "{text}");
    }
}

/// A person can put an unsigned zone back at a protected name, by its files or by a rollback to the
/// revision that held it, and can change the zone that is there. The name gives no answer after it.
/// Break: such a change is refused, or its zone answers.
#[test]
fn an_unsigned_zone_comes_back_to_a_protected_name_and_stays_stopped() {
    let dir = adopted(ZONE_META, &wide());
    let (manager, live) = start(&dir);
    let held = manager.generations.current().unwrap().unwrap();
    crate::command::journal::updates::tests::generation(&manager, "gone", delete(), NOW + 11);
    serve_signed(&dir, "example.test");
    serve_signed(&dir, "wide.test");
    manager.witness_lock().as_mut().unwrap().reload().unwrap();
    crate::command::journal::updates::tests::generation(&manager, "note", note(), NOW + 12);
    assert_eq!(word(&at(&live, "example.test")), STOP_UNSIGNED);
    let create = |path: &str, text: &str| Payload::CreateFile {
        path: PathBuf::from(path),
        content: String::from(text),
    };
    let back = Payload::Batch(vec![create(META, ZONE_META), create(RECORDS, ZONE_RECORDS)]);
    let changed = replace(
        "zones/wide-test/zone.toml",
        &format!("# y\n{}", wide()[0].1),
    );
    for (name, payload) in [
        ("back", back),
        ("edit", changed),
        ("gone", delete()),
        ("roll", Payload::Rollback { to: held }),
    ] {
        let command = crate::command::tests::command(&format!("then-{name}"), payload);
        manager
            .submit(command, UnixSeconds::new(NOW + 13))
            .expect(name);
        for apex in ["example.test", "wide.test"] {
            assert_eq!(word(&at(&live, apex)), STOP_UNSIGNED, "{name}, {apex}");
        }
    }
}

/// The start says once which name gives no answer and why, where no list of the zones shows it. A
/// generation with the same names says nothing, one with a new name says that one, and a store that
/// protects no name says nothing.
/// Breaks: no line at all, and a line for each publication.
#[test]
fn the_log_names_each_withheld_name_once() {
    const LINE: &str = "a name with no zone gives no answer";
    let dir = adopted(ZONE_META, &wide());
    let lines = |text: &str| -> Vec<String> {
        let lines = text.lines().filter(|line| line.contains(LINE));
        lines.map(String::from).collect()
    };
    assert_eq!(
        lines(&crate::testing::logged(|| drop(start(&dir)))),
        [""; 0]
    );
    hold(&dir, "child.wide.test");
    // The zone itself is in every list, with its own reason.
    serve_signed(&dir, "example.test");
    let mut running = None;
    let first = lines(&crate::testing::logged(|| running = Some(start(&dir))));
    assert_eq!(first.len(), 1, "{first:?}");
    assert!(first[0].contains("child.wide.test"), "{first:?}");
    assert!(first[0].contains(STOP_HELD), "{first:?}");
    let (manager, _live) = running.unwrap();
    let publish = |at: i64| {
        let payload = Payload::CreateFile {
            path: PathBuf::from(format!("notes/n-{at}.md")),
            content: String::from("x\n"),
        };
        let name = format!("n-{at}");
        lines(&crate::testing::logged(|| {
            crate::command::journal::updates::tests::generation(&manager, &name, payload, at);
        }))
    };
    assert_eq!(publish(NOW + 11), [""; 0]);
    hold(&dir, "other.wide.test");
    manager.witness_lock().as_mut().unwrap().reload().unwrap();
    let second = publish(NOW + 12);
    assert_eq!(second.len(), 1, "{second:?}");
    assert!(second[0].contains("other.wide.test"), "{second:?}");
}

/// With the server stopped, no command makes or cuts the journal of a zone that was served signed,
/// and none takes its checkpoint. The journal stays as it is.
#[test]
fn no_command_of_a_stopped_server_changes_the_journal_of_a_signed_zone() {
    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    manager
        .zones()
        .submit_update(update("u1", add("w", 3)), UnixSeconds::new(101))
        .unwrap();
    drop(manager);
    let file = crate::command::journal::updates::tests::journal(&dir);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&file, &bytes).unwrap();
    serve_signed(&dir, "example.test");
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::new(Live::starting()));
    let stopped = manager.stopped();
    let by_hand = (
        crate::command::tests::by_hand(),
        tadoru_core::rights::Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let now = UnixSeconds::new(130);
    let refusals = [
        stopped.decide_remake(&id()).unwrap_err().to_string(),
        stopped.decide_cut(&id(), None).unwrap_err().to_string(),
        stopped
            .checkpoint_with_server_stopped(&id(), by_hand, now)
            .unwrap_err()
            .to_string(),
    ];
    for refused in refusals {
        assert!(refused.contains(BARRED), "{refused}");
    }
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

/// A zone that was served signed, with no policy and no hold, takes no checkpoint of the running
/// server, by hand or by the timer. It leaves the queue with no failure, and its journal stays.
/// Break: the timer asks for no bar.
#[test]
fn a_zone_that_lost_its_policy_leaves_the_queue_of_the_checkpoints() {
    use std::time::{Duration, Instant};

    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    let first = update("u1", add("w", 3));
    let zones = manager.zones();
    zones.submit_update(first, UnixSeconds::new(101)).unwrap();
    let Some(crate::command::journal::updates::Head::At { place, .. }) = manager.head(&id()) else {
        panic!("the zone has no head");
    };
    drop(manager);
    let file = crate::command::journal::updates::tests::journal(&dir);
    let bytes = std::fs::read(&file).unwrap();
    serve_signed(&dir, "example.test");
    let (manager, _live) = start(&dir);
    crate::set_checkpoint_limits_for_tests(&manager, 0, u64::MAX);
    manager.note_due(&id(), place, Instant::now());
    let by_hand = (
        crate::command::tests::by_hand(),
        tadoru_core::rights::Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let (at, now) = (UnixSeconds::new(NOW + 20), Instant::now());
    let refused = manager.zones().checkpoint(&id(), by_hand, at).unwrap_err();
    assert!(refused.to_string().contains(BARRED), "{refused}");
    let later = now + Duration::from_secs(60);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(at, later, false)
            .is_none()
    );
    let books = manager.checkpoints.lock().unwrap();
    assert!(books.due.is_empty() && books.failed.is_empty());
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

/// The look at the zones before a generation reads no `zone.toml` of the parent on a server that
/// signs nothing, also for a zone whose file changed.
#[test]
fn an_unsigned_server_reads_no_file_for_the_guard() {
    let dir = adopted(ZONE_META, &wide());
    hooks::PARENT_READS.with(|reads| reads.set(0));
    let (manager, _live) = start(&dir);
    manager
        .zones()
        .submit_update(update("u1", add("w", 3)), UnixSeconds::new(NOW + 11))
        .unwrap();
    crate::command::journal::updates::tests::generation(&manager, "note", note(), NOW + 12);
    assert_eq!(hooks::PARENT_READS.with(std::cell::Cell::get), 0);
    let changed = format!("# y\n{}", wide()[0].1);
    let payload = replace("zones/wide-test/zone.toml", &changed);
    crate::command::journal::updates::tests::generation(&manager, "wide", payload, NOW + 13);
    assert_eq!(hooks::PARENT_READS.with(std::cell::Cell::get), 0);
}

/// Each file that calls an append, the count of its calls, and the guard that stands before them.
/// A new call fails the test below until its guard is written here.
const APPENDS: [(&str, usize, &str); 9] = [
    (
        "command/journal/updates/append.rs",
        7,
        "`tried_barrier` or `write_barrier`, which each writer of a change calls right after its lock",
    ),
    (
        "command/prune/journal_prune.rs",
        3,
        "`tried_barrier`, or `frozen_refusal` for a signed zone, before the copy of the journal takes \
         the place of the journal",
    ),
    (
        "command/signing/freeze.rs",
        1,
        "`frozen_refusal`: `freeze_locked` calls it",
    ),
    (
        "command/signing/source.rs",
        2,
        "`target_source`, which only the walk of a decided change calls. While that change is open, \
         no other change is taken",
    ),
    (
        "command/signing/write/again.rs",
        1,
        "`write_barrier`: `write_signed` calls it",
    ),
    (
        "command/signing/write.rs",
        1,
        "`write_barrier`, right after the lock of each writer of a signed zone",
    ),
    (
        "command/stopped/statement.rs",
        1,
        "`prepare_journal_command`, the one entry of each command for a journal that is stopped",
    ),
    (
        "command/zone_files/freeze.rs",
        2,
        "`frozen_refusal`, under both locks of a freeze",
    ),
    (
        "command/zone_files/thaw.rs",
        1,
        "`frozen_refusal`, right after the lock of a thaw",
    ),
];

/// The appends of a journal, by the files of this crate with their tests left out, are those of
/// [`APPENDS`]. Break: a call of an append in a file or at a place that the table does not hold.
#[test]
fn each_append_of_a_journal_stands_behind_the_guard() {
    fn walk(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "tests" {
                    walk(&path, found);
                }
            } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
                found.push(path);
            }
        }
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&source, &mut files);
    let calls: BTreeMap<String, usize> = files
        .iter()
        .filter_map(|file| {
            let text = std::fs::read_to_string(file).unwrap();
            let text = text.split("\nmod tests {").next().unwrap();
            let calls = [
                ".append(",
                ".append_encoded(",
                ".append_signed(",
                ".append_freeze(",
            ];
            let calls: usize = calls.iter().map(|call| text.matches(call).count()).sum();
            let name = file.strip_prefix(&source).unwrap().to_string_lossy();
            (calls > 0).then(|| (name.into_owned(), calls))
        })
        .collect();
    let known: BTreeMap<String, usize> = APPENDS
        .iter()
        .map(|(file, calls, _)| (String::from(*file), *calls))
        .collect();
    assert_eq!(calls, known);
}
