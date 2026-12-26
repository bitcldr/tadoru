//! The tests of the members of a catalog zone that drive a manager: the salt of the revision that
//! a change, a check, a save or a rename makes.

use super::*;
use tadoru_core::zone_folder::DIR;

use settings::zones::{META, RECORDS};

/// A hand edit of a catalog zone of a server that runs: the members that take a salt log it once,
/// after the generation of the edit is active. A read of the same revision again, as a start makes
/// it, logs nothing, and nor does the recovery of a start after it. Break: log the salt at every
/// read, or at none.
#[test]
fn the_revision_that_a_change_makes_logs_the_salt() {
    let dir = tempfile::tempdir().unwrap();
    let manager = running(dir.path());
    for (path, text) in met_at(0) {
        by_hand(dir.path(), &path, &text);
    }
    let logged = crate::testing::logged(|| reconciled(&manager, NOW + 1));
    assert_eq!(salt_lines(&logged), 1, "{logged}");
    let revision = manager.verified_current().unwrap().unwrap();
    let logged = crate::testing::logged(|| {
        manager.snapshot_of(revision).unwrap();
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
    drop(manager);
    let logged = crate::testing::logged(|| {
        let (_live, again) = started(dir.path(), NOW + 10);
        again.snapshot_of(revision).unwrap();
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
}

/// The check of a change, as the routes of a dry run make it, logs no salt line, and the save of
/// the same change after it logs one. Break: log the salt in the judge of a change.
#[test]
fn a_check_logs_no_salt_and_its_save_does() {
    let dir = tempfile::tempdir().unwrap();
    let manager = running(dir.path());
    let change = writing("add-catalog", &met_at(0), Vec::new());
    let logged = crate::testing::logged(|| {
        let checked = manager.check(&change, false, UnixSeconds::new(NOW + 1));
        assert!(checked.outcome.is_ok(), "{:?}", checked.outcome);
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
    let logged = crate::testing::logged(|| {
        manager.submit(change, UnixSeconds::new(NOW + 2)).unwrap();
    });
    assert_eq!(salt_lines(&logged), 1, "{logged}");
}

/// The grants of a change that `blocking.toml` gives, judged before its save, log no salt line,
/// and the save logs one. Break: log the salt in the judge of the grants.
#[test]
fn the_grants_of_a_change_log_no_salt_and_its_save_does() {
    let dir = tempfile::tempdir().unwrap();
    let manager = running(dir.path());
    let blocking = crate::command::Payload::ReplaceFile {
        path: PathBuf::from(settings::blocking::FILE),
        content: String::from(
            "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n",
        ),
    };
    let change = writing("add-catalog", &met_at(0), vec![blocking]);
    let logged = crate::testing::logged(|| {
        let granting = manager
            .grants_of(&change, true, UnixSeconds::new(NOW + 1))
            .unwrap();
        assert!(!granting.grants.is_empty(), "the judge ran");
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
    let logged = crate::testing::logged(|| {
        manager.submit(change, UnixSeconds::new(NOW + 2)).unwrap();
    });
    assert_eq!(salt_lines(&logged), 1, "{logged}");
}

/// A hand edit that the check of a hand edit refuses after the files read logs no salt line: a
/// trace of a journal of a primary under the id of a running catalog zone refuses an edit that
/// keeps it. Break: log the salt in the judge of a change.
#[test]
fn a_refused_save_logs_no_salt() {
    let dir = tempfile::tempdir().unwrap();
    let manager = running(dir.path());
    manager
        .submit(
            writing("add-catalog", &met_at(0), Vec::new()),
            UnixSeconds::new(NOW + 1),
        )
        .unwrap();
    let place = dir.path().join("state").join(DIR).join("catalog");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(
        place.join(zone_store::journal::FILE),
        b"a journal of a primary",
    )
    .unwrap();
    let (meta, text) = catalog(
        "catalog",
        "catalog.invalid",
        &format!("query_from = [\"127.0.0.0/8\", \"::1/128\", \"192.0.2.53/32\"]\n{READ_BY}"),
    );
    by_hand(dir.path(), &meta, &text);
    let logged = crate::testing::logged(|| {
        let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(NOW + 2))
            .unwrap();
        assert!(
            done.refused.iter().any(|(_, why)| why.contains("journal")),
            "{:?}",
            done.refused
        );
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
}

/// A catalog zone renamed by a hand edit while the server runs warns when its revision is
/// published. Renamed while the server is stopped, it does not warn at the next start: the start
/// publishes over nothing, so no revision in force names the old name. Break: give the publish of
/// a running server no revision before, which the first half catches.
#[test]
fn a_rename_warns_while_the_server_runs_and_not_after_a_stop() {
    let dir = tempfile::tempdir().unwrap();
    crate::prepare(&roots_in(dir.path())).unwrap();
    let at = |name: &str| {
        let (meta, text) = catalog("catalog", name, READ_BY);
        by_hand(dir.path(), &meta, &text);
    };
    {
        let (_live, manager) = started(dir.path(), NOW);
        manager.adopt(UnixSeconds::new(NOW)).unwrap();
        at("catalog.invalid");
        reconciled(&manager, NOW + 1);
        at("catalog2.invalid");
        let logged = crate::testing::logged(|| reconciled(&manager, NOW + 2));
        assert_eq!(
            logged
                .matches("changed its name from catalog.invalid. to catalog2.invalid.")
                .count(),
            1,
            "{logged}"
        );
    }
    at("catalog3.invalid");
    let logged = crate::testing::logged(|| {
        let (live, manager) = started(dir.path(), NOW + 10);
        let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile_at_start(UnixSeconds::new(NOW + 11))
            .unwrap();
        assert!(done.refused.is_empty(), "{:?}", done.refused);
        let revision = manager.verified_current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(revision).unwrap();
        manager
            .zones()
            .replay_and_publish(snapshot, |snapshot| {
                live.publish_after(snapshot, |_| {});
                Ok::<(), crate::CommandError>(())
            })
            .unwrap();
        let catalog = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "catalog")
            .map(|zone| zone.apex().to_string());
        assert_eq!(catalog.as_deref(), Some("catalog3.invalid."));
    });
    assert!(!logged.contains("changed its name"), "{logged}");
}

/// The roots of a server under `dir`.
pub(super) fn roots_in(dir: &Path) -> crate::Roots {
    let decided = |name: &str| crate::roots::Decided {
        path: dir.join(name),
        source: crate::roots::Source::Flag,
    };
    crate::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// A start of a server over `dir` that takes catalog zones: its pointer of what runs, and its
/// manager, with the serial witness open and the recovery done.
pub(super) fn started(dir: &Path, now: i64) -> (Arc<settings::Live>, Arc<crate::ConfigManager>) {
    let live = Arc::new(settings::Live::starting());
    let manager = crate::ConfigManager::open(&roots_in(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    (live, Arc::new(manager))
}

/// A pass over the config root of `manager`, as the watcher makes, which takes every edit.
fn reconciled(manager: &Arc<crate::ConfigManager>, now: i64) {
    let done = crate::watcher::Reconciler::new(Arc::clone(manager))
        .reconcile(UnixSeconds::new(now))
        .unwrap();
    assert!(done.refused.is_empty(), "{:?}", done.refused);
}

/// A command `name` of the API that writes each file of `files`, with `more` beside them.
pub(super) fn writing(
    name: &str,
    files: &[(String, String)],
    more: Vec<crate::command::Payload>,
) -> crate::Command {
    let mut payloads: Vec<crate::command::Payload> = files
        .iter()
        .map(|(path, text)| crate::command::Payload::CreateFile {
            path: PathBuf::from(path),
            content: text.clone(),
        })
        .collect();
    payloads.extend(more);
    crate::Command {
        id: crate::CommandId::new(name).unwrap(),
        origin: crate::ChangeOrigin::Api {
            user: String::from("operator"),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: crate::command::Payload::Batch(payloads),
    }
}

/// A server that runs over `dir`, with its first revision.
fn running(dir: &Path) -> Arc<crate::ConfigManager> {
    crate::prepare(&roots_in(dir)).unwrap();
    let (_live, manager) = started(dir, NOW);
    manager.adopt(UnixSeconds::new(NOW)).unwrap();
    manager
}

pub(super) const NOW: i64 = 1_791_374_400;

const READ_BY: &str = "[[transfer.allow]]\nfrom = [\"192.0.2.53\", \"198.51.100.0/24\"]\n";

/// The file of the catalog zone `id` at `name`, with `lines` after its name and kind.
fn catalog(id: &str, name: &str, lines: &str) -> (String, String) {
    (
        format!("{DIR}/{id}/{META}"),
        format!("name = {name:?}\nkind = \"catalog\"\n{lines}"),
    )
}

/// The files of a catalog zone with the two members whose labels meet at the epoch `epoch`.
fn met_at(epoch: u16) -> Vec<(String, String)> {
    let lines = format!("catalog = \"catalog\"\ncatalog_epoch = {epoch}\n");
    let mut files = vec![catalog("catalog", "catalog.invalid", READ_BY)];
    files.extend(primary("m1", "m1335177.example", &lines, ""));
    files.extend(primary("m2", "m161296.example", &lines, ""));
    files
}

/// The count of the salt lines of `logged`.
fn salt_lines(logged: &str) -> usize {
    logged
        .matches("a catalog zone gave a member a salt")
        .count()
}

/// The two files of the primary `id` at `name`, with `lines` after its name, and `records` after
/// its SOA, its NS set and the address of its server.
fn primary(id: &str, name: &str, lines: &str, records: &str) -> Vec<(String, String)> {
    vec![
        (
            format!("{DIR}/{id}/{META}"),
            format!("name = {name:?}\n{lines}"),
        ),
        (
            format!("{DIR}/{id}/{RECORDS}"),
            format!(
                "$TTL 300\n@ IN SOA ns.{name}. admin.{name}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.{name}.\nns IN A 192.0.2.2\n{records}"
            ),
        ),
    ]
}

/// Write `text` as the file `path` of the config root under `dir`, by hand.
fn by_hand(dir: &Path, path: &str, text: &str) {
    let file = dir.join("config").join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
}
