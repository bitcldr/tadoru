//! The warnings of a revision as an answer of the API reads them: the list that [`crate::Live`]
//! keeps from the log of a publish, the warnings of a key that it builds again at each read, and
//! the lists of a check that passes and of a check of a change that already runs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use dns_proto::Name;
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::catalog_member_tests::{
    NOW, catalog, primary, roots_in, set_ok, snapshot, started, writing,
};
use super::*;
use crate::revision_warnings::{CappedWarnings, RevisionWarning, WarningCode};

/// Rules of the catalog zone that a consumer can read.
const READ_BY: &str = "[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";

/// A `[zones]` whose `query_from` lets every address ask, so no rule of transfers is refused in
/// part by it.
const ASK: &str = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";

/// The change of `server.toml` to [`ASK`].
fn asking() -> crate::command::Payload {
    crate::command::Payload::ReplaceFile {
        path: PathBuf::from("server.toml"),
        content: String::from(ASK),
    }
}

/// The key set that holds the keys of `names`.
fn keys(names: &[&str]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    for name in names {
        let key = TsigKey::new(
            &Name::from_text(name).unwrap(),
            TsigAlgorithm::HmacSha256,
            &[7; 32],
        )
        .unwrap();
        keys.add(key).unwrap();
    }
    keys
}

/// The codes of `list`, in its order.
fn codes(list: &[RevisionWarning]) -> Vec<WarningCode> {
    list.iter().map(|warning| warning.code).collect()
}

/// The warnings of the catalog zone of [`catalog_at`] after it changed its name: its own
/// `query_from` refuses part of the reader of its rules, and the new name.
const RENAMED: [WarningCode; 2] = [
    WarningCode::TransferPastQueryFrom,
    WarningCode::CatalogRenamed,
];

/// The snapshot of revision `revision` whose one catalog zone is at `name`.
fn catalog_at(name: &str, revision: u64) -> crate::Snapshot {
    let mut snapshot = snapshot(
        set_ok(&[catalog("catalog", name, READ_BY)]),
        &["catalog"],
        ASK,
    );
    snapshot.revision = revision;
    snapshot
}

/// The publish of a revision that renames a catalog zone keeps its warning, which reads the
/// revision before: the list of `Live` names it, in the words of the log, though a snapshot alone
/// has no revision before. Breaks: build the list of `Live` again from the snapshot alone, keep the
/// list of the revision before, or keep nothing.
#[test]
fn live_keeps_the_warnings_that_its_publish_logged() {
    let live = crate::Live::new(catalog_at("catalog.invalid", 1));
    let logged = tests::logged(|| live.publish_after(catalog_at("catalog2.invalid", 2), |_| {}));
    let list = live.warnings();
    assert_eq!(codes(&list), RENAMED, "{list:?}");
    assert_eq!(list[1].file, PathBuf::from("zones/catalog/zone.toml"));
    for warning in &list {
        assert!(logged.contains(&warning.detail), "{logged}");
    }
}

/// A key that the server stops holding after the publish of a revision that names it shows in
/// the next read of the list, which builds the warnings of a key again from the set of now. The
/// control: while the key is held, no warning names it. Break: keep the warnings of a key with
/// the list, and read them from there.
#[test]
fn a_key_taken_out_after_the_publish_shows_in_the_next_read() {
    let held = Arc::new(ArcSwap::from_pointee(keys(&["xfr.example"])));
    let live = crate::Live::new(catalog_at("catalog.invalid", 1));
    live.serve_tsig_keys(Arc::clone(&held));
    let mut named = snapshot(
        set_ok(&primary(
            "keyed",
            "keyed.example",
            "[[transfer.allow]]\nkey = [\"xfr.example\"]\n",
            "",
        )),
        &[],
        ASK,
    );
    named.revision = 2;
    live.publish(named);
    assert!(
        !codes(&live.warnings()).contains(&WarningCode::TransferUnheldKey),
        "the control: {:?}",
        live.warnings()
    );
    held.store(Arc::new(keys(&[])));
    let list = live.warnings();
    assert_eq!(codes(&list), [WarningCode::TransferUnheldKey], "{list:?}");
    assert_eq!(list[0].file, PathBuf::from("zones/keyed/zone.toml"));
}

/// Where no list of the revision that runs is kept, as before the first new revision, the list is
/// built from the snapshot, and is not empty where the snapshot warns. Break: answer an empty list
/// where the kept list is of another revision.
#[test]
fn a_list_of_another_revision_is_built_again_from_the_snapshot() {
    let mut open = snapshot(
        set_ok(&primary(
            "open",
            "open.example",
            "[[transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n",
            "",
        )),
        &[],
        ASK,
    );
    open.revision = 4;
    let live = crate::Live::new(open);
    assert_eq!(codes(&live.warnings()), [WarningCode::TransferWholeFamily]);
}

/// A publish that logs after a newer one keeps the list of the newer one: the list of revision 2
/// stays, with the warning that only the kept list holds. Break: keep the list with no compare of
/// the revisions, which leaves the list of revision 1 kept and the warning gone.
#[test]
fn an_older_list_never_writes_over_a_newer_one() {
    let live = crate::Live::new(catalog_at("catalog.invalid", 1));
    live.publish_after(catalog_at("catalog2.invalid", 2), |_| {});
    live.keep_warnings(1, &live.snapshot().zones, CappedWarnings::of(Vec::new()));
    assert_eq!(codes(&live.warnings()), RENAMED);
}

/// An update of the zones alone, as RFC 2136 makes one, publishes another set of zones under the
/// same revision, and the next read of the list is of that set: the ANAME that the update takes
/// away no longer warns, and the one that it adds does. Break: read the kept list wherever its
/// revision runs, whatever set of zones runs.
#[test]
fn an_update_of_the_zones_alone_gives_the_list_of_its_zones() {
    let open = "[[transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n";
    let aname = "@ IN ANAME ns.dynamic.test.\n";
    let zones = |records: &str| set_ok(&primary("home", "home.example", open, records));
    let mut first = snapshot(zones(aname), &[], ASK);
    first.revision = 2;
    let live = crate::Live::new(catalog_at("catalog.invalid", 1));
    live.publish(first);
    let aname_codes = [WarningCode::TransferWholeFamily, WarningCode::TransferAname];
    assert_eq!(codes(&live.warnings()), aname_codes, "the control");
    live.publish_zones(Arc::new(zones("")), |_| {});
    assert_eq!(codes(&live.warnings()), [WarningCode::TransferWholeFamily]);
    live.publish_zones(Arc::new(zones(aname)), |_| {});
    assert_eq!(codes(&live.warnings()), aname_codes);
}

/// An update of the zones alone keeps the entries of the zones on the default of `query_from` that
/// the publish of its revision built with the revision before: a revision that keeps one zone on
/// the default gives no `zone_reach_default`, and the update of its zones gives none either. Break:
/// build them again with no revision before where the set of zones is another, which gives the
/// entry that the log never wrote.
#[test]
fn an_update_of_the_zones_alone_keeps_the_entries_of_the_default() {
    let zones = |records: &str| set_ok(&primary("home", "home.example", "", records));
    let mut first = snapshot(zones(""), &[], "");
    first.revision = 1;
    let live = crate::Live::new(first);
    let mut second = snapshot(zones(""), &[], "");
    second.revision = 2;
    live.publish(second);
    assert!(
        !codes(&live.warnings()).contains(&WarningCode::ZoneReachDefault),
        "the control: the count stays"
    );
    live.publish_zones(Arc::new(zones("www IN A 192.0.2.9\n")), |_| {});
    assert!(
        !codes(&live.warnings()).contains(&WarningCode::ZoneReachDefault),
        "{:?}",
        live.warnings()
    );
    assert_eq!(
        codes(&crate::zone_reach::reach_warnings(None, &live.snapshot())),
        [WarningCode::ZoneReachDefault],
        "the premise: with no revision before, the entry shows"
    );
}

/// Between the store of a new revision and the log of its warnings, the list of [`crate::Live`]
/// already holds the entries of the zones on the default that the publish built with the revision
/// before: a revision that keeps one zone on the default gives no `zone_reach_default` there, as it
/// gives none after. Break: keep the entries after the store, which leaves the reader of that
/// moment with none of its revision, so it builds them with no revision before.
#[test]
fn the_moment_after_the_store_reads_the_kept_entries_of_the_default() {
    let zones = |records: &str| set_ok(&primary("home", "home.example", "", records));
    let mut first = snapshot(zones(""), &[], "");
    first.revision = 1;
    let live = Arc::new(crate::Live::new(first));
    let seen: Arc<std::sync::Mutex<Option<Vec<WarningCode>>>> = Arc::default();
    {
        let reader = Arc::clone(&live);
        let seen = Arc::clone(&seen);
        *live.after_store.0.lock().unwrap() = Some(Box::new(move || {
            *seen.lock().unwrap() = Some(codes(&reader.warnings()));
        }));
    }
    let mut second = snapshot(zones(""), &[], "");
    second.revision = 2;
    live.publish(second);
    let seen = seen
        .lock()
        .unwrap()
        .take()
        .expect("the step after the store ran");
    assert!(!seen.contains(&WarningCode::ZoneReachDefault), "{seen:?}");
    assert!(!codes(&live.warnings()).contains(&WarningCode::ZoneReachDefault));
}

/// A server over `dir` with its first revision, and the pointer of what runs.
fn running(dir: &Path) -> (Arc<crate::Live>, Arc<crate::ConfigManager>) {
    crate::prepare(&roots_in(dir)).unwrap();
    let (live, manager) = started(dir, NOW);
    manager.adopt(NOW).unwrap();
    (live, manager)
}

/// A command of the API that replaces `path` with `text`.
fn replacing(name: &str, path: &str, text: &str) -> crate::Command {
    crate::Command {
        id: crate::CommandId::new(name).unwrap(),
        origin: crate::ChangeOrigin::Api {
            user: String::from("operator"),
        },
        revision: None,
        payload: crate::command::Payload::ReplaceFile {
            path: PathBuf::from(path),
            content: text.to_string(),
        },
    }
}

/// A check of a new name of a catalog zone that runs gives `catalog_renamed` in its list, judged
/// against the revision that runs, which the list of that revision does not hold. Break: judge the
/// check with no revision before.
#[test]
fn a_check_of_a_new_name_of_a_catalog_zone_answers_its_warning() {
    let dir = tempfile::tempdir().unwrap();
    let (live, manager) = running(dir.path());
    let files = vec![catalog("catalog", "catalog.invalid", READ_BY)];
    manager
        .submit(writing("api:catalog", &files, vec![asking()]), NOW + 1)
        .unwrap();
    assert!(
        !codes(&live.warnings()).contains(&WarningCode::CatalogRenamed),
        "the control: {:?}",
        live.warnings()
    );
    let renamed = replacing(
        "api:renamed",
        "zones/catalog/zone.toml",
        &format!("name = \"catalog2.invalid\"\nkind = \"catalog\"\n{READ_BY}"),
    );
    let Ok(crate::CheckedChange::Passed { warnings, .. }) =
        manager.check(&renamed, true, NOW + 2).outcome
    else {
        panic!("a check that passes");
    };
    assert_eq!(codes(&warnings), RENAMED, "{warnings:?}");
    assert_eq!(warnings[1].file, PathBuf::from("zones/catalog/zone.toml"));
}

/// A check of a change that already runs carries the list of the revision that runs, with the
/// warnings of a key built from the set of now: a key taken out after the save shows. The
/// control: with the key held, the list holds no warning of it. Breaks: answer an empty list for
/// an unchanged check, or read the warnings of a key that the publish kept.
#[test]
fn an_unchanged_check_answers_the_warnings_of_the_revision_that_runs() {
    let dir = tempfile::tempdir().unwrap();
    let (live, manager) = running(dir.path());
    let held = Arc::new(ArcSwap::from_pointee(keys(&["xfr.example"])));
    live.serve_tsig_keys(Arc::clone(&held));
    let zone = primary(
        "keyed",
        "keyed.example",
        "[[transfer.allow]]\nkey = [\"xfr.example\"]\n[[transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n",
        "",
    );
    manager
        .submit(writing("api:keyed", &zone, vec![asking()]), NOW + 1)
        .unwrap();
    let again = replacing("api:again", &zone[0].0, &zone[0].1);
    let unchanged =
        |manager: &crate::ConfigManager| match manager.check(&again, true, NOW + 2).outcome {
            Ok(crate::CheckedChange::Unchanged { warnings, .. }) => warnings,
            other => panic!("{other:?}"),
        };
    assert_eq!(
        codes(&unchanged(&manager)),
        [WarningCode::TransferWholeFamily]
    );
    held.store(Arc::new(keys(&[])));
    assert_eq!(
        codes(&unchanged(&manager)),
        [
            WarningCode::TransferUnheldKey,
            WarningCode::TransferWholeFamily
        ]
    );
}
