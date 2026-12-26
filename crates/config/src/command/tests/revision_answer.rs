//! The tests of the warnings that a check and a save answer that drive a manager.

use super::*;
use arc_swap::ArcSwap;
use dns_proto::Name;
use tadoru_core::zone_folder::DIR;
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::catalog_member::{roots_in, started, writing};
use settings::revision_warnings::{RevisionWarning, WarningCode};
use settings::zones::{META, RECORDS};

/// A check of a new name of a catalog zone that runs gives `catalog_renamed` in its list, judged
/// against the revision that runs, which the list of that revision does not hold. Break: judge the
/// check with no revision before.
#[test]
fn a_check_of_a_new_name_of_a_catalog_zone_answers_its_warning() {
    let dir = tempfile::tempdir().unwrap();
    let (live, manager) = running(dir.path());
    let files = vec![catalog("catalog", "catalog.invalid", READ_BY)];
    manager
        .submit(
            writing("api:catalog", &files, vec![asking()]),
            UnixSeconds::new(NOW + 1),
        )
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
    let Ok(crate::CheckedChange::Passed { warnings, .. }) = manager
        .check(&renamed, true, UnixSeconds::new(NOW + 2))
        .outcome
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
        .submit(
            writing("api:keyed", &zone, vec![asking()]),
            UnixSeconds::new(NOW + 1),
        )
        .unwrap();
    let again = replacing("api:again", &zone[0].0, &zone[0].1);
    let unchanged = |manager: &crate::ConfigManager| match manager
        .check(&again, true, UnixSeconds::new(NOW + 2))
        .outcome
    {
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

/// The change of `server.toml` to [`ASK`].
fn asking() -> crate::command::Payload {
    crate::command::Payload::ReplaceFile {
        path: PathBuf::from("server.toml"),
        content: String::from(ASK),
    }
}

/// A server over `dir` with its first revision, and the pointer of what runs.
fn running(dir: &Path) -> (Arc<settings::Live>, Arc<crate::ConfigManager>) {
    crate::prepare(&roots_in(dir)).unwrap();
    let (live, manager) = started(dir, NOW);
    manager.adopt(UnixSeconds::new(NOW)).unwrap();
    (live, manager)
}

/// A command of the API that replaces `path` with `text`.
fn replacing(name: &str, path: &str, text: &str) -> crate::Command {
    crate::Command {
        id: crate::CommandId::new(name).unwrap(),
        origin: crate::ChangeOrigin::Api {
            user: String::from("operator"),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: crate::command::Payload::ReplaceFile {
            path: PathBuf::from(path),
            content: text.to_string(),
        },
    }
}

/// A `[zones]` whose `query_from` lets every address ask, so no rule of transfers is refused in
/// part by it.
const ASK: &str = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";

/// Rules of the catalog zone that a consumer can read.
const READ_BY: &str = "[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";

/// The warnings of the catalog zone of [`catalog_at`] after it changed its name: its own
/// `query_from` refuses part of the reader of its rules, and the new name.
const RENAMED: [WarningCode; 2] = [
    WarningCode::TransferPastQueryFrom,
    WarningCode::CatalogRenamed,
];

/// The codes of `list`, in its order.
fn codes(list: &[RevisionWarning]) -> Vec<WarningCode> {
    list.iter().map(|warning| warning.code).collect()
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

const NOW: i64 = 1_791_374_400;

/// The file of the catalog zone `id` at `name`, with `lines` after its name and kind.
fn catalog(id: &str, name: &str, lines: &str) -> (String, String) {
    (
        format!("{DIR}/{id}/{META}"),
        format!("name = {name:?}\nkind = \"catalog\"\n{lines}"),
    )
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
