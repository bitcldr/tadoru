//! The warnings of a revision about the TSIG keys of a secondary catalog zone: a key of a table
//! that the key set does not hold, once for each place, at the file of the catalog and with its
//! code, and the catalogs that take their members unsigned, right after the warnings of a missing
//! key. The denial first, each beside its control.

use std::path::PathBuf;
use std::sync::Arc;
use tadoru_core::UnixSeconds;

use dns_proto::Name;
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::tests::{command, manager};
use crate::Payload;
use settings::Live;
use settings::revision_warnings::{WarningCode, revision_warnings};

/// The head of the `zone.toml` of the secondary catalog zone `catalog`.
const HEAD: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                    primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

/// A set of the keys `names`.
fn keys(names: &[&str]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    for one in names {
        let name = Name::from_text(one).unwrap();
        keys.add(TsigKey::new(&name, TsigAlgorithm::HmacSha256, &[7; 32]).unwrap())
            .unwrap();
    }
    keys
}

/// The snapshot in force after a revision of the `zone.toml` files `files`, each `(id, text)`.
fn snapshot_of(files: &[(&str, String)]) -> (tempfile::TempDir, Arc<settings::Snapshot>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let batch = Payload::Batch(
        files
            .iter()
            .map(|(id, text)| Payload::CreateFile {
                path: PathBuf::from(format!("zones/{id}/zone.toml")),
                content: text.clone(),
            })
            .collect(),
    );
    manager
        .submit(command("files", batch), UnixSeconds::new(100))
        .unwrap();
    (dir, live.snapshot())
}

/// The warnings of `snapshot` with the key set `keys`, as `(file, code, words)`.
fn said(snapshot: &settings::Snapshot, keys: &TsigKeys) -> Vec<(String, WarningCode, String)> {
    revision_warnings(None, snapshot, Some(keys))
        .into_iter()
        .map(|warning| {
            (
                warning.file.display().to_string(),
                warning.code,
                warning.detail,
            )
        })
        .collect()
}

/// A member of `catalog` at `label`, which names no key.
fn member(label: &str) -> String {
    format!(
        "name = \"{label}.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
         member_label = \"{label}\"\n"
    )
}

/// Each key of a table that the set does not hold warns once for each place, two rules of one key
/// each at its own index, at the file of the catalog, in the words of what stops and with the code
/// of its kind, after the warnings of the catalog's own keys. A key of a rule of transfers leaves
/// out its name. A member that takes the key warns
/// nothing, and a profile that makes no member warns too. The control: every key held warns of no
/// key. Breaks: the tables left out of the warnings, a member that warns of a key that it takes,
/// and two rules of one key that warn once.
#[test]
fn a_key_of_a_table_that_the_set_does_not_hold_warns_at_the_catalog() {
    let catalog = format!(
        "{HEAD}primary_key = \"held.example\"\n[member]\nprimary_key = \"lost.example\"\n\
         [[member.transfer.allow]]\nkey = [\"lost.example\"]\n[[member.transfer.allow]]\n\
         key = [\"lost.example\", \"held.example\"]\n[[group]]\nname = \"off\"\ntake = false\n\
         notify_key = \"lost.example\"\n"
    );
    let (_dir, snapshot) = snapshot_of(&[("catalog", catalog), ("shop", member("shop"))]);
    // A key of a rule of transfers names its place and leaves out the name, as a key pasted into
    // the rule can read as a name.
    let words = |setting: &str, stops: &str| match setting.contains(".transfer.") {
        true => format!(
            "catalog catalog names a TSIG key at {setting} that this server does not hold, so \
             {stops}. This warning repeats no part of the name"
        ),
        false => format!(
            "catalog catalog names the key lost.example in {setting}, which this server does not \
             hold, so {stops}"
        ),
    };
    let file = String::from("zones/catalog/zone.toml");
    let warned = said(&snapshot, &keys(&["held.example"]));
    let keyed: Vec<_> = warned
        .iter()
        .filter(|(_, code, _)| {
            matches!(
                code,
                WarningCode::TransferUnheldKey
                    | WarningCode::TransferUnheldNotifyKey
                    | WarningCode::TransferUnheldPrimaryKey
            )
        })
        .cloned()
        .collect();
    assert_eq!(
        keyed,
        [
            (
                file.clone(),
                WarningCode::TransferUnheldKey,
                words(
                    "member.transfer.allow[0].key",
                    "the rule allows nobody by it"
                ),
            ),
            (
                file.clone(),
                WarningCode::TransferUnheldKey,
                words(
                    "member.transfer.allow[1].key",
                    "the rule allows nobody by it"
                ),
            ),
            (
                file.clone(),
                WarningCode::TransferUnheldPrimaryKey,
                words(
                    "member.primary_key",
                    "each member that takes it rejects NOTIFY and checks and transfers nothing",
                ),
            ),
            (
                file.clone(),
                WarningCode::TransferUnheldNotifyKey,
                words(
                    "group[0].notify_key",
                    "each member that takes it sends no NOTIFY"
                ),
            ),
        ]
    );
    // The key warnings come first.
    assert_eq!(&warned[..4], &keyed[..]);
    let every = said(&snapshot, &keys(&["held.example", "lost.example"]));
    assert!(
        every.iter().all(|(_, code, _)| !matches!(
            code,
            WarningCode::TransferUnheldKey
                | WarningCode::TransferUnheldNotifyKey
                | WarningCode::TransferUnheldPrimaryKey
        )),
        "{every:?}"
    );
}

/// A secondary catalog zone that is on and names no `primary_key` warns `catalog_unsigned`. One
/// that names a key and has no key in `[member]` warns `catalog_members_unsigned`. Both come right
/// after the warnings of a missing key. A catalog with both keys warns neither, one that is off
/// warns neither, and one whose key the set does not hold warns of that key alone. Breaks: the
/// warning of a catalog that names a key, of a catalog that is off, and no warning of members
/// with no key.
#[test]
fn a_catalog_that_takes_its_members_unsigned_warns() {
    let catalog = |lines: &str| format!("{HEAD}{lines}");
    let codes = |lines: &str, held: &[&str]| -> Vec<WarningCode> {
        let (_dir, snapshot) = snapshot_of(&[("catalog", catalog(lines))]);
        said(&snapshot, &keys(held))
            .into_iter()
            .map(|(_, code, _)| code)
            .filter(|code| {
                matches!(
                    code,
                    WarningCode::CatalogUnsigned
                        | WarningCode::CatalogMembersUnsigned
                        | WarningCode::TransferUnheldPrimaryKey
                )
            })
            .collect()
    };
    assert_eq!(codes("", &[]), [WarningCode::CatalogUnsigned]);
    assert_eq!(
        codes("primary_key = \"k.example\"\n", &["k.example"]),
        [WarningCode::CatalogMembersUnsigned]
    );
    assert_eq!(
        codes(
            "primary_key = \"k.example\"\n[member]\nprimary_key = \"k.example\"\n",
            &["k.example"]
        ),
        []
    );
    assert_eq!(codes("enabled = false\n", &[]), []);
    assert_eq!(
        codes(
            "primary_key = \"lost.example\"\n[member]\nprimary_key = \"k.example\"\n",
            &["k.example"]
        ),
        [WarningCode::TransferUnheldPrimaryKey]
    );
    let (_dir, snapshot) = snapshot_of(&[("catalog", catalog(""))]);
    let warned = said(&snapshot, &keys(&[]));
    assert_eq!(
        warned[0],
        (
            String::from("zones/catalog/zone.toml"),
            WarningCode::CatalogUnsigned,
            String::from(
                "catalog catalog takes its members over an unsigned transfer. Name a TSIG key in \
                 primary_key, so that a forged copy cannot add or remove members"
            ),
        ),
        "{warned:?}"
    );
}
