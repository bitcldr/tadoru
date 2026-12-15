//! The places of a revision that name a TSIG key, read from the snapshot in force and from the
//! files of the active generation.

use std::path::PathBuf;
use std::sync::Arc;

use dns_proto::Name;

use super::tests::{command, manager};
use crate::tsig_uses::{KeyUse, KeyUses};
use crate::{Live, Payload};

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
    let applied = manager.submit(command("uses", batch), 100).unwrap();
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
            100,
        )
        .unwrap();
    // The generation as its record names it reads. The same rules through the reader, written
    // wrong, refuse.
    assert!(KeyUses::of_generation(&manager, applied.revision).is_ok());
    let table: toml::Table = toml::from_str("[transfer]\nallow = [{ key = [] }]\n").unwrap();
    let read = super::super::tsig_uses::rules_for_tests(table.get("transfer"));
    assert!(read.is_err(), "{read:?}");
}
