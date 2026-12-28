//! Each change of the keys that a person asks for, under an id that looks like the one of a step of the
//! server. A start of the server goes on with it as with each other change of a person.

use super::alone::new_key;
use super::brought::Bare;
use super::firsts::First;
use super::imports::{Pem, has_key};
use super::on::on;
use super::*;
use crate::command::signing::import::KeyImported;
use crate::command::signing::on::{KeyOutcome, SignOnError, TurnedOn};

const IMPORT: &str = "an import";
const ALONE: &str = "an import that waits for a policy";
const NEW: &str = "a new key";

/// What the change gives for the key, or that it is not at its end.
fn outcome(kind: &str, server: &Server, name: &str, key: &Pem) -> Result<KeyOutcome, String> {
    let done = match kind {
        NEW => server.on(name, &on()).map(|TurnedOn { key, .. }| key),
        _ => (server.import(name, key)).map(|KeyImported { key, .. }| key),
    };
    done.map_err(|error| match error {
        SignOnError::Command(CommandError::NotSettled { .. }) => String::from("open"),
        error => error.to_string(),
    })
}

/// The server stops after the decision of an import, of an import with no policy and of a new key, and in
/// the middle of its files. The next start goes on whatever the id looks like, and it also waits for a row
/// that does not read.
/// Breaks: the name alone says that a change is a step of the server. A row that does not read counts as
/// one of the server.
#[test]
fn a_change_of_a_person_goes_on_whatever_its_id_looks_like() {
    let names = ["k", "zsk-rollover:k", "key-rollover:k"];
    let cuts = ["the decision", "the rename", "no read"];
    for (kind, name, cut) in [IMPORT, ALONE, NEW]
        .into_iter()
        .flat_map(|kind| names.map(|name| (kind, name)))
        .flat_map(|(kind, name)| cuts.map(|cut| (kind, name, cut)))
    {
        let case = format!("{kind}, {name}, {cut}");
        let (disk, keys) = match kind {
            ALONE => {
                let zone = Bare::new(false);
                (zone.disk, zone.keys)
            }
            _ => {
                let first = First::new((true, false));
                (first.disk, first.keys)
            }
        };
        let start = || disk.start_with(Clock::Synchronized, T0, keys.clone());
        let server = start();
        if cut == "the rename" {
            keys.fail("commit", STEP, usize::MAX);
        } else {
            stop_proofs(&disk, None);
            server.store(state::SerialWitness::fail_next_write_after_commit);
        }
        let key = new_key();
        let open = outcome(kind, &server, name, &key);
        assert_eq!(open, Err(String::from("open")), "{case}");
        drop(server);
        keys.heal();
        if cut != "the rename" {
            let_proofs(&disk);
        }
        let mut server = match cut {
            "no read" if name == "k" => continue,
            "no read" => {
                // The text is no UTF-8 then, so a read of the whole row fails.
                let set = |to: &str| {
                    disk.outside(&format!(
                        "UPDATE commands SET changes = CAST({to} AS TEXT) WHERE id = '{name}'"
                    ));
                };
                set("x'ff' || CAST(changes AS BLOB)");
                let server = start();
                assert_eq!(keys.identity(CURRENT), None, "{case}");
                assert!(disk.is_open(), "{case}");
                set("substr(CAST(changes AS BLOB), 2)");
                server.settle();
                server
            }
            _ => start(),
        };
        for _ in 0..2 {
            let done = outcome(kind, &server, name, &key);
            assert!(
                matches!(done, Ok(KeyOutcome::Made { .. })),
                "{case}: {done:?}"
            );
            assert!(!disk.is_open(), "{case}");
            assert!(keys.identity(CURRENT).is_some(), "{case}");
            assert!(kind == NEW || has_key(&keys, CURRENT, &key), "{case}");
            drop(server);
            server = start();
        }
    }
}
