//! The writers of the zones while a change of signed zones is not at its end: each one waits
//! before its first write while the change bars it, each reader, each stop and each prune of the
//! ledger goes on, and in the last two states of the change the writers go on while each command
//! and each generation waits.

use std::time::Instant;

use tadoru_core::acme::AcmeOutcome;
use tadoru_core::rights::{Authority, Level, Rights, Section};
use zone_store::secondary_copies::Checked;

use super::copies::*;
use super::root_loads::{load_root, root_id, root_load_from, root_of, rooted, source};
use super::*;
use crate::CopyFiles;
use crate::command::Transactions;
use crate::command::applying::owner::State;
use crate::command::applying::owner::tests::{STATES, disk, hold, open_command, waits};
use crate::command::copies::root::{RootAside, RootCheck};
use crate::command::copies::{AskHolds, CheckDone, CheckRefused, CopyExpired, LoadRefused};
use crate::command::journal::expiry_sweep::ExpiryOutcome;
use crate::command::journal::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
use crate::command::prune::prune_rounds::{PruneKind, RoundsEnd};
use crate::command::tests::{by_hand, id, replace};
use crate::command::zone_files::thaw::ThawSerial;

/// A value of a challenge.
const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

/// What a writer did: it waited for the open change of the test, or anything else, with its words.
#[derive(Debug, PartialEq)]
enum Did {
    Waited,
    Other(String),
}

fn did<T: std::fmt::Debug>(answer: Result<T, CommandError>) -> Did {
    match answer {
        Err(error) if waits(&error) => Did::Waited,
        other => Did::Other(format!("{other:?}")),
    }
}

/// What a writer did whose answer holds only the words of the refusal.
fn did_in_words(answer: &impl std::fmt::Debug) -> Did {
    let words = format!("{answer:?}");
    match words.contains(&format!("the change {} of signed zones", open_command())) {
        true => Did::Waited,
        false => Did::Other(words),
    }
}

/// Whether a writer waits in `Result` and `Dropping` as well: a command, or a writer that makes a
/// generation. The others go on there.
#[derive(Clone, Copy, PartialEq)]
enum Waits {
    UntilTheEnd,
    UnderTheBar,
}

/// Each writer of the server and of its zones, with a new key where it takes one.
const WRITERS: [(&str, Waits); 20] = [
    // First, because the control freezes the zone and folds its journal later.
    ("due checkpoint", Waits::UntilTheEnd),
    ("submit", Waits::UntilTheEnd),
    ("apply_all", Waits::UntilTheEnd),
    ("thaw", Waits::UntilTheEnd),
    ("thaw keyed", Waits::UntilTheEnd),
    ("freeze", Waits::UntilTheEnd),
    ("freeze keyed", Waits::UntilTheEnd),
    ("checkpoint", Waits::UntilTheEnd),
    ("checkpoint keyed", Waits::UntilTheEnd),
    ("reproject", Waits::UnderTheBar),
    ("restore missing", Waits::UnderTheBar),
    ("update", Waits::UnderTheBar),
    ("acme record", Waits::UnderTheBar),
    ("record change", Waits::UnderTheBar),
    ("record expiry", Waits::UnderTheBar),
    ("serial move", Waits::UnderTheBar),
    ("staged password", Waits::UnderTheBar),
    ("copy files", Waits::UnderTheBar),
    ("journal prune", Waits::UnderTheBar),
    ("offline checkpoint", Waits::UntilTheEnd),
];

/// A server with the zone `example.test`, whose journal holds one transaction, the zone `lab.test`,
/// which waits for a move of its serial, and an order of a certificate with dns-01.
struct World {
    dir: tempfile::TempDir,
    manager: ConfigManager,
    live: Arc<Live>,
}

fn world() -> World {
    let (dir, manager, live) = super::waits::waiting();
    let node = "tls_listen = [\"192.0.2.1:8853\"]\nacme_terms_agreed = true\n\
                acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n";
    generation(&manager, "acme-node", replace("node.toml", node), NOW + 110);
    manager
        .zones()
        .submit_update(command("u0", add("z", 9)), UnixSeconds::new(NOW + 120))
        .unwrap();
    // One transaction makes a zone due for a checkpoint.
    crate::set_checkpoint_limits_for_tests(&manager, 1, u64::MAX);
    state::prune_lock::PruneLock::make(&state_root(&dir)).unwrap();
    World { dir, manager, live }
}

/// The origin and the word of a person on the socket.
fn on_the_socket() -> crate::command::By {
    (by_hand(), Authority::Socket, tadoru_core::Acting::server())
}

impl World {
    /// Run `writer` of [`WRITERS`] once with the open change in `state`, or with none, and with
    /// `tag` in each key that it names.
    fn write(&self, writer: &str, tag: &str, state: Option<State>) -> Did {
        let (manager, zone) = (&self.manager, &super::waits::example());
        let now = UnixSeconds::new(NOW + 200);
        let zones = manager.zones();
        let key = |name: &str| id(&format!("{name}-{tag}"));
        let text = replace("server.toml", &format!("# {tag}\n"));
        match writer {
            "submit" => did(manager.submit(
                crate::command::tests::command(&format!("s-{tag}"), text),
                now,
            )),
            "apply_all" => did(manager.apply_all(
                |_| -> Result<(Vec<crate::command::Command>, ()), CommandError> {
                    Ok((Vec::new(), ()))
                },
                now.value(),
            )),
            "thaw" => did(zones.thaw(zone, key("t"), on_the_socket(), now, ThawSerial::AsWritten)),
            "thaw keyed" => {
                did(zones.thaw_keyed(zone, key("tk"), on_the_socket(), now, ThawSerial::AsWritten))
            }
            "freeze" => did(zones.freeze(zone, key("f"), on_the_socket(), now)),
            "freeze keyed" => did(zones.freeze_keyed(zone, key("fk"), on_the_socket(), now)),
            "checkpoint" => did(zones.checkpoint(zone, on_the_socket(), now)),
            "checkpoint keyed" => {
                did(zones.checkpoint_keyed(zone, key("ck"), on_the_socket(), now))
            }
            "due checkpoint" => {
                crate::note_due_for_tests(manager, zone);
                match zones.run_one_due_checkpoint(now, Instant::now(), false) {
                    None => {
                        let due = manager.checkpoints.lock().unwrap();
                        assert!(due.due.contains_key(zone), "the zone stays due");
                        assert!(!due.failed.contains_key(zone), "no failure is kept");
                        Did::Waited
                    }
                    Some((_, outcome)) => {
                        assert!(outcome.is_ok(), "{outcome:?}");
                        did(outcome)
                    }
                }
            }
            "reproject" => did(manager.reproject().map(drop)),
            "restore missing" => did(manager
                .restore_missing(&[std::path::PathBuf::from("server.toml")])
                .map(drop)),
            "update" => {
                let sent = command(&format!("u-{tag}"), add("w", 3));
                let answer = zones.submit_update(sent, now);
                let rcode = answer.as_ref().err().map(|refused| refused.rcode());
                let did = did_in_words(&answer.map_err(|error| error.to_string()));
                if did == Did::Waited {
                    assert_eq!(rcode, Some(dns_proto::Rcode::SERVFAIL));
                }
                did
            }
            "acme record" => {
                let record = crate::command::journal::acme::AcmeRecord::add(
                    &self.live.load(),
                    "example.test",
                    VALUE,
                )
                .unwrap();
                let answer = zones.submit_acme_record(record, tadoru_core::acme::acme_id(), now);
                let did = did_in_words(&answer);
                if did == Did::Waited {
                    // Asked again, the ledger says that no try of it applied.
                    assert!(matches!(answer, AcmeOutcome::Unsettled(_)), "{answer:?}");
                }
                did
            }
            "record change" => {
                let sent = crate::command::journal::record_submit::tests::submission(
                    "example-test",
                    &format!("k-{tag}"),
                    None,
                    "op",
                );
                let answer = zones.submit_record_change(&sent, &|| now, &|| true, &|| now);
                let did = did_in_words(&answer);
                if did == Did::Waited {
                    assert!(
                        matches!(
                            &answer,
                            RecordChangeOutcome::Answered(RecordChangeAnswer::Again {
                                status: 503,
                                ..
                            })
                        ),
                        "{answer:?}"
                    );
                }
                did
            }
            "record expiry" => {
                let (_dir, clock) = super::sweeps::clock_at(1_791_374_500);
                let outcome = zones.submit_record_expiry(zone, &clock, now);
                let did = did_in_words(&outcome);
                if did == Did::Waited {
                    // No failure: the schedule tries it again after a time that does not grow.
                    assert!(
                        matches!(outcome, ExpiryOutcome::Deferred { .. }),
                        "{outcome:?}"
                    );
                }
                did
            }
            "serial move" => {
                let moved = manager.witness().run_serial_moves(now);
                let did = did_in_words(&moved);
                if did == Did::Waited {
                    assert!(
                        matches!(&moved[..], [(_, MoveOutcome::Waits(_))]),
                        "{moved:?}"
                    );
                }
                did
            }
            "staged password" => {
                did(Transactions::of(manager)
                    .settle(None, None, None, |facts| facts.pointer.clone()))
            }
            "copy files" => match zones.remove_copy_files(&copy_id()).unwrap() {
                CopyFiles::NotSettled => Did::Waited,
                other => Did::Other(format!("{other:?}")),
            },
            // The hold of the prune of a journal gives nothing where it waits, and this reads it.
            "journal prune" => {
                let held = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    manager.prune_leaves_for_tests(zone)
                }));
                match held {
                    Err(_) => Did::Waited,
                    Ok(leaves) => Did::Other(format!("{leaves}")),
                }
            }
            // The command line runs one checkpoint in one process, so each run has its own manager.
            "offline checkpoint" => {
                let offline = ConfigManager::open(&roots_of(&self.dir))
                    .unwrap()
                    .with_live(Arc::new(Live::starting()));
                hold(&offline, state);
                did(offline
                    .stopped()
                    .checkpoint_with_server_stopped(zone, on_the_socket(), now))
            }
            other => unreachable!("{other}"),
        }
    }
}

/// While a change of signed zones bars every other writer, each writer waits before its first
/// write: no file of the config root or of the state root changes, the ledger included, and the
/// published set stays. In `Result` and `Dropping` a command and a generation still wait, and
/// change nothing, and any other writer goes on. The control: with no open change, no writer waits.
/// Breaks: any door with the purpose of a reader; a freeze or a checkpoint with no gate of its own,
/// which keeps the row that waits as a refusal under a new key; no gate in `apply_all_with`.
#[test]
fn each_writer_waits_for_a_change_of_signed_zones() {
    let world = world();
    for (state, bars) in STATES {
        hold(&world.manager, Some(state));
        for (writer, waits) in WRITERS {
            let case = format!("{state:?} {writer}");
            let before = disk(world.dir.path());
            let zones = Arc::clone(&world.live.load().zones);
            let done = world.write(writer, &format!("{state:?}").to_lowercase(), Some(state));
            if bars || waits == Waits::UntilTheEnd {
                assert_eq!(done, Did::Waited, "{case}");
                assert!(disk(world.dir.path()) == before, "{case}: a file changed");
                assert!(Arc::ptr_eq(&zones, &world.live.load().zones), "{case}");
            } else {
                assert_ne!(done, Did::Waited, "{case}");
            }
        }
    }
    hold(&world.manager, None);
    for (writer, _) in WRITERS {
        assert_ne!(world.write(writer, "after", None), Did::Waited, "{writer}");
    }
}

/// The generation of the open change is `staged` in the ledger, as a crash leaves it. A freeze and a
/// checkpoint by hand meet the gate before that row, so each one waits, and the ledger keeps no
/// refusal under a key. A thaw whose id has an applied row gets its answer, and a repeat of a
/// checkpoint that landed gets its first answer. After the end of the
/// change, the freeze under the same key lands. Breaks: a freeze or a checkpoint with no gate of
/// its own; a thaw or a checkpoint with no look at the ledger before the gate.
#[test]
fn the_staged_row_of_the_open_change_refuses_nothing() {
    use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
    let world = world();
    let (manager, zone) = (&world.manager, &super::waits::example());
    let now = UnixSeconds::new(NOW + 200);
    let zones = manager.zones();
    zones.freeze(zone, id("f0"), on_the_socket(), now).unwrap();
    let thaw = || zones.thaw(zone, id("t0"), on_the_socket(), now, ThawSerial::AsWritten);
    thaw().unwrap();
    let landed = || zones.checkpoint_keyed(zone, id("ck0"), on_the_socket(), now);
    let first = landed().unwrap();
    let gone = |authority| crate::command::Command {
        authority,
        ..crate::command::tests::command("s0", replace("server.toml", "# first\n"))
    };
    manager.submit(gone(Authority::Socket), now).unwrap();
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Flip)));
    let open = crate::command::tests::command(
        open_command().as_str(),
        replace("server.toml", "# signs\n"),
    );
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| manager.submit(open, now)))
        .unwrap_err();
    let row = |key: &str| manager.control.get(&id(key)).unwrap();
    assert_eq!(
        row(open_command().as_str()).map(|row| row.state),
        Some(tadoru_core::CommandState::Staged)
    );
    for (state, _) in STATES {
        hold(manager, Some(state));
        let freeze = zones.freeze_keyed(zone, id("fk"), on_the_socket(), now);
        assert_eq!(did(freeze), Did::Waited, "{state:?}");
        let checkpoint = zones.checkpoint_keyed(zone, id("ck"), on_the_socket(), now);
        assert_eq!(did(checkpoint), Did::Waited, "{state:?}");
        assert!(row("fk").is_none() && row("ck").is_none(), "{state:?}");
        let repeat = thaw();
        assert!(
            matches!(repeat, Err(CommandError::AlreadyApplied(_))),
            "{state:?}: {repeat:?}"
        );
        assert_eq!(landed().unwrap(), first, "{state:?}");
        // The answer of before goes to a caller who has the right alone. Break: no question before the
        // answer that the gate gives.
        let none = || {
            let rights = Rights::default();
            let proved = false;
            let read = Instant::now();
            let word = Authority::Account {
                rights,
                proved,
                read,
            };
            (by_hand(), word, tadoru_core::Acting::server())
        };
        let hidden = |refused: Option<CommandError>| {
            let right = matches!(refused, Some(CommandError::NotAllowed { .. }));
            assert!(right, "{state:?}: {refused:?}");
        };
        hidden(
            zones
                .thaw(zone, id("t0"), none(), now, ThawSerial::AsWritten)
                .err(),
        );
        hidden(zones.checkpoint_keyed(zone, id("ck0"), none(), now).err());
        hidden(zones.freeze_keyed(zone, id("fk"), none(), now).err());
        hidden(manager.submit(gone(none().1), now).err());
        let repeat = manager.submit(gone(Authority::Socket), now);
        assert!(
            matches!(repeat, Err(CommandError::AlreadyApplied(_))),
            "{state:?}: {repeat:?}"
        );
    }
    hold(manager, None);
    // The recovery puts the revision of the crash in force, and the next generation serves it.
    manager.recover(now).unwrap();
    let next = crate::command::tests::command("next", replace("server.toml", "# next\n"));
    manager.submit(next, now).unwrap();
    zones
        .freeze_keyed(zone, id("fk"), on_the_socket(), now)
        .unwrap();
}

/// The answer that the gate of an open change gives a repeat is judged by what the first try did. A
/// rollback names no part that it changes, so the names in the request do not say it. Break: give the
/// stored answer without the question.
#[test]
fn the_answer_of_a_rollback_takes_the_rights_of_its_first_try() {
    let world = world();
    let (manager, now) = (&world.manager, UnixSeconds::new(NOW + 200));
    let before = manager.generations.current().unwrap().unwrap();
    let change = crate::command::tests::command("s0", replace("server.toml", "# first\n"));
    manager.submit(change, now).unwrap();
    let back = |authority| crate::command::Command {
        authority,
        ..crate::command::tests::command("rb0", Payload::Rollback { to: before })
    };
    manager.submit(back(Authority::Socket), now).unwrap();
    for (state, _) in STATES {
        hold(manager, Some(state));
        let history = Authority::Account {
            rights: Rights::on_section(Section::History, Level::Modify).unwrap(),
            proved: false,
            read: Instant::now(),
        };
        let hidden = manager.submit(back(history), now);
        assert!(
            matches!(hidden, Err(CommandError::NotAllowed { .. })),
            "{state:?}: {hidden:?}"
        );
        let repeat = manager.submit(back(Authority::Socket), now);
        assert!(
            matches!(repeat, Err(CommandError::AlreadyApplied(_))),
            "{state:?}: {repeat:?}"
        );
    }
}

/// While the change bars every other writer, each reader answers, each prune of the ledger runs,
/// the start can open the times of the records, and the recovery and the replay of a start run.
/// Break: any of these doors as a writer.
#[test]
fn the_readers_the_prunes_and_the_start_go_on() {
    let world = world();
    let (manager, now) = (&world.manager, UnixSeconds::new(NOW + 200));
    let zone = super::waits::example();
    let base = manager.generations.current().unwrap().unwrap();
    let sent = crate::command::tests::command("dry", replace("server.toml", "# dry\n"));
    for (state, bars) in STATES {
        if !bars {
            continue;
        }
        hold(&world.manager, Some(state));
        let dry = manager.check(&sent, true, now).outcome;
        assert!(dry.is_ok(), "{state:?}: {dry:?}");
        let node = crate::command::tests::command("grant", replace("node.toml", ""));
        let grants = manager.grants_of(&node, false, now);
        assert!(grants.is_ok(), "{state:?}: {grants:?}");
        let edit = manager.check_zone_edit_on(&sent.payload, base);
        assert!(edit.is_ok(), "{state:?}: {edit:?}");
        let plan = manager.zones().catalog_plan(&zone, 0, now);
        assert!(plan.is_ok(), "{state:?}: {plan:?}");
        let repeat = manager.zones().answer_acme_repeat(
            &id("acme-none"),
            "example-test",
            "example.test",
            VALUE,
        );
        assert!(repeat.is_none(), "{state:?}: {repeat:?}");
        // The clock of the budget stands, so a slow disk does not end the rounds early.
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| now, &|| false, &|| start, 0);
        assert_eq!(rounds.end, RoundsEnd::Done, "{state:?}");
        for kind in PruneKind::ROUND {
            let ran = rounds.events.iter().find(|event| event.kind == kind);
            assert!(
                ran.is_some_and(|event| event.outcome.is_ok()),
                "{state:?} {kind:?}"
            );
        }
    }
    manager.zones().start_record_times_as_a_start();
    assert!(manager.locked_for_tests(|locked| locked.times_ready()));
    manager.recover(now).unwrap();
    replay(manager, &world.live, true).unwrap();
}

/// Under the bar, a check of the primary that worked for an expired copy moves nothing: the zone
/// stays stopped, and the row, `secondary.checked`, the deadline and the published set stay. A load
/// waits the same way, and the files of a copy stay. An expiry goes on, as it only stops a zone. In
/// `Result` the check serves the copy again. Breaks: the check, the load or the deletion as a
/// reader; the expiry as a writer.
#[test]
fn a_secondary_waits_and_its_expiry_goes_on() {
    let (dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let deadline = |manager: &ConfigManager| {
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        held.deadline().at()
    };
    let at_first = deadline(&manager);
    hold(&manager, Some(State::Walking));
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), at_first),
        CopyExpired::Stopped
    );
    let check = || {
        let checked = Checked::new(
            Serial::new(5),
            at(NOW + 400),
            at(NOW + 400 + i64::from(WEEK)),
            primary(),
        );
        manager
            .zones()
            .checked(&copy_id(), &checked, UnixSeconds::new(NOW + 400))
    };
    for (state, bars) in STATES {
        if !bars {
            continue;
        }
        hold(&manager, Some(state));
        let (before, files) = (standing(&manager, &live), disk(dir.path()));
        let zones = Arc::clone(&live.load().zones);
        let checked = check();
        assert!(
            matches!(
                &checked,
                Err(CheckRefused::Refused(LoadRefused::NotSettled { command }))
                    if *command == open_command()
            ),
            "{state:?}: {checked:?}"
        );
        let loaded = load(&manager, copy_of(6, ""), NOW + 300);
        assert!(
            matches!(loaded, Err(LoadRefused::NotSettled { .. })),
            "{state:?}: {loaded:?}"
        );
        let removed = manager.zones().remove_copy_files(&copy_id()).unwrap();
        assert_eq!(removed, CopyFiles::NotSettled, "{state:?}");
        assert_eq!(standing(&manager, &live), before, "{state:?}");
        assert_eq!(deadline(&manager), at_first, "{state:?}");
        assert!(Arc::ptr_eq(&zones, &live.load().zones), "{state:?}");
        assert!(disk(dir.path()) == files, "{state:?}: a file changed");
    }
    hold(&manager, Some(State::Result));
    let again = check();
    assert!(matches!(again, Ok(CheckDone::ServesAgain)), "{again:?}");
}

/// The check, the load and the move aside of a local root wait under the bar and change nothing. In
/// `Result` the load goes on. Break: any of the three as a reader.
#[test]
fn a_local_root_waits() {
    let (dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    hold(&manager, Some(State::Publishing));
    let files = disk(dir.path());
    let load = root_load_from(&manager, &live, root_of(6, ""), source(), NOW + 300);
    let loaded = manager
        .zones()
        .load_root(load, UnixSeconds::new(NOW + 300))
        .map(drop);
    assert!(
        matches!(loaded, Err(LoadRefused::NotSettled { .. })),
        "{loaded:?}"
    );
    let check = RootCheck {
        since: live.local_root().since(),
        serial: Serial::new(5),
        from: source(),
        at: at(NOW + 300),
        expire: None,
        holds: Box::new(|| AskHolds::Holds),
    };
    let checked = manager
        .zones()
        .checked_root(&root_id(), &check, UnixSeconds::new(NOW + 300))
        .map(drop);
    assert!(
        matches!(
            checked,
            Err(CheckRefused::Refused(LoadRefused::NotSettled { .. }))
        ),
        "{checked:?}"
    );
    let generation = live.local_root().generation();
    let aside = manager
        .zones()
        .set_aside_root(&root_id(), Serial::new(5), generation);
    assert_eq!(aside.unwrap(), RootAside::NotSettled);
    assert!(disk(dir.path()) == files, "a file changed");
    hold(&manager, Some(State::Result));
    load_root(&manager, &live, root_of(6, ""), NOW + 300).unwrap();
}
