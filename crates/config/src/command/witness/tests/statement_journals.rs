//! The journal commands around a statement of a freeze state: a cut or a remake carries a statement
//! only where it records `read`. A cut or a remake of a damaged journal records `unread`, so the
//! zone needs a new statement, whether the cut keeps the place of the statement or not.

use super::freeze::{cut_after_damage, example_journal};
use super::statement_steps::make;
use super::statements::in_doubt;
use super::*;
use crate::command::Stated;
use tadoru_core::UnixSeconds;

/// What comes after the statement and two updates, before the last start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    /// Nothing: the control.
    Nothing,
    /// A damaged tail, and a cut at the last good frame, which keeps the place of the statement.
    Cut,
    /// A damaged tail, and a remake.
    Remake,
}

/// `example-test` stated not frozen serves, and takes two updates. Then a cut of a damaged tail at
/// its last good frame, which keeps the place of the statement, and a remake, each record
/// `unread`, and the next start stops the zone again with `freeze-uncertain`, naming that cut or
/// that remake. The control: the same zone with no damage serves at the last start. Break: the
/// rule of the place, under which the cut carries the statement.
#[test]
fn a_cut_or_a_remake_of_a_damaged_journal_after_a_statement_stops_the_zone_again() {
    for after in [After::Nothing, After::Cut, After::Remake] {
        let dir = in_doubt();
        let stated = make(&dir, Stated::NotFrozen, "stated").unwrap();
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        for (name, label, value) in [("u2", "b", 2), ("u3", "c", 3)] {
            manager
                .zones()
                .submit_update(
                    command(name, add(label, value)),
                    UnixSeconds::new(NOW + 110),
                )
                .unwrap();
        }
        drop(manager);
        match after {
            After::Nothing => {}
            After::Cut => cut_after_damage(&dir),
            After::Remake => remade_again(&dir),
        }
        let current = zone::journal::Header::read(&std::fs::read(example_journal(&dir)).unwrap())
            .unwrap()
            .0
            .id
            .octets();
        assert_eq!(Some(current) == stated.journal, after == After::Nothing);
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        match after {
            After::Nothing => assert_eq!(stop, None),
            After::Cut | After::Remake => {
                let by = if after == After::Cut {
                    "a cut"
                } else {
                    "a remake"
                };
                let stop = stop.unwrap();
                assert!(
                    stop.starts_with(crate::command::STOP_FREEZE_UNCERTAIN)
                        && stop.contains(&format!("was made by {by} that did not read")),
                    "{stop}"
                );
            }
        }
    }
}

/// A second remake of the journal of `example-test` after a damaged tail, under a command of its
/// own, as `tadoru zone journal remake` makes it.
fn remade_again(dir: &tempfile::TempDir) {
    let path = example_journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, &bytes).unwrap();
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let id = crate::command::tests::id("remake-again");
    let origin = crate::command::tests::by_hand();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake example-test",
        now: UnixSeconds::new(NOW + 150),
    };
    let crate::command::RemakeDecision::Remake(made) = manager
        .stopped()
        .decide_remake(&super::waits::example())
        .unwrap()
    else {
        panic!("a remake");
    };
    manager.stopped().make_remake(made, &command).unwrap();
}

/// A gone journal stated not frozen serves its files, and a freeze of it is refused until an update
/// makes its journal again; the freeze then lands. That is the way out for a zone that was frozen
/// when its journal went: state `--not-frozen`, start, let the first update make the journal again,
/// and freeze it. The control: the freeze after the update.
#[test]
fn a_stated_gone_journal_takes_a_freeze_once_an_update_makes_it_again() {
    let dir = super::freeze::seeded_pair();
    std::fs::remove_file(example_journal(&dir)).unwrap();
    make(&dir, Stated::NotFrozen, "stated").unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    let freeze = |name: &str, now: i64| {
        manager.zones().freeze(
            &super::waits::example(),
            crate::command::tests::id(name),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(now),
        )
    };
    let refused = freeze("freeze-gone", NOW + 110).unwrap_err().to_string();
    assert!(refusal_names_the_update(&refused), "{refused}");
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOW + 120))
        .unwrap();
    assert!(matches!(
        freeze("freeze-again", NOW + 130),
        Ok(crate::command::Freeze::Made(_))
    ));
}

/// Whether the refusal of a freeze says that the zone serves its files until the next update
/// makes its journal again.
fn refusal_names_the_update(refused: &str) -> bool {
    refused.contains(
        "zone example-test takes no freeze: it serves its files, because the journal is missing, \
         and the next update makes it again",
    )
}
