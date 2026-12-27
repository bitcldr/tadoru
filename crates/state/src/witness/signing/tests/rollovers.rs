//! What a change of keys does to the rollover of its zone.

use super::restore::sign;
use super::*;

/// The key file of [`sign`], and the one after it.
const FROM: [u8; 32] = [5; 32];
const TO: [u8; 32] = [6; 32];
/// The key that the parent names after the last step.
const READY: [u8; 32] = [9; 32];

fn later(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(NOW + seconds)
}

/// A step of a rollover that puts `TO` in the place of `FROM`.
fn step(rollover: TargetRollover) -> SigningTarget {
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    SigningTarget {
        key_before: Some(FROM),
        key_after: Some(TO),
        rollover: Some(rollover),
        ..signed("a.test", Some(on), 7)
    }
}

/// How the new key file of a step came into its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ends {
    Settled,
    /// The process ended before the settle, and the next one settles.
    SettledAfterAStart,
    /// The version failed with the new key file in place.
    FailedAfter,
    /// The change failed with the old key file in place.
    FailedBefore,
}

/// `a.test` after a step `rollover` that ended as `ends`, at `later(20)`.
fn after(rollover: TargetRollover, ends: Ends) -> (tempfile::TempDir, SerialWitness) {
    let (dir, store) = store();
    sign(&store, "a.test");
    super::in_use::chosen(&store, "a.test");
    let (step, name, now) = (step(rollover), apex("a.test"), later(20));
    let command = command("k");
    store
        .decides(&decision("k", DecisionKind::Keys, vec![step]), AT)
        .unwrap();
    let fails = |stood| {
        let stood = [(name.clone(), stood)];
        store.fail_decision(&command, ("p", &stood), &basis(&store, BEFORE), now)
    };
    match ends {
        Ends::Settled => drop(
            store
                .settles(&command, std::slice::from_ref(&name), now)
                .unwrap(),
        ),
        Ends::SettledAfterAStart => {
            drop(store);
            let store = SerialWitness::open(dir.path()).unwrap();
            store.settles(&command, &[name], now).unwrap();
            return (dir, store);
        }
        Ends::FailedAfter => fails(KeyStood::After).unwrap(),
        Ends::FailedBefore => fails(KeyStood::NotAfter).unwrap(),
    }
    (dir, store)
}

const IN_PLACE: [Ends; 3] = [Ends::Settled, Ends::SettledAfterAStart, Ends::FailedAfter];

/// The start of a rollover gives the apex the goal to finish it, with a number of its own, as soon as
/// the new key file is in place, also where its version failed. What stood for the step before goes. A
/// start that failed with the old key file changes nothing.
/// Breaks: the goal comes with a version alone. It comes before the old one goes, and goes with it. A
/// change that failed with the old file writes it.
#[test]
fn a_start_writes_its_goal_with_the_key_file() {
    for ends in IN_PLACE {
        let (_dir, store) = after(TargetRollover::Start, ends);
        let held = rows(&store);
        let goal = SigningRollover {
            apex: apex("a.test"),
            choice: GoalChoice::Finish,
            goal: 4,
            since: later(20),
        };
        assert_eq!(
            (held.rollovers, held.facts),
            (vec![goal], vec![]),
            "{ends:?}"
        );
        assert_eq!(held.served_signed[0].started, None, "{ends:?}");
        assert_eq!(held.served_signed[0].ds_ready, None, "{ends:?}");
    }
    let (_dir, store) = after(TargetRollover::Start, Ends::FailedBefore);
    let held = rows(&store);
    let found = (held.rollovers[0].goal, held.facts.len());
    assert_eq!(found, (1, 2));
    assert_eq!(held.served_signed[0].started, Some(FROM));
}

/// The start of a rollover of a ZSK has no goal. It marks the key file that this node made, and a renewal
/// keeps the mark.
/// Breaks: it writes a goal. The mark is that of the file before. A renewal takes the mark away.
#[test]
fn a_start_of_a_zsk_marks_its_key_file() {
    for ends in IN_PLACE {
        let (_dir, store) = after(TargetRollover::StartZsk, ends);
        let mark = || {
            (
                rows(&store).rollovers,
                rows(&store).served_signed[0].started,
            )
        };
        assert_eq!(mark(), (vec![], Some(TO)), "{ends:?}");
        let version = SignedServe {
            apex: apex("a.test"),
            zone_id: String::from("zone"),
            base: rows_base(&store),
            row: new_row(8, 2),
            key: TO,
            judged_in: BEFORE,
        };
        let now = basis(&store, BEFORE);
        store.serve_signed(&[version], &now, later(30)).unwrap();
        assert_eq!(mark(), (vec![], Some(TO)), "{ends:?}");
    }
}

/// The row of `a.test` as a base.
fn rows_base(store: &SerialWitness) -> Option<BaseRow> {
    let row = store.read_all().unwrap().rows.remove(0);
    Some(BaseRow {
        serial: row.serial,
        digest: row.digest,
        digest_version: row.digest_version,
    })
}

/// After the end of a rollover no goal is left, and the first DS wait is over for the key that stays,
/// from the end on. A cancel leaves what the store says of that wait, also nothing. A cut between the
/// new key file and the settle changes none of that.
/// Breaks: the ready key is not written. It is not in the target. A cancel writes one. The goal stays.
#[test]
fn the_end_of_a_rollover_leaves_no_wait_for_the_first_ds() {
    for ends in IN_PLACE {
        for (ready, expected) in [(Some(READY), Some((READY, later(20)))), (None, None)] {
            let (_dir, store) = after(TargetRollover::End { ready }, ends);
            let held = rows(&store);
            assert_eq!((held.rollovers, held.facts), (vec![], vec![]), "{ends:?}");
            let found = held.served_signed[0].ds_ready.map(|of| (of.key, of.at));
            assert_eq!(found, expected, "{ends:?}");
        }
    }
}

/// A step of a rollover is a change of keys that signs the zone with another key file, and no other
/// change. Break: leave out one of the three conditions.
#[test]
fn only_a_change_of_a_key_file_is_a_step_of_a_rollover() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let good = step(TargetRollover::Start);
    let same_file = SigningTarget {
        key_after: Some(FROM),
        ..good.clone()
    };
    let no_version = SigningTarget {
        row: TargetRow::Stays,
        fact: SignedFact::Keep,
        ..good.clone()
    };
    for (kind, target) in [
        (GENERATION, good.clone()),
        (DecisionKind::Keys, same_file),
        (DecisionKind::Keys, no_version),
    ] {
        let refused = store.decides(&decision("k", kind, vec![target]), AT);
        assert!(
            matches!(refused, Err(StoreError::SigningRefused { .. })),
            "{kind:?}"
        );
    }
    store
        .decides(&decision("k", DecisionKind::Keys, vec![good]), AT)
        .unwrap();
}
