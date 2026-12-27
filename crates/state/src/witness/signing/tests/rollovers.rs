//! The goal of a rollover, what a person states for a step of it, and what the last step rests on.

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

/// A cancel says nothing of the first DS wait, so one that was over stays over with its key and its time.
/// Break: a cancel takes it away.
#[test]
fn a_cancel_keeps_that_the_first_wait_was_over() {
    let (dir, store) = store();
    sign(&store, "a.test");
    by_hand(&dir)
        .execute(
            "UPDATE served_signed SET ds_ready = ?1, ds_ready_at = ?2",
            rusqlite::params![READY, NOW],
        )
        .unwrap();
    let cancel = step(TargetRollover::End { ready: None });
    store
        .decides(&decision("k", DecisionKind::Keys, vec![cancel]), AT)
        .unwrap();
    store
        .settles(&command("k"), &[apex("a.test")], later(20))
        .unwrap();
    let held = rows(&store).served_signed.remove(0);
    assert_eq!(held.key, Some(TO));
    let found = held.ds_ready.map(|of| (of.key, of.at));
    assert_eq!(found, Some((READY, UnixSeconds::new(NOW))));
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
    let plain = SigningTarget {
        key_after: Some(FROM),
        rollover: None,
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
        // It is no step, so the kind alone refuses it.
        (DecisionKind::Said, plain),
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

/// What a person says about the step of [`sign`], under the command `name`.
fn said<'a>(command: &'a CommandId, at: &'a [u8], goal: u64) -> SaidStep<'a> {
    SaidStep {
        command,
        audit: [3; 16],
        apex: at,
        zone_id: "zone",
        key_identity: FROM,
        serial: Some(Serial::new(6)),
        goal,
    }
}

/// A person who chooses gives the rollover a goal with a new number. The statements go and the waits
/// stay, because a wait names its goal. The receipt is there with it. No number comes twice, also after
/// a restore and a start.
/// Breaks: the statements stay. The number comes from the largest row. There is no receipt.
#[test]
fn a_choice_has_a_number_of_its_own_and_a_receipt() {
    let (dir, store) = store();
    sign(&store, "a.test");
    let name = apex("a.test");
    let now = basis(&store, AFTER);
    let (one, two, three) = (command("one"), command("two"), command("three"));
    let goal = store.choose_goal(&said(&one, &name, 0), GoalChoice::Finish, &now, AT);
    assert_eq!(goal.unwrap(), 1);
    let fact = SaidFact::Parent;
    assert_eq!(
        store
            .state_fact(&said(&two, &name, 1), fact, &now, AT)
            .unwrap(),
        2
    );
    let wait = SigningWait {
        apex: name.clone(),
        kind: WaitKind::Ds,
        restore: None,
        key_identity: Some(FROM),
        serial: Some(6),
        needed_ms: 9,
        proved_ms: 8,
        boot_id: [7; 16],
        boot_ms: 7,
        goal: 1,
        revision: 0,
    };
    store
        .put_wait(&now, &wait, None, DsTtlSeen::default())
        .unwrap();
    let goal = store.choose_goal(&said(&three, &name, 1), GoalChoice::Cancel, &now, later(5));
    assert_eq!(goal.unwrap(), 3);
    let held = rows(&store);
    let expected = SigningRollover {
        apex: name.clone(),
        choice: GoalChoice::Cancel,
        goal: 3,
        since: later(5),
    };
    assert_eq!((held.rollovers, held.facts.len()), (vec![expected], 0));
    assert_eq!(held.waits.len(), 1);
    for command in [&one, &two, &three] {
        let receipt = store.decision(command).unwrap().unwrap();
        assert_eq!(receipt.head.kind, DecisionKind::Said);
        assert_eq!(receipt.head.end.unwrap().result, DecisionResult::Applied);
        let target = &receipt.targets[0].target;
        assert_eq!((&target.apex, target.row), (&name, TargetRow::Stays));
        assert_eq!(target.permission, Some(Permission::asked([3; 16])));
        store.forgets(command).unwrap();
    }

    let word = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
    store
        .restore_signing(&restore_of(ID, true, &word), AT)
        .unwrap();
    // A restore with no copy of the witness loses the facts, until a person says each zone again.
    store
        .lock()
        .execute("UPDATE store SET signing_lost = NULL", [])
        .unwrap();
    drop(store);
    let store = SerialWitness::open(dir.path()).unwrap();
    let again = SaidStep {
        // A restore forgets the version that brought the key file.
        serial: None,
        ..said(&one, &name, 0)
    };
    let now = basis(&store, AFTER);
    let goal = store.choose_goal(&again, GoalChoice::Finish, &now, AT);
    assert_eq!(goal.unwrap(), 4);
    let stated = store.state_fact(
        &SaidStep {
            command: &two,
            goal: 4,
            ..again
        },
        fact,
        &now,
        AT,
    );
    assert!(
        matches!(stated, Err(StoreError::SigningRefused { .. })),
        "no server can show a key file that no version has: {stated:?}"
    );
}

/// What a person says counts for the step that the person saw, and never beside another change.
/// Breaks: do not compare the key file, the serial or the goal. Take it while a decision owes the apex,
/// while the facts are lost, or for a command that has a decision.
#[test]
fn a_person_speaks_only_for_the_step_that_was_seen() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let name = apex("a.test");
    let (new, old) = (command("new"), command("old"));
    let now = basis(&store, AFTER);
    store
        .choose_goal(&said(&old, &name, 0), GoalChoice::Finish, &now, AT)
        .unwrap();
    let good = said(&new, &name, 1);
    let refuses = |said: &SaidStep<'_>, now: &SigningBasis, is_stale: bool| {
        let before = dump(&store.lock());
        let chose = store.choose_goal(said, GoalChoice::Cancel, now, AT);
        let stated = store.state_fact(said, SaidFact::Parent, now, AT);
        for done in [chose, stated] {
            match is_stale {
                true => assert!(
                    matches!(done, Err(StoreError::SigningStale { .. })),
                    "{done:?}"
                ),
                false => assert!(
                    matches!(done, Err(StoreError::SigningRefused { .. })),
                    "{done:?}"
                ),
            }
        }
        assert_eq!(dump(&store.lock()), before);
    };
    for other in [
        SaidStep {
            key_identity: TO,
            ..good
        },
        SaidStep {
            serial: Some(Serial::new(7)),
            ..good
        },
        SaidStep { goal: 0, ..good },
        SaidStep { goal: 2, ..good },
    ] {
        refuses(&other, &now, true);
    }
    let lost = SigningBasis {
        lost: Some(AT),
        ..now
    };
    refuses(&good, &lost, true);
    refuses(
        &SaidStep {
            command: &old,
            ..good
        },
        &now,
        false,
    );
    let marks = |lost: Option<i64>| {
        let marked = "UPDATE store SET signing_lost = ?1";
        store.lock().execute(marked, [lost]).unwrap();
    };
    marks(Some(NOW));
    refuses(&good, &basis(&store, AFTER), false);
    marks(None);
    store
        .decides(
            &decision("k", DecisionKind::Keys, vec![step(TargetRollover::Start)]),
            AT,
        )
        .unwrap();
    refuses(&good, &now, false);
}

/// A statement that is made again has a new number, and it takes the place of the first. One about a
/// step from before goes. An apex has a statement for each server that it can have, and one for the
/// parent. The next one is refused, and nothing of it is written.
/// Breaks: the first number stays. The old step stays. No limit.
#[test]
fn an_apex_keeps_the_statements_of_its_step_up_to_a_limit() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let name = apex("a.test");
    let now = basis(&store, AFTER);
    let at = |host: usize| {
        let host = u16::try_from(host).unwrap();
        SaidFact::Server(std::net::SocketAddr::from(([192, 0, 2, 1], 1 + host)))
    };
    let state = |count: usize, fact| {
        let command = command(&format!("c{count}"));
        store.state_fact(&said(&command, &name, 0), fact, &now, later(1))
    };
    store
        .lock()
        .execute_batch(
            "INSERT INTO signing_facts (apex, fact, address, port, key_identity, serial, goal, number,
                                        stated_at)
                 SELECT apex, 'server', x'c0000201', 9999, zeroblob(32), 6, 0, 1, 1
                 FROM served_signed",
        )
        .unwrap();
    assert_eq!(state(0, SaidFact::Parent).unwrap(), 1);
    assert_eq!(state(1, SaidFact::Parent).unwrap(), 2);
    let expected = SigningFact {
        apex: name.clone(),
        fact: SaidFact::Parent,
        key_identity: FROM,
        serial: 6,
        goal: 0,
        number: 2,
        at: later(1),
    };
    assert_eq!(rows(&store).facts, [expected]);
    for host in 0..MAX_SERVERS_OF_APEX {
        state(2 + host, at(host)).unwrap();
    }
    assert_eq!(rows(&store).facts.len(), 65);
    let before = dump(&store.lock());
    let full = state(100, at(MAX_SERVERS_OF_APEX));
    assert!(
        matches!(full, Err(StoreError::SigningFull { .. })),
        "{full:?}"
    );
    assert_eq!(dump(&store.lock()), before);
    // One that is there already needs no place.
    state(101, at(0)).unwrap();
}

/// With the most statements of all apexes together, the next one is refused before the store has it, so
/// the read of the part goes on. One that is there already is stated again.
/// Break: the limit of all is not counted. The read then refuses the whole part.
#[test]
fn a_statement_past_the_limit_of_all_is_refused_and_the_part_still_reads() {
    let (dir, store) = store();
    sign(&store, "a.test");
    let name = apex("a.test");
    let now = basis(&store, AFTER);
    let state = |id: &str, fact| {
        let command = command(id);
        store.state_fact(&said(&command, &name, 0), fact, &now, later(1))
    };
    state("first", SaidFact::Parent).unwrap();
    // The other rows are each of an apex of their own: one label of six octets.
    by_hand(&dir)
        .execute(
            "WITH RECURSIVE counted(at) AS (SELECT 1 UNION ALL SELECT at + 1 FROM counted WHERE at < ?1)
             INSERT INTO signing_facts (apex, fact, address, port, key_identity, serial, goal, number,
                                        stated_at)
                 SELECT CAST(x'06' || printf('%06d', at) || x'00' AS BLOB), 'parent', x'', 0,
                        zeroblob(32), 6, 0, 1, 1
                 FROM counted",
            [MAX_FACTS - 1],
        )
        .unwrap();
    assert_eq!(rows(&store).facts.len(), MAX_FACTS);
    let server = SaidFact::Server(std::net::SocketAddr::from(([192, 0, 2, 1], 53)));
    let full = state("next", server);
    assert!(
        matches!(
            full,
            Err(StoreError::SigningFull {
                limit: MAX_FACTS,
                ..
            })
        ),
        "{full:?}"
    );
    state("again", SaidFact::Parent).unwrap();
    assert_eq!(rows(&store).facts.len(), MAX_FACTS);
}

/// The last step goes in while each wait, the goal, each statement and the TTL are what the caller read.
/// Another write of any of them alone refuses it, and so does a restore.
/// Breaks: read the first wait alone. Do not read the goal. Do not read the statements, or compare them
/// without their number. Take the TTL from the caller.
#[test]
fn the_last_step_rests_on_each_part_of_its_judgment() {
    let end = decision(
        "end",
        DecisionKind::Keys,
        vec![step(TargetRollover::End { ready: Some(READY) })],
    );
    type Change = fn(&SerialWitness, &[SigningWait]);
    fn sql(store: &SerialWitness, change: &str) {
        store.lock().execute_batch(change).unwrap();
    }
    fn wrote(store: &SerialWitness, wait: &SigningWait) {
        let now = basis(store, AFTER);
        let same = DsTtlSeen::default();
        store.put_wait(&now, wait, Some(wait), same).unwrap();
    }
    let changes: [(&str, Change); 11] = [
        ("the first wait", |store, waits| wrote(store, &waits[0])),
        ("the second wait", |store, waits| wrote(store, &waits[1])),
        ("the third wait", |store, waits| wrote(store, &waits[2])),
        ("a wait that is gone", |store, _| {
            sql(store, "DELETE FROM signing_waits WHERE kind = 'ds'");
        }),
        ("the goal", |store, _| {
            sql(store, "UPDATE signing_rollovers SET goal = 9");
        }),
        ("no goal", |store, _| {
            sql(store, "DELETE FROM signing_rollovers")
        }),
        ("a statement that is gone", |store, _| {
            sql(store, "DELETE FROM signing_facts WHERE fact = 'server'");
        }),
        ("the number of a statement", |store, _| {
            sql(
                store,
                "UPDATE signing_facts SET number = 9 WHERE fact = 'parent'",
            );
        }),
        ("the TTL", |store, _| {
            sql(store, "UPDATE signing_parent SET largest_ds_ttl = 61");
        }),
        ("the mark of the TTL", |store, _| {
            sql(store, "UPDATE signing_parent SET ttl_unknown = 1");
        }),
        ("nothing", |_, _| {}),
    ];
    for (what, change) in changes {
        let (_dir, store) = store();
        sign(&store, "a.test");
        super::in_use::chosen(&store, "a.test");
        let now = basis(&store, AFTER);
        for kind in [WaitKind::Dnskey, WaitKind::Signature, WaitKind::Ds] {
            let wait = SigningWait {
                apex: apex("a.test"),
                kind,
                restore: None,
                key_identity: Some(FROM),
                serial: Some(6),
                needed_ms: 9,
                proved_ms: 9,
                boot_id: [7; 16],
                boot_ms: 7,
                goal: 1,
                revision: 0,
            };
            store.put_wait(&now, &wait, None, known(60)).unwrap();
        }
        let read = rows(&store);
        change(&store, &read.waits);
        let name = apex("a.test");
        let rests = StepRests {
            apex: &name,
            waits: &read.waits,
            goal: 1,
            facts: &read.facts,
            ds_ttl: known(60),
        };
        let done = store.decide_resting(&end, RestsOn::Step(rests), &|| true, &now, AT);
        match what {
            "nothing" => done.unwrap(),
            _ => assert!(
                matches!(done, Err(StoreError::SigningStale { .. })),
                "{what}: {done:?}"
            ),
        }
    }
}
