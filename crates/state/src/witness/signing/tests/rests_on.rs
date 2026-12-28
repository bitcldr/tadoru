//! A change of keys that rests on a fact of the store.

use super::restore::sign;
use super::*;

const READY: [u8; 32] = [1; 32];

/// A step of a rollover of `name`, which [`sign`] signed.
fn step(name: &str) -> NewDecision {
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    let target = SigningTarget {
        key_before: Some([5; 32]),
        key_after: Some([6; 32]),
        retired_name: Some(String::from("keys.retired-3.toml")),
        ..signed(name, Some(on), 7)
    };
    decision("step", DecisionKind::Keys, vec![target])
}

/// Write a wait of `kind` for the zone of [`sign`], and give it as a caller reads it.
fn waits_for(store: &SerialWitness, kind: WaitKind, restore: Option<RestoreId>) -> SigningWait {
    let wait = SigningWait {
        apex: apex("a.test"),
        kind,
        restore,
        key_identity: Some([5; 32]),
        serial: Some(6),
        needed_ms: 1_000,
        proved_ms: 1_000,
        boot_id: [7; 16],
        boot_ms: 100,
        goal: 0,
        revision: 0,
    };
    let revision = store.put_wait(&basis(store, AFTER), &wait, None, DsTtlSeen::default());
    SigningWait {
        revision: revision.unwrap(),
        ..wait
    }
}

fn is_stale(store: &SerialWitness, fact: RestsOn<'_>) -> bool {
    let before = dump(&store.lock());
    let done = store.decide_resting(&step("a.test"), fact, &|| true, &basis(store, AFTER), AT);
    let written = dump(&store.lock()) != before;
    assert!(!written || done.is_ok(), "a refusal writes nothing");
    matches!(done, Err(StoreError::SigningStale { .. }))
}

/// A step goes in while its wait is the row that the caller read, and never after another write of
/// that row, also where the write changed no time, after its end, or for a wait of another kind.
/// Breaks: read no wait in the transaction. Compare the times in place of the revision.
#[test]
fn a_step_rests_on_the_wait_that_was_read() {
    for kind in [WaitKind::Dnskey, WaitKind::Signature] {
        let (_dir, store) = store();
        sign(&store, "a.test");
        let read = waits_for(&store, kind, None);
        let now = basis(&store, AFTER);
        let other = match kind {
            WaitKind::Dnskey => WaitKind::Signature,
            _ => WaitKind::Dnskey,
        };
        let elsewhere = SigningWait {
            kind: other,
            ..read.clone()
        };
        assert!(is_stale(&store, RestsOn::Wait(&elsewhere)));

        // A look wrote the same numbers again.
        let revision = store
            .put_wait(&now, &read, Some(&read), DsTtlSeen::default())
            .unwrap();
        assert!(is_stale(&store, RestsOn::Wait(&read)));
        let again = SigningWait { revision, ..read };
        store
            .decide_resting(&step("a.test"), RestsOn::Wait(&again), &|| true, &now, AT)
            .unwrap();
        assert_eq!(states(&store, "step").0.len(), 1);

        let (_dir, store) = self::store();
        sign(&store, "a.test");
        let read = waits_for(&store, kind, None);
        store.end_wait(&now, &read, None, AT).unwrap();
        assert!(is_stale(&store, RestsOn::Wait(&read)));
    }
}

/// The last step of a rollover goes in while each thing that its judgment read stands: each wait, the
/// goal, each statement and the TTL of the DS records. A statement that came after the read refuses it too.
/// Breaks: leave out one of the four. Ask for the first wait alone. Compare a statement with no number.
/// Look only for the statements that the caller names, or count them. The same statement again gets a new
/// number.
#[test]
fn a_last_step_rests_on_each_thing_that_was_read() {
    let name = apex("a.test");
    enum Says {
        Goal(GoalChoice),
        Fact(SaidFact),
    }
    const fn parent(names_servers: bool) -> Says {
        Says::Fact(SaidFact::Parent { names_servers })
    }
    let say = |store: &SerialWitness, what: &str, goal, says: Says| {
        let command = command(what);
        let said = SaidStep {
            command: &command,
            audit: [3; 16],
            apex: &name,
            zone_id: "zone",
            key_identity: [5; 32],
            serial: Some(Serial::new(6)),
            goal,
        };
        let now = basis(store, AFTER);
        match says {
            Says::Goal(choice) => store.choose_goal(&said, choice, &now, AT).unwrap(),
            Says::Fact(fact) => store.state_fact(&said, fact, &now, AT).unwrap(),
        };
    };
    let again = |store: &SerialWitness, at: usize| {
        let read = rows(store).waits.swap_remove(at);
        let now = basis(store, AFTER);
        store
            .put_wait(&now, &read, Some(&read), DsTtlSeen::default())
            .unwrap();
    };
    let ttl = |store: &SerialWitness, set: &str| {
        let done = store
            .lock()
            .execute(&format!("UPDATE signing_parent SET {set}"), [])
            .unwrap();
        assert_eq!(done, 1);
    };
    let server = |store: &SerialWitness| {
        let at = std::net::SocketAddr::from(([192, 0, 2, 1], 53));
        say(store, "fact", 1, Says::Fact(SaidFact::Server(at)));
    };
    let gone = |store: &SerialWitness| {
        let done = store.lock().execute("DELETE FROM signing_facts", []);
        assert_eq!(done.unwrap(), 1);
    };
    // Each change after the read.
    type Change<'a> = &'a dyn Fn(&SerialWitness);
    let changes: [(&str, Change<'_>); 10] = [
        ("nothing", &|_| {}),
        ("the same again", &|store| {
            say(store, "fact", 1, parent(false))
        }),
        ("the first wait", &|store| again(store, 0)),
        ("the second wait", &|store| again(store, 1)),
        ("the goal", &|store| {
            say(store, "goal", 1, Says::Goal(GoalChoice::Finish));
        }),
        ("the statement", &|store| {
            say(store, "fact", 1, parent(true))
        }),
        ("a statement more", &server),
        ("a statement that is gone", &gone),
        ("the TTL", &|store| ttl(store, "largest_ds_ttl = 7200")),
        ("a TTL that is not known", &|store| {
            ttl(store, "ttl_unknown = 1");
        }),
    ];
    for (what, change) in changes {
        let stands = matches!(what, "nothing" | "the same again");
        let (_dir, store) = store();
        sign(&store, "a.test");
        say(&store, "one", 0, Says::Goal(GoalChoice::Finish));
        say(&store, "two", 1, parent(false));
        for kind in [WaitKind::Ds, WaitKind::Signature] {
            waits_for(&store, kind, None);
        }
        store
            .lock()
            .execute(
                "INSERT OR REPLACE INTO signing_parent (apex, name, largest_ds_ttl)
                 VALUES (?1, 'a.test.', 3600)",
                [&name],
            )
            .unwrap();
        let read = rows(&store);
        assert_eq!((read.waits.len(), read.facts.len()), (2, 1));
        let step = StepRests {
            apex: &name,
            waits: &read.waits,
            goal: 1,
            facts: &read.facts,
            ds_ttl: read.parents[0].ds_ttl,
        };
        change(&store);
        assert_eq!(is_stale(&store, RestsOn::Step(step)), !stands, "{what}");
        let is_written = store.decision(&command("step")).unwrap().is_some();
        assert_eq!(is_written, stands, "{what}");
    }
}

/// The statements are compared as a set: their order says nothing, and one that is named twice stands
/// for no other one and does no harm. Breaks: compare them in their order. Compare how many there are.
#[test]
fn a_last_step_compares_the_statements_as_a_set() {
    let name = apex("a.test");
    for (what, stands) in [
        ("another order", true),
        ("each and one twice", true),
        ("one twice for both", false),
    ] {
        let (_dir, store) = store();
        sign(&store, "a.test");
        super::in_use::chosen(&store, "a.test");
        let mut facts = rows(&store).facts;
        assert_eq!(facts.len(), 2);
        match what {
            "another order" => facts.reverse(),
            "each and one twice" => facts.push(facts[0].clone()),
            _ => facts[1] = facts[0].clone(),
        }
        let step = StepRests {
            apex: &name,
            waits: &[],
            goal: 1,
            facts: &facts,
            ds_ttl: DsTtlSeen::default(),
        };
        assert_eq!(is_stale(&store, RestsOn::Step(step)), !stands, "{what}");
        let is_recorded = store.decision(&command("step")).unwrap().is_some();
        assert_eq!(is_recorded, stands, "{what}");
    }
}

/// The last step takes no wait of another zone, and none from before the last restore.
/// Breaks: leave out the look at the apex, or the one at the restore.
#[test]
fn a_last_step_takes_no_wait_from_elsewhere() {
    let name = apex("a.test");
    for (apex, restore) in [(apex("b.test"), None), (name.clone(), Some(ID))] {
        let (_dir, store) = store();
        sign(&store, "a.test");
        let wait = SigningWait {
            apex,
            ..waits_for(&store, WaitKind::Dnskey, restore)
        };
        let step = StepRests {
            apex: &name,
            waits: std::slice::from_ref(&wait),
            goal: 0,
            facts: &[],
            ds_ttl: DsTtlSeen::default(),
        };
        assert!(is_stale(&store, RestsOn::Step(step)));
    }
}

/// The time of a wait that began before the last restore proves nothing.
/// Break: compare the wait with its row alone.
#[test]
fn a_wait_from_before_a_restore_carries_no_step() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let read = waits_for(&store, WaitKind::Dnskey, Some(ID));
    assert_eq!(rows(&store).waits, std::slice::from_ref(&read));
    assert!(is_stale(&store, RestsOn::Wait(&read)));
}

/// A start rests on the end of the first DS wait with the key of its caller.
/// Breaks: take the end with another key. Take a zone whose end was taken back.
#[test]
fn a_start_rests_on_the_end_of_the_first_ds_wait() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let name = apex("a.test");
    let ready = |key| RestsOn::Ready { apex: &name, key };
    assert!(is_stale(&store, ready(READY)), "no wait ended");
    let now = basis(&store, AFTER);
    let ends = || {
        let read = waits_for(&store, WaitKind::Dnskey, None);
        store.end_wait(&now, &read, Some(READY), AT).unwrap();
    };
    ends();
    assert!(is_stale(&store, ready([9; 32])));
    assert!(store.drop_ready(&now, &name, READY).unwrap());
    assert!(is_stale(&store, ready(READY)));
    ends();
    store
        .decide_resting(&step("a.test"), ready(READY), &|| true, &now, AT)
        .unwrap();
}

/// A fact carries a change of the keys of its own apex alone.
/// Break: leave out the look at the kind, or the one at the apex.
#[test]
fn a_fact_carries_no_other_change() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    sign(&store, "b.test");
    let read = waits_for(&store, WaitKind::Dnskey, None);
    let as_generation = NewDecision {
        kind: GENERATION,
        ..step("a.test")
    };
    let before = dump(&store.lock());
    for (new, active) in [(step("b.test"), AFTER), (as_generation, BEFORE)] {
        let now = basis(&store, active);
        let done = store.decide_resting(&new, RestsOn::Wait(&read), &|| true, &now, AT);
        assert!(matches!(done, Err(StoreError::SigningRefused { .. })));
    }
    assert_eq!(dump(&store.lock()), before);
}

/// What the caller judged apart from the store is asked inside the transaction, where no other write
/// comes before the decision. Where it does not stand, nothing is written.
/// Breaks: ask it before the turn of the write. Leave it out.
#[test]
fn a_step_asks_for_the_look_of_its_caller_in_its_own_transaction() {
    let (dir, store) = store();
    sign(&store, "a.test");
    let read = waits_for(&store, WaitKind::Dnskey, None);
    let now = basis(&store, AFTER);
    let other = rusqlite::Connection::open(dir.path().join(crate::STATE_FILE)).unwrap();
    other.busy_timeout(std::time::Duration::ZERO).unwrap();
    let before = dump(&store.lock());
    for is_good in [false, true] {
        let asked = std::cell::Cell::new(0);
        let ask = || {
            asked.set(asked.get() + 1);
            let begun = other.execute_batch("BEGIN IMMEDIATE");
            assert!(begun.is_err(), "another write can come before the decision");
            is_good
        };
        let done = store.decide_resting(&step("a.test"), RestsOn::Wait(&read), &ask, &now, AT);
        assert_eq!(asked.get(), 1);
        match is_good {
            true => done.unwrap(),
            false => {
                assert!(matches!(done, Err(StoreError::SigningStale { .. })));
                assert_eq!(dump(&store.lock()), before);
            }
        }
    }
    assert_eq!(states(&store, "step").0.len(), 1);
}
