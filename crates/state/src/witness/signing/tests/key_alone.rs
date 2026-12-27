//! A key file for a name that is neither signed nor held: its row goes on, and nothing else does.

use super::restore::{alone as restore_alone, merged};
use super::*;

/// A first key file for `name`, which has no signing policy.
fn brings(name: &str, base: Option<BaseRow>) -> SigningTarget {
    SigningTarget {
        source: None,
        key_after: Some([6; 32]),
        ..stays(name, base)
    }
}

/// The row of the name takes a write while the change is open, and the change settles over it. A name
/// whose change has a source keeps its row until then.
/// Breaks: the write waits for the change. The settle asks for the row of the decision.
#[test]
fn the_row_of_a_name_that_gets_a_key_file_alone_moves() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    let change = decision(
        "k",
        DecisionKind::Keys,
        vec![brings("a.test", Some(base(5)))],
    );
    store.decides(&change, AT).unwrap();
    let line = rows(&store).targets.remove(0);
    assert!(line.is_key_alone && line.is_open());
    serve(&store, "a.test", 1, 6);
    let gone = store.settles(&command("k"), &[apex("a.test")], AT);
    gone.unwrap();
    assert_eq!(at(&store, "a.test").map(|row| row.1), Some(6));
    assert!(signed_names(&store).is_empty());

    serve(&store, "b.test", 1, 5);
    let keyed = SigningTarget {
        source: Some([3; 32]),
        ..brings("b.test", Some(base(5)))
    };
    let change = decision("h", DecisionKind::Keys, vec![keyed]);
    store.decides(&change, AT).unwrap();
    let mut lines = rows(&store).targets.into_iter();
    assert!(!lines.find(|line| line.is_open()).unwrap().is_key_alone);
    let write = [WitnessWrite::Serve(served("b.test", 1, 6))];
    assert!(store.record(&write).is_err());
}

/// Such a change is one of keys, for a name that is neither signed nor held.
/// Breaks: each of the three looks left out.
#[test]
fn a_key_file_alone_goes_to_a_free_name() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    let of = || vec![brings("a.test", Some(base(5)))];
    let refusal = refused(store.decides(&decision("g", GENERATION, of()), AT));
    assert!(refusal.contains("only a change of keys"), "{refusal}");

    let hold = NewHold {
        apex: apex("a.test"),
        word: HoldWord::Node,
    };
    store.holds(&[hold], HoldCause::KeyFile, AT).unwrap();
    let refusal = refused(store.decides(&decision("h", DecisionKind::Keys, of()), AT));
    assert!(refusal.contains("signed or held"), "{refusal}");

    serve(&store, "b.test", 1, 5);
    let first = decision(
        "s",
        DecisionKind::Keys,
        vec![signed("b.test", Some(base(5)), 6)],
    );
    store.decides(&first, AT).unwrap();
    store.settles(&command("s"), &[apex("b.test")], AT).unwrap();
    let row = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    let change = decision("k", DecisionKind::Keys, vec![brings("b.test", Some(row))]);
    let refusal = refused(store.decides(&change, AT));
    assert!(refusal.contains("signed or held"), "{refusal}");
}

/// A restore ends the open change and puts no hold on the name, and a second run with the same id gives
/// the same.
/// Break: the name of each open change is held.
#[test]
fn a_restore_puts_no_hold_on_a_name_with_a_key_file_alone() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    let change = decision(
        "k",
        DecisionKind::Keys,
        vec![brings("a.test", Some(base(5)))],
    );
    store.decides(&change, AT).unwrap();
    let word = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
    let restore = restore_of(ID, true, &word);
    for run in ["first", "second"] {
        restore_alone(&store, &restore);
        assert!(holds_of(&store).is_empty(), "{run}");
        let of = store.decision(&command("k")).unwrap().unwrap();
        let result = of.head.end.map(|end| end.result);
        assert_eq!(result, Some(DecisionResult::Void), "{run}");
        assert!(rows(&store).open().next().is_none(), "{run}");
    }

    let (_dir, archive) = super::store();
    serve(&archive, "a.test", 1, 5);
    archive.decides(&change, AT).unwrap();
    let (_dir, node) = super::store();
    serve(&node, "a.test", 1, 5);
    let restore = restore_of(ID, false, &word);
    for run in ["first", "second"] {
        merged(&node, &archive, &restore, AT);
        assert!(holds_of(&node).is_empty(), "{run}");
        assert!(rows(&node).open().next().is_none(), "{run}");
    }
}

/// The mark under a decision of another kind stops the read, while the target is owed and where only its
/// old files are left. Each word of it is one that a build writes.
/// Break: the kind of the decision is not asked.
#[test]
fn a_key_file_alone_under_another_kind_stops_the_read() {
    for left in ["state = 'owed'", "state = 'done', cleanup = 'left'"] {
        let (dir, store) = super::store();
        serve(&store, "a.test", 1, 5);
        let change = decision(
            "k",
            DecisionKind::Keys,
            vec![brings("a.test", Some(base(5)))],
        );
        store.decides(&change, AT).unwrap();
        assert!(store.read_all().is_ok(), "{left}");
        let sql = format!(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE signing_decisions SET kind = 'generation', revision = 1;
             UPDATE signing_targets SET {left}"
        );
        by_hand(&dir).execute_batch(&sql).unwrap();
        let refused = store.read_all().unwrap_err().to_string();
        assert!(refused.contains("no change of keys"), "{left}: {refused}");
    }
}

/// A row or a fact with a word that no build writes stops the read. It does not say that the zone is
/// free.
/// Break: another word is one of a zone that waits.
#[test]
fn an_unknown_word_of_an_open_change_stops_the_read() {
    for column in ["row", "fact"] {
        let (dir, store) = super::store();
        serve(&store, "a.test", 1, 5);
        let change = decision(
            "k",
            DecisionKind::Keys,
            vec![brings("a.test", Some(base(5)))],
        );
        store.decides(&change, AT).unwrap();
        let sql = format!(
            "PRAGMA ignore_check_constraints = ON; UPDATE signing_targets SET {column} = 'later'"
        );
        by_hand(&dir).execute_batch(&sql).unwrap();
        assert!(store.read_all().is_err(), "{column}");
    }
}
