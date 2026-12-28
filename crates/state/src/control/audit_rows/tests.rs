//! The pages of the commands and of the acts, as the audit reads them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;
use tadoru_core::{Acting, ChangeOrigin, CommandId, Revision, UnixSeconds, WayIn};

use crate::control::{ActAction, ApexText, ControlStore, KeysKind, KeysRow, NewAct};
use crate::state_file::STATE_FILE as FILE;

fn store() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

fn id(text: &str) -> CommandId {
    CommandId::new(text).unwrap()
}

fn alice() -> Acting {
    let client = "2001:db8::7".parse().unwrap();
    Acting::session("a-1", "alice", "s-1", Some(client))
}

/// Write `names` as commands, each with the time beside it. Every second one makes no revision.
fn write(store: &ControlStore, names: &[(&str, i64)]) {
    let origin = ChangeOrigin::Api {
        user: "alice".into(),
    };
    for (at, (name, time)) in names.iter().enumerate() {
        let now = UnixSeconds::new(*time);
        if at % 2 == 0 {
            store
                .record(&id(name), &origin, &alice(), "a change", now)
                .unwrap();
        } else {
            store
                .record_without_revision(&id(name), &origin, &alice(), "records", &["z"], now)
                .unwrap();
        }
    }
}

/// The pages go by the order of the writes, whatever the clock did, and hold each command once. Break:
/// order by the time, or take `<=` for the place.
#[test]
fn the_pages_go_by_the_order_of_the_writes() {
    let (_dir, store) = store();
    write(
        &store,
        &[("a", 50), ("b", 10), ("c", 90), ("d", 20), ("e", 20)],
    );
    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let page = store.commands_page(before, 2, false).unwrap();
        let Some(last) = page.last() else { break };
        assert!(page.len() <= 2);
        before = Some(last.place);
        seen.extend(page.into_iter().map(|row| row.id.to_string()));
    }
    assert_eq!(seen, ["e", "d", "c", "b", "a"]);
}

/// A row says who gave the command and from where, and one command reads as its row of the page.
/// Break: mix two columns.
#[test]
fn a_row_holds_the_facts_of_its_command() {
    let (_dir, store) = store();
    write(&store, &[("a", 50), ("b", 10)]);
    let page = store.commands_page(None, 10, false).unwrap();
    let [records, change] = page.as_slice() else {
        panic!("{page:?}")
    };
    assert_eq!((change.revision, records.revision), (Some(1), None));
    assert_eq!(
        store.commands_page(None, 10, true).unwrap(),
        std::slice::from_ref(change)
    );
    assert_eq!(change.at, UnixSeconds::new(50));
    assert_eq!((change.origin.as_str(), change.keys), ("api", false));
    assert_eq!(
        (change.state.as_str(), change.summary.as_str()),
        ("received", "a change")
    );
    assert_eq!(change.given.id.as_deref(), Some("a-1"));
    assert_eq!(change.given.name.as_deref(), Some("alice"));
    assert_eq!(change.given.how, Some(WayIn::Session));
    assert_eq!(change.given.credential.as_deref(), Some("s-1"));
    assert_eq!(change.given.client, alice().client());
    assert_eq!(store.command_row(&id("a")).unwrap().as_ref(), Some(change));
    assert_eq!(store.command_row(&id("none")).unwrap(), None);
    let one = store.command_row_of(Revision::new(1)).unwrap();
    assert_eq!(one.as_ref(), Some(change));
    assert_eq!(store.command_row_of(Revision::new(2)).unwrap(), None);
}

/// Each change of keys by a person says so, whichever kind it has and wherever the key came from. A command
/// with no revision and with other words does not, and neither does a revision.
/// Breaks: the start of a rollover counts by its act alone; the text of a revision counts; each command with
/// no revision counts.
#[test]
fn a_change_of_keys_by_a_person_says_so() {
    let (dir, store) = store();
    let origin = ChangeOrigin::Api {
        user: "alice".into(),
    };
    let now = UnixSeconds::new(5);
    for (name, kind, what) in [
        ("import", KeysKind::Import, "import \"one\""),
        ("new-key", KeysKind::NewKey, "a new key"),
        ("zsk", KeysKind::ZskRollover, "roll the ZSK"),
        ("ksk", KeysKind::KeyRollover, "roll the KSK"),
        ("csk", KeysKind::KeyRollover, "roll the CSK"),
        ("brought", KeysKind::KeyRollover, "roll with \"next.pem\""),
    ] {
        let row = KeysRow {
            kind,
            zone: String::from("a-test"),
            what: String::from(what),
            apex: ApexText::of(b"\x01a\x04test\x00").unwrap(),
            key: [0xa5; 32],
            serial: Some(7),
            tag: 7,
            algorithm: 13,
            retired: None,
        };
        let _ = store
            .record_keys(&id(name), &origin, &alice(), "keys", &row, now)
            .unwrap();
        assert!(
            store.command_row(&id(name)).unwrap().unwrap().keys,
            "{name}"
        );
    }
    write(&store, &[("change", 6), ("records", 7)]);
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute_batch(
            "UPDATE commands SET changes = '[signing_keys]' WHERE id = 'change';
             UPDATE commands SET changes = '[records] # [signing_keys]' WHERE id = 'records'",
        )
        .unwrap();
    let page = store.commands_page(None, 20, false).unwrap();
    let others: Vec<_> = page.iter().filter(|row| !row.keys).collect();
    let others: Vec<_> = others.iter().map(|row| row.id.as_str()).collect();
    assert_eq!(others, ["records", "change"]);
    assert_eq!(page.len(), 8);
}

/// Each page seeks its place in an index with no cleared row, and sorts nothing. Break: read the index of
/// all the revisions, or the table.
#[test]
fn a_page_seeks_its_place_and_passes_no_cleared_row() {
    let (_dir, store) = store();
    let connection = store.lock();
    for (query, plan) in [
        (
            super::page_query(true),
            "SEARCH commands USING INDEX commands_words_by_revision (revision<?)",
        ),
        (
            super::page_query(false),
            "SEARCH commands USING INDEX commands_words_by_row (cleared_at=? AND rowid<?)",
        ),
        (
            super::super::HISTORY
                .replace("?2", "?1")
                .replace("LIMIT ?1", "LIMIT ?2"),
            "SEARCH commands USING INDEX commands_words_by_revision (revision>? AND revision<?)",
        ),
    ] {
        let mut statement = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .unwrap();
        let steps: Vec<String> = statement
            .query_map([9, 5], |row| row.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(steps, [plan]);
    }
}

/// A word that this build does not know is a row, and does not end the page. Break: read the origin
/// or the state as their types.
#[test]
fn a_word_of_another_build_does_not_end_the_page() {
    let (dir, store) = store();
    write(&store, &[("a", 50), ("b", 10)]);
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute_batch(
            "UPDATE commands SET origin = 'aging', state = 'odd', how = 'odd', client = 'odd'
             WHERE id = 'a'",
        )
        .unwrap();
    let page = store.commands_page(None, 10, false).unwrap();
    assert_eq!(page.len(), 2);
    let old = &page[1];
    assert_eq!((old.origin.as_str(), old.state.as_str()), ("aging", "odd"));
    assert_eq!((old.given.how, old.given.client), (None, None));
}

/// The names of what changed come for a revision alone: the column of another command can name a file of
/// a key. Break: read the column of each command.
#[test]
fn what_changed_is_read_for_a_revision_alone() {
    let (dir, store) = store();
    write(&store, &[("a", 50), ("b", 10)]);
    assert_eq!(store.changes_of(&id("a")).unwrap(), None);
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute_batch("UPDATE commands SET changes = '{}'")
        .unwrap();
    assert_eq!(store.changes_of(&id("a")).unwrap().as_deref(), Some("{}"));
    assert_eq!(store.changes_of(&id("b")).unwrap(), None);
}

/// The acts go in pages too. Break: leave the place out of the query.
#[test]
fn the_acts_go_in_pages() {
    let (_dir, store) = store();
    let by = alice();
    for time in [9, 3, 7] {
        let act = NewAct {
            action: ActAction::CacheFlush,
            object: None,
            detail: None,
            by: &by,
            now: UnixSeconds::new(time),
        };
        let _ = store.begin_act(&act).unwrap().unwrap();
    }
    let at = |before, limit| -> Vec<i64> {
        let page = store.acts_page(before, limit, None).unwrap();
        page.iter().map(|act| act.seq).collect()
    };
    assert_eq!(at(None, 2), [3, 2]);
    assert_eq!(at(Some(2), 2), [1]);
    assert_eq!(at(Some(1), 2), [0; 0]);
    let of = |only: &[ActAction]| store.acts_page(None, 9, Some(only)).unwrap().len();
    let all = ActAction::ALL;
    let made = store.acts_page(None, 1, None).unwrap()[0].action.clone();
    let others: Vec<_> = all.into_iter().filter(|one| one.label() != made).collect();
    assert_eq!((of(&all), of(&others), of(&[])), (3, 0, 0));
}
