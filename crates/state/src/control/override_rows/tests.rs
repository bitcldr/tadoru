//! The pages of the overrides, as the audit reads them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::{Acting, CommandId, UnixSeconds, WayIn};

use super::OverrideSeen;
use crate::AuditState;
use crate::control::{ControlStore, NewOverride, OverrideEnd, OverrideWay};

fn store() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

fn id(text: &str) -> CommandId {
    CommandId::new(text).unwrap()
}

/// Write an override at `at`, and its end.
fn write(store: &ControlStore, name: &str, at: i64, end: Option<OverrideEnd<'_>>) {
    let client = "2001:db8::7".parse().unwrap();
    let new = NewOverride {
        audit: [name.as_bytes()[0]; 16],
        command: &id(name),
        apex: &[&[1][..], &name.as_bytes()[..1], b"\x04test\0"].concat(),
        asked: OverrideWay::Serve,
        actor: "a-1",
        by: &Acting::session("a-1", "alice", "s-1", Some(client)),
        shown: "it is held",
        said: "the risk",
    };
    store.record_override(&new, UnixSeconds::new(at)).unwrap();
    if let Some(end) = end {
        store.end_override(&new, end, UnixSeconds::new(at)).unwrap();
    }
}

/// The pages go by the order of the writes, whatever the clock did, and hold each override once.
/// Break: order by the time, or take `<=` for the place.
#[test]
fn the_pages_of_the_overrides_go_by_the_order_of_the_writes() {
    let (_dir, store) = store();
    for (name, at) in [("a", 50), ("b", 10), ("c", 90), ("d", 20), ("e", 20)] {
        write(&store, name, at, None);
    }
    let (mut seen, mut before) = (Vec::new(), i64::MAX);
    loop {
        let page = store.overrides_page(before, 2).unwrap();
        let Some(last) = page.last() else { break };
        // A page past the last row would come for ever.
        assert!(page.len() <= 2 && seen.len() < 5, "{seen:?}");
        before = last.place;
        seen.extend(page.into_iter().map(|row| row.command));
    }
    assert_eq!(seen, ["e", "d", "c", "b", "a"]);
}

/// A row says what was asked, by whom and how it ended. One override reads as its row of the page, with
/// what the person saw. A row from before the columns has the identifier alone, and a word that this
/// build does not know is a row. Break: mix two columns, or read a word as its type.
#[test]
fn a_row_holds_the_facts_of_its_override() {
    let (dir, store) = store();
    write(&store, "a", 50, Some(OverrideEnd::Failed("no disk")));
    let page = store.overrides_page(i64::MAX, 10).unwrap();
    let [row] = page.as_slice() else {
        panic!("{page:?}")
    };
    assert_eq!((row.command.as_str(), &*row.asked), ("a", "serve"));
    assert_eq!(row.apex.as_deref(), Some("a.test."));
    assert_eq!(
        (row.state, row.result.as_deref()),
        (Some(AuditState::Failed), Some("no disk"))
    );
    assert_eq!(row.at, UnixSeconds::new(50));
    let given = &row.given;
    let texts = [&given.id, &given.name, &given.credential].map(Option::as_deref);
    assert_eq!(texts, [Some("a-1"), Some("alice"), Some("s-1")]);
    assert_eq!(given.how, Some(WayIn::Session));
    assert_eq!(given.client, Some("2001:db8::7".parse().unwrap()));
    let seen = OverrideSeen {
        shown: "it is held".into(),
        said: "the risk".into(),
    };
    assert_eq!(
        store.override_seen(&id("a")).unwrap(),
        Some((row.clone(), seen))
    );
    assert_eq!(store.override_seen(&id("none")).unwrap(), None);

    let older = "PRAGMA ignore_check_constraints = ON;
         UPDATE signing_overrides SET actor_id = NULL, actor_name = NULL, how = NULL,
             credential = NULL, client = NULL, asked = 'of a later build'";
    let file = rusqlite::Connection::open(dir.path().join(crate::STATE_FILE)).unwrap();
    file.execute_batch(older).unwrap();
    let page = store.overrides_page(i64::MAX, 10).unwrap();
    assert_eq!(page[0].asked, "of a later build");
    assert_eq!(page[0].given.id.as_deref(), Some("a-1"));
    assert_eq!((&page[0].given.name, page[0].given.how), (&None, None));
}
