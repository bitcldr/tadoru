//! Who gave a command: the four facts in each row of the ledger.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use rusqlite::Connection;
use tadoru_core::{Acting, Again, ChangeOrigin, CommandId, CommandState, UnixSeconds, WayIn};

use super::{AcmeAction, AcmeEntry, AcmeTxt, ControlStore, Given, Outcome};
use crate::state_file::STATE_FILE as FILE;

const NOW: UnixSeconds = UnixSeconds::new(1_000);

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

fn given(by: &Acting) -> Given {
    Given {
        id: Some(by.id().to_string()),
        name: Some(by.name().to_string()),
        how: Some(by.how()),
        credential: by.credential().map(ToString::to_string),
        client: by.client(),
    }
}

fn api(user: &str) -> ChangeOrigin {
    ChangeOrigin::Api {
        user: user.to_string(),
    }
}

fn run(dir: &Path, sql: &str) {
    Connection::open(dir.join(FILE))
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

/// A command with a revision, one without, and one of ACME hold who gave them, and the name in `actor`
/// stays as it was. Break: leave the facts out of one of the writes.
#[test]
fn each_command_holds_who_gave_it() {
    let (_dir, store) = store();
    let by = alice();
    store
        .record(&id("a"), &api("alice"), &by, "one", NOW)
        .unwrap();
    store
        .record_without_revision(&id("b"), &api("alice"), &by, "two", &["z"], NOW)
        .unwrap();
    let origin = ChangeOrigin::Acme { zone: "z".into() };
    let entry = AcmeEntry {
        action: AcmeAction::Add,
        digest: [1; 32],
    };
    let record = AcmeTxt {
        zone: "z".into(),
        owner: "_acme-challenge".into(),
        value: "v".into(),
    };
    let server = Acting::server();
    store
        .record_acme(&id("c"), &origin, &server, "three", &entry, &record, NOW)
        .unwrap();
    assert_eq!(store.given(&id("a")).unwrap(), Some(given(&by)));
    assert_eq!(store.given(&id("b")).unwrap(), Some(given(&by)));
    assert_eq!(store.given(&id("c")).unwrap(), Some(given(&server)));
    assert_eq!(store.given(&id("none")).unwrap(), None);
    let row = store.newest_attempt(&id("a")).unwrap().unwrap();
    assert_eq!(row.origin, api("alice"));
}

/// A repeat from another person, with another credential, changes no fact. Break: write the row again.
#[test]
fn a_repeat_keeps_the_first_person() {
    let (_dir, store) = store();
    store
        .record(&id("a"), &api("alice"), &alice(), "one", NOW)
        .unwrap();
    let bob = Acting::token("a-2", "bob", "t-2", None);
    let again = store
        .record(&id("a"), &api("bob"), &bob, "one", NOW)
        .unwrap();
    assert!(matches!(again, Outcome::AlreadyRecorded(_)));
    assert_eq!(store.given(&id("a")).unwrap(), Some(given(&alice())));
}

/// The steps of a command keep who gave it. Break: clear a fact when the command settles.
#[test]
fn a_settled_command_keeps_who_gave_it() {
    let (_dir, store) = store();
    store
        .record(&id("a"), &api("alice"), &alice(), "one", NOW)
        .unwrap();
    store
        .fail_releasing(&id("a"), "it is not valid", NOW)
        .unwrap();
    let row = store.newest_attempt(&id("a")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(store.given(&id("a")).unwrap(), Some(given(&alice())));
}

/// A word that this build does not know stops no read that the server works with. Break: read the
/// facts as a part of the row.
#[test]
fn an_unknown_word_stops_nothing() {
    let (dir, store) = store();
    store
        .record(&id("a"), &api("alice"), &alice(), "one", NOW)
        .unwrap();
    run(
        dir.path(),
        "UPDATE commands SET how = 'oidc', client = 'nowhere'",
    );
    assert!(store.newest_attempt(&id("a")).unwrap().is_some());
    assert_eq!(store.unfinished().unwrap().len(), 1);
    let repeat = store
        .record_attempt(&id("a"), &api("alice"), &alice(), "one", Again::Always, NOW)
        .unwrap();
    assert!(matches!(repeat, Outcome::AlreadyRecorded(_)));
    let read = store.given(&id("a")).unwrap().unwrap();
    assert_eq!((read.how, read.client), (None, None));
    assert_eq!(read.credential.as_deref(), Some("s-1"));
}

/// An identifier is never cut, so a row cannot name somebody else. Break: cut it as a summary is cut.
#[test]
fn a_long_identifier_is_refused_and_not_cut() {
    let (_dir, store) = store();
    let long = Acting::socket("u".repeat(super::MAX_TEXT + 1));
    assert!(
        store
            .record(&id("a"), &api("u"), &long, "one", NOW)
            .is_err()
    );
    assert_eq!(store.given(&id("a")).unwrap(), None);
}

/// A row of version 26 keeps its actor and has no facts, and the next command has them. Break: give a
/// new column a default.
#[test]
fn a_row_of_the_version_before_has_no_facts() {
    let (dir, store) = store();
    store
        .record(&id("a"), &api("alice"), &alice(), "one", NOW)
        .unwrap();
    store.close().unwrap();
    let drops = ["actor_id", "how", "credential", "client", "actor_name"]
        .map(|name| {
            ["commands", "signing_overrides"]
                .map(|table| format!("ALTER TABLE {table} DROP COLUMN {name}; "))
                .concat()
        })
        .concat()
        + "ALTER TABLE commands DROP COLUMN cleared_at; ";
    run(
        dir.path(),
        &format!(
            "DROP INDEX commands_words; DROP INDEX commands_words_by_row; \
             DROP INDEX commands_words_by_revision; DROP INDEX commands_refused_changes; {drops} DROP TABLE audit_clock; DROP TABLE acts; DROP TRIGGER command_values_of_a_failure; \
             DROP TABLE command_values; CREATE INDEX commands_refused_changes ON commands (state, received_at, revision)
              WHERE revision IS NOT NULL; UPDATE schema_parts SET version = 26 WHERE part = 'control';"
        ),
    );
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(store.given(&id("a")).unwrap(), Some(Given::default()));
    let row = store.newest_attempt(&id("a")).unwrap().unwrap();
    assert_eq!(row.origin, api("alice"));
    store
        .record(&id("b"), &api("alice"), &alice(), "two", NOW)
        .unwrap();
    let read = store.given(&id("b")).unwrap().unwrap();
    assert_eq!(read.how, Some(WayIn::Session));
}
