//! Which entries get a line, and when.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Instant;

use config::ConfigManager;
use state::{ActAction, ActId, AuthStore, NewAct};
use tadoru_core::{Acting, Role, UnixSeconds};

use super::{Lines, WAIT};

const AT: UnixSeconds = UnixSeconds::new(1_789_000_000);

fn begin(manager: &ConfigManager, object: &str) -> ActId {
    let by = Acting::session("olga-id", "olga", "olga-session", "192.0.2.7".parse().ok());
    let act = NewAct {
        action: ActAction::CacheFlush,
        object: Some(object),
        detail: None,
        by: &by,
        now: AT,
    };
    manager.acts().begin(&act).unwrap().unwrap()
}

/// The lines of one look: the ledger, the action, the object and how it ended.
fn looked(
    lines: &mut Lines,
    manager: &ConfigManager,
    auth: &AuthStore,
    now: Instant,
) -> Vec<String> {
    let mut said = Vec::new();
    let mut line = |row: &super::AuditRow| {
        said.push(format!(
            "{} {} {} {}",
            row.ledger.label(),
            row.action,
            row.object.as_deref().unwrap_or_default(),
            row.outcome.label()
        ));
    };
    lines.look(manager, auth, now, &mut line).unwrap();
    said
}

/// What stood before the start has no line. Each later entry has one, in the order of the writes, and
/// the next look says none of them again. Break: begin at place 0, or keep `last` as it was.
#[test]
fn each_new_entry_has_one_line() {
    let (_dir, state, manager, _admin) = crate::testing::served();
    let auth = Arc::clone(&state.auth);
    let old = begin(&manager, "old");
    manager.acts().end(old, Ok(None), AT).unwrap();
    let mut lines = Lines::from_now(&manager, &auth);
    let now = Instant::now();
    assert!(looked(&mut lines, &manager, &auth, now).is_empty());
    for object in ["one", "two"] {
        let act = begin(&manager, object);
        manager.acts().end(act, Ok(None), AT).unwrap();
    }
    let by = Acting::server();
    auth.create_account(
        "bob",
        Role::Viewer,
        None,
        Some("held"),
        state::Vouch::Host,
        &by,
        AT,
    )
    .unwrap()
    .unwrap();
    let said = looked(&mut lines, &manager, &auth, now);
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(said[0].starts_with("accounts "), "{said:?}");
    assert_eq!(
        said[1..],
        ["acts cache-flush one done", "acts cache-flush two done"]
    );
    assert!(looked(&mut lines, &manager, &auth, now).is_empty());
}

/// An act has its line when it ends, and not when it begins. One whose end nobody knows gets a line
/// after the wait. Break: write the line of a row at `started`, or never give up.
#[test]
fn an_act_has_its_line_at_its_end() {
    let (_dir, state, manager, _admin) = crate::testing::served();
    let auth = Arc::clone(&state.auth);
    let mut lines = Lines::from_now(&manager, &auth);
    let now = Instant::now();
    let ends = begin(&manager, "ends");
    let _lost = begin(&manager, "lost");
    assert!(looked(&mut lines, &manager, &auth, now).is_empty());
    manager.acts().end(ends, Err("no disk"), AT).unwrap();
    assert_eq!(
        looked(&mut lines, &manager, &auth, now),
        ["acts cache-flush ends failed"]
    );
    assert!(looked(&mut lines, &manager, &auth, now).is_empty());
    assert_eq!(
        looked(&mut lines, &manager, &auth, now + WAIT),
        ["acts cache-flush lost started"]
    );
    assert!(looked(&mut lines, &manager, &auth, now + WAIT).is_empty());
}

/// More rows than one read takes come in one look, in their order. Break: stop after the first chunk.
#[test]
fn a_burst_comes_whole_and_in_order() {
    let (_dir, state, manager, _admin) = crate::testing::served();
    let auth = Arc::clone(&state.auth);
    let mut lines = Lines::from_now(&manager, &auth);
    let many = super::CHUNK + 40;
    for number in 0..many {
        let act = begin(&manager, &number.to_string());
        manager.acts().end(act, Ok(None), AT).unwrap();
    }
    let said = looked(&mut lines, &manager, &auth, Instant::now());
    let wanted = (0..many).map(|number| format!("acts cache-flush {number} done"));
    assert_eq!(said, wanted.collect::<Vec<_>>());
}

/// A change of the configuration has a line that names its settings and holds no value. Break: give the
/// line the words of the change.
#[test]
fn a_change_names_its_settings_and_no_value() {
    let (_dir, state, manager, _admin) = crate::testing::served();
    let auth = Arc::clone(&state.auth);
    let mut lines = Lines::from_now(&manager, &auth);
    let marked = "https://lists.example/token-7f3a";
    let command = config::Command {
        id: config::CommandId::new("web:9").unwrap(),
        origin: config::ChangeOrigin::Api {
            user: String::from("olga"),
        },
        authority: config::Authority::Socket,
        acting: Acting::session("olga-id", "olga", "olga-session", None),
        revision: None,
        payload: config::Payload::Set {
            path: "blocking.toml".into(),
            setting: String::from("source"),
            value: format!("[{{ id = \"ads\", url = \"{marked}\" }}]"),
        },
    };
    manager.submit(command, AT).unwrap();
    let mut rows = Vec::new();
    let mut line = |row: &super::AuditRow| rows.push(row.clone());
    lines
        .look(&manager, &auth, Instant::now(), &mut line)
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(!format!("{rows:?}").contains("token-7f3a"), "{rows:?}");
    assert_eq!(rows[0].detail.as_deref(), Some("blocking.toml: source"));
}

/// A change that gets the place of a deleted one has its line, at a lower place and at the same one.
/// Break: compare the places alone.
#[test]
fn a_place_that_comes_again_has_its_line() {
    let (_dir, state, manager, _admin) = crate::testing::served();
    let auth = Arc::clone(&state.auth);
    let act = begin(&manager, "again");
    manager.acts().end(act, Ok(None), AT).unwrap();
    let mut lines = Lines::from_now(&manager, &auth);
    let acts = super::AuditLedger::Acts as usize;
    let last = lines.last[acts].clone().unwrap();
    lines.last[acts] = Some(super::Last {
        place: last.place + 1,
        row: None,
    });
    assert!(looked(&mut lines, &manager, &auth, Instant::now()).is_empty());
    assert_eq!(lines.last[acts].as_ref(), Some(&last));
    lines.last[acts] = Some(super::Last {
        place: last.place,
        row: Some(String::from("the deleted one")),
    });
    let said = looked(&mut lines, &manager, &auth, Instant::now());
    assert_eq!(said, ["acts cache-flush again done"]);
    assert!(looked(&mut lines, &manager, &auth, Instant::now()).is_empty());
}

/// A refused file can hold anything in the place of a name, so its line names the file alone.
#[test]
fn a_refused_change_names_its_files_alone() {
    let text =
        "files = [{ file = \"blocking.toml\", change = \"replaced\", settings = [\"token\"] }]";
    let changes = super::Changes::from_text(text).unwrap();
    assert_eq!(super::named(&changes, true), "blocking.toml");
    assert_eq!(super::named(&changes, false), "blocking.toml: token");
}
