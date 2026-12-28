//! Tests of the grants that the manager judges under its lock: the dry run carries them, and
//! [`ConfigManager::grants_of`] gives them with the revision they were judged on, for a hand edit and
//! for a rollback.

use super::tests::{command, manager, replace};
use super::*;
use tadoru_core::Role;
use tadoru_core::rights::{Rights, Word};

const PLAIN: &str = "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\n";
const HOUSE: &str =
    "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n";

fn write(manager: &ConfigManager, name: &str, text: &str, at: i64) -> u64 {
    (manager
        .submit(
            command(name, replace("blocking.toml", text)),
            UnixSeconds::new(at),
        )
        .unwrap()
        .revision)
        .value()
}

fn private_ids(grants: &settings::grants::Grants) -> Vec<String> {
    grants
        .private()
        .iter()
        .map(|id| id.as_str().to_owned())
        .collect()
}

/// The dry run of a change that marks a source carries the grant, against the revision that runs;
/// a change that keeps the mark carries none. Break: leave the grants out of `Passed`, or judge them
/// against the next revision alone.
#[test]
fn the_dry_run_carries_what_a_change_gives() {
    let (_dir, manager) = manager();
    let plain = write(&manager, "plain", PLAIN, 100);
    let marking = command("mark", replace("blocking.toml", HOUSE));
    match manager
        .check(&marking, false, UnixSeconds::new(110))
        .outcome
    {
        Ok(CheckedChange::Passed {
            revision, grants, ..
        }) => {
            assert_eq!(revision, Some(Revision::new(plain)));
            assert_eq!(private_ids(&grants), ["house"]);
        }
        other => panic!("{other:?}"),
    }
    let marked = write(&manager, "marked", HOUSE, 120);
    let keeping = command(
        "keep",
        replace("blocking.toml", &format!("{HOUSE}refresh_hours = 6\n")),
    );
    match manager
        .check_without_key(&keeping, UnixSeconds::new(130))
        .outcome
    {
        Ok(CheckedChange::Passed {
            revision, grants, ..
        }) => {
            assert_eq!(revision, Some(Revision::new(marked)));
            assert!(grants.is_empty(), "{grants:?}");
        }
        other => panic!("{other:?}"),
    }
}

/// `grants_of` gives the grants of a hand edit and the revision that runs, and nothing for a change
/// of another file, which takes no pin. Break: pin nothing, or judge a change of `server.toml`.
#[test]
fn grants_of_a_hand_edit_name_the_revision_they_were_judged_on() {
    let (_dir, manager) = manager();
    let plain = write(&manager, "plain", PLAIN, 100);
    let granting = manager
        .grants_of(
            &command("mark", replace("blocking.toml", HOUSE)),
            true,
            UnixSeconds::new(110),
        )
        .unwrap();
    assert_eq!(granting.revision, Some(Revision::new(plain)));
    assert_eq!(private_ids(&granting.grants), ["house"]);

    let other = manager
        .grants_of(
            &command("server", replace("server.toml", "max_retries = 3\n")),
            true,
            UnixSeconds::new(110),
        )
        .unwrap();
    assert_eq!(other, Granting::default());
    // Without a key, a change that writes what runs gives nothing.
    let same = manager
        .grants_of(
            &command("same", replace("blocking.toml", PLAIN)),
            false,
            UnixSeconds::new(110),
        )
        .unwrap();
    assert!(same.grants.is_empty());
}

/// A rollback to a revision that marked a source gives the grant; a rollback to one that did not
/// gives none. Break: give nothing for a rollback.
#[test]
fn a_rollback_to_a_marked_revision_gives_the_mark() {
    let (_dir, manager) = manager();
    let marked = write(&manager, "marked", HOUSE, 100);
    let plain = write(&manager, "plain", PLAIN, 110);
    let back = manager
        .grants_of(
            &command(
                "back",
                Payload::Rollback {
                    to: Revision::new(marked),
                },
            ),
            true,
            UnixSeconds::new(120),
        )
        .unwrap();
    assert_eq!(back.revision, Some(Revision::new(plain)));
    assert_eq!(private_ids(&back.grants), ["house"]);

    let marked_again = write(&manager, "again", HOUSE, 130);
    let to_plain = manager
        .grants_of(
            &command(
                "down",
                Payload::Rollback {
                    to: Revision::new(plain),
                },
            ),
            true,
            UnixSeconds::new(140),
        )
        .unwrap();
    assert_eq!(to_plain.revision, Some(Revision::new(marked_again)));
    assert!(to_plain.grants.is_empty());
}

/// A change that the judge refuses gives no grant, pinned to the revision that runs, so the save
/// that follows refuses it and records the refusal. Break: return the refusal, or
/// pin nothing.
#[test]
fn a_change_that_does_not_judge_gives_nothing_pinned() {
    let (_dir, manager) = manager();
    let plain = write(&manager, "plain", PLAIN, 100);
    let broken = command(
        "broken",
        replace("blocking.toml", "[[source]]\nid = \"x\"\n"),
    );
    let granting = manager
        .grants_of(&broken, true, UnixSeconds::new(110))
        .unwrap();
    assert_eq!(granting.revision, Some(Revision::new(plain)));
    assert!(granting.grants.is_empty());
    let saved = manager.submit_on(broken, Revision::new(plain), false, UnixSeconds::new(120));
    assert!(matches!(saved, Err(CommandError::Invalid(_))), "{saved:?}");
}

/// A rollback is judged by the configuration that it makes: the whole target revision, its
/// `node.toml` included. Rolling back to a revision with a non-catalog source and direct routes, from
/// one with no source and a proxy, gives nothing; rolling back to a revision that held the source
/// through a proxy, from one with neither, gives the grant. Break:
/// merge the routes of the running revision.
#[test]
fn a_rollback_is_judged_by_the_revision_it_puts_back() {
    let other = "[[source]]\nid = \"other\"\nurl = \"https://lists.example/l.txt\"\n";
    let proxy = "outbound_proxy = \"socks5://192.0.2.1:9050\"\n";
    let node = |text: &str| replace("node.toml", text);
    let (_dir, manager) = manager();
    let direct = manager
        .submit(
            command(
                "direct",
                Payload::Batch(vec![replace("blocking.toml", other), node("")]),
            ),
            UnixSeconds::new(100),
        )
        .unwrap()
        .revision;
    manager
        .submit(
            command(
                "proxied",
                Payload::Batch(vec![replace("blocking.toml", ""), node(proxy)]),
            ),
            UnixSeconds::new(110),
        )
        .unwrap();
    let back = manager
        .grants_of(
            &command("back", Payload::Rollback { to: direct }),
            true,
            UnixSeconds::new(120),
        )
        .unwrap();
    assert!(back.grants.is_empty(), "{:?}", back.grants);

    let through = manager
        .submit(
            command(
                "through",
                Payload::Batch(vec![replace("blocking.toml", other), node(proxy)]),
            ),
            UnixSeconds::new(130),
        )
        .unwrap()
        .revision;
    manager
        .submit(
            command(
                "neither",
                Payload::Batch(vec![replace("blocking.toml", ""), node("")]),
            ),
            UnixSeconds::new(140),
        )
        .unwrap();
    let back = manager
        .grants_of(
            &command("again", Payload::Rollback { to: through }),
            true,
            UnixSeconds::new(150),
        )
        .unwrap();
    let proxied: Vec<&str> = back.grants.proxied().iter().map(|id| id.as_str()).collect();
    assert_eq!(proxied, ["other"]);
}

/// `command` on the word of an account with `role`.
pub(in crate::command) fn by(role: Role, mut command: Command) -> Command {
    command.authority = Authority::Account {
        rights: Rights::of_role(role),
        word: Word::Role,
        read: std::time::Instant::now(),
    };
    command
}

fn back_to(name: &str, to: Revision) -> Command {
    command(name, Payload::Rollback { to })
}

/// A rollback past the room of the configuration activates, so its grants are judged, those of
/// `blocking.toml` and those of `node.toml`. The save alone warns of the room.
/// Break: the dry judge refuses the room of a rollback.
#[test]
fn a_rollback_past_the_room_is_judged_as_it_is_saved() {
    let warnings = || zone_files::room::ROOM_WARNINGS.with(std::cell::Cell::get);
    let proxy = "outbound_proxy = \"socks5://192.0.2.1:9050\"\n";
    let through = PLAIN.replace("house", "other");
    for (case, old, new) in [
        ("private", [HOUSE, ""], [PLAIN, ""]),
        ("proxied", [through.as_str(), proxy], [through.as_str(), ""]),
    ] {
        let (_dir, manager) = manager();
        let set = |name: &str, [blocking, node]: [&str; 2], at: i64| {
            let files = vec![
                replace("blocking.toml", blocking),
                replace("node.toml", node),
            ];
            let batch = command(name, Payload::Batch(files));
            manager
                .submit(batch, UnixSeconds::new(at))
                .unwrap()
                .revision
        };
        let old = set("old", old, 100);
        let new = set("new", new, 110);
        manager.set_room_for_tests(u64::MAX, 1);
        let before = warnings();
        let now = UnixSeconds::new(120);
        let given = manager.grants_of(&back_to("back", old), true, now).unwrap();
        assert_eq!(given.revision, Some(new), "{case}");
        assert!(!given.grants.is_empty(), "{case}");
        assert_eq!(warnings(), before, "{case}");
        manager.submit(back_to("back", old), now).unwrap();
        assert_eq!(warnings(), before + 1, "{case}");
    }
}

/// A rollback that does not judge gives nothing, pinned to the revision that runs, and its save
/// refuses it and keeps the refusal in its row.
/// Break: the judge of the grants answers with the refusal, so no save records it.
#[test]
fn a_refused_rollback_is_refused_by_its_save() {
    let (_dir, manager) = manager();
    let plain = Revision::new(write(&manager, "plain", PLAIN, 100));
    let missing = back_to("back", Revision::new(99));
    let now = UnixSeconds::new(110);
    let judged = manager.grants_of(&missing, true, now).unwrap();
    assert_eq!(judged.revision, Some(plain));
    assert!(judged.grants.is_empty());
    let id = missing.id.clone();
    let saved = manager.submit_on(by(Role::Operator, missing), plain, false, now);
    assert!(matches!(saved, Err(CommandError::Invalid(_))), "{saved:?}");
    let row = manager.control.get(&id).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// The judge of the grants refuses a change of an operator and the save passes it, as where the
/// clock is set in between. The save asks for the grants, so a hand edit and a rollback alike give
/// none, and their rows say `failed`.
/// Break: the save does not ask.
#[cfg(debug_assertions)]
#[test]
fn a_save_asks_where_the_judge_before_it_refused() {
    let (_dir, manager) = manager();
    let marked = Revision::new(write(&manager, "marked", HOUSE, 100));
    let plain = Revision::new(write(&manager, "plain", PLAIN, 110));
    let now = UnixSeconds::new(120);
    let edit = command("edit", replace("blocking.toml", HOUSE));
    for (name, change) in [("edit", edit), ("back", back_to("back", marked))] {
        let change = by(Role::Operator, change);
        refuse_dry_judge_for_tests(&manager);
        let judged = manager.grants_of(&change, true, now).unwrap();
        assert_eq!(judged.revision, Some(plain), "{name}");
        assert!(judged.grants.is_empty(), "{name}: the seam refused it");
        let again = manager.grants_of(&change, true, now).unwrap();
        assert!(!again.grants.is_empty(), "{name}: the control sees it");
        let id = change.id.clone();
        let saved = manager.submit_on(change, plain, false, now);
        assert!(
            matches!(saved, Err(CommandError::NotAllowed { .. })),
            "{name}: {saved:?}"
        );
        let row = manager.control.get(&id).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{name}");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(plain),
            "{name}"
        );
    }
}

/// The save asks for the grants itself, so a change that nobody judged before it gives none: a hand
/// edit and a rollback of an operator are refused, and those of an admin and of the socket are taken.
/// Break: the save does not ask.
#[test]
fn a_save_gives_no_grant_that_nobody_judged() {
    let (_dir, manager) = manager();
    let marked = Revision::new(write(&manager, "marked", HOUSE, 100));
    let plain = Revision::new(write(&manager, "plain", PLAIN, 110));
    let edit = |name: &str| command(name, replace("blocking.toml", HOUSE));
    let now = UnixSeconds::new(120);
    for (name, change) in [("edit", edit("edit")), ("back", back_to("back", marked))] {
        let id = change.id.clone();
        let saved = manager.submit_on(by(Role::Operator, change), plain, false, now);
        assert!(
            matches!(saved, Err(CommandError::NotAllowed { .. })),
            "{name}: {saved:?}"
        );
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(plain),
            "{name}"
        );
        let row = manager.control.get(&id).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{name}");
    }
    let kept = command(
        "kept",
        replace("blocking.toml", &format!("{PLAIN}refresh_hours = 6\n")),
    );
    manager.submit(by(Role::Operator, kept), now).unwrap();
    manager.submit(by(Role::Admin, edit("admin")), now).unwrap();
    write(&manager, "plain-again", PLAIN, 130);
    let mut local = edit("local");
    local.authority = Authority::Socket;
    manager.submit(local, UnixSeconds::new(140)).unwrap();
}
