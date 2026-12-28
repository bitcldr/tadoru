//! What a command touches, and whose word allows it. Each refused case has a twin that passes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dns_proto::Name;
use tadoru_core::rights::{Authority, Level, Rights, Section, Touched, Word};
use tadoru_core::{ChangeOrigin, Revision, Role, UnixSeconds};

use super::super::tests::{command, id, manager, roots_of};
use super::{Side, ask, differing, everything, fits};
use crate::command::{Command, CommandError, ConfigManager, Payload};
use crate::generation::{FileSet, Scope};

// They damage a store and act as an older build, which only a debug build can.
#[cfg(debug_assertions)]
#[path = "touched_sign_in_tests.rs"]
mod sign_in;

const NOW: UnixSeconds = UnixSeconds::new(1_792_000_000);

fn apex(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// An account with these rights on sections and on zones, and no role.
fn account(sections: &[(Section, Level)], zones: &[(&str, Level)]) -> Authority {
    let mut rights = Rights::default();
    for (section, level) in sections {
        rights.add(&Rights::on_section(*section, *level).unwrap());
    }
    for (zone, level) in zones {
        rights.add(&Rights::on_zone(apex(zone), *level));
    }
    Authority::Account {
        rights,
        word: Word::Role,
        read: std::time::Instant::now(),
    }
}

fn role(role: Role) -> Authority {
    Authority::Account {
        rights: Rights::of_role(role),
        word: Word::Role,
        read: std::time::Instant::now(),
    }
}

/// `authority` as it is `seconds` after the read of its rights.
fn aged(authority: &Authority, seconds: u64) -> Authority {
    let Authority::Account { rights, word, .. } = authority.clone() else {
        panic!("the word of an account");
    };
    let age = std::time::Duration::from_secs(seconds);
    Authority::Account {
        rights,
        word,
        read: std::time::Instant::now().checked_sub(age).unwrap(),
    }
}

fn on(authority: &Authority, name: &str, payload: Payload) -> Command {
    Command {
        authority: authority.clone(),
        ..command(name, payload)
    }
}

fn create(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: PathBuf::from(path),
        content: content.to_owned(),
    }
}

fn replace(path: &str, content: &str) -> Payload {
    Payload::ReplaceFile {
        path: PathBuf::from(path),
        content: content.to_owned(),
    }
}

fn delete(path: &str) -> Payload {
    Payload::DeleteFile {
        path: PathBuf::from(path),
    }
}

fn meta(name: &str) -> String {
    format!("name = \"{name}\"\nkind = \"primary\"\n")
}

fn records(serial: u32) -> String {
    format!("$TTL 300\n@ IN SOA ns admin ( {serial} 3600 600 604800 300 )\n@ IN NS ns\n")
}

fn made(zone: &str, name: &str) -> Payload {
    Payload::Batch(vec![
        create(&format!("zones/{zone}/zone.toml"), &meta(name)),
        create(&format!("zones/{zone}/records.zone"), &records(1)),
    ])
}

fn gone(zone: &str) -> Payload {
    Payload::Batch(vec![
        delete(&format!("zones/{zone}/zone.toml")),
        delete(&format!("zones/{zone}/records.zone")),
    ])
}

fn edited(zone: &str, serial: u32) -> Payload {
    replace(&format!("zones/{zone}/records.zone"), &records(serial))
}

/// Submit on the word of the kernel, which every change of the tests that sets a state up has.
fn submit(manager: &ConfigManager, name: &str, payload: Payload) -> Revision {
    let made = manager.submit(command(name, payload), NOW);
    made.unwrap_or_else(|error| panic!("{name}: {error}"))
        .revision
}

/// A server with the zones `a.test` and `b.test`.
fn two_zones() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    submit(&manager, "zone-a", made("a", "a.test"));
    submit(&manager, "zone-b", made("b", "b.test"));
    (dir, manager)
}

/// The digest of each file, and none for a directory.
type Digests = BTreeMap<PathBuf, Option<[u8; 32]>>;

/// Everything on the disk and in the ledger that a refused command must leave alone.
///
/// Each file goes with the digest of its bytes, so a write in place shows, and a directory with none.
fn state_of(manager: &ConfigManager) -> (Option<Revision>, Revision, usize, Digests) {
    let mut files = BTreeMap::new();
    let mut open = vec![
        manager.roots.config.path.clone(),
        manager.roots.state.path.join("generations"),
    ];
    while let Some(directory) = open.pop() {
        for entry in std::fs::read_dir(directory).into_iter().flatten() {
            let path = entry.unwrap().path();
            let digest = match path.is_dir() {
                true => {
                    open.push(path.clone());
                    None
                }
                false => Some(crate::generation::digest_of(&std::fs::read(&path).unwrap())),
            };
            files.insert(path, digest);
        }
    }
    (
        manager.generations.current().unwrap(),
        manager.control.next_revision().unwrap(),
        manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
        files,
    )
}

/// What the command lacks. It writes nothing.
fn missing(manager: &ConfigManager, command: Command) -> Touched {
    let before = state_of(manager);
    let name = command.id.clone();
    let missing = match manager.submit(command, NOW) {
        Err(CommandError::NotAllowed { missing }) => missing,
        other => panic!("{name}: a refusal for a right, and not {other:?}"),
    };
    assert_eq!(state_of(manager), before, "{name}");
    assert!(manager.command_of(&name).unwrap().is_none(), "{name}");
    missing
}

fn passes(manager: &ConfigManager, command: Command) -> Revision {
    let name = command.id.clone();
    let made = manager.submit(command, NOW);
    made.unwrap_or_else(|error| panic!("{name}: {error}"))
        .revision
}

fn part(section: Section, level: Level) -> Touched {
    Touched::Section(section, level)
}

fn zone(name: &str, level: Level) -> Touched {
    Touched::Zone(apex(name), level)
}

/// A rollback needs the right for everything that it changes back. Break: ask the names in the
/// payload alone.
#[test]
fn a_rollback_needs_the_right_on_each_part_that_it_changes() {
    let (_dir, manager) = two_zones();
    let first = manager.generations.current().unwrap().unwrap();
    submit(
        &manager,
        "retries",
        replace("server.toml", "max_retries = 7\n"),
    );
    submit(&manager, "edit", edited("a", 2));
    let back = |to| Payload::Rollback { to };
    let few = account(
        &[
            (Section::History, Level::Modify),
            (Section::Zones, Level::Delete),
        ],
        &[],
    );
    assert_eq!(
        missing(&manager, on(&few, "back-1", back(first))),
        part(Section::Resolver, Level::Modify)
    );
    let one = account(&[(Section::Resolver, Level::Modify)], &[]);
    assert_eq!(
        missing(&manager, on(&one, "back-2", back(first))),
        zone("a.test", Level::Modify)
    );
    // The refused id is free, and the right on the two parts is enough.
    let both = account(
        &[(Section::Resolver, Level::Modify)],
        &[("a.test", Level::Modify)],
    );
    passes(&manager, on(&both, "back-2", back(first)));
}

/// A change whose rights are 20 seconds old is refused on each way to the lock, and nothing is kept, so
/// the same id lands with the rights of now. Break: leave one way out, or keep the refusal.
#[test]
fn a_change_that_waited_too_long_is_refused() {
    let (_dir, manager) = two_zones();
    let first = manager.generations.current().unwrap().unwrap();
    submit(&manager, "edit", edited("a", 2));
    let base = manager.generations.current().unwrap().unwrap();
    let admin = role(Role::Admin);
    let old = aged(&admin, 20);
    let before = state_of(&manager);
    let late = |answer: Result<(), CommandError>| {
        assert!(matches!(answer, Err(CommandError::TooLate)), "{answer:?}");
        assert_eq!(state_of(&manager), before);
    };
    let change = |word| on(word, "late", edited("b", 2));
    late(manager.submit(change(&old), NOW).map(drop));
    late(manager.submit_if_changed(change(&old), NOW).map(drop));
    late(manager.submit_on(change(&old), base, false, NOW).map(drop));
    let back = on(&old, "back", Payload::Rollback { to: first });
    late(manager.submit(back, NOW).map(drop));
    // A caller without the right hears no more of it.
    let none = aged(&account(&[], &[]), 20);
    late(manager.submit(change(&none), NOW).map(drop));
    late(manager.refuse_on(Some(&change(&old)), None, None, "no", base, NOW));
    let young = aged(&admin, 15);
    let landed = passes(&manager, change(&young));
    // A repeat of the change that landed gets its first answer, however old its rights are, and only
    // with the right that it takes.
    let first_answer = |answer: Result<crate::Applied, CommandError>| match answer {
        Err(CommandError::AlreadyApplied(applied)) => assert_eq!(applied.revision, landed),
        other => panic!("the first answer, and not {other:?}"),
    };
    first_answer(manager.submit(change(&old), NOW));
    first_answer(manager.submit_if_changed(change(&old), NOW));
    first_answer(manager.submit_on(change(&old), base, false, NOW));
    let refused = manager.refuse_on(Some(&change(&old)), None, None, "no", base, NOW);
    assert!(
        matches!(refused, Err(CommandError::AlreadyApplied(_))),
        "{refused:?}"
    );
    let refused = manager.submit(change(&none), NOW);
    assert!(
        matches!(refused, Err(CommandError::NotAllowed { .. })),
        "{refused:?}"
    );
}

/// The age counts from the read of the rights until the change has the lock, and not until it asks for
/// it. Break: compare before the lock.
#[test]
fn the_wait_for_the_lock_counts() {
    let (_dir, manager) = two_zones();
    let word = aged(&role(Role::Admin), 18);
    let (held, holds) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let manager = &manager;
        scope.spawn(move || {
            let _applying = manager.hold_applying().unwrap();
            held.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2100));
        });
        holds.recv().unwrap();
        let answer = manager.submit(on(&word, "waits", edited("a", 2)), NOW);
        assert!(matches!(answer, Err(CommandError::TooLate)), "{answer:?}");
    });
}

/// One refused thing of a batch refuses all of it. Break: ask for the first member alone.
#[test]
fn a_batch_with_one_zone_too_many_writes_nothing() {
    let (_dir, manager) = two_zones();
    let batch = || Payload::Batch(vec![edited("a", 2), edited("b", 2)]);
    let a = account(&[], &[("a.test", Level::Modify)]);
    assert_eq!(
        missing(&manager, on(&a, "both-1", batch())),
        zone("b.test", Level::Modify)
    );
    let both = account(&[], &[("a.test", Level::Modify), ("B.TEST", Level::Modify)]);
    passes(&manager, on(&both, "both-2", batch()));
}

/// The name of a zone is the one that it has under the lock. Break: take the name of an earlier read.
#[test]
fn a_zone_is_judged_by_the_name_that_it_has_now() {
    let (_dir, manager) = two_zones();
    let change = |word: &Authority, name| on(word, name, edited("a", 5));
    let old = account(&[], &[("a.test", Level::Modify)]);
    let new = account(&[], &[("c.test", Level::Modify)]);
    assert_eq!(
        missing(&manager, change(&new, "new-1")),
        zone("a.test", Level::Modify)
    );
    let command = change(&old, "old-1");
    submit(
        &manager,
        "rename",
        replace("zones/a/zone.toml", &meta("c.test")),
    );
    assert_eq!(missing(&manager, command), zone("c.test", Level::Modify));
    passes(&manager, change(&new, "new-2"));
}

/// The settings and the deletion of a zone are not a change of its records. A name that goes needs
/// `delete`, under whatever id it goes. Break: ask by the directory, or `modify` for each.
#[test]
fn a_name_that_goes_needs_delete_and_settings_need_the_section() {
    let (_dir, manager) = two_zones();
    let modify = account(&[(Section::Zones, Level::Modify)], &[]);
    let own = account(&[], &[("a.test", Level::Delete)]);
    let rename = || replace("zones/a/zone.toml", &meta("c.test"));
    // The settings are not in a right on one zone.
    assert_eq!(
        missing(&manager, on(&own, "rename-1", rename())),
        part(Section::Zones, Level::Modify)
    );
    assert_eq!(
        missing(&manager, on(&own, "make-1", made("d", "d.test"))),
        part(Section::Zones, Level::Modify)
    );
    // The section can change the settings, and the old name is a zone that goes.
    assert_eq!(
        missing(&manager, on(&modify, "rename-2", rename())),
        zone("a.test", Level::Delete)
    );
    assert_eq!(
        missing(&manager, on(&modify, "gone-1", gone("a"))),
        zone("a.test", Level::Delete)
    );
    assert_eq!(
        missing(&manager, on(&own, "gone-2", gone("b"))),
        zone("b.test", Level::Delete)
    );
    passes(&manager, on(&own, "gone-3", gone("a")));
    // The rollback over the creation of a zone deletes it, and needs nothing on the section.
    let before = manager.generations.current().unwrap().unwrap();
    submit(&manager, "again", made("a", "a.test"));
    let back = || Payload::Rollback { to: before };
    assert_eq!(
        missing(&manager, on(&modify, "back-1", back())),
        zone("a.test", Level::Delete)
    );
    passes(&manager, on(&own, "back-2", back()));
}

fn set(files: &[(&str, &str)]) -> FileSet {
    let one = |(path, text): &(&str, &str)| {
        let contents = text.as_bytes().to_vec();
        (PathBuf::from(path), (contents, Scope::Shared))
    };
    files.iter().map(one).collect()
}

fn between(before: &FileSet, after: &FileSet) -> Vec<Touched> {
    differing(&Side::of_set(before), &Side::of_set(after))
}

/// A zone that gets another id and keeps its name goes nowhere, as a convert moves it. Break: ask
/// for a deletion where the directory goes.
#[test]
fn a_zone_that_moves_to_another_id_is_not_deleted() {
    let (zone_toml, text) = (meta("a.test"), records(1));
    let before = set(&[
        ("zones/a/zone.toml", &zone_toml),
        ("zones/a/records.zone", &text),
    ]);
    let after = set(&[
        ("zones/a-2/zone.toml", &zone_toml),
        ("zones/a-2/records.zone", &text),
    ]);
    assert_eq!(
        between(&before, &after),
        [part(Section::Zones, Level::Modify)]
    );
}

/// The settings that an admin alone changes: by their value and not their spelling, with a right on
/// the section or without. Break: ask for the section, or compare the text.
#[test]
fn an_admin_alone_changes_three_settings() {
    let admin = |needs| Touched::AdminOnly { needs };
    let toml = |file, before, after| between(&set(&[(file, before)]), &set(&[(file, after)]));
    let resolver = part(Section::Resolver, Level::Modify);
    let node = part(Section::Node, Level::Modify);
    let days = "[audit]\nkeep_days = 30\n";
    for (after, touched) in [
        ("audit.keep_days = 30 # the same\n", vec![resolver.clone()]),
        (
            "[audit]\nkeep_days = 31\n",
            vec![resolver.clone(), admin(Word::Role)],
        ),
        (
            "max_retries = 3\n",
            vec![resolver.clone(), admin(Word::Role)],
        ),
        // It does not parse, so the check of the set refuses it and says why.
        ("[audit\n", vec![resolver.clone()]),
    ] {
        assert_eq!(toml("server.toml", days, after), touched, "{after}");
    }
    // To leave the default out is no change, and to go back to it is one.
    for text in ["[audit]\n", "[audit]\nkeep_days = 365\n"] {
        assert_eq!(
            toml("server.toml", "max_retries = 3\n", text),
            vec![resolver.clone()]
        );
    }
    // Nobody can say what it was, so the default can be a change too.
    assert_eq!(
        toml("server.toml", "[audit\n", "max_retries = 3\n"),
        [resolver.clone(), admin(Word::Role)]
    );
    assert_eq!(
        toml("server.toml", "[audit\n", days),
        [resolver, admin(Word::Role)]
    );
    assert_eq!(
        toml("node.toml", "", "console_url = \"https://a.test\"\n"),
        [node, admin(Word::Proof)]
    );
    assert_eq!(toml("sign-in.toml", "", "x = 1\n"), [admin(Word::Proof)]);
    assert_eq!(
        between(&set(&[("sign-in.toml", "")]), &set(&[])),
        [admin(Word::Proof)]
    );

    // Through the applier.
    let (_dir, manager) = two_zones();
    let first = manager.generations.current().unwrap().unwrap();
    for (file, text, needs) in [
        ("server.toml", days, Word::Role),
        (
            "node.toml",
            "console_url = \"https://a.test\"\n",
            Word::Proof,
        ),
    ] {
        let operator = role(Role::Operator);
        assert_eq!(
            missing(&manager, on(&operator, "setting-1", replace(file, text))),
            admin(needs)
        );
        // The admin first, because the change is in place after the socket.
        for (name, word) in [("admin", role(Role::Admin)), ("socket", Authority::Socket)] {
            let name = format!("{name}-{file}");
            let sent = manager.submit(on(&word, &name, replace(file, text)), NOW);
            match (name.starts_with("admin") && needs == Word::Proof, sent) {
                (true, Err(CommandError::NotAllowed { missing })) => {
                    assert_eq!(missing, admin(Word::Proof));
                }
                (false, Ok(_)) => {}
                (_, other) => panic!("{name}: {other:?}"),
            }
        }
        // A rollback to before the days changes them too, and any other edit leaves them.
        if file == "server.toml" {
            let days = |word| on(&word, "days-back", Payload::Rollback { to: first });
            let other = format!("max_retries = 3\n{text}");
            passes(&manager, on(&operator, "other", replace(file, &other)));
            assert_eq!(missing(&manager, days(operator)), admin(Word::Role));
            passes(&manager, days(role(Role::Admin)));
        }
    }
}

/// A list file belongs to the block lists, and a file that nothing reads to nobody, so it takes the
/// right to change each part. A zone file that a source reads takes both rights. Break: leave a class
/// of files out.
#[test]
fn each_file_belongs_to_a_part() {
    let (_dir, manager) = two_zones();
    let source = "[[source]]\nid = \"own\"\npath = \"lists/own.txt\"\n";
    let list = || {
        Payload::Batch(vec![
            create("lists/own.txt", "ads.example\n"),
            replace("blocking.toml", source),
        ])
    };
    let blocking = account(&[(Section::Blocking, Level::Modify)], &[]);
    let few = account(&[(Section::Zones, Level::Delete)], &[]);
    assert_eq!(
        missing(&manager, on(&few, "list-1", list())),
        part(Section::Blocking, Level::Modify)
    );
    let upload = |name| create(&format!("blocklists/{name}.txt"), "ads.example\n");
    assert_eq!(
        missing(&manager, on(&few, "upload-1", upload("x"))),
        part(Section::Blocking, Level::Modify)
    );
    passes(&manager, on(&blocking, "upload-2", upload("x")));
    let note = || create("note.txt", "a note\n");
    assert!(matches!(
        missing(&manager, on(&blocking, "note-1", note())),
        Touched::Section(_, Level::Modify)
    ));
    passes(&manager, on(&role(Role::Operator), "note-2", note()));

    // Each file of the settings can be a list too, whatever part it belongs to.
    for (file, own) in [
        ("server.toml", part(Section::Resolver, Level::Modify)),
        ("node.toml", part(Section::Node, Level::Modify)),
        ("clients.toml", part(Section::Clients, Level::Modify)),
        ("sign-in.toml", Touched::AdminOnly { needs: Word::Proof }),
    ] {
        let named = format!("[[source]]\nid = \"own\"\npath = \"{file}\"\n");
        let holds = |text| set(&[("blocking.toml", &named), (file, text)]);
        assert_eq!(
            between(&holds("# 1\n"), &holds("# 2\n")),
            [own, part(Section::Blocking, Level::Modify)],
            "{file}"
        );
    }

    let named = "[[source]]\nid = \"own\"\npath = \"./zones/a/records.zone\"\n";
    let (zone_toml, text) = (meta("a.test"), records(1));
    let files = |serial: &str| {
        set(&[
            ("blocking.toml", named),
            ("zones/a/zone.toml", &zone_toml),
            ("zones/a/records.zone", serial),
        ])
    };
    assert_eq!(
        between(&files(&text), &files(&records(2))),
        [
            zone("a.test", Level::Modify),
            part(Section::Blocking, Level::Modify)
        ]
    );
}

/// One way to the answer of a command that landed.
type Way<'a> = &'a dyn Fn(Command) -> Option<CommandError>;

/// A caller who lost the right gets no answer of before, on each way to one, and a caller who still
/// has it does. Break: read the ledger before the question, on one of them.
#[test]
fn a_stored_answer_goes_to_a_caller_who_has_the_right_still() {
    let (_dir, manager) = two_zones();
    let first = manager.generations.current().unwrap().unwrap();
    let had = account(
        &[
            (Section::Resolver, Level::Modify),
            (Section::Zones, Level::Delete),
        ],
        &[],
    );
    let lost = account(&[(Section::Zones, Level::Delete)], &[]);
    let edit = || replace("server.toml", "max_retries = 7\n");
    let landed = passes(&manager, on(&had, "edit", edit()));
    let back = || Payload::Rollback { to: first };
    let rolled = passes(&manager, on(&had, "back", back()));
    let current = manager.generations.current().unwrap().unwrap();
    for (name, payload, revision) in [("edit", edit(), landed), ("back", back(), rolled)] {
        let ways: [(&str, Way<'_>); 6] = [
            ("submit", &|sent| manager.submit(sent, NOW).err()),
            ("submit_on", &|sent| {
                manager.submit_on(sent, current, false, NOW).err()
            }),
            ("submit_without_key", &|sent| {
                manager.submit_without_key(sent, Some(current), NOW).err()
            }),
            ("repeat_of", &|sent| match manager.repeat_of(&sent) {
                Ok(found) => found,
                Err(error) => Some(error),
            }),
            ("refuse_on", &|sent| {
                manager
                    .refuse_on(Some(&sent), None, None, "no", current, NOW)
                    .err()
            }),
            ("check", &|sent| match &sent.payload {
                // A dry run checks a change of the files alone.
                Payload::Rollback { .. } => manager.repeat_of(&sent).unwrap_or_else(Some),
                _ => manager.check(&sent, false, NOW).outcome.err(),
            }),
        ];
        for (way, answer) in ways {
            match answer(on(&lost, name, payload.clone())) {
                Some(CommandError::NotAllowed { missing }) => {
                    assert_eq!(
                        missing,
                        part(Section::Resolver, Level::Modify),
                        "{name} {way}"
                    );
                }
                other => panic!("{name} {way}: {other:?}"),
            }
            match answer(on(&had, name, payload.clone())) {
                Some(CommandError::AlreadyApplied(applied)) => {
                    assert_eq!(applied.revision, revision, "{name} {way}");
                }
                other => panic!("{name} {way}: {other:?}"),
            }
        }
    }
}

/// A change that writes what runs, a stale tag and a build that is refused each say something of the
/// state, so the right comes first. Break: ask after one of them.
#[test]
fn the_right_comes_before_each_answer_of_the_state() {
    let (_dir, manager) = two_zones();
    let a = account(&[], &[("a.test", Level::Modify)]);
    let same = || edited("b", 1);
    let refused = zone("b.test", Level::Modify);
    let lacks = |result: Result<_, CommandError>| match result {
        Err(CommandError::NotAllowed { missing }) => assert_eq!(missing, refused),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("it landed"),
    };
    lacks(
        manager
            .submit_if_changed(on(&a, "same", same()), NOW)
            .map(drop),
    );
    lacks(
        manager
            .check(&on(&a, "same", same()), true, NOW)
            .outcome
            .map(drop),
    );
    // The twin hears that it runs already.
    let b = account(&[], &[("b.test", Level::Modify)]);
    assert!(matches!(
        manager.submit_if_changed(on(&b, "same", same()), NOW),
        Err(CommandError::AlreadyApplied(_))
    ));
    // A file that is not there.
    let absent = || replace("zones/b/more.zone", "");
    lacks(manager.submit(on(&a, "absent", absent()), NOW).map(drop));
    let said = manager.submit(on(&b, "absent", absent()), NOW).unwrap_err();
    assert!(matches!(said, CommandError::Invalid(_)), "{said:?}");
    // A rollback that does not build names nothing, so it is for a caller who can change every part.
    let back = || Payload::Rollback {
        to: Revision::new(99),
    };
    assert!(matches!(
        missing(&manager, on(&b, "back-1", back())),
        Touched::Section(..)
    ));
    let said = manager.submit(on(&role(Role::Operator), "back-2", back()), NOW);
    assert!(matches!(said, Err(CommandError::Invalid(_))), "{said:?}");
}

/// An operator keeps the way out of a damaged revision: a rollback, with a file that is not what was
/// recorded and with no directory at all, over `server.toml` and over `node.toml`. The configuration in
/// force says the days of the audit then, so a target with other days asks for an admin still. Breaks:
/// take a file that does not read for a changed setting, or for the default.
#[test]
fn an_operator_goes_back_from_a_damaged_revision() {
    for file in ["server.toml", "node.toml"] {
        for gone in [false, true] {
            let (_dir, manager) = manager();
            let live = std::sync::Arc::new(settings::live::Live::starting());
            let manager = manager.with_live(live);
            let days = replace("server.toml", "[audit]\nkeep_days = 400\n");
            let other = submit(&manager, "other", days);
            submit(&manager, "same", replace("server.toml", "# no days\n"));
            let first = submit(&manager, "first", replace(file, "# the first\n"));
            let second = submit(&manager, "second", replace(file, "# the second\n"));
            let running = manager.generations.directory(second);
            match gone {
                true => std::fs::remove_dir_all(&running).unwrap(),
                false => {
                    std::fs::remove_file(running.join(file)).unwrap();
                    std::fs::write(running.join(file), "# other bytes\n").unwrap();
                }
            }
            let few = account(&[(Section::Zones, Level::Delete)], &[]);
            let back = || Payload::Rollback { to: first };
            assert!(matches!(
                missing(&manager, on(&few, "few", back())),
                Touched::Section(..)
            ));
            assert_eq!(
                missing(
                    &manager,
                    on(
                        &role(Role::Operator),
                        "days",
                        Payload::Rollback { to: other }
                    )
                ),
                Touched::AdminOnly { needs: Word::Role }
            );
            passes(&manager, on(&role(Role::Operator), "back", back()));
        }
    }
}

/// A `blocking.toml` that does not read can name any file, so a zone takes the right on the lists too.
/// Break: read it as one that names nothing.
#[test]
fn lists_that_do_not_read_can_hold_each_zone() {
    let (_dir, manager) = two_zones();
    submit(
        &manager,
        "lists",
        replace("blocking.toml", "answer_ttl_seconds = 31\n"),
    );
    let current = manager.generations.current().unwrap().unwrap();
    let mut files = manager.files_of(current).unwrap();
    let edited = (records(2).into_bytes(), Scope::Shared);
    files.insert(PathBuf::from("zones/a/records.zone"), edited);
    let modify = zone("a.test", Level::Modify);
    assert_eq!(manager.touched_by(&files, false), vec![modify.clone()]);
    let lists = manager.generations.directory(current).join("blocking.toml");
    std::fs::remove_file(&lists).unwrap();
    std::fs::write(&lists, "# other bytes\n").unwrap();
    assert_eq!(
        manager.touched_by(&files, false),
        [modify, part(Section::Blocking, Level::Modify)]
    );
}

/// The ledger keeps the record of a revision whose files went, so the answer of a key still goes to a
/// caller who has the rights. Break: read the files for it.
#[test]
fn a_stored_answer_outlives_the_files_of_its_revision() {
    let (_dir, manager) = two_zones();
    let operator = role(Role::Operator);
    let edit = || replace("server.toml", "max_retries = 7\n");
    let landed = passes(&manager, on(&operator, "edit", edit()));
    for count in 0..14 {
        let text = format!("# {count}\n");
        submit(
            &manager,
            &format!("later-{count}"),
            replace("clients.toml", &text),
        );
    }
    assert!(!manager.generations.directory(landed).exists());
    let again = manager.submit(on(&operator, "edit", edit()), NOW);
    match again {
        Err(CommandError::AlreadyApplied(applied)) => assert_eq!(applied.revision, landed),
        other => panic!("{other:?}"),
    }
    let few = account(&[(Section::Zones, Level::Delete)], &[]);
    let again = manager.submit(on(&few, "edit", edit()), NOW);
    assert!(
        matches!(again, Err(CommandError::NotAllowed { .. })),
        "{again:?}"
    );
}

/// A repeat asks for no source again, whatever files of the two revisions are still there. Break: take each
/// source for a new one where the older `blocking.toml` went.
#[test]
fn a_repeat_asks_for_no_source_that_was_there() {
    let (_dir, manager) = two_zones();
    let source = "[[source]]\nid = \"probe\"\npath = \"zones/a/records.zone\"\n";
    submit(&manager, "source", replace("blocking.toml", source));
    let word = account(&[(Section::Blocking, Level::Modify)], &[]);
    let edit = || replace("blocking.toml", &format!("{source}min_rules = 1\n"));
    let landed = passes(&manager, on(&word, "edit", edit()));
    let parent = Revision::new(landed.value() - 1);
    let mut seen = std::collections::BTreeSet::new();
    for count in 0..14 {
        let there = |revision| manager.generations.directory(revision).exists();
        seen.insert((there(parent), there(landed)));
        let again = manager.submit(on(&word, "edit", edit()), NOW);
        assert!(
            matches!(&again, Err(CommandError::AlreadyApplied(applied)) if applied.revision == landed),
            "{count}: {again:?}"
        );
        let text = format!("# {count}\n");
        submit(
            &manager,
            &format!("later-{count}"),
            replace("clients.toml", &text),
        );
    }
    assert!(
        seen.contains(&(false, true)) && seen.contains(&(false, false)),
        "{seen:?}"
    );
}

/// A repeat is judged by what its first try did, and not by what the same rollback is after a change of
/// somebody else. Break: compare the target with the revision that runs now.
#[test]
fn a_repeat_is_judged_by_its_first_try() {
    let (_dir, manager) = two_zones();
    let first = manager.generations.current().unwrap().unwrap();
    submit(
        &manager,
        "retries",
        replace("server.toml", "max_retries = 7\n"),
    );
    let word = account(
        &[
            (Section::History, Level::Modify),
            (Section::Resolver, Level::Modify),
        ],
        &[],
    );
    let back = |name: &str| on(&word, name, Payload::Rollback { to: first });
    let landed = passes(&manager, back("back"));
    submit(
        &manager,
        "other",
        replace("blocking.toml", "answer_ttl_seconds = 31\n"),
    );
    assert!(
        manager
            .grants_of(&back("back"), true, NOW)
            .unwrap()
            .grants
            .is_empty()
    );
    match manager.submit(back("back"), NOW) {
        Err(CommandError::AlreadyApplied(applied)) => assert_eq!(applied.revision, landed),
        other => panic!("{other:?}"),
    }
    // The same rollback as a new command touches the change of the other person.
    assert_eq!(
        missing(&manager, back("back-again")),
        part(Section::Blocking, Level::Modify)
    );
}

/// Settings of a zone that do not validate make no revision, so the caller hears what is wrong with
/// them, and nothing of a deletion. Break: take the zone for one that lost its name.
#[test]
fn settings_that_do_not_validate_are_no_deletion() {
    let (_dir, manager) = two_zones();
    let modify = account(&[(Section::Zones, Level::Modify)], &[]);
    for text in ["name = \"a.test\"\nkind = \"nothing\"\n", "name = \n"] {
        let sent = manager.submit(
            on(&modify, "wrong", replace("zones/a/zone.toml", text)),
            NOW,
        );
        assert!(
            !matches!(sent, Err(CommandError::NotAllowed { .. })),
            "{sent:?}"
        );
        assert!(sent.is_err());
    }
}

/// How a route names a zone in the command of a key: the directory of all zones for one that it makes,
/// and that of the zone for one that is there. Break: take either for a file that nothing reads.
#[test]
fn the_names_of_a_key_take_the_rights_of_the_zones() {
    let (_dir, manager) = two_zones();
    let modify = account(&[(Section::Zones, Level::Modify)], &[]);
    let own = account(&[], &[("a.test", Level::Delete)]);
    let asked = |word: &Authority, payload| match manager.repeat_of(&on(word, "key", payload)) {
        Ok(None) => None,
        Err(CommandError::NotAllowed { missing }) => Some(missing),
        other => panic!("{other:?}"),
    };
    let section = part(Section::Zones, Level::Modify);
    assert_eq!(asked(&modify, create("zones", "a new zone")), None);
    assert_eq!(asked(&own, create("zones", "a new zone")), Some(section));
    assert_eq!(asked(&own, create("zones/a", "a freeze")), None);
    assert_eq!(asked(&own, delete("zones/a")), None);
    assert_eq!(
        asked(&modify, delete("zones/a")),
        Some(zone("a.test", Level::Delete))
    );
    // Each member of a batch, before any file is built.
    let batch = || Payload::Batch(vec![edited("a", 2), edited("b", 2)]);
    let modify_a = account(&[], &[("a.test", Level::Modify)]);
    assert_eq!(
        asked(&modify_a, batch()),
        Some(zone("b.test", Level::Modify))
    );
    assert_eq!(
        asked(&own, create("zones/b", "a freeze")),
        Some(zone("b.test", Level::Modify))
    );
}

/// The snapshot gives each kind of zone the name that the record of its revision gives it, on and off,
/// so the question for one zone is the same from both. Break: leave out a kind of zone.
#[test]
fn the_snapshot_names_each_kind_of_zone_as_its_files_do() {
    use crate::command::journal::updates::tests::{generation, serving};
    let (_dir, manager, live) = serving();
    let kinds = [
        (
            "off",
            "off.test",
            "kind = \"primary\"\nenabled = false\n",
            true,
        ),
        ("static-stub", "stub.test", "kind = \"stub\"\n", true),
        (
            "learned",
            "learned.test",
            "kind = \"stub\"\nprimaries = [\"192.0.2.53\"]\n",
            false,
        ),
        (
            "second",
            "second.test",
            "kind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
            false,
        ),
        ("catalog", "catalog.test", "kind = \"catalog\"\n", false),
        ("root", ".", "kind = \"local_root\"\n", false),
    ];
    for (id, name, meta, records) in kinds {
        let create = |file: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{file}")),
            content,
        };
        let mut files = vec![create("zone.toml", format!("name = \"{name}\"\n{meta}"))];
        if records {
            let text = match meta.contains("stub") {
                true => "$TTL 300\n@ IN NS ns\nns IN A 192.0.2.1\n".to_owned(),
                false => crate::command::tests::ZONE_RECORDS.replace("example.test", name),
            };
            files.push(create("records.zone", text));
        }
        generation(&manager, id, Payload::Batch(files), 200);
    }
    let snapshot = live.snapshot();
    let on_record = |id: &zone::ZoneId| manager.running_side()?.apex(id)?.ok();
    let ids = kinds.map(|(id, ..)| id);
    for id in ids.into_iter().chain(["example-test"]) {
        let zone = zone::ZoneId::new(id).unwrap();
        let wanted = match id {
            "example-test" => "example.test",
            _ => kinds.iter().find(|kind| kind.0 == id).unwrap().1,
        };
        let wanted = dns_proto::Name::from_text(wanted).unwrap();
        assert_eq!(
            crate::apex_in(&snapshot, &zone),
            Some(wanted.clone()),
            "{id}"
        );
        assert_eq!(on_record(&zone), Some(wanted), "{id}");
    }
    let absent = zone::ZoneId::new("absent").unwrap();
    assert_eq!(crate::apex_in(&snapshot, &absent), None);
    assert_eq!(on_record(&absent), None);
}

/// A caller without the right on a zone does not hear that a block list lies in it: the zone is asked
/// before the lists, from the snapshot and from the record. Break: ask for the two at once.
#[test]
fn a_zone_is_asked_before_the_lists_in_it() {
    let source = "[[source]]\nid = \"own\"\npath = \"zones/b/records.zone\"\n";
    let (_dir, manager) = two_zones();
    let unpublished = manager;
    submit(&unpublished, "source", replace("blocking.toml", source));
    let id = zone::ZoneId::new("b").unwrap();
    let by = |word| {
        (
            ChangeOrigin::Api { user: "a".into() },
            word,
            tadoru_core::Acting::server(),
        )
    };
    let current = unpublished.generations.current().unwrap().unwrap();
    let snapshot = super::super::tests::served_of(&unpublished, current.value());
    let ways: [&dyn Fn(Authority) -> Result<(), CommandError>; 2] =
        [&|word| unpublished.ask_zone(&by(word), &id), &|word| {
            super::ask_in(&snapshot, &by(word), &id)
        }];
    for ask in ways {
        let lacks = |word| match ask(word) {
            Err(CommandError::NotAllowed { missing }) => missing,
            other => panic!("{other:?}"),
        };
        let other = account(&[], &[("a.test", Level::Modify)]);
        assert_eq!(lacks(other), zone("b.test", Level::Modify));
        let own = account(&[], &[("b.test", Level::Modify)]);
        assert_eq!(lacks(own), part(Section::Blocking, Level::Modify));
        let both = account(
            &[(Section::Blocking, Level::Modify)],
            &[("b.test", Level::Modify)],
        );
        assert!(ask(both).is_ok());
    }
}

/// The words of a refusal name a part of the server, and never a zone. Break: write the apex.
#[test]
fn the_words_of_a_refusal_name_no_zone() {
    let said = |missing| CommandError::NotAllowed { missing }.to_string();
    let words = said(zone("hidden.test", Level::Delete));
    assert!(
        words.contains("`delete`") && !words.contains("hidden"),
        "{words}"
    );
    let words = said(part(Section::Resolver, Level::Modify));
    assert!(words.contains("`modify` on `resolver`"), "{words}");
}

/// Whose word each origin takes, by hand. The word of the server is for no command of the API and for
/// none of another node. Break: let one origin take one word more.
#[test]
fn each_origin_takes_its_words_and_no_other() {
    let own = || String::from("a.test");
    let person = [true, true, false];
    let server = [false, false, true];
    let nobody = [false, false, false];
    let table = [
        (ChangeOrigin::Api { user: own() }, person, person),
        (ChangeOrigin::Filesystem, server, server),
        (ChangeOrigin::Cluster { node: own() }, nobody, nobody),
        (ChangeOrigin::DynamicUpdate { zone: own() }, server, server),
        (ChangeOrigin::Acme { zone: own() }, server, server),
        (ChangeOrigin::Witness { zone: own() }, server, server),
        (ChangeOrigin::Expiry { zone: own() }, server, server),
        (ChangeOrigin::Signing { zone: own() }, server, server),
        // A person releases a plan that waits, and the server syncs by itself.
        (ChangeOrigin::Catalog { zone: own() }, server, person),
    ];
    let words = [role(Role::Admin), Authority::Socket, Authority::Server];
    for (origin, by_itself, released) in table {
        for (at, word) in words.iter().enumerate() {
            let label = origin.label();
            assert_eq!(
                fits(&origin, word, false),
                by_itself[at],
                "{label} {word:?}"
            );
            assert_eq!(fits(&origin, word, true), released[at], "{label} {word:?}");
        }
    }
    // Through the applier, with no row.
    let (_dir, manager) = two_zones();
    let before = state_of(&manager);
    for (origin, word) in [
        (ChangeOrigin::Api { user: own() }, Authority::Server),
        (ChangeOrigin::Cluster { node: own() }, Authority::Server),
        (ChangeOrigin::Filesystem, Authority::Socket),
    ] {
        let sent = Command {
            origin,
            ..on(&word, "unfit", edited("a", 9))
        };
        let said = manager.submit(sent, NOW);
        assert!(matches!(said, Err(CommandError::NotFit { .. })), "{said:?}");
    }
    let adopt = manager.submit(on(&role(Role::Admin), "adopt", Payload::Adopt), NOW);
    assert!(
        matches!(adopt, Err(CommandError::NotFit { .. })),
        "{adopt:?}"
    );
    assert_eq!(state_of(&manager), before);
}

/// A restart finds nothing of a refused command. Break: record the command before the question.
#[test]
fn a_restart_finishes_no_refused_command() {
    let (dir, manager) = two_zones();
    let few = account(&[], &[("a.test", Level::Modify)]);
    missing(&manager, on(&few, "refused", gone("b")));
    let (current, next, rows, _) = state_of(&manager);
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let recovered = manager.recover(NOW).unwrap();
    assert_eq!(
        format!("{recovered:?}"),
        format!("{:?}", crate::command::Recovered::default())
    );
    let after = state_of(&manager);
    assert_eq!((after.0, after.1, after.2), (current, next, rows));
    assert!(manager.command_of(&id("refused")).unwrap().is_none());
}

/// Where no record says what runs, a change takes the highest level of each part. What the process
/// published says what runs then, so an operator keeps the way out. Break: compare with nothing.
#[test]
fn a_change_from_an_unknown_state_takes_every_right() {
    let (_dir, manager) = manager();
    let manager = manager.with_live(std::sync::Arc::new(settings::live::Live::starting()));
    let days = replace("server.toml", "[audit]\nkeep_days = 400\n");
    // Without the file that the first start wrote, as the set below.
    submit(
        &manager,
        "days",
        Payload::Batch(vec![days, delete("sign-in.toml")]),
    );
    let current = manager.generations.current().unwrap();
    let files = set(&[("server.toml", "[audit]\nkeep_days = 400 # the same\n")]);
    let touched = || manager.touched_from_unknown(current, &Side::of_set(&files));
    assert!(ask(&role(Role::Operator), &touched()).is_ok());
    for section in Section::ALL {
        let all_but = Section::ALL
            .iter()
            .filter(|other| *other != section)
            .map(|other| (*other, *other.levels().last().unwrap()));
        let few = account(&all_but.collect::<Vec<_>>(), &[]);
        assert!(ask(&few, &touched()).is_err(), "{section:?}");
    }
    for text in ["", "[audit]\nkeep_days = 30\n"] {
        let files = set(&[("server.toml", text)]);
        let asked = manager.touched_from_unknown(current, &Side::of_set(&files));
        assert!(
            asked.contains(&Touched::AdminOnly { needs: Word::Role }),
            "{text}"
        );
        assert!(ask(&role(Role::Operator), &asked).is_err());
        assert!(ask(&Authority::Socket, &asked).is_ok());
    }
}

/// Where the process published nothing of the revision that runs, the directory of the revision says the
/// days of the audit. It says nothing of the settings that take a fresh proof. Break: the default where
/// the file does not read.
#[test]
fn the_directory_says_the_days_where_nothing_is_published() {
    let (_dir, manager) = two_zones();
    let current = manager.generations.current().unwrap();
    let files = set(&[("server.toml", "")]);
    let asks = |needs| {
        let touched = manager.touched_from_unknown(current, &Side::of_set(&files));
        touched.contains(&Touched::AdminOnly { needs })
    };
    assert!(!asks(Word::Role) && asks(Word::Proof));
    let running = manager.generations.directory(current.unwrap());
    let own = std::fs::read(running.join("server.toml")).unwrap();
    for text in ["[audit]\nkeep_days = 3650\n", "[audit\n"] {
        std::fs::write(running.join("server.toml"), text).unwrap();
        assert!(asks(Word::Role), "{text}");
    }
    std::fs::write(running.join("server.toml"), own).unwrap();
    assert!(!asks(Word::Role) && asks(Word::Proof));
}

/// A generator of numbers with a seed, so a failure comes again.
struct Dice(u64);

impl Dice {
    fn below(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }
}

/// What a configuration says, with no file in it.
#[derive(Debug, Clone, PartialEq)]
struct Model {
    /// The number that each of `server.toml`, `node.toml`, `blocking.toml` and `clients.toml` holds.
    parts: [u64; 4],
    list: Option<u64>,
    note: Option<u64>,
    /// The name, the setting and the serial of each zone, by its id.
    zones: BTreeMap<&'static str, (&'static str, u64, u32)>,
}

const PARTS: [(&str, Section); 4] = [
    ("server.toml", Section::Resolver),
    ("node.toml", Section::Node),
    ("blocking.toml", Section::Blocking),
    ("clients.toml", Section::Clients),
];

impl Model {
    fn random(dice: &mut Dice) -> Self {
        let mut names = vec!["a.test", "b.test", "c.test", "d.test"];
        let mut zones = BTreeMap::new();
        for id in ["one", "two", "three"] {
            if dice.below(4) > 0 {
                let name = names.remove(usize::try_from(dice.below(names.len() as u64)).unwrap());
                let serial = 1 + u32::try_from(dice.below(2)).unwrap();
                zones.insert(id, (name, dice.below(2), serial));
            }
        }
        let some = |dice: &mut Dice| dice.below(3).checked_sub(1);
        Self {
            parts: std::array::from_fn(|_| dice.below(2)),
            list: some(dice),
            note: some(dice),
            zones,
        }
    }

    /// `next`, or this configuration with one thing of `next`, as a person changes it.
    fn toward(&self, next: Self, dice: &mut Dice) -> Self {
        let mut one = self.clone();
        match dice.below(6) {
            0 => return next,
            1 => one.parts = next.parts,
            2 => one.list = next.list,
            3 => one.note = next.note,
            _ => one.zones = next.zones,
        }
        one
    }

    fn files(&self) -> BTreeMap<String, String> {
        let [server, node, blocking, clients] = self.parts;
        let mut files = BTreeMap::from([
            (
                "server.toml".into(),
                format!("max_retries = {}\n", 3 + server),
            ),
            ("node.toml".into(), format!("# node {node}\n")),
            (
                "blocking.toml".into(),
                format!("answer_ttl_seconds = {}\n", 30 + blocking),
            ),
            ("clients.toml".into(), format!("# clients {clients}\n")),
        ]);
        if let Some(list) = self.list {
            files.insert("blocklists/own.txt".into(), format!("ads{list}.example\n"));
        }
        if let Some(note) = self.note {
            files.insert("note.txt".into(), format!("{note}\n"));
        }
        for (id, (name, setting, serial)) in &self.zones {
            let text = format!("{}# {setting}\n", meta(name));
            files.insert(format!("zones/{id}/zone.toml"), text);
            files.insert(format!("zones/{id}/records.zone"), records(*serial));
        }
        files
    }

    /// Whether `held` allows the change to `next`, from what the two say and not from their files.
    fn allows(&self, next: &Self, held: &Held) -> bool {
        let part = |section| held.has(section, Level::Modify);
        let mut good = true;
        for (at, (_, section)) in PARTS.iter().enumerate() {
            good &= self.parts[at] == next.parts[at] || part(*section);
        }
        good &= self.list == next.list || part(Section::Blocking);
        good &= self.note == next.note
            || Section::ALL
                .iter()
                .filter(|section| section.has(Level::Modify))
                .all(|section| part(*section));
        let names = |model: &Self| -> BTreeSet<_> {
            model.zones.values().map(|(name, ..)| *name).collect()
        };
        for name in names(self).difference(&names(next)) {
            good &= held.zone(name, Level::Delete);
        }
        for (id, (name, setting, serial)) in &next.zones {
            good &= match self.zones.get(id) {
                Some((was, before, _)) if (was, before) != (name, setting) => part(Section::Zones),
                Some((_, _, before)) => before == serial || held.zone(name, Level::Modify),
                None => part(Section::Zones),
            };
        }
        good
    }

    /// The change from this configuration to `next`.
    fn change(&self, next: &Self) -> Payload {
        let (before, after) = (self.files(), next.files());
        let mut members = Vec::new();
        for path in before.keys().filter(|path| !after.contains_key(*path)) {
            members.push(delete(path));
        }
        for (path, text) in &after {
            match before.get(path) {
                Some(was) if was == text => {}
                Some(_) => members.push(replace(path, text)),
                None => members.push(create(path, text)),
            }
        }
        Payload::Batch(members)
    }
}

/// Rights as plain sets.
#[derive(Debug)]
struct Held {
    sections: Vec<(Section, Level)>,
    zones: Vec<(&'static str, Level)>,
}

impl Held {
    fn random(dice: &mut Dice) -> Self {
        // Most of the rights at their highest, so both answers come often.
        let sides = 2 + dice.below(12);
        let mut sections = Vec::new();
        for section in Section::ALL.iter().copied() {
            let levels = section.levels();
            let at = match dice.below(sides) {
                0 => continue,
                1 => usize::try_from(dice.below(levels.len() as u64)).unwrap(),
                _ => levels.len() - 1,
            };
            sections.push((section, levels[at]));
        }
        let mut zones = Vec::new();
        for name in ["a.test", "b.test", "c.test", "d.test"] {
            if dice.below(3) > 0 {
                let level = Level::ALL[usize::try_from(dice.below(3)).unwrap()];
                zones.push((name, level));
            }
        }
        Self { sections, zones }
    }

    fn has(&self, section: Section, level: Level) -> bool {
        self.sections
            .iter()
            .any(|(held, up_to)| *held == section && *up_to >= level)
    }

    fn zone(&self, name: &str, level: Level) -> bool {
        let own = |(held, up_to): &(&str, Level)| *held == name && *up_to >= level;
        self.has(Section::Zones, level) || self.zones.iter().any(own)
    }

    fn word(&self) -> Authority {
        account(&self.sections, &self.zones)
    }
}

/// Random rights and a random change: the check of the files says what a model says that knows no
/// file. Break: leave out one arm of the comparison.
#[test]
fn the_comparison_agrees_with_a_model_that_knows_no_file() {
    let mut dice = Dice(0x5eed_0f16);
    let mut answers = [0_u32; 2];
    for case in 0..4000 {
        let (before, after) = (Model::random(&mut dice), Model::random(&mut dice));
        let after = before.toward(after, &mut dice);
        let held = Held::random(&mut dice);
        let files = |model: &Model| {
            let files = model.files();
            let files: Vec<_> = files
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect();
            set(&files)
        };
        let touched = between(&files(&before), &files(&after));
        let passed = ask(&held.word(), &touched).is_ok();
        let expected = before.allows(&after, &held);
        assert_eq!(
            passed, expected,
            "case {case}: {before:?} {after:?} {held:?} {touched:?}"
        );
        answers[usize::from(passed)] += 1;
    }
    assert!(answers.iter().all(|count| *count > 400), "{answers:?}");
}

/// The same through the applier, with rollbacks and with changes: it passes exactly where the model
/// says so, and a refusal leaves nothing. Break: hand on another build than the one that was judged.
#[test]
fn the_applier_agrees_with_the_model() {
    let mut dice = Dice(0x0a99_11e5);
    let (_dir, manager) = manager();
    let mut made: Vec<(Model, Revision)> = Vec::new();
    let mut running = Model {
        parts: [0; 4],
        list: None,
        note: None,
        zones: BTreeMap::new(),
    };
    let mut first = Vec::new();
    for (path, text) in running.files() {
        let there = manager.roots.config.path.join(&path).exists();
        first.push(match there {
            true => replace(&path, &text),
            false => create(&path, &text),
        });
    }
    let revision = submit(&manager, "first", Payload::Batch(first));
    made.push((running.clone(), revision));
    let mut answers = [0_u32; 2];
    for case in 0..60 {
        let held = Held::random(&mut dice);
        let back = made.len() > 4 && dice.below(2) == 0;
        let (next, payload) = match back {
            true => {
                // One of the newest, because the files of an old revision go.
                let ago = 1 + usize::try_from(dice.below(5)).unwrap();
                let (model, to) = made[made.len() - ago].clone();
                (model, Payload::Rollback { to })
            }
            false => {
                let next = running.toward(Model::random(&mut dice), &mut dice);
                (next.clone(), running.change(&next))
            }
        };
        if next == running {
            continue;
        }
        let name = format!("case-{case}");
        let before = state_of(&manager);
        let sent = manager.submit(on(&held.word(), &name, payload), NOW);
        let expected = running.allows(&next, &held);
        match sent {
            Ok(applied) => {
                assert!(expected, "{name}: {running:?} {next:?} {held:?}");
                answers[1] += 1;
                // A rollback writes serials of its own, so only a change is a state to go back to.
                match back {
                    true => {
                        let again =
                            submit(&manager, &format!("{name}-reset"), reset(&manager, &next));
                        made.push((next.clone(), again));
                    }
                    false => made.push((next.clone(), applied.revision)),
                }
                running = next;
            }
            Err(CommandError::NotAllowed { .. }) => {
                assert!(!expected, "{name}: {running:?} {next:?} {held:?}");
                assert_eq!(state_of(&manager), before, "{name}");
                answers[0] += 1;
            }
            Err(other) => panic!("{name}: {other}"),
        }
    }
    assert!(answers.iter().all(|count| *count > 5), "{answers:?}");
}

/// The change that makes the files of the running revision those of `model` to the byte.
fn reset(manager: &ConfigManager, model: &Model) -> Payload {
    let current = manager.generations.current().unwrap().unwrap();
    let mut members = Vec::new();
    for (path, text) in model.files() {
        let held = manager.file_of(current, Path::new(&path)).unwrap();
        if held.as_deref() != Some(text.as_bytes()) {
            members.push(replace(&path, &text));
        }
    }
    members.push(replace("node.toml", &model.files()["node.toml"]));
    Payload::Batch(members)
}

/// The highest level of each section is what an operator has. Break: leave a section out.
#[test]
fn everything_is_what_an_operator_has() {
    let all: Vec<Touched> = everything().collect();
    assert_eq!(all.len(), Section::ALL.len());
    assert!(ask(&role(Role::Operator), &all).is_ok());
    assert!(ask(&role(Role::Viewer), &all).is_err());
}
