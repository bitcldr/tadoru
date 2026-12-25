//! What a reader must view for each file of the history.

use super::*;
use crate::command::Payload;
use crate::command::tests::{command, manager, replace};
use tadoru_core::UnixSeconds;

const NOW: UnixSeconds = UnixSeconds::new(1_792_000_000);

fn create(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: PathBuf::from(path),
        content: content.to_owned(),
    }
}

fn submit(manager: &ConfigManager, name: &str, payload: Payload) -> Revision {
    let made = manager.submit(command(name, payload), NOW);
    made.unwrap_or_else(|error| panic!("{name}: {error}"))
        .revision
}

fn meta(name: &str) -> String {
    format!("name = \"{name}\"\nkind = \"primary\"\n")
}

fn zone(name: &str) -> Touched {
    Touched::Zone(Name::from_text(name).unwrap(), Level::View)
}

fn part(section: Section) -> Touched {
    Touched::Section(section, Level::View)
}

const RECORDS: &str = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n";

/// Each file of settings belongs to its section, a list to the block lists, and a file that nothing
/// reads to every part. Break: give a note to one section.
#[test]
fn each_file_belongs_to_its_part() {
    let (_dir, manager) = manager();
    let note = submit(&manager, "note", create("note.txt", "x"));
    let mut parts = Parts::of(&manager);
    let mut needed = |path: &str| parts.needed(Path::new(path), Before::Parent, note);
    for (path, section) in [
        ("server.toml", Section::Resolver),
        ("node.toml", Section::Node),
        ("blocking.toml", Section::Blocking),
        ("clients.toml", Section::Clients),
    ] {
        assert_eq!(needed(path), [part(section)], "{path}");
    }
    let every = WITH_FILES.map(part);
    for path in [
        "note.txt",
        "sign-in.toml",
        "zones/stray.txt",
        "zones/Bad_Id/zone.toml",
    ] {
        assert_eq!(needed(path), every, "{path}");
    }
}

/// A file of a zone asks for the zone by the name that it had then: after a rename, the old revisions
/// ask for the old name, the new ones for the new name, and the rename itself for both. A zone that went
/// asks for the name that it had. Break: take the name of now.
#[test]
fn a_file_of_a_zone_asks_for_its_name_of_then() {
    let (_dir, manager) = manager();
    let files = |name: &str| {
        Payload::Batch(vec![
            create("zones/z/zone.toml", &meta(name)),
            create("zones/z/records.zone", RECORDS),
        ])
    };
    let made = submit(&manager, "made", files("old.test"));
    let edit = submit(
        &manager,
        "edit",
        replace("zones/z/records.zone", &RECORDS.replace("( 1", "( 2")),
    );
    let moved = submit(
        &manager,
        "moved",
        replace("zones/z/zone.toml", &meta("new.test")),
    );
    let gone = submit(
        &manager,
        "gone",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: PathBuf::from("zones/z/zone.toml"),
            },
            Payload::DeleteFile {
                path: PathBuf::from("zones/z/records.zone"),
            },
        ]),
    );
    let mut parts = Parts::of(&manager);
    let mut needed = |path: &str, revision| parts.needed(Path::new(path), Before::Parent, revision);
    let (toml, records) = ("zones/z/zone.toml", "zones/z/records.zone");
    assert_eq!(needed(toml, made), [zone("old.test")]);
    assert_eq!(needed(records, edit), [zone("old.test"), zone("old.test")]);
    assert_eq!(needed(toml, moved), [zone("new.test"), zone("old.test")]);
    assert_eq!(needed(toml, gone), [zone("new.test")]);
    // A zone that neither side holds: nobody can say whose it is.
    assert_eq!(
        needed("zones/other/zone.toml", edit),
        [part(Section::Zones)]
    );
}

/// The files of an old revision went, and its record stays. Where the zone runs with the same
/// `zone.toml`, its name still says whose the change was. Where the file is another one by now, or the
/// zone went, the change belongs to every zone. Break: take the name that the id has now, or none at all.
#[test]
fn an_old_revision_belongs_to_the_zone_while_its_name_is_known() {
    let (_dir, manager) = manager();
    let zone_of = |id: &str, name: &str| {
        Payload::Batch(vec![
            create(&format!("zones/{id}/zone.toml"), &meta(name)),
            create(&format!("zones/{id}/records.zone"), RECORDS),
        ])
    };
    let same = submit(&manager, "same", zone_of("same", "same.test"));
    let other = submit(&manager, "other", zone_of("other", "first.test"));
    submit(
        &manager,
        "again",
        replace("zones/other/zone.toml", &meta("second.test")),
    );
    for revision in [same, other] {
        std::fs::remove_dir_all(manager.generations.directory(revision)).unwrap();
    }
    let mut parts = Parts::of(&manager);
    let mut needed = |id: &str, revision| {
        let path = format!("zones/{id}/zone.toml");
        parts.needed(Path::new(&path), Before::Parent, revision)
    };
    assert_eq!(needed("same", same), [zone("same.test")]);
    assert_eq!(needed("other", other), [part(Section::Zones)]);
}

/// A list file outside the usual directory belongs to the block lists by the `blocking.toml` that names
/// it, for an old revision too, whose files went, while a kept one holds the same `blocking.toml`. Break:
/// know the usual directory alone, or read the file of the revision itself.
#[test]
fn a_list_belongs_to_the_block_lists() {
    let (_dir, manager) = manager();
    let source = "[[source]]\nid = \"own\"\npath = \"lists/own.txt\"\n";
    let made = submit(
        &manager,
        "list",
        Payload::Batch(vec![
            create("lists/own.txt", "ads.example\n"),
            replace("blocking.toml", source),
        ]),
    );
    submit(&manager, "later", create("note.txt", "x"));
    std::fs::remove_dir_all(manager.generations.directory(made)).unwrap();
    let mut parts = Parts::of(&manager);
    let needed = parts.needed(Path::new("lists/own.txt"), Before::Parent, made);
    assert_eq!(needed, [part(Section::Blocking)]);
}

/// Where the record of a revision or of its parent does not read, nobody can tell the name that a zone
/// had there, so a change of the zone takes the right to view every zone. Break: take such a record for one
/// that holds no such zone.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_does_not_read_tells_no_name() {
    let (_dir, manager) = manager();
    let files = vec![
        create("zones/z/zone.toml", &meta("old.test")),
        create("zones/z/records.zone", RECORDS),
    ];
    let made = submit(&manager, "made", Payload::Batch(files));
    let moved = submit(
        &manager,
        "moved",
        replace("zones/z/zone.toml", &meta("new.test")),
    );
    let forget = |revision: Revision| {
        let connection = manager.control.lock_for_tests();
        let gone = "UPDATE commands SET generation = NULL WHERE revision = ?1";
        assert_eq!(connection.execute(gone, [revision.value()]).unwrap(), 1);
    };
    let toml = Path::new("zones/z/zone.toml");
    forget(made);
    let needed = Parts::of(&manager).needed(toml, Before::Parent, moved);
    assert_eq!(needed, [zone("new.test"), part(Section::Zones)]);
    forget(moved);
    let needed = Parts::of(&manager).needed(toml, Before::Parent, moved);
    assert_eq!(needed, [part(Section::Zones)]);
}
