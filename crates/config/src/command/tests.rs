#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use tadoru_core::{Revision, UnixSeconds};

use super::ids::{SUMMARY_SHOWN, field};
use super::*;
use crate::roots::{Decided, Source};

/// A zone that reads, as the two files of it. The write path builds a zone out of the pair, so
/// a test about a zone needs both halves to be real. The `zone.toml` of `example.test`, whose
/// policy lets 192.0.2.1 change every type at every name of the zone, so the updates of the
/// tests pass the policy under the lock. The zone answers every address, as every zone did
/// before the default narrowed, so that sender is inside its `query_from`.
pub(super) const ZONE_META: &str = "name = \"example.test\"\nkind = \"primary\"\n\
                                    query_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                                    [[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
                                    names = [\"example.test\", \"*.example.test\"]\n\
                                    types = [\"*\"]\n";
pub(super) const ZONE_RECORDS: &str = "$TTL 300\n\
     @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
     @  IN NS  ns.example.test.\n\
     ns IN A   192.0.2.1\n";

/// The snapshot of `revision` with its zones at their files and checked, as a start built it
/// before it replayed the journals.
pub(super) fn served_of(manager: &ConfigManager, revision: u64) -> Snapshot {
    let unserved = manager.snapshot_of(revision).unwrap();
    let zones = unserved.zones.clone().check().unwrap();
    unserved.serve(Arc::new(zones))
}

pub(super) fn manager() -> (tempfile::TempDir, ConfigManager) {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_of(&dir);
    crate::prepare(&roots).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    (dir, manager)
}

/// The roots of a test under `dir`, as `manager` lays them out.
pub(super) fn roots_of(dir: &tempfile::TempDir) -> Roots {
    roots_of_path(dir.path())
}

/// The origin of a checkpoint by hand in a test: a person on the command line.
pub(super) fn by_hand() -> tadoru_core::ChangeOrigin {
    tadoru_core::ChangeOrigin::Api {
        user: "operator".to_string(),
    }
}

/// [`roots_of`] for a path, for a test that hands the roots to another thread.
pub(super) fn roots_of_path(dir: &std::path::Path) -> Roots {
    let decided = |name: &str| Decided {
        path: dir.join(name),
        source: Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

pub(super) fn id(text: &str) -> CommandId {
    CommandId::new(text)
        .unwrap_or_else(|| panic!("{text:?} is not an identifier of the rule of CommandId"))
}

/// The record of what this server wrote, for a test that reads it.
///
/// Panics when there is none to read, because a test that means to inspect
/// the record and finds nothing has already failed.
pub(super) fn record(state_root: &Path) -> Projection {
    Record::read(state_root)
        .usable()
        .expect("there is a record to read")
}

/// The record is built from the file set the caller decided on, and not from
/// a fresh read of the directory. The caller is the first boot, which reads the
/// config root and records it.
///
/// A save landing between the caller's read and this write would otherwise
/// be recorded as this server's own work. The next pass would then take it
/// for an unfinished projection and write the generation over it, keeping no
/// copy, because a file that matches the record is not an edit.
///
/// The window is inside one lock, so a single thread cannot arrange it. This
/// asks the method what it records instead. Found by review of this change.
#[test]
fn the_record_is_built_from_the_set_it_was_given() {
    let (_dir, manager) = manager();
    let root = manager.roots.config.path.clone();
    let file = PathBuf::from("server.toml");

    // What the caller read and made its decision on.
    let decided = manager.files_in(&root).unwrap();
    let before = decided
        .get(&file)
        .expect("the defaults were written")
        .0
        .clone();

    // Somebody saves in the window, and then the record is written.
    std::fs::write(root.join(&file), "# saved in the window\n").unwrap();
    manager.record_files(&decided).unwrap();

    let after = record(&manager.roots.state.path);
    assert!(
        after.matches(&file, Some(&before)),
        "the record does not name the bytes the decision was made on"
    );
    assert!(
        !after.matches(&file, Some(b"# saved in the window\n")),
        "a save made after the decision was recorded as this server's own work"
    );
}

fn api() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: "dfisenko".into(),
    }
}

pub(super) fn command(name: &str, payload: Payload) -> Command {
    Command {
        id: id(name),
        origin: api(),
        revision: None,
        payload,
    }
}

pub(super) fn replace(path: &str, content: &str) -> Payload {
    Payload::ReplaceFile {
        path: PathBuf::from(path),
        content: content.to_string(),
    }
}

/// A command applied to a manager that publishes what it activates.
///
/// The snapshot is built while validating, so what is published is what the
/// files say rather than a second reading of them.
#[test]
fn an_applied_command_publishes_what_the_files_say() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);

    manager
        .submit(
            command("c1", replace("server.toml", "max_retries = 7\n")),
            100,
        )
        .unwrap();

    let published = live.snapshot();
    assert_eq!(published.revision, 1);
    assert_eq!(
        published.server.max_retries(),
        7,
        "the published snapshot is not what the command wrote"
    );
}

/// `local_zones` in the committed files decides the zone set the server runs on.
///
/// Both paths that build a set from a generation. A commit publishes what it validated, and a
/// restart reads the generation again through [`Manager::snapshot_of`]. Review found the
/// `load` test alone, which reads the editable checkout, so a `validate` that read the default
/// here went unseen. Review then found the published snapshot alone, which a `snapshot_of`
/// that built no zones at all still passed.
#[test]
fn local_zones_in_a_command_decides_the_published_zone_set() {
    let private = dns_proto::Name::from_text("5.0.0.10.in-addr.arpa").unwrap();
    let loopback = dns_proto::Name::from_text("db.localhost").unwrap();
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));

    manager
        .submit(command("c1", replace("server.toml", "# nothing\n")), 100)
        .unwrap();
    let published = live.snapshot();
    assert!(
        published.zones.covering(&private).is_some(),
        "on by default"
    );
    assert!(published.zones.covering(&loopback).is_some());
    // The restart path, which reads the generation rather than what the commit published.
    let restarted = served_of(&manager, published.revision);
    assert!(
        restarted.zones.covering(&private).is_some(),
        "on by default"
    );
    assert!(restarted.zones.covering(&loopback).is_some());

    manager
        .submit(
            command("c2", replace("server.toml", "local_zones = false\n")),
            200,
        )
        .unwrap();
    let published = live.snapshot();
    assert!(
        published.zones.covering(&private).is_none(),
        "the reverse zones go upstream"
    );
    let restarted = served_of(&manager, published.revision);
    assert!(
        restarted.zones.covering(&private).is_none(),
        "a restart reads the setting too"
    );
    assert!(restarted.zones.covering(&loopback).is_some());
    // The special names of RFC 6761 stay, because no upstream holds a true answer for them.
    assert!(published.zones.covering(&loopback).is_some());
}

/// The write path refuses a `[[forward]]` for a name one of this server's own zones holds.
///
/// One batch, because the zone and the setting have to arrive together or the first half is
/// refused on its own. Review found the cross-file check tested through `load` and `check_set`
/// alone: removing the call from this path left both of those green.
#[test]
fn a_forward_landing_in_a_zone_is_refused_by_the_write_path() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                   @ IN A 192.168.1.5\n";
    let zone = |suffix: &str| {
        Payload::Batch(vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/home/zone.toml"),
                content: String::from("name = \"home.arpa\"\n"),
            },
            Payload::CreateFile {
                path: PathBuf::from("zones/home/records.zone"),
                content: String::from(records),
            },
            replace(
                "server.toml",
                &format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n"),
            ),
        ])
    };

    let refused = manager
        .submit(command("c1", zone("iot.home.arpa")), 100)
        .expect_err("the zone holds every name under home.arpa");
    let said = refused.to_string();
    assert!(said.contains("forward[0].suffix"), "{said}");
    assert!(said.contains("home"), "{said} names the zone");
    assert_eq!(
        live.revision(),
        Live::NOTHING_PUBLISHED,
        "a refused command publishes nothing"
    );

    // The same batch with a suffix the zone says nothing about is applied.
    manager
        .submit(command("c2", zone("1.168.192.in-addr.arpa")), 200)
        .expect("a reverse suffix outside the zone");
    let published = live.snapshot();
    assert_eq!(published.server.forwards().len(), 1);

    // A cut at `iot` hands the names below it to another server, so the forward that was
    // refused above is applied.
    manager
        .submit(
            command(
                "c3",
                Payload::Batch(vec![
                    replace(
                        "zones/home/records.zone",
                        &format!("{records}iot IN NS ns.iot\nns.iot IN A 192.168.1.9\n"),
                    ),
                    replace(
                        "server.toml",
                        "[[forward]]\nsuffix = \"iot.home.arpa\"\nto = [\"192.168.1.1\"]\n",
                    ),
                ]),
            ),
            300,
        )
        .expect("a forward at a cut of the zone");
    let published = live.snapshot();
    assert_eq!(
        published
            .server
            .forwards()
            .iter()
            .next()
            .map(|forward| forward.suffix().to_string()),
        Some(String::from("iot.home.arpa."))
    );
}

/// The write path serves a stub that learns its servers, from `zone.toml` alone, with its
/// primaries. The refresh task learns the servers.
#[test]
fn a_learned_stub_is_served_by_the_write_path() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let stub = Payload::CreateFile {
        path: PathBuf::from("zones/lab/zone.toml"),
        content: String::from(
            "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
        ),
    };
    manager
        .submit(command("c1", stub), 100)
        .expect("a learned stub");
    let published = live.snapshot();
    let primaries: Vec<std::net::SocketAddr> = published
        .stubs
        .iter()
        .filter_map(|stub| match stub.source() {
            zone::StubSource::Learned { primaries } => Some(primaries.clone()),
            zone::StubSource::Static(_) => None,
        })
        .flatten()
        .collect();
    assert_eq!(primaries, ["192.0.2.9:53".parse().unwrap()]);
}

/// The write path serves a static stub, and a restart reads it the same. It refuses a forward
/// and a zone at the name of the stub, which would be a second answer for its names.
#[test]
fn a_static_stub_is_served_by_the_write_path() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let stub = Payload::Batch(vec![
        Payload::CreateFile {
            path: PathBuf::from("zones/lab/zone.toml"),
            content: String::from("name = \"lab.example\"\nkind = \"stub\"\n"),
        },
        Payload::CreateFile {
            path: PathBuf::from("zones/lab/records.zone"),
            content: String::from(
                "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
            ),
        },
    ]);
    manager
        .submit(command("c1", stub), 100)
        .expect("a static stub");
    let apex = dns_proto::Name::from_text("lab.example").unwrap();
    let apexes = |snapshot: &Snapshot| -> Vec<dns_proto::Name<'static>> {
        snapshot
            .stubs
            .iter()
            .map(|stub| stub.apex().clone())
            .collect()
    };
    let published = live.snapshot();
    assert_eq!(apexes(&published), std::slice::from_ref(&apex));
    assert_eq!(published.stub_rules.len(), 1);
    let restarted = served_of(&manager, published.revision);
    assert_eq!(apexes(&restarted), [apex]);
    assert_eq!(restarted.stub_rules, published.stub_rules);

    let forward = replace(
        "server.toml",
        "[[forward]]\nsuffix = \"lab.example\"\nto = [\"192.168.1.1\"]\n",
    );
    let refused = manager
        .submit(command("c2", forward), 200)
        .expect_err("a forward and a stub for one name");
    assert!(
        refused.to_string().contains("forward[0].suffix"),
        "{refused}"
    );
    let zone = Payload::Batch(vec![
        Payload::CreateFile {
            path: PathBuf::from("zones/records/zone.toml"),
            content: String::from("name = \"lab.example\"\n"),
        },
        Payload::CreateFile {
            path: PathBuf::from("zones/records/records.zone"),
            content: String::from(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.9\n",
            ),
        },
    ]);
    let refused = manager
        .submit(command("c3", zone), 300)
        .expect_err("a zone and a stub for one name");
    assert!(
        refused.to_string().contains("the zone records"),
        "{refused}"
    );
    assert_eq!(
        live.revision(),
        published.revision,
        "a refusal publishes nothing"
    );
}

/// A preflight that refuses stops the change before anything moves.
///
/// This is what a listener that cannot bind does. Nothing is staged, the
/// pointer does not move, no snapshot is published, and the reason is in the
/// audit log.
#[test]
fn a_preflight_that_fails_refuses_the_command_before_anything_moves() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_preflight(Box::new(|_snapshot: &crate::Snapshot| {
            Err(crate::MachineRefusal::Bind(
                "127.0.0.1:53 is held by something else".to_string(),
            ))
        }));

    let error = manager
        .submit(command("c1", replace("server.toml", "# fine\n")), 100)
        .expect_err("the preflight refused it");
    assert!(
        error.to_string().contains("held by something else"),
        "{error}"
    );

    assert_eq!(manager.generations.current().unwrap(), None, "it activated");
    assert!(
        !manager.generations.directory(1).exists(),
        "a generation was staged for a change that was refused"
    );
    assert_eq!(live.revision(), Live::NOTHING_PUBLISHED, "it published");

    let audit = manager.control.audit(UnixSeconds::new(0), 10).unwrap();
    assert!(
        audit
            .iter()
            .any(|row| row.problem.as_deref().is_some_and(|p| p.contains("held"))),
        "the refusal is not in the audit log: {audit:?}"
    );
}

/// A root comes out of words only where it is a whole path: at their start or after a character
/// that is not of a path, and before a `/`, their end, or such a character.
#[test]
fn a_root_comes_out_of_words_only_as_a_whole_path() {
    let root = "/srv/state";
    for (words, kept) in [
        (
            "/srv/state/blocklists/x.bin, refused",
            "blocklists/x.bin, refused",
        ),
        (
            "names /srv/state, which is not",
            "names the state root, which is not",
        ),
        ("names \"/srv/state\".", "names \"the state root\"."),
        ("ends at /srv/state", "ends at the state root"),
        (
            "/srv/state-old/cert.pem and /srv/states",
            "/srv/state-old/cert.pem and /srv/states",
        ),
        ("/x/srv/state/cert.pem", "/x/srv/state/cert.pem"),
        ("/srv/state/a and /srv/state", "a and the state root"),
        // Siblings whose names hold characters that a file name can hold.
        ("/srv/state+old/cert.pem", "/srv/state+old/cert.pem"),
        (
            "/srv/state@backup and /srv/state.old",
            "/srv/state@backup and /srv/state.old",
        ),
        ("(/srv/state:x)", "(/srv/state:x)"),
        // The root with a `/` at its end, alone.
        ("names /srv/state/, which", "names the state root, which"),
        ("names /srv/state/.", "names the state root."),
        // Doubled slashes in the words, and the rest kept as it is spelled.
        ("/srv//state/cert.pem", "cert.pem"),
        ("/srv/state//a//b.pem", "a//b.pem"),
        ("names //srv/state//, which", "names the state root, which"),
        // A root that repeats inside a longer path.
        (
            "/x/srv/state/srv/state/cert.pem",
            "/x/srv/state/srv/state/cert.pem",
        ),
        (
            "/srv/state+old/srv/state/cert.pem",
            "/srv/state+old/srv/state/cert.pem",
        ),
        // A `./` in the words is a step, as `Path::components` reads it, and a `..` or a name
        // that starts with `.` is a component.
        ("/srv/./state/cert.pem", "cert.pem"),
        ("/./srv/state/./a/./b.pem", "a/./b.pem"),
        ("/srv/state/.hidden", ".hidden"),
        ("/srv/../srv/state/c.pem", "/srv/../srv/state/c.pem"),
        ("/srv/.state/c.pem", "/srv/.state/c.pem"),
        ("/srv/state/../c.pem", "../c.pem"),
    ] {
        assert_eq!(
            unrooted(words, std::path::Path::new(root), "the state root"),
            kept,
            "{words}"
        );
    }
    // A root that is spelled with a `/` at its end, with one twice, or with a `.`, is the same
    // root.
    for spelled in [
        "/srv/state/",
        "/srv//state",
        "//srv/state//",
        "/srv/./state/.",
    ] {
        assert_eq!(
            unrooted(
                "/srv//state/cert.pem and /srv/state",
                std::path::Path::new(spelled),
                "the state root"
            ),
            "cert.pem and the state root",
            "{spelled}"
        );
    }
    assert_eq!(
        unrooted("/srv/x", std::path::Path::new("/"), "the root"),
        "/srv/x"
    );
    // A `..` of the root is a component, so the root `/srv/../state` is not `/srv/state`.
    assert_eq!(
        unrooted(
            "/srv/state/a.pem and /srv/../state/b.pem",
            std::path::Path::new("/srv/../state"),
            "the state root"
        ),
        "/srv/state/a.pem and b.pem"
    );
    // A relative root, as a flag can give it, starts with no `/`, and an absolute path or a
    // longer name that holds it stays.
    for (spelled, words, kept) in [
        (
            "./data",
            "./data/cert.pem, /x/./data/a, ./data",
            "cert.pem, /x/./data/a, the state root",
        ),
        (
            "data",
            "data/cert.pem /data/b metadata/c",
            "cert.pem /data/b metadata/c",
        ),
        ("./data", "././data/./cert.pem", "cert.pem"),
    ] {
        assert_eq!(
            unrooted(words, std::path::Path::new(spelled), "the state root"),
            kept,
            "{spelled}"
        );
    }
}

/// A root that the roots spell with doubled slashes comes out of the stored words of a
/// refusal that names a file under it with doubled slashes too. Break:
/// compare the root as it is spelled.
#[test]
fn a_root_spelled_with_doubled_slashes_comes_out_of_the_stored_words() {
    let dir = tempfile::tempdir().unwrap();
    let doubled = |name: &str| Decided {
        path: PathBuf::from(format!("{}//{name}", dir.path().display())),
        source: Source::Flag,
    };
    let roots = Roots {
        config: doubled("config"),
        state: doubled("state"),
        runtime: doubled("run"),
    };
    crate::prepare(&roots).unwrap();
    let certificate = format!("{}/cert.pem", roots.state.path.display());
    assert!(certificate.contains("//state/cert.pem"), "{certificate}");
    let words = format!("the certificate file {certificate} does not read");
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_preflight(Box::new(move |snapshot: &crate::Snapshot| {
            match snapshot.server.max_retries() == 7 {
                true => Err(crate::MachineRefusal::Certificate(words.clone())),
                false => Ok(()),
            }
        }));
    manager.adopt(100).unwrap();
    manager
        .submit(
            command("doubled", replace("server.toml", "max_retries = 7\n")),
            200,
        )
        .expect_err("the check refuses it");
    let Some(CommandError::AlreadyFailed { problem, .. }) =
        manager.repeat_of(&id("doubled")).unwrap()
    else {
        panic!("a refusal");
    };
    assert_eq!(
        problem,
        "configuration, setting configuration: the certificate file cert.pem does not read"
    );
}

/// The scan of the words grows with their length and no faster, so a refusal that names a path
/// with a long run of `/` does not stall the submission that records it.
/// Break: read the root at each byte before the start of a token is checked.
#[test]
fn the_scan_of_the_words_grows_linearly_with_a_run_of_slashes() {
    let root = std::path::Path::new("/srv/state");
    // A run of `/` that no root follows stays, and a run of `/./` before the root is one step.
    let shapes = [("/", "", ""), ("/./", "srv/state/", "names cert.pem")];
    for (run, then, stored) in shapes {
        let mut before: Option<usize> = None;
        for length in [1_000, 10_000, 100_000] {
            let words = format!("names {}{then}cert.pem", run.repeat(length));
            let (kept, work) = unrooted_counting(&words, root, "the state root");
            assert!(work <= 4 * words.len(), "{length}: {work} steps");
            if let Some(before) = before {
                assert!(work <= 11 * before, "{length}: {work} after {before}");
            }
            before = Some(work);
            match stored.is_empty() {
                true => assert_eq!(kept, words, "{length}"),
                false => assert_eq!(kept, stored, "{length}"),
            }
        }
    }
}

/// A root that the roots spell with a `.` in it comes out of the stored words of a refusal that
/// names a file under it with the same `.`. Break: read a `./` of the words
/// as a component.
#[test]
fn a_root_spelled_with_a_dot_comes_out_of_the_stored_words() {
    let dir = tempfile::tempdir().unwrap();
    let dotted = |name: &str| Decided {
        path: PathBuf::from(format!("{}/./{name}", dir.path().display())),
        source: Source::Flag,
    };
    let roots = Roots {
        config: dotted("config"),
        state: dotted("state"),
        runtime: dotted("run"),
    };
    crate::prepare(&roots).unwrap();
    let certificate = format!("{}/cert.pem", roots.state.path.display());
    assert!(certificate.contains("/./state/cert.pem"), "{certificate}");
    let words = format!("the certificate file {certificate} does not read");
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_preflight(Box::new(move |snapshot: &crate::Snapshot| {
            match snapshot.server.max_retries() == 7 {
                true => Err(crate::MachineRefusal::Certificate(words.clone())),
                false => Ok(()),
            }
        }));
    manager.adopt(100).unwrap();
    manager
        .submit(
            command("dotted", replace("server.toml", "max_retries = 7\n")),
            200,
        )
        .expect_err("the check refuses it");
    let Some(CommandError::AlreadyFailed { problem, .. }) =
        manager.repeat_of(&id("dotted")).unwrap()
    else {
        panic!("a refusal");
    };
    assert_eq!(
        problem,
        "configuration, setting configuration: the certificate file cert.pem does not read"
    );
}

/// A root that the roots spell with a `/` at its end comes out of the stored words of a
/// refusal of a file under it as well. Break: match the root as it is spelled.
#[test]
fn a_root_spelled_with_a_slash_at_its_end_comes_out_of_the_stored_words() {
    let dir = tempfile::tempdir().unwrap();
    let spelled = |name: &str| Decided {
        path: PathBuf::from(format!("{}/", dir.path().join(name).display())),
        source: Source::Flag,
    };
    let roots = Roots {
        config: spelled("config"),
        state: spelled("state"),
        runtime: spelled("run"),
    };
    crate::prepare(&roots).unwrap();
    let certificate = format!("{}cert.pem", roots.state.path.display());
    let words = format!("the certificate file {certificate} does not read");
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_preflight(Box::new(move |snapshot: &crate::Snapshot| {
            match snapshot.server.max_retries() == 7 {
                true => Err(crate::MachineRefusal::Certificate(words.clone())),
                false => Ok(()),
            }
        }));
    manager.adopt(100).unwrap();
    manager
        .submit(
            command("slashed", replace("server.toml", "max_retries = 7\n")),
            200,
        )
        .expect_err("the check refuses it");
    let Some(CommandError::AlreadyFailed { problem, .. }) =
        manager.repeat_of(&id("slashed")).unwrap()
    else {
        panic!("a refusal");
    };
    assert_eq!(
        problem,
        "configuration, setting configuration: the certificate file cert.pem does not read"
    );
    assert!(
        !problem.contains(&dir.path().display().to_string()),
        "{problem}"
    );
}

/// The words that the ledger keeps of a refused change name no root of the server, so a keyed
/// repeat after the data directory moved names no old path. A refusal of the check keeps its
/// own words under the file `configuration`, so the history keeps the reason, and each root
/// that those words name alone becomes its name, while a sibling of a root stays. A refusal of
/// a file names it inside the config root. Breaks: record `error.to_string()`; take out
/// `<root>/` alone.
#[test]
fn the_stored_words_of_a_refusal_name_no_root_after_the_data_moves() {
    let dir = tempfile::tempdir().unwrap();
    let before = dir.path().join("before");
    std::fs::create_dir_all(&before).unwrap();
    let roots = roots_of_path(&before);
    crate::prepare(&roots).unwrap();
    // The words of the check of `front` for certificate settings that name each root
    // itself, and a sibling of a root, as `crates/front/src/certificates.rs` words them.
    let named = [
        roots.config.path.display().to_string(),
        roots.state.path.display().to_string(),
        roots.runtime.path.display().to_string(),
    ];
    let sibling = format!("{}+old/cert.pem and {}@backup", named[1], named[2]);
    let rooted = format!(
        "node.toml: tls_certificate_file names {}, which is not a regular file; \
         tls_private_key_file names {}, which is not a regular file; acme names {}; \
         tls_ca_file names {sibling}",
        named[0], named[1], named[2]
    );
    {
        let words = rooted.clone();
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_preflight(Box::new(move |snapshot: &crate::Snapshot| {
                match snapshot.server.max_retries() {
                    7 => Err(crate::MachineRefusal::Certificate(String::from(
                        "the certificate file /etc/tadoru/cert.pem does not read",
                    ))),
                    8 => Err(crate::MachineRefusal::Certificate(words.clone())),
                    _ => Ok(()),
                }
            }));
        manager.adopt(100).unwrap();
        manager
            .submit(
                command("checked", replace("server.toml", "max_retries = 7\n")),
                200,
            )
            .expect_err("the check refuses it");
        manager
            .submit(
                command("rooted", replace("server.toml", "max_retries = 8\n")),
                250,
            )
            .expect_err("the check refuses it");
        manager
            .submit(
                command(
                    "grouped",
                    replace(
                        crate::clients::FILE,
                        "[[group]]\nname = \"kids\"\nsources = [\"nothing\"]\n",
                    ),
                ),
                300,
            )
            .expect_err("no source is called nothing");
    }
    let after = dir.path().join("after");
    std::fs::rename(&before, &after).unwrap();
    let manager = ConfigManager::open(&roots_of_path(&after)).unwrap();
    let stored = |name: &str| match manager.repeat_of(&id(name)).unwrap() {
        Some(CommandError::AlreadyFailed { problem, .. }) => problem,
        other => panic!("a refusal, and not {other:?}"),
    };
    let checked = stored("checked");
    assert_eq!(
        checked,
        "configuration, setting configuration: the certificate file /etc/tadoru/cert.pem does \
         not read"
    );
    let grouped = stored("grouped");
    assert!(
        grouped.starts_with("clients.toml, setting group.kids.sources:"),
        "{grouped}"
    );
    // Each root that the words name alone becomes its name, and the sibling of a root stays
    // whole.
    let kept = stored("rooted");
    assert_eq!(
        kept,
        format!(
            "configuration, setting configuration: node.toml: tls_certificate_file names the \
             config root, which is not a regular file; tls_private_key_file names the state \
             root, which is not a regular file; acme names the runtime root; tls_ca_file names \
             {sibling}"
        )
    );
    for words in [&checked, &grouped] {
        assert!(!words.contains(&before.display().to_string()), "{words}");
        assert!(
            !words.contains(&dir.path().display().to_string()),
            "{words}"
        );
    }
}

/// A command that writes an `until` more than a week ahead is refused before anything moves.
/// The adopt of a start takes an entry that ended, and an edit of another setting beside it is
/// not refused. A rollback is not refused either, although the entry it restores ended. While
/// the gate does not trust the clock, a new entry is refused.
#[test]
fn the_write_path_holds_a_negative_anchor_to_a_week() {
    use std::time::{Duration, Instant, UNIX_EPOCH};
    use tadoru_core::ClockGate;
    let now: i64 = 1_790_877_600;
    let entry = |suffix: &str, until: &str| {
        format!("[[negative_trust_anchor]]\nsuffix = \"{suffix}\"\nuntil = {until}\n")
    };
    let ended = entry("old.example", "2026-09-30T18:00:00Z");
    let fresh = entry("x.example", "2026-10-01T19:00:00Z");
    let far = entry("x.example", "2026-10-09T18:00:00Z");

    let (_dir, manager) = manager();
    let trusted = ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::ZERO);
    let manager = manager.with_clock(Arc::new(trusted));
    std::fs::write(manager.roots.config.path.join("server.toml"), &ended).unwrap();
    assert!(manager.adopt(now).unwrap().is_some(), "a start takes it");
    let other = format!("max_retries = 7\n{ended}");
    manager
        .submit(command("c1", replace("server.toml", &other)), now)
        .expect("an entry that ended and did not change refuses nothing");

    let running = manager.generations.current().unwrap();
    let error = manager
        .submit(
            command("c2", replace("server.toml", &format!("{ended}{far}"))),
            now,
        )
        .expect_err("more than a week ahead");
    assert!(error.to_string().contains("at most 7 days"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), running, "it moved");

    let with = manager
        .submit(
            command("c3", replace("server.toml", &format!("{ended}{fresh}"))),
            now,
        )
        .expect("an hour ahead");
    manager
        .submit(command("c4", replace("server.toml", &ended)), now)
        .unwrap();
    let rollback = Payload::Rollback { to: with.revision };
    manager
        .submit(command("c5", rollback), now + 7_200)
        .expect("a rollback restores an entry that ended");

    let (_other, manager) = self::manager();
    let untrusted = ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::from_secs(3_600));
    let manager = manager.with_clock(Arc::new(untrusted));
    let error = manager
        .submit(command("c1", replace("server.toml", &fresh)), now)
        .expect_err("an untrusted clock");
    assert!(error.to_string().contains("is unconfirmed"), "{error}");
}

/// The preflight sees the revision it is being asked to bind for.
///
/// The reconciler that binds has to match sockets to the revision it will
/// serve, so a preflight without the number could bind for one generation
/// and serve under another.
#[test]
fn the_preflight_sees_the_snapshot_it_will_serve() {
    let (_dir, manager) = manager();
    let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&seen);
    let manager = manager.with_preflight(Box::new(move |snapshot: &crate::Snapshot| {
        if let Ok(mut seen) = recorder.lock() {
            seen.push(snapshot.revision);
        }
        Ok(())
    }));

    manager
        .submit(command("c1", replace("server.toml", "# one\n")), 100)
        .unwrap();
    manager
        .submit(command("c2", replace("server.toml", "# two\n")), 200)
        .unwrap();

    assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
}

/// A setting changed through `Set` keeps the comments and the layout around
/// it, which is the whole reason the write path has `Set` and not only
/// `ReplaceFile`.
#[test]
fn setting_one_value_keeps_the_rest_of_the_file() {
    let (_dir, manager) = manager();
    let written = "# what this file is for\n\n# max_retries = 2\nlatency_alpha = 20\n";
    manager
        .submit(command("c1", replace("server.toml", written)), 100)
        .unwrap();

    manager
        .submit(
            command(
                "c2",
                Payload::Set {
                    path: PathBuf::from("server.toml"),
                    setting: "latency_alpha".into(),
                    value: "35".into(),
                },
            ),
            200,
        )
        .unwrap();

    let after = running(&manager, "server.toml");
    assert!(after.contains("# what this file is for"), "{after}");
    assert!(after.contains("# max_retries = 2"), "{after}");
    assert!(after.contains("latency_alpha = 35"), "{after}");
    assert!(!after.contains("latency_alpha = 20"), "{after}");
}

/// A setting that is not in the file yet is added, which is what "set it"
/// means for a file whose defaults are all commented out.
#[test]
fn setting_a_value_that_is_not_there_adds_it() {
    let (_dir, manager) = manager();
    manager
        .submit(
            command(
                "c1",
                Payload::Set {
                    path: PathBuf::from("server.toml"),
                    setting: "max_retries".into(),
                    value: "4".into(),
                },
            ),
            100,
        )
        .unwrap();

    assert!(running(&manager, "server.toml").contains("max_retries = 4"));
}

/// A value that is not TOML, and a value the file refuses, are both refused
/// before anything is written.
#[test]
fn a_value_the_file_cannot_hold_is_refused() {
    let (_dir, manager) = manager();
    let set = |name: &str, setting: &str, value: &str| {
        manager.submit(
            command(
                name,
                Payload::Set {
                    path: PathBuf::from("server.toml"),
                    setting: setting.into(),
                    value: value.into(),
                },
            ),
            100,
        )
    };

    let error = set("c1", "max_retries", "not a value").expect_err("that is not TOML");
    assert!(error.to_string().contains("max_retries"), "{error}");

    let error = set("c2", "max_retries", "900").expect_err("900 is outside the range");
    assert!(error.to_string().contains("max_retries"), "{error}");
    assert_eq!(
        manager.generations.current().unwrap(),
        None,
        "a refused setting became a revision"
    );
}

/// What is in the running generation, as text.
/// `tadoru config show` reads `forwarder_timeout_ms` and `forwarder_retries` as the value a
/// forwarder takes, in text and in JSON, through each step of their life: absent, after a
/// change of the setting they fall back to, set, and taken out with the `null` of a PATCH.
/// Review found `show` calling them no such setting where the file names none.
/// Breaks: drop the case of each key in `setting_value_of`, and the first read is refused.
#[test]
fn show_reads_the_wait_and_the_retries_of_a_forwarder_through_their_life() {
    let (_dir, manager) = manager();
    let shown = |manager: &ConfigManager| {
        let text = running(manager, "server.toml");
        ["forwarder_timeout_ms", "forwarder_retries"].map(|key| {
            let printed = crate::setting_of("server.toml", &text, key).unwrap();
            let value = crate::setting_value_of("server.toml", &text, key).unwrap();
            let json = serde_json::to_string(&value).unwrap();
            assert_eq!(printed, json, "{key}: the two readers differ");
            printed
        })
    };
    let set = |name: &str, setting: &str, value: &str| {
        command(
            name,
            Payload::Set {
                path: PathBuf::from("server.toml"),
                setting: setting.into(),
                value: value.into(),
            },
        )
    };
    manager
        .submit(command("c1", replace("server.toml", "# mine\n")), 100)
        .unwrap();
    assert_eq!(shown(&manager), ["2000", "2"]);
    manager
        .submit(set("c2", "upstream_timeout_ms", "1500"), 200)
        .unwrap();
    manager.submit(set("c3", "max_retries", "4"), 300).unwrap();
    assert_eq!(shown(&manager), ["1500", "4"]);
    manager
        .submit(set("c4", "forwarder_timeout_ms", "700"), 400)
        .unwrap();
    manager
        .submit(set("c5", "forwarder_retries", "0"), 500)
        .unwrap();
    assert_eq!(shown(&manager), ["700", "0"]);
    for (name, setting) in [("c6", "forwarder_timeout_ms"), ("c7", "forwarder_retries")] {
        let unset = Payload::Unset {
            path: PathBuf::from("server.toml"),
            setting: setting.into(),
        };
        manager.submit(command(name, unset), 600).unwrap();
    }
    let text = running(&manager, "server.toml");
    assert!(!text.contains("forwarder_"), "{text}");
    assert_eq!(shown(&manager), ["1500", "4"]);
}

/// A PATCH of `resolution_deadline_ms` alone is refused where a `forwarder_timeout_ms` that the
/// file holds would outlive it, and the refusal names `forwarder_timeout_ms`. The revision does
/// not move. Its control: the same change passes once the wait fits.
#[test]
fn a_shorter_deadline_alone_is_refused_for_the_wait_of_a_forwarder() {
    let (_dir, manager) = manager();
    let written = "upstream_timeout_ms = 500\nforwarder_timeout_ms = 2000\n";
    manager
        .submit(command("c1", replace("server.toml", written)), 100)
        .unwrap();
    let deadline = |name: &str| {
        command(
            name,
            Payload::Set {
                path: PathBuf::from("server.toml"),
                setting: "resolution_deadline_ms".into(),
                value: "1000".into(),
            },
        )
    };
    match manager.submit(deadline("c2"), 200) {
        Err(CommandError::Invalid(error)) => {
            assert_eq!(
                error.setting.as_deref(),
                Some("forwarder_timeout_ms"),
                "{error}"
            );
            let text = error.to_string();
            assert!(text.contains("resolution_deadline_ms"), "{text}");
            assert!(text.contains("1000"), "{text}");
        }
        other => panic!("not a refusal of forwarder_timeout_ms: {other:?}"),
    }
    assert_eq!(manager.generations.current().unwrap(), Some(1));
    let fits = Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "forwarder_timeout_ms".into(),
        value: "800".into(),
    };
    manager.submit(command("c3", fits), 300).unwrap();
    manager.submit(deadline("c4"), 400).unwrap();
    let text = running(&manager, "server.toml");
    assert!(text.contains("resolution_deadline_ms = 1000"), "{text}");
}

pub(super) fn running(manager: &ConfigManager, path: &str) -> String {
    let revision = manager.generations.current().unwrap().expect("a revision");
    let file = manager.generations.directory(revision).join(path);
    std::fs::read_to_string(file).unwrap()
}

#[test]
fn a_command_becomes_a_revision() {
    let (_dir, manager) = manager();
    let applied = manager
        .submit(command("c1", replace("server.toml", "# mine\n")), 100)
        .unwrap();

    assert_eq!(applied.revision, 1);
    assert_eq!(manager.generations.current().unwrap(), Some(1));
    assert_eq!(running(&manager, "server.toml"), "# mine\n");
    // And the file it did not touch is still there, because a generation
    // is the whole file set.
    assert!(running(&manager, "node.toml").contains("listen"));
}

#[test]
fn commands_apply_in_order_and_the_log_shows_it() {
    let (_dir, manager) = manager();
    for n in 1..=3 {
        manager
            .submit(
                command(
                    &format!("c{n}"),
                    replace("server.toml", &format!("# {n}\n")),
                ),
                100 + n,
            )
            .unwrap();
    }

    assert_eq!(manager.generations.current().unwrap(), Some(3));
    assert_eq!(running(&manager, "server.toml"), "# 3\n");

    let audit = manager.control.audit(UnixSeconds::new(0), 100).unwrap();
    let revisions: Vec<u64> = audit
        .iter()
        .filter_map(|row| row.revision.map(Revision::value))
        .collect();
    assert_eq!(revisions, vec![3, 2, 1], "the log is not newest first");
    assert!(audit.iter().all(|row| row.state == CommandState::Activated));
}

/// A start checks the generation the pointer names against what was recorded for
/// it, and a mismatch is a refusal rather than a fallback. Serving an ancestor
/// instead left the pointer naming one revision and the server running another, so
/// "what is current" had two answers. Found by review, twice: the check was missing
/// first, and the fallback was wrong second.
#[test]
fn a_damaged_running_generation_stops_the_start() {
    let (_dir, manager) = manager();
    for n in 1..=2 {
        manager
            .submit(
                command(
                    &format!("c{n}"),
                    replace("server.toml", &format!("# {n}\n")),
                ),
                100 + n,
            )
            .unwrap();
    }
    assert_eq!(manager.verified_current().unwrap(), Some(2));

    // One byte of the running generation, changed behind the server's back.
    let damaged = manager.generations.directory(2).join("server.toml");
    std::fs::write(&damaged, "# not what was recorded\n").unwrap();

    let refused = manager
        .verified_current()
        .expect_err("it served damage as configuration");
    assert!(
        refused
            .to_string()
            .contains("does not match what was recorded"),
        "{refused}"
    );
    assert!(refused.to_string().contains("Roll back"), "{refused}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(2),
        "the check moved the pointer"
    );
}

/// A file added to the running generation stops the start as well. Checking every
/// recorded file says nothing about what else is in the directory, and the loader
/// reads the whole directory, so an unrecorded file could become configuration that
/// no command adopted. Found by review.
#[test]
fn a_file_nobody_recorded_stops_the_start() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# mine\n")), 100)
        .unwrap();
    std::fs::write(
        manager.generations.directory(1).join("blocking.toml"),
        "# a file no command applied\n",
    )
    .unwrap();

    let refused = manager
        .verified_current()
        .expect_err("it served a file nobody recorded");
    assert!(refused.to_string().contains("blocking.toml"), "{refused}");
}

/// A record has to be about the revision it is filed under. Two revisions holding
/// the same content make revision 1's record verify against revision 2's directory,
/// so without the check a start would verify one generation and serve another.
/// Found by review.
#[cfg(debug_assertions)]
#[test]
fn a_record_about_another_revision_says_nothing_about_this_one() {
    let (_dir, manager) = manager();
    // Two revisions with one content, which takes three commands now: the same
    // content twice in a row is not a change and makes no second revision.
    for (n, text) in [(1, "# same\n"), (2, "# other\n"), (3, "# same\n")] {
        manager
            .submit(
                command(&format!("c{n}"), replace("server.toml", text)),
                100 + n,
            )
            .unwrap();
    }
    let first = manager
        .control
        .by_revision(Revision::new(1))
        .unwrap()
        .expect("revision 1 is in the log")
        .generation
        .expect("it recorded what it staged");

    // Revision 3's row, carrying revision 1's manifest. The two hold the same
    // content, so the manifest matches the directory and only the revision it is
    // filed under says otherwise.
    manager.control.stage_again_for_tests(&id("c3"), &first);

    let refused = manager
        .verified_current()
        .expect_err("it verified another revision's manifest");
    assert!(
        refused.to_string().contains("no record of revision 3"),
        "{refused}"
    );
}

/// A command is refused while the running generation does not match its record.
/// Copying damage forward and giving it a fresh manifest is how corruption becomes
/// history. Found by review.
#[test]
fn a_command_is_refused_on_top_of_a_damaged_generation() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# mine\n")), 100)
        .unwrap();
    std::fs::write(
        manager.generations.directory(1).join("server.toml"),
        "# not what was recorded\n",
    )
    .unwrap();

    let refused = manager
        .submit(command("c2", replace("server.toml", "# next\n")), 200)
        .expect_err("the base does not verify");
    assert!(
        refused
            .to_string()
            .contains("does not match what was recorded"),
        "{refused}"
    );
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(1),
        "the refused command left a revision behind"
    );
}

/// A rollback is the way out of that state, so it is not refused with it. Its
/// content comes from a generation that verifies, not from the damaged one.
#[test]
fn a_rollback_is_the_way_off_a_damaged_generation() {
    let (_dir, manager) = manager();
    for (id, text) in [("c1", "# the first\n"), ("c2", "# the second\n")] {
        manager
            .submit(command(id, replace("server.toml", text)), 100)
            .unwrap();
    }
    std::fs::write(
        manager.generations.directory(2).join("server.toml"),
        "# not what was recorded\n",
    )
    .unwrap();

    let applied = manager
        .submit(command("c3", Payload::Rollback { to: 1 }), 300)
        .expect("a rollback reads revision 1, which verifies");
    assert_eq!(applied.revision, 3);
    assert_eq!(running(&manager, "server.toml"), "# the first\n");
    assert_eq!(
        manager.verified_current().unwrap(),
        Some(3),
        "the rollback left a head that does not verify"
    );
}

/// A rollback works when the running generation's directory is gone, not only when
/// its files disagree with the record. It is the recovery path, so it must not read
/// what it recovers from. Found by review.
#[test]
fn a_rollback_works_with_the_running_directory_gone() {
    let (_dir, manager) = manager();
    for (id, text) in [("c1", "# the first\n"), ("c2", "# the second\n")] {
        manager
            .submit(command(id, replace("server.toml", text)), 100)
            .unwrap();
    }
    std::fs::remove_dir_all(manager.generations.directory(2)).unwrap();

    let applied = manager
        .submit(command("c3", Payload::Rollback { to: 1 }), 300)
        .expect("a rollback reads revision 1 and its own record");
    assert_eq!(applied.revision, 3);
    assert_eq!(running(&manager, "server.toml"), "# the first\n");
    assert_eq!(manager.verified_current().unwrap(), Some(3));
}

/// The problem of a refused rollback, where it is the refusal of a target.
fn refused_target(error: CommandError) -> ConfigError {
    match error {
        CommandError::Invalid(invalid) => invalid,
        other => panic!("not the refusal of a target: {other:?}"),
    }
}

/// A command that fails after its stage, with a pointer that cannot be written, leaves a row
/// that says `failed` beside a record and a directory. A rollback to it is refused, and nothing
/// moves. Control: an applied revision of the same content rolls
/// back, and so does the same row once it says `received`, so the state alone decides.
#[test]
fn a_rollback_to_a_revision_that_failed_is_refused() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();
    let store = manager
        .generations
        .directory(1)
        .parent()
        .unwrap()
        .to_owned();
    drop(manager);
    // The preflight runs before the stage. Armed, it puts a directory where the pointer is,
    // so the stage goes through and the write of the pointer fails.
    let armed = Arc::new(AtomicBool::new(false));
    let arm = Arc::clone(&armed);
    let pointer = store.join("current");
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_preflight(Box::new(move |_snapshot: &crate::Snapshot| {
            if arm.swap(false, Ordering::SeqCst) {
                std::fs::remove_file(&pointer).unwrap();
                std::fs::create_dir_all(pointer.join("in-the-way")).unwrap();
            }
            Ok(())
        }));
    armed.store(true, Ordering::SeqCst);
    manager
        .submit(command("c2", replace("server.toml", "# second\n")), 200)
        .expect_err("the pointer cannot be written");
    std::fs::remove_dir_all(store.join("current")).unwrap();
    std::fs::write(store.join("current"), "1\n").unwrap();
    let row = manager
        .control
        .by_revision(Revision::new(2))
        .unwrap()
        .unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(row.generation.is_some(), "the stage recorded it");
    assert!(
        manager.generations.directory(2).is_dir(),
        "the stage kept it"
    );

    let error = manager
        .submit(command("back", Payload::Rollback { to: 2 }), 300)
        .expect_err("revision 2 failed");
    let refused = refused_target(error);
    assert_eq!(
        refused.problem,
        "revision 2 failed, so a rollback cannot reach it"
    );
    assert_eq!(
        refused.file,
        Path::new("generations/2"),
        "relative to the state root"
    );
    assert_eq!(refused.setting.as_deref(), Some("payload"));
    assert_eq!(manager.generations.current().unwrap(), Some(1));
    assert_eq!(running(&manager, "server.toml"), "# first\n");

    // Control: the same content, applied, rolls back.
    let applied = manager
        .submit(command("c4", replace("server.toml", "# second\n")), 400)
        .unwrap();
    manager
        .submit(command("c5", replace("server.toml", "# third\n")), 500)
        .unwrap();
    manager
        .submit(
            command(
                "back-4",
                Payload::Rollback {
                    to: applied.revision,
                },
            ),
            600,
        )
        .expect("an applied revision rolls back");
    assert_eq!(running(&manager, "server.toml"), "# second\n");

    // Control: the row of revision 2 at `received`, with its record, rolls back.
    manager
        .control
        .set_state(
            &id("c2"),
            CommandState::Received,
            None,
            UnixSeconds::new(700),
        )
        .unwrap();
    manager
        .submit(command("c8", replace("server.toml", "# fourth\n")), 700)
        .unwrap();
    manager
        .submit(command("back-2", Payload::Rollback { to: 2 }), 800)
        .expect("a row that does not say failed is read as before");
    assert_eq!(running(&manager, "server.toml"), "# second\n");
}

/// A change refused before its stage has a row and no record. A rollback to it says that it
/// failed, not that the log holds no such revision: its row is there.
#[test]
fn a_rollback_to_a_change_refused_before_its_stage_says_it_failed() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();
    manager
        .submit(command("c2", replace("nothing.toml", "x")), 200)
        .expect_err("there is no such file");
    let row = manager
        .control
        .by_revision(Revision::new(2))
        .unwrap()
        .unwrap();
    assert_eq!((row.state, row.generation), (CommandState::Failed, None));
    let error = manager
        .submit(command("back", Payload::Rollback { to: 2 }), 300)
        .expect_err("revision 2 failed");
    assert_eq!(
        refused_target(error).problem,
        "revision 2 failed, so a rollback cannot reach it"
    );
    // Control: a revision with no row at all keeps its own words.
    let error = manager
        .submit(command("back-9", Payload::Rollback { to: 9 }), 400)
        .expect_err("there is no revision 9");
    assert!(
        refused_target(error)
            .problem
            .contains("no revision 9 in the command log"),
        "control"
    );
}

/// A change that took a number, staged, and was refused.
///
/// A number is allocated before a change is staged, so a refusal past the staging
/// step leaves a numbered directory nothing ran. That is what used to crowd the
/// ancestors a rollback needs out of the store.
fn refused_stage(manager: &ConfigManager, name: &str) -> u64 {
    let refused = id(name);
    let files = manager.files_in(&manager.roots.config.path).unwrap();
    let state::Outcome::Recorded(revision) = manager
        .control
        .record(&refused, &api(), "refused", UnixSeconds::new(100))
        .unwrap()
    else {
        panic!("a fresh identifier is recorded");
    };
    // The parent a refused command records is whatever is running, which is not
    // the number below its own when the change before it was refused as well.
    let parent = manager.generations.current().unwrap();
    manager
        .generations
        .stage(revision.value(), parent, &files, Vec::new())
        .unwrap();
    manager
        .control
        .set_state(
            &refused,
            CommandState::Failed,
            Some("refused"),
            UnixSeconds::new(100),
        )
        .unwrap();
    revision.value()
}

/// Three changes that were applied, and `refusals` that were not.
fn ran_and_refused(refusals: usize) -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    for n in 1..=3 {
        manager
            .submit(
                command(
                    &format!("c{n}"),
                    replace("server.toml", &format!("# {n}\n")),
                ),
                100 + n,
            )
            .unwrap();
    }
    for n in 1..=refusals {
        refused_stage(&manager, &format!("r{n}"));
    }
    (dir, manager)
}

/// Pruning keeps the revisions the server ran, not the newest numbers.
///
/// Pruning by number alone counted the numbers the refused changes took, so twelve
/// of them deleted every generation a rollback could name while the audit row for
/// each one stayed. The parent chain is what tells a number that ran from a number
/// that was allocated. Found by review.
#[test]
fn pruning_keeps_the_generations_the_server_ran() {
    let (_dir, manager) = ran_and_refused(12);

    // The fourth change that is applied, which is what prunes.
    let applied = manager
        .submit(command("c4", replace("server.toml", "# 4\n")), 200)
        .unwrap();
    assert_eq!(
        applied.revision, 16,
        "the refusals took the numbers between"
    );

    for revision in [1, 2, 3, 16] {
        assert!(
            manager.generations.directory(revision).is_dir(),
            "pruning deleted revision {revision}, which the server ran"
        );
    }
    assert!(
        !manager.generations.directory(4).is_dir(),
        "nothing was pruned, so the count is not bounding the directory"
    );

    // Which is the point of keeping them: revision 1 can still be rolled back to.
    manager
        .submit(command("c5", Payload::Rollback { to: 1 }), 300)
        .expect("revision 1 is still on disk and still verifies");
    assert_eq!(running(&manager, "server.toml"), "# 1\n");
}

/// The chain is capped at `KEEP`, so the store stays bounded.
///
/// An uncapped chain reaches the first revision, and keeping all of it is the
/// growth pruning exists to stop. The count keeps the newest ten and the chain
/// keeps ten ancestors, and the two overlap by all but one.
#[test]
fn pruning_bounds_the_store_at_eleven_generations() {
    let (_dir, manager) = manager();
    for n in 1..=25 {
        manager
            .submit(
                command(
                    &format!("c{n}"),
                    replace("server.toml", &format!("# {n}\n")),
                ),
                100 + n,
            )
            .unwrap();
    }

    assert_eq!(
        manager.generations.revisions(),
        (15..=25).collect::<Vec<u64>>(),
        "the store is not the active revision plus ten ancestors"
    );
}

/// A chain that cannot be walked stops pruning rather than pruning on the part of
/// it that could be read.
///
/// A partial chain says nothing about what is below where it stopped, so pruning on
/// it deletes the reach the walk exists to keep. Growth while a record is unusable
/// is kilobytes, and the log says what happened. Found by review.
///
/// Both ways a record stops the walk, because the code paths differ: one record
/// names a parent that is not a smaller number, and one says nothing about the
/// revision it is filed under.
#[cfg(debug_assertions)]
#[test]
fn a_broken_parent_chain_stops_pruning() {
    // A parent is allocated before its child, so only a record this server did not
    // write says a revision is its own parent. A record naming another revision says
    // nothing about this one, which `recorded_generation` already refuses.
    for break_it in [
        |generation: &mut ConfigGeneration| generation.parent_revision = Some(2),
        |generation: &mut ConfigGeneration| generation.revision = 9,
    ] {
        let (_dir, manager) = ran_and_refused(12);
        let mut broken = manager
            .recorded_generation(2)
            .unwrap()
            .expect("revision 2 is recorded");
        break_it(&mut broken);
        manager
            .control
            .stage_again_for_tests(&id("c2"), &broken.to_bytes().unwrap());

        manager
            .submit(command("c4", replace("server.toml", "# 4\n")), 200)
            .unwrap();

        assert!(
            manager.generations.directory(4).is_dir(),
            "it pruned on a chain it could not walk to the end"
        );
        assert_eq!(
            manager.generations.revisions().len(),
            16,
            "something was deleted while the reach of a rollback was unknown"
        );
    }
}

/// A rollback past the content that is kept is refused, and names what is missing.
///
/// `manual/server/cli.md` says a rollback reaches the last ten revisions the server ran, so
/// the answer beyond that has to be one a person can read. The audit row stays, so
/// the log offers a revision whose files are gone.
#[test]
fn a_rollback_to_content_that_is_gone_names_the_directory() {
    let (_dir, manager) = manager();
    for n in 1..=2 {
        manager
            .submit(
                command(
                    &format!("c{n}"),
                    replace("server.toml", &format!("# {n}\n")),
                ),
                100 + n,
            )
            .unwrap();
    }
    let gone = manager.generations.directory(1);
    std::fs::remove_dir_all(&gone).unwrap();

    let error = manager
        .submit(command("c3", Payload::Rollback { to: 1 }), 300)
        .expect_err("revision 1's content is gone");
    let text = error.to_string();
    assert!(text.contains(&gone.display().to_string()), "{text}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(2),
        "the refusal moved the pointer"
    );
}

/// The identifier is what makes a retry safe.
#[test]
fn a_repeated_identifier_applies_once() {
    let (_dir, manager) = manager();
    let first = manager
        .submit(command("c1", replace("server.toml", "# once\n")), 100)
        .unwrap();

    let again = manager
        .submit(command("c1", replace("server.toml", "# twice\n")), 200)
        .expect_err("the same identifier");
    match again {
        CommandError::AlreadyApplied(applied) => assert_eq!(applied, first),
        other => panic!("it applied again: {other}"),
    }

    assert_eq!(manager.generations.current().unwrap(), Some(1));
    assert_eq!(running(&manager, "server.toml"), "# once\n");
}

/// A command written against a configuration that has moved on is refused,
/// and the refusal says which revision is current.
#[test]
fn a_stale_revision_is_refused_and_names_the_current_one() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();

    let mut stale = command("c2", replace("server.toml", "# stale\n"));
    stale.revision = Some(against(&manager, 99));
    let error = manager.submit(stale, 200).expect_err("99 is not current");
    let text = error.to_string();
    assert!(text.contains("99"), "{text}");
    assert!(text.contains('1'), "{text}");

    assert_eq!(running(&manager, "server.toml"), "# first\n");
    assert_eq!(manager.generations.current().unwrap(), Some(1));
}

/// What a read of `revision` of `manager` names, as the entity tag of the read gives it: the
/// revision and its record, or a record of zeros where the revision has none.
pub(crate) fn against(manager: &ConfigManager, revision: u64) -> Against {
    let identity = manager
        .recorded_identity(revision)
        .unwrap()
        .unwrap_or([0; 32]);
    Against {
        tags: vec![RecordTag::of(revision, &identity)],
        said: format!("revision {revision}"),
    }
}

/// The record is checked under the lock with the revision. The tag of the running revision with
/// another record is stale, as from before a restore, and so is a set of tags that names no
/// record. Each refusal is recorded under its key, and a repeat of a key that applied gets its
/// first answer, whatever it sends now.
#[test]
fn a_tag_of_another_record_is_stale_under_the_lock() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();
    let mut other = against(&manager, 1);
    other.tags[0].record[0] ^= 1;
    let none = Against {
        tags: Vec::new(),
        said: String::from("\"1\", a revision and no record"),
    };
    for (name, sent) in [("c2", other.clone()), ("c3", none)] {
        let mut stale = command(name, replace("server.toml", "# stale\n"));
        stale.revision = Some(sent);
        let error = manager.submit(stale, 200).expect_err("another record");
        assert!(matches!(error, CommandError::Stale { .. }), "{error}");
        let row = manager.control.get(&id(name)).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{name}");
    }
    assert_eq!(running(&manager, "server.toml"), "# first\n");

    let refused = manager
        .refuse_on(None, None, Some(&other), "no zone x", 1, 300)
        .expect_err("another record");
    assert!(matches!(refused, CommandError::Stale { .. }), "{refused}");
    let keyed = command("c4", replace("server.toml", "# keyed\n"));
    let refused = manager
        .refuse_on(Some(&keyed), None, Some(&other), "no zone x", 1, 310)
        .expect_err("another record, with a key");
    assert!(matches!(refused, CommandError::Stale { .. }), "{refused}");
    assert_eq!(
        manager.control.get(&id("c4")).unwrap().unwrap().state,
        CommandState::Failed
    );

    // A key that applied gets its first answer, whatever tag its repeat sends.
    let mut right = command("c5", replace("server.toml", "# right\n"));
    right.revision = Some(against(&manager, 1));
    let applied = manager.submit(right.clone(), 400).unwrap();
    right.revision = Some(other);
    let again = manager.submit(right, 410).expect_err("a repeat");
    assert!(
        matches!(&again, CommandError::AlreadyApplied(first) if *first == applied),
        "{again}"
    );
}

/// A record of the running revision that does not read is a failure of the store, not a stale
/// tag: the tag cannot be checked.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_does_not_read_is_no_stale_tag() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();
    let sent = against(&manager, 1);
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET generation = ?1 WHERE revision = 1",
            [b"not a generation".to_vec()],
        )
        .unwrap();
    let mut change = command("c2", replace("server.toml", "# second\n"));
    change.revision = Some(sent.clone());
    let error = manager
        .submit(change, 200)
        .expect_err("a record that does not read");
    assert!(!matches!(error, CommandError::Stale { .. }), "{error}");
    let error = manager
        .refuse_on(None, None, Some(&sent), "no zone x", 1, 300)
        .expect_err("a record that does not read");
    assert!(matches!(error, CommandError::Storage(_)), "{error}");
}

/// A running revision whose row is gone, whose row holds no generation, or whose record names
/// another revision cannot check a tag: each is a failure of the store, and not a stale tag.
#[cfg(debug_assertions)]
#[test]
fn a_running_revision_with_no_record_is_no_stale_tag() {
    let cases = [
        "DELETE FROM commands WHERE revision = 1",
        "UPDATE commands SET generation = NULL WHERE revision = 1",
        "",
    ];
    for case in cases {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let sent = against(&manager, 1);
        if case.is_empty() {
            // A record that names another revision.
            let mut record = manager.recorded_generation(1).unwrap().unwrap();
            record.revision = 7;
            manager
                .control
                .stage_again_for_tests(&id("c1"), &record.to_bytes().unwrap());
        } else {
            manager.control.lock_for_tests().execute(case, []).unwrap();
        }
        let error = manager
            .refuse_on(None, None, Some(&sent), "no zone x", 1, 300)
            .expect_err("a record that does not name the running revision");
        assert!(
            matches!(error, CommandError::Storage(_)),
            "{case:?}: {error}"
        );
    }
}

/// A row tags its revision only where it is staged or activated: a change refused after its
/// stage holds a record that never ran.
#[test]
fn a_refused_row_has_no_tag() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();
    let row = manager
        .control
        .by_revision(Revision::new(1))
        .unwrap()
        .unwrap();
    assert!(record_tag_of(&row).is_some());
    manager
        .control
        .set_state(
            &id("c1"),
            CommandState::Failed,
            Some("after its stage"),
            UnixSeconds::new(110),
        )
        .unwrap();
    let row = manager
        .control
        .by_revision(Revision::new(1))
        .unwrap()
        .unwrap();
    assert!(row.generation.is_some());
    assert_eq!(record_tag_of(&row), None);
}

/// Saying nothing means "whatever is current", which is a choice rather
/// than an accident.
#[test]
fn no_revision_means_whatever_is_current() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();

    // No revision, against a current one that has moved on.
    let mut second = command("c2", replace("server.toml", "# second\n"));
    second.revision = None;
    manager.submit(second, 200).unwrap();
    assert_eq!(running(&manager, "server.toml"), "# second\n");

    // And naming the revision that is current is accepted too, which is
    // what tells this apart from the check being absent. The first version
    // only did this half, so it passed without the check at all.
    // Found by review.
    let mut third = command("c3", replace("server.toml", "# third\n"));
    third.revision = Some(against(&manager, 2));
    manager.submit(third, 300).unwrap();
    assert_eq!(running(&manager, "server.toml"), "# third\n");
}

/// A refusal is in the log with its reason. A log holding only what worked
/// cannot answer "why did my change not happen".
#[test]
fn a_refusal_is_recorded_with_its_reason() {
    let (_dir, manager) = manager();
    let error = manager
        .submit(command("c1", replace("nothing.toml", "x")), 100)
        .expect_err("there is no such file");

    let row = manager.control.get(&id("c1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(
        row.problem.unwrap().contains("nothing.toml"),
        "the reason does not name the file"
    );
    assert!(error.to_string().contains("cannot be replaced"), "{error}");
    // Nothing was activated, so the revision number is spent and skipped.
    assert_eq!(manager.generations.current().unwrap(), None);
}

/// A hand edit and an API edit are the same shape, differing in origin.
#[test]
fn a_hand_edit_and_an_api_edit_differ_only_in_origin() {
    let (_dir, manager) = manager();
    let mut by_hand = command("by-hand", replace("server.toml", "# typed\n"));
    by_hand.origin = ChangeOrigin::Filesystem;
    manager.submit(by_hand, 100).unwrap();
    manager
        .submit(command("by-api", replace("server.toml", "# posted\n")), 101)
        .unwrap();

    let hand = manager.control.get(&id("by-hand")).unwrap().unwrap();
    let posted = manager.control.get(&id("by-api")).unwrap().unwrap();
    assert_eq!(hand.origin, ChangeOrigin::Filesystem);
    assert_eq!(posted.origin, api());
    assert_eq!(hand.summary, posted.summary);
    assert_eq!(hand.state, posted.state);
}

#[test]
fn creating_and_deleting_a_file_each_make_one_revision() {
    let (_dir, manager) = manager();

    manager
        .submit(
            command(
                "add",
                Payload::CreateFile {
                    path: PathBuf::from("notes/example.md"),
                    content: "# a note\n".into(),
                },
            ),
            100,
        )
        .unwrap();
    assert_eq!(running(&manager, "notes/example.md"), "# a note\n");

    let applied = manager
        .submit(
            command(
                "remove",
                Payload::DeleteFile {
                    path: PathBuf::from("notes/example.md"),
                },
            ),
            200,
        )
        .unwrap();

    let directory = manager.generations.directory(applied.revision);
    assert!(!directory.join("notes/example.md").exists());
    // The deletion is recorded, because an absent file is otherwise the
    // same as one that failed to copy.
    let staged = manager.control.get(&id("remove")).unwrap().unwrap();
    let generation = ConfigGeneration::from_bytes(&staged.generation.unwrap()).unwrap();
    assert_eq!(
        generation.deletions,
        vec![PathBuf::from("notes/example.md")]
    );
}

/// A batch is all or nothing: a zone.toml and a records.zone appear
/// together or not at all.
///
/// A zone is the one change that has to be a batch. Either file alone is refused,
/// because the records are read against the name the other one declares.
#[test]
fn a_batch_is_one_revision() {
    let (_dir, manager) = manager();
    manager
        .submit(
            command(
                "add-zone",
                Payload::Batch(vec![
                    Payload::CreateFile {
                        path: PathBuf::from("zones/example-test/zone.toml"),
                        content: ZONE_META.into(),
                    },
                    Payload::CreateFile {
                        path: PathBuf::from("zones/example-test/records.zone"),
                        content: ZONE_RECORDS.into(),
                    },
                ]),
            ),
            100,
        )
        .unwrap();

    assert_eq!(manager.generations.current().unwrap(), Some(1));
    assert!(!running(&manager, "zones/example-test/zone.toml").is_empty());
    assert!(!running(&manager, "zones/example-test/records.zone").is_empty());
}

/// A generation marks the journal of a zone that was made and written since the parent, onto
/// the parent's records, as an update does between generations, and an edit of `zone.toml`
/// that keeps the apex keeps that rule. A rollback lists a zone whose journal holds history as
/// unmarked, and so do the generations after it, but it marks an empty journal of a zone that
/// the parent holds. A journal with history is unmarked too under records that changed, an
/// included file that changed, an apex that changed (also where the config root already holds
/// the new apex), files a restore puts back, and a zone made again over a kept journal. A
/// rollback over a running record that cannot be read lists even an empty journal.
#[cfg(debug_assertions)]
#[test]
fn a_generation_records_the_marks_of_each_journal() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    use zone::journal::{Header, Kind, Transaction};
    use zone_store::journal::{Journal, new_id};
    let zone_files = || {
        Payload::Batch(vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/example-test/zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: PathBuf::from("zones/example-test/records.zone"),
                content: format!("{ZONE_RECORDS}$INCLUDE extra.zone\n"),
            },
            Payload::CreateFile {
                path: PathBuf::from("zones/example-test/extra.zone"),
                content: "extra IN A 192.0.2.7\n".into(),
            },
        ])
    };
    // A journal with the ledger's record of the revision it was made under, recorded before
    // the file exists. The applier records the revision of the live snapshot. This
    // fixture has no live snapshot, so the pointer's revision stands for it. Where the live
    // snapshot has kept up with the pointer, the two are the same.
    let write_journal = |manager: &ConfigManager, state: &Path| {
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let served = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(
                header.id.octets(),
                "example-test",
                0,
                [0; 32],
                Revision::new(served),
            )
            .unwrap();
        let zones_dir = state.join(crate::zones::DIR);
        let mut journal = Journal::create(&zones_dir, &header).unwrap();
        manager.control.record_in_place(header.id.octets()).unwrap();
        journal
            .append(&Transaction {
                kind: Kind::Freeze,
                sequence: 1,
                serial_before: Serial::new(1),
                serial_after: Serial::new(1),
                time: 1,
                command: [1; 16],
                removed: Vec::new(),
                added: Vec::new(),
                noted: Vec::new(),
            })
            .unwrap()
    };
    let note = |name: &str| Payload::CreateFile {
        path: PathBuf::from(format!("notes/{name}.md")),
        content: "marks\n".into(),
    };

    let (dir, manager) = manager();
    manager
        .submit(command("add-zone", zone_files()), 100)
        .unwrap();
    let head = write_journal(&manager, &dir.path().join("state"));
    manager
        .submit(command("first", note("first")), 200)
        .unwrap();
    let second = manager.recorded_generation(2).unwrap().unwrap();
    assert_eq!(
        second.journals.len(),
        1,
        "made since the parent, onto its files"
    );
    assert_eq!(second.journals[0].zone, "example-test");
    assert_eq!(
        (
            second.journals[0].base.sequence,
            second.journals[0].head.sequence
        ),
        (0, 1)
    );
    assert_eq!(second.journals[0].head.checksum, head);

    manager
        .submit(command("back", Payload::Rollback { to: 1 }), 300)
        .unwrap();
    let third = manager.recorded_generation(3).unwrap().unwrap();
    assert!(third.journals.is_empty());
    assert_eq!(third.unmarked, ["example-test"], "a rollback marks nothing");
    manager
        .submit(command("after", note("after")), 400)
        .unwrap();
    let fourth = manager.recorded_generation(4).unwrap().unwrap();
    assert_eq!(fourth.unmarked, ["example-test"], "and nothing after it");

    // One edit after the journal was written, on a manager of its own.
    let after = |edits: Vec<Payload>| {
        let (dir, manager) = super::tests::manager();
        manager
            .submit(command("add-zone", zone_files()), 100)
            .unwrap();
        write_journal(&manager, &dir.path().join("state"));
        for (at, edit) in edits.into_iter().enumerate() {
            manager
                .submit(command(&format!("edit-{at}"), edit), 200 + at as i64)
                .unwrap();
        }
        let current = manager.generations.current().unwrap().unwrap();
        manager.recorded_generation(current).unwrap().unwrap()
    };
    let meta = |content: String| Payload::ReplaceFile {
        path: PathBuf::from("zones/example-test/zone.toml"),
        content,
    };
    let marked = after(vec![meta(format!("{ZONE_META}# a comment\n"))]);
    assert_eq!(
        (marked.journals.len(), marked.unmarked.len()),
        (1, 0),
        "zone.toml changed, and the records and the apex did not"
    );
    let delete = Payload::Batch(vec![
        Payload::DeleteFile {
            path: PathBuf::from("zones/example-test/zone.toml"),
        },
        Payload::DeleteFile {
            path: PathBuf::from("zones/example-test/records.zone"),
        },
        Payload::DeleteFile {
            path: PathBuf::from("zones/example-test/extra.zone"),
        },
    ]);
    for (edits, why) in [
        (
            vec![Payload::ReplaceFile {
                path: PathBuf::from("zones/example-test/records.zone"),
                content: format!("{ZONE_RECORDS}$INCLUDE extra.zone\nedited IN A 192.0.2.99\n"),
            }],
            "the records changed under the journal",
        ),
        (
            vec![Payload::ReplaceFile {
                path: PathBuf::from("zones/example-test/extra.zone"),
                content: "extra IN A 192.0.2.8\n".into(),
            }],
            "an included file changed under the journal",
        ),
        (
            vec![meta(ZONE_META.replace("example.test", "other.test"))],
            "the apex changed under the journal",
        ),
        (vec![Payload::Adopt], "a restore puts back other files"),
        (
            vec![delete, zone_files()],
            "a zone made again over a kept journal",
        ),
    ] {
        let generation = after(edits);
        assert!(generation.journals.is_empty(), "{why}");
        assert_eq!(generation.unmarked, ["example-test"], "{why}");
    }

    // A rollback over a running record that cannot be read lists even an empty journal, which
    // can be the old journal cut short.
    let (dir, manager) = super::tests::manager();
    manager
        .submit(command("add-zone", zone_files()), 100)
        .unwrap();
    manager
        .submit(command("first", note("first")), 200)
        .unwrap();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    let mut broken = manager.recorded_generation(2).unwrap().unwrap();
    broken.revision = 9;
    manager
        .control
        .stage_again_for_tests(&id("first"), &broken.to_bytes().unwrap());
    manager
        .submit(command("back", Payload::Rollback { to: 1 }), 300)
        .unwrap();
    let generation = manager.recorded_generation(3).unwrap().unwrap();
    assert!(generation.journals.is_empty());
    assert_eq!(
        generation.unmarked,
        ["example-test"],
        "a rollback over a record that cannot be read"
    );

    // A rollback over a readable record marks an empty journal of a zone the parent holds and
    // did not mark: it replays nothing.
    let (dir, manager) = super::tests::manager();
    manager
        .submit(command("add-zone", zone_files()), 100)
        .unwrap();
    manager
        .submit(command("first", note("first")), 200)
        .unwrap();
    Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
    manager
        .submit(command("back", Payload::Rollback { to: 1 }), 300)
        .unwrap();
    let generation = manager.recorded_generation(3).unwrap().unwrap();
    assert!(
        generation.unmarked.is_empty(),
        "an empty journal, rolled back"
    );
    assert_eq!(
        generation
            .journals
            .iter()
            .map(|marks| (marks.base.sequence, marks.head.sequence))
            .collect::<Vec<_>>(),
        [(0, 0)]
    );

    // The parent's apex comes from its generation. The config root already holds the new
    // apex when the watcher sends the edit, so a read of the root would see no change.
    let (dir, manager) = super::tests::manager();
    manager
        .submit(command("add-zone", zone_files()), 100)
        .unwrap();
    write_journal(&manager, &dir.path().join("state"));
    let renamed = ZONE_META.replace("example.test", "other.test");
    std::fs::write(
        manager
            .roots
            .config
            .path
            .join("zones/example-test/zone.toml"),
        &renamed,
    )
    .unwrap();
    manager
        .submit(command("rename", meta(renamed)), 200)
        .unwrap();
    let generation = manager.recorded_generation(2).unwrap().unwrap();
    assert_eq!(
        generation.unmarked,
        ["example-test"],
        "the apex changed in the root first"
    );
}

/// A long batch names the first few and then counts the rest, so the audit
/// row cannot end in half a path when `state::control::MAX_TEXT` cuts it.
#[test]
fn a_long_batch_names_a_few_members_and_counts_the_rest() {
    let (_dir, manager) = manager();
    let members: Vec<Payload> = (0..SUMMARY_SHOWN + 5)
        .map(|at| Payload::CreateFile {
            path: PathBuf::from(format!("notes/note-{at:02}.md")),
            content: String::from("# a note\n"),
        })
        .collect();
    manager
        .submit(command("many-notes", Payload::Batch(members)), 100)
        .unwrap();

    let audit = manager.control.audit(UnixSeconds::new(0), 10).unwrap();
    let summary = &audit[0].summary;
    assert!(
        summary.starts_with(&format!("batch of {}: ", SUMMARY_SHOWN + 5)),
        "{summary}"
    );
    assert!(summary.contains("create notes/note-09.md"), "{summary}");
    assert!(!summary.contains("note-10.md"), "{summary}");
    assert!(summary.ends_with("and 5 more"), "{summary}");
    assert!(
        summary.len() < state::control::MAX_TEXT,
        "a summary that the audit row cuts: {} bytes",
        summary.len()
    );
}

/// Long paths cut the list short, because ten of them pass the audit row's own limit.
///
/// A count of members bounds nothing: one path holds 255 bytes per component. Review found
/// the count alone, and the numbers here are what a real config root can hold.
#[test]
fn a_batch_of_long_paths_is_cut_by_length_rather_than_by_count() {
    let (_dir, manager) = manager();
    let long = "n".repeat(200);
    let members: Vec<Payload> = (0..SUMMARY_SHOWN)
        .map(|at| Payload::CreateFile {
            path: PathBuf::from(format!("notes/{long}/{long}/note-{at:02}.md")),
            content: String::from("# a note\n"),
        })
        .collect();
    manager
        .submit(command("long-notes", Payload::Batch(members)), 100)
        .unwrap();

    let audit = manager.control.audit(UnixSeconds::new(0), 10).unwrap();
    let summary = &audit[0].summary;
    assert!(
        summary.len() < state::control::MAX_TEXT,
        "a summary the audit row cuts: {} bytes",
        summary.len()
    );
    assert!(summary.ends_with("more"), "{summary}");
    // The first member is always named, because a row naming nothing says less than a long
    // one, and one member cannot reach the limit on its own.
    assert!(summary.contains("note-00.md"), "the first member is named");
}

/// Half a zone is refused, so no revision holds a zone that cannot answer.
#[test]
fn one_file_of_a_zone_is_not_a_revision() {
    let (_dir, manager) = manager();
    let error = manager
        .submit(
            command(
                "half-a-zone",
                Payload::CreateFile {
                    path: PathBuf::from("zones/example-test/zone.toml"),
                    content: ZONE_META.into(),
                },
            ),
            100,
        )
        .expect_err("a zone with no records");
    assert!(error.to_string().contains("records.zone"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), None);
}

/// A master file that does not read is refused, with the line that stopped it.
#[test]
fn a_zone_whose_records_do_not_read_is_refused() {
    let (_dir, manager) = manager();
    let error = manager
        .submit(
            command(
                "bad-records",
                Payload::Batch(vec![
                    Payload::CreateFile {
                        path: PathBuf::from("zones/example-test/zone.toml"),
                        content: ZONE_META.into(),
                    },
                    Payload::CreateFile {
                        path: PathBuf::from("zones/example-test/records.zone"),
                        content: format!("{ZONE_RECORDS}www IN A not-an-address\n"),
                    },
                ]),
            ),
            100,
        )
        .expect_err("an address that is not one");
    assert!(error.to_string().contains("line 5"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), None);
}

/// A file under `zones/` that is not a file of a zone is refused.
///
/// Stricter than the top level of the config root, where a note beside `server.toml`
/// costs nobody an answer. A file under `zones/` looks like a zone this server answers
/// for, and it is not one.
#[test]
fn a_file_under_zones_that_is_not_a_zone_file_is_refused() {
    let (_dir, manager) = manager();
    let error = manager
        .submit(
            command(
                "a-note",
                Payload::CreateFile {
                    path: PathBuf::from("zones/example-test/notes.md"),
                    content: "# not a zone\n".into(),
                },
            ),
            100,
        )
        .expect_err("a file no zone reads");
    assert!(error.to_string().contains("notes.md"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), None);
}

/// One member failing leaves nothing changed and no revision made.
///
/// The first two members change the set and the third fails, so the two
/// that worked are the ones this checks are gone. What makes that true is
/// where the set comes from rather than a copy inside the batch:
/// `next_files` builds a fresh one and an error discards the whole thing.
/// A copy was written here first for safety it did not add, and review
/// showed no test could tell the difference, so it went.
#[test]
fn a_batch_whose_last_member_fails_changes_nothing() {
    let (_dir, manager) = manager();
    let error = manager
        .submit(
            command(
                "half",
                Payload::Batch(vec![
                    replace("server.toml", "# changed\n"),
                    Payload::CreateFile {
                        path: PathBuf::from("notes/example.md"),
                        content: "# a note\n".into(),
                    },
                    Payload::DeleteFile {
                        path: PathBuf::from("nothing.toml"),
                    },
                ]),
            ),
            100,
        )
        .expect_err("the last member names no file");
    assert!(error.to_string().contains("nothing.toml"), "{error}");

    assert_eq!(
        manager.generations.current().unwrap(),
        None,
        "a revision was made from a batch that failed"
    );
    assert!(manager.generations.revisions().is_empty());

    // The config root, which is what the next command reads, still holds
    // what it did: neither the change nor the new file.
    let files = manager.current_files(None).unwrap();
    assert!(!files.contains_key(&PathBuf::from("notes/example.md")));
    let (server, _) = &files[&PathBuf::from("server.toml")];
    assert_ne!(server, b"# changed\n", "a member of a failed batch stuck");
}

#[test]
fn a_batch_with_nothing_in_it_is_refused() {
    let (_dir, manager) = manager();
    let error = manager
        .submit(command("empty", Payload::Batch(Vec::new())), 100)
        .expect_err("a batch of nothing");
    assert!(error.to_string().contains("changes nothing"), "{error}");
}

/// Creating a file that is there would replace it without saying so.
#[test]
fn creating_a_file_that_exists_is_refused() {
    let (_dir, manager) = manager();
    let error = manager
        .submit(
            command(
                "again",
                Payload::CreateFile {
                    path: PathBuf::from("server.toml"),
                    content: "# mine\n".into(),
                },
            ),
            100,
        )
        .expect_err("server.toml is already there");
    assert!(error.to_string().contains("already exists"), "{error}");
}

/// Every file carries its scope, and the scope comes from the name.
#[test]
fn node_toml_is_local_and_everything_else_is_shared() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# mine\n")), 100)
        .unwrap();

    let staged = manager.control.get(&id("c1")).unwrap().unwrap();
    let generation = ConfigGeneration::from_bytes(&staged.generation.unwrap()).unwrap();
    for entry in &generation.manifest {
        let expected = if entry.path == std::path::Path::new("node.toml") {
            Scope::Local
        } else {
            Scope::Shared
        };
        assert_eq!(entry.scope, expected, "{}", entry.path.display());
    }
}

/// A crash between the flip and the record is finished at startup, and
/// nothing is applied twice.
#[cfg(debug_assertions)]
#[test]
fn a_command_left_staged_is_finished_at_startup() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();

    // What a crash between step 3 and step 4 leaves: staged, recorded as
    // staged, and the pointer not moved. The first version activated it
    // during setup, so it passed even when `finish` stopped activating.
    // Found by review.
    let mut files = manager.current_files(Some(1)).unwrap();
    files.insert(
        PathBuf::from("server.toml"),
        (b"# recovered\n".to_vec(), Scope::Shared),
    );
    let staged = manager
        .generations
        .stage(2, Some(1), &files, Vec::new())
        .unwrap();
    let generation = staged.generation().clone();
    drop(staged);
    manager
        .control
        .record(
            &id("c2"),
            &api(),
            "replace server.toml",
            UnixSeconds::new(200),
        )
        .unwrap();
    manager
        .control
        .stage_again_for_tests(&id("c2"), &generation.to_bytes().unwrap());
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(1),
        "the setup activated it, so this would prove nothing"
    );

    let recovered = manager.recover(300).unwrap();
    assert_eq!(recovered.finished, vec![id("c2")]);
    assert!(recovered.discarded.is_empty());

    assert_eq!(manager.generations.current().unwrap(), Some(2));
    assert_eq!(running(&manager, "server.toml"), "# recovered\n");
    assert_eq!(
        manager.control.get(&id("c2")).unwrap().unwrap().state,
        CommandState::Activated
    );
    // Running it again is nothing to do, which is what makes recovery safe
    // to repeat.
    assert!(manager.recover(400).unwrap().is_empty());
}

/// A crash between the flip and the record leaves the command staged with its revision
/// running. The recovery finishes it as activated, without the checks. A preflight that refuses
/// now cannot write off a revision that the server serves. Review found the checks running
/// there. The preflight stands for every check, because the generation holds no journal.
#[cfg(debug_assertions)]
#[test]
fn a_command_staged_after_its_flip_skips_the_preflight() {
    let (dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();
    let mut files = manager.current_files(Some(1)).unwrap();
    files.insert(
        PathBuf::from("server.toml"),
        (b"# flipped\n".to_vec(), Scope::Shared),
    );
    manager
        .control
        .record(
            &id("c2"),
            &api(),
            "replace server.toml",
            UnixSeconds::new(200),
        )
        .unwrap();
    let staged = manager
        .generations
        .stage(2, Some(1), &files, Vec::new())
        .unwrap();
    let bytes = staged.generation().to_bytes().unwrap();
    manager.control.stage_again_for_tests(&id("c2"), &bytes);
    manager.generations.activate(staged).unwrap();
    drop(manager);

    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_preflight(Box::new(|_snapshot: &crate::Snapshot| {
            Err(crate::MachineRefusal::Bind("the port is taken".to_string()))
        }));
    let recovered = manager.recover(300).unwrap();
    assert_eq!(recovered.finished, vec![id("c2")]);
    assert!(recovered.unfinishable.is_empty(), "{recovered:?}");
    assert_eq!(manager.generations.current().unwrap(), Some(2));
    assert_eq!(
        manager.control.get(&id("c2")).unwrap().unwrap().state,
        CommandState::Activated
    );
}

/// `zone_unchanged` reads no file where the staged `zone.toml` has the digest that the parent
/// records, so a parent file rewritten on the disk changes nothing there. Where the staged file
/// differs, the parent file must read and match its manifest. A rewrite to the staged apex,
/// which hid a new apex, cannot answer, and neither can a file that is gone. Review found that
/// spoof.
#[test]
fn a_rewritten_zone_toml_of_the_parent_is_held_to_its_manifest() {
    let (_dir, manager) = manager();
    let create = |name: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    let zone_files = Payload::Batch(vec![
        create("zone.toml", ZONE_META),
        create("records.zone", ZONE_RECORDS),
    ]);
    manager.submit(command("zone", zone_files), 100).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let parent = manager.recorded_generation(running).unwrap().unwrap();
    let mut files = manager.current_files(Some(running)).unwrap();
    let id = zone::ZoneId::new("example-test").unwrap();
    let unchanged = |files: &FileSet| manager.zone_unchanged(Some(&parent), files, &id);
    assert!(unchanged(&files).unwrap());
    let renamed = "name = \"renamed.test\"\nkind = \"primary\"\n";
    let meta = PathBuf::from("zones/example-test/zone.toml");
    let on_disk = manager.generations.directory(running).join(&meta);
    std::fs::remove_file(&on_disk).unwrap();
    std::fs::write(&on_disk, renamed).unwrap();
    assert!(
        unchanged(&files).unwrap(),
        "the staged file is the recorded one"
    );
    files.insert(meta, (renamed.as_bytes().to_vec(), Scope::Shared));
    let UnverifiedParent(error) = unchanged(&files).expect_err("the parent file does not match");
    assert!(error.to_string().contains("changed on the disk"), "{error}");
    std::fs::remove_file(&on_disk).unwrap();
    let UnverifiedParent(error) = unchanged(&files).expect_err("the parent file is gone");
    assert!(error.to_string().contains("cannot be read"), "{error}");
}

/// An identifier that names a change of the records of a zone, which made no revision, is
/// refused for a change of the configuration in every state, rather than answered with the
/// outcome of the other command.
#[test]
fn an_identifier_without_a_revision_is_refused_for_a_change() {
    for (at, state) in [
        CommandState::Received,
        CommandState::Failed,
        CommandState::Activated,
    ]
    .into_iter()
    .enumerate()
    {
        let (_dir, manager) = manager();
        let update = ChangeOrigin::DynamicUpdate {
            zone: "home-arpa".into(),
        };
        manager
            .control
            .record_without_revision(
                &id("u1"),
                &update,
                "update",
                &["example-test"],
                UnixSeconds::new(100),
            )
            .unwrap();
        if state != CommandState::Received {
            manager
                .control
                .set_state(
                    &id("u1"),
                    state,
                    Some("prerequisite failed"),
                    UnixSeconds::new(110),
                )
                .unwrap();
        }
        let error = manager
            .submit(
                command("u1", replace("server.toml", &format!("# {at}\n"))),
                120,
            )
            .expect_err("the identifier names an update");
        assert!(
            matches!(&error, CommandError::NotARevision { id: found } if *found == id("u1")),
            "{state:?}: {error}"
        );
        assert_eq!(manager.generations.current().unwrap(), None);
    }
}

/// A crash before staging discards the command, and its revision number is
/// skipped rather than reused.
#[test]
fn a_command_left_received_is_discarded_and_its_number_is_spent() {
    let (_dir, manager) = manager();
    manager
        .control
        .record(
            &id("c1"),
            &api(),
            "replace server.toml",
            UnixSeconds::new(100),
        )
        .unwrap();

    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.discarded, vec![id("c1")]);

    let row = manager.control.get(&id("c1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(row.revision, Some(Revision::new(1)));

    // The next command gets 2, not 1.
    let applied = manager
        .submit(command("c2", replace("server.toml", "# next\n")), 300)
        .unwrap();
    assert_eq!(applied.revision, 2, "a spent revision was handed out again");
}

/// A staged command whose record cannot be read is failed with the reason,
/// and does not stop the commands after it or the server.
#[cfg(debug_assertions)]
#[test]
fn a_staged_command_that_cannot_be_finished_is_failed_and_does_not_block() {
    let (_dir, manager) = manager();

    // One that cannot be read back, and one that can.
    manager
        .control
        .record(
            &id("broken"),
            &api(),
            "replace server.toml",
            UnixSeconds::new(100),
        )
        .unwrap();
    manager
        .control
        .stage_again_for_tests(&id("broken"), b"this is not a generation");

    let files = manager.current_files(None).unwrap();
    let staged = manager
        .generations
        .stage(2, None, &files, Vec::new())
        .unwrap();
    let generation = staged.generation().clone();
    drop(staged);
    manager
        .control
        .record(
            &id("good"),
            &api(),
            "replace server.toml",
            UnixSeconds::new(101),
        )
        .unwrap();
    manager
        .control
        .stage_again_for_tests(&id("good"), &generation.to_bytes().unwrap());

    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.unfinishable.len(), 1);
    assert_eq!(recovered.unfinishable[0].0, id("broken"));
    assert_eq!(
        recovered.finished,
        vec![id("good")],
        "one bad command stopped the next"
    );

    let row = manager.control.get(&id("broken")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(row.problem.unwrap().contains("read back"));
    assert_eq!(manager.generations.current().unwrap(), Some(2));
}

/// Two threads submitting at once produce two revisions, one after the
/// other, because the lock is held for the whole of one command.
#[test]
fn two_commands_at_once_produce_two_revisions() {
    let (_dir, manager) = manager();
    let writers = 8;

    std::thread::scope(|scope| {
        for n in 0..writers {
            let manager = &manager;
            scope.spawn(move || {
                manager
                    .submit(
                        command(
                            &format!("c{n}"),
                            replace("server.toml", &format!("# {n}\n")),
                        ),
                        100,
                    )
                    .expect("a command failed under contention");
            });
        }
    });

    let mut revisions: Vec<u64> = manager.generations.revisions();
    revisions.sort_unstable();
    assert_eq!(revisions, (1..=writers as u64).collect::<Vec<_>>());
    assert_eq!(manager.generations.current().unwrap(), Some(writers as u64));
}

/// A retry of a command that was refused gets the answer the first attempt
/// got, and that answer was no.
///
/// The first version answered `AlreadyApplied` for every identifier it had
/// seen, so a retry of a refused command reported success. Found by review.
#[test]
fn a_retry_of_a_refused_command_is_still_a_refusal() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("nothing.toml", "x")), 100)
        .expect_err("there is no such file");

    let again = manager
        .submit(command("c1", replace("server.toml", "# valid now\n")), 200)
        .expect_err("the same identifier");
    match again {
        CommandError::AlreadyFailed { id, problem } => {
            assert_eq!(id, self::id("c1"));
            assert!(problem.contains("nothing.toml"), "{problem}");
        }
        other => panic!("a refused command was reported as applied: {other}"),
    }
    assert_eq!(manager.generations.current().unwrap(), None);
}

/// A command left unfinished by an earlier run is neither applied nor
/// refused until recovery has settled it.
#[test]
fn a_retry_before_recovery_says_the_command_is_unsettled() {
    let (_dir, manager) = manager();
    manager
        .control
        .record(
            &id("c1"),
            &api(),
            "replace server.toml",
            UnixSeconds::new(100),
        )
        .unwrap();

    let error = manager
        .submit(command("c1", replace("server.toml", "# again\n")), 200)
        .expect_err("it has not finished");
    match error {
        CommandError::Unfinished { state, .. } => {
            assert_eq!(state, CommandState::Received);
        }
        other => panic!("an unfinished command was answered: {other}"),
    }
}

/// A change that would leave a configuration the server cannot read is
/// refused before it is staged.
///
/// Staging compares bytes and hashes, which says the directory holds what
/// was meant to be written and nothing about whether it parses. Without
/// this, a broken server.toml activated and the next start refused to come
/// up. Found by review.
#[test]
fn a_change_that_would_not_parse_is_refused_before_it_is_staged() {
    let (_dir, manager) = manager();

    for (name, content, expected) in [
        ("broken", "forwarders = ", "server.toml"),
        ("out-of-range", "latency_alpha = 500\n", "latency_alpha"),
        ("unknown-key", "forwardrs = []\n", "forwardrs"),
    ] {
        let error = manager
            .submit(command(name, replace("server.toml", content)), 100)
            .err()
            .unwrap_or_else(|| panic!("{name} was accepted"));
        assert!(
            error.to_string().contains(expected),
            "{name}: the message does not name {expected}: {error}"
        );
    }

    // And nothing was staged, so no revision was made from any of them.
    assert_eq!(manager.generations.current().unwrap(), None);
    assert!(manager.generations.revisions().is_empty());
}

/// A rollback nested in a batch is refused rather than reaching an
/// unreachable branch. It arrived from an API, and it panicked.
/// Found by review.
#[test]
fn a_rollback_inside_a_batch_is_refused_rather_than_panicking() {
    let (_dir, manager) = manager();
    let error = manager
        .submit(
            command(
                "nested",
                Payload::Batch(vec![
                    replace("server.toml", "# changed\n"),
                    Payload::Rollback { to: 1 },
                ]),
            ),
            100,
        )
        .expect_err("a rollback is not a member of a batch");
    assert!(error.to_string().contains("command on its own"), "{error}");
}

/// A configuration tree is bounded in depth, so a directory an operator
/// writes into cannot become an unbounded walk.
#[test]
fn a_configuration_deeper_than_the_limit_is_refused() {
    let (dir, manager) = manager();
    let mut deep = dir.path().join("config");
    for _ in 0..(MAX_DEPTH + 1) {
        deep = deep.join("down");
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("a.toml"), "x").unwrap();

    let error = manager
        .submit(command("c1", replace("server.toml", "# mine\n")), 100)
        .expect_err("the tree is too deep");
    assert!(error.to_string().contains("deep"), "{error}");
}

/// A link in the config root is refused rather than quietly dropped, since
/// dropping it removes a file from the next generation.
#[cfg(unix)]
#[test]
fn a_link_in_the_config_root_is_refused() {
    let (dir, manager) = manager();
    let config = dir.path().join("config");
    std::fs::write(dir.path().join("elsewhere.toml"), "# elsewhere\n").unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("elsewhere.toml"),
        config.join("linked.toml"),
    )
    .unwrap();

    let error = manager
        .submit(command("c1", replace("server.toml", "# mine\n")), 100)
        .expect_err("there is a link in the config root");
    assert!(error.to_string().contains("symbolic link"), "{error}");
}

/// A file the walk reads is opened without following a link.
///
/// The entry said regular file and the open used to follow the name, so a link that arrived
/// between the two was read from wherever it pointed. `O_NOFOLLOW` closes that, for a `path`
/// source brought here. Found by review.
///
/// This holds the flag for the readers that open by a path. The window of the walk itself is
/// tested with a hook in `held_walk`.
#[cfg(unix)]
#[test]
fn a_file_is_opened_without_following_a_link() {
    let (dir, _manager) = manager();
    let config = dir.path().join("config");
    std::fs::write(dir.path().join("outside.toml"), "# outside\n").unwrap();
    let linked = config.join("linked.toml");
    std::os::unix::fs::symlink(dir.path().join("outside.toml"), &linked).unwrap();

    let refused = crate::read::open_without_following(&linked)
        .expect_err("a link is not a file this walk reads");
    assert!(refused.to_string().contains("linked.toml"), "{refused}");

    // The real file beside it opens and reads.
    let plain = config.join("server.toml");
    std::fs::write(&plain, "# mine\n").unwrap();
    let file = crate::read::open_without_following(&plain).expect("a plain file");
    let bytes = crate::read::read_open(file, &plain, 64).expect("it reads");
    assert_eq!(bytes, b"# mine\n");
}

/// Two threads submitting at once produce two revisions, one after the
/// other, and each one is built on what the one before it left.
///
/// Every command appends a line, so the final file has all of them. Without
/// the lock two commands read the same file set and one overwrites the
/// other, which unique revision numbers alone would not show.
/// Found by review.
#[test]
fn commands_are_applied_one_at_a_time_and_none_is_lost() {
    let (_dir, manager) = manager();
    let writers = 8usize;

    std::thread::scope(|scope| {
        for n in 0..writers {
            let manager = &manager;
            scope.spawn(move || {
                // Read, change, submit. The read has to happen inside the
                // lock or two threads see the same starting point.
                for attempt in 0..50 {
                    let name = format!("c{n}-{attempt}");
                    let outcome = manager.submit(
                        command(
                            &name,
                            Payload::CreateFile {
                                path: PathBuf::from(format!("notes/z{n}.md")),
                                content: format!("# {n}\n"),
                            },
                        ),
                        100,
                    );
                    if outcome.is_ok() {
                        return;
                    }
                }
                panic!("thread {n} never got its command through");
            });
        }
    });

    // Every thread's file is there, so no command was lost to another.
    let revision = manager.generations.current().unwrap().unwrap();
    let directory = manager.generations.directory(revision);
    for n in 0..writers {
        let path = directory.join(format!("notes/z{n}.md"));
        assert!(path.is_file(), "thread {n}'s file is not in the generation");
    }
    assert_eq!(
        manager.generations.revisions().len(),
        writers,
        "a command did not become a revision"
    );
}

/// A command left staged that a later revision has already replaced is not
/// activated at the next start.
///
/// Command A flips and its step 5 fails, so its row stays `staged`.
/// Command B then succeeds. Activating A at the next start would put A's
/// configuration back over B's. Found by review.
#[cfg(debug_assertions)]
#[test]
fn recovery_does_not_put_an_overtaken_command_back() {
    let (_dir, manager) = manager();
    manager
        .submit(command("a", replace("server.toml", "# from a\n")), 100)
        .unwrap();

    // What A's step-5 failure leaves: revision 1 is running and its row
    // still reads `staged`.
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET state = 'staged', finished_at = NULL WHERE id = 'a'",
            [],
        )
        .unwrap();

    // B lands on top of it.
    manager
        .submit(command("b", replace("server.toml", "# from b\n")), 200)
        .unwrap();
    assert_eq!(manager.generations.current().unwrap(), Some(2));

    let recovered = manager.recover(300).unwrap();
    assert_eq!(recovered.superseded, vec![id("a")]);
    assert!(recovered.finished.is_empty());

    assert_eq!(
        manager.generations.current().unwrap(),
        Some(2),
        "recovery put the older configuration back"
    );
    assert_eq!(running(&manager, "server.toml"), "# from b\n");
    assert_eq!(
        manager.control.get(&id("a")).unwrap().unwrap().state,
        CommandState::Failed
    );
}

/// Deleting a file the server cannot start without is refused.
///
/// It passed every other check, because validation looked only at what was
/// in the set rather than at what had to be. Found by review.
#[test]
fn deleting_a_file_the_server_needs_is_refused() {
    let (_dir, manager) = manager();

    for required in ["node.toml", "server.toml"] {
        let error = manager
            .submit(
                command(
                    required,
                    Payload::DeleteFile {
                        path: PathBuf::from(required),
                    },
                ),
                100,
            )
            .err()
            .unwrap_or_else(|| panic!("{required} was deleted"));
        assert!(
            error.to_string().contains("cannot start without"),
            "{error}"
        );
    }

    assert_eq!(manager.generations.current().unwrap(), None);
}

/// A command cannot make a generation that the next command could not read
/// back, including the command that would have removed the offending file.
#[test]
fn a_command_cannot_write_what_the_next_one_could_not_read() {
    let (_dir, manager) = manager();

    // Deeper than the reader walks.
    let mut deep = PathBuf::from("a");
    for _ in 0..MAX_DEPTH {
        deep = deep.join("down");
    }
    let error = manager
        .submit(
            command(
                "deep",
                Payload::CreateFile {
                    path: deep.join("note.toml"),
                    content: "# far down\n".into(),
                },
            ),
            100,
        )
        .expect_err("that is deeper than the reader goes");
    assert!(error.to_string().contains("deep"), "{error}");

    // Larger than one file holds. `blocking.toml` is the file that can carry thousands
    // of entries, so one file has its own bound as well as the set.
    let error = manager
        .submit(
            command(
                "big",
                Payload::CreateFile {
                    path: PathBuf::from("big.toml"),
                    content: "x".repeat(crate::MAX_FILE_BYTES as usize + 1),
                },
            ),
            200,
        )
        .expect_err("that is larger than one file holds");
    assert!(
        error.to_string().contains("one configuration file holds"),
        "{error}"
    );

    // Larger than the reader holds in total is the test below, at the edge.
    assert_eq!(manager.generations.current().unwrap(), None);
}

/// A generation of exactly `MAX_TOTAL_BYTES` commits through a command, and a command that
/// adds one byte to it is refused, so nothing past the bound is written that the next command
/// could not read back. The files are notes, which nothing parses, written into the config
/// root from one buffer and adopted, so the test holds no payload of that size. The command of
/// one byte more builds on the generation at the bound.
#[test]
fn a_generation_at_its_bound_commits_and_one_byte_more_does_not() {
    // The bound of the whole set of files, so a change of it is a change of this line.
    assert_eq!(MAX_TOTAL_BYTES, 256 * 1024 * 1024);
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    let base: u64 = read_set(&root)
        .unwrap()
        .values()
        .map(|(contents, _)| contents.len() as u64)
        .sum();
    let fill = vec![b'#'; usize::try_from(crate::MAX_FILE_BYTES).unwrap()];
    let notes = root.join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let mut left = MAX_TOTAL_BYTES - base;
    for at in 0.. {
        if left == 0 {
            break;
        }
        let size = left.min(crate::MAX_FILE_BYTES);
        let part = &fill[..usize::try_from(size).unwrap()];
        std::fs::write(notes.join(format!("fill-{at}.md")), part).unwrap();
        left -= size;
    }

    let revision = manager
        .adopt(100)
        .expect("a generation at its bound")
        .expect("it was adopted");
    let generation = manager.recorded_generation(revision).unwrap().unwrap();
    let total: u64 = generation.manifest.iter().map(|entry| entry.bytes).sum();
    assert_eq!(total, MAX_TOTAL_BYTES);

    let one_more = Payload::CreateFile {
        path: PathBuf::from("notes/one-more.md"),
        content: "#".into(),
    };
    let error = manager
        .submit(command("one-more", one_more), 200)
        .expect_err("one byte past the bound");
    assert!(
        error
            .to_string()
            .contains(&format!("would be larger than {MAX_TOTAL_BYTES} bytes")),
        "{error}"
    );
    assert_eq!(manager.generations.current().unwrap(), Some(revision));
}

/// A master file of exactly 16 MiB commits through a command and reads back from the config
/// root, and one byte more is refused by the command.
#[test]
fn a_zone_file_at_its_bound_commits_and_one_past_it_does_not() {
    let (dir, manager) = manager();
    let at_bound = padded(ZONE_RECORDS, crate::MAX_ZONE_FILE_BYTES);
    let zone = |records: String| {
        Payload::Batch(vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/example-test/zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: PathBuf::from("zones/example-test/records.zone"),
                content: records,
            },
        ])
    };
    let error = manager
        .submit(command("over", zone(format!("{at_bound};"))), 100)
        .expect_err("one byte past the bound of a master file");
    assert!(error.to_string().contains("one zone file holds"), "{error}");
    manager
        .submit(command("at", zone(at_bound.clone())), 200)
        .expect("a master file at its bound");
    let read = read_set(&dir.path().join("config")).expect("the config root");
    assert_eq!(
        read[Path::new("zones/example-test/records.zone")].0.len() as u64,
        crate::MAX_ZONE_FILE_BYTES
    );
}

/// A list file of exactly 16 MiB under `blocklists/` commits through a command and reads back
/// from the config root, and one byte more is refused by the command. Then a change
/// of `server.toml` makes a second generation beside the list, and an edit of the checkout in
/// place leaves the list of each kept generation as it was: the stage links the list only
/// between generations, and the projection writes the checkout as a copy.
#[test]
fn a_list_file_at_its_bound_commits_and_an_edit_of_the_checkout_reaches_no_generation() {
    let (dir, manager) = manager();
    let list = "#".repeat(usize::try_from(crate::MAX_LIST_FILE_BYTES).unwrap());
    let create = |content: String| Payload::CreateFile {
        path: PathBuf::from("blocklists/ours.txt"),
        content,
    };
    let error = manager
        .submit(command("over", create(format!("{list}#"))), 100)
        .expect_err("one byte past the bound of a list file");
    let limit = crate::MAX_LIST_FILE_BYTES;
    assert!(
        error
            .to_string()
            .contains(&format!("one list file holds {limit}")),
        "{error}"
    );
    let first = manager
        .submit(command("at", create(list.clone())), 200)
        .expect("a list file at its bound")
        .revision;
    let checkout = dir.path().join("config/blocklists/ours.txt");
    assert_eq!(std::fs::read(&checkout).unwrap(), list.as_bytes());

    let second = manager
        .submit(command("server", replace("server.toml", "# two\n")), 300)
        .expect("a change beside the list")
        .revision;
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&checkout)
            .unwrap();
        file.write_all(b"edited.example\n").unwrap();
    }
    for revision in [first, second] {
        let generation = manager.recorded_generation(revision).unwrap().unwrap();
        manager.generations.verify(&generation).unwrap();
        let kept = manager
            .generations
            .directory(revision)
            .join("blocklists/ours.txt");
        assert_eq!(
            std::fs::read(&kept).unwrap(),
            list.as_bytes(),
            "revision {revision}"
        );
    }
}

/// `text` with one comment line after it, so the whole is `size` bytes and still reads.
fn padded(text: &str, size: u64) -> String {
    let mut padded = String::from(text);
    padded.push(';');
    let fill = usize::try_from(size).unwrap() - padded.len() - 1;
    padded.push_str(&"x".repeat(fill));
    padded.push('\n');
    assert_eq!(padded.len() as u64, size);
    padded
}

/// The bounds read sizes alone, so a test at their edges needs no file of that size. A master
/// file of a zone holds 16 MiB, every other file 4 MiB, and the whole set 256 MiB. The sets
/// here are bytes and paths alone: whether a set is a whole configuration is another check.
#[test]
fn the_bounds_hold_at_their_edges() {
    use crate::{MAX_FILE_BYTES, MAX_ZONE_FILE_BYTES};
    let root = Path::new("/config");
    let zone = Path::new("zones/home-arpa/records.zone");
    let other = Path::new("blocking.toml");
    assert!(set_within_bounds(root, [(zone, MAX_ZONE_FILE_BYTES)]).is_ok());
    let error = set_within_bounds(root, [(zone, MAX_ZONE_FILE_BYTES + 1)]).unwrap_err();
    assert!(error.to_string().contains("one zone file holds"), "{error}");
    assert!(set_within_bounds(root, [(other, MAX_FILE_BYTES)]).is_ok());
    let error = set_within_bounds(root, [(other, MAX_FILE_BYTES + 1)]).unwrap_err();
    assert!(
        error.to_string().contains("one configuration file holds"),
        "{error}"
    );
    // A `.zone` name outside a zone directory is no master file, and keeps the bound of
    // every other file.
    let loose = Path::new("records.zone");
    assert!(set_within_bounds(root, [(loose, MAX_FILE_BYTES + 1)]).is_err());

    // Zone files at their bound that fill the whole set, and one byte more is past it.
    let count = MAX_TOTAL_BYTES / MAX_ZONE_FILE_BYTES;
    assert_eq!(MAX_ZONE_FILE_BYTES * count, MAX_TOTAL_BYTES);
    let zones: Vec<PathBuf> = (0..count)
        .map(|at| PathBuf::from(format!("zones/z{at}/records.zone")))
        .collect();
    let full = || {
        zones
            .iter()
            .map(|path| (path.as_path(), MAX_ZONE_FILE_BYTES))
    };
    assert!(set_within_bounds(root, full()).is_ok());
    let error = set_within_bounds(root, full().chain([(other, 1)])).unwrap_err();
    assert!(error.to_string().contains("larger than"), "{error}");
}

/// The walk of a config root reads a zone file past the bound of other files and within its
/// own, and refuses another file of the same size.
#[test]
fn the_walk_reads_a_zone_file_past_the_bound_of_other_files() {
    let dir = tempfile::tempdir().unwrap();
    let zone = dir.path().join("zones/home-arpa");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), ZONE_META).unwrap();
    let mut records = String::from(ZONE_RECORDS);
    while records.len() as u64 <= crate::MAX_FILE_BYTES {
        records.push_str("; a comment nobody reads\n");
    }
    std::fs::write(zone.join("records.zone"), &records).unwrap();
    let read = read_set(dir.path()).expect("a zone file within its own bound");
    assert_eq!(
        read[Path::new("zones/home-arpa/records.zone")].0.len(),
        records.len()
    );

    std::fs::write(dir.path().join("big.toml"), &records).unwrap();
    let error = read_set(dir.path()).expect_err("another file of that size");
    assert!(
        error.to_string().contains("one configuration file holds"),
        "{error}"
    );
}

/// A file under `blocklists/`, at any depth, holds 16 MiB, and a file of 5 MiB at another
/// place is still refused, with the words of its own kind. Sixteen list files at their bound
/// fill the whole set, and one byte more is past it. The sets here are bytes and paths alone.
#[test]
fn a_list_file_has_the_bound_of_its_place() {
    use crate::{MAX_FILE_BYTES, MAX_LIST_FILE_BYTES};
    // The bound of a list file.
    assert_eq!(MAX_LIST_FILE_BYTES, 16 * 1024 * 1024);
    let root = Path::new("/config");
    for list in ["blocklists/ours.txt", "blocklists/somebody/list.txt"] {
        let list = Path::new(list);
        assert_eq!(crate::max_bytes_of(list), MAX_LIST_FILE_BYTES, "{list:?}");
        assert!(set_within_bounds(root, [(list, MAX_LIST_FILE_BYTES)]).is_ok());
        let error = set_within_bounds(root, [(list, MAX_LIST_FILE_BYTES + 1)]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("one list file holds {MAX_LIST_FILE_BYTES}")),
            "{error}"
        );
    }
    // A list file at another place, a file named like the directory, and the directory spelled
    // another way keep the bound of every other file.
    let five = 5 * 1024 * 1024;
    for other in [
        "lists/ours.txt",
        "notes/blocklists/ours.txt",
        "blocklists.txt",
        "blocklists",
        "Blocklists/ours.txt",
        "./blocklists/ours.txt",
        "blocklists/../server.toml",
    ] {
        let other = Path::new(other);
        assert_eq!(crate::max_bytes_of(other), MAX_FILE_BYTES, "{other:?}");
        let error = set_within_bounds(root, [(other, five)]).unwrap_err();
        assert!(
            error.to_string().contains("one configuration file holds"),
            "{error}"
        );
    }

    let count = MAX_TOTAL_BYTES / MAX_LIST_FILE_BYTES;
    assert_eq!(MAX_LIST_FILE_BYTES * count, MAX_TOTAL_BYTES);
    let lists: Vec<PathBuf> = (0..count)
        .map(|at| PathBuf::from(format!("blocklists/l{at}.txt")))
        .collect();
    let full = || {
        lists
            .iter()
            .map(|path| (path.as_path(), MAX_LIST_FILE_BYTES))
    };
    assert!(set_within_bounds(root, full()).is_ok());
    let one = Path::new("server.toml");
    let error = set_within_bounds(root, full().chain([(one, 1)])).unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&format!("larger than {MAX_TOTAL_BYTES} bytes in total")),
        "{error}"
    );
}

/// The walk of a config root reads a list file of 16 MiB under `blocklists/` and refuses one
/// byte more, before it reads the file, and refuses a file of 5 MiB at another place.
#[test]
fn the_walk_reads_a_list_file_at_its_bound_and_not_past_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("blocklists")).unwrap();
    let path = dir.path().join("blocklists/ours.txt");
    let bound = usize::try_from(crate::MAX_LIST_FILE_BYTES).unwrap();
    std::fs::write(&path, vec![b'#'; bound]).unwrap();
    let read = read_set(dir.path()).expect("a list file at its bound");
    assert_eq!(read[Path::new("blocklists/ours.txt")].0.len(), bound);

    std::fs::write(&path, vec![b'#'; bound + 1]).unwrap();
    let error = read_set(dir.path()).expect_err("one byte past the bound");
    assert!(
        error
            .to_string()
            .contains(&format!("one list file holds {bound}")),
        "{error}"
    );

    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(dir.path().join("lists")).unwrap();
    std::fs::write(
        dir.path().join("lists/ours.txt"),
        vec![b'#'; 5 * 1024 * 1024],
    )
    .unwrap();
    let error = read_set(dir.path()).expect_err("a list of 5 MiB at another place");
    assert!(
        error.to_string().contains("one configuration file holds"),
        "{error}"
    );
}

/// The walk hands each file over as it reads it, and can still refuse the whole directory
/// after: here the file past `MAX_FILES_READ`, after it handed over `MAX_FILES_READ` of them.
/// So a visitor acts only on `Ok`, and `read_set` gives no set. A directory at the bound walks.
#[test]
fn the_walk_can_refuse_after_it_handed_files_over() {
    let dir = tempfile::tempdir().unwrap();
    let blocklists = dir.path().join("blocklists");
    std::fs::create_dir_all(&blocklists).unwrap();
    for at in 0..MAX_FILES_READ {
        std::fs::write(blocklists.join(format!("l{at}.txt")), "").unwrap();
    }
    let mut seen = 0usize;
    walk_set(dir.path(), |_, _, _| {
        seen += 1;
        Ok(())
    })
    .expect("a directory at the bound");
    assert_eq!(seen, MAX_FILES_READ);

    std::fs::write(blocklists.join("one-more.txt"), "").unwrap();
    let mut seen = 0usize;
    let error = walk_set(dir.path(), |_, _, _| {
        seen += 1;
        Ok(())
    })
    .expect_err("one file past the bound");
    assert_eq!(
        seen, MAX_FILES_READ,
        "the files it handed over before it refused"
    );
    assert!(error.to_string().contains("holds more than"), "{error}");
    assert!(read_set(dir.path()).is_err());
}

/// A file of a generation is read for the config root only where it is the regular file, within
/// its bound, that its manifest records. Each entry here records the digest of the bytes the
/// file holds, or that its target holds, so each refusal is the one its case names, not a
/// mismatch. A pipe is the test of the pass in the watcher, which waits with a bound.
#[test]
fn a_generation_file_is_read_only_as_it_was_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let entry = |name: &str, contents: &[u8]| crate::generation::FileEntry {
        path: PathBuf::from(name),
        bytes: contents.len() as u64,
        digest: crate::generation::digest_of(contents),
        scope: crate::generation::Scope::Shared,
    };
    let refusal = |entry: &crate::generation::FileEntry| {
        read_recorded(dir.path(), entry)
            .expect_err("it is refused")
            .to_string()
    };

    let bound = usize::try_from(crate::MAX_FILE_BYTES).unwrap();
    let at_the_bound = vec![b'#'; bound];
    std::fs::write(dir.path().join("server.toml"), &at_the_bound).unwrap();
    let read = read_recorded(dir.path(), &entry("server.toml", &at_the_bound)).unwrap();
    assert_eq!(read, at_the_bound, "a file at its bound, as recorded");

    let past_the_bound = vec![b'#'; bound + 1];
    std::fs::write(dir.path().join("server.toml"), &past_the_bound).unwrap();
    let why = refusal(&entry("server.toml", &past_the_bound));
    assert!(why.contains("is larger than"), "{why}");

    std::fs::write(dir.path().join("server.toml"), "# damaged\n").unwrap();
    let why = refusal(&entry("server.toml", b"# recorded\n"));
    assert!(why.contains("does not match what was recorded"), "{why}");

    std::fs::write(dir.path().join("target.toml"), "# recorded\n").unwrap();
    std::os::unix::fs::symlink("target.toml", dir.path().join("linked.toml")).unwrap();
    let why = refusal(&entry("linked.toml", b"# recorded\n"));
    assert!(why.contains("linked.toml"), "{why}");
}

/// A command that changes nothing is found running, with the revision that holds its content,
/// and a command that changes something is applied. The check reads only the files the payload
/// names, so a change it names nothing of, and a batch that undoes itself, are the cases where
/// a check of fewer files could answer otherwise than a check of the whole set.
#[test]
fn a_command_that_changes_nothing_is_found_running_and_a_change_is_not() {
    let (_dir, manager) = manager();
    let first = manager
        .submit(command("c1", replace("server.toml", "# one\n")), 100)
        .unwrap();

    let unchanged = |name: &str, payload: Payload| match manager
        .submit_if_changed(command(name, payload), 200)
    {
        Err(CommandError::AlreadyApplied(applied)) => {
            assert_eq!(applied.revision, first.revision, "{name}");
        }
        other => panic!("{name} was not found running: {other:?}"),
    };
    unchanged("same", replace("server.toml", "# one\n"));
    let note = PathBuf::from("notes/passing.md");
    unchanged(
        "undone",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: note.clone(),
                content: "# here and gone\n".into(),
            },
            Payload::DeleteFile { path: note.clone() },
        ]),
    );

    let missing = manager
        .submit_if_changed(command("missing", Payload::DeleteFile { path: note }), 300)
        .expect_err("there is no such file");
    assert!(
        !matches!(missing, CommandError::AlreadyApplied(_)),
        "{missing:?}"
    );
    let changed = manager
        .submit_if_changed(command("c2", replace("server.toml", "# two\n")), 400)
        .expect("a change");
    // A refused command spends a number too, so the change is past it.
    assert!(changed.revision > first.revision, "{changed:?}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(changed.revision)
    );
}

/// The check of the files a payload names gives the answer a comparison of the whole running
/// set gives, which is what it replaced. Each payload is judged both ways on one running
/// revision: its content left alone, changed, named twice, set to what it holds, deleted and
/// made again, naming a file that is not there, naming a file of the scope of this node, or
/// naming a file the walk skips. Review found the last two answered otherwise.
#[test]
fn the_check_of_touched_files_answers_as_the_whole_set_does() {
    let (_dir, manager) = manager();
    manager
        .submit(
            command("c1", replace("server.toml", "max_retries = 2\n")),
            100,
        )
        .unwrap();
    manager
        .submit(
            command(
                "c2",
                replace("node.toml", "listen = [\"127.0.0.1:5353\"]\n"),
            ),
            110,
        )
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let node_text = String::from_utf8(
        manager.files_of(revision).unwrap()[Path::new("node.toml")]
            .0
            .clone(),
    )
    .unwrap();
    let update = {
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        bytes.extend_from_slice(b"\x03new\x07example\x04test\x00");
        bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9]);
        dns_proto::Update::parse(&bytes).unwrap().into_owned()
    };
    let set = |value: &str| Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: value.into(),
    };
    let unset = |path: &str, setting: &str| Payload::Unset {
        path: PathBuf::from(path),
        setting: setting.into(),
    };
    let note = |content: &str| Payload::CreateFile {
        path: PathBuf::from("notes/a.md"),
        content: content.into(),
    };
    let delete = |path: &str| Payload::DeleteFile {
        path: PathBuf::from(path),
    };
    let payloads = [
        replace("server.toml", "max_retries = 2\n"),
        replace("server.toml", "max_retries = 3\n"),
        replace("missing.toml", "x\n"),
        set("2"),
        set("3"),
        unset("server.toml", "max_retries"),
        unset("server.toml", "minimum_ttl"),
        unset("missing.toml", "max_retries"),
        Payload::Batch(vec![set("3"), unset("server.toml", "max_retries")]),
        note("# a\n"),
        delete("notes/a.md"),
        delete("server.toml"),
        Payload::Batch(vec![note("# a\n"), delete("notes/a.md")]),
        Payload::Batch(vec![
            replace("server.toml", "max_retries = 3\n"),
            replace("server.toml", "max_retries = 2\n"),
        ]),
        Payload::Batch(vec![set("3"), replace("node.toml", "# changed\n")]),
        Payload::Batch(vec![]),
        Payload::Adopt,
        Payload::Rollback { to: revision },
        Payload::Batch(vec![
            delete("server.toml"),
            Payload::CreateFile {
                path: PathBuf::from("server.toml"),
                content: "max_retries = 2\n".into(),
            },
        ]),
        replace("node.toml", &node_text),
        Payload::Set {
            path: PathBuf::from("node.toml"),
            setting: "listen".into(),
            value: "[\"127.0.0.1:5353\"]".into(),
        },
        replace("notes/draft.md~", "# left behind\n"),
        Payload::Checkpoint {
            zone: zone::ZoneId::new("example-test").unwrap(),
            head: crate::generation::JournalMark {
                journal: [0; 16],
                sequence: 1,
                checksum: [0; 32],
            },
        },
        Payload::ZoneUpdate {
            zone: zone::ZoneId::new("example-test").unwrap(),
            update,
            sender: std::net::IpAddr::from([192, 0, 2, 1]),
            transport: tadoru_core::Transport::Udp,
        },
        Payload::Batch(vec![Payload::Adopt]),
        Payload::Batch(vec![Payload::Batch(vec![replace(
            "server.toml",
            "max_retries = 2\n",
        )])]),
        Payload::Batch(vec![Payload::Rollback { to: revision }]),
    ];
    for (at, payload) in payloads.into_iter().enumerate() {
        let running = manager.files_of(revision).unwrap();
        let mut next = running.clone();
        let whole = apply_payload(&payload, &mut next, &manager.roots).is_ok() && next == running;
        let found = manager
            .already_running(&command(&format!("p{at}"), payload.clone()))
            .unwrap()
            .is_some();
        assert_eq!(found, whole, "{payload:?}");
    }
}

/// The close of the applier waits for the writer that holds its lock, and that writer finishes.
/// A command stops in its preflight, under the lock, and the close does not return until the
/// command goes on. The command then lands, and the next one is refused.
#[test]
fn close_waits_for_the_writer_that_holds_the_lock() {
    use std::sync::mpsc;
    let (_dir, manager) = manager();
    let (entered, inside) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    let manager = Arc::new(manager.with_preflight(Box::new(move |_: &crate::Snapshot| {
        let _ = entered.send(());
        let _ = released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv();
        Ok(())
    })));

    let writing = Arc::clone(&manager);
    let writer = std::thread::spawn(move || {
        writing.submit(command("held", replace("server.toml", "# held\n")), 100)
    });
    inside
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the command reached its preflight");
    let (closed, done) = mpsc::channel();
    let closing = Arc::clone(&manager);
    let closer = std::thread::spawn(move || {
        closing.close();
        let _ = closed.send(());
    });
    assert!(
        done.recv_timeout(std::time::Duration::from_millis(100))
            .is_err(),
        "the close returned while a command held the lock"
    );
    release.send(()).unwrap();
    done.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the close returned once the command finished");
    closer.join().unwrap();

    let applied = writer
        .join()
        .unwrap()
        .expect("the command that held the lock landed");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    let refused = manager
        .submit(command("after", replace("server.toml", "# after\n")), 200)
        .expect_err("a command after the close");
    assert!(matches!(refused, CommandError::Stopping), "{refused:?}");
}

/// A writer that queued on the lock before the close, behind the writer that held it, refuses
/// too, even where it gets the lock before the close does. Writer A stops in its preflight
/// with the lock, writer B waits for the lock, and then the close begins. Once A goes on, A
/// lands and B answers `Stopping`. The gate alone let B write after A. Review found it.
#[test]
fn a_writer_queued_before_the_close_refuses() {
    use std::sync::mpsc;
    use std::time::Duration;
    let (_dir, manager) = manager();
    let (entered, inside) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    let manager = Arc::new(manager.with_preflight(Box::new(move |_: &crate::Snapshot| {
        let _ = entered.send(());
        let _ = released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv_timeout(Duration::from_secs(10));
        Ok(())
    })));
    let submit = |name: &'static str, text: &'static str| {
        let writing = Arc::clone(&manager);
        std::thread::spawn(move || writing.submit(command(name, replace("server.toml", text)), 100))
    };

    let a = submit("a", "# a\n");
    inside
        .recv_timeout(Duration::from_secs(10))
        .expect("A reached its preflight");
    let b = submit("b", "# b\n");
    // Time for B to queue on the lock, then for the close to begin and queue behind it.
    std::thread::sleep(Duration::from_millis(200));
    let closing = Arc::clone(&manager);
    let closer = std::thread::spawn(move || closing.close());
    std::thread::sleep(Duration::from_millis(200));
    release.send(()).unwrap();
    // B can reach a preflight where it was not refused, and it is let go there too.
    let _ = release.send(());

    let landed = a.join().unwrap().expect("A held the lock first, and lands");
    let refused = b.join().unwrap().expect_err("B queued before the close");
    assert!(matches!(refused, CommandError::Stopping), "{refused:?}");
    closer.join().unwrap();
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(landed.revision)
    );
}

/// A second close changes nothing, and nothing opens the applier again.
#[test]
fn close_is_idempotent_and_stays_closed() {
    let (_dir, manager) = manager();
    manager.close();
    manager.close();
    let refused = manager
        .submit(command("c1", replace("server.toml", "# one\n")), 100)
        .expect_err("a closed applier");
    assert!(matches!(refused, CommandError::Stopping), "{refused:?}");
    assert_eq!(manager.generations.current().unwrap(), None);
}

/// A name the walk skips is no file of a revision to the reader of one file, as it is none to
/// the reader of the whole set, even where such a file sits in the directory of the revision.
/// A command cannot write one any more, so the test puts it there.
#[test]
fn a_file_of_a_revision_is_none_where_the_walk_skips_its_name() {
    let (_dir, manager) = manager();
    let revision = manager.adopt(100).unwrap().unwrap();
    let draft = PathBuf::from("draft.md~");
    let there = manager.generations.directory(revision).join(&draft);
    let directory = manager.generations.directory(revision);
    let mode = std::fs::metadata(&directory).unwrap().permissions();
    let mut open = mode.clone();
    #[allow(clippy::permissions_set_readonly_false)]
    open.set_readonly(false);
    std::fs::set_permissions(&directory, open).unwrap();
    std::fs::write(&there, "# left behind\n").unwrap();
    std::fs::set_permissions(&directory, mode).unwrap();
    assert!(!manager.files_of(revision).unwrap().contains_key(&draft));
    assert_eq!(manager.file_of(revision, &draft).unwrap(), None);
}

/// One file of a revision is read alone, as its manifest records it: the bytes of a file the
/// revision holds, `None` for a path it does not hold, and a refusal for a damaged copy and for
/// a revision with no record.
#[test]
fn a_file_of_a_revision_is_read_alone_as_recorded() {
    let (_dir, manager) = manager();
    let applied = manager
        .submit(command("c1", replace("server.toml", "# one\n")), 100)
        .unwrap();
    let revision = applied.revision;
    let server = Path::new("server.toml");
    assert_eq!(
        manager.file_of(revision, server).unwrap().as_deref(),
        Some(&b"# one\n"[..])
    );
    assert_eq!(
        manager.file_of(revision, Path::new("absent.toml")).unwrap(),
        None
    );
    let error = manager.file_of(revision + 1, server).unwrap_err();
    assert!(error.to_string().contains("no record"), "{error}");
    for outside in [
        "../server.toml",
        "/etc/hostname",
        "",
        "notes/../server.toml",
    ] {
        assert_eq!(
            manager.file_of(revision, Path::new(outside)).unwrap(),
            None,
            "{outside:?}"
        );
    }

    // A file the manifest does not name, standing in the generation anyway, is damage
    // rather than a file that is not there.
    let unrecorded = manager
        .generations
        .directory(revision)
        .join("unrecorded.toml");
    std::fs::write(&unrecorded, "# not recorded\n").unwrap();
    let error = manager
        .file_of(revision, Path::new("unrecorded.toml"))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("is in the generation and not in what was recorded for it"),
        "{error}"
    );
    std::fs::remove_file(&unrecorded).unwrap();

    let copy = manager.generations.directory(revision).join("server.toml");
    let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&copy, permissions).unwrap();
    std::fs::write(&copy, "# damaged on disk\n").unwrap();
    let error = manager.file_of(revision, server).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("does not match what was recorded"),
        "{error}"
    );
}

/// The files of one zone, read from the manifest, are the files of that zone in the whole
/// running set: its `zone.toml`, its `records.zone` and the file it includes, and nothing of
/// another zone, whose id here starts with the first one's. A zone the revision does not hold
/// has no files.
#[test]
fn the_files_of_a_zone_are_those_of_the_whole_set() {
    let (_dir, manager) = manager();
    let files = |zone: &str, name: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(format!("zones/{zone}/{name}")),
        content: content.into(),
    };
    let other_meta = ZONE_META.replace("example.test", "example.test.other");
    let other_records = ZONE_RECORDS.replace("example.test", "example.test.other");
    manager
        .submit(
            command(
                "zones",
                Payload::Batch(vec![
                    files("example-test", "zone.toml", ZONE_META),
                    files(
                        "example-test",
                        "records.zone",
                        &format!("{ZONE_RECORDS}$INCLUDE more.zone\n"),
                    ),
                    files("example-test", "more.zone", "more IN A 192.0.2.7\n"),
                    files("example-test-other", "zone.toml", &other_meta),
                    files("example-test-other", "records.zone", &other_records),
                    Payload::CreateFile {
                        path: PathBuf::from("notes/a.md"),
                        content: "# a note\n".into(),
                    },
                ]),
            ),
            100,
        )
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    let whole = manager.files_of(revision).unwrap();
    for zone in ["example-test", "example-test-other", "absent-test"] {
        let id = zone::ZoneId::new(zone).unwrap();
        let inside = Path::new("zones").join(zone);
        let expected: FileSet = whole
            .iter()
            .filter(|(path, _)| path.parent() == Some(inside.as_path()))
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        let read = manager.zone_files_in(&record, &id).unwrap();
        assert_eq!(read, expected, "{zone}");
    }
    let id = zone::ZoneId::new("example-test").unwrap();
    assert_eq!(manager.zone_files_in(&record, &id).unwrap().len(), 3);

    // An editor's leaving in the directory is no file of the zone, as the walk skips it.
    let directory = manager.generations.directory(revision);
    std::fs::write(
        directory.join("zones/example-test/records.zone~"),
        "; old\n",
    )
    .unwrap();
    assert_eq!(manager.zone_files_in(&record, &id).unwrap().len(), 3);
}

/// With no record to use, a projection rebuilds the record only where it left the config root
/// holding the whole generation. A damaged file is not written, so the config root does not
/// hold it, and a record rebuilt then names bytes this server never wrote there. Review found
/// the rebuild looking only at the files that were left as edits.
#[test]
fn a_damaged_file_keeps_a_lost_record_from_being_rebuilt() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    let state = dir.path().join("state");
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let generation = manager.recorded_generation(revision).unwrap().unwrap();

    std::fs::remove_file(state.join(crate::projected::FILE)).unwrap();
    std::fs::remove_file(root.join("server.toml")).unwrap();
    let copy = manager.generations.directory(revision).join("server.toml");
    let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&copy, permissions).unwrap();
    std::fs::write(&copy, "# damaged on disk\n").unwrap();

    let done = manager.project(&generation, Overwrite::NotEdits).unwrap();
    assert_eq!(done.damaged.len(), 1, "{done:?}");
    assert_eq!(done.left, Vec::<PathBuf>::new(), "{done:?}");
    assert!(!root.join("server.toml").exists());
    assert!(
        Record::read(&state).usable().is_none(),
        "it rebuilt the record over a file it did not write"
    );
}

/// The config root follows what is running, so a person reading it sees the
/// configuration the server is on.
#[test]
fn the_config_root_follows_the_generation() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");

    manager
        .submit(
            command("c1", replace("server.toml", "# from a command\n")),
            100,
        )
        .unwrap();

    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# from a command\n"
    );
    // And what the command did not touch is untouched.
    assert!(
        std::fs::read_to_string(root.join("node.toml"))
            .unwrap()
            .contains("listen")
    );
}

/// A file the generation does not have leaves the config root too, or the
/// next reconcile reads it as a file somebody added.
#[test]
fn a_deleted_file_leaves_the_config_root() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");

    manager
        .submit(
            command(
                "add",
                Payload::CreateFile {
                    path: PathBuf::from("notes/example.md"),
                    content: "# a note\n".into(),
                },
            ),
            100,
        )
        .unwrap();
    assert!(root.join("notes/example.md").is_file());

    manager
        .submit(
            command(
                "remove",
                Payload::DeleteFile {
                    path: PathBuf::from("notes/example.md"),
                },
            ),
            200,
        )
        .unwrap();
    assert!(!root.join("notes/example.md").exists());
}

#[cfg(debug_assertions)]
/// Apply `# two`, refused at the write of the pointer, past its stage, while the ledger refuses
/// the write of `failed`, after an applied `# one`. Gives the revision of each, the pointer back
/// on the first.
fn refused_and_not_written(dir: &tempfile::TempDir, manager: &ConfigManager) -> (u64, u64) {
    let first = manager
        .submit(command("one", replace("server.toml", "# one\n")), 100)
        .unwrap()
        .revision;
    let pointer = dir.path().join("state/generations/current");
    let in_the_way = pointer.clone();
    crate::generation::BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| {
            std::fs::remove_file(&in_the_way).unwrap();
            std::fs::create_dir_all(in_the_way.join("in-the-way")).unwrap();
        }));
    });
    manager
        .control
        .lock_for_tests()
        .execute(
            "CREATE TRIGGER refuse_failed BEFORE UPDATE OF state ON commands \
             WHEN NEW.state = 'failed' \
             BEGIN SELECT RAISE(ABORT, 'the write of failed fails, for a test'); END",
            [],
        )
        .unwrap();
    let refused = manager.submit(command("two", replace("server.toml", "# two\n")), 110);
    crate::generation::BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    manager
        .control
        .lock_for_tests()
        .execute("DROP TRIGGER refuse_failed", [])
        .unwrap();
    assert!(
        refused.is_err(),
        "the pointer cannot be written: {refused:?}"
    );
    std::fs::remove_dir_all(&pointer).unwrap();
    std::fs::write(&pointer, format!("{first}\n")).unwrap();
    let second = manager
        .control
        .by_revision(Revision::new(first + 1))
        .unwrap()
        .unwrap();
    assert_eq!(
        second.state,
        CommandState::Staged,
        "the write of failed failed"
    );
    assert!(second.generation.is_some(), "the stage recorded it");
    (first, first + 1)
}

#[cfg(debug_assertions)]
/// A change refused after its stage, whose `failed` the ledger did not take, leaves its row at
/// `staged` and deletes its generation, which never ran. So a manager opened again with no
/// recovery, as the command line opens one with the server stopped, refuses a rollback to it,
/// and the next start writes the row off and leaves the pointer where it was. Break: keep the
/// directory, and the rollback applies the change that was refused.
#[test]
fn a_refusal_that_was_not_written_leaves_nothing_to_finish() {
    let (dir, manager) = manager();
    let (first, refused) = refused_and_not_written(&dir, &manager);
    assert!(
        !manager.generations.directory(refused).exists(),
        "the generation that never ran is deleted"
    );
    let row = manager
        .control
        .by_revision(Revision::new(refused))
        .unwrap()
        .unwrap();
    assert!(manager.row_failed(&row), "this process keeps it as failed");
    drop(manager);

    let reopened = ConfigManager::open(&roots_of(&dir)).unwrap();
    let back = reopened.submit(command("back", Payload::Rollback { to: refused }), 200);
    assert!(back.is_err(), "{back:?}");
    assert_eq!(reopened.generations.current().unwrap(), Some(first));

    reopened.recover(300).unwrap();
    let row = reopened
        .control
        .by_revision(Revision::new(refused))
        .unwrap()
        .unwrap();
    assert_eq!(row.state, CommandState::Failed, "{row:?}");
    assert_eq!(reopened.generations.current().unwrap(), Some(first));
    assert!(!reopened.kept().unwrap().contains(&refused));
}

#[cfg(debug_assertions)]
/// A discard whose deletion fails after the rename leaves no `generations/<revision>`: the
/// tree waits under `.staging.discard.<revision>`, which no listing reads as a revision. The
/// next start deletes it and writes the row off, with the pointer where it was. Break: delete
/// before the rename, and the generation stays under its own name.
#[test]
fn a_discard_left_half_done_is_swept_at_the_next_start() {
    let (dir, manager) = manager();
    crate::generation::FAIL_DISCARD_REMOVAL.with(|fail| fail.set(true));
    let (first, refused) = refused_and_not_written(&dir, &manager);
    crate::generation::FAIL_DISCARD_REMOVAL.with(|fail| fail.set(false));
    let store = dir.path().join("state/generations");
    let aside = store.join(format!(".staging.discard.{refused}"));
    assert!(aside.is_dir(), "the deletion failed after the rename");
    assert!(!manager.generations.directory(refused).exists());
    assert_eq!(manager.kept().unwrap(), [first], "no listing reads it");
    assert_eq!(manager.generations.revisions(), [first]);
    drop(manager);

    let reopened = ConfigManager::open(&roots_of(&dir)).unwrap();
    assert!(!aside.exists(), "the start deletes it");
    reopened.recover(300).unwrap();
    let row = reopened
        .control
        .by_revision(Revision::new(refused))
        .unwrap()
        .unwrap();
    assert_eq!(row.state, CommandState::Failed, "{row:?}");
    assert_eq!(reopened.generations.current().unwrap(), Some(first));
    assert_eq!(reopened.kept().unwrap(), [first]);
}

#[cfg(debug_assertions)]
/// Where the generation of such a refusal cannot be deleted either, the process keeps the row
/// as failed: a rollback to it answers that it failed, and the directory stays. Break: drop the
/// id from the set, and the rollback applies the change that was refused.
#[test]
fn a_refusal_whose_generation_stays_is_refused_by_the_process() {
    let (dir, manager) = manager();
    crate::generation::FAIL_DISCARD.with(|fail| fail.set(true));
    let (_, refused) = refused_and_not_written(&dir, &manager);
    crate::generation::FAIL_DISCARD.with(|fail| fail.set(false));
    assert!(
        manager.generations.directory(refused).is_dir(),
        "the deletion failed"
    );
    let back = manager.submit(command("back", Payload::Rollback { to: refused }), 200);
    let Err(CommandError::Invalid(error)) = back else {
        panic!("the rollback is refused: {back:?}");
    };
    assert!(
        error.to_string().contains(&format!(
            "revision {refused} failed, so a rollback cannot reach it"
        )),
        "{error}"
    );
}

/// `kept` lists the generation directories on disk now, and a store that does not list is an
/// error, never an empty list: an entry whose metadata does not read, and a store that is not
/// there. Control: `revisions_strict` takes the missing store as empty, for the journal prune.
#[test]
fn kept_is_an_error_where_the_store_does_not_list() {
    let (_dir, manager) = manager();
    let applied: Vec<u64> = ["# one\n", "# two\n", "# three\n"]
        .iter()
        .enumerate()
        .map(|(at, text)| {
            let id = format!("k{at}");
            let applied = manager.submit(command(&id, replace("server.toml", text)), 100);
            applied.unwrap().revision
        })
        .collect();
    assert_eq!(manager.kept().unwrap(), applied);
    std::fs::remove_dir_all(manager.generations.directory(applied[1])).unwrap();
    assert_eq!(manager.kept().unwrap(), [applied[0], applied[2]]);

    // A directory that a prune deletes between the read of the store and the read of its
    // metadata is not kept, and the listing still reads.
    use crate::generation::{FAIL_LISTING, ListingHook, VANISH_LISTING, VANISH_STORE};
    let hook = ListingHook::set(&VANISH_LISTING, applied[2]);
    let vanished = manager.kept();
    drop(hook);
    assert_eq!(vanished.unwrap(), [applied[0]]);

    let hook = ListingHook::set(&FAIL_LISTING, applied[0]);
    let failed = manager.kept();
    drop(hook);
    assert!(
        matches!(failed, Err(CommandError::Invalid(_))),
        "{failed:?}"
    );

    // A store that goes while it is listed is an error too, not the short list of the entries
    // read before it went.
    let hook = ListingHook::set(&VANISH_STORE, applied[0]);
    let gone = manager.kept();
    drop(hook);
    assert!(matches!(gone, Err(CommandError::Invalid(_))), "{gone:?}");

    let missing = manager.kept();
    assert!(
        matches!(missing, Err(CommandError::Invalid(_))),
        "{missing:?}"
    );
    assert_eq!(
        manager.generations.revisions_strict().unwrap(),
        Vec::<u64>::new()
    );
}

/// A file that cannot be read is not a file that is not there. Treating a
/// permission error as absence replaced an unreadable edit without keeping
/// a copy, which is the one thing this is for. Found by review.
///
/// Skipped when the test runs as root, which can read anything, rather than
/// passing without asserting.
#[cfg(unix)]
#[test]
fn an_unreadable_file_is_an_error_rather_than_an_absent_one() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(command("c1", replace("server.toml", "# running\n")), 100)
        .unwrap();

    let target = root.join("server.toml");
    std::fs::write(&target, "# an edit nobody can read\n").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000)).unwrap();

    if std::fs::read(&target).is_ok() {
        // Running as root. Nothing here can be asserted.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        return;
    }

    let revision = manager.generations.current().unwrap().unwrap();
    let generation = manager.recorded_generation(revision).unwrap().unwrap();
    let error = manager
        .project(&generation, Overwrite::Edits)
        .expect_err("it could not read the file");
    assert!(error.to_string().contains("server.toml"), "{error}");

    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "# an edit nobody can read\n",
        "it replaced a file it could not read"
    );
}

/// A file somebody made stricter stays stricter. Writing the mode of a
/// config file, 0640, over a 0600 file widens it, and a rewrite keeps a
/// narrower mode.
#[cfg(unix)]
#[test]
fn projecting_does_not_widen_a_file_somebody_made_stricter() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();

    std::fs::set_permissions(
        root.join("server.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    manager
        .submit(command("c2", replace("server.toml", "# second\n")), 200)
        .unwrap();

    let mode = std::fs::metadata(root.join("server.toml"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the projection widened it: {mode:o}");
}

/// A file deliberately deleted while the server was stopped is left
/// deleted, for the reconcile to turn into a command.
///
/// Absence is not agreement: a path this server wrote and that is now gone
/// is somebody's deletion. Reading `None` as "nothing to compare" put the
/// file back before anything could notice. Found by review.
#[test]
fn a_file_deleted_while_stopped_stays_deleted_until_the_reconcile() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");

    manager
        .submit(
            command(
                "add",
                Payload::CreateFile {
                    path: PathBuf::from("notes/example.md"),
                    content: "# a note\n".into(),
                },
            ),
            100,
        )
        .unwrap();

    std::fs::remove_file(root.join("notes/example.md")).unwrap();

    manager.recover(200).unwrap();
    assert!(
        !root.join("notes/example.md").exists(),
        "startup put back a file somebody deleted"
    );
}

/// A projection that wrote some files and not others is recorded that way,
/// so the next start writes only the ones that never landed.
///
/// A revision number could not say this: it names a whole generation, and
/// half of one describes neither what is there nor what should be.
/// Found by review.
#[test]
fn a_half_written_projection_is_recorded_file_by_file() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(
            command(
                "c1",
                Payload::Batch(vec![
                    replace("server.toml", "# server\n"),
                    replace("node.toml", "# node\n"),
                ]),
            ),
            100,
        )
        .unwrap();

    // What a projection that stopped between the two files leaves. This
    // is manufactured rather than interrupted, because nothing here can
    // stop a projection part way; what it pins is that the next start
    // reads the record file by file rather than as one revision.
    std::fs::write(root.join("node.toml"), "# an older node\n").unwrap();
    let mut written = record(&manager.roots.state.path);
    written.set(Path::new("node.toml"), b"# an older node\n");
    written.write(&manager.roots.state.path).unwrap();

    manager.recover(200).unwrap();

    assert_eq!(
        std::fs::read_to_string(root.join("node.toml")).unwrap(),
        "# node\n",
        "the file that never landed was left"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# server\n",
        "the file that had landed was disturbed"
    );

    // Neither file was mistaken for a save, which is what the record is
    // for. Without it, `server.toml` looks like somebody's and is left
    // alone rather than confirmed, and nothing here would say so.
    let after = record(&manager.roots.state.path);
    assert!(after.matches(Path::new("server.toml"), Some(b"# server\n")));
    assert!(after.matches(Path::new("node.toml"), Some(b"# node\n")));
    let rescued = dir.path().join("state").join(RESCUED);
    assert!(
        !rescued.exists() || std::fs::read_dir(&rescued).unwrap().next().is_none(),
        "a file this server wrote was kept as though it were an edit"
    );
}

/// A file the projection did not have to write is still recorded as this
/// server's own work.
///
/// An edit that became a command arrives here: the generation already holds
/// the person's text, so there is nothing to write. Without recording it,
/// the record still names the text from before, and putting that older text
/// back afterwards reads as this server's own work and is silently replaced.
/// Found by review.
#[test]
fn a_file_that_needed_no_write_is_still_recorded_as_ours() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");

    manager
        .submit(command("c1", replace("server.toml", "# A\n")), 100)
        .unwrap();

    // Somebody saves B, and the watcher turns it into a command. The
    // projection that follows has nothing to write: the config root already
    // holds B.
    std::fs::write(root.join("server.toml"), "# B\n").unwrap();
    let mut edit = command("c2", replace("server.toml", "# B\n"));
    edit.origin = ChangeOrigin::Filesystem;
    manager.submit(edit, 200).unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# B\n"
    );
    assert!(
        record(&manager.roots.state.path).matches(Path::new("server.toml"), Some(b"# B\n")),
        "the record still names the text from before the edit"
    );

    // Now somebody puts A back while the server is stopped. That is a save,
    // and the next start must leave it for the reconcile.
    std::fs::write(root.join("server.toml"), "# A\n").unwrap();
    manager.recover(300).unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# A\n",
        "a save was read as this server's own work and replaced"
    );
}

/// The config root as it stands becomes the first generation.
///
/// Nothing else can make one: a generation is built by changing the one
/// before it, and on a first boot there is none. Running the server is what
/// showed this, because the watcher had nothing to compare against and sat
/// there doing nothing for ever.
#[test]
fn the_config_root_becomes_the_first_generation() {
    let (dir, manager) = manager();
    assert_eq!(manager.generations.current().unwrap(), None);

    let revision = manager.adopt(100).unwrap();
    assert_eq!(revision, Some(1));
    assert_eq!(manager.generations.current().unwrap(), Some(1));

    // It holds what the config root held, unchanged.
    let running = manager.files_of(1).unwrap();
    let on_disk = manager.files_in(&dir.path().join("config")).unwrap();
    assert_eq!(running, on_disk);
    assert!(running.contains_key(&PathBuf::from("server.toml")));

    // And the audit log says where it came from.
    let audit = manager.control.audit(UnixSeconds::new(0), 10).unwrap();
    assert_eq!(audit[0].origin, ChangeOrigin::Filesystem);
    assert!(audit[0].summary.contains("adopt"), "{}", audit[0].summary);
}

/// Adopting when something is already running does nothing at all.
#[test]
fn adopting_twice_makes_one_generation() {
    let (_dir, manager) = manager();
    assert_eq!(manager.adopt(100).unwrap(), Some(1));
    assert_eq!(manager.adopt(200).unwrap(), None);
    assert_eq!(manager.adopt(300).unwrap(), None);
    assert_eq!(manager.generations.revisions(), vec![1]);
}

/// A config root that will not validate is refused rather than adopted, so
/// a broken file cannot become the configuration by being there first.
#[test]
fn a_config_root_that_does_not_validate_is_not_adopted() {
    let (dir, manager) = manager();
    std::fs::write(dir.path().join("config/server.toml"), "forwarders = ").unwrap();

    let error = manager.adopt(100).expect_err("it does not parse");
    assert!(error.to_string().contains("server.toml"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), None);

    // Put right, the same root is adopted, as the revision after the refused one.
    std::fs::write(dir.path().join("config/server.toml"), "max_retries = 3\n").unwrap();
    assert_eq!(manager.adopt(200).unwrap(), Some(2));
    assert_eq!(manager.generations.current().unwrap(), Some(2));
}

/// Each row of the history as (revision, state), newest first, and the names of the rows.
fn adoption_rows(manager: &ConfigManager) -> (Vec<(Option<u64>, CommandState)>, Vec<String>) {
    let rows = manager.control.revisions(None, 10).unwrap();
    let states = rows
        .iter()
        .map(|row| (row.revision.map(Revision::value), row.state))
        .collect();
    let ids = rows.iter().map(|row| row.id.as_str().to_string()).collect();
    (states, ids)
}

/// An adoption that a fact outside the files refused, such as a build without the console, is
/// judged again by the next adopt, which the same files then pass. The name of the
/// files alone replayed the refusal for ever.
#[test]
fn a_refused_adoption_is_judged_again_at_the_next_adopt() {
    let (_dir, manager) = manager();
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let refuses = Arc::clone(&refusing);
    let manager =
        manager.with_preflight(Box::new(move |_snapshot: &crate::Snapshot| {
            match refuses.load(std::sync::atomic::Ordering::SeqCst) {
                true => Err(crate::MachineRefusal::Node(
                    "this build holds no console".to_string(),
                )),
                false => Ok(()),
            }
        }));

    let refused = manager.adopt(100).expect_err("the preflight refuses");
    assert!(
        refused.to_string().contains("holds no console"),
        "{refused}"
    );
    assert!(
        !refused.to_string().contains("already refused"),
        "{refused}"
    );
    assert_eq!(manager.generations.current().unwrap(), None);

    // The same files, and a build or a machine that takes them.
    refusing.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(manager.adopt(200).unwrap(), Some(2));
    assert_eq!(manager.generations.current().unwrap(), Some(2));
    assert_eq!(manager.generations.revisions(), vec![2]);
    let (states, ids) = adoption_rows(&manager);
    assert_eq!(
        states,
        vec![
            (Some(2), CommandState::Activated),
            (Some(1), CommandState::Failed)
        ]
    );
    assert_ne!(ids[0], ids[1], "two attempts share a name");
    assert!(ids.iter().all(|id| id.starts_with("adopt:")), "{ids:?}");
    let rows = manager.control.revisions(None, 10).unwrap();
    assert!(
        rows[1]
            .problem
            .as_deref()
            .is_some_and(|problem| problem.contains("holds no console")),
        "{:?}",
        rows[1].problem
    );
    assert_eq!(manager.adopt(300).unwrap(), None);
}

/// An adoption that the last run left part way is written off by the recovery, and the next
/// adopt takes the files as a revision of its own. Before, it answered "already refused: the
/// server stopped before this was staged" at every start.
#[test]
fn an_adoption_the_last_run_did_not_finish_is_tried_again() {
    let (dir, manager) = manager();
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Judge)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| manager.adopt(100)));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came");
    drop(manager);

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.discarded.len(), 1, "{recovered:?}");
    assert_eq!(manager.generations.current().unwrap(), None);

    assert_eq!(manager.adopt(300).unwrap(), Some(2));
    assert_eq!(manager.generations.current().unwrap(), Some(2));
    let (states, ids) = adoption_rows(&manager);
    assert_eq!(
        states,
        vec![
            (Some(2), CommandState::Activated),
            (Some(1), CommandState::Failed)
        ]
    );
    assert_ne!(ids[0], ids[1]);
}

/// A ledger that an older build left with its adoption refused, under the name of the files
/// alone, as the maintainer's data directory holds one: the next adopt passes it by.
#[test]
fn a_ledger_with_a_refusal_of_an_older_build_adopts() {
    let (_dir, manager) = manager();
    // The name the older build gave: the files alone.
    let old = {
        let mut hasher = sha2::Sha256::new();
        for (path, (contents, _)) in &manager.current_files(None).unwrap() {
            field(path.as_os_str().as_encoded_bytes(), &mut hasher);
            field(contents, &mut hasher);
        }
        let digest: [u8; 32] = hasher.finalize().into();
        let hex: String = digest[..12]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        CommandId::new(format!("adopt:{hex}")).unwrap()
    };
    let problem = "console_listen names 127.0.0.1:5343, and this build holds no console";
    manager
        .control
        .record(
            &old,
            &ChangeOrigin::Filesystem,
            "adopt",
            UnixSeconds::new(100),
        )
        .unwrap();
    manager
        .control
        .set_state(
            &old,
            CommandState::Failed,
            Some(problem),
            UnixSeconds::new(100),
        )
        .unwrap();

    assert_eq!(manager.adopt(200).unwrap(), Some(2));
    assert_eq!(manager.generations.current().unwrap(), Some(2));
    let (states, ids) = adoption_rows(&manager);
    assert_eq!(
        states,
        vec![
            (Some(2), CommandState::Activated),
            (Some(1), CommandState::Failed)
        ]
    );
    assert_eq!(ids[1], old.as_str());
}

/// A row that holds the name of this adoption is no answer that a revision runs: only a hand
/// can write one, because the name holds a number past every row.
#[cfg(debug_assertions)]
#[test]
fn a_row_of_the_name_of_an_adoption_reports_no_success() {
    let (_dir, manager) = manager();
    let id = adopt_id(&manager.current_files(None).unwrap(), 1).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute(
            "INSERT INTO commands (id, revision, origin, summary, state, received_at)
             VALUES (?1, NULL, ?2, 'adopt', 'activated', 100)",
            rusqlite::params![id.as_str(), ChangeOrigin::Filesystem.label()],
        )
        .unwrap();

    let refused = manager.adopt(200).expect_err("no revision runs");
    assert!(refused.to_string().contains(id.as_str()), "{refused}");
    assert_eq!(manager.generations.current().unwrap(), None);
    assert!(manager.generations.revisions().is_empty());
}

/// The manager of a start after a crash at `at` in the first adoption, before its recovery.
fn after_a_first_crash(at: CrashBefore) -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| manager.adopt(100)));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came");
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    assert_eq!(manager.generations.current().unwrap(), None);
    assert!(
        manager.generations.holds_revision().unwrap(),
        "nothing was staged"
    );
    (dir, manager)
}

/// A first start that stopped past the mark of its stage and before the flip is no lost
/// pointer: the recovery finishes it, and the next adopt finds it running.
#[test]
fn a_first_start_that_stopped_before_its_flip_is_finished() {
    let (_dir, manager) = after_a_first_crash(CrashBefore::Flip);
    assert!(manager.first_start_unfinished().unwrap());

    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.finished.len(), 1, "{recovered:?}");
    assert_eq!(manager.generations.current().unwrap(), Some(1));
    assert_eq!(manager.adopt(300).unwrap(), None);
    let (states, _) = adoption_rows(&manager);
    assert_eq!(states, vec![(Some(1), CommandState::Activated)]);
    assert!(!manager.first_start_unfinished().unwrap());
}

/// One that stopped between the stage and its mark leaves a directory and a row at `received`.
/// The recovery writes the row off, and the next adopt takes revision 2.
#[test]
fn a_first_start_that_stopped_before_its_mark_is_tried_again() {
    let (_dir, manager) = after_a_first_crash(CrashBefore::Mark);
    assert!(manager.first_start_unfinished().unwrap());

    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.discarded.len(), 1, "{recovered:?}");
    assert!(
        manager.first_start_unfinished().unwrap(),
        "a failed row is still an attempt"
    );
    assert_eq!(manager.adopt(300).unwrap(), Some(2));
    assert_eq!(manager.generations.current().unwrap(), Some(2));
    let (states, _) = adoption_rows(&manager);
    assert_eq!(
        states,
        vec![
            (Some(2), CommandState::Activated),
            (Some(1), CommandState::Failed)
        ]
    );
}

/// A directory of a revision with a row at `failed`, no pointer, and no revision that ever ran,
/// as a start after a write-off finds it, is a first start: the next adopt takes the files as
/// the next revision. Refusing it would bring the stuck start back.
#[test]
fn a_revision_with_a_failed_row_and_no_pointer_is_a_first_start() {
    let (dir, manager) = after_a_first_crash(CrashBefore::Mark);
    manager.recover(200).unwrap();
    drop(manager);

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let (states, _) = adoption_rows(&manager);
    assert_eq!(states, vec![(Some(1), CommandState::Failed)]);
    assert!(manager.generations.directory(1).is_dir());
    assert!(manager.first_start_unfinished().unwrap());
    assert!(manager.recover(300).unwrap().is_empty());
    assert_eq!(manager.adopt(400).unwrap(), Some(2));
    assert_eq!(manager.generations.current().unwrap(), Some(2));
}

/// An entry named like a revision that is no directory the list holds, beside the directory of
/// a first start, is damage: a file, a link, and a name such as `01`.
#[test]
fn an_entry_like_a_revision_that_is_no_directory_is_no_first_start() {
    let (_dir, manager) = after_a_first_crash(CrashBefore::Flip);
    assert!(manager.first_start_unfinished().unwrap());
    let store = manager
        .generations
        .directory(1)
        .parent()
        .unwrap()
        .to_path_buf();

    std::fs::write(store.join("2"), b"").unwrap();
    assert!(!manager.first_start_unfinished().unwrap(), "a file");
    std::fs::remove_file(store.join("2")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(store.join("1"), store.join("3")).unwrap();
        assert!(!manager.first_start_unfinished().unwrap(), "a link");
        std::fs::remove_file(store.join("3")).unwrap();
    }
    std::fs::create_dir(store.join("01")).unwrap();
    assert!(!manager.first_start_unfinished().unwrap(), "a name like 01");
    std::fs::remove_dir(store.join("01")).unwrap();
    assert!(manager.first_start_unfinished().unwrap());
}

/// A pointer that is gone after a revision ran, and a directory of a revision that the ledger
/// does not hold, are no first start: the start refuses them as before.
#[test]
fn a_lost_pointer_is_no_unfinished_first_start() {
    let (dir, manager) = manager();
    assert!(!manager.first_start_unfinished().unwrap(), "an empty store");
    std::fs::create_dir_all(manager.generations.directory(7)).unwrap();
    assert!(
        !manager.first_start_unfinished().unwrap(),
        "a directory with no row"
    );
    std::fs::remove_dir_all(manager.generations.directory(7)).unwrap();

    assert_eq!(manager.adopt(100).unwrap(), Some(1));
    assert!(!manager.first_start_unfinished().unwrap(), "a pointer");
    drop(manager);
    std::fs::remove_file(dir.path().join("state/generations/current")).unwrap();
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    assert_eq!(manager.generations.current().unwrap(), None);
    assert!(!manager.first_start_unfinished().unwrap(), "a revision ran");
}

/// Two adopts at once make one generation: the second waits for the lock of the applier, and
/// then finds the pointer of the first. The test of the pointer and the read of the number are
/// under that lock, so a second adoption cannot take the next number.
///
/// The first adoption holds the lock, inside its preflight, until the second thread has called
/// `adopt`, and then a little longer, so a read of the pointer outside the lock runs while the
/// first holds it, and takes the preflight a second time. A test cannot see a thread wait on
/// a lock, so that last wait is time, bounded and short.
#[test]
fn two_adopts_at_once_make_one_generation() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let (_dir, manager) = manager();
    let entered = Arc::new(AtomicUsize::new(0));
    let called = Arc::new(AtomicBool::new(false));
    let (counting, waiting) = (Arc::clone(&entered), Arc::clone(&called));
    let manager = Arc::new(
        manager.with_preflight(Box::new(move |_snapshot: &crate::Snapshot| {
            if counting.fetch_add(1, Ordering::SeqCst) == 0 {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !waiting.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    std::thread::yield_now();
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(())
        })),
    );

    let second = {
        let manager = Arc::clone(&manager);
        let called = Arc::clone(&called);
        let entered = Arc::clone(&entered);
        std::thread::spawn(move || {
            // Only once the first is inside its preflight, with the lock held.
            while entered.load(Ordering::SeqCst) == 0 {
                std::thread::yield_now();
            }
            called.store(true, Ordering::SeqCst);
            manager.adopt(200)
        })
    };
    let first = manager.adopt(100).unwrap();
    let second = second.join().unwrap().unwrap();

    assert!(called.load(Ordering::SeqCst), "the second never called");
    assert_eq!((first, second), (Some(1), None));
    assert_eq!(entered.load(Ordering::SeqCst), 1, "a second adoption ran");
    assert_eq!(manager.generations.current().unwrap(), Some(1));
    assert_eq!(manager.generations.revisions(), vec![1]);
    let (states, _) = adoption_rows(&manager);
    assert_eq!(states, vec![(Some(1), CommandState::Activated)]);
}

/// A rollback is a new revision with an older one's content, so the history
/// stays append-only and the audit log can say what happened.
#[test]
fn a_rollback_is_a_new_revision_with_the_old_content() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# the first\n")), 100)
        .unwrap();
    manager
        .submit(command("c2", replace("server.toml", "# the second\n")), 200)
        .unwrap();

    let applied = manager
        .submit(command("c3", Payload::Rollback { to: 1 }), 300)
        .expect("revision 1 is in the log");

    assert_eq!(applied.revision, 3, "a rollback moved a number backwards");
    assert_eq!(running(&manager, "server.toml"), "# the first\n");

    let audit = manager.control.audit(UnixSeconds::new(0), 10).unwrap();
    assert!(
        audit
            .iter()
            .any(|row| row.revision == Some(Revision::new(3))
                && row.summary.contains("roll back to revision 1")),
        "the audit log does not say what happened: {audit:?}"
    );
}

/// A revision the command log does not know is not something to roll back to.
/// A directory that happens to be there proves nothing about what was in it.
#[test]
fn a_rollback_to_a_revision_that_was_never_recorded_is_refused() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# the first\n")), 100)
        .unwrap();

    let error = manager
        .submit(command("c2", Payload::Rollback { to: 7 }), 200)
        .expect_err("there is no revision 7");
    assert!(
        error.to_string().contains("nothing to roll back to"),
        "{error}"
    );
}

/// The files of the revision being restored are checked against what it was
/// recorded as holding, so a directory somebody edited cannot become the
/// configuration by being rolled back to.
#[test]
fn a_rollback_refuses_a_generation_that_was_changed_on_disk() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# the first\n")), 100)
        .unwrap();
    manager
        .submit(command("c2", replace("server.toml", "# the second\n")), 200)
        .unwrap();

    std::fs::write(
        manager.generations.directory(1).join("server.toml"),
        "# somebody edited the history\n",
    )
    .unwrap();

    let error = manager
        .submit(command("c3", Payload::Rollback { to: 1 }), 300)
        .expect_err("that generation is not what it was");
    assert!(error.to_string().contains("recorded as holding"), "{error}");
    // The words that `manual/server/troubleshooting.md` quotes for a rollback to such a directory.
    assert_eq!(
        refused_target(error).problem,
        "is not what this revision was recorded as holding"
    );
    assert_eq!(running(&manager, "server.toml"), "# the second\n");
}

/// A generation that grew a file it was never recorded as holding is refused
/// too. Checking every recorded file says nothing about what else is there,
/// and rolling that back would run a configuration nobody applied.
#[test]
fn a_rollback_refuses_a_generation_that_grew_a_file() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# the first\n")), 100)
        .unwrap();
    manager
        .submit(command("c2", replace("server.toml", "# the second\n")), 200)
        .unwrap();

    std::fs::write(
        manager.generations.directory(1).join("blocking.toml"),
        "# a file that was never applied\n",
    )
    .unwrap();

    let error = manager
        .submit(command("c3", Payload::Rollback { to: 1 }), 300)
        .expect_err("that generation holds more than it was recorded as holding");
    assert!(error.to_string().contains("blocking.toml"), "{error}");
    assert_eq!(running(&manager, "server.toml"), "# the second\n");
}

/// `clients.toml` comes and goes across revisions, and every one of them builds.
///
/// The file is optional, so three shapes have to work: a generation without it, the
/// generation that adds it, and the generation that takes it away again. A generation
/// written before this build has no `clients.toml`, and it has to start with every query
/// as the default client. Review
/// asked for this case, because the unit tests read one file and never a revision.
///
/// What it reads is each revision's own directory, through `files_of`, and not the set
/// the command was built from. What it does not reach is publication. A `Snapshot` carries
/// the whole checked value, and this test is about what a revision's own files say.
#[test]
fn clients_toml_can_be_absent_then_added_then_deleted() {
    let (_dir, manager) = manager();
    let file = PathBuf::from(crate::clients::FILE);

    // One query from the tablet's address, to one of this server's own addresses.
    let port =
        |text: &str, port| std::net::SocketAddr::new(text.parse().expect("an address"), port);
    let asked = tadoru_core::Observed {
        client: tadoru_core::PeerAddress::new(port("192.168.1.42", 53535)).expect("not mapped"),
        arrived_on: port("10.0.5.53", 53),
        transport: tadoru_core::Transport::Udp,
    };
    // What one revision's own files answer for that query.
    let who = |revision: u64| {
        let files = manager.files_of(revision).expect("that revision is there");
        let config = validate(
            &files,
            &manager.roots,
            revision,
            crate::cross_file::Judged::New,
            &crate::zones::no_row,
        )
        .expect("that revision builds");
        let table = config.clients.clients();
        table
            .name(table.of(&asked))
            .expect("an id from this table has a name")
            .to_string()
    };

    // Revision 1 takes it away. `prepare` writes the shipped file, so this is the shape
    // of a config root that never had one.
    manager
        .submit(
            command("c1", Payload::DeleteFile { path: file.clone() }),
            100,
        )
        .unwrap();
    assert!(
        !manager.generations.directory(1).join(&file).exists(),
        "the deleted file is still in the generation directory"
    );
    assert!(
        !manager.files_of(1).unwrap().contains_key(&file),
        "the deleted file is still in the generation"
    );
    assert_eq!(who(1), "default", "no file, so every query is the fallback");

    // Revision 2 adds it back with one client in it.
    manager
        .submit(
            command(
                "c2",
                Payload::CreateFile {
                    path: file.clone(),
                    content: "[[client]]\nname = \"kids-tablet\"\naddresses = [\"192.168.1.42\"]\n"
                        .to_string(),
                },
            ),
            200,
        )
        .unwrap();
    assert_eq!(
        who(2),
        "kids-tablet",
        "the added file did not reach the reader"
    );

    // And revision 3 takes it away again, which is back to the fallback rather than to
    // the client revision 2 named.
    manager
        .submit(
            command("c3", Payload::DeleteFile { path: file.clone() }),
            300,
        )
        .unwrap();
    assert_eq!(who(3), "default", "the client outlived its own file");
    assert_eq!(who(2), "kids-tablet", "revision 2 changed underneath");
}

/// A group naming a source `blocking.toml` does not define is refused before the flip.
///
/// This is the cross-file check, and the write path is where it earns its place: the
/// revision never becomes current, so the typo never reaches the query path.
#[test]
fn a_group_naming_a_source_that_is_not_defined_is_refused() {
    let (_dir, manager) = manager();
    manager
        .submit(
            command(
                "c1",
                replace(
                    crate::blocking::FILE,
                    "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
                ),
            ),
            100,
        )
        .expect("one source is a valid file");

    let refused = manager
        .submit(
            command(
                "c2",
                replace(
                    crate::clients::FILE,
                    "[[group]]\nname = \"kids\"\nsources = [\"add\"]\n",
                ),
            ),
            200,
        )
        .expect_err("no source is called `add`");

    let said = refused.to_string();
    assert!(said.contains("group.kids.sources"), "{said}");
    assert!(said.contains("add"), "{said}");
    assert!(said.contains(crate::blocking::FILE), "{said}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(1),
        "the refused revision became current anyway"
    );
}

/// Renaming a source is one revision, and one revision passes the check.
///
/// The two edits cross each other: after this command no group names the old id and no
/// source carries it. Done as two commands, the one in the middle is a revision that
/// fails the check, which is why the manual gives the order to do it by hand.
#[test]
fn renaming_a_source_in_one_batch_is_accepted() {
    let (_dir, manager) = manager();
    manager
        .submit(
            command(
                "c1",
                Payload::Batch(vec![
                    replace(
                        crate::blocking::FILE,
                        "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
                    ),
                    replace(
                        crate::clients::FILE,
                        "[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n",
                    ),
                ]),
            ),
            100,
        )
        .expect("both files agree");

    let renamed = manager.submit(
        command(
            "c2",
            Payload::Batch(vec![
                replace(
                    crate::blocking::FILE,
                    "[[source]]\nid = \"adverts\"\nurl = \"https://example.com/l\"\n",
                ),
                replace(
                    crate::clients::FILE,
                    "[[group]]\nname = \"kids\"\nsources = [\"adverts\"]\n",
                ),
            ]),
        ),
        200,
    );
    assert!(
        renamed.is_ok(),
        "one revision renamed a source: {renamed:?}"
    );

    // Half of it alone is the refusal. This is the intermediate revision an operator
    // makes by saving one file at a time.
    let half = manager
        .submit(
            command(
                "c3",
                replace(
                    crate::blocking::FILE,
                    "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
                ),
            ),
            300,
        )
        .expect_err("the group still names `adverts`");
    assert!(half.to_string().contains("adverts"), "{half}");
}

/// Deleting `blocking.toml` takes every source away, so a group naming one is refused.
///
/// The check runs on the set the command would produce, and an absent file stands in as
/// the default the same way the reader does. Deleting both files together is accepted,
/// because the `default` group names no id. Review asked for both halves.
#[test]
fn deleting_blocking_toml_under_a_group_that_names_a_source_is_refused() {
    let (_dir, manager) = manager();
    manager
        .submit(
            command(
                "c1",
                Payload::Batch(vec![
                    replace(
                        crate::blocking::FILE,
                        "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
                    ),
                    replace(
                        crate::clients::FILE,
                        "[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n",
                    ),
                ]),
            ),
            100,
        )
        .expect("both files agree");

    let gone = manager
        .submit(
            command(
                "c2",
                Payload::DeleteFile {
                    path: PathBuf::from(crate::blocking::FILE),
                },
            ),
            200,
        )
        .expect_err("the group names a source nothing defines any more");
    let said = gone.to_string();
    assert!(said.contains("group.kids.sources"), "{said}");
    assert!(said.contains("no sources at all"), "{said}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(1),
        "the refused revision became current anyway"
    );

    // Both files at once is a configuration with no group and no source.
    manager
        .submit(
            command(
                "c3",
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: PathBuf::from(crate::blocking::FILE),
                    },
                    Payload::DeleteFile {
                        path: PathBuf::from(crate::clients::FILE),
                    },
                ]),
            ),
            300,
        )
        .expect("nothing left to disagree");
}

/// A file written with CRLF stays that way, and a file with no last newline
/// does not grow one. An edit that rewrote every line ending in the file would
/// show up as a change to every line in whatever the operator diffs it with.
#[test]
fn an_edit_keeps_the_line_endings_the_file_had() {
    let crlf = "#: prose\r\n\r\n# max_retries = 2\r\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        crlf,
        "max_retries",
        "4",
    )
    .unwrap();
    assert_eq!(
        after,
        "#: prose\r\n\r\n max_retries = 4\r\n".replace(" max", "max")
    );

    let no_last_newline = "# max_retries = 2";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        no_last_newline,
        "max_retries",
        "4",
    )
    .unwrap();
    assert_eq!(after, "max_retries = 4");
}

/// `edit_text` edits the text for a `Set` and an `Unset` alone, by the rules of the path of
/// the payload, and names `file` in a refusal.
#[test]
fn edit_text_takes_a_change_of_one_setting_alone() {
    let file = std::path::Path::new("/root/server.toml");
    let set = |setting: &str, value: &str| Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: setting.to_string(),
        value: value.to_string(),
    };
    let text = "# max_retries = 2\n";
    assert_eq!(
        edit_text(file, text, &set("max_retries", "4")).unwrap(),
        "max_retries = 4\n"
    );
    let forward = set("forward", "[{ suffix = \"lan\", to = [\"192.168.1.1\"] }]");
    assert_eq!(
        edit_text(file, text, &forward).unwrap(),
        "# max_retries = 2\n\n[[forward]]\nsuffix = \"lan\"\nto = [\"192.168.1.1\"]\n"
    );
    let unset = Payload::Unset {
        path: PathBuf::from("server.toml"),
        setting: "zones".to_string(),
    };
    let why = edit_text(file, text, &unset).unwrap_err().to_string();
    assert!(why.contains("is a table of this file"), "{why}");
    let whole = Payload::ReplaceFile {
        path: PathBuf::from("server.toml"),
        content: String::new(),
    };
    let why = edit_text(file, text, &whole).unwrap_err().to_string();
    assert!(
        why.contains("/root/server.toml") && why.contains("not a change of one setting"),
        "{why}"
    );
}

/// A setting of more parts than any file has is refused before the edit, for a `Set` and an
/// `Unset`, with its number of parts and the start of its name alone, on a stack of 2 MiB.
/// Without the refusal, the parser of `toml_edit` refuses a name of 81 parts or more with the
/// whole name in its words, and a `Set` of 80 parts writes 80 nested tables.
#[test]
fn a_setting_deeper_than_any_file_is_refused_before_the_edit() {
    let setting = vec!["a"; 100_000].join(".");
    let refusals = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let file = std::path::Path::new("server.toml");
            let path = PathBuf::from("server.toml");
            [
                Payload::Set {
                    path: path.clone(),
                    setting: setting.clone(),
                    value: "1".to_string(),
                },
                Payload::Unset { path, setting },
            ]
            .map(|payload| edit_text(file, "", &payload).unwrap_err().to_string())
        })
        .unwrap()
        .join()
        .unwrap();
    for why in refusals {
        assert!(why.contains("has 100000 parts"), "{why}");
        assert!(
            why.len() < 400,
            "the whole name is sent back: {} bytes",
            why.len()
        );
    }
    assert_eq!(parts_of("zones.retry"), 2);
    assert_eq!(parts_of("user.\"first.last\".role"), 3);
    assert_eq!(parts_of("'a.b'.c"), 2);
    assert_eq!(parts_of("\"a\\\".b\".c"), 2);
    let three = Payload::Set {
        path: PathBuf::from("zones/home/zone.toml"),
        setting: "update.aging.refresh_interval".to_string(),
        value: "\"7d\"".to_string(),
    };
    let file = std::path::Path::new("zones/home/zone.toml");
    let text = "name = \"home.arpa\"\n";
    assert!(edit_text(file, text, &three).is_ok());
}

/// `MOST_SETTING_PARTS` is the most parts of a setting that a raw type of a file holds, by
/// its schema, nested tables followed and arrays not, and the rules hold none deeper. So a
/// deeper key that a file gains fails here rather than being refused at run time.
#[test]
fn most_setting_parts_is_the_deepest_setting_of_a_file() {
    use std::collections::BTreeMap;
    type Schemas = BTreeMap<String, serde_json::Value>;
    fn inner(value: &serde_json::Value, all: &Schemas) -> usize {
        if value.get("properties").is_some() {
            return depth(value, all);
        }
        if let Some(name) = value.get("$ref").and_then(serde_json::Value::as_str) {
            let name = name.trim_start_matches("#/components/schemas/");
            return all.get(name).map_or(0, |schema| depth(schema, all));
        }
        ["oneOf", "anyOf", "allOf"]
            .iter()
            .filter_map(|key| value.get(key).and_then(serde_json::Value::as_array))
            .flatten()
            .map(|value| inner(value, all))
            .max()
            .unwrap_or(0)
    }
    fn depth(schema: &serde_json::Value, all: &Schemas) -> usize {
        schema["properties"]
            .as_object()
            .into_iter()
            .flat_map(|properties| properties.values())
            .map(|property| 1 + inner(property, all))
            .max()
            .unwrap_or(0)
    }
    fn deepest<T: utoipa::ToSchema>() -> usize {
        let mut found = Vec::new();
        T::schemas(&mut found);
        let all: Schemas = found
            .into_iter()
            .map(|(name, schema)| (name, serde_json::to_value(schema).unwrap()))
            .collect();
        depth(&serde_json::to_value(T::schema()).unwrap(), &all)
    }
    let deepest = [
        deepest::<crate::raw::Server>(),
        deepest::<crate::raw::Node>(),
        deepest::<crate::raw::Blocking>(),
        deepest::<crate::raw::Zone>(),
        deepest::<crate::raw::Clients>(),
    ];
    assert_eq!(
        deepest.iter().max(),
        Some(&MOST_SETTING_PARTS),
        "{deepest:?}"
    );
    for rules in [
        crate::server::Server::RULES,
        crate::zone_defaults::RULES,
        crate::node::Node::RULES,
        crate::blocking::Blocking::RULES,
    ] {
        for rule in rules {
            let parts = toml_edit::Key::parse(rule.setting).unwrap().len();
            assert!(parts <= MOST_SETTING_PARTS, "{}", rule.setting);
        }
    }
}

/// `unset_in_text` takes the lines of the setting out and nothing else: the comment lines
/// above it stay, the comment after its value goes with it, and a value over several lines
/// goes whole. A setting at the top and at the bottom of a file, and a file of CRLF or with no
/// last newline, keep every other byte.
#[test]
fn an_unset_takes_out_the_lines_of_the_setting_alone() {
    let file = std::path::Path::new("server.toml");
    let unset = |text: &str, setting: &str| unset_in_text(file, text, setting, None).unwrap();
    // Comments above, and a comment after the value.
    assert_eq!(
        unset(
            "#: prose\n# why four\nmax_retries = 4 # tuned\nminimum_ttl = 60\n",
            "max_retries"
        ),
        "#: prose\n# why four\nminimum_ttl = 60\n"
    );
    // At the top of the file.
    assert_eq!(
        unset(
            "max_retries = 4\n# a note\nminimum_ttl = 60\n",
            "max_retries"
        ),
        "# a note\nminimum_ttl = 60\n"
    );
    // At the bottom, with and without a last newline, and before a table.
    assert_eq!(
        unset("# a note\nmax_retries = 4\n", "max_retries"),
        "# a note\n"
    );
    assert_eq!(
        unset("# a note\nmax_retries = 4", "max_retries"),
        "# a note\n"
    );
    assert_eq!(
        unset("max_retries = 4\n\n[zones]\nretry = 60\n", "max_retries"),
        "\n[zones]\nretry = 60\n"
    );
    // A value over several lines, CRLF, and a quoted key.
    assert_eq!(
        unset(
            "forwarders = [\n  \"1.1.1.1\", # one\n]\nmax_retries = 4\n",
            "forwarders"
        ),
        "max_retries = 4\n"
    );
    assert_eq!(
        unset("# c\r\n\"max_retries\" = 4\r\nb = 1\r\n", "max_retries"),
        "# c\r\nb = 1\r\n"
    );
    // A byte order mark in front of the first key stays.
    assert_eq!(
        unset("\u{feff}max_retries = 4\nb = 1\n", "max_retries"),
        "\u{feff}b = 1\n"
    );
    // A documented value over several lines comes back whole, and a commented line of the
    // file's own, spelt `#key =`, keeps the documented one out.
    let file_of = |text: &str, setting: &str, documented: &str| {
        unset_in_text(file, text, setting, Some(documented)).unwrap()
    };
    assert_eq!(
        file_of("a = [2]\n", "a", "# a = [\n#   1,\n# ]\n"),
        "# a = [\n#   1,\n# ]\n"
    );
    assert_eq!(
        file_of(
            "#max_retries = 2\nmax_retries = 4\n",
            "max_retries",
            "# max_retries = 2\n"
        ),
        "#max_retries = 2\n"
    );
    // A key of the same name in a table is not the key at the top, and stays.
    assert_eq!(unset("a = 1\n[x]\na = 2\n", "a"), "[x]\na = 2\n");
}

/// A file that does not hold the setting comes back byte for byte, also where a comment names
/// the setting: the default applies already, so the change is the configuration that runs. A
/// key of a table, a setting that is a table, and a file that does not read are refused, and
/// the file is not touched.
#[test]
fn an_unset_of_a_setting_that_is_not_there_or_not_a_value() {
    let file = std::path::Path::new("server.toml");
    for text in [
        "",
        "#: prose\n\n# max_retries = 2\n",
        "[zones]\nmax_retries = 4\n",
        "t = { max_retries = 4 }\n",
    ] {
        assert_eq!(
            unset_in_text(file, text, "max_retries", None).unwrap(),
            text
        );
    }
    for (text, setting, why) in [
        (
            "zones = { retry = 60 }\n",
            "zones.retry",
            "one [zones] table",
        ),
        ("zones.retry = 60\n", "zones.retry", "one [zones] table"),
        (
            "[[zones]]\nretry = 60\n",
            "zones.retry",
            "one [zones] table",
        ),
        ("[a.b]\nc = 1\n", "a.b.c", "deeper than one table"),
        ("[zones]\nretry = 60\n", "zones", "is a table"),
        ("[[forward]]\nsuffix = \"lan\"\n", "forward", "is a table"),
        ("zones.retry = 60\n", "zones", "is a table"),
        ("max_retries = \n", "max_retries", "content"),
    ] {
        let error = unset_in_text(file, text, setting, None).expect_err(setting);
        assert!(error.to_string().contains(why), "{setting}: {error}");
    }
}

/// The property of `unset_in_text` over many files made from a seed: lines of prose, comments,
/// blanks and settings, values on one line and on several, comments after values, CRLF or LF,
/// with and without a last newline, a byte order mark, and a `[t]` table at the end, with a
/// default text that comments out some of the settings. Taking out each setting gives the text
/// with the lines of that setting cut out, and the commented line of the default text in their
/// place where the file has none of its own. It reads as the old file without that one setting,
/// and taking out a setting the file never held changes nothing.
#[test]
fn an_unset_of_any_setting_cuts_its_lines_and_nothing_else() {
    let file = std::path::Path::new("server.toml");
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let values = [
        "4",
        "\"a # not a comment\"",
        "true",
        "[1, 2]",
        "{ a = 1, b = \"x\" }",
        "[{nl}\t\"1.1.1.1\", # one{nl}\t\"9.9.9.9\",{nl}]",
        "\"\"\"{nl}two{nl}lines\"\"\"",
        "2026-10-21T08:00:00Z",
    ];
    // A setting: its key path, the byte range of its lines, and whether the default text
    // comments it out where the file does not.
    struct Setting {
        path: Vec<String>,
        range: std::ops::Range<usize>,
        put_back: Option<Vec<String>>,
    }
    for _ in 0..800 {
        let nl = if next(2) == 0 { "\n" } else { "\r\n" };
        let mut text = String::new();
        if next(5) == 0 {
            text.push('\u{feff}');
        }
        let (mut documented, mut documented_table) = (String::from("#: prose\n"), String::new());
        let mut settings: Vec<Setting> = Vec::new();
        let table = next(3) == 0;
        for part in [None, Some("t")].into_iter().take(1 + usize::from(table)) {
            if let Some(name) = part {
                text.push_str(&format!("{nl}[{name}]{nl}"));
            }
            for line in 0..next(8) + 1 {
                match next(4) {
                    0 => text.push_str(&format!("# note {line}{nl}")),
                    1 => text.push_str(&format!("#: prose {line}{nl}")),
                    2 => text.push_str(nl),
                    _ => {
                        let key = format!("{}{line}", part.unwrap_or("k"));
                        let own = next(4) == 0;
                        if own {
                            text.push_str(&format!("# {key} = 9{nl}"));
                        }
                        let commented = next(2) == 0;
                        // One line, or a list over three.
                        let block = match next(2) {
                            0 => vec![format!("# {key} = 0")],
                            _ => vec![
                                format!("# {key} = ["),
                                String::from("#\t1,"),
                                String::from("# ]"),
                            ],
                        };
                        if commented {
                            let into = if part.is_some() {
                                &mut documented_table
                            } else {
                                &mut documented
                            };
                            into.push_str(&format!("#: why\n{}\n", block.join("\n")));
                        }
                        let start = text.len();
                        let value = values[next(values.len() as u64) as usize].replace("{nl}", nl);
                        let indent = if next(3) == 0 { "  " } else { "" };
                        let after = if next(2) == 0 { " # why" } else { "" };
                        text.push_str(&format!("{indent}{key} = {value}{after}{nl}"));
                        let path = part.map(String::from).into_iter().chain([key]).collect();
                        settings.push(Setting {
                            path,
                            range: start..text.len(),
                            put_back: (commented && !own).then_some(block),
                        });
                    }
                }
            }
        }
        if next(2) == 0
            && let Some(last) = settings.last_mut()
            && last.range.end == text.len()
        {
            // No last newline after the last setting: the cut keeps the line end before it.
            text.truncate(text.len() - nl.len());
            last.range.end = text.len();
        }
        let documented = format!("{documented}\n# [t]\n\n{documented_table}");
        let before: toml::Table = toml::from_str(&text).unwrap();
        for setting in &settings {
            let name = setting.path.join(".");
            let line_end = if setting.range.end == text.len() && !text.ends_with('\n') {
                ""
            } else {
                nl
            };
            let between = match (line_end, text.contains("\r\n")) {
                ("", true) => "\r\n",
                ("", false) => "\n",
                (end, _) => end,
            };
            let back = setting
                .put_back
                .as_ref()
                .map(|block| format!("{}{line_end}", block.join(between)))
                .unwrap_or_default();
            let expected = format!(
                "{}{back}{}",
                &text[..setting.range.start],
                &text[setting.range.end..]
            );
            let after = unset_in_text(file, &text, &name, Some(&documented)).unwrap();
            assert_eq!(after, expected, "{name} of {text:?}");
            let mut left = before.clone();
            match setting.path.as_slice() {
                [key] => left.remove(key),
                [table, key] => left[table].as_table_mut().unwrap().remove(key),
                _ => unreachable!(),
            };
            assert_eq!(
                toml::from_str::<toml::Table>(&after).unwrap(),
                left,
                "{text:?}"
            );
        }
        for absent in ["never_held", "t.never_held", "never.held"] {
            assert_eq!(
                unset_in_text(file, &text, absent, Some(&documented)).unwrap(),
                text
            );
        }
    }
}

/// An `Unset` is another command than every other change, on any input: its tag starts no other
/// tag, so no `Set` of any value, no change of a whole file and no batch hashes as it does. Its
/// path and its setting both go into its identifier, and its audit row says what it does.
#[test]
fn an_unset_is_its_own_command() {
    let unset = |path: &str, setting: &str| Payload::Unset {
        path: PathBuf::from(path),
        setting: setting.into(),
    };
    let one = unset("server.toml", "max_retries");
    let id = |payload: &Payload| command_id("api", payload, 4);
    let mut others = vec![
        unset("node.toml", "max_retries"),
        unset("server.toml", "minimum_ttl"),
        unset("server.tomlmax_retries", ""),
        Payload::Batch(vec![one.clone()]),
        Payload::DeleteFile {
            path: PathBuf::from("server.toml"),
        },
    ];
    for value in ["", "max_retries", "2", "\"\""] {
        others.push(Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: value.into(),
        });
        others.push(replace("server.toml", value));
        others.push(Payload::CreateFile {
            path: PathBuf::from("server.toml"),
            content: value.into(),
        });
    }
    for other in &others {
        assert_ne!(id(&one), id(other), "{other:?}");
    }
    assert_eq!(id(&one), id(&one.clone()));
    assert_eq!(
        summarize(&one),
        "put max_retries back to its default in server.toml"
    );
    // A person makes it, and it edits its file, so the checks of a zone read its path.
    assert!(is_hand_edit(&one));
    assert!(is_hand_edit(&Payload::Batch(vec![one.clone()])));
    let mut paths = BTreeSet::new();
    touched_paths(&one, &mut paths);
    assert_eq!(paths, BTreeSet::from([PathBuf::from("server.toml")]));
}

/// An `Unset` through a command takes the setting out of the running file, keeps the comment
/// lines above it, and puts the commented line of the default file back, and the default runs.
/// A second one finds no setting, so `submit_if_changed` answers that it runs already and
/// spends no revision.
#[test]
fn an_unset_through_a_command_puts_the_default_back() {
    let (_dir, manager) = manager();
    let set = Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: "4".into(),
    };
    let shipped = std::fs::read_to_string(manager.roots.config.path.join("server.toml")).unwrap();
    manager.submit(command("set", set), 100).unwrap();
    let unset = Payload::Unset {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
    };
    let applied = manager
        .submit(command("unset", unset.clone()), 110)
        .unwrap();
    let text = running(&manager, "server.toml");
    // The documented line is back where the setting was, so the file is the one that shipped.
    assert_eq!(text, shipped);
    let snapshot = manager.snapshot_of(applied.revision).unwrap();
    assert_eq!(snapshot.server.max_retries(), 2);
    let again = manager
        .submit_if_changed(command("again", unset), 120)
        .expect_err("nothing to take out");
    assert!(
        matches!(&again, CommandError::AlreadyApplied(at) if at.revision == applied.revision),
        "{again:?}"
    );
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
}

/// A valid `server.toml` whose comments hold `# max_retries = =` and `# max_retries.a = 1`,
/// adopted from the config root, takes an `Unset` of `max_retries`: the revision activates
/// with both comments kept, and the next command lands on it. The comments, read as TOML,
/// panicked `toml_edit` 0.23.10 in the write path, with the row left at `received`
/// (`toml_text`).
#[test]
fn an_unset_beside_comments_that_do_not_read_activates() {
    let (_dir, manager) = manager();
    let comments = "# max_retries = =\n# max_retries.a = 1\n";
    std::fs::write(
        manager.roots.config.path.join("server.toml"),
        format!("max_retries = 3\n{comments}"),
    )
    .unwrap();
    let adopted = manager.adopt(100).unwrap().expect("a revision");
    let unset = Payload::Unset {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
    };
    let applied = manager.submit(command("unset", unset), 110).unwrap();
    assert_eq!(applied.revision, adopted + 1);
    assert_eq!(running(&manager, "server.toml"), comments);
    let row = manager
        .control
        .by_revision(Revision::new(applied.revision))
        .unwrap()
        .unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(
        manager
            .snapshot_of(applied.revision)
            .unwrap()
            .server
            .max_retries(),
        2
    );
    let set = Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: "4".into(),
    };
    let next = manager.submit(command("set", set), 120).unwrap();
    assert_eq!(
        running(&manager, "server.toml"),
        "max_retries = 4\n# max_retries.a = 1\n"
    );
    assert_eq!(manager.generations.current().unwrap(), Some(next.revision));
}

/// A broken text that reaches the edit is refused and recorded as `failed`: a value whose
/// dotted key reaches over a broken value, and a batch that writes a broken file and then sets
/// a key of it. The running revision stays, and the next command lands. Each panicked
/// `toml_edit` 0.23.10 before the strict read of `toml_text`.
#[test]
fn a_broken_text_in_a_command_is_a_failed_row_and_the_next_command_lands() {
    let (_dir, manager) = manager();
    let running_before = manager.adopt(100).unwrap().expect("a revision");
    let set = |value: &str| Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: value.into(),
    };
    let cases = [
        ("value", set("=\nvalue.a = 1"), "max_retries"),
        (
            "batch",
            Payload::Batch(vec![replace("server.toml", "==\n.="), set("4")]),
            "content",
        ),
    ];
    for (name, payload, field) in cases {
        let refused = manager
            .submit(command(name, payload), 110)
            .expect_err("a broken text");
        match &refused {
            CommandError::Invalid(error) => {
                assert_eq!(error.setting.as_deref(), Some(field), "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
        let row = manager.command_of(&id(name)).unwrap().expect("a row");
        assert_eq!(row.state, CommandState::Failed, "{name}");
        assert_eq!(manager.generations.current().unwrap(), Some(running_before));
    }
    let next = manager.submit(command("next", set("4")), 120).unwrap();
    assert_eq!(manager.generations.current().unwrap(), Some(next.revision));
    assert!(running(&manager, "server.toml").contains("\nmax_retries = 4\n"));
}

/// An `Unset` of a key of `[zones]` takes the key out of the table and puts its commented line
/// back under the header, which stays. An `Unset` of a setting that the file does not hold and
/// that `server.toml` cannot hold meets the refusal of a `Set` of it, and one that the file can
/// hold is no change. An `Unset` of a table of the file is refused, whether the file holds it
/// or not.
#[test]
fn an_unset_reaches_a_key_of_a_table_and_refuses_an_unknown_key() {
    let (_dir, manager) = manager();
    let path = PathBuf::from("server.toml");
    let set = Payload::Set {
        path: path.clone(),
        setting: "zones.retry".into(),
        value: "60".into(),
    };
    manager.submit(command("set", set), 100).unwrap();
    let unset = |setting: &str| Payload::Unset {
        path: path.clone(),
        setting: setting.into(),
    };
    let applied = manager
        .submit(command("unset", unset("zones.retry")), 110)
        .unwrap();
    let text = running(&manager, "server.toml");
    assert!(text.contains("\n[zones]\n"), "{text}");
    assert!(text.contains("\n# retry = 900\n"), "{text}");
    assert!(!text.contains("\nretry = 60"), "{text}");
    let snapshot = manager.snapshot_of(applied.revision).unwrap();
    assert_eq!(snapshot.server.zone_defaults().soa_times()[2], 900);
    for setting in ["nosuch", "zones.nosuch"] {
        let error = manager
            .submit_if_changed(command(setting, unset(setting)), 120)
            .expect_err("not a setting of server.toml");
        assert!(matches!(&error, CommandError::Invalid(_)), "{error}");
        assert!(error.to_string().contains("unknown field"), "{error}");
    }
    // A table of the file, held or not, is refused whole. An array of tables that the file
    // does not hold has no block to take out.
    let error = manager
        .submit_if_changed(command("zones", unset("zones")), 125)
        .expect_err("a table of server.toml");
    assert!(error.to_string().contains("is a table"), "{error}");
    for setting in ["forward", "negative_trust_anchor"] {
        let error = manager
            .submit_if_changed(command(setting, unset(setting)), 125)
            .expect_err("no block to take out");
        assert!(
            matches!(error, CommandError::AlreadyApplied(_)),
            "{error:?}"
        );
    }
    let again = manager
        .submit_if_changed(command("again", unset("zones.expire")), 130)
        .expect_err("nothing to take out");
    assert!(
        matches!(again, CommandError::AlreadyApplied(_)),
        "{again:?}"
    );
}

/// An `Unset` is a member of a batch like any other change: a `Set` of one setting and an
/// `Unset` of another make one revision. Where the `Set` is refused, neither lands, and the
/// file stays as it was.
#[test]
fn an_unset_in_a_batch_is_one_revision_with_the_rest() {
    let (_dir, manager) = manager();
    let set = |setting: &str, value: &str| Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: setting.into(),
        value: value.into(),
    };
    manager
        .submit(command("ttl", set("minimum_ttl", "60")), 100)
        .unwrap();
    let unset = Payload::Unset {
        path: PathBuf::from("server.toml"),
        setting: "minimum_ttl".into(),
    };
    let before = running(&manager, "server.toml");
    assert!(before.contains("\nminimum_ttl = 60\n"), "{before}");
    let refused = Payload::Batch(vec![set("max_retries", "99"), unset.clone()]);
    manager
        .submit(command("refused", refused), 110)
        .expect_err("max_retries is out of its range");
    assert_eq!(running(&manager, "server.toml"), before);
    let batch = Payload::Batch(vec![set("max_retries", "4"), unset]);
    let applied = manager.submit(command("batch", batch), 120).unwrap();
    let text = running(&manager, "server.toml");
    assert!(text.contains("\nmax_retries = 4\n"), "{text}");
    assert!(!text.contains("\nminimum_ttl = "), "{text}");
    let snapshot = manager.snapshot_of(applied.revision).unwrap();
    assert_eq!(snapshot.server.max_retries(), 4);
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
}

/// A `Set` of a list of tables replaces every `[[forward]]` block of `server.toml` through a
/// `Command`, and the snapshot serves the list sent. The same list again is no change, and an
/// `Unset` takes every block out and keeps the comment above the first. In a batch with a
/// scalar, the list is one revision with it, and a bad entry refuses both.
#[test]
fn a_list_of_tables_replaces_the_blocks_through_a_command() {
    let (_dir, manager) = manager();
    let text = "max_retries = 4\n\n# home\n[[forward]]\nsuffix = \"a.lan\"\n\
                to = [\"192.0.2.1\"]\n";
    manager
        .submit(command("file", replace("server.toml", text)), 100)
        .unwrap();
    let set = |value: &str| Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "forward".into(),
        value: value.into(),
    };
    let scalar = Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: "5".into(),
    };
    let two = r#"[{ to = ["192.0.2.2"], suffix = "b.lan", dnssec = "validate" }, { suffix = "c.lan", to = ["192.0.2.3"], rebind_protection = false }]"#;
    let bad = r#"[{ suffix = "b.lan", to = ["192.0.2.2"], nosuch = 1 }]"#;
    let held = running(&manager, "server.toml");
    let refused = Payload::Batch(vec![scalar.clone(), set(bad)]);
    let error = manager
        .submit(command("bad", refused), 110)
        .expect_err("an unknown key of a forward");
    assert!(error.to_string().contains("nosuch"), "{error}");
    assert_eq!(running(&manager, "server.toml"), held);
    let batch = Payload::Batch(vec![scalar, set(two)]);
    let applied = manager.submit(command("two", batch), 120).unwrap();
    assert_eq!(
        running(&manager, "server.toml"),
        "max_retries = 5\n\n# home\n[[forward]]\nsuffix = \"b.lan\"\nto = [\"192.0.2.2\"]\n\n\
         [[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.3\"]\nrebind_protection = false\n"
    );
    let snapshot = manager.snapshot_of(applied.revision).unwrap();
    let suffixes: Vec<String> = snapshot
        .server
        .forwards()
        .iter()
        .map(|forward| forward.suffix().to_string())
        .collect();
    assert_eq!(suffixes, ["b.lan.", "c.lan."]);
    let same = r#"[{ suffix = "b.lan", to = ["192.0.2.2:53"] }, { suffix = "c.lan", to = ["192.0.2.3"], rebind_protection = false, dnssec = "validate" }]"#;
    let again = manager
        .submit_if_changed(command("same", set(same)), 130)
        .expect_err("the list of the file");
    assert!(
        matches!(again, CommandError::AlreadyApplied(_)),
        "{again:?}"
    );
    let unset = Payload::Unset {
        path: PathBuf::from("server.toml"),
        setting: "forward".into(),
    };
    let gone = manager.submit(command("unset", unset), 140).unwrap();
    assert_eq!(
        running(&manager, "server.toml"),
        "max_retries = 5\n\n# home\n"
    );
    let snapshot = manager.snapshot_of(gone.revision).unwrap();
    assert!(snapshot.server.forwards().iter().next().is_none());
}

/// A dotted setting writes the table it names and no empty header above it.
/// A key may hold a dot, and the path is parsed the way TOML parses one. No file
/// today needs that, and `clients.toml` and the zone files will.
#[test]
fn a_dotted_setting_writes_one_table() {
    let after = set_in_text(
        std::path::Path::new("clients.toml"),
        "",
        "group.\"the.kids\".block",
        "\"strict\"",
    )
    .unwrap();

    assert_eq!(after, "[group.\"the.kids\"]\nblock = \"strict\"\n");
    let document: toml_edit::DocumentMut = after.parse().unwrap();
    assert_eq!(
        document["group"]["the.kids"]["block"].as_str(),
        Some("strict"),
        "{after}"
    );
}

/// A key of a table that the file documents and leaves commented brings the commented header
/// and the commented line of the key to life in place. The banner stays the first line, the
/// table stands where the file documents it, and the other settings stay at the top level. A
/// table added by the document edit landed above the banner of a file of comments, and every
/// setting after it fell under the table. Review found it.
#[test]
fn a_key_of_a_commented_table_is_written_in_place() {
    let documented = concat!(
        "#: banner\n",
        "\n",
        "# max_retries = 2\n",
        "\n",
        "# [zones]\n",
        "\n",
        "#: prose\n",
        "# default_ttl = 3600\n",
        "# retry = 900\n",
    );
    let path = std::path::Path::new("server.toml");
    let after = set_in_text(path, documented, "zones.default_ttl", "600").unwrap();
    assert_eq!(
        after,
        documented
            .replace("# [zones]", "[zones]")
            .replace("# default_ttl = 3600", "default_ttl = 600")
    );
    let later = set_in_text(path, &after, "max_retries", "4").unwrap();
    let document: toml_edit::DocumentMut = later.parse().unwrap();
    assert_eq!(document["max_retries"].as_integer(), Some(4), "{later}");
    assert_eq!(
        document["zones"]["default_ttl"].as_integer(),
        Some(600),
        "{later}"
    );
    assert!(later.starts_with("#: banner\n"), "{later}");
    let another = set_in_text(path, &later, "zones.retry", "60").unwrap();
    let document: toml_edit::DocumentMut = another.parse().unwrap();
    assert_eq!(
        document["zones"]["retry"].as_integer(),
        Some(60),
        "{another}"
    );
}

/// Two keys of a commented table in a row, on a file written with CRLF: the first brings the
/// header and its line to life, and the second brings its own commented line to life under
/// the table that is live now. No commented default stays beside its key, and every line keeps
/// its CRLF. The second key went through the edit of the document, which left `# retry = 900`
/// and wrote a bare LF. Review found it.
#[test]
fn two_keys_of_a_commented_table_keep_the_file_as_it_was() {
    let documented = "#: banner\r\n# [zones]\r\n# default_ttl = 3600\r\n# retry = 900\r\n";
    let path = std::path::Path::new("server.toml");
    let first = set_in_text(path, documented, "zones.default_ttl", "600").unwrap();
    let second = set_in_text(path, &first, "zones.retry", "60").unwrap();
    assert_eq!(
        second,
        "#: banner\r\n[zones]\r\ndefault_ttl = 600\r\nretry = 60\r\n"
    );
    assert!(!second.replace("\r\n", "").contains('\n'), "{second:?}");
}

/// A key of `[zones]` on the file as it ships brings the commented `# [zones]` and the commented
/// line of the key to life in place. The banner stays the first line, the table stands where
/// the file documents it, the file reads with the value, and a later change of another setting
/// still reads. A table added by the document edit landed above the banner, and every setting
/// after it fell under the table. Review found it.
#[test]
fn a_key_of_zones_is_written_in_place_in_the_shipped_file() {
    let shipped = crate::ConfigFile::Server.default_text();
    let path = std::path::Path::new("server.toml");
    let after = set_in_text(path, shipped, "zones.default_ttl", "600").unwrap();

    let before: Vec<&str> = shipped.lines().collect();
    let lines: Vec<&str> = after.lines().collect();
    assert_eq!(lines.len(), before.len());
    assert_eq!(lines[0], before[0], "the banner moved");
    let header = before
        .iter()
        .position(|line| *line == "# [zones]")
        .expect("the file documents the table");
    assert_eq!(lines[header], "[zones]");
    let key = lines
        .iter()
        .position(|line| line.starts_with("default_ttl"))
        .expect("the key is written");
    assert!(key > header && lines[key] == "default_ttl = 600", "{after}");

    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, path).unwrap()
    };
    assert_eq!(read(&after).zone_defaults().default_ttl(), 600);
    let later = set_in_text(path, &after, "store_names", "false").unwrap();
    let server = read(&later);
    assert!(!server.store_names());
    assert_eq!(server.zone_defaults().default_ttl(), 600);
    let another = set_in_text(path, &later, "zones.retry", "60").unwrap();
    assert_eq!(read(&another).zone_defaults().soa_times()[2], 60);
}

/// A key of `[zones]` that the file as it ships documents in prose alone, with no commented
/// line, because it has no default: `ns_ttl` and `name_server`. The commented `# [zones]`
/// comes to life in place, and the key goes under the paragraph that names it, set apart by a
/// blank line. The banner stays first, the file grows by those two lines alone, and it reads
/// with the value. A key of the live table after it still lands. The change was refused before,
/// because no commented `# ns_ttl =` line stood under the header. Review found it.
#[test]
fn a_key_documented_in_prose_alone_is_written_under_its_paragraph() {
    let shipped = crate::ConfigFile::Server.default_text();
    let path = std::path::Path::new("server.toml");
    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, path).unwrap()
    };
    let before: Vec<&str> = shipped.lines().collect();
    let header = before
        .iter()
        .position(|line| *line == "# [zones]")
        .expect("the file documents the table");
    for (key, value, named) in [
        ("ns_ttl", "86400", "such as ns_ttl = 86400"),
        (
            "name_server",
            "\"ns1.example.net\"",
            "such as name_server = \"ns1.example.net\"",
        ),
    ] {
        let after = set_in_text(path, shipped, &format!("zones.{key}"), value).unwrap();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), before.len() + 2, "{key}:\n{after}");
        assert_eq!(lines[0], before[0], "{key}: the banner moved");
        assert_eq!(lines[header], "[zones]", "{key}");
        let paragraph = before
            .iter()
            .position(|line| line.starts_with("#:") && line.contains(named))
            .expect("the paragraph that names the key");
        let end = (paragraph..before.len())
            .find(|at| !before[*at].starts_with("#:"))
            .unwrap();
        // The paragraph, its blank line, the key, and a new blank line before the next.
        assert_eq!(before[end], "", "{key}");
        assert_eq!(lines[end], "", "{key}");
        assert_eq!(lines[end + 1], format!("{key} = {value}"), "{key}");
        assert_eq!(lines[end + 2], "", "{key}");
        assert_eq!(lines[end + 3], before[end + 1], "{key}");
        let server = read(&after);
        match key {
            "ns_ttl" => assert_eq!(server.zone_defaults().ns_ttl(), Some(86400)),
            _ => assert_eq!(
                server
                    .zone_defaults()
                    .name_server()
                    .map(ToString::to_string),
                Some(String::from("ns1.example.net."))
            ),
        }
        let later = set_in_text(path, &after, "zones.default_ttl", "600").unwrap();
        assert_eq!(read(&later).zone_defaults().default_ttl(), 600, "{key}");
    }
    // One paragraph that names the key on two of its lines is one paragraph, and the key goes
    // after it. A key with a sign of a key before it, as `old-ns_ttl = 60`, names another key.
    let twice = "#: banner\n\n# [zones]\n\n#: Use ns_ttl = 60 for a test,\n\
                 #: or ns_ttl = 86400 to keep.\n\n#: The next.\n\n# retry = 900\n";
    assert_eq!(
        set_in_text(path, twice, "zones.ns_ttl", "60").unwrap(),
        "#: banner\n\n[zones]\n\n#: Use ns_ttl = 60 for a test,\n#: or ns_ttl = 86400 to \
         keep.\n\nns_ttl = 60\n\n#: The next.\n\n# retry = 900\n"
    );
    let other = "#: banner\n\n# [zones]\n\n#: Such as old-ns_ttl = 60.\n\n# retry = 900\n";
    assert_eq!(
        set_in_text(path, other, "zones.ns_ttl", "60").unwrap(),
        "#: banner\n\n[zones]\nns_ttl = 60\n\n#: Such as old-ns_ttl = 60.\n\n\
         # retry = 900\n"
    );
    // A key that no paragraph names goes right under the header that comes to life.
    let bare = "#: banner\n\n# [zones]\n\n#: prose\n\n# retry = 900\n";
    assert_eq!(
        set_in_text(path, bare, "zones.ns_ttl", "60").unwrap(),
        "#: banner\n\n[zones]\nns_ttl = 60\n\n#: prose\n\n# retry = 900\n"
    );
}

/// A setting at the top of the file that the file as it ships documents in prose alone, with no
/// commented line, because it has no default of its own: `forwarder_timeout_ms` and
/// `forwarder_retries`. A first change writes the key right under the paragraph that names it.
/// The banner stays the first line, the file grows by that line alone, it reads with the value,
/// and a later change of another setting keeps it. A `null` of it gives back the file as it shipped. The document edit wrote
/// the key above the banner. Where no one paragraph names the setting, the document
/// edit still writes it, and the file reads.
#[test]
fn a_setting_documented_in_prose_alone_is_written_under_its_paragraph() {
    let shipped = crate::ConfigFile::Server.default_text();
    let path = std::path::Path::new("server.toml");
    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, path).unwrap()
    };
    let before: Vec<&str> = shipped.lines().collect();
    for (key, value) in [("forwarder_timeout_ms", "500"), ("forwarder_retries", "1")] {
        let after = set_in_text(path, shipped, key, value).unwrap();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), before.len() + 1, "{key}:\n{after}");
        assert_eq!(lines[0], before[0], "{key}: the banner moved");
        let named = format!("{key} = {value}");
        let paragraph = before
            .iter()
            .position(|line| line.starts_with("#:") && line.contains(&named))
            .expect("the paragraph that names the key with this example");
        let end = (paragraph..before.len())
            .find(|at| !before[*at].starts_with("#:"))
            .unwrap();
        // The paragraph, the key right under it, and the blank line of the paragraph.
        assert_eq!(before[end], "", "{key}");
        assert_eq!(lines[..end], before[..end], "{key}");
        assert_eq!(lines[end], named, "{key}");
        assert_eq!(lines[end + 1..], before[end..], "{key}");
        // A `null` then gives the file back as it shipped.
        let unset = Payload::Unset {
            path: std::path::PathBuf::from("server.toml"),
            setting: key.into(),
        };
        assert_eq!(edit_text(path, &after, &unset).unwrap(), shipped, "{key}");
        let later = set_in_text(path, &after, "store_names", "false").unwrap();
        assert_eq!(
            read(&later),
            read(&format!("{key} = {value}\nstore_names = false\n")),
            "{key}"
        );
    }
    // A file written with CRLF stays that way.
    let crlf = "#: banner\r\n\r\n#: as forwarder_retries = 1\r\n\r\n# max_retries = 2\r\n";
    assert_eq!(
        set_in_text(path, crlf, "forwarder_retries", "3").unwrap(),
        "#: banner\r\n\r\n#: as forwarder_retries = 1\r\nforwarder_retries = 3\r\n\r\n\
         # max_retries = 2\r\n"
    );
    // A paragraph that ends the file with no line end: the document edit, so a `null` after the
    // change gives back the same bytes.
    let unterminated = "#: forwarder_retries = 1";
    let written = set_in_text(path, unterminated, "forwarder_retries", "3").unwrap();
    assert_eq!(written, "forwarder_retries = 3\n#: forwarder_retries = 1");
    let unset = Payload::Unset {
        path: std::path::PathBuf::from("server.toml"),
        setting: String::from("forwarder_retries"),
    };
    assert_eq!(edit_text(path, &written, &unset).unwrap(), unterminated);
    // Two paragraphs that name it, or none: the document edit, and the file reads.
    for text in [
        "#: banner\n\n#: as forwarder_retries = 1\n\n#: or forwarder_retries = 2\n",
        "#: banner\n\n#: prose\n\n# max_retries = 2\n",
    ] {
        let written = set_in_text(path, text, "forwarder_retries", "3").unwrap();
        assert_eq!(
            written,
            format!("forwarder_retries = 3\n{text}"),
            "{text:?}"
        );
        assert_eq!(read(&written).forwarder_retries(), 3);
    }
}

/// A list of rules of transfers in the file as it ships writes `[[zones.transfer.allow]]` at
/// the end, so `zones` is a table with no header of its own. A key of `[zones]` after it brings
/// the commented `# [zones]` and the line of the key to life in place, as in the file with no
/// list. The edit of the document wrote `[zones]` above the banner. The files with no usable
/// commented header are in the next test.
#[test]
fn a_key_of_zones_after_the_rules_of_transfers_is_written_in_place() {
    let shipped = crate::ConfigFile::Server.default_text();
    let path = std::path::Path::new("server.toml");
    let set = |text: &str, setting: &str, value: &str| {
        let payload = Payload::Set {
            path: std::path::PathBuf::from("server.toml"),
            setting: setting.to_owned(),
            value: value.to_owned(),
        };
        edit_text(path, text, &payload).unwrap()
    };
    let rules = set(
        shipped,
        "zones.transfer.allow",
        r#"[{ from = ["192.0.2.53"] }]"#,
    );
    assert!(
        rules.starts_with(shipped),
        "the rules go at the end: {rules}"
    );
    let after = set(&rules, "zones.default_ttl", "600");

    let before: Vec<&str> = rules.lines().collect();
    let lines: Vec<&str> = after.lines().collect();
    assert_eq!(lines.len(), before.len(), "{after}");
    let header = before
        .iter()
        .position(|line| *line == "# [zones]")
        .expect("the file documents the table");
    assert_eq!(
        lines[..header],
        before[..header],
        "the text above the table moved"
    );
    assert_eq!(lines[header], "[zones]");
    let key = lines
        .iter()
        .position(|line| line.starts_with("default_ttl"))
        .expect("the key is written");
    assert!(key > header && lines[key] == "default_ttl = 600", "{after}");

    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, path).unwrap()
    };
    let networks = |server: &crate::Server| -> Vec<Vec<String>> {
        let rules = server.zone_defaults().transfer().rules();
        rules
            .iter()
            .map(|rule| rule.networks().iter().map(ToString::to_string).collect())
            .collect()
    };
    let server = read(&after);
    assert_eq!(server.zone_defaults().default_ttl(), 600);
    assert_eq!(networks(&server), [vec!["192.0.2.53"]]);
    let another = set(&after, "zones.retry", "60");
    let server = read(&another);
    assert_eq!(server.zone_defaults().soa_times()[2], 60);
    assert_eq!(server.zone_defaults().default_ttl(), 600);
    assert_eq!(networks(&server), [vec!["192.0.2.53"]]);
    assert!(another.starts_with(&shipped[..shipped.find("# [zones]").unwrap()]));
}

/// Where `zones` stands only in the headers of its blocks, a key of `[zones]` keeps the order
/// of the text. With no commented `# [zones]`, the header and the key go right above the first
/// block, below a banner or any other text. A commented header with a comment after it comes to
/// life with its comment. The edit of the document wrote `[zones]` above the banner in both.
/// Breaks: no header above the blocks, and a commented header matched only without a comment.
#[test]
fn a_key_of_zones_beside_its_blocks_keeps_the_order_of_the_text() {
    let path = std::path::Path::new("server.toml");
    let blocks = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    for (before, after) in [
        (
            format!("#: server banner\n{blocks}"),
            format!("#: server banner\n[zones]\ndefault_ttl = 600\n\n{blocks}"),
        ),
        (
            format!("max_retries = 4\n\n# the rack\n{blocks}"),
            format!("max_retries = 4\n\n# the rack\n[zones]\ndefault_ttl = 600\n\n{blocks}"),
        ),
        (
            format!("#: banner\n\n# [zones] # defaults\n\n# default_ttl = 3600\n\n{blocks}"),
            format!("#: banner\n\n[zones] # defaults\n\ndefault_ttl = 600\n\n{blocks}"),
        ),
        (
            format!("#: banner\r\n{}", blocks.replace('\n', "\r\n")),
            format!(
                "#: banner\r\n[zones]\r\ndefault_ttl = 600\r\n\r\n{}",
                blocks.replace('\n', "\r\n")
            ),
        ),
    ] {
        let written = set_in_text(path, &before, "zones.default_ttl", "600").unwrap();
        assert_eq!(written, after, "{before:?}");
        let raw: crate::raw::Server = toml::from_str(&written).unwrap();
        let server = crate::Server::validate(raw, path).unwrap();
        assert_eq!(server.zone_defaults().default_ttl(), 600);
        assert_eq!(server.zone_defaults().transfer().rules().len(), 1);
    }
}

/// A key of a table that the file neither holds nor documents is refused, and so is one whose
/// commented header would take a setting written below it into the table.
#[test]
fn a_key_of_a_table_with_nowhere_to_go_is_refused() {
    let path = std::path::Path::new("server.toml");
    let why = set_in_text(path, "#: prose\n\n# max_retries = 2\n", "zones.retry", "60")
        .unwrap_err()
        .to_string();
    assert!(why.contains("no commented `# [zones]`"), "{why}");
    let taken = "#: prose\n# [zones]\n# retry = 900\nmax_retries = 4\n";
    let why = set_in_text(path, taken, "zones.retry", "60")
        .unwrap_err()
        .to_string();
    assert!(why.contains("zones.retry"), "{why}");
}

/// A setting the file documents and leaves commented is brought to life where
/// it is documented, rather than added above the file's own banner.
#[test]
fn a_first_change_replaces_the_commented_default() {
    let text = concat!(
        "#: server.toml - how this server resolves.\n",
        "\n",
        "#: How many times to ask again.\n",
        "\n",
        "# max_retries = 2\n",
    );
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        text,
        "max_retries",
        "4",
    )
    .unwrap();

    assert_eq!(
        after,
        concat!(
            "#: server.toml - how this server resolves.\n",
            "\n",
            "#: How many times to ask again.\n",
            "\n",
            "max_retries = 4\n",
        )
    );
}

/// A setting that is already written is edited in place, and the commented
/// line somewhere else in the file is left alone. Two candidates make the
/// choice a guess, so the document edit takes it.
#[test]
fn a_setting_that_is_written_is_not_looked_for_in_the_comments() {
    let text = "# max_retries = 2\nmax_retries = 3\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        text,
        "max_retries",
        "4",
    )
    .unwrap();
    assert_eq!(after, "# max_retries = 2\nmax_retries = 4\n");

    let twice = "# max_retries = 2\n# max_retries = 5\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        twice,
        "max_retries",
        "4",
    )
    .unwrap();
    assert!(after.contains("max_retries = 4"), "{after}");
    assert!(after.contains("# max_retries = 2"), "{after}");
}

/// A commented setting under a table header documents that table's setting,
/// not the one being changed, so it is left alone.
#[test]
fn a_commented_line_inside_a_table_is_not_the_one_to_uncomment() {
    let text = "[somewhere]\n# max_retries = 2\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        text,
        "max_retries",
        "4",
    )
    .unwrap();

    assert!(after.contains("# max_retries = 2"), "{after}");
    let document: toml_edit::DocumentMut = after.parse().unwrap();
    assert!(document.get("max_retries").is_some(), "{after}");
}

/// A value that carries a line break is refused rather than cut down to its first line.
///
/// Uncommenting builds text rather than editing a document, so whatever follows the break
/// used to land on its own line: a second setting, or a table header and a table under it.
/// Both are legal TOML, so the file validated and the change landed while the audit row
/// named one setting. Reading the first value alone was the other outcome, and it accepted
/// a payload asking for two changes. Found by review.
#[test]
fn a_value_that_is_more_than_one_value_is_refused() {
    let text = "# max_retries = 2\n# cache_bytes = 67108864\n";
    for value in [
        "4\nmax_udp_payload = 512",
        "4\n[somewhere]\nkey = 1",
        "4 # a note\ncache_bytes = 1",
    ] {
        let refused = set_in_text(
            std::path::Path::new("server.toml"),
            text,
            "max_retries",
            value,
        )
        .expect_err("that is two settings");
        assert!(
            refused.to_string().contains("more than one value"),
            "{refused}"
        );
    }

    // The writing is held to the same promise, on its own. The value check above is what
    // refuses these payloads today, so this calls the check the write goes through
    // rather than reaching it through a payload. Review asked for that.
    let before: toml_edit::DocumentMut = "max_retries = 3\n".parse().expect("legal TOML");
    for after in [
        "max_retries = 4\nmax_udp_payload = 512\n",
        "max_retries = 4\n[somewhere]\nkey = 1\n",
    ] {
        let after: toml_edit::DocumentMut = after.parse().expect("legal TOML");
        assert!(
            !only_this_setting_arrived(&before, &after, "max_retries"),
            "a second key arrived with the one that was asked for"
        );
    }
    let after: toml_edit::DocumentMut = "max_retries = 3\ncache_bytes = 1\n"
        .parse()
        .expect("legal TOML");
    assert!(only_this_setting_arrived(&before, &after, "cache_bytes"));

    // And one value still lands, whichever way it is spelled. A multi-line array holds
    // its line breaks inside one value, so it is not what the refusal is about.
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        "# forwarders = [\"1.1.1.1\"]\n",
        "forwarders",
        "[\n  \"1.1.1.1\",\n  \"9.9.9.9\",\n]",
    )
    .expect("one value, written over several lines");
    let document: toml_edit::DocumentMut = after.parse().expect("legal TOML");
    assert_eq!(document.as_table().len(), 1, "{after}");
    assert!(after.contains("9.9.9.9"), "{after}");
}

/// The commit runs before the publish, so a hook sees the generation before
/// this one still published and a reader never sees a revision the query path
/// is not running yet.
#[test]
fn the_commit_runs_before_the_snapshot_is_published() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let seen = Arc::new(Mutex::new(Vec::new()));

    let manager = manager.with_live(Arc::clone(&live)).with_commit({
        let live = Arc::clone(&live);
        let seen = Arc::clone(&seen);
        Box::new(move |snapshot: &Snapshot| {
            seen.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((snapshot.revision, live.revision()));
        })
    });

    manager.adopt(100).unwrap();
    manager
        .submit(command("c1", replace("server.toml", "# a change\n")), 200)
        .unwrap();

    let seen = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(
        seen,
        vec![(1, Live::NOTHING_PUBLISHED), (2, 1)],
        "the snapshot was published before the commit ran"
    );
    assert_eq!(live.revision(), 2);
}

/// A generation the last run staged is not activated when this machine cannot
/// serve it now. The pointer stays where it is, so the server starts on what it
/// was running, and the row says why.
#[cfg(debug_assertions)]
#[test]
fn a_staged_generation_this_machine_cannot_serve_is_written_off() {
    let (_dir, manager) = manager();
    manager
        .submit(command("c1", replace("server.toml", "# first\n")), 100)
        .unwrap();

    // Staged, recorded as staged, and the pointer not moved: what a crash
    // between the two leaves.
    let mut files = manager.current_files(Some(1)).unwrap();
    files.insert(
        PathBuf::from("server.toml"),
        (b"# staged\n".to_vec(), Scope::Shared),
    );
    let staged = manager
        .generations
        .stage(2, Some(1), &files, Vec::new())
        .unwrap();
    let generation = staged.generation().clone();
    drop(staged);
    manager
        .control
        .record(
            &id("c2"),
            &api(),
            "replace server.toml",
            UnixSeconds::new(200),
        )
        .unwrap();
    manager
        .control
        .stage_again_for_tests(&id("c2"), &generation.to_bytes().unwrap());

    // A preflight that refuses, which is what a port taken while the server was
    // down looks like.
    let manager = manager.with_preflight(Box::new(|_: &Snapshot| {
        Err(crate::MachineRefusal::Bind(
            "127.0.0.1:5300 is already in use".to_string(),
        ))
    }));
    let recovered = manager.recover(300).unwrap();

    assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
    assert!(
        recovered.unfinishable[0].1.contains("already in use"),
        "{recovered:?}"
    );
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(1),
        "the pointer moved to a generation nothing can serve"
    );
    let row = manager
        .audit(0, 10)
        .unwrap()
        .into_iter()
        .find(|row| row.id == id("c2"))
        .expect("the command is in the log");
    assert_eq!(row.state, CommandState::Failed);
    assert!(
        row.problem
            .as_deref()
            .unwrap_or_default()
            .contains("in use"),
        "{row:?}"
    );
}

/// A comment after a value belongs to the value, and an edit keeps it.
#[test]
fn an_inline_comment_survives_an_edit() {
    let text = "# above\nmax_retries = 3 # and why\nlatency_alpha = 20\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        text,
        "max_retries",
        "4",
    )
    .expect("4 is a number this file can hold");

    assert_eq!(
        after,
        "# above\nmax_retries = 4 # and why\nlatency_alpha = 20\n"
    );
}

/// Text this file cannot hold is refused with the setting named, and the file
/// is not touched.
#[test]
fn a_value_that_is_not_toml_is_refused_by_the_edit() {
    let error = set_in_text(
        std::path::Path::new("server.toml"),
        "max_retries = 3\n",
        "max_retries",
        "= = =",
    )
    .expect_err("that is not a value");
    assert!(matches!(error, CommandError::Invalid(_)), "{error}");
}

/// A key the client chose answers for the change it was sent with, and for no
/// other. The revision is not in it, so a retry after the revision moved is
/// still the same command.
#[test]
fn a_client_key_is_bound_to_what_it_asked_for() {
    let set = |value: &str| Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: String::from("max_retries"),
        value: String::from(value),
    };

    assert_eq!(
        command_id_for_key("api", "k", &set("4")),
        command_id_for_key("api", "k", &set("4")),
        "a retry became a second command"
    );
    assert_ne!(
        command_id_for_key("api", "k", &set("4")),
        command_id_for_key("api", "k", &set("5")),
        "one key answered for two different changes"
    );
    assert_ne!(
        command_id_for_key("api", "k", &set("4")),
        command_id_for_key("api", "other", &set("4")),
    );
    // And a derived identifier is not a chosen one, whatever the revision.
    assert_ne!(
        command_id_for_key("api", "k", &set("4")),
        command_id("api", &set("4"), 0)
    );
}

mod closed;
