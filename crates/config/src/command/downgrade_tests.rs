//! The gate of a weaker channel: the strength of each side, the order of the gate before the
//! record and before the check of a stale tag, in a save and in a dry run, and the candidate that it
//! hands to the stage. Each refusal stands beside its control.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use super::*;
use crate::command::tests::{against, command, manager};
use crate::command::{Against, CommandError, Payload};
use settings::live::Live;

/// A pin of the tests, in padded standard base64 of 32 octets.
fn pin(fill: u8) -> String {
    format!("\"{}\"", dns_proto::KeyPin::new([fill; 32]))
}

const META: &str = "zones/corp/zone.toml";

/// The `zone.toml` of a secondary over TLS, with `rest` after its primaries.
fn secondary(rest: &str) -> String {
    format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n{rest}"
    )
}

fn set(setting: &str, value: &str) -> Payload {
    Payload::Set {
        path: PathBuf::from(META),
        setting: setting.to_owned(),
        value: value.to_owned(),
    }
}

fn unset(setting: &str) -> Payload {
    Payload::Unset {
        path: PathBuf::from(META),
        setting: setting.to_owned(),
    }
}

/// A manager whose running revision holds the zone `corp` with its own pinned TLS list, and that
/// revision. It publishes no snapshot, so the gate reads the files of the running revision.
fn pinned() -> (tempfile::TempDir, ConfigManager, u64) {
    let (dir, manager) = manager();
    made(
        dir,
        manager,
        &secondary(&format!("primary_pins = [{}]\n", pin(1))),
    )
}

/// [`pinned`] with a live snapshot of each revision that it makes, so the gate reads no file.
fn pinned_live() -> (tempfile::TempDir, ConfigManager, u64) {
    let (dir, manager) = manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    made(
        dir,
        manager,
        &secondary(&format!("primary_pins = [{}]\n", pin(1))),
    )
}

/// `manager` with the zone `corp` of `meta` made, and the revision that made it.
fn made(
    dir: tempfile::TempDir,
    manager: ConfigManager,
    meta: &str,
) -> (tempfile::TempDir, ConfigManager, u64) {
    let create = Payload::CreateFile {
        path: PathBuf::from(META),
        content: meta.to_owned(),
    };
    let applied = manager
        .submit(command("make", create), UnixSeconds::new(100))
        .unwrap();
    (dir, manager, applied.revision.value())
}

/// The rows of the ledger and the number that the next revision gets.
fn ledger(manager: &ConfigManager) -> (usize, u64) {
    let rows = manager.audit(UnixSeconds::new(0), 10_000).unwrap().len();
    (rows, manager.control.next_revision().unwrap().value())
}

/// The file `name` of the generation of `revision`, which a test damages and puts back.
fn generation_file(manager: &ConfigManager, revision: u64, name: &str) -> PathBuf {
    manager
        .generations
        .directory(Revision::new(revision))
        .join(name)
}

/// Write `bytes` over `path`, a file of a generation, which the server writes read only.
fn overwrite(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// `command` named `name` with the precondition `revision`.
fn sent(name: &str, payload: Payload, revision: Option<Against>) -> Command {
    let mut command = command(name, payload);
    command.revision = revision;
    command
}

/// A weak tag alone, as the parse of `If-Match: W/"…"` gives it.
fn weak() -> Against {
    Against {
        tags: Vec::new(),
        said: String::from("If-Match W/\"1\""),
        named_strong: false,
    }
}

/// A strong tag that names no record of this server.
fn unknown() -> Against {
    Against {
        tags: Vec::new(),
        said: String::from("If-Match \"1\""),
        named_strong: true,
    }
}

/// The two weaker bodies: TLS to plain DNS, and pins to the chain.
fn weaker_bodies() -> [(&'static str, Payload); 2] {
    [
        (
            "plain",
            Payload::Batch(vec![
                set("primaries", "[\"192.0.2.53\"]"),
                unset("primary_pins"),
            ]),
        ),
        ("chain", unset("primary_pins")),
    ]
}

fn is_downgrade(outcome: &Result<impl std::fmt::Debug, CommandError>) -> bool {
    matches!(outcome, Err(CommandError::Downgrade { .. }))
}

/// Each weaker body is refused with no strong tag, in the save and in the dry run: no `If-Match`,
/// `*`, and weak tags alone. A strong tag that names no record and a stale strong tag meet the
/// check of a stale tag after the gate. The current tag takes it. The words name the zone and both
/// strengths. Breaks: the gate after the check of a stale tag, so weak tags alone get the stale
/// refusal; the strength of pins equal to that of the chain.
#[test]
fn a_weaker_change_needs_a_strong_tag_in_the_save_and_the_dry_run() {
    for (name, body) in weaker_bodies() {
        let (_dir, manager, revision) = pinned();
        let mut stale = against(&manager, revision);
        stale.tags[0].record[0] ^= 1;
        for (case, revision) in [("none", None), ("weak", Some(weak()))] {
            let change = sent(&format!("{name}-{case}"), body.clone(), revision);
            let checked = manager.check(&change, false, UnixSeconds::new(200)).outcome;
            assert!(is_downgrade(&checked), "{name} {case}: {checked:?}");
            let saved = manager.submit(change, UnixSeconds::new(200));
            assert!(is_downgrade(&saved), "{name} {case}: {saved:?}");
            let words = saved.unwrap_err().to_string();
            assert!(
                words.contains("zone corp from TLS or QUIC checked by pins"),
                "{words}"
            );
        }
        for (case, revision) in [("unknown", unknown()), ("stale", stale)] {
            let change = sent(&format!("{name}-{case}"), body.clone(), Some(revision));
            let checked = manager.check(&change, false, UnixSeconds::new(200)).outcome;
            assert!(
                matches!(checked, Err(CommandError::Stale { .. })),
                "{name} {case}: {checked:?}"
            );
            let saved = manager.submit(change, UnixSeconds::new(200));
            assert!(
                matches!(saved, Err(CommandError::Stale { .. })),
                "{name} {case}: {saved:?}"
            );
        }
        let current = Some(against(&manager, revision));
        let change = sent(&format!("{name}-current"), body.clone(), current);
        assert!(
            manager
                .check(&change, false, UnixSeconds::new(200))
                .outcome
                .is_ok(),
            "{name}"
        );
        manager.submit(change, UnixSeconds::new(200)).unwrap();
    }
}

/// The refusal of the gate records nothing: no row and no number of a revision, so the same id,
/// which a key gives, with the current tag is judged again and taken, at the next number. Once the
/// pins are back, a fresh id of the same body with no tag is refused again, and a repeat of the id
/// that was taken still gets its first answer, so the repeat is read before the gate. A change that
/// does not build, plain primaries that keep their pins, is refused by the save as before and
/// recorded: its repeat gets the recorded refusal. Breaks: the gate after the record of the
/// attempt; the gate before the read of a repeat.
#[test]
fn the_refusal_of_the_gate_records_nothing() {
    let (_dir, manager, revision) = pinned();
    let [(_, body), _] = weaker_bodies();
    let before = ledger(&manager);
    let refused = manager.submit(sent("keyed", body.clone(), None), UnixSeconds::new(200));
    assert!(is_downgrade(&refused), "{refused:?}");
    let refused = manager.submit(
        sent("keyed", body.clone(), Some(weak())),
        UnixSeconds::new(200),
    );
    assert!(is_downgrade(&refused), "{refused:?}");
    assert_eq!(ledger(&manager), before, "a row or a number of a revision");
    let current = Some(against(&manager, revision));
    let applied = manager
        .submit(
            sent("keyed", body.clone(), current.clone()),
            UnixSeconds::new(201),
        )
        .unwrap();
    assert_eq!(applied.revision, before.1);
    let pins = Payload::Batch(vec![
        set("primaries", "[\"tls://192.0.2.53\"]"),
        set("primary_pins", &format!("[{}]", pin(1))),
    ]);
    manager
        .submit(sent("pins-back", pins, None), UnixSeconds::new(202))
        .unwrap();
    let fresh = manager.submit(sent("fresh", body.clone(), None), UnixSeconds::new(203));
    assert!(is_downgrade(&fresh), "{fresh:?}");
    // The repeat, as it was taken and with no tag at all, which the gate alone would refuse now.
    for (at, tag) in [(204, current), (205, None)] {
        let again = manager.submit(sent("keyed", body.clone(), tag), UnixSeconds::new(at));
        assert!(
            matches!(&again, Err(CommandError::AlreadyApplied(first)) if first.revision == applied.revision),
            "{again:?}"
        );
    }
    // A list that keeps its pins on plain primaries does not build. The save refuses it and records
    // the refusal, as before.
    let (_dir, manager, revision) = pinned();
    let broken = set("primaries", "[\"192.0.2.53\"]");
    let first = manager.submit(sent("broken", broken.clone(), None), UnixSeconds::new(200));
    assert!(matches!(first, Err(CommandError::Invalid(_))), "{first:?}");
    let current = Some(against(&manager, revision));
    let repeat = manager.submit(sent("broken", broken, current), UnixSeconds::new(201));
    assert!(
        matches!(repeat, Err(CommandError::AlreadyFailed { .. })),
        "{repeat:?}"
    );
}

/// A change sent with no key meets the gate too, in the save with a base and without, and in its
/// dry run, and its refusal records nothing. So its repeat with the current tag is taken under its
/// own id, not as a new attempt of a refused one. Break: the gate in the path with a key alone.
#[test]
fn a_change_with_no_key_meets_the_gate() {
    for (name, body) in weaker_bodies() {
        let (_dir, manager, revision) = pinned();
        let before = ledger(&manager);
        let change = sent(name, body.clone(), None);
        let checked = manager
            .check_without_key(&change, UnixSeconds::new(200))
            .outcome;
        assert!(is_downgrade(&checked), "{name}: {checked:?}");
        for base in [None, Some(revision)] {
            let saved = manager.submit_without_key(
                change.clone(),
                base.map(Revision::new),
                UnixSeconds::new(200),
            );
            assert!(is_downgrade(&saved), "{name} {base:?}: {saved:?}");
        }
        assert_eq!(ledger(&manager), before, "{name}");
        let current = sent(name, body, Some(against(&manager, revision)));
        assert!(
            manager
                .check_without_key(&current, UnixSeconds::new(201))
                .outcome
                .is_ok(),
            "{name}"
        );
        let applied = manager
            .submit_without_key(
                current,
                Some(Revision::new(revision)),
                UnixSeconds::new(201),
            )
            .unwrap();
        assert_eq!(applied.id, change.id, "{name}");
        assert_eq!(applied.revision, before.1, "{name}");
    }
}

/// A build that the gate saw fail is the build that the save and the dry run refuse with, though
/// the failure is gone by the stage: here a damaged file of the running revision that the probe
/// between the gate and the stage puts back. So the weaker change with no tag stages nothing that
/// the gate did not check, and the refusal is recorded as before. Break: the gate drops a failed
/// build, and the save builds again, which stages the downgrade.
#[test]
fn a_build_that_failed_for_the_gate_is_the_one_refused() {
    let (_dir, manager, revision) = pinned();
    let server = generation_file(&manager, revision, "server.toml");
    let good = std::fs::read(&server).unwrap();
    let put_back = || {
        let server = server.clone();
        let good = good.clone();
        let seen = Rc::new(RefCell::new(None));
        let saw = Rc::clone(&seen);
        let probe = move |built: &Built| {
            *saw.borrow_mut() = Some(matches!(built, Some(Err(CommandError::Invalid(_)))));
            overwrite(&server, &good);
        };
        (probe, seen)
    };
    let [(_, body), _] = weaker_bodies();
    overwrite(&server, b"# damaged\n");
    let change = sent("plain", body.clone(), None);
    let (probe, seen) = put_back();
    let checked = hooks::after_the_gate_for_tests(probe, || {
        manager.check(&change, false, UnixSeconds::new(200))
    });
    assert_eq!(*seen.borrow(), Some(true), "the gate saw the failed build");
    assert!(
        matches!(checked.outcome, Err(CommandError::Invalid(_))),
        "{:?}",
        checked.outcome
    );
    overwrite(&server, b"# damaged\n");
    let (probe, seen) = put_back();
    let saved = hooks::after_the_gate_for_tests(probe, || {
        manager.submit(change.clone(), UnixSeconds::new(200))
    });
    assert_eq!(*seen.borrow(), Some(true), "the gate saw the failed build");
    assert!(matches!(saved, Err(CommandError::Invalid(_))), "{saved:?}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(revision))
    );
    let repeat = manager.submit(change, UnixSeconds::new(201));
    assert!(
        matches!(repeat, Err(CommandError::AlreadyFailed { .. })),
        "{repeat:?}"
    );
    // The zone still takes its pins: the downgrade with no tag is refused as before.
    let fresh = manager.submit(sent("fresh", body, None), UnixSeconds::new(202));
    assert!(is_downgrade(&fresh), "{fresh:?}");
}

/// The set that the save stages and the dry run judges is the set that the gate built and checked:
/// the probe between the gate and the stage holds it, then damages a file of the running revision,
/// so a second build would fail, and the save stages the set of the probe byte for byte. Break: the
/// save builds the set again after the gate.
#[test]
fn the_staged_set_is_the_set_that_the_gate_checked() {
    let (_dir, manager, revision) = pinned_live();
    let server = generation_file(&manager, revision, "server.toml");
    let damaging = || {
        let server = server.clone();
        let held = Rc::new(RefCell::new(None));
        let hold = Rc::clone(&held);
        let probe = move |built: &Built| {
            if let Some(Ok(next)) = built {
                *hold.borrow_mut() = Some(next.files.clone());
            }
            overwrite(&server, b"# damaged\n");
        };
        (probe, held)
    };
    let good = std::fs::read(&server).unwrap();
    let [(_, body), _] = weaker_bodies();
    let change = sent("plain", body, Some(against(&manager, revision)));
    let (probe, held) = damaging();
    let checked = hooks::after_the_gate_for_tests(probe, || {
        manager.check(&change, false, UnixSeconds::new(200))
    });
    assert!(held.borrow().is_some(), "the gate built a set");
    assert!(checked.outcome.is_ok(), "{:?}", checked.outcome);
    overwrite(&server, &good);
    let (probe, held) = damaging();
    let applied =
        hooks::after_the_gate_for_tests(probe, || manager.submit(change, UnixSeconds::new(200)))
            .unwrap();
    let staged = manager.files_of(applied.revision).unwrap();
    assert_eq!(held.borrow().as_ref(), Some(&staged));
    let meta = String::from_utf8(staged[Path::new(META)].0.clone()).unwrap();
    assert!(!meta.contains("tls://"), "{meta}");
}

/// The gate reads the running side from the live snapshot where it is of the running revision, so
/// it reads no file, and where that snapshot holds no encrypted secondary it builds nothing either.
/// With no such snapshot it reads each `zone.toml` of the record and no other file. Breaks: the
/// read of the files where the snapshot answers; a build where no encrypted secondary runs; a read
/// of the whole set.
#[test]
fn the_gate_reads_the_live_snapshot_or_the_zone_files_alone() {
    let built = |manager: &ConfigManager, name: &str| {
        let seen = Rc::new(RefCell::new(None));
        let saw = Rc::clone(&seen);
        let probe = move |built: &Built| *saw.borrow_mut() = Some(built.is_some());
        let (applied, reads) = hooks::gate_reads_for_tests(
            |_| {},
            || {
                hooks::after_the_gate_for_tests(probe, || {
                    manager.submit(
                        sent(name, set("min_refresh", "600"), None),
                        UnixSeconds::new(200),
                    )
                })
            },
        );
        applied.unwrap();
        let seen = *seen.borrow();
        (seen, reads)
    };
    let (dir, manager) = manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    let plain = "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";
    let (_dir, manager, _) = made(dir, manager, plain);
    assert_eq!(built(&manager, "plain"), (Some(false), Vec::new()));
    let (_dir, manager, _) = pinned_live();
    assert_eq!(built(&manager, "live"), (Some(true), Vec::new()));
    let (_dir, manager, _) = pinned();
    let other = Payload::CreateFile {
        path: PathBuf::from("zones/other/zone.toml"),
        content: String::from(
            "name = \"other.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n",
        ),
    };
    manager
        .submit(command("other", other), UnixSeconds::new(150))
        .unwrap();
    let (seen, reads) = built(&manager, "files");
    assert_eq!(seen, Some(true));
    assert_eq!(
        reads,
        [PathBuf::from(META), PathBuf::from("zones/other/zone.toml")]
    );
}

/// A `zone.toml` of the running revision that does not read for the gate counts as weaker, though
/// the build after it reads the base whole: a change with no tag is refused, also one that keeps
/// the strength, and the current tag takes it. Here the read of `alpha` damages the bytes of
/// `corp`, read next, and the read of `corp` puts them back, so the build passes. Where the base does not
/// read for the build either, the save refuses with that, as before, and stages nothing. Break: an
/// unread running side counted as plain.
#[test]
fn a_running_zone_file_that_does_not_read_needs_a_tag() {
    let (_dir, manager, _) = pinned();
    let alpha = Payload::CreateFile {
        path: PathBuf::from("zones/alpha/zone.toml"),
        content: String::from(
            "name = \"alpha.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n",
        ),
    };
    let revision = manager
        .submit(command("alpha", alpha), UnixSeconds::new(150))
        .unwrap()
        .revision;
    let corp = generation_file(&manager, revision.value(), META);
    let good = std::fs::read(&corp).unwrap();
    let flaky = || {
        let corp = corp.clone();
        let good = good.clone();
        move |path: &Path| match path == Path::new(META) {
            true => overwrite(&corp, &good),
            false => overwrite(&corp, secondary("").as_bytes()),
        }
    };
    for (name, body) in [
        ("chain", unset("primary_pins")),
        ("same", set("min_refresh", "600")),
    ] {
        let (refused, _) = hooks::gate_reads_for_tests(flaky(), || {
            manager.submit(sent(name, body.clone(), None), UnixSeconds::new(200))
        });
        assert!(is_downgrade(&refused), "{name}: {refused:?}");
        let words = refused.unwrap_err().to_string();
        assert!(words.contains("do not read"), "{words}");
    }
    let current = Some(against(&manager, revision.value()));
    let (saved, _) = hooks::gate_reads_for_tests(flaky(), || {
        manager.submit(
            sent("same", set("min_refresh", "600"), current),
            UnixSeconds::new(201),
        )
    });
    saved.unwrap();
    // Damaged for the build too: the refusal of the base, recorded, and nothing staged.
    let (_dir, manager, revision) = pinned();
    overwrite(
        &generation_file(&manager, revision, META),
        secondary("").as_bytes(),
    );
    let saved = manager.submit(
        sent("chain", unset("primary_pins"), None),
        UnixSeconds::new(200),
    );
    assert!(matches!(saved, Err(CommandError::Invalid(_))), "{saved:?}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(revision))
    );
}

/// The controls: a change that keeps the strength needs no tag, a change of the pins to other pins
/// included, and a weak tag alone on such a change still meets the check of a stale tag. A change
/// that is no change of the settings of a zone takes no gate, a whole `zone.toml` included.
#[test]
fn a_change_that_keeps_the_channel_needs_no_tag() {
    let (_dir, manager, _) = pinned();
    manager
        .submit(
            sent("refresh", set("min_refresh", "600"), None),
            UnixSeconds::new(200),
        )
        .unwrap();
    manager
        .submit(
            sent("pins", set("primary_pins", &format!("[{}]", pin(2))), None),
            UnixSeconds::new(201),
        )
        .unwrap();
    let weakly = manager.submit(
        sent("weakly", set("min_refresh", "700"), Some(weak())),
        UnixSeconds::new(202),
    );
    assert!(
        matches!(weakly, Err(CommandError::Stale { .. })),
        "{weakly:?}"
    );
    let whole = Payload::ReplaceFile {
        path: PathBuf::from(META),
        content: secondary(""),
    };
    manager
        .submit(sent("whole", whole, None), UnixSeconds::new(203))
        .unwrap();
}

/// The strengths of a set: a secondary over TLS by the chain, one with pins, and a plain one,
/// which the map leaves out. Where the running side does not read, the change counts as weaker.
/// The order of the strengths. A `zone.toml` that is not TOML is refused, not taken as plain.
/// Breaks: an unreadable running side counted as plain; pins equal to the chain; a text that does
/// not parse skipped.
#[test]
fn the_strengths_and_the_side_that_does_not_read() {
    let file = |text: String| (text.into_bytes(), crate::generation::Scope::Shared);
    let files: crate::generation::FileSet = [
        (PathBuf::from("zones/chain/zone.toml"), file(secondary(""))),
        (
            PathBuf::from("zones/pinned/zone.toml"),
            file(secondary(&format!("primary_pins = [{}]\n", pin(1)))),
        ),
        (
            PathBuf::from("zones/plain/zone.toml"),
            file(String::from(
                "name = \"plain.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n",
            )),
        ),
    ]
    .into_iter()
    .collect();
    let strengths = strengths_of(std::path::Path::new(""), &files).unwrap();
    let id = |text: &str| zone::ZoneId::new(text).unwrap();
    assert_eq!(strengths.zones.get(&id("chain")), Some(&Strength::Chain));
    assert_eq!(strengths.zones.get(&id("pinned")), Some(&Strength::Pinned));
    assert_eq!(strengths.zones.get(&id("plain")), None);
    assert!(Strength::Plain < Strength::Chain && Strength::Chain < Strength::Pinned);
    assert!(weakened(None, &strengths).is_some(), "an unread side");
    assert!(weakened(Some(&strengths), &strengths).is_none());
    let mut less = strengths.clone();
    less.zones.insert(id("pinned"), Strength::Chain);
    let said = weakened(Some(&strengths), &less).unwrap();
    assert!(
        said.contains("zone pinned from TLS or QUIC checked by pins to TLS"),
        "{said}"
    );
    // A `zone.toml` that is not TOML says no kind to the reader of the kind, and so no secondary.
    // The strengths refuse it, so the gate counts that side as one that does not read.
    let mut broken = files.clone();
    broken.insert(
        PathBuf::from("zones/broken/zone.toml"),
        file(String::from("kind = \"secondary\"\nprimaries = [\"tls://")),
    );
    let refused = strengths_of(std::path::Path::new(""), &broken).unwrap_err();
    assert!(
        refused.to_string().contains("zones/broken/zone.toml"),
        "{refused}"
    );
}
