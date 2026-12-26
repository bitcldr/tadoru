//! The times of aging through the applier: a time carried through a replacement over a crash and a
//! restart, and a checkpoint after a carry. The kept layout and the whole export both write the
//! time of each record of the head.

use zone::Refreshed;

use super::*;

/// `example.test` with `www` at 60 marked 2026-10-01T00:00:00Z and `web` marked 2026-10-02.
const MARKED: &str = "$TTL 300\n\
     @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.example.test.\n\
     ns  IN A   192.0.2.1\n\
     www 60 IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n\
     web IN A   192.0.2.81 ;refreshed=2026-10-02T00:00:00Z\n";

const DAY_1: u64 = 1_790_812_800;
const DAY_2: u64 = 1_790_899_200;

/// A manager that serves the marked `example.test`, with `hook` run at each publish of the zones.
fn serving_marked(
    hook: Option<Box<dyn settings::live::ZonesCommitted>>,
) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let mut manager = manager.with_live(Arc::clone(&live));
    if let Some(hook) = hook {
        manager = manager.with_zones_commit(hook);
    }
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", MARKED),
        ]),
        100,
    );
    (dir, manager, live)
}

/// One record of the update section of `www.example.test` A 192.0.2.80 in `class` at `ttl`.
fn www(class: u16, ttl: u32) -> Vec<u8> {
    let mut out = b"\x03www\x07example\x04test\x00".to_vec();
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&[0, 4, 192, 0, 2, 80]);
    out
}

/// The update of `example.test` whose update section holds `records`.
fn update_of(records: &[Vec<u8>]) -> Update<'static> {
    let count = u8::try_from(records.len()).unwrap();
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, count, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    for record in records {
        bytes.extend_from_slice(record);
    }
    Update::parse(&bytes).unwrap().into_owned()
}

/// The update that gives `www` the lifetime 600: a delete of the record at 60 and an add at 600.
fn new_lifetime() -> Update<'static> {
    update_of(&[www(254, 0), www(1, 600)])
}

/// Every time of the zone that `live` serves, as `owner type data time`, in the order of
/// `Zone::times`.
fn times_of(live: &Live) -> Vec<String> {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap();
    zone.times()
        .into_iter()
        .map(|(record, time)| {
            format!(
                "{} {} {} {}",
                record.name.to_string().to_ascii_lowercase(),
                record.record_type(),
                record.rdata,
                time.get()
            )
        })
        .collect()
}

/// A record of `example.test` at `label`, A 192.0.2.`last`, at `ttl`.
fn host(label: &str, last: u8, ttl: u32) -> dns_proto::Record<'static> {
    dns_proto::Record::new(
        dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(ttl).unwrap(),
        dns_proto::RData::A([192, 0, 2, last].into()),
    )
}

/// The time of `record` in the zone that `live` serves, where the zone serves it as written, its
/// lifetime included. `time_of` reads by identity, which leaves the lifetime out.
fn time_in(live: &Live, record: &dns_proto::Record<'static>) -> Option<Refreshed> {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())?;
    zone.holds()
        .any(|held| held == record && held.ttl == record.ttl)
        .then(|| zone.time_of(record))
        .flatten()
}

/// Whether the zone that `live` serves holds `record` as written, its lifetime included.
fn serves_as_written(live: &Live, record: &dns_proto::Record<'static>) -> bool {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .is_some_and(|zone| {
            zone.holds()
                .any(|held| held == record && held.ttl == record.ttl)
        })
}

/// A crash after the append of an update that changes the lifetime of a marked record, before its
/// publication, and a crash after its publication. The frame carries the time, so the start
/// replays it, and the record has its time at its new lifetime. Break: write no time on the add in
/// `Transaction::change` and keep it in the zone after, and the restart loses it.
#[test]
fn a_carried_time_holds_over_a_crash_after_the_append_and_after_the_publication() {
    let (armed, hook) = armed_hook();
    let (dir, manager, live) = serving_marked(Some(hook));
    unsettle(&manager, &armed, command("u1", new_lifetime()));
    assert!(
        !serves_as_written(&live, &host("www", 80, 600)),
        "not published"
    );
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(
        time_in(&live, &host("www", 80, 600)),
        Refreshed::new(DAY_1),
        "after the append"
    );

    let (dir, manager, live) = serving_marked(None);
    manager
        .zones()
        .submit_update(command("u1", new_lifetime()), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(time_in(&live, &host("www", 80, 600)), Refreshed::new(DAY_1));
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(
        time_in(&live, &host("www", 80, 600)),
        Refreshed::new(DAY_1),
        "after the publication"
    );
    assert_eq!(time_in(&live, &host("web", 81, 300)), Refreshed::new(DAY_2));
}

/// The text of `records.zone` of the revision of `applied`.
fn records_of(manager: &ConfigManager, applied: &crate::Applied) -> String {
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    String::from_utf8_lossy(text).into_owned()
}

/// A checkpoint after a carry. The kept layout changes the lifetime of the line of `www` in place
/// (rule 6 of `Document::apply`), so the line keeps the mark of its file, and `web` keeps its line
/// and its mark. The whole export writes the mark of each record on its own line, so it keeps both
/// times too. The zone before the checkpoint, the zone after it and the zone after a restart hold
/// exactly these times, and no other key. Breaks: change no lifetime in place in `Document::apply`,
/// so the line of `www` is written anew without its mark, and the kept layout loses its time; an
/// export that writes no mark, or the mark of one record on another line.
#[test]
fn a_checkpoint_after_a_carry_keeps_the_time_of_the_carry() {
    let marked = vec![
        format!("web.example.test. A 192.0.2.81 {DAY_2}"),
        format!("www.example.test. A 192.0.2.80 {DAY_1}"),
    ];
    for whole in [false, true] {
        let (dir, manager, live) = serving_marked(None);
        manager
            .zones()
            .submit_update(command("u1", new_lifetime()), UnixSeconds::new(200))
            .unwrap();
        assert_eq!(times_of(&live), marked, "whole {whole}: before");
        if whole {
            manager.set_room_for_tests(u64::MAX, 1);
        }
        let applied = made(manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        ));
        let text = records_of(&manager, &applied);
        let line = |address: &str| {
            text.lines()
                .find(|line| line.contains(address))
                .unwrap_or_default()
                .to_owned()
        };
        // The kept layout and the whole export both write the mark of each record on its own
        // line: the export writes every time since A2b-3.
        assert!(line("192.0.2.80").contains(";refreshed=2026-10-01T00:00:00Z"));
        assert!(line("192.0.2.80").contains(" 600 "), "{text}");
        assert!(line("192.0.2.81").contains(";refreshed=2026-10-02T00:00:00Z"));
        assert_eq!(text.matches(";refreshed=").count(), 2, "{text}");
        let want = marked.clone();
        assert!(serves_as_written(&live, &host("www", 80, 600)));
        assert_eq!(times_of(&live), want, "whole {whole}: {text}");
        drop(manager);
        let (_manager, live, _) = restarted(&dir);
        assert!(serves_as_written(&live, &host("www", 80, 600)));
        assert_eq!(times_of(&live), want, "whole {whole}: restarted");
    }
}

/// A delete of `www` and an add of the same record in a second update, then a checkpoint that keeps
/// the layout. The add is a new record with no time, so the zone at the head serves `www` static.
/// The checkpoint compares the times: it writes the add alone of `www` with no time, so the kept
/// line loses its mark, every other byte of the file stays, and the zone after it and after a
/// restart keep `www` static. Before the checkpoint compared the times, the kept line kept the
/// mark, and the record took the time of the mark again. Breaks: `change_between` with no times,
/// and the kept text keeps the mark; the comparison of the records alone, which takes that text.
#[test]
fn a_kept_checkpoint_takes_away_a_mark_whose_time_the_zone_dropped() {
    let (dir, manager, live) = serving_marked(None);
    manager
        .zones()
        .submit_update(
            command("u1", update_of(&[www(254, 0)])),
            UnixSeconds::new(200),
        )
        .unwrap();
    manager
        .zones()
        .submit_update(
            command("u2", update_of(&[www(1, 60)])),
            UnixSeconds::new(201),
        )
        .unwrap();
    let web = format!("web.example.test. A 192.0.2.81 {DAY_2}");
    assert!(serves_as_written(&live, &host("www", 80, 60)));
    assert_eq!(times_of(&live), std::slice::from_ref(&web), "the head");
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    let text = records_of(&manager, &applied);
    // The layout of the file, its own spacing and its `( ... )` SOA, with the mark of `www` gone.
    assert!(text.contains("\nwww 60 IN A 192.0.2.80\n"), "{text}");
    assert!(
        text.contains("\nweb IN A   192.0.2.81 ;refreshed=2026-10-02T00:00:00Z\n"),
        "{text}"
    );
    assert!(text.contains("( 3 3600 600 604800 300 )"), "{text}");
    assert_eq!(text.matches(";refreshed=").count(), 1, "{text}");
    assert_eq!(times_of(&live), std::slice::from_ref(&web), "{text}");
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(times_of(&live), [web], "restarted");
}

/// The zone `example.test` that `live` serves.
fn served(live: &Live) -> zone::Zone {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone()
}

/// A change of times alone that does not grow the bound of the text passes the room of a zone past
/// a cap by its bound, where its export after still fits. The marked zone is at a cap of one master
/// file set to its export, below its bound. A new time of `www` and a clear of it pass, and carry
/// the bound before, or the bound less 32. A set on the static `ns` grows the bound by 32 and is
/// refused, and so is an update that keeps the length of the export. The same holds at a cap of the
/// set. At a cap one octet below the export, a new time is refused too, because its checkpoint
/// would not fit. Review found that a plan passed a refresh past every cap. Breaks: drop the rule
/// of a change of times alone in `ConfigManager::room_after` (the new time and the clear are
/// refused); take every change of times alone (the set passes); compare the export with `<` (the
/// new time is refused); drop the check of the export for it (the last row passes).
#[test]
fn a_change_of_times_alone_that_grows_no_text_passes_a_zone_at_its_cap() {
    use crate::command::zone_files::room::NoRoom;
    let (_dir, manager, live) = serving_marked(None);
    let before = served(&live);
    let bound = before.text_bound();
    let export = u64::try_from(before.export().len()).unwrap();
    assert!(export < bound);
    let at_60 = host("www", 80, 60);
    let changes = [
        (
            "a new time",
            before.time_change(vec![(at_60.clone(), Refreshed::new(DAY_2))]),
        ),
        ("a clear", before.time_change(vec![(at_60, None)])),
        (
            "a set on a static record",
            before.time_change(vec![(host("ns", 1, 300), Refreshed::new(DAY_2))]),
        ),
    ];
    let changes: Vec<(&str, zone::Change, zone::Zone)> = changes
        .into_iter()
        .map(|(label, made)| {
            let (change, after) = made.unwrap();
            (label, change, after)
        })
        .collect();
    // A new address of the static `ns`, so the export keeps its length and its marks. A new address
    // of the marked `www` would lose its mark, and the export would shrink.
    let ns = |class: u16, ttl: u32, last: u8| {
        let mut out = b"\x02ns\x07example\x04test\x00".to_vec();
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&class.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&[0, 4, 192, 0, 2, last]);
        out
    };
    let same_length = before
        .update(
            &update_of(&[ns(254, 0, 1), ns(1, 300, 2)]),
            zone::SerialScheme::Increment,
            std::time::SystemTime::UNIX_EPOCH,
        )
        .unwrap();
    assert_eq!(same_length.zone.export().len(), before.export().len());
    let room = |change: &zone::Change, after: &zone::Zone| {
        manager.locked_for_tests(|locked| {
            locked
                .room_after(&example_test(), (&before, after), change, &live.load())
                .unwrap()
        })
    };
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let file = std::path::PathBuf::from("zones/example-test/records.zone");
    let all: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    let others = all
        - record
            .manifest
            .iter()
            .find(|entry| entry.path == file)
            .unwrap()
            .bytes;
    for (cap, set) in [(export, u64::MAX), (u64::MAX, others + export)] {
        manager.set_room_for_tests(cap, set);
        for (label, change, after) in &changes {
            let (carried, no_room) = room(change, after);
            let grows = *label == "a set on a static record";
            assert_eq!(
                no_room.is_some(),
                grows,
                "{label} at {cap} and {set}: {no_room:?}"
            );
            let want = match *label {
                "a new time" => bound,
                "a clear" => bound - 32,
                _ => bound + 32,
            };
            assert_eq!(carried.octets(), want, "{label}");
        }
        let (_, no_room) = room(&same_length.change, &same_length.zone);
        match cap {
            u64::MAX => assert!(matches!(no_room, Some(NoRoom::Set { .. })), "{no_room:?}"),
            _ => assert!(matches!(no_room, Some(NoRoom::File(_))), "{no_room:?}"),
        }
    }
    let (_, change, after) = &changes[0];
    manager.set_room_for_tests(export - 1, u64::MAX);
    assert!(matches!(room(change, after).1, Some(NoRoom::File(_))));
    // The same past the set by the export: the export fits one file, and not the set with the other
    // files. Review found no control of the set.
    manager.set_room_for_tests(u64::MAX, others + export - 1);
    assert!(matches!(room(change, after).1, Some(NoRoom::Set { .. })));
    // A record of another class is no change of times alone, whatever it adds.
    let mut other_class = change.clone();
    for record in &mut other_class.added {
        record.class = dns_proto::Class::NONE;
    }
    assert!(change.changes_times_alone(&before));
    assert!(!other_class.changes_times_alone(&before));
}

/// A thaw of an edit of marks alone, with the serial as written, keeps the serial and refuses
/// nothing: the records are those of the freeze, and a thaw compares records alone, never times.
/// The zone after it serves the time of the new mark. Break: compare the times in the thaw
/// (`same_checkpoint_state` in place of `same_records`), which refuses it as a change of records
/// whose serial did not move.
#[test]
fn a_thaw_of_marks_alone_keeps_the_serial() {
    let (dir, manager, live) = serving_marked(None);
    let operator = || tadoru_core::ChangeOrigin::Api {
        user: String::from("operator"),
    };
    assert!(matches!(
        manager.zones().freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(200)
        ),
        Ok(crate::command::Freeze::Made(_))
    ));
    let edited = MARKED.replace(
        ";refreshed=2026-10-02T00:00:00Z",
        ";refreshed=2026-10-05T00:00:00Z",
    );
    std::fs::write(
        dir.path().join("config/zones/example-test/records.zone"),
        edited,
    )
    .unwrap();
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    assert_eq!(served(&live).soa().serial, 1, "the serial as written");
    let day_5 = 1_791_158_400;
    assert_eq!(
        times_of(&live),
        [
            format!("web.example.test. A 192.0.2.81 {day_5}"),
            format!("www.example.test. A 192.0.2.80 {DAY_1}"),
        ]
    );
}
