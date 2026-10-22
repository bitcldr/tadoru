//! The times of aging (ADR-156) through the applier: a time carried through a replacement over a
//! crash and a restart, and a checkpoint after a carry (A1a4 of `10-dynamic-updates-later.md`).
//! Until A2b no checkpoint writes a time: a line that the layout rewrites keeps the mark of its
//! file or loses it, and the whole export writes no mark, as the maintainer ordered on 2026-10-22.

use std::num::NonZeroU64;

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
    hook: Option<crate::command::ZonesCommitted>,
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
                "{} {} {} {time}",
                record.name.to_string().to_ascii_lowercase(),
                record.record_type(),
                record.rdata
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
fn time_in(live: &Live, record: &dns_proto::Record<'static>) -> Option<NonZeroU64> {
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
        NonZeroU64::new(DAY_1),
        "after the append"
    );

    let (dir, manager, live) = serving_marked(None);
    manager
        .submit_update(command("u1", new_lifetime()), 200)
        .unwrap();
    assert_eq!(
        time_in(&live, &host("www", 80, 600)),
        NonZeroU64::new(DAY_1)
    );
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(
        time_in(&live, &host("www", 80, 600)),
        NonZeroU64::new(DAY_1),
        "after the publication"
    );
    assert_eq!(
        time_in(&live, &host("web", 81, 300)),
        NonZeroU64::new(DAY_2)
    );
}

/// The text of `records.zone` of the revision of `applied`.
fn records_of(manager: &ConfigManager, applied: &crate::Applied) -> String {
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    String::from_utf8_lossy(text).into_owned()
}

/// A checkpoint after a carry. The kept layout changes the lifetime of the line of `www` in place
/// (rule 6 of `Document::apply`), so the line keeps the mark of its file, and `web` keeps its line
/// and its mark. The whole export writes no mark, so after it the records are static. The zone
/// before the checkpoint, the zone after it and the zone after a restart hold exactly these times,
/// and no other key. Break: change no lifetime in place in `Document::apply`, so the line of `www`
/// is written anew without its mark, and the kept layout loses its time.
#[test]
fn a_checkpoint_after_a_carry_keeps_the_mark_of_the_file_or_none() {
    let marked = vec![
        format!("web.example.test. A 192.0.2.81 {DAY_2}"),
        format!("www.example.test. A 192.0.2.80 {DAY_1}"),
    ];
    for whole in [false, true] {
        let (dir, manager, live) = serving_marked(None);
        manager
            .submit_update(command("u1", new_lifetime()), 200)
            .unwrap();
        assert_eq!(times_of(&live), marked, "whole {whole}: before");
        if whole {
            manager.set_room_for_tests(u64::MAX, 1);
        }
        let applied =
            made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
        let text = records_of(&manager, &applied);
        let line = |address: &str| {
            text.lines()
                .find(|line| line.contains(address))
                .unwrap_or_default()
                .to_owned()
        };
        let want: Vec<String> = match whole {
            false => {
                assert!(line("192.0.2.80").contains(";refreshed=2026-10-01T00:00:00Z"));
                assert!(line("192.0.2.80").contains(" 600 "), "{text}");
                assert!(line("192.0.2.81").contains(";refreshed=2026-10-02T00:00:00Z"));
                assert_eq!(text.matches(";refreshed=").count(), 2, "{text}");
                marked.clone()
            }
            true => {
                assert!(!text.contains(";refreshed="), "{text}");
                Vec::new()
            }
        };
        assert!(serves_as_written(&live, &host("www", 80, 600)));
        assert_eq!(times_of(&live), want, "whole {whole}: {text}");
        drop(manager);
        let (_manager, live, _) = restarted(&dir);
        assert!(serves_as_written(&live, &host("www", 80, 600)));
        assert_eq!(times_of(&live), want, "whole {whole}: restarted");
    }
}

/// A delete of `www` and an add of the same record in a second update, then a checkpoint that
/// keeps the layout. The add is a new record with no time, so the zone at the head serves `www`
/// static. The checkpoint finds the same records as the file, keeps the line and its mark, and the
/// zone after it and after a restart has the time of the mark again. This pins the behavior until
/// A2b, whose checkpoint compares the times and writes the mark of each, and then this test flips.
/// Break: compare the times in `same_records`, as A2b will, and the kept text is refused.
#[test]
fn a_kept_checkpoint_keeps_a_mark_whose_time_the_zone_dropped_until_a2b() {
    let (dir, manager, live) = serving_marked(None);
    manager
        .submit_update(command("u1", update_of(&[www(254, 0)])), 200)
        .unwrap();
    manager
        .submit_update(command("u2", update_of(&[www(1, 60)])), 201)
        .unwrap();
    let web = format!("web.example.test. A 192.0.2.81 {DAY_2}");
    let www = format!("www.example.test. A 192.0.2.80 {DAY_1}");
    assert!(serves_as_written(&live, &host("www", 80, 60)));
    assert_eq!(times_of(&live), std::slice::from_ref(&web), "the head");
    let applied = made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    let text = records_of(&manager, &applied);
    assert!(
        text.contains("192.0.2.80 ;refreshed=2026-10-01T00:00:00Z"),
        "{text}"
    );
    assert_eq!(times_of(&live), [web.clone(), www.clone()], "{text}");
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(times_of(&live), [web, www], "restarted");
}
