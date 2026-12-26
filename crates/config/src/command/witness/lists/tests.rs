//! The lists of differences of each publish. Each list is checked by the strict apply of
//! `zone::testing`: the differences from a copy of a version that served give the zone that serves
//! now.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use dns_proto::{Name, Update};
use tadoru_core::acme::{AcmeOutcome, acme_id};
use tadoru_core::{ChangeOrigin, Transport};
use zone::testing::{Secondary, apply_strict};
use zone::{Differences, Origin, SerialScheme, ZoneId};

use super::{DifferenceLists, PublishedAs};
use crate::command::journal::acme::AcmeRecord;
use crate::command::journal::record_submit::tests::{adds, submission_of};
use crate::command::journal::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
use crate::command::journal::updates::tests::{add, generation};
use crate::command::tests::{id, manager, roots_of};
use crate::command::{Command, CommandError, ConfigManager, Payload};
use settings::live::Live;

// The lines of the lists beside a secondary with no copy.
mod no_copy;
// The whole-zone time at run time.
mod whole_zone_time;

/// The sender of every update, which the policy of each zone names.
const SENDER: [u8; 4] = [192, 0, 2, 1];
/// Two values of a challenge.
const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
const OTHER: &str = "AeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

/// The `zone.toml` of a zone at `apex` whose policy lets [`SENDER`] change every type at every
/// name, with `extra` after it. It answers every address, so [`SENDER`] is inside its `query_from`.
pub(in crate::command) fn policy(apex: &str, extra: &str) -> String {
    format!(
        "name = \"{apex}\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
         names = [\"{apex}\", \"*.{apex}\"]\ntypes = [\"*\"]\n{extra}"
    )
}

/// The records of a zone at `apex` at serial `serial`: the SOA, the NS, `ns`, and the hosts `h00`
/// to `h23` at `192.0.2.100` to `192.0.2.123`. A difference fits only where the records of the
/// zone outweigh two SOA records and twice what it deletes, and a
/// zone of three records holds none.
pub(in crate::command) fn padded(apex: &str, serial: u32) -> String {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS ns.{apex}.\nns IN A 192.0.2.1\n"
    );
    for host in 0..24u8 {
        text.push_str(&format!("h{host:02} IN A 192.0.2.{}\n", 100 + host));
    }
    text
}

/// The batch that makes zone `label-test` with `meta` and `records`.
pub(in crate::command) fn zone_files(label: &str, meta: &str, records: &str) -> Payload {
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{label}-test/{name}")),
        content: content.into(),
    };
    Payload::Batch(vec![file("zone.toml", meta), file("records.zone", records)])
}

/// A manager that publishes into its live pointer, with `lists`.
fn manager_with(lists: DifferenceLists) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_difference_lists(lists);
    (dir, manager, live)
}

/// A manager that keeps the lists and serves `example.test`, padded, at serial 2, with an update
/// policy and `extra` in its `zone.toml`.
fn kept_with(extra: &str) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = manager_with(DifferenceLists::Kept);
    let meta = policy("example.test", extra);
    let records = padded("example.test", 2);
    generation(
        &manager,
        "add-example",
        zone_files("example", &meta, &records),
        100,
    );
    (dir, manager, live)
}

pub(in crate::command) fn kept() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    kept_with("")
}

/// The update of `apex` whose update section holds one A record for each of `records`: the
/// owner below the apex, the last octet of its address in `192.0.2.0/24`, and whether it is added
/// at 300, or else deleted as that one record.
pub(in crate::command) fn update_of(apex: &str, records: &[(&str, u8, bool)]) -> Update<'static> {
    let wire = |text: &str| Name::from_text(text).unwrap().wire().to_vec();
    let count = u8::try_from(records.len()).unwrap();
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, count, 0, 0];
    bytes.extend(wire(apex));
    bytes.extend([0, 6, 0, 1]);
    for (owner, last, added) in records {
        bytes.extend(wire(&format!("{owner}.{apex}")));
        bytes.extend([0, 1]);
        match added {
            true => bytes.extend([0, 1, 0, 0, 1, 0x2c]),
            false => bytes.extend([0, 0xfe, 0, 0, 0, 0]),
        }
        bytes.extend([0, 4, 192, 0, 2, *last]);
    }
    Update::parse(&bytes).unwrap().into_owned()
}

/// The command of `update` of zone `zone`, sent by [`SENDER`].
pub(in crate::command) fn sent(name: &str, zone: &str, update: Update<'static>) -> Command {
    Command {
        id: id(name),
        origin: ChangeOrigin::DynamicUpdate { zone: zone.into() },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: ZoneId::new(zone).unwrap(),
            update,
            sender: zone::Sender::new(IpAddr::from(SENDER), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
    }
}

/// The operator's zone `zone` that `live` serves.
pub(in crate::command) fn zone_of(live: &Live, zone: &str) -> zone::Zone {
    live.load()
        .zones
        .iter()
        .find(|held| held.origin() == Origin::Operator && held.id().as_str() == zone)
        .unwrap()
        .clone()
}

/// The older and the newer serial of each difference of the list of `zone` in `zones`, or `None`
/// where the zone has no list.
fn serials_in(zones: &zone::Zones, zone: &str) -> Option<Vec<(u32, u32)>> {
    let held = zones
        .iter()
        .find(|held| held.origin() == Origin::Operator && held.id().as_str() == zone)?;
    zones.differences(held).map(|list| {
        list.iter()
            .map(|difference| {
                (
                    difference.older_serial().value(),
                    difference.newer_serial().value(),
                )
            })
            .collect()
    })
}

pub(in crate::command) fn serials(live: &Live, zone: &str) -> Option<Vec<(u32, u32)>> {
    serials_in(&live.load().zones, zone)
}

/// Where the list of `zone` in `zones` lives, to tell one list from an equal one.
pub(in crate::command) fn list_at(zones: &zone::Zones, zone: &str) -> Option<*const Differences> {
    let held = zones
        .iter()
        .find(|held| held.origin() == Origin::Operator && held.id().as_str() == zone)?;
    zones.differences(held).map(std::ptr::from_ref)
}

/// The differences of the list of `zone` in `zones` from the serial of `copy`, applied strictly
/// to the copy of it, give the copy of the zone of `zones`.
fn applies_in(zones: &zone::Zones, zone: &str, copy: &zone::Zone) {
    let held = zones
        .iter()
        .find(|held| held.origin() == Origin::Operator && held.id().as_str() == zone)
        .unwrap();
    let list = zones.differences(held).expect("a list");
    let from = list
        .since(copy.soa().serial)
        .expect("a difference from the copy");
    let applied = apply_strict(
        &Secondary::of(copy),
        from.iter().map(|difference| difference.as_ref()),
    )
    .unwrap();
    assert_eq!(applied, Secondary::of(held));
}

pub(in crate::command) fn applies(live: &Live, zone: &str, copy: &zone::Zone) {
    applies_in(&live.load().zones, zone, copy);
}

/// What `run` logs at the level of debug and above, with no colours, so a test reads the reason
/// of each list that starts empty.
pub(in crate::command) fn logged_debug(run: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    // The capture of the warnings keeps a second dispatcher alive for the whole test binary, so
    // the interest of a callsite comes from every dispatcher alive.
    drop(crate::testing::capture());
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    tracing::dispatcher::with_default(&tracing::Dispatch::new(subscriber), run);
    String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
}

/// Each line of `logs` that says that the list of `zone` started empty, as its reason.
pub(in crate::command) fn emptied(logs: &str, zone: &str) -> Vec<String> {
    logs.lines()
        .filter(|line| line.contains("the differences of a zone start empty"))
        .filter(|line| line.contains(&format!("zone={zone} ")))
        .filter_map(|line| line.split("reason=").nth(1))
        .map(|rest| {
            rest.split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches('"')
                .to_owned()
        })
        .collect()
}

fn example() -> ZoneId {
    ZoneId::new("example-test").unwrap()
}

/// The time `seconds` since 1970.
fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

/// An update adds one difference, from the serial before it to its own, at the owners of its
/// change: here a record deleted alone at `h07`, a new address at `h03` and a new name. The strict
/// apply of the copy at the serial before gives the zone after. The control is
/// [`no_list_exists_where_the_switch_is_off`]. Breaks: the zone of the update named fresh gives an
/// empty list, and owners from the added records alone miss `h07`, which the strict apply finds.
#[test]
fn an_update_adds_one_difference_at_the_owners_of_its_change() {
    let (_dir, manager, live) = kept();
    let prime = update_of("example.test", &[("p", 50, true)]);
    manager
        .zones()
        .submit_update(sent("u0", "example-test", prime), UnixSeconds::new(200))
        .unwrap();
    let before = zone_of(&live, "example-test");
    let held = serials(&live, "example-test").expect("a list").len();
    let change = update_of(
        "example.test",
        &[
            ("h07", 107, false),
            ("h03", 103, false),
            ("h03", 203, true),
            ("new", 51, true),
        ],
    );
    manager
        .zones()
        .submit_update(sent("u1", "example-test", change), UnixSeconds::new(210))
        .unwrap();
    let after = zone_of(&live, "example-test");
    let (from, to) = (before.soa().serial, after.soa().serial);
    assert_eq!(to, from.plus(1));
    let list = serials(&live, "example-test").unwrap();
    assert_eq!(list.len(), held + 1, "{list:?}");
    assert_eq!(list.last(), Some(&(from.value(), to.value())));
    applies(&live, "example-test", &before);
}

/// The record of an ACME challenge adds one difference, and its removal another, each through the
/// journal path of an update. The control: a removal that no applied add proves is refused, and
/// leaves the list as it was. Break: no list decided on the journal path leaves none.
#[test]
fn an_acme_record_adds_one_difference_and_its_removal_another() {
    let (_dir, manager, live) = manager_with(DifferenceLists::Kept);
    // The zone of the record of dns-01 answers every address, as the authority asks from the
    // internet.
    let meta =
        "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let records = padded("example.test", 2);
    generation(
        &manager,
        "add-example",
        zone_files("example", meta, &records),
        100,
    );
    generation(
        &manager,
        "acme-node",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(settings::node::FILE),
            content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                      acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n"
                .into(),
        },
        110,
    );
    let submit =
        |record: AcmeRecord, add, now| manager.zones().submit_acme_record(record, add, now);
    let first = AcmeRecord::add(&live.load(), "example.test", OTHER).unwrap();
    assert_eq!(
        submit(first, acme_id(), UnixSeconds::new(200)),
        AcmeOutcome::Applied
    );
    let before = zone_of(&live, "example-test");
    let held = serials(&live, "example-test").expect("a list").len();
    let add = acme_id();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    assert_eq!(
        submit(record, add.clone(), UnixSeconds::new(210)),
        AcmeOutcome::Applied
    );
    assert_eq!(serials(&live, "example-test").unwrap().len(), held + 1);
    applies(&live, "example-test", &before);
    let middle = zone_of(&live, "example-test");
    let owner = Name::from_text("_acme-challenge.example.test").unwrap();
    let never = AcmeRecord::remove(example(), owner.clone(), VALUE, acme_id()).unwrap();
    assert!(matches!(
        submit(never, acme_id(), UnixSeconds::new(215)),
        AcmeOutcome::RefusedFinal(_)
    ));
    assert_eq!(serials(&live, "example-test").unwrap().len(), held + 1);
    let removal = AcmeRecord::remove(example(), owner, VALUE, add).unwrap();
    assert_eq!(
        submit(removal, acme_id(), UnixSeconds::new(220)),
        AcmeOutcome::Applied
    );
    assert_eq!(serials(&live, "example-test").unwrap().len(), held + 2);
    applies(&live, "example-test", &middle);
    applies(&live, "example-test", &before);
}

/// A change of the times of aging alone keeps the serial and the content that the digest covers, so
/// its journal publish keeps the list itself, the same value. No writer of the applier makes one
/// yet, so the test gives the helper the change of `Zone::update_aged`, as the writer of an aging
/// sweep will: a timed add of `t`, then the same add eight days later. The control: a timed add of
/// a new name adds one difference. Break: a digest that counts the times gives the list another
/// content at its serial (rule 4), which empties it.
#[test]
fn a_change_of_times_alone_keeps_the_list() {
    let (_dir, manager, live) = kept_with("[update.aging]\n");
    let prime = update_of("example.test", &[("p", 50, true)]);
    manager
        .zones()
        .submit_update(sent("u0", "example-test", prime), UnixSeconds::new(200))
        .unwrap();
    let reading = |seconds: u64| zone::AgingNow::Running(zone::Refreshed::new(seconds).unwrap());
    let sender = IpAddr::from(SENDER);
    let now = 1_791_374_400;
    let publish = |update: &Update<'static>, seconds: u64| {
        let snapshot = live.snapshot();
        let base = snapshot
            .zones
            .iter()
            .find(|held| held.origin() == Origin::Operator && held.id() == &example())
            .unwrap();
        let applied = base
            .update_aged(
                update,
                SerialScheme::Increment,
                at(seconds),
                reading(seconds),
                &zone::Sender::new(sender, zone::Transport::Stream),
            )
            .unwrap();
        assert!(!applied.change.is_empty());
        let after = snapshot.zones.with_zone(applied.zone.clone()).unwrap();
        let how = PublishedAs::Journal {
            id: &example(),
            base,
            change: &applied.change,
        };
        let listed = manager
            .locked_for_tests(|locked| locked.with_lists(&after, how))
            .unwrap();
        live.publish_zones(Arc::new(listed.zones), |_| {});
    };
    publish(&add("t", 9), now);
    let timed = zone_of(&live, "example-test");
    let list = list_at(&live.load().zones, "example-test").unwrap();
    let held = serials(&live, "example-test").unwrap();
    publish(&add("t", 9), now + 8 * 86_400);
    assert_eq!(
        zone_of(&live, "example-test").soa().serial,
        timed.soa().serial
    );
    assert_eq!(list_at(&live.load().zones, "example-test"), Some(list));
    publish(&add("u", 77), now + 8 * 86_400 + 1);
    assert_eq!(
        serials(&live, "example-test").unwrap().len(),
        held.len() + 1,
        "the control"
    );
}

/// A change of notes alone keeps the serial and the content that the digest covers, so its journal
/// publish keeps the list itself, the same value. The test gives the helper a frame of notes that
/// `Transaction::change` writes from a change, as the change of records does. The control: an
/// update that adds a name adds one difference. Break: hash the comment of each record into
/// `Zone::transferable`, and the list meets another content at its serial, which empties it.
#[test]
fn a_change_of_notes_alone_keeps_the_list() {
    let (_dir, manager, live) = kept();
    let prime = update_of("example.test", &[("p", 50, true)]);
    manager
        .zones()
        .submit_update(sent("u0", "example-test", prime), UnixSeconds::new(200))
        .unwrap();
    let list = list_at(&live.load().zones, "example-test").unwrap();
    let held = serials(&live, "example-test").unwrap();
    let snapshot = live.snapshot();
    let base = snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == Origin::Operator && zone.id() == &example())
        .unwrap();
    let name = Name::from_text("p.example.test").unwrap();
    let record = base
        .holds()
        .find(|record| record.name == name)
        .unwrap()
        .clone();
    let noted = zone::journal::Noted {
        record: record.clone(),
        notes: zone::Notes::new(zone::RecordComment::new("a note"), None),
    };
    let change = zone::Change::default().with_notes(vec![noted]).unwrap();
    let serial = base.soa().serial;
    let frame =
        zone::journal::Transaction::change(2, (serial, serial), 1, [0; 16], &change).unwrap();
    let noted = base.replay(&frame).unwrap();
    assert_eq!(
        noted.comment_of(&record).map(|c| c.as_str()),
        Some("a note")
    );
    let after = snapshot.zones.with_zone(noted).unwrap();
    let how = PublishedAs::Journal {
        id: &example(),
        base,
        change: &change,
    };
    let listed = manager
        .locked_for_tests(|locked| locked.with_lists(&after, how))
        .unwrap();
    live.publish_zones(Arc::new(listed.zones), |_| {});
    assert_eq!(zone_of(&live, "example-test").soa().serial, serial);
    assert_eq!(list_at(&live.load().zones, "example-test"), Some(list));
    let control = update_of("example.test", &[("u", 77, true)]);
    manager
        .zones()
        .submit_update(sent("u1", "example-test", control), UnixSeconds::new(300))
        .unwrap();
    assert_eq!(
        serials(&live, "example-test").unwrap().len(),
        held.len() + 1,
        "the control"
    );
}

/// A change of records adds one difference at the owners of its lists: an add of `h0`, a removal
/// of `h05`, and `h06` turned off, which a transfer no longer sends. The strict apply of the copy
/// at the serial before gives the zone after. The control: a change with a stale `If-Match` is
/// refused, and leaves the list as it was. Break: no list decided at the admission leaves none.
#[test]
fn a_change_of_records_adds_one_difference() {
    let (_dir, manager, live) = kept();
    let prime = update_of("example.test", &[("p", 50, true)]);
    manager
        .zones()
        .submit_update(sent("u0", "example-test", prime), UnixSeconds::new(200))
        .unwrap();
    let before = zone_of(&live, "example-test");
    let held = serials(&live, "example-test").expect("a list").len();
    let item = |owner: &str, last: u8| zone::Sent {
        item: zone::Item::new(
            Name::from_text(&format!("{owner}.example.test.")).unwrap(),
            dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, last)),
        ),
        text: format!("{owner}.example.test. IN A 192.0.2.{last}"),
    };
    let lists = zone::Lists {
        remove: vec![item("h05", 105)],
        turn_off: vec![item("h06", 106)],
        ..adds(1)
    };
    let answer = |key: &str, precondition: Option<&str>, now: i64| {
        let sent = submission_of("example-test", key, precondition, "op", lists.clone());
        match manager.zones().submit_record_change(
            &sent,
            &|| UnixSeconds::new(now),
            &|| true,
            &|| UnixSeconds::new(now),
        ) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        }
    };
    let stale = format!("\"{}\"", "00".repeat(16));
    let refused = answer("k0", Some(&stale), 205);
    assert!(
        !matches!(&refused, RecordChangeAnswer::Stored(stored) if stored.status == 200),
        "{refused:?}"
    );
    assert_eq!(serials(&live, "example-test").unwrap().len(), held);
    let done = answer("k1", None, 210);
    assert!(
        matches!(&done, RecordChangeAnswer::Stored(stored) if stored.status == 200),
        "{done:?}"
    );
    let after = zone_of(&live, "example-test");
    assert_eq!(after.soa().serial, before.soa().serial.plus(1));
    assert_eq!(serials(&live, "example-test").unwrap().len(), held + 1);
    applies(&live, "example-test", &before);
}

/// A zone that an update of another zone puts back by its `Arc`, because its last append did not
/// settle, keeps its list itself. `Zones::with_zones_from` drops the list of each zone that it puts
/// back, and the journal publish names every operator's zone, so rule 3 gives it back.
/// `example.test` takes two updates, then a third whose zones hook panics, which leaves its head
/// unsettled and its list as it was. An update of `other.test` then reads `example.test` as a held
/// zone. The control: the list of `other.test` grows. Break: a journal publish that names the zone
/// of the update alone leaves `example.test` with no list.
#[test]
fn a_zone_whose_head_did_not_settle_keeps_its_list_through_an_update_of_another() {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let armed = Arc::new(AtomicBool::new(false));
    let hook = Arc::clone(&armed);
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_difference_lists(DifferenceLists::Kept)
        .with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
            if hook.swap(false, Ordering::SeqCst) {
                panic!("a zones hook that fails once");
            }
        }));
    for (label, now) in [("example", 100), ("other", 110)] {
        let apex = format!("{label}.test");
        let (meta, records) = (policy(&apex, ""), padded(&apex, 2));
        let files = zone_files(label, &meta, &records);
        generation(&manager, &format!("add-{label}"), files, now);
    }
    for (name, last, now) in [("u0", 50, 200), ("u1", 51, 210)] {
        let update = update_of("example.test", &[(name, last, true)]);
        manager
            .zones()
            .submit_update(sent(name, "example-test", update), UnixSeconds::new(now))
            .unwrap();
    }
    let update = update_of("other.test", &[("o0", 60, true)]);
    manager
        .zones()
        .submit_update(sent("o0", "other-test", update), UnixSeconds::new(215))
        .unwrap();
    armed.store(true, Ordering::SeqCst);
    let update = update_of("example.test", &[("u2", 52, true)]);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .submit_update(sent("u2", "example-test", update), UnixSeconds::new(220))
    }));
    assert!(panicked.is_err());
    let list = list_at(&live.load().zones, "example-test").expect("a list");
    assert!(!serials(&live, "example-test").unwrap().is_empty());
    let other = serials(&live, "other-test").unwrap().len();
    let update = update_of("other.test", &[("o1", 61, true)]);
    manager
        .zones()
        .submit_update(sent("o1", "other-test", update), UnixSeconds::new(230))
        .unwrap();
    assert_eq!(serials(&live, "other-test").unwrap().len(), other + 1);
    assert_eq!(list_at(&live.load().zones, "example-test"), Some(list));
    drop(dir);
}

/// A journal publish whose zone that serves is not the zone that its change was applied to takes
/// the difference over every owner: here the base is an equal copy, in another place, so the zone
/// publishes as `Generation`. The control: the zone that serves as the base publishes as `Journal`,
/// the cheap walk of the owners. Both give the exact difference, the deletion of `h05`. Breaks:
/// drop the check of the base, and the copy publishes as `Journal`; a check that always fails, and
/// the zone that serves publishes as `Generation`.
#[test]
fn a_journal_publish_off_its_base_walks_every_owner() {
    let (_dir, manager, live) = kept();
    let prime = update_of("example.test", &[("p", 50, true)]);
    manager
        .zones()
        .submit_update(sent("u0", "example-test", prime), UnixSeconds::new(200))
        .unwrap();
    let snapshot = live.snapshot();
    let copy = zone_of(&live, "example-test");
    let applied = copy
        .update(
            &update_of("example.test", &[("h05", 105, false)]),
            SerialScheme::Increment,
            at(1_791_374_400),
        )
        .unwrap();
    let owners = applied.change.owners();
    let after = snapshot.zones.with_zone(applied.zone.clone()).unwrap();
    let serving = snapshot
        .zones
        .iter()
        .find(|held| held.origin() == Origin::Operator && held.id() == &example())
        .unwrap();
    for (base, exact) in [(&copy, false), (serving, true)] {
        let how = PublishedAs::Journal {
            id: &example(),
            base,
            change: &applied.change,
        };
        let publish = how.of(&applied.zone, &snapshot.zones, &owners);
        match exact {
            true => assert!(
                matches!(publish, zone::Publish::Journal { .. }),
                "{publish:?}"
            ),
            false => assert_eq!(publish, zone::Publish::Generation),
        }
        let listed = manager
            .locked_for_tests(|locked| locked.with_lists(&after, how))
            .unwrap();
        applies_in(&listed.zones, "example-test", &copy);
    }
}

/// A manager whose switch nobody set keeps no list: no zone gets one through a generation and two
/// updates, and no owners of a change are built for one. The control: the same run with the lists
/// kept gives the zone a list, and builds the owners of each update once. Breaks: a manager that
/// keeps the lists by default, and owners built before the check of the switch.
#[test]
fn no_list_exists_where_the_switch_is_off() {
    for lists in [DifferenceLists::Off, DifferenceLists::Kept] {
        let (dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let manager = match lists {
            DifferenceLists::Off => manager,
            DifferenceLists::Kept => manager.with_difference_lists(lists),
        };
        let meta = policy("example.test", "");
        let records = padded("example.test", 2);
        generation(
            &manager,
            "add-example",
            zone_files("example", &meta, &records),
            100,
        );
        crate::command::witness::hooks::OWNERS_BUILT.with(|count| count.set(0));
        for (name, last, now) in [("u0", 50, 200), ("u1", 51, 210)] {
            let update = update_of("example.test", &[(name, last, true)]);
            manager
                .zones()
                .submit_update(sent(name, "example-test", update), UnixSeconds::new(now))
                .unwrap();
        }
        let built = crate::command::witness::hooks::OWNERS_BUILT.with(core::cell::Cell::get);
        match lists {
            DifferenceLists::Off => {
                assert_eq!(serials(&live, "example-test"), None);
                assert_eq!(live.load().zones.differences_count(), 0);
                assert_eq!(built, 0, "the owners of a change built for no list");
            }
            DifferenceLists::Kept => {
                assert!(!serials(&live, "example-test").unwrap().is_empty());
                assert_eq!(built, 2);
            }
        }
        drop((manager, live, dir));
    }
}

/// The line of a list that starts empty goes out once the publish of its set lands, and never for a
/// publish that fails after its lists were decided. An update that deletes 20 of the 24 hosts gives
/// a difference past the octets of a whole answer of the zone after, so its list starts empty with
/// `bound`. The first try stops after the row of the witness, before its append, as a crash there
/// does: it logs no line, and the list stays as it was. The control: the same update again lands
/// and logs the line. Break: log the lines where the lists are decided.
#[test]
fn the_line_of_an_empty_list_goes_out_once_its_publish_lands() {
    let (_dir, manager, live) = kept();
    let prime = update_of("example.test", &[("p", 50, true)]);
    manager
        .zones()
        .submit_update(sent("u0", "example-test", prime), UnixSeconds::new(200))
        .unwrap();
    let list = list_at(&live.load().zones, "example-test").expect("a list");
    let owners: Vec<String> = (0..20).map(|host| format!("h{host:02}")).collect();
    let records: Vec<(&str, u8, bool)> = owners
        .iter()
        .zip(100..)
        .map(|(owner, last)| (owner.as_str(), last, false))
        .collect();
    let crash = crate::command::witness::writer::WriterCrash::Row;
    crate::command::witness::hooks::WRITER_CRASH.with(|step| step.set(Some(crash)));
    let logs = logged_debug(|| {
        let update = update_of("example.test", &records);
        let failed = manager
            .zones()
            .submit_update(sent("u1", "example-test", update), UnixSeconds::new(210));
        assert!(failed.is_err(), "{failed:?}");
    });
    assert_eq!(
        emptied(&logs, "example-test"),
        Vec::<String>::new(),
        "{logs}"
    );
    assert_eq!(list_at(&live.load().zones, "example-test"), Some(list));
    let logs = logged_debug(|| {
        let update = update_of("example.test", &records);
        manager
            .zones()
            .submit_update(sent("u2", "example-test", update), UnixSeconds::new(220))
            .unwrap();
    });
    assert_eq!(emptied(&logs, "example-test"), ["bound"], "{logs}");
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
}

/// A start publishes the list of each zone empty, at the SOA of the head that it replays, with
/// the reason `start`, and the next update adds one difference: the lists are memory alone.
/// The control: before the restart the list held a difference. Break: no
/// list decided at the start leaves none, and the next update then starts the list empty.
#[test]
fn a_start_publishes_an_empty_list_and_the_next_update_adds_one() {
    let (dir, manager, live) = kept();
    for (name, last, now) in [("u0", 50, 200), ("u1", 51, 210)] {
        let update = update_of("example.test", &[(name, last, true)]);
        manager
            .zones()
            .submit_update(sent(name, "example-test", update), UnixSeconds::new(now))
            .unwrap();
    }
    assert!(
        !serials(&live, "example-test").unwrap().is_empty(),
        "the control"
    );
    let head = zone_of(&live, "example-test").soa().serial;
    drop((manager, live));
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_difference_lists(DifferenceLists::Kept);
    manager.recover(UnixSeconds::new(300)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let logs = logged_debug(|| {
        manager
            .zones()
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), CommandError>(())
            })
            .unwrap();
    });
    assert_eq!(zone_of(&live, "example-test").soa().serial, head);
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    assert_eq!(emptied(&logs, "example-test"), ["start"], "{logs}");
    let update = update_of("example.test", &[("u2", 52, true)]);
    manager
        .zones()
        .submit_update(sent("u2", "example-test", update), UnixSeconds::new(400))
        .unwrap();
    assert_eq!(
        serials(&live, "example-test"),
        Some(vec![(head.value(), head.plus(1).value())])
    );
}

/// The `zone.toml` of a zone at `apex` with no update policy.
pub(in crate::command) fn static_meta(apex: &str) -> String {
    format!("name = \"{apex}\"\nkind = \"primary\"\n")
}

/// The records of [`padded`] at `serial`, with the host `h<host>` at `192.0.2.<last>` for each
/// of `moved`.
fn padded_with(apex: &str, serial: u32, moved: &[(u8, u8)]) -> String {
    let mut text = padded(apex, serial);
    for (host, last) in moved {
        let line = format!("h{host:02} IN A 192.0.2.{}\n", 100 + host);
        text = text.replace(&line, &format!("h{host:02} IN A 192.0.2.{last}\n"));
    }
    text
}

/// A manager that keeps the lists and serves the static `example.test`, padded, at serial 2.
fn kept_static() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = manager_with(DifferenceLists::Kept);
    let (meta, records) = (static_meta("example.test"), padded("example.test", 2));
    generation(
        &manager,
        "add-example",
        zone_files("example", &meta, &records),
        100,
    );
    (dir, manager, live)
}

/// The generation that replaces the records of `example.test` with `text`.
fn edit(manager: &ConfigManager, name: &str, text: String, now: i64) {
    let path = std::path::PathBuf::from("zones/example-test/records.zone");
    generation(
        manager,
        name,
        Payload::ReplaceFile {
            path,
            content: text,
        },
        now,
    );
}

/// The counts of the records that the last difference of the list of `zone` deletes and adds.
fn last_counts(live: &Live, zone: &str) -> (usize, usize) {
    let snapshot = live.load();
    let held = snapshot
        .zones
        .iter()
        .find(|held| held.origin() == Origin::Operator && held.id().as_str() == zone)
        .unwrap();
    let list = snapshot.zones.differences(held).unwrap();
    let last = list.iter().last().unwrap();
    (last.deleted().len(), last.added().len())
}

/// A hand edit of a static zone adds one difference over every owner: two new addresses, a
/// deletion and a new name, from serial 2 to 3. The control: a generation that adds another zone
/// leaves the list of this one itself. Breaks: no list decided for a generation leaves none, and
/// a generation that walks the apex alone misses the records, which the strict apply finds.
#[test]
fn a_hand_edit_of_a_static_zone_adds_one_difference_over_every_owner() {
    let (_dir, manager, live) = kept_static();
    let before = zone_of(&live, "example-test");
    let (meta, records) = (static_meta("other.test"), padded("other.test", 2));
    let list = list_at(&live.load().zones, "example-test").expect("a list");
    generation(
        &manager,
        "add-other",
        zone_files("other", &meta, &records),
        110,
    );
    assert_eq!(list_at(&live.load().zones, "example-test"), Some(list));
    let text = padded_with("example.test", 3, &[(3, 203), (11, 211)])
        .replace("h07 IN A 192.0.2.107\n", "")
        + "h30 IN A 192.0.2.130\n";
    edit(&manager, "edit", text, 120);
    assert_eq!(serials(&live, "example-test"), Some(vec![(2, 3)]));
    assert_eq!(last_counts(&live, "example-test"), (3, 3));
    applies(&live, "example-test", &before);
}

/// How the thaw of [`a_thaw_adds_the_difference_of_what_it_changed`] goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Thawed {
    /// An edit of a record, at a serial written ahead of the freeze.
    Edited,
    /// The serial alone written ahead, the records as they were.
    SerialAlone,
    /// No edit.
    Plain,
    /// No edit, with `--serial-bump`, which moves no serial where the records did not change.
    BumpedAlone,
}

/// A thaw is a generation: the difference from the frozen zone to the thawed one goes over every
/// owner. An edit adds one difference with the record, a serial written ahead with the records as
/// they were adds one with the SOA alone, and a thaw with no edit, with `--serial-bump` or not,
/// keeps its serial and the list itself. The control is the case with the serial alone, which
/// differs from a plain thaw only by the serial. Break: no list decided for a generation leaves
/// none.
#[test]
fn a_thaw_adds_the_difference_of_what_it_changed() {
    for thawed in [
        Thawed::Edited,
        Thawed::SerialAlone,
        Thawed::Plain,
        Thawed::BumpedAlone,
    ] {
        let (_dir, manager, live) = kept_static();
        edit(
            &manager,
            "edit",
            padded_with("example.test", 3, &[(1, 201)]),
            110,
        );
        manager
            .zones()
            .freeze(
                &example(),
                id("freeze-1"),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(120),
            )
            .unwrap();
        let frozen = zone_of(&live, "example-test");
        let list = list_at(&live.load().zones, "example-test").expect("a list");
        let held = serials(&live, "example-test").unwrap();
        let file = manager
            .roots
            .config
            .path
            .join("zones/example-test/records.zone");
        let serial = match thawed {
            Thawed::Edited => {
                std::fs::write(&file, padded_with("example.test", 4, &[(1, 201), (2, 202)]))
                    .unwrap();
                crate::ThawSerial::AsWritten
            }
            Thawed::SerialAlone => {
                std::fs::write(&file, padded_with("example.test", 4, &[(1, 201)])).unwrap();
                crate::ThawSerial::AsWritten
            }
            Thawed::Plain => crate::ThawSerial::AsWritten,
            Thawed::BumpedAlone => crate::ThawSerial::Bump,
        };
        let thaw = manager.zones().thaw(
            &example(),
            id("thaw-1"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(130),
            serial,
        );
        assert!(
            matches!(thaw, Ok(crate::Thaw::Made(_))),
            "{thawed:?}: {thaw:?}"
        );
        let list_after = serials(&live, "example-test").unwrap();
        match thawed {
            Thawed::Edited | Thawed::SerialAlone => {
                assert_eq!(list_after.len(), held.len() + 1, "{thawed:?}");
                assert_eq!(list_after.last(), Some(&(3, 4)), "{thawed:?}");
                let counts = (thawed == Thawed::Edited).then_some((1, 1));
                assert_eq!(last_counts(&live, "example-test"), counts.unwrap_or((0, 0)));
                applies(&live, "example-test", &frozen);
            }
            Thawed::Plain | Thawed::BumpedAlone => {
                assert_eq!(zone_of(&live, "example-test").soa().serial, 3, "{thawed:?}");
                assert_eq!(
                    list_at(&live.load().zones, "example-test"),
                    Some(list),
                    "{thawed:?}"
                );
            }
        }
    }
}

/// A rollback is a generation: the records of the revision that it puts back serve at a serial
/// past the one that served, and the difference from that one goes over every owner.
/// The control: the list held the hand edit before. Break: no list decided for a generation
/// leaves none.
#[test]
fn a_rollback_adds_one_difference_over_every_owner() {
    let (_dir, manager, live) = kept_static();
    let first = manager.generations.current().unwrap().unwrap();
    edit(
        &manager,
        "edit",
        padded_with("example.test", 3, &[(1, 201), (4, 204)]),
        110,
    );
    assert_eq!(
        serials(&live, "example-test"),
        Some(vec![(2, 3)]),
        "the control"
    );
    let edited = zone_of(&live, "example-test");
    generation(&manager, "back", Payload::Rollback { to: first }, 120);
    let back = zone_of(&live, "example-test");
    assert!(
        back.soa().serial.is_ahead_of(Serial::new(3)),
        "{}",
        back.soa().serial
    );
    let list = serials(&live, "example-test").unwrap();
    assert_eq!(list, vec![(2, 3), (3, back.soa().serial.value())]);
    assert_eq!(last_counts(&live, "example-test"), (2, 2));
    applies(&live, "example-test", &edited);
}

/// The generation that replaces the `zone.toml` of `example.test` with `text`.
fn meta_edit(manager: &ConfigManager, name: &str, text: String, now: i64) {
    let path = std::path::PathBuf::from("zones/example-test/zone.toml");
    generation(
        manager,
        name,
        Payload::ReplaceFile {
            path,
            content: text,
        },
        now,
    );
}

/// A checkpoint is a generation whose files take the head of the journal: the content and the
/// SOA record stay, so the list stays itself, with no line. The test also holds the SOA record
/// that the checkpoint writes to the one that served: another TTL or case would give rule 4, an
/// empty list and a warning. The control: an update after it adds one difference. Break: a
/// generation that starts every list empty.
#[test]
fn a_checkpoint_keeps_the_list() {
    let (_dir, manager, live) = kept();
    for (name, last, now) in [("u0", 50, 200), ("u1", 51, 210)] {
        let update = update_of("example.test", &[(name, last, true)]);
        manager
            .zones()
            .submit_update(sent(name, "example-test", update), UnixSeconds::new(now))
            .unwrap();
    }
    let list = list_at(&live.load().zones, "example-test").expect("a list");
    let held = serials(&live, "example-test").unwrap().len();
    let logs = logged_debug(|| {
        let done = manager.zones().checkpoint(
            &example(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        );
        assert!(matches!(done, Ok(crate::Checkpointed::Made(_))), "{done:?}");
    });
    assert_eq!(list_at(&live.load().zones, "example-test"), Some(list));
    assert_eq!(
        emptied(&logs, "example-test"),
        Vec::<String>::new(),
        "{logs}"
    );
    assert!(!logs.contains("another content at its serial"), "{logs}");
    let update = update_of("example.test", &[("u2", 52, true)]);
    manager
        .zones()
        .submit_update(sent("u2", "example-test", update), UnixSeconds::new(310))
        .unwrap();
    assert_eq!(serials(&live, "example-test").unwrap().len(), held + 1);
}

/// A freeze changes no record, so it keeps the list itself, and the frozen zone holds it
/// (`Zones::with_frozen`). The control: the list held a difference before. Break: a freeze that
/// publishes through `with_zone` drops it.
#[test]
fn a_freeze_keeps_the_list() {
    let (_dir, manager, live) = kept();
    let update = update_of("example.test", &[("u0", 50, true)]);
    manager
        .zones()
        .submit_update(sent("u0", "example-test", update), UnixSeconds::new(200))
        .unwrap();
    assert!(
        !serials(&live, "example-test").unwrap().is_empty(),
        "the control"
    );
    let list = list_at(&live.load().zones, "example-test").expect("a list");
    manager
        .zones()
        .freeze(
            &example(),
            id("freeze-1"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert!(zone_of(&live, "example-test").frozen().is_some());
    assert_eq!(list_at(&live.load().zones, "example-test"), Some(list));
}

/// A zone turned off serves nothing, so it has no list (rule 0). Turned on again, the zone before
/// served nothing, so its list starts empty with `served-nothing` (rule 2), and the next edit adds
/// a difference from there. The control: the list held the edit before. Break: a generation that
/// names `Fresh(Move)` gives the reason `move`.
#[test]
fn a_zone_turned_off_and_on_starts_empty() {
    let (_dir, manager, live) = kept_static();
    edit(
        &manager,
        "edit",
        padded_with("example.test", 3, &[(1, 201)]),
        110,
    );
    assert_eq!(
        serials(&live, "example-test"),
        Some(vec![(2, 3)]),
        "the control"
    );
    let meta = static_meta("example.test");
    meta_edit(&manager, "off", format!("{meta}enabled = false\n"), 120);
    assert_eq!(serials(&live, "example-test"), None);
    let logs = logged_debug(|| meta_edit(&manager, "on", meta.clone(), 130));
    assert_eq!(emptied(&logs, "example-test"), ["served-nothing"], "{logs}");
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    edit(
        &manager,
        "edit-2",
        padded_with("example.test", 4, &[(2, 202)]),
        140,
    );
    assert_eq!(serials(&live, "example-test"), Some(vec![(3, 4)]));
}

/// A zone whose id stays and whose apex moves starts its list empty with `apex`: no difference
/// goes from one apex to another. The control: a generation that adds a comment to its
/// `zone.toml` keeps the list itself. Break: without the check of the apex in
/// `Zones::with_published`, the list reads as another content at its serial (`digest`).
#[test]
fn a_zone_at_a_new_apex_starts_empty() {
    let (_dir, manager, live) = kept_static();
    edit(
        &manager,
        "edit",
        padded_with("example.test", 3, &[(1, 201)]),
        110,
    );
    let list = list_at(&live.load().zones, "example-test").expect("a list");
    let meta = static_meta("example.test");
    meta_edit(&manager, "note", format!("# a note\n{meta}"), 120);
    assert_eq!(
        list_at(&live.load().zones, "example-test"),
        Some(list),
        "the control"
    );
    let logs = logged_debug(|| meta_edit(&manager, "moved", static_meta("lab.test"), 130));
    assert_eq!(
        zone_of(&live, "example-test").apex().to_string(),
        "lab.test."
    );
    assert_eq!(emptied(&logs, "example-test"), ["apex"], "{logs}");
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
}

/// A stop of the process holds the zone until it leaves the set: no path lifts it inside the
/// process. A stopped zone has no list. Once a generation deletes the zone and a later one makes it
/// again, no zone served before it, so its list starts empty with `served-nothing`. The control:
/// through a generation of another zone, the stop stands, and the zone still has no list. Break: a
/// stop that publishes nothing leaves the zone serving with its list.
#[test]
fn a_zone_that_a_stop_held_starts_empty_when_it_comes_back() {
    let (_dir, manager, live) = kept_static();
    edit(
        &manager,
        "edit",
        padded_with("example.test", 3, &[(1, 201)]),
        110,
    );
    assert_eq!(serials(&live, "example-test"), Some(vec![(2, 3)]));
    manager.locked_for_tests(|locked| locked.stop_zone(&example(), "a stop of a test"));
    assert_eq!(serials(&live, "example-test"), None);
    let (meta, records) = (static_meta("other.test"), padded("other.test", 2));
    generation(
        &manager,
        "add-other",
        zone_files("other", &meta, &records),
        120,
    );
    assert!(
        zone_of(&live, "example-test").stopped().is_some(),
        "the control"
    );
    assert_eq!(serials(&live, "example-test"), None, "the control");
    let delete = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    };
    let gone = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
    generation(&manager, "delete", gone, 130);
    let records = padded_with("example.test", 3, &[(1, 201)]);
    let files = zone_files("example", &static_meta("example.test"), &records);
    let logs = logged_debug(|| generation(&manager, "again", files, 140));
    assert!(zone_of(&live, "example-test").stopped().is_none());
    assert_eq!(emptied(&logs, "example-test"), ["served-nothing"], "{logs}");
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    edit(
        &manager,
        "edit-2",
        padded_with("example.test", 4, &[(2, 202)]),
        150,
    );
    assert_eq!(serials(&live, "example-test"), Some(vec![(3, 4)]));
}

/// The first generation of a process, which the reconcile of the start publishes onto nothing,
/// starts each list empty with `start`. The control: the next generation that changes the zone
/// adds a difference, with no line. Break: drop the case of a pointer that nothing was published
/// to, and the reason is `served-nothing`.
#[test]
fn the_first_generation_of_a_process_names_start() {
    let (_dir, manager, live) = manager_with(DifferenceLists::Kept);
    let (meta, records) = (static_meta("example.test"), padded("example.test", 2));
    let files = zone_files("example", &meta, &records);
    let logs = logged_debug(|| generation(&manager, "add-example", files, 100));
    assert_eq!(emptied(&logs, "example-test"), ["start"], "{logs}");
    assert_eq!(serials(&live, "example-test"), Some(Vec::new()));
    let text = padded_with("example.test", 3, &[(1, 201)]);
    let logs = logged_debug(|| edit(&manager, "edit", text, 110));
    assert_eq!(
        emptied(&logs, "example-test"),
        Vec::<String>::new(),
        "{logs}"
    );
    assert_eq!(serials(&live, "example-test"), Some(vec![(2, 3)]));
}
