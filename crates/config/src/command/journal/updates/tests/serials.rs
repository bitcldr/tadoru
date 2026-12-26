//! The serial that an update gives its zone, by the scheme of the table.

use super::*;

/// `--serial-bump` moves the serial by the scheme of `[zones]` of the running revision, at the
/// time of the thaw, and by the `serial` of the edited `zone.toml` where it names one.
#[test]
fn a_serial_bump_follows_the_scheme_of_the_zone() {
    let frozen_under = |table: &str| {
        let (dir, manager, live) = serving();
        scheme(&manager, "table", table, 140);
        update_n(&manager, 0, 200);
        manager
            .zones()
            .freeze(
                &example_test(),
                id("freeze-1"),
                (
                    operator(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .unwrap();
        let serial = example_served(&live).soa().serial;
        let edit = records_at(serial.value(), "new IN A 192.0.2.9\n");
        std::fs::write(root_records(&dir), edit).unwrap();
        (dir, manager, live, serial)
    };
    let bump = |manager: &ConfigManager| {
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
                UnixSeconds::new(NOON),
                crate::ThawSerial::Bump,
            )
            .unwrap();
    };
    // `date` in `[zones]`: the day of the thaw, 2026-10-16.
    let (_dir, manager, live, _) = frozen_under("date");
    bump(&manager);
    assert_eq!(example_served(&live).soa().serial, 2_026_101_600);

    // A live set that has published nothing holds no `[zones]` of the revision, so the
    // revision is read.
    let (_dir, manager, _live, _) = frozen_under("date");
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    bump(&manager);
    assert_eq!(example_served(&live).soa().serial, 2_026_101_600);

    // `increment` in the edited `zone.toml` wins over `date` in `[zones]`.
    let (dir, manager, live, serial) = frozen_under("date");
    std::fs::write(
        dir.path().join("config/zones/example-test/zone.toml"),
        ZONE_META.replacen(
            "kind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            "kind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nserial = \"increment\"\n",
            1,
        ),
    )
    .unwrap();
    bump(&manager);
    assert_eq!(example_served(&live).soa().serial, serial.plus(1));
}

/// A serial bump of a `records.zone` that `$INCLUDE` splits is refused, and the zone stays
/// frozen: the text alone holds no whole zone to rewrite.
#[test]
fn a_serial_bump_of_a_split_file_is_refused() {
    let (dir, manager, live) = serving();
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/inc-test/{name}")),
        content: content.into(),
    };
    let records = |serial: u32| {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.inc.test. admin.inc.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.inc.test.\n\
             $INCLUDE extra.zone\n"
        )
    };
    generation(
        &manager,
        "add-inc",
        Payload::Batch(vec![
            file(
                "zone.toml",
                "name = \"inc.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file("records.zone", &records(1)),
            file("extra.zone", "ns IN A 192.0.2.1\n"),
        ]),
        150,
    );
    let inc = zone::ZoneId::new("inc-test").unwrap();
    manager
        .zones()
        .freeze(
            &inc,
            id("freeze-inc"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(200),
        )
        .unwrap();
    std::fs::write(
        dir.path().join("config/zones/inc-test/extra.zone"),
        "ns IN A 192.0.2.1\nadded IN A 192.0.2.7\n",
    )
    .unwrap();
    let error = manager
        .zones()
        .thaw(
            &inc,
            id("thaw-inc"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
            crate::ThawSerial::Bump,
        )
        .expect_err("a split file takes no bump");
    assert!(error.to_string().contains("$INCLUDE"), "{error}");
    let served = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &inc)
        .unwrap()
        .clone();
    assert!(served.frozen().is_some());
}

/// The serial of the zone that `live` serves.
#[cfg(debug_assertions)]
fn served_serial(live: &Live) -> u32 {
    (live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .soa()
        .serial)
        .value()
}

/// An update moves the serial by the scheme of `[zones]` in `server.toml`: under `date`, the
/// first change of a day writes `YYYYMMDD00`, the next one adds 1, and the next day starts at
/// `00` again.
#[cfg(debug_assertions)]
#[test]
fn an_update_moves_the_serial_by_the_scheme_of_the_table() {
    let (dir, manager, live) = serving();
    scheme(&manager, "date", "date", 150);
    for (name, label, now) in [
        ("u1", "a", NOON),
        ("u2", "b", NOON + 60),
        ("u3", "c", NOON + 86_400),
    ] {
        manager
            .zones()
            .submit_update(command(name, add(label, 1)), UnixSeconds::new(now))
            .unwrap();
    }
    assert_eq!(
        transactions(&dir),
        [
            (1, 1, 2_026_101_600),
            (2, 2_026_101_600, 2_026_101_601),
            (3, 2_026_101_601, 2_026_101_700),
        ]
    );
    assert_eq!(served_serial(&live), 2_026_101_700);
}

/// The `serial` of the zone's `zone.toml` wins over `[zones]`: under a table of `date`, a zone
/// of `increment` adds one, and a zone of `date` under a table of `increment` writes the day.
/// A second update keeps the scheme of the zone, which the zone after an update carries.
#[cfg(debug_assertions)]
#[test]
fn the_serial_of_zone_toml_wins_over_the_table() {
    let with_serial = |word: &str| {
        ZONE_META.replacen(
            "kind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            &format!(
                "kind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nserial = \"{word}\"\n"
            ),
            1,
        )
    };
    let (dir, manager, _live) = serving();
    scheme(&manager, "table", "date", 140);
    generation(
        &manager,
        "zone",
        crate::command::tests::replace("zones/example-test/zone.toml", &with_serial("increment")),
        150,
    );
    for (name, label) in [("u1", "a"), ("u2", "b")] {
        manager
            .zones()
            .submit_update(command(name, add(label, 1)), UnixSeconds::new(NOON))
            .unwrap();
    }
    assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);

    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "zone",
        crate::command::tests::replace("zones/example-test/zone.toml", &with_serial("date")),
        150,
    );
    for (name, label, now) in [("u1", "a", NOON), ("u2", "b", NOON + 60)] {
        manager
            .zones()
            .submit_update(command(name, add(label, 1)), UnixSeconds::new(now))
            .unwrap();
    }
    assert_eq!(
        transactions(&dir),
        [(1, 1, 2_026_101_600), (2, 2_026_101_600, 2_026_101_601)]
    );
}

/// A generation that changes the scheme counts from the next update on, with no restart. The
/// start replays the serials that the journal recorded, whatever the scheme is then, and the
/// update after it moves by the scheme of the active generation.
#[cfg(debug_assertions)]
#[test]
fn a_new_scheme_counts_from_the_next_update() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    scheme(&manager, "unixtime", "unixtime", 250);
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOON))
        .unwrap();
    scheme(&manager, "date", "date", NOON + 10);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert_eq!(served_serial(&live), 1_792_152_000, "the serial recorded");
    manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(NOON + 20))
        .unwrap();
    assert_eq!(
        transactions(&dir),
        [
            (1, 1, 2),
            (2, 2, 1_792_152_000),
            (3, 1_792_152_000, 2_026_101_600),
        ]
    );
    assert_eq!(served_serial(&live), 2_026_101_600);
}

/// The serial reads its clock under the lock, after both questions of `wanted`, and the
/// ledger keeps the moment that the update arrived. An update dropped at the lock never reads
/// the clock. Review found the serial taken from the moment of arrival, which a queued update
/// can hold for seconds, across a midnight under `date`.
#[cfg(debug_assertions)]
#[test]
fn the_serial_reads_its_clock_under_the_lock() {
    let (dir, manager, _live) = serving();
    scheme(&manager, "unixtime", "unixtime", 150);
    let asked = std::cell::RefCell::new(Vec::new());
    let wanted = || {
        asked.borrow_mut().push("wanted");
        true
    };
    let clock = || {
        asked.borrow_mut().push("clock");
        UnixSeconds::new(NOON)
    };
    manager
        .zones()
        .submit_update_while(
            command("u1", add("a", 1)),
            UnixSeconds::new(200),
            waits_while(&wanted),
            &clock,
        )
        .unwrap();
    assert_eq!(*asked.borrow(), ["wanted", "wanted", "clock"]);
    assert_eq!(transactions(&dir), [(1, 1, 1_792_152_000)]);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(
        (row.received_at, row.finished_at),
        (UnixSeconds::new(200), Some(UnixSeconds::new(200)))
    );

    let dropped = manager.zones().submit_update_while(
        command("u2", add("b", 2)),
        UnixSeconds::new(300),
        waits_while(&|| false),
        &clock,
    );
    assert!(
        matches!(dropped, Err(UpdateFailed::Abandoned)),
        "{dropped:?}"
    );
    assert_eq!(
        asked.borrow().len(),
        3,
        "the clock of a dropped update is not read"
    );
}

/// A clock before 1970 is a failure of the server, and writes nothing.
#[test]
fn a_clock_before_1970_is_refused() {
    let (dir, manager, _live) = serving();
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(-5))
        .expect_err("the clock is wrong");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert!(!journal(&dir).exists());
}
