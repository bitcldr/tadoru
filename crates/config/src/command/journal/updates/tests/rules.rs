//! The rules and the checks across files that an update or a start meets.

use super::*;

/// No update policy reads a change of records through the API, as none reads the record of an
/// ACME challenge: the route is its authorization, so `remake_missing` and `held_replays` run
/// for it. A payload that is no change of records is refused by the check
/// of the policy, as before.
#[test]
fn no_policy_reads_a_record_change() {
    use crate::command::journal::record_change::{
        CallerId, IdempotencyKey, QuotaScope, RecordSubmission,
    };
    let (_dir, manager, live) = serving();
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap();
    let lists = zone::Lists {
        add: vec![zone::Sent {
            item: zone::Add {
                item: zone::Item::new(
                    dns_proto::Name::from_text("h.example.test.").unwrap(),
                    dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                ),
                lifetime: None,
            },
            text: String::from("h.example.test. IN A 192.0.2.9"),
        }],
        ..zone::Lists::default()
    };
    let submission = RecordSubmission::new(
        zone.id().clone(),
        CallerId::new("acct-1").unwrap(),
        &IdempotencyKey::new("k").unwrap(),
        lists,
        None,
        (
            String::from("operator"),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        QuotaScope::Shared,
    )
    .unwrap();
    let applying = manager.hold_applying().unwrap();
    let of = |name: &str, payload: Payload| Command {
        id: id(name),
        origin: tadoru_core::ChangeOrigin::Api {
            user: String::from("operator"),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    };
    let change = of(
        "records-1",
        Payload::RecordChange(submission.change().clone()),
    );
    assert!(!refused_by_policy(&applying, zone, &change, &[]));
    let other = of("adopt-1", Payload::Adopt);
    assert!(refused_by_policy(&applying, zone, &other, &[]));
}

/// A zone that this build serves is not an operator's zone, so it is never one whose policy a
/// generation took away, even where an operator's zone of its id had a policy before.
#[test]
fn a_zone_of_this_build_is_never_one_whose_policy_went() {
    let (_dir, _manager, live) = serving();
    let policy = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .and_then(|zone| zone.policy().cloned());
    assert!(policy.is_some());
    let after = zone::Zones::new(Vec::new(), zone::Served::Locally).unwrap();
    let built_in = after
        .iter()
        .find(|zone| zone.origin() == Origin::BuiltIn)
        .unwrap();
    let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                ns IN A 127.0.0.1\n";
    // The id of the zone of this build, at an apex that an operator can hold.
    let apex = dns_proto::Name::from_text("example.test").unwrap();
    let operators = zone::Zone::read(built_in.id().clone(), apex, text)
        .unwrap()
        .with_policy(policy);
    let before = zone::Zones::new(vec![operators], zone::Served::Upstream).unwrap();
    assert!(crate::command::zone_files::checkpoint::policy_removed(&before, &after).is_empty());
}

/// The applier holds an update to `query_from` itself. An update applied after a generation
/// that narrowed the list is refused as a stranger's: REFUSED, and no journal, whatever the
/// query path saw before. The reason names no address, because it goes into the row of the
/// command. The list of the zone's `zone.toml` and the one of `[zones]` each narrow it, and a
/// list that holds the sender lets it apply.
#[cfg(debug_assertions)]
#[test]
fn an_update_applied_after_the_list_narrowed_is_refused() {
    let zone_list = |list: &str| {
        crate::command::tests::replace(
            "zones/example-test/zone.toml",
            &ZONE_META.replacen(EVERY_ADDRESS, &format!("query_from = [\"{list}\"]\n"), 1),
        )
    };
    let table_list = |list: &str| narrowed_table(&format!("[zones]\nquery_from = [\"{list}\"]\n"));
    for (name, narrowing) in [
        ("zone", zone_list("198.51.100.0/24")),
        ("table", table_list("198.51.100.0/24")),
    ] {
        let (dir, manager, _live) = serving();
        generation(&manager, name, narrowing, 150);
        let refused = manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .expect_err("the sender left the list");
        assert!(
            matches!(&refused, UpdateFailed::Refused { rcode: Rcode::REFUSED, reason }
                if reason.contains("query_from") && !reason.contains(&sender().to_string())),
            "{name}: {refused}"
        );
        assert!(!journal(&dir).exists(), "{name}: a transaction was written");
    }
    for (name, widening) in [
        ("zone", zone_list("192.0.2.0/24")),
        ("table", table_list("192.0.2.0/24")),
    ] {
        let (dir, manager, _live) = serving();
        generation(&manager, name, widening, 150);
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        assert_eq!(transactions(&dir), [(1, 1, 2)], "{name}");
    }
}

/// The rules of a set run on the set that a generation and the start serve, with the journals
/// replayed. The files of `other.test` hold `mail` as an alias, and its journal turns it into
/// an address. A generation that adds an MX of `example.test` at `mail.other.test` passes, and
/// the next start serves it. The control: without the journal, the same generation is refused.
#[test]
fn a_rule_that_the_files_break_and_a_journal_mends_refuses_nothing() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for mended in [true, false] {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        if mended {
            let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
            manager
                .zones()
                .submit_update(command_other("o1", delete), UnixSeconds::new(200))
                .unwrap();
            let address = update_in(OTHER, &address_record(25), b"\x04mail");
            manager
                .zones()
                .submit_update(command_other("o2", address), UnixSeconds::new(201))
                .unwrap();
        }
        let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
        let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
        let outcome = manager.submit(
            crate::command::tests::command("mx", edit),
            UnixSeconds::new(300),
        );
        if !mended {
            let error = outcome.expect_err("the MX names an alias");
            assert!(error.to_string().contains("is an alias"), "{error}");
            continue;
        }
        outcome.unwrap();
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        assert!(serves(&live, "mx"));
    }
}

/// The start runs the checks across the files on the set that it serves. A forward inside
/// `example.test`, which has no journal and no cut there, breaks one with no zone replayed. So
/// the start is refused, and publishes nothing. Where the journal of the zone is damaged, the
/// start stops the zone. The zone counts by its name alone, and the start serves the set.
#[test]
fn the_start_refuses_a_set_that_breaks_a_check_at_its_files() {
    let forward = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";
    let (dir, manager, _live) = serving();
    drop(manager);
    let (live, refused) = started_with_server(&dir, forward);
    let error = refused.expect_err("the zone answers the name of the forward");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
    assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
    let dir = damaged_journal();
    let (live, started) = started_with_server(&dir, forward);
    assert_eq!(started.unwrap().stopped.len(), 1);
    assert!(matches!(stop_of(&live), Some(Some(_))));
}

/// The start refuses a set at its files that breaks a rule, where no zone replays. The set
/// stands for a generation that an earlier build checked otherwise: `example.test` holds an
/// MX at `mail.other.test`, which the files of `other.test` hold as an alias. Nothing is
/// published. The control: the set of the revision as it is starts.
#[test]
fn the_start_refuses_a_set_at_its_files_that_breaks_a_rule() {
    for broken in [true, false] {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        drop(manager);
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.recover(UnixSeconds::new(250)).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        let mut unserved = manager.snapshot_of(running).unwrap();
        if broken {
            let text = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
            let apex = dns_proto::Name::from_text("example.test").unwrap();
            let zone = zone::Zone::read(example_test(), apex, &text).unwrap();
            unserved.zones = unserved.zones.with_zones(vec![zone]).unwrap();
        }
        let outcome = manager.zones().replay_and_publish(unserved, |snapshot| {
            live.publish(snapshot);
            Ok::<(), crate::command::CommandError>(())
        });
        if broken {
            let error = outcome.expect_err("the files break a rule");
            assert!(error.to_string().contains("is an alias"), "{error}");
            assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
        } else {
            outcome.unwrap();
            assert_eq!(live.revision(), running);
        }
    }
}

/// A refusal of the set alone: a DNAME link before a chain of aliases counts with them, which
/// one zone does not see. The update that makes the chain one link too long is REFUSED and
/// writes nothing.
#[test]
fn a_refusal_of_the_set_alone_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, live) = serving();
    let mut records = format!("{ZONE_RECORDS}a IN DNAME t.example.test.\nx.t IN CNAME c1\n");
    for n in 1..7 {
        records.push_str(&format!("c{n} IN CNAME c{}\n", n + 1));
    }
    generation(
        &manager,
        "chain",
        crate::command::tests::replace("zones/example-test/records.zone", &records),
        150,
    );
    let before = live.load().zones.clone();
    // c7.example.test CNAME c8.example.test.
    let mut rest = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 17];
    rest.extend_from_slice(b"\x02c8\x07example\x04test\x00");
    let error = manager
        .zones()
        .submit_update(
            command("u1", update(&rest, b"\x02c7")),
            UnixSeconds::new(200),
        )
        .expect_err("nine links");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(
        Arc::ptr_eq(&before, &live.load().zones),
        "nothing was published"
    );
    assert!(!journal(&dir).exists(), "nothing was written");
}

/// An update that deletes the cut under a `[[forward]]` is refused by the check across the
/// files, as a generation would be, and writes nothing.
#[test]
fn an_update_that_breaks_a_check_across_files_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        crate::command::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    generation(
        &manager,
        "forward",
        crate::command::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        ),
        160,
    );
    // Delete the NS set at iot.example.test: class ANY, type NS, no data.
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    let error = manager
        .zones()
        .submit_update(command("u1", delete), UnixSeconds::new(200))
        .expect_err("the forward would land in the zone");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(!journal(&dir).exists(), "nothing was written");
}

/// The policy is read again under the lock of the applier, on the zone served then. A
/// generation changes the rules of `example.test` before the update reaches the applier, as a
/// generation that runs while the update waits in the queue does. A rule that still covers the
/// update lets it pass. A rule narrowed to another name, and a policy removed, refuse it with
/// REFUSED, its row records that refusal, and no journal is made.
#[test]
fn a_rule_removed_while_an_update_waits_refuses_it() {
    let plain =
        "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let rule = |names: &str| {
        format!(
            "{plain}[[update.allow]]\nfrom = [\"192.0.2.0/24\"]\nnames = [{names}]\n\
             types = [\"A\"]\n"
        )
    };
    for (case, zone_toml, applies) in [
        ("kept", rule("\"*.example.test\""), true),
        ("narrowed", rule("\"b.example.test\""), false),
        ("removed", plain.to_string(), false),
    ] {
        let (dir, manager, _live) = serving();
        let edit = crate::command::tests::replace("zones/example-test/zone.toml", &zone_toml);
        generation(&manager, "rules", edit, 150);
        let outcome = manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200));
        if applies {
            assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{case}");
            continue;
        }
        let error = outcome.expect_err(case);
        assert!(
            matches!(&error, UpdateFailed::Refused { rcode: Rcode::REFUSED, reason }
                if reason.contains("update policy")),
            "{case}: {error}"
        );
        let row = manager.control.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{case}");
        let problem = row.problem.unwrap_or_default();
        assert!(problem.starts_with("rcode 5: "), "{case}: {problem}");
        assert!(!journal(&dir).exists(), "{case}");
    }
}

/// The policy reads the zone served under the lock, so a deletion of a name is held to the
/// types that the name holds then. The rule of 192.0.2.1 covers type A below `example.test`,
/// and a rule of 192.0.2.2 covers TXT. Once 192.0.2.2 adds `n TXT`, a deletion of every set at
/// `n` from 192.0.2.1 is refused. The control: the same deletion before the TXT add applies.
#[test]
fn a_deletion_of_a_name_reads_the_types_it_holds_under_the_lock() {
    let rules = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                 [[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"*.example.test\"]\n\
                 types = [\"A\"]\n\
                 [[update.allow]]\nfrom = [\"192.0.2.2\"]\nnames = [\"*.example.test\"]\n\
                 types = [\"TXT\"]\n";
    let txt = update(
        &[0, 16, 0, 1, 0, 0, 1, 0x2c, 0, 4, 3, b'a', b'b', b'c'],
        b"\x01n",
    );
    let delete = update(&[0, 255, 0, 255, 0, 0, 0, 0, 0, 0], b"\x01n");
    for txt_first in [true, false] {
        let (_dir, manager, _live) = serving();
        let edit = crate::command::tests::replace("zones/example-test/zone.toml", rules);
        generation(&manager, "rules", edit, 150);
        let outcome = manager
            .zones()
            .submit_update(command("a1", add("n", 1)), UnixSeconds::new(200));
        assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        if txt_first {
            let second = std::net::IpAddr::from([192, 0, 2, 2]);
            let txt = sent_by(command("t1", txt.clone()), second, Transport::Tcp);
            assert_eq!(
                manager
                    .zones()
                    .submit_update(txt, UnixSeconds::new(210))
                    .unwrap(),
                UpdateDone::Applied
            );
        }
        let outcome = manager
            .zones()
            .submit_update(command("d1", delete.clone()), UnixSeconds::new(220));
        match txt_first {
            true => {
                let error = outcome.expect_err("the name holds a TXT set");
                assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
            }
            false => assert_eq!(outcome.unwrap(), UpdateDone::Applied),
        }
    }
}

/// The transport is read again under the lock too. The rule of `example.test` takes no UDP, so
/// an update over UDP is refused, and one over DNS over HTTPS, on HTTP/2 or HTTP/3, is refused
/// whatever the rules say. Once a generation sets `udp = true`, the same update over UDP
/// applies, and over either version of DoH it is still refused. Break: the check that reads
/// `== Transport::Https`, and the update over HTTP/3 applies.
#[test]
fn udp_without_its_rule_is_refused_under_the_lock() {
    let (_dir, manager, _live) = serving();
    let over = |name, transport| sent_by(command(name, add("a", 1)), sender(), transport);
    let refused = |outcome: Result<UpdateDone, UpdateFailed>| {
        matches!(
            outcome,
            Err(UpdateFailed::Refused {
                rcode: Rcode::REFUSED,
                ..
            })
        )
    };
    assert!(refused(manager.zones().submit_update(
        over("u1", Transport::Udp),
        UnixSeconds::new(200)
    )));
    assert!(refused(manager.zones().submit_update(
        over("h1", Transport::Https),
        UnixSeconds::new(200)
    )));
    let udp = format!("{ZONE_META}udp = true\n");
    let edit = crate::command::tests::replace("zones/example-test/zone.toml", &udp);
    generation(&manager, "udp", edit, 250);
    let outcome = manager
        .zones()
        .submit_update(over("u2", Transport::Udp), UnixSeconds::new(300));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    assert!(refused(manager.zones().submit_update(
        over("h2", Transport::Https),
        UnixSeconds::new(300)
    )));
    assert!(refused(manager.zones().submit_update(
        over("h3", Transport::Http3),
        UnixSeconds::new(300)
    )));
}

/// A zone that the revision lists as unmarked, with no anchor, whose file base is below the
/// base that the ledger records: the start stops it, where it would serve its files, and the
/// recovery leaves a command that waits for it. Review found the listed zone read past the rule
/// of the header base.
#[test]
fn a_listed_zone_keeps_the_rule_of_the_base() {
    let broken = || {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        let journal_id = manager.control.places_of(&id("u2")).unwrap()[0].journal;
        let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
        let checksum = zone::journal::read(&bytes).unwrap().transactions[0].1;
        manager
            .control
            .record_pruned_base(journal_id, 1, checksum)
            .unwrap();
        drop(manager);
        dir
    };
    let dir = broken();
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("is below the base 1"),
        "{}",
        replayed.stopped[0].1
    );
    let dir = broken();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(
            &id("u3"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(400),
        )
        .unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    file.append(&Transaction {
        kind: Kind::Change,
        sequence: 3,
        serial_before: Serial::new(3),
        serial_after: Serial::new(4),
        time: 400,
        command: command_digest(&id("u3")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    drop(file);
    let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
    assert!(recovered.journaled.is_empty(), "{recovered:?}");
    assert_eq!(
        manager.control.get(&id("u3")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// Each rule of the reading of a file refuses alone: a base below the ledger, a counted mark
/// with another checksum where the floor holds, and a floor that the file lacks where no mark
/// is given. Review found the one test of a raised file with its marks and its floor at the
/// same point, so a break of either rule passed it.
#[test]
fn each_rule_of_the_reading_of_a_file_refuses_alone() {
    let journal = [7; 16];
    let header = |base: u64, checksum: u8| Header {
        zone: example_test(),
        id: zone::journal::JournalId::new(journal),
        base,
        base_checksum: [checksum; 32],
        replacement: None,
    };
    let mark = |sequence: u64, checksum: u8| crate::generation::JournalMark {
        journal,
        sequence,
        checksum: [checksum; 32],
    };
    let ledger = [zone_store::journal::chain::Recorded {
        id: journal,
        zone: Some("example-test"),
        base: 0,
        base_checksum: [0; 32],
        remake: false,
        first_revision: Some(Revision::new(1)),
        replaces: None,
    }];
    let chain_of = |file: &Header| {
        chain(
            "example-test",
            Revision::new(2),
            &Standing::Marked(mark(3, 3)),
            &ledger,
            Some(file),
        )
        .expect("a chain")
    };
    // The file holds frames 4 and 5, with their checksums 4 and 5.
    let frame = |sequence: u64| {
        (4..=5)
            .contains(&sequence)
            .then(|| [u8::try_from(sequence).unwrap(); 32])
    };
    let marks = |head: crate::generation::JournalMark| crate::generation::ZoneMarks {
        zone: String::from("example-test"),
        base: mark(3, 3),
        head,
    };
    let at_three = header(3, 3);
    let whole = marks(mark(4, 4));
    assert_eq!(
        unheld_by_file(
            &chain_of(&at_three),
            Some((3, [3; 32])),
            &at_three,
            Some(&whole),
            frame
        ),
        None
    );
    let below = unheld_by_file(
        &chain_of(&at_three),
        Some((4, [4; 32])),
        &at_three,
        None,
        frame,
    );
    assert!(below.is_some_and(|reason| reason.contains("is below the base 4")));
    // The floor and the base mark are the header base. The head mark has another checksum.
    let other = marks(mark(4, 9));
    let unheld = unheld_by_file(
        &chain_of(&at_three),
        Some((3, [3; 32])),
        &at_three,
        Some(&other),
        frame,
    );
    assert!(unheld.is_some_and(|reason| reason.contains("the marks of the revision")));
    // A file raised to 4 above the floor 3, with no mark to read.
    let at_four = header(4, 4);
    let floor = unheld_by_file(
        &chain_of(&at_four),
        Some((0, [0; 32])),
        &at_four,
        None,
        frame,
    );
    assert!(floor.is_some_and(|reason| reason.contains("the point that its files start from")));
}
