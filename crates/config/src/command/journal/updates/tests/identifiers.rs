//! The identifier of an update: a repeat, a reuse, and one id for each command.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// The same update twice: the second changes nothing and writes nothing. A repeated command
/// gets its first answer.
#[cfg(debug_assertions)]
#[test]
fn a_repeat_and_an_update_that_changes_nothing_write_nothing() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add_host()), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(
        manager
            .zones()
            .submit_update(command("u1", add_host()), UnixSeconds::new(210))
            .unwrap(),
        UpdateDone::Repeated
    );
    assert_eq!(
        manager
            .zones()
            .submit_update(command("u2", add_host()), UnixSeconds::new(220))
            .unwrap(),
        UpdateDone::Unchanged
    );
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) =
        Journal::open_reading(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
    assert_eq!(reading.transactions.len(), 1);
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert!(manager.control.places_of(&id("u2")).unwrap().is_empty());
}

/// An identifier of a change of the configuration is refused for an update, and an update
/// with no live pointer is refused.
#[test]
fn an_update_needs_its_own_identifier_and_a_published_zone() {
    let (_dir, manager, _live) = serving();
    let error = manager
        .zones()
        .submit_update(command("add-zone", add_host()), UnixSeconds::new(200))
        .expect_err("the identifier names a revision");
    assert!(matches!(
        error,
        UpdateFailed::Command(crate::command::CommandError::NotARevision { .. })
    ));

    let (_dir, bare) = crate::command::tests::manager();
    let error = bare
        .zones()
        .submit_update(command("u1", add_host()), UnixSeconds::new(200))
        .expect_err("nothing is published");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
}

/// `submit_on` answers a repeat that the ledger holds before it looks at its base, records
/// nothing where its base moved, and applies where its base runs.
#[test]
fn submit_on_answers_a_repeat_first_and_records_nothing_where_its_base_moved() {
    let (_dir, manager, _live) = serving();
    let base = manager.generations.current().unwrap().unwrap();
    let command = crate::command::tests::command("on-base", note());
    let error = manager
        .submit_on(
            command.clone(),
            Revision::new(base.value() - 1),
            false,
            UnixSeconds::new(300),
        )
        .expect_err("a base that moved");
    assert!(matches!(error, CommandError::Moved { .. }), "{error}");
    assert!(manager.control.get(&command.id).unwrap().is_none());
    assert_eq!(manager.generations.current().unwrap(), Some(base));
    let applied = manager
        .submit_on(command.clone(), base, false, UnixSeconds::new(310))
        .unwrap();
    assert_eq!(applied.revision, base.value() + 1);
    // The base is the old one now, and the repeat still gets its first answer.
    let error = manager
        .submit_on(command, base, false, UnixSeconds::new(320))
        .expect_err("a repeat");
    assert!(
        matches!(&error, CommandError::AlreadyApplied(again) if again.revision == base.value() + 1),
        "{error}"
    );
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(base.value() + 1))
    );
}

/// `refuse_on` records a refused key once, where its base runs, and that command never applies
/// later. A base that moved records nothing. A request without a key records nothing. A stale
/// `If-Match` is the answer, and a key records it as the refusal.
#[test]
fn refuse_on_records_a_refused_key_once_and_it_never_applies() {
    let (_dir, manager, _live) = serving();
    let base = manager.generations.current().unwrap().unwrap();
    let rows = || manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
    let command = crate::command::tests::command("off-base", note());
    let error = manager
        .refuse_on(
            Some(&command),
            None,
            None,
            "no zone x",
            Revision::new(base.value() - 1),
            UnixSeconds::new(300),
        )
        .expect_err("a base that moved");
    assert!(matches!(error, CommandError::Moved { .. }), "{error}");
    assert!(manager.control.get(&command.id).unwrap().is_none());
    manager
        .refuse_on(
            Some(&command),
            None,
            None,
            "no zone x",
            base,
            UnixSeconds::new(310),
        )
        .unwrap();
    let row = manager.control.get(&command.id).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(row.problem.as_deref(), Some("no zone x"));
    let recorded = rows();
    let again = manager
        .refuse_on(
            Some(&command),
            None,
            None,
            "no zone x",
            base,
            UnixSeconds::new(320),
        )
        .expect_err("a repeat");
    assert!(
        matches!(again, CommandError::AlreadyFailed { .. }),
        "{again}"
    );
    for error in [
        manager.submit_on(command.clone(), base, false, UnixSeconds::new(330)),
        manager.submit(command.clone(), UnixSeconds::new(340)),
    ]
    .map(|outcome| outcome.expect_err("the refused key"))
    {
        assert!(
            matches!(error, CommandError::AlreadyFailed { .. }),
            "{error}"
        );
    }
    assert_eq!(rows(), recorded);
    assert_eq!(manager.generations.current().unwrap(), Some(base));
    manager
        .refuse_on(None, None, None, "no zone x", base, UnixSeconds::new(350))
        .unwrap();
    assert_eq!(rows(), recorded);
    let stale = manager
        .refuse_on(
            None,
            None,
            Some(&crate::command::tests::against(&manager, base.value() - 1)),
            "no zone x",
            base,
            UnixSeconds::new(360),
        )
        .expect_err("a stale If-Match");
    assert!(matches!(stale, CommandError::Stale { .. }), "{stale}");
    assert_eq!(rows(), recorded);
    let keyed = crate::command::tests::command("off-stale", note());
    let stale = manager
        .refuse_on(
            Some(&keyed),
            None,
            Some(&crate::command::tests::against(&manager, base.value() - 1)),
            "no zone x",
            base,
            UnixSeconds::new(370),
        )
        .expect_err("a stale If-Match with a key");
    assert!(matches!(stale, CommandError::Stale { .. }), "{stale}");
    let row = manager.control.get(&keyed.id).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(manager.generations.current().unwrap(), Some(base));
}

/// Two commands of one update get two ids of 128 random bits each, so their digests in the
/// journal differ too. Each names the zone as its origin.
#[test]
fn two_commands_of_one_update_get_two_ids() {
    let one = update_command(
        example_test(),
        add("a", 1),
        zone::Sender::new(sender(), zone::Transport::Stream),
        Transport::Tcp,
    );
    let two = update_command(
        example_test(),
        add("a", 1),
        zone::Sender::new(sender(), zone::Transport::Stream),
        Transport::Tcp,
    );
    assert_ne!(one.id, two.id);
    assert_ne!(command_digest(&one.id), command_digest(&two.id));
    for command in [&one, &two] {
        let hex = command.id.as_str().strip_prefix("update:");
        let hex = hex.expect("the prefix of an update");
        assert_eq!(hex.len(), 32, "{}", command.id);
        assert!(hex.bytes().all(|octet| octet.is_ascii_hexdigit()), "{hex}");
        assert_eq!(command.origin, origin());
        assert_eq!(command.revision, None);
    }
}

/// The same add sent twice applies once and answers the second as unchanged, because each is
/// its own command. The control: one command sent twice is answered as a repeat.
#[test]
fn the_same_add_sent_twice_applies_once_and_is_never_repeated() {
    let (_dir, manager, _live) = serving();
    let first = update_command(
        example_test(),
        add("a", 1),
        zone::Sender::new(sender(), zone::Transport::Stream),
        Transport::Tcp,
    );
    let outcome = manager
        .zones()
        .submit_update(first.clone(), UnixSeconds::new(200));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let second = update_command(
        example_test(),
        add("a", 1),
        zone::Sender::new(sender(), zone::Transport::Stream),
        Transport::Tcp,
    );
    let outcome = manager.zones().submit_update(second, UnixSeconds::new(210));
    assert_eq!(outcome.unwrap(), UpdateDone::Unchanged);
    let outcome = manager.zones().submit_update(first, UnixSeconds::new(220));
    assert_eq!(outcome.unwrap(), UpdateDone::Repeated);
}

/// The transport tells a reused id apart, and the sender does not. The derived ids of one
/// update from two senders, or over two transports, differ, because `hash_payload` reads both.
/// The row keeps no sender, not even in its digest, so an id reused over another transport is
/// another change, and one reused by another sender over the same transport is answered as the
/// repeat it reads as. An update id is random and made by the server, so no sender reuses one.
#[test]
fn a_reused_id_is_told_apart_by_its_transport_not_its_sender() {
    let base = command("x", add("a", 1));
    let derived =
        |command: &Command| crate::command::command_id("api", &command.payload, Revision::new(3));
    let other = sent_by(base.clone(), stranger(), Transport::Tcp);
    let tls = sent_by(base.clone(), sender(), Transport::Tls);
    assert_ne!(derived(&base), derived(&other));
    assert_ne!(derived(&base), derived(&tls));
    let (_dir, manager, _live) = serving();
    assert_eq!(
        manager
            .zones()
            .submit_update(base, UnixSeconds::new(200))
            .unwrap(),
        UpdateDone::Applied
    );
    let error = manager
        .zones()
        .submit_update(tls, UnixSeconds::new(210))
        .expect_err("another change");
    assert!(error.to_string().contains("another change"), "{error}");
    let outcome = manager.zones().submit_update(other, UnixSeconds::new(220));
    assert_eq!(outcome.unwrap(), UpdateDone::Repeated);
    let row = manager.control.get(&id("x")).unwrap().unwrap();
    let address = stranger().to_string();
    assert!(!row.summary.contains(&address) && !row.summary.contains("192.0.2.1"));
}

/// An identifier names one change: reused for another zone, it is refused.
#[test]
fn a_reused_identifier_for_another_zone_is_refused() {
    let (_dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let other = Command {
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("other-zone").unwrap(),
            update: add("a", 1),
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
        ..command("u1", add("a", 1))
    };
    let error = manager
        .zones()
        .submit_update(other, UnixSeconds::new(210))
        .expect_err("another change");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
}

/// Two different updates of one zone get two identifiers, keyed or not, and one update
/// gets one.
#[test]
fn two_updates_get_two_identifiers() {
    let one = command("x", add("a", 1)).payload;
    let two = command("x", add("b", 2)).payload;
    assert_ne!(
        crate::command::command_id("api", &one, Revision::new(3)),
        crate::command::command_id("api", &two, Revision::new(3))
    );
    assert_ne!(
        crate::command::command_id_for_key("api", "key", &one),
        crate::command::command_id_for_key("api", "key", &two)
    );
    assert_eq!(
        crate::command::command_id("api", &one, Revision::new(3)),
        crate::command::command_id("api", &command("y", add("a", 1)).payload, Revision::new(3))
    );
}
