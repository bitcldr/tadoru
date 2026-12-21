//! The sender of an update with its key and its way, under the lock of the applier: the second
//! check reads the key and the way that the query path read, the steps before the row read them
//! too, and an unsigned update keeps the summary of its row of before.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// The zone `example.test` whose `zone.toml` holds `rules`.
fn ruled(rules: &str) -> Payload {
    crate::command::tests::replace(
        "zones/example-test/zone.toml",
        &format!("name = \"example.test\"\nkind = \"primary\"\n{EVERY_ADDRESS}{rules}"),
    )
}

/// A rule of `key` alone for the A records below the apex, with the default of `udp`.
fn of_key(key: &str) -> String {
    format!("[[update.allow]]\nkey = [\"{key}\"]\nnames = [\"*.example.test\"]\ntypes = [\"A\"]\n")
}

/// `command` sent by `address`, `way`, over `over`, signed by `key` where given.
fn signed(
    mut command: Command,
    (address, way, over): (std::net::IpAddr, zone::Transport, Transport),
    key: Option<&str>,
) -> Command {
    if let Payload::ZoneUpdate {
        sender, transport, ..
    } = &mut command.payload
    {
        let from = zone::Sender::new(address, way);
        *sender = match key {
            Some(key) => from.with_key(dns_proto::Name::from_text(key).unwrap()),
            None => from,
        };
        *transport = over;
    }
    command
}

/// Over a stream, from the sender of these tests.
fn stream() -> (std::net::IpAddr, zone::Transport, Transport) {
    (sender(), zone::Transport::Stream, Transport::Tcp)
}

/// Whether the zone served holds `a.example.test`.
fn holds_a(live: &Live) -> bool {
    let name = dns_proto::Name::from_text("a.example.test.").unwrap();
    live.snapshot()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// The update of K1 waits while a revision moves its rule, the same in every other way, to K2.
/// The applier refuses it by the update policy, its row records the refusal, no journal is made,
/// and the zone does not change. The control: with no revision between, it applies. Breaks: the
/// second check that lets any key meet a rule of a key, or a sender that loses its key on the way
/// (the control fails).
#[test]
fn a_rule_moved_to_another_key_while_an_update_waits_refuses_it() {
    for (case, moved) in [("kept", false), ("moved", true)] {
        let (dir, manager, live) = serving();
        generation(&manager, "k1", ruled(&of_key("k1.test")), 150);
        let update = signed(command("u1", add("a", 1)), stream(), Some("k1.test."));
        if moved {
            generation(&manager, "k2", ruled(&of_key("k2.test")), 160);
        }
        let outcome = manager.zones().submit_update(update, UnixSeconds::new(200));
        if !moved {
            assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{case}");
            assert!(holds_a(&live), "{case}");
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
        assert!(!journal(&dir).exists(), "{case}");
        assert!(!holds_a(&live), "{case}");
    }
}

/// A relayed update of K1, from the client that its PROXY header claims, waits while a revision
/// puts in the place of the rule of K1 a rule by address that holds the claim and takes UDP. The
/// applier refuses it, because a relayed sender meets the rules of a key alone, and the zone does
/// not change. The control: with no revision between, it applies. Break: the second check that
/// reads a relayed sender as one over UDP.
#[test]
fn a_rule_by_address_put_under_a_relayed_update_refuses_it() {
    let claimed = std::net::IpAddr::from([192, 0, 2, 9]);
    let relayed = (claimed, zone::Transport::Relayed, Transport::Udp);
    let by_address = "[[update.allow]]\nfrom = [\"192.0.2.9\"]\nnames = [\"*.example.test\"]\n\
                      types = [\"A\"]\nudp = true\n";
    for (case, moved) in [("kept", false), ("moved", true)] {
        let (dir, manager, live) = serving();
        generation(&manager, "k1", ruled(&of_key("k1.test")), 150);
        let update = signed(command("u1", add("a", 1)), relayed, Some("k1.test."));
        if moved {
            generation(&manager, "address", ruled(by_address), 160);
        }
        let outcome = manager.zones().submit_update(update, UnixSeconds::new(200));
        match moved {
            false => assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{case}"),
            true => {
                let error = outcome.expect_err(case);
                assert!(
                    error.to_string().contains("update policy"),
                    "{case}: {error}"
                );
                assert!(!journal(&dir).exists(), "{case}");
            }
        }
        assert_eq!(holds_a(&live), !moved, "{case}");
    }
}

/// A command row from before this build reads as an unsigned update: the summary of an unsigned
/// update is the one that main 58b56b6a5 gave, over TCP and over UDP, and so is the id that
/// `hash_payload` derives. So a resend of that update under its id is answered by its row. The
/// same id with a key is another change. Break: the key in the digest as an empty field where
/// there is none.
#[test]
fn an_unsigned_update_keeps_the_summary_of_before() {
    let base = command("x", add("a", 1));
    let udp = sent_by(base.clone(), sender(), Transport::Udp);
    for (command, summary, derived) in [
        (
            &base,
            "update the records of zone example-test (587b08335938dcd3)",
            "api:e4c75229dd17a0b4e626b984",
        ),
        (
            &udp,
            "update the records of zone example-test (f41a62f101e19cb1)",
            "api:34b72615a97b57d96933c263",
        ),
    ] {
        assert_eq!(crate::command::ids::summarize(&command.payload), summary);
        let id = crate::command::command_id("api", &command.payload, Revision::new(3));
        assert_eq!(id.as_str(), derived);
    }
    let keyed = signed(base.clone(), stream(), Some("k1.test."));
    let relayed = signed(
        base.clone(),
        (sender(), zone::Transport::Relayed, Transport::Udp),
        Some("k1.test."),
    );
    let summaries: Vec<String> = [&base, &keyed, &relayed]
        .iter()
        .map(|command| crate::command::ids::summarize(&command.payload))
        .collect();
    assert_ne!(summaries[0], summaries[1], "a key is another change");
    assert_ne!(summaries[1], summaries[2], "a relay is another change");

    let (_dir, manager, _live) = serving();
    assert_eq!(
        manager
            .zones()
            .submit_update(base.clone(), UnixSeconds::new(200))
            .unwrap(),
        UpdateDone::Applied
    );
    assert_eq!(
        manager
            .zones()
            .submit_update(base, UnixSeconds::new(210))
            .unwrap(),
        UpdateDone::Repeated
    );
    let error = manager
        .zones()
        .submit_update(keyed, UnixSeconds::new(220))
        .expect_err("another change");
    assert!(error.to_string().contains("another change"), "{error}");
}

/// The steps before the row read the sender whole: under a rule of a key alone, a signed update is
/// not refused there, and the same update with no key is. Break: `refused_by_policy` that builds
/// the sender with no key.
#[test]
fn the_steps_before_the_row_read_the_key_of_the_sender() {
    let (_dir, manager, live) = serving();
    generation(&manager, "k1", ruled(&of_key("k1.test")), 150);
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap();
    let applying = manager.hold_applying().unwrap();
    let keyed = signed(command("u1", add("a", 1)), stream(), Some("k1.test."));
    assert!(!refused_by_policy(&applying, zone, &keyed, &[]));
    let bare = command("u2", add("a", 1));
    assert!(refused_by_policy(&applying, zone, &bare, &[]));
}

/// A sender whose way does not agree with the transport of its payload is refused before the
/// rules, which would read the wrong way: a stream over UDP, and a relayed datagram over TCP. The
/// control: a relayed datagram over UDP applies. Break: the check of agreement left out, so the
/// stream over UDP passes a rule that takes no UDP.
#[test]
fn a_way_that_does_not_agree_with_the_transport_is_refused() {
    let tcp_only = "[[update.allow]]\nkey = [\"k1.test\"]\nnames = [\"*.example.test\"]\n\
                    types = [\"A\"]\nudp = false\n";
    for (case, way, over, applies) in [
        (
            "a stream over udp",
            zone::Transport::Stream,
            Transport::Udp,
            false,
        ),
        (
            "relayed over tcp",
            zone::Transport::Relayed,
            Transport::Tcp,
            false,
        ),
        (
            "a stream over tcp",
            zone::Transport::Stream,
            Transport::Tcp,
            true,
        ),
    ] {
        let (_dir, manager, _live) = serving();
        generation(&manager, "k1", ruled(tcp_only), 150);
        let update = signed(
            command("u1", add("a", 1)),
            (sender(), way, over),
            Some("k1.test."),
        );
        let outcome = manager.zones().submit_update(update, UnixSeconds::new(200));
        match applies {
            true => assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{case}"),
            false => {
                let error = outcome.expect_err(case);
                assert!(
                    error.to_string().contains("does not agree"),
                    "{case}: {error}"
                );
            }
        }
    }
}
