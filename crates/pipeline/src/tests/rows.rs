//! The rows of the query log.

use super::*;

/// Every answered query becomes a row, and the row says what happened.
#[tokio::test]
async fn an_answered_query_becomes_a_row() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    let response = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Answered);

    // The writer batches, so the row arrives within its wait rather than at
    // once. This is the same wait a dashboard would see.
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.name.as_deref(), Some("example.test."));
    assert_eq!(row.qtype, RecordType::A.value());
    assert_eq!(row.rcode, Rcode::NOERROR.value());
    assert_eq!(row.answers, 1);
    assert_eq!(row.source, query_log::Source::Local);
    assert_eq!(
        row.client.map(|c| c.to_string()).as_deref(),
        Some("192.0.2.1")
    );
    assert!(row.at > 0, "the row has no time on it");
}

/// A packet this server will not answer produces no row. There is no client
/// waiting to account for. A control query after it is the one row that the reads see.
#[tokio::test]
async fn a_query_that_is_dropped_becomes_no_row() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

    let mut out = Vec::new();
    let response = service
        .handle(b"not a message", context(Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Drop);

    // A control after it: one answered query, whose row the reads see. The intake takes the items
    // of the feed in their order, so a row of the dropped packet would show with the control.
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let response = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Answered);
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows.len(), 1, "the dropped packet made a row");
    assert_eq!(rows[0].name.as_deref(), Some("example.test."));
}

/// With names off, the name is nowhere in the row, and the row is still there
/// with its counts. The address is still there, because the two switches are
/// separate decisions.
#[tokio::test]
async fn with_names_off_the_client_is_still_there() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].name, None);
    assert_eq!(
        rows[0].client.map(|address| address.to_string()).as_deref(),
        Some("192.0.2.1")
    );
}

/// With clients off, the name is still there and the row still counts.
#[tokio::test]
async fn with_clients_off_the_name_is_still_there() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client, None);
    assert_eq!(rows[0].name.as_deref(), Some("example.test."));
    assert_eq!(rows[0].answers, 1);
}

/// The one thing this switch must not leave behind.
///
/// An address gone and `kids-tablet` still in the row says which machine asked, which
/// is the fact the operator turned off.
#[tokio::test]
async fn with_clients_off_the_client_name_goes_too() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            clients: Arc::new(named("kids-tablet", "192.0.2.1")),
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client, None);
    assert_eq!(rows[0].client_name, None);
}

/// A row carries the name the operator wrote, which is the point of the file.
#[tokio::test]
async fn a_row_carries_the_name_of_the_client_that_asked() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            clients: Arc::new(named("kids-tablet", "192.0.2.1")),
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client_name.as_deref(), Some("kids-tablet"));
}

/// A query no selector names is the default client, and the row says so rather than
/// leaving the column empty. Empty is what an older build wrote.
#[tokio::test]
async fn a_client_nothing_names_is_the_default_client() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            clients: Arc::new(named("office", "198.51.100.7")),
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client_name.as_deref(), Some("default"));
}

/// A change to the switches applies to the next query, with no restart. That is
/// what makes them settings rather than startup flags.
#[tokio::test]
async fn turning_a_switch_off_applies_to_the_next_query() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        wait_for_rows(&telemetry.store, 1)[0].name.as_deref(),
        Some("example.test.")
    );

    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..zoned_settings()
        },
    );
    out.clear();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 2);
    // Newest first, so the row from after the change is the first one.
    assert_eq!(rows[0].name, None, "the change waited for a restart");
    assert_eq!(rows[1].name.as_deref(), Some("example.test."));
}

/// The row keeps the transport that the query came over, and the AA bit of the response that
/// the client got. A zone of this server sets it. A
/// REFUSED that this server writes does not, and neither does a forwarded answer whose
/// upstream set it, because this server repeats somebody else's answer. An alias in a zone to
/// a name outside it keeps the bit of the zone and is `forwarded`, so the hourly counts tell
/// it from a zone answer by its source. Breaks: write `true` for every local source, and the
/// REFUSED has the bit. Copy the bit of the upstream, and the forwarded row has it.
#[tokio::test]
async fn the_row_keeps_the_transport_and_the_aa_bit_that_went_out() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers = vec![address_of("www.example.com", [192, 0, 2, 1])];
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        serving(zoned(), vec![Upstream::udp([local])]).with_query_log(telemetry.log.clone());

    let mut out = Vec::new();
    let zone = query_for(b"\x07example\x04test\x00", RecordType::A);
    service
        .handle(&zone, context(Transport::Tls), &mut out)
        .await;
    out.clear();
    let away = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
    service
        .handle(&away, context(Transport::Udp), &mut out)
        .await;
    assert!(
        !Message::parse(&out).unwrap().flags.authoritative(),
        "the upstream set AA, and the server does not repeat it"
    );
    // An alias in the zone to a name outside it: the zone begins the answer, so it has the
    // AA bit, and the upstream finishes it, so its source is `forwarded`. The hourly counts
    // read the source for this, and the row keeps the bit as it went.
    out.clear();
    let chased = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    service
        .handle(&chased, context(Transport::Tcp), &mut out)
        .await;

    // Then nobody may recurse, so the same name outside the zones is a REFUSED that this
    // server writes.
    service.reload(
        Revision::new(2),
        Settings {
            recursion: allowing(Vec::new()),
            ..settings_of(&service)
        },
    );
    out.clear();
    service
        .handle(&away, context(Transport::Quic), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);

    let rows = wait_for_rows(&telemetry.store, 4);
    let facts: Vec<_> = rows
        .iter()
        .map(|row| (row.source, row.transport, row.authoritative))
        .collect();
    assert_eq!(
        facts,
        [
            (Source::Local, Some(Transport::Quic), Some(false)),
            (Source::Forwarded, Some(Transport::Tcp), Some(true)),
            (Source::Forwarded, Some(Transport::Udp), Some(false)),
            (Source::Local, Some(Transport::Tls), Some(true)),
        ]
    );
}

/// The row's moment is when the query arrived, not when the answer was
/// finished. A slow query recorded at the end lands in the wrong minute.
#[tokio::test]
async fn the_row_says_when_the_query_arrived() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

    // A context that says the query arrived a second ago, which is what a slow
    // resolution looks like from here.
    let ctx = context(Transport::Udp).with_received_at(Instant::now() - Duration::from_secs(1));
    let before = crate::row::unix_millis().value();
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service.handle(&query, ctx, &mut out).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    let at = rows[0].at;
    assert!(
        at <= before - 900 && at >= before - 1100,
        "the row says {at} and the query arrived about {} ",
        before - 1000
    );
    assert!(rows[0].elapsed_us >= 1_000_000, "{}", rows[0].elapsed_us);
}

/// With both off, nothing of either is anywhere in the row.
#[tokio::test]
async fn what_is_not_stored_is_not_in_the_row() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            privacy: query_log::Privacy {
                store_names: false,
                store_clients: false,
            },
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    let row = &rows[0];
    assert_eq!(row.name, None);
    assert_eq!(row.client, None);
    // The whole row, not only the two columns: a redaction that leaves the
    // value in a third place is not a redaction.
    let whole = format!("{row:?}");
    assert!(!whole.contains("example"), "{whole}");
    assert!(!whole.contains("192.0.2.1"), "{whole}");
    // And what the row is for still works.
    assert_eq!(row.qtype, RecordType::A.value());
    assert_eq!(row.answers, 1);
    // The transport follows the address, and the AA bit follows neither switch. The log
    // allows both, so this is the filter of `row_for`.
    assert_eq!(row.transport, None);
    assert_eq!(row.authoritative, Some(true));
}

/// `dns_updates_total` counts each update by what became of it: a stranger is `refused`, a
/// server that takes no update `failed`, and an update that the applier answers counts as the
/// applier says, `applied` and then `unchanged`. An update whose query went counts once too,
/// with no query log to write its row. An update that the applier applies after the deadline
/// of its query counts `applied`, with the query log on and off, and its row says SERVFAIL,
/// which is what the client was told.
#[test]
fn each_update_counts_by_its_result() {
    let tally = browsing::Tally::default();
    // A clock that stands still until every task waits, so a deadline passes at once.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a runtime");
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = query_log(dir.path());
    let text = "$TTL 300\n\
                @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.example.test.\n\
                ns IN A   192.0.2.53\n";
    let rule = zone::UpdateRule::new(
        vec![dns_proto::IpNet::parse("192.0.2.1").expect("a network")],
        vec![zone::NamePattern::parse("*.example.test").expect("a pattern")],
        zone::UpdateTypes::Only(vec![RecordType::A]),
        true,
    )
    .expect("a rule");
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        name_of("example.test"),
        text,
    )
    .expect("a zone")
    .with_policy(zone::UpdatePolicy::new(vec![rule]));
    let zones = Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones"));
    // An add of `laptop.example.test A 192.0.2.77`.
    let mut add = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    add.extend_from_slice(&wire_of("example.test"));
    add.extend_from_slice(&[0, 6, 0, 1]);
    add.extend_from_slice(&wire_of("laptop.example.test"));
    add.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 77]);
    let ask = |service: &DnsService, client: &'static str| {
        let (service, add) = (service.clone(), add.clone());
        async move {
            let mut out = Vec::new();
            let peer = crate::tests::peer(format!("{client}:53535").parse().expect("an address"));
            let ctx = context(Transport::Udp).with_client(peer);
            service.handle(&add, ctx, &mut out).await;
        }
    };
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let idle = DnsService::new()
                .with_zones(Arc::clone(&zones))
                .open_to_every_address();
            ask(&idle, "198.51.100.7").await;
            ask(&idle, "192.0.2.1").await;
            let (channel, mut requests) = tokio::sync::mpsc::unbounded_channel();
            let applying = DnsService::new()
                .with_zones(Arc::clone(&zones))
                .open_to_every_address()
                .with_updates(channel);
            let applied = |result| UpdateAnswer {
                rcode: Rcode::NOERROR,
                result,
                extended: None,
            };
            for result in [UpdateResult::Applied, UpdateResult::Unchanged] {
                let task = tokio::spawn(ask(&applying, "192.0.2.1"));
                let request: UpdateRequest = requests.recv().await.expect("a request");
                request.reply.send(applied(result));
                task.await.expect("the query");
            }
            // A query that goes while it waits, as the futures of a closed TCP connection
            // go: its update counts as the applier answers it after, and as `failed` where
            // the applier drops it unanswered.
            for answers in [true, false] {
                let task = tokio::spawn(ask(&applying, "192.0.2.1"));
                let request: UpdateRequest = requests.recv().await.expect("a request");
                task.abort();
                assert!(task.await.expect_err("aborted").is_cancelled());
                match answers {
                    true => request.reply.send(applied(UpdateResult::Applied)),
                    false => drop(request),
                }
            }
            // An update that the applier still holds when the deadline passes, and applies
            // after: the client gets SERVFAIL, and the update counts as the applier did it.
            let (channel, mut logged_requests) = tokio::sync::mpsc::unbounded_channel();
            let logged = DnsService::new()
                .with_zones(Arc::clone(&zones))
                .open_to_every_address()
                .with_query_log(telemetry.log.clone())
                .with_updates(channel);
            for (service, requests) in [(&applying, &mut requests), (&logged, &mut logged_requests)]
            {
                let task = tokio::spawn(ask(service, "192.0.2.1"));
                let held: UpdateRequest = requests.recv().await.expect("a request");
                task.await.expect("the query, answered at its deadline");
                held.reply.send(applied(UpdateResult::Applied));
            }
            // And one that the applier drops after the deadline, which counts `failed`.
            let task = tokio::spawn(ask(&applying, "192.0.2.1"));
            let held: UpdateRequest = requests.recv().await.expect("a request");
            task.await.expect("the query, answered at its deadline");
            drop(held);
        });
    });
    let counted = |result: &str| tally.of(telemetry::UPDATES, Some(("result", result)));
    let counts: Vec<u64> = ["applied", "unchanged", "refused", "failed"]
        .into_iter()
        .map(counted)
        .collect();
    assert_eq!(counts, [4, 1, 1, 3]);
    let rows = wait_for_rows(&telemetry.store, 1);
    let codes: Vec<u16> = rows.iter().map(|row| row.rcode).collect();
    assert_eq!(codes, [Rcode::SERVFAIL.value()], "{rows:?}");
}

/// A blocked query becomes a row that names the list and the rule, all the way to the
/// database.
///
/// The unit test above reads the answer. This reads what an operator reads, which is a row
/// the writer put on disk, so it covers the row builder and the privacy filter as well.
///
/// A transfer request for the same blocked name is in it for the opposite reason. The refusal
/// happens above the blocking test, for every name, so its row names no rule. A row that
/// named one would say the lists refused the transfer, which is false.
#[tokio::test]
async fn a_blocked_query_becomes_a_row_naming_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());
    let running = settings_of(&service);

    for qtype in [RecordType::A, RecordType::AXFR] {
        answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", qtype),
        )
        .await;
    }

    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows.len(), 2);
    let blocked = rows
        .iter()
        .find(|row| row.qtype == RecordType::A.value())
        .expect("the blocked question wrote no row");
    assert_eq!(blocked.source, query_log::Source::Blocked);
    assert_eq!(blocked.policy, query_log::PolicyState::Applied);
    assert_eq!(blocked.block_group.as_deref(), Some("default"));
    assert_eq!(blocked.block_list.as_deref(), Some("ours"));
    assert_eq!(blocked.block_rule.as_deref(), Some("*.ads.example.com"));

    let refused = rows
        .iter()
        .find(|row| row.qtype == RecordType::AXFR.value())
        .expect("the refused transfer wrote no row");
    assert_eq!(refused.source, query_log::Source::Local);
    assert_eq!(refused.block_group, None);
    assert_eq!(refused.block_list, None);
    assert_eq!(refused.block_rule, None);

    // With names off, the rule goes and the list and the group stay: neither is a name.
    telemetry.store.set_privacy(query_log::Privacy {
        store_names: false,
        store_clients: true,
    });
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..running
        },
    );
    answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 3);
    let quiet = rows
        .iter()
        .find(|row| row.block_rule.is_none())
        .expect("a row written with names off");
    assert_eq!(quiet.name, None);
    assert_eq!(quiet.block_list.as_deref(), Some("ours"));
    assert_eq!(quiet.block_group.as_deref(), Some("default"));
}

/// A blocked row names the kind of rule that matched, beside the list that holds it.
///
/// Three tiers answer here and each one names itself. A source reports `source` with its
/// id, a top-level entry of `blocking.toml` reports `baseline` with no id, and the group's
/// own entry reports `group`. A source id is any name an operator picks, so the word is its
/// own column rather than a value in `block_list`.
#[tokio::test]
async fn a_blocked_row_names_the_kind_of_rule_that_matched() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(
        &["ads.example.com"],
        &["tracker.example.net", "both.example.com"],
        |key| {
            vec![Group {
                name: group("kids"),
                sources: vec![key],
                entries: Arc::new(rules_of(&["own.example.org", "both.example.com"], &[]).0),
                ..Group::default()
            }]
        },
    )
    .with_query_log(telemetry.log.clone());

    for name in [
        b"\x03ads\x07example\x03com\x00".as_slice(),
        b"\x07tracker\x07example\x03net\x00".as_slice(),
        b"\x03own\x07example\x03org\x00".as_slice(),
        b"\x04both\x07example\x03com\x00".as_slice(),
    ] {
        answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
    }

    // By the rule rather than by position: the four rows share a millisecond, and the
    // rule is what says which tier answered a question.
    let rows = wait_for_rows(&telemetry.store, 4);
    let found = |rule: &str| {
        let row = rows
            .iter()
            .find(|row| row.block_rule.as_deref() == Some(rule))
            .unwrap_or_else(|| panic!("no row carries {rule}"));
        (row.block_origin, row.block_list.clone())
    };

    assert_eq!(
        found("*.ads.example.com"),
        (
            Some(query_log::BlockOrigin::Source),
            Some("strict".to_string())
        )
    );
    assert_eq!(
        found("*.tracker.example.net"),
        (Some(query_log::BlockOrigin::Baseline), None),
        "the baseline entries are nobody's list"
    );
    assert_eq!(
        found("*.own.example.org"),
        (Some(query_log::BlockOrigin::Group), None),
        "a group's own entry is not the source the group names"
    );
    // The caller states the order as well as the word, so a name in two tiers reports the
    // first of them. Without this, a swapped pair of tiers writes the wrong word and
    // nothing else notices. Found by review.
    assert_eq!(
        found("*.both.example.com"),
        (Some(query_log::BlockOrigin::Group), None),
        "the group tier is asked before the baseline one"
    );
}

/// A blocked row keeps `block_origin` with both privacy switches off.
///
/// The column names a kind of rule, and neither the machine that asked nor the name it
/// asked for. So neither switch covers it, the same as `policy` and `block_list`.
#[tokio::test]
async fn the_origin_survives_both_privacy_switches() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());
    let running = settings_of(&service);

    // The writer checks the switches as well as the pipeline, so both have to be told.
    telemetry.store.set_privacy(query_log::Privacy {
        store_names: false,
        store_clients: false,
    });
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                store_clients: false,
            },
            ..running
        },
    );

    answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    let row = &rows[0];
    assert_eq!(row.name, None);
    assert_eq!(row.client, None);
    assert_eq!(row.block_rule, None, "the rule is a name");
    assert_eq!(row.block_group, None, "a group of one machine is a client");
    assert_eq!(row.policy, query_log::PolicyState::Applied);
    assert_eq!(row.block_list.as_deref(), Some("ours"));
    assert_eq!(
        row.block_origin,
        Some(query_log::BlockOrigin::Source),
        "the column under neither switch went with them"
    );
}
