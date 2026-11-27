//! The blocking test: the lists, the modes, bypass, the switch, the canary, private relay and the
//! setting off.

use super::*;

/// `judged` keeps the allow rule that wins, and says `Unlisted` where nothing is about the name.
///
/// Breaks it: if the allow-pattern arm returned `Judged::Unlisted`, the pattern checks would
/// fail. If the `Allowed` arm of `decide` returned `Judged::Unlisted` again (the way
/// `hit_of` dropped the hit), the allowed name here would fail. If an unmatched name came back
/// as `Allowed` or `Blocked`, the unlisted name would fail.
#[test]
fn judged_keeps_the_allow_hit_and_says_unlisted_for_the_rest() {
    let (entries, _) = rules_of(&["ads.test"], &["ok.ads.test"]);
    let group = Group {
        entries: Arc::new(entries),
        ..Group::default()
    };
    let blocking = Blocking::default();
    let held = blocklist::Sources::empty();
    let judge = |text: &str| judged(&name_of(text), RecordType::A, &group, &blocking, &held);

    assert!(matches!(judge("x.ads.test"), Judged::Blocked(Hit::Name(_))));
    let allowed = judge("ok.ads.test");
    assert!(matches!(allowed, Judged::Allowed(Hit::Name(_))));
    assert!(allowed.blocked().is_none());
    assert!(matches!(judge("example.org"), Judged::Unlisted));
    let Judged::Allowed(Hit::Name(matched)) = allowed else {
        panic!("the allow entry wins");
    };
    assert!(matches!(matched.origin, blocklist::Origin::Group));

    // An allow pattern wins over a name the entries block, and over an unlisted name.
    let kids = tadoru_core::GroupName::new("kids").expect("a name");
    let group = Group {
        patterns: patterns_of(&[rule(r"^ok\.", blocklist::Action::Allow)], &kids),
        ..group
    };
    let judge = |text: &str| judged(&name_of(text), RecordType::A, &group, &blocking, &held);
    assert!(matches!(
        judge("ok.x.ads.test"),
        Judged::Allowed(Hit::Pattern(_))
    ));
    assert!(matches!(
        judge("ok.example.org"),
        Judged::Allowed(Hit::Pattern(_))
    ));
    assert!(matches!(judge("x.ads.test"), Judged::Blocked(Hit::Name(_))));
}

/// A group whose source holds allow rules alone takes the fast path, because the fast path
/// counts block rules and not the rules of the action of a source.
/// The control: one block rule in the same
/// source makes the group test. Break: count every rule of a set in `tests_nothing`.
#[test]
fn a_group_whose_sources_block_nothing_tests_nothing() {
    let group_over = |block: &[&str]| {
        let (rules, counts) = rules_of(block, &["ok.example.test", "fine.example.test"]);
        let compiled = Arc::new(blocklist::Compiled {
            id: blocklist::SourceId::new("fixes").expect("an id"),
            rules,
            scope: blocklist::Exceptions::Global,
            counts,
            inputs: blocklist::Checksum::new([5u8; 32]),
        });
        let group = Group {
            sources: vec![blocklist::SourceKey::of(&compiled)],
            ..Group::default()
        };
        let held = blocklist::Sources::empty().with(compiled);
        (group, held)
    };
    let blocking = Blocking::default();

    let (group, held) = group_over(&[]);
    assert!(tests_nothing(&group, &blocking, &held, RecordType::A));
    let (group, held) = group_over(&["ads.example.test"]);
    assert!(!tests_nothing(&group, &blocking, &held, RecordType::A));
}

/// A name a source blocks answers with the null address, and so does a name under it.
#[tokio::test]
async fn a_blocked_name_answers_the_null_address() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);

    let message = answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        message.answers[0].ttl.seconds(),
        2,
        "a blocked answer lives two seconds, so unblocking is not slow. The literal is the \
         point: comparing against the constant passes whatever the constant says"
    );
    assert!(
        !message.flags.authoritative(),
        "this server holds no zone for a blocked name"
    );
    assert!(
        message.authorities.is_empty(),
        "a SOA is what lets a client cache a block"
    );
    assert_eq!(
        message.questions,
        Message::parse(&query_for(b"\x03ads\x07example\x03com\x00", RecordType::A))
            .unwrap()
            .questions,
        "a client matches an answer on the question it asked"
    );

    // The same for an answer with no records, which is where a SOA would be the thing a
    // client caches. Asserting it only on a positive answer proved less than it looked.
    let empty = answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::MX),
    )
    .await;
    assert!(empty.answers.is_empty());
    assert!(
        empty.authorities.is_empty(),
        "a negative blocked answer carries no SOA either, so nothing caches it"
    );

    // The subtree rule, which is what a plain name in a published list means.
    let under = answer_from(
        &service,
        &query_for(b"\x03img\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(under.answers.len(), 1);
}

/// The name that a prefix test would block wrongly. Its reversed form has the rule as a
/// byte prefix, and only the label boundary keeps it out.
#[tokio::test]
async fn a_name_beside_a_blocked_one_is_not_blocked() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let message = answer_from(
        &service,
        &query_for(b"\x06adsnot\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NXDOMAIN,
        "with no forwarder it is NXDOMAIN, which is what an unblocked name gets here"
    );
    assert!(message.answers.is_empty());
}

/// Every type a blocked name is asked for, and what each one answers.
#[tokio::test]
async fn a_blocked_name_answers_by_type() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let name = b"\x03ads\x07example\x03com\x00";

    let aaaa = answer_from(&service, &query_for(name, RecordType::AAAA)).await;
    assert_eq!(
        aaaa.answers[0].rdata,
        RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
    );

    let any = answer_over_tcp(&service, &query_for(name, RecordType::ANY)).await;
    assert_eq!(any.answers.len(), 2, "ANY over TCP gets both addresses");

    // Every other type is an empty answer, except the one TXT carves out below: NOERROR
    // with no records, which RFC 2308 section 2.2 calls NODATA. A blocked MX answering an
    // address is a mail server that is not one.
    let mx = answer_from(&service, &query_for(name, RecordType::MX)).await;
    assert_eq!(mx.rcode(), Rcode::NOERROR);
    assert!(mx.answers.is_empty());

    // TXT explains the block instead, through the whole pipeline and back off the wire,
    // and it lives the same configured lifetime the address records do.
    let txt = answer_from(&service, &query_for(name, RecordType::TXT)).await;
    assert_eq!(txt.rcode(), Rcode::NOERROR);
    assert_eq!(txt.answers.len(), 1);
    assert_eq!(txt.answers[0].ttl.seconds(), 2);
    let RData::Txt(report) = &txt.answers[0].rdata else {
        panic!("TXT rdata that is not TXT");
    };
    assert_eq!(
        report.strings().next().expect("one string"),
        b"blocked by tadoru: list ours, rule *.ads.example.com"
    );

    // A zone transfer is refused. This server holds no zone for the name.
    let axfr = answer_from(&service, &query_for(name, RecordType::AXFR)).await;
    assert_eq!(axfr.rcode(), Rcode::REFUSED);
    assert!(axfr.answers.is_empty());

    let ixfr = answer_from(&service, &query_for(name, RecordType::IXFR)).await;
    assert_eq!(
        ixfr.rcode(),
        Rcode::REFUSED,
        "the incremental transfer is refused on the same ground as the full one"
    );
}

/// A client in `bypass` is answered as though no rule matched it, by address and by
/// subnet, of either family.
///
/// The name blocked is the local test zone itself, so a bypassed client's answer is the
/// real, positive, authoritative one: a proof a broken bypass that merely fell through to
/// some fixed answer of its own could not produce by accident.
#[tokio::test]
async fn a_bypassed_client_is_never_blocked() {
    let service = blocking(
        &[],
        &["example.test"],
        &[],
        &["192.0.2.1", "203.0.113.0/24", "2001:db8:20::1"],
    );
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    // A client in none of the bypass entries is blocked.
    let blocked = answer_as(&service, &query, "198.51.100.1").await;
    assert_eq!(blocked.rcode(), Rcode::NOERROR);
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );

    // By its own bare address, inside a bypassed subnet, and by a v6 address: all three
    // reach the real zone.
    for client in ["192.0.2.1", "203.0.113.5", "2001:db8:20::1"] {
        let reached = answer_as(&service, &query, client).await;
        assert_eq!(reached.rcode(), Rcode::NOERROR, "{client}");
        assert_eq!(
            reached.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "{client}"
        );
    }
}

/// A bypassed client's query is still logged, with no block columns: the same row a name
/// nobody blocked gets.
#[tokio::test]
async fn a_bypassed_clients_row_carries_no_block_columns() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&[], &["example.test"], &[], &["192.0.2.1"]).with_query_log(telemetry.log.clone());

    answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.1",
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Local);
    assert_eq!(rows[0].block_list, None);
    assert_eq!(rows[0].block_rule, None);
    assert_eq!(rows[0].policy, query_log::PolicyState::Bypassed);
}

/// A bypassed client reads `bypassed` even where the file names no source and no entry at
/// all, which is the fast path the bypass check must not be skipped ahead of. Found by
/// review, which caught the two checks in the order that let this happen.
#[tokio::test]
async fn a_bypassed_clients_row_reads_bypassed_with_nothing_else_configured() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = blocking(&[], &[], &[], &["192.0.2.1"]).with_query_log(telemetry.log.clone());

    answer_from(
        &service,
        &query_for(b"\x07example\x03com\x00", RecordType::A),
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Bypassed);
}

/// The decision that a client is bypassed is made before anything is awaited, so a
/// resolution that spends the whole deadline cannot lose it: the row still reads
/// `bypassed`, even though the answer itself became SERVFAIL. Found by review.
#[tokio::test]
async fn a_bypassed_clients_policy_survives_a_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    // A bound socket that never replies, so resolving spends the whole deadline.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dead = Upstream::udp([socket.local_addr().unwrap()]);
    let service = blocking(&[], &[], &[], &["192.0.2.1"])
        .with_upstreams(vec![dead])
        .with_deadline(Duration::from_millis(300))
        .with_query_log(telemetry.log.clone());

    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let outcome = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(outcome, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Bypassed);
}

/// `policy` describes the client, not the answer, so it survives a serialization failure
/// that replaces the answer with a local SERVFAIL. Found by review.
#[tokio::test]
async fn a_bypassed_clients_policy_survives_a_serialization_failure() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let upstream = fake_upstream_with_code(Rcode::BADVERS).await;
    let service = blocking(&[], &[], &[], &["192.0.2.1"])
        .with_upstreams(vec![upstream])
        .with_query_log(telemetry.log.clone());

    // No OPT record in the query, so there is none in the response either, which is what
    // makes the extended code unwritable and forces the replacement.
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let outcome = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(outcome, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Bypassed);
}

/// The switch off answers a name a list otherwise blocks as though nothing was configured at
/// all, and the row says `disabled` rather than leaving the block columns empty for no
/// stated reason.
///
/// Both positions of the switch, in one test and against one service. Only the `off` half
/// used to be here, which a build that never blocked anything passed. Found by review.
#[tokio::test]
async fn while_the_switch_is_off_a_blocked_name_answers_normally() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntilRestart));
    let service = blocking(&["ads.example.com"], &[], &[], &[])
        .with_switch(Arc::clone(&switch))
        .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    let message = answer_from(&service, &query).await;
    // No upstream is configured, so a name this build does not block resolves to the
    // ordinary answer for one nothing serves, rather than to the blocked address.
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);

    // The control: the same service and the same name, with the switch on. Without this the
    // NXDOMAIN above proves only that something answered.
    switch.store(Arc::new(tadoru_core::Switch::On));
    let blocked = answer_from(&service, &query).await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A([0, 0, 0, 0].into()),
        "the switch on blocks the same name the switch off let through"
    );

    // Newest first, so the second query's row comes back before the first's.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].policy, query_log::PolicyState::Applied);
    assert_eq!(rows[0].block_list.as_deref(), Some("ours"));
    // The rule as this server spells it, which is not the line the source held: a domain
    // rule covers the name and everything under it, so the row reads `*.ads.example.com`.
    assert_eq!(rows[0].block_rule.as_deref(), Some("*.ads.example.com"));
    assert_eq!(rows[1].policy, query_log::PolicyState::Disabled);
    assert_eq!(rows[1].block_list, None);
    assert_eq!(rows[1].block_rule, None);
}

/// A timed disable expires by being read: the first query inside the deadline is not
/// blocked, and the next one after it passes is blocked again with no further command and
/// no timer anywhere.
#[tokio::test]
async fn a_timed_disable_expires_on_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::On));
    let service = blocking(&["ads.example.com"], &[], &[], &[])
        .with_switch(Arc::clone(&switch))
        .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    // The deadline starts after the setup, which a loaded runner can stretch past a short
    // window, so the first query reads a deadline that has not passed.
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    switch.store(Arc::new(tadoru_core::Switch::OffUntil(deadline)));
    let before = answer_from(&service, &query).await;
    assert_eq!(before.rcode(), Rcode::NXDOMAIN, "still inside the deadline");
    // A read inside the deadline leaves the pointer alone, so the deadline is still there to
    // pass. Without this a switch that normalized eagerly would pass the rest of the test.
    assert!(matches!(**switch.load(), tadoru_core::Switch::OffUntil(_)));

    tokio::time::sleep(
        deadline.saturating_duration_since(std::time::Instant::now()) + Duration::from_millis(100),
    )
    .await;
    let after = answer_from(&service, &query).await;
    assert_eq!(
        after.answers[0].rdata,
        RData::A([0, 0, 0, 0].into()),
        "the deadline passed, so the block is back"
    );
    // The read past the deadline wrote the pointer back, which is the swap in
    // `switch_off`. Deleting that swap left this test passing on the answer alone, because
    // `is_off` computes the same result every time without it. Found by review.
    assert_eq!(
        **switch.load(),
        tadoru_core::Switch::On,
        "the expiring read normalized the pointer, so nothing re-derives the deadline"
    );

    // Newest first, so the second query's row comes back before the first's.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].policy, query_log::PolicyState::Applied);
    assert_eq!(rows[1].policy, query_log::PolicyState::Disabled);
}

/// The switch is read once per query, before anything is awaited, the same guarantee
/// `a_bypassed_clients_policy_survives_a_timeout` proves for bypass: a resolution that
/// spends the whole deadline cannot lose the decision that blocking was off for this query.
#[tokio::test]
async fn the_switchs_decision_survives_a_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dead = Upstream::udp([socket.local_addr().unwrap()]);
    let service = blocking(&["ads.example.com"], &[], &[], &[])
        .with_switch(Arc::new(ArcSwap::from_pointee(
            tadoru_core::Switch::OffUntilRestart,
        )))
        .with_upstreams(vec![dead])
        .with_deadline(Duration::from_millis(300))
        .with_query_log(telemetry.log.clone());

    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let started = std::time::Instant::now();
    let outcome = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let took = started.elapsed();
    assert_eq!(outcome, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
    // The SERVFAIL came from the deadline rather than from anything answering, which is the
    // whole point: a SERVFAIL this query reached at once would prove nothing about a decision
    // surviving a timeout. Found by review.
    assert!(
        took >= Duration::from_millis(300),
        "the query returned in {took:?}, so nothing timed out"
    );

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Disabled);
}

/// The canary answers NXDOMAIN for every type, with nothing in it and no SOA.
///
/// No SOA, so no resolver in between holds the refusal after the operator turns `canary` off.
/// The lists hold an unrelated name, so the answer comes from the
/// built-in table rather than from anything compiled.
#[tokio::test]
async fn the_canary_answers_nxdomain_for_every_type() {
    let service = with_dead_upstream(blocking(&["ads.example.com"], &[], &[], &[])).await;

    // `ANY` among them, because a client that sends it gets the same answer as one that asks
    // for a type. Review asked for it.
    for qtype in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::TXT,
        RecordType::MX,
        RecordType::ANY,
    ] {
        let message = answer_from(&service, &query_for(CANARY, qtype)).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{qtype}");
        assert!(message.answers.is_empty(), "{qtype}");
        assert!(
            message.authorities.is_empty(),
            "a SOA would let a resolver hold the refusal: {qtype}"
        );
        assert!(
            !message.flags.authoritative(),
            "this server holds no zone for the canary: {qtype}"
        );
    }

    // The control, so the NXDOMAIN above is the table rather than the shape of every answer
    // here. An ordinary name spends the deadline on the upstream that never answers.
    let ordinary = answer_from(
        &service,
        &query_for(b"\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        ordinary.rcode(),
        Rcode::SERVFAIL,
        "an ordinary name goes upstream, and this upstream never answers"
    );
}

/// The silent upstream is reached, and the deadline is what fails the query.
///
/// The control every test below leans on, so it is proved once here rather than assumed. An
/// ordinary name is SERVFAIL and it takes the deadline to get there, which is a query that
/// left the process. The canary is NXDOMAIN and it takes almost none, which is a query that
/// did not. Review asked for this: with the socket dropped, both answers were fast
/// failures and every assertion below held for the wrong reason.
#[tokio::test]
async fn an_ordinary_name_spends_the_deadline_and_the_canary_does_not() {
    let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;

    let started = std::time::Instant::now();
    let ordinary = answer_from(
        &service,
        &query_for(b"\x07example\x03com\x00", RecordType::A),
    )
    .await;
    let upstream_took = started.elapsed();
    assert_eq!(ordinary.rcode(), Rcode::SERVFAIL);
    assert!(
        upstream_took >= DEAF,
        "the query failed in {upstream_took:?}, so it never waited on the upstream"
    );

    let started = std::time::Instant::now();
    let canary = answer_from(&service, &query_for(CANARY, RecordType::A)).await;
    let built_in_took = started.elapsed();
    assert_eq!(canary.rcode(), Rcode::NXDOMAIN);
    assert!(
        built_in_took < DEAF,
        "the canary took {built_in_took:?}, so it went upstream rather than to the table"
    );
}

/// An allow entry does not turn the canary off.
///
/// The hole review found in the first draft. An allow entry is a rule about advertising, and
/// this answer is about which resolver a browser uses, so a broad entry written for one must
/// not decide the other.
#[tokio::test]
async fn an_allow_entry_does_not_reach_past_the_canary() {
    let service = with_dead_upstream(blocking(&[], &[], &["use-application-dns.net"], &[])).await;

    assert_eq!(
        answer_from(&service, &query_for(CANARY, RecordType::A))
            .await
            .rcode(),
        Rcode::NXDOMAIN,
        "an allow entry beat the canary"
    );
    // The control: the same entry list answers an ordinary name from upstream.
    assert_eq!(
        answer_from(
            &service,
            &query_for(b"\x07example\x03com\x00", RecordType::A)
        )
        .await
        .rcode(),
        Rcode::SERVFAIL
    );
}

/// Everything that stops filtering stops the canary too.
///
/// Three ways for an operator to say "do not filter this", each its own service: the disable
/// switch, a bypassed client, and a group with `blocking = false`. A server that filters
/// nothing must not tell Firefox that it filters, and an operator running
/// `tadoru blocking disable` to find out whether this server is the cause has to get a straight
/// answer. Review found the first draft, which answered the canary through all three.
#[tokio::test]
async fn what_stops_filtering_stops_the_canary() {
    let query = query_for(CANARY, RecordType::A);

    let disabled = with_dead_upstream(blocking(&[], &[], &[], &[]).with_switch(Arc::new(
        ArcSwap::from_pointee(tadoru_core::Switch::OffUntilRestart),
    )))
    .await;
    assert_eq!(
        answer_from(&disabled, &query).await.rcode(),
        Rcode::SERVFAIL,
        "the disable switch left the canary answered"
    );

    let bypassed = with_dead_upstream(blocking(&[], &[], &[], &["192.0.2.1"])).await;
    assert_eq!(
        answer_as(&bypassed, &query, "192.0.2.1").await.rcode(),
        Rcode::SERVFAIL,
        "a bypassed client still got the canary answered"
    );
    // And the bypass is a subnet rather than the whole world: a client outside it still does.
    assert_eq!(
        answer_as(&bypassed, &query, "192.0.2.9").await.rcode(),
        Rcode::NXDOMAIN,
        "a client outside the bypass list lost the canary"
    );

    let open = with_dead_upstream(grouped(&[], &[], |_| {
        vec![Group {
            name: group("open"),
            blocking: false,
            ..Group::default()
        }]
    }))
    .await;
    assert_eq!(
        answer_as(&open, &query, "192.0.2.10").await.rcode(),
        Rcode::SERVFAIL,
        "a group with blocking off still got the canary answered"
    );
}

/// The row of a query the switch turned off says `disabled`, canary or not.
///
/// The half of the reorder a rcode cannot show. A built-in answer ahead of the switch wrote
/// `applied` while blocking was off, which is a log an operator cannot read. Found by
/// review: the switch is the narrow form of a bypass of everything, and both have to mean the
/// same thing.
#[tokio::test]
async fn the_switch_writes_disabled_for_the_canary_too() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = with_dead_upstream(
        blocking(&[], &[], &[], &[])
            .with_switch(Arc::new(ArcSwap::from_pointee(
                tadoru_core::Switch::OffUntilRestart,
            )))
            .with_query_log(telemetry.log.clone()),
    )
    .await;

    answer_from(&service, &query_for(CANARY, RecordType::A)).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    let row = rows.first().expect("one row");
    assert_eq!(row.policy, query_log::PolicyState::Disabled);
    assert_eq!(row.block_origin, None, "nothing blocked this query");
}

/// `canary = false` on a group turns it off for that group and for no other.
#[tokio::test]
async fn a_group_can_turn_the_canary_off() {
    let service = with_dead_upstream(grouped(&[], &[], |_| {
        vec![
            Group {
                name: group("firefox"),
                canary: false,
                ..Group::default()
            },
            Group {
                name: group("strict"),
                ..Group::default()
            },
        ]
    }))
    .await;
    let query = query_for(CANARY, RecordType::A);

    // `192.0.2.10` is in the first group of the list, and `192.0.2.11` in the second.
    assert_eq!(
        answer_as(&service, &query, "192.0.2.10").await.rcode(),
        Rcode::SERVFAIL,
        "the group turned the canary off, so the name goes upstream"
    );
    assert_eq!(
        answer_as(&service, &query, "192.0.2.11").await.rcode(),
        Rcode::NXDOMAIN,
        "one group's setting reached another group"
    );
    assert_eq!(
        answer_as(&service, &query, "198.51.100.1").await.rcode(),
        Rcode::NXDOMAIN,
        "a client in no group takes the default group's answer, which is on"
    );
}

/// Private Relay resolves until the operator asks for it to stop, and then both names stop.
#[tokio::test]
async fn private_relay_answers_only_where_the_operator_asked() {
    let allowed = with_dead_upstream(blocking(&[], &[], &[], &[])).await;
    for name in [MASK, MASK_H2] {
        assert_eq!(
            answer_from(&allowed, &query_for(name, RecordType::A))
                .await
                .rcode(),
            Rcode::SERVFAIL,
            "the default is allow, so the name goes upstream"
        );
    }

    let blocked = with_dead_upstream(grouped(&[], &[], |_| {
        vec![Group {
            name: group("strict"),
            private_relay_blocked: true,
            ..Group::default()
        }]
    }))
    .await;
    for name in [MASK, MASK_H2] {
        for qtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
            let message = answer_as(&blocked, &query_for(name, qtype), "192.0.2.10").await;
            assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{qtype}");
            assert!(message.answers.is_empty(), "{qtype}");
            assert!(message.authorities.is_empty(), "{qtype}");
        }
    }

    // The group that asked for it, and no other. The default group here left the setting alone.
    assert_eq!(
        answer_as(&blocked, &query_for(MASK, RecordType::A), "198.51.100.1")
            .await
            .rcode(),
        Rcode::SERVFAIL,
        "one group's private_relay reached a client in another group"
    );
}

/// The names this server deliberately leaves alone, which is a test that nobody added a rule
/// for them later.
///
/// `_esni` goes upstream like any other name. `resolver.arpa` is a local zone of its own,
/// so a name under it
/// answers NODATA with the SOA of the zone, and no rule of the built-in table blocks it.
#[tokio::test]
async fn the_names_this_server_leaves_alone() {
    let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;
    let esni = answer_from(
        &service,
        &query_for(b"\x05_esni\x07example\x03com\x00", RecordType::TXT),
    )
    .await;
    assert_eq!(
        esni.rcode(),
        Rcode::SERVFAIL,
        "the name went somewhere other than upstream"
    );
    for name in [
        b"\x08resolver\x04arpa\x00".as_slice(),
        b"\x04_dns\x08resolver\x04arpa\x00".as_slice(),
    ] {
        let message = answer_from(&service, &query_for(name, RecordType::TXT)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{name:?}");
        assert!(message.answers.is_empty(), "{name:?}");
        assert_eq!(
            message.authorities.first().map(Record::record_type),
            Some(RecordType::SOA),
            "{name:?}"
        );
    }
}

/// The setting off answers a name that a list blocks as though nothing was configured, and
/// the row says `disabled`, as the switch off does. The control is the same service with the
/// setting on, which blocks the name.
///
/// Breaks it: read the switch alone in the question test of `decide`.
#[tokio::test]
async fn the_setting_off_answers_a_blocked_name_normally() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    set_enabled(&service, true);
    let blocked = answer_from(&service, &query).await;
    assert_eq!(blocked.answers[0].rdata, RData::A([0, 0, 0, 0].into()));

    set_enabled(&service, false);
    let message = answer_from(&service, &query).await;
    // No upstream, so a name that is not blocked is NXDOMAIN, as with the switch off.
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert!(message.answers.is_empty());

    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].policy, query_log::PolicyState::Disabled);
    assert_eq!(rows[0].block_list, None);
    assert_eq!(rows[0].block_rule, None);
    assert_eq!(rows[1].policy, query_log::PolicyState::Applied);
    assert_eq!(rows[1].block_list.as_deref(), Some("ours"));
}

/// The setting off reaches the test before a chase: a local alias to a listed target goes out,
/// and the answer holds the alias and the address of the upstream. With the setting on, no
/// query leaves and the target answers blocked.
///
/// Breaks it: read the switch alone in the test of `chase_outside`.
#[tokio::test]
async fn the_setting_off_reaches_the_test_before_a_chase() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["outside.example.com"], &[], &[], &[]).with_upstreams(vec![upstream]);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    set_enabled(&service, true);
    let blocked = answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::Relaxed), 0, "the query went out");
    assert!(
        blocked.answers.iter().any(|record| matches!(
            record.rdata,
            RData::A(address) if address == std::net::Ipv4Addr::UNSPECIFIED
        )),
        "{:?} holds no blocked address",
        blocked.answers
    );

    set_enabled(&service, false);
    let message = answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the chase was blocked");
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::A]);
    assert_eq!(message.answers[1].rdata, RData::A([203, 0, 113, 7].into()));
}

/// The setting off reaches the test of the names in an answer: an alias chain from upstream
/// that ends at a listed name answers as the upstream wrote it. With the setting on, the
/// client gets the blocked answer.
///
/// Breaks it: give `decide` the switch alone, so the row reads `applied` and the answer is
/// tested.
#[tokio::test]
async fn the_setting_off_reaches_the_test_of_an_answer() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    set_enabled(&service, true);
    let blocked = answer_from(&service, &cloaked_query()).await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );

    set_enabled(&service, false);
    let message = answer_from(&service, &cloaked_query()).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::CNAME, RecordType::A]);
    assert_eq!(message.answers[2].rdata, RData::A([203, 0, 113, 5].into()));
}

/// The setting off reaches the blocking test of the TargetName of a designated resolver: a
/// target that a list blocks answers the set. With the setting on, it answers NODATA.
///
/// Breaks it: read the switch alone in `designated`.
#[tokio::test]
async fn the_setting_off_reaches_the_target_of_a_designation() {
    let service = designating(blocking(&["dns.example.net"], &[], &[], &[]));
    let query = query_for(DESIGNATION, RecordType::SVCB);

    set_enabled(&service, true);
    assert_nodata(&answer_from(&service, &query).await, "the setting on");

    set_enabled(&service, false);
    let message = answer_from(&service, &query).await;
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::SVCB, RecordType::SVCB]);
}

/// A query under `resolver.arpa` with the setting off is logged `disabled`, and `applied`
/// with the setting on.
///
/// Breaks it: read the switch alone for the standing under `resolver.arpa`.
#[tokio::test]
async fn a_discovery_row_reads_disabled_with_the_setting_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = designating(
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone()),
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);

    set_enabled(&service, true);
    answer_from(&service, &query).await;
    set_enabled(&service, false);
    answer_from(&service, &query).await;

    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 2);
    let policies: Vec<_> = rows.iter().map(|row| row.policy).collect();
    assert_eq!(
        policies,
        [
            query_log::PolicyState::Disabled,
            query_log::PolicyState::Applied,
        ]
    );
}

/// The setting off stops the canary, as the switch off does: the query goes upstream, and
/// the client reads the address of the upstream rather than the NXDOMAIN of the built-in
/// table. The row says `disabled`. With the setting on, the canary answers NXDOMAIN.
///
/// Breaks it: read the switch alone in the question test of `decide`.
#[tokio::test]
async fn the_setting_off_stops_the_canary() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = blocking(&[], &[], &[], &[])
        .with_upstreams(vec![fake_upstream([203, 0, 113, 9]).await])
        .with_query_log(telemetry.log.clone());
    let query = query_for(CANARY, RecordType::A);

    set_enabled(&service, true);
    let built_in = answer_from(&service, &query).await;
    assert_eq!(built_in.rcode(), Rcode::NXDOMAIN);
    assert!(built_in.answers.is_empty());

    set_enabled(&service, false);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    let [answer] = message.answers.as_slice() else {
        panic!("one answer from upstream: {:?}", message.answers);
    };
    assert_eq!(answer.rdata, RData::A([203, 0, 113, 9].into()));

    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].policy, query_log::PolicyState::Disabled);
    assert_eq!(rows[0].block_origin, None, "nothing blocked this query");
    assert_eq!(rows[1].block_origin, Some(query_log::BlockOrigin::Canary));
}

/// The setting off stops the answer of Private Relay for a group that asked for it: both
/// names go upstream and read the address of the upstream. With the setting on, both answer
/// NXDOMAIN.
///
/// Breaks it: read the switch alone in the question test of `decide`.
#[tokio::test]
async fn the_setting_off_stops_private_relay() {
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: group("strict"),
            private_relay_blocked: true,
            ..Group::default()
        }]
    })
    .with_upstreams(vec![fake_upstream([203, 0, 113, 9]).await]);

    set_enabled(&service, true);
    for name in [MASK, MASK_H2] {
        let message = answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{name:?}");
        assert!(message.answers.is_empty(), "{name:?}");
    }

    set_enabled(&service, false);
    for name in [MASK, MASK_H2] {
        let message = answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{name:?}");
        let [answer] = message.answers.as_slice() else {
            panic!(
                "one answer from upstream for {name:?}: {:?}",
                message.answers
            );
        };
        assert_eq!(answer.rdata, RData::A([203, 0, 113, 9].into()), "{name:?}");
    }
}

/// A client in `bypass` reads `disabled` with the setting off, because the setting comes before
/// the bypass subnets, as the switch does. With the setting on, the same client reads
/// `bypassed`.
///
/// Breaks it: read the setting inside `blocked`, after the bypass subnets.
#[tokio::test]
async fn a_bypassed_client_reads_disabled_with_the_setting_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = blocking(&["ads.example.com"], &[], &[], &["192.0.2.9"])
        .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    set_enabled(&service, true);
    answer_as(&service, &query, "192.0.2.9").await;
    set_enabled(&service, false);
    answer_as(&service, &query, "192.0.2.9").await;

    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 2);
    let policies: Vec<_> = rows.iter().map(|row| row.policy).collect();
    assert_eq!(
        policies,
        [
            query_log::PolicyState::Disabled,
            query_log::PolicyState::Bypassed,
        ]
    );
}

/// A query writes back a timed disable that ended, whatever the setting says, so the switch
/// keeps its own state. With the setting on the query is blocked, and with it off it is not.
///
/// Breaks it: read the setting first in `blocking_off`, so `||` skips the switch.
#[tokio::test]
async fn a_query_ends_a_timed_disable_whatever_the_setting() {
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    for enabled in [true, false] {
        let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntil(
            std::time::Instant::now(),
        )));
        let service =
            blocking(&["ads.example.com"], &[], &[], &[]).with_switch(Arc::clone(&switch));
        set_enabled(&service, enabled);

        let message = answer_from(&service, &query).await;
        let blocked = message.answers.first().map(|record| &record.rdata)
            == Some(&RData::A([0, 0, 0, 0].into()));
        assert_eq!(blocked, enabled, "enabled = {enabled}");
        assert_eq!(
            **switch.load(),
            tadoru_core::Switch::On,
            "enabled = {enabled}"
        );
    }
}

/// A timed disable that ends while the setting is false leaves blocking off in force: the
/// query that ends it is not blocked, nor is the next one. Its line names the switch and says
/// that the setting keeps blocking off. With the setting true, the line says the switch alone
/// and the next query is blocked.
///
/// Breaks it: write the line of the setting true for both, or read the switch alone for the
/// next query.
#[tokio::test]
async fn a_timed_disable_that_ends_while_the_setting_is_false_stays_off_in_force() {
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    for enabled in [false, true] {
        let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntil(
            std::time::Instant::now(),
        )));
        let service =
            blocking(&["ads.example.com"], &[], &[], &[]).with_switch(Arc::clone(&switch));
        set_enabled(&service, enabled);
        let (kept, guard) = crate::capture::logging(tracing::Level::INFO);
        let first = answer_from(&service, &query).await;
        let next = answer_from(&service, &query).await;
        drop(guard);
        let logged = kept.text();
        let ended: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("the timed disable ended"))
            .collect();

        assert_eq!(
            **switch.load(),
            tadoru_core::Switch::On,
            "enabled = {enabled}"
        );
        let blocked = |message: &Message<'_>| {
            message.answers.first().map(|record| &record.rdata)
                == Some(&RData::A([0, 0, 0, 0].into()))
        };
        assert_eq!(
            (blocked(&first), blocked(&next)),
            (enabled, enabled),
            "enabled = {enabled}"
        );
        let [line] = ended.as_slice() else {
            panic!("one line of the end, enabled = {enabled}: {logged}");
        };
        assert!(line.contains("the switch is on again"), "{line}");
        assert_eq!(
            line.contains("the setting enabled = false of blocking.toml keeps blocking off"),
            !enabled,
            "{line}"
        );
    }
}
