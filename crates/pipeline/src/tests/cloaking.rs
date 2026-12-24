//! The second blocking test, on the names inside an answer.

use super::*;

/// A name of three full labels whose every byte prints as an escape, so its presentation form
/// is near a thousand characters. `hop` makes each one different.
fn escaping_name(hop: usize) -> Name<'static> {
    let mut wire = Vec::new();
    for label in 0..3u8 {
        wire.push(63);
        wire.push(u8::try_from(hop).unwrap_or(0));
        wire.extend(std::iter::repeat_n(label, 62));
    }
    wire.push(0);
    Name::parse(&wire, 0)
        .expect("a name this test wrote")
        .0
        .into_owned()
}

/// The name the client asked for is on no list, and the name its answer ends at is. The
/// client gets the blocked answer, and the row names the target and the whole chain.
#[tokio::test]
async fn a_cloaked_name_is_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the tracker behind the alias answered for itself"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Blocked);
    assert_eq!(
        rows[0].block_name.as_deref(),
        Some("tracker.adtech.test."),
        "the row did not say which name in the chain matched"
    );
    assert_eq!(
        rows[0].chain.as_deref(),
        Some(r#"["metrics.example.com.","cdn.example.net.","tracker.adtech.test."]"#),
        "the chain is the walk, question's name first"
    );
}

/// A blocked name in an answer that no hop of the chain reaches is not tested. This is the
/// case that reading the answer section in order gets wrong.
#[tokio::test]
async fn an_unrelated_record_in_the_answer_is_not_tested() {
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "cdn.example.net"),
        address_of("cdn.example.net", [203, 0, 113, 5]),
        // A record about a name the chain never reaches. An upstream sends what it likes.
        address_of("tracker.adtech.test", [203, 0, 113, 9]),
        // And a second chain, of a name nothing in this answer points at. Review asked for
        // this record: an alias of a blocked name reads like a hop, and it is not one.
        alias("other.example.com", "tracker.adtech.test"),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "an answer was blocked for a name its chain does not reach"
    );
}

/// The walk follows CNAME owners, so the order of the records changes nothing.
#[tokio::test]
async fn the_walk_follows_owners_rather_than_the_answer_order() {
    let mut shuffled = cloaked_chain();
    shuffled.reverse();
    let (upstream, _) = answering_upstream(shuffled).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "a chain written backwards was not walked"
    );
}

/// A hop whose case differs is the same hop. An upstream that wrote a target in capitals
/// does not hide the rest of the chain, because a name comparison folds case (RFC 4343).
#[tokio::test]
async fn a_hop_written_in_capitals_is_still_walked() {
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "CDN.EXAMPLE.NET"),
        alias("cdn.example.net", "tracker.adtech.test"),
        address_of("tracker.adtech.test", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "a capital letter in a target ended the walk"
    );
}

/// A name the first test blocks reports no chain, and its query never reaches an upstream.
/// The empty chain column is how a reader tells the two tests apart.
///
/// It does not count the reads of the name. Review was right that the first version of this
/// comment claimed that, and a test at this level cannot see them.
#[tokio::test]
async fn a_name_the_first_test_blocks_reports_no_chain() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, asked) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["metrics.example.com"], &[], upstream).with_query_log(telemetry.log.clone());

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a name the first test blocks never reaches an upstream"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].block_name, None, "the first test reported a target");
    assert_eq!(rows[0].chain, None, "the first test reported a chain");
}

/// Two blocked names in one chain, and the first one in chain order is the one reported.
#[tokio::test]
async fn the_first_blocked_target_is_the_one_reported() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["cdn.example.net", "tracker.adtech.test"], &[], upstream)
        .with_query_log(telemetry.log.clone());

    answer_from(&service, &cloaked_query()).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_name.as_deref(),
        Some("cdn.example.net."),
        "the walk reported a later hop than the one that stopped it"
    );

    // The same two blocked names with the records written backwards. Chain order is the
    // walk's, so the answer is the same one. Review asked for the two halves together: a
    // shuffled answer with one blocked name cannot tell chain order from section order.
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let mut shuffled = cloaked_chain();
    shuffled.reverse();
    let (upstream, _) = answering_upstream(shuffled).await;
    let service = cloaking(&["cdn.example.net", "tracker.adtech.test"], &[], upstream)
        .with_query_log(telemetry.log.clone());

    answer_from(&service, &cloaked_query()).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_name.as_deref(),
        Some("cdn.example.net."),
        "the order of the answer section decided which blocked name was reported"
    );
    assert_eq!(
        rows[0].chain.as_deref(),
        Some(r#"["metrics.example.com.","cdn.example.net.","tracker.adtech.test."]"#),
        "the chain is the whole walk, in the order the walk read it"
    );
}

/// An allow entry exempts the name it is about and nothing else. So an allowed name in the
/// middle of a chain does not clear a blocked name after it, which is the laundering this
/// refuses.
#[tokio::test]
async fn an_allowed_name_in_the_middle_does_not_clear_a_later_block() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &["cdn.example.net"], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "an allowed hop carried the tracker behind it"
    );
}

/// An allow entry for the name that matched answers the query, because that is the name the
/// entry is about.
#[tokio::test]
async fn an_allow_entry_for_the_final_target_answers_the_query() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &["tracker.adtech.test"], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "the allowed chain was blocked anyway"
    );
}

/// A chain of one hop past the bound is refused rather than walked further. The part past
/// the bound is where a tracker hides from this test, so the answer fails closed.
#[tokio::test]
async fn a_chain_past_the_bound_is_refused() {
    // Hops zero to seventeen, so the walk takes sixteen targets and a seventeenth is there.
    let long = long_chain(17);
    let (upstream, _) = answering_upstream(long.clone()).await;
    let service = cloaking(&["nothing.example.com"], &[], upstream);
    let query = query_for(&wire_of("h0.example.com"), RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a chain longer than the walk was sent with a name nobody tested in it"
    );

    // The bound itself is answered: sixteen targets and no seventeenth hop.
    let mut inside = long;
    inside.truncate(16);
    inside.push(address_of("h16.example.com", [203, 0, 113, 5]));
    let (upstream, _) = answering_upstream(inside).await;
    let service = cloaking(&["nothing.example.com"], &[], upstream);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "a chain the walk covers whole was refused"
    );
}

/// An answer with no alias in it is sent as it is, which is nearly every answer. The walk
/// ends at the first hop.
///
/// What it costs is not measured here. The claim that the walk allocates nothing belongs to the
/// code and to the benchmarks, and this test cannot see an allocation.
#[tokio::test]
async fn an_answer_with_no_alias_is_sent_as_it_is() {
    let (upstream, _) =
        answering_upstream(vec![address_of("metrics.example.com", [203, 0, 113, 5])]).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 5].into()));
}

/// The cache holds the real answer, not the decision. A group with no source
/// reads the chain the upstream sent, and the upstream is asked once.
#[tokio::test]
async fn the_cache_holds_the_real_answer_behind_a_block() {
    let (upstream, asked) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream.clone());

    let blocked = answer_from(&service, &cloaked_query()).await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the first answer was not the block"
    );

    // The same service with no list at all, which is what another group looks like to the
    // query path.
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        },
    );
    let after = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        after.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "the cache answered with a block it had learned"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second query went out to an upstream"
    );
}

/// `cname_blocking = false` sends the answer through, and a policy change takes effect on
/// the next query rather than at the next expiry.
#[tokio::test]
async fn turning_the_second_test_on_takes_effect_on_the_next_query() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, asked) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());
    let running = settings_of(&service);
    service.reload(
        Revision::new(1),
        Settings {
            groups: Arc::new(Groups::new(
                Group {
                    cname_blocking: false,
                    ..running.groups.at(tadoru_core::GroupId::DEFAULT).clone()
                },
                Vec::new(),
            )),
            ..running.clone()
        },
    );

    let through = answer_from(&service, &cloaked_query()).await;
    assert_eq!(
        through.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "the second test ran with the setting off"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].source,
        query_log::Source::Forwarded,
        "a row said blocked with the setting off"
    );

    // One field changed, and the answer the cache holds is the same one.
    service.reload(Revision::new(2), running);
    let after = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        after.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the setting took effect at the next expiry rather than the next query"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second query went out to an upstream"
    );
}

/// A DNAME with no CNAME beside it is walked. It is a permitted answer (RFC 6672 section
/// 5.3.1), and a client that knows the type follows it, so the name it rewrites into is a
/// target like any other: a rule that blocks it blocks the answer, and the row names it. The
/// same answer with no rule for the target is sent, the DNAME in it.
///
/// Review corrected this four times. The first version called a tracker behind a DNAME
/// invisible here. The second sent the answer through untested, on the claim that a bare DNAME
/// leads a client nowhere. The third refused it, as a rewrite this build could not read. The
/// maintainer chose on 2026-10-29 to walk it on the resolver's rule.
#[tokio::test]
async fn a_dname_with_no_alias_beside_it_is_walked() {
    // The DNAME and nothing else, which is the answer this is about. The first version added
    // an address for the rewritten name, which no server sends and which made the test a
    // test of another answer. Found by review.
    let bare = || vec![dname_record("example.com", "tracker.adtech.test")];
    let (upstream, _) = answering_upstream(bare()).await;
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = cloaking(&["metrics.tracker.adtech.test"], &[], upstream)
        .with_query_log(telemetry.log.clone());

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "a target behind a DNAME went untested"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_name.as_deref(),
        Some("metrics.tracker.adtech.test.")
    );
    assert_eq!(
        rows[0].chain.as_deref(),
        Some(r#"["metrics.example.com.","metrics.tracker.adtech.test."]"#)
    );

    let (upstream, _) = answering_upstream(bare()).await;
    let service = cloaking(&["elsewhere.test"], &[], upstream);
    let message = answer_from(&service, &cloaked_query()).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "the DNAME, which explains the step"
    );
    assert_eq!(message.answers[0].record_type(), RecordType::DNAME);
}

/// A question for every type is tested through the chain, on the walk the resolver reads. The
/// walk stops `ChainEnd` at an ordinary CNAME for such a question, which is where its answer
/// is, and this walks on, because a forwarder can answer it with the chain walked and the
/// address in it.
#[tokio::test]
async fn an_any_question_is_tested_through_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());
    let query = query_for(&wire_of("metrics.example.com"), RecordType::ANY);

    let message = answer_from(&service, &query).await;

    assert!(
        !message
            .answers
            .iter()
            .any(|record| record.name == name_of("tracker.adtech.test")),
        "the tracker behind the alias reached the client: {message:?}"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Blocked);
    assert_eq!(rows[0].block_name.as_deref(), Some("tracker.adtech.test."));
}

/// A DNAME of a name the question is not under changes nothing. Only a rewrite of the name
/// the walk stopped at leaves a target untested, and a DNAME never rewrites its own owner
/// (RFC 6672 section 2.3).
#[tokio::test]
async fn a_dname_that_does_not_cover_the_question_is_answered() {
    let (upstream, _) = answering_upstream(vec![
        dname_record("other.example", "adtech.test"),
        dname_record("metrics.example.com", "adtech.test"),
        address_of("metrics.example.com", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "an answer was refused for a DNAME that rewrites no name in it"
    );
}

/// A server that answers from a DNAME sends the CNAME it synthesized beside it (RFC 6672
/// section 3.1). That CNAME is a hop like any other, so the target behind the DNAME is tested.
#[tokio::test]
async fn the_alias_a_dname_answer_carries_is_walked() {
    let (upstream, _) = answering_upstream(vec![
        dname_record("example.com", "adtech.test"),
        // What a conforming server puts beside the DNAME, and what the client follows.
        alias("metrics.example.com", "metrics.adtech.test"),
        address_of("metrics.adtech.test", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["metrics.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the target of the synthesized alias was not tested"
    );
}

/// The same conforming answer with nothing blocked reaches the client.
///
/// The test above blocks its target, so it returns before the DNAME test runs and passes even
/// where a conforming answer is refused. The walk follows the synthesized CNAME and stops at a
/// name the DNAME owner does not cover, so there is nothing left to refuse. Found by review.
#[tokio::test]
async fn a_dname_with_the_alias_beside_it_is_answered() {
    let (upstream, _) = answering_upstream(vec![
        dname_record("example.com", "adtech.test"),
        alias("metrics.example.com", "metrics.adtech.test"),
        address_of("metrics.adtech.test", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "a DNAME answer carrying the alias it synthesized was refused"
    );
    // The DNAME stays with the alias it synthesized, because `without_volunteered` reads its
    // payload and finds that this answer carries the rewrite the DNAME implies.
    assert_eq!(
        message.answers.len(),
        3,
        "the answer reached the client with a record missing"
    );
}

/// Two aliases of one name are refused. Which one a client follows depends on the order of
/// the answer section, so a harmless target above a blocked one would carry the blocked one
/// past this test.
#[tokio::test]
async fn two_aliases_of_one_name_are_refused() {
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "safe.example.net"),
        alias("metrics.example.com", "tracker.adtech.test"),
        address_of("safe.example.net", [203, 0, 113, 5]),
        address_of("tracker.adtech.test", [203, 0, 113, 9]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "an answer with two chains was sent, and the order decided which one"
    );

    // The same answer with one of the two aliases taken out, which the upstream and this
    // server both answer. Without it a SERVFAIL from anything else would pass this test.
    // Found by review.
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "safe.example.net"),
        address_of("safe.example.net", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let one = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        one.rcode(),
        Rcode::NOERROR,
        "one alias was refused too, so the test above proves nothing"
    );
}

/// The same alias written twice is one alias. It has one next hop, so the walk goes on rather
/// than refusing the answer.
#[tokio::test]
async fn the_same_alias_written_twice_is_walked() {
    let mut twice = cloaked_chain();
    twice.insert(0, alias("metrics.example.com", "cdn.example.net"));
    let (upstream, _) = answering_upstream(twice).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "a duplicated alias was read as two chains"
    );
}

/// The second test leaves an answer it cannot walk alone for a group with no rule that can
/// block, and refuses it for a group whose rule could block a name the walk never read. Called
/// on the answer itself: the forwarder takes such an answer from no upstream now, so the route
/// test below holds the forwarder, and this holds the gate. Found by review.
#[tokio::test]
async fn a_group_that_blocks_nothing_refuses_no_chain_it_cannot_walk() {
    let wire = query_for(&wire_of("h0.example.com"), RecordType::A);
    let request = Message::parse(&wire).expect("a query this test wrote");
    let question = &request.questions[0];
    let forked = vec![
        alias("h0.example.com", "a.example.net"),
        alias("h0.example.com", "b.example.net"),
        address_of("a.example.net", [203, 0, 113, 5]),
    ];
    let crowded = vec![
        alias("h0.example.com", "a.example.net"),
        alias("a.example.net", "b.example.net"),
        address_of("a.example.net", [203, 0, 113, 5]),
    ];
    let empty: &[&str] = &[];
    for (block, rcode) in [
        (empty, Rcode::NOERROR),
        (&["nothing.example.com"][..], Rcode::SERVFAIL),
    ] {
        let (upstream, _) = answering_upstream(Vec::new()).await;
        let service = cloaking(block, &[], upstream);
        let policy = service.inner.policy.load_full();
        let held = service.inner.sources.load_full();
        let group = policy.settings.group_of(tadoru_core::ClientId::default());
        for records in [long_chain(17), forked.clone(), crowded.clone()] {
            let answer = service.cloaked(
                question,
                Answer {
                    arrived: None,
                    records: records.clone(),
                    ..Answer::code(Rcode::NOERROR)
                },
                group,
                &policy,
                &held,
                false,
            );
            assert_eq!(answer.rcode, rcode, "{block:?} {records:?}");
            if rcode == Rcode::NOERROR {
                assert_eq!(answer.records, records, "{block:?}");
            }
        }
    }
}

/// A chain past the bound is refused where the group blocks nothing too. No rule is read
/// against it, but the scrub and the cache cannot read it either, so the forwarder takes it
/// from no upstream. A chain of sixteen links reaches the client. The first version sent the
/// long chain to a group with no rule.
#[tokio::test]
async fn a_long_chain_is_refused_where_the_group_blocks_nothing_too() {
    let (upstream, _) = answering_upstream(long_chain(17)).await;
    let service = cloaking(&[], &[], upstream.clone());
    // Every way to hold a rule empty, which is what a fresh install looks like. The group of
    // `cloaking` names a source, and a source with no rule in it is still a source.
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        },
    );
    let query = query_for(&wire_of("h0.example.com"), RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a server that blocks nothing sent a chain nothing can read"
    );
    let (upstream, _) = answering_upstream(long_chain(16)).await;
    let within = cloaking(&[], &[], upstream.clone());
    within.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        },
    );
    let message = answer_from(&within, &query).await;
    assert_eq!(
        (message.rcode(), message.answers.len()),
        (Rcode::NOERROR, 17)
    );
}

/// A query for a CNAME is answered rather than chased. Such a query asks for the alias record
/// itself, so RFC 1034 section 4.3.2 forbids following the chain it starts. `resolver::assemble`
/// reads the same rule, and review found this test breaking it.
#[tokio::test]
async fn a_cname_query_is_answered_rather_than_chased() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);
    let query = query_for(&wire_of("metrics.example.com"), RecordType::CNAME);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "a query for the alias was answered with a block from behind it"
    );
}

/// The longest name there is fits the query log column that holds one name.
///
/// `state` cannot read `dns_proto`, so the crate that reads both holds the two numbers
/// together, the same as the pattern bound does above. A cut name is a row that names another
/// name, and a cut inside an escape names a third one. Found by
/// review, which found the bound held against a name five characters short of the longest.
#[test]
fn the_longest_name_fits_the_column_that_holds_one() {
    // Four labels of 63, 63, 63 and 61 zero bytes. With a length byte each and the root, that
    // is the 255 bytes a name gets. A zero byte writes as four characters, so the text is
    // 250 times four, plus the dot after each label.
    let mut wire = Vec::new();
    for label in [63usize, 63, 63, 61] {
        wire.push(u8::try_from(label).expect("a short label"));
        wire.resize(wire.len() + label, 0);
    }
    wire.push(0);
    assert_eq!(wire.len(), 255, "the longest a name is on the wire");

    let text = Name::parse(&wire, 0)
        .expect("a name this test wrote")
        .0
        .to_string();

    assert_eq!(text.len(), 1004, "the longest a name prints");
    assert!(
        text.len() <= query_log::MAX_NAME_TEXT,
        "the query log cuts the longest name"
    );
}

/// A rule that cannot block blocks nothing. Each shape here holds rules, and none of them can
/// block this query, so a cloaked chain no rule would test is sent as it arrived. The first
/// version held this with an answer of two aliases of one name, which the second test refused;
/// the forwarder now takes such an answer from no upstream, whatever the group,
/// so a chain to a target only a group that can block blocks holds it
/// instead.
///
/// Review found the first version of the test, which read whether a container was empty.
/// Allow-only rules, a named source the server does not hold, a held source of exceptions only
/// and a block pattern for another query type are all full containers that block nothing. The
/// second round of review found the third shape missing from here.
#[tokio::test]
async fn a_rule_that_cannot_block_leaves_an_answer_alone() {
    // A chain to a target that a group that can block blocks.
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let name = Group::default().name;
    let mut other_type = rule(r"^tracker\.adtech\.test$", blocklist::Action::Block);
    other_type.qtype = Some(vec![RecordType::AAAA]);
    let shapes = [
        (
            "a group whose own entries hold an exception and no block",
            Group {
                entries: Arc::new(rules_of(&[], &["safe.example.net"]).0),
                ..Group::default()
            },
            Blocking::default(),
            Arc::new(blocklist::Sources::empty()),
        ),
        (
            "a group naming a source this server does not hold",
            Group {
                sources: vec![cloaking_key()],
                ..Group::default()
            },
            Blocking::default(),
            Arc::new(blocklist::Sources::empty()),
        ),
        (
            // A list of exceptions, which is a compiled set this server holds and reads and
            // which blocks nothing. The first version of this test left it out. Found by
            // review.
            "a held source whose compiled set holds exceptions only",
            Group {
                sources: vec![cloaking_key()],
                ..Group::default()
            },
            Blocking::default(),
            cloaking_sources(&[], &["safe.example.net"]),
        ),
        (
            "a block pattern for a query type this query is not",
            Group {
                patterns: patterns_of(&[other_type], &name),
                ..Group::default()
            },
            Blocking::default(),
            Arc::new(blocklist::Sources::empty()),
        ),
        (
            "baseline entries that hold an exception and no block",
            Group::default(),
            Blocking {
                entries: Arc::new(rules_of(&[], &["safe.example.net"]).0),
                ..Blocking::default()
            },
            Arc::new(blocklist::Sources::empty()),
        ),
    ];

    for (shape, group, blocking, sources) in shapes {
        // The sets this shape holds, which is nothing for every shape but the one about a
        // source. A shape naming a key an empty map does not hold is a source no query reads.
        let service = service().with_sources(Arc::new(ArcSwap::new(sources)));
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream.clone()]),
                blocking,
                groups: Arc::new(Groups::new(group, Vec::new())),
                ..settings()
            },
        );

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.answers.last().map(|record| &record.rdata),
            cloaked_chain().last().map(|record| &record.rdata),
            "{shape} blocked an answer it can never block"
        );
    }

    // The same answer to a group that can block, which is the refusal the shapes above skip.
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let refused = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        refused.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "nothing blocks this answer, so the shapes above prove nothing"
    );
}

/// Two groups over one cached answer. The group with the second test on gets the block, and
/// the group with it off gets what the upstream sent, out of the same cache entry. The cache
/// holds the answer rather than the decision, so the setting is free to be per
/// group.
#[tokio::test]
async fn one_cached_answer_serves_a_group_with_the_test_off_and_one_with_it_on() {
    let (upstream, asked) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);
    let running = settings_of(&service);
    let strict = running.groups.at(tadoru_core::GroupId::DEFAULT).clone();

    // One named client in a second group, which holds the same source with the test off.
    let mut clients = tadoru_core::Clients::default();
    let client = clients
        .add(
            ClientName::new("loose").expect("a name this test wrote"),
            tadoru_core::GroupId::at(1).expect("a group list of one"),
        )
        .expect("a small table");
    clients
        .claim_address(std::net::IpAddr::from([192, 0, 2, 11]), client)
        .expect("one address once");
    service.reload(
        Revision::new(2),
        Settings {
            clients: Arc::new(clients),
            groups: Arc::new(Groups::new(
                strict.clone(),
                vec![Group {
                    name: group("loose"),
                    cname_blocking: false,
                    ..strict
                }],
            )),
            ..running
        },
    );

    let blocked = answer_as(&service, &cloaked_query(), "192.0.2.9").await;
    let through = answer_as(&service, &cloaked_query(), "192.0.2.11").await;

    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the group with the test on was not given the block"
    );
    assert_eq!(
        through.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "the group with the test off was given the block of another group"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second group went out to an upstream of its own"
    );
}

/// A query tests the lists the server held when it arrived. A refresh that commits while the
/// query waits on an upstream does not change its answer, because the query reads the sources
/// once. Found by review.
#[tokio::test]
async fn a_list_that_commits_while_a_query_waits_is_not_read_by_it() {
    let (upstream, asked) =
        answering_upstream_after(Duration::from_millis(200), cloaked_chain()).await;
    let service = cloaking(&[], &[], upstream);
    let waiting = {
        let service = service.clone();
        tokio::spawn(async move { answer_from(&service, &cloaked_query()).await })
    };

    // Wait for the query to reach the upstream, so the swap lands after the query read the
    // sources rather than before. A sleep on its own would race a loaded machine.
    while asked.load(Ordering::Relaxed) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    service
        .inner
        .sources
        .store(cloaking_sources(&["tracker.adtech.test"], &[]));

    let message = waiting.await.expect("the query answered");

    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "a list that arrived mid-query blocked it"
    );

    // The next query reads the set that committed. Without this the test would pass on a
    // set that blocks nothing. The name is the second hop of the same chain, so the walk from
    // it reaches the blocked target.
    let after = answer_from(
        &service,
        &query_for(&wire_of("cdn.example.net"), RecordType::A),
    )
    .await;

    assert_eq!(
        after.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the committed set blocked nothing, so the test above proves nothing"
    );
}

/// A hop past the bound that goes back into the chain is not an untested name, so the answer
/// is sent. Only a name no rule was read against is worth a refusal. Found by review.
#[tokio::test]
async fn a_hop_past_the_bound_that_loops_back_is_answered() {
    // Sixteen hops, and the sixteenth points back at the first. Every name went through a
    // rule, and the walk still stopped at the bound.
    let mut looping: Vec<Record<'static>> = (0..16)
        .map(|hop| {
            alias(
                &format!("h{hop}.example.com"),
                &format!("h{}.example.com", hop + 1),
            )
        })
        .collect();
    looping.push(alias("h16.example.com", "h1.example.com"));
    let (upstream, _) = answering_upstream(looping).await;
    let service = cloaking(&["nothing.example.com"], &[], upstream);
    let query = query_for(&wire_of("h0.example.com"), RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "a chain that came back to a name already tested was refused"
    );
}

/// A failure is not turned into a block. An upstream that fails and sends a CNAME with its
/// failure would otherwise answer one query with a block and the next from the cached
/// failure. Found by review.
#[tokio::test]
async fn a_failure_carrying_an_alias_is_not_blocked() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);
    let policy = service.inner.policy.load_full();
    let held = service.inner.sources.load_full();
    let group = policy.settings.group_of(tadoru_core::ClientId::default());
    let wire = cloaked_query();
    let request = Message::parse(&wire).expect("a query this test wrote");
    let question = &request.questions[0];

    // The same records under two response codes, which is the whole difference.
    let failed = service.cloaked(
        question,
        Answer {
            arrived: None,
            records: cloaked_chain(),
            ..Answer::code(Rcode::SERVFAIL)
        },
        group,
        &policy,
        &held,
        false,
    );
    let succeeded = service.cloaked(
        question,
        Answer {
            arrived: None,
            records: cloaked_chain(),
            ..Answer::code(Rcode::NOERROR)
        },
        group,
        &policy,
        &held,
        false,
    );

    assert_eq!(failed.rcode, Rcode::SERVFAIL);
    assert_eq!(
        failed.records,
        cloaked_chain(),
        "a failure was answered with a block"
    );
    assert_eq!(
        succeeded.records[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the same chain under NOERROR was not blocked, so this test proves nothing"
    );
}

/// A chain too long for the column is left out whole. The queue cuts a long column to its
/// bound, and half a JSON array is a column nothing can read. Found by review.
#[test]
fn a_chain_too_long_for_the_column_is_left_out() {
    // Three labels of bytes that print as an escape each, so one name is near a thousand
    // characters. Sixteen plain names cannot pass the bound, and a name of any byte can
    // (RFC 1035 section 5.1).
    let long: Vec<Name<'static>> = (0..MAX_CHAIN).map(escaping_name).collect();
    let chain = AliasChain {
        targets: long.clone(),
        stop: Cut::Ended,
    };
    let wire = cloaked_query();
    let request = Message::parse(&wire).expect("a query this test wrote");

    let text = chain_json(&request.questions[0], &chain);

    assert!(
        text.is_none(),
        "a chain longer than the column was written, and the queue cuts it into broken JSON"
    );
    // One hop of the same size fits, so the bound rather than the shape is what left it out.
    let one = AliasChain {
        targets: vec![long[0].clone()],
        stop: Cut::Ended,
    };
    assert!(chain_json(&request.questions[0], &one).is_some());
}

/// `store_names = false` clears both name columns and leaves the row saying what kind of
/// rule matched, because a chain is a list of names.
#[tokio::test]
async fn store_names_off_clears_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );

    answer_from(&service, &cloaked_query()).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Blocked);
    assert_eq!(rows[0].block_name, None, "a matched name was written");
    assert_eq!(rows[0].chain, None, "a chain of names was written");
    assert_eq!(
        rows[0].block_origin,
        Some(query_log::BlockOrigin::Source),
        "the column under neither switch went with them"
    );
}
