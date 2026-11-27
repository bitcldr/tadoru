//! The rows of built-in names, the report of a block, groups and patterns, and the order of the
//! tests.

use super::*;

/// A built-in row names the kind of answer and nothing else.
///
/// No list, because no list holds the name. No rule, because nobody wrote one. That is what
/// tells this row from a blocked one, and it is how "why did Firefox stop using DNS over
/// HTTPS" has an answer in the log.
#[tokio::test]
async fn a_built_in_row_names_the_origin_and_no_rule() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: group("strict"),
            private_relay_blocked: true,
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    for name in [CANARY, MASK] {
        answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
    }

    let rows = wait_for_rows(&telemetry.store, 2);
    // By the name asked for rather than by the origin, so a row that carried the other
    // origin fails here. Found by review: the first version looked a row up by its
    // origin, which held with the two origins swapped.
    let found = |asked: &str| {
        rows.iter()
            .find(|row| row.name.as_deref() == Some(asked))
            .unwrap_or_else(|| panic!("no row for {asked}"))
    };
    for (asked, origin) in [
        ("use-application-dns.net.", query_log::BlockOrigin::Canary),
        ("mask.icloud.com.", query_log::BlockOrigin::PrivateRelay),
    ] {
        let row = found(asked);
        assert_eq!(row.block_origin, Some(origin), "{asked}");
        assert_eq!(row.source, query_log::Source::Blocked, "{asked}");
        assert_eq!(row.block_list, None, "no list holds {asked}");
        assert_eq!(row.block_rule, None, "nobody wrote a rule for {asked}");
        assert_eq!(
            row.block_name, None,
            "the name asked for is the name matched: {asked}"
        );
        assert_eq!(row.chain, None, "no alias chain led here: {asked}");
        assert_eq!(
            row.policy,
            query_log::PolicyState::Applied,
            "nothing bypassed or disabled this query: {asked}"
        );
    }
}

/// The counter labels of the two built-in answers cannot collide with a source id.
///
/// The brackets are what keeps them apart, the same as `blocklist::telemetry::OWN_ENTRIES`. A
/// source called `canary` would otherwise count under the canary's own label.
#[test]
fn a_built_in_label_is_not_a_source_id() {
    for kind in [BuiltIn::Canary, BuiltIn::PrivateRelay] {
        assert!(
            blocklist::SourceId::new(kind.label()).is_err(),
            "{} is a source id somebody can write",
            kind.label()
        );
    }
    // And apart from each other and from the other two bracketed labels, so no two kinds of
    // block share one line of the counter. Found by review, which pointed out that the
    // refusal above holds even where both labels read the same.
    let labels = [
        BuiltIn::Canary.label(),
        BuiltIn::PrivateRelay.label(),
        blocklist::telemetry::OWN_ENTRIES,
        blocklist::telemetry::OWN_PATTERNS,
    ];
    for (at, label) in labels.iter().enumerate() {
        assert!(
            !labels[at + 1..].contains(label),
            "{label} labels two kinds of block"
        );
    }
}

/// Every built-in name parses, and it parses to the name it is meant to be.
///
/// `built_in` compares a parsed const against the question, and a const that does not parse
/// matches nothing at all. So a wrong length byte turns the feature off in silence rather
/// than failing anywhere. That already happened once in this file, and review asked
/// for the test that catches it.
#[test]
fn every_built_in_name_parses_to_what_it_says() {
    for (wire, text) in [
        (CANARY, "use-application-dns.net."),
        (MASK, "mask.icloud.com."),
        (MASK_H2, "mask-h2.icloud.com."),
    ] {
        let (name, read) = Name::parse(wire, 0).expect("a built-in name that does not parse");
        assert_eq!(name.to_string(), text);
        assert_eq!(read, wire.len(), "a built-in name with bytes left over");
    }
}

/// A name in any mixture of cases is the same built-in name.
///
/// `Name` folds ASCII case in its comparison, and this is the test that holds it to that for
/// the path where it matters. A client that asks in capitals gets the same answer.
#[tokio::test]
async fn the_canary_in_capitals_is_the_canary() {
    let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;

    for wire in [
        b"\x13USE-APPLICATION-DNS\x03NET\x00".as_slice(),
        b"\x13Use-Application-Dns\x03Net\x00".as_slice(),
    ] {
        assert_eq!(
            answer_from(&service, &query_for(wire, RecordType::A))
                .await
                .rcode(),
            Rcode::NXDOMAIN,
            "a canary in capitals went upstream"
        );
    }
}

/// A malformed query never reaches the blocking test, and its row still reads `applied`:
/// the value says nothing bypassed or disabled it, not that the test specifically ran.
#[tokio::test]
async fn a_malformed_querys_row_reads_applied() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = blocking(&[], &[], &[], &[]).with_query_log(telemetry.log.clone());

    // Say there are two questions, and append the same one again.
    let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
    query[4] = 0;
    query[5] = 2;
    let question = query[12..].to_vec();
    query.extend_from_slice(&question);

    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::FORMERR);

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Applied);
}

/// A query the policy ran for, and that no rule matched, has empty block columns for the
/// same reason a bypassed one does, and `policy` is what tells the two apart.
#[tokio::test]
async fn an_unblocked_querys_row_reads_applied() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());

    answer_from(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].block_list, None);
    assert_eq!(rows[0].policy, query_log::PolicyState::Applied);
}

/// Each of the four blocking modes answers its own way.
///
/// `Answer::blocked` is a pure function of its arguments, so this holds it to the per-type
/// table directly rather than through the whole pipeline. A transfer is not in the table,
/// because the policy step refuses one before the blocking test reads a list. The report
/// is off throughout, because `the_txt_report_explains_the_block` is where that is tested,
/// and this table is what a TXT question falls through to where it is.
#[test]
fn each_mode_answers_its_own_way() {
    let matched = Hit::Name(blocklist::Matched {
        origin: blocklist::Origin::Baseline,
        name: b"\x03ads\x07example\x03com",
        subtree: true,
    });
    let name = b"\x03ads\x07example\x03com\x00";

    // One answer, from one mode, for one type.
    let query_of =
        |name: &[u8], qtype: RecordType, mode: tadoru_core::Blocked| -> Answer<'static> {
            let query = query_for(name, qtype);
            let message = Message::parse(&query).expect("a query").into_owned();
            Answer::blocked(
                &message.questions[0],
                &matched,
                false,
                false,
                mode,
                BLOCKED_TTL,
                Report {
                    on: false,
                    option: false,
                },
            )
        };

    // Two types with no special case, standing in for "anything else".
    const OTHER_TYPES: [RecordType; 2] = [RecordType::MX, RecordType::TXT];

    // zero: the null address for A and AAAA, both for ANY, empty for anything else.
    let a = query_of(name, RecordType::A, tadoru_core::Blocked::Zero);
    assert_eq!(a.rcode, Rcode::NOERROR);
    assert_eq!(
        a.records[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    let aaaa = query_of(name, RecordType::AAAA, tadoru_core::Blocked::Zero);
    assert_eq!(
        aaaa.records[0].rdata,
        RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
    );
    let any = query_of(name, RecordType::ANY, tadoru_core::Blocked::Zero);
    assert_eq!(
        any.records.iter().map(|r| &r.rdata).collect::<Vec<_>>(),
        vec![
            &RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            &RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
        ],
        "ANY gets both null addresses"
    );
    for qtype in OTHER_TYPES {
        let answer = query_of(name, qtype, tadoru_core::Blocked::Zero);
        assert_eq!(answer.rcode, Rcode::NOERROR, "{qtype:?}");
        assert!(answer.records.is_empty(), "{qtype:?}");
    }

    // nodata: empty for every type, addresses included.
    for qtype in [RecordType::A, RecordType::AAAA, RecordType::ANY]
        .into_iter()
        .chain(OTHER_TYPES)
    {
        let answer = query_of(name, qtype, tadoru_core::Blocked::NoData);
        assert_eq!(answer.rcode, Rcode::NOERROR, "{qtype:?}");
        assert!(
            answer.records.is_empty(),
            "{qtype:?}: nodata answers nothing"
        );
    }

    // nxdomain: that response code for every type.
    for qtype in [RecordType::A, RecordType::AAAA, RecordType::ANY]
        .into_iter()
        .chain(OTHER_TYPES)
    {
        let answer = query_of(name, qtype, tadoru_core::Blocked::NxDomain);
        assert_eq!(answer.rcode, Rcode::NXDOMAIN, "{qtype:?}");
        assert!(answer.records.is_empty());
    }

    // address, v4 only: the other family gets an empty answer rather than a guess.
    let four = std::net::Ipv4Addr::new(10, 0, 0, 1);
    let a = query_of(name, RecordType::A, tadoru_core::Blocked::V4(four));
    assert_eq!(a.records[0].rdata, RData::A(four));
    let aaaa = query_of(name, RecordType::AAAA, tadoru_core::Blocked::V4(four));
    assert!(aaaa.records.is_empty(), "no AAAA address was configured");
    let any = query_of(name, RecordType::ANY, tadoru_core::Blocked::V4(four));
    assert_eq!(any.records.len(), 1, "only the configured family answers");
    assert_eq!(any.records[0].rdata, RData::A(four));

    // address, v6 only: the other family gets an empty answer rather than a guess.
    let six = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let a = query_of(name, RecordType::A, tadoru_core::Blocked::V6(six));
    assert!(a.records.is_empty(), "no A address was configured");
    let aaaa = query_of(name, RecordType::AAAA, tadoru_core::Blocked::V6(six));
    assert_eq!(aaaa.records[0].rdata, RData::Aaaa(six));
    let any = query_of(name, RecordType::ANY, tadoru_core::Blocked::V6(six));
    assert_eq!(any.records.len(), 1, "only the configured family answers");
    assert_eq!(any.records[0].rdata, RData::Aaaa(six));

    // address, both families.
    let both = tadoru_core::Blocked::Both(four, six);
    let a = query_of(name, RecordType::A, both);
    assert_eq!(a.records[0].rdata, RData::A(four));
    let aaaa = query_of(name, RecordType::AAAA, both);
    assert_eq!(aaaa.records[0].rdata, RData::Aaaa(six));
    let any = query_of(name, RecordType::ANY, both);
    assert_eq!(
        any.records.iter().map(|r| &r.rdata).collect::<Vec<_>>(),
        vec![&RData::A(four), &RData::Aaaa(six)]
    );
}

/// The TXT report explains a block, and it does so ahead of the mode below it.
#[test]
fn the_txt_report_explains_the_block() {
    let name = b"\x03ads\x07example\x03com\x00";
    let query_of = |matched: blocklist::Matched<'_>,
                    mode: tadoru_core::Blocked,
                    report: bool|
     -> Answer<'static> {
        let query = query_for(name, RecordType::TXT);
        let message = Message::parse(&query).expect("a query").into_owned();
        Answer::blocked(
            &message.questions[0],
            &Hit::Name(matched),
            false,
            false,
            mode,
            BLOCKED_TTL,
            Report {
                on: report,
                option: false,
            },
        )
    };
    let text_of = |answer: &Answer<'_>| -> String {
        let RData::Txt(txt) = &answer.records[0].rdata else {
            panic!("a TXT answer that is not TXT rdata");
        };
        let string = txt.strings().next().expect("one string");
        assert!(txt.strings().nth(1).is_none(), "a second string");
        String::from_utf8(string.to_vec()).expect("ascii")
    };

    let id = blocklist::SourceId::new("hagezi-pro").expect("an id");
    let matched = blocklist::Matched {
        origin: blocklist::Origin::Source(&id),
        name: b"\x03com\x07example\x03ads",
        subtree: false,
    };

    // On, the report explains the block for every mode, including the one that would
    // otherwise answer NXDOMAIN for every other type.
    for mode in [
        tadoru_core::Blocked::Zero,
        tadoru_core::Blocked::NoData,
        tadoru_core::Blocked::NxDomain,
        tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
    ] {
        let answer = query_of(matched, mode, true);
        assert_eq!(answer.rcode, Rcode::NOERROR, "{mode:?}");
        assert_eq!(
            text_of(&answer),
            "blocked by tadoru: list hagezi-pro, rule ads.example.com"
        );
    }

    // Off, a TXT question gets whatever the mode says for any other type: an empty answer
    // for `zero`, and NXDOMAIN for `nxdomain`.
    let off = query_of(matched, tadoru_core::Blocked::Zero, false);
    assert_eq!(off.rcode, Rcode::NOERROR);
    assert!(off.records.is_empty());
    let off = query_of(matched, tadoru_core::Blocked::NxDomain, false);
    assert_eq!(off.rcode, Rcode::NXDOMAIN);

    // The operator's own entries belong to no list, so the report says so rather than
    // naming one.
    let own = blocklist::Matched {
        origin: blocklist::Origin::Baseline,
        name: b"\x03net\x07example\x04mine",
        subtree: true,
    };
    let answer = query_of(own, tadoru_core::Blocked::Zero, true);
    assert_eq!(
        text_of(&answer),
        "blocked by tadoru: list (entries), rule *.mine.example.net"
    );

    // A rule too long for one 255 octet string is cut, and the string ends `...`. The name
    // is at the real wire limit: four labels summing to 254 bytes, one below what RFC 1035
    // section 3.1 allows once the root is added. The report is never split into a second
    // string, which `text_of` above already checked.
    let mut long = Vec::new();
    for len in [63u8, 63, 63, 61] {
        long.push(len);
        long.extend(std::iter::repeat_n(b'a', usize::from(len)));
    }
    let long_matched = blocklist::Matched {
        origin: blocklist::Origin::Source(&id),
        name: &long,
        subtree: false,
    };
    let answer = query_of(long_matched, tadoru_core::Blocked::Zero, true);
    let text = text_of(&answer);
    assert_eq!(text.len(), 255, "cut to the octet limit exactly");
    assert!(text.ends_with("..."), "{text}");

    // A label that is not valid UTF-8 decodes to one three byte replacement character per
    // byte (`String::from_utf8_lossy`). The cut has to land inside one of those rather than
    // between two, so the fixture is not safe by luck: the assertion below fails loudly if
    // it ever stops landing there.
    let short_id = blocklist::SourceId::new("hz").expect("an id");
    let mut invalid = Vec::new();
    for _ in 0..2 {
        invalid.push(63u8);
        invalid.extend(std::iter::repeat_n(0xFFu8, 63));
    }
    let invalid_matched = blocklist::Matched {
        origin: blocklist::Origin::Source(&short_id),
        name: &invalid,
        subtree: false,
    };
    let full = format!(
        "blocked by tadoru: list {}, rule {}",
        short_id.as_str(),
        invalid_matched.rule()
    );
    assert!(
        !full.is_char_boundary(255 - 3),
        "the fixture needs to land the cut inside a replacement character"
    );
    let answer = query_of(invalid_matched, tadoru_core::Blocked::Zero, true);
    let text = text_of(&answer);
    assert!(text.len() <= 255, "{}", text.len());
    assert!(text.ends_with("..."), "{text}");
}

/// The operator's own entries beat every list, in both directions.
#[tokio::test]
async fn the_operators_own_entries_win() {
    let service = blocking(
        &["ads.example.com"],
        &["mine.example.net"],
        &["good.ads.example.com"],
        &[],
    );

    // A name the operator blocked, which no list holds.
    let mine = answer_from(
        &service,
        &query_for(b"\x04mine\x07example\x03net\x00", RecordType::A),
    )
    .await;
    assert_eq!(mine.answers.len(), 1);
    assert_eq!(
        mine.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );

    // A name the operator allowed, under one a list blocks. It is not blocked, so it takes
    // the path any other name takes.
    let good = answer_from(
        &service,
        &query_for(b"\x04good\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(good.rcode(), Rcode::NXDOMAIN);
    assert!(good.answers.is_empty());
}

/// A set compiled under settings this revision does not name is not read. Without that, a
/// request between a revision and the next pass answers by a policy nobody is running.
#[tokio::test]
async fn a_set_compiled_under_other_settings_is_not_read() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    // The same source id, and a fingerprint the revision does not name.
    let id = blocklist::SourceId::new("ours").expect("an id");
    service.reload(
        Revision::new(2),
        Settings {
            blocking: Blocking {
                enabled: true,
                ttl: BLOCKED_TTL,
                report: true,
                bypass: Vec::new(),
                entries: Arc::new(blocklist::Rules::empty()),
            },
            groups: Arc::new(Groups::new(
                Group {
                    sources: vec![blocklist::SourceKey::new(
                        id,
                        blocklist::Checksum::new([9u8; 32]),
                    )],
                    ..Group::default()
                },
                Vec::new(),
            )),
            ..settings()
        },
    );

    let message = answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NXDOMAIN,
        "a set built for other settings answered a request"
    );
}

/// Two groups answer one name in two ways, in the same second, out of one revision.
///
/// The group of the client that asked decides, and nothing else changed between the two
/// queries.
#[tokio::test]
async fn two_groups_answer_one_name_differently() {
    let service = grouped(&["example.test"], &[], |key| {
        vec![
            Group {
                name: group("kids"),
                sources: vec![key],
                ..Group::default()
            },
            // The same revision, and this group names no list.
            Group {
                name: group("trusted"),
                ..Group::default()
            },
        ]
    });
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let kids = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(
        kids.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the group that names the source was not blocked"
    );

    let trusted = answer_as(&service, &query, "192.0.2.11").await;
    assert_eq!(
        trusted.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a group that names no source was blocked by another group's source"
    );
}

/// A group with `blocking = false` tests nothing: not its own entries, not the baseline
/// entries, and not the source it names. The row reads `group-off` rather than `applied`,
/// so a query log cannot look like a name nobody listed.
#[tokio::test]
async fn a_group_with_blocking_off_tests_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&["example.test"], &["example.test"], |key| {
        vec![Group {
            name: group("off"),
            sources: vec![key],
            blocking: false,
            entries: Arc::new(rules_of(&["example.test"], &[]).0),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    let message = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "three rules blocked a name for a group that tests nothing"
    );

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::GroupOff);
    assert_eq!(
        rows[0].block_group, None,
        "nothing blocked the name, so no group owns the answer"
    );
}

/// A group's own allow entry cancels a baseline block entry, and the baseline still blocks
/// a name the group says nothing about. The whole path, rather than `blocklist::decide`
/// alone: the two tiers have to arrive in the right order.
#[tokio::test]
async fn a_groups_allow_entry_beats_a_baseline_block() {
    let service = grouped(&[], &["example.test", "ads.example.com"], |_| {
        vec![Group {
            name: group("trusted"),
            entries: Arc::new(rules_of(&[], &["example.test"]).0),
            ..Group::default()
        }]
    });

    let allowed = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        allowed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a baseline block beat the group's allow entry"
    );

    let blocked = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "one allow entry turned the whole baseline tier off"
    );
}

/// Each group answers a blocked name with what that group asked for, rather than with the
/// `blocking.toml` answer.
#[tokio::test]
async fn each_group_answers_a_block_its_own_way() {
    let service = grouped(&["example.test"], &[], |key| {
        vec![
            Group {
                name: group("kids"),
                sources: vec![key.clone()],
                blocked: tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                ..Group::default()
            },
            Group {
                name: group("guests"),
                sources: vec![key],
                blocked: tadoru_core::Blocked::NxDomain,
                ..Group::default()
            },
        ]
    });
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let kids = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(
        kids.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1))
    );

    let guests = answer_as(&service, &query, "192.0.2.11").await;
    assert_eq!(guests.rcode(), Rcode::NXDOMAIN);
    assert!(guests.answers.is_empty());
}

/// A blocked row names the group that blocked, and names nothing once the operator turns
/// client storage off. A group of one machine is that machine's name.
#[tokio::test]
async fn a_blocked_row_names_the_group_until_clients_go_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&["example.test"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    answer_as(&service, &query, "192.0.2.10").await;
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].block_group.as_deref(), Some("kids"));

    // One field changed, so the group list and the client table are the ones that answered
    // the first query.
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    answer_as(&service, &query, "192.0.2.10").await;

    // Counted rather than indexed, because the reader returns the newest row first.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert!(
        rows.iter()
            .all(|row| row.source == query_log::Source::Blocked),
        "the second query was not blocked"
    );
    assert_eq!(
        rows.iter().filter(|row| row.block_group.is_some()).count(),
        1,
        "the group names the machine the operator asked not to store"
    );
}

/// Every row names the group of its client, blocked or not, and `default` for a client no
/// entry claims. With `store_clients` off, the row names none.
#[tokio::test]
async fn every_row_names_the_group_until_clients_go_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: group("kids"),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    answer_as(&service, &query, "192.0.2.10").await;
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client_group.as_deref(), Some("kids"));
    assert_eq!(rows[0].block_group, None, "nothing blocked this query");

    answer_as(&service, &query, "192.0.2.99").await;
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].client_group.as_deref(), Some("default"));

    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    answer_as(&service, &query, "192.0.2.10").await;
    let rows = wait_for_rows(&telemetry.store, 3);
    assert_eq!(rows[0].client_group, None, "the group names the machine");
    assert_eq!(
        rows.iter().filter(|row| row.client_group.is_some()).count(),
        2
    );
}

/// A pattern blocks a name no list holds, and the row says a pattern did it.
#[tokio::test]
async fn a_pattern_blocks_a_name_no_list_holds() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(&[rule(r"^ad[sv]\.", blocklist::Action::Block)], &kids),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    let message = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the pattern did not block"
    );

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_origin,
        Some(query_log::BlockOrigin::Regex),
        "the row does not say a pattern blocked it"
    );
    assert_eq!(rows[0].block_list, None, "a pattern belongs to no list");
    assert_eq!(
        rows[0].block_rule.as_deref(),
        Some(r"^ad[sv]\."),
        "the row carries the pattern as it was written"
    );
    assert_eq!(rows[0].block_group.as_deref(), Some("kids"));

    // Names off takes the pattern out and leaves the origin, the same as a name rule.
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
    answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(
        rows.iter().filter(|row| row.block_rule.is_some()).count(),
        1,
        "the pattern was stored for a query that asked not to store names"
    );
    assert!(
        rows.iter()
            .all(|row| row.block_origin == Some(query_log::BlockOrigin::Regex)),
        "the origin is not a name, so it stays"
    );
}

/// An allow pattern cancels a block a list already found, because it is the last step of the
/// allow half rather than of the block half.
#[tokio::test]
async fn an_allow_pattern_cancels_a_block_from_a_list() {
    let kids = group("kids");
    let service = grouped(&["example.test", "ads.example.com"], &[], |key| {
        vec![Group {
            name: kids.clone(),
            sources: vec![key],
            patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Allow)], &kids),
            ..Group::default()
        }]
    });

    let allowed = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        allowed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "the list block beat the allow pattern"
    );

    // And the allow pattern is about one name, so the rest of the list still blocks.
    let blocked = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "one allow pattern turned the source off"
    );
}

/// The address of a host that a rule blocks stays out of the additional section of an answer
/// that names the host. Found by review.
#[tokio::test]
async fn a_blocked_host_adds_no_address_to_an_answer() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(
                &[rule(r"^ns\.example\.test$", blocklist::Action::Block)],
                &kids,
            ),
            ..Group::default()
        }]
    });
    let query = query_for(b"\x07example\x04test\x00", RecordType::NS);

    let kept = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(kept.answers.len(), 1, "the NS record itself is data");
    assert!(kept.additionals.is_empty(), "{:?}", kept.additionals);

    let other = answer_as(&service, &query, "192.0.2.99").await;
    assert_eq!(
        other.additionals.len(),
        1,
        "a client of no group gets the address"
    );
}

/// A rule that names query types is about those types and no others, `ANY` included.
#[tokio::test]
async fn a_pattern_that_names_types_leaves_another_type_alone() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        let mut only = rule(r"^example\.test$", blocklist::Action::Block);
        only.qtype = Some(vec![RecordType::AAAA]);
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(&[only], &kids),
            ..Group::default()
        }]
    });
    // The name this server answers itself, so a query nothing blocks has an answer to read
    // rather than the NXDOMAIN of a server with no forwarder.
    let name = b"\x07example\x04test\x00";

    let six = answer_as(&service, &query_for(name, RecordType::AAAA), "192.0.2.10").await;
    assert_eq!(
        six.answers[0].rdata,
        RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED),
        "the type the rule names was not blocked"
    );

    let four = answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
    assert_eq!(
        four.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a rule for AAAA blocked an A query"
    );
}

/// An inverted rule blocks every name the pattern does not match, which is the walled garden.
#[tokio::test]
async fn an_inverted_pattern_blocks_what_it_does_not_match() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        let mut only = rule(r"^example\.test$", blocklist::Action::Block);
        only.invert = true;
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(&[only], &kids),
            ..Group::default()
        }]
    });

    // The garden holds the one name this server answers itself.
    let inside = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        inside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "the one name the garden allows was blocked"
    );

    let outside = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        outside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "everything outside the garden is blocked"
    );
}

/// A rule with its own `mode` answers its way, and the group's answer is what a rule without
/// one gets.
#[tokio::test]
async fn a_patterns_own_mode_beats_the_groups() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        let mut own = rule(r"^ads\.", blocklist::Action::Block);
        own.mode = Some(tadoru_core::Blocked::NxDomain);
        vec![Group {
            name: kids.clone(),
            blocked: tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            patterns: patterns_of(&[own, rule(r"^tracker\.", blocklist::Action::Block)], &kids),
            ..Group::default()
        }]
    });

    let own = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(own.rcode(), Rcode::NXDOMAIN, "the rule's own mode was lost");
    assert!(own.answers.is_empty());

    let shared = answer_as(
        &service,
        &query_for(b"\x07tracker\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        shared.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        "a rule with no mode of its own takes the group's"
    );
}

/// A dot inside a label is escaped, so a pattern that spells a dot cannot match across two
/// labels.
///
/// One label can hold a dot, and a name written without the escape reads as two labels. Without
/// the escape, `ads.example` as one label and `ads` plus `example` as two produce one text, and
/// one pattern then answers for both. The escape is `%2e`, because a pattern engine walks
/// characters and can start a match after a backslash (`blocklist::escaped_text_of`).
#[tokio::test]
async fn a_dot_inside_a_label_does_not_match_across_labels() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(
                &[rule(r"^ads\.example\.com$", blocklist::Action::Block)],
                &kids,
            ),
            ..Group::default()
        }]
    });

    // Three labels, which is what the pattern is about.
    let three = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        three.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the name the pattern is about was not blocked"
    );

    // Two labels, the first holding a dot. A different name, so the pattern says nothing
    // about it, and this server holds no record for it either.
    let two = answer_as(
        &service,
        &query_for(b"\x0bads.example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        two.rcode(),
        Rcode::NXDOMAIN,
        "a dot inside a label matched a pattern about a dot between labels"
    );
    assert!(two.answers.is_empty());
}

/// An allow pattern cancels a block the operator wrote in `blocking.toml`, the same as it
/// cancels one a list holds.
///
/// The baseline tier is the operator's own entries, and it is read before every source. An
/// allow pattern is still the last step of the allow half, so it beats this too.
#[tokio::test]
async fn an_allow_pattern_cancels_a_baseline_block() {
    let kids = group("kids");
    let service = grouped(&[], &["example.test"], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Allow)], &kids),
            ..Group::default()
        }]
    });

    let allowed = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        allowed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "the baseline block beat the allow pattern"
    );
}

/// A name rule that blocked keeps its own rule in the row, even where a block pattern
/// matches the same name.
///
/// The block patterns are the end of the block half, so they run only where nothing else
/// blocked. A row that named the pattern would send an operator to `blocking.toml` for a
/// block a list did.
#[tokio::test]
async fn a_name_rule_that_blocked_keeps_its_rule_over_a_pattern() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let kids = group("kids");
    let service = grouped(&["ads.example.com"], &[], |key| {
        vec![Group {
            name: kids.clone(),
            sources: vec![key],
            patterns: patterns_of(&[rule(r"^ads\.", blocklist::Action::Block)], &kids),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    let message = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_origin,
        Some(query_log::BlockOrigin::Source),
        "the pattern took a block the list made"
    );
    assert_eq!(rows[0].block_list.as_deref(), Some("strict"));
    assert_eq!(
        rows[0].block_rule.as_deref(),
        Some("*.ads.example.com"),
        "the row carries the pattern rather than the list rule"
    );
}

/// A source with global exceptions stops a block pattern, and a source whose exceptions are
/// its own does not.
///
/// The scope is what the difference is about. A global exception is an allow rule of the
/// whole allow half, so it answers before any pattern runs. An exception scoped to its own
/// source cancels a block of that source and says nothing about the operator's patterns.
#[tokio::test]
async fn a_global_exception_stops_a_block_pattern_and_a_scoped_one_does_not() {
    let kids = group("kids");
    let of = |scope| {
        let kids = kids.clone();
        grouped_over(&[], &["example.test"], scope, &[], move |key| {
            vec![Group {
                name: kids.clone(),
                sources: vec![key],
                patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Block)], &kids),
                ..Group::default()
            }]
        })
    };
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let global = answer_as(&of(blocklist::Exceptions::Global), &query, "192.0.2.10").await;
    assert_eq!(
        global.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a global exception did not stop the pattern"
    );

    let scoped = answer_as(&of(blocklist::Exceptions::Source), &query, "192.0.2.10").await;
    assert_eq!(
        scoped.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "an exception of one source cancelled a rule the operator wrote"
    );
}

/// An allow source answers a name that a block source blocks, for a group that uses both, and
/// the same name stays blocked for a group that uses the block source alone. The allow source
/// is compiled as `config` hands it over: its body read with the action `allow`, a plain name
/// as any other line, and the global scope. A group whose only source is the allow source
/// takes the fast path, because the allow source holds no block rule, and answers as it does
/// with no source. The search names the allow rule as the one that decides, with the origin
/// `source`. Break: compile the allow source with the block reading, or give it the scope of
/// its own source; count every rule of a set in `tests_nothing`.
#[tokio::test]
async fn an_allow_source_answers_a_name_that_a_block_source_blocks() {
    let compiled = |id: &str, action, scope, inputs: u8| {
        let mut compiler = blocklist::Compiler::new(blocklist::Reading {
            action,
            ..blocklist::Reading::default()
        });
        compiler
            .read_body(b"example.test\n")
            .expect("a body this test wrote");
        let (rules, counts) = compiler.finish();
        Arc::new(blocklist::Compiled {
            id: blocklist::SourceId::new(id).expect("an id"),
            rules,
            scope,
            counts,
            inputs: blocklist::Checksum::new([inputs; 32]),
        })
    };
    let ads = compiled(
        "ads",
        blocklist::Action::Block,
        blocklist::Exceptions::Source,
        21,
    );
    let fixes = compiled(
        "fixes",
        blocklist::Action::Allow,
        blocklist::Exceptions::Global,
        22,
    );
    assert_eq!(
        fixes.rules.block_rules(),
        0,
        "an allow source blocks nothing"
    );
    let (ads_key, fixes_key) = (
        blocklist::SourceKey::of(&ads),
        blocklist::SourceKey::of(&fixes),
    );
    let held = blocklist::Sources::empty()
        .with(Arc::clone(&ads))
        .with(Arc::clone(&fixes));
    let written = vec![
        Group {
            name: group("both"),
            sources: vec![ads_key.clone(), fixes_key.clone()],
            ..Group::default()
        },
        Group {
            name: group("alone"),
            sources: vec![ads_key],
            ..Group::default()
        },
        Group {
            name: group("only"),
            sources: vec![fixes_key],
            ..Group::default()
        },
    ];
    assert!(tests_nothing(
        &written[2],
        &Blocking::default(),
        &held,
        RecordType::A
    ));
    assert!(!tests_nothing(
        &written[0],
        &Blocking::default(),
        &held,
        RecordType::A
    ));

    let mut clients = tadoru_core::Clients::default();
    for (index, group) in written.iter().enumerate() {
        let at = tadoru_core::GroupId::at(index + 1).expect("a small group list");
        let client = clients
            .add(
                ClientName::new(group.name.as_str()).expect("a group name is a client name"),
                at,
            )
            .expect("a small table");
        let address = std::net::IpAddr::from([192, 0, 2, 10 + u8::try_from(index).unwrap()]);
        clients
            .claim_address(address, client)
            .expect("one address once");
    }
    let service = service().with_sources(Arc::new(ArcSwap::from_pointee(held)));
    service.reload(
        Revision::new(1),
        Settings {
            clients: Arc::new(clients),
            groups: Arc::new(Groups::new(Group::default(), written)),
            zones: zoned(),
            ..settings()
        },
    );

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let zone = RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1));
    for (client, want) in [
        ("192.0.2.10", zone.clone()),
        ("192.0.2.11", RData::A(std::net::Ipv4Addr::UNSPECIFIED)),
        ("192.0.2.12", zone),
    ] {
        let message = answer_as(&service, &query, client).await;
        assert_eq!(message.answers[0].rdata, want, "{client}");
    }

    let search = |at: &str| {
        let ask = SearchAsk {
            name: name_of("example.test"),
            qtype: RecordType::A,
            client: SearchClient::Address(at.parse().expect("an address")),
        };
        match service.search(&ask) {
            Searched::Found(search) => search,
            Searched::NoClient => panic!("no client at {at}"),
        }
    };
    let rule = |list: &str| SearchRule {
        origin: query_log::BlockOrigin::Source,
        list: Some(list.to_owned()),
        text: Some(String::from("*.example.test")),
    };
    let both = search("192.0.2.10");
    assert_eq!(both.decision, Decision::Allowed(rule("fixes")));
    let decides: Vec<(blocklist::Action, &SearchRule)> = both
        .matches
        .iter()
        .filter(|entry| entry.effect == blocklist::Effect::Decides)
        .map(|entry| (entry.action, &entry.rule))
        .collect();
    assert_eq!(decides, [(blocklist::Action::Allow, &rule("fixes"))]);
    assert_eq!(
        search("192.0.2.11").decision,
        Decision::Blocked(rule("ads"))
    );
}

/// A pattern belongs to no list, so both places that name a source name the patterns
/// instead: the counter's `source` label and the TXT report.
#[tokio::test]
async fn a_pattern_names_the_patterns_where_a_list_would_be_named() {
    let matched = rule(r"^ads\.", blocklist::Action::Block);
    let hit = Hit::Pattern(&matched);
    assert_eq!(hit.held_by(), blocklist::telemetry::OWN_PATTERNS);
    assert_eq!(hit.held_by(), "(regex)");
    assert_eq!(hit.list(), None, "a pattern named a list");
    assert_eq!(
        report_of(&hit),
        r"blocked by tadoru: list (regex), rule ^ads\."
    );

    // And off the wire, which is what a device reads.
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(std::slice::from_ref(&matched), &kids),
            ..Group::default()
        }]
    });
    let txt = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::TXT),
        "192.0.2.10",
    )
    .await;
    let RData::Txt(report) = &txt.answers[0].rdata else {
        panic!("TXT rdata that is not TXT");
    };
    assert_eq!(
        report.strings().next().expect("one string"),
        br"blocked by tadoru: list (regex), rule ^ads\."
    );
}

/// A reload can add a pattern, move it to another group and take it away, and each query
/// after it reads the revision that is running.
///
/// The sets travel inside the group, so moving one is moving a field of a group. A test for
/// it is a test that nothing outside the group list caches them.
#[tokio::test]
async fn a_reload_adds_moves_and_removes_a_pattern() {
    let kids = group("kids");
    let guests = group("guests");
    // Two groups and no rules at all, so the first pair of answers is the unblocked one.
    let service = grouped(&[], &[], |_| {
        vec![
            Group {
                name: kids.clone(),
                ..Group::default()
            },
            Group {
                name: guests.clone(),
                ..Group::default()
            },
        ]
    });
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    let blocked = |message: &Message<'_>| {
        message
            .answers
            .first()
            .is_some_and(|answer| answer.rdata == RData::A(std::net::Ipv4Addr::UNSPECIFIED))
    };

    // A pattern for one group at a time, in three revisions: nobody, then `kids`, then
    // `guests`, then nobody again.
    let revisions = [
        (1, None),
        (2, Some(&kids)),
        (3, Some(&guests)),
        (4, None::<&tadoru_core::GroupName>),
    ];
    for (revision, holder) in revisions {
        let running = settings_of(&service);
        let rest = [&kids, &guests]
            .map(|name| Group {
                name: name.clone(),
                patterns: match holder == Some(name) {
                    true => patterns_of(&[rule(r"^ads\.", blocklist::Action::Block)], name),
                    false => blocklist::GroupPatterns::default(),
                },
                ..Group::default()
            })
            .to_vec();
        service.reload(
            Revision::new(revision),
            Settings {
                groups: Arc::new(Groups::new(Group::default(), rest)),
                ..running
            },
        );

        let for_kids = answer_as(&service, &query, "192.0.2.10").await;
        let for_guests = answer_as(&service, &query, "192.0.2.11").await;
        assert_eq!(
            blocked(&for_kids),
            holder == Some(&kids),
            "revision {revision} answered kids wrongly"
        );
        assert_eq!(
            blocked(&for_guests),
            holder == Some(&guests),
            "revision {revision} answered guests wrongly"
        );
    }
}

/// A bypassed client and a group with blocking off reach no pattern, the same as they reach
/// no list.
#[tokio::test]
async fn a_pattern_is_not_tested_for_a_bypass_or_a_group_that_is_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            blocking: false,
            patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Block)], &kids),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());
    // The name this server answers itself, so a query the pattern never reached has an
    // answer to read.
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let off = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(
        off.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a group that tests nothing tested a pattern"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::GroupOff);

    // The same group with blocking on, and the client in `bypass` instead.
    let running = settings_of(&service);
    let groups = Groups::new(
        Group::default(),
        vec![Group {
            blocking: true,
            ..running
                .groups
                .at(tadoru_core::GroupId::at(1).unwrap())
                .clone()
        }],
    );
    service.reload(
        Revision::new(2),
        Settings {
            blocking: Blocking {
                bypass: vec![dns_proto::IpNet::parse("192.0.2.10/32").expect("a subnet")],
                ..running.blocking.clone()
            },
            groups: Arc::new(groups),
            ..running
        },
    );

    let bypassed = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(
        bypassed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a bypassed client was blocked by a pattern"
    );
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(
        rows.iter()
            .filter(|row| row.policy == query_log::PolicyState::Bypassed)
            .count(),
        1
    );
}

/// A two-question message is a format error, and a blocked name in it changes nothing. A
/// blocked answer to a message this server cannot answer is a protocol error dressed as
/// policy.
#[tokio::test]
async fn a_two_question_message_is_still_a_format_error() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let mut query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    // Say there are two questions, and append the same one again.
    query[4] = 0;
    query[5] = 2;
    let question = query[12..].to_vec();
    query.extend_from_slice(&question);

    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::FORMERR);
    assert!(message.answers.is_empty());
}

/// A blocked name never reaches an upstream, which is the privacy half of blocking: with the
/// test after the cache, the first query for every blocked name still tells a stranger's
/// resolver what somebody's television asks for.
///
/// The upstream counts what it was asked, because a test that only reads the answer passes
/// against a server that asks upstream and then throws the answer away. Found by review.
#[tokio::test]
async fn a_blocked_name_never_reaches_an_upstream() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings_of(&service)
        },
    );

    let blocked = answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a blocked name was asked upstream"
    );

    // Every type, not the A question alone. An empty answer and a refusal are answers
    // this server made up too, so neither can be a question somebody else saw.
    for qtype in [
        RecordType::AAAA,
        RecordType::ANY,
        RecordType::MX,
        RecordType::AXFR,
        RecordType::IXFR,
    ] {
        answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", qtype),
        )
        .await;
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "some type of question about a blocked name reached an upstream"
    );

    // And a name nobody blocked does reach it, so the counter is counting.
    answer_from(
        &service,
        &query_for(b"\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A name this server holds a record for is blocked before the record is read.
///
/// The local zone is tested after blocking, so a rule wins over an answer this server
/// owns. The test the placement needs is this one: with the order reversed, the local
/// answer goes out and no rule is ever consulted. Found by review.
#[tokio::test]
async fn a_blocked_name_beats_this_server_own_zone() {
    // `example.test` is the name this build answers itself.
    let service = blocking(&["example.test"], &[], &[], &[]);
    let message = answer_from(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the local zone answered a name a rule blocks"
    );
    assert!(
        !message.flags.authoritative(),
        "a blocked answer claims no zone, and the local answer does"
    );
}

/// A name already in the cache is blocked before the cache is read.
///
/// The reverse of `the_cache_does_not_learn_a_block`: that one proves a block never
/// enters the cache, and this one proves a cached answer never leaves it for a name a
/// rule now blocks. With the test after the cache lookup, adding a list does nothing for
/// every name the house asked for in the last hour. Found by review.
#[tokio::test]
async fn a_cached_answer_does_not_beat_a_rule() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let running = settings_of(&service);

    // First with nothing blocked, so the real answer lands in the cache.
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream.clone()]),
            ..settings()
        },
    );
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    let real = answer_from(&service, &query).await;
    assert_eq!(real.answers[0].rdata, RData::A([203, 0, 113, 9].into()));
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // Then with the list, which is what an operator adding a source looks like.
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..running
        },
    );
    let after = answer_from(&service, &query).await;
    assert_eq!(
        after.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the cache answered a name a rule blocks"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the blocked query went out to an upstream"
    );
}

/// The cache learns nothing from a blocked answer, which is what keeps it policy-neutral.
/// Asking as a blocked server and then as one with no lists must give the real
/// answer rather than the block again.
#[tokio::test]
async fn the_cache_does_not_learn_a_block() {
    let upstream = fake_upstream([203, 0, 113, 9]).await;
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream.clone()]),
            ..settings_of(&service)
        },
    );

    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    let blocked = answer_from(&service, &query).await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the first answer was not the block"
    );

    // The same service with the lists taken away, which is what an allow entry or a
    // removed source looks like to the query path.
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        },
    );
    let after = answer_from(&service, &query).await;
    assert_eq!(
        after.answers[0].rdata,
        RData::A([203, 0, 113, 9].into()),
        "the cache answered with a block it had learned"
    );
}
