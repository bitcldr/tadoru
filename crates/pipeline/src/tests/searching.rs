use super::*;

/// What the search answers for this name and this client.
fn search_of(service: &DnsService, text: &str, client: SearchClient) -> Search {
    let ask = SearchAsk {
        name: name_of(text),
        qtype: RecordType::A,
        client,
    };
    match service.search(&ask) {
        Searched::Found(search) => search,
        Searched::NoClient => panic!("no client for {text}"),
    }
}

fn kids_at() -> SearchClient {
    SearchClient::Address("192.0.2.10".parse().expect("an address"))
}

fn rule_of(origin: query_log::BlockOrigin, list: Option<&str>, text: Option<&str>) -> SearchRule {
    SearchRule {
        origin,
        list: list.map(str::to_owned),
        text: text.map(str::to_owned),
    }
}

/// For every origin, a query from the address and a search for the same name and
/// client agree on `block_origin`, `block_list` and `block_rule`, and the one entry that
/// decides is `by`.
///
/// Breaks it: drop the built-in step of `tested`, and the canary and Private Relay
/// names read their lists instead. Answer the `default` client for every address, and
/// the group, source and pattern names fail.
#[tokio::test]
async fn by_agrees_with_the_query_path_for_every_origin() {
    use query_log::BlockOrigin;
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let kids = group("kids");
    let service = grouped(&["ads.example.com"], &["tracker.example.net"], |key| {
        vec![Group {
            name: kids.clone(),
            sources: vec![key],
            entries: Arc::new(rules_of(&["own.example.org"], &[]).0),
            patterns: patterns_of(&[rule(r"^pattern\.", blocklist::Action::Block)], &kids),
            private_relay_blocked: true,
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    let cases = [
        (
            "ads.example.com",
            BlockOrigin::Source,
            Some("strict"),
            Some("*.ads.example.com"),
        ),
        (
            "tracker.example.net",
            BlockOrigin::Baseline,
            None,
            Some("*.tracker.example.net"),
        ),
        (
            "own.example.org",
            BlockOrigin::Group,
            None,
            Some("*.own.example.org"),
        ),
        (
            "pattern.example.org",
            BlockOrigin::Regex,
            None,
            Some(r"^pattern\."),
        ),
        ("use-application-dns.net", BlockOrigin::Canary, None, None),
        ("mask.icloud.com", BlockOrigin::PrivateRelay, None, None),
    ];
    for (text, ..) in cases {
        answer_as(
            &service,
            &query_for(&wire_of(text), RecordType::A),
            "192.0.2.10",
        )
        .await;
    }
    let rows = wait_for_rows(&telemetry.store, cases.len());

    for (text, origin, list, rule) in cases {
        let row = rows
            .iter()
            .find(|row| row.name.as_deref() == Some(&format!("{text}.")))
            .unwrap_or_else(|| panic!("no row for {text}"));
        let want = rule_of(origin, list, rule);
        assert_eq!(
            rule_of(
                row.block_origin.expect("a blocked row"),
                row.block_list.as_deref(),
                row.block_rule.as_deref()
            ),
            want,
            "the query path, {text}"
        );

        let search = search_of(&service, text, kids_at());
        assert_eq!(search.client.as_str(), "kids", "{text}");
        assert_eq!(search.group, kids, "{text}");
        assert_eq!(search.bypass, Bypass::NotListed, "{text}");
        assert_eq!(search.policy, row.policy, "{text}");
        assert_eq!(search.decision, Decision::Blocked(want.clone()), "{text}");
        let decides: Vec<&SearchRule> = search
            .matches
            .iter()
            .filter(|entry| entry.effect == blocklist::Effect::Decides)
            .map(|entry| &entry.rule)
            .collect();
        assert_eq!(decides, [&want], "one entry decides, and it is by: {text}");
    }
}

/// A search with a timed disable that ended leaves the switch as it was. A query would
/// write it back to `On`.
///
/// Breaks it: read the switch with `switch_off`.
#[test]
fn a_search_leaves_an_ended_timed_disable_as_it_was() {
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntil(
        std::time::Instant::now(),
    )));
    let service = blocking(&["ads.example.com"], &[], &[], &[]).with_switch(Arc::clone(&switch));

    let search = search_of(&service, "ads.example.com", kids_at());
    assert_eq!(
        search.policy,
        query_log::PolicyState::Applied,
        "the disable ended"
    );
    assert!(matches!(**switch.load(), tadoru_core::Switch::OffUntil(_)));
}

/// A search with the setting off reads `disabled`, ahead of the group, and leaves a
/// timed disable that ended as it was. With the setting on, the same search reads
/// `applied`, because the disable ended. The rules answer in both.
///
/// Breaks it: read the setting not at all in `search`, or have `blocking_off_at` call
/// `blocking_off`, which writes the switch back.
#[test]
fn a_search_with_the_setting_off_reads_disabled_and_writes_nothing() {
    use query_log::PolicyState;
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntil(
        std::time::Instant::now(),
    )));
    let service = grouped(&["ads.example.com"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    })
    .with_switch(Arc::clone(&switch));
    let blocked = Decision::Blocked(rule_of(
        query_log::BlockOrigin::Source,
        Some("strict"),
        Some("*.ads.example.com"),
    ));

    set_enabled(&service, true);
    let on = search_of(&service, "ads.example.com", kids_at());
    assert_eq!(on.policy, PolicyState::Applied, "the disable ended");
    assert_eq!(on.decision, blocked);

    set_enabled(&service, false);
    let off = search_of(&service, "ads.example.com", kids_at());
    assert_eq!(off.policy, PolicyState::Disabled, "the setting is off");
    assert_eq!(
        off.decision, blocked,
        "the rules answer with the setting off"
    );
    assert!(matches!(**switch.load(), tadoru_core::Switch::OffUntil(_)));
}

/// A search for a client of a group with `blocking = false` reads `disabled` with the
/// setting off, because the setting comes before the group. With the setting on, it reads
/// `group-off`.
///
/// Breaks it: read the setting in `search` after the group switch.
#[test]
fn a_search_for_a_group_that_is_off_reads_disabled_with_the_setting_off() {
    use query_log::PolicyState;
    let service = grouped(&["ads.example.com"], &[], |key| {
        vec![Group {
            name: group("off"),
            sources: vec![key],
            blocking: false,
            ..Group::default()
        }]
    });

    set_enabled(&service, true);
    let on = search_of(&service, "ads.example.com", kids_at());
    assert_eq!(on.policy, PolicyState::GroupOff);

    set_enabled(&service, false);
    let off = search_of(&service, "ads.example.com", kids_at());
    assert_eq!(
        off.policy,
        PolicyState::Disabled,
        "the setting comes before the group"
    );
}

/// A search for an address in `bypass` reads `disabled` with the setting off, because the
/// setting comes before the bypass subnets. With the setting on, it reads `bypassed`. Both
/// say that the address is listed.
///
/// Breaks it: read the setting in `search` after the bypass subnets.
#[test]
fn a_search_for_a_bypassed_address_reads_disabled_with_the_setting_off() {
    use query_log::PolicyState;
    let service = grouped(&["ads.example.com"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    });
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            blocking: Blocking {
                bypass: vec![dns_proto::IpNet::parse("192.0.2.10/32").expect("a net")],
                ..running.blocking.clone()
            },
            ..running
        },
    );

    set_enabled(&service, true);
    let on = search_of(&service, "ads.example.com", kids_at());
    assert_eq!(
        (on.bypass, on.policy),
        (Bypass::Listed, PolicyState::Bypassed)
    );

    set_enabled(&service, false);
    let off = search_of(&service, "ads.example.com", kids_at());
    assert_eq!(
        (off.bypass, off.policy),
        (Bypass::Listed, PolicyState::Disabled),
        "the setting comes before the bypass subnets"
    );
}

/// A client found by its address is tested against `bypass`, and the same client by its
/// name is not. By name, the switch and the group switch still say what a query gets,
/// and the rules still answer.
///
/// Breaks it: give the name arm `Bypass::NotListed`, or drop the group switch from the
/// policy, or read the switch after the group.
#[test]
fn a_search_by_name_does_not_test_bypass() {
    use query_log::PolicyState;
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::On));
    let service = grouped(&["ads.example.com"], &[], |key| {
        vec![
            Group {
                name: group("kids"),
                sources: vec![key.clone()],
                ..Group::default()
            },
            Group {
                name: group("off"),
                sources: vec![key],
                blocking: false,
                ..Group::default()
            },
        ]
    })
    .with_switch(Arc::clone(&switch));
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            blocking: Blocking {
                bypass: vec![dns_proto::IpNet::parse("192.0.2.10/32").expect("a net")],
                ..running.blocking.clone()
            },
            ..running
        },
    );
    let named = |name: &str| SearchClient::Name(ClientName::new(name).expect("a name"));
    let blocked = Decision::Blocked(rule_of(
        query_log::BlockOrigin::Source,
        Some("strict"),
        Some("*.ads.example.com"),
    ));

    let by_address = search_of(&service, "ads.example.com", kids_at());
    assert_eq!(
        (by_address.bypass, by_address.policy),
        (Bypass::Listed, PolicyState::Bypassed)
    );
    assert_eq!(
        by_address.decision, blocked,
        "the rules answer for a bypassed client"
    );

    let by_name = search_of(&service, "ads.example.com", named("kids"));
    assert_eq!(
        (by_name.bypass, by_name.policy),
        (Bypass::NotTested, PolicyState::Applied)
    );
    assert_eq!(by_name.decision, blocked);

    let off = search_of(&service, "ads.example.com", named("off"));
    assert_eq!(
        (off.bypass, off.policy),
        (Bypass::NotTested, PolicyState::GroupOff)
    );
    assert_eq!(
        off.decision, blocked,
        "the rules answer for a group that is off"
    );

    switch.store(Arc::new(tadoru_core::Switch::OffUntilRestart));
    let disabled = search_of(&service, "ads.example.com", named("off"));
    assert_eq!(
        disabled.policy,
        PolicyState::Disabled,
        "the switch comes first"
    );

    let ask = SearchAsk {
        name: name_of("ads.example.com"),
        qtype: RecordType::A,
        client: named("nobody"),
    };
    assert_eq!(service.search(&ask), Searched::NoClient);
}

/// A search has an address and no listener, so an `arrived_on` selector picks nothing
/// for it. A query on that listener, from an address that no other selector holds, is
/// the `arrived_on` client; the search for that address is `default`.
///
/// Breaks it: read the address with `Clients::of` and the listener of
/// `context(Transport::Udp)`.
#[tokio::test]
async fn a_search_reads_no_arrived_on_selector() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: group("guest"),
            entries: Arc::new(rules_of(&["ads.test"], &[]).0),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());
    let running = settings_of(&service);
    let mut clients = (*running.clients).clone();
    let (guest, _, _) = clients
        .rows()
        .find(|(_, name, _)| name.as_str() == "guest")
        .expect("the guest client");
    clients
        .claim_arrived_on("192.0.2.53".parse().expect("an address"), guest)
        .expect("one listener once");
    service.reload(
        Revision::new(2),
        Settings {
            clients: Arc::new(clients),
            ..running
        },
    );

    // From 192.0.2.1, on 192.0.2.53, which only the `arrived_on` selector holds.
    answer_from(&service, &query_for(&wire_of("ads.test"), RecordType::A)).await;
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_group.as_deref(),
        Some("guest"),
        "the query path"
    );

    let at = SearchClient::Address("192.0.2.1".parse().expect("an address"));
    let search = search_of(&service, "ads.test", at);
    assert_eq!(search.client.as_str(), "default");
    assert_eq!(search.group.as_str(), "default");
    assert_eq!(search.decision, Decision::Unlisted);
}

/// Where an allow pattern decides, the block that `blocklist::matches` marked `decides`
/// is `unused`. Without the pattern, that block decides.
///
/// Breaks it: keep the effect that `blocklist::matches` gave each entry.
#[test]
fn an_allow_pattern_that_decides_leaves_the_block_unused() {
    use blocklist::{Action, Effect};
    use query_log::BlockOrigin;
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            entries: Arc::new(rules_of(&["ads.test"], &[]).0),
            patterns: patterns_of(&[rule(r"^ok\.", Action::Allow)], &kids),
            ..Group::default()
        }]
    });
    let block = |effect| SearchMatch {
        action: Action::Block,
        rule: rule_of(BlockOrigin::Group, None, Some("*.ads.test")),
        effect,
    };
    let allow = rule_of(BlockOrigin::Regex, None, Some(r"^ok\."));

    let allowed = search_of(&service, "ok.ads.test", kids_at());
    assert_eq!(allowed.decision, Decision::Allowed(allow.clone()));
    assert_eq!(
        allowed.matches,
        [
            block(Effect::Unused),
            SearchMatch {
                action: Action::Allow,
                rule: allow,
                effect: Effect::Decides,
            },
        ]
    );

    let blocked = search_of(&service, "x.ads.test", kids_at());
    assert_eq!(
        blocked.decision,
        Decision::Blocked(rule_of(BlockOrigin::Group, None, Some("*.ads.test")))
    );
    assert_eq!(blocked.matches, [block(Effect::Decides)]);
}
