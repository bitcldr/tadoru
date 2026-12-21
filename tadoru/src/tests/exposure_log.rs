//! The warnings of a list that lets in more of the internet than an operator likely meant, through
//! the commit of a start and of each revision, and the setting that a warning names, through the
//! settings that each revision builds.

use super::*;

/// A start whose listener is at a global address warns for each private range of the default
/// list, and a revision that keeps the lists warns again, as the lines of the default of
/// `query_from` do. A revision that narrows the list to global ranges says nothing, and a revision
/// that puts the whole internet in `rate_bypass` warns for it. Each line carries the revision that
/// it runs. Each line of a private range says what `recursion_private_on_global` of its revision
/// does: off, that such a source gets no recursion there, and on, that a forged one gets it.
///
/// Breaks it: drop the call of `exposure::note` from the commit, call it only at the first commit
/// of a start, log only where the lists changed, or read the setting of no revision.
#[test]
fn a_revision_that_keeps_the_lists_warns_again() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kept = aname::testing::Kept::default();
    let revision = |revision: u64, node: &str| {
        settings::Snapshot::new(
            Revision::new(revision),
            zone_reach::tests::node(&format!("listen = [\"1.2.3.4:53\"]\n{node}")),
            settings::Server::default(),
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    };
    let lines = |reload: &Reload, snapshot: &settings::Snapshot| {
        let before = kept.text().len();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::INFO), || {
            reload.commit(snapshot);
        });
        kept.text()[before..]
            .lines()
            .filter(|line| line.contains("is a global address") || line.contains("rate_bypass"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let private = |lines: &[String], revision: u64| {
        let ranges = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ];
        lines.len() == ranges.len()
            && lines.iter().zip(ranges).all(|(line, range)| {
                line.contains("WARN")
                    && line.contains(&format!("revision={revision}"))
                    && line.contains(&format!("allow_recursion allows {range}, which"))
            })
    };

    let reload = test_reload(&runtime, dir.path());
    let start = lines(&reload, &revision(1, ""));
    assert!(private(&start, 1), "{start:?}");
    assert!(
        start
            .iter()
            .all(|line| line.contains("gets no recursion there")),
        "{start:?}"
    );
    let kept_lists = lines(&reload, &revision(2, ""));
    assert!(private(&kept_lists, 2), "{kept_lists:?}");
    let on = lines(
        &reload,
        &revision(3, "recursion_private_on_global = true\n"),
    );
    assert!(private(&on, 3), "{on:?}");
    assert!(
        on.iter()
            .all(|line| line.contains("With recursion_private_on_global = true")),
        "{on:?}"
    );

    let narrow = "allow_recursion = [\"11.0.0.0/8\"]\n";
    assert_eq!(
        lines(&reload, &revision(4, narrow)),
        [""; 0],
        "global ranges"
    );
    let open = lines(
        &reload,
        &revision(5, &format!("{narrow}rate_bypass = [\"::/0\"]\n")),
    );
    assert_eq!(open.len(), 1, "{open:?}");
    assert!(
        open[0].contains("WARN")
            && open[0].contains("revision=5")
            && open[0].contains("rate_bypass holds every public IPv6 address"),
        "{open:?}"
    );
    drop(reload);
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
}

/// The setting `recursion_private_on_global` reaches the query path through the settings that
/// each revision builds: a datagram from `10.0.0.5` to the global listener `1.2.3.4:53` gets
/// REFUSED under a revision with the setting off, an answer under the next one with it on, and
/// REFUSED again under a third with it off. The forwarder hears the one query of the middle
/// revision. Break: the build of the settings passes a fixed `false`, or keeps the value of the
/// first revision.
#[tokio::test]
async fn each_revision_carries_the_setting_of_a_private_source_to_the_query_path() {
    let forwarder = Offered::bind(false).await;
    let server = format!(
        "forwarders = [\"{}\"]\ndnssec_validation = false\n",
        forwarder.socket
    );
    let server: settings::raw::Server = toml::from_str(&server).unwrap();
    let server = settings::Server::validate(server, std::path::Path::new("server.toml")).unwrap();
    let snapshot = |revision: u64, on: bool| {
        settings::Snapshot::new(
            Revision::new(revision),
            zone_reach::tests::node(&format!(
                "listen = [\"1.2.3.4:53\"]\nrecursion_private_on_global = {on}\n"
            )),
            server.clone(),
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    };
    let service = DnsService::new();
    for (revision, on, name, rcode) in [
        (1, false, "one.forwarded.net", dns_proto::Rcode::REFUSED),
        (2, true, "two.forwarded.net", dns_proto::Rcode::NOERROR),
        (3, false, "three.forwarded.net", dns_proto::Rcode::REFUSED),
    ] {
        service.reload(
            tadoru_core::Revision::new(revision),
            build_settings(&snapshot(revision, on), &Walking::default()),
        );
        let question = dns_proto::Question {
            name: dns_proto::Name::from_text(name).unwrap(),
            qtype: dns_proto::RecordType::A,
            qclass: dns_proto::Class::IN,
        };
        let mut query = dns_proto::Message::query(0x1234, dns_proto::Opcode::QUERY, question);
        query.flags = query.flags.with_recursion_desired(true);
        let mut bytes = Vec::new();
        query.write(&mut bytes).unwrap();
        let context = pipeline::QueryContext::new(
            pipeline::PeerAddress::new("10.0.0.5:5353".parse().unwrap()).expect("not mapped"),
            "1.2.3.4:53".parse().unwrap(),
            pipeline::Transport::Udp,
            1232,
            pipeline::Relays::PLAIN,
        );
        let mut out = Vec::new();
        service.handle(&bytes, context, &mut out).await;
        let answer = dns_proto::Message::parse(&out).unwrap();
        assert_eq!(answer.rcode(), rcode, "revision {revision}");
    }
    assert_eq!(
        forwarder.seen().len(),
        1,
        "the forwarder heard the middle query alone"
    );
}
