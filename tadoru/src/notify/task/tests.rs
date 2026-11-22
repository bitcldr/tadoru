//! The task against fake secondaries on `127.0.0.1`, under a paused clock. Each request that a
//! secondary gets is read through `Received::read`, so the tests check the wire with a reader, not
//! with the writer.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use dns_proto::notify::Received;
use dns_proto::{IpNet, Name};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zone::{NotifyTargets, Overrides, Zone, ZoneId, Zones};

use super::*;
use crate::aname::tests::Kept;

mod transfers;

/// One NOTIFY that a secondary got: its apex, and the serial of its SOA, where it carries one.
#[derive(Debug)]
struct Got {
    apex: String,
    serial: Option<u32>,
    /// The source of the datagram, which one test on Linux reads.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "read by a test that runs on Linux alone")
    )]
    from: SocketAddr,
}

/// What a fake secondary sends back to the copies of one round.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// NOERROR with the question and AA.
    Noerror,
    /// NOTIMP with the question and AA clear, as a server with no use for NOTIFY answers.
    Notimp,
    Silent,
}

/// A fake secondary on `127.0.0.1`.
struct Secondary {
    address: SocketAddr,
    got: mpsc::UnboundedReceiver<Got>,
}

impl Secondary {
    /// One that answers each round with NOERROR, or one that answers nothing.
    async fn new(answers: bool) -> Self {
        Self::answering(vec![match answers {
            true => Answer::Noerror,
            false => Answer::Silent,
        }])
        .await
    }

    /// One that answers its `n`th round, from 0, as `plan[n]`, and every round past the plan as
    /// its last entry. A copy with the serial of the copy before it is of the same round, because
    /// a round to one target always carries a newer serial than the round before it. The random
    /// ID of two rounds can be the same.
    async fn answering(plan: Vec<Answer>) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (seen, got) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            let (mut round, mut last) = (0, None);
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let wire = &buffer[..len];
                let request = Received::read(wire).expect("a NOTIFY request that reads");
                if last.is_some_and(|serial| serial != request.serial()) {
                    round += 1;
                }
                last = Some(request.serial());
                let _ = seen.send(Got {
                    apex: request.apex().to_string(),
                    serial: request.serial(),
                    from,
                });
                let flags = match plan[round.min(plan.len() - 1)] {
                    Answer::Noerror => [0xa4, 0x00],
                    Answer::Notimp => [0xa0, 0x04],
                    Answer::Silent => continue,
                };
                socket.send_to(&reply(wire, flags), from).await.unwrap();
            }
        });
        Self { address, got }
    }

    /// Each NOTIFY that it got since the last call.
    fn got(&mut self) -> Vec<Got> {
        std::iter::from_fn(|| self.got.try_recv().ok()).collect()
    }
}

/// The reply to `request` with the flags word `flags`: its ID and its question, and no other
/// section.
fn reply(request: &[u8], flags: [u8; 2]) -> Vec<u8> {
    let mut end = 12;
    while let Some(&len) = request.get(end)
        && len != 0
    {
        end += 1 + usize::from(len);
    }
    let mut wire = request[..end + 5].to_vec();
    wire[2..4].copy_from_slice(&flags);
    wire[6..12].fill(0);
    wire
}

/// The zone `id` at `id.test.`, at `serial`, with a REFRESH of one hour and the records `extra`.
fn read(id: &str, serial: u32, extra: &str) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns1 hostmaster {serial} 3600 900 604800 300\n@ IN NS ns1\n\
         ns1 IN A 192.0.2.1\n{extra}"
    );
    let apex = Name::from_text(&format!("{id}.test.")).unwrap();
    Zone::read(ZoneId::new(id).unwrap(), apex, &text).unwrap()
}

/// `zone` with a notify list of its own, and a `query_from` of its own where `query_from` names one.
fn notifying(zone: Zone, targets: &[SocketAddr], query_from: Option<&str>) -> Zone {
    let query_from = query_from.map(|net| vec![IpNet::parse(net).unwrap()]);
    zone.with_overrides(
        Overrides::new(None, None, query_from).with_notify(NotifyTargets::new(targets.to_vec())),
    )
}

fn zones(zones: Vec<Zone>) -> Arc<Zones> {
    Arc::new(Zones::new(zones, zone::Served::Upstream).unwrap())
}

/// The revision `revision` of `server` with `zones`.
fn snapshot(revision: u64, server: config::Server, zones_of: Vec<Zone>) -> config::Snapshot {
    config::Snapshot::new(
        revision,
        config::Node::default(),
        server,
        config::Blocking::default(),
        Default::default(),
        BTreeMap::new(),
        zones(zones_of),
    )
}

/// The task over `live`, with a client that names no source address.
///
/// Beside it, a beat of 10 milliseconds. A paused clock jumps to the next timer whenever the
/// runtime waits, also where the wait is for a socket that is ready at once, such as the first
/// send of a new socket. With no beat, such a wait jumps to the next timer of the test, and a
/// round sends 30 seconds late. The beat holds each such jump to 10 milliseconds.
fn started(live: &Arc<config::Live>) -> tokio::task::JoinHandle<()> {
    started_with(live, UpstreamClient::new())
}

/// The task over `live`, with `client` for every revision, and the beat.
fn started_with(live: &Arc<config::Live>, client: UpstreamClient) -> tokio::task::JoinHandle<()> {
    started_on(live, pipeline::DnsService::new(), client)
}

/// [`started_with`], where `service` gives the places of the transfers.
fn started_on(
    live: &Arc<config::Live>,
    service: pipeline::DnsService,
    client: UpstreamClient,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    watch(service, live, move |_| client.clone())
}

/// The rounds of `got`, in their order, as the serial of each and its count of copies. A round
/// always carries a newer serial than the round before it to one target, so the serial tells the
/// rounds apart where a random ID could repeat.
fn rounds(got: &[Got]) -> Vec<(Option<u32>, usize)> {
    let mut rounds: Vec<(Option<u32>, usize)> = Vec::new();
    for one in got {
        match rounds.last_mut() {
            Some((serial, copies)) if *serial == one.serial => *copies += 1,
            _ => rounds.push((one.serial, 1)),
        }
    }
    rounds
}

/// A `[zones]` that notifies `target`.
fn notifying_server(target: SocketAddr) -> config::Server {
    let raw: config::raw::Server =
        toml::from_str(&format!("[zones]\nnotify = [\"{target}\"]\n")).unwrap();
    config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
}

async fn pass(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

/// The lines of `kept` at `level` that hold `message`.
fn lines(kept: &Kept, level: &str, message: &str) -> usize {
    kept.text()
        .lines()
        .filter(|line| line.contains(level) && line.contains(message))
        .count()
}

/// A publish that moves the serial sends one NOTIFY, and its SOA holds the new serial. The first
/// read of the zones sent the start round before it.
#[tokio::test(start_paused = true)]
async fn a_moved_serial_sends_one_notify_of_the_new_serial() {
    let mut secondary = Secondary::new(true).await;
    let to = [secondary.address];
    let live = Arc::new(config::Live::new(snapshot(
        1,
        config::Server::default(),
        vec![notifying(read("example", 1, ""), &to, None)],
    )));
    let _task = started(&live);
    pass(5).await;
    let start: Vec<_> = secondary.got().iter().map(|got| got.serial).collect();
    assert_eq!(start, [Some(1)], "the start round");

    live.publish_zones(
        zones(vec![notifying(read("example", 2, ""), &to, None)]),
        |_| {},
    );
    pass(5).await;
    let got = secondary.got();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].apex, "example.test.");
    assert_eq!(got[0].serial, Some(2));
}

/// A publish at the same serial, as a change of times alone makes, sends nothing. Control: the
/// next publish moves the serial, and sends one.
#[tokio::test(start_paused = true)]
async fn a_publish_at_the_same_serial_sends_none() {
    let mut secondary = Secondary::new(true).await;
    let to = [secondary.address];
    let live = Arc::new(config::Live::new(snapshot(
        1,
        config::Server::default(),
        vec![notifying(read("example", 1, ""), &to, None)],
    )));
    let _task = started(&live);
    pass(5).await;
    assert_eq!(secondary.got().len(), 1, "the start round");

    let other = notifying(read("example", 1, "www IN A 192.0.2.80\n"), &to, None);
    live.publish_zones(zones(vec![other]), |_| {});
    pass(200).await;
    assert!(secondary.got().is_empty(), "the serial did not move");

    let moved = notifying(read("example", 2, "www IN A 192.0.2.80\n"), &to, None);
    live.publish_zones(zones(vec![moved]), |_| {});
    pass(5).await;
    let serials: Vec<_> = secondary.got().iter().map(|got| got.serial).collect();
    assert_eq!(serials, [Some(2)]);
}

/// A stopped zone, a zone with an ANAME and a stub zone send nothing. Controls: the stopped zone
/// sends once it serves again, the zone sends once its ANAME is gone, and a primary that takes the
/// list of `[zones]`, as the stub would, sends.
#[tokio::test(start_paused = true)]
async fn a_stopped_zone_an_aname_zone_and_a_stub_send_none() {
    let mut stopped = Secondary::new(true).await;
    let mut flat = Secondary::new(true).await;
    let mut defaults = Secondary::new(true).await;
    let server = notifying_server(defaults.address);
    let aname = "www IN ANAME host.flat.test.\nhost IN A 192.0.2.10\n";
    let stub = zone::StubZone::new(
        ZoneId::new("corp").unwrap(),
        Name::from_text("corp.test.").unwrap(),
        true,
        zone::StubSource::Learned {
            primaries: vec![SocketAddr::from((Ipv4Addr::new(192, 0, 2, 9), 53))],
        },
    )
    .unwrap();
    let first = snapshot(
        1,
        server,
        vec![
            notifying(read("down", 1, ""), &[stopped.address], None)
                .with_stopped(Arc::from("test")),
            notifying(read("flat", 1, aname), &[flat.address], None),
            read("plain", 1, ""),
        ],
    )
    .with_stubs(
        Arc::new(zone::Stubs::without_zones(vec![stub]).unwrap()),
        Vec::new(),
    );
    let live = Arc::new(config::Live::new(first));
    let _task = started(&live);
    pass(5).await;
    assert!(stopped.got().is_empty(), "a stopped zone");
    assert!(flat.got().is_empty(), "a zone with an ANAME");
    let apexes: Vec<_> = defaults.got().into_iter().map(|got| got.apex).collect();
    assert_eq!(
        apexes,
        ["plain.test."],
        "the primary of [zones], and not the stub"
    );

    live.publish_zones(
        zones(vec![
            notifying(read("down", 1, ""), &[stopped.address], None),
            notifying(
                read("flat", 1, "host IN A 192.0.2.10\n"),
                &[flat.address],
                None,
            ),
            read("plain", 1, ""),
        ]),
        |_| {},
    );
    // The three secondaries share 127.0.0.1, so the pacing of one address spaces the rounds.
    pass(60).await;
    assert_eq!(stopped.got().len(), 1, "the zone serves again");
    assert_eq!(flat.got().len(), 1, "the zone holds no ANAME now");
    assert!(
        defaults.got().is_empty(),
        "the serial of plain did not move"
    );
}

/// A target outside the `query_from` of the zone gets a NOTIFY with no SOA. Control: a zone whose
/// `query_from` takes it in sends the SOA to the same secondary.
#[tokio::test(start_paused = true)]
async fn a_target_outside_query_from_gets_no_soa() {
    let mut secondary = Secondary::new(true).await;
    let to = [secondary.address];
    let live = Arc::new(config::Live::new(snapshot(
        1,
        config::Server::default(),
        vec![
            notifying(read("inside", 7, ""), &to, Some("127.0.0.0/8")),
            notifying(read("outside", 7, ""), &to, Some("10.0.0.0/8")),
        ],
    )));
    let _task = started(&live);
    pass(5).await;
    let mut got: Vec<_> = secondary
        .got()
        .into_iter()
        .map(|got| (got.apex, got.serial))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (String::from("inside.test."), Some(7)),
            (String::from("outside.test."), None)
        ]
    );
}

/// A revision that takes the target out of the list of a zone cancels its round: no more copies
/// go out, and a debug line and the count say so. Control: the round of another zone to the same
/// secondary runs to its end, 6 sends. The target that the revision puts in its place gets a
/// start round. The count of datagrams holds the 2 of the cancelled round beside the 6 of each
/// other round (R-NT13-001). Break: count the datagrams at the end of a round, and it reads 12.
#[tokio::test(start_paused = true)]
async fn a_revision_that_takes_the_target_out_cancels_its_round() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let mut secondary = Secondary::new(false).await;
    let mut other = Secondary::new(false).await;
    let to = [secondary.address];
    let live = Arc::new(config::Live::new(snapshot(
        1,
        config::Server::default(),
        vec![
            notifying(read("gone", 1, ""), &to, None),
            notifying(read("kept", 1, ""), &to, None),
        ],
    )));
    let _task = started(&live);
    pass(5).await;
    live.publish(snapshot(
        2,
        config::Server::default(),
        vec![
            notifying(read("gone", 1, ""), &[other.address], None),
            notifying(read("kept", 1, ""), &to, None),
        ],
    ));
    pass(200).await;
    let got = secondary.got();
    let sends = |apex: &str| got.iter().filter(|got| got.apex == apex).count();
    assert_eq!(sends("kept.test."), 6, "the control runs to its end");
    assert_eq!(
        sends("gone.test."),
        2,
        "sends at 0 to 1 and at 2 to 3 seconds"
    );
    assert_eq!(other.got().len(), 6, "the new target");
    assert_eq!(lines(&kept, "DEBUG", "cancelled a NOTIFY"), 1);
    let reason = "reason=\"the target left the list of the zone\"";
    assert!(kept.text().contains(reason), "{}", kept.text());
    let rendered = metrics.render();
    assert!(rendered.contains("dns_notify_rounds_total{outcome=\"cancelled\"} 1"));
    assert!(
        rendered.contains("dns_notify_messages_total 14"),
        "{rendered}"
    );
}

/// What [`changing`] saw.
struct Changing {
    kept: Kept,
    /// The warnings at 5 minutes and one second.
    at_five: usize,
    /// The metrics then, and in the end.
    metrics_at_five: String,
    metrics: String,
    got: Vec<Got>,
}

/// A zone of `answers` that changes each 30 seconds for 5 minutes, then 10 minutes with no change.
async fn changing(answers: bool) -> Changing {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let mut secondary = Secondary::new(answers).await;
    let to = [secondary.address];
    let live = Arc::new(config::Live::new(snapshot(
        1,
        config::Server::default(),
        vec![notifying(read("example", 1, ""), &to, None)],
    )));
    let _task = started(&live);
    for serial in 2..=11 {
        pass(30).await;
        live.publish_zones(
            zones(vec![notifying(read("example", serial, ""), &to, None)]),
            |_| {},
        );
    }
    pass(1).await;
    let at_five = lines(&kept, "WARN", "a secondary did not answer a NOTIFY");
    let metrics_at_five = metrics.render();
    pass(600).await;
    Changing {
        at_five,
        metrics_at_five,
        metrics: metrics.render(),
        got: secondary.got(),
        kept,
    }
}

/// A secondary that never answers, of a zone that changes each 30 seconds, writes one warning in
/// the 5 minutes and in the end: each round runs to its end, and the next serial waits behind it.
/// Break: cut the round at a newer serial, and no round ends in the 5 minutes. At 5 minutes a
/// round runs and the last serial waits behind it, so `dns_notify_waiting` reads 2, and 0 in the
/// end. Break: leave the serial behind a round out of `Rounds::pending`, and it reads 1.
#[tokio::test(start_paused = true)]
async fn a_secondary_that_never_answers_warns_once_while_its_zone_changes() {
    let Changing {
        kept,
        at_five,
        metrics_at_five,
        metrics,
        got,
    } = changing(false).await;
    assert_eq!(at_five, 1, "the first round ended in the 5 minutes");
    assert!(
        metrics_at_five.contains("dns_notify_waiting 2\n"),
        "{metrics_at_five}"
    );
    assert!(metrics.contains("dns_notify_waiting 0\n"), "{metrics}");
    assert_eq!(
        lines(&kept, "WARN", "a secondary did not answer a NOTIFY"),
        1
    );
    let rounds = rounds(&got);
    for (serial, copies) in &rounds {
        assert_eq!(*copies, 6, "the round of {serial:?} ran to its end");
    }
    assert!(rounds.len() >= 3, "{} rounds", rounds.len());
    assert_eq!(
        got.last().unwrap().serial,
        Some(11),
        "the last round sends the latest"
    );
    let failed = lines(&kept, "DEBUG", "a secondary did not answer a NOTIFY");
    assert_eq!(
        failed,
        rounds.len() - 1,
        "the later failures are debug lines: {}",
        kept.text()
    );
    let unanswered = format!(
        "dns_notify_rounds_total{{outcome=\"unanswered\"}} {}",
        rounds.len()
    );
    assert!(metrics.contains(&unanswered), "{metrics}");
    let messages = format!("dns_notify_messages_total {}", 6 * rounds.len());
    assert!(metrics.contains(&messages), "{metrics}");
}

/// Control of the test above: a secondary that answers writes no warning, one info line, and
/// later answers at debug.
#[tokio::test(start_paused = true)]
async fn a_secondary_that_answers_writes_no_warning_while_its_zone_changes() {
    let Changing {
        kept, at_five, got, ..
    } = changing(true).await;
    assert_eq!(at_five, 0);
    assert_eq!(lines(&kept, " WARN ", ""), 0, "{}", kept.text());
    assert_eq!(lines(&kept, " INFO ", "notified a secondary"), 1);
    let rounds = rounds(&got);
    assert_eq!(
        lines(&kept, "DEBUG", "notified a secondary"),
        rounds.len() - 1
    );
    assert_eq!(got.last().unwrap().serial, Some(11));
}

/// A round that starts at its deadline, as one of a REFRESH of 0 does, sends at once, also where
/// the clock moved before its work first ran (decision 90, A-001). Control: a sleep that wakes 10
/// seconds past a deadline of 1 second sends nothing. Break: read the clock after a sleep to a
/// deadline that is `send_at`, and the first case sends nothing.
#[tokio::test(start_paused = true)]
async fn a_round_that_starts_at_its_deadline_sends_at_once() {
    for (send_at, deadline, late, sends) in [(0, 0, 1, 6), (500, 1000, 10_000, 0)] {
        let mut secondary = Secondary::new(false).await;
        let now = Instant::now();
        let work = tokio::spawn(round(
            UpstreamClient::new(),
            Name::from_text("example.test.").unwrap(),
            None,
            secondary.address,
            now + Duration::from_millis(send_at),
            now + Duration::from_millis(deadline),
        ));
        tokio::time::advance(Duration::from_millis(late)).await;
        let ran = work.await.unwrap();
        tokio::task::yield_now().await;
        match (sends, ran) {
            (0, Ran::Late) => {}
            (6, Ran::Sent(exchange)) => assert_eq!(exchange.sends, 6),
            (_, ran) => panic!("{late} ms past: {ran:?}"),
        }
        assert_eq!(secondary.got().len(), sends, "{late} ms past");
    }
}

/// The task ends when the last owner drops the `Live`, and its round in flight goes with it
/// (R-NT13-002). Control: while the `Live` stays, the task runs on and the round sends its 6
/// copies. Break: hold the `Live` strongly, and the task never ends.
#[tokio::test(start_paused = true)]
async fn the_task_ends_when_its_live_goes() {
    for drops in [true, false] {
        let mut secondary = Secondary::new(false).await;
        let live = Arc::new(config::Live::new(snapshot(
            1,
            config::Server::default(),
            vec![notifying(
                read("example", 1, ""),
                &[secondary.address],
                None,
            )],
        )));
        let mut task = started(&live);
        pass(4).await;
        assert_eq!(
            secondary.got().len(),
            2,
            "copies at 0 to 1 and at 2 to 3 seconds"
        );
        let held = (!drops).then(|| Arc::clone(&live));
        drop(live);
        let ended = tokio::time::timeout(Duration::from_secs(5), &mut task).await;
        assert_eq!(ended.is_ok(), drops, "the task ends where the Live went");
        pass(200).await;
        let left = secondary.got().len();
        assert_eq!(left, if drops { 0 } else { 4 }, "copies after the drop");
        drop(held);
    }
}

/// A zone turned off and a zone that this build serves itself send nothing, though `[zones]`
/// names a target (R-NT13-003). Controls: the operator's zone that is on sends, and the zone sends
/// once it is turned on. Breaks: leave out the check of `enabled`, and the zone turned off sends;
/// leave out the check of the origin, and the built-in zones send.
#[tokio::test(start_paused = true)]
async fn a_zone_turned_off_and_a_built_in_zone_send_none() {
    let mut secondary = Secondary::new(true).await;
    let served =
        |zones_of: Vec<Zone>| Arc::new(Zones::new(zones_of, zone::Served::Locally).unwrap());
    let first = served(vec![
        read("plain", 1, ""),
        read("off", 1, "").with_enabled(false),
    ]);
    assert!(
        first
            .iter()
            .any(|zone| zone.origin() == zone::Origin::BuiltIn),
        "the set holds built-in zones"
    );
    let live = Arc::new(config::Live::new(config::Snapshot::new(
        1,
        config::Node::default(),
        notifying_server(secondary.address),
        config::Blocking::default(),
        Default::default(),
        BTreeMap::new(),
        first,
    )));
    let _task = started(&live);
    pass(60).await;
    let apexes: Vec<_> = secondary.got().into_iter().map(|got| got.apex).collect();
    assert_eq!(apexes, ["plain.test."]);

    live.publish_zones(
        served(vec![read("plain", 1, ""), read("off", 1, "")]),
        |_| {},
    );
    pass(60).await;
    let apexes: Vec<_> = secondary.got().into_iter().map(|got| got.apex).collect();
    assert_eq!(apexes, ["off.test."], "the zone turned on");
}

/// The info line of NOTIMP names a target once: NOTIMP, then a round with no answer, then NOTIMP
/// again write it once (R-NT13-004). The round between them warns. Break: decide the line by what
/// the target said last, and the second NOTIMP writes it again.
#[tokio::test(start_paused = true)]
async fn notimp_is_named_once_for_a_target() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let mut secondary =
        Secondary::answering(vec![Answer::Notimp, Answer::Silent, Answer::Notimp]).await;
    let to = [secondary.address];
    let live = Arc::new(config::Live::new(snapshot(
        1,
        config::Server::default(),
        vec![notifying(read("example", 1, ""), &to, None)],
    )));
    let _task = started(&live);
    pass(5).await;
    live.publish_zones(
        zones(vec![notifying(read("example", 2, ""), &to, None)]),
        |_| {},
    );
    pass(130).await;
    live.publish_zones(
        zones(vec![notifying(read("example", 3, ""), &to, None)]),
        |_| {},
    );
    pass(5).await;
    let copies: Vec<_> = rounds(&secondary.got());
    assert_eq!(copies, [(Some(1), 1), (Some(2), 6), (Some(3), 1)]);
    assert_eq!(
        lines(&kept, " INFO ", "a secondary does not take NOTIFY"),
        1
    );
    assert_eq!(lines(&kept, "DEBUG", "a secondary does not take NOTIFY"), 1);
    assert_eq!(
        lines(&kept, " WARN ", "a secondary did not answer a NOTIFY"),
        1
    );
}

/// The warning of a round that failed names its error, and the warning of a round with no answer
/// has no `error` field (A-003). Two failures: a source list of IPv6 alone for an IPv4 target, and
/// a source address that this machine does not hold, as one that went away while the server ran
/// (NTBIN-P-005). Neither sends a datagram. Breaks: log the error with `?`, and the line of no
/// answer writes `error=None`; bind as `bind_ephemeral` does, and the round of the address that
/// went away sends from another one.
#[tokio::test(start_paused = true)]
async fn a_failed_round_names_its_error_and_an_unanswered_one_none() {
    let six = std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
    let gone = std::net::IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
    for (client, outcome) in [
        (UpstreamClient::new(), "unanswered"),
        (UpstreamClient::new().with_sources(&[six]), "failed"),
        (UpstreamClient::new().with_sources(&[gone]), "failed"),
    ] {
        let kept = Kept::default();
        let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
        let mut secondary = Secondary::new(false).await;
        let live = Arc::new(config::Live::new(snapshot(
            1,
            config::Server::default(),
            vec![notifying(
                read("example", 1, ""),
                &[secondary.address],
                None,
            )],
        )));
        let task = started_with(&live, client);
        pass(130).await;
        task.abort();
        let text = kept.text();
        let warning: Vec<_> = text
            .lines()
            .filter(|line| line.contains("a secondary did not answer a NOTIFY"))
            .collect();
        assert_eq!(warning.len(), 1, "{text}");
        assert!(
            warning[0].contains(&format!("outcome=\"{outcome}\"")),
            "{text}"
        );
        assert_eq!(warning[0].contains("error="), outcome == "failed", "{text}");
        let sent = secondary.got().len();
        assert_eq!(sent, if outcome == "failed" { 0 } else { 6 }, "{text}");
    }
}

/// A round whose work ends just at its cancel reports its own end, and a round still at work is
/// cancelled (R-NT13-001). The turns run by hand: in the first case the work has ended, not yet
/// joined, when the revision takes the target out and the abort comes, which is the moment of a
/// round that ends between the plan and the abort. In the control the work still sleeps. The
/// join decides each. Break: count the cancel at the abort, and the answered round counts as
/// cancelled.
#[tokio::test(start_paused = true)]
async fn a_round_that_ended_before_its_cancel_reports_its_own_end() {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let secondary = Secondary::new(true).await;
    let (service, client) = (pipeline::DnsService::new(), UpstreamClient::new());
    let with = |targets: &[SocketAddr]| {
        snapshot(
            1,
            config::Server::default(),
            vec![notifying(read("example", 1, ""), targets, None)],
        )
    };
    for ended_first in [true, false] {
        let mut task = Task::default();
        task.turn(&with(&[secondary.address]), &service, &client);
        if ended_first {
            pass(3).await;
            assert!(
                task.flying
                    .values()
                    .all(|flying| flying.handle.is_finished())
            );
        }
        task.turn(&with(&[]), &service, &client);
        let joined = task.running.join_next_with_id().await.unwrap();
        task.ended(joined);
        assert!(task.flying.is_empty());
    }
    let rendered = metrics.render();
    assert!(
        rendered.contains("dns_notify_rounds_total{outcome=\"answered\"} 1"),
        "{rendered}"
    );
    assert!(
        rendered.contains("dns_notify_rounds_total{outcome=\"cancelled\"} 1"),
        "{rendered}"
    );
}

/// A beat of 10 milliseconds, as [`started`] runs one, for a test that starts the task another way.
fn beat() {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}

/// One NOTIFY of `example.test.` to `target` on `client`, with one wait of a second.
async fn probe(client: &UpstreamClient, target: SocketAddr) -> NotifyOutcome {
    let apex = Name::from_text("example.test.").unwrap();
    client
        .exchange_notify(&apex, None, target, &[Duration::from_secs(1)], || {})
        .await
        .outcome
}

/// `Notifier::stop` returns only once every round of the task has ended (NTBIN-P-003). A round to
/// a secondary that never answers holds the one socket of a shared budget, so an exchange on that
/// budget fails while the task runs, the control. Right after the stop returns, the same exchange
/// sends and gets its answer, so the socket of the round was closed before the return, and no copy
/// of the round goes out after it. Break: a stop that does not wait for the guard, which leaves the
/// socket held at the return. A task that returns at its stop with no wait for its rounds passes
/// here, because this runtime drops the rounds that it aborts before it runs the guard, so
/// [`a_stop_waits_for_the_drop_of_each_round`] holds that wait.
#[tokio::test(start_paused = true)]
async fn a_stop_returns_once_every_round_has_ended() {
    beat();
    let client = UpstreamClient::new().with_budget(resolver::SocketBudget::new(1));
    let mut secondary = Secondary::new(false).await;
    let answering = Secondary::new(true).await;
    let live = Arc::new(config::Live::new(snapshot(
        1,
        config::Server::default(),
        vec![notifying(
            read("example", 1, ""),
            &[secondary.address],
            None,
        )],
    )));
    let notifier = start(pipeline::DnsService::new(), &live, {
        let client = client.clone();
        move |_| client.clone()
    });
    // The first copy goes at 0 to 1 second, and the second at 2 seconds at the earliest.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(secondary.got().len(), 1);
    assert!(
        matches!(
            probe(&client, answering.address).await,
            NotifyOutcome::Failed(_)
        ),
        "the round holds the socket"
    );
    notifier.stop().await;
    let after = probe(&client, answering.address).await;
    assert!(
        matches!(after, NotifyOutcome::Replied(Rcode::NOERROR)),
        "{after:?}"
    );
    pass(130).await;
    assert!(secondary.got().is_empty(), "a copy after the stop");
}

/// The guard of the task sets `dns_notify_waiting` to 0 however the task ends, and names a panic
/// with an error line, once (NTBIN-P-007). A task that the stop ended, one that ended alone, and
/// one that an abort cancelled write no error line. Each starts with the gauge at 3. Breaks: a
/// guard with no reset of the gauge; a guard with no line; a guard that names every end that is
/// no success, the cancel included.
#[tokio::test]
async fn the_guard_zeroes_the_gauge_and_names_a_panic() {
    for ending in ["panic", "stop", "end", "abort"] {
        let kept = Kept::default();
        let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        let _metrics = metrics::set_default_local_recorder(&recorder);
        gauge!(WAITING).set(3.0);
        let (stop, stopped) = oneshot::channel::<()>();
        let task = match ending {
            "panic" => tokio::spawn(async { panic!("a fault that this test makes") }),
            "stop" => tokio::spawn(async move {
                let _ = stopped.await;
            }),
            "end" => tokio::spawn(async {}),
            _ => {
                let task = tokio::spawn(std::future::pending::<()>());
                task.abort();
                task
            }
        };
        guarded(task, stop).stop().await;
        let rendered = metrics.render();
        assert!(
            rendered.contains("dns_notify_waiting 0\n"),
            "{ending}: {rendered}"
        );
        let errors = lines(&kept, "ERROR", "the task of NOTIFY stopped");
        assert_eq!(errors, usize::from(ending == "panic"), "{ending}");
    }
}

/// A zone `id` at `id.test.` with a REFRESH of 0, so its round sends at once, with no jitter.
fn read_at_once(id: &str) -> Zone {
    let text =
        "$TTL 300\n@ IN SOA ns1 hostmaster 1 0 900 604800 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
    let apex = Name::from_text(&format!("{id}.test.")).unwrap();
    Zone::read(ZoneId::new(id).unwrap(), apex, text).unwrap()
}

/// A stop that comes with a change of the zones wins: no turn runs for the change, so no round of
/// it starts and no datagram of it goes out (review R-NTB-002). On a runtime of two threads, the
/// task is held inside its turn of revision 2, at the build of its client. Meanwhile revision 3
/// adds a zone that notifies the fake secondary at once, and the stop is said. So the change and
/// the stop are both ready when the task reaches its wait, 16 times over. The task never builds a
/// client for revision 3, and the fake gets nothing. Control: with no stop, revision 3 is read and
/// its zone notifies. Break: a select that takes any branch that is ready, with no look at the stop
/// before a turn, and about half the tries read revision 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_that_comes_with_a_change_runs_no_turn() {
    for stops in [true, false] {
        let tries = if stops { 16 } else { 1 };
        for _ in 0..tries {
            let mut secondary = Secondary::new(true).await;
            let quiet = vec![read("quiet", 1, "")];
            let live = Arc::new(config::Live::new(snapshot(
                1,
                config::Server::default(),
                quiet.clone(),
            )));
            let held = Arc::new(std::sync::Barrier::new(2));
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let client_of = {
                let (held, seen) = (Arc::clone(&held), Arc::clone(&seen));
                move |snapshot: &config::Snapshot| {
                    seen.lock().unwrap().push(snapshot.revision);
                    if snapshot.revision == 2 {
                        held.wait();
                        held.wait();
                    }
                    UpstreamClient::new()
                }
            };
            let notifier = start(pipeline::DnsService::new(), &live, client_of);
            live.publish(snapshot(2, config::Server::default(), quiet.clone()));
            tokio::task::spawn_blocking({
                let held = Arc::clone(&held);
                move || held.wait()
            })
            .await
            .unwrap();
            let mut more = quiet.clone();
            more.push(notifying(read_at_once("loud"), &[secondary.address], None));
            live.publish(snapshot(3, config::Server::default(), more));
            let (stop, ended) = (notifier.stop, notifier.ended);
            // The control keeps the stop until the end, and its drop then ends the task.
            let kept = match stops {
                true => {
                    let _ = stop.send(());
                    None
                }
                false => Some(stop),
            };
            tokio::task::spawn_blocking(move || held.wait())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let read: Vec<u64> = seen.lock().unwrap().clone();
            let got = secondary.got().len();
            drop(kept);
            let _ = ended.await;
            // The first turn can read revision 2 already, so only revision 3 counts.
            assert_eq!(read.contains(&3), !stops, "the turns read {read:?}");
            assert_eq!(got, usize::from(!stops), "the datagrams of revision 3");
        }
    }
}

/// What a round of [`a_stop_waits_for_the_drop_of_each_round`] holds: its drop takes 300
/// milliseconds, and marks `dropped` at its end.
struct Slow {
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for Slow {
    fn drop(&mut self) {
        std::thread::sleep(Duration::from_millis(300));
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// `Notifier::stop` returns only after each round of the task was dropped whole (review
/// R-NTB-003). On a runtime of two threads, a round of the task holds a value whose drop takes
/// 300 milliseconds. The round runs before the stop, and once the stop returns, its drop has
/// ended. Break: a task that returns at its stop with no wait for its rounds, and the stop returns
/// while the drop still sleeps on the other thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_waits_for_the_drop_of_each_round() {
    let live = Arc::new(config::Live::new(snapshot(
        1,
        config::Server::default(),
        Vec::new(),
    )));
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (began, running) = oneshot::channel::<()>();
    let mut task = Task::default();
    let slow = Slow {
        dropped: Arc::clone(&dropped),
    };
    task.running.spawn(async move {
        let _slow = slow;
        let _ = began.send(());
        std::future::pending::<(RoundId, Ran)>().await
    });
    let (stop, stopped) = oneshot::channel();
    let client_of = |_: &config::Snapshot| UpstreamClient::new();
    let task = spawned(
        task,
        pipeline::DnsService::new(),
        &live,
        client_of,
        Some(stopped),
    );
    running.await.unwrap();
    guarded(task, stop).stop().await;
    assert!(
        dropped.load(std::sync::atomic::Ordering::SeqCst),
        "the stop returned before the round was dropped"
    );
}

/// The revision `revision` of `node`, with the zone `example` at `serial` notifying `targets`.
#[cfg(target_os = "linux")]
fn on_node(
    revision: u64,
    node: config::Node,
    serial: u32,
    targets: &[SocketAddr],
) -> config::Snapshot {
    config::Snapshot::new(
        revision,
        node,
        config::Server::default(),
        config::Blocking::default(),
        Default::default(),
        BTreeMap::new(),
        zones(vec![notifying(read("example", serial, ""), targets, None)]),
    )
}

/// A `node.toml` whose `outbound_addresses` names `source`.
#[cfg(target_os = "linux")]
fn sourced(source: &str) -> config::Node {
    let raw: config::raw::Node =
        toml::from_str(&format!("outbound_addresses = [\"{source}\"]\n")).unwrap();
    config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
}

/// The clients of [`clients`] follow `outbound_addresses` of each revision (NTBIN-P-006). The
/// start round of revision 1 leaves from 127.0.0.2. Revision 2 names 127.0.0.3 and moves the
/// serial, and its round leaves from 127.0.0.3. Linux alone, where every address of 127.0.0.0/8
/// binds. Break: keep the client of the first revision for good, and the second round leaves from
/// 127.0.0.2.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn a_revision_moves_the_source_of_the_next_round() {
    beat();
    let mut secondary = Secondary::new(true).await;
    let to = [secondary.address];
    let live = Arc::new(config::Live::new(on_node(1, sourced("127.0.0.2"), 1, &to)));
    let made = clients(resolver::SocketBudget::default(), Arc::default());
    let _task = watch(pipeline::DnsService::new(), &live, made);
    pass(5).await;
    live.publish(on_node(2, sourced("127.0.0.3"), 2, &to));
    pass(5).await;
    let got: Vec<_> = secondary
        .got()
        .into_iter()
        .map(|got| (got.serial, got.from.ip().to_string()))
        .collect();
    assert_eq!(
        got,
        [
            (Some(1), String::from("127.0.0.2")),
            (Some(2), String::from("127.0.0.3"))
        ]
    );
}

/// Every revision of [`clients`] counts against the one socket budget of the run (NTBIN-P-006).
/// With a budget of one socket, the round of revision 1 to a secondary that never answers holds
/// it. Revision 2 adds a zone with another secondary: its round fails before any datagram, and the
/// count says `failed`. Control: once the first round ends, after its 6 copies, a change of the
/// new zone notifies its secondary. Break: give each revision a budget of its own, and the round
/// of revision 2 sends at once.
#[tokio::test(start_paused = true)]
async fn the_rounds_of_every_revision_share_the_sockets_of_the_run() {
    beat();
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let mut silent = Secondary::new(false).await;
    let mut other = Secondary::new(true).await;
    let (held, to) = (silent.address, other.address);
    let with = move |revision: u64, second: u32| {
        let mut zones_of = vec![notifying(read("held", 1, ""), &[held], None)];
        if second > 0 {
            zones_of.push(notifying(read("other", second, ""), &[to], None));
        }
        config::Snapshot::new(
            revision,
            config::Node::default(),
            config::Server::default(),
            config::Blocking::default(),
            Default::default(),
            BTreeMap::new(),
            zones(zones_of),
        )
    };
    let live = Arc::new(config::Live::new(with(1, 0)));
    let made = clients(resolver::SocketBudget::new(1), Arc::default());
    let _task = watch(pipeline::DnsService::new(), &live, made);
    pass(5).await;
    live.publish(with(2, 1));
    pass(5).await;
    assert!(other.got().is_empty(), "the round of revision 2 sent");
    assert!(
        metrics
            .render()
            .contains("dns_notify_rounds_total{outcome=\"failed\"} 1"),
        "{}",
        metrics.render()
    );
    pass(130).await;
    assert_eq!(silent.got().len(), 6, "the round that held the socket");
    live.publish(with(3, 2));
    pass(5).await;
    let serials: Vec<_> = other.got().into_iter().map(|got| got.serial).collect();
    assert_eq!(serials, [Some(2)], "the control");
}

/// With the default of `query_from`, which holds the private ranges alone, a target outside them
/// stays a target: its NOTIFY still goes, with no SOA, and the transfer that it asks next is
/// refused by the same list. A target on loopback gets the SOA. Break: the world as the default,
/// which gives the public target its SOA.
#[test]
fn the_default_of_query_from_sends_a_public_target_no_soa() {
    let public: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let local: SocketAddr = "127.0.0.1:5353".parse().unwrap();
    let zone = notifying(read("home", 1, ""), &[public, local], None);
    let snapshot = snapshot(1, config::Server::default(), vec![zone]);
    let sending = senders(&snapshot);
    assert_eq!(sending.len(), 1);
    assert_eq!(sending[0].targets, vec![public, local]);
    let aim = |target| Aim {
        zone: ZoneId::new("home").unwrap(),
        apex: Name::from_text("home.test.").unwrap(),
        target,
    };
    assert!(soa_for(&snapshot, &aim(public)).is_none());
    assert!(soa_for(&snapshot, &aim(local)).is_some());
}
