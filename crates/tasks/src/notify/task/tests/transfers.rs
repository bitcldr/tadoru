//! The task against a fake secondary that asks for a zone transfer after each NOTIFY, as a
//! secondary does over TCP, through `DnsService::handle_stream`. The transfers ask the pipeline
//! directly, below the listeners of the binary, so the task and the secondary share one service,
//! and the places that the transfers hold are the places that the plan reads.

use std::collections::HashSet;
use std::net::IpAddr;

use dns_proto::Serial;
use dns_proto::{Class, Edns, Message, Opcode, Question};
use pipeline::{DnsService, Ended, QueryContext, Response, Streamed, Transfer};

use super::*;
use crate::notify::NOTIFY_CLAIM;

/// What the secondary saw, in order.
#[derive(Debug)]
enum Seen {
    /// The first copy of the NOTIFY of an apex at a serial.
    Notified(String, u32),
    /// The AXFR that it asked for after that NOTIFY: the transfer, which the test holds open, or
    /// the code of the refusal.
    Transferred(String, Result<Transfer, Rcode>),
}

/// A fake secondary on `127.0.0.1`. It answers each NOTIFY with NOERROR, and for a serial newer
/// than the one that it holds, it asks for the AXFR of the zone through `service`, from the
/// address in `from`. Another copy of the same NOTIFY asks for nothing.
struct Transferring {
    address: SocketAddr,
    seen: mpsc::UnboundedReceiver<Seen>,
    from: Arc<std::sync::Mutex<IpAddr>>,
}

impl Transferring {
    /// One that holds `held` of every zone at the start, and asks from `from`.
    async fn new(service: DnsService, from: IpAddr, held: u32) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (tell, seen) = mpsc::unbounded_channel();
        let from = Arc::new(std::sync::Mutex::new(from));
        let asks_from = Arc::clone(&from);
        tokio::spawn(async move {
            let mut heard: HashSet<(String, u32)> = HashSet::new();
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, to)) = socket.recv_from(&mut buffer).await {
                let wire = &buffer[..len];
                let request = Received::read(wire).expect("a NOTIFY request that reads");
                let apex = request.apex().to_string();
                let serial = request.serial().expect("a NOTIFY with its SOA");
                socket
                    .send_to(&reply(wire, [0xa4, 0x00]), to)
                    .await
                    .unwrap();
                if !heard.insert((apex.clone(), serial.value())) {
                    continue;
                }
                let _ = tell.send(Seen::Notified(apex.clone(), serial.value()));
                if serial.is_ahead_of(Serial::new(held)) {
                    let from = *asks_from.lock().unwrap();
                    let got = ask(&service, &apex, from).await;
                    let _ = tell.send(Seen::Transferred(apex, got));
                }
            }
        });
        Self {
            address,
            seen,
            from,
        }
    }

    /// Ask for the next transfers from `from`.
    fn ask_from(&self, from: IpAddr) {
        *self.from.lock().unwrap() = from;
    }

    /// What it saw since the last call.
    fn seen(&mut self) -> Vec<Seen> {
        std::iter::from_fn(|| self.seen.try_recv().ok()).collect()
    }
}

/// The NOTIFY of `seen`, as apex and serial.
fn notified(seen: &[Seen]) -> Vec<(&str, u32)> {
    seen.iter()
        .filter_map(|one| match one {
            Seen::Notified(apex, serial) => Some((apex.as_str(), *serial)),
            Seen::Transferred(..) => None,
        })
        .collect()
}

/// The transfers of `seen`, by apex.
fn transfers(seen: Vec<Seen>) -> Vec<(String, Result<Transfer, Rcode>)> {
    seen.into_iter()
        .filter_map(|one| match one {
            Seen::Transferred(apex, got) => Some((apex, got)),
            Seen::Notified(..) => None,
        })
        .collect()
}

/// The AXFR of `apex` from `from` over plain TCP, through the stream entry: the transfer, or the
/// code of the one message that answered it.
async fn ask(service: &DnsService, apex: &str, from: IpAddr) -> Result<Transfer, Rcode> {
    let question = Question {
        name: Name::from_text(apex).unwrap(),
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    };
    let mut query = Message::query(0x7a01, Opcode::QUERY, question);
    query.edns = Some(Edns::new(1232));
    let mut wire = Vec::new();
    query.write(&mut wire).unwrap();
    let context = QueryContext {
        client: pipeline::PeerAddress::new(SocketAddr::new(from, 40053)).unwrap(),
        arrived_on: SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        transport: pipeline::Transport::Tcp,
        max_udp_payload: 1232,
        received_at: std::time::Instant::now(),
        client_address: None,
        relays: pipeline::Relays::PLAIN,
        gate: None,
    };
    let mut out = Vec::new();
    match service.handle_stream(&wire, context, &mut out).await {
        Streamed::Transfer(transfer) => Ok(transfer),
        Streamed::Once(Response::Answered) => Err(Message::parse(&out).unwrap().rcode()),
        Streamed::Once(other) => panic!("the AXFR of {apex} from {from}: {other:?}"),
    }
}

/// A `[zones]` that lets each client of `127.0.0.0/8` transfer each zone.
fn transferring_server() -> config::Server {
    let raw: config::raw::Server =
        toml::from_str("[[zones.transfer.allow]]\nfrom = [\"127.0.0.0/8\"]\n").unwrap();
    config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
}

/// The revision `revision` with `zones_of`, which `service` serves first, with the settings that a
/// transfer reads, copied from the snapshot as the binary copies them, so a secondary that a
/// NOTIFY of it reaches transfers the new serial.
fn served(service: &DnsService, revision: u64, zones_of: Vec<Zone>) -> config::Snapshot {
    let snapshot = snapshot(revision, transferring_server(), zones_of);
    let settings = pipeline::Settings {
        zone_query_from: snapshot.server.zone_defaults().query_from().to_vec(),
        zone_transfer: snapshot.server.zone_defaults().transfer().clone(),
        zones: Arc::clone(&snapshot.zones),
        ..pipeline::Settings::default()
    };
    service.reload(tadoru_core::Revision::new(revision), settings);
    snapshot
}

/// Three zones change at once, for a secondary that answers each NOTIFY and asks for the transfer
/// of its zone. Two NOTIFY come, and their transfers are admitted; the third waits. Where
/// `holds`, the secondary holds both transfers open and the test returns once one has ended.
/// Otherwise the test ends both at once, and the third comes when the claims of 30 seconds end.
async fn three_at_once(holds: bool) {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let service = DnsService::new();
    let localhost = IpAddr::from(Ipv4Addr::LOCALHOST);
    let mut secondary = Transferring::new(service.clone(), localhost, 1).await;
    let to = [secondary.address];
    let with = |serial| {
        ["one", "two", "three"]
            .map(|id| notifying(read(id, serial, ""), &to, None))
            .to_vec()
    };
    let live = Arc::new(config::Live::new(served(&service, 1, with(1))));
    let _task = started_on(&live, service.clone(), UpstreamClient::new());
    // The start rounds carry the serial that the secondary holds, so it asks for no transfer.
    pass(200).await;
    let start = secondary.seen();
    assert_eq!(notified(&start).len(), 3, "{start:?}");
    assert!(transfers(start).is_empty());

    live.publish(served(&service, 2, with(2)));
    let changed = Instant::now();
    pass(5).await;
    let first = secondary.seen();
    assert_eq!(notified(&first).len(), 2, "two places: {first:?}");
    let mut held: Vec<(String, Transfer)> = transfers(first)
        .into_iter()
        .map(|(apex, got)| {
            let transfer = got.unwrap_or_else(|code| panic!("{apex}: {code}"));
            (apex, transfer)
        })
        .collect();
    assert_eq!(held.len(), 2);

    let mut apexes = Vec::new();
    let mut end = |(apex, transfer): (String, Transfer)| {
        transfer.end(Ended::Sent);
        apexes.push(apex);
    };
    if holds {
        beside_them(&service, &kept).await;
        // Past the latest end of a claim, a reply at the end of the jitter, and the jitter of a
        // third round that the claims alone held back.
        let past = NOTIFY_CLAIM + NOTIFY_JITTER * 2 + Duration::from_secs(1);
        tokio::time::sleep_until(changed + past).await;
        let seen = secondary.seen();
        assert!(seen.is_empty(), "past the claim: {seen:?}");
        tokio::time::sleep_until(changed + Duration::from_secs(90)).await;
        let seen = secondary.seen();
        assert!(seen.is_empty(), "at 90 seconds: {seen:?}");
        held.drain(..1).for_each(&mut end);
    } else {
        held.drain(..).for_each(&mut end);
        tokio::time::sleep_until(changed + NOTIFY_CLAIM - Duration::from_secs(1)).await;
        let seen = secondary.seen();
        assert!(seen.is_empty(), "inside the claim: {seen:?}");
    }
    pass(5).await;
    let last = secondary.seen();
    assert_eq!(notified(&last).len(), 1, "a place freed: {last:?}");
    for (apex, got) in transfers(last) {
        held.push((apex, got.expect("the third transfer is admitted")));
    }
    held.into_iter().for_each(&mut end);
    apexes.sort();
    assert_eq!(apexes, ["one.test.", "three.test.", "two.test."]);
}

/// A client of `127.0.1.0/24`, another prefix than the secondary, beside the two transfers that
/// the secondary holds: it gets two transfers of its own, and SERVFAIL for a third, at the limit
/// `places`.
async fn beside_them(service: &DnsService, kept: &Kept) {
    let unrelated = IpAddr::from(Ipv4Addr::new(127, 0, 1, 2));
    let mut beside = Vec::new();
    for apex in ["one.test.", "two.test."] {
        let got = ask(service, apex, unrelated).await;
        beside.push(got.expect("a place of its own"));
    }
    let third = ask(service, "three.test.", unrelated).await;
    assert_eq!(third.err(), Some(Rcode::SERVFAIL), "its third transfer");
    let capped = kept
        .text()
        .lines()
        .any(|line| line.contains("client=127.0.1.2") && line.contains("limit=\"places\""));
    assert!(capped, "{}", kept.text());
    for transfer in beside {
        transfer.end(Ended::Sent);
    }
}

/// Three zones change at once, and the secondary holds open each transfer that a NOTIFY leads it
/// to. Two NOTIFY come, and both transfers stay open past the claim of 30 seconds. At
/// `NOTIFY_CLAIM` + 2 x `NOTIFY_JITTER` + 1 second and at 90 seconds the third NOTIFY has not come:
/// the places that the transfers hold keep it back. When one transfer ends, the third comes, and
/// its transfer is admitted, so each zone transfers in the end. A client of another prefix beside
/// them keeps its 2 places and gets SERVFAIL for a third, so the pacing changes no limit of a
/// transfer. Break: start rounds with no read of `transfer_places`, and the third NOTIFY comes once
/// the claims end, before the first check.
#[tokio::test(start_paused = true)]
async fn the_third_notify_waits_for_a_place_that_a_transfer_holds() {
    three_at_once(true).await;
}

/// Control of the test above: the secondary ends both transfers at once. The claims keep the
/// third NOTIFY back for 30 seconds, and it comes once they end.
#[tokio::test(start_paused = true)]
async fn the_third_notify_comes_when_the_claims_end() {
    three_at_once(false).await;
}

/// What [`from_the_neighbor`] saw.
struct BestEffort {
    kept: Kept,
    /// The transfer after the first NOTIFY, and the counts of the metrics then.
    first: Result<(), Rcode>,
    metrics_at_first: String,
    /// The transfer after the NOTIFY of the next change.
    next: Result<(), Rcode>,
}

/// A secondary that listens at `127.0.0.1` and asks for its transfers from `127.0.0.2`, which made
/// `prior` starts of a transfer first. Its zone starts at serial 1 and then changes once. For the
/// next change, the secondary asks from `127.0.0.3`, a new address of the same prefix, whose
/// starts stay inside the 12 of the prefix.
async fn from_the_neighbor(prior: u32) -> BestEffort {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let service = DnsService::new();
    let neighbor = IpAddr::from(Ipv4Addr::new(127, 0, 0, 2));
    let mut secondary = Transferring::new(service.clone(), neighbor, 0).await;
    let to = [secondary.address];
    let first = served(
        &service,
        1,
        vec![notifying(read("example", 1, ""), &to, None)],
    );
    for _ in 0..prior {
        let transfer = ask(&service, "example.test.", neighbor).await;
        transfer.expect("a start inside the limit").end(Ended::Sent);
    }
    let live = Arc::new(config::Live::new(first));
    let _task = started_on(&live, service.clone(), UpstreamClient::new());
    pass(5).await;
    let seen = secondary.seen();
    assert_eq!(notified(&seen), [("example.test.", 1)], "{seen:?}");
    let first = only(transfers(seen));
    let metrics_at_first = metrics.render();

    secondary.ask_from(IpAddr::from(Ipv4Addr::new(127, 0, 0, 3)));
    let moved = notifying(read("example", 2, ""), &to, None);
    live.publish(served(&service, 2, vec![moved]));
    pass(5).await;
    let seen = secondary.seen();
    assert_eq!(
        notified(&seen),
        [("example.test.", 2)],
        "the next change: {seen:?}"
    );
    let next = only(transfers(seen));
    BestEffort {
        kept,
        first,
        metrics_at_first,
        next,
    }
}

/// The one transfer of `asked`, ended where it was admitted.
fn only(asked: Vec<(String, Result<Transfer, Rcode>)>) -> Result<(), Rcode> {
    let [(_, got)] = <[_; 1]>::try_from(asked).expect("one transfer");
    got.map(|transfer| transfer.end(Ended::Sent))
}

/// The pacing is best effort: a secondary whose transfers come from another address than the
/// target, `127.0.0.2`, which made six starts in the last minute, answers the round, and its
/// transfer gets SERVFAIL. The round ends `answered`, and the debug line of the transfer names
/// `127.0.0.2` and the limit `starts`. The plan holds the target for none of it: the next change
/// notifies again, and the transfer that it leads to, from `127.0.0.3`, is admitted. The control
/// below makes no prior start. Break: let a reply claim both places of its target, and the NOTIFY
/// of the next change waits 30 seconds for the claim, so neither test sees it.
#[tokio::test(start_paused = true)]
async fn a_transfer_from_another_address_past_its_starts_is_refused_and_the_next_change_notifies() {
    let BestEffort {
        kept,
        first,
        metrics_at_first,
        next,
    } = from_the_neighbor(6).await;
    assert_eq!(first, Err(Rcode::SERVFAIL), "the seventh start");
    assert!(
        metrics_at_first.contains("dns_notify_rounds_total{outcome=\"answered\"} 1"),
        "{metrics_at_first}"
    );
    let refused: Vec<String> = kept
        .text()
        .lines()
        .filter(|line| line.contains("refused a zone transfer at a limit"))
        .map(str::to_string)
        .collect();
    assert_eq!(refused.len(), 1, "{}", kept.text());
    assert!(refused[0].contains("DEBUG"), "{}", refused[0]);
    assert!(refused[0].contains("client=127.0.0.2"), "{}", refused[0]);
    assert!(refused[0].contains("limit=\"starts\""), "{}", refused[0]);
    assert_eq!(next, Ok(()), "the transfer from 127.0.0.3");
}

/// Control of the test above: with no prior start, the first transfer from `127.0.0.2` is
/// admitted, and so is the one of the next change, from `127.0.0.3`. No line says that a limit
/// refused one.
#[tokio::test(start_paused = true)]
async fn a_transfer_from_another_address_inside_its_starts_is_admitted() {
    let BestEffort {
        kept, first, next, ..
    } = from_the_neighbor(0).await;
    assert_eq!(first, Ok(()));
    assert_eq!(next, Ok(()));
    assert_eq!(
        lines(&kept, "", "refused a zone transfer"),
        0,
        "{}",
        kept.text()
    );
}
