//! The task of NOTIFY as the binary starts it, through `tasks::notify::task::start` with the clients of
//! [`clients`], against fake secondaries on `127.0.0.1` under a paused clock. Each request that a
//! secondary gets is read through `Received::read`.

use super::*;
use dns_proto::notify::Received;
use dns_proto::{Name, Serial};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zone::{NotifyTargets, Overrides, Zone, ZoneId, Zones};

/// One NOTIFY that a secondary got: the serial of its SOA, where it carries one, and the source of
/// the datagram.
type Got = (Option<u32>, SocketAddr);

/// A fake secondary on `127.0.0.1`.
struct Secondary {
    address: SocketAddr,
    got: mpsc::UnboundedReceiver<Got>,
}

impl Secondary {
    /// One that answers each NOTIFY with NOERROR, or one that answers nothing.
    async fn new(answers: bool) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (seen, got) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let wire = &buffer[..len];
                let request = Received::read(wire).expect("a NOTIFY request that reads");
                let _ = seen.send((request.serial().map(Serial::value), from));
                if answers {
                    socket.send_to(&reply(wire), from).await.unwrap();
                }
            }
        });
        Self { address, got }
    }

    /// Each NOTIFY that it got since the last call.
    fn got(&mut self) -> Vec<Got> {
        std::iter::from_fn(|| self.got.try_recv().ok()).collect()
    }
}

/// The NOERROR reply to `request`, with AA: its ID and its question, and no other section.
fn reply(request: &[u8]) -> Vec<u8> {
    let mut end = 12;
    while let Some(&len) = request.get(end)
        && len != 0
    {
        end += 1 + usize::from(len);
    }
    let mut wire = request[..end + 5].to_vec();
    wire[2..4].copy_from_slice(&[0xa4, 0x00]);
    wire[6..12].fill(0);
    wire
}

/// The zone `id` at `id.test.`, at `serial`, with a REFRESH of one hour, notifying `targets`.
fn notifying(id: &str, serial: u32, targets: &[SocketAddr]) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns1 hostmaster {serial} 3600 900 604800 300\n@ IN NS ns1\n\
         ns1 IN A 192.0.2.1\n"
    );
    let apex = Name::from_text(&format!("{id}.test.")).unwrap();
    Zone::read(ZoneId::new(id).unwrap(), apex, &text)
        .unwrap()
        .with_overrides(
            Overrides::new(None, None, None).with_notify(NotifyTargets::new(targets.to_vec())),
        )
}

/// The revision `revision` of `node`, with `zones`.
fn on_node(revision: u64, node: settings::Node, zones: Vec<Zone>) -> settings::Snapshot {
    settings::Snapshot::new(
        Revision::new(revision),
        node,
        settings::Server::default(),
        settings::Blocking::default(),
        Default::default(),
        BTreeMap::new(),
        Arc::new(Zones::new(zones, zone::Served::Upstream).unwrap()),
    )
}

/// A `node.toml` whose `outbound_addresses` names `source`.
#[cfg(target_os = "linux")]
fn sourced(source: &str) -> settings::Node {
    let raw: settings::raw::Node =
        toml::from_str(&format!("outbound_addresses = [\"{source}\"]\n")).unwrap();
    settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
}

/// A beat of 10 milliseconds. A paused clock jumps to the next timer whenever the runtime waits,
/// also where the wait is for a socket that is ready at once, such as the first send of a new
/// socket. With no beat, such a wait jumps to the next timer of the test, and a round sends 30
/// seconds late. The beat holds each such jump to 10 milliseconds.
fn beat() {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}

async fn pass(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

/// The clients of [`clients`] follow `outbound_addresses` of each revision. The start round of
/// revision 1 leaves from 127.0.0.2. Revision 2 names 127.0.0.3 and moves the serial, and its round
/// leaves from 127.0.0.3. Linux alone, where every address of 127.0.0.0/8 binds. Break: keep the
/// client of the first revision for good, and the second round leaves from 127.0.0.2.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn a_revision_moves_the_source_of_the_next_round() {
    beat();
    let mut secondary = Secondary::new(true).await;
    let to = [secondary.address];
    let first = vec![notifying("example", 1, &to)];
    let live = Arc::new(settings::Live::new(on_node(1, sourced("127.0.0.2"), first)));
    let made = clients(resolver::SocketBudget::default(), Arc::default());
    let _task = tasks::notify::task::start(pipeline::DnsService::new(), &live, made);
    pass(5).await;
    let second = vec![notifying("example", 2, &to)];
    live.publish(on_node(2, sourced("127.0.0.3"), second));
    pass(5).await;
    let got: Vec<_> = secondary
        .got()
        .into_iter()
        .map(|(serial, from)| (serial, from.ip().to_string()))
        .collect();
    assert_eq!(
        got,
        [
            (Some(1), String::from("127.0.0.2")),
            (Some(2), String::from("127.0.0.3"))
        ]
    );
}

/// Every revision of [`clients`] counts against the one socket budget of the run. With a budget of
/// one socket, the round of revision 1 to a secondary that never answers holds it. Revision 2 adds
/// a zone with another secondary: its round fails before any datagram, and the count says `failed`.
/// Control: once the first round ends, after its 6 copies, a change of the new zone notifies its
/// secondary. Break: give each revision a budget of its own, and the round of revision 2 sends at
/// once.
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
        let mut zones_of = vec![notifying("held", 1, &[held])];
        if second > 0 {
            zones_of.push(notifying("other", second, &[to]));
        }
        on_node(revision, settings::Node::default(), zones_of)
    };
    let live = Arc::new(settings::Live::new(with(1, 0)));
    let made = clients(resolver::SocketBudget::new(1), Arc::default());
    let _task = tasks::notify::task::start(pipeline::DnsService::new(), &live, made);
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
    let serials: Vec<_> = other.got().into_iter().map(|(serial, _)| serial).collect();
    assert_eq!(serials, [Some(2)], "the control");
}
