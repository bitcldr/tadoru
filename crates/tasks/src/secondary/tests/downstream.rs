//! NOTIFY downstream: a secondary zone of this server notifies its own secondaries after each load
//! that moves the serial it serves. The refresh task loads the copies from a primary on loopback,
//! and the task of NOTIFY runs over the same `Live`, as the binary runs both. A fake downstream
//! secondary on loopback reads each NOTIFY and answers NOERROR.

use std::net::Ipv4Addr;
use std::sync::Mutex;

use config::Payload;
use dns_proto::notify::Received;
use tokio::net::UdpSocket;
use zone::copy::CopyTransferKind;

use super::notified::from_host;
use super::*;

/// One round of NOTIFY that a secondary got: its apex, and the serial of its SOA where it carries
/// one.
type Heard = (String, Option<u32>);

/// One NOTIFY datagram that a secondary got: the round that it belongs to, as its message ID and
/// its source, and what it says. A retransmission keeps the ID and the socket of its round, and a
/// new round takes a new ID and a new socket.
struct Datagram {
    id: u16,
    from: SocketAddr,
    heard: Heard,
}

/// A secondary of this server on `127.0.0.1`: it keeps each NOTIFY datagram that it gets, and
/// answers each with NOERROR.
struct Downstream {
    address: SocketAddr,
    got: Arc<Mutex<Vec<Datagram>>>,
}

impl Downstream {
    async fn new() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&got);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let wire = &buffer[..len];
                let request = Received::read(wire).expect("a NOTIFY request that reads");
                seen.lock().unwrap().push(Datagram {
                    id: u16::from_be_bytes([wire[0], wire[1]]),
                    from,
                    heard: (
                        request.apex().to_string(),
                        request.serial().map(dns_proto::Serial::value),
                    ),
                });
                socket.send_to(&noerror(wire), from).await.unwrap();
            }
        });
        Self { address, got }
    }

    /// The key `notify` of a `zone.toml` that names this secondary.
    fn list(&self) -> String {
        format!("notify = [\"{}\"]\n", self.address)
    }

    /// Whether a NOTIFY came since the last [`Downstream::take`].
    fn heard(&self) -> bool {
        !self.got.lock().unwrap().is_empty()
    }

    /// Each round since the last call, as its apex and its serial, in the order of its first
    /// datagram. The retransmissions of a round count once, and two rounds of one serial count
    /// twice.
    fn take(&self) -> Vec<Heard> {
        let got = std::mem::take(&mut *self.got.lock().unwrap());
        let mut rounds = std::collections::HashSet::new();
        got.into_iter()
            .filter(|datagram| rounds.insert((datagram.id, datagram.from, datagram.heard.clone())))
            .map(|datagram| datagram.heard)
            .collect()
    }
}

/// The reply NOERROR to `request`, with AA: its ID and its question, and no other section.
fn noerror(request: &[u8]) -> Vec<u8> {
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

/// The task of NOTIFY over the zones of `running`, as the binary starts it, with a beat of 10
/// milliseconds. A paused clock jumps to the next timer whenever the runtime waits, also for a
/// socket that is ready at once. The beat holds each jump to 10 milliseconds, so a round does not
/// time out before the reply that is on its way.
fn notifying(running: &Running) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    crate::notify::task::watch(pipeline::DnsService::new(), &running.live, |_| {
        resolver::UpstreamClient::new()
    })
}

/// How long a test listens after the first NOTIFY of a load, so that a second round of the same
/// load comes in it too. Each secondary of a test is on `127.0.0.1`, so all of them share the
/// places of one address. A round that a reply ends holds one of those places for
/// [`NOTIFY_CLAIM`](crate::notify::NOTIFY_CLAIM). After two rounds to that address, a second
/// round waits for the claim, then for a read of the places and for its jitter. The 10 seconds
/// past the claim cover both.
const SETTLE: Duration = Duration::from_secs(crate::notify::NOTIFY_CLAIM.as_secs() + 10);

/// The one round of NOTIFY of `copy.test` at `serial`, as the downstream reads it.
fn round(serial: u32) -> Vec<Heard> {
    vec![(String::from("copy.test."), Some(serial))]
}

impl Running {
    /// Wait for a NOTIFY at `downstream`, at most `most` of virtual time, and give each round
    /// that came, also each round that comes in the [`SETTLE`] after the first.
    async fn heard_by(&self, downstream: &Downstream, most: Duration) -> Vec<Heard> {
        self.until("a NOTIFY downstream", most, |_| downstream.heard())
            .await;
        tokio::time::sleep(SETTLE).await;
        downstream.take()
    }

    /// An ask of the API for `apex`, as the route sends it, and whether it started a try.
    async fn full_ask(&self, apex: &str) -> bool {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
        self.asks
            .try_send(zone::RefreshAsk {
                zone: zone_id(apex),
                full: true,
                root: None,
                apex: None,
                reply,
            })
            .expect("the queue of asks takes the ask");
        let asked = tokio::time::timeout(Duration::from_secs(5), answered)
            .await
            .expect("the task answers within the wait")
            .expect("the task replies");
        matches!(asked, zone::RefreshAsked::Started { .. })
    }
}

/// A load that moves the serial sends one round of the new serial to the list of the secondary.
/// Nothing goes while the first AXFR waits at the gate of the primary, as the zone holds no copy.
/// The first copy then sends the round of serial 10, a load by IXFR the round of 11, and a load by
/// AXFR after an IXFR that the primary does not take the round of 12. Break: leave the secondary
/// zones out of the zones that send, or publish a load with no move of `zones_changed`, and no
/// round goes. Take the stand-in SOA of a zone with no copy, and a round of serial 0 goes while
/// the first transfer waits. Let a round that ends put its serial in the queue again, and each
/// load sends a second round of its serial.
#[tokio::test(start_paused = true)]
async fn a_load_that_moves_the_serial_sends_a_round() {
    let downstream = Downstream::new().await;
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: (300, 60, 7200),
            ..Served::at(10)
        },
    )])
    .await;
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], &downstream.list()),
    )]);
    let _notifying = notifying(&running);
    running
        .until("the first transfer", Duration::from_secs(10), |_| {
            primary.open.load(Ordering::SeqCst) == 1
        })
        .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        running.served("copy.test"),
        (None, Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(downstream.take().is_empty(), "no copy, no NOTIFY");

    drop(gate);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(
        running.heard_by(&downstream, Duration::from_secs(10)).await,
        round(10),
        "the first copy"
    );

    primary.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr = Ixfr::Differences(vec![(10, 11)]);
    });
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Ixfr),
        "{detail}"
    );
    assert_eq!(running.served("copy.test"), (Some(11), None));
    assert_eq!(
        running.heard_by(&downstream, Duration::from_secs(10)).await,
        round(11),
        "the load by IXFR"
    );

    primary.set("copy.test", |served| {
        served.serial = 12;
        served.ixfr_code = Some(dns_proto::Rcode::NOTIMP);
    });
    running.tries_end(3, Duration::from_secs(400)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    assert_eq!(running.served("copy.test"), (Some(12), None));
    assert_eq!(
        running.heard_by(&downstream, Duration::from_secs(10)).await,
        round(12),
        "the load by AXFR"
    );
    let (soa, axfr, ixfr) = (RecordType::SOA, RecordType::AXFR, RecordType::IXFR);
    assert_eq!(
        primary.asked_of("copy.test"),
        vec![
            ("udp", soa),
            ("tcp", axfr),
            ("udp", soa),
            ("tcp", ixfr),
            ("udp", soa),
            // NOTIMP to IXFR, once more with no OPT record, then AXFR from the same primary.
            ("tcp", ixfr),
            ("tcp", ixfr),
            ("tcp", axfr),
        ]
    );
}

/// A check that finds the serial of the copy sends nothing, twice over, and so does a full ask
/// that loads the same serial with the same records. Control: the primary moves to 11, and the
/// load sends its round. Break: take an idle entry of the plan at the same serial for a change,
/// and each check sends a round.
#[tokio::test(start_paused = true)]
async fn a_check_of_an_equal_serial_sends_none() {
    let downstream = Downstream::new().await;
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: (300, 60, 7200),
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], &downstream.list()),
    )]);
    let _notifying = notifying(&running);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(
        running.heard_by(&downstream, Duration::from_secs(10)).await,
        round(10)
    );

    for count in [2, 3] {
        running.tries_end(count, Duration::from_secs(400)).await;
        let (outcome, transfer, _, _) = running.last("copy.test");
        assert_eq!(
            (outcome, transfer),
            (CopyOutcome::Current, CopyTransferKind::None),
            "the check of try {count}"
        );
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(downstream.take().is_empty(), "two checks at serial 10");

    // Past the floor of an ask, which counts from the start of the try before.
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(running.full_ask("copy.test").await, "the ask starts a try");
    running.tries_end(4, Duration::from_secs(60)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::Axfr),
        "{detail}"
    );
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(downstream.take().is_empty(), "a full transfer at serial 10");

    primary.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr = Ixfr::Differences(vec![(10, 11)]);
    });
    running.tries_end(5, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(
        running.heard_by(&downstream, Duration::from_secs(10)).await,
        round(11),
        "the control"
    );
}

/// An `expired` zone sends nothing: a revision that adds a second secondary to its list while it
/// is expired sends neither of them a NOTIFY. Control: the primary answers again, a check serves
/// the copy again at serial 10, and each secondary gets the start round of serial 10. Break:
/// let a stopped zone send, and the second secondary gets a round while the zone is expired. Do
/// not publish the stop of an expired copy, and the same round goes. Let a round that ends put its
/// serial in the queue again, and the first copy sends two rounds. Let only the start round of the
/// zone that serves again do so, and the first secondary gets a second start round after the
/// recovery.
#[tokio::test(start_paused = true)]
async fn an_expired_zone_sends_none() {
    let (first, second) = (Downstream::new().await, Downstream::new().await);
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: (300, 60, 600),
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], &first.list()),
    )]);
    let _notifying = notifying(&running);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(
        running.heard_by(&first, Duration::from_secs(10)).await,
        round(10)
    );

    primary.set("copy.test", |served| served.silent = true);
    running
        .until("the deadline", Duration::from_secs(700), |running| {
            running.state("copy.test") == CopyState::Expired
                && running.served("copy.test").1.as_deref() == Some(config::STOP_EXPIRED)
        })
        .await;
    let both = format!("notify = [\"{}\", \"{}\"]\n", first.address, second.address);
    running.revise(
        "two-secondaries",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[primary.address], &both),
        },
    );
    tokio::time::sleep(Duration::from_secs(50)).await;
    assert_eq!(running.state("copy.test"), CopyState::Expired);
    assert_eq!(
        running.served("copy.test").1.as_deref(),
        Some(config::STOP_EXPIRED),
        "the revision keeps the stop"
    );
    assert!(
        first.take().is_empty(),
        "the expired zone, to its secondary"
    );
    assert!(
        second.take().is_empty(),
        "the expired zone, to a new secondary"
    );

    primary.set("copy.test", |served| served.silent = false);
    running
        .until(
            "a check that serves the copy again",
            Duration::from_secs(200),
            |running| running.state("copy.test") == CopyState::Fresh,
        )
        .await;
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(
        running.heard_by(&first, Duration::from_secs(10)).await,
        round(10),
        "the start round of the zone that serves again"
    );
    assert_eq!(
        running.heard_by(&second, Duration::from_secs(10)).await,
        round(10)
    );
    // The first secondary, through the listening of the second as well.
    assert!(first.take().is_empty(), "one start round to the first");
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR],
        "no transfer again"
    );
}

/// The chain of the primary, this server and its secondary, in one process: the primary moves to
/// 11 and notifies this server, which loads the copy and notifies its secondary within 10
/// seconds, with a refresh of a day. Control: a second secondary zone of the same primary names no
/// list. Its copy loads 11 too, after that round, and the secondary hears nothing more. Break:
/// drop each NOTIFY that the refresh task takes, and nothing comes within 10 seconds. Give each
/// zone that serves a new number at each publish, and the load of the zone with no list sends the
/// round of 11 again. Let a round that ends put its serial in the queue again, and the change
/// sends two.
#[tokio::test(start_paused = true)]
async fn a_notify_from_the_primary_reaches_the_downstream_within_ten_seconds() {
    let downstream = Downstream::new().await;
    let daily = Served {
        timers: (86_400, 3600, 604_800),
        ..Served::at(10)
    };
    let primary = Primary::new(&[("copy.test", daily.clone()), ("plain.test", daily)]).await;
    let running = started(&[
        (
            "copy.test",
            meta("copy.test", &[primary.address], &downstream.list()),
        ),
        ("plain.test", meta("plain.test", &[primary.address], "")),
    ]);
    let _notifying = notifying(&running);
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_eq!(
        running.heard_by(&downstream, Duration::from_secs(10)).await,
        round(10),
        "the first copy, and nothing of the zone with no list"
    );
    let refresh = running.tried("copy.test").next_check_at.unwrap();
    let now = running.shared.wall.now();
    assert!(
        refresh >= now + Duration::from_secs(3600),
        "the refresh is far away"
    );

    let change = |apex| {
        primary.set(apex, |served| {
            served.serial = 11;
            served.ixfr = Ixfr::Differences(vec![(10, 11)]);
        });
    };
    change("copy.test");
    assert!(
        running
            .notify("copy.test", from_host(&primary), Some(11))
            .await
    );
    assert_eq!(
        running.heard_by(&downstream, Duration::from_secs(10)).await,
        round(11),
        "the change reaches the secondary within 10 seconds"
    );

    // The zone with no list loads once the round of the other has ended, so its publish finds
    // the other zone idle at the serial that it sent.
    change("plain.test");
    assert!(
        running
            .notify("plain.test", from_host(&primary), Some(11))
            .await
    );
    running.tries_end(4, Duration::from_secs(10)).await;
    assert_eq!(running.served("plain.test"), (Some(11), None));
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(downstream.take().is_empty(), "the zone with no list");
}
