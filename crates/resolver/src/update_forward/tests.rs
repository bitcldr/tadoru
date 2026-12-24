//! The forward of an update against a fake primary on loopback, which judges each request with the
//! check of the server side, `tadoru_core::tsig::judge`, and signs its reply with `Signed::sign`.
//! The denial comes first in each test: the replies that must not end a forward, each beside the
//! reply that does.

use std::cell::{Cell, RefCell};
use std::sync::Mutex;
use std::time::Duration;

use dns_proto::tsig::Tsig;
use tadoru_core::tsig::{Judged, Replays, judge};
use tadoru_core::{Transport, TsigKeys};
use tokio::net::{TcpListener, UdpSocket};

use super::*;

/// The exchange: resends, the next primary, the listeners of this server, the match of a reply,
/// the ways out and the clock.
mod exchange;

/// The guard of each send and write: the deadline, the listeners, and the delivery.
mod guard;

/// The gate of the channel of the zone: a zone that turns encrypted gets nothing more of a forward.
mod plain;

thread_local! {
    /// The ID of the next forward, where a test sets one.
    static NEXT_ID: Cell<Option<u16>> = const { Cell::new(None) };
}

/// The ID that [`forward_id`] gives next, where a test set one.
pub(super) fn next_id() -> Option<u16> {
    NEXT_ID.with(Cell::get)
}

thread_local! {
    /// Whether the exchange stops for good right before its TCP write, where a test asks.
    pub(super) static HOLD_WRITE: Cell<bool> = const { Cell::new(false) };
    /// How long the exchange waits after its connect, where a test asks.
    pub(super) static AFTER_CONNECT: Cell<Option<Duration>> = const { Cell::new(None) };
    /// Whether the socket of the first send or of the write turns writable at the deadline alone,
    /// where a test asks.
    pub(super) static WRITABLE_AT_DEADLINE: Cell<bool> = const { Cell::new(false) };
    /// Whether the first send over UDP fails, where a test asks.
    pub(super) static SEND_FAILS: Cell<bool> = const { Cell::new(false) };
    /// How long the socket of a send or a write waits before it turns writable, where a test asks.
    pub(super) static WAIT_BEFORE_IO: Cell<Option<Duration>> = const { Cell::new(None) };
    /// Whether each write over TCP takes [`SHORT_WRITE`] octets at most, where a test asks.
    pub(super) static SHORT_WRITES: Cell<bool> = const { Cell::new(false) };
    /// How long each short write after the first waits, where a test asks, in place of the wait
    /// until the deadline.
    pub(super) static SHORT_WRITE_WAIT: Cell<Option<Duration>> = const { Cell::new(None) };
    /// What each short write after the first waits for, where a test asks: a notice of the test.
    pub(super) static SHORT_WRITE_GATE: RefCell<Option<Arc<tokio::sync::Notify>>> =
        const { RefCell::new(None) };
}

/// Whether a test fails the first send over UDP.
pub(super) fn send_fails() -> bool {
    SEND_FAILS.with(Cell::get)
}

/// The wait of a test for a socket that turns writable at the deadline, or after a set time.
pub(super) async fn io_ready(until: Instant) {
    if WRITABLE_AT_DEADLINE.with(Cell::get) {
        tokio::time::sleep_until(until).await;
    }
    if let Some(wait) = WAIT_BEFORE_IO.with(Cell::get) {
        tokio::time::sleep(wait).await;
    }
}

/// The octets of `rest` that one write of a test takes: [`SHORT_WRITE`] at most where a test asks,
/// after a wait for every write but the first: for [`SHORT_WRITE_GATE`], until the deadline, or
/// [`SHORT_WRITE_WAIT`].
pub(super) async fn short_write(rest: &[u8], written: usize, until: Instant) -> &[u8] {
    if !SHORT_WRITES.with(Cell::get) {
        return rest;
    }
    let gate = SHORT_WRITE_GATE.with(|gate| gate.borrow().clone());
    if written > 0
        && let Some(gate) = gate
    {
        gate.notified().await;
    } else if written > 0 {
        match SHORT_WRITE_WAIT.with(Cell::get) {
            Some(wait) => tokio::time::sleep(wait).await,
            None => tokio::time::sleep_until(until).await,
        }
    }
    rest.get(..SHORT_WRITE).unwrap_or(rest)
}

/// The most octets of one write where a test asks for short writes.
pub(super) const SHORT_WRITE: usize = 10;

/// The hold of a test right before a TCP write, after the mark of the delivery.
pub(super) async fn before_write() {
    if HOLD_WRITE.with(Cell::get) {
        std::future::pending::<()>().await;
    }
}

/// The wait of a test after a connect, before the clock is read for the send or the write.
pub(super) async fn after_connect() {
    if let Some(wait) = AFTER_CONNECT.with(Cell::get) {
        tokio::time::sleep(wait).await;
    }
}

/// The ID of every forward of these tests.
const ID: u16 = 0x7e57;

/// The secret of each key of the tests.
const SECRET: &[u8] = b"the secret of a test, 32 octets.";

/// The key of the primaries, which this server holds.
const PRIMARY_KEY: &str = "primary.key.";

/// The key of a client, which only the primary holds.
const CLIENT_KEY: &str = "client.key.";

/// The ID of the update of the client.
const CLIENT_ID: u16 = 0x0c1d;

fn key(name: &str) -> Arc<TsigKey> {
    Arc::new(
        TsigKey::new(
            &Name::from_text(name).unwrap(),
            TsigAlgorithm::HmacSha256,
            SECRET,
        )
        .unwrap(),
    )
}

fn held(name: &str) -> TsigKeys {
    let mut keys = TsigKeys::new();
    keys.add(
        TsigKey::new(
            &Name::from_text(name).unwrap(),
            TsigAlgorithm::HmacSha256,
            SECRET,
        )
        .unwrap(),
    )
    .unwrap();
    keys
}

/// An update of `example.test.` with the ID `id`: an add of an address of `laptop`.
fn update(id: u16) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0]);
    out.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    out.extend_from_slice(b"\x06laptop\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04");
    out.extend_from_slice(&[192, 0, 2, 7]);
    out
}

/// The update of a client, signed by [`CLIENT_KEY`], and the check of its replies.
fn client_update() -> (Vec<u8>, TsigAsked) {
    let mut wire = update(CLIENT_ID);
    let asked = TsigAsked::sign(&mut wire, key(CLIENT_KEY), unix_now()).unwrap();
    (wire, asked)
}

fn held_request() -> ForwardRequest {
    ForwardRequest::Held {
        update: update(CLIENT_ID),
        key: key(PRIMARY_KEY),
    }
}

fn foreign_request(wire: &[u8]) -> ForwardRequest {
    ForwardRequest::Foreign {
        update: wire.to_vec(),
        claimed: Name::from_text(CLIENT_KEY).unwrap(),
    }
}

/// A reply to the request `request`: its ID, QR and opcode 5, the code `rcode`, and the zone
/// section where `zone` says so.
fn reply(request: &[u8], rcode: u8, zone: bool) -> Vec<u8> {
    let mut out = request[..2].to_vec();
    out.extend_from_slice(&[0xa8, rcode, 0, u8::from(zone), 0, 0, 0, 0, 0, 0]);
    if zone {
        out.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    }
    out
}

/// The signer of the primary for `request`, which holds `name`.
fn signer(request: &[u8], name: &str) -> tadoru_core::tsig::Signed {
    match judge(
        request,
        &held(name),
        &Replays::new(),
        Transport::Udp,
        unix_now(),
    ) {
        Judged::Signed(signed) => signed,
        other => panic!("a request that {name} signs: {other:?}"),
    }
}

/// The reply of code `rcode` to `request`, signed by the key `name` of the primary.
fn signed_reply(request: &[u8], name: &str, rcode: u8) -> Vec<u8> {
    let mut out = reply(request, rcode, true);
    signer(request, name).sign(&mut out, unix_now()).unwrap();
    out
}

/// A reply to `request` whose TSIG record is written by hand: the owner, the algorithm, the
/// Original ID, the MAC, the error and Other Data, with the DNS code `rcode`.
fn crafted(
    request: &[u8],
    rcode: u8,
    (owner, algorithm, original_id): Who<'_>,
    (mac, error, other): Form<'_>,
) -> Vec<u8> {
    let mut out = reply(request, rcode, true);
    let record = Tsig::new(
        Name::from_text(owner).unwrap(),
        Name::from_text(algorithm).unwrap(),
        unix_now(),
        300,
        original_id,
    )
    .unwrap()
    .with_mac(mac.to_vec())
    .with_error(error)
    .with_other_data(other.to_vec());
    tsig::append(&mut out, &record).unwrap();
    out
}

/// The owner, the algorithm and the Original ID of a TSIG record written by hand.
type Who<'a> = (&'a str, &'a str, u16);

/// The MAC, the error and Other Data of a TSIG record written by hand.
type Form<'a> = (&'a [u8], TsigError, &'a [u8]);

/// A reply that a test makes from a request.
type Make = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// What a fake answers to its `n`th request: each reply after its delay.
type Script = Box<dyn FnMut(usize, &[u8]) -> Vec<(Duration, Vec<u8>)> + Send>;

/// A fake primary and every request it got.
struct Fake {
    address: SocketAddr,
    got: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Fake {
    fn got(&self) -> Vec<Vec<u8>> {
        self.got.lock().unwrap().clone()
    }
}

async fn udp_fake(mut script: Script) -> Fake {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&got);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_536];
        let mut n = 0;
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let request = buffer[..len].to_vec();
            log.lock().unwrap().push(request.clone());
            for (delay, bytes) in script(n, &request) {
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = socket.send_to(&bytes, peer).await;
                });
            }
            n += 1;
        }
    });
    Fake { address, got }
}

async fn tcp_fake(mut script: Script) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&got);
    tokio::spawn(async move {
        let mut n = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            while let Ok(request) = next_frame(&mut stream).await {
                log.lock().unwrap().push(request.clone());
                for (delay, bytes) in script(n, &request) {
                    tokio::time::sleep(delay).await;
                    let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&bytes);
                    let _ = stream.write_all(&framed).await;
                }
                n += 1;
            }
        }
    });
    Fake { address, got }
}

/// A client whose wait for each send is `wait`.
fn client(wait: Duration) -> UpstreamClient {
    UpstreamClient::new().with_timeout(wait)
}

/// Forward `request` through `client` to `primaries` over `way`, with `local`, under a deadline of
/// `deadline` from now.
async fn forward_with(
    client: &UpstreamClient,
    primaries: &[SocketAddr],
    request: ForwardRequest,
    (way, deadline): (ForwardWay, Duration),
    local: &Listening<'_>,
) -> (Result<Forwarded, ForwardFailed>, bool) {
    forward_plain(
        client,
        primaries,
        request,
        (way, deadline),
        (local, &|| true),
    )
    .await
}

/// [`forward_with`], with `plain` as the gate of the channel of the zone.
async fn forward_plain(
    client: &UpstreamClient,
    primaries: &[SocketAddr],
    request: ForwardRequest,
    (way, deadline): (ForwardWay, Duration),
    (local, plain): (&Listening<'_>, &Plain<'_>),
) -> (Result<Forwarded, ForwardFailed>, bool) {
    NEXT_ID.with(|next| next.set(Some(ID)));
    let delivery = Delivery::new();
    let reservation = client.reserve_socket().unwrap();
    let until = Instant::now() + deadline;
    let leg = Leg {
        primaries,
        way,
        until,
        delivery: &delivery,
        local,
        plain,
    };
    let done = client
        .forward_update_at(reservation, request, &leg, unix_now)
        .await;
    (done, delivery.maybe_sent())
}

async fn forward(
    primaries: &[SocketAddr],
    request: ForwardRequest,
    way: ForwardWay,
) -> Result<Forwarded, ForwardFailed> {
    let client = client(Duration::from_secs(30));
    let local = |_: SocketAddr, _: ForwardWay| false;
    forward_with(
        &client,
        primaries,
        request,
        (way, Duration::from_secs(2)),
        &local,
    )
    .await
    .0
}

/// Every reply in `replies` at once, and then `last` after 100 ms.
fn each_then(replies: Vec<Vec<u8>>, last: Vec<u8>) -> Vec<(Duration, Vec<u8>)> {
    let mut out: Vec<_> = replies
        .into_iter()
        .map(|bytes| (Duration::ZERO, bytes))
        .collect();
    out.push((Duration::from_millis(100), last));
    out
}

/// A held update goes without the record of the client, with the ID of the forward, signed by the
/// key of the primaries: the fake judges it `Signed` by that key. Its code comes back whole:
/// NOERROR, REFUSED, and BADVERS with the upper bits of its OPT record. Break: sign with another
/// key, read the four bits of the header alone.
#[tokio::test]
async fn a_held_update_goes_signed_by_the_key_of_the_primaries() {
    for (code, wanted) in [(0u8, Rcode::NOERROR), (5, Rcode::REFUSED)] {
        let fake = udp_fake(Box::new(move |_, request| {
            vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, code))]
        }))
        .await;
        let done = forward(&[fake.address], held_request(), ForwardWay::Udp).await;
        assert_eq!(
            done,
            Ok(Forwarded::Held {
                primary: fake.address,
                rcode: wanted,
                truncated: false,
            })
        );
        let got = fake.got();
        assert_eq!(got.len(), 1);
        let signed = signer(&got[0], PRIMARY_KEY);
        let mut view = update(CLIENT_ID);
        view[..2].copy_from_slice(&ID.to_be_bytes());
        assert_eq!(signed.request(), view.as_slice());
    }
    let fake = udp_fake(Box::new(|_, request| {
        let mut out = reply(request, 0, true);
        out[11] = 1;
        out.extend_from_slice(&[0, 0, 0x29, 0x04, 0xd0, 0x01, 0, 0, 0, 0, 0]);
        signer(request, PRIMARY_KEY)
            .sign(&mut out, unix_now())
            .unwrap();
        vec![(Duration::ZERO, out)]
    }))
    .await;
    let done = forward(&[fake.address], held_request(), ForwardWay::Udp).await;
    assert!(
        matches!(done, Ok(Forwarded::Held { rcode, .. }) if rcode == Rcode::BADVERS),
        "{done:?}"
    );
}

/// A foreign update goes as it came but its ID, over UDP and over TCP, and the reply comes back as
/// the primary sent it. The client checks it with its own `TsigAsked` once its ID is back. Break: strip
/// the record of the client, relay the reply of another form.
#[tokio::test]
async fn a_foreign_update_goes_as_it_came() {
    for way in [ForwardWay::Udp, ForwardWay::Tcp] {
        let (wire, asked) = client_update();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&sent);
        let script: Script = Box::new(move |_, request| {
            let out = signed_reply(request, CLIENT_KEY, 0);
            kept.lock().unwrap().push(out.clone());
            vec![(Duration::ZERO, out)]
        });
        let fake = match way {
            ForwardWay::Udp => udp_fake(script).await,
            ForwardWay::Tcp => tcp_fake(script).await,
        };
        let done = forward(&[fake.address], foreign_request(&wire), way).await;
        let Ok(Forwarded::Foreign { reply, .. }) = done else {
            panic!("{way:?}: {done:?}");
        };
        let got = fake.got();
        assert_eq!(got.len(), 1, "{way:?}");
        assert_eq!(&got[0][..2], &ID.to_be_bytes());
        assert_eq!(&got[0][2..], &wire[2..], "{way:?}");
        assert_eq!(reply, sent.lock().unwrap()[0], "{way:?}");
        let mut relayed = reply;
        relayed[..2].copy_from_slice(&CLIENT_ID.to_be_bytes());
        asked.check_reply(&relayed, unix_now()).unwrap();
    }
}

/// A held reply that is unsigned, of a changed MAC, an unsigned BADKEY, or of another key, is
/// dropped on the same exchange, and the valid reply after it wins. The update went once, and the
/// counter of replies counts each fault and the valid one. A valid reply with TC comes back as TC,
/// with one datagram and no retry. Break: take the first reply that matches.
#[test]
fn a_held_reply_must_check_and_the_valid_one_wins() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(the_valid_reply_wins());
    });
    let rendered = handle.render();
    let count = |outcome: &str| {
        rendered
            .lines()
            .find(|line| {
                line.starts_with(&format!(
                    "{}{{outcome=\"{outcome}\"}}",
                    telemetry::TSIG_REPLIES
                ))
            })
            .and_then(|line| line.rsplit(' ').next())
            .and_then(|count| count.parse::<u64>().ok())
            .unwrap_or(0)
    };
    // One valid reply for each of the two exchanges, the second the reply with TC.
    assert_eq!(count("valid"), 2, "{rendered}");
    assert_eq!(count("unsigned"), 1, "{rendered}");
    assert_eq!(count("error"), 1, "{rendered}");
    assert_eq!(count("badsig"), 2, "{rendered}");
}

async fn the_valid_reply_wins() {
    let fake = udp_fake(Box::new(|_, request| {
        let unsigned = reply(request, 0, true);
        let mut changed = signed_reply(request, PRIMARY_KEY, 0);
        let at = changed.len() - 8;
        changed[at] ^= 1;
        let badkey = crafted(
            request,
            9,
            (PRIMARY_KEY, "hmac-sha256.", ID),
            (&[], TsigError::BADKEY, &[]),
        );
        let mut other_key = reply(request, 0, true);
        let mut by_other = update(ID);
        TsigAsked::sign(&mut by_other, key("other.key."), unix_now()).unwrap();
        signer(&by_other, "other.key.")
            .sign(&mut other_key, unix_now())
            .unwrap();
        each_then(
            vec![unsigned, changed, badkey, other_key],
            signed_reply(request, PRIMARY_KEY, 5),
        )
    }))
    .await;
    let done = forward(&[fake.address], held_request(), ForwardWay::Udp).await;
    assert!(
        matches!(done, Ok(Forwarded::Held { rcode, truncated: false, .. }) if rcode == Rcode::REFUSED),
        "{done:?}"
    );
    assert_eq!(fake.got().len(), 1);

    let truncating = udp_fake(Box::new(|_, request| {
        let mut out = reply(request, 0, true);
        out[2] |= 0x02;
        signer(request, PRIMARY_KEY)
            .sign(&mut out, unix_now())
            .unwrap();
        vec![(Duration::ZERO, out)]
    }))
    .await;
    let done = forward(&[truncating.address], held_request(), ForwardWay::Udp).await;
    assert!(
        matches!(
            done,
            Ok(Forwarded::Held {
                truncated: true,
                ..
            })
        ),
        "{done:?}"
    );
    assert_eq!(truncating.got().len(), 1);
}

/// Each form of a foreign reply that the signer of the client does not send is not the answer, and
/// the valid reply after it wins: another owner, another algorithm, another Original ID, no record,
/// a NOERROR with a MAC of 0, 1 and 9 octets, a BADKEY and a BADSIG with the DNS code NOERROR or with
/// a MAC, a BADTIME with NOERROR or with no Other Data, a BADTRUNC with no MAC, and a TSIG error of
/// another number. Break: drop each check of the form.
#[tokio::test]
async fn a_foreign_reply_of_another_form_is_not_the_answer() {
    let theirs = (CLIENT_KEY, "hmac-sha256.", CLIENT_ID);
    static MAC: [u8; 32] = [0xab; 32];
    static SIX: [u8; 6] = [0; 6];
    let (mac, six) = (&MAC, &SIX);
    let forms: Vec<(&str, u8, Who<'_>, Form<'_>)> = vec![
        (
            "another owner",
            0,
            ("other.key.", "hmac-sha256.", CLIENT_ID),
            (mac, TsigError::NOERROR, &[]),
        ),
        (
            "another algorithm",
            0,
            (CLIENT_KEY, "hmac-sha512.", CLIENT_ID),
            (mac, TsigError::NOERROR, &[]),
        ),
        (
            "another Original ID",
            0,
            (CLIENT_KEY, "hmac-sha256.", 0x3333),
            (mac, TsigError::NOERROR, &[]),
        ),
        (
            "a NOERROR with no MAC",
            0,
            theirs,
            (&[], TsigError::NOERROR, &[]),
        ),
        (
            "a NOERROR with 1 octet",
            0,
            theirs,
            (&mac[..1], TsigError::NOERROR, &[]),
        ),
        (
            "a NOERROR with 9 octets",
            0,
            theirs,
            (&mac[..9], TsigError::NOERROR, &[]),
        ),
        (
            "a NOERROR with Other Data",
            0,
            theirs,
            (mac, TsigError::NOERROR, six),
        ),
        (
            "a BADKEY with NOERROR",
            0,
            theirs,
            (&[], TsigError::BADKEY, &[]),
        ),
        (
            "a BADKEY with a MAC",
            9,
            theirs,
            (mac, TsigError::BADKEY, &[]),
        ),
        (
            "a BADSIG with NOERROR",
            0,
            theirs,
            (&[], TsigError::BADSIG, &[]),
        ),
        (
            "a BADSIG with a MAC",
            9,
            theirs,
            (mac, TsigError::BADSIG, &[]),
        ),
        (
            "a BADTIME with NOERROR",
            0,
            theirs,
            (mac, TsigError::BADTIME, six),
        ),
        (
            "a BADTIME with no Other Data",
            9,
            theirs,
            (mac, TsigError::BADTIME, &[]),
        ),
        (
            "a BADTRUNC with no MAC",
            9,
            theirs,
            (&[], TsigError::BADTRUNC, &[]),
        ),
        ("another error", 9, theirs, (mac, TsigError::new(20), &[])),
    ];
    for (case, rcode, signer, form) in forms {
        let (wire, _) = client_update();
        let fake = udp_fake(Box::new(move |_, request| {
            let bad = crafted(request, rcode, signer, form);
            each_then(vec![bad], signed_reply(request, CLIENT_KEY, 5))
        }))
        .await;
        let done = forward(&[fake.address], foreign_request(&wire), ForwardWay::Udp).await;
        let Ok(Forwarded::Foreign { reply, .. }) = done else {
            panic!("{case}: {done:?}");
        };
        assert_eq!(reply[3] & 0x0f, 5, "{case}: the valid reply won");
    }
    let (wire, _) = client_update();
    let fake = udp_fake(Box::new(move |_, request| {
        each_then(
            vec![reply(request, 0, true)],
            signed_reply(request, CLIENT_KEY, 0),
        )
    }))
    .await;
    let done = forward(&[fake.address], foreign_request(&wire), ForwardWay::Udp).await;
    assert!(
        matches!(done, Ok(Forwarded::Foreign { .. })),
        "no record: {done:?}"
    );
}

/// Each allowed form of a foreign reply is the answer, relayed octet for octet: a BADKEY and a BADSIG
/// with MAC Size 0 and NOTAUTH, a BADTRUNC signed with NOTAUTH, a BADTIME signed with NOTAUTH and
/// Other Data of 6 octets, a NOERROR with a MAC of 10 octets under an algorithm that this build
/// does not know, and a NOERROR whose Original ID is the ID of the forward, as BIND 9 signs it.
/// Break: refuse each form alone, take the Original ID of the request alone.
#[tokio::test]
async fn each_allowed_form_of_a_foreign_reply_is_relayed() {
    static MAC: [u8; 32] = [0xab; 32];
    let mac = &MAC;
    let forms: Vec<(&str, u8, &str, Form<'_>)> = vec![
        ("BADKEY", 9, "hmac-sha256.", (&[], TsigError::BADKEY, &[])),
        ("BADSIG", 9, "hmac-sha256.", (&[], TsigError::BADSIG, &[])),
        (
            "BADTRUNC",
            9,
            "hmac-sha256.",
            (mac, TsigError::BADTRUNC, &[]),
        ),
        (
            "BADTIME",
            9,
            "hmac-sha256.",
            (mac, TsigError::BADTIME, &[0; 6]),
        ),
        (
            "unknown",
            0,
            "hmac-unknown.",
            (&mac[..10], TsigError::NOERROR, &[]),
        ),
        (
            "the forward ID",
            0,
            "hmac-sha256.",
            (mac, TsigError::NOERROR, &[]),
        ),
    ];
    for (case, rcode, algorithm, form) in forms {
        // BIND 9 signs its reply with the ID of the header that it got, the ID of the forward.
        let original = match case {
            "the forward ID" => ID,
            _ => CLIENT_ID,
        };
        let mut wire = update(CLIENT_ID);
        let record = Tsig::new(
            Name::from_text(CLIENT_KEY).unwrap(),
            Name::from_text(algorithm).unwrap(),
            unix_now(),
            300,
            CLIENT_ID,
        )
        .unwrap()
        .with_mac(mac.to_vec());
        tsig::append(&mut wire, &record).unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&sent);
        let fake = udp_fake(Box::new(move |_, request| {
            let out = crafted(request, rcode, (CLIENT_KEY, algorithm, original), form);
            kept.lock().unwrap().push(out.clone());
            vec![(Duration::ZERO, out)]
        }))
        .await;
        let done = forward(&[fake.address], foreign_request(&wire), ForwardWay::Udp).await;
        let Ok(Forwarded::Foreign { reply, .. }) = done else {
            panic!("{case}: {done:?}");
        };
        assert_eq!(reply, sent.lock().unwrap()[0], "{case}");
    }
}
