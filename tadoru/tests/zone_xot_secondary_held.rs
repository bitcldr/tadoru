//! The secondary side of zone transfers over TLS and QUIC through the built binary, with a relay
//! between the two nodes that can hold a transfer. A revision of the pins ends a transfer that
//! runs, and nothing of it loads. A replace of the client identity acts at the next connection,
//! while the transfer that runs ends with the key it started with. An update of the primary comes
//! by NOTIFY and IXFR over TLS. A trust store with no root refuses a primary with no pin. A stop in
//! a transfer over QUIC sends nothing once the refresh task stopped. A restore with the passphrase
//! puts the pin of the archive back, and one without it leaves the identity of the node. The
//! octets of two nodes through relays show no name of a zone in clear.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

#[path = "common/xot.rs"]
mod xot;

#[path = "common/xot_secondary.rs"]
mod xot_secondary;

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{KeyPin, Rcode};
use xot::{ONE, Primary, lines_with, over_tcp};
#[cfg(debug_assertions)]
use xot_secondary::appears;
use xot_secondary::{
    Secondary, TcpRelay, Trap, UdpRelay, command_at, request_at, secondary, shows, wire,
};

/// How long a zone of S may take to load.
const LOAD: Duration = Duration::from_secs(45);

/// What the relay of TLS lets through before it holds a transfer: the handshake, and the first
/// messages of a transfer of [`xot::BIG`] records.
const HOLD_TLS: usize = 24 * 1024;

/// The datagrams of the primary that the relay of QUIC lets through before it holds a transfer.
#[cfg(debug_assertions)]
const HOLD_QUIC: usize = 40;

/// The words of a try that a revision ended.
const ENDED: &str = "a revision changed how the zone asks its primaries, so nothing more went out";

/// The rules of P that take each client over TLS or QUIC from loopback, and ask each client for a
/// certificate, since a rule names one.
fn anyone_encrypted() -> String {
    format!(
        "[[transfer.allow]]\nclient_certificate = [\"{}\"]\n\n\
         [[transfer.allow]]\nfrom = [\"127.0.0.0/8\"]\nencrypted = true\n",
        KeyPin::new([9; 32])
    )
}

/// The rules of P that notify `secondary`, take updates of A records from loopback, and then
/// `transfer`.
fn notifying(secondary: SocketAddr, transfer: &str) -> String {
    format!(
        "notify = [\"{secondary}\"]\n\n[[update.allow]]\nfrom = [\"127.0.0.1\"]\n\
         names = [\"*.lab.test\"]\ntypes = [\"A\"]\n\n{transfer}"
    )
}

/// The lines of a zone of S that pins the key of P and shows the client identity, with `more`.
fn pins_of(primary: &Primary, more: &str) -> String {
    format!(
        "primary_pins = [\"{}\"]\nprimary_client_certificate = true\n{more}",
        primary.leaf_pin
    )
}

/// An update of `lab.test` that adds `<label>.lab.test. A 192.0.2.7`, which moves its serial.
fn update(id: u16, label: u8) -> Vec<u8> {
    let [high, low] = id.to_be_bytes();
    let mut update = vec![high, low, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    update.extend_from_slice(b"\x03lab\x04test\x00\x00\x06\x00\x01");
    update.extend_from_slice(&[1, label]);
    update.extend_from_slice(b"\x03lab\x04test\x00");
    update.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
    update
}

/// Send the update `update` to P, which must take it.
fn updated(primary: &Primary, update: &[u8]) {
    assert_eq!(
        over_tcp(primary, ONE, update).rcode(),
        Rcode::NOERROR,
        "{}",
        primary.log()
    );
}

/// The lines of the log of P that sent a transfer to the client of `pin`.
fn sent_to(primary: &Primary, pin: &str) -> usize {
    lines_with(
        &primary.log(),
        &["sent a zone transfer", &format!("client_key={pin}")],
    )
    .len()
}

/// The lines of the log of S that loaded a copy of `lab.test`.
fn loaded(s: &Secondary) -> usize {
    lines_with(&s.log(), &["loaded a copy of a zone", "lab.test"]).len()
}

/// The pin of the client identity of S, from a `POST` of `body` that must make one.
fn made(s: &Secondary, body: &str) -> String {
    let (status, answer) = s.request("POST", "/api/node/transfer-identity", body);
    assert!(matches!(status, 200 | 201), "{status}: {answer}");
    let made: serde_json::Value = serde_json::from_str(&answer).expect("JSON");
    made["public_key_sha256"]
        .as_str()
        .expect("a pin")
        .to_owned()
}

/// An update of P comes to S by NOTIFY, and S takes it by IXFR over TLS: the serial moves to 101
/// with no wait for a refresh, and the last try of the zone names an IXFR. Break: the task takes no
/// NOTIFY of an encrypted zone (the copy stays at 100 for its refresh of an hour).
#[test]
fn an_update_of_the_primary_comes_by_notify_and_ixfr_over_tls() {
    let mut s = Secondary::new();
    let p = Primary::start_wide(&notifying(s.listen, &anyone_encrypted()));
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[format!("tls://127.0.0.1:{}", p.tls.port())],
            &pins_of(&p, "min_refresh = 3600\nmax_refresh = 7200\n"),
        ),
    );
    s.start(&[]);
    s.eventually("the copy", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100)
    });
    updated(&p, &update(0x5101, b'a'));
    s.eventually("the copy of the update", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(101)
    });
    // The copy serves before its try ends, and the end of the try writes `last_try`.
    s.eventually("the try of the update", LOAD, |s| {
        s.zone_read("lab-test")["secondary"]["last_try"]["transfer"] == "ixfr"
    });
    s.stop();
}

/// A trust store with no root refuses a zone whose primary has no pin: the edit that adds it is
/// refused, and nothing goes to P. Control: the same zone with the pin of P goes in. Break: the
/// preflight of the trust store skips the primaries of a secondary (the first edit goes in).
#[test]
fn an_empty_trust_store_refuses_a_primary_with_no_pin() {
    let p = Primary::start(&anyone_encrypted());
    let mut s = Secondary::new();
    let (empty, none) = (
        s.dir.path().join("empty.pem"),
        s.dir.path().join("no-roots"),
    );
    std::fs::write(&empty, b"").expect("an empty trust store");
    std::fs::create_dir_all(&none).expect("an empty directory of roots");
    s.start(&[
        ("SSL_CERT_FILE", empty.as_path()),
        ("SSL_CERT_DIR", none.as_path()),
    ]);
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[format!("tls://ns1.lab.test:{} (127.0.0.1)", p.tls.port())],
            "",
        ),
    );
    s.eventually("the refusal of the edit", LOAD, |s| {
        s.log().contains("an edit was refused")
    });
    assert_eq!(s.serial(&wire("lab.test")), None);
    assert!(
        lines_with(&p.log(), &["sent a zone transfer"]).is_empty(),
        "{}",
        p.log()
    );
    // The control: the same zone with the pin of P goes in over the same trust store.
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[format!("tls://ns1.lab.test:{} (127.0.0.1)", p.tls.port())],
            &format!("primary_pins = [\"{}\"]\n", p.leaf_pin),
        ),
    );
    s.eventually("the edit with a pin", LOAD, |s| {
        s.log().contains("applied=1")
    });
    s.stop();
}

/// A revision of the pins ends the transfer that runs. The relay holds an AXFR of P in the middle,
/// a `PATCH` of `primary_pins` makes a revision, and the relay lets the rest go. The try ends with
/// the words of a revision and loads nothing. The try of the revision loads the copy, so S loads it
/// once. Break: the gate of a link ignores the channel of the zone (the held transfer loads, and
/// the copy loads twice).
#[test]
fn a_revision_of_the_pins_ends_the_transfer_that_runs() {
    let p = Primary::start_big(&anyone_encrypted());
    let relay = TcpRelay::start(p.tls, Some(HOLD_TLS));
    let mut s = Secondary::new();
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[format!("tls://127.0.0.1:{}", relay.port)],
            &pins_of(&p, ""),
        ),
    );
    s.start(&[]);
    relay.held();
    let (status, body) = s.request(
        "PATCH",
        "/api/zones/lab-test",
        &format!(
            "{{\"primary_pins\": [\"{}\", \"{}\"]}}",
            p.leaf_pin,
            KeyPin::new([5; 32])
        ),
    );
    assert_eq!(status, 200, "{body}");
    relay.release();
    s.eventually("the end of the held try", LOAD, |s| s.log().contains(ENDED));
    s.eventually("the copy", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100)
    });
    // The copy serves before its try ends, and the end of the try writes the line.
    s.eventually("the line of the copy", LOAD, |s| loaded(s) >= 1);
    assert_eq!(loaded(&s), 1, "{}", s.log());
    assert!(relay.connections() >= 2);
    s.stop();
}

/// A replace acts at the next connection, as the steps of the manual say. The relay holds the first
/// AXFR. A replace meanwhile makes the pin B, and the held transfer loads with the key A that it
/// started with. An update of P then comes by NOTIFY, and P refuses the try of the new key, since
/// its rule pins A alone. Once the rule of P holds B too, the next update loads with B. Break: a
/// replace that keeps the key in the clients (P refuses nothing, and the last copy goes to A).
#[test]
fn a_replace_acts_at_the_next_connection() {
    let mut s = Secondary::new();
    s.start(&[]);
    let old = made(&s, "{}");
    s.stop();
    let p = Primary::start_big(&notifying(
        s.listen,
        &format!("[[transfer.allow]]\nclient_certificate = [\"{old}\"]\n"),
    ));
    let relay = TcpRelay::start(p.tls, Some(HOLD_TLS));
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[format!("tls://127.0.0.1:{}", relay.port)],
            &pins_of(&p, "min_refresh = 3600\nmax_refresh = 7200\n"),
        ),
    );
    s.start(&[]);
    relay.held();
    let new = made(&s, "{\"replace\": true}");
    assert_ne!(new, old);
    relay.release();
    s.eventually("the held copy", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100)
    });
    p.eventually("P sent the copy to the old key", |_| sent_to(&p, &old) == 1);
    updated(&p, &update(0x5201, b'a'));
    s.eventually("the refusal of the new key", LOAD, |s| {
        s.last_try("lab-test")
            .is_some_and(|detail| detail.contains("REFUSED"))
    });
    assert_eq!(s.serial(&wire("lab.test")), Some(100));
    assert_eq!(sent_to(&p, &new), 0, "{}", p.log());
    let (status, body) = request_at(
        p.dir.path(),
        "PATCH",
        "/api/zones/lab-test",
        &format!("{{\"transfer.allow\": [{{\"client_certificate\": [\"{old}\", \"{new}\"]}}]}}"),
    );
    assert_eq!(status, 200, "{body}");
    updated(&p, &update(0x5202, b'b'));
    s.eventually("the copy with the new key", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(102)
    });
    p.eventually("P sent the copy to the new key", |_| sent_to(&p, &new) >= 1);
    s.stop();
}

/// A stop in a transfer over QUIC sends nothing once the refresh task stopped. In each of two runs
/// the relay holds a big AXFR, keeping back the datagrams of P, and S gets a signal. Run 1 holds
/// the stop before the refresh stops: once S went quiet, a datagram of P that the relay kept back
/// gets an answer from S within 2 seconds, so the transfer and its socket still live. Run 2 holds
/// the stop right after the refresh stopped: the same datagram of its own run gets no answer within
/// 2 seconds. Both runs end well. Break: the hold after the refresh comes before its stop (run 2
/// gets an answer).
#[cfg(debug_assertions)]
#[test]
fn a_stop_in_a_transfer_sends_nothing_after_the_refresh_stops() {
    let p = Primary::start_big(&anyone_encrypted());
    let mut s = Secondary::new();
    for (run, variable) in [
        (1, "TADORU_TEST_HOLD_IN_STOP"),
        (2, "TADORU_TEST_HOLD_AFTER_REFRESH"),
    ] {
        let relay = UdpRelay::start(p.quic, HOLD_QUIC);
        s.zone(
            "lab-test",
            &secondary(
                "lab.test",
                &[format!("quic://127.0.0.1:{}", relay.port)],
                &pins_of(&p, ""),
            ),
        );
        let hold = s.dir.path().join(format!("hold-{run}"));
        s.start(&[(variable, hold.as_path())]);
        relay.held();
        s.signal();
        appears(&hold, "the hold of the stop");
        relay.quiet(Duration::from_millis(300));
        let before = relay.client_datagrams();
        relay.send_kept();
        std::thread::sleep(Duration::from_secs(2));
        let answered = relay.client_datagrams() > before;
        std::fs::remove_file(&hold).expect("the hold goes");
        let status = s.ended();
        assert!(status.success(), "run {run}: {status}:\n{}", s.log());
        match run {
            1 => assert!(answered, "run 1: S did not answer while its refresh ran"),
            _ => assert!(!answered, "run 2: S answered after its refresh stopped"),
        }
    }
}

/// The TLS form of the stop in a transfer: in each of two runs the relay holds a big AXFR, and S
/// gets a signal. Once S went quiet, the relay lets the rest of the transfer go. Run 1 holds the
/// stop before the refresh stops, and S sends octets again, as its try goes on to its end. Run 2
/// holds the stop right after the refresh stopped, and S sends no octet within 2 seconds. Both
/// runs end well. Break: the hold after the refresh comes before its stop (run 2 sends).
#[cfg(debug_assertions)]
#[test]
fn a_stop_in_a_tls_transfer_sends_no_octet_after_the_refresh_stops() {
    let p = Primary::start_big(&anyone_encrypted());
    for (run, variable) in [
        (1, "TADORU_TEST_HOLD_IN_STOP"),
        (2, "TADORU_TEST_HOLD_AFTER_REFRESH"),
    ] {
        // A node of its own in each run, since run 1 loads the copy once the relay lets it go.
        let mut s = Secondary::new();
        let relay = TcpRelay::start(p.tls, Some(HOLD_TLS));
        s.zone(
            "lab-test",
            &secondary(
                "lab.test",
                &[format!("tls://127.0.0.1:{}", relay.port)],
                &pins_of(&p, ""),
            ),
        );
        let hold = s.dir.path().join(format!("hold-tls-{run}"));
        s.start(&[(variable, hold.as_path())]);
        relay.held();
        s.signal();
        appears(&hold, "the hold of the stop");
        relay.quiet(Duration::from_millis(300));
        let before = relay.sent().len();
        relay.release();
        std::thread::sleep(Duration::from_secs(2));
        let sent = relay.sent().len() > before;
        std::fs::remove_file(&hold).expect("the hold goes");
        let status = s.ended();
        assert!(status.success(), "run {run}: {status}:\n{}", s.log());
        match run {
            1 => assert!(sent, "run 1: S sent nothing while its refresh ran"),
            _ => assert!(!sent, "run 2: S sent octets after its refresh stopped"),
        }
    }
}

/// A restore keeps or leaves the pin. An archive with the passphrase holds the identity of S with
/// its pin A, sealed. After a replace to B, a restore of it with the passphrase puts A back. After
/// a replace to C, a restore of the same archive without the passphrase leaves the identity of the
/// node, so C stays.
#[test]
fn a_restore_keeps_or_leaves_the_pin() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut s = Secondary::new();
    s.start(&[]);
    let first = made(&s, "{}");
    let passphrase = s.dir.path().join("passphrase");
    std::fs::write(&passphrase, "a passphrase of this test\n").expect("the passphrase");
    std::fs::set_permissions(&passphrase, std::fs::Permissions::from_mode(0o600))
        .expect("its mode");
    let sealed = s.dir.path().join("sealed.tar.gz");
    let path = |path: &std::path::Path| path.to_str().expect("a path").to_owned();
    let (ok, said) = command_at(
        s.dir.path(),
        &[
            "backup",
            "--output",
            &path(&sealed),
            "--passphrase-file",
            &path(&passphrase),
        ],
    );
    assert!(ok, "{said}");
    let second = made(&s, "{\"replace\": true}");
    assert_ne!(second, first);
    s.stop();
    let (ok, said) = command_at(
        s.dir.path(),
        &[
            "restore",
            &path(&sealed),
            "--passphrase-file",
            &path(&passphrase),
            "--yes",
        ],
    );
    assert!(ok, "{said}");
    s.start(&[]);
    assert_eq!(s.pin(), first, "the restore with the passphrase");
    let third = made(&s, "{\"replace\": true}");
    assert_ne!(third, first);
    s.stop();
    let (ok, said) = command_at(s.dir.path(), &["restore", &path(&sealed), "--yes"]);
    assert!(ok, "{said}");
    s.start(&[]);
    assert_eq!(s.pin(), third, "the restore without the passphrase");
    s.stop();
}

/// The octets of two nodes through relays show no name of a zone in clear. S takes `lab.test` over
/// TLS and `lab2.test` over QUIC from P, each through a relay that keeps what S sends, with a trap
/// of the other protocol on the port of each relay. Both copies load. The relay of TLS saw a TLS
/// ClientHello first, the relay of QUIC a QUIC packet of version 1 first, no octet of S shows
/// either name, and neither trap was reached. Break: a check of the serial over plain DNS before
/// the transfer (the trap of UDP is reached, and a name shows).
#[test]
fn two_nodes_through_relays_show_no_name_in_clear() {
    let p = {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
        witness::a_zone_in(dir.path(), "lab-test", "lab.test", &anyone_encrypted(), 100);
        witness::a_zone_in(
            dir.path(),
            "lab2-test",
            "lab2.test",
            &anyone_encrypted(),
            200,
        );
        Primary::start_in(dir)
    };
    let (tls, quic) = (
        TcpRelay::start(p.tls, None),
        UdpRelay::start(p.quic, usize::MAX),
    );
    let traps = [Trap::udp(tls.port), Trap::tcp(quic.port)];
    let mut s = Secondary::new();
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[format!("tls://127.0.0.1:{}", tls.port)],
            &pins_of(&p, ""),
        ),
    );
    s.zone(
        "lab2-test",
        &secondary(
            "lab2.test",
            &[format!("quic://127.0.0.1:{}", quic.port)],
            &pins_of(&p, ""),
        ),
    );
    s.start(&[]);
    s.eventually("both copies", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100) && s.serial(&wire("lab2.test")) == Some(200)
    });
    let sent = tls.sent();
    assert_eq!(&sent[..2], &[0x16, 0x03], "no ClientHello first");
    let datagrams = quic.datagrams();
    // The first datagram is a QUIC packet with a long header, of version 1. The fixed bit of later
    // ones can be greased (RFC 9287), so only the first is read.
    let first = datagrams.first().expect("a datagram of S");
    assert!(
        first[0] & 0x80 != 0 && first[1..5] == [0, 0, 0, 1],
        "the first datagram is no QUIC packet of version 1"
    );
    for name in ["lab.test", "lab2.test"] {
        assert!(!shows(&sent, name), "{name} in clear over TCP");
        assert!(
            !datagrams.iter().any(|datagram| shows(datagram, name)),
            "{name} in clear over UDP"
        );
    }
    assert!(
        traps.iter().all(|trap| !trap.sprung()),
        "a trap was reached"
    );
    s.stop();
}
