//! Zone transfers over DNS over TLS and DNS over QUIC through the built binary, the primary side of
//! RFC 9103. Each server here listens on plain TCP, on DoT and on DoQ, with a certificate of a test
//! authority for `ns1.lab.test`. Each transfer is read back through `dns_proto::transfer::Reader`,
//! padded, as a secondary of this server reads one. Each allowed request has its refusal beside it:
//! plain TCP and UDP beside TLS and QUIC, TLS 1.2 and no ALPN beside TLS 1.3 and `dot`, another
//! certificate beside the pinned one, and a revision that takes the rule away again.
//!
//! A transfer spends a start of its client, 6 a minute for an address and 12 for its `/24`, so the
//! tests spread their clients over addresses of the loopback network.
//!
//! The server, its clients and the helpers that read a transfer back are in `common/xot.rs`.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::process::{Command, Stdio};
use std::time::Instant;

use dns_proto::transfer::{Mode, TransferError, Transferred};
use dns_proto::{Message, Rcode, RecordType, Serial};

mod common;
mod witness;

#[path = "common/xot.rs"]
mod xot;

use xot::{
    BIG, Doq, ELSEWHERE, ENCRYPTED_ONLY, FOUR, HOST, Identity, NEEDS_DOT, NEEDS_TLS_13, ONE,
    Primary, THREE, TWO, WAIT, gauge, ids_are_zero, ixfr, lines_with, one_difference, over_tcp,
    over_udp, padded, parsed, query, read_back, refusal, refused, sent_lines, sent_over, the_zone,
    whole,
};

/// The variable that makes a missing `dig`, or a `dig` without TLS, fail the test of `dig`.
const REQUIRE_DIG: &str = "TADORU_REQUIRE_DIG";

/// A rule of `encrypted = true` for 127.0.0.1 sends the zone over DoT and over DoQ, padded, and
/// never over plain TCP or UDP. DoT, on TLS 1.3 with `dot`, reads the whole zone, each message
/// with an OPT record and on a block of 468, and its connection answers an SOA query after it. DoQ
/// reads it whole too, each message with ID 0, to the FIN. Plain TCP from the same address gets
/// REFUSED with code 18 and the text of a zone that transfers over TLS or QUIC alone, an IXFR over
/// UDP gets REFUSED with code 18, and the SOA over UDP answers. The log names each transport, and
/// the metrics count one sent transfer over TLS and one over QUIC, and none over TCP.
///
/// Breaks: DoT or DoQ calls `handle`; plain TCP counts as encrypted; the text of a plain channel
/// goes; no padding over TLS and QUIC; a message of DoQ with another ID than 0.
#[test]
fn an_encrypted_rule_sends_the_zone_over_dot_and_doq_and_never_over_plain_tcp_or_udp() {
    let primary =
        Primary::start("\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n");
    let client = primary.client(&rustls::version::TLS13, Some(b"dot"), None);
    let mut dot = primary.dot(ONE, &client);
    let (over_tls, tls_messages) = dot.transfer(&query(0x7101, RecordType::AXFR), Mode::Axfr);
    let after = dot.ask(&query(0x7102, RecordType::SOA));

    let doq = primary.doq(ONE, None);
    let quic_messages = primary.ask_doq(&doq, &query(0, RecordType::AXFR));
    let over_quic = read_back(0, Mode::Axfr, &quic_messages);

    let plain = over_tcp(&primary, ONE, &query(0x7103, RecordType::AXFR));
    let datagram = over_udp(&primary, ONE, &ixfr(0x7104, 99));
    let soa = over_udp(&primary, ONE, &query(0x7105, RecordType::SOA));
    primary.eventually(
        "a line and a count of the transfers over TLS and QUIC",
        |deadline| {
            let (log, page) = (primary.log(), primary.metrics_page(deadline));
            ["tls", "quic"].iter().all(|transport| {
                sent_lines(&log, transport) > 0 && sent_over(&page, transport) > 0.0
            })
        },
    );
    let page = primary.metrics_page(Instant::now() + WAIT);
    let log = primary.log();

    the_zone(&over_tls);
    padded(&tls_messages);
    assert_eq!(after.rcode(), Rcode::NOERROR, "{log}");
    the_zone(&over_quic);
    padded(&quic_messages);
    ids_are_zero(&quic_messages);
    assert_eq!(refusal(&plain), refused(ENCRYPTED_ONLY), "{log}");
    let (code, errors, records) = refusal(&datagram);
    assert_eq!(
        (
            code,
            errors.iter().map(|(code, _)| *code).collect::<Vec<_>>(),
            records
        ),
        (Rcode::REFUSED, vec![18], 0)
    );
    assert_eq!(soa.rcode(), Rcode::NOERROR);
    assert_eq!(soa.answers.len(), 1);
    for transport in ["tls", "quic"] {
        assert_eq!(sent_lines(&log, transport), 1, "{transport}:\n{log}");
        assert_eq!(sent_over(&page, transport), 1.0, "{page}");
    }
    assert_eq!(sent_over(&page, "tcp"), 0.0, "{page}");
}

/// The gate of the transport refuses a transfer over TLS 1.2 and one with no ALPN, each with its
/// own text, before the rules, and each connection answers an SOA query after it. A client of
/// TLS 1.3 and `dot` from 127.0.0.2, which no rule names, gets REFUSED with code 18 and no text.
///
/// Breaks: the check of TLS 1.3 or of the ALPN goes.
#[test]
fn the_gate_of_tls_refuses_tls_12_no_alpn_and_strangers_and_keeps_their_answers() {
    let primary =
        Primary::start("\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n");
    let cases = [
        (
            &rustls::version::TLS12,
            Some(&b"dot"[..]),
            ONE,
            refused(NEEDS_TLS_13),
        ),
        (&rustls::version::TLS13, None, ONE, refused(NEEDS_DOT)),
        (&rustls::version::TLS13, Some(&b"dot"[..]), TWO, refused("")),
    ];
    for (version, alpn, source, expected) in cases {
        let mut dot = primary.dot(source, &primary.client(version, alpn, None));
        let got = dot.ask(&query(0x7201, RecordType::AXFR));
        let after = dot.ask(&query(0x7202, RecordType::SOA));
        assert_eq!(
            refusal(&got),
            expected,
            "{source} {alpn:?}\n{}",
            primary.log()
        );
        assert_eq!(after.rcode(), Rcode::NOERROR);
    }
}

/// A rule of `client_certificate` sends the zone to the holder of the pinned key alone. The start
/// logs that the configurations ask for client certificates. Certificate A transfers over DoT and
/// over DoQ, and the log names its pin as `client_key`. Over TLS 1.2 the same certificate gets the
/// text of TLS 1.3, although its session holds the pin. Certificate B and no certificate get
/// REFUSED with code 18 and no text on both, and so does plain TCP.
///
/// Breaks: the offer stays off; a rule ignores its pins; DoT or DoQ reads no client key; the check
/// of TLS 1.3 is skipped where a key is there.
#[test]
fn a_pinned_rule_sends_the_zone_to_the_holder_of_the_key_alone() {
    let a = Identity::new("a.client.test");
    let b = Identity::new("b.client.test");
    let primary = Primary::start(&format!(
        "\n[[transfer.allow]]\nclient_certificate = [\"{}\"]\n",
        a.pin
    ));
    primary.wait_for_line("the configurations of DoT and DoQ now ask for client certificates");
    let axfr = query(0x7301, RecordType::AXFR);

    let with_a = primary.client(&rustls::version::TLS13, Some(b"dot"), Some(&a));
    let (over_tls, _) = primary.dot(ONE, &with_a).transfer(&axfr, Mode::Axfr);
    let doq = primary.doq(ONE, Some(&a));
    let over_quic = read_back(
        0,
        Mode::Axfr,
        &primary.ask_doq(&doq, &query(0, RecordType::AXFR)),
    );
    let old = primary.client(&rustls::version::TLS12, Some(b"dot"), Some(&a));
    let on_tls_12 = primary.dot(ONE, &old).ask(&axfr);
    let plain = over_tcp(&primary, ONE, &axfr);

    let mut others = Vec::new();
    for (identity, source) in [(Some(&b), THREE), (None, FOUR)] {
        let client = primary.client(&rustls::version::TLS13, Some(b"dot"), identity);
        others.push(primary.dot(source, &client).ask(&axfr));
        let doq = primary.doq(source, identity);
        let messages = primary.ask_doq(&doq, &query(0, RecordType::AXFR));
        assert_eq!(messages.len(), 1);
        others.push(parsed(&messages[0]));
    }
    let keyed_lines = || {
        lines_with(
            &primary.log(),
            &["sent a zone transfer", &format!("client_key={}", a.pin)],
        )
        .len()
    };
    primary.eventually("two lines of transfers that name the pin of A", |_| {
        keyed_lines() >= 2
    });
    let log = primary.log();

    the_zone(&over_tls);
    the_zone(&over_quic);
    assert_eq!(keyed_lines(), 2, "{log}");
    assert_eq!(refusal(&on_tls_12), refused(NEEDS_TLS_13), "{log}");
    assert_eq!(refusal(&plain), refused(""), "{log}");
    for answer in &others {
        assert_eq!(refusal(answer), refused(""), "{log}");
    }
}

/// A revision opens and closes zone transfers over TLS and QUIC on connections that stay open. The
/// zone names no rule, so the rules of `[zones]` in `server.toml` cover it, and the running server
/// takes that file over its socket. The zone holds [`BIG`] TXT records, so a transfer takes several
/// messages.
///
/// 1. The server starts with no rule, and does not ask for client certificates.
/// 2. C0 (DoT) and Q0 (DoQ) from 127.0.0.1 with certificate A, and C2 and Q2 from 127.0.0.2 with
///    none, each get REFUSED. The server did not ask, so C0 and Q0 hold no pin.
/// 3. A revision adds a rule of the pin of A, and one of 127.0.0.2 with `encrypted = true`.
/// 4. C2 and Q2, still open, get the whole zone: the grant reaches an open connection. C0 and Q0
///    stay REFUSED, because their sessions hold no pin.
/// 5. C1 and Q1, new connections from 127.0.1.3 with certificate A, get the whole zone. Then Q1
///    starts one more transfer, H, and reads its first message alone: a stream of Q1 gives the
///    server 16 KiB of credit, so the rest of H waits, and the gauge counts it in flight.
/// 6. A revision takes both rules away again, the pin of A among them.
/// 7. A fresh request on Q1 gets REFUSED. H then reads to its FIN as the whole zone: a revision
///    acts on the next request, and a transfer that runs ends as it started. C1, C2 and Q2, still
///    open, get REFUSED.
///
/// Breaks: a connection keeps the rules of its handshake, which fails steps 4 and 7; a connection
/// keeps its first refusal, which fails step 4; the offer stays off, which fails step 5; a
/// revision ends the transfers that run, which fails H in step 7.
#[test]
fn a_revision_opens_and_closes_xot_on_connections_that_stay_open() {
    let a = Identity::new("a.client.test");
    let primary = Primary::start_big("");
    let started = primary.revision();
    let running =
        std::fs::read_to_string(primary.dir.path().join("config/server.toml")).unwrap_or_default();
    let axfr = |id| query(id, RecordType::AXFR);
    let refused_axfr = |answer: &Message<'_>| refusal(answer) == refused("");
    let big = |transferred: &Result<Transferred, TransferError>| whole(transferred, 2 + BIG);

    let with_a = primary.client(&rustls::version::TLS13, Some(b"dot"), Some(&a));
    let bare = primary.client(&rustls::version::TLS13, Some(b"dot"), None);
    let mut c0 = primary.dot(ONE, &with_a);
    let q0 = primary.doq(ONE, Some(&a));
    let mut c2 = primary.dot(TWO, &bare);
    let q2 = primary.doq(TWO, None);
    let doq_one = |doq: &Doq| {
        let messages = primary.ask_doq(doq, &axfr(0));
        assert_eq!(messages.len(), 1, "more than one message");
        parsed(&messages[0])
    };
    assert!(refused_axfr(&c0.ask(&axfr(0x7401))), "step 2, C0");
    assert!(refused_axfr(&doq_one(&q0)), "step 2, Q0");
    assert!(refused_axfr(&c2.ask(&axfr(0x7402))), "step 2, C2");
    assert!(refused_axfr(&doq_one(&q2)), "step 2, Q2");
    assert!(!primary.log().contains("now ask for client certificates"));

    let opened = primary.apply_server(&format!(
        "{running}\n[[zones.transfer.allow]]\nclient_certificate = [\"{}\"]\n\n\
         [[zones.transfer.allow]]\nfrom = [\"127.0.0.2\"]\nencrypted = true\n",
        a.pin
    ));
    assert!(opened > started, "revision {opened} after {started}");
    primary.wait_for_line("the configurations of DoT and DoQ now ask for client certificates");

    let (on_c2, _) = c2.transfer(&axfr(0x7403), Mode::Axfr);
    big(&on_c2);
    big(&read_back(0, Mode::Axfr, &primary.ask_doq(&q2, &axfr(0))));
    assert!(refused_axfr(&c0.ask(&axfr(0x7404))), "step 4, C0");
    assert!(refused_axfr(&doq_one(&q0)), "step 4, Q0");

    let mut c1 = primary.dot(ELSEWHERE, &with_a);
    let q1 = primary.doq_with(ELSEWHERE, Some(&a), Some(16 * 1024));
    let (on_c1, _) = c1.transfer(&axfr(0x7405), Mode::Axfr);
    big(&on_c1);
    big(&read_back(0, Mode::Axfr, &primary.ask_doq(&q1, &axfr(0))));
    let held = primary.hold_doq(&q1, &axfr(0));
    primary.eventually("the held transfer in flight", |deadline| {
        gauge(&primary.metrics_page(deadline), "dns_transfers_in_flight") == Some(1.0)
    });

    let closed = primary.apply_server(&running);
    assert!(closed > opened, "revision {closed} after {opened}");
    assert!(refused_axfr(&doq_one(&q1)), "step 7, a fresh request on Q1");
    let rest = primary.finish_held(held);
    assert!(rest.len() > 2, "the zone took {} messages", rest.len());
    big(&read_back(0, Mode::Axfr, &rest));
    primary
        .wait_for_line("the configurations of DoT and DoQ no longer ask for client certificates");
    assert!(refused_axfr(&c1.ask(&axfr(0x7406))), "step 7, C1");
    assert!(refused_axfr(&c2.ask(&axfr(0x7407))), "step 7, C2");
    assert!(refused_axfr(&doq_one(&q2)), "step 7, Q2");
}

/// An IXFR from an older serial goes over DoT and DoQ, and never in clear text. An update moves the
/// zone of 24 hosts from 100 to 101. The IXFR from 100 reads one difference over DoT, padded, and
/// the connection answers an SOA query after it. Over DoQ it reads the same to the FIN, each
/// message with ID 0. Over plain TCP it gets REFUSED with code 18 and the text of a plain channel,
/// and over UDP REFUSED with code 18, both with no record.
///
/// Break: DoQ streams an AXFR alone, and answers an IXFR through `handle`.
#[test]
fn an_ixfr_from_an_older_serial_goes_over_dot_and_doq_and_never_in_clear_text() {
    let primary = Primary::start_wide(
        "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n\
         [[update.allow]]\nfrom = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\n",
    );
    let mut update = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    update.extend_from_slice(b"\x03lab\x04test\x00\x00\x06\x00\x01\x01a\x03lab\x04test\x00");
    update.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
    assert_eq!(over_tcp(&primary, ONE, &update).rcode(), Rcode::NOERROR);
    let incremental = Mode::Ixfr {
        serial: Serial::new(100),
        datagram: false,
    };

    let mut dot = primary.dot(
        ONE,
        &primary.client(&rustls::version::TLS13, Some(b"dot"), None),
    );
    let (over_tls, tls_messages) = dot.transfer(&ixfr(0x7501, 100), incremental);
    let after = dot.ask(&query(0x7502, RecordType::SOA));
    let doq = primary.doq(ONE, None);
    let quic_messages = primary.ask_doq(&doq, &ixfr(0, 100));
    let over_quic = read_back(0, incremental, &quic_messages);
    let plain = over_tcp(&primary, ONE, &ixfr(0x7503, 100));
    let datagram = over_udp(&primary, ONE, &ixfr(0x7504, 100));
    let log = primary.log();

    one_difference(over_tls);
    padded(&tls_messages);
    assert_eq!(after.rcode(), Rcode::NOERROR, "{log}");
    one_difference(over_quic);
    ids_are_zero(&quic_messages);
    assert_eq!(refusal(&plain), refused(ENCRYPTED_ONLY), "{log}");
    let (code, errors, records) = refusal(&datagram);
    assert_eq!(
        (
            code,
            errors.iter().map(|(code, _)| *code).collect::<Vec<_>>(),
            records
        ),
        (Rcode::REFUSED, vec![18], 0)
    );
}

/// What `dig` printed on both of its streams, or `None` where it is not on the path. `-r` keeps the
/// `.digrc` of the user out of the test.
fn dig(arguments: &[&str]) -> Option<String> {
    match Command::new("dig")
        .arg("-r")
        .args(arguments)
        .arg("+time=5")
        .arg("+tries=1")
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => Some(format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("dig does not run: {error}"),
    }
}

/// Skip with a line that names `why`, or fail where `TADORU_REQUIRE_DIG` is set, as CI sets it.
fn without_dig(why: &str) {
    assert!(
        std::env::var_os(REQUIRE_DIG).is_none(),
        "{REQUIRE_DIG} is set, and {why}"
    );
    println!("skipped: {why}");
}

/// `dig +tls` reads the whole zone from the DoT listener of the binary, with the authority and the
/// name of the certificate. The server refuses a transfer with no ALPN, so a whole zone shows that
/// `dig` offered `dot`. `dig axfr` over plain TCP gets `; Transfer failed.`. Where `dig` is not on
/// the path, or takes no option of TLS, the test skips and names it, and fails instead where
/// `TADORU_REQUIRE_DIG` is set.
#[test]
fn dig_transfers_a_zone_over_tls() {
    let primary =
        Primary::start("\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n");
    let ca = format!("+tls-ca={}", primary.ca_file.display());
    let hostname = format!("+tls-hostname={HOST}");
    let port = primary.tls.port().to_string();
    let Some(printed) = dig(&[
        "+tls",
        &ca,
        &hostname,
        "-p",
        &port,
        "@127.0.0.1",
        "lab.test",
        "AXFR",
    ]) else {
        return without_dig("dig is not on the path");
    };
    // The whole name of an option that `dig` refused, before its `=`, so that `+tls-ca` is never
    // read as `+tls`.
    let refused = printed.lines().find_map(|line| {
        let option = line.split("Invalid option: ").nth(1)?;
        Some(option.split(['=', ' ']).next().unwrap_or(option).to_owned())
    });
    if let Some(option) = refused {
        return without_dig(&format!("dig takes no {option}:\n{printed}"));
    }
    let listen = primary.listen.port().to_string();
    let plain = dig(&["-p", &listen, "@127.0.0.1", "lab.test", "AXFR"]).expect("dig ran before");
    let log = primary.log();

    let soas = printed
        .lines()
        .filter(|line| !line.starts_with(';') && line.contains("\tSOA\t"))
        .count();
    assert_eq!(soas, 2, "{printed}\n{log}");
    assert!(printed.contains(";; XFR size"), "{printed}");
    assert!(plain.contains("; Transfer failed."), "{plain}");
}
