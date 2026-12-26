//! The DNS client from end to end, through the socket of the API, the guard,
//! the handler, the channel, the real task of this module and the real network part: a server of
//! the test on loopback answers over each of the six transports, and the `zone_line` of the records
//! of an answer go into a zone through `POST /api/zones/{id}/records`. Every server is one that the
//! tests of the tree already have. Each wait has a bound that fails rather than hangs, and no test
//! passes by waiting.

use super::lookups::echo_over_tcp;
use super::route::{Rig, rig_with};
use super::*;
use tadoru_core::UnixSeconds;

use resolver::testing::Peer;

/// The servers of the test on loopback, one for each transport, and the listener list in which
/// the rule passes each of them for its own transport. The four encrypted servers stop when this is
/// dropped. The UDP and TCP echoes run until the runtime of the test ends.
struct Servers {
    udp: SocketAddr,
    tcp: SocketAddr,
    tls: Peer,
    https: Peer,
    quic: Peer,
    http3: Peer,
}

impl Servers {
    async fn start() -> Self {
        Self {
            udp: echo_over_udp().await,
            tcp: echo_over_tcp().await,
            tls: Peer::over_tls(echoed).await,
            https: Peer::over_https(echoed).await,
            quic: Peer::over_quic(echoed).await,
            http3: Peer::over_http3(echoed).await,
        }
    }

    /// Each listener, as the reconciler would publish it.
    fn listeners(&self) -> Vec<DnsListener> {
        let at = |address, transport| DnsListener { address, transport };
        vec![
            at(self.udp, Transport::Udp),
            at(self.tcp, Transport::Tcp),
            at(self.tls.socket, Transport::Tls),
            at(self.https.socket, Transport::Https),
            at(self.quic.socket, Transport::Quic),
            at(self.http3.socket, Transport::Http3),
        ]
    }

    /// TLS clients that trust the root of each encrypted server, and nothing else.
    fn clients(&self) -> resolver::TlsClients {
        let mut roots = rustls::RootCertStore::empty();
        for peer in [&self.tls, &self.https, &self.quic, &self.http3] {
            roots.extend(peer.roots.roots.iter().cloned());
        }
        resolver::TlsClients::new(roots).unwrap()
    }

    /// The `server` of the body for each transport, with the word of the transport that the
    /// answer must name.
    fn targets(&self) -> [(String, &'static str); 6] {
        let name = Peer::NAME;
        let path = Peer::PATH;
        [
            (self.udp.to_string(), "udp"),
            (format!("tcp://{}", self.tcp), "tcp"),
            (
                format!("tls://{name}:{} (127.0.0.1)", self.tls.socket.port()),
                "tls",
            ),
            (
                format!(
                    "https://{name}:{}{path} (127.0.0.1)",
                    self.https.socket.port()
                ),
                "https",
            ),
            (
                format!("quic://{name}:{} (127.0.0.1)", self.quic.socket.port()),
                "quic",
            ),
            (
                format!("h3://{name}:{}{path} (127.0.0.1)", self.http3.socket.port()),
                "h3",
            ),
        ]
    }
}

/// The reply of one question with QR set, from the octets of the query.
fn echoed(query: &[u8]) -> Vec<u8> {
    let mut reply = query.to_vec();
    reply[2] |= 0x80;
    reply
}

/// The real task of this module behind the route, with `listeners` in its list and transports
/// whose TLS clients are `clients`, and the sender of the list, which the test keeps.
fn real_task(
    listeners: Vec<DnsListener>,
    clients: &resolver::TlsClients,
) -> (DnsClientControl, watch::Sender<Arc<[DnsListener]>>) {
    let (control, asks) = DnsClientControl::channel();
    let (publish, reader) = watch::channel(Arc::<[DnsListener]>::from(listeners));
    let asking = Asking {
        live: Arc::new(settings::Live::starting()),
        listeners: reader,
        transports: Transports::new(resolver::SocketBudget::new(8)).with_tls(clients),
    };
    tokio::spawn(answer(asking, pipeline::DnsService::new(), asks));
    (control, publish)
}

/// The route asks a server of the test over UDP, TCP, DoT, DoH, DoQ and DoH on HTTP/3, and each
/// answer holds the message and the time that it took, with the handshake inside that time for
/// each encrypted transport. Breaks: an attempt whose time is not kept (`elapsed_us` of 0), or a
/// transport that the route asks over another one.
#[tokio::test]
async fn the_route_asks_over_each_transport_with_the_message_and_its_time() {
    let servers = Servers::start().await;
    let (control, _publish) = real_task(servers.listeners(), &servers.clients());
    let rig = rig_with(control, |_| {}).await;
    let query_time = u64::try_from(DnsClientControl::QUERY_TIME.as_micros()).unwrap();
    for (server, word) in servers.targets() {
        let (status, body) = rig.ask_when_free(&server, "Exit.Test").await;
        assert_eq!(status, 200, "{word}: {body}");
        assert_eq!(body["outcome"], "answered", "{word}: {body}");
        assert_eq!(body["server"]["address"], "127.0.0.1", "{word}: {body}");
        let attempts = body["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1, "{word}: {body}");
        let attempt = &attempts[0];
        assert_eq!(attempt["transport"], word, "{body}");
        assert_eq!(attempt["outcome"], "answered", "{word}: {body}");
        let elapsed = attempt["elapsed_us"].as_u64().unwrap();
        assert!(
            elapsed > 0 && elapsed < query_time,
            "{word}: the time it took, {elapsed} us"
        );
        match word {
            "udp" | "tcp" => assert!(attempt.get("handshake_us").is_none(), "{word}: {body}"),
            _ => {
                let handshake = attempt["handshake_us"].as_u64().unwrap();
                assert!(handshake > 0 && handshake <= elapsed, "{word}: {body}");
            }
        }
        if matches!(word, "https" | "h3") {
            assert_eq!(attempt["status"], 200, "{word}: {body}");
        }
        let message = &body["message"];
        assert_eq!(message["flags"]["qr"], true, "{word}: {body}");
        assert_eq!(message["rcode"], "NOERROR", "{word}: {body}");
        assert_eq!(
            message["question"][0]["name"], "Exit.Test.",
            "{word}: {body}"
        );
        assert_eq!(message["question"][0]["type"], "A", "{word}: {body}");
    }
    drop(servers);
}

/// `text`, an absolute name, in its wire form.
fn wire_name(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in text.trim_end_matches('.').split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// The TTL of every record of [`with_records`]: not the `$TTL` of 300 of the zone, so a line that
/// lost its TTL takes another one in the zone.
const TTL: u32 = 3600;

/// A record in its wire form, with no compression, and the TTL [`TTL`].
fn wire_record(owner: &str, rtype: u16, class: u16, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).unwrap();
    [
        &wire_name(owner)[..],
        &rtype.to_be_bytes(),
        &class.to_be_bytes(),
        &TTL.to_be_bytes(),
        &length.to_be_bytes(),
        data,
    ]
    .concat()
}

/// The records of the answer of [`with_records`]: seven that a zone can hold, of the text forms
/// and the generic form, and then one of class CH and one RRSIG, which it cannot.
fn answer_records() -> Vec<Vec<u8>> {
    let caa = [&[0, 5][..], b"issue", b"ca.example.net"].concat();
    let quoted = b"a \"quoted\" word\\";
    let txt = [
        &[u8::try_from(quoted.len()).unwrap()][..],
        quoted,
        &[2, b'x', 0xe9],
    ]
    .concat();
    let srv = [&[0, 0, 0, 5, 0x13, 0xc4][..], &wire_name("sip.exit.test.")].concat();
    let rrsig = [
        &[0, 1, 13, 3][..],
        &TTL.to_be_bytes(),
        &2_000_000_000_u32.to_be_bytes(),
        &1_000_000_000_u32.to_be_bytes(),
        &[0x12, 0x34],
        &wire_name("exit.test."),
        &[0xab; 64],
    ]
    .concat();
    vec![
        wire_record("www.exit.test.", 1, 1, &[192, 0, 2, 80]),
        wire_record(
            "www.exit.test.",
            28,
            1,
            &[
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80,
            ],
        ),
        wire_record(
            "exit.test.",
            15,
            1,
            &[&[0, 10][..], &wire_name("mail.exit.test.")].concat(),
        ),
        wire_record("txt.exit.test.", 16, 1, &txt),
        wire_record("_sip._tcp.exit.test.", 33, 1, &srv),
        wire_record("exit.test.", 257, 1, &caa),
        wire_record("opaque.exit.test.", 65280, 1, &[0xab, 0xcd]),
        wire_record(
            "chaos.exit.test.",
            16,
            3,
            &[5, b'c', b'h', b'a', b'o', b's'],
        ),
        wire_record("www.exit.test.", 46, 1, &rrsig),
    ]
}

/// How many records of [`answer_records`] a zone can hold.
const ADDABLE: usize = 7;

/// The reply to `query` with [`answer_records`] in its answer and the SOA of `exit.test.` in its
/// authority: its ID, its flags with QR and AA set, and its question.
fn with_records(query: &[u8]) -> Vec<u8> {
    let mut end = 12;
    while query[end] != 0 {
        end += usize::from(query[end]) + 1;
    }
    end += 5;
    let answers = answer_records();
    let soa = [
        &wire_name("ns.exit.test.")[..],
        &wire_name("admin.exit.test.")[..],
        &[
            0, 0, 0, 7, 0, 0, 0x0e, 0x10, 0, 0, 2, 0x58, 0, 9, 0x3a, 0x80, 0, 0, 1, 0x2c,
        ],
    ]
    .concat();
    let mut reply = vec![query[0], query[1], query[2] | 0x84, 0];
    reply.extend_from_slice(&1_u16.to_be_bytes());
    reply.extend_from_slice(&u16::try_from(answers.len()).unwrap().to_be_bytes());
    reply.extend_from_slice(&1_u16.to_be_bytes());
    reply.extend_from_slice(&0_u16.to_be_bytes());
    reply.extend_from_slice(&query[12..end]);
    for record in answers {
        reply.extend_from_slice(&record);
    }
    reply.extend_from_slice(&wire_record("exit.test.", 6, 1, &soa));
    reply
}

/// The zone `exit-zone` of the apex `exit.test`, which holds its SOA, its NS and the address of
/// its server, put in the configuration of `state` as a change of the API puts it.
fn exit_zone(state: &api::ApiState) {
    let files = vec![
        config::Payload::CreateFile {
            path: std::path::PathBuf::from("zones/exit-zone/zone.toml"),
            content: String::from("name = \"exit.test\"\nkind = \"primary\"\n"),
        },
        config::Payload::CreateFile {
            path: std::path::PathBuf::from("zones/exit-zone/records.zone"),
            content: String::from(
                "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n",
            ),
        },
    ];
    state
        .config
        .submit(
            config::Command {
                id: config::CommandId::new("exit-zone").unwrap(),
                origin: tadoru_core::ChangeOrigin::Api {
                    user: "tester".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
}

/// The records of `exit-zone` as the first page gives them: its SOA, and every other `record`.
async fn zone_records(rig: &Rig) -> (String, std::collections::BTreeSet<String>) {
    let read = hyper::Request::builder()
        .method("GET")
        .uri("/api/zones/exit-zone/records");
    let (status, body) = rig.send(read, String::new()).await;
    assert_eq!(status, 200, "{body}");
    let (soa, others): (Vec<String>, _) = body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["record"].as_str().unwrap().to_owned())
        .partition(|record| record.starts_with("exit.test. 300 IN SOA "));
    let [soa] = <[String; 1]>::try_from(soa).unwrap();
    (soa, others.into_iter().collect())
}

/// The records of an answer that a zone can hold carry a `zone_line`, each the line written here by
/// hand with the TTL of the answer, which is not that of the zone. Those lines, sent as they are in
/// `add` of `POST /api/zones/{id}/records`, each land and are what the zone holds after the change,
/// octet for octet, beside the SOA with its serial moved once. The records of class CH, the RRSIG
/// and the SOA of the answer carry no line and say why. Breaks: a `zone_line` whose owner is not
/// absolute, one that drops the second string of a TXT, or one that drops its TTL.
#[tokio::test]
async fn the_zone_lines_of_an_answer_go_into_a_zone() {
    let server = Peer::over_https(with_records).await;
    let listeners = vec![DnsListener {
        address: server.socket,
        transport: Transport::Https,
    }];
    let clients = resolver::TlsClients::new(server.roots.clone()).unwrap();
    let (control, _publish) = real_task(listeners, &clients);
    let rig = rig_with(control, exit_zone).await;
    let target = format!(
        "https://{}:{}{} (127.0.0.1)",
        Peer::NAME,
        server.socket.port(),
        Peer::PATH
    );
    let (status, body) = rig.ask(&target, "www.exit.test").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["outcome"], "answered", "{body}");
    let message = &body["message"];
    let mut lines = Vec::new();
    let mut refused = Vec::new();
    for section in ["answer", "authority", "additional"] {
        for record in message[section].as_array().unwrap() {
            match record["zone_line"].as_str() {
                Some(line) => {
                    assert!(record.get("not_addable").is_none(), "{record}");
                    lines.push(line.to_owned());
                }
                None => refused.push((
                    record["type"].as_str().unwrap().to_owned(),
                    record["not_addable"].as_str().unwrap().to_owned(),
                )),
            }
        }
    }
    // Each line as it is written, by hand: the text form of each type that a zone reads as text,
    // the generic form of the unknown type, and the TTL of the answer.
    assert_eq!(
        lines,
        [
            "www.exit.test. 3600 IN A 192.0.2.80",
            "www.exit.test. 3600 IN AAAA 2001:db8::80",
            "exit.test. 3600 IN MX 10 mail.exit.test.",
            r#"txt.exit.test. 3600 IN TXT "a \"quoted\" word\\" "x\233""#,
            "_sip._tcp.exit.test. 3600 IN SRV 0 5 5060 sip.exit.test.",
            r#"exit.test. 3600 IN CAA 0 issue "ca.example.net""#,
            r"opaque.exit.test. 3600 IN TYPE65280 \# 2 ABCD",
        ]
    );
    assert_eq!(lines.len(), ADDABLE);
    assert_eq!(
        refused,
        [
            (String::from("TXT"), String::from("class")),
            (String::from("RRSIG"), String::from("signer-type")),
            (String::from("SOA"), String::from("soa")),
        ]
    );

    let before = zone_records(&rig).await;
    let change = hyper::Request::builder()
        .method("POST")
        .uri("/api/zones/exit-zone/records")
        .header("content-type", "application/json")
        .header("idempotency-key", "add-from-the-dns-client");
    let (status, landed) = rig.send(change, json!({ "add": lines }).to_string()).await;
    assert_eq!(status, 200, "{landed}");
    assert_eq!(landed["result"], "applied", "{landed}");
    assert_eq!(
        landed["outcomes"]["add"],
        json!(vec!["applied"; ADDABLE]),
        "{landed}"
    );
    let after = zone_records(&rig).await;
    let added: std::collections::BTreeSet<String> =
        after.1.difference(&before.1).cloned().collect();
    let sent: std::collections::BTreeSet<String> = lines.into_iter().collect();
    assert_eq!(added, sent, "the zone holds each line as it was sent");
    assert!(before.1.is_subset(&after.1), "nothing else changed");
    // The change moves the serial once, so the SOA is the one record that changes besides.
    assert_eq!(
        (before.0.as_str(), after.0.as_str()),
        (
            "exit.test. 300 IN SOA ns.exit.test. admin.exit.test. 7 3600 600 604800 300",
            "exit.test. 300 IN SOA ns.exit.test. admin.exit.test. 8 3600 600 604800 300",
        )
    );
    drop(server);
}
