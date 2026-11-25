//! Byte-exact responses for a matrix of queries.
//!
//! Each case holds a query and the response the server must put on the wire, both written out as
//! hex, with the meaning of each group beside it. The expected bytes are worked out group by
//! group from RFC 1035 and the RFCs it names, and are not pasted from a run, so a change that moves one byte of any
//! response fails here with both sides printed. A change that is meant has to edit the case, and
//! the diff of the case shows what an operator's resolver would now see differently.
//!
//! The zone is `example.test`, read from a master file like any other. The client is a private
//! address unless the case says another, because the default list of clients that may recurse
//! holds the private ranges.

#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use dns_proto::Name;
use pipeline::{DnsService, QueryContext, Relays, Response, Transport};

fn hex(pieces: &[&str]) -> Vec<u8> {
    let digits: Vec<u8> = pieces
        .iter()
        .flat_map(|piece| piece.bytes())
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(
        digits.len().is_multiple_of(2),
        "an odd number of hex digits"
    );
    digits
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(text, 16).expect("hex digits")
        })
        .collect()
}

fn zones() -> Arc<zone::Zones> {
    let mut text = String::from(
        "$TTL 300\n\
         @     IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @     IN NS  ns.example.test.\n\
         @     IN A   192.168.1.1\n\
         ns    IN A   192.168.1.1\n\
         nas   IN A   192.168.1.10\n\
         nas   IN AAAA 2001:db8::10\n\
         files IN CNAME nas\n\
         a.b   IN TXT \"b is a name with nothing on it\"\n",
    );
    for last in 1..=120 {
        text.push_str(&format!("big IN A 10.0.0.{last}\n"));
    }
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test.").expect("a name"),
        &text,
    )
    .expect("a zone");
    Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).expect("zones"))
}

async fn run(case: &Case) -> (Response, Vec<u8>) {
    let ctx = QueryContext {
        client: pipeline::PeerAddress::new(SocketAddr::from((case.client, 53535)))
            .expect("not mapped"),
        arrived_on: SocketAddr::from(([192, 0, 2, 53], 53)),
        transport: case.transport,
        max_udp_payload: 1232,
        received_at: Instant::now(),
        client_address: None,
        relays: Relays::PLAIN,
        gate: None,
    };
    let mut out = Vec::new();
    let service = DnsService::new().with_zones(zones());
    if case.open {
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zone_query_from: ["0.0.0.0/0", "::/0"]
                    .iter()
                    .filter_map(|net| dns_proto::IpNet::parse(net))
                    .collect(),
                ..running
            },
        );
    }
    let response = service.handle(&case.query, ctx, &mut out).await;
    (response, out)
}

/// One query, and what comes back: the bytes of the response, or `None` where the server stays
/// silent.
struct Case {
    name: &'static str,
    client: [u8; 4],
    transport: Transport,
    query: Vec<u8>,
    expected: Option<Vec<u8>>,
    /// Whether every address may ask the zone, which `query_from` of `[zones]` writes.
    open: bool,
}

impl Case {
    /// A client on the private range, over UDP, that gets an answer.
    fn udp(name: &'static str, query: &[&str], expected: &[&str]) -> Self {
        Self {
            name,
            client: [192, 168, 0, 1],
            transport: Transport::Udp,
            query: hex(query),
            expected: Some(hex(expected)),
            open: false,
        }
    }

    /// The same, over TCP.
    fn tcp(name: &'static str, query: &[&str], expected: &[&str]) -> Self {
        Self {
            transport: Transport::Tcp,
            ..Self::udp(name, query, expected)
        }
    }

    /// A query that gets no bytes back.
    fn silence(name: &'static str, query: &[&str]) -> Self {
        Self {
            expected: None,
            ..Self::udp(name, query, &[])
        }
    }

    /// The same case from another client.
    fn sent_by(self, client: [u8; 4]) -> Self {
        Self { client, ..self }
    }

    /// The same case where `query_from` of `[zones]` holds every address.
    fn open(self) -> Self {
        Self { open: true, ..self }
    }
}

/// `example.test.` on the wire: two labels and the root.
const APEX: &str = "07 6578616d706c65 04 74657374 00";
/// The header of a query with one question, the RD bit, and the id 0x1234.
const QUERY: &str = "1234 0100 0001 0000 0000 0000";
/// The same with one record in the additional section, which is an OPT record.
const QUERY_EDNS: &str = "1234 0100 0001 0000 0000 0001";
/// QTYPE A, QCLASS IN.
const A_IN: &str = "0001 0001";
/// An OPT record that asks for 1232 bytes (0x04d0), no extended code, version 0, no flags.
const OPT: &str = "00 0029 04d0 00000000 0000";
/// The same OPT record with the DO bit, the top bit of the flags, set.
const OPT_DO: &str = "00 0029 04d0 00008000 0000";
/// A response header: AA and RD set, one question, no records but the ones the case adds.
/// The server's own answers are authoritative, so QR AA RD is 0x8500.
const AUTHORITATIVE: &str = "1234 8500 0001";

/// The SOA record of the zone, with its owner and the names inside it written as pointers to the
/// apex at `apex_at`, and with `ttl` as the TTL of the record. The minimum field is 60 (0x3c).
fn soa(apex_at: u8, ttl: &str) -> String {
    let apex = format!("c0{apex_at:02x}");
    format!(
        "{apex} 0006 0001 {ttl} 0021 \
         02 6e73 {apex} \
         05 61646d696e {apex} \
         00000001 00000e10 00000258 00093a80 0000003c"
    )
}

/// The TTL of the SOA record in a negative answer: the lesser of the TTL of the record, 300, and
/// its minimum field, 60 (RFC 2308 section 3).
const NEGATIVE_TTL: &str = "0000003c";
/// The TTL of the SOA record as the zone holds it, which `$TTL 300` sets.
const ZONE_TTL: &str = "0000012c";

fn cases() -> Vec<Case> {
    let mut cases = vec![
        Case::udp(
            "an address at the apex",
            &[QUERY, APEX, A_IN],
            &[
                AUTHORITATIVE,
                "0001 0000 0000", // one answer
                APEX,
                A_IN,
                "c00c 0001 0001 0000012c 0004 c0a80101", // example.test. 300 A 192.168.1.1
            ],
        ),
        Case::tcp(
            "the same address over TCP is the same bytes",
            &[QUERY, APEX, A_IN],
            &[
                AUTHORITATIVE,
                "0001 0000 0000",
                APEX,
                A_IN,
                "c00c 0001 0001 0000012c 0004 c0a80101",
            ],
        ),
        Case::udp(
            "an address, with an OPT record asked for",
            &[QUERY_EDNS, APEX, A_IN, OPT],
            &[
                AUTHORITATIVE,
                "0001 0000 0001", // one answer, one additional record
                APEX,
                A_IN,
                "c00c 0001 0001 0000012c 0004 c0a80101",
                OPT, // our own limit, 1232, and no flags
            ],
        ),
        Case::udp(
            "the DO bit comes back in the OPT record",
            &[QUERY_EDNS, APEX, A_IN, OPT_DO],
            &[
                AUTHORITATIVE,
                "0001 0000 0001",
                APEX,
                A_IN,
                "c00c 0001 0001 0000012c 0004 c0a80101",
                OPT_DO,
            ],
        ),
        Case::udp(
            "an alias in the zone brings its target",
            &[QUERY, "05 66696c6573", APEX, A_IN],
            &[
                AUTHORITATIVE,
                "0002 0000 0000", // the CNAME and the address
                "05 66696c6573",  // files, at offset 12; the apex follows at 18
                APEX,
                A_IN,
                // files.example.test. 300 CNAME nas.example.test., the target at offset 48
                "c00c 0005 0001 0000012c 0006 03 6e6173 c012",
                // nas.example.test. 300 A 192.168.1.10
                "c030 0001 0001 0000012c 0004 c0a8010a",
            ],
        ),
        Case::udp(
            "the name server comes with its address",
            &[QUERY, APEX, "0002 0001"],
            &[
                "1234 8500 0001 0001 0000 0001", // one answer, one additional record
                APEX,
                "0002 0001",
                // example.test. 300 NS ns.example.test., the name inside it at offset 42
                "c00c 0002 0001 0000012c 0005 02 6e73 c00c",
                // ns.example.test. 300 A 192.168.1.1
                "c02a 0001 0001 0000012c 0004 c0a80101",
            ],
        ),
        Case::udp(
            "the SOA record of the zone",
            &[QUERY, APEX, "0006 0001"],
            &[
                AUTHORITATIVE,
                "0001 0000 0000",
                APEX,
                "0006 0001",
                &soa(0x0c, ZONE_TTL),
            ],
        ),
        Case::udp(
            "a name with no record of the type is NOERROR and holds the SOA",
            &[QUERY, "03 6e6173", APEX, "000f 0001"],
            &[
                AUTHORITATIVE,
                "0000 0001 0000", // no answer, the SOA in the authority section
                "03 6e6173",
                APEX,
                "000f 0001",
                &soa(0x10, NEGATIVE_TTL), // the apex starts after the 4 bytes of `nas`
            ],
        ),
        Case::udp(
            "a name that does not exist is NXDOMAIN with the SOA",
            &[QUERY, "04 6e6f7065", APEX, A_IN],
            &[
                "1234 8503 0001 0000 0001 0000", // QR AA RD, RCODE 3
                "04 6e6f7065",
                APEX,
                A_IN,
                &soa(0x11, NEGATIVE_TTL),
            ],
        ),
        Case::udp(
            "a name with only names below it is NOERROR, not NXDOMAIN",
            &[QUERY, "01 62", APEX, A_IN],
            &[
                AUTHORITATIVE,
                "0000 0001 0000",
                "01 62",
                APEX,
                A_IN,
                &soa(0x0e, NEGATIVE_TTL),
            ],
        ),
        // The question comes back in the case the client sent. The record name is the spelling
        // of the zone, and it is written in full, because a pointer would have to name bytes that
        // differ from it.
        Case::udp(
            "the case of the question survives",
            &[QUERY, "07 4578416d506c45 04 54455354 00", A_IN],
            &[
                AUTHORITATIVE,
                "0001 0000 0000",
                "07 4578416d506c45 04 54455354 00",
                A_IN,
                APEX,
                "0001 0001 0000012c 0004 c0a80101",
            ],
        ),
        Case::udp(
            "a name outside every zone, with nobody to ask, is NXDOMAIN",
            &[QUERY, "07 6578616d706c65 03 636f6d 00", A_IN],
            &[
                "1234 8103 0001 0000 0000 0000", // QR RD, RCODE 3
                "07 6578616d706c65 03 636f6d 00",
                A_IN,
            ],
        ),
        Case::udp(
            "the same with an OPT record carries Extended DNS Error 20",
            &[QUERY_EDNS, "07 6578616d706c65 03 636f6d 00", A_IN, OPT],
            &[
                "1234 8103 0001 0000 0000 0001",
                "07 6578616d706c65 03 636f6d 00",
                A_IN,
                // The OPT record holds one option of 6 bytes: code 15, length 2, INFO-CODE 20
                // "Not Authoritative" (RFC 8914 section 4.21), and no text.
                "00 0029 04d0 00000000 0006 000f 0002 0014",
            ],
        ),
        Case::udp(
            "a client outside the recursion list is REFUSED for a name outside the zones",
            &[QUERY, "07 6578616d706c65 03 636f6d 00", A_IN],
            &[
                "1234 8105 0001 0000 0000 0000", // QR RD, RCODE 5
                "07 6578616d706c65 03 636f6d 00",
                A_IN,
            ],
        )
        .sent_by([203, 0, 113, 9]),
        Case::udp(
            "the same client is REFUSED for the zone too, as the default query_from holds the \
             private ranges alone",
            &[QUERY, APEX, A_IN],
            &[
                "1234 8105 0001 0000 0000 0000", // QR RD, RCODE 5
                APEX,
                A_IN,
            ],
        )
        .sent_by([203, 0, 113, 9]),
        Case::udp(
            "the same client gets the zone where query_from holds every address",
            &[QUERY, APEX, A_IN],
            &[
                AUTHORITATIVE,
                "0001 0000 0000",
                APEX,
                A_IN,
                "c00c 0001 0001 0000012c 0004 c0a80101",
            ],
        )
        .sent_by([203, 0, 113, 9])
        .open(),
        Case::udp(
            "an answer too big for 512 bytes is the question and TC",
            &[QUERY, "03 626967", APEX, A_IN],
            &[
                "1234 8700 0001 0000 0000 0000", // QR AA TC RD
                "03 626967",
                APEX,
                A_IN,
            ],
        ),
        Case::udp(
            "only the bits the server owns come back",
            // RD, a reserved bit (0x0040), AD (0x0020) and CD (0x0010) set by the client.
            &["1234 0170 0001 0000 0000 0000", APEX, A_IN],
            &[
                "1234 8510 0001 0001 0000 0000", // QR AA RD CD: the reserved bit and AD are gone
                APEX,
                A_IN,
                "c00c 0001 0001 0000012c 0004 c0a80101",
            ],
        ),
        Case::udp(
            "an opcode other than QUERY is NOTIMP and echoes the question",
            // Opcode 2 is STATUS (0x1000), with RD.
            &["1234 1100 0001 0000 0000 0000", APEX, A_IN],
            &["1234 9104 0001 0000 0000 0000", APEX, A_IN],
        ),
        Case::udp(
            "no question is FORMERR",
            &["1234 0100 0000 0000 0000 0000"],
            &["1234 8101 0000 0000 0000 0000"],
        ),
        Case::udp(
            "two questions are FORMERR and both come back",
            &["1234 0100 0002 0000 0000 0000", APEX, A_IN, APEX, A_IN],
            &[
                "1234 8101 0002 0000 0000 0000",
                APEX,
                A_IN,
                "c00c", // the second question, its name a pointer to the first
                A_IN,
            ],
        ),
        Case::udp(
            "an EDNS version above 0 is BADVERS with version 0",
            &[QUERY_EDNS, APEX, A_IN, "00 0029 04d0 00010000 0000"],
            &[
                "1234 8100 0001 0000 0000 0001", // the low four bits of RCODE are 0
                APEX,
                A_IN,
                // BADVERS is 16: the upper eight bits, 1, ride in the TTL of the OPT record, and
                // the version is the one this server speaks (RFC 6891 section 6.1.3).
                "00 0029 04d0 01000000 0000",
            ],
        ),
        Case::silence(
            "a response that arrives as a query is dropped",
            &["1234 8100 0001 0000 0000 0000", APEX, A_IN],
        ),
        Case::silence("less than a header is dropped", &["1234 01"]),
    ];

    // 120 addresses, 16 bytes each once the owner is a pointer: over TCP they all go out.
    let mut every_address = hex(&[AUTHORITATIVE, "0078 0000 0000", "03 626967", APEX, A_IN]);
    for last in 1..=120u8 {
        every_address.extend(hex(&["c00c 0001 0001 0000012c 0004 0a0000"]));
        every_address.push(last);
    }
    cases.push(Case {
        expected: Some(every_address),
        ..Case::tcp(
            "the big name over TCP is every address and no TC",
            &[QUERY, "03 626967", APEX, A_IN],
            &[],
        )
    });
    cases
}

fn show(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test]
async fn every_golden_response_is_byte_for_byte() {
    let mut failures = Vec::new();
    for case in cases() {
        let (response, out) = run(&case).await;
        // Silence is a dropped query and no bytes. An answer is `Answered` and exactly the
        // bytes. Any other outcome, or bytes beside silence, is a difference.
        let same = match &case.expected {
            None => response == Response::Drop && out.is_empty(),
            Some(bytes) => response == Response::Answered && out == *bytes,
        };
        if !same {
            failures.push(format!(
                "{}\n  query    {}\n  expected {}\n  got      {response:?} with {}",
                case.name,
                show(&case.query),
                case.expected.as_deref().map_or("silence".into(), show),
                show(&out),
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} case(s) differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
