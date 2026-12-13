//! The TSIG fixtures in `tests/fixtures/tsig/`: signed exchanges that BIND 9.20, dig, nsupdate and
//! dnspython recorded, so that no code of this server wrote them. `differential/tsig-record.sh`
//! records them, and `differential/README.md` says how. The checks of a request and of a stream
//! read them with no network.
//!
//! This file holds each fixture to its form, so that a fixture is never dead data:
//!
//! - The directory holds one fixture per algorithm of [`TsigAlgorithm::ALL`], and the fixture
//!   `pointer`, and no other file. Each one reads, with no field left unread.
//! - The key of each fixture makes a [`TsigKey`], with a secret as long as the output of its hash.
//! - Each algorithm fixture holds the cases `query`, `axfr`, `update`, `badtime`, `badsig` and
//!   `badkey`, in that order. `pointer` holds one `query` of dnspython.
//! - Every message reads whole, and its TSIG record is the last record, as `tsig::find` reads it.
//!   It names the key that signed and its algorithm, with the fudge of the fixture and Original ID
//!   of the message. Each answer has the ID and the opcode of its request, and its question where
//!   it carries one: a later message of an AXFR carries none.
//! - Each answer has the code, the Error and the MAC of its case. BADTIME carries the time of
//!   BIND in Other Data, and BADSIG and BADKEY carry no MAC.
//! - Each request is signed inside the fudge at the time of its exchange, apart from BADTIME,
//!   which is signed out of it by the skew of the fixture.
//! - Each MAC that a fixture holds checks with the input of `dns-proto` and the HMAC of this
//!   crate, under the key that made it. So the key of a fixture is the one that signed, and each
//!   answer and each message of an AXFR is signed in the chain of RFC 8945 section 5.3.1. The
//!   request of BADSIG does not check under the key of BIND, which is why BIND refused it.
//! - The key name of the request of `pointer` is a pointer into the question, and every other key
//!   name is in full.

// A fixture that does not read, or a check that does not hold, is a failure of the test, and the
// message names the file, the case and the message.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use dns_proto::tsig::{self, Found, TsigError};
use dns_proto::{Message, MessageKind, Name, Opcode, Rcode, RecordType};
use serde_json::{Map, Value};
use tadoru_core::tsig::{TsigAlgorithm, TsigKey};

/// The cases of a fixture of an algorithm, in the order of the record.
const CASES: [&str; 6] = ["query", "axfr", "update", "badtime", "badsig", "badkey"];

/// The fixture whose key name is a pointer.
const POINTER: &str = "pointer";

/// The zone of the record, which each question names.
const ZONE: &str = "example.test.";

/// The fewest messages of the answer to an AXFR, so the chain of a stream has later messages.
const AXFR_MESSAGES: usize = 3;

/// How far a request of a case other than BADTIME may be signed from the time of its exchange.
/// The tool signs within the second in which it starts, so this is wide.
const SIGNED_WITHIN: u64 = 5;

fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tsig")
}

/// A key of a fixture: its name, its algorithm and its secret.
struct Key {
    name: Name<'static>,
    algorithm: TsigAlgorithm,
    secret: Vec<u8>,
}

impl Key {
    fn tsig_key(&self, place: &str) -> TsigKey {
        TsigKey::new(&self.name, self.algorithm, &self.secret)
            .unwrap_or_else(|problem| panic!("{place}: the key does not make a TsigKey: {problem}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sender {
    Client,
    Server,
}

struct Exchange {
    case: String,
    tool: String,
    transport: String,
    time: u64,
    skew: Option<i64>,
    client_key: Option<Key>,
    messages: Vec<(Sender, Vec<u8>)>,
}

struct Fixture {
    file: String,
    tools: Map<String, Value>,
    fudge: u16,
    key: Key,
    exchanges: Vec<Exchange>,
}

/// The fields of `value`, which must be an object with exactly the fields `required`, and any of
/// `optional`.
fn object<'v>(
    value: &'v Value,
    required: &[&str],
    optional: &[&str],
    place: &str,
) -> &'v Map<String, Value> {
    let fields = value
        .as_object()
        .unwrap_or_else(|| panic!("{place}: not an object"));
    for name in required {
        assert!(fields.contains_key(*name), "{place}: no field {name}");
    }
    for name in fields.keys() {
        assert!(
            required.contains(&name.as_str()) || optional.contains(&name.as_str()),
            "{place}: a field {name} that this test does not read"
        );
    }
    fields
}

fn text<'v>(fields: &'v Map<String, Value>, name: &str, place: &str) -> &'v str {
    fields[name]
        .as_str()
        .unwrap_or_else(|| panic!("{place}: {name} is not text"))
}

fn number(fields: &Map<String, Value>, name: &str, place: &str) -> u64 {
    fields[name]
        .as_u64()
        .unwrap_or_else(|| panic!("{place}: {name} is not a number of seconds"))
}

fn hex(text: &str, place: &str) -> Vec<u8> {
    assert!(
        text.len().is_multiple_of(2),
        "{place}: an odd count of hex digits"
    );
    (0..text.len())
        .step_by(2)
        .map(|at| {
            u8::from_str_radix(&text[at..at + 2], 16)
                .unwrap_or_else(|_| panic!("{place}: {:?} is not hex", &text[at..at + 2]))
        })
        .collect()
}

fn key(value: &Value, place: &str) -> Key {
    let fields = object(value, &["name", "algorithm", "secret_hex"], &[], place);
    let name = text(fields, "name", place);
    let algorithm = text(fields, "algorithm", place);
    Key {
        name: Name::from_text(name)
            .unwrap_or_else(|| panic!("{place}: the key name {name:?} does not read")),
        algorithm: TsigAlgorithm::from_name(algorithm)
            .unwrap_or_else(|| panic!("{place}: no algorithm {algorithm:?} in this build")),
        secret: hex(text(fields, "secret_hex", place), place),
    }
}

fn exchange(value: &Value, place: &str) -> Exchange {
    let fields = object(
        value,
        &["case", "tool", "transport", "time", "messages"],
        &["skew", "client_key"],
        place,
    );
    let case = text(fields, "case", place).to_string();
    let place = format!("{place} {case}");
    let messages = fields["messages"]
        .as_array()
        .unwrap_or_else(|| panic!("{place}: messages is not a list"))
        .iter()
        .enumerate()
        .map(|(index, message)| {
            let place = format!("{place} message {index}");
            let fields = object(message, &["from", "wire"], &[], &place);
            let sender = match text(fields, "from", &place) {
                "client" => Sender::Client,
                "server" => Sender::Server,
                other => panic!("{place}: from {other:?}, not client or server"),
            };
            (sender, hex(text(fields, "wire", &place), &place))
        })
        .collect();
    Exchange {
        tool: text(fields, "tool", &place).to_string(),
        transport: text(fields, "transport", &place).to_string(),
        time: number(fields, "time", &place),
        skew: fields.get("skew").map(|skew| {
            skew.as_i64()
                .unwrap_or_else(|| panic!("{place}: skew is not a number of seconds"))
        }),
        client_key: fields
            .get("client_key")
            .map(|value| key(value, &format!("{place} client_key"))),
        messages,
        case,
    }
}

fn fixture(path: &Path) -> Fixture {
    let file = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .expect("a fixture has a name of UTF-8")
        .to_string();
    let read = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    let value: Value =
        serde_json::from_str(&read).unwrap_or_else(|error| panic!("{file}: not JSON: {error}"));
    let fields = object(
        &value,
        &["recorded_by", "tools", "fudge", "key", "exchanges"],
        &[],
        &file,
    );
    assert_eq!(
        text(fields, "recorded_by", &file),
        "differential/tsig-record.sh",
        "{file}: the script that recorded it"
    );
    Fixture {
        tools: fields["tools"]
            .as_object()
            .unwrap_or_else(|| panic!("{file}: tools is not an object"))
            .clone(),
        fudge: u16::try_from(number(fields, "fudge", &file))
            .unwrap_or_else(|_| panic!("{file}: the fudge passes 16 bits")),
        key: key(&fields["key"], &format!("{file} key")),
        exchanges: fields["exchanges"]
            .as_array()
            .unwrap_or_else(|| panic!("{file}: exchanges is not a list"))
            .iter()
            .map(|value| exchange(value, &file))
            .collect(),
        file,
    }
}

/// Every fixture of the directory, sorted by name, so a failure names the same one every run.
fn fixtures() -> Vec<Fixture> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(directory())
        .expect("tests/fixtures/tsig is there")
        .map(|entry| entry.expect("an entry of the directory").path())
        .collect();
    paths.sort();
    for path in &paths {
        assert_eq!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("json"),
            "{} is not a fixture",
            path.display()
        );
    }
    paths.iter().map(|path| fixture(path)).collect()
}

/// The TSIG record of `wire`, which must read whole and carry one.
fn signed<'w>(wire: &'w [u8], place: &str) -> (Message<'w>, Found<'w>) {
    let message =
        Message::parse(wire).unwrap_or_else(|error| panic!("{place}: does not read: {error}"));
    let found = tsig::find(wire)
        .unwrap_or_else(|fault| panic!("{place}: the TSIG record is at fault: {fault}"))
        .unwrap_or_else(|| panic!("{place}: no TSIG record"));
    (message, found)
}

/// Whether the owner of the TSIG record holds a pointer, read from the octets themselves.
fn owner_has_pointer(wire: &[u8], found: &Found<'_>) -> bool {
    let mut at = found.offset();
    loop {
        match wire.get(at) {
            Some(0) | None => return false,
            Some(&length) if length >= 0xC0 => return true,
            Some(&length) => at += 1 + usize::from(length),
        }
    }
}

/// Whether `key` made the MAC of the record of `found`, over the input that `input` feeds.
fn made(
    key: &TsigKey,
    found: &Found<'_>,
    input: impl FnOnce(&mut dyn FnMut(&[u8])) -> Result<(), dns_proto::ProtoError>,
) -> bool {
    let mut hmac = key.hmac();
    input(&mut |octets: &[u8]| hmac.update(octets)).expect("the input of a MAC is made");
    hmac.finish().matches(found.record().mac())
}

fn request_made_by(key: &TsigKey, found: &Found<'_>) -> bool {
    let unsigned = tsig::without(found);
    made(key, found, |feed| {
        tsig::request_input(&unsigned, found.record(), feed)
    })
}

fn answer_made_by(key: &TsigKey, request_mac: &[u8], found: &Found<'_>) -> bool {
    let unsigned = tsig::without(found);
    made(key, found, |feed| {
        tsig::answer_input(request_mac, &unsigned, found.record(), feed)
    })
}

/// A later message of a stream: the prior MAC, each unsigned message since it, then the message.
fn later_made_by(key: &TsigKey, prior_mac: &[u8], unsigned: &[&[u8]], found: &Found<'_>) -> bool {
    let message = tsig::without(found);
    made(key, found, |feed| {
        tsig::prior_mac_input(prior_mac, &mut *feed)?;
        for wire in unsigned {
            feed(wire);
        }
        tsig::later_input(&message, found.record(), feed)
    })
}

/// The checks of one exchange of `fixture`.
fn check_exchange(fixture: &Fixture, exchange: &Exchange) {
    let place = format!("{} {}", fixture.file, exchange.case);
    let signer = exchange.client_key.as_ref().unwrap_or(&fixture.key);
    let server_key = fixture.key.tsig_key(&place);
    let client_key = signer.tsig_key(&place);
    let expected_transport = if exchange.case == "axfr" {
        "tcp"
    } else {
        "udp"
    };
    assert_eq!(exchange.transport, expected_transport, "{place}: transport");
    assert_eq!(
        exchange.client_key.is_some(),
        matches!(exchange.case.as_str(), "badsig" | "badkey"),
        "{place}: only BADSIG and BADKEY sign with a key of their own"
    );
    assert_eq!(
        exchange.skew.is_some(),
        exchange.case == "badtime",
        "{place}: only BADTIME has a skew"
    );

    let [(Sender::Client, request), answers @ ..] = exchange.messages.as_slice() else {
        panic!("{place}: the first message is not the request");
    };
    assert!(
        answers.iter().all(|(sender, _)| *sender == Sender::Server),
        "{place}: a request after the first message"
    );
    if exchange.case == "axfr" {
        assert!(
            answers.len() >= AXFR_MESSAGES,
            "{place}: {} messages, and an AXFR of several needs at least {AXFR_MESSAGES}",
            answers.len()
        );
    } else {
        assert_eq!(answers.len(), 1, "{place}: one answer");
    }

    // The request.
    let request_place = format!("{place} request");
    let (asked, request_found) = signed(request, &request_place);
    let record = request_found.record();
    assert_eq!(
        asked.flags.kind(),
        MessageKind::Query,
        "{request_place}: QR is set"
    );
    let opcode = if exchange.case == "update" {
        Opcode::UPDATE
    } else {
        Opcode::QUERY
    };
    assert_eq!(asked.flags.opcode(), opcode, "{request_place}: opcode");
    let question = asked
        .questions
        .first()
        .unwrap_or_else(|| panic!("{request_place}: no question"));
    assert_eq!(asked.questions.len(), 1, "{request_place}: one question");
    assert_eq!(
        question.name,
        Name::from_text(ZONE).expect("the zone reads"),
        "{request_place}: the question names the zone"
    );
    let qtype = if exchange.case == "axfr" {
        RecordType::AXFR
    } else {
        RecordType::SOA
    };
    assert_eq!(question.qtype, qtype, "{request_place}: the type asked");
    check_record(
        signer,
        fixture.fudge,
        asked.id,
        &request_found,
        &request_place,
    );
    assert_eq!(record.error(), TsigError::NOERROR, "{request_place}: Error");
    assert!(
        record.other_data().is_empty(),
        "{request_place}: Other Data"
    );
    assert_eq!(
        record.mac().len(),
        signer.algorithm.mac_len(),
        "{request_place}: MAC Size"
    );
    let gap = record.time_signed().abs_diff(exchange.time);
    if let Some(skew) = exchange.skew {
        assert!(
            gap > u64::from(fixture.fudge),
            "{request_place}: signed {gap} seconds from the time of the exchange, inside the fudge"
        );
        let expected = exchange
            .time
            .checked_add_signed(skew)
            .expect("the skew fits");
        assert!(
            record.time_signed().abs_diff(expected) <= SIGNED_WITHIN,
            "{request_place}: signed at {}, not at the time of the exchange and its skew {expected}",
            record.time_signed()
        );
    } else {
        assert!(
            gap <= SIGNED_WITHIN,
            "{request_place}: signed {gap} seconds from the time of the exchange"
        );
    }
    assert!(
        request_made_by(&client_key, &request_found),
        "{request_place}: the MAC is not the one of its key"
    );
    if exchange.case == "badsig" {
        assert!(
            !request_made_by(&server_key, &request_found),
            "{request_place}: the key of BIND made the MAC that BIND refused"
        );
    }
    assert_eq!(
        owner_has_pointer(request, &request_found),
        fixture.file == POINTER,
        "{request_place}: a key name as a pointer in the fixture pointer alone"
    );

    // The answers, in the chain of a stream (RFC 8945 section 5.3.1).
    let mut prior_mac = record.mac().to_vec();
    let mut unsigned: Vec<&[u8]> = Vec::new();
    for (index, (_, wire)) in answers.iter().enumerate() {
        let place = format!("{place} answer {index}");
        let message =
            Message::parse(wire).unwrap_or_else(|error| panic!("{place}: does not read: {error}"));
        assert_eq!(
            message.flags.kind(),
            MessageKind::Response,
            "{place}: QR is clear"
        );
        assert_eq!(message.id, asked.id, "{place}: the ID of the request");
        assert_eq!(message.flags.opcode(), opcode, "{place}: opcode");
        if index == 0 || !message.questions.is_empty() {
            assert_eq!(
                message
                    .questions
                    .first()
                    .map(|asked| (&asked.name, asked.qtype)),
                Some((&question.name, question.qtype)),
                "{place}: the question of the request"
            );
        }
        let code = match exchange.case.as_str() {
            "badtime" | "badsig" | "badkey" => Rcode::NOTAUTH,
            _ => Rcode::NOERROR,
        };
        assert_eq!(message.rcode(), code, "{place}: RCODE");
        let found = match tsig::find(wire) {
            Ok(Some(found)) => found,
            Ok(None) if exchange.case == "axfr" && index + 1 < answers.len() => {
                // RFC 8945 section 5.3.1 lets a stream leave out the record of up to 99
                // messages in a row. BIND signs each, so this does not happen today.
                unsigned.push(wire);
                continue;
            }
            Ok(None) => panic!("{place}: no TSIG record"),
            Err(fault) => panic!("{place}: the TSIG record is at fault: {fault}"),
        };
        check_record(signer, fixture.fudge, message.id, &found, &place);
        assert!(
            !owner_has_pointer(wire, &found),
            "{place}: BIND wrote the key name as a pointer"
        );
        let answer = found.record();
        let error = match exchange.case.as_str() {
            "badtime" => TsigError::BADTIME,
            "badsig" => TsigError::BADSIG,
            "badkey" => TsigError::BADKEY,
            _ => TsigError::NOERROR,
        };
        assert_eq!(answer.error(), error, "{place}: Error");
        if matches!(exchange.case.as_str(), "badsig" | "badkey") {
            // RFC 8945 sections 5.2.1 and 5.2.2: the answer is not signed.
            assert!(answer.mac().is_empty(), "{place}: a MAC on {error}");
            assert!(answer.other_data().is_empty(), "{place}: Other Data");
            assert!(
                answer.time_signed().abs_diff(exchange.time) <= SIGNED_WITHIN,
                "{place}: signed far from the time of the exchange"
            );
            continue;
        }
        assert_eq!(
            answer.mac().len(),
            fixture.key.algorithm.mac_len(),
            "{place}: MAC Size"
        );
        if exchange.case == "badtime" {
            // RFC 8945 section 5.2.3: the time of the server, in 48 bits.
            let other = answer.other_data();
            assert_eq!(other.len(), 6, "{place}: Other Data of BADTIME");
            assert_eq!(
                answer.time_signed(),
                record.time_signed(),
                "{place}: BADTIME echoes the Time Signed of the request"
            );
            let server_time = other
                .iter()
                .fold(0u64, |sum, &octet| (sum << 8) | u64::from(octet));
            assert!(
                server_time.abs_diff(exchange.time) <= SIGNED_WITHIN,
                "{place}: the time of BIND {server_time}, not the time of the exchange"
            );
        } else {
            assert!(answer.other_data().is_empty(), "{place}: Other Data");
            assert!(
                answer.time_signed().abs_diff(exchange.time) <= SIGNED_WITHIN,
                "{place}: signed far from the time of the exchange"
            );
        }
        let checks = if index == 0 {
            answer_made_by(&server_key, &prior_mac, &found)
        } else {
            later_made_by(&server_key, &prior_mac, &unsigned, &found)
        };
        assert!(checks, "{place}: the MAC is not the one of the key of BIND");
        prior_mac = answer.mac().to_vec();
        unsigned.clear();
    }
    assert!(
        unsigned.is_empty(),
        "{place}: the last message of the stream is not signed"
    );
}

/// The fields of a TSIG record that every message of an exchange shares.
fn check_record(signer: &Key, fudge: u16, id: u16, found: &Found<'_>, place: &str) {
    let record = found.record();
    assert_eq!(record.name(), &signer.name, "{place}: the key name");
    assert!(
        signer.algorithm.matches(record.algorithm()),
        "{place}: the algorithm name {} is not one of {}",
        record.algorithm(),
        signer.algorithm.name()
    );
    assert_eq!(record.fudge(), fudge, "{place}: Fudge");
    assert_eq!(record.original_id(), id, "{place}: Original ID");
}

#[test]
fn the_directory_holds_one_fixture_per_algorithm_and_the_pointer() {
    let mut found: Vec<String> = fixtures().into_iter().map(|fixture| fixture.file).collect();
    found.sort();
    let mut expected: Vec<String> = TsigAlgorithm::ALL
        .iter()
        .map(|algorithm| algorithm.name().to_string())
        .chain([POINTER.to_string()])
        .collect();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn each_key_makes_a_key_of_this_server() {
    for fixture in fixtures() {
        let place = &fixture.file;
        let key = &fixture.key;
        let made = key.tsig_key(place);
        assert_eq!(made.name(), &key.name, "{place}: the name");
        assert_eq!(made.algorithm(), key.algorithm, "{place}: the algorithm");
        // RFC 8945 section 8: a secret at least as long as the output of the hash.
        assert!(
            key.secret.len() >= key.algorithm.output_len(),
            "{place}: a secret of {} octets",
            key.secret.len()
        );
        let algorithm = if fixture.file == POINTER {
            TsigAlgorithm::HmacSha256.name()
        } else {
            fixture.file.as_str()
        };
        assert_eq!(
            key.algorithm.name(),
            algorithm,
            "{place}: the algorithm of its file"
        );
        assert_eq!(fixture.fudge, 300, "{place}: the fudge of the tools");
    }
}

#[test]
fn each_fixture_holds_its_cases_and_names_its_tools() {
    for fixture in fixtures() {
        let place = &fixture.file;
        let cases: Vec<(&str, &str)> = fixture
            .exchanges
            .iter()
            .map(|exchange| (exchange.case.as_str(), exchange.tool.as_str()))
            .collect();
        let server = fixture.tools.get("server").and_then(Value::as_str);
        let release = |tool: &str| {
            fixture
                .tools
                .get(tool)
                .and_then(Value::as_str)
                .and_then(|line| line.split_whitespace().nth(1))
        };
        assert!(
            server.is_some_and(|line| line.starts_with("BIND 9.20.")),
            "{place}: the server is BIND 9.20: {server:?}"
        );
        if fixture.file == POINTER {
            assert_eq!(cases, [("query", "dnspython")], "{place}: cases");
            let dnspython = fixture.tools.get("dnspython").and_then(Value::as_str);
            assert!(
                dnspython.is_some_and(|line| line.starts_with("dnspython ")),
                "{place}: the version of dnspython: {dnspython:?}"
            );
            assert_eq!(fixture.tools.len(), 2, "{place}: tools");
        } else {
            let expected: Vec<(&str, &str)> = CASES
                .iter()
                .map(|&case| (case, if case == "update" { "nsupdate" } else { "dig" }))
                .collect();
            assert_eq!(cases, expected, "{place}: cases");
            // dig and nsupdate are of the release of the server.
            assert_eq!(release("dig"), release("server"), "{place}: dig");
            assert_eq!(release("nsupdate"), release("server"), "{place}: nsupdate");
            assert_eq!(fixture.tools.len(), 3, "{place}: tools");
        }
    }
}

#[test]
fn each_exchange_reads_and_each_mac_is_made_by_its_key() {
    for fixture in fixtures() {
        for exchange in &fixture.exchanges {
            check_exchange(&fixture, exchange);
        }
    }
}

#[test]
fn the_key_name_of_the_pointer_fixture_reads_in_full() {
    let fixture = fixtures()
        .into_iter()
        .find(|fixture| fixture.file == POINTER)
        .expect("the fixture pointer");
    let (_, request) = &fixture.exchanges[0].messages[0];
    let (_, found) = signed(request, "pointer request");
    assert_eq!(found.record().name().to_string(), "xfr.example.test.");
    assert!(owner_has_pointer(request, &found));
}
