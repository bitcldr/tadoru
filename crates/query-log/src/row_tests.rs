//! The row of the query log and the privacy settings: what a written row holds with each switch
//! off, at the constructor and at the writer, the columns it writes, and its `Debug`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::time::Duration;

use dns_proto::Rcode;
use tadoru_core::{ClientName, Transport, UnixMillis};

use crate::testing as t;
use crate::{BlockOrigin, Kind, PolicyState, Privacy, QueryFacts, QueryRow, Source};
use crate::{MAX_CHAIN_TEXT, MAX_NAME_TEXT, MAX_PATH_TEXT, MAX_ROW_TEXT, MAX_RULE_TEXT};

const NAMES_OFF: Privacy = Privacy {
    store_names: false,
    store_clients: true,
};

/// The marker of every fact that `store_names` covers.
const NAME: &str = "hidden-name";

/// The markers of every fact that `store_clients` covers: the client and group names, and the
/// address and the relay, as text and as the bytes that their columns hold, in the hex of
/// [`columns`].
const CLIENT: [&str; 5] = [
    "hidden-client",
    "192.0.2.77",
    "198.51.100.77",
    "c000024d",
    "c633644d",
];

/// A row with every fact set, the facts of each switch holding its marker. Every field by name,
/// with no `..`, so a new fact does not build until this sets it.
fn marked() -> QueryFacts<'static> {
    QueryFacts {
        at: UnixMillis::new(1_000),
        client: Some(IpAddr::from([192, 0, 2, 77])),
        client_name: Some(t::client("hidden-client")),
        client_group: Some(t::group("hidden-client")),
        via: Some(IpAddr::from([198, 51, 100, 77])),
        name: Some(t::name("www.hidden-name.example.")),
        qtype: t::qtype(1),
        rcode: Rcode::NXDOMAIN,
        answers: 1,
        elapsed: Duration::from_micros(250),
        source: Source::Blocked,
        upstream: Some(t::upstream("dns.hidden-name.example:853")),
        dnssec: Some(t::dnssec("bogus")),
        policy: PolicyState::Applied,
        block_group: Some(t::group("hidden-client")),
        block_origin: Some(BlockOrigin::Source),
        block_list: Some(String::from("ads")),
        block_rule: Some(String::from("*.hidden-name.example")),
        block_name: Some(String::from("cdn.hidden-name.example.")),
        chain: Some(String::from("[\"www.hidden-name.example.\"]")),
        extended_errors: Some(t::codes(vec![15])),
        kind: Kind::Query,
        path: Some(String::from(
            "{\"steps\":[{\"zone\":\"hidden-name.example.\"}]}",
        )),
        transport: Some(Transport::Https),
        authoritative: Some(false),
    }
}

/// Every column of every row of the store, by name, as text: a blob in hex as `x'..'`, and `NULL`.
#[allow(
    clippy::let_and_return,
    reason = "the rows borrow the statement, which has to outlive them"
)]
/// The `Debug` of the facts and of a row says which covered fact is there and shows none of them,
/// whatever the switches say, and so does the message of a failed assertion of two rows. The name
/// of the question is a `Name`, whose own `Debug` writes its wire bytes as numbers and not the
/// text that the markers find, so the group of the names is matched whole, and no text holds a
/// `Name` or the numbers of the marker. Breaks: derive `Debug` for `QueryRow`, `QueryFacts`,
/// `NameFacts` or `ClientFacts`; print the name in the field `name` of the `Debug` of
/// `NameFacts` or of `QueryFacts`.
#[test]
fn the_debug_of_a_row_holds_no_name_and_no_client() {
    let facts = marked();
    let row = QueryRow::new(marked(), Privacy::STORE_ALL);
    let other = QueryRow::new(marked(), NAMES_OFF);
    let texts = [
        format!("{facts:?}"),
        format!("{row:?}"),
        format!("{row:#?}"),
        format!("{other:?}"),
    ];
    let failed = std::panic::catch_unwind(|| assert_eq!(row, other)).unwrap_err();
    let message = failed.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(
        message.contains("QueryRow"),
        "the assertion did not fail on the rows: {message}"
    );
    // The octets of the marker as the `Debug` of a slice of bytes writes them.
    let numbers = format!("{:?}", NAME.as_bytes());
    let numbers = numbers.trim_matches(['[', ']']);
    for text in texts.iter().chain([&message]) {
        assert!(!text.contains(NAME), "{text}");
        for name in ["Name {", "bytes:", numbers] {
            assert!(!text.contains(name), "{name} in {text}");
        }
        for marker in CLIENT {
            assert!(!text.contains(marker), "{text}");
        }
        assert!(text.contains("<held>") || text.contains("None"), "{text}");
    }
    assert!(
        texts[0].contains("via: <held>, name: <held>, qtype:"),
        "{}",
        texts[0]
    );
    assert!(
        texts[1].contains(
            "names: Some(NameFacts { name: <held>, upstream: <held>, block_rule: <held>, \
             block_name: <held>, chain: <held>, path: <held> })"
        ),
        "{}",
        texts[1]
    );
}

/// A vector of codes past the bound is rebuilt, by the constructor and by `with_answer`, so the row
/// in the queue holds 64 codes and no buffer for more. Break: `truncate` it in place, and the
/// capacity of 10,000 stays.
#[test]
fn a_long_vector_of_codes_keeps_no_buffer_past_the_bound() {
    let many = || t::codes(vec![15; 10_000]);
    let made = QueryRow::new(
        QueryFacts {
            extended_errors: Some(many()),
            ..t::facts(1, 1, 0, Source::Forwarded)
        },
        Privacy::STORE_ALL,
    );
    let answered = t::row(t::facts(1, 6, 0, Source::Local)).with_answer(
        UnixMillis::new(2),
        Rcode::REFUSED,
        Duration::from_millis(1),
        many(),
    );
    for (road, row) in [("new", &made), ("with_answer", &answered)] {
        let codes = row.extended_errors.as_ref().unwrap();
        assert_eq!(codes.len(), crate::MAX_ROW_CODES, "{road}");
        assert!(
            codes.capacity() <= crate::MAX_ROW_CODES,
            "{road} kept a buffer of {}",
            codes.capacity()
        );
    }
}

/// The doc tests of `QueryRow` refuse to build where a caller outside the crate sets a field.
/// Here, inside the crate, the same lines build, so the doc tests fail on the privacy of the
/// fields alone and not on a field that is gone or a syntax that changed.
#[test]
fn the_lines_of_the_doc_tests_build_inside_the_crate() {
    let facts = QueryFacts::new(UnixMillis::new(0), None, Rcode::NOERROR, Source::Cache);
    let row = QueryRow::new(facts, Privacy::STORE_ALL);
    let mut moved = QueryRow {
        at: UnixMillis::new(1),
        ..row
    };
    moved.names = None;
    moved.at = UnixMillis::new(2);
    assert_eq!(
        (moved.at, moved.names.is_none()),
        (UnixMillis::new(2), true)
    );
}

/// A small generator of a fixed sequence, so a failure names the same name on every run.
struct Sequence(u64);

impl Sequence {
    fn next(&mut self) -> u64 {
        // xorshift64
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % bound as u64).unwrap()
    }
}

/// The octets a label of a test name draws from: letters of both cases, digits, each byte that
/// the presentation form escapes with a backslash, the controls, a space, and bytes past ASCII.
const OCTETS: &[u8] = b"AZaz09-_.\\\"();@$ \x00\x01\x1f\x7f\x80\xc3\xdc\xff";

/// A name in wire form of up to 255 octets, its labels drawn from `sequence`, the root among them.
fn wire_name(sequence: &mut Sequence) -> dns_proto::Name<'static> {
    let mut wire = Vec::new();
    let labels = sequence.below(6);
    for _ in 0..labels {
        let room = dns_proto::Name::MAX_WIRE - 1 - wire.len();
        if room < 2 {
            break;
        }
        let length = 1 + sequence.below(63.min(room - 1));
        wire.push(u8::try_from(length).unwrap());
        for _ in 0..length {
            let octet = match sequence.below(3) {
                0 => OCTETS[sequence.below(OCTETS.len())],
                _ => u8::try_from(sequence.below(256)).unwrap(),
            };
            wire.push(octet);
        }
    }
    wire.push(0);
    dns_proto::Name::parse(&wire, 0).unwrap().0.into_owned()
}

/// The names of the tests below: the root, the longest name in its longest form, each octet at
/// the start, the middle and the end of a label, and many drawn from a fixed sequence.
fn many_names() -> Vec<dns_proto::Name<'static>> {
    let mut names = vec![dns_proto::Name::root(), t::longest_name(7)];
    for octet in 0..=u8::MAX {
        for wire in [
            vec![1, octet, 0],
            vec![3, b'A', octet, b'z', 0],
            vec![2, b'Q', octet, 4, b'T', b'e', b's', b'T', 0],
        ] {
            names.push(dns_proto::Name::parse(&wire, 0).unwrap().0.into_owned());
        }
    }
    let mut sequence = Sequence(0x9e37_79b9_7f4a_7c15);
    names.extend((0..20_000).map(|_| wire_name(&mut sequence)));
    names
}

/// The text that the column held before the row kept the wire bytes: the constructor wrote the
/// presentation form and cut it to the bound of a name, and the writer folded the ASCII letters,
/// borrowing where nothing folds. A twin of that code, kept here to compare with.
fn text_before(name: &dns_proto::Name<'_>) -> String {
    let mut text = Some(name.to_string());
    crate::cut(&mut text, crate::MAX_NAME_TEXT);
    let text = text.unwrap();
    let lowered: std::borrow::Cow<'_, str> = if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(text.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(&text)
    };
    lowered.into_owned()
}

/// For any name, the text that the writer binds is the ASCII lower case of its presentation form,
/// byte for byte the text that the column held before, through one buffer for every name as the
/// writer keeps it for a batch. Breaks: drop the fold in `name_text`, and an upper case letter
/// stays; drop the clear of its buffer, and the second name holds the first.
#[test]
fn the_writer_binds_the_text_of_before_for_any_name() {
    let mut buffer = String::new();
    for name in many_names() {
        let before = text_before(&name);
        assert_eq!(before, name.to_string().to_ascii_lowercase(), "{before}");
        let bound = crate::row::name_text(&name, &mut buffer);
        assert_eq!(bound.as_bytes(), before.as_bytes(), "{before}");
    }
}

/// A forwarded row of `client` asking for `name`, for the tests of the cuts of the texts.
fn cut_row(at: i64, client: &str, name: &str) -> QueryFacts<'static> {
    QueryFacts {
        client: Some(client.parse().unwrap()),
        name: Some(t::name(name)),
        answers: 1,
        elapsed: Duration::from_micros(1234),
        ..t::facts(at, 1, 0, Source::Forwarded)
    }
}

/// Every string a caller hands over is cut to the bound before it joins the queue, and a
/// typed fact is bounded by its type: the longest name, a client or group name of its most
/// octets, an upstream and a state word are stored whole.
///
/// The bound is what makes a full queue bound memory, so a column added without a
/// `cut` is a column a caller can fill the queue with. `client_name` was that column
/// for one revision of this file. Found by review. The path is left out whole past its
/// bound, because a cut would leave JSON that does not parse. Break: drop a `cut` from
/// `QueryRow::new`, and its column comes back whole.
#[test]
fn a_caller_cannot_queue_a_string_past_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let running = t::shown_soon_on_disk(dir.path(), Privacy::STORE_ALL);
    // Past the wider of the two bounds, so one string tests every column of text.
    let huge = "a".repeat(MAX_CHAIN_TEXT * 2);
    let most = "a".repeat(ClientName::MAX);

    running.log.record_stamped(t::row(QueryFacts {
        client: Some(std::net::IpAddr::from([192, 0, 2, 10])),
        name: Some(t::longest_name(0)),
        client_name: Some(t::client(&most)),
        client_group: Some(t::group(&most)),
        upstream: Some(t::upstream(&format!("{}.example:853", "h".repeat(63)))),
        dnssec: Some(t::dnssec("indeterminate")),
        block_group: Some(t::group(&most)),
        block_list: Some(huge.clone()),
        block_rule: Some(huge.clone()),
        block_name: Some(huge.clone()),
        chain: Some(huge.clone()),
        // Past the bound of the path, which is left out whole rather than cut.
        path: Some("a".repeat(MAX_PATH_TEXT + 1)),
        ..t::facts(1_000, 1, 0, Source::Forwarded)
    }));
    let rows = t::rows_on_disk(dir.path(), running, Privacy::STORE_ALL, 1);
    assert_eq!(rows.len(), 1);
    let stored = &rows[0];
    for (column, held, whole) in [
        ("name", stored.name.as_deref(), 1004),
        (
            "client_name",
            stored.client_name.as_deref(),
            ClientName::MAX,
        ),
        (
            "client_group",
            stored.client_group.as_deref(),
            ClientName::MAX,
        ),
        ("upstream", stored.upstream.as_deref(), 63 + 12),
        ("dnssec", stored.dnssec.as_deref(), "indeterminate".len()),
        (
            "block_group",
            stored.block_group.as_deref(),
            ClientName::MAX,
        ),
    ] {
        assert_eq!(
            held.map(str::len),
            Some(whole),
            "{column} was not stored whole"
        );
    }
    assert_eq!(
        stored.block_list.as_deref().map(str::len),
        Some(MAX_ROW_TEXT),
        "block_list was not cut to the bound"
    );
    assert_eq!(
        stored.block_name.as_deref().map(str::len),
        Some(MAX_NAME_TEXT),
        "block_name was not cut to the name bound"
    );
    assert_eq!(stored.chain.as_deref().map(str::len), Some(MAX_CHAIN_TEXT));
    assert_eq!(stored.path, None, "a path past its bound was queued");
    // The rule holds a pattern, which is longer than a name.
    assert_eq!(
        stored.block_rule.as_deref().map(str::len),
        Some(MAX_RULE_TEXT)
    );
}

/// A rule as long as a pattern can be is stored whole.
///
/// The row bound cut it at 512 bytes, so two patterns that share a first half were one row
/// that names neither of them. Found by review.
#[test]
fn a_rule_the_length_of_a_pattern_is_not_cut() {
    let dir = tempfile::tempdir().unwrap();
    let running = t::shown_soon_on_disk(dir.path(), Privacy::STORE_ALL);
    let pattern = format!("^{}$", "a".repeat(MAX_RULE_TEXT - 2));

    running.log.record_stamped(t::row(QueryFacts {
        block_rule: Some(pattern.clone()),
        ..cut_row(1_000, "192.0.2.10", "ads.example.com")
    }));
    let rows = t::rows_on_disk(dir.path(), running, Privacy::STORE_ALL, 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].block_rule.as_deref(), Some(&*pattern));
}

/// A name as long as its presentation form goes is stored whole.
///
/// The row bound cut a name at 512 characters, and a name of escaped bytes is about two
/// thousand. So the column named half a name, and a cut inside `\255` named a different one.
/// The alias chain column made that worse: a chain too long for its own bound is left out,
/// and the row's fallback is this column. Found by review.
#[test]
fn a_name_the_length_of_its_escaped_form_is_not_cut() {
    let dir = tempfile::tempdir().unwrap();
    let running = t::shown_soon_on_disk(dir.path(), Privacy::STORE_ALL);
    // The longest name there is, in its longest form. A name is 255 wire bytes, and four
    // labels of 63, 63, 63 and 61 bytes spend all of them with their length bytes and the
    // root. Each of those 250 bytes writes as four characters, and the dots and the trailing
    // dot add four more, which is 1004.
    //
    // The first version built 999 characters and left the trailing dot off, so a bound
    // reduced to 1000 passed it while cutting a real name inside an escape. Found by review.
    let labels = [63, 63, 63, 61].map(|bytes| "\\000".repeat(bytes));
    let escaped = format!("{}.", labels.join("."));
    assert_eq!(escaped.len(), 1004, "the longest a name reaches");
    assert!(
        escaped.len() > MAX_ROW_TEXT,
        "past the bound of a short column"
    );
    assert!(
        escaped.len() <= MAX_NAME_TEXT,
        "the name bound holds the longest name whole"
    );

    running.log.record_stamped(t::row(QueryFacts {
        block_name: Some(escaped.clone()),
        ..cut_row(1_000, "192.0.2.10", &escaped)
    }));
    let rows = t::rows_on_disk(dir.path(), running, Privacy::STORE_ALL, 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name.as_deref(), Some(&*escaped));
    assert_eq!(rows[0].block_name.as_deref(), Some(&*escaped));
}

/// A path past [`MAX_PATH_TEXT`] is left out whole, and not cut into JSON that does not parse.
/// A path at the bound is kept as it is. The writer of the path keeps under the bound, so this
/// is the net under a bug. Breaks: `cut` the path, and the long one is stored at the bound.
/// Compare with `>=`, and the path at the bound is lost.
#[test]
fn a_path_past_the_bound_is_left_out_whole() {
    let dir = tempfile::tempdir().unwrap();
    let running = t::shown_soon_on_disk(dir.path(), Privacy::STORE_ALL);
    // JSON of exactly `length` bytes, which parses whole and not once cut.
    let path = |length: usize| {
        let frame = r#"{"steps":[],"left_out":0,"pad":""}"#.len();
        format!(
            r#"{{"steps":[],"left_out":0,"pad":"{}"}}"#,
            "a".repeat(length - frame)
        )
    };
    assert_eq!(path(MAX_PATH_TEXT).len(), MAX_PATH_TEXT);
    running.log.record_stamped(t::row(QueryFacts {
        path: Some(path(MAX_PATH_TEXT)),
        ..t::facts(1000, 1, 0, Source::Recursed)
    }));
    running.log.record_stamped(t::row(QueryFacts {
        path: Some(path(MAX_PATH_TEXT + 1)),
        ..t::facts(2000, 1, 0, Source::Recursed)
    }));
    let rows = t::rows_on_disk(dir.path(), running, Privacy::STORE_ALL, 2);
    assert_eq!(rows.len(), 2, "both rows are written");
    assert_eq!(rows[0].at, 2000);
    assert_eq!(rows[0].path, None, "a path past the bound was kept");
    assert_eq!(rows[1].path.as_deref(), Some(path(MAX_PATH_TEXT).as_str()));
}
