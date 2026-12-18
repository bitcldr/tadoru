//! Seeded pages of every shape for the tests of the JSON of a page, here and in the tests of the
//! API crate: every field set and left out, text that JSON escapes, a chain and a path that read
//! and that do not, and each order with and without `before`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::cursor::{Direction, Logged, Order, Page, Position, Sort};
use crate::{BlockOrigin, Kind, PolicyState, Source, StoredRow};

/// The orders of a page.
const ORDERS: [Order; 4] = [
    Order::NEWEST_FIRST,
    Order {
        sort: Sort::Time,
        direction: Direction::Ascending,
    },
    Order {
        sort: Sort::Duration,
        direction: Direction::Descending,
    },
    Order {
        sort: Sort::Duration,
        direction: Direction::Ascending,
    },
];

/// The transports of a row.
const TRANSPORTS: [tadoru_core::Transport; 6] = [
    tadoru_core::Transport::Udp,
    tadoru_core::Transport::Tcp,
    tadoru_core::Transport::Tls,
    tadoru_core::Transport::Https,
    tadoru_core::Transport::Quic,
    tadoru_core::Transport::Http3,
];

/// The kinds of rule that block.
const ORIGINS: [BlockOrigin; 6] = [
    BlockOrigin::Source,
    BlockOrigin::Baseline,
    BlockOrigin::Group,
    BlockOrigin::Regex,
    BlockOrigin::Canary,
    BlockOrigin::PrivateRelay,
];

/// Pieces of text that JSON writes as they are, as an escape, or as more than one byte.
const PIECES: [&str; 12] = [
    "example", "com.", "\"", "\\", "\n", "\u{1}", "\u{7f}", "é", "\u{2028}", "日本", "\\195", "/",
];

/// A page of the seed `seed`, and the order that it was read in. Up to `most_rows` rows, and
/// text of up to `most_text` characters in a field.
pub fn seeded_page(seed: u64, most_rows: usize, most_text: usize) -> (Page, Order) {
    let mut rng = StdRng::seed_from_u64(seed);
    let order = ORDERS[rng.random_range(0..ORDERS.len())];
    let count = rng.random_range(0..=most_rows);
    let rows = (0..count)
        .map(|n| Logged {
            id: rng.random_range(1..i64::MAX) - i64::try_from(n).unwrap_or(0),
            row: row(&mut rng, most_text),
        })
        .collect();
    let before = rng.random_bool(0.6).then(|| {
        let order = ORDERS[rng.random_range(0..ORDERS.len())];
        Position {
            order,
            value: rng.random(),
            at: rng.random(),
            id: rng.random(),
            ceiling: rng.random(),
        }
    });
    let page = Page {
        rows,
        before,
        after: rng.random(),
        caught_up: rng.random(),
        limit: rng.random_range(1..=crate::cursor::MAX_PAGE),
        dropped_in_range: rng.random(),
        unreadable: rng.random(),
    };
    (page, order)
}

fn row(rng: &mut StdRng, most_text: usize) -> StoredRow {
    StoredRow {
        at: rng.random(),
        client: maybe(rng, address),
        client_name: maybe(rng, |rng| text(rng, most_text)),
        client_group: maybe(rng, |rng| text(rng, most_text)),
        via: maybe(rng, address),
        name: maybe(rng, |rng| text(rng, most_text)),
        qtype: rng.random(),
        rcode: rng.random(),
        answers: rng.random(),
        elapsed_us: rng.random(),
        source: Source::ALL[rng.random_range(0..Source::ALL.len())],
        upstream: maybe(rng, |rng| text(rng, most_text)),
        dnssec: maybe(rng, |rng| text(rng, most_text)),
        policy: PolicyState::ALL[rng.random_range(0..PolicyState::ALL.len())],
        block_group: maybe(rng, |rng| text(rng, most_text)),
        block_origin: maybe(rng, |rng| ORIGINS[rng.random_range(0..ORIGINS.len())]),
        block_list: maybe(rng, |rng| text(rng, most_text)),
        block_rule: maybe(rng, |rng| text(rng, most_text)),
        block_name: maybe(rng, |rng| text(rng, most_text)),
        chain: maybe(rng, |rng| chain(rng, most_text)),
        extended_errors: maybe(rng, |rng| {
            let count = rng.random_range(0..5);
            (0..count).map(|_| rng.random()).collect()
        }),
        kind: if rng.random() {
            Kind::Query
        } else {
            Kind::Update
        },
        path: maybe(rng, |rng| path(rng, most_text)),
        transport: maybe(rng, |rng| TRANSPORTS[rng.random_range(0..TRANSPORTS.len())]),
        authoritative: maybe(rng, |rng| rng.random()),
    }
}

fn maybe<T>(rng: &mut StdRng, make: impl FnOnce(&mut StdRng) -> T) -> Option<T> {
    rng.random_bool(0.7).then(|| make(rng))
}

fn address(rng: &mut StdRng) -> IpAddr {
    if rng.random() {
        IpAddr::V4(Ipv4Addr::from(rng.random::<u32>()))
    } else {
        IpAddr::V6(Ipv6Addr::from(rng.random::<u128>()))
    }
}

/// Text of up to `most` characters, mostly short, sometimes long.
fn text(rng: &mut StdRng, most: usize) -> String {
    let length = if rng.random_bool(0.1) {
        rng.random_range(0..=most)
    } else {
        rng.random_range(0..=most.min(24))
    };
    let mut out = String::new();
    while out.chars().count() < length {
        out.push_str(PIECES[rng.random_range(0..PIECES.len())]);
    }
    out
}

/// The text of a chain: a list of names as JSON, or text that does not read as one.
fn chain(rng: &mut StdRng, most: usize) -> String {
    match rng.random_range(0..5) {
        0 => String::from("not a list"),
        1 => String::from("[1, 2]"),
        _ => {
            let count = rng.random_range(0..4);
            let names: Vec<String> = (0..count).map(|_| text(rng, most.min(64))).collect();
            serde_json::to_string(&names).unwrap_or_default()
        }
    }
}

/// The text of a path: a path as JSON, one with a word that this build does not know, one with a
/// field more, or text that does not read.
fn path(rng: &mut StdRng, most: usize) -> String {
    const PROTOCOLS: [&str; 6] = ["udp", "tcp", "tls", "https", "quic", "h3"];
    const PURPOSES: [&str; 4] = ["answer", "lookup", "chain", "probe"];
    let broken = rng.random_range(0..8);
    if broken == 0 {
        return String::from("{\"steps\":");
    }
    let count = rng.random_range(0..4);
    let steps: Vec<serde_json::Value> = (0..count)
        .map(|_| {
            let protocol = if broken == 1 {
                "carrier-pigeon"
            } else {
                PROTOCOLS[rng.random_range(0..PROTOCOLS.len())]
            };
            let mut step = serde_json::json!({
                "server": text(rng, most.min(64)),
                "protocol": protocol,
                "name": text(rng, most.min(64)),
                "qtype": rng.random::<u16>(),
                "answer": text(rng, 12),
                "queries": rng.random::<u32>(),
                "elapsed_us": rng.random::<u64>(),
                "for": PURPOSES[rng.random_range(0..PURPOSES.len())],
            });
            if rng.random() {
                step["zone"] = serde_json::Value::String(text(rng, 32));
            }
            if broken == 2 {
                step["later"] = serde_json::Value::Bool(true);
            }
            step
        })
        .collect();
    serde_json::json!({ "steps": steps, "left_out": rng.random::<u32>() }).to_string()
}
