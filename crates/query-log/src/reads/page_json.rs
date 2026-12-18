//! The JSON of one page of `GET /api/queries`, as the route answers it: an object with `rows`
//! first, each row an object, and then the cursors and the counts of the page.
//!
//! The names, the order of the fields, the words and the rules of the fields that are left out
//! are those of the route. A test of the API crate holds the two together: the bytes of this
//! writer and those of the types of the route, for the same page.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::body::Write;
use crate::StoredRow;
use crate::cursor::{Direction, Logged, Order, Page, Position, Sort};

/// The writer of a page: the head, a part per row, and a tail with the cursors.
pub(crate) struct PageWriter {
    page: Page,
    order: Order,
}

impl PageWriter {
    pub(crate) const fn new(page: Page, order: Order) -> Self {
        Self { page, order }
    }
}

impl Write for PageWriter {
    fn parts(&self) -> usize {
        self.page.rows.len()
    }

    fn head(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"rows\":[");
    }

    fn part(&self, at: usize, out: &mut Vec<u8>) {
        if at > 0 {
            out.push(b',');
        }
        if let Some(logged) = self.page.rows.get(at) {
            json_into(out, &RowOut::of(logged));
        }
    }

    fn tail(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"],");
        let rest = Rest::of(&self.page, self.order);
        let start = out.len();
        json_into(out, &rest);
        // The rest is an object, so its first byte is `{`, which the head wrote already.
        out.remove(start);
    }
}

/// `value` as JSON at the end of `out`.
fn json_into(out: &mut Vec<u8>, value: &impl Serialize) {
    #[expect(
        clippy::expect_used,
        reason = "the types here hold text, numbers and lists alone, which JSON always writes"
    )]
    serde_json::to_writer(out, value).expect("a row of the query log writes as JSON");
}

/// The whole JSON of `page`, read in `order`, as one buffer: what the chunks of a body join to.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn page_json(page: Page, order: Order) -> Vec<u8> {
    let writer = PageWriter::new(page, order);
    let mut out = Vec::new();
    writer.head(&mut out);
    for at in 0..writer.parts() {
        writer.part(at, &mut out);
    }
    writer.tail(&mut out);
    out
}

/// An address as its text.
struct Address<'r>(&'r IpAddr);

impl Serialize for Address<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}

/// One row, in the fields of the route.
#[derive(Serialize)]
struct RowOut<'r> {
    id: i64,
    at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<Address<'r>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<&'r str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_group: Option<&'r str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    via: Option<Address<'r>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'r str>,
    qtype: u16,
    rcode: u16,
    answers: u32,
    elapsed_us: u64,
    source: &'static str,
    policy: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream: Option<&'r str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_group: Option<&'r str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_origin: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_list: Option<&'r str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_rule: Option<&'r str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_name: Option<&'r str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extended_errors: Option<&'r [u16]>,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<PathOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authoritative: Option<bool>,
}

impl<'r> RowOut<'r> {
    fn of(logged: &'r Logged) -> Self {
        let Logged { id, row } = logged;
        let StoredRow {
            at,
            client,
            client_name,
            client_group,
            via,
            name,
            qtype,
            rcode,
            answers,
            elapsed_us,
            source,
            upstream,
            // The route gives no DNSSEC state.
            dnssec: _,
            policy,
            block_group,
            block_origin,
            block_list,
            block_rule,
            block_name,
            chain,
            extended_errors,
            kind,
            path,
            transport,
            authoritative,
        } = row;
        Self {
            id: *id,
            at: *at,
            client: client.as_ref().map(Address),
            client_name: client_name.as_deref(),
            client_group: client_group.as_deref(),
            via: via.as_ref().map(Address),
            name: name.as_deref(),
            qtype: *qtype,
            rcode: *rcode,
            answers: *answers,
            elapsed_us: *elapsed_us,
            source: source.label(),
            policy: policy.label(),
            upstream: upstream.as_deref(),
            block_group: block_group.as_deref(),
            block_origin: block_origin.map(crate::BlockOrigin::label),
            block_list: block_list.as_deref(),
            block_rule: block_rule.as_deref(),
            block_name: block_name.as_deref(),
            // The column holds the list as JSON text, and the answer holds the list. Text that
            // does not read as a list of names is left out, as the route leaves it out.
            chain: chain
                .as_deref()
                .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok()),
            extended_errors: extended_errors.as_deref(),
            kind: kind.label(),
            // An object, for the reason that `chain` gives, and left out where it does not read.
            path: path
                .as_deref()
                .and_then(|text| serde_json::from_str::<PathOut>(text).ok()),
            transport: transport.map(tadoru_core::Transport::label),
            authoritative: *authoritative,
        }
    }
}

/// The path of an answer, as the column holds it and the route answers it.
#[derive(Serialize, Deserialize)]
struct PathOut {
    steps: Vec<StepOut>,
    left_out: u32,
}

/// One step of a path.
#[derive(Serialize, Deserialize)]
struct StepOut {
    server: String,
    protocol: Protocol,
    #[serde(skip_serializing_if = "Option::is_none")]
    zone: Option<String>,
    name: String,
    qtype: u16,
    answer: String,
    queries: u32,
    elapsed_us: u64,
    #[serde(rename = "for")]
    purpose: Purpose,
}

/// The words of the transport of a step: a word that this build does not know leaves the path
/// out, as the route does.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    H3,
}

/// The words of why the server asked.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Purpose {
    Answer,
    Lookup,
    Chain,
    Probe,
}

/// The fields of the page after its rows.
#[derive(Serialize)]
struct Rest {
    dropped_in_range: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<String>,
    after: String,
    caught_up: bool,
    limit: usize,
    sort: &'static str,
    order: &'static str,
    unreadable: u64,
}

impl Rest {
    fn of(page: &Page, order: Order) -> Self {
        Self {
            dropped_in_range: page.dropped_in_range,
            before: page.before.map(before_text),
            after: format!("v1.{}", page.after),
            caught_up: page.caught_up,
            limit: page.limit,
            sort: sort_word(order.sort),
            order: direction_word(order.direction),
            unreadable: page.unreadable,
        }
    }
}

/// The text of a `before` cursor: `v1.at.id.ceiling` newest first, and
/// `v2.sort.order.value.at.id.ceiling` in every other order.
fn before_text(position: Position) -> String {
    let Position {
        order,
        value,
        at,
        id,
        ceiling,
    } = position;
    if order == Order::NEWEST_FIRST {
        return format!("v1.{at}.{id}.{ceiling}");
    }
    // A time sort reads `at` alone, so its value is `at` again, and a cursor has one spelling.
    let value = match order.sort {
        Sort::Time => at,
        Sort::Duration => value,
    };
    format!(
        "v2.{}.{}.{value}.{at}.{id}.{ceiling}",
        sort_word(order.sort),
        direction_word(order.direction)
    )
}

const fn sort_word(sort: Sort) -> &'static str {
    match sort {
        Sort::Time => "time",
        Sort::Duration => "duration",
    }
}

const fn direction_word(direction: Direction) -> &'static str {
    match direction {
        Direction::Descending => "desc",
        Direction::Ascending => "asc",
    }
}
