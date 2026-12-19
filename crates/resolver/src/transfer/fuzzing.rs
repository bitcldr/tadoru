//! The fuzz target `transfer_in`: [`UpstreamClient::transfer`] against a fake primary on
//! loopback, over TCP. The checks live here rather than in `fuzz/`, so that `cargo test` runs every
//! seed through them, with no nightly toolchain.
//!
//! An input is seven control bytes, then the octets that the primary sends:
//!
//! - The first byte: bit 0 asks IXFR, else AXFR. Bit 1 asks with an OPT record. Bit 2 makes the
//!   limits of the reader tight. Bit 3 keeps the ID of the input in each frame after the first.
//! - Four bytes of the serial of the copy, which an IXFR carries.
//! - Two bytes of the length of the octets of the first connection. The octets after them go out
//!   on a second connection.
//!
//! The model cuts the octets of each connection into frames by their length of two octets, as the
//! client reads them, and a frame cut short ends the stream. It reads them through [`Reader`], with
//! `finish` at the end of the stream, and applies the retry of [`UpstreamClient::transfer`]: a first
//! message of FORMERR or NOTIMP to a query with an OPT record asks once more with none. So the model
//! gives the outcome and the connections that the client must open, one or two.
//!
//! The model reads with the IDs of the queries. The client picks each ID, and [`Reader::read`]
//! parses a message before it checks its ID, so a name that points into the ID can parse under one
//! ID and fail under another. So the ID decides the outcome, and the connections too.
//!
//! The fake primary is a future joined with the client in the same task, so no part of it outlives
//! the input. It binds a listener of its own, and reads the query of each connection, each within
//! [`ACCEPT_WAIT`]. It sends the octets of its connection with the ID of that query in each whole
//! frame, so the frames get past the check of the ID, and shuts its side. Where bit 3 is set, only
//! the first frame of each connection gets the ID. After its first connection, the fake runs the
//! model with the ID of the first query, and accepts a second connection only where the model
//! retries. After the client returned, no connection waits to be accepted.
//!
//! What the target holds:
//!
//! - The transfer ends before its deadline, and it gives the outcome of the model: a whole answer
//!   equal to the one of the model, or a refusal of the stream with the same error of the reader.
//! - EDNS EXPIRE is the value of a first message that carries it with four octets, to a query with
//!   an OPT record, and none otherwise. The answer says whether its query carried an OPT record.
//! - Each query is AXFR or IXFR of the apex in class IN, with RD clear, the SOA of the copy in the
//!   authority section of an IXFR, and an OPT record that asks for EDNS EXPIRE only where the ask
//!   carries one: on the first connection, and only there.
//! - The counter of the octets counts each message that the client read, and nothing else.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{Class, Expire, Message, Name, RData, Rcode, RecordType, Serial};
use metrics::{Counter, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::{Received, TransferAsk, TransferFailed};
use crate::client::UpstreamClient;
use crate::telemetry::SECONDARY_TRANSFER_OCTETS;

/// The control bytes before the octets of the primary.
const CONTROL: usize = 7;

/// The longest wait of the fake for a connection that the model predicts, and for its query.
const ACCEPT_WAIT: Duration = Duration::from_secs(2);

/// The deadline of the transfer. The fake shuts its side after its octets, so no input waits for
/// it.
const DEADLINE: Duration = Duration::from_secs(5);

/// The limits of the reader, the default ones and the tight ones.
const LIMITS: Limits = Limits {
    records: 1_000,
    messages: 1_000,
    octets: 1 << 20,
};
const TIGHT: Limits = Limits {
    records: 3,
    messages: 2,
    octets: 512,
};

/// The apex that every input asks.
fn apex() -> Option<Name<'static>> {
    Name::from_text("example.test.")
}

/// What a transfer of an input gave, for the seeds to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The ID of the query of each connection.
    pub ids: Vec<u16>,
    /// The answer, or the error of the reader that refused the stream.
    pub outcome: Result<Transferred, TransferError>,
    /// The seconds of EDNS EXPIRE of the answer.
    pub expire: Option<u32>,
    /// Whether the query of the answer carried an OPT record.
    pub edns: bool,
    /// The connections that the client opened.
    pub connections: usize,
}

/// One input, as its control bytes read.
struct Input<'a> {
    ixfr: bool,
    edns: bool,
    /// Only the first frame of each connection gets the ID of its query.
    first_alone: bool,
    limits: Limits,
    copy: Serial,
    streams: [&'a [u8]; 2],
}

impl<'a> Input<'a> {
    fn read(data: &'a [u8]) -> Option<Self> {
        let (control, octets) = data.split_at_checked(CONTROL)?;
        let flags = control[0];
        let copy = u32::from_be_bytes([control[1], control[2], control[3], control[4]]);
        let first = usize::from(u16::from_be_bytes([control[5], control[6]])).min(octets.len());
        let (one, two) = octets.split_at(first);
        Some(Self {
            ixfr: flags & 1 == 1,
            edns: flags & 2 == 2,
            first_alone: flags & 8 == 8,
            limits: if flags & 4 == 4 { TIGHT } else { LIMITS },
            copy: Serial::new(copy),
            streams: [one, two],
        })
    }

    fn mode(&self) -> Mode {
        match self.ixfr {
            true => Mode::Ixfr {
                serial: self.copy,
                datagram: false,
            },
            false => Mode::Axfr,
        }
    }
}

/// The whole frames of `octets`, in order, each after its length of two octets. A frame cut short
/// ends them, as the end of the stream inside a frame does for the client.
fn frames(octets: &[u8]) -> Vec<&[u8]> {
    let mut frames = Vec::new();
    let mut rest = octets;
    while let Some((length, after)) = rest.split_first_chunk::<2>() {
        let Some((frame, next)) = after.split_at_checked(usize::from(u16::from_be_bytes(*length)))
        else {
            break;
        };
        frames.push(frame);
        rest = next;
    }
    frames
}

/// `frame` with the ID `id`, where it holds one.
fn with_id(frame: &[u8], id: u16) -> Vec<u8> {
    let mut frame = frame.to_vec();
    if let Some(head) = frame.first_chunk_mut::<2>() {
        *head = id.to_be_bytes();
    }
    frame
}

/// What the model gives for one connection: the outcome of the reader, the EDNS EXPIRE of the first
/// message where it was asked, and the messages that the client read with their octets.
struct Modelled {
    outcome: Result<Transferred, TransferError>,
    expire: Option<u32>,
    messages: usize,
    octets: u64,
}

/// The seconds of EDNS EXPIRE with four octets in `message`.
fn expire_in(message: &[u8]) -> Option<u32> {
    let parsed = Message::parse(message).ok()?;
    match parsed.edns.as_ref()?.expire() {
        Some(Expire::Seconds(seconds)) => Some(seconds),
        _ => None,
    }
}

/// The reader over the frames of `octets` with the ID `id`, in `mode` under `limits`, as the client
/// reads them.
fn modelled(octets: &[u8], input: &Input<'_>, edns: bool, id: u16) -> Modelled {
    let Some(apex) = apex() else {
        return Modelled {
            outcome: Err(TransferError::Unfinished),
            expire: None,
            messages: 0,
            octets: 0,
        };
    };
    let mut reader = Reader::new(id, apex, input.mode(), input.limits);
    let mut expire = None;
    let mut read = 0u64;
    let mut messages = 0;
    for (place, frame) in frames(octets).into_iter().enumerate() {
        let frame = match place > 0 && input.first_alone {
            true => frame.to_vec(),
            false => with_id(frame, id),
        };
        read += frame.len() as u64;
        messages += 1;
        let step = reader.read(&frame);
        if place == 0 && edns && step.is_ok() {
            expire = expire_in(&frame);
        }
        match step {
            Ok(Step::More(next)) => reader = next,
            Ok(Step::Done(transferred)) => {
                return Modelled {
                    outcome: Ok(transferred),
                    expire,
                    messages,
                    octets: read,
                };
            }
            Err(error) => {
                return Modelled {
                    outcome: Err(error),
                    expire: None,
                    messages,
                    octets: read,
                };
            }
        }
    }
    Modelled {
        outcome: Err(reader.finish()),
        expire: None,
        messages,
        octets: read,
    }
}

/// Whether the client asks once more with no OPT record after `first`, the first connection of an
/// ask with one: the reader refused the first message, and only it, for its FORMERR or NOTIMP.
fn retries(first: &Modelled, edns: bool) -> bool {
    edns && first.messages == 1
        && matches!(
            first.outcome,
            Err(TransferError::Rcode(Rcode::FORMERR | Rcode::NOTIMP))
        )
}

/// The counter of the octets of the transfers, and nothing else. A noop for every other metric.
#[derive(Debug, Default)]
struct Octets(Arc<AtomicU64>);

impl Recorder for Octets {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        match key.name() == SECONDARY_TRANSFER_OCTETS {
            true => Counter::from_arc(self.0.clone()),
            false => Counter::noop(),
        }
    }

    fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }

    fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}

/// The checks of one query that the fake read on its connection `connection`, from 0.
fn check_query(wire: &[u8], input: &Input<'_>, connection: usize) -> Result<u16, String> {
    let query =
        Message::parse(wire).map_err(|error| format!("a query that does not read: {error}"))?;
    let apex = apex().ok_or("the apex")?;
    let [question] = query.questions.as_slice() else {
        return Err(format!("a query of {} questions", query.questions.len()));
    };
    let qtype = match input.ixfr {
        true => RecordType::IXFR,
        false => RecordType::AXFR,
    };
    if question.name != apex || question.qtype != qtype || question.qclass != Class::IN {
        return Err(format!("a query of {question:?}"));
    }
    if query.flags.recursion_desired() {
        return Err("a query with RD set".to_owned());
    }
    let soa = query
        .authorities
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(soa.serial),
            _ => None,
        });
    match input.ixfr {
        true if soa != Some(input.copy) => return Err(format!("an IXFR from {soa:?}")),
        false if !query.authorities.is_empty() => return Err("an AXFR with authorities".to_owned()),
        _ => {}
    }
    let edns = input.edns && connection == 0;
    match (&query.edns, edns) {
        (Some(record), true) if record.expire() == Some(Expire::Asked) => {}
        (None, false) => {}
        (record, _) => {
            return Err(format!(
                "connection {connection} sent the OPT record {record:?} for an ask with OPT {}",
                input.edns
            ));
        }
    }
    Ok(query.id)
}

/// The fake primary: each connection answered with its stream of `input`, with the ID of its query
/// in each whole frame, or in the first alone. It accepts the second connection only where the
/// model, with the ID of the first query, retries. It gives the ID of each query.
async fn primary(listener: &TcpListener, input: &Input<'_>) -> Result<Vec<u16>, String> {
    let mut ids = Vec::with_capacity(2);
    for connection in 0..2 {
        if connection == 1 {
            let first = modelled(input.streams[0], input, input.edns, ids[0]);
            if !retries(&first, input.edns) {
                break;
            }
        }
        let (mut stream, _) = tokio::time::timeout(ACCEPT_WAIT, listener.accept())
            .await
            .map_err(|_| format!("the client opened no connection {connection}"))?
            .map_err(|error| format!("an accept failed: {error}"))?;
        let mut length = [0u8; 2];
        let mut wire = Vec::new();
        let heard = tokio::time::timeout(ACCEPT_WAIT, async {
            stream.read_exact(&mut length).await?;
            wire.resize(usize::from(u16::from_be_bytes(length)), 0);
            stream.read_exact(&mut wire).await
        })
        .await;
        match heard {
            Ok(Ok(_)) => {}
            _ => return Err(format!("no whole query on connection {connection}")),
        }
        let id = check_query(&wire, input, connection)?;
        ids.push(id);
        let mut octets = input.streams[connection].to_vec();
        let mut at = 0;
        for (place, frame) in frames(input.streams[connection]).into_iter().enumerate() {
            if frame.len() >= 2 && !(place > 0 && input.first_alone) {
                octets[at + 2..at + 4].copy_from_slice(&id.to_be_bytes());
            }
            at += 2 + frame.len();
        }
        // The client closes the connection once it read what it needs, so a write can fail.
        let _ = stream.write_all(&octets).await;
        let _ = stream.shutdown().await;
    }
    Ok(ids)
}

/// Run `data` through the checks of the module, or `None` for an input too short for its control
/// bytes. The rule that failed, otherwise.
pub async fn transfer_in_for_fuzzing(data: &[u8]) -> Option<Result<Seen, String>> {
    let input = Input::read(data)?;
    Some(checked(&input).await)
}

/// The model of the whole transfer, with the ID of the query of each connection: its outcome, the
/// connections that the client opens, and the octets that it reads.
fn model(input: &Input<'_>, ids: [u16; 2]) -> (Modelled, usize, u64) {
    let first = modelled(input.streams[0], input, input.edns, ids[0]);
    match retries(&first, input.edns) {
        true => {
            let second = modelled(input.streams[1], input, false, ids[1]);
            let octets = first.octets + second.octets;
            (second, 2, octets)
        }
        false => {
            let octets = first.octets;
            (first, 1, octets)
        }
    }
}

async fn checked(input: &Input<'_>) -> Result<Seen, String> {
    let apex = apex().ok_or("the apex")?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|error| format!("the fake primary did not bind: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("the address of the fake primary: {error}"))?;
    let copy = dns_proto::Soa {
        mname: Name::from_text("ns.example.test.").ok_or("a name")?,
        rname: Name::from_text("admin.example.test.").ok_or("a name")?,
        serial: input.copy,
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 300,
    };
    let ask = match input.ixfr {
        true => TransferAsk::ixfr(&copy),
        false => TransferAsk::axfr(),
    }
    .with_edns(input.edns);

    let counted = Octets::default();
    let read = Arc::clone(&counted.0);
    let local = metrics::set_default_local_recorder(&counted);
    let client = UpstreamClient::new();
    let started = Instant::now();
    let until = started + DEADLINE;
    let (got, served) = tokio::join!(
        client.transfer(address, &apex, ask, None, input.limits, until),
        primary(&listener, input),
    );
    drop(local);
    let ids = served?;
    let (model, connections, octets) = model(
        input,
        [
            ids.first().copied().unwrap_or_default(),
            ids.get(1).copied().unwrap_or_default(),
        ],
    );
    // The fake decides its second connection by the same rule.
    if connections != ids.len() {
        return Err(format!(
            "the model opens {connections} connections, and the fake accepted {}",
            ids.len()
        ));
    }
    if Instant::now() >= until {
        return Err("the transfer ran to its deadline".to_owned());
    }
    // One poll: a connection that the model did not predict waits here.
    if let Ok(extra) = tokio::time::timeout(Duration::ZERO, listener.accept()).await {
        return Err(format!(
            "a connection past the model waits: {:?}",
            extra.map(|(_, from)| from)
        ));
    }
    drop(listener);

    let counted = read.load(Ordering::SeqCst);
    if counted != octets {
        return Err(format!(
            "{counted} octets counted, and the client read {octets}"
        ));
    }
    let seen = match got {
        Ok(received) => seen_of(received, ids),
        Err(TransferFailed::Stream { source, .. }) => Seen {
            ids,
            outcome: Err(source),
            expire: None,
            edns: connections == 1 && input.edns,
            connections,
        },
        Err(other) => {
            return Err(format!(
                "a transfer that failed outside the stream: {other}"
            ));
        }
    };
    if seen.outcome != model.outcome {
        return Err(format!(
            "the transfer gave {:?}, and the model {:?}",
            seen.outcome, model.outcome
        ));
    }
    if seen.expire != model.expire {
        return Err(format!(
            "EDNS EXPIRE {:?}, and the model {:?}",
            seen.expire, model.expire
        ));
    }
    if seen.outcome.is_ok() && seen.edns != (connections == 1 && input.edns) {
        return Err(format!(
            "the answer says its query carried OPT: {}",
            seen.edns
        ));
    }
    Ok(seen)
}

fn seen_of(received: Received, ids: Vec<u16>) -> Seen {
    let connections = ids.len();
    Seen {
        ids,
        expire: received.expire(),
        edns: received.edns(),
        outcome: Ok(received.into_transferred()),
        connections,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
