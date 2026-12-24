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
//!
//! Bit 4 of the first byte signs the transfer with one key of the target, which the fake holds:
//!
//! 1. The fake judges each query with `judge` and that key, at the fixed time of the fixture. A query that the
//!    key does not sign fails the target. The check of the client of that query comes from the
//!    fixture of `tadoru-core`, so the model checks each frame as the client does.
//! 2. The fake signs its whole frames, with the ID of the query in each, by the chain of the
//!    fixture at one time `now` of the connection. Bit 5 leaves each middle frame unsigned, which
//!    the next signed frame covers. Bit 6 changes the last octet of the MAC of the first frame, so
//!    the check refuses it as `Mac`. An input with a frame that does not take its record, such as
//!    one that is no message, is no case of the target.
//! 3. The model reads the frames that the fake sent: the bound of the octets on each frame as it
//!    came, then the check of the stream, then the reader on the frame without its record, and the
//!    `finish` of the check at the end of the answer, at a refusal of the reader, and at the end of
//!    a stream that read a whole frame. The client, the fake and the model read one clock, the
//!    time at which the input started.
//! 4. A signed FORMERR or NOTIMP asks again on a second connection, whose query the fake judges
//!    and whose frames it signs anew.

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

use dns_proto::transfer::Bound;
use tadoru_core::tsig::testing::{asked_for_tests, stream_for_tests};
use tadoru_core::tsig::{Judged, Replays, ReplyFault, TsigAlgorithm, TsigAsked, judge};
use tadoru_core::{Transport, TsigKey, TsigKeys};

use super::{Received, TransferAsk, TransferFailed};
use crate::client::UpstreamClient;
use crate::request::{Recursion, Request, Sending};
use crate::telemetry::SECONDARY_TRANSFER_OCTETS;
use dns_proto::Question;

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
    /// The answer, or the error of the reader or the TSIG fault that refused the stream.
    pub outcome: Result<Transferred, Fault>,
    /// The seconds of EDNS EXPIRE of the answer.
    pub expire: Option<u32>,
    /// Whether the query of the answer carried an OPT record.
    pub edns: bool,
    /// The connections that the client opened.
    pub connections: usize,
}

/// Why the stream of an input was refused: by the reader, or by the check of its TSIG records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    Reader(TransferError),
    Tsig(ReplyFault),
}

/// The name of the key of a signed input, which points into the question.
const KEY_NAME: &str = "xfr.example.test.";

/// The secret of that key.
const SECRET: &[u8] = b"the secret of the transfer_in fuzz";

/// The key of a signed input.
fn key() -> Option<Arc<TsigKey>> {
    let name = Name::from_text(KEY_NAME)?;
    TsigKey::new(&name, TsigAlgorithm::HmacSha256, SECRET)
        .ok()
        .map(Arc::new)
}

/// One input, as its control bytes read.
struct Input<'a> {
    ixfr: bool,
    edns: bool,
    /// Only the first frame of each connection gets the ID of its query.
    first_alone: bool,
    /// The query is signed, and the fake signs its frames.
    signed: bool,
    /// The middle frames of each connection go unsigned.
    middle_unsigned: bool,
    /// The last octet of the MAC of the first frame is changed.
    changed_mac: bool,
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
            signed: flags & 0x10 == 0x10,
            middle_unsigned: flags & 0x20 == 0x20,
            changed_mac: flags & 0x40 == 0x40,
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

/// The whole frames of `octets`, in order, each after its length of two octets, and the octets
/// after the last whole frame. A frame cut short ends them, as the end of the stream inside a
/// frame does for the client.
fn frames(octets: &[u8]) -> (Vec<&[u8]>, &[u8]) {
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
    (frames, rest)
}

/// `frame` with the ID `id`, where it holds one.
fn with_id(frame: &[u8], id: u16) -> Vec<u8> {
    let mut frame = frame.to_vec();
    if let Some(head) = frame.first_chunk_mut::<2>() {
        *head = id.to_be_bytes();
    }
    frame
}

/// What the fake sent on one connection: the ID of its query, its whole frames, the octets after
/// them, and the check of the client of its query with the time of the signature, where signed.
struct Served {
    id: u16,
    frames: Vec<Vec<u8>>,
    rest: Vec<u8>,
    asked: Option<(TsigAsked, u64)>,
}

impl Served {
    /// The frames of connection `connection` of `input` to the query `id`, each whole frame with
    /// that ID, or the first alone, as an unsigned input sends them.
    fn unsigned(input: &Input<'_>, connection: usize, id: u16) -> Self {
        let (whole, rest) = frames(input.streams[connection]);
        let frames = whole
            .into_iter()
            .enumerate()
            .map(
                |(place, frame)| match frame.len() >= 2 && !(place > 0 && input.first_alone) {
                    true => with_id(frame, id),
                    false => frame.to_vec(),
                },
            )
            .collect();
        Self {
            id,
            frames,
            rest: rest.to_vec(),
            asked: None,
        }
    }

    /// The frames of [`Self::unsigned`], signed for the query `wire` that `signed` judged, as the
    /// bits of `input` say.
    fn signed(
        input: &Input<'_>,
        connection: usize,
        wire: &[u8],
        signed: &tadoru_core::tsig::Signed,
        key: &Arc<TsigKey>,
    ) -> Result<Self, String> {
        let mut served = Self::unsigned(input, connection, signed_id(wire));
        let now = input_now();
        let count = served.frames.len();
        let signs: Vec<bool> = (0..count)
            .map(|place| !(input.middle_unsigned && place > 0 && place + 1 < count))
            .collect();
        // `transfer_in_for_fuzzing` took only an input whose frames all take their record, so this
        // signs. A chain that fails all the same fails the case: no frame goes unsigned in place
        // of a signed one.
        let mut frames =
            stream_for_tests(signed, &served.frames, &signs, now).map_err(|error| {
                format!("connection {connection}: the fixture did not sign the frames: {error}")
            })?;
        if let Some(first) = frames.first_mut().filter(|_| input.changed_mac) {
            // The record ends with the Original ID, the Error and an Other Len of 0, the 6 octets
            // after the MAC.
            if let Some(at) = first.len().checked_sub(7) {
                first[at] ^= 1;
            }
        }
        served.frames = frames;
        served.asked = asked_for_tests(wire, Arc::clone(key)).map(|asked| (asked, now));
        Ok(served)
    }

    /// The octets that the fake writes.
    fn octets(&self) -> Vec<u8> {
        let mut octets = Vec::new();
        for frame in &self.frames {
            let length = u16::try_from(frame.len()).unwrap_or(u16::MAX);
            octets.extend_from_slice(&length.to_be_bytes());
            octets.extend_from_slice(frame);
        }
        octets.extend_from_slice(&self.rest);
        octets
    }
}

/// The header ID of `wire`.
fn signed_id(wire: &[u8]) -> u16 {
    wire.first_chunk::<2>()
        .map_or(0, |id| u16::from_be_bytes(*id))
}

/// What the model gives for one connection: the outcome of the reader and of the check of the
/// stream, the EDNS EXPIRE of the first message where it was asked, and the messages that the
/// client read with their octets.
struct Modelled {
    outcome: Result<Transferred, Fault>,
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

/// The reader over the frames of `served`, in the mode of `input` under its limits, and the check
/// of the stream where `served` is signed, as the client reads them.
fn modelled(served: &Served, input: &Input<'_>, edns: bool) -> Modelled {
    let ended = |outcome, expire, messages, octets| Modelled {
        outcome,
        expire,
        messages,
        octets,
    };
    let Some(apex) = apex() else {
        return ended(Err(Fault::Reader(TransferError::Unfinished)), None, 0, 0);
    };
    let mut reader = Reader::new(served.id, apex, input.mode(), input.limits);
    let mut check = served
        .asked
        .as_ref()
        .map(|(asked, now)| (asked.stream(), *now));
    let mut expire = None;
    let mut read = 0u64;
    let mut messages = 0;
    for (place, frame) in served.frames.iter().enumerate() {
        read += frame.len() as u64;
        messages += 1;
        if check.is_some() && read > input.limits.octets as u64 {
            let refused = Fault::Reader(TransferError::TooLarge(Bound::Octets));
            return ended(Err(refused), None, messages, read);
        }
        let body = match check.as_mut() {
            None => std::borrow::Cow::Borrowed(frame.as_slice()),
            Some((stream, now)) => match stream.next(frame, *now) {
                Ok(body) => body,
                Err(fault) => return ended(Err(Fault::Tsig(fault)), None, messages, read),
            },
        };
        let step = reader.read(&body);
        if place == 0 && edns && step.is_ok() {
            expire = expire_in(&body);
        }
        let finished = |check: Option<(tadoru_core::tsig::StreamCheck, u64)>| {
            check.map_or(Ok(()), |(stream, _)| stream.finish())
        };
        match step {
            Ok(Step::More(next)) => reader = next,
            Ok(Step::Done(transferred)) => {
                return match finished(check) {
                    Ok(()) => ended(Ok(transferred), expire, messages, read),
                    Err(fault) => ended(Err(Fault::Tsig(fault)), None, messages, read),
                };
            }
            Err(error) => {
                let fault = match finished(check) {
                    Ok(()) => Fault::Reader(error),
                    Err(fault) => Fault::Tsig(fault),
                };
                return ended(Err(fault), None, messages, read);
            }
        }
    }
    let cut = match (messages, check) {
        (0, _) | (_, None) => None,
        (_, Some((stream, _))) => stream.finish().err(),
    };
    let fault = cut.map_or_else(|| Fault::Reader(reader.finish()), Fault::Tsig);
    ended(Err(fault), None, messages, read)
}

/// Whether the client asks once more with no OPT record after `first`, the first connection of an
/// ask with one: the reader refused the first message, and only it, for its FORMERR or NOTIMP.
fn retries(first: &Modelled, edns: bool) -> bool {
    edns && first.messages == 1
        && matches!(
            first.outcome,
            Err(Fault::Reader(TransferError::Rcode(
                Rcode::FORMERR | Rcode::NOTIMP
            )))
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
    check_question(&query, input, connection)
}

/// The checks of the query `query`, without its TSIG record where it had one.
fn check_question(
    query: &Message<'_>,
    input: &Input<'_>,
    connection: usize,
) -> Result<u16, String> {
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
/// in each whole frame, or in the first alone, and signed where `input` is. It accepts the second
/// connection only where the model of the first, as it sent it, retries. It gives what it sent on
/// each connection.
async fn primary(listener: &TcpListener, input: &Input<'_>) -> Result<Vec<Served>, String> {
    let key = key().ok_or("the key of the target")?;
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(key.name(), key.algorithm(), SECRET).map_err(|error| error.to_string())?)
        .map_err(|error| format!("{error:?}"))?;
    let mut served: Vec<Served> = Vec::with_capacity(2);
    for connection in 0..2 {
        if let [first] = served.as_slice()
            && !retries(&modelled(first, input, input.edns), input.edns)
        {
            break;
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
        let sent = match input.signed {
            false => Served::unsigned(input, connection, check_query(&wire, input, connection)?),
            true => {
                let Judged::Signed(signed) =
                    judge(&wire, &keys, &Replays::new(), Transport::Tcp, input_now())
                else {
                    return Err(format!(
                        "connection {connection} sent a query that the key does not sign"
                    ));
                };
                let query = Message::parse(signed.request())
                    .map_err(|error| format!("a query that does not read: {error}"))?;
                check_question(&query, input, connection)?;
                Served::signed(input, connection, &wire, &signed, &key)?
            }
        };
        // The client closes the connection once it read what it needs, so a write can fail.
        let _ = stream.write_all(&sent.octets()).await;
        let _ = stream.shutdown().await;
        served.push(sent);
    }
    Ok(served)
}

/// Run `data` through the checks of the module, or `None` for an input too short for its control
/// bytes. The rule that failed, otherwise.
pub async fn transfer_in_for_fuzzing(data: &[u8]) -> Option<Result<Seen, String>> {
    let input = Input::read(data)?;
    // A signed input whose frames do not all take a record is no case of the target: the fake
    // could not sign them as a primary does.
    if input.signed && !signable(&input) {
        return None;
    }
    Some(checked(&input).await)
}

/// The one clock of every input, 2026-11-29T10:00:00Z: the client, the fake and the model read
/// this fixed time, so no second passes between a signature and its check, and no input that runs
/// beside another moves the clock of it.
const FIXED_NOW: u64 = 1_795_946_400;

fn input_now() -> u64 {
    FIXED_NOW
}

/// Whether the chain of the fixture signs the whole frames of each connection of `input`, as the
/// fake signs them, for a query of the key at [`input_now`].
fn signable(input: &Input<'_>) -> bool {
    let (Some(key), Some(apex)) = (key(), apex()) else {
        return false;
    };
    let mut query = Request::new(Question {
        name: apex,
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    })
    .to_query(
        0,
        Sending {
            payload_size: 1232,
            edns: false,
            dnssec: false,
            recursion: Recursion::Clear,
        },
    );
    query.edns = None;
    let mut wire = Vec::new();
    if query.write(&mut wire).is_err()
        || TsigAsked::sign(&mut wire, Arc::clone(&key), input_now()).is_err()
    {
        return false;
    }
    let mut keys = TsigKeys::new();
    let Ok(held) = TsigKey::new(key.name(), key.algorithm(), SECRET) else {
        return false;
    };
    if keys.add(held).is_err() {
        return false;
    }
    let Judged::Signed(signed) = judge(&wire, &keys, &Replays::new(), Transport::Tcp, input_now())
    else {
        return false;
    };
    (0..2).all(|connection| {
        let served = Served::unsigned(input, connection, 0);
        let count = served.frames.len();
        let signs: Vec<bool> = (0..count)
            .map(|place| !(input.middle_unsigned && place > 0 && place + 1 < count))
            .collect();
        stream_for_tests(&signed, &served.frames, &signs, input_now()).is_ok()
    })
}

/// The model of the whole transfer, from what the fake sent on each connection: its outcome, the
/// connections that the client opens, and the octets that it reads.
fn model(input: &Input<'_>, served: &[Served]) -> Option<(Modelled, usize, u64)> {
    let first = modelled(served.first()?, input, input.edns);
    match retries(&first, input.edns) {
        true => {
            let second = modelled(served.get(1)?, input, false);
            let octets = first.octets + second.octets;
            Some((second, 2, octets))
        }
        false => {
            let octets = first.octets;
            Some((first, 1, octets))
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
    let key = key().filter(|_| input.signed);
    let (got, served) = tokio::join!(
        client.transfer_at(
            address,
            &apex,
            ask,
            key.as_ref(),
            input.limits,
            until,
            input_now
        ),
        primary(&listener, input),
    );
    drop(local);
    let served = served?;
    let ids: Vec<u16> = served.iter().map(|sent| sent.id).collect();
    let (model, connections, octets) = model(input, &served).ok_or("no connection was served")?;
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
            outcome: Err(Fault::Reader(source)),
            expire: None,
            edns: connections == 1 && input.edns,
            connections,
        },
        Err(TransferFailed::Tsig { fault, .. }) if input.signed => Seen {
            ids,
            outcome: Err(Fault::Tsig(fault)),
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
