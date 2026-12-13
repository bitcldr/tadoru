//! The `tsig_stream` target: a signed request, and a stream that answers it, made from the octets
//! of the input. The checks live here rather than in `fuzz/`, so that `cargo test` runs every seed
//! and every regression through them.
//!
//! The input chooses the algorithm, the key name, the ID, the times, the count of messages, the
//! records of each message, which middle messages carry no TSIG record, and at most one change of
//! one octet. Each message is a valid header with the ID of the request, the question, and records
//! of the answer section, so each one walks.
//!
//! - `judge` passes the request that [`Asked::sign`] signed, at a time inside its Fudge.
//! - The signer signs message k at `s_k` and writes `T_k`, the larger of `s_k` and `T_(k-1)`. The
//!   check of message k runs at `T_k` plus an offset inside the Fudge.
//! - A stream with no unsigned message is signed by [`StreamSigner`], and also by the chain of this
//!   module, made of the input functions of `dns-proto`. The two give the same octets. A stream
//!   with an unsigned middle message is signed by that chain alone.
//! - Without a change, each message checks and `finish` passes, but where the run of messages with
//!   no record reaches 100: that message is `Unsigned`, and each one before it checks.
//! - With a change of the TSIG owner or of the algorithm name of a signed message, after which
//!   `find` gives the same record, names in any case, the outcome is the same as without it.
//! - With any other change, the outcome is the same up to the earlier of the changed message and
//!   the 100th unsigned message. Then some message from the changed one on fails, or `finish` does.
//!   Nothing panics.

use std::borrow::Cow;
use std::sync::Arc;

use dns_proto::tsig::{self, Tsig};
use dns_proto::{Name, ProtoError};

use super::stream::StreamSigner;
use super::{Asked, Judged, Replays, ReplyFault, TsigAlgorithm, TsigKey, TsigKeys, judge};
use crate::Transport;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The clock of the first request: 2023-11-14.
const BASE: u64 = 1_700_000_000;

/// The Fudge of every record that this server signs.
const FUDGE: i64 = 300;

/// The key names of the input. The second is the question, so its owner is a pointer. The third
/// shares its last label with the question.
const KEY_NAMES: [&str; 4] = ["key.test.", "example.", "a.b.example.", "KeY.TeSt."];

/// The secret of every key of the target.
const SECRET: &[u8] = b"the secret of the tsig_stream fuzz";

/// The octets of a label of an owner in full.
const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// The `tsig_stream` target: see the module documentation.
pub fn tsig_stream_for_fuzzing(data: &[u8]) -> Result<(), String> {
    outcome_of(data).map(drop)
}

/// A record of the answer section of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    /// `None` for a pointer to the question, else the labels of a name in full.
    pub(super) owner: Option<Vec<Vec<u8>>>,
    pub(super) kind: u8,
    pub(super) data: Vec<u8>,
}

/// A message of the stream before its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Message {
    /// No TSIG record. The first and the last message carry one whatever this says.
    pub(super) unsigned: bool,
    /// The step of the clock of the signer from the message before, in seconds.
    pub(super) step: i64,
    /// The offset of the clock of the check from `T_k`, in seconds.
    pub(super) offset: i64,
    pub(super) records: Vec<Record>,
}

/// The change of one octet: the message, the offset in it, and the mask that it takes by XOR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Change {
    pub(super) message: usize,
    pub(super) at: usize,
    pub(super) mask: u8,
}

/// What the input chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Case {
    pub(super) algorithm: usize,
    pub(super) key_name: usize,
    pub(super) id: u16,
    pub(super) request_time: u16,
    pub(super) judge_offset: i64,
    pub(super) messages: Vec<Message>,
    pub(super) change: Option<Change>,
}

/// The octets of an input, read in turn, with 0 past its end.
struct Input<'a> {
    data: &'a [u8],
    at: usize,
}

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let byte = self.data.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        byte
    }

    fn pair(&mut self) -> u16 {
        u16::from_be_bytes([self.byte(), self.byte()])
    }

    /// A value from `-bound` to `bound`.
    fn signed(&mut self, bound: i64) -> i64 {
        i64::from(self.pair()) % (2 * bound + 1) - bound
    }
}

impl Case {
    /// The case of `data`, in the order of the module documentation.
    pub(super) fn read(data: &[u8]) -> Self {
        let mut input = Input { data, at: 0 };
        let algorithm = usize::from(input.byte()) % TsigAlgorithm::ALL.len();
        let key_name = usize::from(input.byte()) % KEY_NAMES.len();
        let id = input.pair();
        let request_time = input.pair();
        let judge_offset = input.signed(FUDGE);
        let count = usize::from(input.byte()) % 128 + 1;
        let mut messages = Vec::with_capacity(count);
        for _ in 0..count {
            let flags = input.byte();
            let step = input.signed(2 * FUDGE);
            let offset = input.signed(FUDGE);
            let records = (0..(flags >> 1) % 9).map(|_| record(&mut input)).collect();
            messages.push(Message {
                unsigned: flags & 1 == 1,
                step,
                offset,
                records,
            });
        }
        let change = (input.byte() & 1 == 1).then(|| Change {
            message: usize::from(input.byte()) % count,
            at: usize::from(input.pair()),
            mask: input.byte(),
        });
        Self {
            algorithm,
            key_name,
            id,
            request_time,
            judge_offset,
            messages,
            change: change.filter(|change| change.mask != 0),
        }
    }

    /// Whether message `index` carries no TSIG record.
    pub(super) fn is_unsigned(&self, index: usize) -> bool {
        index != 0
            && index + 1 != self.messages.len()
            && self
                .messages
                .get(index)
                .is_some_and(|message| message.unsigned)
    }
}

fn record(input: &mut Input<'_>) -> Record {
    let shape = input.byte();
    let owner = (shape & 1 == 1).then(|| {
        (0..(shape >> 1) % 3 + 1)
            .map(|_| {
                let len = input.byte() % 8 + 1;
                (0..len)
                    .map(|_| {
                        let index = usize::from(input.byte()) % LETTERS.len();
                        LETTERS.get(index).copied().unwrap_or(b'a')
                    })
                    .collect()
            })
            .collect()
    });
    // No record of the answer section is a TSIG record or an OPT record.
    let kind = match input.byte() {
        250 | 41 => 1,
        kind => kind,
    };
    let len = input.byte() % 33;
    let data = (0..len).map(|_| input.byte()).collect();
    Record { owner, kind, data }
}

/// A stream made and signed for a case.
pub(super) struct Made {
    pub(super) asked: Asked,
    /// Each message as it goes out.
    pub(super) wires: Vec<Vec<u8>>,
    /// Each message before its signature.
    pub(super) bodies: Vec<Vec<u8>>,
    /// `T_k` of each message, and of an unsigned one the `T_k` it would have had.
    pub(super) times: Vec<u64>,
}

/// What a check of a stream gave: the first fault and its message, what each message before it
/// gave back, and `finish`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Outcome {
    pub(super) fault: Option<(usize, ReplyFault)>,
    pub(super) given: Vec<Vec<u8>>,
    pub(super) finish: Result<(), ReplyFault>,
}

/// The outcome of the stream of `data`, after each check of the module documentation.
pub(super) fn outcome_of(data: &[u8]) -> Result<Outcome, String> {
    let case = Case::read(data);
    let made = made(&case)?;
    let checks = check_times(&case, &made.times);
    let base = check(&made.asked, &made.wires, &checks, &case)?;
    expect_base(&case, &made, &base)?;
    let Some(change) = case.change else {
        return Ok(base);
    };
    let mut wires = made.wires.clone();
    let Some(wire) = wires.get_mut(change.message) else {
        return Err(format!("no message {}", change.message));
    };
    let at = change.at % wire.len().max(1);
    if let Some(octet) = wire.get_mut(at) {
        *octet ^= change.mask;
    }
    let changed = check(&made.asked, &wires, &checks, &case)?;
    let original = made
        .wires
        .get(change.message)
        .map_or(&[][..], Vec::as_slice);
    let after = wires.get(change.message).map_or(&[][..], Vec::as_slice);
    if same_record(original, after, at) && !case.is_unsigned(change.message) {
        if changed != base {
            return Err(format!(
                "a change of octet {at} of message {} leaves the same record, and gives \
                 {changed:?} for {base:?}",
                change.message
            ));
        }
        return Ok(changed);
    }
    expect_failed(change.message, at, &base, &changed)?;
    Ok(changed)
}

/// The request, the signature of `judge`, and the stream signed.
pub(super) fn made(case: &Case) -> Result<Made, String> {
    let algorithm = TsigAlgorithm::ALL
        .get(case.algorithm)
        .copied()
        .unwrap_or(TsigAlgorithm::HmacSha256);
    let key_name = KEY_NAMES.get(case.key_name).copied().unwrap_or("key.test.");
    let key = Arc::new(
        TsigKey::new(&name(key_name)?, algorithm, SECRET).map_err(|error| error.to_string())?,
    );
    let request_time = BASE + u64::from(case.request_time);
    let mut request = header(case.id, 0x00, 0);
    let asked = Asked::sign(&mut request, Arc::clone(&key), request_time)
        .map_err(|error| format!("Asked::sign: {error}"))?;
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(key.name(), algorithm, SECRET).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    let signed = match judge(
        &request,
        &keys,
        &Replays::new(),
        Transport::Tcp,
        request_time.saturating_add_signed(case.judge_offset),
    ) {
        Judged::Signed(signed) => signed,
        other => return Err(format!("judge of the request that Asked signed: {other:?}")),
    };
    let request_mac = tsig::find(&request)
        .map_err(|fault| fault.to_string())?
        .ok_or("the request carries no record")?
        .record()
        .mac()
        .to_vec();

    let bodies: Vec<Vec<u8>> = case
        .messages
        .iter()
        .map(|message| body(case.id, &message.records))
        .collect::<Result<_, _>>()?;
    let mut times = Vec::with_capacity(bodies.len());
    let mut clock = request_time;
    let mut last = 0;
    for message in &case.messages {
        clock = clock.saturating_add_signed(message.step);
        last = clock.max(last);
        times.push(last);
    }
    let signs: Vec<bool> = (0..bodies.len()).map(|k| !case.is_unsigned(k)).collect();
    let by_hand = chain(&key, &request_mac, case.id, &bodies, &signs, &times)
        .map_err(|error| format!("the chain of the oracle: {error}"))?;
    let wires = if signs.iter().all(|&sign| sign) {
        let mut signer = signed.stream();
        let ours = by_signer(&mut signer, &bodies, case, request_time)?;
        if ours != by_hand {
            return Err("StreamSigner and the chain of the oracle give other octets".to_owned());
        }
        ours
    } else {
        by_hand
    };
    Ok(Made {
        asked,
        wires,
        bodies,
        times,
    })
}

/// The stream that `signer` signs, at the times `s_k` of `case`, each with its Time Signed held to
/// `T_k`.
fn by_signer(
    signer: &mut StreamSigner,
    bodies: &[Vec<u8>],
    case: &Case,
    request_time: u64,
) -> Result<Vec<Vec<u8>>, String> {
    let mut clock = request_time;
    let mut last = 0;
    let mut wires = Vec::with_capacity(bodies.len());
    for (body, message) in bodies.iter().zip(&case.messages) {
        clock = clock.saturating_add_signed(message.step);
        last = clock.max(last);
        let mut wire = body.clone();
        signer
            .sign(&mut wire, clock)
            .map_err(|error| format!("StreamSigner::sign: {error}"))?;
        let found = tsig::find(&wire)
            .map_err(|fault| fault.to_string())?
            .ok_or("a message that StreamSigner signed carries no record")?;
        if found.record().time_signed() != last {
            return Err(format!(
                "StreamSigner wrote Time Signed {} at {clock}, after {last}",
                found.record().time_signed()
            ));
        }
        wires.push(wire);
    }
    Ok(wires)
}

/// The stream signed by the chain of RFC 8945 section 5.3.1, from the input functions alone: the
/// first message over the request MAC, each later signed one over the prior MAC, each unsigned
/// message since it, whole, and the timers.
fn chain(
    key: &TsigKey,
    request_mac: &[u8],
    id: u16,
    bodies: &[Vec<u8>],
    signs: &[bool],
    times: &[u64],
) -> Result<Vec<Vec<u8>>, ProtoError> {
    let algorithm = name(&format!("{}.", key.algorithm().wire_name()))
        .map_err(|_| ProtoError::NameTooLong { offset: 0 })?;
    let mac_len = key.algorithm().mac_len().max(request_mac.len());
    let mut wires: Vec<Vec<u8>> = Vec::with_capacity(bodies.len());
    let mut prior: Option<Vec<u8>> = None;
    let mut since = Vec::new();
    for ((body, &sign), &time) in bodies.iter().zip(signs).zip(times) {
        if !sign {
            since.push(body.as_slice());
            wires.push(body.clone());
            continue;
        }
        let record = Tsig::new(key.name().borrowed(), algorithm.borrowed(), time, 300, id)
            .ok_or(ProtoError::RdataTooLong { len: 8 })?;
        let mut hmac = key.hmac();
        match &prior {
            None => tsig::answer_input(request_mac, body, &record, |octets| hmac.update(octets))?,
            Some(prior) => {
                tsig::prior_mac_input(prior, |octets| hmac.update(octets))?;
                for unsigned in since.drain(..) {
                    hmac.update(unsigned);
                }
                tsig::later_input(body, &record, |octets| hmac.update(octets))?;
            }
        }
        let mac = hmac.finish();
        let full = mac.full();
        let wire_mac = full.get(..mac_len).unwrap_or(full);
        let mut wire = body.clone();
        tsig::append(&mut wire, &record.with_mac(wire_mac))?;
        prior = Some(wire_mac.to_vec());
        wires.push(wire);
    }
    Ok(wires)
}

/// The time of the check of each message: `T_k` plus its offset.
pub(super) fn check_times(case: &Case, times: &[u64]) -> Vec<u64> {
    times
        .iter()
        .zip(&case.messages)
        .map(|(&time, message)| time.saturating_add_signed(message.offset))
        .collect()
}

/// Each message through a [`super::StreamCheck`] of `asked` at its time, up to the first fault,
/// then one more message where one is left, which must give `After`, then `finish`.
pub(super) fn check(
    asked: &Asked,
    wires: &[Vec<u8>],
    checks: &[u64],
    case: &Case,
) -> Result<Outcome, String> {
    let mut stream = asked.stream();
    let mut given = Vec::new();
    let mut fault = None;
    for (index, (wire, &now)) in wires.iter().zip(checks).enumerate() {
        if let Some((at, _)) = &fault {
            if index == at + 1 && stream.next(wire, now) != Err(ReplyFault::After) {
                return Err(format!(
                    "message {index} after the fault of {at} is not After"
                ));
            }
            continue;
        }
        match stream.next(wire, now) {
            Ok(Cow::Borrowed(back)) => {
                if back != wire.as_slice() {
                    return Err(format!("message {index} comes back other octets"));
                }
                given.push(back.to_vec());
            }
            Ok(Cow::Owned(back)) => {
                if case.is_unsigned(index) {
                    return Err(format!(
                        "message {index} has no record, and came back a copy"
                    ));
                }
                given.push(back);
            }
            Err(error) => fault = Some((index, error)),
        }
    }
    let finish = stream.finish();
    if let Some((_, first)) = &fault
        && finish.as_ref() != Err(first)
    {
        return Err(format!("finish after {first:?} gives {finish:?}"));
    }
    Ok(Outcome {
        fault,
        given,
        finish,
    })
}

/// The outcome of the stream as it was signed: each message checks and comes back as it was before
/// its signature, but the 100th unsigned message in a row, which is `Unsigned`.
fn expect_base(case: &Case, made: &Made, base: &Outcome) -> Result<(), String> {
    let limit = hundredth(case);
    let expected_fault = limit.map(|index| (index, ReplyFault::Unsigned));
    if base.fault != expected_fault {
        return Err(format!(
            "the stream as signed gives {:?}, and the oracle expects {expected_fault:?}",
            base.fault
        ));
    }
    let expected_finish = limit.map_or(Ok(()), |_| Err(ReplyFault::Unsigned));
    if base.finish != expected_finish {
        return Err(format!("finish gives {:?}", base.finish));
    }
    let count = limit.unwrap_or(made.bodies.len());
    if base.given.as_slice() != made.bodies.get(..count).unwrap_or_default() {
        return Err("a message comes back other than it was before its signature".to_owned());
    }
    Ok(())
}

/// The first message that is the 100th in a row with no record.
pub(super) fn hundredth(case: &Case) -> Option<usize> {
    let mut run = 0;
    for index in 0..case.messages.len() {
        if case.is_unsigned(index) {
            run += 1;
            if run == 100 {
                return Some(index);
            }
        } else {
            run = 0;
        }
    }
    None
}

/// Whether the change at `at` lies in the octets of the TSIG owner or of the algorithm name of
/// `original`, and `find` of `changed` gives the same record at the same place, names in any case.
fn same_record(original: &[u8], changed: &[u8], at: usize) -> bool {
    let Ok(Some(before)) = tsig::find(original) else {
        return false;
    };
    let Ok((_, fixed)) = Name::parse(original, before.offset()) else {
        return false;
    };
    let data = fixed + 10;
    let Ok((_, algorithm_end)) = Name::parse(original, data) else {
        return false;
    };
    let inside = (before.offset()..fixed).contains(&at) || (data..algorithm_end).contains(&at);
    inside
        && matches!(
            tsig::find(changed),
            Ok(Some(after)) if after.offset() == before.offset() && after.record() == before.record()
        )
}

/// Any other change: the outcome is the same up to the earlier of the changed message and the
/// 100th unsigned message, and then a message from the changed one on fails, or `finish` does.
fn expect_failed(
    message: usize,
    at: usize,
    base: &Outcome,
    changed: &Outcome,
) -> Result<(), String> {
    if let Some((limit, _)) = &base.fault
        && *limit < message
    {
        if changed != base {
            return Err(format!(
                "a change of message {message} after the fault at {limit} gives {changed:?}"
            ));
        }
        return Ok(());
    }
    match &changed.fault {
        Some((index, _)) if *index >= message => Ok(()),
        Some((index, fault)) => Err(format!(
            "a change of octet {at} of message {message} fails message {index} before it: \
             {fault:?}"
        )),
        None if changed.finish.is_err() => Ok(()),
        None => Err(format!(
            "a change of octet {at} of message {message} still checks"
        )),
    }
}

/// A header with the ID `id`, the flags of the first octet after it, one question of type AXFR,
/// and `answers` records.
fn header(id: u16, flags: u8, answers: u16) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend_from_slice(&[flags, 0, 0, 1]);
    wire.extend_from_slice(&answers.to_be_bytes());
    wire.extend_from_slice(&[0, 0, 0, 0]);
    wire.extend_from_slice(b"\x07example\x00\x00\xFC\x00\x01");
    wire
}

/// A message of a stream before its signature: QR and AA, the question, and `records`.
fn body(id: u16, records: &[Record]) -> Result<Vec<u8>, String> {
    let count = u16::try_from(records.len()).map_err(|error| error.to_string())?;
    let mut wire = header(id, 0x84, count);
    for record in records {
        match &record.owner {
            None => wire.extend_from_slice(&[0xC0, 0x0C]),
            Some(labels) => {
                for label in labels {
                    wire.push(u8::try_from(label.len()).map_err(|error| error.to_string())?);
                    wire.extend_from_slice(label);
                }
                wire.push(0);
            }
        }
        wire.extend_from_slice(&u16::from(record.kind).to_be_bytes());
        wire.extend_from_slice(&[0, 1, 0, 0, 0x0E, 0x10]);
        let len = u16::try_from(record.data.len()).map_err(|error| error.to_string())?;
        wire.extend_from_slice(&len.to_be_bytes());
        wire.extend_from_slice(&record.data);
    }
    Ok(wire)
}

fn name(text: &str) -> Result<Name<'static>, String> {
    Name::from_text(text).ok_or_else(|| format!("{text} is no name"))
}
