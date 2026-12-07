//! The counters of the questions of an hour, and the two kinds that hold them: a counts frame of
//! the log, in a group for each hour, and a seal of a month file.
//!
//! A set of counters is nine streams, column by column across the sets of a body: the six totals,
//! the sources, the transports, the record types and their rest, the response codes and their
//! rest, and the bands of time with their sums.

use tadoru_core::Transport;

use super::codes::{self, Word};
use super::small::HOUR_MS;
use super::wire::{In, Out};
use super::{Fault, Refusal};
use crate::Source;
use crate::bands::BANDS;

/// The streams of one column of sets of counters.
const COUNTER_STREAMS: usize = 9;
/// The streams of a counts frame: the hours of its groups, then their counters.
pub(super) const GROUP_STREAMS: u16 = 1 + COUNTER_STREAMS as u16;
/// The streams of a seal: its own fields and counters, then the hours and the counters of its
/// corrections.
pub(super) const SEAL_STREAMS: u16 = 2 * (1 + COUNTER_STREAMS as u16);

/// The sources of a set of counters, one for each source, at the place of its code less one.
pub const SOURCES: usize = 7;
/// The transports of a set of counters, one for each transport, at the place of its code less
/// one: UDP, TCP, TLS, HTTPS, QUIC and HTTP/3.
pub const TRANSPORTS: usize = 6;

// A new source or transport does not build until its set of counters has room for it.
const _: () = assert!(SOURCES == Source::ALL.len());
const _: () = assert!(TRANSPORTS == codes::TRANSPORTS.len());
/// The most record types that a set counts on their own. The rest count together.
pub const MAX_TYPES: usize = 256;
/// The most response codes that a set counts on their own.
pub const MAX_RCODES: usize = 64;
/// The most groups of a counts frame.
pub const MAX_GROUPS: usize = 1024;
/// The most corrections of a seal.
pub const MAX_CORRECTIONS: usize = 1024;
/// The most record types and response codes of all the sets of one body, so the decoded body of
/// a small frame of many empty sets stays small.
pub const MAX_KEYS: usize = 65_536;
/// The longest run of empty hours of one seal: more than a century.
pub const MAX_RUN_HOURS: u32 = 1_000_000;
/// The most early seals of an hour: the jobs of redaction of a day that seal early.
pub const MAX_EARLY_PARTS: u8 = 8;
/// The count of the early seals of an hour where a start found one on the disk, and so cannot
/// know how many went: the hour is never whole.
pub const UNKNOWN_PARTS: u8 = 15;

/// How the questions of an hour, or of a correction, were kept: the lowest and the highest N of
/// its question rows that hold one, and whether a counts group held questions. Two sum by the
/// lowest low, the highest high, and `counts` of either, so a sum loses nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sampling {
    pub n: Option<(u32, u32)>,
    pub counts: bool,
}

impl Sampling {
    /// A question row kept as one in `n`.
    pub fn add_n(&mut self, n: u32) {
        let n = n.max(1);
        self.n = Some(match self.n {
            None => (n, n),
            Some((low, high)) => (low.min(n), high.max(n)),
        });
    }

    /// The sum of `self` and `other`.
    pub fn add(&mut self, other: Self) {
        if let Some((low, high)) = other.n {
            self.add_n(low);
            self.add_n(high);
        }
        self.counts |= other.counts;
    }
}

/// The counters of the questions of an hour, or of a correction of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counters {
    pub queries: u64,
    pub blocked: u64,
    pub cached: u64,
    pub failed: u64,
    pub failures: u64,
    pub authoritative: u64,
    pub sources: [u64; SOURCES],
    pub transports: [u64; TRANSPORTS],
    /// Each record type with its count, the types rising, each count 1 or more.
    pub types: Vec<(u16, u64)>,
    pub other_types: u64,
    /// Each response code with its count, the codes rising, each count 1 or more.
    pub rcodes: Vec<(u16, u64)>,
    pub other_rcodes: u64,
    pub bands: [u64; BANDS],
    /// The sum of the times taken of the questions of each band, in microseconds.
    pub band_sums: [u64; BANDS],
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            queries: 0,
            blocked: 0,
            cached: 0,
            failed: 0,
            failures: 0,
            authoritative: 0,
            sources: [0; SOURCES],
            transports: [0; TRANSPORTS],
            types: Vec::new(),
            other_types: 0,
            rcodes: Vec::new(),
            other_rcodes: 0,
            bands: [0; BANDS],
            band_sums: [0; BANDS],
        }
    }
}

impl Counters {
    /// The questions of `source`, at the place of its code.
    pub fn source(&self, source: Source) -> u64 {
        self.sources[usize::from(source.code()) - 1]
    }

    pub fn source_mut(&mut self, source: Source) -> &mut u64 {
        &mut self.sources[usize::from(source.code()) - 1]
    }

    /// The questions of `transport`, at the place of its code.
    pub fn transport(&self, transport: Transport) -> u64 {
        self.transports[usize::from(transport.code()) - 1]
    }

    pub fn transport_mut(&mut self, transport: Transport) -> &mut u64 {
        &mut self.transports[usize::from(transport.code()) - 1]
    }
}

/// The counts of the questions of one hour that a flush met, and that the log keeps no row of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountGroup {
    /// The start of the hour, in milliseconds since the Unix epoch.
    pub hour: i64,
    pub counters: Counters,
}

/// A frame of a file: the number of its segment and its number in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    pub segment: u64,
    pub frame: u32,
}

/// The counters that a late question adds to an hour that is sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correction {
    /// The start of the target hour.
    pub hour: i64,
    pub counters: Counters,
    pub sampling: Sampling,
}

/// The seal of an hour that closed, or of a run of empty hours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    /// The start of the first hour.
    pub hour: i64,
    /// The hours that it seals: 1, or more for a run of empty hours.
    pub hours: u32,
    pub counters: Counters,
    pub devices: u64,
    /// The p50, p95 and p99 of the times taken of the hour, where it had questions.
    pub percentiles: Option<[u32; 3]>,
    /// The devices passed their bound, so `devices` counts part of them.
    pub devices_estimated: bool,
    /// The times passed their bound, so the percentiles come from the bands.
    pub times_estimated: bool,
    /// A redaction sealed the hour before its end.
    pub early: bool,
    /// A purge of the clients took the keys of the clients out of the lists of the hour.
    pub purged: bool,
    /// The frame of the hourly lists of the hour, or none where the hour has no list.
    pub lists: Option<Position>,
    /// The last frame of rows or counts that the seal counted, or none where no frame is counted.
    pub covers: Option<Position>,
    /// The corrections of other hours, their hours rising.
    pub corrections: Vec<Correction>,
    /// How the questions of its hours were kept.
    pub sampling: Sampling,
    /// The first hour of the store, or none where the start did not know it.
    pub origin: Option<i64>,
    /// The early seals of its first hour before it: 0 for an early seal, and [`UNKNOWN_PARTS`]
    /// where a start found one and cannot know how many went.
    pub early_parts: u8,
}

/// The bits of the flags of a seal.
mod flag {
    pub(super) const DEVICES: u8 = 1;
    pub(super) const TIMES: u8 = 2;
    pub(super) const EARLY: u8 = 4;
    pub(super) const PURGED: u8 = 8;
    pub(super) const ALL: u8 = DEVICES | TIMES | EARLY | PURGED;
}

fn encode_counters<'c>(sets: impl Iterator<Item = &'c Counters>) -> Vec<Out> {
    let mut out: Vec<Out> = (0..COUNTER_STREAMS).map(|_| Out::default()).collect();
    for set in sets {
        for total in [
            set.queries,
            set.blocked,
            set.cached,
            set.failed,
            set.failures,
            set.authoritative,
        ] {
            out[0].varint(total);
        }
        set.sources.iter().for_each(|count| out[1].varint(*count));
        set.transports
            .iter()
            .for_each(|count| out[2].varint(*count));
        for (stream, list) in [(3, &set.types), (5, &set.rcodes)] {
            out[stream].varint(list.len() as u64);
            for (code, count) in list {
                out[stream].varint((*code).into());
                out[stream].varint(*count);
            }
        }
        out[4].varint(set.other_types);
        out[6].varint(set.other_rcodes);
        set.bands.iter().for_each(|count| out[7].varint(*count));
        set.band_sums.iter().for_each(|sum| out[8].varint(*sum));
    }
    out
}

/// `count` sets of counters from their nine streams, to the end of each. `keys` is what is left
/// of [`MAX_KEYS`] for the body.
fn decode_counters(
    streams: &mut [In<'_>],
    count: usize,
    keys: &mut usize,
) -> Result<Vec<Counters>, Refusal> {
    let mut sets = Vec::with_capacity(count);
    for _ in 0..count {
        let mut set = Counters::default();
        decode_set(streams, keys, &mut set)?;
        sets.push(set);
    }
    Ok(sets)
}

/// The next set of counters of the nine streams into `set`, whose lists it reuses.
fn decode_set(streams: &mut [In<'_>], keys: &mut usize, set: &mut Counters) -> Result<(), Refusal> {
    let mut totals = [0; 6];
    for total in &mut totals {
        *total = streams[0].varint()?;
    }
    [
        set.queries,
        set.blocked,
        set.cached,
        set.failed,
        set.failures,
        set.authoritative,
    ] = totals;
    for count in &mut set.sources {
        *count = streams[1].varint()?;
    }
    for count in &mut set.transports {
        *count = streams[2].varint()?;
    }
    codes_into(&mut streams[3], MAX_TYPES, keys, &mut set.types)?;
    set.other_types = streams[4].varint()?;
    codes_into(&mut streams[5], MAX_RCODES, keys, &mut set.rcodes)?;
    set.other_rcodes = streams[6].varint()?;
    for count in &mut set.bands {
        *count = streams[7].varint()?;
    }
    for sum in &mut set.band_sums {
        *sum = streams[8].varint()?;
    }
    Ok(())
}

/// A list of codes and their counts into `list`, which it clears first: at most `most`, the codes
/// rising, each count 1 or more.
fn codes_into(
    stream: &mut In<'_>,
    most: usize,
    keys: &mut usize,
    list: &mut Vec<(u16, u64)>,
) -> Result<(), Refusal> {
    let count = stream.count(most.min(*keys))?;
    *keys -= count;
    list.clear();
    list.reserve_exact(count);
    for _ in 0..count {
        let code = stream.bounded(u16::MAX.into())? as u16;
        let tally = stream.varint()?;
        if tally == 0 || list.last().is_some_and(|(last, _)| *last >= code) {
            return Err(stream.fault(Fault::Order));
        }
        list.push((code, tally));
    }
    Ok(())
}

/// The start of an hour, with each hour after the one before it.
fn hours_of(stream: &mut In<'_>, count: usize) -> Result<Vec<i64>, Refusal> {
    let mut hours: Vec<i64> = Vec::with_capacity(count);
    for _ in 0..count {
        let hour = stream.signed()?;
        if hour.rem_euclid(HOUR_MS) != 0 {
            return Err(stream.fault(Fault::Align));
        }
        if hours.last().is_some_and(|last| *last >= hour) {
            return Err(stream.fault(Fault::Order));
        }
        hours.push(hour);
    }
    Ok(hours)
}

fn end_all(streams: Vec<In<'_>>) -> Result<(), Refusal> {
    streams.into_iter().try_for_each(In::end)
}

pub(super) fn encode_groups(groups: &[CountGroup]) -> Vec<Out> {
    let mut hours = Out::default();
    hours.varint(groups.len() as u64);
    groups.iter().for_each(|group| hours.signed(group.hour));
    let mut out = vec![hours];
    out.extend(encode_counters(groups.iter().map(|group| &group.counters)));
    out
}

pub(super) fn decode_groups(mut streams: Vec<In<'_>>) -> Result<Vec<CountGroup>, Refusal> {
    let count = streams[0].count(MAX_GROUPS)?;
    let hours = hours_of(&mut streams[0], count)?;
    let mut keys = MAX_KEYS;
    let sets = decode_counters(&mut streams[1..], count, &mut keys)?;
    end_all(streams)?;
    Ok(hours
        .into_iter()
        .zip(sets)
        .map(|(hour, counters)| CountGroup { hour, counters })
        .collect())
}

fn put_position(out: &mut Out, position: Option<Position>) {
    out.some(position.map(|position| position.segment));
    if let Some(position) = position {
        out.varint(position.frame.into());
    }
}

fn position_of(stream: &mut In<'_>) -> Result<Option<Position>, Refusal> {
    match stream.some(u64::MAX - 1)? {
        None => Ok(None),
        Some(segment) => Ok(Some(Position {
            segment,
            frame: stream.bounded(u32::MAX.into())? as u32,
        })),
    }
}

fn put_sampling(out: &mut Out, sampling: Sampling) {
    out.byte(u8::from(sampling.counts) | (u8::from(sampling.n.is_some()) << 1));
    if let Some((low, high)) = sampling.n {
        out.varint(low.into());
        out.varint(high.into());
    }
}

/// A sampling: its low N at least 1 and at most its high N.
fn sampling_of(stream: &mut In<'_>) -> Result<Sampling, Refusal> {
    let flags = stream.byte()?;
    if flags & !3 != 0 {
        return Err(stream.fault(Fault::Code));
    }
    let n = match flags & 2 != 0 {
        false => None,
        true => {
            let low = stream.bounded(u32::MAX.into())? as u32;
            let high = stream.bounded(u32::MAX.into())? as u32;
            if low == 0 || low > high {
                return Err(stream.fault(Fault::Order));
            }
            Some((low, high))
        }
    };
    Ok(Sampling {
        n,
        counts: flags & 1 != 0,
    })
}

/// An hour that can be absent.
pub(super) fn put_hour(out: &mut Out, hour: Option<i64>) {
    match hour {
        None => out.byte(0),
        Some(hour) => {
            out.byte(1);
            out.signed(hour);
        }
    }
}

/// An hour that can be absent, at the start of an hour where present.
pub(super) fn hour_of_some(stream: &mut In<'_>) -> Result<Option<i64>, Refusal> {
    match stream.byte()? {
        0 => Ok(None),
        1 => {
            let hour = stream.signed()?;
            match hour.rem_euclid(HOUR_MS) == 0 {
                true => Ok(Some(hour)),
                false => Err(stream.fault(Fault::Align)),
            }
        }
        _ => Err(stream.fault(Fault::Code)),
    }
}

pub(super) fn encode_seal(seal: &Seal) -> Vec<Out> {
    let mut fields = Out::default();
    fields.signed(seal.hour);
    fields.varint(seal.hours.into());
    fields.varint(seal.devices);
    fields.byte(
        [
            (seal.devices_estimated, flag::DEVICES),
            (seal.times_estimated, flag::TIMES),
            (seal.early, flag::EARLY),
            (seal.purged, flag::PURGED),
        ]
        .iter()
        .filter(|(set, _)| *set)
        .fold(0, |flags, (_, bit)| flags | bit),
    );
    match seal.percentiles {
        None => fields.byte(0),
        Some(percentiles) => {
            fields.byte(1);
            percentiles
                .iter()
                .for_each(|value| fields.varint((*value).into()));
        }
    }
    put_position(&mut fields, seal.lists);
    put_position(&mut fields, seal.covers);
    put_sampling(&mut fields, seal.sampling);
    put_hour(&mut fields, seal.origin);
    fields.byte(seal.early_parts);
    let mut out = vec![fields];
    out.extend(encode_counters(std::iter::once(&seal.counters)));
    let mut hours = Out::default();
    hours.varint(seal.corrections.len() as u64);
    seal.corrections
        .iter()
        .for_each(|correction| hours.signed(correction.hour));
    seal.corrections
        .iter()
        .for_each(|correction| put_sampling(&mut hours, correction.sampling));
    out.push(hours);
    out.extend(encode_counters(
        seal.corrections
            .iter()
            .map(|correction| &correction.counters),
    ));
    out
}

pub(super) fn decode_seal(streams: Vec<In<'_>>) -> Result<Seal, Refusal> {
    let mut found: Option<Seal> = None;
    let mut corrections = Vec::new();
    walk_seal(streams, &mut |part| match part {
        SealPart::Base(base) => found = Some(base.clone()),
        SealPart::Correction(correction) => corrections.push(correction.clone()),
    })?;
    let mut seal = found.ok_or(Refusal::Table)?;
    seal.corrections = corrections;
    Ok(seal)
}

/// A part of a seal, as [`super::read_seal`] gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealPart<'s> {
    /// The seal with no correction.
    Base(&'s Seal),
    /// Its next correction, in their order.
    Correction(&'s Correction),
}

/// The most bytes of the unpacked body of a seal that decodes, by the bounds of the decoder: a
/// varint takes 10 bytes at most, a code and its count 13, and a sampling 21 with room to spare.
pub const SEAL_UNPACKED_BYTES: usize = 2 << 20;

/// The bytes of one set of counters at most: 107 varints.
const SET_BYTES: usize = (6 + SOURCES + TRANSPORTS + 4 + 2 * crate::bands::BANDS) * 10;
/// The bytes of the fields of a seal and of the table of its streams, at most.
const FIELDS_BYTES: usize = 300;
const _: () = assert!(
    (1 + MAX_CORRECTIONS) * SET_BYTES
        + MAX_KEYS * 13
        + (MAX_CORRECTIONS * 10 + 2)
        + MAX_CORRECTIONS * 21
        + FIELDS_BYTES
        <= SEAL_UNPACKED_BYTES
);
const _: () = assert!(2 + 8 * SEAL_STREAMS as usize + 120 <= FIELDS_BYTES);

/// Check the unpacked body of a seal whole, then give it to `each`: its base, then each
/// correction in its turn, decoded into one scratch set. So no list of its corrections is built,
/// and a body that fails gives nothing.
pub(super) fn visit_seal(
    unpacked: &[u8],
    each: &mut dyn FnMut(SealPart<'_>),
) -> Result<(), Refusal> {
    walk_seal(super::wire::split(unpacked, SEAL_STREAMS)?, &mut |_| {})?;
    walk_seal(super::wire::split(unpacked, SEAL_STREAMS)?, each)
}

/// Decode the streams of a seal to the end of each, and give each part to `each` as it decodes.
fn walk_seal(mut streams: Vec<In<'_>>, each: &mut dyn FnMut(SealPart<'_>)) -> Result<(), Refusal> {
    let mut keys = MAX_KEYS;
    let fields = &mut streams[0];
    let hour = fields.signed()?;
    if hour.rem_euclid(HOUR_MS) != 0 {
        return Err(fields.fault(Fault::Align));
    }
    let hours = fields.varint()?;
    if hours == 0 || hours > MAX_RUN_HOURS.into() {
        return Err(fields.fault(Fault::Bound));
    }
    let devices = fields.varint()?;
    let flags = fields.byte()?;
    if flags & !flag::ALL != 0 {
        return Err(fields.fault(Fault::Code));
    }
    let percentiles = match fields.byte()? {
        0 => None,
        1 => {
            let mut values = [0u32; 3];
            for value in &mut values {
                *value = fields.bounded(u32::MAX.into())? as u32;
            }
            if values[0] > values[1] || values[1] > values[2] {
                return Err(fields.fault(Fault::Order));
            }
            Some(values)
        }
        _ => return Err(fields.fault(Fault::Code)),
    };
    let lists = position_of(fields)?;
    let covers = position_of(fields)?;
    let sampling = sampling_of(fields)?;
    let origin = hour_of_some(fields)?;
    let early_parts = fields.byte()?;
    let early = flags & flag::EARLY != 0;
    if (early_parts > MAX_EARLY_PARTS && early_parts != UNKNOWN_PARTS)
        || (early && early_parts != 0)
    {
        return Err(fields.fault(Fault::Bound));
    }
    let mut counters = Counters::default();
    decode_set(
        &mut streams[1..1 + COUNTER_STREAMS],
        &mut keys,
        &mut counters,
    )?;
    each(SealPart::Base(&Seal {
        hour,
        hours: hours as u32,
        counters,
        devices,
        percentiles,
        devices_estimated: flags & flag::DEVICES != 0,
        times_estimated: flags & flag::TIMES != 0,
        early,
        purged: flags & flag::PURGED != 0,
        lists,
        covers,
        corrections: Vec::new(),
        sampling,
        origin,
        early_parts,
    }));
    let corrections_at = 1 + COUNTER_STREAMS;
    let count = streams[corrections_at].count(MAX_CORRECTIONS)?;
    let targets = hours_of(&mut streams[corrections_at], count)?;
    let samplings = (0..count)
        .map(|_| sampling_of(&mut streams[corrections_at]))
        .collect::<Result<Vec<_>, _>>()?;
    let mut scratch = Correction {
        hour: 0,
        counters: Counters::default(),
        sampling: Sampling::default(),
    };
    for (hour, sampling) in targets.into_iter().zip(samplings) {
        decode_set(
            &mut streams[corrections_at + 1..],
            &mut keys,
            &mut scratch.counters,
        )?;
        scratch.hour = hour;
        scratch.sampling = sampling;
        each(SealPart::Correction(&scratch));
    }
    end_all(streams)
}
