//! The top lists of an hour that closed, in the open segment, and of a UTC day that is past, in
//! its month file.
//!
//! Each holds three lists: the names, the clients and the blocked names. A list is three streams:
//! its keys, their counts, and its rest with whether it held every key.

use std::collections::HashSet;

use super::small::HOUR_MS;
use super::wire::{In, Out};
use super::{Fault, Refusal};
use crate::{MAX_NAME_TEXT, MAX_ROW_TEXT};

/// The streams of a body of lists: the period, then three for each list.
pub(super) const STREAMS: u16 = 10;
/// The most entries of a list.
pub const MAX_ENTRIES: usize = 1000;
/// The milliseconds of a day.
const DAY_MS: i64 = 24 * HOUR_MS;
/// The bits of the hours of a day.
const HOURS_OF_A_DAY: u32 = (1 << 24) - 1;

/// A key of a list and its count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'u> {
    pub key: &'u str,
    pub count: u64,
}

/// A top list: its entries by count down and then by key, the count of the rest, and whether it
/// held every key of its period.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct List<'u> {
    pub entries: Vec<Entry<'u>>,
    pub other: u64,
    pub whole: bool,
}

/// The three lists of a period.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TopLists<'u> {
    pub names: List<'u>,
    pub clients: List<'u>,
    pub blocked: List<'u>,
}

/// The lists of an hour that closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HourlyLists<'u> {
    /// The start of the hour, in milliseconds since the Unix epoch.
    pub hour: i64,
    pub lists: TopLists<'u>,
}

/// The lists of a UTC day that is past.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyLists<'u> {
    /// The start of the day, in milliseconds since the Unix epoch.
    pub day: i64,
    /// The hours of the day that the lists miss: bit 0 for the first hour, up to bit 23.
    pub missing: u32,
    pub lists: TopLists<'u>,
}

fn encode(period: i64, missing: u32, lists: &TopLists<'_>) -> Vec<Out> {
    let mut head = Out::default();
    head.signed(period);
    head.varint(missing.into());
    let mut out = vec![head];
    for list in [&lists.names, &lists.clients, &lists.blocked] {
        let (mut keys, mut counts, mut rest) = (Out::default(), Out::default(), Out::default());
        keys.varint(list.entries.len() as u64);
        for entry in &list.entries {
            keys.text(entry.key);
            counts.varint(entry.count);
        }
        rest.varint(list.other);
        rest.byte(u8::from(list.whole));
        out.extend([keys, counts, rest]);
    }
    out
}

fn decode<'u>(streams: Vec<In<'u>>, align: i64) -> Result<(i64, u32, TopLists<'u>), Refusal> {
    let streams: [In<'u>; STREAMS as usize] = streams.try_into().map_err(|_| Refusal::Table)?;
    let [mut head, mut lists @ ..] = streams;
    let period = head.signed()?;
    if period.rem_euclid(align) != 0 {
        return Err(head.fault(Fault::Align));
    }
    let missing = head.bounded(HOURS_OF_A_DAY.into())? as u32;
    head.end()?;
    let mut read = [List::default(), List::default(), List::default()];
    for (place, (list, bound)) in read
        .iter_mut()
        .zip([MAX_NAME_TEXT, MAX_ROW_TEXT, MAX_NAME_TEXT])
        .enumerate()
    {
        let [keys, counts, rest] = &mut lists[3 * place..3 * place + 3] else {
            return Err(Refusal::Table);
        };
        let count = keys.count(MAX_ENTRIES)?;
        let mut seen = HashSet::with_capacity(count);
        for _ in 0..count {
            let entry = Entry {
                key: keys.text(bound)?,
                count: counts.varint()?,
            };
            let ordered = list.entries.last().is_none_or(|last| {
                last.count > entry.count || (last.count == entry.count && last.key < entry.key)
            });
            if entry.count == 0 || !ordered || !seen.insert(entry.key) {
                return Err(counts.fault(Fault::Order));
            }
            list.entries.push(entry);
        }
        list.other = rest.varint()?;
        list.whole = match rest.byte()? {
            0 => false,
            1 => true,
            _ => return Err(rest.fault(Fault::Code)),
        };
    }
    lists.into_iter().try_for_each(In::end)?;
    let [names, clients, blocked] = read;
    Ok((
        period,
        missing,
        TopLists {
            names,
            clients,
            blocked,
        },
    ))
}

pub(super) fn encode_hourly(lists: &HourlyLists<'_>) -> Vec<Out> {
    encode(lists.hour, 0, &lists.lists)
}

pub(super) fn encode_daily(lists: &DailyLists<'_>) -> Vec<Out> {
    encode(lists.day, lists.missing, &lists.lists)
}

/// The lists of an hour. An hour misses no hour of its own, so its bit set is 0.
pub(super) fn decode_hourly(streams: Vec<In<'_>>) -> Result<HourlyLists<'_>, Refusal> {
    match decode(streams, HOUR_MS)? {
        (hour, 0, lists) => Ok(HourlyLists { hour, lists }),
        _ => Err(Refusal::Stream {
            stream: 0,
            fault: Fault::Bound,
        }),
    }
}

pub(super) fn decode_daily(streams: Vec<In<'_>>) -> Result<DailyLists<'_>, Refusal> {
    let (day, missing, lists) = decode(streams, DAY_MS)?;
    Ok(DailyLists {
        day,
        missing,
        lists,
    })
}
