//! `hourly` and `latency` on the rollups: each hour sums its seals, its corrections and its part
//! of the view, one decoded seal at a time.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tadoru_core::Transport;

use crate::bands::{BANDS, Sums, nearest_rank};
use crate::frame::{self, Before, Correction, Counters, Header, Sampling, Seal, SealPart};
use crate::kept::HourKept;
use crate::rollup::{HOUR_MS, add_counters, day_of, hour_of, month_path};
use crate::segment::Reading;
use crate::{
    Breakdown, Hourly, Latency, REMAINDER, Source, TOP_CODES_PER_HOUR, TOP_TYPES_PER_HOUR, Tallied,
    Transports,
};

use super::catalog::{SealEntry, Summary};
use super::span::{Merge, Parts, Span, State, floor_of};
use super::top::ListKind;
use super::view::{Taken, ViewHour};
use super::{Stats, StatsError, lock};
use crate::reads::Lease;

/// The most hours of one answer of `hourly`: 31 days.
pub const HOURLY_HOURS: i64 = 744;

/// One hour of `hourly`, and whether its devices or its percentiles are estimates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HourStats {
    pub hourly: Hourly,
    /// Its devices or its percentiles are not exact: past their bounds, more than one part, a
    /// correction, a purge, a part that went, or a day that is not exact.
    pub estimated: bool,
}

/// The sum of the parts of one hour.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Hour {
    pub(crate) counters: Counters,
    devices: u64,
    percentiles: Option<[u32; 3]>,
    /// The seals of the hour and its part of the view.
    pub(crate) parts: u32,
    pub(crate) found: Parts,
    estimated: bool,
    purged: bool,
    sampling: Sampling,
}

impl Hour {
    fn add_figures(&mut self, counters: &Counters, devices: u64, percentiles: Option<[u32; 3]>) {
        add_counters(&mut self.counters, counters);
        self.devices = self.devices.max(devices);
        self.percentiles = percentiles;
        self.parts += 1;
    }

    fn add_seal(&mut self, seal: &Seal) {
        self.add_figures(&seal.counters, seal.devices, seal.percentiles);
        self.estimated |= seal.devices_estimated || seal.times_estimated;
        self.purged |= seal.purged;
        self.sampling.add(seal.sampling);
    }

    fn add_view(&mut self, hour: &ViewHour) {
        let figures = &hour.figures;
        self.add_figures(&figures.counters, figures.devices, figures.percentiles);
        self.estimated |= figures.devices_estimated || figures.times_estimated;
        self.sampling.add(figures.sampling);
    }

    fn add_correction(&mut self, correction: &Correction) {
        add_counters(&mut self.counters, &correction.counters);
        self.sampling.add(correction.sampling);
        self.found.corrections = true;
    }
}

/// One hour of a read: its state and what its parts sum to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadHour {
    pub(crate) hour: i64,
    pub(crate) state: State,
    pub(crate) sum: Hour,
}

/// A part of the hours of a read.
pub(super) enum Part<'p> {
    /// A seal that meets the range, with no correction.
    Seal(&'p SealEntry, &'p Seal),
    /// A correction of an hour of the range, sealed or waiting.
    Correction(&'p Correction),
    /// The open hour or the next hour of the view.
    View(&'p ViewHour),
}

/// What a read holds: the view that it copied, the summaries of the catalog, and the files that
/// it opened.
pub(crate) struct Read<'s> {
    stats: &'s Stats,
    pub(super) view: Option<Taken>,
    pub(super) files: Vec<Arc<Summary>>,
    pub(super) span: Span,
    readings: Vec<Option<Reading>>,
    /// The days of the seals that did not read again as their entries.
    unread: BTreeSet<i64>,
}

impl<'s> Read<'s> {
    /// The view first, then the catalog, for the hours from `from` to `to` at `now`. Each
    /// correction that waits in the view for an hour of the range goes to `fold`, with the floor,
    /// under the lock of the slot. A read of a top list copies the list `list` of the hours of
    /// the view there too.
    pub(super) fn new(
        stats: &'s Stats,
        from: i64,
        to: i64,
        now: i64,
        list: Option<ListKind>,
        fold: &mut dyn FnMut(&Correction, i64),
    ) -> Result<Self, StatsError> {
        let (view, floor) = {
            let slot = stats.slot.lock();
            let floor = floor_of(
                slot.as_ref().map_or(now, |view| view.open.start),
                stats.stats_days,
            );
            let view = slot.as_ref().map(|view| {
                view.take(from, to, floor, list, &mut |correction| {
                    fold(correction, floor)
                })
            });
            (view, floor)
        };
        let files = lock(&stats.catalog).refresh(&stats.tree, floor)?;
        let span = Span::of(view.as_ref(), &files, floor);
        Ok(Self {
            stats,
            readings: (0..files.len()).map(|_| None).collect(),
            view,
            files,
            span,
            unread: BTreeSet::new(),
        })
    }

    /// Give each part of the hours from `from` to `to` to `each`: the seals in the order of the
    /// log up to the cutoff of the view, their corrections, then the hours of the view. The
    /// corrections that wait in the view went to the fold of [`Self::new`] before them.
    pub(super) fn parts(
        &mut self,
        from: i64,
        to: i64,
        each: &mut dyn FnMut(Part<'_>),
    ) -> Result<(), StatsError> {
        let files = self.files.clone();
        let cut = self.view.as_ref().map(|view| view.sealed);
        let mut unpacked = Vec::new();
        for (file, entry) in Merge::new(&files, cut).filter(|(_, entry)| entry.meets(from, to)) {
            let frame = self.bytes(file, entry.offset, entry.len)?;
            let number = Header::parse(&frame).map(|header| header.number);
            let mut matched = false;
            let read =
                frame::read_seal(
                    &frame,
                    0,
                    Before::default(),
                    &mut unpacked,
                    &mut |part| match part {
                        SealPart::Base(seal) => {
                            matched = number == Ok(entry.number)
                                && seal.hour == entry.hour()
                                && seal.hours == entry.hours;
                            if matched {
                                each(Part::Seal(entry, seal));
                            }
                        }
                        SealPart::Correction(correction) => {
                            if matched && from <= correction.hour && correction.hour <= to {
                                each(Part::Correction(correction));
                            }
                        }
                    },
                );
            if read.is_err() || !matched {
                self.unread.insert(day_of(entry.hour()));
            }
        }
        if let Some(view) = &self.view {
            view.hours.iter().for_each(|hour| each(Part::View(hour)));
        }
        Ok(())
    }

    /// The `len` bytes at `offset` of the file of `files[file]`, through a descriptor of the file
    /// that the catalog scanned.
    pub(super) fn bytes(
        &mut self,
        file: usize,
        offset: u32,
        len: u32,
    ) -> Result<Vec<u8>, StatsError> {
        if self.readings[file].is_none() {
            let summary = &self.files[file];
            let path = month_path(summary.month.0, summary.month.1);
            let reading = Reading::open(&self.stats.tree, &path)?;
            let reading = reading.ok_or(StatsError::Busy)?;
            let (device, inode, _) = reading.stat()?;
            if !summary.is(device, inode) {
                // The file was written again since the refresh: the read goes again.
                return Err(StatsError::Busy);
            }
            self.readings[file] = Some(reading);
        }
        let reading = self.readings[file].as_ref().ok_or(StatsError::Busy)?;
        Ok(reading.read(offset.into(), len as usize)?)
    }

    /// Whether the day that starts at `day` is not exact for this read.
    pub(super) fn day_not_exact(&self, day: i64) -> bool {
        self.unread.contains(&day)
            || self
                .view
                .as_ref()
                .is_some_and(|view| view.late_days.contains(&day))
            || self.files.iter().any(|file| file.day_not_exact(day))
    }

    /// Whether `hour` is still being counted: the open hour, the next hour, or the hour of the
    /// clock.
    fn counting(&self, hour: i64, now: i64) -> bool {
        hour == hour_of(now)
            || self
                .view
                .as_ref()
                .is_some_and(|view| hour == view.open || hour == view.next())
    }
}

impl Stats {
    /// The hours that start from `from` to `to` that hold questions, oldest first, at `now`.
    ///
    /// # Errors
    ///
    /// [`StatsError::Range`] for more than [`HOURLY_HOURS`] hours, [`StatsError::Busy`] where the
    /// read found no place or no room, or a month file that did not read.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn hourly(&self, from: i64, to: i64, now: i64) -> Result<Vec<HourStats>, StatsError> {
        self.hourly_leased(from, to, now).map(|(hours, _)| hours)
    }

    /// [`Self::hourly`], with a share of the lease of its place for the body of the answer.
    ///
    /// # Errors
    ///
    /// As [`Self::hourly`], and [`StatsError::Clearing`] where a job of a redaction set the
    /// barrier.
    pub(crate) fn hourly_leased(
        &self,
        from: i64,
        to: i64,
        now: i64,
    ) -> Result<(Vec<HourStats>, Lease), StatsError> {
        hour_range(from, to)?;
        let place = self.place()?;
        let (read, hours) = self.hours(from, to, now)?;
        let hours = hours
            .into_iter()
            .filter(|hour| hour.state != State::Outside && hour.sum.counters.queries > 0)
            .map(|hour| {
                let one = hour.sum.parts == 1 && !hour.sum.found.corrections;
                let estimated = hour.sum.estimated
                    || !one
                    || hour.sum.purged
                    || hour.state == State::PartMissing
                    || read.day_not_exact(day_of(hour.hour));
                HourStats {
                    hourly: answer(&hour, one, read.counting(hour.hour, now)),
                    estimated,
                }
            })
            .collect();
        Ok((hours, place.share()))
    }

    /// Each hour that starts from `from` to `to`, with its state and its sum, and the read.
    pub(crate) fn hours(
        &self,
        from: i64,
        to: i64,
        now: i64,
    ) -> Result<(Read<'_>, Vec<ReadHour>), StatsError> {
        let (from, count) = hour_range(from, to)?;
        let to = from.saturating_add((count - 1).max(0) * HOUR_MS);
        let mut sums: BTreeMap<i64, Hour> = BTreeMap::new();
        let mut read = Read::new(self, from, to, now, None, &mut |correction, _| {
            sums.entry(correction.hour)
                .or_default()
                .add_correction(correction);
        })?;
        if count == 0 {
            return Ok((read, Vec::new()));
        }
        read.parts(from, to, &mut |part| match part {
            Part::Seal(entry, seal) => {
                let mut hour = entry.hour().max(from);
                while hour < entry.end() && hour <= to {
                    let sum = sums.entry(hour).or_default();
                    match (hour == entry.hour(), entry.early()) {
                        (true, true) => sum.found.early = sum.found.early.saturating_add(1),
                        (true, false) => sum.found.ordinary = Some(entry.early_parts()),
                        (false, _) => sum.found.ordinary = Some(0),
                    }
                    if seal.hours == 1 {
                        sum.add_seal(seal);
                    }
                    hour += HOUR_MS;
                }
            }
            Part::Correction(correction) => sums
                .entry(correction.hour)
                .or_default()
                .add_correction(correction),
            Part::View(hour) => sums.entry(hour.start).or_default().add_view(hour),
        })?;
        let hours = (0..count)
            .map(|index| {
                let hour = from + index * HOUR_MS;
                let sum = sums.remove(&hour).unwrap_or_default();
                let state = read.span.state(hour, sum.found, read.view.as_ref());
                ReadHour { hour, state, sum }
            })
            .collect();
        Ok((read, hours))
    }

    /// The response time of the hours that start from `from` to `to`, at `now`, from the bands
    /// of their parts.
    ///
    /// # Errors
    ///
    /// [`StatsError::Busy`] where the read found no place or no room, or a month file that did
    /// not read.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn latency(&self, from: i64, to: i64, now: i64) -> Result<Latency, StatsError> {
        self.latency_leased(from, to, now)
            .map(|(latency, _)| latency)
    }

    /// [`Self::latency`], with a share of the lease of its place for the body of the answer.
    ///
    /// # Errors
    ///
    /// As [`Self::latency`], and [`StatsError::Clearing`] where a job of a redaction set the
    /// barrier.
    pub(crate) fn latency_leased(
        &self,
        from: i64,
        to: i64,
        now: i64,
    ) -> Result<(Latency, Lease), StatsError> {
        let place = self.place()?;
        let (from, to) = (first_hour(from), hour_of(to));
        let mut timed = Timed::default();
        // A correction waits only for a sealed hour, so of the hours being counted only the
        // hour of the clock can be its hour.
        let mut read = Read::new(self, from, to, now, None, &mut |correction, floor| {
            let counted = [hour_of(now); 3];
            timed.add(correction.hour, &correction.counters, floor, &counted);
        })?;
        let floor = read.span.floor;
        let counted = match &read.view {
            Some(view) => [hour_of(now), view.open, view.next()],
            None => [hour_of(now); 3],
        };
        read.parts(from, to, &mut |part| {
            let (hour, counters) = match part {
                Part::Seal(entry, seal) if seal.hours == 1 => (entry.hour(), &seal.counters),
                Part::Seal(..) => return,
                Part::Correction(correction) => (correction.hour, &correction.counters),
                Part::View(hour) => (hour.start, &hour.figures.counters),
            };
            if (from..=to).contains(&hour) {
                timed.add(hour, counters, floor, &counted);
            }
        })?;
        let sums = Sums::from(timed.bands);
        let latency = Latency {
            answers: timed.answers,
            queries: timed.queries,
            since: timed.since,
            counting: timed.counting,
            behind: false,
            p50: sums.percentile(50),
            p95: sums.percentile(95),
            p99: sums.percentile(99),
        };
        Ok((latency, place.share()))
    }
}

/// What `latency` sums: the bands of the parts whose questions each have a band, the questions
/// of every part, the first hour with bands, and whether an hour is still being counted.
struct Timed {
    bands: [u64; BANDS],
    answers: u64,
    queries: u64,
    since: Option<i64>,
    counting: bool,
}

impl Default for Timed {
    fn default() -> Self {
        Self {
            bands: [0; BANDS],
            answers: 0,
            queries: 0,
            since: None,
            counting: false,
        }
    }
}

impl Timed {
    /// Add `counters` of `hour`, where the hour is at `floor` or later and has questions.
    /// `counted` holds the hours that are still being counted.
    fn add(&mut self, hour: i64, counters: &Counters, floor: i64, counted: &[i64; 3]) {
        if hour < floor || counters.queries == 0 {
            return;
        }
        self.queries = self.queries.saturating_add(counters.queries);
        self.counting |= counted.contains(&hour);
        let banded = counters
            .bands
            .iter()
            .fold(0u64, |sum, count| sum.saturating_add(*count));
        if banded == counters.queries {
            self.answers = self.answers.saturating_add(counters.queries);
            for (sum, count) in self.bands.iter_mut().zip(counters.bands) {
                *sum = sum.saturating_add(count);
            }
            self.since = Some(self.since.map_or(hour, |since| since.min(hour)));
        }
    }
}

/// The first hour and the count of the hours that start from `from` to `to`, both in: a count of
/// 0 where none does, and [`StatsError::Range`] for more than [`HOURLY_HOURS`]. The count comes
/// in 128 bits, so no edge of `i64` overflows it.
fn hour_range(from: i64, to: i64) -> Result<(i64, i64), StatsError> {
    let (first, last) = (first_hour(from), hour_of(to));
    let count = (i128::from(last) - i128::from(first)).div_euclid(i128::from(HOUR_MS)) + 1;
    match i64::try_from(count.max(0)) {
        Ok(count) if count <= HOURLY_HOURS => Ok((first, count)),
        _ => Err(StatsError::Range),
    }
}

/// The start of the first hour that starts at `at` or later.
pub(super) fn first_hour(at: i64) -> i64 {
    match at.rem_euclid(HOUR_MS) {
        0 => at,
        _ => hour_of(at).saturating_add(HOUR_MS),
    }
}

/// The answer of `hourly` for `hour`: its percentiles from its one part where it has one part
/// and no correction, and else from its summed bands.
fn answer(hour: &ReadHour, one: bool, counting: bool) -> Hourly {
    let sum = &hour.sum;
    let counters = &sum.counters;
    let percentiles = match (one, sum.percentiles) {
        (true, Some(percentiles)) => Some(percentiles),
        _ => banded(counters),
    }
    .unwrap_or_default();
    let transport = |transport| counters.transport(transport);
    Hourly {
        hour: hour.hour,
        queries: counters.queries,
        blocked: counters.blocked,
        cached: counters.cached,
        failed: counters.failed,
        p50_us: percentiles[0].into(),
        p95_us: percentiles[1].into(),
        p99_us: percentiles[2].into(),
        devices: (sum.devices > 0).then_some(sum.devices),
        breakdown: Some(Breakdown {
            authoritative: counters.authoritative,
            forwarded: counters.source(Source::Forwarded),
            recursed: counters.source(Source::Recursed),
            local: counters.source(Source::Local),
            stale: counters.source(Source::Stale),
            synthesized: counters.source(Source::Synthesized),
            failures: counters.failures,
            transports: Transports {
                udp: transport(Transport::Udp),
                tcp: transport(Transport::Tcp),
                tls: transport(Transport::Tls),
                https: transport(Transport::Https),
                quic: transport(Transport::Quic),
                h3: transport(Transport::Http3),
            },
        }),
        qtypes: Some(tallied(
            &counters.types,
            counters.queries,
            TOP_TYPES_PER_HOUR,
        )),
        rcodes: Some(tallied(
            &counters.rcodes,
            counters.queries,
            TOP_CODES_PER_HOUR,
        )),
        counting,
        behind: false,
        kept: HourKept::of_hour(
            sum.sampling.n.map(|(low, high)| (low.into(), high.into())),
            sum.sampling.counts,
        )
        .alone(),
    }
}

/// The `most` most frequent codes of `codes`, ties by the code, and one row under [`REMAINDER`]
/// for the rest of the `questions`, where something is left out: the codes past the list and the
/// rest that the counters hold.
fn tallied(codes: &[(u16, u64)], questions: u64, most: usize) -> Vec<Tallied> {
    let mut list: Vec<Tallied> = codes
        .iter()
        .map(|(code, count)| Tallied {
            key: (*code).into(),
            queries: *count,
        })
        .collect();
    list.sort_by(|a, b| b.queries.cmp(&a.queries).then(a.key.cmp(&b.key)));
    list.truncate(most);
    let listed = list
        .iter()
        .fold(0u64, |sum, tallied| sum.saturating_add(tallied.queries));
    let rest = questions.saturating_sub(listed);
    if rest > 0 {
        list.push(Tallied {
            key: REMAINDER,
            queries: rest,
        });
    }
    list
}

/// The percentiles of an hour from its bands alone: each the mean time of the questions of the
/// band that holds its rank.
fn banded(counters: &Counters) -> Option<[u32; 3]> {
    let total: u128 = counters.bands.iter().map(|count| u128::from(*count)).sum();
    let mut found = [0; 3];
    for (slot, share) in found.iter_mut().zip([50, 95, 99]) {
        let rank = nearest_rank(total, share)?;
        let mut under = 0u128;
        let band = counters
            .bands
            .iter()
            .position(|count| {
                under += u128::from(*count);
                under >= rank
            })
            .unwrap_or(BANDS - 1);
        let count = counters.bands[band].max(1);
        *slot = u32::try_from(counters.band_sums[band] / count).unwrap_or(u32::MAX);
    }
    Some(found)
}
