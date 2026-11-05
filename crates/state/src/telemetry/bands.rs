//! The bands of time of an hour: how many of its questions were answered in each span of time
//! (ADR-329, `03-config-store-and-api/13-stats.md`, "The bands of time").
//!
//! The exact percentiles of an hour do not add across hours. Counts do, so each bucket also keeps
//! its questions in [`BANDS`] bands, and a range of hours adds them. The band that holds the
//! nearest rank of a share of the range is the band of the exact percentile of the same answers.
//!
//! A band holds `from <= elapsed_us < to`: its lower edge is inside it, its upper edge is not.
//! Band 0 holds every answer under 100 µs, a 0 included. Bands 1 to 40 are eight a decade up to
//! 10 s, and two finite edges next to each other differ by at most 34 %. Band 41 holds 10 s and
//! more. A negative time, which only a damaged file holds, falls in band 0 here, but the fold keeps
//! no bands for an hour that holds one: its exact percentiles answer the size of such a time.
//!
//! In the file, the bands of a bucket are one blob in `stats_hourly.bands`, version 1: the byte 1,
//! then one unsigned LEB128 count for each band, band 0 first, with every 0 at the end left out.
//! The decoder takes only what the encoder writes, so a blob that it takes encodes back to itself.

/// How many bands an hour keeps.
pub const BANDS: usize = 42;

/// The edges between the bands, in microseconds: the upper edge of band `k` and the lower edge of
/// band `k + 1`. Each decade from 100 µs to 10 s has the same eight steps.
pub const EDGES_US: [i64; BANDS - 1] = [
    100, 133, 178, 237, 316, 422, 562, 750, //
    1_000, 1_330, 1_780, 2_370, 3_160, 4_220, 5_620, 7_500, //
    10_000, 13_300, 17_800, 23_700, 31_600, 42_200, 56_200, 75_000, //
    100_000, 133_000, 178_000, 237_000, 316_000, 422_000, 562_000, 750_000, //
    1_000_000, 1_330_000, 1_780_000, 2_370_000, 3_160_000, 4_220_000, 5_620_000, 7_500_000, //
    10_000_000,
];

/// A count of a band, and the questions of an hour that keeps bands, are under this. An hour of
/// more questions, 596,000 a second for a whole hour, keeps none, so a blob holds 176 bytes at most
/// and the counts of an hour stay within the budget of ADR-320 (`telemetry/budget_tests.rs`).
pub const LIMIT: u64 = 1 << 31;

/// The version of the blob that this build writes.
const VERSION: u8 = 1;

/// The most bytes of one count: 2^31 - 1 takes five groups of seven bits.
const MOST_BYTES: usize = 5;

/// The questions of one hour, or of a range of hours, in each band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bands {
    counts: [u64; BANDS],
}

/// Why a blob is not the bands of an hour. The read leaves such an hour out of a range, as an hour
/// with no bands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// No byte at all.
    Empty,
    /// A version that this build does not write.
    Version(u8),
    /// More counts than [`BANDS`].
    TooMany,
    /// A count that ends before its last byte.
    Truncated,
    /// A count of more bytes than [`LIMIT`] needs, or not in its shortest form.
    NotShortest,
    /// A count of [`LIMIT`] or more.
    TooLarge,
    /// A 0 as the last count, which the encoder leaves out.
    TrailingZero,
}

/// One band, by its edges in microseconds: `from_us <= elapsed_us < to_us`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Band {
    pub from_us: u64,
    /// `None` for the last band, 10 s and more.
    pub to_us: Option<u64>,
}

impl Bands {
    /// No question in any band.
    pub const EMPTY: Self = Self { counts: [0; BANDS] };

    /// The bands of an hour of `questions` questions, as the fold counts them. `None` where the
    /// hour has [`LIMIT`] questions or more, or where the counts do not sum to `questions`, which
    /// one snapshot of the rows never gives.
    pub fn of_hour(counts: [u64; BANDS], questions: i64) -> Option<Self> {
        let questions = u64::try_from(questions).ok().filter(|n| *n < LIMIT)?;
        Self::new(counts).filter(|bands| bands.total() == questions)
    }

    /// The bands of `counts`, or `None` where a count is [`LIMIT`] or more.
    pub fn new(counts: [u64; BANDS]) -> Option<Self> {
        counts
            .iter()
            .all(|count| *count < LIMIT)
            .then_some(Self { counts })
    }

    pub const fn counts(&self) -> &[u64; BANDS] {
        &self.counts
    }

    /// The questions in every band together.
    pub fn total(&self) -> u64 {
        self.counts.iter().sum()
    }

    /// The blob of the file.
    pub fn encode(&self) -> Vec<u8> {
        let used = self
            .counts
            .iter()
            .rposition(|count| *count != 0)
            .map_or(0, |last| last + 1);
        let mut bytes = Vec::with_capacity(1 + used * MOST_BYTES);
        bytes.push(VERSION);
        for &count in &self.counts[..used] {
            let mut left = count;
            loop {
                let low = u8::try_from(left & 0x7f).unwrap_or(0);
                left >>= 7;
                if left == 0 {
                    bytes.push(low);
                    break;
                }
                bytes.push(low | 0x80);
            }
        }
        bytes
    }

    /// The bands of a blob of the file, strictly: only a blob that [`Bands::encode`] writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Unreadable> {
        let (&version, mut rest) = bytes.split_first().ok_or(Unreadable::Empty)?;
        if version != VERSION {
            return Err(Unreadable::Version(version));
        }
        let mut counts = [0; BANDS];
        let mut band = 0;
        while !rest.is_empty() {
            let slot = counts.get_mut(band).ok_or(Unreadable::TooMany)?;
            let mut count: u64 = 0;
            let mut read = 0;
            loop {
                let (&byte, after) = rest.split_first().ok_or(Unreadable::Truncated)?;
                rest = after;
                if read == MOST_BYTES {
                    return Err(Unreadable::NotShortest);
                }
                count |= u64::from(byte & 0x7f) << (7 * read);
                read += 1;
                if byte & 0x80 == 0 {
                    // A last group of 0 after another adds nothing: a longer form of a shorter count.
                    if byte == 0 && read > 1 {
                        return Err(Unreadable::NotShortest);
                    }
                    break;
                }
            }
            if count >= LIMIT {
                return Err(Unreadable::TooLarge);
            }
            *slot = count;
            band += 1;
        }
        if band > 0 && counts[band - 1] == 0 {
            return Err(Unreadable::TrailingZero);
        }
        Ok(Self { counts })
    }
}

/// The bands of a range of hours: the sum of the bands of each hour that keeps them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sums {
    counts: [u64; BANDS],
}

impl Default for Sums {
    fn default() -> Self {
        Self { counts: [0; BANDS] }
    }
}

impl Sums {
    /// Add the bands of one more hour. A count of an hour is under [`LIMIT`], so the sums of
    /// 87,600 hours, ten years, stay far from the end of a `u64`; a sum saturates rather than wraps.
    pub fn add(&mut self, hour: &Bands) {
        for (count, more) in self.counts.iter_mut().zip(hour.counts.iter()) {
            *count = count.saturating_add(*more);
        }
    }

    pub const fn counts(&self) -> &[u64; BANDS] {
        &self.counts
    }

    /// The questions in every band together.
    pub fn total(&self) -> u128 {
        self.counts.iter().map(|count| u128::from(*count)).sum()
    }

    /// The band of the nearest rank of `share` out of 100 of the questions: the band of the
    /// smallest time that at least that share of them took or less. `None` where no question is in
    /// any band. The exact percentile of the same answers is inside it, because the counts of the
    /// bands below it are under the rank and the counts up to it reach it.
    pub fn percentile(&self, share: u64) -> Option<Band> {
        let rank = nearest_rank(self.total(), share)?;
        let mut under: u128 = 0;
        self.counts
            .iter()
            .position(|count| {
                under += u128::from(*count);
                under >= rank
            })
            .and_then(Band::at)
    }
}

impl From<[u64; BANDS]> for Sums {
    fn from(counts: [u64; BANDS]) -> Self {
        Self { counts }
    }
}

/// The nearest rank of `share` out of 100 of `total` values: the place, counted from 1, of the
/// smallest value that at least that share of them are at or below. `None` where there is no value.
/// The same rule as the exact percentile of an hour (`13-stats.md`, "The percentile is the nearest
/// rank").
pub fn nearest_rank(total: u128, share: u64) -> Option<u128> {
    (total > 0).then(|| {
        total
            .saturating_mul(u128::from(share))
            .div_ceil(100)
            .clamp(1, total)
    })
}

/// The band that a time falls in, as the fold counts it.
pub fn band_of(elapsed_us: i64) -> usize {
    EDGES_US.partition_point(|edge| *edge <= elapsed_us)
}

impl Band {
    /// The edges of the band at `index`, or `None` past the last band.
    pub fn at(index: usize) -> Option<Self> {
        (index < BANDS).then(|| Self {
            from_us: index
                .checked_sub(1)
                .and_then(|below| EDGES_US.get(below))
                .map_or(0, |edge| edge.unsigned_abs()),
            to_us: EDGES_US.get(index).map(|edge| edge.unsigned_abs()),
        })
    }
}
