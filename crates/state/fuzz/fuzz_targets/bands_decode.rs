//! Fuzz the decoder of the bands of time of an hour: any bytes in, bands or a refusal, and never a
//! panic.
//!
//! The bands are a blob of the query log's file, `stats_hourly.bands`, that this server writes and
//! reads back for each hour of a range. A damaged file can hold anything there, so this target
//! feeds the decoder anything.
//!
//! What it holds the decoder to:
//!
//! - It answers. Every input is bands or a refusal that says why.
//! - Bands that it accepted encode back to the same bytes, so the decoder takes only what the
//!   encoder writes, and a blob this build wrote is one it reads.
//! - Each count of bands that it accepted is under the limit, so the sum of a range cannot reach the
//!   end of its integer, and the band of each share of them holds the count at its rank.
//!
//! `docs/03-config-store-and-api/13-stats.md`, "The bands of time", has the format.

#![no_main]

use libfuzzer_sys::fuzz_target;
use state::telemetry::bands::{BANDS, Band, Bands, LIMIT, Sums, nearest_rank};

fuzz_target!(|data: &[u8]| {
    let Ok(bands) = Bands::decode(data) else {
        return;
    };
    assert_eq!(
        bands.encode(),
        data,
        "bands that decoded do not encode back"
    );
    assert!(bands.counts().iter().all(|count| *count < LIMIT));
    assert_eq!(Bands::decode(&bands.encode()), Ok(bands));

    let mut sums = Sums::default();
    sums.add(&bands);
    sums.add(&bands);
    let total = sums.total();
    assert_eq!(total, 2 * u128::from(bands.total()));
    for share in [50, 95, 99] {
        let found = sums.percentile(share);
        let Some(rank) = nearest_rank(total, share) else {
            assert_eq!(found, None);
            continue;
        };
        let mut under = 0;
        let mut band = None;
        for place in 0..BANDS {
            let before = under;
            under += u128::from(sums.counts()[place]);
            if before < rank && rank <= under {
                band = Band::at(place);
                break;
            }
        }
        assert_eq!(found, band, "the band of a share does not hold its rank");
    }
});
