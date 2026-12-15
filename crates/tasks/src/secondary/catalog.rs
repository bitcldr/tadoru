//! The secondary catalog zones of the refresh task: the bounds of the transfer of a catalog zone
//! and of its copy.
//!
//! A catalog zone lists members, not answers, so its copy is far smaller than a zone can be. A try
//! of a catalog zone reads each transfer under [`catalog_limits`], in place of the bounds of a
//! secondary, whose bound of records stops a whole copy past [`CATALOG_RECORDS`] records, and it
//! refuses an applied copy past that bound before its load. A transfer past a bound of an IXFR
//! asks AXFR once, and the copy that it builds holds to the bound too. So a hostile primary that
//! sends a huge catalog, or that grows one by small IXFR, costs one failed try, and the copy that
//! serves stays. A copy that came another way, from the disk or with a zone that turned into a
//! catalog zone, meets the bound in the plan, which reads it as broken.

use dns_proto::transfer::Limits;

// The round of the sync, in the next commit, reads the pace.
#[allow(dead_code)]
mod pace;

pub use pace::{SYNC_DAY, SYNC_GAP};

pub use zone::catalog::CATALOG_RECORDS;

/// The octets of one transfer of a catalog zone.
pub const CATALOG_OCTETS: usize = 8 * 1024 * 1024;

/// The messages of one transfer of a catalog zone.
pub const CATALOG_MESSAGES: usize = 2_048;

/// The bounds of the reader of a transfer of a catalog zone: both SOA records count among its
/// records, as for a secondary.
pub(super) fn catalog_limits() -> Limits {
    Limits {
        records: CATALOG_RECORDS + 1,
        messages: CATALOG_MESSAGES,
        octets: CATALOG_OCTETS,
    }
}

/// The words of a copy of a catalog zone of `records` records, past [`CATALOG_RECORDS`], or `None`
/// where it holds to the bound.
pub(super) fn oversized(records: usize) -> Option<String> {
    (records > CATALOG_RECORDS).then(|| {
        format!(
            "the catalog zone holds {records} records, and a catalog zone holds at most \
             {CATALOG_RECORDS}"
        )
    })
}
