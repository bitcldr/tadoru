//! The names of the metrics that `zone-store` records. The binary serves them
//! (`manual/server/observability.md`).

/// 1 while the zone clock is held, and 0 otherwise: no record expires while it holds. The clock
/// sets it at its start, at each tick and at each resume.
pub const ZONE_CLOCK_HELD: &str = "dns_zone_clock_held";
