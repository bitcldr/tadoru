//! The names of the metrics that `config` records. The binary serves them (`manual/observability.md`).

/// Each list of differences that started empty at a publish that landed, by `reason`: `start`,
/// `served-nothing`, `move`, `apex`, `whole-zone-time`, `bound`, `budget`, `refused` or `digest`
/// (`12-zone-replication/03-ixfr.md`, "Log lines").
pub const DIFFERENCES_EMPTIED: &str = "dns_zone_differences_emptied_total";
