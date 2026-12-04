//! The names of the metrics that `config` records. The binary serves them (`manual/server/observability.md`).
//!
//! Each move of a serial past the serial witness, and the zones that the witness stops.
//! The store records
//! its own in `state::witness::names`. The binary describes each one.

/// Each list of differences that started empty at a publish that landed, by `reason`: `start`,
/// `served-nothing`, `move`, `apex`, `whole-zone-time`, `bound`, `budget`, `refused` or `digest`.
pub const DIFFERENCES_EMPTIED: &str = "dns_zone_differences_emptied_total";
/// Each move of the serial of a zone past the serial that its apex served, by [`REASON`]:
/// `behind`, `same-serial-other-records`, `undefined` or `digest-version`.
pub const SERIAL_MOVES: &str = "dns_zone_serial_moves_total";
/// The zones of an operator that the serial witness stops now, by [`REASON`], the first word of
/// the reason of the stop: `witness-bound`, `witness-fenced`, `witness-history-lost`,
/// `freeze-uncertain` or `witness`. Each publish of a new view of the zones sets all five.
pub const WITNESS_STOPS: &str = "dns_zone_witness_stops";
/// The records that the expiry sweep removed, by zone id. The scheduler of the binary counts each
/// removal.
pub const RECORDS_EXPIRED: &str = "dns_records_expired_total";
/// What holds a record of a zone past its expiry time, by zone id and reason: 1 for its reason
/// now, and 0 for a reason that it had. A reason is a word of `blocked` in `expiry` of a zone. The
/// scheduler of the binary sets it at each report.
pub const EXPIRY_BLOCKED: &str = "dns_record_expiry_blocked";
/// The label of [`SERIAL_MOVES`] and of [`WITNESS_STOPS`].
pub const REASON: &str = "reason";
/// Each ZONEMD verification of a copy, by `outcome`: `verified`, `absent`, `unsupported` or
/// `refused`. The tries of a secondary and the start count here.
pub const ZONEMD_VERIFICATIONS: &str = "dns_zonemd_verifications_total";
/// Each copy that its ZONEMD verification refused, by [`REASON`]: `digest`, `serial`, `length`,
/// `twice`, `malformed`, `soa`, `absent` or `unsupported`.
pub const ZONEMD_REFUSALS: &str = "dns_zonemd_refusals_total";
/// The time of each ZONEMD verification that hashed the copy, in seconds.
pub const ZONEMD_SECONDS: &str = "dns_zonemd_verification_seconds";
/// The bucket edges of [`ZONEMD_SECONDS`], in seconds: from a small zone to a copy at the bound of
/// records on a slow machine.
pub const ZONEMD_SECONDS_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

#[cfg(test)]
mod tests {
    use super::*;
    use zone_store::telemetry::ZONE_CLOCK_HELD;

    /// A dashboard breaks when a metric is renamed, so the names follow the rule of
    /// `pipeline::telemetry`: the prefix, lowercase, and `_total` for a counter alone.
    #[test]
    fn every_name_follows_the_convention() {
        for name in [
            DIFFERENCES_EMPTIED,
            SERIAL_MOVES,
            WITNESS_STOPS,
            ZONE_CLOCK_HELD,
            RECORDS_EXPIRED,
            EXPIRY_BLOCKED,
            ZONEMD_VERIFICATIONS,
            ZONEMD_REFUSALS,
            ZONEMD_SECONDS,
        ] {
            assert!(name.starts_with("dns_"), "{name} lacks the prefix");
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name} is not lowercase with underscores"
            );
        }
        assert!(DIFFERENCES_EMPTIED.ends_with("_total"), "a counter says so");
        assert!(SERIAL_MOVES.ends_with("_total"), "a counter says so");
        assert!(!WITNESS_STOPS.ends_with("_total"), "a gauge does not");
        assert!(!ZONE_CLOCK_HELD.ends_with("_total"), "a gauge does not");
        assert!(RECORDS_EXPIRED.ends_with("_total"), "a counter says so");
        assert!(!EXPIRY_BLOCKED.ends_with("_total"), "a gauge does not");
        assert!(
            ZONEMD_VERIFICATIONS.ends_with("_total"),
            "a counter says so"
        );
        assert!(ZONEMD_REFUSALS.ends_with("_total"), "a counter says so");
        assert!(ZONEMD_SECONDS.ends_with("_seconds"), "a time says its unit");
        assert!(
            ZONEMD_SECONDS_BUCKETS
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "bucket edges must rise"
        );
    }
}
