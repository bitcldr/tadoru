//! The names of the metrics that the checks of `settings` record, and the label `reason`, which
//! the metrics of `config` take too. The binary serves them (`docs/server/observability.md`) and
//! describes each one.

/// The label of `SERIAL_MOVES` and of `WITNESS_STOPS` of `config::telemetry`, and of
/// [`ZONEMD_REFUSALS`].
pub const REASON: &str = "reason";
/// Each ZONEMD verification of a copy, by `outcome`: `verified`, `absent`, `unsupported` or
/// `refused`. The tries of a secondary and the start count here.
pub const ZONEMD_VERIFICATIONS: &str = "dns_zonemd_verifications_total";
/// Each copy that its ZONEMD verification refused, by [`REASON`]: `digest`, `serial`, `length`,
/// `twice`, `malformed`, `soa`, `absent`, `unsupported`, `parent-unknown`, `clock`, or a word of
/// the DNSSEC part.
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

    /// A dashboard breaks when a metric is renamed, so the names follow the rule of
    /// `pipeline::telemetry`: the prefix, lowercase, and `_total` for a counter alone.
    #[test]
    fn every_name_follows_the_convention() {
        for name in [ZONEMD_VERIFICATIONS, ZONEMD_REFUSALS, ZONEMD_SECONDS] {
            assert!(name.starts_with("dns_"), "{name} lacks the prefix");
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name} is not lowercase with underscores"
            );
        }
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
