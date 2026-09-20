//! `server.toml`: how this server resolves.
//!
//! Shared. In a cluster every node runs the same copy of this file, because
//! nothing in it is about one machine.
//!
//! The numbers here are the ones phase 02 left as constants. Each was chosen
//! with a reason written next to it, and each is now a value an operator can
//! disagree with.
//!
//! See `docs/03-config-store-and-api/02-config-files.md`.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use crate::check;
use crate::error::ConfigError;
use crate::raw;

/// The name of this file inside the config root.
pub const FILE: &str = "server.toml";

/// The port an upstream listens on when the entry names no port.
const DNS_PORT: u16 = 53;

/// How this server resolves, with every value checked.
///
/// The fields are private and the accessors return what is inside. `validate`
/// is the only way to make one, so a value of this type has been through every
/// check: `06-rust-style.md` asks for invariants enforced at construction, and a
/// public field is a way around them. That matters most for the pairs, because
/// a `minimum_ttl` written over a valid value can leave a floor above its
/// ceiling, and nothing downstream checks again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    forwarders: Vec<SocketAddr>,
    resolution_deadline: Duration,
    upstream_timeout: Duration,
    max_retries: usize,
    latency_alpha: u32,
    cache_bytes: usize,
    minimum_ttl: u32,
    maximum_ttl: u32,
    failure_ttl: u32,
    rebinding: ariadne_core::Rebinding,
    local_zones: zone::Served,
    store_names: bool,
    store_clients: bool,
    retention_days: u32,
}

impl Server {
    /// Where to send a question this server cannot answer itself. Empty means
    /// it forwards nothing and answers only from its own data.
    pub fn forwarders(&self) -> &[SocketAddr] {
        &self.forwarders
    }

    /// How long one resolution takes at most, across every attempt and every
    /// upstream.
    pub fn resolution_deadline(&self) -> Duration {
        self.resolution_deadline
    }

    /// How long to wait for one upstream before trying somewhere else.
    pub fn upstream_timeout(&self) -> Duration {
        self.upstream_timeout
    }

    /// How many times to try again after the first attempt fails. Every
    /// configured upstream is tried at least once whatever this says.
    pub fn max_retries(&self) -> usize {
        self.max_retries
    }

    /// How far one measurement moves an upstream's average round-trip time, in
    /// hundredths.
    pub fn latency_alpha(&self) -> u32 {
        self.latency_alpha
    }

    /// How much memory the cache accounts for.
    pub fn cache_bytes(&self) -> usize {
        self.cache_bytes
    }

    /// The shortest time to live an answer is stored with. Zero means the zone
    /// decides, which is the default: a floor is this server overruling the
    /// zone, and an operator who wants that asks for it.
    pub fn minimum_ttl(&self) -> u32 {
        self.minimum_ttl
    }

    /// The longest, which bounds how stale an entry can be after the zone
    /// changes its mind.
    pub fn maximum_ttl(&self) -> u32 {
        self.maximum_ttl
    }

    /// How long a resolution failure is remembered, so an upstream outage does
    /// not become a flood this server aims at itself.
    pub fn failure_ttl(&self) -> u32 {
        self.failure_ttl
    }

    /// Whether an answer from outside may point at a private address, and which names may.
    pub fn rebinding(&self) -> &ariadne_core::Rebinding {
        &self.rebinding
    }

    /// Whether this server answers the reverse zones of RFC 6303 itself. The three names of
    /// RFC 6761 are answered here whatever this is.
    pub fn local_zones(&self) -> zone::Served {
        self.local_zones
    }

    /// Whether the query log stores the name that was asked for.
    pub fn store_names(&self) -> bool {
        self.store_names
    }

    /// Whether the query log stores who asked: the address, and the client name.
    pub fn store_clients(&self) -> bool {
        self.store_clients
    }

    /// How long a query log row is kept.
    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// Milliseconds a resolution can be given. Below 100 nothing finishes, and
    /// above 10000 every client has given up first.
    const DEADLINE_MS: (u64, u64) = (100, 10_000);
    /// RFC 9520 section 3.1 wants a bound per server. Ten is past any use.
    const RETRIES: (u32, u32) = (0, 10);
    /// Hundredths. Zero would freeze every average at its first sample.
    const ALPHA: (u32, u32) = (1, 100);
    /// One shard's worth. The cache enforces its own per-shard floor, and the
    /// shard count comes from the machine, so this refuses only the values that
    /// never reach that check.
    const LEAST_CACHE_BYTES: u64 = 32_768;
    /// A day. A floor longer than this is not a cache, it is a zone.
    const MINIMUM_TTL: (u32, u32) = (0, 86_400);
    /// A minute to a week, which is what a ceiling is worth bounding to.
    const MAXIMUM_TTL: (u32, u32) = (60, 604_800);
    /// RFC 9520 section 3.2 allows one second to five minutes.
    const FAILURE_TTL: (u32, u32) = (1, 300);

    /// How many names `rebind_allow` may hold.
    ///
    /// The same bound `bypass` carries, for a weaker reason: this list is read once per answer
    /// that arrived from outside rather than once per query. It is a list of exceptions an
    /// operator writes by hand, so a file with hundreds of them is a file that means something
    /// else.
    pub const MAX_REBIND_ALLOW: usize = 64;

    /// How long a query log row may be kept, in days.
    ///
    /// One day at the bottom, because zero would mean the log writes rows and
    /// prunes them in the same pass, and turning the log off is not this setting's
    /// job. Ten years at the top, which is longer than the disk.
    const RETENTION: (u32, u32) = (1, 3650);

    /// Every setting whose prose in the default file must state a range, and
    /// the range it must state.
    ///
    /// Read by the test that checks the words against the numbers, and compiled
    /// only for tests: it exists to be compared, not to be consulted at run
    /// time. The check itself reads the same consts this is built from. A range
    /// changed in the code and not in the prose leaves a file that documents a
    /// value the server refuses, which is worse than documenting nothing.
    #[cfg(test)]
    pub(crate) const DOCUMENTED_RANGES: &'static [(&'static str, u64, u64)] = &[
        (
            "resolution_deadline_ms",
            Self::DEADLINE_MS.0,
            Self::DEADLINE_MS.1,
        ),
        (
            "upstream_timeout_ms",
            Self::DEADLINE_MS.0,
            Self::DEADLINE_MS.1,
        ),
        (
            "max_retries",
            Self::RETRIES.0 as u64,
            Self::RETRIES.1 as u64,
        ),
        ("latency_alpha", Self::ALPHA.0 as u64, Self::ALPHA.1 as u64),
        (
            "minimum_ttl",
            Self::MINIMUM_TTL.0 as u64,
            Self::MINIMUM_TTL.1 as u64,
        ),
        (
            "maximum_ttl",
            Self::MAXIMUM_TTL.0 as u64,
            Self::MAXIMUM_TTL.1 as u64,
        ),
        (
            "failure_ttl",
            Self::FAILURE_TTL.0 as u64,
            Self::FAILURE_TTL.1 as u64,
        ),
    ];

    /// Read, parse and validate the file.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| ConfigError::unreadable(path, &source))?;
        let raw: raw::Server = toml::from_str(&text)
            .map_err(|source| ConfigError::unparsable(path, &source, &text))?;
        Self::validate(raw, path)
    }

    /// Apply the defaults and check every value.
    #[allow(clippy::too_many_lines)]
    pub fn validate(raw: raw::Server, file: &Path) -> Result<Self, ConfigError> {
        let defaults = Self::default();

        let forwarders = match raw.forwarders {
            None => defaults.forwarders,
            Some(entries) => {
                let mut forwarders = Vec::with_capacity(entries.len());
                for entry in &entries {
                    forwarders.push(check::address(file, "forwarders", entry, DNS_PORT)?);
                }
                forwarders
            }
        };

        let deadline_ms = match raw.resolution_deadline_ms {
            None => as_millis(defaults.resolution_deadline),
            Some(ms) => check::in_range(
                file,
                "resolution_deadline_ms",
                ms,
                Self::DEADLINE_MS,
                " milliseconds",
            )?,
        };

        let timeout_ms = match raw.upstream_timeout_ms {
            None => as_millis(defaults.upstream_timeout),
            Some(ms) => check::in_range(
                file,
                "upstream_timeout_ms",
                ms,
                Self::DEADLINE_MS,
                " milliseconds",
            )?,
        };

        // A timeout longer than the deadline is a timeout that never fires: the
        // resolution is abandoned first, so the second upstream is never tried.
        check::not_larger_than(
            file,
            "upstream_timeout_ms",
            timeout_ms,
            deadline_ms,
            "resolution_deadline_ms",
            " milliseconds",
        )?;

        let max_retries = match raw.max_retries {
            None => u32::try_from(defaults.max_retries).unwrap_or(u32::MAX),
            Some(n) => check::in_range(file, "max_retries", n, Self::RETRIES, "")?,
        };

        let latency_alpha = match raw.latency_alpha {
            None => defaults.latency_alpha,
            Some(n) => check::in_range(file, "latency_alpha", n, Self::ALPHA, " hundredths")?,
        };

        let cache_bytes = match raw.cache_bytes {
            None => defaults.cache_bytes,
            Some(bytes) => {
                let bytes = check::at_least(
                    file,
                    "cache_bytes",
                    bytes,
                    Self::LEAST_CACHE_BYTES,
                    " bytes",
                )?;
                // A 64-bit number in a file and a `usize` in the program. On a
                // 32-bit machine the file can say more memory than the machine
                // can address, and saying so beats wrapping to something small.
                usize::try_from(bytes).map_err(|_| {
                    ConfigError::invalid(
                        file,
                        "cache_bytes",
                        format!("{bytes} bytes is more than this machine can address"),
                    )
                })?
            }
        };

        let minimum_ttl = match raw.minimum_ttl {
            None => defaults.minimum_ttl,
            Some(ttl) => check::in_range(file, "minimum_ttl", ttl, Self::MINIMUM_TTL, " seconds")?,
        };

        let maximum_ttl = match raw.maximum_ttl {
            None => defaults.maximum_ttl,
            Some(ttl) => check::in_range(file, "maximum_ttl", ttl, Self::MAXIMUM_TTL, " seconds")?,
        };

        // A floor above the ceiling is not a policy, it is two rules that
        // cannot both hold. The clamp would apply them in whichever order it
        // happens to be written, which is not something to leave to chance.
        check::not_larger_than(
            file,
            "minimum_ttl",
            minimum_ttl,
            maximum_ttl,
            "maximum_ttl",
            " seconds",
        )?;

        let failure_ttl = match raw.failure_ttl {
            None => defaults.failure_ttl,
            Some(ttl) => check::in_range(file, "failure_ttl", ttl, Self::FAILURE_TTL, " seconds")?,
        };

        // A name rather than an address, because it is read against the name a client asked for.
        // Checked here so a typed name that is not a name fails the revision, rather than
        // becoming an exception that silently covers nothing.
        let allowed = match raw.rebind_allow {
            None => Vec::new(),
            Some(entries) => {
                if entries.len() > Self::MAX_REBIND_ALLOW {
                    return Err(ConfigError::invalid(
                        file,
                        "rebind_allow",
                        format!(
                            "holds {} names, and this file carries {}",
                            entries.len(),
                            Self::MAX_REBIND_ALLOW
                        ),
                    ));
                }
                let mut allowed = Vec::with_capacity(entries.len());
                for entry in &entries {
                    let name = dns_proto::Name::from_text(entry).ok_or_else(|| {
                        ConfigError::invalid(file, "rebind_allow", format!("{entry} is not a name"))
                    })?;
                    allowed.push(name);
                }
                allowed
            }
        };

        Ok(Self {
            forwarders,
            resolution_deadline: Duration::from_millis(deadline_ms),
            upstream_timeout: Duration::from_millis(timeout_ms),
            max_retries: max_retries as usize,
            latency_alpha,
            cache_bytes,
            minimum_ttl,
            maximum_ttl,
            failure_ttl,
            rebinding: ariadne_core::Rebinding::new(
                raw.rebind_protection
                    .unwrap_or_else(|| defaults.rebinding.is_on()),
                allowed,
            ),
            local_zones: match raw.local_zones {
                None => defaults.local_zones,
                // A setting an operator turns off with a reason, so there is nothing to check
                // beyond the two values TOML gives.
                Some(true) => zone::Served::Locally,
                Some(false) => zone::Served::Upstream,
            },
            store_names: raw.store_names.unwrap_or(defaults.store_names),
            store_clients: raw.store_clients.unwrap_or(defaults.store_clients),
            retention_days: match raw.retention_days {
                None => defaults.retention_days,
                Some(days) => {
                    check::in_range(file, "retention_days", days, Self::RETENTION, " days")?
                }
            },
        })
    }
}

/// A `Duration` back to the milliseconds a file writes.
///
/// Saturating rather than wrapping. Every default here is a few seconds, so this
/// cannot fire; it is written this way because a panic in configuration reading
/// is the one failure that stops the server from starting to be fixed.
fn as_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl Default for Server {
    /// The values the server runs on when the file says nothing.
    ///
    /// These are the numbers written into the default file, and the test in
    /// `defaults.rs` compares the two so they cannot drift apart.
    fn default() -> Self {
        Self {
            forwarders: Vec::new(),
            resolution_deadline: Duration::from_millis(3000),
            upstream_timeout: Duration::from_millis(2000),
            max_retries: 2,
            latency_alpha: 20,
            cache_bytes: 64 * 1024 * 1024,
            minimum_ttl: 0,
            maximum_ttl: 86_400,
            failure_ttl: 60,
            rebinding: ariadne_core::Rebinding::default(),
            local_zones: zone::Served::Locally,
            store_names: true,
            store_clients: true,
            retention_days: 30,
        }
    }
}

/// The domain value back in the shape of the file, every field written.
///
/// Used to prove the default file names every setting this type has. A setting
/// added here and not documented there shows up as a missing key.
impl From<&Server> for raw::Server {
    fn from(server: &Server) -> Self {
        Self {
            forwarders: Some(server.forwarders.iter().map(ToString::to_string).collect()),
            resolution_deadline_ms: Some(as_millis(server.resolution_deadline)),
            upstream_timeout_ms: Some(as_millis(server.upstream_timeout)),
            max_retries: Some(u32::try_from(server.max_retries).unwrap_or(u32::MAX)),
            latency_alpha: Some(server.latency_alpha),
            cache_bytes: Some(server.cache_bytes as u64),
            minimum_ttl: Some(server.minimum_ttl),
            maximum_ttl: Some(server.maximum_ttl),
            failure_ttl: Some(server.failure_ttl),
            rebind_protection: Some(server.rebinding.is_on()),
            rebind_allow: Some(
                server
                    .rebinding
                    .allowed()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            local_zones: Some(server.local_zones == zone::Served::Locally),
            store_names: Some(server.store_names),
            store_clients: Some(server.store_clients),
            retention_days: Some(server.retention_days),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Server, ConfigError> {
        let raw: raw::Server = toml::from_str(text).expect("the test wrote valid TOML");
        Server::validate(raw, Path::new("server.toml"))
    }

    #[test]
    fn an_empty_file_is_the_defaults() {
        assert_eq!(parse("").unwrap(), Server::default());
    }

    #[test]
    fn every_value_set_reaches_the_domain_type() {
        let server = parse(
            r#"
            forwarders = ["1.1.1.1", "9.9.9.9:5353"]
            resolution_deadline_ms = 5000
            upstream_timeout_ms = 1500
            max_retries = 4
            latency_alpha = 35
            cache_bytes = 134217728
            minimum_ttl = 30
            maximum_ttl = 3600
            failure_ttl = 120
            store_names = false
            store_clients = false
            rebind_protection = false
            rebind_allow = ["nas.example.com"]
            local_zones = false
            "#,
        )
        .unwrap();

        assert_eq!(server.forwarders[0].port(), 53);
        assert_eq!(server.forwarders[1].port(), 5353);
        assert_eq!(server.resolution_deadline, Duration::from_millis(5000));
        assert_eq!(server.upstream_timeout, Duration::from_millis(1500));
        assert_eq!(server.max_retries, 4);
        assert_eq!(server.latency_alpha, 35);
        assert_eq!(server.cache_bytes, 134_217_728);
        assert_eq!(server.minimum_ttl, 30);
        assert_eq!(server.maximum_ttl, 3600);
        assert_eq!(server.failure_ttl, 120);
        assert!(!server.store_names);
        assert!(!server.store_clients);
        assert!(!server.rebinding.is_on());
        assert_eq!(
            server.rebinding.allowed(),
            [dns_proto::Name::from_text("nas.example.com").unwrap()]
        );
        assert_eq!(server.local_zones(), zone::Served::Upstream);
    }

    /// An entry that is not a name is refused, naming the setting and the entry.
    ///
    /// A label of seventy characters, because a name holds sixty-three per label. An empty entry
    /// is refused as well, and this one is the mistake an operator makes by pasting a URL.
    #[test]
    fn a_rebind_exception_that_is_not_a_name_is_refused() {
        let long = "x".repeat(70);
        let error = parse(&format!("rebind_allow = [\"{long}.example.com\"]")).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("rebind_allow"), "{message}");
        assert!(message.contains(&long), "{message}");
        assert!(parse("rebind_allow = [\"\"]").is_err(), "an empty entry");
    }

    /// The cap is a cap. A list of exceptions this long is a list that means something else.
    #[test]
    fn too_many_rebind_exceptions_are_refused() {
        let names: Vec<String> = (0..=Server::MAX_REBIND_ALLOW)
            .map(|n| format!("\"n{n}.example.com\""))
            .collect();
        let text = format!("rebind_allow = [{}]", names.join(", "));
        let error = parse(&text).unwrap_err();
        assert!(error.to_string().contains("rebind_allow"));
        let text = format!("rebind_allow = [{}]", names[..names.len() - 1].join(", "));
        assert_eq!(
            parse(&text).unwrap().rebinding.allowed().len(),
            Server::MAX_REBIND_ALLOW,
            "the cap itself is permitted"
        );
    }

    /// Every range, at the last permitted value and the first value past it.
    ///
    /// `context` holds the companion setting where a cross-field rule would
    /// otherwise decide the outcome: the default `upstream_timeout_ms` is 2000,
    /// so a deadline of 100 is refused by that rule rather than by its range,
    /// and the test would pass while proving nothing about the range.
    #[test]
    fn every_range_is_tested_at_both_ends() {
        struct Case {
            setting: &'static str,
            inside: &'static str,
            outside: Option<&'static str>,
            context: &'static str,
        }
        let case = |setting, inside, outside, context| Case {
            setting,
            inside,
            outside,
            context,
        };

        let cases = [
            case(
                "resolution_deadline_ms",
                "100",
                Some("99"),
                "upstream_timeout_ms = 100",
            ),
            case(
                "resolution_deadline_ms",
                "10000",
                Some("10001"),
                "upstream_timeout_ms = 100",
            ),
            case(
                "upstream_timeout_ms",
                "100",
                Some("99"),
                "resolution_deadline_ms = 10000",
            ),
            // No case past the top of upstream_timeout_ms. The deadline's own
            // ceiling is 10000 and the timeout must not outlive it, so a
            // timeout of 10001 is refused by the cross-field rule first. The
            // range's top end is unreachable, and a case here would assert the
            // other rule while looking like it asserted this one.
            case("max_retries", "10", Some("11"), ""),
            case("max_retries", "0", None, ""),
            case("latency_alpha", "1", Some("0"), ""),
            case("latency_alpha", "100", Some("101"), ""),
            // Zero is the smallest a count can be, so there is nothing below it
            // to write down. The type is the check.
            case("minimum_ttl", "0", None, ""),
            case(
                "minimum_ttl",
                "86400",
                Some("86401"),
                "maximum_ttl = 604800",
            ),
            case("maximum_ttl", "60", Some("59"), ""),
            case("maximum_ttl", "604800", Some("604801"), ""),
            case("failure_ttl", "1", Some("0"), ""),
            case("failure_ttl", "300", Some("301"), ""),
            case("cache_bytes", "32768", Some("32767"), ""),
        ];

        for Case {
            setting,
            inside,
            outside,
            context,
        } in cases
        {
            let permitted = format!("{context}\n{setting} = {inside}");
            assert!(
                parse(&permitted).is_ok(),
                "{setting} = {inside} was refused with {context:?}"
            );

            let Some(outside) = outside else { continue };
            let refused = format!("{context}\n{setting} = {outside}");
            let error =
                parse(&refused).expect_err("a value past the end of the range was permitted");
            assert!(
                error.to_string().contains(setting),
                "the message did not name {setting}: {error}"
            );
        }
    }

    /// A timeout longer than the deadline never fires, so the second upstream
    /// is never tried.
    #[test]
    fn a_timeout_longer_than_the_deadline_is_refused() {
        let error = parse("resolution_deadline_ms = 1000\nupstream_timeout_ms = 2000")
            .expect_err("the timeout outlives the deadline");
        let text = error.to_string();
        assert!(text.contains("upstream_timeout_ms"), "{text}");
        assert!(text.contains("resolution_deadline_ms"), "{text}");
    }

    /// A floor above the ceiling is two rules that cannot both hold.
    #[test]
    fn a_ttl_floor_above_the_ceiling_is_refused() {
        let error = parse("minimum_ttl = 3600\nmaximum_ttl = 300")
            .expect_err("the floor is above the ceiling");
        let text = error.to_string();
        assert!(text.contains("minimum_ttl"), "{text}");
        assert!(text.contains("maximum_ttl"), "{text}");
        // Equal is a policy, not a mistake: every answer keeps one lifetime.
        assert!(parse("minimum_ttl = 300\nmaximum_ttl = 300").is_ok());
    }

    #[test]
    fn no_forwarders_is_permitted_and_means_no_forwarding() {
        assert!(parse("forwarders = []").unwrap().forwarders.is_empty());
    }

    #[test]
    fn a_forwarder_that_is_a_name_is_refused() {
        let error =
            parse(r#"forwarders = ["dns.example.com"]"#).expect_err("a name is not an address");
        assert!(error.to_string().contains("forwarders"), "{error}");
    }

    /// Anything this crate can turn into the shape of a file, it reads back
    /// unchanged.
    ///
    /// Both values come through `parse`, so neither is a struct literal that
    /// skipped the checks. A `Duration` assigned directly could hold
    /// microseconds and lose them on the way out; one that came from a file
    /// cannot, because the file writes milliseconds.
    #[test]
    fn a_server_survives_a_round_trip_through_the_file_shape() {
        let far_end = "
            forwarders = [\"1.1.1.1\", \"[2001:db8::1]:5353\"]
            resolution_deadline_ms = 10000
            upstream_timeout_ms = 100
            max_retries = 0
            latency_alpha = 100
            cache_bytes = 32768
            minimum_ttl = 300
            maximum_ttl = 300
            failure_ttl = 300
            store_names = false
            store_clients = false
        ";

        for server in [Server::default(), parse(far_end).unwrap()] {
            let text = toml::to_string(&raw::Server::from(&server)).unwrap();
            let back = parse(&text).unwrap();
            assert_eq!(back, server, "round trip changed it\n{text}");
        }
    }

    #[test]
    fn a_misspelled_key_is_an_error_naming_the_key() {
        let text = "forwarder = []";
        let source = toml::from_str::<raw::Server>(text).expect_err("a typo");
        let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);
        assert!(error.to_string().contains("forwarder"), "{error}");
    }
}
