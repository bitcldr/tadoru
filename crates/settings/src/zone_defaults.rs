//! `[zones]` of `server.toml`: the values a zone gets where nobody wrote one.
//!
//! The lifetime of a record that the API adds without one and of an NS set, the SOA of a zone that
//! the API creates, the scheme of the serial, and the networks whose clients a zone answers. Each
//! value is read and bounded here, so a revision that holds one out of its range is refused with
//! the setting it names.

use std::path::Path;

use dns_proto::Serial;

use crate::check;
use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Limit, Rule, between};

/// The largest lifetime a record can carry: RFC 2181 section 8 reads a TTL as an unsigned number of
/// 31 bits. The timers of a SOA, `refresh`, `retry` and `expire`, are fields of 32 bits in RFC
/// 1035, and no RFC bounds them at 31. Holding them to the same bound is a choice of the zone
/// defaults: one rule for every time of the table, and no timer past what a secondary reads as a
/// lifetime.
pub const MAX_LIFETIME: u32 = (1 << 31) - 1;

/// What the table allows for each time, in seconds, as the default file writes it.
pub const LIFETIME: (u32, u32) = (0, MAX_LIFETIME);

/// `refresh` has a floor: a secondary that asks more often than once a minute asks for nothing.
pub const REFRESH: (u32, u32) = (60, MAX_LIFETIME);

/// What `min_refresh` and `max_refresh` of a secondary allow, in seconds: from the floor of
/// [`zone::copy::CopyBounds`] to the longest lifetime. `max_refresh` is also at least the
/// `min_refresh` in force, which no keyword says.
pub const COPY_REFRESH: (u32, u32) = (
    secs(zone::copy::CopyBounds::LOWEST_REFRESH),
    secs(zone::copy::CopyBounds::HIGHEST),
);

/// What `min_retry` and `max_retry` of a secondary allow, in seconds, as [`COPY_REFRESH`] does for
/// the refresh.
pub const COPY_RETRY: (u32, u32) = (
    secs(zone::copy::CopyBounds::LOWEST_RETRY),
    secs(zone::copy::CopyBounds::HIGHEST),
);

/// The whole seconds of a bound of [`zone::copy::CopyBounds`], each of which fits 31 bits.
#[allow(clippy::cast_possible_truncation)]
const fn secs(bound: std::time::Duration) -> u32 {
    bound.as_secs() as u32
}

/// The words of `serial`, in the order the file and the manual name them.
pub const SERIAL_WORDS: [&str; 3] = ["increment", "unixtime", "date"];

/// The rule of each key of `[zones]`, by its dotted name.
///
/// `expire` is at least `refresh` plus `retry`, which no keyword says, so its limit is the fixed
/// part alone and its description says the rest. That rule also makes the top of `retry` and the
/// bottom of `expire` ends that no file reaches. So does the rule that `max_refresh` is at least
/// `min_refresh` and `max_retry` at least `min_retry`, which [`zone::copy::CopyBounds`] holds.
pub const RULES: &[Rule] = &[
    Rule::of("zones.default_ttl", &[between(LIFETIME)]),
    Rule::of("zones.ns_ttl", &[between(LIFETIME)]),
    Rule::of("zones.serial", &[Limit::Choices(&SERIAL_WORDS)]),
    Rule::of("zones.name_server", &[]),
    Rule::of("zones.responsible", &[]),
    Rule::of("zones.soa_ttl", &[between(LIFETIME)]),
    Rule::of("zones.refresh", &[between(REFRESH)]),
    Rule::of("zones.retry", &[between(LIFETIME)]),
    Rule::of("zones.expire", &[between(LIFETIME)]),
    Rule::of("zones.minimum", &[between(LIFETIME)]),
    Rule::of(
        "zones.query_from",
        &[Limit::MostItems(crate::node::MAX_ALLOW_RECURSION)],
    ),
    Rule::of(
        "zones.notify",
        &[Limit::MostItems(zone::NotifyTargets::MAX_TARGETS)],
    ),
    Rule::of("zones.notify_key", &[]),
    Rule::of(
        "zones.notify_from",
        &[Limit::MostItems(zone::Notifiers::MAX_FROM)],
    ),
    Rule::of("zones.min_refresh", &[between(COPY_REFRESH)]),
    Rule::of("zones.max_refresh", &[between(COPY_REFRESH)]),
    Rule::of("zones.min_retry", &[between(COPY_RETRY)]),
    Rule::of("zones.max_retry", &[between(COPY_RETRY)]),
    Rule::of(
        "zones.zonemd",
        &[Limit::Choices(&crate::zones::ZonemdPolicy::WORDS)],
    ),
    // A table: its rules are those of `raw::ZoneTransfer` (`crate::transfer`).
    Rule::of("zones.transfer", &[]),
];

/// The most addresses that a request gives for the name server of a new zone
/// ([`ZoneDefaults::new_zone_text`]). One host needs one or two, and a few more for a host with an
/// address on each of several networks. The bound is checked before anything reads the list, so the
/// text of a new zone stays a few lines long.
pub const MAX_ADDRESSES: usize = 16;

/// The networks of `query_from` of `[zones]`, and whether the table wrote them.
///
/// Two values are equal where they hold the same networks, whether a file wrote them or not: the
/// flag feeds one line of the log, and the server answers the same clients either way. So a table
/// read back from `GET /api/server`, which writes every key, equals the table it came from.
#[derive(Debug, Clone, Eq)]
struct QueryFrom {
    nets: Vec<dns_proto::IpNet>,
    written: bool,
}

impl PartialEq for QueryFrom {
    fn eq(&self, other: &Self) -> bool {
        self.nets == other.nets
    }
}

impl Default for QueryFrom {
    /// The ranges that `allow_recursion` takes by default, [`tadoru_core::Recursion::DEFAULTS`]:
    /// loopback, the private IPv4 ranges, the IPv4 and IPv6 link-local ranges, and the unique local
    /// IPv6 range. So a zone answers the house and nothing beyond it until an operator widens the
    /// list. A range this build cannot read is dropped, and a test holds the count, so a typo fails
    /// the build rather than narrowing the default.
    fn default() -> Self {
        Self {
            nets: tadoru_core::Recursion::DEFAULTS
                .iter()
                .filter_map(|net| dns_proto::IpNet::parse(net))
                .collect(),
            written: false,
        }
    }
}

/// The checked `[zones]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneDefaults {
    default_ttl: u32,
    ns_ttl: Option<u32>,
    serial: zone::SerialScheme,
    name_server: Option<dns_proto::Name<'static>>,
    responsible: Responsible,
    soa_ttl: u32,
    refresh: u32,
    retry: u32,
    expire: u32,
    minimum: u32,
    query_from: QueryFrom,
    notify: zone::NotifyTargets,
    notify_key: Option<dns_proto::Name<'static>>,
    notify_from: Vec<dns_proto::IpNet>,
    copy_bounds: zone::copy::CopyBounds,
    zonemd: crate::zones::ZonemdPolicy,
    transfer: zone::TransferRules,
}

impl Default for ZoneDefaults {
    fn default() -> Self {
        Self {
            default_ttl: 3600,
            ns_ttl: None,
            serial: zone::SerialScheme::Increment,
            name_server: None,
            responsible: Responsible::LocalPart(String::from("hostmaster")),
            soa_ttl: 3600,
            refresh: 3600,
            retry: 900,
            expire: 1_209_600,
            minimum: 300,
            query_from: QueryFrom::default(),
            notify: zone::NotifyTargets::default(),
            notify_key: None,
            notify_from: Vec::new(),
            copy_bounds: zone::copy::CopyBounds::DEFAULT,
            zonemd: crate::zones::ZonemdPolicy::Verify,
            transfer: zone::TransferRules::default(),
        }
    }
}

impl ZoneDefaults {
    /// The lifetime of a record that the API adds without one, in seconds.
    pub fn default_ttl(&self) -> u32 {
        self.default_ttl
    }

    /// The lifetime of an NS set that the server writes, in seconds, where the table names one.
    /// `None` leaves the NS set to `default_ttl`, as before the key existed.
    pub fn ns_ttl(&self) -> Option<u32> {
        self.ns_ttl
    }

    /// The lifetime of a new NS set, one that the zone does not serve, where an add names none,
    /// in seconds. An add to a served set keeps the lifetime of that set. It is the first of `ns_ttl` of `zone.toml`, `ns_ttl` of `[zones]`, `default_ttl` of `zone.toml` and
    /// `default_ttl` of `[zones]`. The record change and the read of a zone
    /// both ask this, so the answer of the API is the lifetime that an add gets.
    pub fn ns_lifetime(&self, overrides: &zone::Overrides) -> u32 {
        overrides
            .ns_ttl()
            .or(self.ns_ttl)
            .or_else(|| overrides.default_ttl())
            .unwrap_or(self.default_ttl)
    }

    /// How the server moves the serial of a zone.
    pub fn serial(&self) -> zone::SerialScheme {
        self.serial
    }

    /// The name server of a created zone, where the table names one.
    pub fn name_server(&self) -> Option<&dns_proto::Name<'static>> {
        self.name_server.as_ref()
    }

    /// The mailbox of the person responsible for a created zone, which its SOA writes as RNAME.
    pub fn responsible(&self) -> &Responsible {
        &self.responsible
    }

    /// The times of the SOA of a created zone, in seconds: its own lifetime, then REFRESH, RETRY,
    /// EXPIRE and MINIMUM.
    pub fn soa_times(&self) -> [u32; 5] {
        [
            self.soa_ttl,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum,
        ]
    }

    /// The networks whose clients get answers from a zone: the list of `[zones]`, or the private
    /// and local ranges of [`QueryFrom::default`] where the table writes none.
    pub fn query_from(&self) -> &[dns_proto::IpNet] {
        &self.query_from.nets
    }

    /// Whether `[zones]` writes `query_from`. Where it does not, every zone that writes no list of
    /// its own answers the private and local ranges alone, and the start says so in its log.
    pub fn query_from_written(&self) -> bool {
        self.query_from.written
    }

    /// Whom a zone that names no list of its own notifies when its serial changes. Nobody by
    /// default.
    pub fn notify(&self) -> &zone::NotifyTargets {
        &self.notify
    }

    /// The key that signs the NOTIFY of a zone whose `zone.toml` names no `notify_key`, in lower
    /// case. None by default, so such a NOTIFY goes unsigned.
    pub fn notify_key(&self) -> Option<&dns_proto::Name<'static>> {
        self.notify_key.as_ref()
    }

    /// The networks whose hosts can notify a secondary whose `zone.toml` names no `notify_from`,
    /// beside its primaries. None by default, so only the primaries can.
    pub fn notify_from(&self) -> &[dns_proto::IpNet] {
        &self.notify_from
    }

    /// Who can transfer a zone that names no rules of its own. No rule by default, which allows
    /// nobody.
    pub fn transfer(&self) -> &zone::TransferRules {
        &self.transfer
    }

    /// The bounds of the timers of a secondary whose `zone.toml` names none of them: the four keys
    /// of the table, each at [`zone::copy::CopyBounds::DEFAULT`] where the table writes none.
    pub fn copy_bounds(&self) -> zone::copy::CopyBounds {
        self.copy_bounds
    }

    /// What a copy of a secondary whose `zone.toml` names no `zonemd` needs of its ZONEMD record to
    /// load: the value of the table, or `verify` where the table writes none.
    pub fn zonemd(&self) -> crate::zones::ZonemdPolicy {
        self.zonemd
    }

    /// Apply the defaults to what the file holds, and check every value. A setting is named as
    /// `zones.<key>`, the dotted path of the file.
    pub fn validate(raw: Option<raw::ZoneDefaults>, file: &Path) -> Result<Self, ConfigError> {
        let defaults = Self::default();
        let Some(raw) = raw else {
            return Ok(defaults);
        };
        let lifetime = |setting: &str, value: Option<u32>, default: u32, range: (u32, u32)| {
            value.map_or(Ok(default), |value| {
                check::in_range(file, &format!("zones.{setting}"), value, range, " seconds")
            })
        };
        let serial = match raw.serial.as_deref() {
            None => defaults.serial,
            Some(word) => serial_of(file, "zones.serial", word)?,
        };
        let name_server = match raw.name_server.as_deref() {
            None => None,
            Some(text) => {
                let name = dns_proto::Name::from_text(text).ok_or_else(|| {
                    ConfigError::invalid(file, "zones.name_server", format!("{text} is not a name"))
                })?;
                if name.is_root() {
                    return Err(ConfigError::invalid(
                        file,
                        "zones.name_server",
                        "is the root, and a name server has a name of its own",
                    ));
                }
                if let Some(why) = host_problem(&name) {
                    return Err(ConfigError::invalid(
                        file,
                        "zones.name_server",
                        format!("{text} {why}"),
                    ));
                }
                Some(name)
            }
        };
        let responsible = match raw.responsible {
            None => defaults.responsible,
            Some(text) => Responsible::read(file, &text)?,
        };
        let refresh = lifetime("refresh", raw.refresh, defaults.refresh, REFRESH)?;
        let retry = lifetime("retry", raw.retry, defaults.retry, LIFETIME)?;
        let expire = lifetime("expire", raw.expire, defaults.expire, LIFETIME)?;
        // A secondary that stops serving before its next check and the retry after it never
        // gets the chance to refresh: the zone expires while it waits. Where the file wrote no
        // expire, the refusal says that the default is what fails, and which keys to change.
        if u64::from(expire) < u64::from(refresh) + u64::from(retry) {
            let problem = match raw.expire {
                Some(_) => format!(
                    "is {expire} seconds, below refresh plus retry ({refresh} + {retry}), so a \
                     secondary stops serving the zone before it checks it again"
                ),
                None => format!(
                    "is not written, and its default of {expire} seconds is below refresh plus \
                     retry ({refresh} + {retry}). Write an expire of at least {}, or a lower \
                     refresh or retry",
                    u64::from(refresh) + u64::from(retry)
                ),
            };
            return Err(ConfigError::invalid(file, "zones.expire", problem));
        }
        let query_from = match raw.query_from {
            None => defaults.query_from,
            Some(entries) => QueryFrom {
                nets: crate::node::client_ranges(file, "zones.query_from", &entries)?,
                written: true,
            },
        };
        let notify = match raw.notify {
            None => defaults.notify,
            Some(entries) => crate::notify::list_of(file, "zones.notify", &entries)?,
        };
        let notify_key = raw
            .notify_key
            .as_deref()
            .map(|text| crate::notify::key_of_text(file, "zones.notify_key", text))
            .transpose()?;
        let notify_from = match raw.notify_from {
            None => defaults.notify_from,
            Some(entries) => crate::notify::networks_of(file, "zones.notify_from", &entries)?,
        };
        let copy_bounds = copy_bounds_of(
            file,
            "zones.",
            [
                raw.min_refresh,
                raw.max_refresh,
                raw.min_retry,
                raw.max_retry,
            ],
            defaults.copy_bounds,
        )?;
        let zonemd = match raw.zonemd.as_deref() {
            None => defaults.zonemd,
            Some(word) => crate::zones::zonemd_of(file, "zones.zonemd", word)?,
        };
        // No table and a table with no rule mean the same here: no rule.
        let transfer =
            crate::transfer::rules_of(file, "zones.transfer.allow", raw.transfer.as_ref())?
                .unwrap_or_default();
        Ok(Self {
            default_ttl: lifetime(
                "default_ttl",
                raw.default_ttl,
                defaults.default_ttl,
                LIFETIME,
            )?,
            ns_ttl: raw
                .ns_ttl
                .map(|ttl| check::in_range(file, "zones.ns_ttl", ttl, LIFETIME, " seconds"))
                .transpose()?,
            serial,
            name_server,
            responsible,
            soa_ttl: lifetime("soa_ttl", raw.soa_ttl, defaults.soa_ttl, LIFETIME)?,
            refresh,
            retry,
            expire,
            minimum: lifetime("minimum", raw.minimum, defaults.minimum, LIFETIME)?,
            query_from,
            notify,
            notify_key,
            notify_from,
            copy_bounds,
            zonemd,
            transfer,
        })
    }

    /// The `records.zone` of a new primary zone at `apex`, for `POST /api/zones`:
    /// `$TTL` of `default_ttl`, the SOA of the
    /// table, an NS set of one name server at `ns_ttl` where the table names one, and the addresses
    /// of that server where it is inside the zone, at `default_ttl`. Without `ns_ttl`, the NS line
    /// is the line of before the key, with no lifetime of its own.
    ///
    /// The name server is `name_server` from the request, or else the one of the table. The first
    /// serial is the step of the scheme from 0 at `now`: 1 under `increment`, today's
    /// `YYYYMMDD00` under `date`, and the time under `unixtime`. The scheme is `serial` from the
    /// request, which the `zone.toml` of the zone names, or else the one of the table. Every name
    /// is written absolute and with its escapes, so the reader reads back the same names.
    pub fn new_zone_text(
        &self,
        apex: &dns_proto::Name<'_>,
        name_server: Option<&dns_proto::Name<'static>>,
        addresses: &[std::net::IpAddr],
        serial: Option<zone::SerialScheme>,
        now: std::time::SystemTime,
    ) -> Result<String, NewZoneError> {
        use std::fmt::Write as _;
        let server = name_server
            .or(self.name_server.as_ref())
            .ok_or(NewZoneError::NoNameServer)?;
        if let Some(why) = host_problem(server) {
            return Err(NewZoneError::NotAHost {
                server: server.clone(),
                why,
            });
        }
        // Before anything reads the list, so a long one costs one comparison.
        if addresses.len() > MAX_ADDRESSES {
            return Err(NewZoneError::TooManyAddresses {
                count: addresses.len(),
            });
        }
        let at = || (server.clone(), apex.clone().into_owned());
        // A secondary cannot look up the address of a name that only the zone it lacks holds, so
        // a name server inside the zone needs its address in the zone. BIND refuses to load a
        // primary zone without it. An address of a server outside the zone is data outside it.
        match (server.is_subdomain_of(apex), addresses.is_empty()) {
            (true, true) => {
                let (server, apex) = at();
                return Err(NewZoneError::NoAddress { server, apex });
            }
            (false, false) => {
                let (server, apex) = at();
                return Err(NewZoneError::AddressOutside { server, apex });
            }
            _ => {}
        }
        let mut seen = std::collections::HashSet::with_capacity(addresses.len());
        if let Some(address) = addresses.iter().find(|address| !seen.insert(**address)) {
            return Err(NewZoneError::AddressTwice { address: *address });
        }
        let rname = self
            .responsible
            .rname(apex)
            .ok_or_else(|| NewZoneError::LongRname {
                responsible: self.responsible.to_string(),
                apex: apex.clone().into_owned(),
            })?;
        let serial = serial.unwrap_or(self.serial).next(Serial::new(0), now);
        let [soa_ttl, refresh, retry, expire, minimum] = self.soa_times();
        let mut text = format!(
            "$TTL {ttl}\n\
             @ {soa_ttl} IN SOA {server} {rname} ( {serial} {refresh} {retry} {expire} {minimum} )\n\
             @{ns_ttl} IN NS {server}\n",
            ttl = self.default_ttl,
            // Between the owner and the class, so the line of a table without the key takes
            // `$TTL` and is the line of before.
            ns_ttl = self
                .ns_ttl
                .map_or_else(String::new, |ttl| format!(" {ttl}")),
        );
        for address in addresses {
            let rtype = match address {
                std::net::IpAddr::V4(_) => "A",
                std::net::IpAddr::V6(_) => "AAAA",
            };
            // Writing to a `String` does not fail.
            let _ = writeln!(text, "{server} IN {rtype} {address}");
        }
        Ok(text)
    }
}

/// Why the defaults write no new zone ([`ZoneDefaults::new_zone_text`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NewZoneError {
    /// The name server is no host name: the root, an address, a wildcard, or a label of other
    /// signs than letters, digits and hyphens.
    #[error("the name server {server} {why}")]
    NotAHost {
        server: dns_proto::Name<'static>,
        why: String,
    },
    /// The request gives more addresses than [`MAX_ADDRESSES`].
    #[error(
        "the request gives {count} addresses for the name server, and {MAX_ADDRESSES} is the most"
    )]
    TooManyAddresses { count: usize },
    /// Neither the request nor the table names a name server.
    #[error(
        "the zone has no name server: the request names none, and server.toml has no \
         zones.name_server. Name one in either place"
    )]
    NoNameServer,
    /// The name server is inside the zone, and the request gave no address for it.
    #[error(
        "the name server {server} is inside the zone {apex}, so the zone must hold its address. \
         Send the address with the request"
    )]
    NoAddress {
        server: dns_proto::Name<'static>,
        apex: dns_proto::Name<'static>,
    },
    /// The request gave addresses for a name server outside the zone.
    #[error(
        "the name server {server} is outside the zone {apex}, so the zone holds no address of it. \
         Send no address, or name a server inside the zone"
    )]
    AddressOutside {
        server: dns_proto::Name<'static>,
        apex: dns_proto::Name<'static>,
    },
    /// The request gave one address twice.
    #[error("the address {address} is named twice")]
    AddressTwice { address: std::net::IpAddr },
    /// The RNAME of `responsible` on this apex passes 255 bytes.
    #[error(
        "the RNAME of {responsible} in the zone {apex} is longer than the 255 bytes a name holds. \
         Write a shorter zones.responsible"
    )]
    LongRname {
        responsible: String,
        apex: dns_proto::Name<'static>,
    },
}

impl NewZoneError {
    /// Whether the words hold a value of `[zones]` of `server.toml`, or say that it has none. `sent` says
    /// that the request names the name server itself.
    pub const fn reads_defaults(&self, sent: bool) -> bool {
        match self {
            Self::NotAHost { .. }
            | Self::NoNameServer
            | Self::NoAddress { .. }
            | Self::AddressOutside { .. } => !sent,
            Self::LongRname { .. } => true,
            Self::TooManyAddresses { .. } | Self::AddressTwice { .. } => false,
        }
    }
}

/// The four bounds of the timers of a secondary, `min_refresh`, `max_refresh`, `min_retry` and
/// `max_retry` in that order, each checked and each in place of the bound of `under` where it is
/// written, as one [`zone::copy::CopyBounds`]. `prefix` goes before each key in a refusal:
/// `zones.` for `[zones]`, and nothing for a `zone.toml`.
///
/// Each key is held to its range first, so a refusal names the key that is out of it. Then the
/// four are held to each other: `max_refresh` at least `min_refresh`, and `max_retry` at least
/// `min_retry`, which the refusal names by the upper key.
pub(crate) fn copy_bounds_of(
    file: &Path,
    prefix: &str,
    written: [Option<u32>; 4],
    under: zone::copy::CopyBounds,
) -> Result<zone::copy::CopyBounds, ConfigError> {
    let [min_refresh, max_refresh, min_retry, max_retry] = written;

    let bound = |key: &str,
                 value: Option<u32>,
                 range: (u32, u32),
                 kept: std::time::Duration|
     -> Result<std::time::Duration, ConfigError> {
        value.map_or(Ok(kept), |value| {
            check::in_range(file, &format!("{prefix}{key}"), value, range, " seconds")
                .map(|value| std::time::Duration::from_secs(u64::from(value)))
        })
    };
    let min_refresh = bound(
        "min_refresh",
        min_refresh,
        COPY_REFRESH,
        under.min_refresh(),
    )?;
    let max_refresh = bound(
        "max_refresh",
        max_refresh,
        COPY_REFRESH,
        under.max_refresh(),
    )?;
    let min_retry = bound("min_retry", min_retry, COPY_RETRY, under.min_retry())?;
    let max_retry = bound("max_retry", max_retry, COPY_RETRY, under.max_retry())?;
    zone::copy::CopyBounds::new(min_refresh, max_refresh, min_retry, max_retry).map_err(|error| {
        // The refusal names the key of the pair that the file writes, the upper one where it
        // writes both: a `zone.toml` can take the other from `[zones]`.
        type Bound = (&'static str, std::time::Duration);
        let order = |what: &str, low: Bound, high: Bound, high_written: bool| {
            let ((key, value), side, (other, bound)) = if high_written {
                (high, "below", low)
            } else {
                (low, "above", high)
            };
            let problem = format!(
                "is {} seconds, {side} the {other} of {} seconds in force, and the {what} of a \
                 secondary is held between the two",
                value.as_secs(),
                bound.as_secs()
            );
            (key, problem)
        };
        let (key, problem) = match error {
            zone::copy::CopyBoundsError::RefreshOrder => order(
                "refresh",
                ("min_refresh", min_refresh),
                ("max_refresh", max_refresh),
                written[1].is_some(),
            ),
            zone::copy::CopyBoundsError::RetryOrder => order(
                "retry",
                ("min_retry", min_retry),
                ("max_retry", max_retry),
                written[3].is_some(),
            ),
            // The ranges above hold the floors and the ceiling.
            other => ("min_refresh", other.to_string()),
        };
        ConfigError::invalid(file, &format!("{prefix}{key}"), problem)
    })
}

/// The word of `scheme`, as `serial` of `zone.toml` and `zones.serial` of `server.toml` write it.
pub fn serial_word(scheme: zone::SerialScheme) -> &'static str {
    match scheme {
        zone::SerialScheme::Increment => SERIAL_WORDS[0],
        zone::SerialScheme::UnixTime => SERIAL_WORDS[1],
        zone::SerialScheme::Date => SERIAL_WORDS[2],
    }
}

/// The scheme that `word` names, for the setting `setting` of `file`: `zones.serial` of
/// `server.toml`, or `serial` of a zone's `zone.toml`, which read the same words.
pub(crate) fn serial_of(
    file: &Path,
    setting: &str,
    word: &str,
) -> Result<zone::SerialScheme, ConfigError> {
    match word {
        "increment" => Ok(zone::SerialScheme::Increment),
        "unixtime" => Ok(zone::SerialScheme::UnixTime),
        "date" => Ok(zone::SerialScheme::Date),
        other => Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "is {other:?}, and the schemes are {}",
                SERIAL_WORDS.join(", ")
            ),
        )),
    }
}

/// The mailbox of the person responsible for a zone, which a SOA writes as its RNAME (RFC 1035
/// section 3.3.13).
///
/// The local part becomes the first label of RNAME, with each of its dots escaped as `\.`
/// (RFC 1035 section 8), and the domain follows it. A local part is a dot-atom of ASCII (RFC 5322
/// section 3.2.3), so a quoted local part, a space and a mailbox outside ASCII are refused: RNAME
/// is a domain name, and such a mailbox has no plain form in one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Responsible {
    /// A local part alone, such as `hostmaster`, which the apex of each zone completes.
    LocalPart(String),
    /// A whole address, such as `first.last@example.com`, whose domain is its own.
    Address {
        local: String,
        domain: dns_proto::Name<'static>,
    },
}

impl Responsible {
    /// The most bytes a local part holds: it becomes one label of RNAME.
    pub const MAX_LOCAL: usize = 63;

    /// The RNAME of a zone at `apex`: the local part as one label, and then the apex or the domain
    /// of the address. `None` where the name passes 255 bytes, which a long apex can make of a
    /// local part that fits every shorter one.
    pub fn rname(&self, apex: &dns_proto::Name<'_>) -> Option<dns_proto::Name<'static>> {
        match self {
            Self::LocalPart(local) => joined(local, &apex.to_string()),
            Self::Address { local, domain } => joined(local, &domain.to_string()),
        }
    }

    /// Read the value of `zones.responsible`.
    fn read(file: &Path, text: &str) -> Result<Self, ConfigError> {
        let refuse = |problem: String| ConfigError::invalid(file, "zones.responsible", problem);
        let Some((local, domain)) = text.split_once('@') else {
            local_part(text).map_err(|why| refuse(format!("{text} is no local part: {why}")))?;
            return Ok(Self::LocalPart(text.to_string()));
        };
        local_part(local).map_err(|why| refuse(format!("{text} is no address: {why}")))?;
        // The domain is held to ASCII as the local part is. A name read from text keeps the bytes
        // of a letter outside ASCII as they are, which is no name that DNS spells, and its form
        // in DNS is the ACE of IDNA, which an operator writes as such. Review found
        // `hostmaster@é.example` taken.
        if !domain.is_ascii() {
            return Err(refuse(format!(
                "{text} is no address: its domain holds a letter outside ASCII. Write the domain \
                 in the form DNS spells it, such as xn--9ca.example"
            )));
        }
        let name = dns_proto::Name::from_text(domain)
            .filter(|name| !name.is_root() && !domain.contains('@'))
            .ok_or_else(|| {
                refuse(format!(
                    "{text} is no address: {domain:?} after the @ is not the name of a domain"
                ))
            })?;
        if joined(local, &name.to_string()).is_none() {
            return Err(refuse(format!(
                "{text} makes an RNAME longer than the 255 bytes a name holds"
            )));
        }
        Ok(Self::Address {
            local: local.to_string(),
            domain: name,
        })
    }
}

impl std::fmt::Display for Responsible {
    /// The value as the file writes it: the local part, or the whole address.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalPart(local) => write!(out, "{local}"),
            Self::Address { local, domain } => {
                write!(out, "{local}@{}", domain.to_string().trim_end_matches('.'))
            }
        }
    }
}

/// Whether `local` is a dot-atom of ASCII that one label holds, or why not.
fn local_part(local: &str) -> Result<(), &'static str> {
    // `atext` of RFC 5322 section 3.2.3: letters, digits and these signs.
    const SIGNS: &str = "!#$%&'*+-/=?^_`{|}~";
    if local.is_empty() {
        return Err("it is empty");
    }
    if local.len() > Responsible::MAX_LOCAL {
        return Err("it is longer than the 63 bytes one label holds");
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err("a dot is at an end, or beside another dot");
    }
    let plain = local
        .chars()
        .all(|sign| sign.is_ascii_alphanumeric() || sign == '.' || SIGNS.contains(sign));
    if !plain {
        return Err(
            "it holds a sign outside the letters, digits and signs of a plain mailbox, such as a \
             quote, a space or a letter outside ASCII",
        );
    }
    Ok(())
}

/// The local part as one label, with its dots escaped, in front of `domain`.
///
/// `domain` is a name as `Display` writes it, so the root is `.`, and the local part is then the
/// whole name. Review found `hostmaster..` for a zone at the root.
fn joined(local: &str, domain: &str) -> Option<dns_proto::Name<'static>> {
    let label = local.replace('.', "\\.");
    let text = match domain {
        "." => format!("{label}."),
        domain => format!("{label}.{domain}"),
    };
    dns_proto::Name::from_text(&text)
}

/// Refuse a name server whose name is no host name: an IP address written as a name, a wildcard
/// label, or a label that is not letters, digits and hyphens with neither end a hyphen (RFC 952,
/// RFC 1123 section 2.1). An NS record names a host, and a secondary that looks up such a name
/// finds no address for it.
///
/// The same checks hold the name server of `[zones]` and the one that a request names for a new
/// zone, so an NS set never names something that no host is. `None` for a host name, and otherwise
/// what is wrong, to follow the name. Review found the name of a request taken unchecked, where a
/// wildcard became an NS record and a wildcard address.
fn host_problem(name: &dns_proto::Name<'_>) -> Option<String> {
    if name.is_root() {
        return Some(String::from(
            "is the root, and a name server has a name of its own",
        ));
    }
    if name
        .to_string()
        .trim_end_matches('.')
        .parse::<std::net::IpAddr>()
        .is_ok()
    {
        return Some(String::from(
            "is an address, and a name server is named by a host name",
        ));
    }
    for label in name.labels() {
        if label == b"*" {
            return Some(String::from("has a wildcard label, which names no host"));
        }
        let host = label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            && label.first() != Some(&b'-')
            && label.last() != Some(&b'-');
        if !host {
            return Some(format!(
                "has the label {:?}, and a host name has letters, digits and hyphens, with no \
                 hyphen at either end",
                String::from_utf8_lossy(label)
            ));
        }
    }
    None
}

impl From<&ZoneDefaults> for raw::ZoneDefaults {
    fn from(zones: &ZoneDefaults) -> Self {
        Self {
            default_ttl: Some(zones.default_ttl),
            // No default of its own, so the default file names it in prose and writes no key.
            ns_ttl: zones.ns_ttl,
            serial: Some(String::from(serial_word(zones.serial))),
            // No default, so the default file names it in prose and writes no key.
            name_server: zones.name_server.as_ref().map(ToString::to_string),
            responsible: Some(zones.responsible.to_string()),
            soa_ttl: Some(zones.soa_ttl),
            refresh: Some(zones.refresh),
            retry: Some(zones.retry),
            expire: Some(zones.expire),
            minimum: Some(zones.minimum),
            query_from: Some(
                zones
                    .query_from
                    .nets
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            // `[]` where no target is written, as the default file writes it.
            notify: Some(
                zones
                    .notify
                    .targets()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            // No default, so the default file names it in prose and writes no key.
            notify_key: zones.notify_key.as_ref().map(crate::transfer::shown_key),
            // `[]` where no network is written, as the default file writes it.
            notify_from: Some(zones.notify_from.iter().map(ToString::to_string).collect()),
            min_refresh: Some(secs(zones.copy_bounds.min_refresh())),
            max_refresh: Some(secs(zones.copy_bounds.max_refresh())),
            min_retry: Some(secs(zones.copy_bounds.min_retry())),
            max_retry: Some(secs(zones.copy_bounds.max_retry())),
            zonemd: Some(String::from(zones.zonemd.as_str())),
            // None where no rule is written, so the default file names the rules in prose, and
            // `GET /api/server` answers `null` for them.
            transfer: (!zones.transfer.rules().is_empty()).then(|| raw::ZoneTransfer {
                allow: Some(
                    zones
                        .transfer
                        .rules()
                        .iter()
                        .map(|rule| raw::TransferAllow {
                            from: (!rule.networks().is_empty())
                                .then(|| rule.networks().iter().map(ToString::to_string).collect()),
                            key: (!rule.keys().is_empty()).then(|| {
                                rule.keys()
                                    .iter()
                                    .map(|key| crate::transfer::shown_key(key))
                                    .collect()
                            }),
                            // Always, so a read sent back keeps a rule that needs TLS or QUIC.
                            encrypted: Some(rule.encrypted()),
                            client_certificate: (!rule.client_keys().is_empty()).then(|| {
                                rule.client_keys().iter().map(ToString::to_string).collect()
                            }),
                        })
                        .collect(),
                ),
            }),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A file that holds the table and nothing else.
    #[derive(serde::Deserialize)]
    struct File {
        zones: Option<raw::ZoneDefaults>,
    }

    /// The table of `text` read and checked, or why not: the parse of the file, then the check.
    fn read(text: &str) -> Result<ZoneDefaults, String> {
        let file: File = toml::from_str(text).map_err(|error| error.to_string())?;
        ZoneDefaults::validate(file.zones, Path::new("server.toml")).map_err(|e| e.to_string())
    }

    fn refused(text: &str) -> String {
        read(text).expect_err("refused")
    }

    /// A file without the table, and an empty table, give the defaults.
    #[test]
    fn no_table_gives_the_defaults() {
        assert_eq!(read("").unwrap(), ZoneDefaults::default());
        assert_eq!(read("[zones]\n").unwrap(), ZoneDefaults::default());
        let defaults = ZoneDefaults::default();
        assert_eq!(defaults.soa_times(), [3600, 3600, 900, 1_209_600, 300]);
        assert_eq!(defaults.serial(), zone::SerialScheme::Increment);
        assert_eq!(defaults.name_server(), None);
        assert_eq!(
            defaults.query_from().len(),
            tadoru_core::Recursion::DEFAULTS.len()
        );
        assert!(!defaults.query_from_written());
    }

    /// The default holds the eight ranges of `allow_recursion` and nothing else, each read as it is
    /// written. A file that writes the list, even the world or the default itself, reads as
    /// written. Breaks: the world as the default, or a dropped range.
    #[test]
    fn the_default_of_query_from_is_the_private_and_local_ranges() {
        let defaults = ZoneDefaults::default();
        let written: Vec<String> = defaults
            .query_from()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            written,
            [
                "127.0.0.0/8",
                "::1",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "fe80::/10",
                "fc00::/7",
            ]
        );
        for outside in ["192.0.2.1", "8.8.8.8", "2001:db8::1", "172.32.0.1"] {
            let address: std::net::IpAddr = outside.parse().unwrap();
            assert!(
                !defaults
                    .query_from()
                    .iter()
                    .any(|net| net.contains(address)),
                "{outside}"
            );
        }
        for text in [
            "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            "[zones]\nquery_from = [\"127.0.0.0/8\", \"::1\", \"10.0.0.0/8\", \"172.16.0.0/12\", \
             \"192.168.0.0/16\", \"169.254.0.0/16\", \"fe80::/10\", \"fc00::/7\"]\n",
            "[zones]\nquery_from = []\n",
        ] {
            assert!(read(text).unwrap().query_from_written(), "{text}");
        }
    }

    /// The table is part of `server.toml`: the server settings carry what it holds, a value out
    /// of its range refuses the whole file, and `GET /api/server` writes the table back.
    #[test]
    fn the_server_settings_carry_the_table() {
        let parse = |text: &str| {
            let raw: raw::Server = toml::from_str(text).unwrap();
            crate::Server::validate(raw, Path::new("server.toml"))
        };
        let server = parse("[zones]\ndefault_ttl = 600\n").unwrap();
        assert_eq!(server.zone_defaults().default_ttl(), 600);
        let why = parse("[zones]\nrefresh = 1\n").unwrap_err().to_string();
        assert!(why.contains("zones.refresh"), "{why}");
        let back = raw::Server::from(&server)
            .zones
            .expect("the table is written");
        assert_eq!(back.default_ttl, Some(600));
        assert_eq!(back.name_server, None);
    }

    /// `responsible` writes RNAME: a local part takes the apex of the zone, and an address keeps
    /// its domain, with the dots of its local part escaped inside one label.
    #[test]
    fn responsible_writes_the_rname() {
        let apex = dns_proto::Name::from_text("example.com").unwrap();
        let rname = |text: &str| {
            read(&format!("[zones]\nresponsible = \"{text}\"\n"))
                .unwrap()
                .responsible()
                .rname(&apex)
        };
        let local = rname("hostmaster").unwrap();
        assert_eq!(local.to_string(), "hostmaster.example.com.");
        let address = rname("first.last@example.net").unwrap();
        assert_eq!(address.to_string(), "first\\.last.example.net.");
        let labels: Vec<&[u8]> = address.labels().collect();
        assert_eq!(labels, [&b"first.last"[..], b"example", b"net"]);
        assert_eq!(
            ZoneDefaults::default().responsible().rname(&apex).unwrap(),
            local
        );
        // A local part that fits every short apex passes 255 bytes on a long one.
        let long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let apex = dns_proto::Name::from_text(&long).unwrap();
        assert_eq!(
            read("[zones]\nresponsible = \"hostmaster\"\n")
                .unwrap()
                .responsible()
                .rname(&apex),
            None
        );
    }

    /// `tadoru config show` reads a key of the table by its dotted name, and the table whole as a
    /// value that JSON writes as an object. A key that is not there is refused.
    #[test]
    fn a_key_of_the_table_is_shown_by_its_dotted_name() {
        let text = "[zones]\ndefault_ttl = 600\n";
        assert_eq!(
            crate::setting_of("server.toml", text, "zones.default_ttl").unwrap(),
            "600"
        );
        assert_eq!(
            crate::setting_of("server.toml", "", "zones.serial").unwrap(),
            "\"increment\""
        );
        let table = crate::setting_value_of("server.toml", text, "zones")
            .unwrap()
            .expect("a value");
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&table).unwrap()).unwrap();
        assert_eq!(json["default_ttl"], 600);
        // A key path the way TOML writes one: a quoted key is one key, dot or no dot.
        assert_eq!(
            crate::setting_of("server.toml", text, "\"zones\".\"default_ttl\"").unwrap(),
            "600"
        );
        assert_eq!(
            crate::setting_of("server.toml", "", "\"root_hints\"").unwrap(),
            "# not set: the list built into the server"
        );
        for missing in [
            "zones.nope",
            "zones.default_ttl.more",
            "nope.default_ttl",
            "\"zones.default_ttl\"",
        ] {
            let why = crate::setting_of("server.toml", text, missing).unwrap_err();
            assert!(
                why.to_string().contains("no such setting"),
                "{missing}: {why}"
            );
        }
    }

    /// Every value of the table is read, and reads back the way the file wrote it.
    #[test]
    fn every_value_is_read() {
        let text = "[zones]\ndefault_ttl = 600\nns_ttl = 86400\nserial = \"date\"\n\
                    name_server = \"ns1.example.net\"\nresponsible = \"first.last@example.com\"\n\
                    soa_ttl = 7200\nrefresh = 60\nretry = 30\nexpire = 90\nminimum = 0\n\
                    query_from = [\"192.168.1.0/24\", \"fd00::/8\"]\n";
        let zones = read(text).unwrap();
        assert_eq!(zones.default_ttl(), 600);
        assert_eq!(zones.serial(), zone::SerialScheme::Date);
        assert_eq!(zones.name_server().unwrap().to_string(), "ns1.example.net.");
        assert_eq!(zones.responsible().to_string(), "first.last@example.com");
        assert_eq!(zones.soa_times(), [7200, 60, 30, 90, 0]);
        let back = raw::ZoneDefaults::from(&zones);
        assert_eq!(
            back.query_from.unwrap(),
            vec![String::from("192.168.1.0/24"), String::from("fd00::/8")]
        );
        assert_eq!(back.serial.as_deref(), Some("date"));
        assert_eq!((zones.ns_ttl(), back.ns_ttl), (Some(86400), Some(86400)));
        let without = read("[zones]\ndefault_ttl = 600\n").unwrap();
        assert_eq!(
            (without.ns_ttl(), raw::ZoneDefaults::from(&without).ns_ttl),
            (None, None)
        );
    }

    /// Each time stops at 2^31 - 1, the largest TTL (RFC 2181 section 8), and the refusal names the
    /// setting and both ends. `retry` at the bound meets the rule of `expire` first, because no
    /// `expire` holds a refresh of a minute and that retry.
    #[test]
    fn every_time_is_held_to_31_bits() {
        let max = MAX_LIFETIME;
        for at in [
            format!("[zones]\ndefault_ttl = {max}\n"),
            format!("[zones]\nns_ttl = {max}\n"),
            String::from("[zones]\nns_ttl = 0\n"),
            format!("[zones]\nsoa_ttl = {max}\n"),
            format!("[zones]\nminimum = {max}\n"),
            format!("[zones]\nexpire = {max}\n"),
            format!("[zones]\nrefresh = {max}\nretry = 0\nexpire = {max}\n"),
        ] {
            read(&at).unwrap_or_else(|error| panic!("{at}: {error}"));
        }
        let why = refused(&format!(
            "[zones]\nrefresh = 60\nretry = {max}\nexpire = {max}\n"
        ));
        assert!(why.contains("zones.expire"), "{why}");
        for setting in [
            "default_ttl",
            "ns_ttl",
            "soa_ttl",
            "refresh",
            "retry",
            "expire",
            "minimum",
        ] {
            let past = format!("[zones]\n{setting} = {}\n", u64::from(max) + 1);
            let why = refused(&past);
            assert!(why.contains(&format!("zones.{setting}")), "{why}");
            assert!(why.contains("2147483647"), "{why}");
        }
    }

    /// `refresh` is a minute at least, and `expire` is at least `refresh` plus `retry`.
    #[test]
    fn refresh_and_expire_are_held_to_each_other() {
        read("[zones]\nrefresh = 60\nretry = 0\nexpire = 60\n").unwrap();
        let why = refused("[zones]\nrefresh = 59\n");
        assert!(
            why.contains("zones.refresh") && why.contains("60 to"),
            "{why}"
        );
        let why = refused("[zones]\nrefresh = 3600\nretry = 900\nexpire = 4499\n");
        assert!(
            why.contains("zones.expire") && why.contains("3600 + 900"),
            "{why}"
        );
        // The default expire against a written refresh says that the default is what fails.
        let why = refused("[zones]\nrefresh = 1209600\n");
        assert!(
            why.contains("is not written") && why.contains("at least 1210500"),
            "{why}"
        );
        read("[zones]\nrefresh = 3600\nretry = 900\nexpire = 4500\n").unwrap();
        // The sum of two times at their bound does not wrap.
        let why = refused(&format!(
            "[zones]\nrefresh = {MAX_LIFETIME}\nretry = {MAX_LIFETIME}\nexpire = {MAX_LIFETIME}\n"
        ));
        assert!(why.contains("zones.expire"), "{why}");
    }

    /// A word that is no scheme, a name that is no name or the root, an empty mailbox, and a list
    /// of networks with a mistake in it are each refused with the setting they name.
    #[test]
    fn a_wrong_word_name_or_network_is_refused() {
        let why = refused("[zones]\nserial = \"daily\"\n");
        assert!(
            why.contains("zones.serial") && why.contains("increment, unixtime, date"),
            "{why}"
        );
        let why = refused("[zones]\nname_server = \"a..b\"\n");
        assert!(why.contains("zones.name_server"), "{why}");
        let why = refused("[zones]\nname_server = \".\"\n");
        assert!(why.contains("is the root"), "{why}");
        let why = refused("[zones]\nresponsible = \"\"\n");
        assert!(why.contains("zones.responsible"), "{why}");
        let long = "x".repeat(Responsible::MAX_LOCAL + 1);
        for text in [
            "a@b@c",
            "@example.com",
            "first@",
            "first..last",
            ".first",
            "last.",
            "first last",
            "\\\"quoted\\\"@example.com",
            "\u{e9}@example.com",
            "hostmaster@\u{e9}.example",
            "x@.",
            long.as_str(),
        ] {
            let why = refused(&format!("[zones]\nresponsible = \"{text}\"\n"));
            assert!(why.contains("zones.responsible"), "{text}: {why}");
        }
        let at_the_bound = "x".repeat(Responsible::MAX_LOCAL);
        read(&format!("[zones]\nresponsible = \"{at_the_bound}\"\n")).unwrap();
        let domain = ["a".repeat(63), "b".repeat(63), "c".repeat(63)].join(".");
        let why = refused(&format!(
            "[zones]\nresponsible = \"{}@{domain}\"\n",
            "x".repeat(63)
        ));
        assert!(why.contains("255 bytes"), "{why}");
        let why = refused("[zones]\nquery_from = [\"192.168.1.0/33\"]\n");
        assert!(why.contains("zones.query_from"), "{why}");
        let why = refused("[zones]\nquery_from = [\"10.0.0.0/8\", \"10.0.0.0/8\"]\n");
        assert!(why.contains("named twice"), "{why}");
        for (text, says) in [
            ("192.0.2.1", "is an address"),
            ("2001:db8::1", "is an address"),
            ("*.example.net", "wildcard label"),
            ("ns_1.example.net", "the label"),
            ("-ns.example.net", "the label"),
            ("ns-.example.net", "the label"),
        ] {
            let why = refused(&format!("[zones]\nname_server = \"{text}\"\n"));
            assert!(
                why.contains("zones.name_server") && why.contains(says),
                "{text}: {why}"
            );
        }
        read("[zones]\nname_server = \"ns-1.example.net\"\n").unwrap();
        let many: Vec<String> = (0..65).map(|at| format!("\"10.{at}.0.0/16\"")).collect();
        let why = refused(&format!("[zones]\nquery_from = [{}]\n", many.join(", ")));
        assert!(
            why.contains("zones.query_from") && why.contains("65 entries"),
            "{why}"
        );
        let why = refused("[zones]\nexpiry = 3600\n");
        assert!(why.contains("expiry"), "{why}");
    }

    /// 2026-10-16 12:00:00 UTC.
    fn noon() -> std::time::SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_792_152_000)
    }

    fn name(text: &str) -> dns_proto::Name<'static> {
        dns_proto::Name::from_text(text).unwrap()
    }

    /// `text` read back as the zone `apex`, by the reader that `config` runs on `records.zone`.
    fn zone_of(apex: &str, text: &str) -> zone::Zone {
        zone::Zone::read(zone::ZoneId::new("new").unwrap(), name(apex), text)
            .unwrap_or_else(|error| panic!("{error}:\n{text}"))
    }

    /// The record set of `rtype` at `owner` in `zone`, as lifetimes and data.
    fn set_of(
        zone: &zone::Zone,
        owner: &str,
        rtype: dns_proto::RecordType,
    ) -> Vec<(u32, dns_proto::RData<'static>)> {
        let owner = name(owner);
        let mut set: Vec<(u32, dns_proto::RData<'static>)> = zone
            .holds()
            .filter(|record| record.name == owner && record.record_type() == rtype)
            .map(|record| (record.ttl.seconds(), record.rdata.clone()))
            .collect();
        set.sort_by_key(|(_, rdata)| rdata.to_string());
        set
    }

    /// A zone created from a name alone gets the SOA and the NS set of the table, and reads back
    /// through the reader of `records.zone` with every value in place: the escaped RNAME of an
    /// address, the times, and the lifetimes of `soa_ttl` and `default_ttl`.
    #[test]
    fn a_created_zone_gets_the_defaults() {
        let defaults = read(
            "[zones]\ndefault_ttl = 1800\nname_server = \"ns1.example.net\"\n\
             responsible = \"first.last@example.net\"\nsoa_ttl = 600\nrefresh = 7200\n\
             retry = 600\nexpire = 864000\nminimum = 60\n",
        )
        .unwrap();
        let text = defaults
            .new_zone_text(&name("example.com"), None, &[], None, noon())
            .unwrap();
        let zone = zone_of("example.com", &text);
        let soa = zone.soa();
        assert_eq!(soa.mname, name("ns1.example.net"));
        assert_eq!(soa.rname.to_string(), "first\\.last.example.net.");
        assert_eq!(
            [
                soa.serial,
                Serial::new(soa.refresh),
                Serial::new(soa.retry),
                Serial::new(soa.expire),
                Serial::new(soa.minimum)
            ],
            [1, 7200, 600, 864_000, 60]
        );
        let soa_ttl: Vec<u32> = set_of(&zone, "example.com", dns_proto::RecordType::SOA)
            .iter()
            .map(|(ttl, _)| *ttl)
            .collect();
        assert_eq!(soa_ttl, [600]);
        assert_eq!(
            set_of(&zone, "example.com", dns_proto::RecordType::NS),
            [(1800, dns_proto::RData::Ns(name("ns1.example.net")))]
        );
        assert_eq!(
            zone.holds().count(),
            2,
            "the SOA and the NS set alone:\n{text}"
        );
    }

    /// `ns_ttl` sets the NS set of a created zone alone: the address of its name server and `$TTL`
    /// keep `default_ttl`. The control is the same table without the key, where the NS set takes
    /// `default_ttl`.
    #[test]
    fn a_created_zone_takes_ns_ttl_for_its_ns_set_alone() {
        let four: std::net::IpAddr = "192.0.2.53".parse().unwrap();
        let made = |table: &str| {
            let defaults = read(&format!(
                "[zones]\ndefault_ttl = 1800\nname_server = \"ns1.example.com\"\n{table}"
            ))
            .unwrap();
            let text = defaults
                .new_zone_text(&name("example.com"), None, &[four], None, noon())
                .unwrap();
            let zone = zone_of("example.com", &text);
            let ns = set_of(&zone, "example.com", dns_proto::RecordType::NS);
            let address = set_of(&zone, "ns1.example.com", dns_proto::RecordType::A);
            (ns, address)
        };
        let server = dns_proto::RData::Ns(name("ns1.example.com"));
        let address = vec![(1800, dns_proto::RData::A("192.0.2.53".parse().unwrap()))];
        assert_eq!(
            made("ns_ttl = 86400\n"),
            (vec![(86400, server.clone())], address.clone())
        );
        assert_eq!(made(""), (vec![(1800, server)], address));
    }

    /// A table of today, with no `ns_ttl`, writes the octets of a new zone that the build before the
    /// key wrote, so a server that upgrades makes the same zones.
    #[test]
    fn a_table_of_today_writes_the_zone_of_before() {
        let defaults = read("[zones]\nname_server = \"ns1.example.com\"\n").unwrap();
        let four: std::net::IpAddr = "192.0.2.53".parse().unwrap();
        let text = defaults
            .new_zone_text(&name("example.com"), None, &[four], None, noon())
            .unwrap();
        assert_eq!(
            text,
            "$TTL 3600\n\
             @ 3600 IN SOA ns1.example.com. hostmaster.example.com. ( 1 3600 900 1209600 300 )\n\
             @ IN NS ns1.example.com.\n\
             ns1.example.com. IN A 192.0.2.53\n"
        );
    }

    /// The first serial is the step of the scheme from 0: 1, today as `YYYYMMDD00`, or the time.
    #[test]
    fn the_first_serial_is_the_step_of_the_scheme_from_0() {
        for (scheme, serial) in [
            ("increment", 1),
            ("date", 2_026_101_600),
            ("unixtime", 1_792_152_000),
        ] {
            let defaults = read(&format!(
                "[zones]\nserial = \"{scheme}\"\nname_server = \"ns1.example.net\"\n"
            ))
            .unwrap();
            let text = defaults
                .new_zone_text(&name("example.com"), None, &[], None, noon())
                .unwrap();
            assert_eq!(
                zone_of("example.com", &text).soa().serial,
                serial,
                "{scheme}"
            );
        }
    }

    /// The scheme of the request wins over the table for the first serial, each scheme over a
    /// table of another one. The control is the same table with no scheme in the request.
    #[test]
    fn the_scheme_of_the_request_gives_the_first_serial() {
        for (table, asked, serial) in [
            ("date", zone::SerialScheme::Increment, 1),
            ("increment", zone::SerialScheme::Date, 2_026_101_600),
            ("increment", zone::SerialScheme::UnixTime, 1_792_152_000),
        ] {
            let defaults = read(&format!(
                "[zones]\nserial = \"{table}\"\nname_server = \"ns1.example.net\"\n"
            ))
            .unwrap();
            let first = |asked| {
                let text = defaults
                    .new_zone_text(&name("example.com"), None, &[], asked, noon())
                    .unwrap();
                zone_of("example.com", &text).soa().serial
            };
            assert_eq!(first(Some(asked)), serial, "{asked:?} over {table}");
            let control = match table {
                "date" => 2_026_101_600,
                _ => 1,
            };
            assert_eq!(first(None), control, "{table}");
        }
    }

    /// A name server of the request wins over the table. One inside the zone gets its addresses
    /// beside the NS set, both families, and a local part of `responsible` takes the apex.
    #[test]
    fn a_name_server_inside_the_zone_gets_its_addresses() {
        let defaults = read("[zones]\nname_server = \"ns1.example.net\"\n").unwrap();
        let four: std::net::IpAddr = "192.0.2.53".parse().unwrap();
        let six: std::net::IpAddr = "2001:db8::53".parse().unwrap();
        let text = defaults
            .new_zone_text(
                &name("home.example"),
                Some(&name("ns.home.example")),
                &[four, six],
                None,
                noon(),
            )
            .unwrap();
        let zone = zone_of("home.example", &text);
        assert_eq!(zone.soa().mname, name("ns.home.example"));
        assert_eq!(zone.soa().rname, name("hostmaster.home.example"));
        assert_eq!(
            set_of(&zone, "home.example", dns_proto::RecordType::NS),
            [(3600, dns_proto::RData::Ns(name("ns.home.example")))]
        );
        assert_eq!(
            set_of(&zone, "ns.home.example", dns_proto::RecordType::A),
            [(3600, dns_proto::RData::A("192.0.2.53".parse().unwrap()))]
        );
        assert_eq!(
            set_of(&zone, "ns.home.example", dns_proto::RecordType::AAAA),
            [(
                3600,
                dns_proto::RData::Aaaa("2001:db8::53".parse().unwrap())
            )]
        );
    }

    /// The refusals: no name server anywhere, a server inside the zone without an address, an
    /// address for a server outside it, an address twice, and an RNAME past 255 bytes. Each
    /// beside the same request that passes.
    #[test]
    fn a_zone_that_cannot_be_written_is_refused() {
        let apex = name("example.com");
        let address: std::net::IpAddr = "192.0.2.53".parse().unwrap();
        let none = ZoneDefaults::default();
        assert_eq!(
            none.new_zone_text(&apex, None, &[], None, noon()),
            Err(NewZoneError::NoNameServer)
        );
        let why = NewZoneError::NoNameServer.to_string();
        assert!(
            why.contains("request") && why.contains("zones.name_server"),
            "{why}"
        );
        let named = none
            .new_zone_text(&apex, Some(&name("ns1.example.net")), &[], None, noon())
            .unwrap();
        assert_control(&named, "example.com", "ns1.example.net", &[]);

        let inside = name("ns.example.com");
        assert_eq!(
            none.new_zone_text(&apex, Some(&inside), &[], None, noon()),
            Err(NewZoneError::NoAddress {
                server: inside.clone(),
                apex: apex.clone(),
            })
        );
        let glued = none
            .new_zone_text(&apex, Some(&inside), &[address], None, noon())
            .unwrap();
        assert_control(&glued, "example.com", "ns.example.com", &[address]);
        // The apex itself is inside the zone.
        assert!(matches!(
            none.new_zone_text(&apex, Some(&apex), &[], None, noon()),
            Err(NewZoneError::NoAddress { .. })
        ));

        let outside = name("ns1.example.net");
        assert_eq!(
            none.new_zone_text(&apex, Some(&outside), &[address], None, noon()),
            Err(NewZoneError::AddressOutside {
                server: outside,
                apex: apex.clone(),
            })
        );
        assert_eq!(
            none.new_zone_text(&apex, Some(&inside), &[address, address], None, noon()),
            Err(NewZoneError::AddressTwice { address })
        );

        let long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let long_apex = name(&long);
        let local = read("[zones]\nresponsible = \"hostmaster\"\n").unwrap();
        assert!(matches!(
            local.new_zone_text(&long_apex, Some(&outside_server()), &[], None, noon()),
            Err(NewZoneError::LongRname { .. })
        ));
        let short = local
            .new_zone_text(&apex, Some(&outside_server()), &[], None, noon())
            .unwrap();
        assert_control(&short, "example.com", "ns1.example.net", &[]);
    }

    fn outside_server() -> dns_proto::Name<'static> {
        name("ns1.example.net")
    }

    /// `text` reads back as the zone `apex` with `server` as MNAME and as its NS set, the RNAME of
    /// `hostmaster` at the apex, and `addresses` at `server` and nothing else beside them.
    fn assert_control(text: &str, apex: &str, server: &str, addresses: &[std::net::IpAddr]) {
        let zone = zone_of(apex, text);
        assert_eq!(zone.soa().mname, name(server), "{text}");
        assert_eq!(
            zone.soa().rname,
            ZoneDefaults::default()
                .responsible()
                .rname(&name(apex))
                .unwrap()
        );
        assert_eq!(
            set_of(&zone, apex, dns_proto::RecordType::NS),
            [(3600, dns_proto::RData::Ns(name(server)))]
        );
        let mut held: Vec<std::net::IpAddr> = zone
            .holds()
            .filter(|record| record.name == name(server))
            .filter_map(|record| match &record.rdata {
                dns_proto::RData::A(four) => Some(std::net::IpAddr::V4(*four)),
                dns_proto::RData::Aaaa(six) => Some(std::net::IpAddr::V6(*six)),
                _ => None,
            })
            .collect();
        held.sort();
        let mut wanted = addresses.to_vec();
        wanted.sort();
        assert_eq!(held, wanted, "{text}");
        assert_eq!(zone.holds().count(), 2 + addresses.len(), "{text}");
    }

    /// The addresses are bounded at [`MAX_ADDRESSES`] before anything reads them: that many
    /// reads back as that many records, one more is refused, and one named twice among them is
    /// refused too.
    #[test]
    fn the_addresses_of_a_name_server_are_bounded() {
        let defaults = ZoneDefaults::default();
        let apex = name("example.com");
        let server = name("ns.example.com");
        let addresses: Vec<std::net::IpAddr> = (1..=MAX_ADDRESSES + 1)
            .map(|last| std::net::IpAddr::from([192, 0, 2, u8::try_from(last).unwrap()]))
            .collect();
        let most = &addresses[..MAX_ADDRESSES];
        let text = defaults
            .new_zone_text(&apex, Some(&server), most, None, noon())
            .unwrap();
        assert_control(&text, "example.com", "ns.example.com", most);
        assert_eq!(
            defaults.new_zone_text(&apex, Some(&server), &addresses, None, noon()),
            Err(NewZoneError::TooManyAddresses {
                count: MAX_ADDRESSES + 1
            })
        );
        let mut twice = most.to_vec();
        twice[MAX_ADDRESSES - 1] = twice[0];
        assert_eq!(
            defaults.new_zone_text(&apex, Some(&server), &twice, None, noon()),
            Err(NewZoneError::AddressTwice { address: twice[0] })
        );
    }

    /// The name server of a request is held to a host name, as `zones.name_server` is: the root,
    /// an address, a wildcard and a label with an underscore are refused, and a host name passes.
    #[test]
    fn a_name_server_of_the_request_is_held_to_a_host_name() {
        let defaults = ZoneDefaults::default();
        let apex = name("example.com");
        let address: std::net::IpAddr = "192.0.2.53".parse().unwrap();
        for (server, why) in [
            (".", "is the root"),
            ("192.0.2.1", "is an address"),
            ("*.example.com", "wildcard"),
            ("ns_1.example.net", "the label"),
        ] {
            let refused = defaults
                .new_zone_text(&apex, Some(&name(server)), &[address], None, noon())
                .expect_err(server);
            assert!(
                matches!(&refused, NewZoneError::NotAHost { why: said, .. } if said.contains(why)),
                "{server}: {refused}"
            );
        }
        let text = defaults
            .new_zone_text(&apex, Some(&name("ns1.example.net")), &[], None, noon())
            .unwrap();
        assert_control(&text, "example.com", "ns1.example.net", &[]);
    }

    /// A zone at the root gets the RNAME `hostmaster.`, with no second dot, and its text reads
    /// back. Every name is inside the root, so the name server needs its address.
    #[test]
    fn a_zone_at_the_root_gets_its_rname() {
        let root = dns_proto::Name::root();
        assert_eq!(
            ZoneDefaults::default().responsible().rname(&root),
            Some(name("hostmaster."))
        );
        let address: std::net::IpAddr = "192.0.2.53".parse().unwrap();
        let text = ZoneDefaults::default()
            .new_zone_text(
                &root,
                Some(&name("ns1.example.net")),
                &[address],
                None,
                noon(),
            )
            .unwrap();
        assert!(!text.contains(".."), "{text}");
        let zone = zone_of(".", &text);
        assert_eq!(zone.soa().rname, name("hostmaster."));
        assert_eq!(zone.soa().mname, name("ns1.example.net"));
    }
}
