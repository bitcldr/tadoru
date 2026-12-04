//! The checks of `Server::validate_unrouted`, one for each rule, each a named step. The function
//! calls them in the order in which they refuse, so of two faults in one file the first of them
//! is the one that is reported.

use std::path::Path;
use std::time::Duration;

use crate::check;
use crate::error::ConfigError;
use crate::server::{
    CARRIERS, Concurrency, Entry, GLOBAL_UNICAST, Ipv6, LOCAL_USE_NAT64, Minimization,
    NAT64_PREFIX_LENGTHS, RatePrefix, RecursionParallel, Server, Sha1, WELL_KNOWN_NAT64, as_millis,
    declared_network, embeds_ipv4, nat64_space, overlapping, reserved_octet_of, send_bits,
    unrouted_entry,
};

/// A number with a range and a default: the default where the file says nothing, and the range
/// where it does.
fn ranged<T>(
    file: &Path,
    setting: &str,
    value: Option<T>,
    default: T,
    range: (T, T),
    unit: &str,
) -> Result<T, ConfigError>
where
    T: PartialOrd + std::fmt::Display + Copy,
{
    match value {
        None => Ok(default),
        Some(value) => check::in_range(file, setting, value, range, unit),
    }
}

pub(super) fn forwarders(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Server,
) -> Result<Vec<Entry>, ConfigError> {
    Ok(match raw {
        None => defaults
            .forwarders()
            .iter()
            .enumerate()
            .map(|(at, entry)| Entry {
                setting: format!("forwarders[{at}]"),
                text: entry.to_string(),
                read: Some(entry.clone()),
            })
            .collect(),
        Some(entries) => {
            if entries.len() > Server::MAX_FORWARDERS {
                return Err(ConfigError::invalid(
                    file,
                    "forwarders",
                    format!(
                        "holds {} entries, and this file carries {}",
                        entries.len(),
                        Server::MAX_FORWARDERS
                    ),
                ));
            }
            let mut forwarders = Vec::with_capacity(entries.len());
            // The index is in the setting, so a refusal about the third entry says
            // three rather than leaving an operator to read the whole list. Review
            // found the first version naming the list alone.
            for (at, entry) in entries.iter().enumerate() {
                forwarders.push(unrouted_entry(file, format!("forwarders[{at}]"), entry)?);
            }
            forwarders
        }
    })
}

/// The mode and the list are read into one value, and a file that asks for both is refused.
/// An operator who wrote both means one of them, and the file cannot say which. An empty
/// list beside `recurse` says the same thing twice, so it is allowed.
pub(super) fn resolving(
    mode: Option<&str>,
    forwarders: Vec<Entry>,
    file: &Path,
) -> Result<Option<Vec<Entry>>, ConfigError> {
    match mode {
        None | Some("forward") => Ok(Some(forwarders)),
        // Every entry counts, the ones held for their route too.
        Some("recurse") if forwarders.is_empty() => Ok(None),
        Some("recurse") => Err(ConfigError::invalid(
            file,
            "resolution",
            "recurse walks from the root, and forwarders names resolvers to hand every \
             question to. Write one of them: remove forwarders to recurse, or set \
             resolution to forward"
                .to_string(),
        )),
        Some(other) => Err(ConfigError::invalid(
            file,
            "resolution",
            format!("{other} is not a mode. Write forward or recurse"),
        )),
    }
}

/// Read in the forwarding mode as well, and inert there. An operator who switches to
/// `recurse` later wants the setting they wrote to take effect.
pub(super) fn minimization(
    word: Option<&str>,
    file: &Path,
    defaults: &Server,
) -> Result<Minimization, ConfigError> {
    match word {
        None => Ok(defaults.minimization),
        Some("relaxed") => Ok(Minimization::Relaxed),
        Some("strict") => Ok(Minimization::Strict),
        Some("off") => Ok(Minimization::Off),
        Some(other) => Err(ConfigError::invalid(
            file,
            "qname_minimization",
            format!("{other} is not a mode. Write relaxed, strict or off"),
        )),
    }
}

/// The words of `[[forward]] dnssec`, read by the same parser, so one vocabulary covers
/// both.
pub(super) fn dnssec_sha1(
    word: Option<&str>,
    file: &Path,
    defaults: &Server,
) -> Result<Sha1, ConfigError> {
    match word {
        None => Ok(defaults.dnssec_sha1),
        Some(word) => match tadoru_core::Dnssec::parse(word) {
            Some(tadoru_core::Dnssec::Insecure { .. }) => Ok(Sha1::Insecure),
            Some(tadoru_core::Dnssec::Validate) => Ok(Sha1::Validate),
            None => Err(ConfigError::invalid(
                file,
                "dnssec_sha1",
                format!(
                    "is {word:?}, and the words are {}",
                    tadoru_core::Dnssec::WORDS.join(" or ")
                ),
            )),
        },
    }
}

pub(super) fn delegation_bytes(
    raw: Option<u64>,
    file: &Path,
    defaults: &Server,
) -> Result<usize, ConfigError> {
    match raw {
        None => Ok(defaults.delegation_bytes),
        Some(bytes) => {
            let bytes = check::at_least(
                file,
                "delegation_bytes",
                bytes,
                Server::LEAST_DELEGATION_BYTES,
                " bytes",
            )?;
            usize::try_from(bytes).map_err(|_| {
                ConfigError::invalid(
                    file,
                    "delegation_bytes",
                    format!("{bytes} bytes is more than this machine can address"),
                )
            })
        }
    }
}

pub(super) fn resolution_deadline_ms(
    raw: Option<u64>,
    file: &Path,
    defaults: &Server,
) -> Result<u64, ConfigError> {
    ranged(
        file,
        "resolution_deadline_ms",
        raw,
        as_millis(defaults.resolution_deadline),
        Server::DEADLINE_MS,
        " milliseconds",
    )
}

pub(super) fn upstream_timeout_ms(
    raw: Option<u64>,
    file: &Path,
    defaults: &Server,
) -> Result<u64, ConfigError> {
    ranged(
        file,
        "upstream_timeout_ms",
        raw,
        as_millis(defaults.upstream_timeout),
        Server::DEADLINE_MS,
        " milliseconds",
    )
}

/// A timeout longer than the deadline is a timeout that never fires: the
/// resolution is abandoned first, so the second upstream is never tried.
pub(super) fn upstream_timeout_within_deadline(
    file: &Path,
    timeout_ms: u64,
    deadline_ms: u64,
) -> Result<(), ConfigError> {
    check::not_larger_than(
        file,
        "upstream_timeout_ms",
        timeout_ms,
        deadline_ms,
        "resolution_deadline_ms",
        " milliseconds",
    )
}

pub(super) fn max_retries(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "max_retries",
        raw,
        u32::try_from(defaults.max_retries).unwrap_or(u32::MAX),
        Server::RETRIES,
        "",
    )
}

/// A forwarder of its own wait and retries. Absent, each stays `None`, so a forwarder takes
/// the two settings above, as before the keys existed, and a change of them reaches it.
pub(super) fn forwarder_timeout(
    raw: Option<u64>,
    file: &Path,
    deadline_ms: u64,
) -> Result<Option<Duration>, ConfigError> {
    match raw {
        None => Ok(None),
        Some(ms) => {
            let ms = check::in_range(
                file,
                "forwarder_timeout_ms",
                ms,
                Server::DEADLINE_MS,
                " milliseconds",
            )?;
            // The rule of `upstream_timeout_ms`, for the same reason: a wait past the deadline
            // never ends, so the next forwarder is never asked.
            check::not_larger_than(
                file,
                "forwarder_timeout_ms",
                ms,
                deadline_ms,
                "resolution_deadline_ms",
                " milliseconds",
            )?;
            Ok(Some(Duration::from_millis(ms)))
        }
    }
}

pub(super) fn forwarder_retries(
    raw: Option<u32>,
    file: &Path,
) -> Result<Option<usize>, ConfigError> {
    match raw {
        None => Ok(None),
        Some(n) => Ok(Some(
            check::in_range(file, "forwarder_retries", n, Server::RETRIES, "")? as usize,
        )),
    }
}

pub(super) fn forwarder_concurrency(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<Concurrency, ConfigError> {
    match raw {
        None => Ok(defaults.forwarder_concurrency),
        Some(n) => {
            Ok(
                match check::in_range(file, "forwarder_concurrency", n, Server::CONCURRENCY, "")? {
                    1 => Concurrency::One,
                    // The range leaves 2 alone.
                    _ => Concurrency::Two,
                },
            )
        }
    }
}

pub(super) fn latency_alpha(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "latency_alpha",
        raw,
        defaults.latency_alpha,
        Server::ALPHA,
        " hundredths",
    )
}

pub(super) fn cache_bytes(
    raw: Option<u64>,
    file: &Path,
    defaults: &Server,
) -> Result<usize, ConfigError> {
    match raw {
        None => Ok(defaults.cache_bytes),
        Some(bytes) => {
            let bytes = check::at_least(
                file,
                "cache_bytes",
                bytes,
                Server::LEAST_CACHE_BYTES,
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
            })
        }
    }
}

pub(super) fn minimum_ttl(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "minimum_ttl",
        raw,
        defaults.minimum_ttl,
        Server::MINIMUM_TTL,
        " seconds",
    )
}

pub(super) fn maximum_ttl(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "maximum_ttl",
        raw,
        defaults.maximum_ttl,
        Server::MAXIMUM_TTL,
        " seconds",
    )
}

/// A floor above the ceiling is not a policy, it is two rules that
/// cannot both hold. The clamp would apply them in whichever order it
/// happens to be written, which is not something to leave to chance.
pub(super) fn minimum_ttl_within_maximum(
    file: &Path,
    minimum_ttl: u32,
    maximum_ttl: u32,
) -> Result<(), ConfigError> {
    check::not_larger_than(
        file,
        "minimum_ttl",
        minimum_ttl,
        maximum_ttl,
        "maximum_ttl",
        " seconds",
    )
}

pub(super) fn failure_ttl(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "failure_ttl",
        raw,
        defaults.failure_ttl,
        Server::FAILURE_TTL,
        " seconds",
    )
}

pub(super) fn denial_without_soa_ttl(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "denial_without_soa_ttl",
        raw,
        defaults.denial_without_soa_ttl,
        Server::DENIAL_WITHOUT_SOA_TTL,
        " seconds",
    )
}

pub(super) fn stale_ttl(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "stale_ttl",
        raw,
        defaults.stale_ttl,
        Server::STALE_TTL,
        " seconds",
    )
}

pub(super) fn stale_answer_ttl(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "stale_answer_ttl",
        raw,
        defaults.stale_answer_ttl,
        Server::STALE_ANSWER_TTL,
        " seconds",
    )
}

pub(super) fn stale_reset_ttl(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "stale_reset_ttl",
        raw,
        defaults.stale_reset_ttl,
        Server::STALE_RESET_TTL,
        " seconds",
    )
}

pub(super) fn stale_max_wait_ms(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "stale_max_wait_ms",
        raw,
        defaults.stale_max_wait_ms,
        Server::STALE_MAX_WAIT,
        " milliseconds",
    )
}

pub(super) fn prefetch_trigger_percent(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "prefetch_trigger_percent",
        raw,
        defaults.prefetch_trigger_percent,
        Server::PREFETCH_TRIGGER,
        " percent",
    )
}

pub(super) fn prefetch_minimum_ttl(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "prefetch_minimum_ttl",
        raw,
        defaults.prefetch_minimum_ttl,
        Server::PREFETCH_MINIMUM_TTL,
        " seconds",
    )
}

/// A minimum above the ceiling makes no entry eligible, and the setting then reads like it
/// does something. The same rule `minimum_ttl` follows.
pub(super) fn prefetch_minimum_within_maximum(
    file: &Path,
    prefetch_minimum_ttl: u32,
    maximum_ttl: u32,
) -> Result<(), ConfigError> {
    check::not_larger_than(
        file,
        "prefetch_minimum_ttl",
        prefetch_minimum_ttl,
        maximum_ttl,
        "maximum_ttl",
        " seconds",
    )
}

pub(super) fn ecs_send(
    raw: Option<&str>,
    file: &Path,
    defaults: &Server,
) -> Result<Option<tadoru_core::SendBits>, ConfigError> {
    match raw {
        None => Ok(defaults.ecs_send),
        Some("off") => Ok(None),
        Some(text) => Ok(Some(send_bits(file, text)?)),
    }
}

pub(super) fn ecs_accept(
    raw: Option<&str>,
    file: &Path,
    defaults: &Server,
) -> Result<bool, ConfigError> {
    match raw {
        None => Ok(defaults.ecs_accept),
        Some("off") => Ok(false),
        Some("trusted") => Ok(true),
        Some(other) => Err(ConfigError::invalid(
            file,
            "ecs_accept",
            format!("is \"{other}\", and it takes \"off\" or \"trusted\""),
        )),
    }
}

pub(super) fn ecs_exclude(
    raw: Option<Vec<String>>,
    file: &Path,
) -> Result<Vec<dns_proto::Name<'static>>, ConfigError> {
    match raw {
        None => Ok(Vec::new()),
        Some(entries) => {
            if entries.len() > Server::MAX_ECS_EXCLUDE {
                return Err(ConfigError::invalid(
                    file,
                    "ecs_exclude",
                    format!(
                        "holds {} names, and this file carries {}",
                        entries.len(),
                        Server::MAX_ECS_EXCLUDE
                    ),
                ));
            }
            let mut excluded = Vec::with_capacity(entries.len());
            for entry in &entries {
                let name = dns_proto::Name::from_text(entry).ok_or_else(|| {
                    ConfigError::invalid(file, "ecs_exclude", format!("{entry} is not a name"))
                })?;
                excluded.push(name);
            }
            Ok(excluded)
        }
    }
}

pub(super) fn ecs_network(
    raw: Option<&Vec<String>>,
    file: &Path,
    defaults: &Server,
    ecs_send: Option<tadoru_core::SendBits>,
) -> Result<tadoru_core::DeclaredNetwork, ConfigError> {
    match raw {
        None => Ok(defaults.ecs_network),
        Some(entries) => declared_network(file, entries, ecs_send),
    }
}

pub(super) fn lame_interval(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<Duration, ConfigError> {
    match raw {
        None => Ok(defaults.lame_interval),
        Some(minutes) => {
            let minutes = check::in_range(
                file,
                "lame_interval_minutes",
                minutes,
                Server::LAME_INTERVAL,
                " minutes",
            )?;
            Ok(Duration::from_secs(u64::from(minutes) * 60))
        }
    }
}

/// A name rather than an address, because it is read against the name a client asked for.
/// Checked here so a typed name that is not a name fails the revision, rather than
/// becoming an exception that silently covers nothing.
pub(super) fn rebind_allow(
    raw: Option<Vec<String>>,
    file: &Path,
) -> Result<Vec<dns_proto::Name<'static>>, ConfigError> {
    match raw {
        None => Ok(Vec::new()),
        Some(entries) => {
            if entries.len() > Server::MAX_REBIND_ALLOW {
                return Err(ConfigError::invalid(
                    file,
                    "rebind_allow",
                    format!(
                        "holds {} names, and this file carries {}",
                        entries.len(),
                        Server::MAX_REBIND_ALLOW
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
            Ok(allowed)
        }
    }
}

/// A prefix rather than a name, because it is read against the address an answer carries.
/// Checked here for the same reason `allow_recursion` is: a prefix that is not one has to
/// fail the revision rather than widen nothing.
pub(super) fn rebind_inside(
    raw: Option<Vec<String>>,
    file: &Path,
) -> Result<Vec<dns_proto::IpNet>, ConfigError> {
    match raw {
        None => Ok(Vec::new()),
        Some(entries) => {
            if entries.len() > Server::MAX_REBIND_INSIDE {
                return Err(ConfigError::invalid(
                    file,
                    "rebind_inside",
                    format!(
                        "holds {} entries, and this file carries {}",
                        entries.len(),
                        Server::MAX_REBIND_INSIDE
                    ),
                ));
            }
            let mut inside: Vec<dns_proto::IpNet> = Vec::with_capacity(entries.len());
            for entry in &entries {
                let range = inside_prefix(file, entry, &inside)?;
                inside.push(range);
            }
            Ok(inside)
        }
    }
}

/// One entry of `rebind_inside`, read and checked against the ones before it.
fn inside_prefix(
    file: &Path,
    entry: &str,
    held: &[dns_proto::IpNet],
) -> Result<dns_proto::IpNet, ConfigError> {
    let range = dns_proto::IpNet::parse(entry).ok_or_else(|| {
        ConfigError::invalid(
            file,
            "rebind_inside",
            format!("{entry} is not an address or a prefix"),
        )
    })?;
    // A prefix of length zero holds every address of its family, so it turns every
    // answer of that family into a refusal. That is a server that resolves nothing
    // for half the internet, and no operator writes it on purpose.
    if range.prefix() == 0 {
        return Err(ConfigError::invalid(
            file,
            "rebind_inside",
            format!(
                "{range} holds every address of its family, and this server \
                 would refuse every answer that carries one"
            ),
        ));
    }
    // An entry inside the part of IPv6 that holds an IPv4 address is refused, and
    // the test is whether the range overlaps either of those two spaces rather
    // than what its own address converts to. `points_inside` reads the IPv4 address
    // out of such an answer and asks the IPv4 ranges, so an entry written that way
    // answers one spelling of an address and not the other. Review found an entry
    // like `::ffff:10.0.0.0/104` accepted and doing nothing, and then found the
    // first fix reading the entry's own address, which `::fffe:0:0/95` walks past.
    //
    // `::` and `::1` fall in that space and are refused with the rest. Both are
    // decided by the rule itself whatever an entry says: `::1` is loopback and
    // always inside, and `::` is always served, so an entry for either buys
    // nothing. The same refusal `check::not_mapped_ipv4` gives a listener, for the
    // same reason: one spelling per rule.
    if embeds_ipv4(&range) {
        return Err(ConfigError::invalid(
            file,
            "rebind_inside",
            format!(
                "{range} is inside the part of IPv6 that holds an IPv4 address. \
                 This check reads such an answer as the IPv4 address it carries, \
                 so write that range in its IPv4 form instead"
            ),
        ));
    }
    // The rule `allow_recursion` follows. A range named twice is read twice and
    // means once, so it is a typo rather than a list an operator meant to write.
    if held.contains(&range) {
        return Err(ConfigError::invalid(
            file,
            "rebind_inside",
            format!("{range} is named twice, and one prefix holds an address once"),
        ));
    }
    Ok(range)
}

/// A different rule from the list above, so a different setting. An address inside one of
/// these prefixes carries an IPv4 address, and that address is what the check reads.
pub(super) fn rebind_nat64(
    raw: Option<Vec<String>>,
    file: &Path,
    inside: &[dns_proto::IpNet],
) -> Result<Vec<dns_proto::IpNet>, ConfigError> {
    match raw {
        None => Ok(Vec::new()),
        Some(entries) => {
            if entries.len() > Server::MAX_REBIND_NAT64 {
                return Err(ConfigError::invalid(
                    file,
                    "rebind_nat64",
                    format!(
                        "holds {} entries, and this file carries {}",
                        entries.len(),
                        Server::MAX_REBIND_NAT64
                    ),
                ));
            }
            let mut nat64: Vec<dns_proto::IpNet> = Vec::with_capacity(entries.len());
            for entry in &entries {
                let range = nat64_prefix(file, entry, &nat64, inside)?;
                nat64.push(range);
            }
            Ok(nat64)
        }
    }
}

/// One entry of `rebind_nat64`, read and checked against the ones before it and against
/// `rebind_inside`.
fn nat64_prefix(
    file: &Path,
    entry: &str,
    held_nat64: &[dns_proto::IpNet],
    inside: &[dns_proto::IpNet],
) -> Result<dns_proto::IpNet, ConfigError> {
    let range = dns_proto::IpNet::parse(entry).ok_or_else(|| {
        ConfigError::invalid(file, "rebind_nat64", format!("{entry} is not a prefix"))
    })?;
    // RFC 6052 section 2.2 defines where the IPv4 address sits for six prefix
    // lengths and no others. A length outside that list gives the check nowhere to
    // read the address from, so it is refused here rather than ignored there.
    if matches!(range.address(), std::net::IpAddr::V4(_))
        || !NAT64_PREFIX_LENGTHS.contains(&range.prefix())
    {
        return Err(ConfigError::invalid(
            file,
            "rebind_nat64",
            format!(
                "{range} is not a NAT64 prefix. It has to be an IPv6 prefix of \
                 length 32, 40, 48, 56, 64 or 96, which is where RFC 6052 puts \
                 the IPv4 address"
            ),
        ));
    }
    if held_nat64.contains(&range) {
        return Err(ConfigError::invalid(
            file,
            "rebind_nat64",
            format!("{range} is named twice, and one prefix holds an address once"),
        ));
    }
    // The well-known prefix is defined at one length (RFC 6052 section 2.1), and
    // section 3.1 forbids it with a non-global IPv4 address. An entry that reaches
    // it at another length is a prefix no translator uses. The local-use prefixes
    // of RFC 8215 do not reach it, so this refuses none of those.
    let well_known = dns_proto::IpNet::parse(WELL_KNOWN_NAT64).ok_or_else(|| {
        ConfigError::invalid(
            file,
            "rebind_nat64",
            String::from("the well-known prefix did not read back"),
        )
    })?;
    if overlapping(&range, &well_known) && range != well_known {
        return Err(ConfigError::invalid(
            file,
            "rebind_nat64",
            format!(
                "{range} reaches the well-known prefix, which is {WELL_KNOWN_NAT64} and no other length"
            ),
        ));
    }
    // The octet RFC 6052 reserves has to be clear. At 96 it is part of the prefix,
    // so an entry can fill it, and then no address of that prefix is one the
    // document allows. At the shorter lengths it sits outside the prefix and the
    // reading ignores it, which is deliberate.
    if range.prefix() == 96 && reserved_octet_of(&range) != 0 {
        return Err(ConfigError::invalid(
            file,
            "rebind_nat64",
            format!(
                "{range} fills the octet RFC 6052 section 2.2 reserves, which is bits 64 to 71, and no translated address carries it"
            ),
        ));
    }
    // A NAT64 prefix has to be one of the three kinds a translator can have, and
    // this is written as a list of what is allowed rather than a list of what is
    // not. The refused half is every other part of IPv6: multicast, link-local,
    // unique-local, loopback and the space that already holds an IPv4 address. The
    // NAT64 rule is read before the built-in ranges, so an entry in one of those
    // would decide an address by what it carries and serve what the ranges refuse.
    // Review found multicast accepted, and then the same hole under `fe80::/10`.
    if !nat64_space(&range) {
        return Err(ConfigError::invalid(
            file,
            "rebind_nat64",
            format!(
                "{range} is not a prefix a translator can have. It has to be {WELL_KNOWN_NAT64}, or inside {LOCAL_USE_NAT64} (RFC 8215), or a global unicast prefix inside {GLOBAL_UNICAST}"
            ),
        ));
    }
    // 6to4 (`2002::/16`) and `2001::/23`, which holds Teredo, carry an address of
    // their own already, so a NAT64 prefix there gives one address two readings.
    // The fetch of a list takes the worse of the two, and a prefix there is a
    // prefix no translator uses.
    if let Some(carrier) = CARRIERS
        .iter()
        .filter_map(|text| dns_proto::IpNet::parse(text))
        .find(|carrier| overlapping(&range, carrier))
    {
        return Err(ConfigError::invalid(
            file,
            "rebind_nat64",
            format!(
                "{range} is inside {carrier}, whose addresses carry an IPv4 address of their own (6to4 or Teredo), so it is not a prefix a translator uses"
            ),
        ));
    }
    // Two prefixes that overlap read the address out of different octets, so the
    // answer would depend on which entry came first in the file. Review found the
    // order deciding whether a translated address was public or private.
    if let Some(first) = held_nat64.iter().find(|held| overlapping(held, &range)) {
        return Err(ConfigError::invalid(
            file,
            "rebind_nat64",
            format!(
                "{range} and {first} hold the same addresses, and each one reads a different address out of them"
            ),
        ));
    }
    // A NAT64 prefix that swallows a `rebind_inside` prefix turns that entry off,
    // because the NAT64 rule is read first and decides the answer by the address it
    // reads out. The two settings then say opposite things about one range. The
    // other nesting is the usual one and is allowed: a network-specific NAT64 prefix
    // sits inside the delegation an operator called their own. Review found this
    // one.
    if let Some(swallowed) = inside
        .iter()
        .find(|held| range.contains(held.address()) && range.prefix() <= held.prefix())
    {
        return Err(ConfigError::invalid(
            file,
            "rebind_nat64",
            format!(
                "{range} holds {swallowed}, which rebind_inside names, and a translated address is read before that list. Narrow this prefix to the one your translator uses"
            ),
        ));
    }
    Ok(range)
}

pub(super) fn ipv6(raw: Option<&str>, file: &Path, defaults: &Server) -> Result<Ipv6, ConfigError> {
    match raw {
        None => Ok(defaults.ipv6),
        Some("enabled") => Ok(Ipv6::Enabled),
        Some("disabled") => Ok(Ipv6::Disabled),
        Some("preferred") => Ok(Ipv6::Preferred),
        Some(other) => Err(ConfigError::invalid(
            file,
            "ipv6",
            format!("is \"{other}\", and it takes \"enabled\", \"disabled\" or \"preferred\""),
        )),
    }
}

pub(super) fn max_concurrent_resolutions(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "max_concurrent_resolutions",
        raw,
        defaults.max_concurrent_resolutions,
        Server::MAX_RESOLUTIONS,
        "",
    )
}

pub(super) fn recursion_parallel(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<RecursionParallel, ConfigError> {
    match raw {
        None => Ok(defaults.recursion_parallel),
        Some(n) => Ok(
            match check::in_range(file, "recursion_parallel", n, Server::PARALLEL, "")? {
                1 => RecursionParallel::One,
                2 => RecursionParallel::Two,
                // The range leaves 3 alone.
                _ => RecursionParallel::Three,
            },
        ),
    }
}

pub(super) fn rate_queries_per_minute(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "rate_queries_per_minute",
        raw,
        defaults.rate_queries_per_minute,
        Server::RATE_QUERIES,
        "",
    )
}

pub(super) fn rate_udp_queries_per_minute(
    raw: Option<u32>,
    file: &Path,
) -> Result<Option<u32>, ConfigError> {
    match raw {
        None => Ok(None),
        Some(rate) => Ok(Some(check::in_range(
            file,
            "rate_udp_queries_per_minute",
            rate,
            Server::RATE_QUERIES,
            "",
        )?)),
    }
}

pub(super) fn rate_stranger_answers_per_minute(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "rate_stranger_answers_per_minute",
        raw,
        defaults.rate_stranger_answers_per_minute,
        Server::RATE_QUERIES,
        "",
    )
}

pub(super) fn rate_stranger_answers_per_second(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "rate_stranger_answers_per_second",
        raw,
        defaults.rate_stranger_answers_per_second,
        Server::RATE_STRANGER_SECOND,
        "",
    )
}

pub(super) fn rate_resolutions_per_minute(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "rate_resolutions_per_minute",
        raw,
        defaults.rate_resolutions_per_minute,
        Server::RATE_RESOLUTIONS,
        "",
    )
}

pub(super) fn rate_resolutions_in_flight(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u16, ConfigError> {
    match raw {
        None => Ok(defaults.rate_resolutions_in_flight),
        Some(count) => {
            let count = check::in_range(
                file,
                "rate_resolutions_in_flight",
                count,
                Server::RATE_IN_FLIGHT,
                "",
            )?;
            Ok(u16::try_from(count).unwrap_or(u16::MAX))
        }
    }
}

pub(super) fn rate_connections(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u16, ConfigError> {
    match raw {
        None => Ok(defaults.rate_connections),
        Some(count) => {
            let count = check::in_range(
                file,
                "rate_connections",
                count,
                Server::RATE_CONNECTIONS,
                "",
            )?;
            Ok(u16::try_from(count).unwrap_or(u16::MAX))
        }
    }
}

/// The raw number is checked before it narrows, so 256 is refused rather than read as 0.
pub(super) fn rate_window_minutes(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u8, ConfigError> {
    match raw {
        None => Ok(defaults.rate_window_minutes),
        Some(minutes) => {
            let minutes = check::in_range(
                file,
                "rate_window_minutes",
                minutes,
                Server::RATE_WINDOW,
                " minutes",
            )?;
            Ok(u8::try_from(minutes).unwrap_or(u8::MAX))
        }
    }
}

pub(super) fn rate_prefix(
    raw: Option<&str>,
    file: &Path,
    defaults: &Server,
) -> Result<RatePrefix, ConfigError> {
    match raw {
        None => Ok(defaults.rate_prefix),
        Some(text) => RatePrefix::read(file, text),
    }
}

pub(super) fn edns_answer_payload(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u16, ConfigError> {
    payload(
        file,
        "edns_answer_payload",
        raw,
        defaults.edns_answer_payload,
    )
}

pub(super) fn edns_upstream_payload(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u16, ConfigError> {
    payload(
        file,
        "edns_upstream_payload",
        raw,
        defaults.edns_upstream_payload,
    )
}

fn payload(file: &Path, setting: &str, raw: Option<u32>, default: u16) -> Result<u16, ConfigError> {
    match raw {
        None => Ok(default),
        Some(bytes) => {
            let bytes = check::in_range(file, setting, bytes, Server::EDNS_PAYLOAD, " bytes")?;
            Ok(u16::try_from(bytes).unwrap_or(u16::MAX))
        }
    }
}

pub(super) fn retention_days(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "retention_days",
        raw,
        defaults.retention_days,
        Server::RETENTION,
        " days",
    )
}

pub(super) fn keep_one_row_in(
    raw: Option<u32>,
    file: &Path,
    defaults: &Server,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "keep_one_row_in",
        raw,
        defaults.keep_one_row_in,
        Server::KEEP_ONE_ROW_IN,
        "",
    )
}

#[cfg(test)]
mod tests;
