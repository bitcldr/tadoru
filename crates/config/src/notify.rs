//! `notify`: the secondaries that a zone notifies when its serial changes, read and checked
//! (`docs/12-zone-replication/04-notify.md`, ADR-313).
//!
//! The list stands in `[zones]` of `server.toml` for every zone that names none, and in
//! `zone.toml` of a primary, which replaces the list of `[zones]` whole. One reader checks both, so
//! the two files refuse an entry with the same words. This is not the `notify` crate, which
//! watches the files of the config root (`watcher.rs`).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use zone::{NotifyTargets, Origin, Requester, Zone, ZoneId, Zones};

use crate::error::ConfigError;
use crate::node::Node;
use crate::transfer::{Family, Listed};
use crate::zone_defaults::ZoneDefaults;

/// The port of a target that names none: the port of DNS.
const PORT: u16 = 53;

/// The list that `zone` notifies: its own, where its `zone.toml` names one, and else the list of
/// `[zones]`, whole in either case. `notify = []` in `zone.toml` notifies nobody, whatever
/// `[zones]` names (ADR-313).
pub fn targets_of<'z>(zone: &'z zone::Zone, defaults: &'z ZoneDefaults) -> &'z NotifyTargets {
    zone.overrides().notify().unwrap_or(defaults.notify())
}

/// The list of `entries` of `file`, checked. `setting` is the dotted name of the list:
/// `zones.notify` in `server.toml`, and `notify` in `zone.toml`. A refusal of one entry names it by its place, such as
/// `zones.notify[1]`, counted from 0.
///
/// Each entry is an address, with a port after it or without one for 53, in the forms of
/// `primaries` of a stub zone. An IPv4 address in its IPv6 form reads as the IPv4 address. The
/// check refuses an entry that is no target: a scheme, the unspecified address, a multicast
/// address, the broadcast address, port zero, and an entry that the list already holds. A loopback
/// address is a target, because a test or a secondary on the same machine listens there.
pub(crate) fn list_of(
    file: &Path,
    setting: &str,
    entries: &[String],
) -> Result<NotifyTargets, ConfigError> {
    // Before any entry is read, so a long list costs one comparison.
    if entries.len() > NotifyTargets::MAX_TARGETS {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {} entries, and a list notifies {} secondaries at most",
                entries.len(),
                NotifyTargets::MAX_TARGETS
            ),
        ));
    }
    let mut targets: Vec<SocketAddr> = Vec::with_capacity(entries.len());
    for (at, text) in entries.iter().enumerate() {
        let place = format!("{setting}[{at}]");
        let target = target_of(file, &place, text)?;
        if targets.contains(&target) {
            return Err(ConfigError::invalid(
                file,
                &place,
                format!(
                    "{text} is {target}, which the list already names, and a list notifies each \
                     secondary once. Delete one of the two"
                ),
            ));
        }
        targets.push(target);
    }
    // The checks above leave `NotifyTargets::new` nothing to refuse. Its guard stays, so a list
    // past the bound or with an entry twice cannot be built anywhere else either.
    NotifyTargets::new(targets).ok_or_else(|| {
        ConfigError::invalid(
            file,
            setting,
            format!(
                "is not a list of secondaries: a list holds {} different addresses at most",
                NotifyTargets::MAX_TARGETS
            ),
        )
    })
}

/// The text of a file after a `Set` of `setting`, where [`crate::edit_text`] wrote `changed` from
/// `text`. For a notify list, `zones.notify` of `server.toml` and `notify` of `zone.toml`, the text
/// stays as it was where both texts check to the same list: `GET /api/server` answers
/// `192.0.2.53:53` for an entry written `192.0.2.53`, and a `PATCH` of that answer changes nothing
/// (review R-NT8-002). Any other setting, and a text that the check refuses, gets `changed`.
pub(crate) fn kept(file: &Path, path: &Path, setting: &str, text: &str, changed: String) -> String {
    let named = |name: &str, keys: &[&str]| {
        path.file_name().and_then(std::ffi::OsStr::to_str) == Some(name)
            && toml_edit::Key::parse(setting).is_ok_and(|parsed| {
                parsed
                    .iter()
                    .map(toml_edit::Key::get)
                    .eq(keys.iter().copied())
            })
    };
    if changed == text {
        return changed;
    }
    // The list of each text after the check, `None` where it does not check. A zone that names no
    // list of its own and one that names `[]` hold two lists.
    let list = |text: &str| -> Option<Option<NotifyTargets>> {
        if named(crate::server::FILE, &["zones", "notify"]) {
            let raw = toml::from_str::<crate::raw::Server>(text).ok()?;
            // The routes of the forwarders are left to the check of the set: no route changes a
            // notify list (`11-console-parity/08-outbound-proxy.md`, task 15).
            let server =
                crate::Server::validate_deferred(raw, file, crate::cross_file::Judged::New).ok()?;
            return Some(Some(server.zone_defaults().notify().clone()));
        }
        if named(crate::zones::META, &["notify"]) {
            let raw = toml::from_str::<crate::raw::Zone>(text).ok()?;
            let meta = crate::zones::validate_meta(&raw, file).ok()?;
            let overrides = crate::zones::overrides_of(&raw, &meta, file).ok()?;
            return Some(overrides.notify().cloned());
        }
        None
    };
    match (list(text), list(&changed)) {
        (Some(old), Some(new)) if old == new => text.to_string(),
        _ => changed,
    }
}

/// One entry of a list, checked, as a canonical address with its port
/// ([`NotifyTargets::canonical`]).
fn target_of(file: &Path, place: &str, text: &str) -> Result<SocketAddr, ConfigError> {
    // A NOTIFY goes over plain DNS on UDP (RFC 1996 section 3.4), so a scheme names no target.
    // A URL can carry a credential, so it is shown by its scheme and host alone (decision 478).
    if text.contains("://") {
        return Err(ConfigError::invalid(
            file,
            place,
            format!(
                "{} is a URL, and a NOTIFY goes to a secondary over plain DNS. Write the address \
                 of the secondary, such as 192.0.2.53",
                crate::url::shown(text)
            ),
        ));
    }
    let target = NotifyTargets::canonical(written(text).ok_or_else(|| {
        ConfigError::invalid(
            file,
            place,
            format!(
                "{text:?} is not an address. Write the IP address of a secondary, with a port \
                 after it or left out to use {PORT}. A name is not accepted, because no record \
                 chooses where a NOTIFY goes"
            ),
        )
    })?);
    let ip = target.ip();
    // `::192.0.2.53` is the old compatible form of an IPv4 address (RFC 4291 section 2.5.5.1).
    // Read as IPv6, it is another family than the secondary, and it slips past the checks below
    // and the check of a duplicate. So it is judged as the IPv4 address that it holds, and then
    // refused with that address to write. `::` and `::1` mean themselves.
    let compatible = match ip {
        IpAddr::V6(six) if dns_proto::ip_net::embeds_ipv4_address(ip) => six.to_ipv4(),
        _ => None,
    };
    let judged = compatible.map_or(ip, IpAddr::V4);
    let problem = if judged.is_unspecified() {
        Some("is every address rather than one, and no secondary listens there")
    } else if judged.is_multicast() {
        Some("is a multicast address, and a NOTIFY goes to one secondary")
    } else if judged == IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
        Some("is the broadcast address, and a NOTIFY goes to one secondary")
    } else {
        None
    };
    if let Some(problem) = problem {
        return Err(ConfigError::invalid(
            file,
            place,
            format!("{text} {problem}. Write the address of the secondary"),
        ));
    }
    if let Some(four) = compatible {
        return Err(ConfigError::invalid(
            file,
            place,
            format!(
                "{text} writes the IPv4 address {four} in the old compatible IPv6 form, which no \
                 secondary listens on. Write {four}"
            ),
        ));
    }
    // A link-local address is one address on each link, so it names a secondary only with the
    // number of its link.
    if let SocketAddr::V6(six) = target
        && six.ip().is_unicast_link_local()
        && six.scope_id() == 0
    {
        return Err(ConfigError::invalid(
            file,
            place,
            format!(
                "{text} is a link-local address with no link, and it names a secondary only on \
                 one link. Write the number of the link after a %, such as [fe80::53%2]:53"
            ),
        ));
    }
    if target.port() == 0 {
        return Err(ConfigError::invalid(
            file,
            place,
            format!(
                "{text} asks for port zero, which no secondary listens on. Write the port of the \
                 secondary, or leave the port out to use {PORT}"
            ),
        ));
    }
    Ok(target)
}

/// The address and port that `text` writes: an address alone, which takes port 53, or an address
/// with a port. A link-local address with the number of its link and no port, `fe80::53%2`, takes
/// port 53 too. `None` where it is not an address.
fn written(text: &str) -> Option<SocketAddr> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, PORT));
    }
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Some(address);
    }
    match text.contains('%') && !text.starts_with('[') {
        true => format!("[{text}]:{PORT}").parse().ok(),
        false => None,
    }
}

/// The most targets that one warning names, before it counts the rest.
pub const TARGETS_IN_A_WARNING: usize = 8;

/// Something about the NOTIFY of a zone that a revision passes and an operator wants to know
/// (`04-notify.md`, "The warnings of a revision"). Nothing here refuses a revision (ADR-313
/// point 7): a secondary can transfer from another address than the one it listens on, and a node
/// can gain an address later.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotifyWarning {
    /// Targets whose address no transfer rule of the zone allows, or that the `query_from` of the
    /// zone leaves out. Such a secondary gets the NOTIFY and cannot transfer the zone from that
    /// address.
    #[error(
        "zone {id} notifies {targets}, and its transfer rules or its query_from refuse {}",
        targets.them()
    )]
    Refused {
        id: ZoneId,
        targets: Listed<SocketAddr>,
    },
    /// The zone holds an ANAME, so no transfer carries it (ADR-068), and it sends no NOTIFY.
    #[error("zone {id} holds an ANAME, which no transfer carries, so it sends no NOTIFY")]
    Aname { id: ZoneId },
    /// Targets of a family that `outbound_addresses` of `node.toml` does not name, where it names
    /// addresses. A round to one of them fails before any send, by the source rule (ADR-313
    /// point 4).
    #[error(
        "zone {id} notifies {targets}, and outbound_addresses names no {family} address, so no \
         NOTIFY goes there"
    )]
    NoSource {
        id: ZoneId,
        family: Family,
        targets: Listed<SocketAddr>,
    },
}

/// The warnings about the NOTIFY of the zones of `zones`, each with the file it is about, relative
/// to the config root: the file of the list, `zones/<id>/zone.toml` or `server.toml`, for a target
/// that the zone refuses, `zones/<id>/records.zone` for an ANAME, and `node.toml` for a family
/// with no source address.
///
/// A zone counts where an operator wrote it, it is turned on, and its list names a target. A zone
/// with an ANAME sends nothing, so it gets that warning alone. The zones below a zone are left to
/// the warning of its transfer rules, which names them (ADR-303). The work is one probe of the
/// rules and of `query_from` for each target: 200 zones of 16 targets at most.
///
/// `node` is the `node.toml` of this node, so two nodes can warn apart. An empty
/// `outbound_addresses` warns nothing, because the system then picks the source address.
pub fn warnings(
    defaults: &ZoneDefaults,
    node: &Node,
    zones: &Zones,
) -> Vec<(PathBuf, NotifyWarning)> {
    let mut out = Vec::new();
    for zone in zones
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator && zone.enabled())
    {
        let targets = targets_of(zone, defaults).targets();
        if targets.is_empty() {
            continue;
        }
        let id = zone.id();
        let directory = Path::new(crate::zones::DIR).join(id.as_str());
        if !zone.anames().is_empty() {
            out.push((
                directory.join(crate::zones::RECORDS),
                NotifyWarning::Aname { id: id.clone() },
            ));
            continue;
        }
        let list = match zone.overrides().notify() {
            Some(_) => directory.join(crate::zones::META),
            None => PathBuf::from(crate::server::FILE),
        };
        let refused: Vec<SocketAddr> = targets
            .iter()
            .filter(|target| !reaches(zone, defaults, target.ip()))
            .copied()
            .collect();
        if !refused.is_empty() {
            out.push((
                list,
                NotifyWarning::Refused {
                    id: id.clone(),
                    targets: Listed::of(refused, TARGETS_IN_A_WARNING),
                },
            ));
        }
        let sources = node.outbound_addresses();
        if sources.is_empty() {
            continue;
        }
        for family in [Family::V4, Family::V6] {
            if sources
                .iter()
                .any(|source| Family::of_address(*source) == family)
            {
                continue;
            }
            let lacking: Vec<SocketAddr> = targets
                .iter()
                .filter(|target| Family::of_address(target.ip()) == family)
                .copied()
                .collect();
            if !lacking.is_empty() {
                out.push((
                    PathBuf::from(crate::node::FILE),
                    NotifyWarning::NoSource {
                        id: id.clone(),
                        family,
                        targets: Listed::of(lacking, TARGETS_IN_A_WARNING),
                    },
                ));
            }
        }
    }
    out
}

/// Whether a client at `address` can transfer `zone` by its own rules and its own `query_from`:
/// those of the zone where it names them, and else those of `[zones]`, as the query path reads
/// them.
fn reaches(zone: &Zone, defaults: &ZoneDefaults, address: IpAddr) -> bool {
    let rules = zone.overrides().transfer().unwrap_or(defaults.transfer());
    let query_from = zone
        .overrides()
        .query_from()
        .unwrap_or(defaults.query_from());
    rules.allows(&Requester::new(address)) && query_from.iter().any(|net| net.contains(address))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
