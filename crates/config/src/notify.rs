//! `notify`: the secondaries that a zone notifies when its serial changes, read and checked
//! (`docs/12-zone-replication/04-notify.md`, ADR-313).
//!
//! The list stands in `[zones]` of `server.toml` for every zone that names none, and in
//! `zone.toml` of a primary, which replaces the list of `[zones]` whole. One reader checks both, so
//! the two files refuse an entry with the same words. This is not the `notify` crate, which
//! watches the files of the config root (`watcher.rs`).

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use zone::NotifyTargets;

use crate::error::ConfigError;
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
            let server = crate::Server::validate(raw, file).ok()?;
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
    if let Some((scheme, _)) = text.split_once("://") {
        return Err(ConfigError::invalid(
            file,
            place,
            format!(
                "{text} is a {scheme} address, and a NOTIFY goes to a secondary over plain DNS. \
                 Write the address of the secondary, such as 192.0.2.53"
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
