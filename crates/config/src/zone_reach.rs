//! The zones of the operator that take the default of `query_from`, which holds the private and
//! local ranges alone. A server that answered the internet from its zones before that default
//! stops doing so at the upgrade. The binary logs an info line where more zones take the default,
//! and a warning for each network of the recursion lists that the default leaves out. The answers
//! of a check and of a save list the same two kinds ([`reach_warnings`]).
//!
//! The log and the answers count the zones before a revision in two ways. The binary counts by the
//! settings that ran, which hold the list of `[zones]` in force but not whether the file wrote it,
//! so it counts a written list equal to the default as the default. An answer counts by the
//! revision before, whose `[zones]` says whether it writes the list, so a written list counts no
//! zone. So a revision that takes out a `[zones]` that wrote the default list, and puts no more
//! zones on the default than before, gives `zone_reach_default` in its answer, and no info line in
//! the log.

use std::path::PathBuf;

use crate::revision_warnings::{RevisionWarning, WarningCode};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The words of the info line, and of the entry `zone_reach_default` of an answer.
pub const DEFAULT_WORDS: &str = "these zones answer only the private and local ranges, because \
                                 query_from is not set. To answer other networks, set query_from \
                                 in [zones] of server.toml, or in the zone.toml of a zone";

/// How many zones of the operator in `zones` take the default of `query_from`: on, and with no
/// list of their own in `zone.toml`. Zero where `[zones]` of `server.toml` writes the setting,
/// because no zone then takes the default.
pub fn taking_default(server: &crate::Server, zones: &zone::Zones) -> usize {
    if server.zone_defaults().query_from_written() {
        return 0;
    }
    without_a_list(zones)
}

/// The zones of the operator that are on and name no `query_from` of their own.
pub fn without_a_list(zones: &zone::Zones) -> usize {
    zones
        .iter()
        .filter(|zone| {
            zone.origin() == zone::Origin::Operator
                && zone.enabled()
                && zone.overrides().query_from().is_none()
        })
        .count()
}

/// The allow entries of `allow_recursion` that the default of `query_from` does not hold whole, and
/// those of `encrypted_allow_recursion` where a listener of the node reads that list, each with the
/// name of its setting, in the order of the file. A node with no encrypted listener never answers
/// by the encrypted list, so a warning about it would point at nothing.
pub fn uncovered(node: &crate::Node) -> Vec<(&'static str, dns_proto::IpNet)> {
    let defaults = crate::zone_defaults::ZoneDefaults::default();
    let covered = |net: &dns_proto::IpNet| {
        defaults
            .query_from()
            .iter()
            .any(|wide| wide.prefix() <= net.prefix() && wide.contains(net.address()))
    };
    let mut lists = vec![("allow_recursion", node.recursion())];
    if node.encrypted_listener() {
        lists.push(("encrypted_allow_recursion", node.encrypted_recursion()));
    }
    let mut found = Vec::new();
    for (setting, list) in lists {
        for entry in list.entries() {
            if entry.sign == tadoru_core::Sign::Allow && !covered(&entry.net) {
                found.push((setting, entry.net));
            }
        }
    }
    found
}

/// The info line, where `now` zones take the default and `before` took it: at a start (`before`
/// is `None`), and at a revision where more zones take it than before. A revision that keeps the
/// count says nothing, so a change of another file adds no line.
pub fn default_line(before: Option<usize>, now: usize) -> Option<&'static str> {
    match (before, now) {
        (_, 0) => None,
        (Some(before), now) if now <= before => None,
        _ => Some(DEFAULT_WORDS),
    }
}

/// The words of the warning for `net` of the list `setting`, which the default of `query_from`
/// leaves out.
pub fn uncovered_words(setting: &str, net: &dns_proto::IpNet) -> String {
    format!(
        "{setting} names {net}, which the default of query_from leaves out, so these zones \
         refuse those clients. Write the networks that may ask the zones in query_from of \
         [zones] in server.toml"
    )
}

/// The entries of an answer for `snapshot` after `before`, the revision in force before it where
/// there is one: `zone_reach_default` once, about `server.toml`, where [`default_line`] gives the
/// info line, and `zone_reach_uncovered` for each network of [`uncovered`], about `node.toml`,
/// where any zone takes the default. The count before is [`taking_default`] of `before`.
pub fn reach_warnings(
    before: Option<&crate::Snapshot>,
    snapshot: &crate::Snapshot,
) -> Vec<RevisionWarning> {
    let now = taking_default(&snapshot.server, &snapshot.zones);
    if now == 0 {
        return Vec::new();
    }
    let counted = before.map(|before| taking_default(&before.server, &before.zones));
    let mut out = Vec::new();
    if let Some(words) = default_line(counted, now) {
        out.push(RevisionWarning {
            file: PathBuf::from(crate::server::FILE),
            code: WarningCode::ZoneReachDefault,
            detail: words.to_owned(),
        });
    }
    for (setting, net) in uncovered(&snapshot.node) {
        out.push(RevisionWarning {
            file: PathBuf::from(crate::node::FILE),
            code: WarningCode::ZoneReachUncovered,
            detail: uncovered_words(setting, &net),
        });
    }
    out
}
