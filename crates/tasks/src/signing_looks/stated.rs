//! Which servers of a zone a person can speak for in the step of a rollover, over all looks of that step.
//!
//! It is in memory alone. After a start of the server nobody can speak for a server before the first look.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use signer::{KeyFile, Missing, Need, WaitKind, ZoneSeen};

use super::report::server_of;

/// The most servers that one step keeps. One that finds no place is one that nobody can speak for.
pub(super) const MOST: usize = 1024;

/// What the looks of one step showed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct OfStep {
    /// The mark of the step.
    seen: String,
    servers: BTreeMap<SocketAddr, Said>,
    /// The log has the line that a person has to choose.
    pub(super) asked_for_goal: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Said {
    /// It said nothing at all in a look that asked it, or this host has no way to ask it.
    was_silent: bool,
    /// It gave an answer of another version or of other keys, and no right answer after it.
    is_wrong: bool,
}

impl OfStep {
    /// This, where it is of the step `seen`, and else nothing yet.
    pub(super) fn at(self, seen: String) -> Self {
        match self.seen == seen {
            true => self,
            false => Self {
                seen,
                ..Self::default()
            },
        }
    }

    /// Take what the servers of `seen` said, as `needs` and the keys of `file` judge it, and give each of them
    /// that a person can speak for.
    pub(super) fn take(
        &mut self,
        file: &KeyFile,
        seen: &ZoneSeen,
        needs: &[Need],
    ) -> Vec<SocketAddr> {
        let mut needs = needs.iter().filter(|need| need.kind() != WaitKind::Ds);
        // Where the step waits for no server of the zone, no word about one changes anything.
        let Some(first) = needs.next() else {
            return Vec::new();
        };
        // The wait for the signatures does not compare the keys, and a server with other keys is wrong in it.
        let keys = (seen.servers).shows_keys(file, first.about().brought, &[]);
        let missing: Vec<Missing> = (first.missing().iter())
            .chain(needs.flat_map(Need::missing))
            .chain(&keys.missing)
            .copied()
            .collect();
        let is_wrong = |one: &&Missing| {
            use Missing::{Behind, OtherKeys, OtherSigner};
            matches!(one, Behind(_) | OtherKeys(_) | OtherSigner(_))
        };
        let wrong: BTreeSet<SocketAddr> = (missing.iter().filter(is_wrong).filter_map(server_of))
            .chain(seen.without_key.iter().copied())
            .collect();
        let open: BTreeSet<SocketAddr> = seen.not_ended.iter().copied().collect();
        let unclear: BTreeSet<SocketAddr> = missing.iter().filter_map(server_of).collect();
        let mut can = Vec::new();
        for (server, answers) in &seen.servers.servers {
            if self.servers.len() >= MOST && !self.servers.contains_key(server) {
                continue;
            }
            let said = self.servers.entry(*server).or_default();
            // A look that ended before its question says nothing about the server.
            said.was_silent |= answers.is_silent() && !open.contains(server);
            if wrong.contains(server) {
                said.is_wrong = true;
            } else if !unclear.contains(server) && !open.contains(server) {
                said.is_wrong = false;
            }
            if said.was_silent && !said.is_wrong {
                can.push(*server);
            }
        }
        can
    }
}
