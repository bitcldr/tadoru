//! Which servers of a zone a person can speak for in the step of a rollover, over all looks of that step.
//!
//! It is in memory alone. After a start of the server nobody can speak for a server before the first look.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use signer::{Missing, Need, SeenServers, ZoneAnswers};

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
    /// It said nothing at all in a look.
    was_silent: bool,
    /// Its last answer was one of another version, or of other keys.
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

    /// Take what the servers `asked` said, as `needs` judged it, and give each of them that a person can
    /// speak for.
    pub(super) fn take(
        &mut self,
        asked: &SeenServers<ZoneAnswers>,
        needs: &[Need],
    ) -> Vec<SocketAddr> {
        let needs = needs
            .iter()
            .filter(|need| need.kind() != signer::WaitKind::Ds);
        let mut needs = needs.peekable();
        // Where the step waits for no server of the zone, no word about one changes anything.
        if needs.peek().is_none() {
            return Vec::new();
        }
        let wrong: Vec<SocketAddr> = needs
            .flat_map(Need::missing)
            .filter_map(|missing| match *missing {
                Missing::Behind(server)
                | Missing::OtherKeys(server)
                | Missing::OtherSigner(server) => Some(server),
                _ => None,
            })
            .collect();
        let mut can = Vec::new();
        for (server, answers) in &asked.servers {
            if self.servers.len() >= MOST && !self.servers.contains_key(server) {
                continue;
            }
            let said = self.servers.entry(*server).or_default();
            match answers.is_silent() {
                true => said.was_silent = true,
                false => said.is_wrong = false,
            }
            said.is_wrong |= wrong.contains(server);
            if said.was_silent && !said.is_wrong {
                can.push(*server);
            }
        }
        can
    }
}
