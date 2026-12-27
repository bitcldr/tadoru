//! What the task publishes of its last look at each zone.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use signer::Missing;
use tadoru_core::{
    MOST_UNCONFIRMED, ServerDoubt, ServerOrigin, SigningLooks, SigningTask, UnconfirmedServer,
    ZoneLook,
};
use zone::ZoneId;

/// What the task publishes. Its drop publishes the end, an unwind and an abort included.
pub(super) struct Watch {
    report: Arc<ArcSwap<SigningLooks>>,
    /// How the task ended, where it ended by its own way.
    ended: Option<SigningTask>,
}

impl Watch {
    pub(super) fn new(report: Arc<ArcSwap<SigningLooks>>) -> Self {
        report.store(Arc::default());
        Self {
            report,
            ended: None,
        }
    }

    pub(super) fn publish(&mut self, zone: ZoneId, look: ZoneLook) {
        let mut report = SigningLooks::clone(&self.report.load());
        report.task = SigningTask::Running;
        report.zones.insert(zone.as_str().to_string(), look);
        self.report.store(Arc::new(report));
    }

    /// Drop each zone that is not in `signed`, and say that the task runs.
    pub(super) fn keep(&mut self, signed: &HashSet<&ZoneId>) {
        let signed: BTreeSet<&str> = signed.iter().map(|zone| zone.as_str()).collect();
        let mut report = SigningLooks::clone(&self.report.load());
        report.task = SigningTask::Running;
        report
            .zones
            .retain(|zone, _| signed.contains(zone.as_str()));
        self.report.store(Arc::new(report));
    }

    /// Say that the task ends by a stop.
    pub(super) fn stop(mut self) {
        self.ended = Some(SigningTask::Stopped);
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut last = SigningLooks::clone(&self.report.load());
        last.task = self.ended.unwrap_or(SigningTask::Failed);
        self.report.store(Arc::new(last));
    }
}

/// Each server of `missing` once, with what says the most about it, the worst first and bounded. The
/// second value says whether the bound left a server out.
pub(super) fn unconfirmed(
    missing: &[Missing],
    origin: impl Fn(SocketAddr) -> ServerOrigin,
) -> (Vec<UnconfirmedServer>, bool) {
    let mut of_server: BTreeMap<SocketAddr, ServerDoubt> = BTreeMap::new();
    for one in missing {
        let (server, doubt) = match *one {
            Missing::Silent(server) => (server, ServerDoubt::Silent),
            Missing::Changing(server) => (server, ServerDoubt::Changing),
            Missing::Behind(server) => (server, ServerDoubt::Behind),
            Missing::OtherSigner(server) => (server, ServerDoubt::OtherSigner),
            Missing::OtherKeys(server) => (server, ServerDoubt::OtherKeys),
            // The list and the parent have no server of the zone.
            Missing::Servers
            | Missing::ParentServers
            | Missing::ParentSilent(_)
            | Missing::ParentNamesLeaving(_)
            | Missing::ParentNamesNeither(_)
            | Missing::ParentUnreadDigest(_) => continue,
        };
        let worst = of_server.entry(server).or_insert(doubt);
        *worst = (*worst).max(doubt);
    }
    let mut servers: Vec<UnconfirmedServer> = of_server
        .into_iter()
        .map(|(server, doubt)| UnconfirmedServer {
            server,
            doubt,
            origin: origin(server),
        })
        .collect();
    servers.sort_by_key(|one| (std::cmp::Reverse(one.doubt), one.server));
    let cut = servers.len() > MOST_UNCONFIRMED;
    servers.truncate(MOST_UNCONFIRMED);
    (servers, cut)
}
