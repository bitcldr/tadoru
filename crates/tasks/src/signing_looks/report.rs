//! What the task publishes of its last look at each zone.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use signer::{KeyFileId, Missing};
use tadoru_core::{
    MOST_UNCONFIRMED, RolloverWait, ServerDoubt, ServerOrigin, SigningLooks, SigningTask,
    UnconfirmedServer, ZoneLook,
};
use zone::ZoneId;

use super::steps::Stepped;

/// Why a rollover does not go on: what its last step gave, `of_step`, and else that it is long, as the
/// look says.
pub(super) fn with_step(
    of_look: Option<RolloverWait>,
    of_step: Option<RolloverWait>,
) -> Option<RolloverWait> {
    of_step.or(of_look.filter(|why| *why == RolloverWait::Long))
}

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

    /// Say what the last step of the rollover of `zone` gave, with the key file that it began with. A step
    /// that worked leaves another key file, and the next look comes soon.
    pub(super) fn stepped(&mut self, zone: &ZoneId, file: KeyFileId, stepped: Stepped) {
        let mut report = SigningLooks::clone(&self.report.load());
        let look = report.zones.get_mut(zone.as_str());
        let Some(look) = look.filter(|look| look.key_file == *file.octets()) else {
            return;
        };
        look.rollover = match stepped {
            Stepped::Done => None,
            Stepped::Refused(why) => with_step(look.rollover, why),
        };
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

    /// Say that the task ends by a stop, and whether a write had not ended at its bound.
    pub(super) fn stop(mut self, writing: bool) {
        self.ended = Some(SigningTask::Stopped);
        let mut report = SigningLooks::clone(&self.report.load());
        report.writing = writing;
        self.report.store(Arc::new(report));
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut last = SigningLooks::clone(&self.report.load());
        last.task = self.ended.unwrap_or(SigningTask::Failed);
        self.report.store(Arc::new(last));
    }
}

/// The server that `missing` names, of the zone or of the parent, `None` where it is of a list or a look.
pub(super) fn server_of(missing: &Missing) -> Option<SocketAddr> {
    match *missing {
        Missing::Silent(server)
        | Missing::Unjudged(server)
        | Missing::Changing(server)
        | Missing::Behind(server)
        | Missing::OtherSigner(server)
        | Missing::OtherKeys(server)
        | Missing::ParentSilent(server)
        | Missing::ParentUnjudged(server)
        | Missing::ParentTooMany(server)
        | Missing::ParentNamesLeaving(server)
        | Missing::ParentNamesNeither(server)
        | Missing::ParentUnreadDigest(server) => Some(server),
        Missing::Servers | Missing::NotEnded | Missing::ParentServers | Missing::ParentNotEnded => {
            None
        }
    }
}

fn doubt_of(missing: &Missing) -> Option<ServerDoubt> {
    match missing {
        Missing::Silent(_) | Missing::Unjudged(_) => Some(ServerDoubt::Silent),
        Missing::Changing(_) => Some(ServerDoubt::Changing),
        Missing::Behind(_) => Some(ServerDoubt::Behind),
        Missing::OtherSigner(_) => Some(ServerDoubt::OtherSigner),
        Missing::OtherKeys(_) => Some(ServerDoubt::OtherKeys),
        _ => None,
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
        let (Some(server), Some(doubt)) = (server_of(one), doubt_of(one)) else {
            continue;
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
