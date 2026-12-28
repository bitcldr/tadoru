//! What the task publishes of its last look at each zone.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use signer::{Missing, Notice};
use tadoru_core::{
    MOST_MISSING, MOST_UNCONFIRMED, ParentEdit, ParentEdits, RolloverWait, ServerDoubt,
    ServerOrigin, SigningLooks, SigningTask, StepDoubt, StepMissing, StepServer, UnconfirmedServer,
    ZoneLook, ZoneServer,
};
use zone::ZoneId;

use super::steps::{Stepped, Tried};

/// Why a rollover does not go on: what its last step gave, `of_step`, and else that it is long, as the
/// look says.
pub(super) fn with_step(
    of_look: Option<RolloverWait>,
    of_step: Option<RolloverWait>,
) -> Option<RolloverWait> {
    of_step.or(of_look.filter(|why| *why == RolloverWait::Long))
}

/// Say in `look` what the last tries of its step gave, `of_step`.
pub(super) fn say_step(look: &mut ZoneLook, of_step: Option<RolloverWait>) {
    look.rollover = with_step(look.rollover, of_step);
    if let Some(step) = &mut look.step {
        step.failing = of_step == Some(RolloverWait::Failing);
    }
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

    /// Say what the last step of the rollover of `zone` gave, which was `of`. A step that worked leaves
    /// another key file, and the next look comes soon. One that failed says nothing of the step with a goal
    /// that came meanwhile.
    pub(super) fn stepped(&mut self, zone: &ZoneId, of: &Tried, stepped: Stepped) {
        let mut report = SigningLooks::clone(&self.report.load());
        let look = report.zones.get_mut(zone.as_str());
        let Some(look) = look.filter(|look| look.key_file == *of.file.octets()) else {
            return;
        };
        match stepped {
            Stepped::Done => (look.rollover, look.step) = (None, None),
            Stepped::Refused(why) => {
                if look.step.as_ref().map(|step| &step.seen) == of.step.as_ref() {
                    say_step(look, why);
                }
            }
        }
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

fn step_doubt(missing: &Missing) -> StepDoubt {
    match missing {
        Missing::Servers => StepDoubt::Servers,
        Missing::NotEnded => StepDoubt::NotEnded,
        Missing::Silent(_) => StepDoubt::Silent,
        Missing::Unjudged(_) => StepDoubt::Unjudged,
        Missing::Behind(_) => StepDoubt::Behind,
        Missing::OtherKeys(_) => StepDoubt::OtherKeys,
        Missing::OtherSigner(_) => StepDoubt::OtherSigner,
        Missing::Changing(_) => StepDoubt::Changing,
        Missing::ParentServers => StepDoubt::ParentServers,
        Missing::ParentNotEnded => StepDoubt::ParentNotEnded,
        Missing::ParentSilent(_) => StepDoubt::ParentSilent,
        Missing::ParentUnjudged(_) => StepDoubt::ParentUnjudged,
        Missing::ParentTooMany(_) => StepDoubt::ParentTooMany,
        Missing::ParentNamesLeaving(_) => StepDoubt::ParentNamesLeaving,
        Missing::ParentNamesNeither(_) => StepDoubt::ParentNamesNeither,
        Missing::ParentUnreadDigest(_) => StepDoubt::ParentUnreadDigest,
    }
}

/// Whether a server with this doubt is one of the parent.
fn is_of_parent(doubt: StepDoubt) -> bool {
    match doubt {
        StepDoubt::ParentServers
        | StepDoubt::ParentNotEnded
        | StepDoubt::ParentSilent
        | StepDoubt::ParentUnjudged
        | StepDoubt::ParentNamesNeither
        | StepDoubt::ParentUnreadDigest
        | StepDoubt::ParentTooMany
        | StepDoubt::ParentNamesLeaving => true,
        StepDoubt::Servers
        | StepDoubt::NotEnded
        | StepDoubt::Silent
        | StepDoubt::Unjudged
        | StepDoubt::Changing
        | StepDoubt::Behind
        | StepDoubt::OtherSigner
        | StepDoubt::OtherKeys => false,
    }
}

/// What `missing`, of all waits of a step, says of each server once, with what says the most about it. What
/// is of no server comes first, then the servers of the zone and those of the parent, the worst first. The
/// list is bounded, and the second value is how many more there are.
pub(super) fn step_missing(
    missing: &[Missing],
    of_zone: impl Fn(SocketAddr) -> ZoneServer,
    from_settings: &BTreeSet<SocketAddr>,
) -> (Vec<StepMissing>, usize) {
    let mut lists = BTreeSet::new();
    let mut of_server: BTreeMap<StepServer, StepDoubt> = BTreeMap::new();
    for one in missing {
        let doubt = step_doubt(one);
        let server = match server_of(one) {
            None => {
                lists.insert(doubt);
                continue;
            }
            Some(server) if is_of_parent(doubt) => StepServer::OfParent {
                server,
                from_settings: from_settings.contains(&server),
            },
            Some(server) => StepServer::OfZone(of_zone(server)),
        };
        let worst = of_server.entry(server).or_insert(doubt);
        *worst = (*worst).max(doubt);
    }
    let mut servers: Vec<(StepServer, StepDoubt)> = of_server.into_iter().collect();
    // The servers of a large parent can be more than the bound, so they come last.
    let is_parent = |server: &StepServer| matches!(server, StepServer::OfParent { .. });
    servers.sort_by_key(|&(server, doubt)| (is_parent(&server), std::cmp::Reverse(doubt), server));
    let lists = lists.into_iter().map(|doubt| (None, doubt));
    let servers = servers.into_iter();
    let mut all: Vec<StepMissing> = lists
        .chain(servers.map(|(server, doubt)| (Some(server), doubt)))
        .map(|(server, doubt)| StepMissing { doubt, server })
        .collect();
    let more = all.len().saturating_sub(MOST_MISSING);
    all.truncate(MOST_MISSING);
    (all, more)
}

/// The edits of `notice`, in its order. `parent_judged` is [`signer::ParentSeen::is_judged`].
pub(super) fn edits_of(notice: Notice, parent_judged: bool) -> ParentEdits {
    let Notice {
        add,
        withdraw,
        first,
        look_at_types,
        unseen,
    } = notice;
    let withdraw = withdraw.into_iter().map(ParentEdit::Withdraw);
    ParentEdits {
        parent_seen: !unseen,
        parent_judged,
        edits: add
            .map(ParentEdit::Add)
            .into_iter()
            .chain(withdraw)
            .collect(),
        only_after: first,
        look_at_types,
    }
}
