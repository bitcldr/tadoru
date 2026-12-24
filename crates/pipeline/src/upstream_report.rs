//! What each upstream did in the last hour, for the statistics.

use std::time::SystemTime;

use resolver::UpstreamProtocol;
use resolver::health::{Figures, LAST_HOUR};
use tadoru_core::upstream_report::{AttemptCounts, UpstreamFigures, UpstreamReport, UpstreamState};
use tadoru_core::{Transport, UnixMillis};
use tokio::time::Instant;

use crate::DnsService;
use crate::forward::Forwarder;
use crate::route::RouteWalk;

impl DnsService {
    /// What each upstream of the settings in force did in the last hour: the ordinary list first,
    /// then each `[[forward]]`, in the order of the settings. `now` and `wall` are one moment on the
    /// two clocks.
    ///
    /// The upstream and the protocol of a row are the labels of its metrics. The route is a label
    /// of the rests and of the suspects alone, so the other metrics add up an upstream of two
    /// routes. A stub zone that is asked through the forwarders of another route counts in the rows
    /// of that route. `walk` is there where the server recurses, and no walk of a stub zone counts
    /// in it.
    pub fn upstream_report(&self, now: Instant, wall: SystemTime) -> UpstreamReport {
        let policy = self.inner.policy.load();
        let routes = policy
            .forwarder
            .iter()
            .chain(policy.by_suffix.iter().map(|(_, forwarder)| forwarder));
        UpstreamReport {
            window: LAST_HOUR,
            upstreams: routes
                .flat_map(|forwarder| rows(forwarder, now, wall))
                .collect(),
            walk: policy
                .forwarder
                .as_ref()
                .and_then(|forwarder| match &forwarder.walk {
                    Some(RouteWalk::Root(walk)) => walk.last_hour(now),
                    Some(RouteWalk::Stub(_)) | None => None,
                })
                .map(|hour| counts(hour, now, wall)),
        }
    }
}

/// One row for each upstream of `forwarder`.
fn rows(
    forwarder: &Forwarder,
    now: Instant,
    wall: SystemTime,
) -> impl Iterator<Item = UpstreamFigures> {
    let health = &forwarder.health;
    forwarder
        .upstreams
        .iter()
        .enumerate()
        .filter_map(move |(at, upstream)| {
            let hour = health.last_hour(at, now)?;
            Some(UpstreamFigures {
                route: health.route().to_string(),
                upstream: upstream.addresses().first()?.peer().to_string(),
                protocol: transport(upstream.protocol()),
                state: if health.asked_last(at) {
                    UpstreamState::Resting
                } else if health.suspect(at) {
                    UpstreamState::Suspect
                } else {
                    UpstreamState::InUse
                },
                counts: counts(hour, now, wall),
            })
        })
}

fn counts(hour: Figures, now: Instant, wall: SystemTime) -> AttemptCounts {
    AttemptCounts {
        since: on_the_wall(hour.since, now, wall),
        answered: hour.answered,
        failed: hour.failed,
        dropped: hour.dropped,
        times: hour.times,
    }
}

/// The time on the wall of `then`, which was before `now`. The wall clock can have stepped since, so
/// this is what it says now of a moment that far back.
fn on_the_wall(then: Instant, now: Instant, wall: SystemTime) -> UnixMillis {
    let back = now.saturating_duration_since(then);
    UnixMillis::of(wall.checked_sub(back).unwrap_or(SystemTime::UNIX_EPOCH))
}

/// The protocol of an upstream in the words of a report.
pub(crate) const fn transport(protocol: UpstreamProtocol) -> Transport {
    match protocol {
        UpstreamProtocol::Udp => Transport::Udp,
        UpstreamProtocol::Tcp => Transport::Tcp,
        UpstreamProtocol::Tls => Transport::Tls,
        UpstreamProtocol::Https => Transport::Https,
        UpstreamProtocol::Quic => Transport::Quic,
        UpstreamProtocol::Http3 => Transport::Http3,
    }
}
