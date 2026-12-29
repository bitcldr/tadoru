//! The servers of a zone that did not confirm at the last look, as one account can see them.
//!
//! The task that looks keeps them in memory alone. An address that only NOTIFY names comes from a
//! list of the settings, and each list has a right of its own. So the settings in force say who reads
//! that address, and not the record of the look: a list can have changed since then.

use std::net::{IpAddr, SocketAddr};

use serde::Serialize;
use tadoru_core::rights::Section;
use tadoru_core::{
    ParentShowed, ServerDoubt, ServerOrigin, UnconfirmedServer, UnixSeconds, ZoneLook, ZoneServer,
};

use super::{DsWaitCode, ParentRow, ParentSeenCode, ZoneSigning};
use crate::ApiState;
use crate::auth::Caller;
use crate::guard::Needs;
use crate::problem::Problem;

/// The last look at the servers of a zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LastLookRow {
    /// When the look ended, in seconds since 1970.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// Whether the look knew each server of the zone, asked it, and could judge its answer. It is false
    /// also where the clock of this host was not confirmed. Where it is false, a server can be missing
    /// in `unconfirmed`, and a server there can have no fault.
    pub whole: bool,
    /// Each server that did not confirm and that the account can see, the worst first. At most 16.
    /// Empty with `whole` true, `more` false and no `withheld`: each server confirmed at that look,
    /// and the next look decides.
    pub unconfirmed: Vec<UnconfirmedRow>,
    /// More servers did not confirm than the server keeps, so some are in no list and in no count.
    pub more: bool,
    /// How many servers are left out of `unconfirmed`, because a setting that the account cannot view
    /// names or could have named them, or because no setting names them any more. Absent where none is left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub withheld: Option<usize>,
}

/// One server that did not confirm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct UnconfirmedRow {
    /// The address and the port, such as `192.0.2.53:53` or `[2001:db8::53]:53`.
    pub server: String,
    pub reason: ServerDoubtCode,
    pub origin: ServerOriginCode,
}

/// Why a server did not confirm. A later server can add a value, so a client accepts one that it does
/// not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerDoubtCode {
    /// An answer did not come, or it did not validate.
    Silent,
    /// It gave two serials in one look.
    Changing,
    /// It has an older version of the zone.
    Behind,
    /// Other keys signed the zone than those that must sign it.
    OtherSigner,
    /// It has other keys than the zone, or none.
    OtherKeys,
}

/// What names a server. A later server can add a value, so a client accepts one that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerOriginCode {
    /// The parent zone names it.
    Delegation,
    /// The NS records of the zone name it.
    Ns,
    /// A `notify` list names it.
    Notify,
    /// The parent zone or a root hint named it in the last days, and nothing names it now. Only an account that
    /// can view the resolver sees such a server.
    History,
}

impl From<ServerDoubt> for ServerDoubtCode {
    fn from(doubt: ServerDoubt) -> Self {
        match doubt {
            ServerDoubt::Silent => Self::Silent,
            ServerDoubt::Changing => Self::Changing,
            ServerDoubt::Behind => Self::Behind,
            ServerDoubt::OtherSigner => Self::OtherSigner,
            ServerDoubt::OtherKeys => Self::OtherKeys,
        }
    }
}

impl From<ServerOrigin> for ServerOriginCode {
    fn from(origin: ServerOrigin) -> Self {
        match origin {
            ServerOrigin::Delegation => Self::Delegation,
            ServerOrigin::NsSet => Self::Ns,
            ServerOrigin::NotifyTarget => Self::Notify,
            ServerOrigin::History => Self::History,
        }
    }
}

/// Which servers of a look one account can see: the NOTIFY targets of the settings in force that it can view,
/// the root hints of these settings, and whether it can view the resolver, which has them.
pub(super) struct SeenTargets {
    targets: Vec<SocketAddr>,
    hints: Vec<IpAddr>,
    has_settings: bool,
}

impl SeenTargets {
    /// Those of `zone.toml` for each reader of the zone, as `GET /api/zones/{id}` gives them. Those of
    /// `[zones]` for who can view the resolver, as `GET /api/server` gives them.
    pub(super) fn of(
        state: &ApiState,
        caller: &Caller,
        id: &zone::ZoneId,
    ) -> Result<Self, Problem> {
        let view = crate::zones::seen_by(state, caller, id)?;
        let zones = &view.snapshot.zones;
        let zone = zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id);
        let own = zone.and_then(|zone| zone.overrides().notify_written());
        let mut seen = own.map_or_else(Vec::new, |list| list.targets().to_vec());
        let has_settings = caller.covers(Needs::view(Section::Resolver));
        if has_settings {
            seen.extend(view.snapshot.server.zone_defaults().notify().targets());
        }
        let hints = view.snapshot.server.root_hints().unwrap_or_default();
        Ok(Self {
            targets: seen,
            // The settings keep an address as a person wrote it, so an IPv4 one can be inside an IPv6 one.
            hints: hints.iter().map(IpAddr::to_canonical).collect(),
            has_settings,
        })
    }

    /// Whether the account can see `of`. The parent zone and the NS records are public, and an address that
    /// no list of the account names is of no known source. One that is also a root hint of the settings is
    /// theirs, whatever else names it. An address that only the last days name can be of a root hint that is
    /// gone, and nothing says so.
    pub(super) fn shows(&self, of: &ZoneServer) -> bool {
        self.shows_address(of.server, of.from_settings)
            && match of.origin {
                ServerOrigin::Delegation | ServerOrigin::NsSet => true,
                ServerOrigin::History => self.has_settings,
                ServerOrigin::NotifyTarget => self.targets.contains(&of.server),
            }
    }

    /// Whether the settings of the resolver let the account see the address `server`. A look at a parent that
    /// failed, or that asked another one, says nothing of the hints, so the ones in force count too.
    pub(super) fn shows_address(&self, server: SocketAddr, from_settings: bool) -> bool {
        self.has_settings || !from_settings && !self.hints.contains(&server.ip().to_canonical())
    }
}

/// What `look` saw at the parent. A name whose parent nobody asks reads as `unknown`, whatever a look
/// of another configuration saw.
fn parent_row(look: &ZoneLook, kind: Option<&str>) -> ParentRow {
    let showed = match kind {
        Some("public") => look.parent.clone(),
        _ => ParentShowed::Unknown,
    };
    let (seen, tags) = match showed {
        ParentShowed::ThisKey(tags) => (ParentSeenCode::ThisKey, tags),
        ParentShowed::Other => (ParentSeenCode::Other, Vec::new()),
        ParentShowed::None => (ParentSeenCode::None, Vec::new()),
        ParentShowed::Unknown => (ParentSeenCode::Unknown, Vec::new()),
    };
    ParentRow {
        at: look.at,
        seen,
        tags,
    }
}

fn row(look: &ZoneLook, seen: &SeenTargets) -> LastLookRow {
    type Servers<'a> = Vec<&'a UnconfirmedServer>;
    let (shown, withheld): (Servers<'_>, Servers<'_>) =
        look.unconfirmed.iter().partition(|one| seen.shows(&one.of));
    LastLookRow {
        at: look.at,
        whole: look.whole,
        unconfirmed: shown
            .into_iter()
            .map(|one| UnconfirmedRow {
                server: one.of.server.to_string(),
                reason: one.doubt.into(),
                origin: one.of.origin.into(),
            })
            .collect(),
        more: look.cut,
        withheld: (!withheld.is_empty()).then_some(withheld.len()),
    }
}

impl ZoneSigning {
    /// This answer with the servers that did not confirm at the last look, as `caller` can see them,
    /// for each record that waits for a server. `key_file` is the identity of the key file of this
    /// answer. A look at an earlier zone with this id, or with another key file, says nothing.
    ///
    /// # Errors
    ///
    /// The refusal of the zone, where the caller cannot view it any more.
    pub(super) fn with_last_look(
        mut self,
        state: &ApiState,
        caller: &Caller,
        id: &zone::ZoneId,
        key_file: Option<[u8; 32]>,
    ) -> Result<Self, Problem> {
        let waits = self.ds.iter_mut().filter_map(|ds| ds.wait.as_mut());
        let mut waits = waits
            .filter(|wait| matches!(wait.reason, DsWaitCode::Servers | DsWaitCode::ServerList))
            .peekable();
        let Some(looks) = state.signing_looks.as_ref().map(|looks| looks.load()) else {
            return Ok(self);
        };
        let look = looks.zones.get(id.as_str());
        let Some(look) =
            look.filter(|look| look.apex == self.name && Some(look.key_file) == key_file)
        else {
            return Ok(self);
        };
        self.parent = Some(parent_row(look, self.parent_kind));
        if waits.peek().is_some() {
            let row = row(look, &SeenTargets::of(state, caller, id)?);
            waits.for_each(|wait| wait.last_look = Some(row.clone()));
        }
        Ok(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(super) mod tests;
