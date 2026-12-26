//! The route of a question past a zone of this server: past a cut of the zone, or to the zone above
//! for a DS question at the apex of a signed zone.

use super::{Route, past_a_cut};
use crate::policy::Policy;
use crate::stop::Clock;
use crate::{Deciding, Origin};
use dns_proto::{Class, Name, Question, RecordType};

impl Policy {
    /// Where the query path goes for a question that `zone` holds, for a client that gets recursion:
    /// past a cut of the zone, to the zone above for a DS question ([`Policy::ds_above`]), and
    /// otherwise to `zone` itself.
    pub(super) fn past_zone<'p>(
        &'p self,
        zone: &'p zone::Zone,
        name: &Name<'_>,
        qtype: RecordType,
        clock: &Clock,
    ) -> Route<'p> {
        match past_a_cut(zone, name, qtype, clock) {
            true => self.elsewhere(name),
            false => self
                .ds_above(zone, name, qtype, clock)
                .unwrap_or(Route::Zone(zone)),
        }
    }

    /// The route to the zone above `zone`, for a DS question at the apex of `zone`, a signed zone of
    /// an operator: DS is data of the zone above (RFC 4035 section 5). `None` for every other
    /// question, and where a zone of this server answers for the parent name. The zone answers the
    /// question itself then.
    ///
    /// The parent name is routed as [`Policy::chain_route`] routes it, for a type with no rule of
    /// its own and past a cut, so a forward or a stub at the apex itself is not read. A route with
    /// nobody to ask is a route too: it fails, because the zone cannot say what its parent holds.
    /// The rule of [`Policy::route`] for a DS question with DO for `home.arpa` comes first: it
    /// goes to the ordinary route before any zone is read.
    pub(crate) fn ds_above(
        &self,
        zone: &zone::Zone,
        name: &Name<'_>,
        qtype: RecordType,
        clock: &Clock,
    ) -> Option<Route<'_>> {
        if qtype != RecordType::DS
            || zone.signed().is_none()
            || zone.apex() != name
            || zone.origin() != zone::Origin::Operator
        {
            return None;
        }
        let parent = Question {
            name: name.parent()?.into_owned(),
            qtype: RecordType::NS,
            qclass: Class::IN,
        };
        let route = match self.route(&parent, true, clock) {
            Route::Zone(above) if past_a_cut(above, &parent.name, parent.qtype, clock) => {
                self.elsewhere(&parent.name)
            }
            route => route,
        };
        match route {
            Route::Zone(_) => None,
            route => Some(route),
        }
    }

    /// Whether a DS question for `name` goes to the zone above a signed zone here
    /// ([`Policy::ds_above`]).
    pub(super) fn asks_above(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        dnssec_ok: bool,
        clock: &Clock,
    ) -> bool {
        let question = Question {
            name: name.clone(),
            qtype,
            qclass: Class::IN,
        };
        matches!(self.route(&question, dnssec_ok, clock), Route::Zone(zone)
            if self.ds_above(zone, name, qtype, clock).is_some())
    }

    /// [`Policy::ds_above`] for the target of an alias that `origin` asked for. `None` too where the
    /// `query_from` of `zone` refuses the client: it never gets the route of the zone above.
    pub(crate) fn ds_above_for(
        &self,
        zone: &zone::Zone,
        name: &Name<'_>,
        qtype: RecordType,
        deciding: &Deciding<'_>,
    ) -> Option<Route<'_>> {
        // The type first, so an alias of any other question reads no list here.
        if qtype != RecordType::DS {
            return None;
        }
        if let Origin::Client { address, .. } = deciding.origin
            && !self.may_ask(zone, name, qtype, address)
        {
            return None;
        }
        self.ds_above(zone, name, qtype, deciding.clock)
    }
}
