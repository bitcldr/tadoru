//! EDNS EXPIRE in the answers of a zone ([RFC 7314](https://datatracker.ietf.org/doc/html/rfc7314)
//! section 3): how long the zone that answers is good for, which a secondary of this server reads,
//! so a chain of secondaries does not serve a copy longer than its primary allows.
//!
//! An answer carries the option only where the query carried it with no data, and only an answer
//! with AA set that a zone of the operator gives: its data, a denial, a transfer, or the answer of
//! an IXFR. A referral, an answer of a zone that this build serves itself, and every answer with
//! AA clear carry none (section 3.3).

use dns_proto::{Expire, Message};

use crate::stop::Served;

/// Whether `request` asks for EDNS EXPIRE: its OPT record carries the option with no data
/// (section 2). An option of 4 octets, or of a length that the RFC does not define, is no ask.
pub(crate) fn asked(request: &Message<'_>) -> bool {
    request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.expire() == Some(Expire::Asked))
}

/// The seconds that an answer of `zone` gives in its option, or `None` where it gives none, by
/// `served`, what the zone answers at the clock of the query ([`crate::stop::served`]). A zone of
/// this build and a stopped zone give none, a copy past its deadline included. The zone of a copy
/// gives what is left until the deadline of its copy, from the same load of the cell that decided
/// it serves (section 3.2), held to the 32 bits of the option. A secondary whose zone carries no
/// cell gives none, never the field of its SOA. Any other zone of the operator, a primary, gives the
/// EXPIRE field of its SOA (section 3.1).
pub(crate) fn seconds_of(zone: &zone::Zone, served: Served<'_>) -> Option<u32> {
    let Served::Serves { left } = served else {
        return None;
    };
    if zone.origin() != zone::Origin::Operator {
        return None;
    }
    if let Some(left) = left {
        return Some(u32::try_from(left.as_secs()).unwrap_or(u32::MAX));
    }
    if zone.overrides().notifiers().is_some() {
        return None;
    }
    Some(zone.soa().expire)
}

/// The option of `seconds`, where an answer has a value.
pub(crate) fn option(seconds: Option<u32>) -> Option<Expire> {
    seconds.map(Expire::Seconds)
}
