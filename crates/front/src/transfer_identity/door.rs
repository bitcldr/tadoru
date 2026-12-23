//! The door of the API over the one handle of the client identity of the process: the plain types
//! of `api` from the state and the answers of the store. No value that it gives holds the key.

use std::sync::Arc;
use std::time::Instant;

use api::transfer_identity::{
    IdentityAsk, IdentityDoor, TransferIdentityFacts, TransferIdentityLook, TransferIdentityMade,
    TransferIdentityRefusal, TransferIdentityReplaced,
};

use super::{Identity, IdentityState, MakeError, Replaced, Seen, TransferIdentity};

/// The door of the client identity, over a clone of the one handle of the process, and the
/// snapshot in force for the name of the node in a new certificate.
pub struct TransferIdentityDoor {
    identity: TransferIdentity,
    live: Option<Arc<settings::Live>>,
}

impl TransferIdentityDoor {
    /// The door over `identity`, which names the node by the snapshot of `live` where there is
    /// one.
    pub fn new(identity: TransferIdentity, live: Option<Arc<settings::Live>>) -> Self {
        Self { identity, live }
    }

    /// The name of the node in the snapshot in force, as the make of a revision reads it.
    fn node_name(&self) -> Option<String> {
        let live = self.live.as_ref()?;
        live.snapshot().node.name().map(str::to_owned)
    }
}

/// Why a read names no identity while a change of the store is not settled.
const NOT_SETTLED: &str = "a change of the client identity of transfers is not settled yet";

impl IdentityDoor for TransferIdentityDoor {
    /// The look of one read. Where the store is open and its state does not stand for the disk,
    /// it is `Unasked`, so a read of the API opens the door and settles the store, and the health
    /// names nothing.
    fn known(&self) -> TransferIdentityLook {
        let seen = self.identity.seen();
        match seen.store_opened && !seen.settled {
            true => TransferIdentityLook::Unasked,
            false => look_of(seen),
        }
    }

    /// The look after an open of the store, and after a settle where the open store is not
    /// settled, from one read alone: so it never pairs the identity of before a change with the
    /// word of a later read that says the store settled. Where the store is still not settled, it
    /// refuses `Busy`, whatever stopped the settle, such as a failed call at the flock: a read of
    /// an open store whose change is not settled asks again, and names no pin.
    fn opened(&self, deadline: Instant) -> Result<TransferIdentityLook, TransferIdentityRefusal> {
        self.identity.open_checked(deadline).map_err(refusal_of)?;
        let seen = self.identity.seen();
        if seen.settled || !seen.store_opened {
            return Ok(look_of(seen));
        }
        let settled = self.identity.settle(deadline);
        let seen = self.identity.seen();
        match (seen.settled, settled) {
            (true, _) => Ok(look_of(seen)),
            (false, Err(MakeError::Busy(words))) => Err(TransferIdentityRefusal::Busy(words)),
            (false, _) => Err(TransferIdentityRefusal::Busy(String::from(NOT_SETTLED))),
        }
    }

    fn make(
        &self,
        ask: IdentityAsk,
        deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal> {
        // A store that does not open is `unopened` for every ask, a replace too, rather than the
        // words of a make that could not write.
        self.identity.open_checked(deadline).map_err(refusal_of)?;
        let name = self.node_name();
        let name = name.as_deref();
        let made = match ask {
            IdentityAsk::Make => self.identity.make_until(name, false, deadline),
            IdentityAsk::Replace => self.identity.make_until(name, true, deadline),
            IdentityAsk::ReplaceSeen(seen) => self.identity.replace_seen(name, seen, deadline),
        }
        .map_err(refusal_of)?;
        Ok(TransferIdentityMade {
            facts: facts_of(&made.identity),
            replaced: match made.replaced {
                Replaced::Nothing => TransferIdentityReplaced::Nothing,
                Replaced::Readable(_) => TransferIdentityReplaced::Readable,
                Replaced::Unreadable => TransferIdentityReplaced::Unreadable,
            },
        })
    }
}

/// The look of one read. An identity that does not read with no store open is a store that did not
/// open.
fn look_of(seen: Seen) -> TransferIdentityLook {
    match seen.state {
        IdentityState::Absent => TransferIdentityLook::Absent,
        IdentityState::Ready(identity) => TransferIdentityLook::Ready(facts_of(&identity)),
        IdentityState::Unreadable(reason) if seen.store_opened => {
            TransferIdentityLook::Unreadable(reason)
        }
        IdentityState::Unreadable(reason) | IdentityState::Unopened(reason) => {
            TransferIdentityLook::Unopened(reason)
        }
        IdentityState::Unasked => TransferIdentityLook::Unasked,
    }
}

/// The public facts of `identity`. Its key is never read.
fn facts_of(identity: &Identity) -> TransferIdentityFacts {
    TransferIdentityFacts {
        fingerprints: identity.fingerprints,
        certificate: identity.certificate.clone(),
        not_before: identity.not_before,
        not_after: identity.not_after,
    }
}

pub(super) fn refusal_of(error: MakeError) -> TransferIdentityRefusal {
    match error {
        MakeError::Exists => TransferIdentityRefusal::Exists,
        MakeError::Unreadable(reason) => TransferIdentityRefusal::Unreadable(reason),
        MakeError::Moved(in_force) => TransferIdentityRefusal::Moved(in_force),
        MakeError::Busy(reason) => TransferIdentityRefusal::Busy(reason),
        MakeError::Unopened(reason) => TransferIdentityRefusal::Unopened(reason),
        MakeError::Unwritten(reason) => TransferIdentityRefusal::Unwritten(reason),
        MakeError::Uncertain(reason) => TransferIdentityRefusal::Uncertain(reason),
    }
}
