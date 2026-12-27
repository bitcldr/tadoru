//! The zones in doubt: a command of the zone can have changed it, and the server does not know yet
//! whether it did.
//!
//! SERVFAIL tells the sender of an update that nothing took effect (RFC 2136 section 3.4.2.1). A
//! client that asks again can send the very update whose result is not known, so while a zone is in
//! doubt the query path does not say that by itself. It sends no answer in its place.
//!
//! A doubt has one owner for each reason, and the zone is in doubt while one of them is left. The
//! query path reads it once, as it picks an answer of its own, and the choice goes with the answer
//! ([`UpdateResult::Unknown`]). So a doubt that ends between the pick and the write changes nothing.

use std::sync::{Arc, Mutex};

use dns_proto::Rcode;
use zone::ZoneId;

use super::{Queues, UpdateAnswer, UpdateResult, held_queues};

/// Why a zone is in doubt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoubtOwner {
    /// The command with this id: from the moment when its client can hear no SERVFAIL of the query
    /// path any more, until its result is known.
    Command(String),
    /// The server itself: a command of the zone that the start found with no known result, or a
    /// write of the server.
    Start,
}

/// One owner of the doubt of a zone, which leaves as this drops. So an error, a refusal and a panic
/// of a command each end its share, and a command that can have changed the zone keeps this until
/// its result is known.
#[derive(Debug)]
#[must_use = "the doubt ends as this drops"]
pub struct Doubt {
    queues: Arc<Mutex<Queues>>,
    zone: ZoneId,
    owner: DoubtOwner,
}

impl Doubt {
    pub(super) fn begin(queues: &Arc<Mutex<Queues>>, zone: ZoneId, owner: DoubtOwner) -> Self {
        held_queues(queues)
            .doubts
            .entry(zone.clone())
            .or_default()
            .push(owner.clone());
        Self {
            queues: Arc::clone(queues),
            zone,
            owner,
        }
    }
}

impl Drop for Doubt {
    fn drop(&mut self) {
        let mut held = held_queues(&self.queues);
        if let Some(owners) = held.doubts.get_mut(&self.zone) {
            if let Some(at) = owners.iter().position(|owner| *owner == self.owner) {
                owners.swap_remove(at);
            }
            if owners.is_empty() {
                held.doubts.remove(&self.zone);
            }
        }
    }
}

impl UpdateAnswer {
    /// No answer, because the result is not known. The code is the one of the row of the query log,
    /// which needs one. No client gets it.
    pub const fn not_known() -> Self {
        Self {
            rcode: Rcode::SERVFAIL,
            result: UpdateResult::Unknown,
            extended: None,
        }
    }
}

/// What the query path says by itself about an update of `zone` that took no effect: `own`, or
/// nothing where the zone is in doubt at this moment. `own` is a failed SERVFAIL or the REFUSED of
/// a frozen zone, never an answer of the applier.
pub(super) fn picked(queues: &Mutex<Queues>, zone: &ZoneId, own: UpdateAnswer) -> UpdateAnswer {
    match holds(queues, zone) {
        true => UpdateAnswer::not_known(),
        false => own,
    }
}

pub(super) fn holds(queues: &Mutex<Queues>, zone: &ZoneId) -> bool {
    held_queues(queues).doubts.contains_key(zone)
}

/// A stop in the middle of [`super::Reply::commit`], after its look at the deadline.
#[cfg(test)]
pub(super) mod gate {
    use std::cell::RefCell;

    type Gate = Box<dyn FnOnce()>;

    thread_local! {
        static GATE: RefCell<Option<Gate>> = const { RefCell::new(None) };
    }

    /// Run `then` in the next commit of this thread.
    pub(in crate::update) fn set(then: impl FnOnce() + 'static) {
        GATE.with(|gate| *gate.borrow_mut() = Some(Box::new(then)));
    }

    pub(in crate::update) fn run() {
        if let Some(then) = GATE.with(|gate| gate.borrow_mut().take()) {
            then();
        }
    }
}
