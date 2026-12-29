//! The end of the hold of a name by what its parent shows, with no person.
//!
//! Only a hold of the key file of this node ends so: where every server of the parent shows the same
//! DS set, and each record of it is of a key that a parent can name in the key file that signed last,
//! the zone takes the steps of the override `serve`. So the version that serves is judged as for a
//! person, and the audit has a row that says that the server did it, and what the parent showed. Each
//! other hold waits for a person.

use std::time::Instant;

use dns_proto::Name;
use signer::{DsSet, KeyFile, KeyFileId, ParentEvidence};
use state::{HoldWord, OverrideWay, ServedKey};
use tadoru_core::rights::Authority;
use tadoru_core::{Acting, CommandId};
use zone::ZoneId;
use zone_store::zone_clock::{Ask, WaitLook};

use super::ask::AskId;
use super::ds_gone::LookRoute;
use super::evidence::evidence_admits;
use super::guard::Named;
use super::preview::{OverrideError, Stands};
use super::release::{NewRelease, Teller};
use super::renew::End;
use super::rollover::is_fresh;
use crate::command::Locked;
use crate::command::handles::SigningHandle;

/// The actor of an end of a hold that no person asked for.
const ACTOR: &str = "server";
/// What the audit row says in the place of the risk that a person read.
const WORDS: &str = "No person asked. Every server of the parent shows the same DS records, and \
                     each of them is of a key of the key file that this node signed with last.";

/// Why an end that rests on a look is not made any more.
const OTHER_FILE: &str = "another key file is in place than the one that was judged";

/// The look at the parent on which an end of a hold with no person rests. Each turn of the end judges
/// it again.
#[derive(Debug, Clone, Copy)]
pub(super) struct Rests<'a> {
    seen: &'a ParentEvidence,
    /// The clock of the waits, before the first question to the parent, so the age of the look is
    /// never less than the true one.
    at: WaitLook,
}

impl SigningHandle<'_> {
    /// End the hold of the zone at `apex` where `seen`, what the look at its parent that began at
    /// `at` showed, admits that, and serve it signed. `Ok(false)` where it admits no end: nothing is
    /// written then.
    ///
    /// # Errors
    ///
    /// [`OverrideError`], as for [`SigningHandle::release_hold`]. The hold then stands, or its end is
    /// not proven yet.
    pub fn release_by_evidence(
        &self,
        apex: &Name<'_>,
        seen: &ParentEvidence,
        at: WaitLook,
    ) -> Result<bool, OverrideError> {
        let ParentEvidence::Names(set) = seen else {
            return Ok(false);
        };
        let rests = Rests { seen, at };
        let kept = self.with_stands(apex, |stands, locked| {
            keep_the_way(locked, &stands, rests, set)
        });
        let ask = match kept {
            Ok(Some(ask)) => ask,
            Ok(None) | Err(OverrideError::NothingToEnd { .. }) => return Ok(false),
            Err(error) => return Err(error),
        };
        let command = format!("evidence-{:032x}", rand::random::<u128>());
        let Some(command) = CommandId::new(&command) else {
            return Ok(false);
        };
        let released = self.manager.release_hold(&NewRelease {
            command: &command,
            actor: ACTOR,
            by: &Acting::server(),
            authority: &Authority::Server,
            apex,
            ask: &ask,
            teller: Teller::Server,
            rests: Some(rests),
        });
        released.map(|_| true)
    }
}

/// Keep the way `serve` of `stands` for the server, where `rests` admits an end of the hold and the way
/// is open.
fn keep_the_way(
    locked: &Locked<'_>,
    stands: &Stands,
    rests: Rests<'_>,
    set: &DsSet,
) -> Option<AskId> {
    let (hold, keys) = (stands.noted.hold.as_ref()?, stands.key.as_ref()?);
    let (_, named) = stands.named.as_ref()?;
    let served = served_key(stands.noted.served);
    if !locked.rests_admit(rests, &stands.apex, hold.word, (keys, served), named) {
        return None;
    }
    // A way that is closed stays with the person, whose preview says why.
    stands.judge(OverrideWay::Serve).ok()?;
    // What the parent showed is first, so no cut of a long text takes it.
    let mut lines = parent_lines(&stands.apex, set);
    lines.extend(stands.lines_with("The DS records of this key file:"));
    let ask = stands.ask(ACTOR, OverrideWay::Serve, WORDS, &lines);
    Some(locked.override_asks().keep(ask, Instant::now()))
}

/// Each DS record that the parent showed, in full. The owner stands once, so the largest set that an
/// end admits stays inside the length of an audit text also with the longest name.
pub(super) fn parent_lines(apex: &Name<'_>, set: &DsSet) -> Vec<String> {
    let mut lines = vec![format!("The parent shows these DS records of {apex}:")];
    lines.extend(set.records().iter().map(|ds| format!("IN DS {ds}")));
    lines
}

/// The key file with which the name was last served.
pub(super) fn served_key(served: Option<ServedKey>) -> Option<KeyFileId> {
    match served {
        Some(ServedKey::Is(octets)) => Some(KeyFileId::from_octets(octets)),
        _ => None,
    }
}

impl Locked<'_> {
    /// Whether the look of `rests` is young and shows what admits an end of the hold at `apex` with
    /// the word `word`, of the key file `keys` for the zone `named`. A look says nothing where the
    /// served configuration has a `[[forward]]` or a stub over the parent, or the clock holds.
    pub(super) fn rests_admit(
        &self,
        rests: Rests<'_>,
        apex: &Name<'_>,
        word: HoldWord,
        keys: (&KeyFile, Option<KeyFileId>),
        named: &Named,
    ) -> bool {
        let served = self.live.as_ref().map(|live| live.snapshot());
        let is_asked = served.is_some_and(|served| LookRoute::of(&served, apex) == LookRoute::Ask);
        is_asked && self.lets_end(rests) && evidence_admits(word, keys, named, rests.seen)
    }

    fn lets_end(&self, rests: Rests<'_>) -> bool {
        let Some(clock) = self.signing_clock.get() else {
            return false;
        };
        let now = clock.with_signing_time(Ask::default(), |moment| moment.wait);
        now.is_ok_and(|now| now.end().is_ok() && is_fresh(now.since(&rests.at)))
    }

    /// Whether the look of `rests` is under one hour old. It takes no lock, so the transaction of the
    /// write that ends the hold can ask it.
    pub(super) fn is_young(&self, rests: Rests<'_>) -> bool {
        let clock = self.signing_clock.get();
        is_fresh(clock.and_then(|clock| clock.age_of(&rests.at)))
    }

    /// Ask right before the write that ends the hold of the zone `id` whether the key file in place is
    /// still `judged`.
    pub(super) fn still_rests(&self, id: &ZoneId, judged: KeyFileId) -> Result<(), End> {
        let files = self.key_files.as_ref().and_then(|open| open().ok());
        let current = files.and_then(|files| files.current(id).ok().flatten());
        match current == Some(judged) {
            true => Ok(()),
            false => Err(End::Waits(String::from(OTHER_FILE))),
        }
    }
}
