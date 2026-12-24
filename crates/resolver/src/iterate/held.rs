//! The replies that a walk holds to its whole questions of the types that a chase asks.
//!
//! A walk asks one address one whole question once. The question of the client, the target of an
//! alias, and the chain questions of two chases can be the same one: the SOA question for an
//! unsigned zone whose server also holds the signed parent, or an alias that leads to the key set
//! of its own zone. So the second ask reads the reply that the first one got, and sends nothing.
//!
//! A doubtful held reply never keeps the walk from a server that it did not ask yet
//! ([`HeldReplies::find`]). The walk asks one first, and reads the held reply where none is left
//! or none says anything useful.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use dns_proto::{Name, Question, RecordType};
use tokio::time::Instant;

use super::chases::{reply_of_step, step_records};
use super::{Heard, Iteration, IterationError, ends_the_walk, reply_of};
use crate::chain::{ChainReply, Epoch};
use crate::chase::{MOST_QUESTIONS, Validator};
use crate::delegation::Delegation;
use crate::path::Purpose;
use crate::request::Request;
use crate::step::{Query, Step};
use crate::walk::Walk;

/// The replies that one walk holds, and what the chain question under way read of them.
#[derive(Debug, Default)]
pub(crate) struct HeldReplies {
    /// [`MOST_QUESTIONS`] at most, as many as one chase holds. A reply past that is not held.
    replies: Vec<Reply>,
    /// The bound of the held replies read since the chain question started, where it read one.
    read: Option<(StdInstant, Epoch)>,
    /// When the second reply arrived that a chase judges now, where one does ([`Self::find`]).
    second: Option<StdInstant>,
}

/// One reply to `question` from the zone at `apex`, with the epoch of the chain store before the
/// walk asked for it.
///
/// The apex keeps the walk from a loop: a held referral leads to a deeper zone, which is asked anew.
#[derive(Debug)]
struct Reply {
    apex: Name<'static>,
    question: Question<'static>,
    heard: Heard,
    epoch: Epoch,
    /// Whether the question could carry the subnet of the client to the zone.
    subnet: bool,
    /// The widest SCOPE of all exchanges of the ask that gave this reply, or 0. A server that said
    /// nothing useful before it counts too, so it can be wider than the SCOPE of the reply, and
    /// never narrower. A reply with one other than 0 serves no question without the subnet.
    scope: u8,
}

impl Reply {
    /// When the TTL of the reply runs out, counted from its arrival: that of the NS set of a
    /// referral, and else that of the records that a chase reads ([`ChainReply::new`]). The glue of a
    /// referral and the records behind an alias do not count. They prove nothing, and a reply that
    /// arrived in this walk can serve this walk past its TTL.
    fn expires_at(&self) -> StdInstant {
        let (step, arrived) = (&self.heard.step, self.heard.arrived);
        if let Step::Referred(child) = step {
            return child.servers().expires_at();
        }
        let request = Request::new(self.question.clone());
        if let Some(message) = reply_of_step(&request, step.clone(), &self.apex) {
            let reply = ChainReply::new(message, arrived, None, self.epoch.clone());
            return reply.bound().expires_at();
        }
        let least = step_records(step).iter().map(|record| record.ttl.seconds());
        arrived + Duration::from_secs(least.min().unwrap_or(0).into())
    }
}

impl HeldReplies {
    /// The place of the reply to `question` from the zone at `apex`, with the server that gave it
    /// where the reply is doubtful. `subnet` says whether the question can carry the subnet of the
    /// client. A reply that was asked for the same way comes first.
    ///
    /// A reply is doubtful where it was asked for with another subnet, where it came before the
    /// second reply that a chase judges now, where its TTL ended ([`Reply::expires_at`]), and where
    /// the chain store was flushed since the walk asked for it. A DS set that a chase refused is not
    /// doubtful: the Bogus link in the chain store decides a later chase. Where the keys of the
    /// parent have a TTL of 0, that link is not kept, and the later chase reads the same set and is
    /// Bogus again.
    fn find(
        &self,
        apex: &Name<'_>,
        question: &Question<'_>,
        subnet: bool,
    ) -> Option<(usize, Option<IpAddr>)> {
        let asked = |held: &Reply| held.apex == *apex && held.question == *question;
        let serves = |held: &Reply| held.subnet == subnet || held.scope == 0;
        let (at, held) = (self.replies.iter().enumerate())
            .filter(|(_, held)| asked(held) && serves(held))
            .min_by_key(|(_, held)| held.subnet != subnet)?;
        let doubtful = held.subnet != subnet
            || self
                .second
                .is_some_and(|second| held.heard.arrived < second)
            || held.expires_at() <= StdInstant::now()
            || !held.epoch.holds();
        Some((at, doubtful.then_some(held.heard.from)))
    }

    /// Doubt the replies that `walk` holds from before `second`, the arrival of the second reply
    /// that a chase judges next. `None` ends that.
    pub(super) fn doubt_before(walk: &mut Walk, second: Option<StdInstant>) {
        if let Some(held) = walk.held.as_mut() {
            held.second = second;
        }
    }

    /// The reply at `at` of those that `walk` holds. The time that reply arrived and its epoch bound
    /// what the chain question under way proves. The walk is charged for its aliases again, because
    /// it follows them again.
    fn read(walk: &mut Walk, at: usize) -> Result<Heard, IterationError> {
        let replies = walk.held.get_or_insert_default();
        let held = &replies.replies[at];
        let (heard, arrived, epoch) = (held.heard.clone(), held.heard.arrived, held.epoch.clone());
        replies.read = Some(match replies.read.take() {
            // Two epochs of one store. One that does not hold any more bounds both.
            Some((at, read)) if !read.holds() => (at.min(arrived), read),
            Some((at, _)) => (at.min(arrived), epoch),
            None => (arrived, epoch),
        });
        walk.follow(heard.followed).map_err(IterationError::Spent)?;
        Ok(heard)
    }

    /// Hold `reply`, in place of an earlier one to the same question, asked the same way. A reply of
    /// the local copy of the root is not held: the copy answers again for nothing, and it can be
    /// withdrawn.
    fn hold(&mut self, reply: Reply) {
        if reply.heard.copy.is_some() {
            return;
        }
        let same = |held: &&mut Reply| {
            held.apex == reply.apex
                && held.question == reply.question
                && held.subnet == reply.subnet
        };
        if let Some(held) = self.replies.iter_mut().find(same) {
            *held = reply;
        } else if self.replies.len() < MOST_QUESTIONS {
            self.replies.push(reply);
        }
    }
}

impl Iteration {
    /// [`Iteration::ask_servers`], or the reply that the walk holds to the same whole question to
    /// the same zone. A question to one more server, which has a `passing`, reads no held reply,
    /// and its reply takes the place of the held one. So does the reply of another server than the
    /// one that gave a doubtful held reply. A walk that validates nothing holds nothing.
    pub(super) async fn ask(
        &self,
        walk: &mut Walk,
        zone: &Delegation,
        asking: &Request<'_>,
        query: Query,
        passing: Option<IpAddr>,
        deadline: Instant,
    ) -> Result<Heard, IterationError> {
        let question = &asking.question;
        let chained = matches!(
            question.qtype,
            RecordType::SOA | RecordType::DS | RecordType::DNSKEY
        );
        let validator = (self.validator.as_deref()).filter(|_| chained && query == Query::Whole);
        let Some(validator) = validator else {
            return (self.ask_servers(walk, zone, asking, query, passing, deadline)).await;
        };
        let subnet = asking.client_subnet.is_some()
            && crate::subnet::may_carry(zone.apex(), &self.subnet_exclusions);
        let found = (walk.held.as_ref().filter(|_| passing.is_none()))
            .and_then(|held| held.find(zone.apex(), question, subnet));
        if let Some((at, None)) = found {
            return HeldReplies::read(walk, at);
        }
        let passing = passing.or(found.and_then(|(_, from)| from));
        let epoch = validator.chain.epoch();
        let before = walk.replace_subnet_scope(None);
        let asked = (self.ask_servers(walk, zone, asking, query, passing, deadline)).await;
        // The SCOPE of a reply that nobody reads narrows no answer.
        let scope = walk.replace_subnet_scope(before);
        let heard = match (asked, found) {
            (Ok(heard), _) => heard,
            (Err(error), Some((at, _))) if !ends_the_walk(&error) => {
                return HeldReplies::read(walk, at);
            }
            (Err(error), _) => return Err(error),
        };
        if let Some(scope) = scope {
            walk.note_subnet_scope(scope);
        }
        walk.held.get_or_insert_default().hold(Reply {
            apex: zone.apex().clone(),
            question: question.clone().into_owned(),
            heard: heard.clone(),
            epoch,
            subnet,
            scope: scope.unwrap_or(0),
        });
        Ok(heard)
    }

    /// The reply to one chain question, from a nested walk with DO and CD set, for a chase under
    /// the count of flushes `seen`. The walk judges nothing of it, because the chase checks the
    /// sets it asked for itself. With it comes the local copy of the root that gave records of its
    /// answer, where one did. A referral of the copy gives no tag, and neither does the walk that
    /// asks the chain question.
    ///
    /// Where the nested walk read a reply that this walk holds, the time that reply arrived and its
    /// epoch bound the chain reply, so nothing proved from it lives longer or passes a flush.
    pub(super) async fn chain_reply(
        &self,
        walk: &mut Walk,
        validator: &Validator,
        question: &Question<'static>,
        seen: Option<tadoru_core::Seen>,
        deadline: Instant,
    ) -> Result<Arc<ChainReply>, IterationError> {
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..Request::new(question.clone())
        };
        let epoch = validator.chain.epoch();
        // The chase judges the sets of this reply, and the answer does not hold them. Its
        // exchanges are chain questions of the path, a lookup inside it a lookup.
        let held = walk.arrived();
        let copied = walk.replace_copy(None);
        let asking = walk.replace_purpose(Purpose::Chain);
        if let Some(replies) = walk.held.as_mut() {
            replies.read = None;
        }
        let resolved = self.walk(walk, &request, deadline, None).await;
        walk.replace_purpose(asking);
        walk.restore_arrived(held);
        let copy = walk.replace_copy(copied);
        let read = walk.held.as_mut().and_then(|replies| replies.read.take());
        let message = reply_of(&request, resolved?);
        let (arrived, epoch) = read.unwrap_or_else(|| (StdInstant::now(), epoch));
        let reply = ChainReply::new(message, arrived, seen, epoch);
        Ok(Arc::new(reply.with_copy(copy)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::step::{Step, Useless};
    use dns_proto::Class;

    /// A walk holds [`MOST_QUESTIONS`] replies at most, one for each question to each zone, and the
    /// newest of two. Breaks: no bound. Keep the first of two. Read the reply of another zone.
    #[test]
    fn the_held_replies_are_bounded_and_kept_apart() {
        let chain = crate::chain::Chain::default();
        let mut held = HeldReplies::default();
        let name = |at: usize| Name::from_text(&format!("n{at}.example")).unwrap();
        let question = |at: usize| Question {
            name: name(at),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        };
        let reply = |at: usize, last: u8| Reply {
            apex: name(0),
            question: question(at),
            heard: Heard {
                step: Step::Useless(Useless::NotAuthoritative),
                from: IpAddr::from([192, 0, 2, last]),
                arrived: StdInstant::now(),
                copy: None,
                followed: 0,
            },
            epoch: chain.epoch(),
            subnet: false,
            scope: 0,
        };
        for at in 0..MOST_QUESTIONS + 3 {
            held.hold(reply(at, 1));
        }
        assert_eq!(held.replies.len(), MOST_QUESTIONS);
        held.hold(reply(5, 2));
        assert_eq!(held.replies.len(), MOST_QUESTIONS);
        let (at, _) = held.find(&name(0), &question(5), false).unwrap();
        assert_eq!(held.replies[at].heard.from, IpAddr::from([192, 0, 2, 2]));
        assert!(held.find(&name(1), &question(5), false).is_none());
        let past = question(MOST_QUESTIONS);
        assert!(held.find(&name(0), &past, false).is_none());
    }
}
