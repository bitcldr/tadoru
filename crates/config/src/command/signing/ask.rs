//! What a person was shown before an override of the signing. The server keeps it, and the person
//! gives the id of one way back, so an override acts on nothing that the person did not see.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use state::OverrideWay;
use tadoru_core::{Clock, CommandId};
use zone::sign::SignatureTimes;
use zone_store::zone_clock::Sample;

use super::preview::{Noted, OverrideError};
use super::source_at::Found;

/// The most answers that are kept, three for each preview. The oldest one goes first.
const MOST: usize = 192;
/// How long an answer can be taken back.
const LASTS: Duration = Duration::from_secs(30 * 60);

/// The clocks of a host whose server is stopped, and what the gate says of them. Each call reads them
/// again.
pub type HostClock<'a> = &'a dyn Fn() -> (Sample, Clock);

/// The id of one way of one preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AskId([u8; 16]);

impl AskId {
    fn random() -> Self {
        Self(rand::random())
    }

    /// The id with this text, 32 hexadecimal digits in lower case, or `None`.
    pub fn from_text(text: &str) -> Option<Self> {
        let is_digit = |digit: u8| matches!(digit, b'0'..=b'9' | b'a'..=b'f');
        if text.len() != 32 || !text.bytes().all(is_digit) {
            return None;
        }
        u128::from_str_radix(text, 16)
            .ok()
            .map(|id| Self(id.to_be_bytes()))
    }
}

impl std::fmt::Display for AskId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", u128::from_be_bytes(self.0))
    }
}

/// One way that a person can take, as the preview showed it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Ask {
    pub(super) actor: String,
    /// The apex in lowercased wire form.
    pub(super) apex: Vec<u8>,
    pub(super) way: OverrideWay,
    /// What stood then, which has to stand when the answer comes back.
    pub(super) noted: Noted,
    /// What the records were.
    pub(super) found: Found,
    /// The times of the signatures that the way serves, where it makes no new ones.
    pub(super) times: Option<SignatureTimes>,
    /// The local state and the words that were shown.
    pub(super) shown: String,
    pub(super) said: String,
}

/// Each answer that a person can still take. A restart loses them, because it can change what stands.
#[derive(Default)]
pub(in crate::command) struct Asks(
    Mutex<VecDeque<(AskId, Instant, Ask)>>,
    Arc<Mutex<Vec<Running>>>,
);

/// An override that runs: its command, its actor and its apex in lowercased wire form.
type Running = (CommandId, String, Vec<u8>);

/// The place of an override that runs. It goes with this value, also after a panic.
pub(super) struct Runs {
    all: Arc<Mutex<Vec<Running>>>,
    command: CommandId,
}

impl Drop for Runs {
    fn drop(&mut self) {
        let mut running = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        running.retain(|(command, ..)| *command != self.command);
    }
}

impl Asks {
    /// Keep the override of `command`, `actor` and `apex` as one that runs.
    ///
    /// # Errors
    ///
    /// [`OverrideError::NotSettled`] while it runs already, and [`OverrideError::OtherCommand`] while
    /// one of another person or another name runs with this command.
    pub(super) fn begins(
        &self,
        (command, actor, apex): (&CommandId, &str, &[u8]),
    ) -> Result<Runs, OverrideError> {
        let mut running = self.1.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, by, at)) = running.iter().find(|(own, ..)| own == command) {
            return Err(match by == actor && at == apex {
                true => OverrideError::NotSettled(format!("the override {command} still runs")),
                false => OverrideError::OtherCommand(command.clone()),
            });
        }
        running.push((command.clone(), actor.to_owned(), apex.to_vec()));
        drop(running);
        Ok(Runs {
            all: Arc::clone(&self.1),
            command: command.clone(),
        })
    }

    /// Keep `ask`, which was shown at `now`.
    pub(super) fn keep(&self, ask: Ask, now: Instant) -> AskId {
        let id = AskId::random();
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|(_, at, _)| is_fresh(*at, now));
        while held.len() >= MOST {
            held.pop_front();
        }
        held.push_back((id, now, ask));
        id
    }

    /// The answer `id`, which nobody can take after this, or `None` where it is unknown or too old.
    pub(super) fn take(&self, id: &AskId, now: Instant) -> Option<Ask> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let place = held.iter().position(|(held, ..)| held == id)?;
        let (_, at, ask) = held.remove(place)?;
        is_fresh(at, now).then_some(ask)
    }
}

fn is_fresh(at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(at) < LASTS
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ask(number: usize) -> Ask {
        Ask {
            actor: String::from("a"),
            apex: number.to_be_bytes().to_vec(),
            way: OverrideWay::Serve,
            noted: Noted::default(),
            found: Found::Nothing,
            times: None,
            shown: String::from("shown"),
            said: String::from("said"),
        }
    }

    /// An answer is taken once, before its time is over, and the oldest one goes when there are too
    /// many. Breaks: a taken one stays; the time is not asked; the newest one goes.
    #[test]
    fn an_answer_is_taken_once_and_in_its_time() {
        let asks = Asks::default();
        let now = Instant::now();
        let id = asks.keep(ask(1), now);
        assert_eq!(asks.take(&AskId::random(), now), None);
        let last = now + LASTS - Duration::from_secs(1);
        assert_eq!(asks.take(&id, last), Some(ask(1)));
        assert_eq!(asks.take(&id, last), None);

        let old = asks.keep(ask(2), now);
        assert_eq!(asks.take(&old, now + LASTS), None);

        let ids: Vec<_> = (0..=MOST)
            .map(|number| asks.keep(ask(number), now))
            .collect();
        assert_eq!(asks.take(&ids[0], now), None);
        assert_eq!(asks.take(&ids[1], now), Some(ask(1)));
        assert_eq!(asks.take(&ids[MOST], now), Some(ask(MOST)));
        asks.keep(ask(3), now + LASTS);
        assert_eq!(asks.0.lock().unwrap().len(), 1);
    }

    /// The text of an id reads back, and no other text does. Break: an upper case digit reads.
    #[test]
    fn an_id_reads_from_its_own_text_alone() {
        let id = AskId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xaf]);
        let text = id.to_string();
        assert_eq!(text, "000102030405060708090a0b0c0d0eaf");
        assert_eq!(AskId::from_text(&text), Some(id));
        for other in ["", &text[1..], &format!("{text}0"), &text.to_uppercase()] {
            assert_eq!(AskId::from_text(other), None, "{other}");
        }
        assert_eq!(AskId::from_text(&format!("+{}", &text[1..])), None);
    }
}
