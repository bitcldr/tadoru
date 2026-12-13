//! The replay book: the MACs of the signed transfers and updates that passed, each for the whole
//! window of its request.
//!
//! A signed request passes the check of the time again where somebody replays it inside its
//! window. A replay of a transfer can give a zone to any address, and a replay of an update can
//! undo a later change. So each AXFR, IXFR and UPDATE that passes every check goes in the book,
//! and a copy of it gets BADTIME for as long as its first copy could still pass. NOTIFY and every
//! query meet the window of the time alone. There is no rule of the latest Time Signed of a key:
//! UDP reorders true requests, and for the requests that the book covers it refuses every replay
//! that such a rule refuses.
//!
//! The key of an entry is the full MAC that this server computed, not the MAC of the record. The
//! input of the MAC puts the Original ID in the header and each name in canonical form, so a copy
//! with a shorter MAC, another ID, the key name in another case or the key name as a pointer meets
//! the same entry.
//!
//! The book holds at most [`Replays::MAX`] entries, and the entries of one key at most
//! [`Replays::SHARE_MAX`]. No entry goes out before its window ends, so a full book refuses new
//! entries rather than let a replay in. A restart empties the book.
//!
//! The end of a window is read against the mark: the latest time that the book has seen, which
//! never goes back. An entry leaves once its window ended before the mark, and a request whose
//! window ended before the mark is refused, so the time that takes an entry out is the time that
//! keeps its copies out. Two callers that read the clock a second apart, or a clock that steps
//! back, cannot let a copy in after its entry left. The cost: after the clock jumps forward and
//! is set right, every transfer and update whose window ends before the mark is refused, until the
//! clock passes the mark or the server restarts. Such a refusal is [`NotBooked::Behind`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use dns_proto::tsig::TsigError;
use dns_proto::{Name, Opcode, Rcode, RecordType};

use super::key::{TsigKey, TsigKeys};
use super::mac::TsigMac;
use crate::Transport;

/// The MACs of the signed AXFR, IXFR and UPDATE requests that passed, each until its Time Signed
/// plus its Fudge passes.
///
/// One lock guards the whole book, so the look for a MAC, the two bounds and the insert are one
/// step: of two copies of one request that arrive at once, one enters and the other finds it.
/// Only transfers and updates take the lock. Most hold it for one look in a map. The first one
/// after the mark moves on also takes out the entries that ended, a pass over the whole map. The
/// mark only moves on, so that pass comes at most once for each second that it moves.
pub struct Replays {
    book: Mutex<Book>,
}

/// Why a signed request does not go in the book, and is not served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotBooked {
    /// The book holds its MAC: a copy of a request that passed inside the same window. The answer
    /// is BADTIME, signed, as for a request out of its time.
    Replayed,
    /// Its window ended before the mark, the latest time that the book has seen, so the book may
    /// have taken out the entry of its first copy. The answer is BADTIME, signed, as for a
    /// replay. A clock that jumped forward and was set right gives these until it passes the mark
    /// again, so the caller logs each one apart from a replay.
    Behind,
    /// The book, or the share of its key, is full. The answer is SERVFAIL, signed, until entries
    /// leave at the end of their windows.
    Full,
}

impl NotBooked {
    /// The RCODE of the answer: NOTAUTH for BADTIME, SERVFAIL for a full book.
    pub fn rcode(self) -> Rcode {
        match self {
            Self::Replayed | Self::Behind => Rcode::NOTAUTH,
            Self::Full => Rcode::SERVFAIL,
        }
    }

    /// The Error of the TSIG record of the answer: BADTIME, or NOERROR for a full book, whose
    /// answer is a SERVFAIL that the key signs.
    pub fn error(self) -> TsigError {
        match self {
            Self::Replayed | Self::Behind => TsigError::BADTIME,
            Self::Full => TsigError::NOERROR,
        }
    }

    /// The outcome that `dns_tsig_requests_total` counts. A refusal behind the mark counts as
    /// `replayed`, as its answer is the answer to a replay.
    pub fn word(self) -> &'static str {
        match self {
            Self::Replayed | Self::Behind => "replayed",
            Self::Full => "book_full",
        }
    }
}

/// Whether the policy of a key takes the MAC Size of a request (RFC 8945 section 5.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Truncation {
    /// The MAC is at least as long as the policy of the key asks.
    Taken,
    /// The MAC is shorter than the policy of the key. The answer is BADTRUNC.
    Refused,
}

/// The longest full MAC of this build, SHA-512.
const MAC_MAX: usize = 64;

/// The full MAC of an entry, the key of the map.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Seen {
    octets: [u8; MAC_MAX],
    len: u8,
}

impl Seen {
    fn of(mac: &TsigMac) -> Self {
        let full = mac.full();
        let mut octets = [0; MAC_MAX];
        let len = full.len().min(MAC_MAX);
        if let (Some(to), Some(from)) = (octets.get_mut(..len), full.get(..len)) {
            to.copy_from_slice(from);
        }
        Self {
            octets,
            // At most 64, so the conversion never fails.
            len: u8::try_from(len).unwrap_or(u8::MAX),
        }
    }
}

struct Entry {
    /// Time Signed plus Fudge: the last second at which the time check passes the request.
    ends: u64,
    /// The name of its key, shared with [`Book::shares`].
    key: Arc<[u8]>,
}

struct Book {
    entries: HashMap<Seen, Entry>,
    /// The entries of each key, by the wire octets of its name in lower case. A name with no
    /// entry has no row.
    shares: HashMap<Arc<[u8]>, usize>,
    /// No entry ends before this, `u64::MAX` where the book is empty. A sweep runs only where the
    /// mark is past it.
    soonest: u64,
    /// The latest `now` of any caller. It never goes back.
    mark: u64,
    max: usize,
    share_max: usize,
}

impl Replays {
    /// The most entries of the book, for every key together.
    pub const MAX: usize = 65_536;

    /// The most entries of one key, so that one key cannot fill the book for the others.
    pub const SHARE_MAX: usize = 8_192;

    /// An empty book.
    pub fn new() -> Self {
        Self::bounded(Self::MAX, Self::SHARE_MAX)
    }

    fn bounded(max: usize, share_max: usize) -> Self {
        Self {
            book: Mutex::new(Book {
                entries: HashMap::new(),
                shares: HashMap::new(),
                soonest: u64::MAX,
                mark: 0,
                max,
                share_max,
            }),
        }
    }

    /// A book with smaller bounds, for a test against a model of a few entries.
    #[cfg(test)]
    pub(super) fn bounded_for_tests(max: usize, share_max: usize) -> Self {
        Self::bounded(max, share_max)
    }

    /// Whether a signed request of this kind meets the book: an UPDATE, an AXFR, and an IXFR on any
    /// transport but UDP. A NOTIFY, every other query and every other opcode meet the window of the
    /// time alone.
    ///
    /// An IXFR over UDP gets the SOA alone, as a query does, and a client asks again over TCP. A
    /// client that sends the same octets there must still pass.
    pub fn covers(opcode: Opcode, question_type: Option<RecordType>, transport: Transport) -> bool {
        if opcode == Opcode::UPDATE {
            return true;
        }
        if opcode != Opcode::QUERY {
            return false;
        }
        match question_type {
            Some(RecordType::AXFR) => true,
            Some(RecordType::IXFR) => transport != Transport::Udp,
            Some(_) | None => false,
        }
    }

    /// Enter the full MAC of a request that `key` signed, which passed the MAC and the time
    /// checks at `now`, seconds since 1970. It stays until the mark passes Time Signed plus Fudge.
    ///
    /// One step under the lock: the mark moves on to `now` where `now` is later, and the entries
    /// whose window ended before the mark leave. Then a request whose window ended before the mark
    /// is [`NotBooked::Behind`], a MAC that the book holds is [`NotBooked::Replayed`], a full book
    /// or share is [`NotBooked::Full`]. A request whose MAC the policy of its key refuses passes
    /// those three and enters nothing, and the caller answers BADTRUNC. Else the MAC goes in. A
    /// replay meets its entry before the bounds, so it gets BADTIME in a full book too.
    ///
    /// The policy is read inside the one step, so no entry goes in and then out. A BADTRUNC takes
    /// no room, and the retry with the full MAC passes once.
    pub(crate) fn enter(
        &self,
        key: &TsigKey,
        mac: &TsigMac,
        time_signed: u64,
        fudge: u16,
        now: u64,
        truncation: Truncation,
    ) -> Result<(), NotBooked> {
        let ends = time_signed.saturating_add(u64::from(fudge));
        let seen = Seen::of(mac);
        let name = fold(key.name());
        let mut book = self.lock();
        book.mark = book.mark.max(now);
        book.sweep();
        if ends < book.mark {
            return Err(NotBooked::Behind);
        }
        if book.entries.contains_key(&seen) {
            return Err(NotBooked::Replayed);
        }
        let share = book.shares.get_key_value(name.as_ref());
        let held = share.map_or(0, |(_, held)| *held);
        if book.entries.len() >= book.max || held >= book.share_max {
            return Err(NotBooked::Full);
        }
        if truncation == Truncation::Refused {
            return Ok(());
        }
        let key = share.map_or_else(|| Arc::from(name), |(key, _)| Arc::clone(key));
        *book.shares.entry(Arc::clone(&key)).or_insert(0) += 1;
        book.entries.insert(seen, Entry { ends, key });
        book.soonest = book.soonest.min(ends);
        Ok(())
    }

    /// Take out the entries of every key whose name `keys` does not hold, in any case. A key made
    /// again under such a name starts with an empty share.
    ///
    /// The writer of the key set calls this after each write. A request judged under the old set
    /// can still enter under a removed name after the call; such an entry leaves at the end of its
    /// window, and holding more never lets a replay in.
    pub fn retain(&self, keys: &TsigKeys) {
        let kept: HashSet<Box<[u8]>> = keys.iter().map(|key| fold(key.name())).collect();
        let mut book = self.lock();
        let gone: HashSet<Arc<[u8]>> = book
            .shares
            .keys()
            .filter(|name| !kept.contains(name.as_ref()))
            .cloned()
            .collect();
        if gone.is_empty() {
            return;
        }
        for name in &gone {
            book.shares.remove(name);
        }
        book.entries.retain(|_, entry| !gone.contains(&entry.key));
    }

    /// The entries held. An entry whose window ended still counts until the next entry sweeps it.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The lock never fails for good: no code under it panics, and a book that refused every
    /// transfer after a panic elsewhere would stop them all.
    fn lock(&self) -> std::sync::MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Book {
    /// Take out each entry whose window ended before the mark, and give its share back.
    ///
    /// After a sweep no entry ends before the mark, and no entry that ends before it goes in, so
    /// the next sweep waits for the mark to move on: at most one pass over the book for each
    /// second that the mark moves.
    fn sweep(&mut self) {
        let mark = self.mark;
        if mark <= self.soonest {
            return;
        }
        let shares = &mut self.shares;
        let mut soonest = u64::MAX;
        self.entries.retain(|_, entry| {
            if entry.ends < mark {
                if let Some(held) = shares.get_mut(&entry.key) {
                    *held = held.saturating_sub(1);
                    if *held == 0 {
                        shares.remove(&entry.key);
                    }
                }
                false
            } else {
                soonest = soonest.min(entry.ends);
                true
            }
        });
        self.soonest = soonest;
    }
}

impl Default for Replays {
    fn default() -> Self {
        Self::new()
    }
}

/// The counts alone, never a MAC: an entry is the valid MAC of a request.
impl std::fmt::Debug for Replays {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let book = self.lock();
        formatter
            .debug_struct("Replays")
            .field("entries", &book.entries.len())
            .field("keys", &book.shares.len())
            .finish_non_exhaustive()
    }
}

/// The wire octets of `name` in lower case, as the key set keeps its names.
fn fold(name: &Name<'_>) -> Box<[u8]> {
    let mut octets = Box::<[u8]>::from(name.wire());
    octets.make_ascii_lowercase();
    octets
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod testing;

/// The twin of the fixture, which fails a release build where its gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
mod testing {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
