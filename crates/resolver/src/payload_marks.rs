//! The servers that lost a large datagram, by address and port, for one minute.
//!
//! A path that drops fragments loses each answer larger than it carries, and an [`Offer`] lowers
//! the size for the rest of one client question only. Without a memory, each later question to
//! such a server pays one whole timeout before it offers 1232. RFC 6891 section 6.2.5 lets a
//! requestor fall back to a smaller size, and this table keeps that fallback for one server across
//! questions, for a short while.
//!
//! A mark comes only from silence: a datagram of plain DNS with an OPT record that offered more
//! than 1232 bytes, whose wait ran its whole timeout with no reply. A wait that the deadline of the
//! question cut short says nothing about the path, so it marks nothing (decision 433). A mark
//! lowers what that server is offered to 1232 for [`MARK_LIFE`]. A mark mostly ends by its minute
//! or by a change of `edns_upstream_payload`. A reply from it over UDP that one packet of 1500 bytes
//! cannot carry proves that the path carried fragments, and forgets the mark at once (decision
//! 436). A reply of 1233 to 1472 bytes fits one packet on most paths, so it proves nothing.
//!
//! The key is the address and the port of the server, not the path to it: a node with several
//! source addresses shares one mark per server. Only the datagram of plain DNS reads or writes the
//! table. A stream is not fragmented, and QUIC sizes its own packets. The table lives as long as
//! the `DnsService` that holds it, so a reload keeps it. See
//! `11-console-parity/06-transport-settings.md`, task 9f.
//!
//! [`Offer`]: crate::Offer

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long a server that lost a large datagram is offered 1232 at most. A mark that is wrong costs
/// that long: a large answer of the server comes back with TC and is read over TCP, and it fails
/// where TCP does not finish inside the deadline.
pub const MARK_LIFE: Duration = Duration::from_secs(60);

/// The most UDP payload that one packet of 1500 bytes carries from an IPv4 server: 1500 less 20 bytes
/// of IPv4 header and 8 of UDP header.
const ONE_PACKET_V4: usize = 1472;

/// The same from an IPv6 server: 1500 less 40 bytes of IPv6 header and 8 of UDP header.
const ONE_PACKET_V6: usize = 1452;

/// How many marks the table holds. On a network where IPv6 goes nowhere, every IPv6 server asked
/// can mark itself, and a table that grew with each one would be memory that the namespace chose.
const MOST_MARKS: usize = 4096;

/// How many of the oldest marks a full table drops at once, where none ended. One scan then makes
/// room for this many marks, so a stream of new marks into a full table scans it once per 256
/// marks, not once per mark, and the lookups that wait on the lock do not wait behind each scan.
const EVICTED_AT_ONCE: usize = MOST_MARKS / 16;

/// How often a lookup drops the marks that ended. A lookup reads one entry, so a sweep on each one
/// would read 4096 entries for every datagram of a full table.
const SWEEP_EVERY: Duration = Duration::from_secs(10);

/// The servers that lost a large datagram, by address and port, each with the end of its mark.
#[derive(Debug, Default)]
pub struct PayloadMarks {
    held: Mutex<Held>,
    /// How many entries the table holds, so the common case of none takes no lock. A sweep and a
    /// forget lower it, so it falls back to zero once the marks ended and a lookup swept them.
    count: AtomicUsize,
}

#[derive(Debug, Default)]
struct Held {
    ends: HashMap<SocketAddr, Instant>,
    /// When a lookup last dropped the marks that ended.
    swept: Option<Instant>,
    /// The size of `edns_upstream_payload` that the marks were made under.
    setting: Option<u16>,
}

impl PayloadMarks {
    /// Whether `address` lost a large datagram and its mark lives at `now`, so a datagram to it
    /// offers 1232 at most.
    pub fn smaller(&self, address: SocketAddr, now: Instant) -> bool {
        if self.count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let mut held = self.lock();
        if held
            .swept
            .is_none_or(|swept| now.saturating_duration_since(swept) >= SWEEP_EVERY)
        {
            held.ends.retain(|_, end| *end > now);
            held.swept = Some(now);
        }
        let live = match held.ends.get(&address) {
            Some(end) if *end > now => true,
            Some(_) => {
                held.ends.remove(&address);
                false
            }
            None => false,
        };
        self.count.store(held.ends.len(), Ordering::Relaxed);
        live
    }

    /// Mark `address` from `now` for [`MARK_LIFE`], for a loss of a client whose setting is `size`.
    /// Answers whether it marked, which is when the client counts and logs it. A live mark keeps its
    /// end: only a datagram sent before the mark can lose large again, and it says nothing new. A
    /// loss under another size than the one the table follows makes no mark: a query still in
    /// flight under the old size of `edns_upstream_payload` ends after `follow` cleared the table,
    /// and its mark would outlive the change (review EM-A-001).
    pub fn mark(&self, address: SocketAddr, now: Instant, size: u16) -> bool {
        let mut held = self.lock();
        if held.setting.is_some_and(|setting| setting != size)
            || held.ends.get(&address).is_some_and(|end| *end > now)
        {
            return false;
        }
        if held.ends.len() >= MOST_MARKS && !held.ends.contains_key(&address) {
            // What ended goes first, and where nothing did, the marks that end soonest, which are
            // the oldest, [`EVICTED_AT_ONCE`] of them. Forgetting one costs that server one
            // timeout more.
            held.ends.retain(|_, end| *end > now);
            if held.ends.len() >= MOST_MARKS {
                let mut ends: Vec<Instant> = held.ends.values().copied().collect();
                let (_, last, _) = ends.select_nth_unstable(EVICTED_AT_ONCE - 1);
                let last = *last;
                held.ends.retain(|_, end| *end > last);
            }
        }
        held.ends.insert(address, now + MARK_LIFE);
        self.count.store(held.ends.len(), Ordering::Relaxed);
        true
    }

    /// Whether a reply of `length` bytes over UDP from `address` is larger than one packet of 1500
    /// bytes carries, so its path carried fragments: more than 1472 bytes from an IPv4 server and
    /// more than 1452 from an IPv6 one (decision 436).
    pub fn proves_fragments(address: SocketAddr, length: usize) -> bool {
        let one_packet = match address.ip().to_canonical() {
            IpAddr::V4(_) => ONE_PACKET_V4,
            IpAddr::V6(_) => ONE_PACKET_V6,
        };
        length > one_packet
    }

    /// Forget the mark of `address`, whose reply over UDP proved that its path carries fragments
    /// ([`PayloadMarks::proves_fragments`]). Answers whether it was marked.
    pub fn forget(&self, address: SocketAddr) -> bool {
        if self.count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let mut held = self.lock();
        let was = held.ends.remove(&address).is_some();
        self.count.store(held.ends.len(), Ordering::Relaxed);
        was
    }

    /// Take `setting`, the size that queries offer now. Where it differs from the size the marks
    /// were made under, every mark goes: they were about another size. Answers whether they went.
    pub fn follow(&self, setting: u16) -> bool {
        let mut held = self.lock();
        let changed = held.setting.is_some_and(|before| before != setting);
        held.setting = Some(setting);
        if changed {
            held.ends.clear();
            self.count.store(0, Ordering::Relaxed);
        }
        changed
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn server(last: u8, port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), port))
    }

    fn len(marks: &PayloadMarks) -> usize {
        marks.lock().ends.len()
    }

    /// A mark lives one minute from its loss, and no longer. Break: drop the end, and the last
    /// assertion fails.
    #[test]
    fn a_mark_ends_after_one_minute() {
        let marks = PayloadMarks::default();
        let start = Instant::now();
        assert!(marks.mark(server(1, 53), start, 4096));
        assert!(marks.smaller(server(1, 53), start + Duration::from_secs(59)));
        assert!(!marks.smaller(server(1, 53), start + Duration::from_secs(60)));
    }

    /// A second loss while the mark lives answers false and keeps the end, so losses that keep
    /// coming do not hold the mark past its minute. Break: insert again on a live mark, and the
    /// mark still lives at 61 seconds.
    #[test]
    fn a_live_mark_is_not_renewed() {
        let marks = PayloadMarks::default();
        let start = Instant::now();
        assert!(marks.mark(server(1, 53), start, 4096));
        assert!(!marks.mark(server(1, 53), start + Duration::from_secs(30), 4096));
        assert!(!marks.smaller(server(1, 53), start + Duration::from_secs(61)));
        assert!(
            marks.mark(server(1, 53), start + Duration::from_secs(61), 4096),
            "a new mark after the end"
        );
    }

    /// The port is part of the key: another port of the same address, and another address, are
    /// not marked. Break: key by the IP address alone, and the second port reads the mark.
    #[test]
    fn a_mark_is_one_address_and_port() {
        let marks = PayloadMarks::default();
        let now = Instant::now();
        marks.mark(server(1, 53), now, 4096);
        assert!(marks.smaller(server(1, 53), now));
        assert!(!marks.smaller(server(1, 5353), now));
        assert!(!marks.smaller(server(2, 53), now));
    }

    /// Forgetting drops the one mark, and a change of the setting drops them all. The same setting
    /// keeps them. Break: make `follow` keep the marks, and the last lookup still reads one.
    #[test]
    fn a_large_reply_and_a_new_setting_forget_marks() {
        let marks = PayloadMarks::default();
        let now = Instant::now();
        assert!(
            !marks.follow(4096),
            "the first setting has nothing to forget"
        );
        marks.mark(server(1, 53), now, 4096);
        marks.mark(server(2, 53), now, 4096);
        assert!(marks.forget(server(1, 53)));
        assert!(!marks.forget(server(1, 53)));
        assert!(!marks.smaller(server(1, 53), now));
        assert!(!marks.follow(4096));
        assert!(marks.smaller(server(2, 53), now));
        assert!(marks.follow(1400));
        assert!(!marks.smaller(server(2, 53), now));
        assert_eq!(marks.count.load(Ordering::Relaxed), 0);
    }

    /// A loss of a query that went out under the old size, and ends after a change of the setting,
    /// makes no mark: the table follows 1400, and a loss of a client of 4096 leaves it empty. A
    /// loss under 1400 marks. Break: drop the check of the size in `mark`, and the late loss of
    /// 4096 outlives the change (review EM-A-001).
    #[test]
    fn a_loss_under_an_old_setting_makes_no_mark() {
        let marks = PayloadMarks::default();
        let now = Instant::now();
        assert!(!marks.follow(4096));
        assert!(marks.follow(1400));
        assert!(!marks.mark(server(1, 53), now, 4096));
        assert_eq!(len(&marks), 0);
        assert!(marks.mark(server(2, 53), now, 1400));
        assert!(marks.smaller(server(2, 53), now));
    }

    /// One packet of 1500 bytes carries 1472 bytes of UDP payload from an IPv4 server and 1452 from
    /// an IPv6 one, so only a longer reply proves that the path carries fragments. An IPv4 server
    /// written as an IPv6 address counts as IPv4. Break: compare with 1232, and a reply of 1300
    /// bytes proves fragments (decision 436).
    #[test]
    fn only_a_reply_longer_than_one_packet_proves_fragments() {
        let v4 = server(1, 53);
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 53));
        let mapped = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(), 53));
        for (address, kept, forgets) in [(v4, 1472, 1473), (v6, 1452, 1453), (mapped, 1472, 1473)] {
            assert!(!PayloadMarks::proves_fragments(address, 1300), "{address}");
            assert!(!PayloadMarks::proves_fragments(address, kept), "{address}");
            assert!(
                PayloadMarks::proves_fragments(address, forgets),
                "{address}"
            );
        }
    }

    /// Once the marks ended, the next lookup after the sweep interval drops them, and the count
    /// is zero again, so later lookups take no lock. Break: skip the sweep, and the entry of the
    /// second server stays.
    #[test]
    fn ended_marks_leave_the_count_at_zero() {
        let marks = PayloadMarks::default();
        let start = Instant::now();
        marks.mark(server(1, 53), start, 4096);
        marks.mark(server(2, 53), start, 4096);
        assert!(marks.smaller(server(1, 53), start));
        let ended = start + MARK_LIFE + SWEEP_EVERY;
        assert!(!marks.smaller(server(3, 53), ended));
        assert_eq!(marks.count.load(Ordering::Relaxed), 0);
        assert_eq!(len(&marks), 0);
    }

    /// A full table drops what ended first, then the 256 marks that end soonest, and never holds
    /// more than its bound. Each mark here has its own time, so the oldest are 256 entries. Break:
    /// drop the newest in place of the oldest, and the oldest survive.
    #[test]
    fn a_full_table_drops_the_oldest_mark() {
        let marks = PayloadMarks::default();
        let start = Instant::now();
        let at = |n: usize| start + Duration::from_millis(u64::try_from(n).unwrap());
        let key = |n: usize| {
            let [high, low] = u16::try_from(n).unwrap().to_be_bytes();
            SocketAddr::from((Ipv4Addr::new(198, 51, high, low), 53))
        };
        for n in 0..MOST_MARKS {
            assert!(marks.mark(key(n), at(n), 4096));
        }
        assert_eq!(len(&marks), MOST_MARKS);
        assert!(marks.mark(key(MOST_MARKS), at(MOST_MARKS), 4096));
        assert_eq!(len(&marks), MOST_MARKS - EVICTED_AT_ONCE + 1);
        let now = at(MOST_MARKS);
        assert!(!marks.smaller(key(0), now), "the oldest went");
        assert!(!marks.smaller(key(EVICTED_AT_ONCE - 1), now));
        assert!(marks.smaller(key(EVICTED_AT_ONCE), now));
        assert!(marks.smaller(key(MOST_MARKS), now));
        // Full again, and past the end of the marks made by 2048 ms, a new mark finds marks that
        // ended and drops them all, and no live one.
        for n in MOST_MARKS + 1..MOST_MARKS + EVICTED_AT_ONCE {
            assert!(marks.mark(key(n), at(n), 4096));
        }
        assert_eq!(len(&marks), MOST_MARKS);
        let late = start + MARK_LIFE + Duration::from_millis(2048);
        assert!(marks.mark(server(9, 53), late, 4096));
        let ended = 2048 - EVICTED_AT_ONCE + 1;
        assert_eq!(len(&marks), MOST_MARKS - ended + 1);
    }

    /// A model of the table: random marks, lookups, forgets and steps of the clock over 5,000
    /// addresses, more than the bound, each mark at its own time. The table never passes its
    /// bound, never reads a mark that ended or that the model never made, and reads every live
    /// mark of the model that it did not evict. Eviction is the only way the two differ, and it
    /// drops the oldest, so the newest mark always reads. Break: renew a live mark, and the model
    /// reads it ended while the table still holds it.
    #[test]
    fn the_table_follows_a_model() {
        let marks = PayloadMarks::default();
        let mut model: HashMap<SocketAddr, Instant> = HashMap::new();
        let mut now = Instant::now();
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let key = |n: u64| {
            let n = u32::try_from(n % 5000).unwrap();
            let [_, a, b, c] = n.to_be_bytes();
            SocketAddr::from((Ipv4Addr::new(10, a, b, c), 53))
        };
        let mut newest = None;
        for _ in 0..40_000 {
            now += Duration::from_millis(next() % 40 + 1);
            let address = key(next());
            match next() % 10 {
                0..=4 => {
                    let live = model.get(&address).is_some_and(|end| *end > now);
                    let made = marks.mark(address, now, 4096);
                    if !live {
                        assert!(made);
                        model.insert(address, now + MARK_LIFE);
                        newest = Some(address);
                    }
                }
                5 => {
                    marks.forget(address);
                    model.remove(&address);
                }
                _ => {
                    let read = marks.smaller(address, now);
                    let live = model.get(&address).is_some_and(|end| *end > now);
                    assert!(!read || live, "a mark the model does not hold");
                }
            }
            assert!(len(&marks) <= MOST_MARKS);
            if let Some(newest) = newest
                && model.get(&newest).is_some_and(|end| *end > now)
            {
                assert!(marks.smaller(newest, now), "the newest mark was evicted");
            }
        }
    }
}
