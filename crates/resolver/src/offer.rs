//! The size that the datagrams of one client question offer, and its fallback to 1232 bytes.
//!
//! RFC 6891 section 6.2.5 asks a requestor that offered a large size and got nothing back to try a
//! smaller one, because a path that drops fragments loses every answer larger than it carries. An
//! [`Offer`] is that state for one client question. Each exchange of the question reads it before a
//! datagram leaves, and the first datagram that offered more than [`Offer::FALLBACK`] and got no
//! reply turns it. From then on every datagram of the question offers at most 1232, so a large
//! answer comes back with TC and is read over TCP. Nothing turns it back, and nothing outlives the
//! question (`11-console-parity/06-transport-settings.md`, task 9b).
//!
//! The offer also says whether a client waits on the question. The offer reaches every exchange of
//! the question: the walk, the lookup of the address of a name server inside the walk, and each
//! chain question of the chase of its reply. So it is where a walk reads that no client waits, and
//! walks as with `recursion_parallel` 1, with no group, whatever the setting says (ADR-341 point 4,
//! `11-console-parity/05-resolver-and-forwarders.md`, "Background work").

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether the datagrams of one client question offer the size of the client, or at most
/// [`Offer::FALLBACK`] since one of them was lost. Clones share the state, so every exchange of
/// the question reads and writes one value. And whether a client waits on the question, which is
/// fixed when the question starts.
#[derive(Debug, Clone, Default)]
pub struct Offer {
    smaller: Arc<AtomicBool>,
    /// No client waits on the question: a prefetch, or work of the server itself. The default,
    /// `false`, is a question that a client waits on.
    unwaited: bool,
}

impl Offer {
    /// What a datagram offers after the fallback: 1280 bytes, the smallest MTU of IPv6, less 40
    /// bytes of IPv6 header and 8 of UDP header. It is the size of DNS Flag Day 2020, below the
    /// 1280 to 1410 of RFC 6891 section 6.2.5, on the side of an answer that fits.
    pub const FALLBACK: u16 = 1232;

    /// Whether the fallback started, so each datagram from now on offers at most
    /// [`Offer::FALLBACK`].
    pub fn smaller(&self) -> bool {
        // The flag only ever goes from false to true, and no other data is read by it.
        self.smaller.load(Ordering::Relaxed)
    }

    /// What a datagram of the question offers, for a client whose size is `size`. Never more than
    /// `size`, so a setting below 1232 stays as it is.
    pub fn size_for(&self, size: u16) -> u16 {
        match self.smaller() {
            true => size.min(Self::FALLBACK),
            false => size,
        }
    }

    /// A datagram that offered `offered` got no reply. Starts the fallback where it offered more
    /// than [`Offer::FALLBACK`], and answers whether this call started it, which is once per
    /// question however many exchanges time out at once.
    pub fn lost(&self, offered: u16) -> bool {
        offered > Self::FALLBACK && !self.smaller.swap(true, Ordering::Relaxed)
    }

    /// The same offer, for a question that no client waits on. It shares the state of the size
    /// with `self`, so an exchange of either turns the fallback of both.
    #[must_use]
    pub fn unwaited(mut self) -> Self {
        self.unwaited = true;
        self
    }

    /// Whether a client waits on the question. A walk of a question that nobody waits on sends no
    /// group (ADR-341 point 4).
    pub fn waited_on(&self) -> bool {
        !self.unwaited
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Before a loss each size passes as it is. A loss at 4096 turns the offer, and then a client
    /// of 4096 offers 1232, one of 1232 offers 1232 and one of 1000 keeps 1000. Break: answer 1232
    /// once the fallback started, whatever the size, and 1000 becomes 1232.
    #[test]
    fn an_offer_that_fell_back_lowers_a_large_size_and_never_raises_a_small_one() {
        let offer = Offer::default();
        assert_eq!(offer.size_for(4096), 4096);
        assert_eq!(offer.size_for(1000), 1000);
        assert!(offer.lost(4096));
        assert_eq!(offer.size_for(4096), 1232);
        assert_eq!(offer.size_for(1232), 1232);
        assert_eq!(offer.size_for(1000), 1000);
        assert!(offer.clone().smaller(), "a clone shares the state");
    }

    /// A loss at 1232 or less cannot fall back, so it starts nothing. Break: compare with `>=`,
    /// and the loss at 1232 starts the fallback.
    #[test]
    fn a_loss_at_1232_or_less_starts_nothing() {
        let offer = Offer::default();
        for offered in [512, 1000, 1232] {
            assert!(!offer.lost(offered), "{offered}");
        }
        assert!(!offer.smaller());
        assert_eq!(offer.size_for(4096), 4096);
        assert!(offer.lost(1233));
    }

    /// Eight threads lose a large datagram of one question at the same moment, and exactly one of
    /// them starts the fallback, which is what the counter counts. Break: load and then store in
    /// `lost`, and more than one thread starts it.
    #[test]
    fn the_fallback_starts_once_however_many_losses_race() {
        for _ in 0..200 {
            let offer = Offer::default();
            let start = Arc::new(std::sync::Barrier::new(8));
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    let (offer, start) = (offer.clone(), Arc::clone(&start));
                    std::thread::spawn(move || {
                        start.wait();
                        offer.lost(4096)
                    })
                })
                .collect();
            let started = threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .filter(|started| *started)
                .count();
            assert_eq!(started, 1);
            assert!(offer.smaller());
        }
    }

    /// A question that nobody waits on says so, and its offer still shares the state of the size
    /// with the offer it came from. The default is a question that a client waits on. Break: a
    /// fresh state in `unwaited`, and the fallback of the copy does not reach the first.
    #[test]
    fn an_unwaited_offer_shares_the_size() {
        let offer = Offer::default();
        assert!(offer.waited_on());
        let background = offer.clone().unwaited();
        assert!(!background.waited_on());
        assert!(background.lost(4096));
        assert!(
            offer.smaller(),
            "the fallback reaches the offer it came from"
        );
        assert!(background.clone().unwaited().smaller());
    }
}
