//! The old serials of an apex: an arc of RFC 1982 serials that a secondary can still hold of the
//! old histories of the apex, held in its quarantine row (ADR-322,
//! `docs/12-zone-replication/03-ixfr.md`, "The whole-zone time").
//!
//! After a new history, IXFR sends whole zones for the apex until the zone serves a serial ahead of
//! every serial of the arc. Ahead of an arc is ahead of both of its ends, where the arc spans fewer
//! than 2^31 - 1 steps: on such an arc, each distance from a serial of the arc to a serial ahead of
//! both ends lies between 1 and 2^31 - 1. No serial is ahead of a longer arc. The highest serial
//! alone is not enough: an arc longer than half the circle holds serials ahead of it.

use dns_proto::is_ahead;

/// The steps that an arc spans at most where a serial can still be ahead of it: 2^31 - 2. An arc
/// of that span has one serial ahead of it, `last` plus 1.
const MAX_PASSABLE_SPAN: u32 = (1 << 31) - 2;

/// An arc of serials, from `first` forward to `last` by RFC 1982 steps. The arc from 1 to 0 holds
/// every serial ([`OldSerials::EVERY`]), and every arc that spans the whole circle is that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OldSerials {
    first: u32,
    last: u32,
}

impl OldSerials {
    /// Every serial: the old serials are not known (ADR-322 point 2).
    pub const EVERY: Self = Self { first: 1, last: 0 };

    /// The arc from `first` forward to `last`. An arc that spans the whole circle is
    /// [`OldSerials::EVERY`].
    #[must_use]
    pub const fn new(first: u32, last: u32) -> Self {
        match last.wrapping_sub(first) {
            u32::MAX => Self::EVERY,
            _ => Self { first, last },
        }
    }

    /// The arc of one serial.
    #[must_use]
    pub const fn one(serial: u32) -> Self {
        Self {
            first: serial,
            last: serial,
        }
    }

    /// The first serial of the arc.
    #[must_use]
    pub const fn first(&self) -> u32 {
        self.first
    }

    /// The last serial of the arc.
    #[must_use]
    pub const fn last(&self) -> u32 {
        self.last
    }

    /// The steps from `first` to `last`: 0 for one serial, 2^32 - 1 for every serial.
    #[must_use]
    pub const fn span(&self) -> u32 {
        self.last.wrapping_sub(self.first)
    }

    /// Whether the arc holds every serial.
    #[must_use]
    pub const fn is_every(&self) -> bool {
        self.span() == u32::MAX
    }

    /// Whether `serial` lies on the arc.
    #[must_use]
    pub const fn holds(&self, serial: u32) -> bool {
        serial.wrapping_sub(self.first) <= self.span()
    }

    /// Whether some serial is ahead of the arc: it spans fewer than 2^31 - 1 steps.
    #[must_use]
    pub const fn is_passable(&self) -> bool {
        self.span() <= MAX_PASSABLE_SPAN
    }

    /// The serials ahead of the arc, as an arc: from `last` plus 1 to `first` plus 2^31 - 1. `None`
    /// where no serial is ahead of it.
    #[must_use]
    pub const fn ahead(&self) -> Option<Self> {
        match self.is_passable() {
            true => Some(Self {
                first: self.last.wrapping_add(1),
                last: self.first.wrapping_add((1 << 31) - 1),
            }),
            false => None,
        }
    }

    /// Whether `serial` is ahead of every serial of the arc (RFC 1982): the arc is passable, and
    /// `serial` is ahead of both of its ends.
    #[must_use]
    pub fn is_behind(&self, serial: u32) -> bool {
        self.is_passable() && is_ahead(serial, self.first) && is_ahead(serial, self.last)
    }

    /// Whether every serial of `inner` lies on this arc.
    const fn contains(&self, inner: &Self) -> bool {
        let from = inner.first.wrapping_sub(self.first);
        let to = inner.last.wrapping_sub(self.first);
        from <= to && to <= self.span()
    }

    /// The shortest arc that holds both arcs. It never holds fewer serials than either, so a
    /// union of old serials fails safe: [`OldSerials::EVERY`] where no arc shorter than the circle
    /// holds both.
    #[must_use]
    pub fn with(self, other: Self) -> Self {
        if self.is_every() || other.is_every() {
            return Self::EVERY;
        }
        // An arc that is not the whole circle holds another one only as a part of itself, which
        // does not cross its own first serial: the gap of the circle lies just before it.
        if self.contains(&other) {
            return self;
        }
        if other.contains(&self) {
            return other;
        }
        [
            Self::new(self.first, other.last),
            Self::new(other.first, self.last),
        ]
        .into_iter()
        .filter(|arc| arc.contains(&self) && arc.contains(&other))
        .min_by_key(Self::span)
        .unwrap_or(Self::EVERY)
    }
}

impl std::fmt::Display for OldSerials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.is_every(), self.span()) {
            (true, _) => formatter.write_str("every serial"),
            (false, 0) => write!(formatter, "{}", self.first),
            (false, _) => write!(formatter, "{}..{}", self.first, self.last),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
