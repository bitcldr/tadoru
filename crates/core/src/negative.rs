//! Negative trust anchors (RFC 7646): suffixes an operator took out of DNSSEC validation for a
//! while, because their signing is broken and their names still have to answer.
//!
//! A list of its own rather than a kind of `[[forward]]`. An NTA is what a validator does, not where
//! a query goes, and its longest match is not the forward's (ADR-051). In `core` for the reason
//! `Forwards` is: `config` checks it and `pipeline` reads it, and neither depends on the other. See
//! `docs/07-dnssec-validation/04-trust-anchors.md`.

use std::collections::HashSet;
use std::time::SystemTime;

use dns_proto::Name;

use crate::Clock;

/// One suffix out of validation until a time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NegativeAnchor {
    suffix: Name<'static>,
    until: SystemTime,
    note: Option<String>,
    probe: bool,
}

impl NegativeAnchor {
    /// An entry. The file read checks the bounds of `until` and of the note: this type holds what
    /// passed them.
    pub fn new(
        suffix: Name<'static>,
        until: SystemTime,
        note: Option<String>,
        probe: bool,
    ) -> Self {
        Self {
            suffix,
            until,
            note,
            probe,
        }
    }

    pub fn suffix(&self) -> &Name<'static> {
        &self.suffix
    }

    /// When the entry ends, whatever the probe finds before then.
    pub fn until(&self) -> SystemTime {
        self.until
    }

    /// The operator's reason, shown in the file, on the API and in a log line. Each client of a name
    /// under the suffix receives it as well, in the text of code 33.
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    /// Whether the probe may lift the entry before `until`, where every answer it asks validates.
    pub fn probe(&self) -> bool {
        self.probe
    }

    /// Where the entry stands at `now`, for the health report. An entry past its `until` is expired,
    /// whatever else holds. No other entry acts while `clock` is not trusted, and the task publishes
    /// none then, so such an entry is waiting.
    pub fn state_at(
        &self,
        now: SystemTime,
        clock: Clock,
        lifted: &HashSet<NegativeAnchor>,
    ) -> NegativeAnchorState {
        if now >= self.until {
            NegativeAnchorState::Expired
        } else if lifted.contains(self) {
            NegativeAnchorState::Lifted
        } else if clock.grace() {
            NegativeAnchorState::Waiting
        } else {
            NegativeAnchorState::Active
        }
    }

    /// Whether the entry stands at `now`: before its `until`, and not lifted by the probe.
    fn active_at(&self, now: SystemTime, lifted: &HashSet<NegativeAnchor>) -> bool {
        now < self.until && !lifted.contains(self)
    }
}

/// Where one entry of the file stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegativeAnchorState {
    /// Before its `until`, and the clock is not trusted yet, so it does not act.
    Waiting,
    /// It takes its suffix out of validation.
    Active,
    /// A probe found the names under it valid again, so it ended before its `until`.
    Lifted,
    /// Past its `until`. It stays in the file until somebody removes it, and it does nothing.
    Expired,
}

impl NegativeAnchorState {
    /// Every state, for the test of the API that holds each word of its schema to this type.
    pub const ALL: [Self; 4] = [Self::Waiting, Self::Active, Self::Lifted, Self::Expired];

    /// The word the health report gives this state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Active => "active",
            Self::Lifted => "lifted",
            Self::Expired => "expired",
        }
    }
}

/// The entries, in the order the file wrote them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NegativeAnchors(Vec<NegativeAnchor>);

impl NegativeAnchors {
    pub fn new(entries: Vec<NegativeAnchor>) -> Self {
        Self(entries)
    }

    /// The active entries of this list: before `until`, and not in `lifted`. A lift names the whole
    /// entry, so an entry written again with any change is a new entry, and the lift of the old one
    /// does not reach it.
    #[must_use]
    pub fn active(&self, now: SystemTime, lifted: &HashSet<NegativeAnchor>) -> Self {
        Self(
            self.0
                .iter()
                .filter(|entry| entry.active_at(now, lifted))
                .cloned()
                .collect(),
        )
    }

    /// The longest entry at or above this name that stands at `now`: the walk of
    /// `Forwards::for_name`, over a list of its own. An entry past its `until` is passed over before
    /// the longest is taken, so an ended entry below never hides one above, even between two
    /// publications of the active list. A name above an entry, or beside it, is not covered.
    #[must_use]
    pub fn covering(&self, name: &Name<'_>, now: SystemTime) -> Option<&NegativeAnchor> {
        self.0
            .iter()
            .filter(|entry| now < entry.until && name.is_subdomain_of(&entry.suffix))
            .max_by_key(|entry| entry.suffix.label_count())
    }

    /// The entries, in the order the file wrote them.
    pub fn iter(&self) -> core::slice::Iter<'_, NegativeAnchor> {
        self.0.iter()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn entry(suffix: &str, until: SystemTime) -> NegativeAnchor {
        NegativeAnchor::new(name(suffix), until, None, true)
    }

    /// The longest entry wins, and a name above or beside an entry is not covered.
    #[test]
    fn the_longest_entry_covers() {
        let now = SystemTime::now();
        let week = now + Duration::from_secs(7 * 86_400);
        let list =
            NegativeAnchors::new(vec![entry("example", week), entry("broken.example", week)]);
        let found = |text: &str| {
            list.covering(&name(text), now)
                .map(|entry| entry.suffix().to_string())
        };
        assert_eq!(
            found("x.broken.example").as_deref(),
            Some("broken.example.")
        );
        assert_eq!(found("broken.example").as_deref(), Some("broken.example."));
        assert_eq!(found("fine.example").as_deref(), Some("example."));
        assert_eq!(found("org"), None, "beside");
        assert_eq!(found("."), None, "above");
    }

    /// An entry past its `until`, or lifted, is not active, so an ended entry below never hides an
    /// active one above. A lift names the whole entry.
    #[test]
    fn only_active_entries_cover() {
        let now = SystemTime::now();
        let (past, week) = (
            now - Duration::from_secs(1),
            now + Duration::from_secs(7 * 86_400),
        );
        let list = NegativeAnchors::new(vec![
            entry("example", week),
            entry("b.example", past),
            entry("c.example", week),
        ]);
        let lifted: HashSet<NegativeAnchor> = [entry("c.example", week)].into_iter().collect();
        let active = list.active(now, &lifted);
        assert_eq!(active.len(), 1);
        let covering = |text: &str| {
            active
                .covering(&name(text), now)
                .map(|entry| entry.suffix().to_string())
        };
        assert_eq!(
            covering("x.b.example").as_deref(),
            Some("example."),
            "the ended entry below does not hide it"
        );
        assert_eq!(
            covering("x.c.example").as_deref(),
            Some("example."),
            "the lifted entry below does not hide it"
        );

        let rewritten =
            NegativeAnchors::new(vec![entry("c.example", week + Duration::from_secs(60))]);
        assert_eq!(
            rewritten.active(now, &lifted).len(),
            1,
            "a new end is a new entry"
        );
        let noted = NegativeAnchors::new(vec![NegativeAnchor::new(
            name("c.example"),
            week,
            Some("why".into()),
            true,
        )]);
        assert_eq!(
            noted.active(now, &lifted).len(),
            1,
            "a new note is a new entry"
        );

        // Between two publications the list can still hold an entry that ended. The lookup passes
        // over it, so the entry above covers.
        let stale = NegativeAnchors::new(vec![entry("example", week), entry("b.example", past)]);
        let found = stale
            .covering(&name("x.b.example"), now)
            .map(|entry| entry.suffix().to_string());
        assert_eq!(found.as_deref(), Some("example."));
    }

    /// An expired entry is expired whatever else holds, and a lift comes before the clock, because
    /// the lift outlives an untrusted clock.
    #[test]
    fn each_entry_has_one_state() {
        let now = SystemTime::now();
        let (past, week) = (
            now - Duration::from_secs(1),
            now + Duration::from_secs(7 * 86_400),
        );
        let (open, ended) = (entry("a.example", week), entry("b.example", past));
        let none = HashSet::new();
        let lifted: HashSet<NegativeAnchor> = [open.clone(), ended.clone()].into_iter().collect();
        let state =
            |entry: &NegativeAnchor, clock, lifts| entry.state_at(now, clock, lifts).as_str();

        assert_eq!(state(&open, Clock::Synchronized, &none), "active");
        assert_eq!(state(&open, Clock::Assumed, &none), "active");
        assert_eq!(state(&open, Clock::Unconfirmed, &none), "waiting");
        assert_eq!(state(&open, Clock::Wrong, &none), "waiting");
        assert_eq!(state(&open, Clock::Synchronized, &lifted), "lifted");
        assert_eq!(state(&open, Clock::Unconfirmed, &lifted), "lifted");
        assert_eq!(state(&ended, Clock::Synchronized, &none), "expired");
        assert_eq!(state(&ended, Clock::Wrong, &lifted), "expired");
    }
}
