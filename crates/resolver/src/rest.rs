//! The rest of an upstream that answers nothing: how long the forwarder asks it after the others.
//!
//! An upstream that has gone dead still takes the explore turns of the latency choice, and each one
//! costs a client a whole timeout before the retry. So three attempts in a row that heard nothing
//! for a whole timeout make the upstream suspect. A suspect upstream is not rested on the word of
//! client questions: a client chooses its question, and the upstream of a name under a zone that
//! drops queries is silent on that name alone. So the server asks a question of its own, `. NS`,
//! and only the silence of that probe, for its whole timeout, starts a rest of a minute. At the end
//! of the rest the same probe asks again. One that hears nothing doubles the rest, up to five
//! minutes, and a reply of any kind ends it. A client question can never start or lengthen a rest.
//! The maintainer chose this on 2026-10-30, after review found one client able to rest a working
//! upstream and so take its route down.
//!
//! The five minutes are the ceiling RFC 9520 section 3.2 puts on a cached resolution failure, and
//! the backoff is the one it asks for. The rest itself is this server's policy: section 3.2 leaves
//! the key to the implementation, and its own example keys an unresponsive server by its address.
//!
//! One word per upstream, written with a compare-and-swap, so the read path takes no lock.

/// How many attempts in a row that heard nothing for a whole timeout make an upstream suspect. One
/// lost datagram must not cost a probe, so one is not enough, and the walk rests a server of a zone
/// after three as well.
pub(crate) const QUIET_LIMIT: u8 = 3;

/// The first rest, in seconds.
const FIRST_REST: u32 = 60;

/// The longest rest, in seconds: the five minutes RFC 9520 section 3.2 allows a cached failure.
const LONGEST_REST: u32 = 300;

/// The level whose rest is the longest. 60, 120, 240, then 300 seconds.
const MOST_LEVEL: u8 = 4;

/// Where each field of a [`Rest`] sits in its word.
mod layout {
    pub(super) const UNTIL_SHIFT: u32 = 0;
    pub(super) const QUIET_SHIFT: u32 = 32;
    pub(super) const LEVEL_SHIFT: u32 = 40;
    pub(super) const SUSPECT_SHIFT: u32 = 44;
    pub(super) const CLAIM_SHIFT: u32 = 48;
    pub(super) const UNTIL_MASK: u64 = 0xffff_ffff;
    pub(super) const BYTE_MASK: u64 = 0xff;
    pub(super) const LEVEL_MASK: u64 = 0x0f;
    pub(super) const CLAIM_MASK: u64 = 0xffff;
}

/// What one attempt said about whether its upstream is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// A reply of the server came back, of any code, in any shape. The machine is there.
    Reply,
    /// Nothing came back for a whole timeout. `Some` where the attempt was the server's own probe
    /// that `probe` claimed.
    Silence(Option<Probe>),
}

/// The claim of one probe: the upstream, and the number its claim wrote. Only the probe that
/// holds it can start or lengthen a rest, and only while the upstream still holds that claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    pub(crate) upstream: usize,
    claim: u16,
    /// The end of the rest, or of the last lease, before the claim, which a release puts back.
    was: u32,
    /// The lease of the route this probe took, where every upstream of the route rests.
    pub(crate) route: Option<Lease>,
}

impl Probe {
    pub(crate) const fn new(upstream: usize, claim: u16, was: u32) -> Self {
        Self {
            upstream,
            claim,
            was,
            route: None,
        }
    }

    /// The same, holding `route`, the lease of the one probe of a route whose every upstream rests.
    #[must_use]
    pub(crate) const fn with_route(self, route: Lease) -> Self {
        Self {
            route: Some(route),
            ..self
        }
    }
}

/// The lease of the one probe of a route whose every upstream rests, in seconds after the start of
/// the health: the end of the lease before it was taken, and the end it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lease {
    pub(crate) was: u32,
    pub(crate) until: u32,
}

/// The rest of one upstream.
///
/// Healthy at level 0, with a count of the silent attempts in a row. Suspect at level 0 once that
/// count reached [`QUIET_LIMIT`], until its probe settles it. At rest from level 1, until `until`.
/// Due once `until` has passed. Probed while a claim is held: `claim` is its number and `until` the
/// end of its lease, the level and the suspicion unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rest {
    /// Seconds after the start of the health, or 0.
    until: u32,
    quiet: u8,
    level: u8,
    suspect: bool,
    /// The number of the last claim, or 0 where none was ever made. It never goes back, so a
    /// probe of an old claim never settles a new one.
    claim: u16,
}

impl Rest {
    pub(crate) fn from_bits(bits: u64) -> Self {
        Self {
            until: u32::try_from((bits >> layout::UNTIL_SHIFT) & layout::UNTIL_MASK).unwrap_or(0),
            quiet: u8::try_from((bits >> layout::QUIET_SHIFT) & layout::BYTE_MASK).unwrap_or(0),
            level: u8::try_from((bits >> layout::LEVEL_SHIFT) & layout::LEVEL_MASK).unwrap_or(0),
            suspect: (bits >> layout::SUSPECT_SHIFT) & 1 == 1,
            claim: u16::try_from((bits >> layout::CLAIM_SHIFT) & layout::CLAIM_MASK).unwrap_or(0),
        }
    }

    pub(crate) fn bits(self) -> u64 {
        (u64::from(self.until) << layout::UNTIL_SHIFT)
            | (u64::from(self.quiet) << layout::QUIET_SHIFT)
            | ((u64::from(self.level) & layout::LEVEL_MASK) << layout::LEVEL_SHIFT)
            | (u64::from(self.suspect) << layout::SUSPECT_SHIFT)
            | (u64::from(self.claim) << layout::CLAIM_SHIFT)
    }

    /// A rest of `level` that ended at second 0, which a probe is due. For a test.
    #[cfg(test)]
    pub(crate) const fn over(level: u8) -> Self {
        Self {
            until: 0,
            quiet: 0,
            level,
            suspect: false,
            claim: 0,
        }
    }

    /// Whether the upstream rests at `now`, a probe's lease included. A suspect upstream does not.
    pub(crate) const fn resting(self, now: u32) -> bool {
        self.level > 0 && self.until > now
    }

    /// Whether the upstream waits for its probe at `now`: suspect, or at the end of its rest, with
    /// no probe out.
    pub(crate) const fn due(self, now: u32) -> bool {
        (self.suspect || self.level > 0) && self.until <= now
    }

    /// How many rests in a row the upstream has had without a reply, 0 where it is healthy.
    pub const fn level(self) -> u8 {
        self.level
    }

    /// Whether the upstream is at its longest rest, where a probe that gets no answer leaves the
    /// rest as long as it was.
    pub(crate) const fn longest(self) -> bool {
        self.level >= MOST_LEVEL
    }

    /// Whether three silent attempts in a row made the upstream suspect, and no probe settled it.
    pub const fn suspect(self) -> bool {
        self.suspect
    }

    /// The second after the start of the health at which the rest, or the lease of a probe, ends.
    pub(crate) const fn until(self) -> u32 {
        self.until
    }

    /// The number of the last claim, which a probe holds while it is live.
    pub(crate) const fn claim_number(self) -> u16 {
        self.claim
    }

    /// Whether `heard` is the silence of the probe this rest holds, which settles it.
    pub(crate) fn settled_by(self, heard: Heard) -> bool {
        matches!(heard, Heard::Silence(Some(probe))
            if self.claim != 0 && probe.claim == self.claim && (self.suspect || self.level > 0))
    }

    /// The rest after `heard`, at `now`.
    #[must_use]
    pub(crate) fn after(self, heard: Heard, now: u32) -> Self {
        match heard {
            // The number of the claim stays, so it never repeats one a probe still holds.
            Heard::Reply => Self {
                claim: self.claim,
                ..Self::default()
            },
            // The probe this upstream still holds, sent and not answered for its whole timeout:
            // a rest, or a longer one.
            Heard::Silence(_) if self.settled_by(heard) => {
                let level = match self.level {
                    0 => 1,
                    level => (level + 1).min(MOST_LEVEL),
                };
                Self {
                    until: now.saturating_add(span(level)),
                    quiet: 0,
                    level,
                    suspect: false,
                    claim: self.claim,
                }
            }
            // A client question that heard nothing. Three in a row make the upstream suspect, and
            // that is all a client question can do.
            Heard::Silence(_) if self.level == 0 && !self.suspect => {
                let quiet = self.quiet.saturating_add(1);
                match quiet >= QUIET_LIMIT {
                    true => Self {
                        quiet: 0,
                        suspect: true,
                        ..self
                    },
                    false => Self { quiet, ..self },
                }
            }
            // A suspect or resting upstream, and an attempt that was not its probe, or a probe
            // whose claim has moved on. Old news: only the probe that holds the claim settles it.
            Heard::Silence(_) => self,
        }
    }

    /// The rest with the claim of `probe` given back, where the upstream still holds it: the end it
    /// had before the claim, so the probe is due again at once. The number of the claim stays, so
    /// the claim given back is never live again. `None` where the claim moved on, or a reply ended
    /// the rest. A probe that was cancelled, or that could not be sent, gives its claim back.
    #[must_use]
    pub(crate) fn released(self, probe: Probe) -> Option<Self> {
        let held = self.claim != 0 && self.claim == probe.claim && (self.suspect || self.level > 0);
        held.then_some(Self {
            until: probe.was,
            ..self
        })
    }

    /// The claim of the probe at `now`, holding the upstream for `lease` seconds, where it is due.
    /// The level and the suspicion stay: a claim says nothing about the upstream.
    #[must_use]
    pub(crate) fn claimed(self, now: u32, lease: u32) -> Option<Self> {
        self.due(now).then(|| Self {
            until: now.saturating_add(lease.max(1)),
            claim: self.claim.wrapping_add(1).max(1),
            ..self
        })
    }
}

/// How long a rest of `level` lasts, in seconds: 60, then doubling, never past 300.
pub(crate) fn span(level: u8) -> u32 {
    match level {
        0 => 0,
        level => FIRST_REST
            .checked_shl(u32::from(level - 1))
            .unwrap_or(LONGEST_REST)
            .min(LONGEST_REST),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SILENT: Heard = Heard::Silence(None);

    fn silent(times: u8, from: Rest, now: u32) -> Rest {
        (0..times).fold(from, |rest, _| rest.after(SILENT, now))
    }

    fn probe_of(rest: Rest) -> Heard {
        Heard::Silence(Some(Probe::new(0, rest.claim, 0)))
    }

    /// The probe of `rest` at `now`, claimed, and silent.
    fn failed_probe(rest: Rest, now: u32) -> Rest {
        let probed = rest.claimed(now, 3).expect("due");
        probed.after(probe_of(probed), now)
    }

    /// Two silent attempts are a lost datagram or two. The third makes the upstream suspect, and
    /// the silence of the server's own probe then starts a minute's rest.
    /// Break: `quiet > QUIET_LIMIT` for `>=`, and the third makes nobody suspect.
    #[test]
    fn three_silent_attempts_make_a_suspect_and_its_probe_rests_it() {
        let two = silent(2, Rest::default(), 10);
        assert!(!two.suspect && !two.due(10), "two are not enough");
        let three = two.after(SILENT, 10);
        assert!(three.suspect && three.due(10) && !three.resting(10));
        let rested = failed_probe(three, 10);
        assert_eq!((rested.level, rested.until, rested.suspect), (1, 70, false));
    }

    /// However many client questions hear nothing, none of them rests the upstream: a client
    /// chooses its question. Break: rest at the third silence, as the first version did, and the
    /// level is 1.
    #[test]
    fn a_client_question_never_starts_a_rest() {
        let suspect = silent(100, Rest::default(), 0);
        assert_eq!((suspect.level, suspect.suspect), (0, true));
        assert!(!suspect.resting(0));
    }

    /// A reply of any kind says the machine is there, so the count and the suspicion end.
    /// Break: keep `quiet` on a reply, and the fourth attempt makes the upstream suspect.
    #[test]
    fn a_reply_ends_the_count() {
        let replied = silent(2, Rest::default(), 0).after(Heard::Reply, 0);
        assert!(!replied.after(SILENT, 0).suspect, "the count began again");
        assert!(
            silent(3, Rest::default(), 0).suspect,
            "the control is suspect"
        );
        let cleared = silent(3, Rest::default(), 0).after(Heard::Reply, 0);
        assert!(!cleared.suspect && !cleared.due(0));
    }

    /// An attempt that was in flight when the rest began, or one asked after the others, is not the
    /// probe, and it changes nothing. The probe that holds the claim does.
    /// Break: lengthen the rest on any silence, and the first assertion fails.
    #[test]
    fn only_the_probe_lengthens_a_rest() {
        let resting = failed_probe(silent(3, Rest::default(), 0), 0);
        assert_eq!(silent(5, resting, 1), resting, "old news");
        let due = silent(2, resting, 61);
        assert_eq!(due, resting, "a silence without a claim is not a probe");
        let probed = due.claimed(61, 3).expect("the rest is over");
        assert_eq!(probed.level, 1, "a claim says nothing of the upstream");
        let failed = probed.after(probe_of(probed), 63);
        assert_eq!((failed.level, failed.until), (2, 183));
    }

    /// A claim holds the upstream for its lease and no longer. A probe that was cancelled, or that
    /// sent nothing, leaves the next one free to claim it, at the same level, and its own claim
    /// lengthens nothing after that. A reply keeps the number of the last claim, so an old probe
    /// never settles a later claim. Break: accept any probe's claim, and the old one doubles.
    #[test]
    fn a_lapsed_claim_frees_the_upstream_and_settles_nothing() {
        let due = failed_probe(silent(3, Rest::default(), 0), 0);
        let first = due.claimed(60, 3).expect("due");
        assert!(first.resting(62), "the lease holds it");
        assert_eq!(first.claimed(62, 3), None, "one probe at a time");
        let second = first.claimed(63, 3).expect("the lease ran out");
        assert_eq!(second.level, 1);
        assert_ne!(second.claim, first.claim);
        assert_eq!(
            second.after(probe_of(first), 64),
            second,
            "the old claim settles nothing"
        );
        assert_eq!(second.after(probe_of(second), 64).level, 2);

        let again = silent(3, second.after(Heard::Reply, 65), 65)
            .claimed(65, 3)
            .unwrap();
        assert_eq!(
            again.after(probe_of(second), 66),
            again,
            "a claim before the reply"
        );
    }

    /// A claim given back frees the upstream at once, at the same level and suspicion, and with
    /// the end it had before the claim. Its number stays, so the next claim has a new one. Only the
    /// probe that holds the claim gives it back: an old probe, or one after a reply, gives nothing
    /// back. Break: give a claim back whatever its number, and the old probe frees the new claim.
    #[test]
    fn only_the_probe_that_holds_a_claim_gives_it_back() {
        let due = failed_probe(silent(3, Rest::default(), 0), 0);
        let first = due.claimed(60, 3).expect("due");
        let probe = Probe::new(0, first.claim, due.until);
        let back = first.released(probe).expect("it holds the claim");
        assert_eq!(
            back,
            Rest {
                claim: first.claim,
                ..due
            },
            "as before the claim"
        );
        assert!(back.due(60) && !back.resting(60), "free at once");
        let second = back.claimed(60, 3).expect("claimed again");
        assert_ne!(second.claim, first.claim);
        assert_eq!(second.released(probe), None, "an old probe");
        assert_eq!(
            second.after(Heard::Reply, 61).released(probe),
            None,
            "after a reply"
        );

        let suspect = silent(3, Rest::default(), 7);
        let claimed = suspect.claimed(7, 3).expect("a suspect is due");
        let back = claimed.released(Probe::new(0, claimed.claim, suspect.until));
        assert_eq!(
            back,
            Some(Rest {
                claim: claimed.claim,
                ..suspect
            }),
            "a suspect too"
        );
    }

    /// The rests a dead upstream goes through: 60, 120, 240, 300 and 300 seconds.
    /// One answer then starts it over: a suspect again after three, and 60 after its probe.
    /// Break: drop the cap of 300, and the fifth is 480.
    #[test]
    fn each_failed_probe_doubles_the_rest_up_to_five_minutes() {
        let mut rest = failed_probe(silent(3, Rest::default(), 0), 0);
        let mut now = 0;
        let mut spans = vec![rest.until - now];
        for _ in 0..4 {
            now = rest.until;
            let probed = rest.claimed(now, 2).expect("due");
            rest = probed.after(probe_of(probed), now + 2);
            spans.push(rest.until - (now + 2));
        }
        assert_eq!(spans, [60, 120, 240, 300, 300]);
        let fresh = failed_probe(silent(3, rest.after(Heard::Reply, now), now), now);
        assert_eq!(fresh.until - now, 60, "one answer starts it over");
    }

    /// Each field packs and unpacks alone, from every value of the small fields.
    /// Break: put the suspicion at the shift of the level, and two fields collide.
    #[test]
    fn each_field_of_the_word_round_trips_alone() {
        let untils = [0, 1, 59, 0x8000_0000, u32::MAX];
        let claims = [0, 1, 0x00ff, 0xff00, u16::MAX];
        for until in untils {
            for quiet in 0..=u8::MAX {
                for level in 0..=MOST_LEVEL {
                    for suspect in [false, true] {
                        for claim in claims {
                            let rest = Rest {
                                until,
                                quiet,
                                level,
                                suspect,
                                claim,
                            };
                            assert_eq!(Rest::from_bits(rest.bits()), rest);
                            let moved = Rest {
                                suspect: !suspect,
                                ..rest
                            };
                            assert_eq!(rest.bits() ^ moved.bits(), 1 << 44, "the suspicion alone");
                        }
                    }
                }
            }
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum Step {
        Reply,
        Silence,
        Probe,
        Claim,
        Wait(u32),
    }

    const STEPS: [Step; 7] = [
        Step::Reply,
        Step::Silence,
        Step::Probe,
        Step::Claim,
        Step::Wait(30),
        Step::Wait(61),
        Step::Wait(301),
    ];

    /// Every sequence of seven steps keeps these rules, checked after each step: a reply clears the
    /// level, the count and the suspicion; suspicion comes only after three silences in a row; the
    /// level moves only by one, and only on a probe that holds the claim; a claim changes no level
    /// and no suspicion; a rest never reaches past five minutes; a new rest lasts 60, 120, 240 or
    /// 300 seconds by its level.
    ///
    /// Break: let a plain silence start or lengthen a rest, and a step breaks a rule.
    #[test]
    fn every_sequence_of_steps_keeps_the_rules() {
        let rests_by_level = [0, 60, 120, 240, 300];
        let mut count = 0;
        let mut sequence = [0usize; 7];
        loop {
            let mut rest = Rest::default();
            let mut now = 0u32;
            let mut quiet_run = 0u32;
            for &index in &sequence {
                let before = rest;
                let step = STEPS[index];
                match step {
                    Step::Reply => rest = rest.after(Heard::Reply, now),
                    Step::Silence => rest = rest.after(SILENT, now),
                    Step::Probe => rest = rest.after(probe_of(rest), now),
                    Step::Claim => rest = rest.claimed(now, 3).unwrap_or(rest),
                    Step::Wait(seconds) => now += seconds,
                }
                match step {
                    Step::Reply => {
                        quiet_run = 0;
                        assert_eq!((rest.level, rest.quiet, rest.suspect), (0, 0, false));
                    }
                    Step::Silence | Step::Probe if before.level == 0 && !before.suspect => {
                        quiet_run += 1;
                    }
                    _ => {}
                }
                if rest.suspect && !before.suspect {
                    assert!(quiet_run >= 3, "a suspect before three: {sequence:?}");
                }
                assert!(rest.level <= 4, "{sequence:?}");
                assert!(rest.until <= now + 300, "{sequence:?}");
                if rest.level != before.level && !matches!(step, Step::Reply) {
                    assert_eq!(rest.level, before.level + 1, "{sequence:?}");
                    assert_eq!(rest.until - now, rests_by_level[usize::from(rest.level)]);
                    assert!(
                        matches!(step, Step::Probe) && before.claim != 0,
                        "only a probe rests: {sequence:?}"
                    );
                    quiet_run = 0;
                }
                if matches!(step, Step::Claim) {
                    assert_eq!((rest.level, rest.suspect), (before.level, before.suspect));
                }
            }
            count += 1;
            // The next sequence, counted in base 7.
            let mut digit = 0;
            loop {
                if digit == sequence.len() {
                    assert_eq!(count, 7usize.pow(7));
                    return;
                }
                sequence[digit] += 1;
                if sequence[digit] < STEPS.len() {
                    break;
                }
                sequence[digit] = 0;
                digit += 1;
            }
        }
    }
}
