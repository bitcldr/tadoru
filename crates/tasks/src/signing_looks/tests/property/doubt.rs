//! When the server refuses to sign because the wall clock went back: a copy of the rule that is of the
//! test alone. Each time is in minutes. Two ticks are an hour apart at least, and each step of the wall
//! is an hour at least.

use super::truth::Minutes;

/// The time without a step that ends a doubt.
const QUIET: i64 = 60;

fn signed(minutes: Minutes) -> i64 {
    i64::try_from(minutes).unwrap()
}

/// The times of the clock of the server.
#[derive(Debug, Default)]
pub(super) struct Doubt {
    /// The wall clock less the true time.
    wall: i64,
    /// The clock of the server less the true time. It never goes back but at the end of a hold.
    line: i64,
    /// The time that the file of the clock has.
    file: i64,
    /// The time at which a hold began, and the true time from which its quiet hour counts.
    hold: Option<(i64, i64)>,
    /// The time of the file at the start of the server, until a quiet hour ends the outage.
    outage: Option<i64>,
    /// The wall stepped since the last tick.
    has_stepped: bool,
    /// The wall went back, or it was behind the file at the start.
    is_back: bool,
    /// The true time of the tick from which the quiet hour of the signatures counts.
    quiet_from: Option<i64>,
}

impl Doubt {
    /// Whether the server refuses to sign.
    pub(super) fn refuses(&self) -> bool {
        self.is_back
    }

    /// The wall steps by `by`.
    pub(super) fn step(&mut self, by: i64) {
        self.wall += by;
        self.has_stepped = true;
        self.is_back |= by < 0;
    }

    fn write(&mut self, now: i64) {
        self.file = self.outage.unwrap_or(now + self.line);
    }

    /// A clean stop. A process that dies does not come here.
    pub(super) fn stop(&mut self, now: Minutes) {
        self.write(signed(now));
    }

    /// A start, after a clean stop or not.
    pub(super) fn start(&mut self, now: Minutes, was_clean: bool) {
        let now = signed(now);
        let wall = now + self.wall;
        let begins = self.file.max(wall);
        let known = self
            .hold
            .map_or(self.file, |(since, _)| since.max(self.file));
        self.is_back = known > wall;
        let is_held = self.hold.is_some() || !was_clean || self.file > wall;
        self.hold = is_held.then(|| (self.hold.map_or(begins, |(since, _)| since), now));
        self.outage = (self.file < begins).then_some(self.file);
        self.line = begins - now;
        (self.has_stepped, self.quiet_from) = (false, None);
        self.write(now);
    }

    /// One tick of the clock.
    pub(super) fn tick(&mut self, now: Minutes) {
        let now = signed(now);
        let is_quiet = |from: i64| now - from >= QUIET;
        if std::mem::take(&mut self.has_stepped) {
            let since = self.hold.map_or(now + self.line, |(since, _)| since);
            self.hold = Some((since, now));
            self.quiet_from = None;
        } else if self.hold.is_none_or(|(_, from)| is_quiet(from)) {
            (self.hold, self.outage, self.line) = (None, None, self.wall);
        }
        self.write(now);
        let from = *self.quiet_from.get_or_insert(now);
        if self.hold.is_none() && is_quiet(from) {
            (self.is_back, self.quiet_from) = (false, None);
        }
    }
}
