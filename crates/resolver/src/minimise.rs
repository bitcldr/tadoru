//! How much of the name each server on the way down is told.
//!
//! The walk stops telling every server the whole name. It asks each one only as much as that
//! server can answer about, which is one label past the zone it holds, and the real question goes
//! only to the zone that holds the name. That is RFC 9156, and this module is the part of it with
//! no IO: which name the next query carries. See
//! `docs/05-recursive-resolver/03-qname-minimization.md`.

use dns_proto::{Name, RecordType};

/// Whether the walk shortens the names it sends, and what it does when a server answers a short
/// name wrongly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Shorten, and where a server denies a short name, ask the whole name once at the same zone.
    /// A name in the middle of a chain often exists only because something below it does, and
    /// some servers answer NXDOMAIN for it. Believing that makes a zone unreachable through this
    /// server while it works through every other.
    #[default]
    Relaxed,
    /// Shorten, and never send the whole name to a server that has not earned it. A zone whose
    /// servers deny a name in the middle of a chain stays unreachable.
    Strict,
    /// Send the whole name to every server, which is what the walk did before this module.
    Off,
}

/// The schedule of shortened names, and the type every one of them carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Minimiser {
    mode: Mode,
    /// At most this many steps for one resolution, whatever the label count is. RFC 9156 section
    /// 2.3 recommends 10.
    max_steps: u8,
    /// How many of those steps add a single label. The document calls 4 a good value.
    one_label_steps: u8,
    /// The type every shortened query carries, fixed rather than copied from the client's
    /// question (RFC 9156 section 2.1). A type copied from the question leaks the thing this
    /// hides. A is the least likely to upset a middlebox, and it blends into the traffic of
    /// resolvers that do not shorten.
    qtype: RecordType,
}

impl Default for Minimiser {
    fn default() -> Self {
        Self::new(Mode::default())
    }
}

impl Minimiser {
    /// The schedule RFC 9156 section 2.3 recommends, in `mode`.
    pub const fn new(mode: Mode) -> Self {
        Self {
            mode,
            max_steps: 10,
            one_label_steps: 4,
            qtype: RecordType::A,
        }
    }

    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// The type a shortened query carries.
    pub const fn qtype(&self) -> RecordType {
        self.qtype
    }

    /// The next name to send, or `None` where the real question goes out instead.
    ///
    /// `ancestor` is the zone whose servers are asked, `name` is the name the walk resolves, and
    /// `sent` is how many shortened queries this resolution already sent. The real question goes
    /// out where the next name would be the name itself.
    ///
    /// A type that lives in the parent zone, which is DS, needs nothing here. RFC 9156 section 3
    /// stops its shortening one label short, and that is where the walk's ancestor already is: the
    /// store answers a DS question from the parent (`01-iterative-resolution.md`). So the name one
    /// label short is still asked about, and its referral takes the real question to the parent.
    /// The first version stopped the shortening there as well, and then the zone above the parent
    /// heard the whole name. Found by review.
    ///
    /// The walk passes an ancestor the store found for this name, so `name` is always below it.
    /// Where it is not, this answers `None` like any finished schedule.
    ///
    /// The first steps add one label each. Once they are spent, the labels left are spread over
    /// the steps left, with the larger steps last, so 18 hidden labels go out as 1, 1, 1, 1, 2, 2,
    /// 2, 2, 3, 3 (RFC 9156 section 2.3). A step never ends on a label that starts with `_`. Such
    /// a label names a protocol rather than something somebody typed, so it hides nothing, and it
    /// goes out with the label below it.
    pub fn next(&self, ancestor: &Name<'_>, name: &Name<'_>, sent: u8) -> Option<Name<'static>> {
        if self.mode == Mode::Off || !name.is_subdomain_of(ancestor) {
            return None;
        }
        let target = name.label_count();
        let known = ancestor.label_count();
        let hidden = target.checked_sub(known).filter(|hidden| *hidden > 0)?;
        let steps_left = usize::from(self.max_steps.saturating_sub(sent)).max(1);
        let step = match sent < self.one_label_steps {
            true => 1,
            false => (hidden / steps_left).max(1),
        };
        let mut labels = known + step;
        // A protocol label goes out with the label below it, as long as that label is not the
        // name itself.
        while labels < target && first_label_is_protocol(&suffix(name, labels)) {
            labels += 1;
        }
        (labels < target).then(|| suffix(name, labels))
    }
}

/// The last `labels` labels of `name`, as a name of its own.
fn suffix(name: &Name<'_>, labels: usize) -> Name<'static> {
    let mut at = name.clone().into_owned();
    while at.label_count() > labels {
        match at.parent() {
            Some(up) => at = up.into_owned(),
            None => break,
        }
    }
    at
}

/// Whether the first label of `name` starts with `_`, which marks a protocol label such as
/// `_tcp` or `_dmarc`.
fn first_label_is_protocol(name: &Name<'_>) -> bool {
    name.labels()
        .next()
        .is_some_and(|label| label.first() == Some(&b'_'))
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    >,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>,
    > {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The most shortened names [`Disbelieved`] holds. The same bound as the lame table of
/// `05-ns-selection.md`: a homelab meets a few dozen, and a namespace built to fill it costs one
/// query per name it pushed out.
const MOST_DISBELIEVED: usize = 4096;

/// The shortened names whose denial the `relaxed` mode disbelieved, per zone, until the denial's
/// own lifetime ends.
///
/// The mode stores no such denial in the cache, because it does not believe it. Without this, the
/// next name under the same shortened name asked it again before the whole name, which is one
/// wasted query per name. A packet capture of the phase 05 exit check showed it. With a name
/// held here, the walk sends the whole name at once.
#[derive(Debug, Default)]
pub(crate) struct Disbelieved {
    held: std::sync::Mutex<std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>,
}

impl Disbelieved {
    /// Hold `child`, which `zone` denied, until `until`.
    pub(crate) fn note(&self, zone: &Name<'_>, child: &Name<'_>, until: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut held = self.lock();
        if held.len() >= MOST_DISBELIEVED {
            held.retain(|_, ends| *ends > now);
        }
        if held.len() >= MOST_DISBELIEVED
            && let Some(soonest) = held
                .iter()
                .min_by_key(|(_, ends)| **ends)
                .map(|(key, _)| key.clone())
        {
            held.remove(&soonest);
        }
        held.insert(
            (zone.clone().into_owned(), child.clone().into_owned()),
            until,
        );
    }

    /// Whether `zone` denied `child` and the denial still lives.
    pub(crate) fn holds(&self, zone: &Name<'_>, child: &Name<'_>, now: std::time::Instant) -> bool {
        let key = (zone.clone().into_owned(), child.clone().into_owned());
        self.lock().get(&key).is_some_and(|until| *until > now)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(Name<'static>, Name<'static>), std::time::Instant>>
    {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// Every name the schedule sends, from `ancestor` down, with no referral on the way.
    fn schedule(minimiser: &Minimiser, ancestor: &str, target: &str) -> Vec<String> {
        let (ancestor, target) = (name(ancestor), name(target));
        let mut sent = Vec::new();
        // Each shortened query that is answered with a referral makes its name the next ancestor,
        // which is the only way one shortened query follows another.
        let mut at = ancestor.clone();
        for step in 0..=u8::MAX {
            let Some(next) = minimiser.next(&at, &target, step) else {
                break;
            };
            sent.push(next.to_string());
            at = next;
        }
        sent
    }

    fn widths(sent: &[String], ancestor: usize) -> Vec<usize> {
        let mut previous = ancestor;
        sent.iter()
            .map(|text| {
                let labels = name(text).label_count();
                let width = labels - previous;
                previous = labels;
                width
            })
            .collect()
    }

    #[test]
    fn four_labels_below_the_ancestor_go_out_one_at_a_time() {
        let sent = schedule(&Minimiser::default(), ".", "a.b.example.com");
        assert_eq!(sent, ["com.", "example.com.", "b.example.com."]);
    }

    /// The example of RFC 9156 section 2.3: 18 hidden labels, of which the last step is the real
    /// question.
    #[test]
    fn eighteen_labels_go_out_as_the_document_says() {
        let labels: Vec<String> = (0..18).map(|index| format!("l{index}")).collect();
        let target = labels.join(".");
        let sent = schedule(&Minimiser::default(), ".", &target);
        let mut steps = widths(&sent, 0);
        steps.push(18 - name(sent.last().unwrap()).label_count());
        assert_eq!(steps, [1, 1, 1, 1, 2, 2, 2, 2, 3, 3]);
    }

    #[test]
    fn a_name_at_or_one_below_the_ancestor_needs_no_step() {
        let minimiser = Minimiser::default();
        assert_eq!(
            minimiser.next(&name("example.com"), &name("example.com"), 0),
            None
        );
        assert_eq!(
            minimiser.next(&name("example.com"), &name("www.example.com"), 0),
            None
        );
    }

    /// A DS question goes to the parent's servers, and the walk starts it there. The name one
    /// label short is still asked about on the way, so no zone above the parent hears the whole
    /// name. Found by review.
    #[test]
    fn a_ds_question_is_shortened_like_any_other() {
        let sent = schedule(&Minimiser::default(), ".", "www.example.com");
        assert_eq!(sent, ["com.", "example.com."]);
    }

    /// A step never ends on a label that starts with `_`. Under `example.org` the name costs two
    /// steps rather than three: `mail.example.org`, then the whole name.
    #[test]
    fn a_protocol_label_goes_out_with_the_label_below() {
        let sent = schedule(
            &Minimiser::default(),
            "example.org",
            "_25._tcp.mail.example.org",
        );
        assert_eq!(sent, ["mail.example.org."]);
        let at_root = schedule(&Minimiser::default(), ".", "_dmarc.example.org");
        assert_eq!(
            at_root,
            ["org.", "example.org."],
            "_dmarc goes out only in the real question"
        );
    }

    /// Past the step bound, the real question goes out, whatever is left.
    #[test]
    fn past_the_bound_the_real_question_goes_out() {
        let minimiser = Minimiser::default();
        let target = name("a.b.c.d.e.f.g.h.i.j.k.l.m.n.example");
        // The tenth step is the real question, whatever is left: RFC 9156 counts it among the ten.
        assert_eq!(minimiser.next(&Name::root(), &target, 9), None);
        assert_eq!(minimiser.next(&Name::root(), &target, 10), None);
        assert_eq!(minimiser.next(&Name::root(), &target, u8::MAX), None);
        let eighth = minimiser
            .next(&Name::root(), &target, 8)
            .expect("a step before the last");
        assert!(eighth.label_count() < target.label_count());
        let longest = (0..127).map(|_| "a").collect::<Vec<_>>().join(".");
        let sent = schedule(&minimiser, ".", &longest);
        assert!(
            sent.len() < 10,
            "{} shortened queries for 127 labels",
            sent.len()
        );
        assert_eq!(
            minimiser.next(&name("example.org"), &name("www.example.com"), 0),
            None
        );
    }

    #[test]
    fn the_step_count_never_passes_the_bound() {
        let labels: Vec<String> = (0..60).map(|index| format!("l{index}")).collect();
        let target = labels.join(".");
        let sent = schedule(&Minimiser::default(), ".", &target);
        assert!(sent.len() < 10, "{} shortened queries", sent.len());
    }

    #[test]
    fn off_sends_the_whole_name() {
        let minimiser = Minimiser::new(Mode::Off);
        assert_eq!(
            minimiser.next(&Name::root(), &name("a.b.example.com"), 0),
            None
        );
    }

    /// The type on the wire is the fixed one, whatever the client asked for.
    #[test]
    fn the_type_is_fixed() {
        assert_eq!(Minimiser::default().qtype(), RecordType::A);
    }
}
