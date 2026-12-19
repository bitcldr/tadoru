//! The slot that holds the copy of the root that the walk reads in place of the root servers (RFC
//! 8806), and the rules of who puts a copy in force and who takes it out.
//!
//! One task installs: the refresh task of the copies. Each write carries the generation of the
//! local root, which the applier moves at each load of a copy and at each revision of the zone. The
//! slot keeps the highest generation that it saw, from an install or from a withdraw of a
//! revision, so a load that a later revision overtook never puts its copy back. The walk withdraws
//! too, for a reply of the copy that failed validation, but only the copy that it judged: a copy
//! installed since stays.
//!
//! The slot holds the one condition of the use that a writer sets: a copy is installed and not
//! withdrawn. [`LocalRoot::in_force`] reads the others at each use, so a copy whose expiry passes,
//! or whose clock the gate stops trusting, stops at once, before the task wakes. RFC 8806 section
//! 3 asks for that switch to be immediate.

use std::cmp::Ordering;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dns_proto::{RData, Serial};
use tokio::sync::watch;

use super::RootIndex;
use crate::anchors::TrustAnchors;
use crate::serial_time::SerialTime;
use crate::wall::Wall;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The copy of the root that the walk reads in place of the root servers (RFC 8806).
///
/// The binary makes one at the start and hands the same `Arc` to the refresh task and to each
/// walk of a revision whose local root is on and not idle.
pub struct LocalRoot {
    /// What the walk reads at each use, with no lock. Only a writer that holds `book` stores it, so
    /// the two never disagree for a writer.
    now: ArcSwap<Held>,
    /// What the writers keep beside it.
    book: Mutex<Book>,
    /// The count of the failures of a copy that the slot counts, which moves at each one.
    withdraws: watch::Sender<u64>,
}

/// The generation of the local root, which the applier moves at each load of a copy and at each
/// revision that changes the local root. So it orders every load and every such revision in the
/// order of the applier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CopyGeneration(u64);

impl CopyGeneration {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }
}

impl fmt::Display for CopyGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The deadline of a copy, which the SOA timers and EDNS EXPIRE move, read at each use. The binary
/// wraps the deadline of the zone. The slot caps it itself at the earliest expiration of the
/// signatures over the apex SOA and DNSKEY sets of the copy, so no deadline keeps a copy in force
/// once the root no longer signs it.
pub trait CopyExpiry: Send + Sync {
    /// Whether the deadline passed at `now`.
    fn expired(&self, now: SystemTime) -> bool;
}

/// Where the copy of an install comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A load of a copy that a source sent: a new serial, or a full transfer that an operator
    /// asked for. It clears the mark of a copy that the walk withdrew.
    Load,
    /// The copy that the applier already holds, read at a start or where a revision makes the
    /// local root usable again. The copy that the walk withdrew is refused from here.
    Book,
}

/// Why a revision takes the local root out of use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revised {
    /// The revision deletes the zone.
    Deleted,
    /// `zone.toml` turns the zone off.
    Off,
    /// The resolver forwards, so the zone is idle.
    Forwarding,
    /// The resolver does not validate, so the zone is idle.
    NotValidating,
}

/// When and why the walk withdrew a copy: a set that the root signed failed from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawn {
    at: SystemTime,
    detail: Box<str>,
}

impl Withdrawn {
    /// The most bytes of the detail that the slot keeps. A longer detail is cut on a character.
    pub const MAX_DETAIL: usize = 512;

    pub fn new(at: SystemTime, detail: &str) -> Self {
        let mut end = detail.len().min(Self::MAX_DETAIL);
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            at,
            detail: detail.get(..end).unwrap_or_default().into(),
        }
    }

    pub fn at(&self) -> SystemTime {
        self.at
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Why the walk does not read the copy now. The labels are the reasons of the read of the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unused {
    /// `zone.toml` turns the zone off.
    Off,
    /// The resolver forwards.
    Forwarding,
    /// The resolver does not validate, or this walk holds no validator.
    NotValidating,
    /// No copy is installed.
    Unloaded,
    /// The deadline of the copy passed, or the signatures over its apex ended.
    Expired,
    /// A set that the root signed failed from the copy, and no copy loaded since.
    Withdrawn,
    /// The trust anchors hold no key, so nothing can validate a reply of the copy.
    NoAnchor,
    /// The clock gate does not give `Wall::Checked`, so the wall clock can be far behind and an
    /// old copy can look current.
    Clock,
}

impl Unused {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Forwarding => "forwarding",
            Self::NotValidating => "not-validating",
            Self::Unloaded => "unloaded",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
            Self::NoAnchor => "no-anchor",
            Self::Clock => "clock",
        }
    }
}

/// What the walk validates with, read once for one use of the copy.
#[derive(Debug, Clone, Copy)]
pub struct Validating<'a> {
    /// The trust anchors of the root now.
    pub anchors: &'a TrustAnchors,
    /// The verdict of the clock gate now.
    pub wall: Wall,
}

/// A copy in force: the index and the generation of its install.
pub struct Installed {
    index: Arc<RootIndex>,
    expiry: Arc<dyn CopyExpiry>,
    generation: CopyGeneration,
}

impl Installed {
    /// The index that the walk reads. A withdraw of a reply of the copy names this `Arc`.
    pub fn index(&self) -> &Arc<RootIndex> {
        &self.index
    }

    /// The generation of the install, which the walk tags each piece of evidence of the copy with.
    pub fn generation(&self) -> CopyGeneration {
        self.generation
    }

    /// The first condition of the use that fails at `at`, in the order of the reasons of the read.
    fn unused_at(&self, at: SystemTime, validating: Option<Validating<'_>>) -> Option<Unused> {
        if self.expiry.expired(at) || signatures_ended(self.index.signatures_end(), at) {
            return Some(Unused::Expired);
        }
        let Some(validating) = validating else {
            return Some(Unused::NotValidating);
        };
        // A deleted trust point gives no tag, and neither does an empty list. The first makes
        // every answer Indeterminate, so a reply of the copy would go unvalidated.
        if validating.anchors.tags().is_empty() {
            return Some(Unused::NoAnchor);
        }
        match validating.wall {
            Wall::Checked(_) => None,
            Wall::Unconfirmed(_) | Wall::Implausible => Some(Unused::Clock),
        }
    }
}

/// A copy in force at `generation`, for the tests of what carries the copy that a reply came from.
#[cfg(test)]
pub(crate) fn test_copy(generation: CopyGeneration) -> Arc<Installed> {
    Arc::new(Installed {
        index: tests::index(2_026_120_201, 1),
        expiry: tests::far(),
        generation,
    })
}

impl fmt::Debug for Installed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Installed")
            .field("serial", &self.index.serial())
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Why [`LocalRoot::install`] refused a copy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Stale {
    #[error("the copy of generation {given} is behind generation {highest} of the local root")]
    Behind {
        given: CopyGeneration,
        highest: CopyGeneration,
    },
    #[error("generation {generation} of the local root took it out of use")]
    Revised { generation: CopyGeneration },
    #[error(
        "the copy of serial {serial} is the one that the walk withdrew, and no copy loaded since"
    )]
    Withdrawn { serial: Serial },
}

/// What [`LocalRoot::report`] gives: whether the walk reads the copy, why not, and the copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRootReport {
    /// Why the walk does not read the copy now. `None` where it does.
    pub unused: Option<Unused>,
    /// The serial of the copy in force, or of the copy that the walk withdrew. `None` with
    /// neither.
    pub serial: Option<Serial>,
    /// When and why the walk withdrew the copy. `None` where a copy installed since, or where the
    /// walk withdrew none.
    pub withdrawn: Option<Withdrawn>,
    /// When a timed look first found the copy out of use, for a reason that is not of a revision,
    /// with no look in use, off or idle since. `None` otherwise.
    pub out_since: Option<OutSince>,
}

impl LocalRootReport {
    /// Whether the walk reads the copy now.
    pub fn in_use(&self) -> bool {
        self.unused.is_none()
    }
}

/// When a timed look ([`LocalRoot::observe`]) first found the copy out of use: the wall clock of
/// that look, to show, and its monotonic clock, to count how long. A wall clock that jumps moves
/// the first and not the second, so the count stays true. `token` is the token of the use that the
/// look was under: a look under another token starts the count again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutSince {
    pub at: SystemTime,
    pub instant: Instant,
    pub token: u64,
}

/// What the walk reads.
enum Held {
    Installed(Arc<Installed>),
    Empty(Empty),
}

/// Why no copy is installed.
#[derive(Debug, Clone, Copy)]
enum Empty {
    /// No copy came yet, or a revision deleted the zone.
    Unloaded,
    /// The walk withdrew the copy.
    Withdrawn,
    /// A revision took the local root out of use.
    Revised(Revised),
}

impl Empty {
    fn unused(self) -> Unused {
        match self {
            Self::Unloaded | Self::Revised(Revised::Deleted) => Unused::Unloaded,
            Self::Withdrawn => Unused::Withdrawn,
            Self::Revised(Revised::Off) => Unused::Off,
            Self::Revised(Revised::Forwarding) => Unused::Forwarding,
            Self::Revised(Revised::NotValidating) => Unused::NotValidating,
        }
    }
}

/// What the writers keep beside the slot.
#[derive(Default)]
struct Book {
    /// The highest generation of an install or of a withdraw of a revision. `None` before the
    /// first.
    highest: Option<CopyGeneration>,
    /// Whether the last write at `highest` was a withdraw of a revision. One revision cannot both
    /// make the local root usable and take it out of use, so an install at that generation is
    /// refused.
    revised: bool,
    /// The copy that the walk withdrew, where no copy was installed since.
    judged: Option<Judged>,
    /// Each copy whose failure [`LocalRoot::withdraw_judged`] met, held weakly and once each, so a
    /// later failure of it drops nothing again. A copy leaves the list once no walk holds it.
    failed: Vec<Weak<RootIndex>>,
    /// When a timed look first found the copy out of use for a reason that is not of a revision,
    /// where no look since found it in use, off or idle, and no install or withdraw of a revision
    /// came since.
    out_since: Option<OutSince>,
}

/// What [`LocalRoot::withdraw_judged`] met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Met {
    /// The copy in force, which it withdrew.
    InForce,
    /// A copy whose failure an earlier call met: another chase withdrew it, or dropped its links.
    Judged,
    /// A copy that an install or a revision took out of force, whose failure no call met before.
    /// The copy in force stays, and the watch moves, as for a withdraw, so the answers that the
    /// failed copy proved go too.
    Left,
}

/// The copy that the walk withdrew, known by its serial and its ZONEMD records, which the copy of
/// the book still holds until a load replaces it.
struct Judged {
    serial: Serial,
    zonemd: Box<[RData<'static>]>,
    withdrawn: Withdrawn,
}

impl Judged {
    fn of(index: &RootIndex, withdrawn: Withdrawn) -> Self {
        Self {
            serial: index.serial(),
            zonemd: zonemd_of(index),
            withdrawn,
        }
    }

    /// Whether `index` is the copy that the walk withdrew: the same serial and the same ZONEMD.
    fn same(&self, index: &RootIndex) -> bool {
        self.serial == index.serial() && self.zonemd == zonemd_of(index)
    }
}

/// The ZONEMD records of the apex of `index`. Empty where it holds none.
fn zonemd_of(index: &RootIndex) -> Box<[RData<'static>]> {
    index
        .apex_sets()
        .zonemd
        .map(|set| set.rdata().to_vec().into_boxed_slice())
        .unwrap_or_default()
}

/// Whether `at` is past `end`, the earliest expiration of the apex signatures, by serial order. A
/// signature still holds at its expiration (RFC 4035 section 5.3.1). It fails closed: a time before
/// 1970, or one with no serial order to `end`, has ended.
fn signatures_ended(end: SerialTime, at: SystemTime) -> bool {
    let Ok(since) = at.duration_since(UNIX_EPOCH) else {
        return true;
    };
    let now = SerialTime::from_unix(since.as_secs());
    !matches!(now.serial_cmp(end), Some(Ordering::Less | Ordering::Equal))
}

impl LocalRoot {
    /// An empty slot, with no copy and no generation seen.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            now: ArcSwap::from_pointee(Held::Empty(Empty::Unloaded)),
            book: Mutex::new(Book::default()),
            withdraws: watch::Sender::new(0),
        })
    }

    /// The count of the failures of a copy that the slot counts: each withdraw of the copy in
    /// force, and the first failure of a copy that left force by an install or a revision. Each
    /// move asks the binary to flush the answer cache, as a change of the anchors does, and to try
    /// to delete the cache snapshot. A cache write that passed its check of the flushes before the
    /// flush can still land once after it, and a later snapshot can save that answer.
    pub fn withdraws(&self) -> watch::Receiver<u64> {
        self.withdraws.subscribe()
    }

    /// Put `index` in force with `generation`, with `expiry` as its deadline.
    ///
    /// Refused where the slot saw a higher generation, or a withdraw of a revision at this one.
    /// Refused too where `origin` is the book and `index` is the copy that the walk withdrew. A
    /// load clears that mark, and so does any install that goes in. Such a refusal at a generation
    /// above the highest one takes that generation, and the slot says again that the walk
    /// withdrew the copy: the revision that made the local root usable again is newer than the
    /// reason that a revision before it left.
    pub fn install(
        &self,
        index: Arc<RootIndex>,
        expiry: Arc<dyn CopyExpiry>,
        generation: CopyGeneration,
        origin: Origin,
    ) -> Result<(), Stale> {
        let mut book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(highest) = book.highest {
            match generation.cmp(&highest) {
                Ordering::Less => {
                    return Err(Stale::Behind {
                        given: generation,
                        highest,
                    });
                }
                Ordering::Equal if book.revised => return Err(Stale::Revised { generation }),
                Ordering::Equal | Ordering::Greater => {}
            }
        }
        if origin == Origin::Book
            && let Some(judged) = &book.judged
            && judged.same(&index)
        {
            let serial = judged.serial;
            if book.highest.is_none_or(|highest| generation > highest) {
                book.highest = Some(generation);
                book.revised = false;
                self.now.store(Arc::new(Held::Empty(Empty::Withdrawn)));
            }
            return Err(Stale::Withdrawn { serial });
        }
        book.highest = Some(generation);
        book.revised = false;
        book.judged = None;
        book.out_since = None;
        let installed = Installed {
            index,
            expiry,
            generation,
        };
        self.now
            .store(Arc::new(Held::Installed(Arc::new(installed))));
        Ok(())
    }

    /// Take the copy out of force for a revision of `generation`. A withdraw of a generation below
    /// the highest seen changes nothing: a later load or revision already decided the slot, and a
    /// walk of the older revision no longer holds it. The mark of a copy that the walk withdrew
    /// stays while the zone is off or idle, so the book does not put it back. A deleted zone keeps
    /// no mark: its copy leaves the book, and its report is that of a slot with no copy.
    pub fn withdraw_for(&self, generation: CopyGeneration, reason: Revised) {
        let mut book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        if book.highest.is_some_and(|highest| generation < highest) {
            return;
        }
        book.highest = Some(generation);
        book.revised = true;
        book.out_since = None;
        if reason == Revised::Deleted {
            book.judged = None;
        }
        self.now
            .store(Arc::new(Held::Empty(Empty::Revised(reason))));
    }

    /// Take `judged` out of force, where it is still the copy in force, and move the count of
    /// [`LocalRoot::withdraws`]. A copy installed since stays, and the walk then asks again with
    /// it. What it met:
    ///
    /// - The copy in force, which it withdraws, whatever an earlier call met. A copy installed
    ///   again after its failure is withdrawn again.
    /// - A copy whose failure an earlier call met. Nothing moves.
    /// - A copy that left force by an install or a revision, met now for the first time, whose
    ///   links nobody dropped yet. The copy in force stays, and the count moves, so the binary
    ///   flushes what the failed copy proved.
    ///
    /// So each copy moves the count once, but for a copy installed again.
    pub(crate) fn withdraw_judged(&self, judged: &Arc<RootIndex>, reason: Withdrawn) -> Met {
        let mut book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        let held = self.now.load();
        let in_force =
            matches!(&**held, Held::Installed(installed) if Arc::ptr_eq(&installed.index, judged));
        // A copy that no walk holds any more fails no more.
        book.failed.retain(|failed| failed.strong_count() > 0);
        let met = book
            .failed
            .iter()
            .any(|failed| std::ptr::eq(failed.as_ptr(), Arc::as_ptr(judged)));
        if !met {
            book.failed.push(Arc::downgrade(judged));
        }
        let met = match (in_force, met) {
            (true, _) => {
                book.judged = Some(Judged::of(judged, reason));
                self.now.store(Arc::new(Held::Empty(Empty::Withdrawn)));
                Met::InForce
            }
            (false, true) => return Met::Judged,
            (false, false) => Met::Left,
        };
        // The watch wakes its receivers, so it moves once the lock of the writers is free.
        drop(held);
        drop(book);
        self.withdraws
            .send_modify(|count| *count = count.wrapping_add(1));
        met
    }

    /// The copy in force at `at`, or the first condition of its use that fails: a copy is
    /// installed and not withdrawn, its expiry has not passed, the walk validates, the trust
    /// anchors hold a key, and the clock gate gives `Wall::Checked`. `validating` is `None` for a
    /// walk that holds no validator.
    pub fn in_force(
        &self,
        at: SystemTime,
        validating: Option<Validating<'_>>,
    ) -> Result<Arc<Installed>, Unused> {
        match &**self.now.load() {
            Held::Empty(empty) => Err(empty.unused()),
            Held::Installed(installed) => match installed.unused_at(at, validating) {
                Some(unused) => Err(unused),
                None => Ok(Arc::clone(installed)),
            },
        }
    }

    /// What the read of the zone shows at `at`: whether the walk reads the copy, why not, its
    /// serial, and the withdraw of the walk. It changes nothing, so a look of the slot that is not
    /// at a time of the clock, such as at `UNIX_EPOCH`, can ask it. [`LocalRoot::observe`] is the
    /// look that counts the time out of use.
    pub fn report(&self, at: SystemTime, validating: Option<Validating<'_>>) -> LocalRootReport {
        let book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        Self::reported(&book, &self.now.load(), at, validating)
    }

    /// [`LocalRoot::report`] at `at`, the wall clock, and `now`, the monotonic clock of the same
    /// moment, which also keeps when the copy went out of use. `usable` is the token of the use
    /// where the revision in force makes the local root usable, and `None` where it is off or
    /// idle, which is a choice of the operator and counts no time. Under a usable revision, a look
    /// out of use for any reason sets the time, a reason of a revision before that the slot still
    /// holds among them. A look under another token starts the count again, so a root turned off
    /// and on, which moves the token, starts from its own first look. A look in use clears the
    /// time, and so do an install and a withdraw of a revision. Only a look at the time of the
    /// clock calls it: the read of the zone and the turn of the refresh task.
    pub fn observe(
        &self,
        at: SystemTime,
        now: Instant,
        validating: Option<Validating<'_>>,
        usable: Option<u64>,
    ) -> LocalRootReport {
        let mut book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        let mut report = Self::reported(&book, &self.now.load(), at, validating);
        book.out_since = match (report.unused, usable) {
            (Some(_), Some(token)) => match book.out_since {
                Some(since) if since.token == token => Some(since),
                Some(_) | None => Some(OutSince {
                    at,
                    instant: now,
                    token,
                }),
            },
            (None, _) | (Some(_), None) => None,
        };
        report.out_since = book.out_since;
        report
    }

    /// The report of `book` and `held` at `at`.
    fn reported(
        book: &Book,
        held: &Held,
        at: SystemTime,
        validating: Option<Validating<'_>>,
    ) -> LocalRootReport {
        let (unused, serial) = match held {
            Held::Installed(installed) => (
                installed.unused_at(at, validating),
                Some(installed.index.serial()),
            ),
            Held::Empty(empty) => (
                Some(empty.unused()),
                book.judged.as_ref().map(|judged| judged.serial),
            ),
        };
        LocalRootReport {
            unused,
            serial,
            withdrawn: book.judged.as_ref().map(|judged| judged.withdrawn.clone()),
            out_since: book.out_since,
        }
    }
}

impl fmt::Debug for LocalRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("LocalRoot");
        match &**self.now.load() {
            Held::Installed(installed) => debug.field("installed", installed),
            Held::Empty(empty) => debug.field("empty", empty),
        };
        debug.finish_non_exhaustive()
    }
}
