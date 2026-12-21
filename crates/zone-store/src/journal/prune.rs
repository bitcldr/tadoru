//! What the prune of a journal does with a zone at a tick: the new header base, the rules that
//! leave a zone alone, the due rule, the yield, and the order of the zones.
//!
//! It reads no file, no database and no clock. Its caller reads the kept revisions, the ledger,
//! the header of the file and what the server holds of the zone, and the timer acts on the answer.
//! The base follows `chain`, so the prune and every reader of the marks agree on which journal is
//! current and where each revision replays from.

use std::time::{Duration, Instant};

use tadoru_core::Revision;
use zone::journal::Header;

use super::chain::{Recorded, Standing, chain};

/// More transactions than this after the base of a zone make it due for a checkpoint.
pub const CHECKPOINT_TRANSACTIONS: u64 = 1_000;

/// More bytes of transactions than this after the base of a zone make it due for a checkpoint.
pub const CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024;

/// A due zone gives way to waiting updates for at most this many seconds.
pub const CHECKPOINT_WAIT_SECONDS: u64 = 600;

/// More dropped frames than this make a zone due: the number that the checkpoint holds.
pub const DUE_FRAMES: u64 = CHECKPOINT_TRANSACTIONS;

/// More dropped octets than this make a zone due: the number that the checkpoint holds.
pub const DUE_OCTETS: u64 = CHECKPOINT_BYTES;

/// How long a due zone gives way to waiting updates at most: the wait of a checkpoint.
pub const YIELD: Duration = Duration::from_secs(CHECKPOINT_WAIT_SECONDS);

/// What a kept revision says of the zone, as its record reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// The record reads, and gives the standing of the zone in the revision.
    Read {
        revision: Revision,
        standing: Standing,
    },
    /// The record of the revision does not read, a read error included.
    Unread { revision: Revision },
}

/// The record of a kept revision did not read, so the tick prunes nothing: every way of not
/// knowing what to keep deletes nothing, as in `ConfigManager::prune`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the record of kept revision {revision} does not read, so no journal is pruned at this tick"
)]
pub struct Unread {
    pub revision: Revision,
}

/// What the server holds of a zone at the tick, for the gates of the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// The zone is held stopped, lost, or at its files.
    pub held: bool,
    /// The head of the zone did not settle.
    pub unsettled: bool,
    /// A command at `received` names the zone, or a command at `received` names no zone, which
    /// holds every zone.
    pub waiting: bool,
    /// The zone has `pending.jnl`.
    pub pending: bool,
    /// The ledger records the journal of the file in place.
    pub in_place: bool,
}

/// Why the prune leaves a zone alone at a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// The zone is held stopped, lost, or at its files.
    Held,
    /// Its head did not settle.
    Unsettled,
    /// A command at `received` can still need its frames.
    Waiting,
    /// A thaw or a base waits in `pending.jnl`.
    Pending,
    /// The ledger does not record the journal of the file in place.
    NotInPlace,
    /// The running revision gives the zone no anchor, such as a listed zone with no remake.
    NoAnchor,
    /// The file is not the current journal of the chain under the running revision.
    NotCurrent,
    /// The header base of the file is below the base that the ledger records, or the same with
    /// another checksum, which the rule of the header base reads as damage. The start stops such a
    /// zone.
    Broken,
    /// The journals of the ledger, or the header of the file, did not read, so the caller has no
    /// chain to give [`plan`], and leaves the zone alone. A plan of part of the ledger can lose
    /// the anchor of a revision, and so its floor. The other zones of the tick go on.
    Unread,
}

/// What the prune does with one zone at a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// Leave the zone alone.
    Left(Left),
    /// The new header base of `journal`, with what it drops. `due` says whether the dropped part
    /// passes the numbers that the checkpoint holds.
    Base {
        journal: [u8; 16],
        base: u64,
        frames: u64,
        octets: u64,
        due: bool,
    },
}

/// A zone that the timer reads for its prune.
#[derive(Debug, Clone, Copy)]
pub struct Zone<'a> {
    pub name: &'a str,
    /// The revision that runs. It is one of `kept`.
    pub running: Revision,
    /// Every kept revision: each revision directory on the disk, but for those of revisions that
    /// never ran.
    pub kept: &'a [Kept],
    /// The journals that the ledger records, in the order of recording.
    pub ledger: &'a [Recorded<'a>],
    /// The header of the file of the zone.
    pub file: &'a Header,
    pub now: Now,
}

/// The plan of the prune for `zone`. `octets(sequence)` gives the octets of the frames of the file
/// at or below `sequence`, past its header.
///
/// The caller gives every journal of the zone that the ledger records, and the header of the
/// file. Where either does not read, it calls nothing, and leaves the zone alone with
/// [`Left::Unread`].
///
/// B' is the lowest floor of the chain of the journal of the file under each kept revision whose
/// chain holds that journal, and the lowest base mark of such a revision that counts for it. It is
/// never below the header base of the file. A remake after the anchor of a kept revision is the
/// floor of that revision, so it drops nothing. A kept revision whose record does not read is an
/// error for the whole tick.
pub fn plan(zone: &Zone<'_>, octets: impl Fn(u64) -> u64) -> Result<Plan, Unread> {
    if let Some(Kept::Unread { revision }) = zone
        .kept
        .iter()
        .find(|kept| matches!(kept, Kept::Unread { .. }))
    {
        return Err(Unread {
            revision: *revision,
        });
    }
    let now = zone.now;
    let gate = [
        (now.held, Left::Held),
        (now.unsettled, Left::Unsettled),
        (now.waiting, Left::Waiting),
        (now.pending, Left::Pending),
        (!now.in_place, Left::NotInPlace),
    ];
    if let Some((_, left)) = gate.iter().find(|(closed, _)| *closed) {
        return Ok(Plan::Left(*left));
    }
    let standing = |revision: u64| {
        zone.kept.iter().find_map(|kept| match kept {
            Kept::Read {
                revision: kept,
                standing,
            } if *kept == revision => Some(standing),
            _ => None,
        })
    };
    // The running revision is kept. A list without it is a record nobody read.
    let Some(running) = standing(zone.running.value()) else {
        return Err(Unread {
            revision: zone.running,
        });
    };
    let Some(current) = chain(
        zone.name,
        zone.running,
        running,
        zone.ledger,
        Some(zone.file),
    ) else {
        return Ok(Plan::Left(Left::NoAnchor));
    };
    let journal = zone.file.id.octets();
    if current.current() != journal {
        return Ok(Plan::Left(Left::NotCurrent));
    }
    let mut base = current.floor().sequence;
    for kept in zone.kept {
        let Kept::Read { revision, standing } = kept else {
            continue;
        };
        // A kept revision that gives the zone no anchor needs no frame: a rollback to it lists
        // the zone, which serves its files with no replay. One whose chain does not
        // reach the journal of the file replays none of its frames.
        let Some(under) = chain(zone.name, *revision, standing, zone.ledger, Some(zone.file))
        else {
            continue;
        };
        if !under.journals().contains(&journal) {
            continue;
        }
        base = base.min(under.floor().sequence);
        if let Standing::Marked(mark) = standing
            && under.counts(mark.journal, mark.sequence)
        {
            base = base.min(mark.sequence);
        }
    }
    let base = base.max(zone.file.base);
    let frames = base - zone.file.base;
    let octets = if frames == 0 { 0 } else { octets(base) };
    Ok(Plan::Base {
        journal,
        base,
        frames,
        octets,
        due: frames > DUE_FRAMES || octets > DUE_OCTETS,
    })
}

/// Whether a due zone gives way to waiting updates: where `busy` says that updates wait, for up to
/// [`YIELD`] after it became due, and no longer once its dropped part passes twice those numbers,
/// as a checkpoint gives way. With nothing waiting, it never gives way.
pub fn gives_way(busy: bool, waited: Duration, frames: u64, octets: u64) -> bool {
    busy && waited < YIELD && frames <= 2 * DUE_FRAMES && octets <= 2 * DUE_OCTETS
}

/// A zone that is due, for the order of a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due<'a> {
    pub name: &'a str,
    /// When it became due, by the clock of the process, which no change of the wall clock moves.
    /// Review found an order by the wall clock that a clock set back turned around.
    pub since: Instant,
    /// Its prune gave up a tick, because a stream of updates outran the copy.
    pub gave_up: bool,
    /// Its copy found damage that lasts, so it goes behind every zone with none.
    pub damaged: bool,
    /// The frames and the octets that its plan drops.
    pub frames: u64,
    pub octets: u64,
}

/// The zone that the tick takes at `at`: in the fair order, the first that does not give way to
/// waiting updates ([`gives_way`]), or `None` where each one gives way. The fair order takes the
/// zones whose journal holds no damage before those that do, then the zones whose prune never gave
/// up a tick before those that did, each part the one due longest first, and the name breaks a
/// tie. So a damaged zone, or one that its updates outrun, does not hold off the others, and the
/// order does not depend on the order of the list. The checkpoint tick passes
/// over a zone that gives way the same way.
pub fn next<'a>(due: &[Due<'a>], busy: bool, at: Instant) -> Option<Due<'a>> {
    let mut order: Vec<Due<'a>> = due.to_vec();
    order.sort_by_key(|zone| (zone.damaged, zone.gave_up, zone.since, zone.name));
    order.into_iter().find(|zone| {
        !gives_way(
            busy,
            at.saturating_duration_since(zone.since),
            zone.frames,
            zone.octets,
        )
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::JournalMark;
    use super::*;
    use zone::ZoneId;
    use zone::journal::{JournalId, Replacement};

    const ZONE: &str = "a-test";

    const OPEN: Now = Now {
        held: false,
        unsettled: false,
        waiting: false,
        pending: false,
        in_place: true,
    };

    fn row(
        id: u8,
        revision: u64,
        base: u64,
        replaces: Option<(u8, u64)>,
        remake: bool,
    ) -> Recorded<'static> {
        Recorded {
            id: [id; 16],
            zone: Some(ZONE),
            base,
            base_checksum: [u8::try_from(base % 256).unwrap(); 32],
            remake,
            first_revision: Some(Revision::new(revision)),
            replaces: replaces.map(|(from, at)| ([from; 16], at)),
        }
    }

    fn header(row: &Recorded<'_>) -> Header {
        let replacement = row.replaces.map(|(from, at)| match row.remake {
            true => Replacement::Remake {
                from: Some(JournalId::new(from)),
            },
            false => Replacement::Cut {
                at,
                from: JournalId::new(from),
            },
        });
        Header {
            zone: ZoneId::new(ZONE).unwrap(),
            id: JournalId::new(row.id),
            base: row.base,
            base_checksum: row.base_checksum,
            replacement,
        }
    }

    fn marked(id: u8, sequence: u64) -> Standing {
        Standing::Marked(JournalMark {
            journal: [id; 16],
            sequence,
            checksum: [7; 32],
        })
    }

    fn read(revision: u64, standing: Standing) -> Kept {
        Kept::Read {
            revision: Revision::new(revision),
            standing,
        }
    }

    /// Each frame is 100 octets.
    fn octets(base: u64) -> impl Fn(u64) -> u64 {
        move |sequence| (sequence - base) * 100
    }

    fn plan_with(kept: &[Kept], running: u64, ledger: &[Recorded<'_>], file: &Header) -> Plan {
        let zone = Zone {
            name: ZONE,
            running: Revision::new(running),
            kept,
            ledger,
            file,
            now: OPEN,
        };
        plan(&zone, octets(file.base)).unwrap()
    }

    fn plan_of(
        kept: &[Kept],
        running: u64,
        ledger: &[Recorded<'_>],
        now: Now,
    ) -> Result<Plan, Unread> {
        let file = header(ledger.last().unwrap());
        let zone = Zone {
            name: ZONE,
            running: Revision::new(running),
            kept,
            ledger,
            file: &file,
            now,
        };
        plan(&zone, octets(file.base))
    }

    fn base_of(plan: Result<Plan, Unread>) -> (u64, bool) {
        match plan {
            Ok(Plan::Base { base, due, .. }) => (base, due),
            other => panic!("no base: {other:?}"),
        }
    }

    /// The first journal of a zone, made under a revision that neither marks nor lists it, has
    /// its anchor at its base. While that revision is kept, the prune drops nothing, though a later
    /// revision marks the journal past 1,000 frames. Once it is gone, the mark is the base, and
    /// the zone is due. Review found the base marks alone dropping what that revision replays.
    #[test]
    fn the_first_journal_keeps_its_frames_while_its_revision_is_kept() {
        let ledger = [row(1, 1, 0, None, false)];
        let kept = [read(1, Standing::Neither), read(2, marked(1, 1_001))];
        assert_eq!(base_of(plan_of(&kept, 2, &ledger, OPEN)), (0, false));
        assert_eq!(
            base_of(plan_of(&kept[1..], 2, &ledger, OPEN)),
            (1_001, true)
        );
    }

    /// The running revision neither marks nor lists the zone, whose journal it made: its anchor is
    /// the header base of that journal, so the prune drops nothing until a checkpoint marks it. A
    /// running revision that lists the zone, with a remake made under it, anchors at the base of
    /// the remake.
    #[test]
    fn a_running_revision_with_no_mark_anchors_at_its_journal() {
        let ledger = [
            row(1, 1, 0, None, false),
            row(2, 3, 400, Some((1, 0)), true),
        ];
        for standing in [Standing::Neither, Standing::Listed] {
            let kept = [read(3, standing)];
            assert_eq!(base_of(plan_of(&kept, 3, &ledger, OPEN)), (400, false));
        }
    }

    /// A kept revision that lists the zone, with a remake made under it whose base an earlier
    /// prune raised, holds the base back at that base, below a later mark.
    #[test]
    fn a_kept_listed_revision_holds_its_remake() {
        let ledger = [
            row(1, 1, 0, None, false),
            row(2, 2, 400, Some((1, 0)), true),
            row(3, 3, 400, Some((2, 900)), false),
        ];
        let kept = [read(2, Standing::Listed), read(4, marked(3, 1_700))];
        assert_eq!(base_of(plan_of(&kept, 4, &ledger, OPEN)), (400, false));
        assert_eq!(
            base_of(plan_of(&kept[1..], 4, &ledger, OPEN)),
            (1_700, true)
        );
    }

    /// A revision that made two journals with no link between them anchors at the one that the
    /// file holds.
    #[test]
    fn of_two_roots_the_file_holds_the_anchor() {
        let ledger = [row(1, 2, 0, None, false), row(2, 2, 300, None, true)];
        let kept = [read(2, Standing::Neither), read(3, marked(2, 900))];
        assert_eq!(base_of(plan_of(&kept, 3, &ledger, OPEN)), (300, false));
    }

    /// A remake after the anchor of a kept revision is the floor of that revision, so its header
    /// base is the new base and nothing is dropped.
    #[test]
    fn a_remake_after_a_kept_anchor_drops_nothing() {
        let ledger = [row(1, 1, 0, None, false), row(2, 2, 0, Some((1, 0)), true)];
        let kept = [read(2, marked(1, 50)), read(3, marked(2, 2_000))];
        assert_eq!(base_of(plan_of(&kept, 3, &ledger, OPEN)), (0, false));
        assert_eq!(
            base_of(plan_of(&kept[1..], 3, &ledger, OPEN)),
            (2_000, true)
        );
    }

    /// A cut keeps the numbering, so a mark behind it in the journal it cut still holds the base
    /// back. The base never goes below the header base of the file, here raised above the base of
    /// the ledger by a prune before a crash.
    #[test]
    fn a_cut_keeps_the_marks_behind_it() {
        let ledger = [
            row(1, 1, 0, None, false),
            row(2, 2, 0, Some((1, 900)), false),
        ];
        let kept = [read(2, marked(1, 600)), read(3, marked(2, 1_700))];
        assert_eq!(base_of(plan_of(&kept, 3, &ledger, OPEN)), (600, false));
        let mut file = header(&ledger[1]);
        file.base = 500;
        let Plan::Base { base, frames, .. } = plan_with(&kept, 3, &ledger, &file) else {
            panic!("a base");
        };
        assert_eq!((base, frames), (600, 100));
    }

    /// A freeze stands in the journal while the zone is frozen, and no kept base reaches it: the
    /// last mark is below it, so the plan keeps its frame.
    #[test]
    fn the_plan_keeps_the_frame_of_a_freeze() {
        let freeze = 1_200;
        let ledger = [row(1, 1, 0, None, false)];
        let kept = [read(2, marked(1, 700)), read(3, marked(1, freeze - 1))];
        let (base, _) = base_of(plan_of(&kept[1..], 3, &ledger, OPEN));
        assert!(base < freeze, "{base}");
        assert_eq!(base_of(plan_of(&kept, 3, &ledger, OPEN)).0, 700);
    }

    /// Each gate of the plan leaves the zone alone, and a record that does not read stops the tick
    /// before any gate, with a message that names the revision.
    #[test]
    fn the_gates_leave_a_zone_alone() {
        let ledger = [row(1, 1, 0, None, false)];
        let kept = [read(2, marked(1, 5_000))];
        let cases = [
            (Now { held: true, ..OPEN }, Left::Held),
            (
                Now {
                    unsettled: true,
                    ..OPEN
                },
                Left::Unsettled,
            ),
            (
                Now {
                    waiting: true,
                    ..OPEN
                },
                Left::Waiting,
            ),
            (
                Now {
                    pending: true,
                    ..OPEN
                },
                Left::Pending,
            ),
            (
                Now {
                    in_place: false,
                    ..OPEN
                },
                Left::NotInPlace,
            ),
        ];
        for (now, left) in cases {
            assert_eq!(plan_of(&kept, 2, &ledger, now), Ok(Plan::Left(left)));
        }
        let listed = [read(2, Standing::Listed)];
        assert_eq!(
            plan_of(&listed, 2, &ledger, OPEN),
            Ok(Plan::Left(Left::NoAnchor))
        );
        let unread = [
            read(2, marked(1, 5_000)),
            Kept::Unread {
                revision: Revision::new(1),
            },
        ];
        let closed = Now { held: true, ..OPEN };
        let stopped = plan_of(&unread, 2, &ledger, closed).unwrap_err();
        assert_eq!(
            stopped,
            Unread {
                revision: Revision::new(1)
            }
        );
        assert!(stopped.to_string().contains("revision 1"), "{stopped}");
        assert_eq!(
            plan_of(&kept, 3, &ledger, OPEN),
            Err(Unread {
                revision: Revision::new(3)
            })
        );
    }

    /// A file that is not the current journal of the chain is left alone.
    #[test]
    fn an_old_journal_is_left_alone() {
        let ledger = [row(1, 1, 0, None, false), row(2, 2, 0, Some((1, 9)), false)];
        let file = header(&ledger[0]);
        let kept = [read(2, marked(2, 3_000))];
        assert_eq!(
            plan_with(&kept, 2, &ledger, &file),
            Plan::Left(Left::NotCurrent)
        );
    }

    /// The due rule counts frames and octets past the numbers that the checkpoint holds, and the
    /// yield ends with nothing waiting, after ten minutes, or past twice the numbers, at each edge.
    #[test]
    fn the_edges_of_the_due_rule_and_the_yield() {
        let ledger = [row(1, 1, 0, None, false)];
        let file = header(&ledger[0]);
        let due = |frames: u64, bytes: u64| {
            let kept = [read(2, marked(1, frames))];
            let zone = Zone {
                name: ZONE,
                running: Revision::new(2),
                kept: &kept,
                ledger: &ledger,
                file: &file,
                now: OPEN,
            };
            matches!(
                plan(&zone, |_| bytes).unwrap(),
                Plan::Base { due: true, .. }
            )
        };
        assert!(!due(DUE_FRAMES, DUE_OCTETS));
        assert!(due(DUE_FRAMES + 1, 1));
        assert!(due(1, DUE_OCTETS + 1));

        let minute = Duration::from_secs(60);
        assert!(gives_way(true, minute, DUE_FRAMES + 1, DUE_OCTETS + 1));
        assert!(gives_way(true, minute, 2 * DUE_FRAMES, 1));
        assert!(gives_way(true, minute, 1, 2 * DUE_OCTETS));
        assert!(!gives_way(true, minute, 2 * DUE_FRAMES + 1, 1));
        assert!(!gives_way(true, minute, 1, 2 * DUE_OCTETS + 1));
        assert!(gives_way(true, YIELD - Duration::from_secs(1), 1, 1));
        assert!(!gives_way(true, YIELD, 1, 1));
        assert!(!gives_way(false, minute, 1, 1));
    }

    fn due<'a>(name: &'a str, since: Instant, gave_up: bool, frames: u64) -> Due<'a> {
        Due {
            name,
            since,
            gave_up,
            damaged: false,
            frames,
            octets: 1,
        }
    }

    /// A zone whose journal holds damage goes behind every zone with none, those that gave up a
    /// tick included: A is damaged and due first, B is due later and gave up, so the tick takes B.
    /// Review found a damaged zone that held off a zone that gave up.
    #[test]
    fn a_damaged_zone_goes_behind_a_zone_that_gave_up() {
        let start = Instant::now();
        let at = start + Duration::from_secs(60);
        let damaged = Due {
            damaged: true,
            ..due("a-test", start, true, 1)
        };
        let list = [
            damaged,
            due("b-test", start + Duration::from_secs(5), true, 1),
        ];
        assert_eq!(next(&list, false, at).map(|zone| zone.name), Some("b-test"));
        assert_eq!(
            next(&list[..1], false, at).map(|zone| zone.name),
            Some("a-test")
        );
    }

    /// The tick takes the zone due longest, the name breaking a tie whatever the order of the
    /// list, and a zone that gave up goes behind the others. Where updates wait, it passes over a
    /// zone that gives way to the first that does not, and takes none where each one gives way.
    #[test]
    fn the_tick_takes_the_zones_in_fair_order() {
        let start = Instant::now();
        let later = start + Duration::from_secs(5);
        let at = start + Duration::from_secs(60);
        let tied = start + Duration::from_secs(1);
        let list = [
            due("b-test", start, true, 1),
            due("d-test", later, false, 1),
            due("c-test", tied, false, 1),
            due("a-test", tied, false, 1),
        ];
        assert_eq!(next(&list, false, at).map(|zone| zone.name), Some("a-test"));
        let mut turned = list;
        turned.reverse();
        assert_eq!(
            next(&turned, false, at).map(|zone| zone.name),
            Some("a-test")
        );
        let gave_up = [due("b-test", later, true, 1), due("a-test", start, true, 1)];
        assert_eq!(
            next(&gave_up, false, at).map(|zone| zone.name),
            Some("a-test")
        );

        // With updates waiting, the head gives way, and a zone past twice the numbers does not.
        let busy = [
            due("a-test", start, false, 1),
            due("b-test", later, false, 2 * DUE_FRAMES + 1),
        ];
        assert_eq!(next(&busy, true, at).map(|zone| zone.name), Some("b-test"));
        assert_eq!(next(&busy[..1], true, at), None);
        assert_eq!(
            next(&busy[..1], true, start + YIELD).map(|zone| zone.name),
            Some("a-test")
        );
        assert_eq!(next(&[], false, at), None);
    }

    /// The order reads the clock of the process, so a wall clock set back between two zones does
    /// not put the newer one first: the zone that became due first stays first. Review found an
    /// order by the wall clock.
    #[test]
    fn the_order_holds_when_the_wall_clock_goes_back() {
        // A became due first. The wall clock then went back, which no `Instant` sees, so B, due
        // later by the clock of the process, stays behind it.
        let first = Instant::now();
        let second = first + Duration::from_millis(1);
        let list = [
            due("b-test", second, false, 1),
            due("z-test", first, false, 1),
        ];
        assert_eq!(
            next(&list, false, second).map(|zone| zone.name),
            Some("z-test")
        );
    }

    /// A small generator, so the walk below is the same at each run.
    struct Seed(u64);

    impl Seed {
        fn next(&mut self, bound: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % bound
        }
    }

    /// One journal of the history that the walk makes: journal `index + 1`, made under revision
    /// `index + 1`, a remake or a cut of the one before it.
    #[derive(Debug, Clone, Copy)]
    struct Made {
        base: u64,
        remake: bool,
        /// The cut point of a cut, which no need reads.
        at: u64,
        /// The last sequence it holds.
        end: u64,
    }

    /// The sequence of the current journal that revision `revision` replays from, by the history
    /// that the walk made, or `None` where it needs no frame. A mark in journal `k` replays from
    /// its sequence, unless a remake follows journal `k`, whose base is then the start. A revision
    /// that made a journal and neither marks nor lists the zone starts at the base of that
    /// journal. A revision that lists it starts at the base of the remake it made, and needs no
    /// frame where it made none.
    fn need(history: &[Made], revision: u64, standing: &Standing) -> Option<u64> {
        let (from, start) = match standing {
            Standing::Marked(mark) => (usize::from(mark.journal[0]) - 1, mark.sequence),
            Standing::Neither => {
                let made = usize::try_from(revision).unwrap().checked_sub(1)?;
                (made, history.get(made)?.base)
            }
            Standing::Listed => {
                let made = usize::try_from(revision).unwrap().checked_sub(1)?;
                let journal = history.get(made)?;
                if !journal.remake {
                    return None;
                }
                (made, journal.base)
            }
        };
        let remade = history[from + 1..]
            .iter()
            .rev()
            .find(|journal| journal.remake);
        Some(remade.map_or(start, |journal| journal.base))
    }

    /// Random histories of cuts and remakes, with bases that earlier prunes raised, and random kept
    /// revisions, each with what it needs from the history alone. The plan of a zone whose file
    /// holds every need gives exactly the lowest need, or the header base of the file where that is
    /// higher, as a crash before the ledger leaves it. A fair share of the plans drop frames. A
    /// file that holds no longer what a kept revision needs, which no open zone has, drops nothing
    /// more. Review found a walk that checked the code against a copy of itself.
    #[test]
    fn the_base_is_the_lowest_need_of_the_kept_revisions() {
        let mut seed = Seed(0x5eed_0151_0000_0002);
        let (mut plans, mut dropping, mut invalid) = (0, 0, 0);
        for _ in 0..4_000 {
            // The history: up to five journals, the first made under revision 1.
            let mut history = vec![Made {
                base: 0,
                remake: false,
                at: 0,
                end: 100 + seed.next(3_000),
            }];
            for _ in 0..seed.next(5) {
                let previous = *history.last().unwrap();
                if seed.next(3) == 0 {
                    // A remake, whose base an earlier prune can have raised.
                    let base = if seed.next(2) == 0 {
                        0
                    } else {
                        1 + seed.next(500)
                    };
                    history.push(Made {
                        base,
                        remake: true,
                        at: 0,
                        end: base + 100 + seed.next(3_000),
                    });
                } else {
                    let at = previous.base + seed.next(previous.end - previous.base + 1);
                    history.push(Made {
                        base: previous.base,
                        remake: false,
                        at,
                        end: at + seed.next(3_000),
                    });
                }
            }
            let ledger: Vec<Recorded<'static>> = history
                .iter()
                .enumerate()
                .map(|(index, made)| {
                    let id = u8::try_from(index + 1).unwrap();
                    let replaces = (index > 0).then(|| (id - 1, made.at));
                    row(id, u64::from(id), made.base, replaces, made.remake)
                })
                .collect();
            let current = *history.last().unwrap();
            let journals = u64::try_from(history.len()).unwrap();
            // The running revision: the one that made the current journal, or a later one.
            let running = journals + seed.next(3);
            let mut kept = Vec::new();
            for revision in 1..=running {
                if revision != running && seed.next(2) == 0 {
                    continue;
                }
                let standing = match seed.next(4) {
                    0 => Standing::Neither,
                    1 => Standing::Listed,
                    _ => {
                        // A mark of a journal that the revision can know, in what it holds.
                        let known = revision.min(journals);
                        let index = usize::try_from(seed.next(known)).unwrap();
                        let made = history[index];
                        let id = u8::try_from(index + 1).unwrap();
                        marked(id, made.base + seed.next(made.end - made.base + 1))
                    }
                };
                kept.push(read(revision, standing));
            }
            let needs: Vec<u64> = kept
                .iter()
                .filter_map(|kept| match kept {
                    Kept::Read { revision, standing } => {
                        need(&history, (*revision).value(), standing)
                    }
                    Kept::Unread { .. } => None,
                })
                .collect();
            let Some(Kept::Read {
                standing: running_standing,
                ..
            }) = kept.last().cloned()
            else {
                panic!("the running revision is kept");
            };
            let mut file = header(ledger.last().unwrap());
            let lowest = needs.iter().copied().min();
            // A crash before the ledger: the file base above the ledger, below every need.
            if let Some(lowest) = lowest
                && lowest > file.base
                && seed.next(3) == 0
            {
                file.base += seed.next(lowest - file.base + 1);
            }
            let planned = plan_with(&kept, running, &ledger, &file);
            if need(&history, running, &running_standing).is_none() {
                assert_eq!(planned, Plan::Left(Left::NoAnchor), "{history:?} {kept:?}");
                continue;
            }
            let Plan::Base { base, frames, .. } = planned else {
                panic!("no base for {history:?} {kept:?}: {planned:?}");
            };
            plans += 1;
            let lowest = lowest.unwrap_or(file.base);
            assert_eq!(
                base,
                lowest.max(file.base),
                "{history:?} {kept:?} {needs:?} file {}",
                file.base
            );
            if frames > 0 {
                dropping += 1;
            }

            // A file raised past a need, which no open zone has, drops nothing more.
            if lowest < current.end {
                let mut broken = file.clone();
                broken.base = lowest + 1 + seed.next(current.end - lowest);
                if broken.base > file.base {
                    invalid += 1;
                    let Plan::Base { base, frames, .. } =
                        plan_with(&kept, running, &ledger, &broken)
                    else {
                        panic!("no base for a broken file");
                    };
                    assert_eq!((base, frames), (broken.base, 0));
                }
            }
        }
        assert!(plans > 2_000, "too few plans: {plans}");
        assert!(
            dropping * 5 > plans,
            "too few plans drop frames: {dropping} of {plans}"
        );
        assert!(invalid > 500, "too few broken files: {invalid}");
    }
}
