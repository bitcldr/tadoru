//! The shards of the suppression table: the table keeps one bound over all of them, a full table
//! drops the holds that ended and then the half met least recently over every shard, and a name
//! finds its hold in its own shard however its letters are cased.

#![allow(clippy::unwrap_used)]

use super::*;

/// The cache generation of a table that no policy regrouped.
const FIRST: Generation = crate::policy::Policy::FIRST_CACHE_GENERATION;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn question(text: &str) -> Question<'static> {
    Question {
        name: Name::from_text(text).unwrap(),
        qtype: RecordType::A,
        qclass: dns_proto::Class::IN,
    }
}

/// `count` names of random labels, from a fixed xorshift seed, so each run holds the same names.
fn random_names(count: usize) -> Vec<Question<'static>> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..count)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            question(&format!("r{state:016x}.example"))
        })
        .collect()
}

/// The holds of each shard.
fn sizes(held: &Suppressed) -> Vec<usize> {
    held.shards
        .iter()
        .map(|shard| lock_held(shard).map.len())
        .collect()
}

/// A flood of random names over two shards keeps the one bound of the table, and lands in both. The
/// count of the bound is the holds of the shards. Break: insert in `hold` with no place taken, and
/// the table passes its bound.
#[test]
fn a_flood_of_random_names_over_two_shards_keeps_the_bound_of_the_table() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let now = Instant::now();
    let client = ip("192.0.2.1");
    for (at, asked) in random_names(2_000).iter().enumerate() {
        let then = now + Duration::from_micros(u64::try_from(at).unwrap());
        held.hold(client, asked, FIRST, then);
        let total: usize = sizes(&held).iter().sum();
        assert!(
            total <= 64,
            "the table passed its bound: {:?}",
            sizes(&held)
        );
        assert_eq!(held.len(), total, "the count is the holds");
    }
    assert!(
        sizes(&held).iter().all(|size| *size > 0),
        "both shards hold names: {:?}",
        sizes(&held)
    );
}

/// One failing name held from 4,096 prefixes over four shards keeps every hold for its second: the
/// bound is the table's, not a share of one shard. Break: bound each shard by a quarter of the table,
/// and the prefixes push each other out.
#[test]
fn one_name_from_every_prefix_keeps_every_hold() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 4, MOST_SUPPRESSED);
    let now = Instant::now();
    let asked = question("slow.example.com");
    let client = |at: u32| IpAddr::V4(Ipv4Addr::from(at << 8));
    for at in 0..u32::try_from(MOST_SUPPRESSED).unwrap() {
        held.hold(client(at), &asked, FIRST, now);
    }
    assert_eq!(held.len(), MOST_SUPPRESSED);
    let late = now + SUPPRESSION - Duration::from_millis(1);
    for at in 0..u32::try_from(MOST_SUPPRESSED).unwrap() {
        assert!(
            held.holds(client(at), &asked, FIRST, late),
            "prefix {at} walks again"
        );
    }
}

/// A table that one name filled still holds a new name of another shard: that shard has nothing to
/// give, so the shard of the full name gives its older half. Break: make room in the shard of the
/// new name alone, and the new name is not held.
#[test]
fn a_full_shard_makes_room_for_a_name_of_another() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 4, 64);
    let now = Instant::now();
    let asked = question("slow.example.com");
    for at in 0..64u32 {
        held.hold(IpAddr::V4(Ipv4Addr::from(at << 8)), &asked, FIRST, now);
    }
    let other = random_names(64)
        .into_iter()
        .find(|other| held.index(&other.name) != held.index(&asked.name))
        .unwrap();
    let client = ip("198.51.100.1");
    let later = now + Duration::from_millis(1);
    held.hold(client, &other, FIRST, later);
    assert!(
        held.holds(client, &other, FIRST, later),
        "the new name is held"
    );
    assert_eq!(
        held.len(),
        64 / 2 + 1,
        "the older half of the full shard went"
    );
}

/// A name of `held` whose shard is not the shard of `name`.
fn elsewhere(held: &Suppressed, name: &Name<'_>) -> Question<'static> {
    random_names(64)
        .into_iter()
        .find(|other| held.index(&other.name) != held.index(name))
        .unwrap()
}

/// The client of prefix `at` under the default grouping.
fn prefix(at: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(at << 8))
}

/// The hold that made room keeps one of the places it freed, so a hold of another shard that comes
/// in that moment and fills the table takes none of it: the new hold is kept, its shard loses one
/// half, and the other shard loses nothing. Break: give back every freed place and take one again
/// after the hook: the hook fills the table, and the new hold finds it full and is lost.
#[test]
fn the_hold_that_makes_room_keeps_its_place() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let now = Instant::now();
    let asked = question("slow.example.com");
    for at in 0..64 {
        held.hold(prefix(at), &asked, FIRST, now);
    }
    let other = elsewhere(&held, &asked.name);
    let filling = other.clone();
    *lock_held(&held.after_room.0) = Some(Box::new(move |table: &Suppressed| {
        let mut at = 1_000;
        while table.len() < table.most {
            table.hold(prefix(at), &filling, FIRST, now);
            at += 1;
        }
    }));
    let later = now + Duration::from_millis(1);
    held.hold(prefix(64), &asked, FIRST, later);
    assert!(
        held.holds(prefix(64), &asked, FIRST, later),
        "the new hold is kept"
    );
    let mine = held.index(&asked.name);
    let sizes = sizes(&held);
    assert_eq!(sizes[mine], 64 / 2 + 1, "its shard lost one half");
    assert_eq!(sizes[1 - mine], 64 / 2 - 1, "the other shard lost nothing");
    assert_eq!(held.len(), 64);
}

/// A full table drops the holds that ended in other shards before a live hold of the shard of the
/// new hold. Break: cut the older half of the own shard before the ended holds of the others, and
/// live holds go.
#[test]
fn ended_holds_go_before_live_ones() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, MOST_SUPPRESSED);
    let start = Instant::now();
    let old = question("old.example.com");
    let live = elsewhere(&held, &old.name);
    let half = u32::try_from(MOST_SUPPRESSED / 2).unwrap();
    for at in 0..half {
        held.hold(prefix(at), &old, FIRST, start);
    }
    let soon = start + Duration::from_millis(900);
    for at in 0..half {
        held.hold(prefix(at), &live, FIRST, soon);
    }
    assert_eq!(held.len(), MOST_SUPPRESSED);
    let late = start + Duration::from_millis(1_200);
    held.hold(prefix(half), &live, FIRST, late);
    for at in 0..=half {
        assert!(
            held.holds(prefix(at), &live, FIRST, late),
            "the live hold of prefix {at} went"
        );
    }
}

/// A full table drops the holds met least recently over the whole table, whichever shard the new
/// hold lands in. Round after round, new holds of one name land in its shard and the table is
/// filled again from the other shard with holds met long ago, so a cut of the shard of the new hold
/// alone drove that shard down and dropped holds met a moment before, while the other shard kept
/// the old ones. No chance is in it: the two names are picked by the shards of this table. Break:
/// cut the older half of the shard of the new hold in place of the table's.
#[test]
fn a_cut_drops_the_holds_of_the_table_met_least_recently() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let start = Instant::now();
    let asked = question("slow.example.com");
    let old = elsewhere(&held, &asked.name);
    let mine = held.index(&asked.name);
    let mut met: Vec<u32> = Vec::new();
    let mut next = 0;
    // Eight holds of the name and 56 of the other. The name keeps fewer than half of the table
    // through every round, so a half cut of the table never needs one of its holds.
    for _ in 0..8 {
        held.hold(prefix(next), &asked, FIRST, start);
        met.push(next);
        next += 1;
    }
    while held.len() < held.most {
        held.hold(prefix(next), &old, FIRST, start);
        next += 1;
    }
    for round in 1..=8u64 {
        let then = start + Duration::from_millis(10 * round);
        // Every hold of the name is met again, so each is newer than every hold of the other.
        for at in &met {
            assert!(
                held.holds(prefix(*at), &asked, FIRST, then),
                "round {round}: the hold of prefix {at}, met a moment ago, went; shards {:?}",
                sizes(&held)
            );
        }
        held.hold(prefix(next), &asked, FIRST, then);
        met.push(next);
        next += 1;
        // The table fills again with holds of the other name, met long ago.
        while held.len() < held.most {
            held.hold(prefix(next), &old, FIRST, start);
            next += 1;
        }
        assert!(
            sizes(&held)[mine] >= met.len(),
            "round {round}: {:?}",
            sizes(&held)
        );
    }
}

/// Places that another caller frees while a cut reads the table end the cut: it drops nothing more
/// and takes one of them. Two callers that both met a full table otherwise both cut, and the second
/// dropped the holds met most recently while places stood free. Break: ask for no place in the drop
/// passes, and the cut drops every hold left in the shard of the name, the half it counted at the
/// read, so that shard ends with the new hold alone.
#[test]
fn a_cut_drops_nothing_where_another_freed_places() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let now = Instant::now();
    let asked = question("slow.example.com");
    let other = elsewhere(&held, &asked.name);
    for at in 0..32 {
        held.hold(prefix(at), &asked, FIRST, now);
        held.hold(prefix(at), &other, FIRST, now);
    }
    let theirs = held.index(&other.name);
    // Another caller's cut, in the moment between the read and the drop: the shard of the other
    // name goes, with its places.
    *lock_held(&held.after_read.0) = Some(Box::new(move |table: &Suppressed| {
        let mut shard = lock_held(&table.shards[theirs]);
        let gone = shard.map.len();
        shard.map.clear();
        table.give_back(gone);
    }));
    let later = now + Duration::from_millis(1);
    held.hold(prefix(32), &asked, FIRST, later);
    let mine = held.index(&asked.name);
    assert_eq!(
        sizes(&held)[mine],
        33,
        "the cut dropped holds of the name: {:?}",
        sizes(&held)
    );
    assert_eq!(held.len(), 33);
    assert!(
        held.holds(prefix(32), &asked, FIRST, later),
        "the new hold is kept"
    );
}

/// A hold that a query meets between the read of a cut and its drop is newer than the cut and
/// stays, and the cut drops one fewer. Break: drop by the times that the read saw, and that hold
/// goes.
#[test]
fn a_hold_met_during_a_cut_stays() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let start = Instant::now();
    let asked = question("slow.example.com");
    let old = elsewhere(&held, &asked.name);
    let recent = start + Duration::from_millis(10);
    for at in 0..32 {
        held.hold(prefix(at), &old, FIRST, start);
        held.hold(prefix(at), &asked, FIRST, recent);
    }
    let later = start + Duration::from_millis(20);
    let touched = old.clone();
    *lock_held(&held.after_read.0) = Some(Box::new(move |table: &Suppressed| {
        assert!(table.holds(prefix(0), &touched, FIRST, later));
    }));
    held.hold(prefix(32), &asked, FIRST, later);
    assert!(
        held.holds(prefix(0), &old, FIRST, later),
        "the hold met during the cut went"
    );
    let theirs = held.index(&old.name);
    assert_eq!(sizes(&held)[theirs], 1, "the rest of the oldest half went");
    assert_eq!(held.len(), 64 - 31 + 1, "the cut dropped one fewer");
}

/// The half of a cut is the oldest of the whole table, the ties at the cut last: where the time of
/// the cut is shared, every hold older than it goes before any hold at it. The shard of the new
/// hold holds 24 holds met at the time of the cut, and the other holds 20 older ones and 20 newer.
/// Break: drop in one pass by the time of the cut or older, from the shard of the new hold, and
/// that shard loses all of its holds while older ones stay.
#[test]
fn every_older_hold_goes_before_the_ties_at_the_cut() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let start = Instant::now();
    let asked = question("slow.example.com");
    let other = elsewhere(&held, &asked.name);
    let (first, middle, last) = (
        start,
        start + Duration::from_millis(10),
        start + Duration::from_millis(20),
    );
    for at in 0..20 {
        held.hold(prefix(at), &other, FIRST, first);
        held.hold(prefix(100 + at), &other, FIRST, last);
    }
    for at in 0..24 {
        held.hold(prefix(at), &asked, FIRST, middle);
    }
    assert_eq!(held.len(), 64);
    let later = start + Duration::from_millis(30);
    held.hold(prefix(24), &asked, FIRST, later);
    for at in 0..20 {
        assert!(
            !held.holds(prefix(at), &other, FIRST, later),
            "an older hold stayed"
        );
        assert!(
            held.holds(prefix(100 + at), &other, FIRST, later),
            "a newer hold went"
        );
    }
    let kept = (0..24)
        .filter(|at| held.holds(prefix(*at), &asked, FIRST, later))
        .count();
    assert_eq!(kept, 12, "twelve of the ties at the cut stay");
}

/// A place is asked for again before each shard of the drop, not once after the read: places that
/// another caller frees after the first shard dropped nothing end the cut before the second, which
/// keeps its holds. Break: ask once right after the read and not in the loop, and the second shard
/// loses its oldest holds.
#[test]
fn a_cut_asks_for_a_place_before_each_shard() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let start = Instant::now();
    let asked = question("slow.example.com");
    let old = elsewhere(&held, &asked.name);
    let recent = start + Duration::from_millis(10);
    for at in 0..32 {
        held.hold(prefix(at), &old, FIRST, start);
        held.hold(prefix(at), &asked, FIRST, recent);
    }
    let mine = held.index(&asked.name);
    // Before the second shard of the drop: another caller frees one place of the shard of the
    // name, where the first drop found nothing older than the cut.
    *lock_held(&held.before_shard.0) = Some(Box::new(move |table: &Suppressed, reached| {
        if reached == 1 {
            let mut shard = lock_held(&table.shards[mine]);
            let one = shard.map.keys().next().cloned().unwrap();
            shard.map.remove(&one);
            table.give_back(1);
        }
    }));
    let later = start + Duration::from_millis(20);
    held.hold(prefix(32), &asked, FIRST, later);
    let sizes = sizes(&held);
    assert_eq!(sizes[1 - mine], 32, "the second shard was cut: {sizes:?}");
    assert_eq!(sizes[mine], 32, "{sizes:?}");
    assert!(
        held.holds(prefix(32), &asked, FIRST, later),
        "the new hold is kept"
    );
}

/// Where every hold at or below the time of the cut is met between the read and the drop, nothing
/// is older than the cut, no place comes free, and the new hold is not kept: the name walks once
/// more, and the table keeps its bound. This is the case that the doc of `make_room` names.
#[test]
fn a_cut_that_finds_every_old_hold_met_keeps_no_new_hold() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let start = Instant::now();
    let asked = question("slow.example.com");
    let old = elsewhere(&held, &asked.name);
    let recent = start + Duration::from_millis(10);
    for at in 0..32 {
        held.hold(prefix(at), &old, FIRST, start);
        held.hold(prefix(at), &asked, FIRST, recent);
    }
    let later = start + Duration::from_millis(20);
    let touched = old.clone();
    *lock_held(&held.after_read.0) = Some(Box::new(move |table: &Suppressed| {
        for at in 0..32 {
            assert!(table.holds(prefix(at), &touched, FIRST, later));
        }
    }));
    held.hold(prefix(32), &asked, FIRST, later);
    assert!(
        !held.holds(prefix(32), &asked, FIRST, later),
        "a hold went in with no place"
    );
    assert_eq!(held.len(), 64);
    assert_eq!(sizes(&held).iter().sum::<usize>(), 64);
}

/// The wire bytes of `fail<at>.example.com` with the case of each letter of the first label flipped
/// by `upper`, so a name borrowed from them is another case of the same name.
fn failing_wire(at: usize, upper: bool) -> Vec<u8> {
    let label: String = format!("fail{at}")
        .chars()
        .enumerate()
        .map(|(place, letter)| match (place % 2 == 0) == upper {
            true => letter.to_ascii_uppercase(),
            false => letter,
        })
        .collect();
    let mut wire = vec![u8::try_from(label.len()).unwrap()];
    wire.extend_from_slice(label.as_bytes());
    wire.extend_from_slice(b"\x07example\x03com\x00");
    wire
}

/// A held failure still holds the same name, asked in other letters through a name that borrows
/// the bytes of a packet, while a flood of other names fills both shards. A name and another case
/// of it meet in one shard, because the hash of a name folds the case. Sixteen names, so a shard
/// picked by anything else misses one of them in all but one run in 65,536. Break: pick the shard by
/// the text of the name as it came, which keeps the case; or look up by the name alone, without the
/// prefix, and the control of the other prefix holds.
#[test]
fn a_held_failure_still_holds_the_same_name() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 256);
    let now = Instant::now();
    let client = ip("192.0.2.1");
    let ask = |wire: &[u8]| -> Question<'static> {
        Question {
            name: Name::parse(wire, 0).unwrap().0.into_owned(),
            qtype: RecordType::A,
            qclass: dns_proto::Class::IN,
        }
    };
    let packets: Vec<Vec<u8>> = (0..16).map(|at| failing_wire(at, false)).collect();
    for at in 0..16 {
        held.hold(client, &ask(&failing_wire(at, true)), FIRST, now);
    }
    let asked: Vec<Question<'_>> = packets
        .iter()
        .map(|packet| Question {
            name: Name::parse(packet, 0).unwrap().0,
            qtype: RecordType::A,
            qclass: dns_proto::Class::IN,
        })
        .collect();
    for (at, other) in random_names(2_000).iter().enumerate() {
        let then = now + Duration::from_micros(u64::try_from(at).unwrap());
        held.hold(client, other, FIRST, then);
        for (name, question) in asked.iter().enumerate() {
            assert!(
                held.holds(client, question, FIRST, then),
                "the hold of name {name} was lost after {at} other names"
            );
        }
    }
    assert!(held.len() <= 256);
    assert!(
        !held.holds(ip("198.51.100.1"), &asked[0], FIRST, now),
        "control: another prefix is not held"
    );
    assert!(
        !held.holds(client, &question("other.example.com"), FIRST, now),
        "control: another name is not held"
    );
}

/// A regroup reaches every shard: each takes the new grouping and drops its holds. Break: regroup
/// the first shard alone, and the holds of the rest stay.
#[test]
fn a_regroup_clears_every_shard() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 4, 256);
    let now = Instant::now();
    // A hundred names, so a shard is left empty about once in 10^12 runs.
    for asked in random_names(100) {
        held.hold(ip("192.0.2.1"), &asked, FIRST, now);
    }
    assert!(
        sizes(&held).iter().all(|size| *size > 0),
        "every shard holds"
    );
    let other = Grouping::of_lengths(32, 128);
    held.regroup(other, FIRST);
    assert!(held.is_empty(), "every shard was cleared");
    assert_eq!(sizes(&held), vec![0; 4], "every map was cleared");
    for shard in &held.shards {
        assert_eq!(lock_held(shard).grouping, other);
    }
}

/// The shard count follows the cores, as the answer cache counts them: a power of two, at least one
/// for each core.
#[test]
fn the_shard_count_is_a_power_of_two_for_each_core() {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let count = shard_count();
    assert!(count.is_power_of_two());
    assert!(count >= cores);
    assert_eq!(Suppressed::default().shards.len(), count);
}

/// The older half of a full map goes in one call, half rounded up, the strict cut first and then
/// the ties at the cut, so a map of one is emptied and a map of equal times loses half.
#[test]
fn the_older_half_goes_at_once() {
    let now = Instant::now();
    let mut spread: HashMap<u32, Instant> = (0..10)
        .map(|at| (at, now + Duration::from_secs(u64::from(at))))
        .collect();
    drop_older_half(&mut spread, |time| *time);
    let mut kept: Vec<u32> = spread.keys().copied().collect();
    kept.sort_unstable();
    assert_eq!(kept, vec![5, 6, 7, 8, 9], "the five written last stay");

    let mut tied: HashMap<u32, Instant> = (0..9).map(|at| (at, now)).collect();
    drop_older_half(&mut tied, |time| *time);
    assert_eq!(tied.len(), 4, "five of nine equal times go");

    let mut one: HashMap<u32, Instant> = HashMap::from([(0, now)]);
    drop_older_half(&mut one, |time| *time);
    assert!(one.is_empty());

    let mut none: HashMap<u32, Instant> = HashMap::new();
    drop_older_half(&mut none, |time| *time);
    assert!(none.is_empty());
}

/// The fence of a shard: a table at the generation G1 regroups to G2. A hold written with G1 after
/// the regroup is dropped, and the count stays 0. A hold written with G2 lands, and `holds` with G2
/// finds it, while `holds` with G1 finds nothing in a shard at G2. A regroup with the same grouping
/// and a new generation clears the shard. Breaks: compare the grouping alone in `regroup`, and the
/// last regroup keeps the hold; drop the check in `holds`, and the reader of G1 finds a hold; drop
/// the check in `hold`, and the write of G1 lands.
#[test]
fn a_shard_drops_the_holds_of_another_generation() {
    let second = Generation::new(FIRST.value() + 1);
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let now = Instant::now();
    let asked = question("slow.example.com");
    let client = ip("192.0.2.10");
    held.regroup(Grouping::DEFAULT, second);
    held.hold(client, &asked, FIRST, now);
    assert_eq!(held.len(), 0, "a write of the old generation is dropped");
    assert_eq!(sizes(&held), vec![0, 0]);
    held.hold(client, &asked, second, now);
    assert_eq!(held.len(), 1, "a write of the generation in force lands");
    assert!(held.holds(client, &asked, second, now));
    assert!(
        !held.holds(client, &asked, FIRST, now),
        "a reader of the old generation finds nothing"
    );
    let third = Generation::new(second.value() + 1);
    held.regroup(Grouping::DEFAULT, third);
    assert_eq!(held.len(), 0, "a new generation clears the shard");
    assert_eq!(sizes(&held), vec![0, 0]);
    assert!(!held.holds(client, &asked, third, now));
}

/// The fence across the cut of a full table: the write of G1 lets its shard go while it makes room,
/// and a regroup to G2 runs in that moment, from a hook after the cut of the older half. The write
/// then finds its shard at G2 under the lock, drops itself and gives back the place that it kept.
/// With no other writer, the table is then empty: every map is empty and `Suppressed::len` is 0.
/// Breaks: skip the second check of the generation in `hold`, and the write lands in a shard of
/// G2; keep the reserved place, and the count is 1 over an empty table.
#[test]
fn a_write_of_a_full_table_drops_itself_across_a_regroup() {
    let second = Generation::new(FIRST.value() + 1);
    let held = Suppressed::sharded(Grouping::DEFAULT, 1, 64);
    let now = Instant::now();
    let asked = question("slow.example.com");
    for at in 0..64 {
        held.hold(prefix(at), &asked, FIRST, now);
    }
    assert_eq!(held.len(), 64, "the table is full");
    *lock_held(&held.after_room.0) = Some(Box::new(move |table: &Suppressed| {
        table.regroup(Grouping::DEFAULT, second);
    }));
    let later = now + Duration::from_millis(1);
    held.hold(prefix(64), &asked, FIRST, later);
    assert!(
        lock_held(&held.after_room.0).is_none(),
        "the hook ran after the cut"
    );
    assert_eq!(
        sizes(&held),
        vec![0],
        "the regroup cleared the shard and the write stayed out"
    );
    assert_eq!(held.len(), 0, "the place that the write kept came back");
    assert!(!held.holds(prefix(64), &asked, second, later));
}
