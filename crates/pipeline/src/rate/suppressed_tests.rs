//! The shards of the suppression table: each keeps its bound, and a name finds its hold in its own
//! shard however its letters are cased.

#![allow(clippy::unwrap_used)]

use super::*;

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
        held.hold(client, asked, then);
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
        held.hold(client(at), &asked, now);
    }
    assert_eq!(held.len(), MOST_SUPPRESSED);
    let late = now + SUPPRESSION - Duration::from_millis(1);
    for at in 0..u32::try_from(MOST_SUPPRESSED).unwrap() {
        assert!(
            held.holds(client(at), &asked, late),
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
        held.hold(IpAddr::V4(Ipv4Addr::from(at << 8)), &asked, now);
    }
    let other = random_names(64)
        .into_iter()
        .find(|other| held.index(&other.name) != held.index(&asked.name))
        .unwrap();
    let client = ip("198.51.100.1");
    let later = now + Duration::from_millis(1);
    held.hold(client, &other, later);
    assert!(held.holds(client, &other, later), "the new name is held");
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
/// after the hook, and the other shard is cut too.
#[test]
fn the_hold_that_makes_room_keeps_its_place() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 2, 64);
    let now = Instant::now();
    let asked = question("slow.example.com");
    for at in 0..64 {
        held.hold(prefix(at), &asked, now);
    }
    let other = elsewhere(&held, &asked.name);
    let filling = other.clone();
    *lock_held(&held.after_room.0) = Some(Box::new(move |table: &Suppressed| {
        let mut at = 1_000;
        while table.len() < table.most {
            table.hold(prefix(at), &filling, now);
            at += 1;
        }
    }));
    let later = now + Duration::from_millis(1);
    held.hold(prefix(64), &asked, later);
    assert!(
        held.holds(prefix(64), &asked, later),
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
        held.hold(prefix(at), &old, start);
    }
    let soon = start + Duration::from_millis(900);
    for at in 0..half {
        held.hold(prefix(at), &live, soon);
    }
    assert_eq!(held.len(), MOST_SUPPRESSED);
    let late = start + Duration::from_millis(1_200);
    held.hold(prefix(half), &live, late);
    for at in 0..=half {
        assert!(
            held.holds(prefix(at), &live, late),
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
        held.hold(prefix(next), &asked, start);
        met.push(next);
        next += 1;
    }
    while held.len() < held.most {
        held.hold(prefix(next), &old, start);
        next += 1;
    }
    for round in 1..=8u64 {
        let then = start + Duration::from_millis(10 * round);
        // Every hold of the name is met again, so each is newer than every hold of the other.
        for at in &met {
            assert!(
                held.holds(prefix(*at), &asked, then),
                "round {round}: the hold of prefix {at}, met a moment ago, went; shards {:?}",
                sizes(&held)
            );
        }
        held.hold(prefix(next), &asked, then);
        met.push(next);
        next += 1;
        // The table fills again with holds of the other name, met long ago.
        while held.len() < held.most {
            held.hold(prefix(next), &old, start);
            next += 1;
        }
        assert!(
            sizes(&held)[mine] >= met.len(),
            "round {round}: {:?}",
            sizes(&held)
        );
    }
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
        held.hold(client, &ask(&failing_wire(at, true)), now);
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
        held.hold(client, other, then);
        for (name, question) in asked.iter().enumerate() {
            assert!(
                held.holds(client, question, then),
                "the hold of name {name} was lost after {at} other names"
            );
        }
    }
    assert!(held.len() <= 256);
    assert!(
        !held.holds(ip("198.51.100.1"), &asked[0], now),
        "control: another prefix is not held"
    );
    assert!(
        !held.holds(client, &question("other.example.com"), now),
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
        held.hold(ip("192.0.2.1"), &asked, now);
    }
    assert!(
        sizes(&held).iter().all(|size| *size > 0),
        "every shard holds"
    );
    let other = Grouping::of_lengths(32, 128);
    held.regroup(other);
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
