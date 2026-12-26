#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, RData, Record, RecordType, Ttl};
use tadoru_core::cached::Flush;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name this test wrote")
}

/// A DNSKEY set at `apex` of `count` keys, each `length` bytes long.
fn keys(apex: &str, count: u8, length: usize) -> Link {
    let records = (0..count)
        .map(|n| {
            let key = Dnskey::new(
                DnskeyFlags::new(0x0101),
                Dnskey::PROTOCOL,
                Algorithm::ED25519,
                vec![n; length],
            );
            Record::new(
                name(apex),
                Class::IN,
                Ttl::new(3600).unwrap(),
                RData::Dnskey(key),
            )
        })
        .collect();
    Link::Secure {
        keys: RecordSet::new(records).unwrap(),
    }
}

const HOUR: Duration = Duration::from_secs(3600);

fn insecure() -> Link {
    Link::Insecure(Unsigned::Proved)
}

#[test]
fn a_link_is_held_until_it_expires() {
    let now = Instant::now();
    let chain = Chain::default();
    assert!(chain.insert(
        name("."),
        keys(".", 2, 32),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));

    let found = chain.get(&name("."), now).expect("the root");
    assert_eq!(*found.link(), keys(".", 2, 32));
    assert_eq!(found.expires_at(), now + HOUR);
    assert!(
        chain.get(&name("."), now + HOUR).is_none(),
        "dead at its end"
    );
    assert!(chain.get(&name("com"), now).is_none());
}

/// A link ends no later than the link above it, so a parent whose keys roll takes its
/// children with it.
#[test]
fn a_link_never_outlives_the_link_above_it() {
    let now = Instant::now();
    let chain = Chain::default();
    let short = Duration::from_secs(60);
    assert!(chain.insert(
        name("."),
        keys(".", 1, 32),
        short,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    assert!(chain.insert(
        name("com"),
        keys("com", 1, 32),
        HOUR,
        Above::Zone(&name(".")),
        Grounds::NONE,
        now
    ));
    assert!(chain.insert(
        name("example.com"),
        insecure(),
        HOUR,
        Above::Zone(&name("com")),
        Grounds::NONE,
        now
    ));

    assert_eq!(
        chain.get(&name("com"), now).unwrap().expires_at(),
        now + short
    );
    let child = chain.get(&name("example.com"), now).unwrap();
    assert_eq!(
        child.expires_at(),
        now + short,
        "the root bounds the grandchild too"
    );
}

/// A flush removes the link at a name, or every link at and below it, or every link there is.
/// A link above the name stays: it is another zone's, and a chase asks for it again on its own.
/// A fence of the one epoch `epoch`.
fn fence_of(epoch: &Epoch) -> Fence {
    let mut fence = Fence::default();
    fence.add(epoch);
    fence
}

/// The check of a write and its put are one step under the lock of the shard, so a flush that
/// runs to its end between the old place of the check and the write stops the write. A thread
/// inserts a link and pauses before the write lock, and the test moves one input of the check
/// alone:
///
/// - own: a flush of the store that the link goes into, with no fence and no count;
/// - fence: a flush of another store, whose epoch the fence holds;
/// - count: the count of flushes of the server, moved twice, with no store flushed.
///
/// Then the release: the link is not stored. Control: the same with nothing moved, and it is.
/// Breaks, each of which makes its case store: drop the check of the own epoch, of the fence,
/// or of the count, or make the whole check before the pause.
#[test]
fn a_flush_between_the_check_and_the_write_stores_nothing() {
    let now = Instant::now();
    let zone = name("write.barrier.test");
    for case in ["own", "fence", "count"] {
        for moved in [false, true] {
            let store = Chain::default();
            let other = Chain::default();
            let flushes = tadoru_core::Flushes::default();
            let fence = match case {
                "fence" => fence_of(&other.epoch()),
                _ => Fence::default(),
            };
            let grounds = Grounds {
                fence: &fence,
                seen: (case == "count").then(|| (flushes.seen(), &flushes)),
                decider: None,
            };
            std::thread::scope(|scope| {
                let pause = pause::Pause::before_write(&store, &zone);
                let writer = scope.spawn(|| {
                    store.insert(zone.clone(), insecure(), HOUR, Above::Anchor, grounds, now)
                });
                pause.reached();
                if moved {
                    match case {
                        "own" => {
                            store.flush(&Flush::Below(name("elsewhere.test")));
                        }
                        "fence" => {
                            other.flush(&Flush::All);
                        }
                        _ => {
                            drop(flushes.begin());
                        }
                    }
                }
                pause.release();
                let stored = writer.join().unwrap();
                assert_eq!(stored, !moved, "{case} {moved}: the answer of the write");
                assert_eq!(
                    store.get(&zone, now).is_some(),
                    !moved,
                    "{case} {moved}: the link"
                );
            });
        }
    }
}

/// A flush that removes the parent between its read in `insert` and the write of the child
/// stops the child, which would hang in the store under no parent. Control: no
/// flush, and the child is stored under its parent. Break: drop the check of the epoch that
/// `insert` reads before the parent, and the child is stored alone.
#[test]
fn a_flush_between_the_parent_read_and_the_write_stores_nothing() {
    let now = Instant::now();
    let parent = name("parent.barrier.test");
    let child = name("child.parent.barrier.test");
    for flushed in [false, true] {
        let store = Chain::default();
        let above = Grounds::NONE;
        assert!(store.insert(parent.clone(), insecure(), HOUR, Above::Anchor, above, now));
        std::thread::scope(|scope| {
            let pause = pause::Pause::before_write(&store, &child);
            let writer = scope.spawn(|| {
                let under = Above::Zone(&parent);
                store.insert(child.clone(), insecure(), HOUR, under, Grounds::NONE, now)
            });
            pause.reached();
            if flushed {
                store.flush(&Flush::Below(parent.clone()));
            }
            pause.release();
            assert_eq!(writer.join().unwrap(), !flushed, "{flushed}: the write");
            assert_eq!(
                store.get(&child, now).is_some(),
                !flushed,
                "{flushed}: the child"
            );
            assert_eq!(
                store.get(&parent, now).is_some(),
                !flushed,
                "{flushed}: the parent"
            );
        });
    }
}

/// An epoch read while a flush of its store runs holds nothing, so a link written from it
/// before the flush ends is refused, even into a shard that the flush already passed. The flush
/// pauses after its removal and before its end. With one flush, and with two at once, which
/// leave the count even. Control: an epoch read after the flushes end stores. Break 1: let
/// `Flushes::since` pass a read that saw a flush run, and the link of each count is stored and
/// survives the flushes. Break 2: let `Chain::epoch` read a `Flushes` other than that of its
/// store, and the control fails.
#[test]
fn an_epoch_read_while_a_flush_runs_holds_nothing() {
    let now = Instant::now();
    let zone = name("read.barrier.test");
    for count in [1, 2] {
        let store = Chain::default();
        let names = [name("one.barrier.test"), name("two.barrier.test")];
        std::thread::scope(|scope| {
            let mut pauses = Vec::new();
            for flushed in &names[..count] {
                let pause = pause::Pause::after_removal(&store, flushed);
                let below = Flush::Below(flushed.clone());
                let store = &store;
                scope.spawn(move || store.flush(&below));
                pause.reached();
                pauses.push(pause);
            }
            let epoch = store.epoch();
            assert!(!epoch.holds(), "{count}: the epoch of a flush that runs");
            let bound = ReplyBound::new(now + HOUR, &store);
            assert!(!bound.holds(), "{count}: the bound of a reply asked then");
            let fence = fence_of(&epoch);
            let grounds = Grounds {
                fence: &fence,
                seen: None,
                decider: None,
            };
            let written = store.insert(zone.clone(), insecure(), HOUR, Above::Anchor, grounds, now);
            assert!(!written, "{count}: the write while the flushes run");
            drop(pauses);
        });
        assert!(
            store.get(&zone, now).is_none(),
            "{count}: no link after the flushes"
        );
        let fence = fence_of(&store.epoch());
        let grounds = Grounds {
            fence: &fence,
            seen: None,
            decider: None,
        };
        assert!(
            store.insert(zone.clone(), insecure(), HOUR, Above::Anchor, grounds, now),
            "{count}: control, a fresh epoch stores"
        );
    }
}

/// A flush of every store marks them all before it removes from any, so a child written into
/// a store that the flush already passed, from a parent of a store that it has not reached yet,
/// is refused. Store S holds the parent, and the test reads it, as a
/// chase keeps it. `Chain::flush_all` over D and then S pauses after the removal of D. The test
/// writes the child into D under the parent it read: refused, and no child after the flush.
/// After the flush, the parent read before it refuses the child with no fence too, by its own
/// epoch. Control: with the parent put back and read again, the child is stored. Break 1: flush
/// each store in turn, with one `Chain::flush` per store, so S begins only after the removal of
/// D, and the child is stored and survives the flush of S. Break 2: drop the check of the epoch
/// of a parent of another store in `insert`, and the write with no fence is stored. A break that
/// begins every store first and ends the mark of each after its own removal passes this test,
/// and fails `a_flush_of_every_store_keeps_the_mark_of_a_store_it_passed`.
#[test]
fn a_flush_of_every_store_fences_a_parent_of_a_store_not_reached_yet() {
    let now = Instant::now();
    let parent = name("parent.cross.test");
    let child = name("child.parent.cross.test");
    let (first, second) = (Chain::default(), Chain::default());
    let put = || {
        let link = insecure();
        assert!(second.insert(
            parent.clone(),
            link,
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
    };
    put();
    let held = second.get(&parent, now).unwrap();
    std::thread::scope(|scope| {
        let pause = pause::Pause::after_removal(&first, &parent);
        let flushing =
            scope.spawn(|| Chain::flush_all([&first, &second], &Flush::Below(parent.clone())));
        pause.reached();
        let fence = fence_of(held.epoch());
        let grounds = Grounds {
            fence: &fence,
            seen: None,
            decider: None,
        };
        let under = Above::Held(&parent, &held);
        let written = first.insert(child.clone(), insecure(), HOUR, under, grounds, now);
        assert!(!written, "the write between the two removals");
        pause.release();
        assert_eq!(flushing.join().unwrap(), 1, "the flush removed the parent");
    });
    assert!(first.get(&child, now).is_none(), "no child after the flush");
    let under = Above::Held(&parent, &held);
    assert!(
        !first.insert(child.clone(), insecure(), HOUR, under, Grounds::NONE, now),
        "a parent of another store read before the flush, with no fence"
    );
    put();
    let held = second.get(&parent, now).unwrap();
    let fence = fence_of(held.epoch());
    let grounds = Grounds {
        fence: &fence,
        seen: None,
        decider: None,
    };
    let under = Above::Held(&parent, &held);
    assert!(
        first.insert(child.clone(), insecure(), HOUR, under, grounds, now),
        "control: the child of a parent read after the flush"
    );
}

/// A flush of every store keeps the mark of each store until the last removal, the stores that
/// it already passed included. `Chain::flush_all` over D and then S
/// pauses after the removal of S, when the removal of D is done. A fresh epoch of D holds
/// nothing, and a write into D refuses on its own epoch, with no fence. An epoch of D read while
/// a second flush of D runs too holds nothing, and the two epochs, at two counts, are two
/// entries of a fence.
/// Control: after the flushes, the same write is stored. Break: end the mark of each store after
/// its own removal, and the write into D is stored while S is still being flushed.
#[test]
fn a_flush_of_every_store_keeps_the_mark_of_a_store_it_passed() {
    let now = Instant::now();
    let zone = name("passed.cross.test");
    let (first, second) = (Chain::default(), Chain::default());
    let gone = name("gone.cross.test");
    let other = name("other.cross.test");
    std::thread::scope(|scope| {
        let pause = pause::Pause::after_removal(&second, &gone);
        let flushing =
            scope.spawn(|| Chain::flush_all([&first, &second], &Flush::Below(gone.clone())));
        pause.reached();
        let early = first.epoch();
        assert!(!early.holds(), "an epoch of a store the flush passed");
        let written = first.insert(
            zone.clone(),
            insecure(),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now,
        );
        assert!(!written, "a write into a store the flush passed");
        let again = pause::Pause::after_removal(&first, &other);
        let second_flush = scope.spawn(|| first.flush(&Flush::Below(other.clone())));
        again.reached();
        let late = first.epoch();
        assert!(
            !late.holds(),
            "an epoch read while two flushes run, which the first does not show"
        );
        let mut fence = fence_of(&early);
        fence.add(&late);
        // Both stay in the fence, as two counts of one store did before. Before that, two reads
        // during flushes were one epoch whatever their counts.
        let printed = format!("{fence:?}");
        assert_eq!(printed.matches("Epoch").count(), 2, "{printed}");
        again.release();
        assert_eq!(second_flush.join().unwrap(), 0);
        pause.release();
        assert_eq!(flushing.join().unwrap(), 0);
    });
    assert!(first.get(&zone, now).is_none(), "no link after the flushes");
    assert!(
        first.insert(
            zone.clone(),
            insecure(),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ),
        "control: the write after the flushes"
    );
}

#[test]
fn a_flush_removes_the_links_it_names() {
    use tadoru_core::cached::Flush;
    let now = Instant::now();
    let filled = || {
        let chain = Chain::with_shards(1, Chain::DEFAULT_BYTES);
        assert!(chain.insert(
            name("."),
            keys(".", 1, 32),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        for apex in ["com", "example.com", "www.example.com"] {
            let parent = name(apex).parent().map(Name::into_owned).unwrap();
            assert!(chain.insert(
                name(apex),
                keys(apex, 1, 32),
                HOUR,
                Above::Zone(&parent),
                Grounds::NONE,
                now
            ));
        }
        chain
    };
    let chain = filled();
    assert_eq!(chain.len(), 4);
    // The name and the names below it, because a link below this one rests on it.
    assert_eq!(chain.flush(&Flush::Name(name("example.com"))), 2);
    assert!(chain.get(&name("example.com"), now).is_none());
    assert!(chain.get(&name("www.example.com"), now).is_none());
    assert!(
        chain.get(&name("com"), now).is_some(),
        "the zone above stays"
    );

    let chain = filled();
    assert_eq!(chain.flush(&Flush::Below(name("example.com"))), 2);
    assert!(chain.get(&name("com"), now).is_some());
    assert_eq!(chain.len(), 2);

    let chain = filled();
    assert_eq!(chain.flush(&Flush::All), 4);
    assert!(chain.is_empty());
    assert_eq!(chain.accounted_bytes(), 0, "the bytes go back");
}

/// A zone whose parent another route's store holds hangs under the parent's link as that
/// store holds it, and ends no later than it. A dead or Bogus parent carries nothing.
#[test]
fn a_parent_held_by_another_store_bounds_its_child() {
    let now = Instant::now();
    let public = Chain::default();
    let private = Chain::new(Chain::FORWARD_BYTES);
    let short = Duration::from_secs(60);
    assert!(public.insert(
        name("."),
        keys(".", 1, 32),
        short,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    let parent = public.get(&name("."), now).unwrap();
    assert!(private.insert(
        name("corp"),
        keys("corp", 1, 32),
        HOUR,
        Above::Held(&name("."), &parent),
        Grounds::NONE,
        now
    ));
    assert_eq!(
        private.get(&name("corp"), now).unwrap().expires_at(),
        now + short
    );
    assert!(
        !private.insert(
            name("lab"),
            keys("lab", 1, 32),
            HOUR,
            Above::Held(&name("."), &parent),
            Grounds::NONE,
            now + short
        ),
        "a dead parent"
    );
    assert!(public.insert(
        name("bad"),
        Link::Bogus(Fault::Signature),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    let bogus = public.get(&name("bad"), now).unwrap();
    assert!(
        !private.insert(
            name("x.bad"),
            keys("x.bad", 1, 32),
            HOUR,
            Above::Held(&name("bad"), &bogus),
            Grounds::NONE,
            now
        ),
        "a Bogus parent"
    );
}

/// A link whose parent the store does not hold has nothing that bounds it, and a parent that is
/// not above the zone proved nothing about it.
#[test]
fn a_link_with_no_live_parent_above_it_is_refused() {
    let now = Instant::now();
    let chain = Chain::default();
    assert!(!chain.insert(
        name("example.com"),
        insecure(),
        HOUR,
        Above::Zone(&name("com")),
        Grounds::NONE,
        now
    ));

    assert!(chain.insert(
        name("com"),
        keys("com", 1, 32),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    assert!(!chain.insert(
        name("example.org"),
        insecure(),
        HOUR,
        Above::Zone(&name("com")),
        Grounds::NONE,
        now
    ));
    assert!(!chain.insert(
        name("com"),
        insecure(),
        HOUR,
        Above::Zone(&name("com")),
        Grounds::NONE,
        now
    ));
    let later = now + HOUR;
    assert!(!chain.insert(
        name("example.com"),
        insecure(),
        HOUR,
        Above::Zone(&name("com")),
        Grounds::NONE,
        later
    ));
    assert!(chain.get(&name("example.com"), now).is_none());
}

/// RFC 9520 section 3.2 bounds a remembered failure to five minutes.
#[test]
fn a_bogus_link_lives_five_minutes_at_most() {
    let now = Instant::now();
    let chain = Chain::default();
    let bogus = Link::Bogus(Fault::DsMismatch);
    assert!(chain.insert(
        name("broken.test"),
        bogus,
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    let held = chain.get(&name("broken.test"), now).unwrap();
    assert_eq!(held.expires_at(), now + Chain::MOST_FAILURE);
}

/// An `Inside` link names the zone that holds its name, and that zone is the parent that proved
/// it, with keys. An anchor proves no such thing.
#[test]
fn an_inside_link_names_the_parent_that_proved_it() {
    let now = Instant::now();
    let chain = Chain::default();
    let inside = |apex: &str| Link::Inside { apex: name(apex) };
    let example = name("example.com");
    assert!(chain.insert(
        example.clone(),
        keys("example.com", 1, 32),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    let www = name("www.example.com");
    assert!(chain.insert(
        www.clone(),
        inside("example.com"),
        HOUR,
        Above::Zone(&example),
        Grounds::NONE,
        now
    ));
    assert!(!chain.insert(
        www.clone(),
        inside("com"),
        HOUR,
        Above::Zone(&example),
        Grounds::NONE,
        now
    ));
    assert!(!chain.insert(
        www,
        inside("example.com"),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    let deeper = name("a.www.example.com");
    let under_inside = Above::Zone(&name("www.example.com"));
    assert!(
        !chain.insert(deeper, insecure(), HOUR, under_inside, Grounds::NONE, now),
        "nothing hangs under a name that is not a zone"
    );
}

/// The chain runs down through Secure links. Keys under an Insecure or a Bogus parent were not
/// proved by anything, and an Insecure zone under a Bogus one would hide the failure.
#[test]
fn a_link_follows_only_a_parent_that_can_carry_it() {
    let now = Instant::now();
    let chain = Chain::default();
    let (open, broken) = (name("open.test"), name("broken.test"));
    assert!(chain.insert(
        open.clone(),
        insecure(),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    assert!(chain.insert(
        broken.clone(),
        Link::Bogus(Fault::DsMismatch),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));

    let signed = |apex: &str| keys(apex, 1, 32);
    let child = |apex: &str| name(apex);
    assert!(!chain.insert(
        child("a.open.test"),
        signed("a.open.test"),
        HOUR,
        Above::Zone(&open),
        Grounds::NONE,
        now
    ));
    assert!(chain.insert(
        child("b.open.test"),
        insecure(),
        HOUR,
        Above::Zone(&open),
        Grounds::NONE,
        now
    ));
    assert!(!chain.insert(
        child("a.broken.test"),
        insecure(),
        HOUR,
        Above::Zone(&broken),
        Grounds::NONE,
        now
    ));
    let bogus = Link::Bogus(Fault::RrsigsMissing);
    assert!(chain.insert(
        child("b.broken.test"),
        bogus,
        HOUR,
        Above::Zone(&broken),
        Grounds::NONE,
        now
    ));
}

/// A Secure link holds the DNSKEY set of its own apex and nothing else.
#[test]
fn secure_keys_are_the_dnskey_set_of_the_apex() {
    let now = Instant::now();
    let chain = Chain::default();
    assert!(!chain.insert(
        name("example.com"),
        keys("example.org", 1, 32),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    let addresses = RecordSet::new(vec![Record::new(
        name("example.com"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    )])
    .unwrap();
    let link = Link::Secure { keys: addresses };
    assert!(!chain.insert(
        name("example.com"),
        link,
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
}

#[test]
fn a_link_that_lives_no_time_is_not_stored() {
    let now = Instant::now();
    let chain = Chain::default();
    assert!(!chain.insert(
        name("."),
        keys(".", 1, 32),
        Duration::ZERO,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    assert!(chain.is_empty());
}

/// A new link replaces the one it follows, and the bytes follow it.
#[test]
fn a_new_link_replaces_the_old_one() {
    let now = Instant::now();
    let chain = Chain::with_shards(1, 0);
    assert!(chain.insert(
        name("."),
        keys(".", 4, 256),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    let large = chain.accounted_bytes();
    assert!(chain.insert(
        name("."),
        keys(".", 1, 32),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    assert_eq!(chain.len(), 1);
    assert_eq!(
        *chain.get(&name("."), now).unwrap().link(),
        keys(".", 1, 32)
    );
    assert!(chain.accounted_bytes() < large);
}

/// A link keeps the generation of the local copy of the root whose evidence proved it, and a link
/// that replaces it keeps its own, where servers gave it. A link of the copy that replaces one of
/// a server takes the tag. Breaks: keep the tag of the link before. Store no tag.
#[test]
fn a_link_keeps_the_tag_of_the_copy_that_proved_it() {
    use crate::local_root::CopyGeneration;
    let now = Instant::now();
    let chain = Chain::default();
    let generation = CopyGeneration::new(5);
    let put = |link: Link, copy| {
        chain.insert_with(
            name("."),
            link,
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            copy,
            now,
        )
    };
    assert!(put(keys(".", 1, 32), Some(generation)));
    assert_eq!(chain.get(&name("."), now).unwrap().copy(), Some(generation));
    assert!(put(Link::Bogus(Fault::DnskeyMissing), None));
    assert_eq!(chain.get(&name("."), now).unwrap().copy(), None);
    assert!(put(Link::Bogus(Fault::DnskeyMissing), Some(generation)));
    assert_eq!(chain.get(&name("."), now).unwrap().copy(), Some(generation));
    assert!(chain.insert(
        name("."),
        keys(".", 1, 32),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    assert_eq!(chain.get(&name("."), now).unwrap().copy(), None);
}

/// A chain reply of the copy carries its tag in its bound, which the chase hears, and a waiter of
/// the single flight gets the same tag. A reply of a server carries none. Break: leave the tag out
/// of the bound.
#[tokio::test]
async fn a_chain_reply_of_the_copy_carries_its_tag_to_a_waiter() {
    use crate::local_root::CopyGeneration;
    let chain = Chain::default();
    let generation = CopyGeneration::new(8);
    let dnskey = Question {
        name: Name::root(),
        qtype: RecordType::DNSKEY,
        qclass: Class::IN,
    };
    let Joined::Leader(leader) = chain.ask(&dnskey) else {
        panic!("the first asks");
    };
    let Joined::Waiter(mut waiting) = chain.ask(&dnskey) else {
        panic!("the second waits");
    };
    let plain = ChainReply::new(reply_with(&[300]), Instant::now(), None, chain.epoch());
    assert_eq!(plain.copy(), None);
    assert_eq!(plain.bound().copy(), None);
    let reply = Arc::new(plain.with_copy(Some(crate::local_root::test_copy(generation))));
    assert_eq!(reply.bound().copy(), Some(generation));
    leader.finish(Some(reply));
    let heard = waiting
        .recv()
        .await
        .flatten()
        .expect("the reply of the leader");
    assert_eq!(heard.copy(), Some(generation));
    assert_eq!(heard.bound().copy(), Some(generation));
}

/// A DNSKEY set past the share one link may take of a shard is refused. The largest the
/// smallest shard takes is a set of some twenty RSA keys of 4096 bits.
#[test]
fn a_link_past_its_share_of_a_shard_is_refused() {
    let now = Instant::now();
    let chain = Chain::with_shards(1, 0);
    assert!(chain.insert(
        name("."),
        keys(".", 20, 520),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    assert!(!chain.insert(
        name("hostile.test"),
        keys("hostile.test", 200, 520),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
}

/// A namespace built to fill the store does not take it past its budget.
#[test]
fn the_byte_budget_holds_under_a_flood() {
    let now = Instant::now();
    let chain = Chain::with_shards(2, 0);
    for n in 0..20_000 {
        let zone = format!("z{n}.attacker.test");
        chain.insert(
            name(&zone),
            keys(&zone, 1, 64),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now,
        );
    }

    assert!(chain.accounted_bytes() <= 2 * Chain::MIN_SHARD_BYTES);
    assert!(chain.len() > 100, "the store held almost nothing");
    assert!(
        chain.len() < 20_000,
        "nothing was evicted, so the test proves nothing"
    );
}

/// A flood of deep zones does not take the top of the tree. Each chase that stores a link reads
/// the link above it, so the root and `test` are used on every insert of the flood.
#[test]
fn the_top_of_the_tree_survives_a_flood_of_deep_zones() {
    let now = Instant::now();
    let chain = Chain::with_shards(1, 0);
    assert!(chain.insert(
        name("."),
        keys(".", 2, 256),
        HOUR,
        Above::Anchor,
        Grounds::NONE,
        now
    ));
    assert!(chain.insert(
        name("com"),
        keys("com", 1, 256),
        HOUR,
        Above::Zone(&name(".")),
        Grounds::NONE,
        now
    ));
    for _ in 0..3 {
        chain.get(&name("com"), now);
    }
    for n in 0..20_000u64 {
        let at = now + Duration::from_millis(n);
        let zone = name(&format!("z{n}.attacker.test"));
        chain.insert(
            zone,
            insecure(),
            HOUR,
            Above::Zone(&name(".")),
            Grounds::NONE,
            at,
        );
    }

    assert!(
        chain.len() < 20_000,
        "nothing was evicted, so the test proves nothing"
    );
    assert!(chain.get(&name("."), now).is_some(), "the root went");
    assert!(chain.get(&name("com"), now).is_some(), "com went");
}

/// The map and the sample list stay in step through removals.
#[test]
fn the_sample_list_and_the_map_stay_in_step() {
    let now = Instant::now();
    let chain = Chain::with_shards(1, 0);
    for n in 0..5_000 {
        let zone = format!("z{n}.attacker.test");
        chain.insert(
            name(&zone),
            keys(&zone, 1, 64),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now,
        );
    }

    let shard = lock_read(&chain.shards[0]);
    assert_eq!(shard.sample.len(), shard.zones.len());
    for (key, held) in &shard.zones {
        assert_eq!(*shard.sample[held.slot], **key);
    }
}

#[test]
fn a_small_budget_is_not_multiplied_by_the_shard_count() {
    assert_eq!(
        Chain::with_shards(64, Chain::DEFAULT_BYTES).shards.len(),
        32
    );
    assert_eq!(Chain::with_shards(32, Chain::FORWARD_BYTES).shards.len(), 4);
    assert_eq!(Chain::with_shards(32, 1).shards.len(), 1);
}

/// A reply to `example. DNSKEY` with one record of each TTL in `ttls`, in the answers.
fn reply_with(ttls: &[u32]) -> Message<'static> {
    let query = Message::query(
        1,
        dns_proto::Opcode::QUERY,
        Question {
            name: name("example"),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        },
    );
    let mut reply = Message::response_to(&query, 1232).into_owned();
    reply.answers = ttls
        .iter()
        .map(|&ttl| {
            dns_proto::Record::new(
                name("example"),
                Class::IN,
                dns_proto::Ttl::new(ttl).unwrap(),
                dns_proto::RData::A([192, 0, 2, 1].into()),
            )
        })
        .collect();
    reply
}

/// A chain reply expires at its receipt plus the least TTL of the records a chase reads, and
/// serves another chase only before that, under the same count of flushes, and while its store
/// was not flushed since. One of TTL 0, or with no records, serves the chase that asked it
/// alone.
#[test]
fn a_chain_reply_serves_another_chase_within_its_ttl_and_its_flushes() {
    let flushes = tadoru_core::Flushes::default();
    let before = flushes.seen();
    drop(flushes.begin());
    let after = flushes.seen();
    let received = Instant::now();
    let second = Duration::from_secs(1);
    let chain = Chain::default();

    let reply = ChainReply::new(
        reply_with(&[300, 60]),
        received,
        Some(before),
        chain.epoch(),
    );
    assert_eq!(reply.expires_at(), received + Duration::from_secs(60));
    assert!(reply.for_chase(Some(before), received).is_some());
    assert!(
        reply
            .for_chase(Some(before), received + 59 * second)
            .is_some()
    );
    assert!(
        reply
            .for_chase(Some(before), received + 60 * second)
            .is_none(),
        "past its least TTL"
    );
    assert!(
        reply.for_chase(Some(after), received).is_none(),
        "a flush between the starts"
    );
    assert!(reply.for_chase(None, received).is_none(), "no count");

    // A flush of the store since the leader began to ask: Stale, though the TTL and the count of
    // the server hold.
    let fenced = ChainReply::new(reply_with(&[300]), received, Some(before), chain.epoch());
    assert!(fenced.for_chase(Some(before), received).is_some());
    chain.flush(&tadoru_core::cached::Flush::Below(name("other")));
    assert!(
        fenced.for_chase(Some(before), received).is_none(),
        "a flush of the store"
    );
    assert!(reply.for_chase(Some(before), received).is_none());
    let fresh = ChainReply::new(reply_with(&[300]), received, Some(before), chain.epoch());
    assert!(
        fresh.for_chase(Some(before), received).is_some(),
        "after the flush"
    );

    // A record that no chase reads, an NS set in the authority section, does not shorten it.
    let mut padded = reply_with(&[300]);
    padded.authorities.push(Record::new(
        name("example"),
        Class::IN,
        Ttl::new(1).unwrap(),
        RData::Ns(name("ns.example")),
    ));
    let padded = ChainReply::new(padded, received, None, chain.epoch());
    assert_eq!(padded.expires_at(), received + Duration::from_secs(300));

    // A signature that a chase reads shortens it to its Original TTL, however long the TTL of the
    // records says, in the answer and in a denial. One over a set that no chase reads does not.
    // Break: read the TTL of the signature alone.
    let example = crate::chase::testing::Signed::around_now("example");
    let set = |rdata, original| {
        let ttl = Ttl::new(original).unwrap();
        let mut records = example.sign(vec![Record::new(name("example"), Class::IN, ttl, rdata)]);
        for record in &mut records {
            record.ttl = Ttl::new(300).unwrap();
        }
        records
    };
    let nsec = RData::Nsec(dns_proto::Nsec {
        next_domain_name: name("z.example"),
        type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::NS]),
    });
    let mut answered = reply_with(&[]);
    answered.answers = set(RData::Dnskey(example.dnskey.clone()), 60);
    let mut denied = reply_with(&[]);
    denied.authorities = set(nsec, 60);
    let mut unread = reply_with(&[300]);
    unread.authorities = set(RData::Ns(name("ns.example")), 60);
    for (reply, lives) in [(answered, 60), (denied, 60), (unread, 300)] {
        let reply = ChainReply::new(reply, received, None, chain.epoch());
        assert_eq!(reply.expires_at(), received + Duration::from_secs(lives));
    }

    let uncounted = ChainReply::new(reply_with(&[60]), received, None, chain.epoch());
    assert!(uncounted.for_chase(None, received).is_some());
    assert!(uncounted.for_chase(Some(before), received).is_none());

    for ttls in [&[0, 300][..], &[]] {
        let spent = ChainReply::new(reply_with(ttls), received, Some(before), chain.epoch());
        assert_eq!(spent.expires_at(), received, "{ttls:?}");
        assert!(
            spent.for_chase(Some(before), received).is_none(),
            "{ttls:?}"
        );
        assert_eq!(spent.message().answers.len(), ttls.len());
    }
}

/// The budget of kept replies holds at its exact edge: a reserve of what is left passes, one
/// byte more does not, and a charge goes back when it drops.
#[test]
fn the_budget_of_kept_replies_holds_at_its_edge() {
    let kept = Arc::new(KeptBytes::new(1000));
    let most = kept.reserve(1000).expect("all of it fits");
    assert_eq!(kept.used(), 1000);
    assert!(kept.reserve(1).is_none(), "nothing is left");
    drop(most);
    assert_eq!(kept.used(), 0);
    let part = kept.reserve(600).expect("part of it");
    assert!(kept.reserve(401).is_none(), "one byte more than is left");
    let rest = kept.reserve(400).expect("the rest");
    assert_eq!(kept.used(), 1000);
    assert!(kept.reserve(usize::MAX).is_none(), "a sum that overflows");
    drop((part, rest));
    assert_eq!(kept.used(), 0);
}

/// Eight threads that reserve at once never pass the budget together, and every charge goes
/// back.
#[test]
fn reserves_at_once_never_pass_the_budget() {
    let kept = Arc::new(KeptBytes::new(10_000));
    // Each thread holds its charges until all have reserved, so none goes back early.
    let all = Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (kept, all) = (Arc::clone(&kept), Arc::clone(&all));
            std::thread::spawn(move || {
                let mut held = Vec::new();
                for _ in 0..1000 {
                    if let Some(charge) = kept.reserve(7) {
                        assert!(kept.used() <= 10_000);
                        held.push(charge);
                    }
                }
                all.wait();
                held.len()
            })
        })
        .collect();
    let granted: usize = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .sum();
    assert_eq!(granted, 10_000 / 7, "every byte that fits, and no more");
    assert_eq!(kept.used(), 0, "each charge went back with its thread");
}

/// A kept reply is charged at least what it holds, its OPT record and its additional section
/// dropped, and the charge goes back when the last holder drops it, not before. A reply with a
/// large option of EDNS is charged as one without it. A large record is charged at least its
/// length on the wire. Past the budget, a reply is not charged, and its flight is not kept.
#[test]
fn a_kept_reply_is_charged_what_it_holds_until_its_last_holder_drops_it() {
    let kept = Arc::new(KeptBytes::new(64 * 1024));
    let chain = Chain::default().with_kept(Arc::clone(&kept));
    let received = Instant::now();

    let plain = ChainReply::new(reply_with(&[300]), received, None, chain.epoch()).charged(&chain);
    let plain_bytes = kept.used();
    assert!(plain.kept() && plain_bytes > 0);
    drop(plain);
    assert_eq!(kept.used(), 0);

    let mut padded = reply_with(&[300]);
    padded.edns = Some(
        dns_proto::Edns::new(1232).with_extended_errors(&[dns_proto::ExtendedError::new(
            dns_proto::InfoCode::OTHER_ERROR,
        )
        .with_text("x".repeat(30_000))]),
    );
    padded.additionals = reply_with(&[300; 50]).answers;
    let padded = ChainReply::new(padded, received, None, chain.epoch());
    assert!(padded.message().edns.is_none() && padded.message().additionals.is_empty());
    let padded = padded.charged(&chain);
    assert_eq!(
        kept.used(),
        plain_bytes,
        "the option and the additionals are gone"
    );
    drop(padded);

    let mut long = reply_with(&[]);
    let strings: Vec<u8> = (0..40)
        .flat_map(|_| std::iter::once(255u8).chain(std::iter::repeat_n(b'a', 255)))
        .collect();
    let text = Record::new(
        name("example"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Txt(dns_proto::TxtData::new(&strings).unwrap()),
    )
    .into_owned();
    let wire = text.wire_len();
    long.answers.push(text);
    let long = Arc::new(ChainReply::new(long, received, None, chain.epoch()).charged(&chain));
    assert!(long.kept());
    assert!(kept.used() >= wire, "{} below {wire}", kept.used());
    let holder = Arc::clone(&long);
    drop(long);
    assert!(kept.used() >= wire, "a holder still has it");
    drop(holder);
    assert_eq!(kept.used(), 0);

    let tight = Arc::new(KeptBytes::new(plain_bytes - 1));
    let small = Chain::default().with_kept(tight);
    let refused =
        ChainReply::new(reply_with(&[300]), received, None, small.epoch()).charged(&small);
    assert!(!refused.kept(), "past the budget");
}

/// A vector with much room to spare is charged its room, rounded as the allocator rounds it,
/// up to and past the size where a block is mapped on its own. Each
/// reply holds one record in a vector of a capacity near that size.
#[test]
fn a_sparse_vector_is_charged_its_room() {
    let record = size_of::<Record<'static>>();
    for capacity in [
        1,
        100,
        128 * 1024 / record - 1,
        128 * 1024 / record + 1,
        4096,
    ] {
        let kept = Arc::new(KeptBytes::new(usize::MAX));
        let chain = Chain::default().with_kept(Arc::clone(&kept));
        let mut sparse = reply_with(&[]);
        let mut answers = Vec::with_capacity(capacity);
        answers.extend(reply_with(&[300]).answers);
        sparse.answers = answers;
        let room = sparse.answers.capacity() * record;
        let reply = ChainReply::new(sparse, Instant::now(), None, chain.epoch()).charged(&chain);
        assert!(reply.kept());
        assert!(
            kept.used() >= dns_proto::heap_block(room),
            "capacity {capacity}: {} below {}",
            kept.used(),
            dns_proto::heap_block(room)
        );
    }
}

/// The flights of one store stay inside their 256 while their replies are kept open: a join of
/// an open question waits and reads it at once, a new question is refused, and the slots come
/// back as the open flights drop.
#[tokio::test]
async fn open_flights_stay_inside_the_bound_of_a_store() {
    let chain = Chain::default().with_kept(Arc::new(KeptBytes::new(usize::MAX)));
    let question = |index: usize| Question {
        name: name(&format!("z{index}.example")),
        qtype: RecordType::DNSKEY,
        qclass: Class::IN,
    };
    let mut open = Vec::new();
    for index in 0..Chain::FLIGHTS {
        let Joined::Leader(leader) = chain.ask(&question(index)) else {
            panic!("question {index} leads");
        };
        let reply = ChainReply::new(reply_with(&[300]), Instant::now(), None, chain.epoch())
            .charged(&chain);
        open.push(leader.answer(Some(Arc::new(reply))));
    }
    let Joined::Waiter(mut waiting) = chain.ask(&question(7)) else {
        panic!("an open question waits");
    };
    assert!(matches!(waiting.recv().await, Some(Some(_))));
    assert!(matches!(
        chain.ask(&question(Chain::FLIGHTS)),
        Joined::Refused
    ));
    open.truncate(Chain::FLIGHTS - 1);
    assert!(matches!(
        chain.ask(&question(Chain::FLIGHTS)),
        Joined::Leader(_)
    ));
    drop(open);
    assert!(matches!(chain.ask(&question(0)), Joined::Leader(_)));
}

/// One question in flight per chain question: the second answer that needs the same keys waits
/// for the first one's reply, and a question for another type or zone is its own flight.
#[tokio::test]
async fn a_chain_question_is_asked_once() {
    let chain = Chain::default();
    let question = |apex: &str, qtype| Question {
        name: name(apex),
        qtype,
        qclass: Class::IN,
    };
    let dnskey = question("example.com", RecordType::DNSKEY);
    let Joined::Leader(leader) = chain.ask(&dnskey) else {
        panic!("the first asks");
    };
    let Joined::Waiter(mut waiting) = chain.ask(&dnskey) else {
        panic!("the second waits");
    };
    assert!(matches!(
        chain.ask(&question("example.com", RecordType::DS)),
        Joined::Leader(_)
    ));
    assert!(matches!(
        chain.ask(&question("example.org", RecordType::DNSKEY)),
        Joined::Leader(_)
    ));

    leader.finish(None);
    assert!(
        matches!(waiting.recv().await, Some(None)),
        "the waiter hears the reply"
    );
    assert!(
        matches!(chain.ask(&dnskey), Joined::Leader(_)),
        "a finished question is gone"
    );
}
