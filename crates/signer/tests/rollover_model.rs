//! A model of a rollover: true time, servers, a parent, a person and every cache.
//!
//! No validator may ever refuse a record, whatever a cache holds. Each fixed run names the break
//! that it finds. The random runs come on top.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::cast_precision_loss)]

#[path = "rollover_model/model.rs"]
mod model;
mod support;
#[path = "rollover_model/truth.rs"]
mod truth;

use std::collections::BTreeMap;

use dns_proto::DigestType;
use model::{Content, DAY, DsOf, Fault, HOUR, Key, Minutes, TWINS, World, cancel, finish};
use signer::KeyRole::{Csk, Ksk, Zsk};
use signer::{ClockSays, KeyMode, KeyRole, NextStep, RolloverStage, StatedFact, can_choose_goal};

const SHA1: DigestType = DigestType::SHA1;
const SHA256: DigestType = DigestType::SHA256;
const SHA384: DigestType = DigestType::SHA384;
const SM3: DigestType = DigestType::SM3;
/// The wait for the DNSKEY set.
const KEYS: Minutes = 3 * DAY + HOUR;
/// Longer than any run.
const NEVER: Minutes = 10_000 * DAY;

const OLD: &[DsOf] = &[(1, SHA256)];
const NEW: &[DsOf] = &[(9, SHA256)];

/// A cache has the set from before the new ZSK, and a record that the new ZSK alone signed.
const OLD_SET: &str = "keys [1, 2] by [1], record by [3]";

/// A cache has the DS of the old key, and a set from after that key went.
fn old_ds() -> String {
    format!("DS {OLD:?}, keys [9] by [9]")
}

/// The worlds with a KSK and with a CSK, each with its role.
fn doubled(servers: usize, parents: usize) -> [(World, KeyRole); 2] {
    [
        (World::ksk(servers, parents), Ksk),
        (World::csk(servers, parents), Csk),
    ]
}

/// Up to the change of the DS, which the person makes in the last hour of it.
fn delegated(mut world: World, role: KeyRole) -> World {
    world.start(role, 9, &[0]);
    world.run_with_person(KEYS + HOUR);
    assert_eq!(world.parents[0].names, NEW);
    world
}

/// Breaks: leave the DNSKEY wait or the signature wait of a ZSK out.
#[test]
fn two_zsk_rollovers_in_a_row_end() {
    let mut world = World::zsk(2);
    for (key, steps) in [(3, 2), (4, 4)] {
        world.start(Zsk, key, &[0, 5 * HOUR]);
        world.run(11 * DAY);
        assert_eq!((world.steps, world.stage()), (steps, RolloverStage::Idle));
        world.passes();
    }
}

/// A caller that keeps the waits of the first rollover ends no step of the second one. Break: do not
/// compare what a wait is for.
#[test]
fn a_wait_of_an_earlier_rollover_ends_nothing() {
    let mut world = World::zsk(1);
    world.start(Zsk, 3, &[0]);
    world.run(11 * DAY);
    assert_eq!(world.steps, 2);
    world.fault = Fault::KeepsTheWaits;
    world.start(Zsk, 4, &[0]);
    world.run(11 * DAY);
    assert_eq!(
        (world.steps, world.stage()),
        (2, RolloverStage::ZskPublished)
    );
    world.passes();
}

/// Breaks: leave the DNSKEY wait or the DS wait of a KSK or a CSK out.
#[test]
fn a_key_that_the_parent_names_is_replaced() {
    for (mut world, role) in doubled(2, 2) {
        world.start(role, 9, &[0, 5 * HOUR]);
        world.run_with_person(13 * DAY);
        assert_eq!((world.steps, world.stage()), (1, RolloverStage::Idle));
        assert_eq!(world.current.keys_by, [9]);
        world.passes();
    }
}

/// Break: leave the DS wait of a cancel out.
#[test]
fn a_cancel_waits_until_no_cache_has_the_new_ds() {
    for (world, role) in doubled(1, 2) {
        let mut world = delegated(world, role);
        world.run(DAY);
        world.choose(cancel(2));
        world.run_with_person(6 * DAY);
        assert_eq!((world.steps, &world.parents[0].names[..]), (0, OLD));
        world.run(DAY + 2 * HOUR);
        assert_eq!((world.steps, &world.current.keys_by[..]), (1, &[1][..]));
        world.passes();
    }
}

/// One server gives the old set to clients for 4 days, and no look can tell. Breaks: read silence as
/// an answer that confirms, or take a list that is not whole for a whole one.
fn unseen(fault: Fault, is_listed: bool) -> World {
    let mut world = World::zsk(2);
    world.fault = fault;
    world.start(Zsk, 3, &[0, 4 * DAY]);
    let server = &mut world.servers[1];
    (server.is_silent, server.is_unknown) = (is_listed, !is_listed);
    world.run(4 * DAY);
    let server = &mut world.servers[1];
    (server.is_silent, server.is_unknown) = (false, false);
    world.run(8 * DAY);
    world
}

#[test]
fn a_server_that_no_look_meets_holds_the_wait() {
    for is_listed in [true, false] {
        let mut world = unseen(Fault::None, is_listed);
        assert_eq!(world.stage(), RolloverStage::ZskReplaced);
        world.passes();
        unseen(Fault::CountsSilence, is_listed).refuses(OLD_SET);
    }
}

/// The wait ends a boot after it began. A caller that counts what the wall clock moved by breaks the
/// zone, and one that counts the real time of a boot has no proof of it.
#[test]
fn a_boot_proves_no_time() {
    for (fault, stepped, off) in [
        (Fault::None, 4 * DAY, HOUR),
        (Fault::None, 0, 4 * DAY),
        (Fault::CountsBoots, 4 * DAY, HOUR),
        (Fault::CountsBoots, 0, 4 * DAY),
    ] {
        let mut world = World::zsk(1);
        world.fault = fault;
        world.start(Zsk, 3, &[0]);
        world.run(HOUR);
        world.boot(stepped);
        world.pass(off);
        world.look_and_step(&[0]);
        assert_eq!(world.steps, usize::from(fault == Fault::CountsBoots));
        match fault {
            Fault::None => world.passes(),
            _ if off == HOUR => world.refuses(OLD_SET),
            // The time was long enough, and nothing proved it.
            _ => assert_eq!(
                world.failures,
                ["ZskPublished ends with 0 true minutes of 4380 for 0"]
            ),
        }
    }
}

/// Breaks: leave the signers of the DNSKEY set out, so the DS changes while one server has a set
/// that the old key alone signed.
#[test]
fn a_set_signed_by_the_old_key_alone_holds_the_ds() {
    for (mut world, role) in doubled(2, 1) {
        world.start(role, 9, &[0, NEVER]);
        let odd = Content {
            keys_by: vec![1],
            ..world.current.clone()
        };
        world.serve(1, odd);
        world.run_with_person(12 * DAY);
        assert_eq!((world.steps, &world.parents[0].names[..]), (0, OLD));
        let current = world.current.clone();
        world.serve(1, current);
        world.run_with_person(12 * DAY);
        assert_eq!(world.steps, 1);
        world.passes();
    }
}

/// Break: take the serial for the content.
#[test]
fn a_later_serial_with_the_old_keys_holds_the_wait() {
    let mut world = World::zsk(2);
    let old = Content {
        serial: 50_000,
        ..world.current.clone()
    };
    world.start(Zsk, 3, &[0, NEVER]);
    world.serve(1, old);
    world.run(12 * DAY);
    assert_eq!(world.steps, 0);
    world.passes();
}

/// Break: leave the second SOA out. Two copies with one serial then look like the good one.
#[test]
fn a_second_copy_with_old_signatures_holds_the_wait() {
    let mut world = World::zsk(1);
    world.start(Zsk, 3, &[0]);
    world.run(KEYS + HOUR);
    assert_eq!(world.stage(), RolloverStage::ZskReplaced);
    world.servers[0].second = Some(Content {
        rest_by: vec![2],
        ..world.current.clone()
    });
    world.run(DAY);
    world.drop_second(0);
    world.run(7 * DAY + HOUR);
    assert_eq!(world.steps, 2);
    world.passes();
}

/// Break: leave the signature wait of a CSK out. One server has the new DNSKEY set beside records
/// that the old key alone signed, until day 8. The DS wait ends before such a record leaves a cache.
#[test]
fn old_records_beside_the_new_set_hold_the_old_csk() {
    let mut world = World::csk(2, 1);
    world.start(Csk, 9, &[0, NEVER]);
    let mixed = Content {
        rest_by: vec![1],
        ..world.current.clone()
    };
    world.serve(1, mixed);
    world.run_with_person(8 * DAY);
    let current = world.current.clone();
    world.serve(1, current);
    world.run(6 * DAY);
    assert_eq!(world.steps, 0);
    world.run(DAY + 2 * HOUR);
    assert_eq!(world.steps, 1);
    world.passes();
}

/// A person changes the DS on the first day, before the server asks. That can fail, but the server
/// adds nothing to it. Break: leave the signature wait of a CSK out.
#[test]
fn a_ds_that_changes_too_early_is_not_made_worse() {
    for (mut world, role) in doubled(1, 1) {
        world.start(role, 9, &[6 * DAY]);
        world.delegate(NEW, &[0]);
        world.run(6 * DAY + KEYS);
        let keys = if role == Ksk { &[1, 2][..] } else { &[1] };
        world.refuses(&format!("DS {NEW:?}, keys {keys:?} by [1]"));
        // No cache has a set that the new key did not sign.
        world.failures.clear();
        world.run(8 * DAY);
        assert_eq!(world.steps, 1);
        world.passes();
    }
}

/// A validator can use the strongest digest type alone. Breaks: take a parent with a DS of each key
/// for right, or leave the DS with SHA-384 out.
#[test]
fn both_ds_at_the_parent_hold_the_old_key() {
    for (old, new) in [
        (SHA256, SHA1),
        (SHA384, SHA256),
        (SHA256, SHA256),
        // A validator that does not read SHA-384 has the DS of the old key alone.
        (SHA256, SHA384),
        (SHA1, SHA384),
    ] {
        for (mut world, role) in doubled(1, 1) {
            world.start(role, 9, &[0]);
            world.run(KEYS + HOUR);
            world.delegate(&[(1, old), (9, new)], &[0]);
            world.run(12 * DAY);
            assert_eq!(world.steps, 0, "{old:?} {new:?}");
            world.passes();
        }
    }
}

/// Break: leave the largest TTL out of the length.
#[test]
fn a_ds_with_a_ttl_of_7_days_is_waited_for() {
    for (mut world, role) in doubled(1, 1) {
        world.parents[0].ttl = 7 * DAY;
        let mut world = delegated(world, role);
        world.run(10 * DAY - HOUR);
        assert_eq!(world.steps, 0);
        world.run(2 * HOUR);
        assert_eq!(world.steps, 1);
        world.passes();
    }
}

/// After 6 days one server of the parent shows the old DS once, and the other one is silent. Break:
/// let the silence hide it.
fn shown_once(fault: Fault) -> World {
    let mut world = delegated(World::csk(1, 2), Csk);
    world.fault = fault;
    world.parents[0].ttl = 4 * DAY;
    world.run(6 * DAY);
    world.serve_ds(0, OLD);
    world.parents[1].is_silent = true;
    world.look_and_step(&[0]);
    world.pass(HOUR / 2);
    world.serve_ds(0, NEW);
    world.parents[1].is_silent = false;
    world.run(2 * DAY);
    world
}

#[test]
fn an_old_ds_at_one_server_starts_the_wait_again() {
    let mut world = shown_once(Fault::None);
    assert_eq!(world.steps, 0);
    world.run(5 * DAY + HOUR);
    assert_eq!(world.steps, 1);
    world.passes();
    shown_once(Fault::KeepsTheTime).refuses(&old_ds());
}

/// Break: leave the number of the goal out. The statement of the first cancel then ends the second
/// one, while the parent names the new key.
#[test]
fn a_statement_does_not_come_back_with_its_goal() {
    for (mut world, role) in doubled(1, 1) {
        world.start(role, 9, &[0]);
        world.run(KEYS + HOUR);
        world.choose(cancel(2));
        world.parents[0].is_silent = true;
        world.state(StatedFact::ParentNamesStayingKeyAlone);
        world.run(DAY);
        world.choose(finish(3));
        world.serve_ds(0, NEW);
        world.run(DAY);
        world.choose(cancel(4));
        world.run(12 * DAY);
        assert_eq!(world.steps, 0);
        world.passes();
    }
}

/// A DS with a digest type that this server cannot read shows once. A validator that reads it can
/// have it in its cache. Break: hold the wait, and keep the time from before.
#[test]
fn a_ds_that_nobody_can_read_starts_the_wait_again() {
    let mut world = delegated(World::csk(1, 1), Csk);
    world.reads_sm3 = true;
    world.parents[0].ttl = 4 * DAY;
    world.run(6 * DAY);
    world.serve_ds(0, &[(9, SHA256), (1, SM3)]);
    world.look_and_step(&[0]);
    world.pass(HOUR / 2);
    world.serve_ds(0, NEW);
    world.run(6 * DAY);
    assert_eq!(world.steps, 0);
    world.run(DAY + 2 * HOUR);
    assert_eq!(world.steps, 1);
    world.passes();
}

/// Both keys have one key tag, so the server cannot tell whose the unread DS is, and the person can.
/// Break: let no statement answer for such a DS. The old key then stays for ever.
#[test]
fn a_statement_ends_the_hold_of_a_ds_that_nobody_can_read() {
    let [old, new] = TWINS;
    let tag = |key| model::ds((key, SM3)).key_tag();
    assert_eq!(tag(old), tag(new));
    let mut world = World::new(KeyMode::Csk, &[(Csk, old)], 1, 1);
    world.reads_sm3 = true;
    world.start(Csk, new, &[0]);
    world.run(KEYS + HOUR);
    world.delegate(&[(new, SHA256), (new, SM3)], &[0]);
    world.run(12 * DAY);
    assert_eq!(world.steps, 0);
    world.state(StatedFact::ParentNamesStayingKeyAlone);
    world.run(7 * DAY + 2 * HOUR);
    assert_eq!(world.steps, 1);
    world.passes();
}

/// The world changes between the look that gives a step and the commit. Break: apply the first step
/// without the second look.
#[test]
fn a_step_is_judged_again_right_before_the_commit() {
    // The person takes the rollover back.
    for (world, role) in doubled(1, 1) {
        let mut world = delegated(world, role);
        world.run(7 * DAY - HOUR);
        let first = until_step(&mut world, |world| world.choose(cancel(2)));
        assert!(matches!(first, NextStep::AskPerson { .. }), "{first:?}");
        assert_eq!(world.steps, 0);
        world.run_with_person(8 * DAY);
        assert_eq!((world.steps, &world.current.keys_by[..]), (1, &[1][..]));
        world.passes();
    }
    // The parent names the old key again.
    for (world, role) in doubled(1, 1) {
        let mut world = delegated(world, role);
        world.run(7 * DAY - HOUR);
        until_step(&mut world, |world| world.serve_ds(0, OLD));
        assert_eq!(world.steps, 0);
        world.run_with_person(8 * DAY);
        assert_eq!((world.steps, &world.current.keys_by[..]), (1, &[9][..]));
        world.passes();
    }
    // A server of the zone goes back to the old set.
    let mut world = World::zsk(1);
    let old = world.current.clone();
    world.start(Zsk, 3, &[0]);
    world.run(KEYS - HOUR);
    until_step(&mut world, |world| world.serve(0, old));
    assert_eq!(world.steps, 0);
    let current = world.current.clone();
    world.serve(0, current);
    world.run(KEYS + 2 * HOUR);
    assert_eq!(world.steps, 1);
    world.passes();
}

/// Look each hour until a look gives a step, with `change` right after that look.
fn until_step(world: &mut World, change: impl FnOnce(&mut World)) -> NextStep {
    let mut change = Some(change);
    for _ in 0..24 {
        let next = world.look_twice_and_step(&[0], |world| change.take().unwrap()(world));
        if change.is_none() {
            return next;
        }
        world.pass(HOUR);
    }
    panic!("no look gives a step");
}

/// The parent has no DS from the first day, and the zone is late. The DS wait is over before the
/// DNSKEY wait, so the step and the first notice come at one look. Break: give the step alone.
#[test]
fn a_zone_that_lost_its_ds_is_told_so() {
    let mut world = World::ksk(1, 1);
    world.look();
    world.largest_ttl = Some(DAY);
    world.start(Ksk, 9, &[5 * DAY]);
    world.delegate(&[], &[0]);
    world.run_with_person(5 * DAY + KEYS);
    assert_eq!((world.steps, world.notices), (0, 0));
    world.run_with_person(2 * HOUR);
    assert_eq!((world.steps, world.notices), (1, 1));
    world.passes();
}

/// A restore leaves no goal. Break: go on with the rollover that the person cancelled.
#[test]
fn a_restore_asks_again_which_key_stays() {
    for (world, role) in doubled(1, 1) {
        let mut world = delegated(world, role);
        world.choose(cancel(2));
        world.run(DAY);
        world.restore();
        world.run(12 * DAY);
        assert_eq!((world.steps, world.look()), (0, NextStep::AskGoal));
        world.choose(cancel(1));
        world.run_with_person(8 * DAY);
        assert_eq!((world.steps, &world.current.keys_by[..]), (1, &[1][..]));
        world.passes();
    }
}

/// Nobody can ask the parent, such as one with a private name. The person hears of the DS once each
/// cache can use the new key, changes it, and says so. Break: give no notice where nobody answers.
#[test]
fn a_parent_that_never_answers_needs_the_person_alone() {
    for (mut world, role) in doubled(1, 2) {
        for parent in &mut world.parents {
            parent.is_silent = true;
        }
        for (goal, wanted) in [(finish(1), NEW), (cancel(2), OLD)] {
            if goal == finish(1) {
                world.start(role, 9, &[0]);
                world.run_with_person(KEYS);
                assert_eq!(world.parents[0].names, OLD);
            } else {
                world.choose(goal);
            }
            world.run_with_person(2 * HOUR);
            assert_eq!(world.parents[0].names, wanted);
            world.run_with_person(8 * DAY);
            assert_eq!(world.steps, 0);
        }
        world.state(StatedFact::ParentNamesStayingKeyAlone);
        world.run_with_person(7 * DAY + 2 * HOUR);
        assert_eq!((world.steps, &world.current.keys_by[..]), (1, &[1][..]));
        world.passes();
    }
}

/// The parent has a DS of a third key too, such as one of an earlier provider. The person makes one
/// edit each day. Break: withdraw in the order of the records, which is the one of the key tags.
#[test]
fn the_edits_of_a_notice_have_one_good_order() {
    let tag = |key| model::ds((key, SHA256)).key_tag();
    let below = (20..64).find(|key| tag(*key) < tag(1)).unwrap();
    let above = (20..64).find(|key| tag(*key) > tag(1)).unwrap();
    for third in [below, above] {
        for named in [
            &[(1, SHA256), (third, SHA256)][..],
            &[(1, SHA384), (third, SHA384)],
            &[(1, SHA256), (1, SHA384), (third, SHA384)],
        ] {
            for (world, role) in doubled(1, 1) {
                let mut world = edited(world, role, named, true);
                world.passes();
                world.run(8 * DAY);
                assert_eq!(world.steps, 1, "{named:?}");
                world.passes();
            }
            for (world, role) in doubled(1, 1) {
                let world = edited(world, role, named, false);
                let mut left = named.to_vec();
                left.retain(|(key, _)| *key != 1);
                world.refuses(&format!("DS {left:?}, keys"));
            }
        }
    }
}

/// The parent names `named`, and the person makes one edit of the notice each day, in its order, or
/// with the key that goes first and the new one last.
fn edited(mut world: World, role: KeyRole, named: &[DsOf], is_right: bool) -> World {
    world.serve_ds(0, named);
    world.start(role, 9, &[0]);
    world.run(KEYS + HOUR);
    let NextStep::AskPerson { notice, .. } = world.look() else {
        panic!("the person hears nothing");
    };
    let mut edits = world.edits(&notice);
    if !is_right {
        let new = *edits[0].last().unwrap();
        let mut names = named.to_vec();
        names.retain(|(key, _)| *key != 1);
        edits = vec![names.clone(), [&names[..], &[new]].concat()];
    }
    for names in edits {
        world.delegate(&names, &[0]);
        world.run(DAY);
    }
    world
}

/// What the waits do not cover. Each run has to find a failure, or the model is blind there.
#[test]
fn the_model_sees_each_limit() {
    // A TTL of 7 days that was lowered before the first look, and a DS that changed too early.
    let mut world = World::csk(1, 1);
    world.parents[0].ttl = 7 * DAY;
    world.start(Csk, 9, &[0]);
    world.delegate(NEW, &[0]);
    world.parents[0].ttl = HOUR;
    world.run(KEYS + HOUR);
    world.failures.clear();
    world.run(4 * DAY);
    world.refuses(&old_ds());

    // A DS that comes and goes between two looks.
    let mut world = delegated(World::csk(1, 1), Csk);
    world.run(6 * DAY);
    world.serve_ds(0, OLD);
    world.serve_ds(0, NEW);
    world.run(2 * DAY);
    world.refuses(&old_ds());

    // The same with a DS set that every validator but one can use.
    let mut world = delegated(World::csk(1, 1), Csk);
    world.run(6 * DAY);
    let mixed = [(1, SHA256), (9, SHA384)];
    world.serve_ds(0, &mixed);
    world.serve_ds(0, NEW);
    world.run(2 * DAY);
    world.refuses(&format!(
        "a validator that does not read SHA-384 refuses DS {mixed:?}, keys [9] by [9]"
    ));

    // A server of the parent that is behind, and that no look meets.
    let mut world = World::csk(1, 2);
    (world.parents[1].is_unmet, world.parents[1].ttl) = (true, 7 * DAY);
    world.start(Csk, 9, &[0]);
    world.run(KEYS + HOUR);
    world.delegate(NEW, &[0, NEVER]);
    world.run(8 * DAY);
    world.refuses(&old_ds());

    // A server that comes into the delegation with the old set, and is current at the next look.
    let mut world = World::zsk(1);
    let old = world.current.clone();
    world.start(Zsk, 3, &[0]);
    world.run(3 * DAY);
    let server = world.servers[0].clone();
    world.servers.push(server);
    world.servers[1].serves = old.clone();
    let current = world.current.clone();
    world.serve(1, current);
    world.run(DAY);
    world.refuses(OLD_SET);

    // A server that goes back to the old set while no look meets it.
    let mut world = World::zsk(2);
    world.start(Zsk, 3, &[0]);
    world.run(3 * DAY);
    world.servers[1].is_silent = true;
    world.serve(1, old.clone());
    world.run(DAY);
    let current = world.current.clone();
    world.serve(1, current);
    world.servers[1].is_silent = false;
    world.run(DAY);
    world.refuses(OLD_SET);

    // A stale DS that a second resolver keeps for 2 hours more.
    let mut world = World::csk(1, 1);
    world.parents[0].ttl = 4 * DAY;
    world.reuse = 2 * HOUR;
    world.start(Csk, 9, &[0]);
    world.run_with_person(KEYS + HOUR);
    world.run(7 * DAY - HOUR);
    assert_eq!(world.steps, 0);
    world.passes();
    world.run(2 * HOUR);
    assert_eq!(world.steps, 1);
    world.refuses(&old_ds());

    // A server that left the delegation, and that a cache still asks.
    let mut world = World::zsk(2);
    world.start(Zsk, 3, &[0, NEVER]);
    world.servers[1].has_left = true;
    world.run(4 * DAY);
    world.refuses(OLD_SET);

    // Two machines behind one address, where each look meets the good one.
    let mut world = World::zsk(1);
    world.start(Zsk, 3, &[0]);
    world.servers[0].second = Some(old);
    world.servers[0].hides_second = true;
    world.run(4 * DAY);
    world.refuses(OLD_SET);
}

/// A generator of numbers, seeded so that a failure runs again the same.
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 33) % bound.max(1)
    }

    fn one_in(&mut self, count: u64) -> bool {
        self.below(count) == 0
    }

    fn delays(&mut self, count: usize, longest: Minutes) -> Vec<Minutes> {
        (0..count)
            .map(|_| self.below(3) * self.below(longest) / 2)
            .collect()
    }
}

/// When the faults of a rollover end, and when it has to be over.
const CALM: Minutes = 40 * DAY;
const OVER: Minutes = 100 * DAY;

/// What came up in the random runs, so none of it is a case that never runs.
type Counts = BTreeMap<&'static str, usize>;

/// One world with up to three rollovers, with faults up to a time and none after it.
fn random(seed: u64, counts: &mut Counts) {
    let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (servers, parents) = (1 + draw.below(4) as usize, 1 + draw.below(3) as usize);
    let role = [Zsk, Ksk, Csk][draw.below(3) as usize];
    let mut world = match role {
        Zsk => World::zsk(servers),
        Ksk => World::ksk(servers, parents),
        Csk => World::csk(servers, parents),
    };
    let ttl = [1, HOUR, DAY, 4 * DAY, 7 * DAY][draw.below(5) as usize];
    let digest = [SHA1, SHA256, SHA384][draw.below(3) as usize];
    for parent in &mut world.parents {
        parent.ttl = ttl;
        parent.names[0].1 = digest;
    }
    world.look();
    world.note(format_args!("seed {seed}, {role:?}, TTL {ttl}"));
    for key in 10..10 + 1 + draw.below(3) as Key {
        rollover(&mut world, &mut draw, role, key, counts);
        assert!(
            world.failures.is_empty(),
            "seed {seed}\n{}\n{}",
            world.failures[0],
            world.events.join("\n")
        );
        assert_eq!(
            world.stage(),
            RolloverStage::Idle,
            "seed {seed}\n{}",
            world.events.join("\n")
        );
        *counts
            .entry(
                ["zsk", "ksk", "csk"][match role {
                    Zsk => 0,
                    Ksk => 1,
                    Csk => 2,
                }],
            )
            .or_default() += 1;
    }
}

fn rollover(world: &mut World, draw: &mut Draw, role: KeyRole, key: Key, counts: &mut Counts) {
    let mut count = |what| *counts.entry(what).or_default() += 1;
    let begin = world.now;
    let before = world.current.clone();
    let delays = draw.delays(world.servers.len(), 20 * DAY);
    if draw.one_in(4) {
        count("an odd server");
        let odd = draw.below(world.servers.len() as u64) as usize;
        world.servers[odd].is_odd = true;
        world.start(role, key, &delays);
        let kind = draw.below(3);
        let new = world.current.clone();
        world.serve(
            odd,
            match kind {
                0 => Content {
                    serial: 50_000,
                    ..before
                },
                1 => Content {
                    keys_by: before.keys_by,
                    ..new
                },
                _ => Content {
                    rest_by: before.rest_by,
                    ..new
                },
            },
        );
    } else {
        world.start(role, key, &delays);
    }
    let (mut goals, mut changed, mut quiet) = (1, begin, vec![0; world.parents.len()]);
    if role != Zsk && draw.one_in(6) {
        count("an early DS");
        world.early = Some(key);
        let mut names = world.parents[0].names.clone();
        names.iter_mut().for_each(|(named, _)| *named = key);
        let delays = draw.delays(world.parents.len(), DAY);
        world.delegate(&names, &delays);
        changed = begin + DAY;
    }
    // The version of a step that was cut comes again with another serial.
    let mut settles = None;
    while !world.is_idle() && world.now < begin + OVER {
        let is_calm = world.now >= begin + CALM;
        if is_calm {
            world.clock = ClockSays::MayEnd;
            world.proves = 999;
            for number in 0..world.servers.len() {
                let server = &mut world.servers[number];
                (server.is_silent, server.is_unknown) = (false, false);
                if std::mem::take(&mut server.is_odd) {
                    let current = world.current.clone();
                    world.serve(number, current);
                }
            }
            world
                .parents
                .iter_mut()
                .for_each(|parent| parent.is_silent = false);
        } else {
            world.proves = 500 + draw.below(500);
            if draw.one_in(40) {
                let server = draw.below(world.servers.len() as u64) as usize;
                let server = &mut world.servers[server];
                match draw.one_in(3) {
                    true => server.is_unknown = !server.is_unknown,
                    false => server.is_silent = !server.is_silent,
                }
                count("a silent server");
            }
            let now = world.now;
            for (parent, quiet) in world.parents.iter_mut().zip(&mut quiet) {
                // It answers for longer than it is silent, so a DS never comes and goes unseen.
                if parent.is_silent {
                    parent.is_silent = false;
                    *quiet = now + DAY;
                } else if now > *quiet && draw.one_in(20) {
                    parent.is_silent = true;
                }
            }
            if draw.one_in(60) {
                count("a boot");
                world.boot(draw.below(30 * DAY));
            }
            world.clock = match draw.one_in(5) {
                true => ClockSays::Held,
                false => ClockSays::MayEnd,
            };
            if draw.one_in(100) {
                let delays = draw.delays(world.servers.len(), 3 * DAY);
                world.publish(&delays);
            }
            if draw.one_in(150) && world.brought.is_some() {
                count("a restore");
                world.restore();
            }
            if draw.one_in(4) && world.state_what_is_true() {
                count("a statement");
            }
            // The parent lowers its TTL. The largest one that a look saw still counts.
            if draw.one_in(200) {
                for number in 0..world.parents.len() {
                    world.change_ttl(number, HOUR);
                }
                count("a lower TTL");
            }
            let can_choose = can_choose_goal(world.file.as_ref().unwrap()).is_ok();
            if draw.one_in(120) && can_choose {
                goals += 1;
                match draw.below(3) {
                    0 => world.choose(finish(goals)),
                    _ => {
                        count("a cancel");
                        world.choose(cancel(goals));
                    }
                }
            }
        }
        if settles.is_some_and(|at| world.now >= at) {
            settles = None;
            let delays = draw.delays(world.servers.len(), 3 * DAY);
            world.settle(&delays);
        }
        let delays = draw.delays(world.servers.len(), 10 * DAY);
        let steps = world.steps;
        match world.look_and_step(&delays) {
            NextStep::AskGoal => {
                goals += 1;
                let goal = [finish(goals), cancel(goals)][draw.below(2) as usize];
                world.choose(goal);
            }
            NextStep::AskPerson { notice, .. }
            | NextStep::Step {
                notice: Some(notice),
                ..
            } if world.now >= changed + 3 * DAY || world.steps > steps => {
                let wanted = world.wanted_ds(&notice);
                let now = world.parents[0].names.clone();
                // Both at once, first the new one, or first the old one.
                let names: Vec<DsOf> = match draw.below(3) {
                    0 if notice.add.is_some() && !notice.withdraw.is_empty() => {
                        count("both DS");
                        now.iter().chain(wanted.last()).copied().collect()
                    }
                    1 if notice.add.is_some() && !notice.withdraw.is_empty() => {
                        count("no DS");
                        wanted[..wanted.len() - 1].to_vec()
                    }
                    _ => wanted,
                };
                changed = world.now + DAY;
                let delays = draw.delays(world.parents.len(), DAY);
                world.delegate(&names, &delays);
            }
            NextStep::Step { .. } if !is_calm && draw.one_in(3) => {
                count("a cut step");
                world.cut();
                settles = Some(world.now + draw.below(2 * DAY));
            }
            _ => {}
        }
        world.pass(HOUR + draw.below(11 * HOUR));
    }
}

/// The number of seeds comes from `TADORU_ROLLOVER_SEEDS` for a longer run.
#[test]
fn no_random_run_meets_a_set_that_a_validator_refuses() {
    let seeds = std::env::var("TADORU_ROLLOVER_SEEDS").map_or(600, |seeds| seeds.parse().unwrap());
    let mut counts = Counts::new();
    for seed in 1..=seeds {
        random(seed, &mut counts);
    }
    println!("{counts:?}");
    for (what, least) in [
        ("zsk", 100),
        ("ksk", 100),
        ("csk", 100),
        ("an odd server", 100),
        ("a silent server", 100),
        ("a boot", 100),
        ("a restore", 100),
        ("a cancel", 100),
        ("a cut step", 100),
        ("both DS", 100),
        ("no DS", 100),
        ("a statement", 100),
        ("an early DS", 50),
        ("a lower TTL", 100),
    ] {
        assert!(
            counts.get(what).copied().unwrap_or_default() >= least,
            "{what}: {counts:?}"
        );
    }
}
