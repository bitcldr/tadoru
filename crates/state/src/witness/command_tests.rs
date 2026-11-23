//! The kinds `accept` and `raise` of the table of transitions.

use super::tests::{EXPIRE, audited, refusal, row, served, store};
use super::*;
use dns_proto::Serial;

const HALF: u32 = 1 << 31;

/// `row` as an `accept` or a `raise` carries it: with no EXPIRE, so the row keeps the one that it
/// served. The command states one, so a new row has a deadline.
fn kept(row: WitnessRow) -> WitnessRow {
    WitnessRow {
        max_expire: None,
        ..row
    }
}

fn accept(row: WitnessRow, head: FreezeHead) -> WitnessWrite {
    WitnessWrite::Accept {
        row: kept(row),
        head,
        stated_expire: Some(EXPIRE),
    }
}

/// A raised row: a serial, no digest, served.
fn raised(first: u32, serial: u32) -> WitnessRow {
    WitnessRow {
        digest: None,
        ..served("home.arpa", first, serial)
    }
}

fn raise(row: WitnessRow, head: FreezeHead) -> WitnessWrite {
    WitnessWrite::Raise {
        row: kept(row),
        head,
        stated_expire: Some(EXPIRE),
        stated_old: None,
    }
}

/// The problem of each refusal of `writes` one by one, each as an audited command.
fn refusals(store: &SerialWitness, writes: Vec<WitnessWrite>) -> Vec<String> {
    writes
        .into_iter()
        .map(|write| {
            let kind = write.kind();
            refusal(audited(store, &[write]), kind)
        })
        .collect()
}

/// A raise starts a row at its serial, or moves W ahead with room for one more step, keeps F and
/// lifts a fence. It refuses a W that is not ahead, one that leaves no room, a moved F and a
/// digest. From F at 0, a raise to 2^31 - 2 is taken and one to 2^31 - 1 is refused.
#[test]
fn a_raise_moves_w_ahead_with_room_for_one_more_step() {
    let (_dir, store) = store();
    audited(&store, &[raise(raised(0, 0), FreezeHead::NotFrozen)]).unwrap();
    let problems = refusals(
        &store,
        vec![
            raise(raised(0, HALF - 1), FreezeHead::NotFrozen),
            raise(raised(0, 0), FreezeHead::NotFrozen),
            raise(raised(1, 5), FreezeHead::NotFrozen),
            raise(served("home.arpa", 0, 5), FreezeHead::NotFrozen),
        ],
    );
    for (problem, said) in problems
        .iter()
        .zip(["room", "not ahead", "first", "no digest"])
    {
        assert!(problem.contains(said), "{problem}");
    }
    audited(&store, &[raise(raised(0, HALF - 2), FreezeHead::NotFrozen)]).unwrap();
    // A raise keeps the EXPIRE of the row, and a new row holds none.
    assert_eq!(store.read_all().unwrap().rows, [kept(raised(0, HALF - 2))]);

    let (_dir, store) = self::store();
    let fenced = row("home.arpa", 10, 20, 1, WitnessState::Fenced);
    store.record(&[WitnessWrite::Import(fenced)]).unwrap();
    audited(&store, &[raise(raised(10, 30), FreezeHead::NotFrozen)]).unwrap();
    assert_eq!(store.read_all().unwrap().rows, [raised(10, 30)]);
}

/// An accept starts a row at the serial of the zone, moves W ahead inside the bound, or keeps W
/// with the same digest, and lifts a fence either way. At W with new content it is refused, and
/// names raise and reset. Its control: the same content at W is taken.
#[test]
fn an_accept_lifts_a_fence_and_never_gives_one_serial_two_contents() {
    let (_dir, store) = store();
    let fenced = row("home.arpa", 10, 20, 1, WitnessState::Fenced);
    store.record(&[WitnessWrite::Import(fenced)]).unwrap();
    let problems = refusals(
        &store,
        vec![
            accept(
                row("home.arpa", 10, 20, 2, WitnessState::Served),
                FreezeHead::NotFrozen,
            ),
            accept(served("home.arpa", 11, 25), FreezeHead::NotFrozen),
            accept(served("home.arpa", 10, 15), FreezeHead::NotFrozen),
            accept(served("home.arpa", 10, 10 + HALF), FreezeHead::NotFrozen),
            accept(raised(10, 25), FreezeHead::NotFrozen),
        ],
    );
    let said = [
        "raise to a serial ahead, or reset",
        "first",
        "not ahead",
        "2^31",
        "digest",
    ];
    for (problem, said) in problems.iter().zip(said) {
        assert!(problem.contains(said), "{problem}");
    }
    audited(
        &store,
        &[accept(served("home.arpa", 10, 20), FreezeHead::NotFrozen)],
    )
    .unwrap();
    assert_eq!(
        store.read_all().unwrap().rows,
        [served("home.arpa", 10, 20)]
    );
    audited(
        &store,
        &[accept(served("home.arpa", 10, 21), FreezeHead::NotFrozen)],
    )
    .unwrap();
    audited(
        &store,
        &[accept(served("lab.test", 4, 4), FreezeHead::NotFrozen)],
    )
    .unwrap();
    assert_eq!(
        store.read_all().unwrap().rows,
        [kept(served("lab.test", 4, 4)), served("home.arpa", 10, 21)]
    );
}

/// On a zone frozen at H, a raise to H + 2^31 - 2 is taken, and a raise to H + 2^31 - 1, H + 2^31
/// and H + 2^31 + 1 are refused, naming the thaw and never a reset. An accept of a zone with no
/// row writes H, and one over a W 2^31 - 1 or more past H is refused. The control: the same
/// writes with no freeze are taken where the bound from F allows them.
#[test]
fn a_frozen_zone_keeps_w_one_step_ahead_of_its_head() {
    let head = 1_000;
    let (_dir, store) = store();
    audited(
        &store,
        &[raise(
            raised(head, head),
            FreezeHead::FrozenAt(Serial::new(head)),
        )],
    )
    .unwrap();
    let past = [HALF - 1, HALF, HALF + 1].map(|ahead| {
        raise(
            raised(head, head + ahead),
            FreezeHead::FrozenAt(Serial::new(head)),
        )
    });
    for problem in refusals(&store, past.to_vec()) {
        assert!(problem.contains("thaw"), "{problem}");
        assert!(!problem.contains("reset"), "{problem}");
    }
    audited(
        &store,
        &[raise(
            raised(head, head + HALF - 2),
            FreezeHead::FrozenAt(Serial::new(head)),
        )],
    )
    .unwrap();

    let (_dir, store) = self::store();
    // A serial just ahead of H passes the bound from H, so the rule of a new row decides.
    let ahead = accept(
        served("home.arpa", head + 5, head + 5),
        FreezeHead::FrozenAt(Serial::new(head)),
    );
    let problems = refusals(&store, vec![ahead]);
    assert!(
        problems[0].contains("accepted at the head"),
        "{}",
        problems[0]
    );
    audited(
        &store,
        &[accept(
            served("home.arpa", head, head),
            FreezeHead::FrozenAt(Serial::new(head)),
        )],
    )
    .unwrap();
    let far = served("home.arpa", head, head + HALF - 1);
    let problems = refusals(
        &store,
        vec![accept(far.clone(), FreezeHead::FrozenAt(Serial::new(head)))],
    );
    assert!(problems[0].contains("thaw"), "{}", problems[0]);
    audited(&store, &[accept(far, FreezeHead::NotFrozen)]).unwrap();
}

/// `accept` and `raise` are audited: a batch of a writer refuses each.
#[test]
fn accept_and_raise_go_through_an_audited_command() {
    let (_dir, store) = store();
    for write in [
        accept(served("home.arpa", 1, 1), FreezeHead::NotFrozen),
        raise(raised(1, 1), FreezeHead::NotFrozen),
    ] {
        let kind = write.kind();
        let problem = refusal(store.record(&[write]), kind);
        assert!(problem.contains("audited"), "{problem}");
    }
}

/// On a zone frozen at H, a W behind H is refused: a thaw from H could not reach W plus 1. The
/// bound from H holds for a new row on an empty store too: a raise to H + 2^31 - 1 is refused
/// there, and the same raise of a zone that is not frozen is taken. A zone whose head does not
/// read refuses each write, and names the cut or the remake.
#[test]
fn the_bound_from_h_holds_behind_h_for_a_new_row_and_for_an_unknown_head() {
    let head = 1_000;
    let (_dir, store) = store();
    audited(
        &store,
        &[raise(raised(head - 10, head - 10), FreezeHead::NotFrozen)],
    )
    .unwrap();
    let behind = refusals(
        &store,
        vec![raise(
            raised(head - 10, head - 1),
            FreezeHead::FrozenAt(Serial::new(head)),
        )],
    );
    assert!(behind[0].contains("thaw"), "{}", behind[0]);
    audited(
        &store,
        &[raise(
            raised(head - 10, head),
            FreezeHead::FrozenAt(Serial::new(head)),
        )],
    )
    .unwrap();

    let (_dir, store) = self::store();
    let far = raised(head + HALF - 1, head + HALF - 1);
    let refused = refusals(
        &store,
        vec![raise(far.clone(), FreezeHead::FrozenAt(Serial::new(head)))],
    );
    assert!(refused[0].contains("thaw"), "{}", refused[0]);
    audited(&store, &[raise(far, FreezeHead::NotFrozen)]).unwrap();

    let (_dir, store) = self::store();
    let unknown = refusals(
        &store,
        vec![
            raise(raised(head, head), FreezeHead::Unknown),
            accept(served("home.arpa", head, head), FreezeHead::Unknown),
        ],
    );
    for problem in unknown {
        assert!(problem.contains("cut or remake"), "{problem}");
    }
    audited(
        &store,
        &[accept(
            served("home.arpa", head, head),
            FreezeHead::FrozenAt(Serial::new(head)),
        )],
    )
    .unwrap();
}
