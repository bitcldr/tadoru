//! A run of random calls against a model of the store in memory.

use std::collections::{BTreeMap, BTreeSet};

use super::decide::ran;
use super::*;
use crate::witness::FreezeHead;

/// A small generator of numbers with a fixed seed, so a failure is the same in every run.
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: usize) -> usize {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let next = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33;
        usize::try_from(next).unwrap() % bound
    }
}

/// How often each act runs: the ones that carry a decision on more than those that end it.
const ACTS: [usize; 27] = [
    0, 0, 1, 1, 2, 2, 2, 3, 3, 4, 4, 5, 5, 5, 5, 6, 6, 6, 7, 8, 9, 9, 9, 10, 11, 12, 12,
];
const NAMES: [&str; 4] = ["a.test", "b.test", "c.test", "d.test"];

/// An open decision of the model.
#[derive(Debug)]
struct Open {
    kind: DecisionKind,
    owed: BTreeMap<&'static str, SigningTarget>,
    /// The names whose cleanup is left.
    left: BTreeSet<&'static str>,
    /// A target after the pointer settled or failed.
    made: bool,
}

impl Open {
    fn is_before(&self, active: u64) -> bool {
        !matches!(self.kind, DecisionKind::Generation { before, .. } if before != Some(active))
    }

    fn is_after(&self, active: u64) -> bool {
        !matches!(self.kind, DecisionKind::Generation { revision, .. } if revision != active)
    }
}

/// What the store holds, worked out from the calls alone.
#[derive(Debug)]
struct Model {
    /// The serial and the first octet of the digest of each row, 0 for no digest.
    rows: BTreeMap<&'static str, (u32, u8)>,
    signed: BTreeSet<&'static str>,
    /// The number of the restore of each hold, or `None` for a hold of a start.
    holds: BTreeMap<&'static str, Option<u8>>,
    restore: Option<u8>,
    is_lost: bool,
    /// The revision that the pointer names.
    active: u64,
    open: BTreeMap<String, Open>,
    ended: BTreeMap<String, DecisionResult>,
}

impl Model {
    fn base(&self, name: &str) -> Option<BaseRow> {
        self.rows.get(name).map(|(serial, digest)| BaseRow {
            digest: (*digest > 0).then_some([*digest; 32]),
            ..base(*serial)
        })
    }

    /// Whether a target of `name` is owed.
    fn owes(&self, name: &str) -> bool {
        self.open.values().any(|open| open.owed.contains_key(name))
    }

    fn is_open(&self, name: &str) -> bool {
        self.owes(name) || self.open.values().any(|open| open.left.contains(name))
    }

    /// End `command` as applied where nothing of it is left.
    fn end_where_done(&mut self, command: &str) {
        let open = &self.open[command];
        if open.owed.is_empty() && open.left.is_empty() {
            self.open.remove(command);
            self.ended
                .insert(command.to_owned(), DecisionResult::Applied);
        }
    }

    /// Whether the store takes `new`.
    fn takes(&self, new: &NewDecision) -> bool {
        let is_generation = matches!(new.kind, DecisionKind::Generation { .. });
        let owes_generation = self.open.values().any(|open| {
            matches!(open.kind, DecisionKind::Generation { .. }) && !open.owed.is_empty()
        });
        let all_early = new.targets.iter().all(is_early);
        !self.is_lost
            && !(is_generation && (owes_generation || all_early))
            && new.targets.iter().all(|target| {
                let name = NAMES
                    .into_iter()
                    .find(|name| apex(name) == target.apex)
                    .unwrap();
                let is_held = self.holds.contains_key(name);
                let ends = target.fact == SignedFact::End;
                !self.is_open(name)
                    && !(ends
                        && target.permission.is_none()
                        && (is_held || self.signed.contains(name)))
                    && (!is_held
                        || ends
                        || (target.row, target.fact) == (TargetRow::Stays, SignedFact::Keep))
            })
    }

    /// A random target for `name`.
    fn target(&self, draw: &mut Draw, name: &'static str) -> SigningTarget {
        let on = self.base(name);
        let serial = self.rows.get(name).map_or(1, |row| row.0) + 1;
        let held = self.holds.get(name).copied();
        let ends = |target: SigningTarget, permitted: bool| SigningTarget {
            fact: SignedFact::End,
            ends_hold: held.map(|held| held.map(id)).filter(|_| permitted),
            permission: permitted.then_some(Permission::asked([6; 16])),
            ..target
        };
        let permitted = draw.below(4) > 0;
        match draw.below(8) {
            0 => stays(name, on),
            1 if !self.signed.contains(name) => unsigned(name, on, serial, SignedFact::Keep),
            1 | 2 => ends(unsigned(name, on, serial, SignedFact::End), permitted),
            3 => ends(leaves(name, on, None), permitted),
            _ => signed(name, on, serial),
        }
    }
}

fn is_early(target: &SigningTarget) -> bool {
    matches!(target.row, TargetRow::Unsigned(_)) && target.fact == SignedFact::Keep
}

fn id(number: u8) -> RestoreId {
    RestoreId::new([number; 16])
}

/// A copy of the state file of `dir`, in memory where there is such a directory.
fn image(dir: &std::path::Path) -> tempfile::TempDir {
    let image = tempfile::tempdir_in("/dev/shm")
        .or_else(|_| tempfile::tempdir())
        .unwrap();
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if !name.to_string_lossy().ends_with("-shm") {
            std::fs::copy(entry.path(), image.path().join(name)).unwrap();
        }
    }
    image
}

/// End each open decision in a copy of the store with the calls that its state allows. Where a
/// pointer did not move, `moves` says whether it moves now or the decision fails.
fn each_decision_ends(dir: &std::path::Path, model: &Model, moves: bool) {
    if model.open.is_empty() {
        return;
    }
    let image = image(dir);
    let store = crate::state_file::testing::witness(image.path()).unwrap();
    crate::state_file::witness_rows_read(&store.lock())
        .unwrap()
        .unwrap();
    for (name, open) in &model.open {
        let command = command(name);
        let mut active = model.active;
        if !open.is_after(active) && !open.made {
            if !moves {
                let now = basis(&store, Some(active));
                store
                    .fail_decision(&command, ("p", &each_not_after(&store, &command)), &now, AT)
                    .unwrap();
                continue;
            }
            if let DecisionKind::Generation { revision, .. } = open.kind {
                active = revision;
            }
        }
        let now = basis(&store, Some(active));
        for stored in store.decision(&command).unwrap().unwrap().targets {
            let at = stored.target.apex.clone();
            if stored.state == TargetState::Owed {
                let settled = store.settle(&command, std::slice::from_ref(&at), &now, AT);
                match (settled, stored.target.row, open.kind) {
                    (Ok(_), ..) => {}
                    (Err(_), TargetRow::Signed(_), DecisionKind::Generation { .. }) => {
                        store
                            .fail_target(&command, &at, ("p", Some(KeyStood::NotAfter)), &now, AT)
                            .unwrap();
                    }
                    (Err(_), _, DecisionKind::Keys) => {
                        store
                            .fail_decision(
                                &command,
                                ("p", &each_not_after(&store, &command)),
                                &now,
                                AT,
                            )
                            .unwrap();
                    }
                    (Err(error), ..) => panic!("{name}: no call ends {stored:?}: {error}"),
                }
            }
            if stored.cleanup == Cleanup::Left {
                store
                    .clean(&command, &at, &debt(&store, &command, &at, None), &now, AT)
                    .unwrap();
            }
        }
        let head = store.decision(&command).unwrap().unwrap().head;
        assert!(head.end.is_some(), "{name} stays open: {open:?}");
    }
}

/// A run of 160 random calls for `seed`, which gives how often each act passed.
fn run(seed: u64) -> [usize; 13] {
    let mut counts = [0_usize; 13];
    let (dir, mut store) = store();
    let mut draw = Draw(seed * 0x9e37_79b9);
    let mut model = Model {
        rows: BTreeMap::new(),
        signed: BTreeSet::new(),
        holds: BTreeMap::new(),
        restore: None,
        is_lost: false,
        active: 0,
        open: BTreeMap::new(),
        ended: BTreeMap::new(),
    };
    for step in 0..160_u32 {
        let act = ACTS[draw.below(ACTS.len())];
        let mut name = NAMES[draw.below(NAMES.len())];
        // A write on an open decision names a zone of one where there is one.
        if (3..=6).contains(&act)
            && let Some(open) = model.open.values().next()
        {
            let names: Vec<&str> = open.owed.keys().chain(&open.left).copied().collect();
            name = names[draw.below(names.len())];
        }
        // Only a signed target after its pointer fails alone, so most calls name one.
        if act == 5 && draw.below(4) > 0 {
            name = model
                .open
                .values()
                .filter(|open| open.is_after(model.active))
                .flat_map(|open| &open.owed)
                .find(|(_, target)| matches!(target.row, TargetRow::Signed(_)))
                .map_or(name, |(name, _)| name);
        }
        let now = basis(&store, Some(model.active));
        // The open decision that `name` has a target or a cleanup in.
        let of_name = model
            .open
            .iter()
            .find(|(_, open)| open.owed.contains_key(name) || open.left.contains(name))
            .map(|(command, _)| command.clone());
        let passed = match act {
            // A decision about one zone, or a generation of one or two.
            0 | 1 => {
                let kind = match draw.below(6) {
                    0 => DecisionKind::Keys,
                    1 => DecisionKind::Leave,
                    _ => DecisionKind::Generation {
                        revision: u64::from(step) + 1,
                        before: Some(model.active),
                    },
                };
                let mut targets = BTreeMap::new();
                match kind {
                    DecisionKind::Keys if model.holds.contains_key(name) => {
                        targets.insert(name, stays(name, model.base(name)));
                    }
                    DecisionKind::Keys => {
                        let serial = model.rows.get(name).map_or(1, |row| row.0) + 1;
                        targets.insert(name, signed(name, model.base(name), serial));
                    }
                    DecisionKind::Leave => {
                        let held = model.holds.get(name).copied();
                        let target = SigningTarget {
                            ends_hold: held.map(|held| held.map(id)),
                            ..leaves(name, model.base(name), None)
                        };
                        targets.insert(name, target);
                    }
                    _ => {
                        for name in [name, NAMES[draw.below(NAMES.len())]] {
                            targets.insert(name, model.target(&mut draw, name));
                        }
                    }
                }
                let command = format!("g{step}");
                let new = decision(&command, kind, targets.values().cloned().collect());
                let result = store.decide(&new, &now, AT);
                let takes = model.takes(&new);
                assert_eq!(result.is_ok(), takes, "{seed} {step}: {result:?} {new:?}");
                if takes {
                    let left = targets
                        .iter()
                        .filter(|(_, target)| target.fact == SignedFact::End)
                        .map(|(name, _)| *name)
                        .collect();
                    let is_leave = kind == DecisionKind::Leave;
                    if is_leave {
                        model.signed.remove(name);
                        model.holds.remove(name);
                        targets.clear();
                    }
                    let open = Open {
                        kind,
                        owed: targets,
                        left,
                        made: is_leave,
                    };
                    model.open.insert(command, open);
                }
                takes
            }
            // The pointer moves to the generation that owes a target.
            2 => {
                let next = model.open.values().find_map(|open| match open.kind {
                    DecisionKind::Generation { revision, .. }
                        if !open.owed.is_empty() && open.is_before(model.active) =>
                    {
                        Some(revision)
                    }
                    _ => None,
                });
                model.active = next.unwrap_or(model.active);
                next.is_some()
            }
            // A settle of one zone of an open decision.
            3 | 4 => {
                let Some(command) = of_name else { continue };
                let open = model.open.get_mut(&command).unwrap();
                let result = store.settle(&super::command(&command), &[apex(name)], &now, AT);
                let Some(target) = open.owed.get(name).cloned() else {
                    result.unwrap();
                    continue;
                };
                let in_phase = open.is_after(model.active)
                    || (is_early(&target) && open.is_before(model.active));
                let is_signed = matches!(target.row, TargetRow::Signed(_));
                let settles = in_phase && !(is_signed && model.holds.contains_key(name));
                assert_eq!(result.is_ok(), settles, "{seed} {step}: {result:?}");
                if settles {
                    open.owed.remove(name);
                    open.made |= !is_early(&target);
                    let settled = result.unwrap();
                    assert_eq!(
                        (settled.owed, settled.left),
                        (open.owed.len(), open.left.len())
                    );
                    if let Some(row) = target.row.new_row() {
                        model.rows.insert(name, (row.serial.value(), row.digest[0]));
                    }
                    match target.fact {
                        SignedFact::Keep => {}
                        SignedFact::Set => {
                            model.signed.insert(name);
                        }
                        SignedFact::End => {
                            model.signed.remove(name);
                        }
                    }
                    if target.ends_hold.is_some() {
                        model.holds.remove(name);
                    }
                    model.end_where_done(&command);
                }
                settles
            }
            // A target fails alone.
            5 => {
                let Some(command) = of_name else { continue };
                let open = model.open.get_mut(&command).unwrap();
                let Some(target) = open.owed.get(name) else {
                    continue;
                };
                let fails = matches!(target.row, TargetRow::Signed(_))
                    && matches!(open.kind, DecisionKind::Generation { .. })
                    && open.is_after(model.active);
                let result = store.fail_target(
                    &super::command(&command),
                    &apex(name),
                    ("p", Some(KeyStood::NotAfter)),
                    &now,
                    AT,
                );
                assert_eq!(result.is_ok(), fails, "{seed} {step}: {result:?}");
                if fails {
                    open.owed.remove(name);
                    open.made = true;
                    model.end_where_done(&command);
                }
                fails
            }
            // The cleanup of an end of signing is over.
            6 => {
                let Some(command) = of_name else { continue };
                let open = model.open.get_mut(&command).unwrap();
                let cleans = !open.owed.contains_key(name) && open.left.contains(name);
                let (named, at) = (super::command(&command), apex(name));
                // A key file can stay for a reason in each cleanup.
                let debt = match step % 2 {
                    0 => DebtEnd::Stays(String::from("it is of a later build")),
                    _ => debt(&store, &named, &at, None),
                };
                let result = store.clean(&named, &at, &debt, &now, AT);
                assert_eq!(result.is_ok(), cleans, "{seed} {step}: {result:?}");
                if cleans {
                    open.left.remove(name);
                    model.end_where_done(&command);
                }
                cleans
            }
            // A write of the journal of a zone.
            7 => {
                let (serial, digest) = model.rows.get(name).copied().unwrap_or((0, 1));
                let row = WitnessRow {
                    first: at(&store, name)
                        .map_or(Serial::new(serial + 1), |row| Serial::new(row.0)),
                    digest: Some([digest.max(1); 32]),
                    ..served(name, 1, serial + 1)
                };
                // A row that is owed takes the value of its target, and no other one.
                let value = Some((serial + 1, digest.max(1)));
                let passes = !model.owes(name)
                    || model.open.values().any(|open| {
                        open.owed.get(name).is_some_and(|target| {
                            let new = target.row.new_row();
                            new.map(|row| (row.serial.value(), row.digest[0])) == value
                        })
                    });
                let result = store.record(&[WitnessWrite::Serve(row)]);
                assert_eq!(result.is_ok(), passes, "{seed} {step}: {result:?}");
                if result.is_ok() {
                    model.rows.insert(name, (serial + 1, digest.max(1)));
                }
                result.is_ok()
            }
            // An audited command on the row of a zone.
            8 => {
                let Some((first, serial, _)) = at(&store, name) else {
                    continue;
                };
                let row = WitnessRow {
                    max_expire: None,
                    ..served(name, first, serial + 1)
                };
                let (head, stated_expire) = (FreezeHead::NotFrozen, Some(EXPIRE));
                let write = match draw.below(4) {
                    0 => WitnessWrite::Accept {
                        row,
                        head,
                        stated_expire,
                    },
                    1 => WitnessWrite::Raise {
                        row: WitnessRow {
                            digest: None,
                            ..row
                        },
                        head,
                        stated_expire,
                        stated_old: None,
                    },
                    2 => WitnessWrite::Reset { apex: apex(name) },
                    _ => WitnessWrite::Forget { apex: apex(name) },
                };
                let result = ran(&store, write);
                assert_eq!(
                    result.is_ok(),
                    !model.owes(name),
                    "{seed} {step}: {result:?}"
                );
                match at(&store, name) {
                    Some((_, serial, digest)) => model.rows.insert(name, (serial, digest)),
                    None => model.rows.remove(name),
                };
                result.is_ok()
            }
            // A hold of a start, which knows the facts again where they were lost.
            9 => {
                let cause = match model.is_lost {
                    true => HoldCause::LostFacts,
                    false => HoldCause::KeyFile,
                };
                let hold = NewHold {
                    apex: apex(name),
                    word: HoldWord::Node,
                };
                let holds = match draw.below(2) {
                    0 => vec![hold],
                    _ => Vec::new(),
                };
                store.hold(&holds, cause, &now, AT).unwrap();
                model.is_lost = false;
                if !holds.is_empty() && !model.holds.contains_key(name) {
                    model.holds.insert(name, None);
                    for open in model.open.values_mut() {
                        if let Some(target) = open.owed.get_mut(name)
                            && target.fact == SignedFact::End
                            && target.permission.is_some()
                        {
                            target.ends_hold = Some(None);
                        }
                    }
                }
                !holds.is_empty()
            }
            // A restore, which ends all that is open.
            10 => {
                if draw.below(3) > 0 {
                    continue;
                }
                let number = u8::try_from(step % 250).unwrap() + 1;
                store
                    .restore_signing(&restore_of(id(number), true, &|_, _| HoldWord::Node), AT)
                    .unwrap();
                model.restore = Some(number);
                model.is_lost = true;
                for command in std::mem::take(&mut model.open).into_keys() {
                    model.ended.insert(command, DecisionResult::Void);
                }
                let held: Vec<&str> = model
                    .signed
                    .iter()
                    .chain(model.holds.keys())
                    .copied()
                    .collect();
                model.holds = held.into_iter().map(|name| (name, Some(number))).collect();
                true
            }
            // The end of a hold with the zone signed, at times for a hold that nobody saw.
            12 => {
                let mut hold = rows(&store)
                    .holds
                    .into_iter()
                    .find(|hold| hold.apex == apex(name));
                let is_seen = draw.below(4) > 0;
                if let Some(hold) = hold.as_mut().filter(|_| !is_seen) {
                    hold.since = UnixSeconds::new(NOW + 1);
                }
                let command = super::command(&format!("r{step}"));
                let serial = model.rows.get(name).map_or(1, |row| row.0) + 1;
                let release = SigningRelease {
                    serve: SignedServe {
                        apex: apex(name),
                        zone_id: String::from("zone"),
                        base: model.base(name),
                        row: new_row(serial, 2),
                        key: [5; 32],
                        judged_in: Some(model.active),
                    },
                    source: [3; 32],
                    hold,
                    served_key: match model.signed.contains(name) {
                        true => ServedKey::Is([5; 32]),
                        false => ServedKey::NotServed,
                    },
                    command: &command,
                    audit: [6; 16],
                };
                let passes = is_seen
                    && model.holds.contains_key(name)
                    && !model.is_lost
                    && !model.is_open(name);
                let result = store.release(&release, &now, AT);
                assert_eq!(result.is_ok(), passes, "{seed} {step}: {result:?}");
                if passes {
                    model.rows.insert(name, (serial, 2));
                    model.signed.insert(name);
                    model.holds.remove(name);
                    model
                        .ended
                        .insert(command.to_string(), DecisionResult::Applied);
                }
                passes
            }
            // A failure of a whole decision, a receipt that goes, and a new open of the file.
            _ => {
                let mut failed = false;
                if let Some(command) = model.open.keys().next().cloned() {
                    let open = &model.open[&command];
                    failed = !open.made && open.is_before(model.active);
                    let id = super::command(&command);
                    let stood = each_not_after(&store, &id);
                    let result = store.fail_decision(&id, ("p", &stood), &now, AT);
                    assert_eq!(result.is_ok(), failed, "{seed} {step}: {result:?}");
                    if failed {
                        model.open.remove(&command);
                        model.ended.insert(command, DecisionResult::Failed);
                    }
                }
                if let Some(command) = model.ended.keys().next().cloned() {
                    store
                        .forget_decision(&super::command(&command), &now)
                        .unwrap();
                    model.ended.remove(&command);
                }
                drop(store);
                store = crate::state_file::testing::witness(dir.path()).unwrap();
                failed
            }
        };
        counts[act] += usize::from(passed);
        same(&store, &model, &format!("{seed} {step}"));
        each_decision_ends(dir.path(), &model, step % 2 == 0);
    }
    counts
}

/// The run of `seed`, where each act passes as often as `share` says, or more.
fn holds(seed: u64, share: [usize; 13]) {
    let counts = run(seed);
    let reached = counts
        .iter()
        .zip(share)
        .all(|(count, share)| *count >= share);
    assert!(reached, "{seed}: {counts:?} is under {share:?}");
}

/// Random decisions, moves of the pointer, settles, failures, cleanups, serves, audited commands,
/// holds, ends of a hold, restores and opens: the store holds what the model holds after each call, and each call
/// passes or is refused as the model says. After each one, a call ends each open decision, whether
/// its pointer moves or not. Breaks: any write of a settle left out, a restore that keeps a
/// decision, a hold that does not go into an end of signing that is owed, an audited command or a
/// serve that moves a row that is owed, and a second generation beside one that owes a target.
mod random_calls_leave_the_store_as_the_model {
    macro_rules! seeds {
        ($($test:ident: $seed:literal, $share:expr;)*) => {
            $(
                #[test]
                fn $test() {
                    super::holds($seed, $share);
                }
            )*

            /// Each seed with its share of each act.
            const SHARES: &[(u64, [usize; 13])] = &[$(($seed, $share)),*];
        };
    }

    // The runs are the same each time, so a share is what the run of its seed reaches or less.
    seeds! {
        with_seed_1: 1, [3, 5, 2, 2, 0, 1, 3, 3, 2, 7, 2, 2, 2];
        with_seed_2: 2, [4, 4, 1, 2, 2, 0, 2, 4, 3, 8, 2, 1, 2];
        with_seed_3: 3, [5, 2, 2, 2, 2, 2, 2, 5, 4, 6, 1, 3, 1];
        with_seed_4: 4, [2, 1, 1, 2, 1, 0, 1, 6, 2, 8, 3, 2, 4];
        with_seed_5: 5, [4, 4, 2, 2, 0, 2, 2, 4, 4, 8, 1, 4, 3];
        with_seed_6: 6, [4, 4, 3, 4, 1, 2, 2, 6, 2, 6, 2, 0, 3];
        with_seed_7: 7, [5, 1, 2, 2, 2, 1, 1, 2, 2, 5, 1, 1, 2];
        with_seed_8: 8, [2, 5, 2, 2, 2, 2, 3, 2, 3, 5, 0, 1, 1];
        with_seed_9: 9, [3, 5, 4, 2, 4, 3, 3, 4, 2, 6, 0, 1, 2];
        with_seed_10: 10, [6, 4, 3, 2, 2, 0, 2, 0, 0, 6, 2, 4, 1];
        with_seed_11: 11, [6, 2, 2, 1, 3, 1, 3, 4, 2, 6, 2, 1, 1];
        with_seed_12: 12, [4, 2, 3, 1, 4, 2, 2, 5, 2, 6, 3, 1, 4];
    }

    /// Each act passes more than eight times over all seeds, and each seed runs once. Breaks: a seed
    /// left out, and a share that is too small.
    #[test]
    fn the_shares_of_the_seeds_make_each_act() {
        assert!(SHARES.iter().map(|(seed, _)| *seed).eq(1..=12));
        for act in 0..13 {
            let all: usize = SHARES.iter().map(|(_, share)| share[act]).sum();
            assert!(all > 8, "act {act}: {all}");
        }
    }
}

/// The store holds what the model holds.
fn same(store: &SerialWitness, model: &Model, at_step: &str) {
    let found = rows(store);
    let signed: BTreeSet<Vec<u8>> = found
        .served_signed
        .into_iter()
        .map(|row| row.apex)
        .collect();
    let wanted = model.signed.iter().map(|name| apex(name)).collect();
    assert_eq!(signed, wanted, "{at_step}");
    let holds: BTreeMap<Vec<u8>, Option<RestoreId>> = found
        .holds
        .into_iter()
        .map(|hold| (hold.apex, hold.restore))
        .collect();
    let wanted = model
        .holds
        .iter()
        .map(|(name, number)| (apex(name), number.map(id)))
        .collect();
    assert_eq!(holds, wanted, "{at_step}");
    assert_eq!(found.last_restore, model.restore.map(id));
    assert_eq!(found.lost.is_some(), model.is_lost);
    let decisions: BTreeMap<String, Option<DecisionResult>> = found
        .decisions
        .into_iter()
        .map(|head| (head.command.to_string(), head.end.map(|end| end.result)))
        .collect();
    let open = model.open.keys().map(|command| (command.clone(), None));
    let ended = model
        .ended
        .iter()
        .map(|(command, result)| (command.clone(), Some(*result)));
    assert_eq!(decisions, open.chain(ended).collect(), "{at_step}");
    for name in NAMES {
        assert_eq!(
            at(store, name).map(|(_, serial, digest)| (serial, digest)),
            model.rows.get(name).copied(),
            "{at_step} {name}"
        );
    }
}
