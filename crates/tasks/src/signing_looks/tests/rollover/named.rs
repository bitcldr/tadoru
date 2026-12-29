//! The rollover of the key that the parent names, the KSK or the CSK, in the looks: its waits, what a
//! server of the parent shows, and the first DS wait of the old key in a cancel.

use RolloverState::{Active, Incoming};

use super::*;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// The time between two looks where a test needs many.
const STEP: Duration = Duration::from_secs(6 * 60 * 60);

/// Two CSKs, as while the one that the parent names changes.
fn doubled_csk() -> KeyFile {
    let algorithm = NewKeyAlgorithm::Ed25519;
    let key = |state| StoredKey::generate(algorithm, KeyRole::Csk, state).unwrap();
    let keys = vec![key(Active), key(Incoming)];
    let apex = name("example.test");
    KeyFile::new(1, &apex, algorithm.into(), KeyMode::Csk, keys).unwrap()
}

fn files() -> [KeyFile; 2] {
    [doubled(), doubled_csk()]
}

/// The state of the key that stays where `choice` ends the rollover, and of the one that goes.
fn staying(choice: GoalChoice) -> [RolloverState; 2] {
    match choice {
        GoalChoice::Finish => [Incoming, Active],
        GoalChoice::Cancel => [Active, Incoming],
    }
}

impl Lab {
    /// A rollover that `choice` ends, with one server of the parent that names the key that stays.
    fn chosen(file: KeyFile, choice: GoalChoice, shows: &[(u8, Shows)]) -> Self {
        let lab = Self::new(file, shows);
        lab.choose(choice, 4);
        lab.parent_names(&[&staying(choice)[..1]]);
        lab
    }

    pub(super) fn choose(&self, choice: GoalChoice, number: u64) {
        let goal = SigningRollover {
            goal: number,
            ..goal(choice)
        };
        self.store.rollover.lock().unwrap().goal = Some(goal);
    }

    /// Each server of the parent names the keys of these states.
    fn parent_names(&self, servers: &[&[RolloverState]]) {
        let file = self.store.look().file;
        let ds = |state: &RolloverState| {
            let mut keys = file.keys().iter();
            let key = keys.find(|key| key.key().role() != KeyRole::Zsk && key.state() == *state);
            key.unwrap().key().ds(file.apex()).unwrap()
        };
        let mut parent = self.network.parent.lock().unwrap();
        let one = parent[0].clone();
        *parent = (servers.iter().zip(100..))
            .map(|(states, last)| ParentReply {
                address: ip(last),
                ds: match states.is_empty() {
                    true => DsAnswer::Absent,
                    false => DsAnswer::Names(states.iter().map(ds).collect()),
                },
                ..one.clone()
            })
            .collect();
    }

    /// A person said that the parent names the key that stays, and it alone.
    fn states_the_parent(&self) {
        let key_identity = *self.store.look().file.identity().octets();
        self.store.rollover.lock().unwrap().facts = vec![SigningFact {
            apex: b"\x07example\x04test\x00".to_vec(),
            fact: SaidFact::Parent {
                names_servers: false,
            },
            key_identity,
            serial: SERIAL,
            goal: 4,
            number: 1,
            at: UnixSeconds::new(1),
        }];
    }

    fn rows(&self) -> Vec<SigningWait> {
        self.store
            .held
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .waits
            .clone()
    }

    fn ready(&self) -> Option<[u8; 32]> {
        self.store.held.lock().unwrap().as_ref().unwrap().ready
    }

    fn old_key(&self) -> [u8; 32] {
        first_ds_key(&self.store.look().file).unwrap()
    }

    /// Look each [`STEP`] until a step comes, and give the time from now to that look with the rows of
    /// the step.
    async fn until_step(&self) -> (Duration, Vec<SigningWait>) {
        let mut passed = Duration::ZERO;
        while passed < 30 * DAY {
            passed += STEP;
            if let Next::Step(ready) = self.look(STEP).await.next {
                return (passed, ready.ask().waits.to_vec());
            }
        }
        panic!("no step in {passed:?}: {:?}", self.rows());
    }
}

/// The last step of each rollover of a named key comes once each of its waits is over at one look, and it
/// has the row of each of them. A look that sees all right begins them.
/// Breaks: only a ZSK has waits. A zone with no ZSK has none. The step has the first row alone.
#[tokio::test]
async fn the_last_step_waits_for_each_wait() {
    use WaitKind::{Dnskey, Ds, Signature};
    for choice in [GoalChoice::Finish, GoalChoice::Cancel] {
        for file in files() {
            let expected: &[WaitKind] = match (choice, file.mode()) {
                (GoalChoice::Cancel, _) => &[Ds],
                (GoalChoice::Finish, KeyMode::KskZsk) => &[Dnskey, Ds],
                (GoalChoice::Finish, KeyMode::Csk) => &[Dnskey, Signature, Ds],
            };
            let case = format!("{choice:?}, {expected:?}");
            let lab = Lab::chosen(file, choice, &[(1, Shows::Keys)]);
            let found = lab.look(Duration::ZERO).await;
            assert!(
                matches!(found.next, Next::Nothing) && found.waits_run,
                "{case}"
            );
            let kinds = |rows: &[SigningWait]| {
                let has = |kind: &&WaitKind| rows.iter().any(|row| row.kind == **kind);
                let all = [Dnskey, Signature, Ds];
                all.iter().filter(has).copied().collect::<Vec<_>>()
            };
            assert_eq!(kinds(&lab.rows()), expected, "{case}");
            assert!(lab.rows().iter().all(|row| row.goal == 4), "{case}");
            let (passed, rows) = lab.until_step().await;
            assert!(passed >= WEEK, "{case}: {passed:?}");
            assert_eq!(kinds(&rows), expected, "{case}");
            assert!(
                rows.iter().all(|row| row.proved_ms >= row.needed_ms),
                "{case}"
            );
            assert_eq!(lab.ready(), Some(lab.old_key()), "{case}");
        }
    }
}

/// While nobody chose a goal, both keys stay, also where the parent names the new key alone for months.
/// Break: no goal means that the rollover finishes.
#[tokio::test]
async fn both_keys_stay_while_nobody_chose() {
    for file in files() {
        let lab = Lab::new(file, &[(1, Shows::Keys)]);
        lab.parent_names(&[&[Incoming]]);
        for day in 0..60 {
            let found = lab.look(DAY).await;
            assert!(matches!(found.next, Next::Nothing), "{day}");
        }
        assert_eq!(lab.rows(), []);
    }
}

/// The wait for the DS is about the servers of the parent alone. One that is new to the looks can have
/// shown the old DS until now, so the time since the last look does not count. A server of the zone, silent
/// or new, takes nothing away.
/// Breaks: the servers of the zone say who confirmed the wait for the DS. A server that did not confirm the
/// first DS cuts each row.
#[tokio::test]
async fn the_servers_of_the_parent_alone_confirm_the_ds() {
    for file in files() {
        let lab = Lab::chosen(file, GoalChoice::Cancel, &[(1, Shows::Keys)]);
        lab.look(Duration::ZERO).await;
        lab.look(HOUR).await;
        let proved = || lab.row(WaitKind::Ds).proved_ms;
        let mut before = proved();
        assert!(before > 0);
        lab.parent_names(&[&[Active], &[Active]]);
        lab.look(HOUR).await;
        assert_eq!(proved(), before, "a new server of the parent");
        lab.look(HOUR).await;
        assert!(proved() > before);
        before = proved();
        lab.show(0, Shows::Silent);
        lab.look(HOUR).await;
        assert!(proved() > before, "a silent server of the zone");
        before = proved();
        (lab.network.shows.lock().unwrap()).push((at(2), Shows::Keys));
        lab.look(HOUR).await;
        assert!(proved() > before, "a new server of the zone");
    }
}

/// One server of the parent shows the DS of the key that goes, or a set that is too large to judge. The mark
/// and the write of that come before the look at the parent ends, and the row and the TTL of that set are one
/// write.
/// Breaks: the reset comes after the last reply. It sets no mark. The TTL is a write of its own before it.
#[tokio::test]
async fn an_old_ds_starts_the_wait_again_at_once() {
    for (choice, is_large, largest, is_unknown) in [
        (GoalChoice::Finish, false, Some(777), true),
        (GoalChoice::Cancel, false, Some(777), false),
        (GoalChoice::Finish, true, Some(777), false),
        (GoalChoice::Finish, true, None, true),
    ] {
        let case = format!("{choice:?}, {is_large}, {largest:?}, {is_unknown}");
        let [stays, goes] = staying(choice);
        let lab = Lab::chosen(doubled_csk(), choice, &[(1, Shows::Keys)]);
        lab.look(Duration::ZERO).await;
        lab.look(HOUR).await;
        assert!(lab.row(WaitKind::Ds).proved_ms > 0, "{case}");
        lab.parent_names(&[&[stays, goes], &[stays]]);
        {
            let mut parent = lab.network.parent.lock().unwrap();
            if is_large {
                parent[0].ds = DsAnswer::TooMany;
            }
            parent[0].ttl = DsTtl {
                largest: largest.and_then(dns_proto::Ttl::new),
                not_known: is_unknown,
            };
        }
        lab.network.hangs_after.store(true, Ordering::SeqCst);
        lab.store.wrote.lock().unwrap().clear();
        let looks = lab.look(HOUR);
        let until_written = async {
            while !lab.store.wrote().contains(&Wrote::Written) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let wrote = lab.store.wrote();
            let ds_ttl = DsTtlSeen {
                largest,
                is_unknown,
            };
            let of_ds: Vec<&str> = (wrote.iter())
                .filter_map(|one| match one {
                    Wrote::Coming(WaitKind::Ds) => Some("coming"),
                    Wrote::Saw(WaitKind::Ds) => Some("mark"),
                    Wrote::Put {
                        wait, ds_ttl: ttl, ..
                    } if wait.kind == WaitKind::Ds => {
                        assert_eq!((wait.proved_ms, *ttl), (0, ds_ttl), "{case}");
                        Some("row")
                    }
                    Wrote::Parent { ds_ttl, .. } if ds_ttl.is_seen() => Some("ttl"),
                    Wrote::Written => Some("written"),
                    _ => None,
                })
                .collect();
            let first = &of_ds[..of_ds.len().min(4)];
            assert_eq!(
                first,
                ["coming", "mark", "row", "written"],
                "{case}: {wrote:?}"
            );
            lab.network.released.notify_one();
        };
        let both = async { tokio::join!(looks, until_written) };
        let both = tokio::time::timeout(Duration::from_secs(20), both).await;
        both.unwrap_or_else(|_| panic!("{case}: no reset, {:?}", lab.store.wrote()));
        assert_eq!(lab.row(WaitKind::Ds).proved_ms, 0, "{case}");
    }
}

impl Lab {
    /// Each server of the parent gives its DS set with this TTL, `None` for one that nobody can read.
    fn parent_ttl(&self, ttl: Option<u32>) {
        for reply in self.network.parent.lock().unwrap().iter_mut() {
            reply.ttl = DsTtl {
                largest: ttl.and_then(dns_proto::Ttl::new),
                not_known: ttl.is_none(),
            };
        }
    }
}

/// The TTL of the old DS, or the word that nobody could read it, comes in a look whose writes do not end. The
/// server runs on, and the parent then shows the right DS with a low TTL. The old key stays for the longer
/// wait, because a cache can still have the old DS.
/// Breaks: a TTL that was not written is forgotten. The word that a TTL is not known is. The later writes do not
/// store it.
#[tokio::test]
async fn a_ttl_that_was_not_written_still_counts() {
    let week = 7 * 24 * 60 * 60;
    for (ttl, refuses) in [
        (Some(week), Refuses::All),
        (Some(week), Refuses::Nothing),
        (None, Refuses::All),
        (None, Refuses::Nothing),
    ] {
        let lab = Lab::chosen(doubled_csk(), GoalChoice::Finish, &[(1, Shows::Keys)]);
        lab.parent_ttl(Some(300));
        lab.look(Duration::ZERO).await;
        lab.look(HOUR).await;
        lab.parent_names(&[&[Active, Incoming]]);
        lab.parent_ttl(ttl);
        *lab.store.refuses.lock().unwrap() = refuses;
        // Where the store takes the other writes, it refuses those with a TTL.
        lab.store.refuses_ttl.store(1_000, Ordering::SeqCst);
        lab.look(HOUR).await;
        *lab.store.refuses.lock().unwrap() = Refuses::Nothing;
        lab.store.refuses_ttl.store(0, Ordering::SeqCst);

        lab.parent_names(&[&[Incoming]]);
        lab.parent_ttl(Some(300));
        lab.look(Duration::ZERO).await;
        let stored = lab.store.look().ds_ttl;
        let expected = (ttl.or(Some(300)), ttl.is_none());
        let case = format!("{ttl:?}, {refuses:?}");
        assert_eq!((stored.largest, stored.is_unknown), expected, "{case}");
        let (passed, _) = lab.until_step().await;
        assert!(passed >= 10 * DAY, "{case}: {passed:?}");
    }
}

/// One server of the parent gives the right DS with a large TTL, another one is silent, and no write with a TTL
/// ends in that look. The step still comes: the row has the longer length only where the store has the TTL. The
/// judgment takes the length from the TTL of the store, and a row of another length never ends its wait.
/// The next look asks for no step after the shorter wait.
/// Breaks: the TTL is forgotten, so the row gets the longer length without it. The next look writes the TTL and
/// counts with that of its read.
#[tokio::test]
async fn a_longer_wait_has_the_ttl_that_made_it_longer() {
    let lab = Lab::chosen(doubled_csk(), GoalChoice::Finish, &[(1, Shows::Keys)]);
    lab.parent_ttl(Some(300));
    lab.look(Duration::ZERO).await;
    lab.look(HOUR).await;
    lab.parent_names(&[&[Incoming], &[Incoming]]);
    lab.parent_ttl(Some(7 * 24 * 60 * 60));
    lab.network.parent.lock().unwrap()[1].ds = DsAnswer::Silent;
    lab.store.refuses_ttl.store(1_000, Ordering::SeqCst);
    lab.look(HOUR).await;
    lab.store.refuses_ttl.store(0, Ordering::SeqCst);

    lab.parent_names(&[&[Incoming]]);
    lab.parent_ttl(Some(300));
    lab.store.prove(8 * DAY);
    assert!(matches!(lab.look(HOUR).await.next, Next::Nothing));
    let (passed, _) = lab.until_step().await;
    assert!((DAY..=3 * DAY).contains(&passed), "{passed:?}");
}

/// A write that stored less than what is owed ends no debt.
/// Break: each write that ends takes the debt away.
#[test]
fn a_smaller_ttl_does_not_pay_a_larger_one() {
    let (debts, zone) = (Debts::default(), own());
    let ttl = |largest, is_unknown| DsTtlSeen {
        largest,
        is_unknown,
    };
    let first = debts.ds_ttl(&zone, ttl(Some(300), false));
    assert_eq!(debts.ds_ttl(&zone, ttl(None, true)), ttl(Some(300), true));
    debts.ds_ttl_stored(&zone, first);
    assert_eq!(debts.of(&zone).ds_ttl, ttl(Some(300), true));
    debts.ds_ttl_stored(&zone, ttl(Some(777), true));
    assert_eq!(debts.of(&zone).ds_ttl, DsTtlSeen::default());
}

/// The parent names the new key when a person cancels. The new key stays until its DS is gone for the whole
/// wait, and one look that sees the DS again starts that wait again.
/// Breaks: the cancel takes the key away at once. The reset is left out.
#[tokio::test]
async fn a_cancel_waits_until_the_new_ds_is_gone() {
    let lab = Lab::chosen(doubled_csk(), GoalChoice::Cancel, &[(1, Shows::Keys)]);
    lab.parent_names(&[&[Active, Incoming]]);
    for _ in 0..40 {
        let found = lab.look(STEP).await;
        assert!(matches!(found.next, Next::Nothing));
    }
    assert!(lab.rows().iter().all(|row| row.kind != WaitKind::Ds));
    lab.parent_names(&[&[Active]]);
    for _ in 0..20 {
        lab.look(STEP).await;
    }
    assert!(lab.row(WaitKind::Ds).proved_ms > ms(4 * DAY));
    lab.parent_names(&[&[Active, Incoming]]);
    lab.look(STEP).await;
    assert_eq!(lab.row(WaitKind::Ds).proved_ms, 0);
    lab.parent_names(&[&[Active]]);
    let (passed, _) = lab.until_step().await;
    assert!(passed >= WEEK, "{passed:?}");
}

/// A person cancelled and said that the parent names the old key alone. Then this server cannot ask the
/// parent any more. That is no look that ended, so the statement does not count, and the new key stays.
/// Break: a look that asked nobody counts as one that ended.
#[tokio::test]
async fn a_look_that_asks_no_parent_counts_no_statement() {
    let lab = Lab::chosen(doubled_csk(), GoalChoice::Cancel, &[(1, Shows::Keys)]);
    lab.states_the_parent();
    lab.look(HOUR).await;
    lab.look(HOUR).await;
    let before = lab.row(WaitKind::Ds).proved_ms;
    assert!(before > 0);
    lab.network.parent_fails.store(true, Ordering::SeqCst);
    for _ in 0..20 {
        let found = lab.look(DAY).await;
        assert!(matches!(found.next, Next::Nothing));
    }
    assert_eq!(lab.row(WaitKind::Ds).proved_ms, before);
}

/// Two CSKs with one key tag, as an import can bring them.
fn twins() -> KeyFile {
    let algorithm = NewKeyAlgorithm::Ed25519;
    let mut seen = std::collections::HashMap::new();
    loop {
        let make = |state| StoredKey::generate(algorithm, KeyRole::Csk, state).unwrap();
        let (old, new) = (make(Active), make(Incoming));
        let of = |key: &StoredKey| key.key().dnskey().key_tag();
        if let Some(old) = seen.remove(&of(&new)) {
            let apex = name("example.test");
            return KeyFile::new(1, &apex, algorithm.into(), KeyMode::Csk, vec![old, new]).unwrap();
        }
        seen.insert(of(&old), old);
    }
}

/// The parent has one more DS, with a digest that this server cannot read. By its tag it can be of the key that
/// goes, so the wait begins again at each look. Where both keys have that tag, a person can say whose it is. Where
/// the key that goes alone has it, no statement speaks for it, and the wait stands until it is gone. No statement
/// speaks for a DS of the key that goes that this server reads.
/// Breaks: the reset at a reply of the parent does not know what a person said. A stated parent starts no
/// wait again. The statement wins against the tag.
#[tokio::test]
async fn a_statement_speaks_for_an_unread_digest_of_both_keys_alone() {
    for (file, has_one_tag) in [(twins(), true), (doubled_csk(), false)] {
        let lab = Lab::chosen(file, GoalChoice::Finish, &[(1, Shows::Keys)]);
        lab.look(Duration::ZERO).await;
        lab.look(HOUR).await;
        let proved = || lab.row(WaitKind::Ds).proved_ms;
        assert!(proved() > 0);
        let good = lab.network.parent.lock().unwrap().clone();
        {
            let file = lab.store.look().file;
            let old = file.keys()[0].key().ds(file.apex()).unwrap();
            let unread = dns_proto::DigestType::new(5);
            let ds = dns_proto::Ds::new(old.key_tag(), old.algorithm(), unread, vec![7; 32]);
            let mut parent = lab.network.parent.lock().unwrap();
            let DsAnswer::Names(set) = &mut parent[0].ds else {
                panic!("no DS");
            };
            set.push(ds);
        }
        let both = lab.network.parent.lock().unwrap().clone();
        for _ in 0..3 {
            let step = lab.look(HOUR).await.report.step.unwrap();
            assert_eq!((proved(), step.parent_can_be_stated), (0, has_one_tag));
        }
        lab.states_the_parent();
        lab.look(HOUR).await;
        lab.look(HOUR).await;
        assert_eq!(proved() > 0, has_one_tag);
        lab.parent_names(&[&[Active, Incoming]]);
        let step = lab.look(HOUR).await.report.step.unwrap();
        assert_eq!((proved(), step.parent_can_be_stated), (0, false));
        *lab.network.parent.lock().unwrap() = match has_one_tag {
            true => both,
            false => good,
        };
        lab.look(HOUR).await;
        lab.look(HOUR).await;
        assert!(proved() > 0);
    }
}

/// The old key is not ready for the parent when a person cancels, because a server went back before. Its
/// first DS wait then runs beside the rollover, in the row of the DNSKEY set with the number of the goal, and
/// its end makes the key ready. A later goal does not take the time of an earlier one, also where it is a
/// cancel again. In a finish that row is the one of the new key.
/// Breaks: no wait of the old key runs. Its row has no number. It runs in a finish too.
#[tokio::test]
async fn the_old_key_gets_ready_again_in_a_cancel() {
    for file in files() {
        let lab = Lab::chosen(file, GoalChoice::Cancel, &[(1, Shows::Keys)]);
        lab.store.held.lock().unwrap().as_mut().unwrap().ready = None;
        let first = |number: u64| {
            let row = lab.row(WaitKind::Dnskey);
            assert_eq!((row.goal, row.needed_ms), (number, ms(WEEK)), "{row:?}");
            row.proved_ms
        };
        lab.look(Duration::ZERO).await;
        assert_eq!(first(4), 0);
        for _ in 0..12 {
            lab.look(STEP).await;
        }
        assert!(first(4) > ms(2 * DAY));
        // A second cancel, right after the first one.
        lab.choose(GoalChoice::Cancel, 5);
        lab.look(STEP).await;
        assert_eq!(first(5), 0);
        for _ in 0..12 {
            lab.look(STEP).await;
        }
        lab.choose(GoalChoice::Finish, 6);
        lab.parent_names(&[&[Incoming]]);
        lab.look(STEP).await;
        let row = lab.row(WaitKind::Dnskey);
        let of_finish = ms(Lengths::default().dnskey);
        assert_eq!((row.goal, row.needed_ms, row.proved_ms), (6, of_finish, 0));
        lab.look(STEP).await;
        assert_eq!(lab.ready(), None);

        lab.choose(GoalChoice::Cancel, 7);
        lab.parent_names(&[&[Active]]);
        lab.look(STEP).await;
        assert_eq!(first(7), 0);
        let mut passed = Duration::ZERO;
        while lab.ready().is_none() {
            lab.look(STEP).await;
            passed += STEP;
            assert!(passed < 9 * DAY, "{:?}", lab.rows());
        }
        assert!(passed >= WEEK, "{passed:?}");
        assert_eq!(lab.ready(), Some(lab.old_key()));
    }
}

/// A server of the zone shows a version without the old key while its wait runs in a cancel. The wait begins
/// again, and the wait for the DS keeps its time, because no server of the parent showed anything old.
/// Break: an old answer of a server of the zone starts each row again.
#[tokio::test]
async fn a_server_without_the_old_key_starts_its_wait_again() {
    let lab = Lab::chosen(doubled_csk(), GoalChoice::Cancel, &[(1, Shows::Keys)]);
    lab.store.held.lock().unwrap().as_mut().unwrap().ready = None;
    lab.look(Duration::ZERO).await;
    lab.look(HOUR).await;
    let proved = |kind| lab.row(kind).proved_ms;
    let before = proved(WaitKind::Ds);
    assert!(before > 0 && proved(WaitKind::Dnskey) > 0);
    lab.show(0, Shows::NoKeys);
    lab.look(HOUR).await;
    assert_eq!(proved(WaitKind::Dnskey), 0);
    assert!(proved(WaitKind::Ds) > before);
}
