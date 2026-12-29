//! What a look says of the step that runs: who does not confirm, whom a person can speak for, the waits, and
//! the edits at the parent.

use RolloverState::{Active, Incoming};
use dns_proto::{Algorithm, DigestType, Ds};
use signer::{Missing, Notice};
use tadoru_core::{
    MOST_MISSING, ParentEdit, ParentEdits, StepDoubt, StepLook, StepMissing, StepServer,
    StepWaitKind, ZoneServer,
};

use super::super::super::report::{edits_of, step_missing};
use super::super::super::stated::{MOST, OfStep};
use super::*;

impl Lab {
    /// What the next look says of the step.
    async fn step(&self) -> StepLook {
        self.look(HOUR).await.report.step.unwrap()
    }

    /// A cancel in a zone with two KSKs, where the parent names the old key.
    fn cancel() -> Self {
        let lab = Self::new(doubled(), &[(1, Shows::Keys)]);
        lab.store.rollover.lock().unwrap().goal = Some(goal(GoalChoice::Cancel));
        lab.parent_shows(vec![names(&lab, &[Active])]);
        lab
    }

    /// One server of the parent for each answer.
    fn parent_shows(&self, answers: Vec<DsAnswer>) {
        let mut parent = self.network.parent.lock().unwrap();
        let one = parent[0].clone();
        let answers = answers.into_iter().zip(100..);
        *parent = answers
            .map(|(ds, last)| ParentReply {
                address: ip(last),
                has_spoken: ds != DsAnswer::Silent,
                delegated: match ds {
                    DsAnswer::Silent => Delegated::Unknown,
                    _ => one.delegated.clone(),
                },
                ds,
                ..one.clone()
            })
            .collect();
    }
}

/// The DS record of the key of `lab` that the parent can name, in the state `state`.
fn ds_of(lab: &Lab, state: RolloverState) -> Ds<'static> {
    let file = lab.store.look().file;
    let mut keys = file.keys().iter();
    let key = keys.find(|key| key.key().role() != KeyRole::Zsk && key.state() == state);
    key.unwrap().key().ds(file.apex()).unwrap()
}

/// The addresses of the servers that a person can speak for.
fn addresses(step: &StepLook) -> Vec<SocketAddr> {
    step.can_be_stated.iter().map(|one| one.server).collect()
}

fn names(lab: &Lab, states: &[RolloverState]) -> DsAnswer {
    DsAnswer::Names(states.iter().map(|state| ds_of(lab, *state)).collect())
}

/// A person can speak for a server that said nothing in a look of the step, also where it answered well later.
/// Nobody can speak for one whose last answer was wrong, for one that only answered well, and for one that the
/// last look did not ask.
/// Breaks: each server of the look can be stated. A good answer takes the word away. A wrong one does not. A
/// server that is gone stays.
#[tokio::test]
async fn a_person_speaks_for_a_server_that_was_silent() {
    let lab = Lab::new(rolling(), &[(1, Shows::Keys), (2, Shows::Silent)]);
    let can = async || addresses(&lab.step().await);
    assert_eq!(can().await, [at(2)]);
    lab.show(1, Shows::Keys);
    assert_eq!(can().await, [at(2)], "it answers well");
    for wrong in [Shows::NoKeys, Shows::Behind(1)] {
        lab.show(1, wrong);
        assert_eq!(can().await, [], "a wrong answer");
        lab.show(1, Shows::Silent);
        assert_eq!(can().await, [], "the last answer was wrong");
        lab.show(1, Shows::Keys);
        assert_eq!(can().await, [at(2)], "it caught up");
    }
    let gone = lab.network.shows.lock().unwrap().pop();
    assert_eq!(can().await, [], "nobody asks it");
    lab.network.shows.lock().unwrap().extend(gone);
    assert_eq!(can().await, [at(2)]);
}

/// A server that gave a wrong answer stays wrong until it gives a right one. An answer that nobody can judge is
/// not a right one, and one that came with no wrong answer before takes nothing away.
/// Breaks: each answer clears the mark. A look that did not end does.
#[tokio::test]
async fn only_a_right_answer_makes_a_wrong_server_good() {
    let lab = Lab::new(rolling(), &[(1, Shows::Keys), (2, Shows::Silent)]);
    let can = async |shows| {
        lab.show(1, shows);
        addresses(&lab.step().await)
    };
    assert_eq!(can(Shows::Silent).await, [at(2)]);
    assert_eq!(can(Shows::Fails).await, [at(2)]);
    for unclear in [Shows::Fails, Shows::NotEnded, Shows::NotAsked] {
        assert_eq!(can(Shows::Behind(1)).await, []);
        assert_eq!(can(unclear).await, [], "{unclear:?}");
        assert_eq!(can(Shows::Silent).await, [], "{unclear:?}");
        assert_eq!(can(Shows::Keys).await, [at(2)]);
    }
}

/// In the wait for the signatures a server that has the key set of before is wrong, though that wait compares
/// no key set.
/// Break: the needs of the step alone say what is wrong.
#[tokio::test]
async fn an_old_key_set_is_wrong_in_each_wait() {
    let lab = Lab::new(replaced(), &[(1, Shows::Keys), (2, Shows::Silent)]);
    let kinds = lab.step().await.waits;
    assert!(
        kinds
            .iter()
            .all(|wait| wait.kind == StepWaitKind::Signature)
    );
    for shows in [Shows::OldSet, Shows::Silent] {
        lab.show(1, shows);
        assert_eq!(addresses(&lab.step().await), [], "{shows:?}");
    }
    lab.show(1, Shows::Keys);
    assert_eq!(addresses(&lab.step().await), [at(2)]);
}

/// The time of the look ended before the second server had a question. Nobody can speak for it, and a server
/// that this host has no route to is one that a person can speak for.
/// Break: a server with no question is silent.
#[tokio::test]
async fn a_server_with_no_question_is_not_silent() {
    let lab = Lab::new(rolling(), &[(1, Shows::Keys), (2, Shows::NotAsked)]);
    assert_eq!(addresses(&lab.step().await), []);
    lab.show(1, Shows::Keys);
    assert_eq!(addresses(&lab.step().await), []);
    lab.show(1, Shows::NoRoute);
    assert_eq!(addresses(&lab.step().await), [at(2)]);
}

/// Each server that a person can speak for has the source of its address, also where it answers well now and so
/// is not in the list of those that are missing.
/// Break: each one is of the delegation.
#[tokio::test]
async fn each_server_that_can_be_stated_has_its_source() {
    let lab = Lab::new(rolling(), &[(1, Shows::Silent), (2, Shows::Silent)]);
    *lab.network.names_at.lock().unwrap() = Some(vec![ip(1)]);
    lab.store.held.lock().unwrap().as_mut().unwrap().targets = vec![at(2)];
    lab.step().await;
    lab.show(0, Shows::Keys);
    lab.show(1, Shows::Keys);
    let step = lab.step().await;
    assert_eq!(step.missing, []);
    let of = |last, origin| ZoneServer {
        server: at(last),
        origin,
        from_settings: false,
    };
    assert_eq!(
        step.can_be_stated,
        [
            of(1, ServerOrigin::Delegation),
            of(2, ServerOrigin::NotifyTarget)
        ]
    );
}

/// A root server that the settings name and that has the zone too keeps the mark of the settings as a server of
/// the zone.
/// Breaks: the mark is lost in the list of those that are missing. It is lost in the other one.
#[tokio::test]
async fn a_root_server_of_the_settings_keeps_its_mark() {
    let lab = Lab::new(rolling(), &[(1, Shows::Silent), (100, Shows::Silent)]);
    *lab.network.names_at.lock().unwrap() = Some(vec![ip(1)]);
    {
        let mut parent = lab.network.parent.lock().unwrap();
        let serves = ParentReply {
            delegated: Delegated::ServesZone,
            ..parent[0].clone()
        };
        parent[0].address = ip(101);
        parent.push(serves);
    }
    *lab.network.parent_zone.lock().unwrap() = Name::root();
    let step = lab.step().await;
    let of = |last, from_settings| ZoneServer {
        server: at(last),
        origin: ServerOrigin::Delegation,
        from_settings,
    };
    let expected = [of(1, false), of(100, true)];
    assert_eq!(step.can_be_stated, expected);
    let mut silent = Vec::new();
    for one in &step.missing {
        if let Some(StepServer::OfZone(server)) = one.server {
            silent.push(server);
        }
    }
    assert_eq!(silent, expected);
}

/// The next step knows nothing of what the servers showed in this one, and a step that waits for the parent
/// alone takes no word about a server of the zone.
/// Breaks: the servers of an earlier step stay. A cancel offers its silent servers.
#[tokio::test]
async fn a_step_begins_with_no_word_about_a_server() {
    let lab = Lab::new(doubled(), &[(1, Shows::Silent)]);
    let choose = |choice, goal| {
        let goal = SigningRollover {
            goal,
            ..super::goal(choice)
        };
        lab.store.rollover.lock().unwrap().goal = Some(goal);
    };
    choose(GoalChoice::Finish, 4);
    let first = lab.step().await;
    assert_eq!(addresses(&first), [at(1)]);
    lab.show(0, Shows::Keys);
    choose(GoalChoice::Finish, 6);
    let second = lab.step().await;
    assert_ne!(first.seen, second.seen);
    assert_eq!(second.can_be_stated, []);
    lab.show(0, Shows::Silent);
    choose(GoalChoice::Cancel, 7);
    assert_eq!(lab.step().await.can_be_stated, []);
}

/// The memory of a step has a bound. A server past it is one that nobody can speak for.
/// Break: a server that found no place counts as one that was silent.
#[test]
fn a_server_past_the_bound_cannot_be_stated() {
    let file = rolling();
    let servers = (0..=MOST).map(|number| {
        let [.., high, low] = number.to_be_bytes();
        let server = SocketAddr::from(([10, 0, high, low], 53));
        (server, ZoneAnswers::default())
    });
    let seen = ZoneSeen {
        servers: SeenServers {
            is_listed: true,
            is_ended: true,
            servers: servers.collect(),
        },
        without_key: Vec::new(),
        not_ended: Vec::new(),
        lacks_parent_alone: false,
    };
    let nobody = SeenServers {
        is_listed: false,
        is_ended: false,
        servers: Vec::new(),
    };
    let parent = ParentSeen {
        now: nobody,
        largest_ttl: None,
        is_ttl_unknown: false,
    };
    let judged = judge_rollover(&RolloverFacts {
        file: &file,
        brought: Some(Serial::new(SERIAL)),
        goal: None,
        zone: &seen,
        parent: &parent,
        stated: &[],
        ready: None,
        is_new_zsk_unused: false,
        lengths: Lengths::default(),
    })
    .unwrap();
    let mut of_step = OfStep::default();
    let last = seen.servers.servers[MOST].0;
    for _ in 0..2 {
        let can = of_step.take(&file, &seen, judged.needs());
        assert_eq!((can.len(), can.contains(&last)), (MOST, false));
    }
}

/// Each server stands once, with the doubt that says the most. What is of no server is first, then come the
/// servers of the zone and those of the parent. The list has a bound, and the count says how many are not there.
/// Breaks: no bound. The servers of the parent come first. The first doubt stands. An address of the settings
/// has no mark.
#[test]
fn the_report_names_the_worst_first_and_counts_the_rest() {
    let mut missing: Vec<Missing> = (100..120)
        .map(|last| Missing::ParentSilent(at(last)))
        .collect();
    missing.extend([
        Missing::ParentNamesLeaving(at(119)),
        Missing::OtherKeys(at(2)),
        Missing::Silent(at(2)),
        Missing::Silent(at(1)),
        Missing::ParentServers,
        Missing::Servers,
        Missing::Servers,
    ]);
    let of = |server| ZoneServer {
        server,
        origin: ServerOrigin::NsSet,
        from_settings: false,
    };
    let (named, more) = step_missing(&missing, of, &BTreeSet::from([at(119)]));
    assert_eq!((named.len(), more), (MOST_MISSING, 24 - MOST_MISSING));
    let of_zone = |doubt, last| StepMissing {
        doubt,
        server: Some(StepServer::OfZone(of(at(last)))),
    };
    let of_parent = |doubt, last, from_settings| StepMissing {
        doubt,
        server: Some(StepServer::OfParent {
            server: at(last),
            from_settings,
        }),
    };
    let of_none = |doubt| StepMissing {
        doubt,
        server: None,
    };
    assert_eq!(
        named[..6],
        [
            of_none(StepDoubt::Servers),
            of_none(StepDoubt::ParentServers),
            of_zone(StepDoubt::OtherKeys, 2),
            of_zone(StepDoubt::Silent, 1),
            of_parent(StepDoubt::ParentNamesLeaving, 119, true),
            of_parent(StepDoubt::ParentSilent, 100, false),
        ]
    );
    assert_eq!(step_missing(&[], of, &BTreeSet::new()), (Vec::new(), 0));
}

/// The edits keep the order of the notice, and each group stays one edit.
/// Breaks: the edits are sorted by the tag. A group becomes one edit for each record. The record to add comes
/// last.
#[test]
fn the_edits_keep_their_order() {
    let ds = |tag, digest| {
        let digest_type = DigestType::new(digest);
        Ds::new(tag, Algorithm::new(15), digest_type, vec![7; 32])
    };
    let groups = [vec![ds(9, 2)], vec![ds(8, 5), ds(3, 5)], vec![ds(1, 2)]];
    let notice = Notice {
        add: Some(ds(5, 2)),
        withdraw: groups.to_vec(),
        first: Some(ds(5, 2)),
        look_at_types: true,
        unseen: true,
    };
    let edits = edits_of(notice, false);
    let withdraw = groups.map(ParentEdit::Withdraw);
    let expected = ParentEdits {
        parent_seen: false,
        parent_judged: false,
        edits: [ParentEdit::Add(ds(5, 2))]
            .into_iter()
            .chain(withdraw)
            .collect(),
        only_after: Some(ds(5, 2)),
        look_at_types: true,
    };
    assert_eq!(edits, expected);
}

/// In a cancel the person takes the DS of the new key out, once the parent shows the one of the old key. The
/// report says so until it is done. The parent that nobody saw is said apart.
/// Breaks: the report has no edits. The edits stay once they are done. `parent_seen` is turned around.
/// One server that was judged stands for all.
#[tokio::test]
async fn the_report_says_what_to_change_at_the_parent() {
    let lab = Lab::cancel();
    lab.parent_shows(vec![names(&lab, &[Active, Incoming])]);
    let edits = lab.step().await.edits.unwrap();
    assert_eq!(
        edits.edits,
        [ParentEdit::Withdraw(vec![ds_of(&lab, Incoming)])]
    );
    assert_eq!(edits.only_after, Some(ds_of(&lab, Active)));
    assert!(edits.parent_seen && edits.parent_judged && !edits.look_at_types);
    for unclear in [DsAnswer::Silent, DsAnswer::Unjudged] {
        lab.parent_shows(vec![names(&lab, &[Active, Incoming]), unclear]);
        let edits = lab.step().await.edits.unwrap();
        assert!(edits.parent_seen && !edits.parent_judged);
    }
    lab.parent_shows(vec![DsAnswer::Silent]);
    assert!(!lab.step().await.edits.unwrap().parent_seen);
    lab.parent_shows(vec![names(&lab, &[Active])]);
    assert_eq!(lab.step().await.edits, None);
}

/// A server of the parent that says nothing leaves the list of the parent whole, and the one of the zone not. A
/// list of the parent that lacks a server is not known. A silent server of the zone is about neither. In a cancel
/// no wait needs the servers of the zone, so nobody is asked about their list.
/// Breaks: one mark says both. A silent server of the parent says that the list is not known. A cancel asks for
/// the list of the zone.
#[tokio::test]
async fn the_two_lists_are_said_apart() {
    let lab = Lab::cancel();
    let choose = |choice| lab.store.rollover.lock().unwrap().goal = Some(goal(choice));
    choose(GoalChoice::Finish);
    let marks = async || {
        let step = lab.step().await;
        (step.lacks_parent_servers, step.lacks_servers_by_parent)
    };
    assert_eq!(marks().await, (false, false));
    lab.show(0, Shows::Silent);
    assert_eq!(marks().await, (false, false));
    lab.parent_shows(vec![names(&lab, &[Active]), DsAnswer::Silent]);
    assert_eq!(marks().await, (false, true));
    choose(GoalChoice::Cancel);
    assert_eq!(marks().await, (false, false));
    lab.parent_shows(vec![names(&lab, &[Active])]);
    lab.network
        .parent_lacks
        .lock()
        .unwrap()
        .push(ParentMissing {
            server: name("ns9.test"),
            address: None,
            why: resolver::look::Unasked::Lookup,
            is_above: false,
            has_answered: false,
        });
    assert!(marks().await.0);
}

/// Whether a person can state something about the parent is of each server of it, also of those that the bound of the
/// report leaves out. It is so only where the statement fills something.
/// Breaks: the bounded list says it. A parent that is right asks for a statement.
#[tokio::test]
async fn each_server_of_the_parent_says_whether_it_can_be_stated() {
    let lab = Lab::cancel();
    let can = async |answers: Vec<DsAnswer>| {
        lab.parent_shows(answers);
        let step = lab.step().await;
        (step.parent_can_be_stated, step.more_missing)
    };
    let good = || names(&lab, &[Active]);
    assert_eq!(can(vec![good()]).await, (false, 0));
    assert_eq!(can(vec![good(), DsAnswer::Silent]).await, (true, 0));
    let mut many = vec![DsAnswer::Silent; MOST_MISSING + 4];
    assert_eq!(can(many.clone()).await, (true, 4));
    let old = ds_of(&lab, Incoming);
    let digest = dns_proto::DigestType::new(200);
    let foreign = Ds::new(!old.key_tag(), old.algorithm(), digest, vec![7; 32]);
    many.push(DsAnswer::Names(vec![foreign]));
    lab.parent_shows(many);
    let step = lab.step().await;
    assert!(
        !step.parent_can_be_stated && step.more_missing > 0,
        "{step:?}"
    );
}

/// Where a server above the parent keeps the names of the servers from being known, the step names it, because a
/// person can only repair it. One whose name another address gave is no gap.
/// Breaks: the step says that the list lacks something, and not who does. The servers of the zone above are left
/// out.
#[tokio::test]
async fn a_server_that_hides_the_names_is_named() {
    use resolver::look::Unasked;
    let lab = Lab::cancel();
    lab.store.rollover.lock().unwrap().goal = Some(goal(GoalChoice::Finish));
    for (is_above, has_answered, why, is_named) in [
        (true, false, Unasked::NoReply, true),
        (false, false, Unasked::NoReply, true),
        (true, false, Unasked::NoRoute, true),
        (true, true, Unasked::NoRoute, false),
    ] {
        *lab.network.parent_lacks.lock().unwrap() = vec![ParentMissing {
            server: name("ns9.test"),
            address: Some(ip(77)),
            why,
            is_above,
            has_answered,
        }];
        let step = lab.step().await;
        let of = StepMissing {
            doubt: StepDoubt::ParentSilent,
            server: Some(StepServer::OfParent {
                server: at(77),
                from_settings: false,
            }),
        };
        assert_eq!(step.missing.contains(&of), is_named, "{is_above}: {step:?}");
        let has_list = |step: &StepLook| {
            step.missing
                .iter()
                .any(|one| one.doubt == StepDoubt::Servers)
        };
        assert_eq!(has_list(&step), is_named, "{is_above}: {step:?}");
    }
}

/// A look says which parent it asked, also where nobody of it answered.
/// Breaks: a parent that gave no answer reads as one that a route covers. A route, or a name of local
/// use, reads as the public parent.
#[tokio::test]
async fn a_look_says_which_parent_it_asked() {
    use tadoru_core::AskedParent;
    let lab = Lab::cancel();
    let asked = async || lab.look(HOUR).await.report.asked_parent;
    assert_eq!(asked().await, AskedParent::Public);
    for (why, expected) in [
        (NoLook::LocalUse, AskedParent::LocalUse),
        (NoLook::Routed, AskedParent::Routed),
        (NoLook::NoWalk, AskedParent::Public),
        (NoLook::NoValidator, AskedParent::Public),
    ] {
        *lab.network.unasked.lock().unwrap() = Some(why);
        assert_eq!(asked().await, expected);
    }
}

/// The waits have their time, and one is over once the whole time is there. In a cancel, the wait of the old
/// key stands beside the others until the key is ready, and the servers that hold it up are named.
/// Breaks: a wait is over with time left. The wait of the old key is left out. It stands in each cancel. Its
/// servers are not named.
#[tokio::test]
async fn the_report_has_each_wait_of_the_step() {
    let lab = Lab::cancel();
    let kinds = |step: &StepLook| -> Vec<_> { step.waits.iter().map(|wait| wait.kind).collect() };
    lab.show(0, Shows::Silent);
    let step = lab.step().await;
    assert_eq!(
        (kinds(&step), step.missing),
        (vec![StepWaitKind::Ds], vec![])
    );

    lab.store.held.lock().unwrap().as_mut().unwrap().ready = None;
    let step = lab.step().await;
    assert_eq!(kinds(&step), [StepWaitKind::Ds, StepWaitKind::OldKey]);
    assert_eq!(step.missing.len(), 1, "{step:?}");
    assert_eq!(step.missing[0].doubt, StepDoubt::Silent);
    assert_eq!(
        (step.waits[1].needed, step.waits[1].proved),
        (WEEK, Duration::ZERO)
    );

    lab.show(0, Shows::Keys);
    lab.step().await;
    let step = lab.step().await;
    assert!(
        step.waits
            .iter()
            .all(|wait| !wait.is_over && wait.proved > Duration::ZERO)
    );
    lab.store.prove(30 * 24 * HOUR);
    let of_ds = lab.step().await.waits[0];
    assert_eq!((of_ds.kind, of_ds.is_over), (StepWaitKind::Ds, true));
}

/// In a cancel, a server of the zone with an old key set is named, although no wait asks it. It does not hold up
/// the step, so the step does not name it. A silent one is not named.
/// Breaks: nobody names it. The step names it. A silent server is named too.
#[tokio::test]
async fn a_cancel_names_a_server_with_an_old_key_set() {
    let lab = Lab::cancel();
    for (shows, doubt) in [
        (Shows::Keys, None),
        (Shows::Silent, None),
        (Shows::Behind(1), Some(ServerDoubt::Behind)),
        (Shows::Keys, None),
    ] {
        lab.show(0, shows);
        let report = lab.look(HOUR).await.report;
        let named = report.unconfirmed.first().map(|one| one.doubt);
        assert_eq!(named, doubt, "{shows:?}");
        assert_eq!(report.step.unwrap().missing, [], "{shows:?}");
    }
}

/// Where nobody chose which key stays, the report has the step with no wait and no edit, and the log says it
/// once.
/// Breaks: each look writes the line. The report has no step.
#[test]
fn a_missing_choice_is_in_the_log_once() {
    let kept = crate::aname::testing::Kept::default();
    // The line comes from a thread of the blocking pool.
    let log = tracing::Dispatch::new(kept.subscriber(tracing::Level::WARN));
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.on_thread_start(move || std::mem::forget(tracing::dispatcher::set_default(&log)));
    runtime
        .enable_all()
        .build()
        .unwrap()
        .block_on(looks_with_no_choice());
    let lines = kept.text().matches("nobody chose which one").count();
    assert_eq!(lines, 1, "{}", kept.text());
}

async fn looks_with_no_choice() {
    let lab = Lab::new(doubled(), &[(1, Shows::Keys)]);
    for _ in 0..10 {
        let step = lab.step().await;
        assert_eq!(
            (step.waits, step.missing, step.edits),
            (vec![], vec![], None)
        );
    }
}

/// The report has the mark of the step and the sources of its servers, also a name that the parent alone gives.
/// A zone with no rollover has the sources and no step.
/// Breaks: the names of the parent are left out. The mark is the one of a zone with no names.
#[tokio::test]
async fn the_report_has_the_marks_of_what_it_saw() {
    for (file, has_step) in [(rolling(), true), (split(), false)] {
        let lab = Lab::new(file, &[(1, Shows::Keys)]);
        let (parents, zone) = (name("ns7.example.test"), lab.store.look());
        lab.network.parent.lock().unwrap()[0].delegated = Delegated::Referral {
            names: vec![name("ns1.example.test"), parents.clone()],
            glue: Vec::new(),
        };
        let report = lab.look(HOUR).await.report;
        assert_eq!(
            report.step.map(|step| step.seen),
            has_step.then(|| zone.step_mark())
        );
        assert!(report.sources.named.contains(&parents));
        assert_ne!(report.sources.mark, zone.sources_mark());
        zone.named.set(report.sources.named).unwrap();
        assert_eq!(report.sources.mark, zone.sources_mark());
    }
}

/// The report says whether the parent names the key that changes, and when a person chose the goal.
/// Breaks: a ZSK is one of the parent. Each step is. A step with no goal has a time.
#[tokio::test]
async fn the_report_says_whose_key_changes_and_since_when() {
    for (file, is_of_parent) in [(rolling(), false), (doubled(), true)] {
        let lab = Lab::new(file, &[(1, Shows::Keys)]);
        lab.store.rollover.lock().unwrap().goal = None;
        let step = lab.step().await;
        assert_eq!((step.is_of_parent, step.chosen_at), (is_of_parent, None));
        let since = UnixSeconds::new(1_790_000_123);
        let chosen = SigningRollover {
            since,
            ..goal(GoalChoice::Finish)
        };
        lab.store.rollover.lock().unwrap().goal = Some(chosen);
        let step = lab.step().await;
        assert_eq!(
            (step.is_of_parent, step.chosen_at),
            (is_of_parent, Some(since))
        );
    }
}

/// The time of a wait counts after a look that confirms it, and it stands still after one that does not, each
/// wait by its own word. It also stands still once the wait is over, and where the look has no time. A freeze
/// stops each one but the wait for the old key, whose time the first DS needs and no step.
/// Breaks: each wait counts. The wait of the old key never does, or it goes by its row alone. A wait that is over
/// runs. The freeze is not asked.
#[tokio::test]
async fn the_report_says_whether_a_wait_runs() {
    let waits = async |lab: &Lab| -> Vec<_> {
        let waits = lab.step().await.waits.into_iter();
        waits.map(|wait| (wait.kind, wait.is_running)).collect()
    };
    let runs = async |lab: &Lab| -> Vec<bool> {
        waits(lab).await.into_iter().map(|(_, runs)| runs).collect()
    };
    let freeze = |lab: &Lab| {
        lab.store.rollover.lock().unwrap().frozen = Some(zone::journal::Frozen {
            sequence: 1,
            serial: Serial::new(SERIAL),
            since: 1,
        });
    };
    // A host whose boot does not read times no look.
    let hide_the_boot = |lab: &mut Lab| lab.clock = lab.host.whole_clock(lab._dir.path(), 0);
    let lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    lab.step().await;
    assert_eq!(runs(&lab).await, [true]);
    lab.show(0, Shows::Silent);
    assert_eq!(runs(&lab).await, [false]);
    lab.show(0, Shows::Keys);
    lab.step().await;
    assert_eq!(runs(&lab).await, [true]);
    let mut step = lab.look(100 * HOUR).await.report.step.unwrap();
    let is_over = step.waits.remove(0);
    assert!(is_over.is_over && !is_over.is_running, "{is_over:?}");

    // The servers have the key set, and one has a signature of the old key alone.
    let lab = Lab::new(
        key_file(&[(KeyRole::Csk, Active), (KeyRole::Csk, Incoming)]),
        &[(1, Shows::Keys), (2, Shows::Keys)],
    );
    lab.store.rollover.lock().unwrap().goal = Some(goal(GoalChoice::Finish));
    let (dnskey, signature) = (StepWaitKind::Dnskey, StepWaitKind::Signature);
    let of_zone = async |lab: &Lab| {
        let mut waits = waits(lab).await;
        waits.retain(|(kind, _)| *kind != StepWaitKind::Ds);
        waits
    };
    assert_eq!(of_zone(&lab).await, [(dnskey, true), (signature, true)]);
    lab.show(1, Shows::OldSignature);
    assert_eq!(of_zone(&lab).await, [(dnskey, true), (signature, false)]);

    let lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    assert_eq!(runs(&lab).await, [true]);
    freeze(&lab);
    assert_eq!(runs(&lab).await, [false]);
    let mut lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    assert_eq!(runs(&lab).await, [true]);
    hide_the_boot(&mut lab);
    assert_eq!(runs(&lab).await, [false]);

    let lab = Lab::cancel();
    lab.store.held.lock().unwrap().as_mut().unwrap().ready = None;
    lab.step().await;
    assert_eq!(runs(&lab).await, [true, true]);
    lab.show(0, Shows::Silent);
    // The row keeps what an earlier look wrote, and it is no word of this one.
    *lab.store.refuses.lock().unwrap() = Refuses::All;
    assert_eq!(runs(&lab).await, [false, false]);
    *lab.store.refuses.lock().unwrap() = Refuses::Nothing;
    lab.step().await;
    assert_eq!(runs(&lab).await, [true, false]);
    lab.show(0, Shows::Keys);
    freeze(&lab);
    let old_key = async |lab: &Lab| waits(lab).await.pop().unwrap();
    assert_eq!(old_key(&lab).await, (StepWaitKind::OldKey, true));
    let mut lab = lab;
    hide_the_boot(&mut lab);
    assert_eq!(old_key(&lab).await, (StepWaitKind::OldKey, false));
}
