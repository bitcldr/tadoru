use std::collections::BTreeSet;
use std::time::Duration;

use config::{DsState, DsWait, KeyRole, PublicKey, RolloverShown, RolloverState, SigningAlgorithm};
use dns_proto::{Algorithm, DigestType, Dnskey, DnskeyFlags, Serial};
use serde_json::{Value, json};
use state::GoalChoice;
use tadoru_core::rights::Level;
use tadoru_core::{
    AskedParent, LookSources, ParentShowed, ServerOrigin, SigningLooks, UnconfirmedServer,
    ZoneServer,
};

use super::super::answered;
use super::super::last_look::tests::{DEFAULT, Place, place, zone_and_resolver};
use super::super::tests::bare;
use super::*;
use crate::guard::zone_tests::on;

pub(in crate::zone_signing) const NOW: i64 = 1_790_000_000;
pub(in crate::zone_signing) const STEP: &str = "00112233445566778899aabbccddeeff";
const HOUR: Duration = Duration::from_secs(3_600);
/// A server of the zone that said nothing.
pub(in crate::zone_signing) const SILENT: &str = "192.0.2.1:53";
const FINISH: Option<GoalChoice> = Some(GoalChoice::Finish);

pub(in crate::zone_signing) fn id() -> zone::ZoneId {
    zone::ZoneId::new("static-zone").unwrap()
}

fn key(role: KeyRole, state: RolloverState, octet: u8) -> PublicKey {
    let flags = DnskeyFlags::new(if role == KeyRole::Zsk { 256 } else { 257 });
    let algorithm = Algorithm::ECDSAP256SHA256;
    PublicKey {
        dnskey: Dnskey::new(flags, Dnskey::PROTOCOL, algorithm, vec![octet; 64]),
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        role,
        state,
    }
}

fn ds(tag: u16, digest: u8) -> Ds<'static> {
    let digest = DigestType::new(digest);
    Ds::new(tag, Algorithm::ECDSAP256SHA256, digest, vec![7; 32])
}

/// The data of [`ds`] as text.
fn data(tag: u16, digest: u8) -> String {
    ds(tag, digest).to_string()
}

/// A signed zone whose key of the role `role` changes, at the step [`STEP`]. The old key is the first one.
pub(in crate::zone_signing) fn rolls(role: KeyRole, goal: Option<GoalChoice>) -> SigningShown {
    let mut shown = bare("static.test", ShownState::Signed);
    shown.serials = Some((Serial::new(9), Serial::new(7)));
    shown.key_file = Some([7; 32]);
    shown.parent_kind = Some(ParentKind::Public);
    shown.keys = vec![
        key(role, RolloverState::Active, 1),
        key(role, RolloverState::Incoming, 2),
    ];
    if role != KeyRole::Zsk {
        let of = |key: &PublicKey| {
            let wait = DsState::Wait(DsWait::KeyChange);
            (ds(key.dnskey.key_tag(), 2), wait)
        };
        shown.ds = shown.keys.iter().map(of).collect();
    }
    shown.rollover = Some(RolloverShown {
        seen: Some(String::from(STEP)),
        role,
        stage: match role {
            KeyRole::Zsk => StageShown::Published,
            _ => StageShown::Doubled,
        },
        goal,
        goal_since: goal.map(|_| UnixSeconds::new(NOW - 100)),
        has_version: true,
        stated: Vec::new(),
        is_frozen: false,
        can_finish: true,
        can_cancel: true,
    });
    shown
}

fn tags(shown: &SigningShown) -> [u16; 2] {
    [0, 1].map(|at| shown.keys[at].dnskey.key_tag())
}

/// What a look saw of the step [`STEP`]: a silent server and an edit.
pub(in crate::zone_signing) fn step() -> StepLook {
    StepLook {
        seen: String::from(STEP),
        is_of_parent: true,
        chosen_at: Some(UnixSeconds::new(NOW - 100)),
        failing: false,
        waits: vec![StepWait {
            kind: StepWaitKind::Ds,
            proved: HOUR,
            needed: 72 * HOUR,
            is_running: true,
            is_over: false,
        }],
        missing: vec![of_zone(StepDoubt::Silent, SILENT, ServerOrigin::Delegation)],
        more_missing: 0,
        lacks_parent_servers: false,
        lacks_servers_by_parent: false,
        parent_can_be_stated: false,
        can_be_stated: vec![at(SILENT, ServerOrigin::Delegation)],
        edits: Some(ParentEdits {
            parent_seen: true,
            parent_judged: true,
            edits: vec![ParentEdit::Withdraw(vec![ds(5, 2)])],
            only_after: Some(ds(6, 2)),
            look_at_types: false,
        }),
    }
}

pub(in crate::zone_signing) fn of_zone(
    doubt: StepDoubt,
    server: &str,
    origin: ServerOrigin,
) -> StepMissing {
    StepMissing {
        doubt,
        server: Some(StepServer::OfZone(at(server, origin))),
    }
}

/// The server of the zone at `server`, which is no root hint of the settings.
pub(in crate::zone_signing) fn at(server: &str, origin: ServerOrigin) -> ZoneServer {
    ZoneServer {
        server: server.parse().unwrap(),
        origin,
        from_settings: false,
    }
}

fn of_parent(doubt: StepDoubt, server: &str, from_settings: bool) -> StepMissing {
    let server = server.parse().unwrap();
    StepMissing {
        doubt,
        server: Some(StepServer::OfParent {
            server,
            from_settings,
        }),
    }
}

pub(in crate::zone_signing) fn of_none(doubt: StepDoubt) -> StepMissing {
    StepMissing {
        doubt,
        server: None,
    }
}

impl Place {
    /// One look at the zone, a minute ago, of the servers of now, with `step`.
    pub(in crate::zone_signing) fn looks(&self, step: StepLook) -> SigningLooks {
        let zones = self.state.config.zones();
        let look = ZoneLook {
            apex: String::from("static.test."),
            key_file: [7; 32],
            at: UnixSeconds::new(NOW - 60),
            whole: true,
            unconfirmed: Vec::new(),
            cut: false,
            rollover: None,
            parent: ParentShowed::Unknown,
            sources: LookSources {
                named: Vec::new(),
                mark: zones.signing().sources_mark(&id(), &[]).unwrap(),
            },
            // `static.test` is a name of local use.
            asked_parent: AskedParent::LocalUse,
            step: Some(step),
        };
        SigningLooks {
            task: SigningTask::Running,
            zones: [(String::from("static-zone"), look)].into(),
            writing: false,
        }
    }

    /// The answer of `shown` for `caller`, where the task last published `looks`.
    fn says(&self, caller: &Caller, shown: &SigningShown, looks: SigningLooks) -> Value {
        let mut state = self.state.clone();
        let looks = std::sync::Arc::new(config::LooksReport::new(looks));
        state.signing_looks = Some(looks);
        let answer = answered(&state, caller, (&id(), shown), UnixSeconds::new(NOW)).unwrap();
        serde_json::to_value(answer).unwrap()
    }

    pub(in crate::zone_signing) fn rollover(
        &self,
        caller: &Caller,
        shown: &SigningShown,
        step: StepLook,
    ) -> Value {
        self.says(caller, shown, self.looks(step))["rollover"].take()
    }
}

fn list(row: &Value, field: &str) -> Vec<Value> {
    let list = row.get(field).and_then(Value::as_array);
    list.cloned().unwrap_or_default()
}

/// The word of each fact, with its server.
fn facts(row: &Value) -> Vec<(String, String)> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let facts = list(row, "facts").into_iter();
    facts
        .map(|fact| (text(&fact["fact"]), text(&fact["server"])))
        .collect()
}

fn fact(word: &str, server: &str) -> (String, String) {
    (word.to_owned(), server.to_owned())
}

/// The whole object, from the store and from the look. A zone with no rollover has the mark of its key file in
/// its place.
/// Breaks: the mark of the key file stays while a key changes. The time of a wait is in another unit.
#[tokio::test]
async fn the_object_has_the_step_and_what_the_look_saw() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    let answer = place.says(&caller, &shown, place.looks(step()));
    assert_eq!(answer.get("key_file"), None);
    let mut row = answer["rollover"].clone();
    let words = row["facts"][0]["words"].take();
    let words = words.as_str().unwrap();
    let [old, new] = tags(&shown);
    for part in [
        SILENT,
        &format!("the keys {old} and {new}, and no other"),
        "serial 9 ",
    ] {
        assert!(words.contains(part), "{words}");
    }
    let expected = json!({
        "seen": STEP,
        "role": "csk",
        "stage": "doubled",
        "goal": "finish",
        "goal_since": NOW - 100,
        "next": "parent",
        "can": ["finish", "cancel", "confirm_server"],
        "look": "now",
        "failing": false,
        "waits": [{"kind": "ds", "proved_seconds": 3_600, "needed_seconds": 259_200, "running": true, "over": false}],
        "missing": [{"of": "zone", "reason": "silent", "server": SILENT, "origin": "delegation"}],
        "facts": [{"fact": "server_is_current", "server": SILENT, "words": null}],
        "parent_edits": {
            "parent_seen": true,
            "steps": [{"action": "withdraw", "records": [data(5, 2)], "only_after": data(6, 2)}],
            "look_at_set": false,
        },
        "looked_at": NOW - 60,
    });
    assert_eq!(row, expected);
    let mut idle = bare("static.test", ShownState::Signed);
    idle.key_file = Some([7; 32]);
    let answer = place.says(&caller, &idle, place.looks(step()));
    assert_eq!(answer.get("rollover"), None);
    assert_eq!(answer["key_file"], json!(idle.key_file_mark().unwrap()));
}

/// Right after a cancel, the report is still of the step before. Then the object has the goal of now and nothing
/// of the look, or else a person takes away the DS record of the key that stays. The same holds where the store
/// does not read.
/// Break: the mark of the step is not compared.
#[tokio::test]
async fn a_look_at_an_earlier_step_says_nothing() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let mut shown = rolls(KeyRole::Csk, Some(GoalChoice::Cancel));
    let before = StepLook {
        seen: String::from("the step before"),
        failing: true,
        ..step()
    };
    let mut expected = json!({
        "seen": STEP,
        "role": "csk",
        "stage": "doubled",
        "goal": "cancel",
        "goal_since": NOW - 100,
        "can": ["finish", "cancel"],
        "look": "none",
        "failing": false,
    });
    assert_eq!(place.rollover(&caller, &shown, before.clone()), expected);
    let rolls = shown.rollover.as_mut().unwrap();
    (rolls.seen, rolls.goal, rolls.goal_since) = (None, None, None);
    let fields = expected.as_object_mut().unwrap();
    for field in ["seen", "goal", "goal_since"] {
        assert!(fields.remove(field).is_some());
    }
    assert_eq!(place.rollover(&caller, &shown, before), expected);
}

/// A person acts on a look of now alone: the task runs, the zone answers signed, the look is 2 hours old at most
/// and not from later than now, and it asked the servers and the parent of now. Else no edit and no fact is
/// there, and what the look saw stays.
/// Breaks: each point is left out once. The rest of the look goes too.
#[tokio::test]
async fn an_edit_and_a_fact_need_a_look_of_now() {
    type Edit = fn(&mut SigningShown, &mut SigningLooks);
    fn look(looks: &mut SigningLooks) -> &mut ZoneLook {
        looks.zones.get_mut("static-zone").unwrap()
    }
    fn at(looks: &mut SigningLooks, after: i64) {
        look(looks).at = UnixSeconds::new(NOW + after);
    }
    let cases: [(&str, Edit, bool); 13] = [
        ("now", |_, _| {}, true),
        ("2 hours", |_, looks| at(looks, -7_200), true),
        ("2 hours and a second", |_, looks| at(looks, -7_201), false),
        ("this second", |_, looks| at(looks, 0), true),
        ("the future", |_, looks| at(looks, 1), false),
        (
            "starts",
            |_, looks| looks.task = SigningTask::default(),
            false,
        ),
        (
            "stopped",
            |_, looks| looks.task = SigningTask::Stopped,
            false,
        ),
        ("failed", |_, looks| looks.task = SigningTask::Failed, false),
        ("held", |shown, _| shown.state = ShownState::Held, false),
        (
            "waits",
            |shown, _| shown.state = ShownState::Waits(String::new()),
            false,
        ),
        (
            "other servers",
            |_, looks| look(looks).sources.mark = [9; 32],
            false,
        ),
        (
            "nobody asks the parent now",
            |_, looks| look(looks).asked_parent = AskedParent::Public,
            false,
        ),
        (
            "another way with no parent",
            |_, looks| look(looks).asked_parent = AskedParent::Routed,
            false,
        ),
    ];
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    for (case, edit, is_of_now) in cases {
        let mut shown = rolls(KeyRole::Csk, FINISH);
        let mut looks = place.looks(step());
        edit(&mut shown, &mut looks);
        let row = place.says(&caller, &shown, looks)["rollover"].take();
        let word = match case {
            "stopped" | "failed" => "stopped",
            _ if is_of_now => "now",
            _ => "none",
        };
        assert_eq!(row["look"], word, "{case}");
        for field in ["facts", "parent_edits", "next"] {
            assert_eq!(row.get(field).is_some(), is_of_now, "{case}: {field}");
        }
        assert_eq!(list(&row, "can").len(), 2 + usize::from(is_of_now));
        assert_eq!(row["waits"][0]["running"], is_of_now, "{case}");
        for field in ["waits", "missing", "looked_at"] {
            assert!(row.get(field).is_some(), "{case}: {field}");
        }
    }
}

/// A server that somebody adds after the look began is one that the look did not ask. So a save of the NOTIFY list
/// takes the edits away.
/// Break: the mark is the one of the look.
#[tokio::test]
async fn a_new_server_takes_the_edits_away() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    let looks = place.looks(step());
    let before = place.says(&caller, &shown, looks.clone());
    assert_eq!(before["rollover"]["look"], "now");
    place.own("notify = [\"192.0.2.77:53\"]\n");
    let after = place.says(&caller, &shown, looks);
    assert_eq!(after["rollover"]["look"], "none");
    assert_eq!(after["rollover"].get("parent_edits"), None);
}

/// An address of the settings is there for who can view them, and a count for each other one. A server of the
/// parent that no setting names is public. Nobody states a fact about a server that they cannot see.
/// Breaks: each server of the parent is public. The facts have no filter. The count is left out.
#[tokio::test]
async fn an_address_of_the_settings_is_hidden() {
    let place = place();
    let zone_alone = place.caller(&on("static.test", Level::View)).await;
    let both = place.caller(&zone_and_resolver()).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    let step = StepLook {
        missing: vec![
            of_none(StepDoubt::ParentServers),
            of_zone(StepDoubt::Silent, DEFAULT, ServerOrigin::NotifyTarget),
            of_parent(StepDoubt::ParentSilent, "198.51.100.7:53", true),
            of_parent(StepDoubt::ParentSilent, "192.0.2.8:53", false),
        ],
        more_missing: 3,
        parent_can_be_stated: true,
        can_be_stated: vec![at(DEFAULT, ServerOrigin::NotifyTarget)],
        ..step()
    };
    let row = place.rollover(&zone_alone, &shown, step.clone());
    let public = json!([
        {"of": "parent", "reason": "server_list"},
        {"of": "parent", "reason": "silent", "server": "192.0.2.8:53"},
    ]);
    assert_eq!(row["missing"], public);
    assert_eq!((&row["hidden"], &row["more"]), (&json!(2), &json!(3)));
    let parent = fact("parent_names_staying_key", "");
    assert_eq!(facts(&row), std::slice::from_ref(&parent));
    assert_eq!(row["can"], json!(["finish", "cancel", "confirm_parent"]));
    for hidden in [DEFAULT, "198.51.100.7"] {
        assert!(!row.to_string().contains(hidden), "{row}");
    }
    let row = place.rollover(&both, &shown, step);
    let origins = list(&row, "missing").into_iter();
    let origins: Vec<_> = origins.map(|one| one["origin"].clone()).collect();
    assert_eq!(
        origins,
        [Value::Null, json!("notify"), Value::Null, Value::Null]
    );
    assert_eq!(row.get("hidden"), None);
    assert_eq!(facts(&row), [fact("server_is_current", DEFAULT), parent]);
}

/// The statement about the parent names the goal, the key that stays with its record, and the other key. The part
/// about the name servers is there only where the list of the zone lacks them because of the parent.
/// Breaks: the two keys change places in a cancel. A list of the parent that is not known brings that part.
#[tokio::test]
async fn the_words_of_the_parent_fact_name_both_keys() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let marks = [(false, false), (true, false), (false, true), (true, true)];
    for goal in [GoalChoice::Finish, GoalChoice::Cancel] {
        let shown = rolls(KeyRole::Ksk, Some(goal));
        let [old, new] = tags(&shown);
        let (word, stays, goes, record) = match goal {
            GoalChoice::Finish => ("finish", new, old, &shown.ds[1].0),
            GoalChoice::Cancel => ("cancel", old, new, &shown.ds[0].0),
        };
        for (lacks_parent_servers, lacks_servers_by_parent) in marks {
            let step = StepLook {
                missing: vec![of_parent(StepDoubt::ParentSilent, "192.0.2.8:53", false)],
                lacks_parent_servers,
                lacks_servers_by_parent,
                parent_can_be_stated: true,
                ..step()
            };
            let facts = list(&place.rollover(&caller, &shown, step), "facts");
            let [fact] = &facts[..] else {
                panic!("{facts:?}");
            };
            assert_eq!(fact["names_servers"], lacks_servers_by_parent);
            let words = fact["words"].as_str().unwrap();
            for part in [
                format!("You chose to {word}."),
                format!("the DS record `{record}` of the key {stays} that stays"),
                format!("none of the key {goes}."),
            ] {
                assert!(words.contains(&part), "{words}");
            }
            // A name server of the zone has to be right in each point that a wait compares.
            for part in ["Look at the NS records", "a signature by each of the keys"] {
                assert_eq!(words.contains(part), lacks_servers_by_parent, "{words}");
            }
            for part in [
                "is against it, your word does not count. If that server is silent later, your word counts again.",
                "choose the goal again before you change the parent again, or if such a record comes.",
            ] {
                assert!(words.contains(part), "{words}");
            }
            assert!(!words.contains("the same tag"), "{words}");
        }
    }
}

/// Only where both keys have one tag can a record that this server cannot compute be of each of them, and the
/// words say it.
/// Break: nobody hears it.
#[tokio::test]
async fn the_words_of_the_parent_fact_warn_of_one_tag() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let mut shown = rolls(KeyRole::Ksk, Some(GoalChoice::Finish));
    // The words take the tags from the records.
    shown.ds[1].0 = ds(shown.ds[0].0.key_tag(), 2);
    let step = StepLook {
        missing: vec![of_parent(
            StepDoubt::ParentUnreadDigest,
            "192.0.2.8:53",
            false,
        )],
        parent_can_be_stated: true,
        ..step()
    };
    let facts = list(&place.rollover(&caller, &shown, step), "facts");
    let words = facts[0]["words"].as_str().unwrap();
    assert!(words.contains("Both keys have the same tag."), "{words}");
}

/// A look of the same step that saw nothing to change at the parent is not of now once a route covers the parent. Then no wait counts, and no last step is promised.
/// Break: the edits alone say that the look saw the parent.
#[tokio::test]
async fn a_look_with_no_edit_ends_with_its_parent() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    let quiet = StepLook {
        edits: None,
        ..step()
    };
    let row = place.rollover(&caller, &shown, quiet.clone());
    assert_eq!(
        (&row["look"], &row["next"]),
        (&json!("now"), &json!("waits"))
    );
    place.server("[[forward]]\nsuffix = \"test\"\nto = [\"192.0.2.53\"]\n");
    let row = place.rollover(&caller, &shown, quiet);
    assert_eq!((&row["look"], row.get("next")), (&json!("none"), None));
    assert_eq!(row["waits"][0]["running"], false);
}

/// The statement about a server names each thing that a wait compares: the serial, the whole DNSKEY set, who signed
/// it, and who signed the rest. It says that the waits count by it. The keys that have to sign are other ones for
/// each role and stage.
/// Breaks: the signatures are left out. Each key signs each set. The new ZSK signs before it takes over.
#[tokio::test]
async fn the_words_about_a_server_name_what_the_waits_compare() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let said = |shown: &SigningShown| {
        let facts = list(&place.rollover(&caller, shown, step()), "facts");
        facts[0]["words"].as_str().unwrap().to_owned()
    };
    let csk = rolls(KeyRole::Csk, FINISH);
    let [old, new] = tags(&csk);
    let both = format!("{old} and {new}");
    let has = |shown: &SigningShown, all: &str, keys: &str, rest: &str| {
        let words = said(shown);
        for part in [
            String::from("Its SOA record has the serial 9 or a later one."),
            format!("Its DNSKEY records are those of the keys {all}, and no other one."),
            format!(
                "The DNSKEY records have a signature by each of the keys {keys}, and by no other key."
            ),
            format!(
                "NSEC3PARAM record of static.test. have a signature by each of the keys {rest}, and by no other"
            ),
            String::from(
                "While the server says nothing, the waits of this step count because of your word.",
            ),
        ] {
            assert!(words.contains(&part), "{part}: {words}");
        }
    };
    has(&csk, &both, &both, &both);
    for (role, states) in [
        (KeyRole::Ksk, [RolloverState::Active, RolloverState::Active]),
        (KeyRole::Zsk, [RolloverState::Active, RolloverState::Active]),
        (
            KeyRole::Zsk,
            [RolloverState::Outgoing, RolloverState::Active],
        ),
    ] {
        // One key of the other role stays beside the two that change.
        let mut shown = rolls(role, FINISH);
        let [old, new] = tags(&shown);
        let both = format!("{old} and {new}");
        let other = match role {
            KeyRole::Zsk => KeyRole::Ksk,
            _ => KeyRole::Zsk,
        };
        shown.keys.push(key(other, states[1], 3));
        let third = shown.keys[2].dnskey.key_tag();
        let all = format!("{old}, {new} and {third}");
        let third = third.to_string();
        if states[0] == RolloverState::Outgoing {
            shown.keys[0].state = RolloverState::Outgoing;
            shown.keys[1].state = RolloverState::Active;
            has(&shown, &all, &third, &new.to_string());
        } else if role == KeyRole::Zsk {
            has(&shown, &all, &third, &old.to_string());
        } else {
            has(&shown, &all, &both, &third);
        }
    }
}

/// A statement about a server is offered only where that one is silent. The one about the parent needs the mark of
/// the task, which judged each server. Before the new key set is in each cache, and before the old key is ready in a
/// cancel, the parent must not have the record yet, also where the servers that it names are the one thing that
/// lacks. With no goal there is nothing to state about the parent, and a ZSK has none.
/// Breaks: each point is left out once.
#[tokio::test]
async fn a_fact_is_offered_where_it_can_end_a_wait() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let zone = |doubt| of_zone(doubt, SILENT, ServerOrigin::Delegation);
    let silent = || vec![of_parent(StepDoubt::ParentSilent, "192.0.2.8:53", false)];
    let wait = |kind, is_over| {
        vec![StepWait {
            kind,
            proved: HOUR,
            needed: HOUR,
            is_running: true,
            is_over,
        }]
    };
    let offers = |(role, goal), missing, waits, (can, lacks): (bool, bool)| {
        let step = StepLook {
            missing,
            waits,
            parent_can_be_stated: can,
            lacks_servers_by_parent: lacks,
            ..step()
        };
        let facts = facts(&place.rollover(&caller, &rolls(role, goal), step));
        let of = |fact| facts.iter().any(|(word, _)| word == fact);
        (of("server_is_current"), of("parent_names_staying_key"))
    };
    let csk = (KeyRole::Csk, FINISH);
    for lacks in [false, true] {
        for can in [false, true] {
            assert_eq!(offers(csk, silent(), vec![], (can, lacks)), (false, can));
            // The list that the account reads can be cut.
            assert_eq!(offers(csk, vec![], vec![], (can, lacks)), (false, can));
        }
        for kind in [StepWaitKind::Dnskey, StepWaitKind::OldKey] {
            for is_over in [false, true] {
                let offered = offers(csk, silent(), wait(kind, is_over), (true, lacks));
                assert_eq!(offered, (false, is_over), "{kind:?}, {lacks}");
            }
        }
        for kind in [StepWaitKind::Ds, StepWaitKind::Signature] {
            let offered = offers(csk, silent(), wait(kind, false), (true, lacks));
            assert_eq!(offered, (false, true), "{kind:?}, {lacks}");
        }
    }
    let no_goal = (KeyRole::Csk, None);
    assert_eq!(
        offers(no_goal, silent(), vec![], (true, false)),
        (false, false)
    );
    let zsk = (KeyRole::Zsk, FINISH);
    assert_eq!(offers(zsk, silent(), vec![], (true, true)), (false, false));
    let of_zsk = vec![zone(StepDoubt::Silent)];
    assert_eq!(offers(zsk, of_zsk, vec![], (false, false)), (true, false));

    for doubt in [
        StepDoubt::Unjudged,
        StepDoubt::Changing,
        StepDoubt::Behind,
        StepDoubt::OtherSigner,
        StepDoubt::OtherKeys,
    ] {
        let offered = offers(csk, vec![zone(doubt)], vec![], (false, false));
        assert_eq!(offered, (false, false), "{doubt:?}");
    }
    let other = vec![of_zone(
        StepDoubt::Silent,
        "192.0.2.2:53",
        ServerOrigin::NsSet,
    )];
    assert_eq!(offers(csk, other, vec![], (false, false)), (false, false));
}

/// The edits have the order of the report, also where the tags sort another way, and each group stays one edit. The
/// record that has to be there first stands at each edit that takes one away. A type that a person has to look at
/// has a field of its own, also with no edit.
/// Breaks: a sort by the tag. An edit for each record. The edit that adds has a record to wait for.
#[tokio::test]
async fn the_edits_come_as_the_report_has_them() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    let edits = |parent_seen, edits, look_at_types| {
        let edits = ParentEdits {
            parent_seen,
            parent_judged: true,
            edits,
            only_after: Some(ds(6, 2)),
            look_at_types,
        };
        let step = StepLook {
            edits: Some(edits),
            ..step()
        };
        place.rollover(&caller, &shown, step)["parent_edits"].take()
    };
    let withdraw = |records: Vec<String>| json!({"action": "withdraw", "records": records, "only_after": data(6, 2)});
    let groups = [vec![ds(9, 2)], vec![ds(8, 5), ds(3, 5)], vec![ds(1, 2)]];
    let whole = [ParentEdit::Add(ds(6, 2))]
        .into_iter()
        .chain(groups.map(ParentEdit::Withdraw));
    let steps = json!([
        {"action": "add", "records": [data(6, 2)]},
        withdraw(vec![data(9, 2)]),
        withdraw(vec![data(8, 5), data(3, 5)]),
        withdraw(vec![data(1, 2)]),
    ]);
    assert_eq!(
        edits(true, whole.collect(), false),
        json!({"parent_seen": true, "steps": steps, "look_at_set": false})
    );
    assert_eq!(
        edits(false, Vec::new(), true),
        json!({"parent_seen": false, "steps": [], "look_at_set": false, "look_at_types": data(6, 2)})
    );
}

/// Where the look did not judge the records of each server of the parent and something goes, a person has to look at
/// the whole set first. A record of neither key that nobody saw can be the one that a resolver takes after that.
/// Breaks: the mark of the look is not asked. It is there with nothing to take away.
#[tokio::test]
async fn a_person_looks_at_the_whole_set_where_a_record_can_be_missed() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    let withdraw = || ParentEdit::Withdraw(vec![ds(5, 2)]);
    let (add, both) = (
        vec![ParentEdit::Add(ds(6, 2))],
        vec![ParentEdit::Add(ds(6, 2)), withdraw()],
    );
    for (parent_judged, edits, looks_at_set) in [
        (false, both.clone(), true),
        (false, vec![withdraw()], true),
        (false, add, false),
        (true, both, false),
    ] {
        let case = format!("{parent_judged}, {edits:?}");
        let step = StepLook {
            edits: Some(ParentEdits {
                parent_seen: true,
                parent_judged,
                edits,
                only_after: Some(ds(6, 2)),
                look_at_types: false,
            }),
            ..step()
        };
        let row = place.rollover(&caller, &shown, step);
        assert_eq!(row["parent_edits"]["look_at_set"], looks_at_set, "{case}");
    }
}

/// An address of the zone that is a root hint of the settings too is hidden in each list of the answer from an
/// account that cannot view these settings, whatever its origin says. The account hears how many are hidden. One
/// that can view them reads it.
/// Breaks: `unconfirmed`, `missing` or `facts` asks for the origin alone.
#[tokio::test]
async fn an_address_of_the_root_hints_is_hidden_in_each_list() {
    let place = place();
    let on_zone = place.caller(&on("static.test", Level::View)).await;
    let all = place.caller(&zone_and_resolver()).await;
    let mut shown = rolls(KeyRole::Csk, FINISH);
    shown.ds[0].1 = DsState::Wait(DsWait::Servers(None));
    for origin in [
        ServerOrigin::Delegation,
        ServerOrigin::NsSet,
        ServerOrigin::History,
    ] {
        let root = ZoneServer {
            from_settings: true,
            ..at(SILENT, origin)
        };
        let seen = StepLook {
            missing: vec![StepMissing {
                doubt: StepDoubt::Silent,
                server: Some(StepServer::OfZone(root)),
            }],
            can_be_stated: vec![root],
            ..step()
        };
        let mut looks = place.looks(seen);
        let look = looks.zones.get_mut("static-zone").unwrap();
        look.unconfirmed = vec![UnconfirmedServer {
            of: root,
            doubt: tadoru_core::ServerDoubt::Silent,
        }];
        let hidden = place.says(&on_zone, &shown, looks.clone());
        assert!(!hidden.to_string().contains(SILENT), "{origin:?}: {hidden}");
        assert_eq!(hidden["ds"][0]["wait"]["last_look"]["withheld"], 1);
        assert_eq!(hidden["rollover"]["hidden"], 1, "{origin:?}");
        assert_eq!(list(&hidden["rollover"], "facts"), Vec::<Value>::new());
        let open = place.says(&all, &shown, looks);
        let unconfirmed = &open["ds"][0]["wait"]["last_look"]["unconfirmed"];
        assert_eq!(unconfirmed[0]["server"], SILENT, "{origin:?}");
        assert_eq!(open["rollover"]["missing"][0]["server"], SILENT);
        assert_eq!(open["rollover"]["facts"][0]["server"], SILENT);
    }
}

/// The root hints in force hide an address also where the look had no parent that names them. An address that only
/// the last days name can be of a hint that left the settings, so it is a count for the same account.
/// Breaks: the look alone says what is a hint. An old address is public. The server of a parent is not compared.
/// A hint that is written as an IPv4 address inside an IPv6 one hides nothing.
#[tokio::test]
async fn an_address_of_a_hint_of_now_or_of_before_is_hidden() {
    let place = place();
    // The settings keep the form in which a person wrote the hint.
    place.server("root_hints = [\"::ffff:192.0.2.77\"]\n");
    let on_zone = place.caller(&on("static.test", Level::Modify)).await;
    let all = place.caller(&zone_and_resolver()).await;
    let shown = rolls(KeyRole::Csk, FINISH);
    let hint = "192.0.2.77:53";
    let of = |server, origin| {
        (
            of_zone(StepDoubt::Silent, server, origin),
            vec![at(server, origin)],
        )
    };
    for (case, (missing, can_be_stated)) in [
        (
            "a hint that the parent names",
            of(hint, ServerOrigin::Delegation),
        ),
        ("a hint in the NS set", of(hint, ServerOrigin::NsSet)),
        ("an old address", of("192.0.2.78:53", ServerOrigin::History)),
        (
            "a server of the parent",
            (of_parent(StepDoubt::ParentSilent, hint, false), vec![]),
        ),
    ] {
        let has_fact = !can_be_stated.is_empty();
        let seen = StepLook {
            missing: vec![missing],
            can_be_stated,
            ..step()
        };
        let hidden = place.rollover(&on_zone, &shown, seen.clone());
        assert!(
            !hidden.to_string().contains("192.0.2.7"),
            "{case}: {hidden}"
        );
        assert_eq!((&hidden["hidden"], facts(&hidden).len()), (&json!(1), 0));
        let open = place.rollover(&all, &shown, seen);
        assert_eq!(open["missing"].as_array().unwrap().len(), 1, "{case}");
        assert_eq!(facts(&open).len(), usize::from(has_fact), "{case}");
    }
}

/// A freeze after the look stops each wait but the one of the old key, and no step is promised before the thaw. A
/// person can change the parent all the same.
/// Breaks: the look alone says that a wait counts. The wait of the old key stops too. The last step is promised.
#[tokio::test]
async fn a_freeze_of_now_stops_the_waits() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let ask = |waits: &[(StepWaitKind, bool)], has_edits: bool, is_frozen: bool| {
        let waits = waits.iter().map(|&(kind, is_over)| StepWait {
            kind,
            proved: HOUR,
            needed: HOUR,
            is_running: !is_over,
            is_over,
        });
        let step = StepLook {
            waits: waits.collect(),
            edits: step().edits.filter(|_| has_edits),
            ..step()
        };
        let mut shown = rolls(KeyRole::Csk, FINISH);
        shown.rollover.as_mut().unwrap().is_frozen = is_frozen;
        let row = place.rollover(&caller, &shown, step);
        let waits = list(&row, "waits").into_iter();
        let running: Vec<_> = waits.map(|wait| wait["running"] == true).collect();
        (row["next"].as_str().map(String::from), running)
    };
    let next = |word: &str| Some(String::from(word));
    let (ds, dnskey, old_key) = (StepWaitKind::Ds, StepWaitKind::Dnskey, StepWaitKind::OldKey);
    for (waits, has_edits, before, frozen, runs) in [
        (
            &[(dnskey, false)][..],
            false,
            next("waits"),
            None,
            &[false][..],
        ),
        (
            &[(ds, false)],
            true,
            next("parent"),
            next("parent"),
            &[false],
        ),
        (&[(ds, true)], true, next("last_step"), None, &[false]),
        (
            &[(ds, false), (old_key, false)],
            false,
            next("waits"),
            next("waits"),
            &[false, true],
        ),
    ] {
        assert_eq!(ask(waits, has_edits, false).0, before, "{waits:?}");
        assert_eq!(
            ask(waits, has_edits, true),
            (frozen, runs.to_vec()),
            "{waits:?}"
        );
    }
}

/// Each reason of the report has its side and its word, and a failed step says so.
/// Breaks: two reasons of one side share a word. `failing` stays false.
#[tokio::test]
async fn each_reason_has_its_word() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let all = [
        (StepDoubt::Servers, "zone server_list"),
        (StepDoubt::NotEnded, "zone not_ended"),
        (StepDoubt::Silent, "zone silent"),
        (StepDoubt::Unjudged, "zone unjudged"),
        (StepDoubt::Changing, "zone changing"),
        (StepDoubt::Behind, "zone behind"),
        (StepDoubt::OtherSigner, "zone other_signer"),
        (StepDoubt::OtherKeys, "zone other_keys"),
        (StepDoubt::ParentServers, "parent server_list"),
        (StepDoubt::ParentNotEnded, "parent not_ended"),
        (StepDoubt::ParentSilent, "parent silent"),
        (StepDoubt::ParentUnjudged, "parent unjudged"),
        (StepDoubt::ParentNamesNeither, "parent names_neither"),
        (StepDoubt::ParentUnreadDigest, "parent unread_digest"),
        (StepDoubt::ParentTooMany, "parent too_many"),
        (StepDoubt::ParentNamesLeaving, "parent names_leaving"),
    ];
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len());
    let step = StepLook {
        missing: all.map(|(doubt, _)| of_none(doubt)).to_vec(),
        failing: true,
        ..step()
    };
    let row = place.rollover(&caller, &rolls(KeyRole::Zsk, FINISH), step);
    let words = list(&row, "missing").into_iter().map(|one| {
        let [of, reason] = ["of", "reason"].map(|field| one[field].as_str().unwrap().to_owned());
        format!("{of} {reason}")
    });
    assert_eq!(words.collect::<Vec<_>>(), all.map(|(_, word)| word));
    assert_eq!(
        (&row["failing"], &row["stage"]),
        (&json!(true), &json!("published"))
    );
}

/// What comes now. The version and the choice of a person are there with no look. The rest needs a look of now, and
/// the wait of the old key holds up the person and not the step.
/// Breaks: a step with no version waits. The wait of the old key holds up the last step.
#[tokio::test]
async fn the_answer_says_what_comes_now() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let next = |shown: &SigningShown, step| place.rollover(&caller, shown, step)["next"].take();
    let with = |waits: &[(StepWaitKind, bool)], has_edits: bool| {
        let waits = waits.iter().map(|&(kind, is_over)| StepWait {
            kind,
            proved: HOUR,
            needed: HOUR,
            is_running: true,
            is_over,
        });
        StepLook {
            waits: waits.collect(),
            edits: step().edits.filter(|_| has_edits),
            ..step()
        }
    };
    let shown = rolls(KeyRole::Csk, FINISH);
    let (dnskey, signature) = (StepWaitKind::Dnskey, StepWaitKind::Signature);
    for (waits, has_edits, word) in [
        (&[(dnskey, false), (signature, true)][..], false, "waits"),
        (&[(StepWaitKind::Ds, false)], true, "parent"),
        (&[(StepWaitKind::Ds, true)], true, "last_step"),
        (&[(StepWaitKind::Ds, true)], false, "last_step"),
        (
            &[(StepWaitKind::Ds, true), (StepWaitKind::OldKey, false)],
            false,
            "last_step",
        ),
        (&[], false, "last_step"),
    ] {
        assert_eq!(next(&shown, with(waits, has_edits)), word, "{waits:?}");
    }
    let other = || StepLook {
        seen: String::from("the step before"),
        ..step()
    };
    assert_eq!(next(&shown, other()), Value::Null);
    let no_goal = rolls(KeyRole::Csk, None);
    let mut no_version = rolls(KeyRole::Csk, None);
    no_version.rollover.as_mut().unwrap().has_version = false;
    for (shown, word) in [(no_goal, "goal"), (no_version, "version")] {
        assert_eq!(next(&shown, other()), word);
        assert_eq!(next(&shown, with(&[], false)), word);
    }
}

/// A fact that a person stated for this step has its time. A statement about the DS records alone does not count for
/// the text that also speaks of the name servers, and the other way round it does. One about another server is of no
/// use here.
/// Breaks: each statement about the parent counts. The server is not compared.
#[tokio::test]
async fn a_stated_fact_has_its_time() {
    let place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let at = UnixSeconds::new(NOW - 5);
    let times = |stated: SaidFact, lacks_servers_by_parent| {
        let mut shown = rolls(KeyRole::Csk, FINISH);
        shown.rollover.as_mut().unwrap().stated = vec![(stated, at)];
        let mut step = step();
        step.lacks_servers_by_parent = lacks_servers_by_parent;
        step.parent_can_be_stated = true;
        (step.missing).push(of_parent(StepDoubt::ParentSilent, "192.0.2.8:53", false));
        let facts = list(&place.rollover(&caller, &shown, step), "facts");
        assert_eq!(facts.len(), 2);
        let has = |fact: &Value| fact.get("stated_at").map(|time| time == at.value());
        [has(&facts[0]), has(&facts[1])]
    };
    let server = |server: &str| SaidFact::Server(server.parse().unwrap());
    assert_eq!(times(server(SILENT), false), [Some(true), None]);
    assert_eq!(times(server("192.0.2.9:53"), false), [None, None]);
    for (said, asked, counts) in [
        (false, false, true),
        (true, false, true),
        (true, true, true),
        (false, true, false),
    ] {
        let said = SaidFact::Parent {
            names_servers: said,
        };
        assert_eq!(times(said, asked), [None, counts.then_some(true)]);
    }
}
