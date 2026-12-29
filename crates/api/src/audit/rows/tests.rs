//! Who sees what of each row.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use state::{
    AccountAction, AccountChange, Act, ActAction, ActOutcome, AuditState, CommandRow, Given,
    OverrideListed, SessionAct,
};
use tadoru_core::rights::{Level, Rights, Section};
use tadoru_core::{Acting, CommandId, Role, UnixSeconds, WayIn};

use super::{AuditOutcome, AuditRow, Viewer};
use crate::auth::{Caller, How};

const NOW: UnixSeconds = UnixSeconds::new(1_000);

fn viewer(rights: Rights, how: How) -> Viewer {
    Viewer::of(Caller {
        id: "v-1".into(),
        name: "vera".into(),
        role: Role::Limited,
        rights,
        read: std::time::Instant::now(),
        how,
        acting: Acting::server(),
        proved: None,
    })
}

fn role(role: Role) -> Viewer {
    viewer(Rights::of_role(role), How::Session)
}

fn limited(sections: &[(Section, Level)]) -> Viewer {
    let mut rights = Rights::of_role(Role::Limited);
    for (section, level) in sections {
        rights.add(&Rights::on_section(*section, *level).unwrap());
    }
    viewer(rights, How::Session)
}

fn act(action: &str) -> Act {
    Act {
        seq: 7,
        at: NOW,
        action: action.into(),
        object: Some("the object".into()),
        detail: Some("the detail".into()),
        outcome: ActOutcome::Done { at: NOW },
        actor: "a-1".into(),
        actor_name: "alice".into(),
        how: Some(WayIn::Session),
        credential: Some("s-1".into()),
        client: Some("192.0.2.7".parse().unwrap()),
    }
}

fn command(origin: &str, actor: Option<&str>, revision: Option<u64>) -> CommandRow {
    CommandRow {
        place: 3,
        id: CommandId::new("api:1").unwrap(),
        revision,
        origin: origin.into(),
        actor: actor.map(Into::into),
        summary: "set the secret zone".into(),
        state: "activated".into(),
        problem: Some("the secret zone".into()),
        at: NOW,
        keys: false,
        given: Given {
            id: Some("a-1".into()),
            name: Some("alice".into()),
            how: Some(WayIn::Token),
            credential: Some("t-1".into()),
            client: Some("192.0.2.7".parse().unwrap()),
        },
    }
}

fn of_command(viewer: &Viewer, row: CommandRow, machines: bool) -> Option<AuditRow> {
    let (_dir, _state, manager, ..) = crate::testing::served_with_writer(Role::Admin);
    let mut parts = config::command::parts::Parts::of(&manager);
    viewer
        .command(row, machines, || None, Vec::new, &mut parts)
        .map(|(row, _)| row)
}

fn facts(row: &AuditRow) -> [Option<&str>; 3] {
    [&row.actor, &row.credential, &row.client].map(Option::as_deref)
}

/// An admin and the kernel's word on the socket read all of an act. An operator reads it with no
/// identifier and no address. Break: leave a field in, or judge the socket by its rights.
#[test]
fn an_address_is_for_an_admin() {
    let all = [Some("a-1"), Some("s-1"), Some("192.0.2.7")];
    let socket = viewer(Rights::of_role(Role::Operator), How::Local);
    for reader in [role(Role::Admin), socket] {
        let row = reader.act(act("cache-flush")).unwrap();
        assert_eq!(facts(&row), all);
    }
    let row = role(Role::Operator).act(act("cache-flush")).unwrap();
    assert_eq!(facts(&row), [None; 3]);
    assert_eq!(row.actor_name.as_deref(), Some("alice"));
}

/// Each act needs the right that a read of the same thing needs. Break: any row of the map.
#[test]
fn an_act_needs_the_right_of_its_section() {
    use ActAction as A;
    let needs = |action: A| match action {
        A::BlockingOff | A::BlockingOn | A::ListRefresh | A::ListAccept => {
            Some((Section::Blocking, Level::View))
        }
        A::CacheFlush => Some((Section::Cache, Level::View)),
        A::LogRedact => Some((Section::Queries, Level::View)),
        A::ZoneRefresh | A::ClockResume => Some((Section::Zones, Level::View)),
        A::SecretSet | A::SecretClear | A::TsigAdd | A::TsigRemove | A::TransferIdentity => {
            Some((Section::Node, Level::Modify))
        }
        A::AuditPruned => None,
    };
    for action in A::ALL {
        let sees = |viewer: &Viewer| viewer.act(act(action.label())).is_some();
        assert!(sees(&role(Role::Admin)), "{action:?}");
        assert!(
            !sees(&limited(&[(Section::History, Level::View)])),
            "{action:?}"
        );
        match needs(action) {
            Some(right) => assert!(sees(&limited(&[right])), "{action:?}"),
            None => assert!(!sees(&role(Role::Operator)), "{action:?}"),
        }
    }
    let node = limited(&[(Section::Node, Level::View)]);
    assert!(node.act(act("tsig-add")).is_none());
    assert!(role(Role::Operator).act(act("of a later build")).is_none());
    assert!(role(Role::Admin).act(act("of a later build")).is_some());
}

/// The rows of the accounts and of the sessions are for an admin. Break: give them without the fields.
#[test]
fn accounts_and_sessions_are_for_an_admin() {
    let session = SessionAct {
        seq: 1,
        at: NOW,
        action: "login".into(),
        account: "a-1".into(),
        detail: None,
        actor: "a-1".into(),
        actor_name: "alice".into(),
        how: Some(WayIn::Session),
        credential: None,
        client: None,
    };
    let account = AccountChange {
        at: NOW,
        actor: "a-1".into(),
        actor_name: "alice".into(),
        action: Some(AccountAction::Role),
        account: "b-1".into(),
        name: "bob".into(),
        detail: Some("operator".into()),
        was: Some("viewer".into()),
        how: None,
        credential: None,
        client: None,
    };
    for reader in [role(Role::Operator), role(Role::Viewer)] {
        assert_eq!(reader.session(session.clone()), None);
        assert_eq!(reader.account(1, account.clone()), None);
    }
    let admin = role(Role::Admin);
    assert_eq!(
        admin.session(session).unwrap().object.as_deref(),
        Some("a-1")
    );
    let row = admin.account(1, account).unwrap();
    assert_eq!(
        (row.action.as_str(), row.was.as_deref()),
        ("role", Some("viewer"))
    );
}

/// A change of records needs the whole section of the zones, and a change by a machine shows only where
/// it is asked for, but for one that made a revision. Break: show a row with a right on one zone.
#[test]
fn a_change_of_records_needs_the_zones() {
    let api = || command("api", Some("alice"), None);
    let update = |revision| command("dynamic-update", Some("lab.test"), revision);
    let admin = role(Role::Admin);
    let row = of_command(&admin, api(), false).unwrap();
    assert_eq!(
        (row.action.as_str(), row.outcome),
        ("records", AuditOutcome::Done)
    );
    assert_eq!(row.actor_name.as_deref(), Some("alice"));
    assert_eq!(of_command(&admin, update(None), false), None);
    let shown = of_command(&admin, update(None), true).unwrap();
    assert_eq!(shown.object.as_deref(), Some("lab.test"));
    assert!(of_command(&admin, update(Some(4)), false).is_some());

    let history = (Section::History, Level::View);
    assert_eq!(of_command(&limited(&[history]), api(), false), None);
    let zones = limited(&[history, (Section::Zones, Level::View)]);
    let row = of_command(&zones, api(), false).unwrap();
    assert_eq!(row.problem.as_deref(), Some(super::REFUSED));
    assert_eq!(facts(&row), [None; 3]);
}

/// A change of the keys that the server made is a change of the keys of its zone. It shows where the
/// changes by a machine are asked for, and only to an account that can view the zones.
/// Breaks: take it for a change of a person. Show it to an account that views the history alone.
#[test]
fn a_change_of_keys_by_the_server_needs_the_zones() {
    let step = || CommandRow {
        keys: true,
        ..command("signing", Some("lab-test"), None)
    };
    let admin = role(Role::Admin);
    assert_eq!(of_command(&admin, step(), false), None);
    let row = of_command(&admin, step(), true).unwrap();
    assert_eq!(row.action, "keys");
    assert_eq!(row.object.as_deref(), Some("lab-test"));

    let history = (Section::History, Level::View);
    for machines in [false, true] {
        assert_eq!(of_command(&limited(&[history]), step(), machines), None);
    }
    let zones = limited(&[history, (Section::Zones, Level::View)]);
    assert!(of_command(&zones, step(), true).is_some());
    let mut one_zone = Rights::of_role(Role::Limited);
    one_zone.add(&Rights::on_section(history.0, history.1).unwrap());
    let lab = dns_proto::Name::from_text("lab.test").unwrap();
    one_zone.add(&Rights::on_zone(lab, Level::View));
    let one_zone = viewer(one_zone, How::Session);
    assert_eq!(of_command(&one_zone, step(), true), None);
}

/// A revision whose parts nobody can tell is a row with no word of it, for an account that cannot view
/// each part. Break: copy the name or the summary of the ledger into the row.
#[test]
fn a_hidden_revision_says_no_word_of_it() {
    let reader = limited(&[(Section::History, Level::View)]);
    for origin in [("api", Some("alice")), ("catalog", Some("secret.test"))] {
        let row = command(origin.0, origin.1, Some(4));
        let whole = of_command(&role(Role::Admin), row.clone(), false).unwrap();
        assert!(whole.detail.unwrap().contains("secret") && whole.actor.is_some());
        let row = of_command(&reader, row, false).unwrap();
        assert!(row.hidden);
        let text = serde_json::to_string(&row).unwrap();
        for word in [
            "secret",
            "alice",
            "a-1",
            "t-1",
            "192.0.2.7",
            "api:1",
            "token",
        ] {
            assert!(!text.contains(word), "{word}: {text}");
        }
        assert_eq!(row.revision, Some(4));
    }
}

/// A row of before the columns gives the name that it has. A row of an
/// origin that this build does not know is shown, with `machines` and without.
#[test]
fn a_row_of_another_build_reads() {
    let admin = role(Role::Admin);
    let mut old = command("api", Some("carol"), Some(2));
    old.given = Given::default();
    let row = of_command(&admin, old, false).unwrap();
    assert_eq!(row.actor_name.as_deref(), Some("carol"));
    assert_eq!((row.actor, row.how), (None, None));
    let aging = command("aging", Some("lab.test"), None);
    for machines in [false, true] {
        assert!(of_command(&admin, aging.clone(), machines).is_some());
    }
}

/// The object of a change of records is its zone, and of a change of two zones there is no single one.
/// Break: drop the zones.
#[test]
fn a_change_of_records_names_its_zone() {
    let (_dir, _state, manager, ..) = crate::testing::served_with_writer(Role::Admin);
    let mut parts = config::command::parts::Parts::of(&manager);
    for (zones, object) in [(vec!["a"], Some("a")), (vec!["a", "b"], None)] {
        let zones = || zones.into_iter().map(String::from).collect();
        let row = command("api", Some("alice"), None);
        let row = role(Role::Admin).command(row, false, || None, zones, &mut parts);
        assert_eq!(row.unwrap().0.object.as_deref(), object);
    }
}

/// The store gets the acts that the caller can see, and an admin gets each one. Break: name a fixed list.
#[test]
fn the_store_leaves_out_the_acts_that_are_hidden() {
    assert_eq!(role(Role::Admin).acts(), None);
    let seen = role(Role::Viewer).acts().unwrap();
    assert!(seen.contains(&ActAction::CacheFlush));
    for hidden in [ActAction::SecretSet, ActAction::AuditPruned] {
        assert!(!seen.contains(&hidden));
    }
}

/// The address of a server that a person stated something about can be one that a setting of the resolver names. So
/// each text of the row and of its entry has it for who can view the resolver alone, whatever the row says of its
/// end. Each other override keeps its texts.
/// Breaks: the detail is as it is. The problem is. The words of the entry are. Each override loses its words.
#[test]
fn the_address_in_a_statement_needs_the_right_on_the_resolver() {
    const AT: &str = "10.0.0.9:53";
    let zones = [(Section::Zones, Level::View)];
    let both = [zones[0], (Section::Resolver, Level::View)];
    for state in [AuditState::Applied, AuditState::Failed] {
        for (asked, of_server) in [
            ("state-server", true),
            ("state-parent", false),
            ("serve", false),
        ] {
            for (viewer, sees) in [
                (limited(&zones), !of_server),
                (limited(&both), true),
                (role(Role::Viewer), true),
                (role(Role::Admin), true),
            ] {
                let row = OverrideListed {
                    place: 1,
                    command: "k".into(),
                    apex: Some("example.test.".into()),
                    asked: asked.into(),
                    state: Some(state),
                    result: Some(format!("a person stated that the server {AT} serves it")),
                    at: NOW,
                    given: command("api", None, None).given,
                };
                let row = viewer.overridden(row).unwrap();
                let text = format!("{:?}{:?}", row.detail, row.problem);
                assert_eq!(text.contains(AT), sees, "{asked}: {text}");
                assert_ne!((&row.detail, &row.problem), (&None, &None));
                let said = viewer.said(asked, format!("the server {AT} serves it, at the step 1"));
                assert_eq!(said.contains(AT), sees, "{asked}: {said}");
            }
        }
    }
}
