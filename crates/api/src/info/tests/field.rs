//! The field `update` of `GET /api/info`: each state for each role, the examples of the document,
//! and the reads that meet a commit between the load of the snapshot and the read of the slot.

use std::cell::Cell;
use std::rc::Rc;

use serde_json::{Value, json};
use tadoru_core::{Newest, Prereleases, Release, ReleaseFlags, Role, Version};
use utoipa::OpenApi as _;

use super::*;

/// The end of the good check of each state, and of the failure after it, in seconds since 1970.
const GOOD: UnixSeconds = UnixSeconds::new(1_789_137_716);
const LATER: UnixSeconds = UnixSeconds::new(1_789_224_116);

/// The states of the table, by the names of the examples of the document.
const STATES: [&str; 6] = [
    "waiting",
    "ok_none",
    "ok_newer",
    "failed_first",
    "failed_none",
    "failed_newer",
];

/// The release of `tag`, newest of its own set, with its link, for a running `0.1.0`.
fn latest(tag: &str) -> Latest {
    let releases = [Release::new(tag, ReleaseFlags::default()).unwrap()];
    let running = Version::parse("0.1.0").unwrap();
    let newest = Newest::of(&releases, &running, Prereleases::Count).unwrap();
    let url = format!(
        "https://github.com/bitcldr/tadoru/releases/tag/v{}",
        newest.version()
    );
    Latest::new(&newest, url)
}

/// A slot with the check on, in the state `name`, as the task of the binary leaves it.
fn slot_in(name: &str) -> Arc<UpdateSlot> {
    let slot = Arc::new(UpdateSlot::new());
    let prereleases = match name {
        "failed_newer" => Prereleases::Count,
        _ => Prereleases::Skip,
    };
    let epoch = slot.start(prereleases);
    let good =
        |skip: Option<Latest>, count: Option<Latest>| Outcome::Good(Found::new(GOOD, skip, count));
    let outcomes = match name {
        "waiting" => vec![],
        "ok_none" => vec![good(None, None)],
        "ok_newer" => vec![good(Some(latest("v1.2.0")), Some(latest("v1.2.0")))],
        "failed_first" => vec![Outcome::Failed {
            at: GOOD,
            reason: UpdateReason::Connect,
        }],
        "failed_none" => vec![
            good(None, None),
            Outcome::Failed {
                at: LATER,
                reason: UpdateReason::Limit,
            },
        ],
        "failed_newer" => vec![
            good(Some(latest("v1.2.0")), Some(latest("v1.3.0-rc.1"))),
            Outcome::Failed {
                at: LATER,
                reason: UpdateReason::Timeout,
            },
        ],
        other => panic!("no state {other}"),
    };
    for outcome in outcomes {
        slot.publish(epoch, outcome).unwrap();
    }
    slot
}

/// The field of the state `name`, written by hand, apart from the code under test.
fn expected(name: &str) -> Value {
    match name {
        "waiting" => json!({"state": "waiting"}),
        "ok_none" => json!({"state": "ok", "checked_at": GOOD, "newer": false}),
        "ok_newer" => json!({
            "state": "ok",
            "checked_at": GOOD,
            "latest": "1.2.0",
            "url": "https://github.com/bitcldr/tadoru/releases/tag/v1.2.0",
            "prerelease": false,
            "newer": true,
        }),
        "failed_first" => json!({"state": "failed", "checked_at": GOOD, "reason": "connect"}),
        "failed_none" => json!({
            "state": "failed",
            "checked_at": LATER,
            "good_at": GOOD,
            "newer": false,
            "reason": "limit",
        }),
        "failed_newer" => json!({
            "state": "failed",
            "checked_at": LATER,
            "good_at": GOOD,
            "latest": "1.3.0-rc.1",
            "url": "https://github.com/bitcldr/tadoru/releases/tag/v1.3.0-rc.1",
            "prerelease": true,
            "newer": true,
            "reason": "timeout",
        }),
        other => panic!("no state {other}"),
    }
}

/// A process whose update check writes `slot`.
fn checked(slot: Option<Arc<UpdateSlot>>) -> Arc<Process> {
    Arc::new(Process {
        update: slot,
        ..an_hour_ago()
    })
}

/// Publish a revision of `live` whose `node.toml` sets `update_check` to `on`.
fn publish(live: &settings::Live, on: bool) {
    let mut snapshot = (*live.snapshot()).clone();
    let raw = settings::raw::Node {
        update_check: Some(on),
        ..settings::raw::Node::default()
    };
    snapshot.node = settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    snapshot.revision = tadoru_core::Revision::new(snapshot.revision.value() + 1);
    live.publish(snapshot);
}

/// Each state of the table, for a viewer, an operator and an admin: the exact object, so a field
/// too many fails as a field missing does. With the check off in the running `node.toml`, the field
/// is absent, even where the slot still holds a report, and a process with no slot has none.
/// Break: drop a `skip_serializing_if` of `Update`, or read the slot without `update_check`.
#[tokio::test]
async fn each_state_reads_the_same_for_every_role() {
    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let (_dir, mut state, _manager, token) = crate::testing::served_as(role);
        let bearer = || Some(format!("Bearer {token}"));
        publish(&state.live, true);
        for name in STATES {
            state.info = Some(checked(Some(slot_in(name))));
            let (status, body) = ask(state.clone(), crate::Door::Api, bearer()).await;
            assert_eq!(status, StatusCode::OK, "{role:?} {name} {body}");
            assert_eq!(body["update"], expected(name), "{role:?} {name} {body}");
            assert_eq!(body["version"], "0.1.0", "{role:?} {name} {body}");
        }

        state.info = Some(checked(None));
        let (status, body) = ask(state.clone(), crate::Door::Api, bearer()).await;
        assert_eq!(status, StatusCode::OK, "{role:?} {body}");
        assert!(body.get("update").is_none(), "{role:?} {body}");

        publish(&state.live, false);
        state.info = Some(checked(Some(slot_in("ok_newer"))));
        let (status, body) = ask(state.clone(), crate::Door::Api, bearer()).await;
        assert_eq!(status, StatusCode::OK, "{role:?} {body}");
        assert!(body.get("update").is_none(), "{role:?} {body}");
    }
}

/// No credential is a 401 with the check on and a report in the slot, and the answer carries no
/// part of the report. Break: a route that answers `update` before the check of the reader.
#[tokio::test]
async fn no_credential_reads_no_report() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    publish(&state.live, true);
    state.info = Some(checked(Some(slot_in("ok_newer"))));
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let (status, body) = ask(state.clone(), door, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {body}");
        assert!(!body.to_string().contains("1.2.0"), "{door:?} {body}");
    }
}

/// The seven examples of the answer of `GET /api/info`: one with the check off and no field, and
/// one for each state, whose `update` is the object written by hand and what the slot gives. So
/// an example cannot drift from the code. Break: edit the `update` of one example.
#[test]
fn the_examples_are_the_states() {
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let answer = &document["paths"]["/api/info"]["get"]["responses"]["200"];
    let examples = &answer["content"]["application/json"]["examples"];
    let names: Vec<&str> = examples
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut wanted = vec!["off"];
    wanted.extend(STATES);
    let mut sorted = wanted.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "{examples}");
    assert!(
        examples["off"]["value"].get("update").is_none(),
        "{examples}"
    );
    for name in STATES {
        assert_eq!(examples[name]["value"]["update"], expected(name), "{name}");
        let shown = serde_json::to_value(slot_in(name).update(true)).unwrap();
        assert_eq!(shown, expected(name), "{name}");
    }
    let schemas = &document["components"]["schemas"];
    // The server never sends null, so the field is a plain boolean and is not required.
    let field = &schemas["Update"]["properties"]["prerelease"];
    assert_eq!(field["type"], "boolean", "{field}");
    assert!(field.get("nullable").is_none_or(|n| n == false), "{field}");
    assert!(
        !schemas["Update"]["required"]
            .as_array()
            .is_some_and(|r| r.iter().any(|name| name == "prerelease")),
        "{schemas}"
    );
    assert_eq!(
        schemas["UpdateState"]["enum"],
        json!(["waiting", "ok", "failed"]),
        "{schemas}"
    );
    assert_eq!(
        schemas["UpdateReason"]["enum"],
        json!([
            "connect",
            "proxy",
            "tls",
            "timeout",
            "unavailable",
            "limit",
            "status",
            "body",
            "version"
        ]),
        "{schemas}"
    );
}

/// A read with a commit at `point`, which runs once: the field of that read, and of the read after.
async fn read_across(
    from: bool,
    point: Point,
    commit: impl Fn(&settings::Live, &UpdateSlot) + 'static,
) -> (Value, Value) {
    let (_dir, mut state, _manager, token) = crate::testing::served_as(Role::Viewer);
    let slot = match from {
        true => slot_in("ok_newer"),
        false => Arc::new(UpdateSlot::new()),
    };
    publish(&state.live, from);
    state.info = Some(checked(Some(Arc::clone(&slot))));
    let ran = Rc::new(Cell::new(false));
    let live = Arc::clone(&state.live);
    {
        let ran = Rc::clone(&ran);
        hook(move |at| {
            if at == point && !ran.replace(true) {
                commit(&live, &slot);
            }
        });
    }
    let bearer = Some(format!("Bearer {token}"));
    let (status, during) = ask(state.clone(), crate::Door::Api, bearer.clone()).await;
    unhook();
    assert!(ran.get(), "the hook did not run");
    assert_eq!(status, StatusCode::OK, "{during}");
    let (_, after) = ask(state, crate::Door::Api, bearer).await;
    (
        during.get("update").cloned().unwrap_or(Value::Null),
        after.get("update").cloned().unwrap_or(Value::Null),
    )
}

/// The commit that turns the check off clears the slot, then moves the pointer, as
/// `Reload::commit` runs under the publishing lock.
fn turn_off(live: &settings::Live, slot: &UpdateSlot) {
    slot.stop();
    publish(live, false);
}

/// The commit that turns the check on starts the slot, then moves the pointer.
fn turn_on(live: &settings::Live, slot: &UpdateSlot) {
    let _epoch = slot.start(Prereleases::Skip);
    publish(live, true);
}

/// From on to off, with the commit between the load of the snapshot and the read of the slot: the
/// read loaded the snapshot with the check on and finds the slot cleared, so it shows `waiting`,
/// and never the report of a check that is off. The next read has no field. Break: read the slot
/// before the snapshot in the handler, and the read shows no field where it must show `waiting`.
#[tokio::test]
async fn a_read_across_a_commit_that_turns_the_check_off() {
    let (during, after) = read_across(true, Point::AfterSnapshot, turn_off).await;
    assert_eq!(during, json!({"state": "waiting"}));
    assert_eq!(after, Value::Null);
}

/// From off to on, with the commit between the two reads: the read loaded the snapshot with the
/// check off, so it shows no field, and the next read shows `waiting`.
#[tokio::test]
async fn a_read_across_a_commit_that_turns_the_check_on() {
    let (during, after) = read_across(false, Point::AfterSnapshot, turn_on).await;
    assert_eq!(during, Value::Null);
    assert_eq!(after, json!({"state": "waiting"}));
}

/// A commit before the load of the snapshot is all seen: no field from on to off, and `waiting`
/// from off to on.
#[tokio::test]
async fn a_commit_before_the_read_is_seen_whole() {
    let (during, after) = read_across(true, Point::BeforeSnapshot, turn_off).await;
    assert_eq!((during, after), (Value::Null, Value::Null));
    let (during, after) = read_across(false, Point::BeforeSnapshot, turn_on).await;
    assert_eq!(during, json!({"state": "waiting"}));
    assert_eq!(after, json!({"state": "waiting"}));
}
