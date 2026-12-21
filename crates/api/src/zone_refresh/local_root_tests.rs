//! The refresh of the local root: its refusals before any ask, `zone-pending` from the answer of
//! the task, and an ask with `full`.

use axum::http::StatusCode;
use serde_json::json;
use tadoru_core::Revision;
use tadoru_core::Role;

use crate::zone_local_root::tests::harness::{RECURSE, ROOT_META, rooted};

/// A local root that is off is `409 zone-off`, and one that is idle, while the resolver forwards
/// or does not check its answers by DNSSEC, is `409 zone-idle`, each before any ask reaches the
/// task. With no end of the task, `503 refresh-not-running`. Break: the check of idle taken
/// out, so the ask goes to the task.
#[tokio::test]
async fn an_off_or_idle_local_root_asks_nothing() {
    for (meta, server, kind) in [
        (
            "name = \".\"\nkind = \"local_root\"\nenabled = false\n",
            RECURSE,
            "/problems/zone-off",
        ),
        (
            ROOT_META,
            "resolution = \"forward\"\n",
            "/problems/zone-idle",
        ),
        (
            ROOT_META,
            "resolution = \"recurse\"\ndnssec_validation = false\n",
            "/problems/zone-idle",
        ),
    ] {
        let mut rooted = rooted(Role::Operator, meta, server);
        let (status, answer) = rooted.send("POST", "/api/zones/root/refresh", None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{server}: {answer}");
        assert_eq!(answer["type"], kind, "{answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("local root root"),
            "{answer}"
        );
        assert_eq!(rooted.queued(), 0, "{server}");
    }
    let mut rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    rooted.state.secondary_refresh = None;
    let (status, answer) = rooted.send("POST", "/api/zones/root/refresh", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(answer["type"], "/problems/refresh-not-running", "{answer}");
    assert!(
        answer["detail"]
            .as_str()
            .unwrap()
            .contains("the local root"),
        "{answer}"
    );
}

/// The task does not follow the local root yet: the route asks once, and the answer of the task
/// gives `409 zone-pending` in the words of a local root. Break: the words of a secondary.
#[tokio::test]
async fn a_local_root_that_the_task_does_not_follow_is_pending() {
    let mut rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let asked = rooted.answer_asks(zone::RefreshAsked::NotFollowed);
    let (status, answer) = rooted.send("POST", "/api/zones/root/refresh", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-pending", "{answer}");
    assert!(
        answer["detail"]
            .as_str()
            .unwrap()
            .contains("does not follow the local root root"),
        "{answer}"
    );
    assert_eq!(asked.lock().unwrap().len(), 1);
}

/// An ask with `{"full": true}` reaches the task with the id, `full` and the token of the local
/// root that the view holds, and the answer of the task gives `202`. Breaks: `full` dropped for a
/// local root; an ask with no token.
#[tokio::test]
async fn a_full_refresh_of_the_local_root_reaches_the_task() {
    let mut rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let asked = rooted.answer_asks(zone::RefreshAsked::Started {
        next_refresh_at: std::time::SystemTime::now(),
    });
    let (status, answer) = rooted
        .send(
            "POST",
            "/api/zones/root/refresh",
            Some(&json!({"full": true})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["started"], true, "{answer}");
    let since = rooted.state.live.local_root().since();
    assert_eq!(
        *asked.lock().unwrap(),
        vec![(
            zone::ZoneId::new("root").unwrap(),
            true,
            Some(since.value())
        )]
    );
}

/// Where the state of the local root is of another revision than the view that the route judged,
/// its token is not the token of that local root: the route is `409 zone-pending`, and no ask
/// reaches the task. Break: the token taken from the state whatever its revision.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_view_ahead_of_the_state_of_the_local_root_asks_nothing() {
    let mut rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let view = rooted.manager.zones().zone_view().unwrap();
    let snapshot = settings::Snapshot {
        revision: Revision::new(view.snapshot.revision.value() + 1),
        ..(*view.snapshot).clone()
    };
    config::publish_view_for_tests(
        &rooted.manager,
        config::command::view::ZoneView::for_tests(
            std::sync::Arc::new(snapshot),
            view.zones().cloned().map_err(Clone::clone),
            None,
        ),
    );
    let (status, answer) = rooted.send("POST", "/api/zones/root/refresh", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-pending", "{answer}");
    assert_eq!(rooted.queued(), 0);
}
