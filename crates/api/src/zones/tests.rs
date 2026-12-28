#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use dns_proto::Serial;
use tadoru_core::Role;
use tower::ServiceExt as _;

/// The status, the entity tag and the body of one request.
pub(crate) async fn call(
    router: &Router,
    request: Request<Body>,
) -> (StatusCode, Option<String>, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let tag = response
        .headers()
        .get(header::ETAG)
        .map(|tag| tag.to_str().unwrap().to_owned());
    // The document of the API is over 1 MiB.
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap();
    (status, tag, String::from_utf8_lossy(&bytes).into_owned())
}

/// A read with the token of the test server.
pub(crate) fn get(path: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap()
}

/// A server whose caller is a viewer, with four zones: `static-zone` with a record turned off,
/// `dynamic-zone` with an update policy, `frozen-zone` frozen at 300, and `off-zone` that
/// `zone.toml` turns off.
fn four_zones() -> (tempfile::TempDir, Router) {
    let (dir, router, _manager) = four_zones_with_manager();
    (dir, router)
}

/// [`four_zones`], with the manager.
fn four_zones_with_manager() -> (tempfile::TempDir, Router, Arc<config::ConfigManager>) {
    four_zones_as(Role::Viewer)
}

/// [`four_zones`], with the manager, for a caller of `role`.
pub(crate) fn four_zones_as(role: Role) -> (tempfile::TempDir, Router, Arc<config::ConfigManager>) {
    let (dir, state, manager) = four_zones_state(role);
    (
        dir,
        crate::testing::router(state, crate::Door::Socket),
        manager,
    )
}

/// [`four_zones_as`], with the state of the API in place of its router, for a test that calls
/// a part of a route.
pub(crate) fn four_zones_state(
    role: Role,
) -> (
    tempfile::TempDir,
    crate::ApiState,
    Arc<config::ConfigManager>,
) {
    let (dir, state, manager, _token) = crate::testing::served_as(role);
    let records = |extra: &str| {
        format!(
            "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{extra}"
        )
    };
    let meta = |apex: &str, extra: &str| format!("name = \"{apex}\"\nkind = \"primary\"\n{extra}");
    let mut files = Vec::new();
    for (id, apex, meta_extra, records_extra) in [
        (
            "static-zone",
            "static.test",
            "",
            ";off www IN A 192.0.2.9\nwww IN A 192.0.2.8\n",
        ),
        (
            "dynamic-zone",
            "dynamic.test",
            // Every address may ask it, so its sender at 192.0.2.1 is inside query_from.
            "query_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
             names = [\"dynamic.test\"]\ntypes = [\"*\"]\n",
            "",
        ),
        ("frozen-zone", "frozen.test", "", ""),
        (
            "off-zone",
            "off.test",
            "enabled = false\n",
            ";off www IN A 192.0.2.7\n",
        ),
    ] {
        files.push(config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
            content: meta(apex, meta_extra),
        });
        files.push(config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/records.zone")),
            content: records(records_extra),
        });
    }
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "tester".into(),
    };
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("four-zones").unwrap(),
                origin: origin.clone(),
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    manager
        .zones()
        .freeze(
            &zone::ZoneId::new("frozen-zone").unwrap(),
            config::CommandId::new("freeze").unwrap(),
            (
                origin,
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    (dir, state, manager)
}

/// The stub routes in force, the other end of the handle of the API, which a test fills as the
/// query path does.
type InForce = Arc<arc_swap::ArcSwap<zone::StubsInForce>>;

/// A server whose caller has `role`, with the zone `home-zone` and three stub zones: the
/// static `corp-stub`, `lab-stub` that learns its servers from 192.0.2.9, and `off-stub` that
/// `zone.toml` turns off. Gives the stub routes in force, which a test fills, and the revision
/// of the view.
fn with_stubs_as(role: Role) -> (tempfile::TempDir, Router, InForce, u64) {
    let (dir, mut state, manager, _token) = crate::testing::served_as(role);
    let in_force = InForce::default();
    state.stubs_in_force = crate::Published::new(Arc::clone(&in_force));
    let file = |id: &str, name: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content: content.into(),
    };
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("stubs").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    file(
                        "home-zone",
                        "zone.toml",
                        "name = \"home.test\"\nkind = \"primary\"\n",
                    ),
                    file(
                        "home-zone",
                        "records.zone",
                        "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                         ns IN A 192.0.2.1\n",
                    ),
                    file(
                        "corp-stub",
                        "zone.toml",
                        "name = \"corp.example\"\nkind = \"stub\"\n",
                    ),
                    file(
                        "corp-stub",
                        "records.zone",
                        "corp.example. 300 IN NS ns.corp.example.\n\
                         ns.corp.example. 300 IN A 192.0.2.53\n",
                    ),
                    file(
                        "lab-stub",
                        "zone.toml",
                        "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
                    ),
                    file(
                        "off-stub",
                        "zone.toml",
                        "name = \"off.example\"\nkind = \"stub\"\nenabled = false\n\
                         primaries = [\"192.0.2.9\"]\n",
                    ),
                ]),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    let revision = manager.zones().zone_view().unwrap().snapshot.revision;
    (
        dir,
        crate::router(state, crate::Door::Socket),
        in_force,
        revision.value(),
    )
}

/// [`with_stubs_as`] for a viewer.
fn with_stubs() -> (tempfile::TempDir, Router, InForce, u64) {
    with_stubs_as(Role::Viewer)
}

/// The route in force of `lab-stub`, which starts at `learned`.
fn lab_route(learned: Option<zone::LearnedStub>) -> zone::StubInForce {
    zone::StubInForce {
        apex: dns_proto::Name::from_text("lab.example").unwrap(),
        learned: learned.map(Arc::new),
    }
}

/// What `lab.example` learned at `refreshed`: the server `ns.lab.example` at 192.0.2.10, with
/// a refresh of an hour and an expire of a day.
fn lab_learned(refreshed: std::time::SystemTime) -> zone::LearnedStub {
    let name = |text: &str| dns_proto::Name::from_text(text).unwrap();
    let servers = zone::StubServers::read(
        &name("lab.example"),
        "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.10\n",
    )
    .unwrap();
    let soa = dns_proto::Soa {
        mname: name("ns.lab.example"),
        rname: name("admin.lab.example"),
        serial: Serial::new(1),
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 300,
    };
    zone::LearnedStub::new(
        servers,
        refreshed,
        zone::StubTimers::of_soa(&soa),
        &["192.0.2.9:53".parse().unwrap()],
    )
}

/// The list holds the stub zones beside the zones, with the kind `stub`, the state `static`,
/// and no serial and no counts. A stub that `zone.toml` turns off is `off`. The list leaves
/// out where the servers of a stub come from, which one zone gives.
#[tokio::test]
async fn the_stub_zones_are_listed() {
    let (_dir, router, _in_force, _) = with_stubs();
    let (status, _, body) = call(&router, get("/api/zones")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = rows.as_array().unwrap().clone();
    let ids: Vec<&str> = rows.iter().map(|row| row["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["corp-stub", "home-zone", "lab-stub", "off-stub"]);
    let row = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap().clone();
    let corp = row("corp-stub");
    assert_eq!(corp["kind"], "stub", "{corp}");
    assert_eq!(corp["state"], "static");
    assert_eq!(corp["name"], "corp.example.");
    for field in ["serial", "records", "records_off", "serving", "stub"] {
        assert!(corp.get(field).is_none(), "{field}: {corp}");
    }
    let off = row("off-stub");
    assert_eq!(
        (&off["enabled"], &off["serving"]),
        (&serde_json::json!(false), &serde_json::json!("off"))
    );
    let home = row("home-zone");
    assert_eq!(
        (&home["kind"], &home["serial"]),
        (&serde_json::json!("primary"), &serde_json::json!(7))
    );
    assert!(home.get("stub").is_none(), "{home}");
}

/// One stub zone gives where its servers come from: a static stub its NS set and addresses,
/// and a learned stub its primaries and the state of its last refresh, from the stub routes
/// that the query path has in force. Routes of another revision are `pending`. Before a
/// refresh it is `unlearned`, with no server. Servers learned from other primaries say so, and
/// a stub that is off has no state. The answer is not kept by a cache. Review found the route
/// reading the map of what the stubs learned, ahead of the routes.
#[tokio::test]
async fn one_stub_zone_gives_its_servers_and_its_refresh() {
    let (_dir, router, in_force, revision) = with_stubs();
    let read = |body: &str| -> serde_json::Value { serde_json::from_str(body).unwrap() };
    // The routes in force of another revision, as before the first publish: a static stub
    // and a learned one are pending, with no server.
    for id in ["corp-stub", "lab-stub"] {
        let (status, _, body) = call(&router, get(&format!("/api/zones/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let stub = read(&body)["stub"].clone();
        assert_eq!(stub["state"], "pending", "{id}: {stub}");
        assert_eq!(stub["servers"], serde_json::json!([]), "{id}: {stub}");
    }

    let publish = |route: Option<zone::StubInForce>, at: u64| {
        let corp = zone::StubInForce {
            apex: dns_proto::Name::from_text("corp.example").unwrap(),
            learned: None,
        };
        let mut stubs = std::collections::BTreeMap::new();
        stubs.insert(zone::ZoneId::new("corp-stub").unwrap(), corp);
        if let Some(route) = route {
            stubs.insert(zone::ZoneId::new("lab-stub").unwrap(), route);
        }
        in_force.store(Arc::new(zone::StubsInForce {
            revision: at,
            stubs,
        }));
    };
    publish(Some(lab_route(None)), revision);
    let (_, _, body) = call(&router, get("/api/zones/corp-stub")).await;
    let corp = read(&body)["stub"].clone();
    assert_eq!(corp["source"], "static", "{corp}");
    assert_eq!(
        corp["servers"],
        serde_json::json!([{"name": "ns.corp.example.", "addresses": ["192.0.2.53"]}])
    );
    for field in ["state", "primaries", "learned_from", "refreshed", "timers"] {
        assert!(corp.get(field).is_none(), "{field}: {corp}");
    }
    let (_, _, body) = call(&router, get("/api/zones/lab-stub")).await;
    let lab = read(&body)["stub"].clone();
    assert_eq!(lab["state"], "unlearned", "{lab}");
    assert_eq!(lab["primaries"], serde_json::json!(["192.0.2.9:53"]));
    assert_eq!(lab["servers"], serde_json::json!([]));
    assert!(
        lab.get("refreshed").is_none() && lab.get("learned_from").is_none(),
        "{lab}"
    );

    let now = std::time::SystemTime::now();
    publish(Some(lab_route(Some(lab_learned(now)))), revision);
    let response = router
        .clone()
        .oneshot(get("/api/zones/lab-stub"))
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    // The tag names the revision and its record.
    let tag = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(tag.starts_with(&format!("\"{revision}.")), "{tag}");
    assert_eq!(tag.len(), format!("\"{revision}.\"").len() + 32, "{tag}");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let lab = read(&String::from_utf8_lossy(&bytes))["stub"].clone();
    assert_eq!(lab["state"], "fresh", "{lab}");
    let at = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert_eq!(lab["refreshed"], at);
    assert_eq!(
        lab["timers"],
        serde_json::json!({"refresh": 3600, "retry": 600, "expire": 86400})
    );
    assert_eq!(
        lab["servers"],
        serde_json::json!([{"name": "ns.lab.example.", "addresses": ["192.0.2.10"]}])
    );
    assert_eq!(lab["learned_from"], serde_json::json!(["192.0.2.9:53"]));

    // Servers that other primaries gave, as for a moment after a revision changed them.
    let held = lab_learned(now);
    let other = zone::LearnedStub::new(
        held.servers().clone(),
        held.refreshed(),
        held.timers(),
        &["192.0.2.53:53".parse().unwrap()],
    );
    publish(Some(lab_route(Some(other))), revision);
    let (_, _, body) = call(&router, get("/api/zones/lab-stub")).await;
    let lab = read(&body)["stub"].clone();
    assert_eq!(
        lab["learned_from"],
        serde_json::json!(["192.0.2.53:53"]),
        "{lab}"
    );
    assert_eq!(lab["primaries"], serde_json::json!(["192.0.2.9:53"]));

    // Routes in force of the revision before: pending, not the state of those routes.
    publish(Some(lab_route(Some(lab_learned(now)))), revision - 1);
    let (_, _, body) = call(&router, get("/api/zones/lab-stub")).await;
    let lab = read(&body)["stub"].clone();
    assert_eq!(lab["state"], "pending", "{lab}");
    assert!(lab.get("refreshed").is_none(), "{lab}");

    // A stub that is off has no route and no state.
    let (_, _, body) = call(&router, get("/api/zones/off-stub")).await;
    let off = read(&body)["stub"].clone();
    assert_eq!(off["source"], "learned", "{off}");
    assert!(off.get("state").is_none(), "{off}");
    let (_, _, body) = call(&router, get("/api/zones/home-zone")).await;
    assert!(read(&body).get("stub").is_none(), "{body}");
}

/// A stub shows its servers only where its route of the revision of the view is in force at its
/// apex: a static one with no route, or with a route at another apex, is pending with no
/// server, as a learned one is, and a static stub that is off shows no server.
#[test]
fn a_stub_shows_its_servers_only_where_its_route_is_in_force() {
    let apex = dns_proto::Name::from_text("corp.example").unwrap();
    let servers = zone::StubServers::read(
        &apex,
        "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.53\n",
    )
    .unwrap();
    let stub = |enabled: bool| {
        zone::StubZone::new(
            zone::ZoneId::new("corp-stub").unwrap(),
            apex.clone(),
            enabled,
            zone::StubSource::Static(servers.clone()),
        )
        .unwrap()
    };
    let at = |name: &str| zone::StubInForce {
        apex: dns_proto::Name::from_text(name).unwrap(),
        learned: None,
    };
    let now = std::time::SystemTime::now();
    let routed = super::stub_row(&stub(true), None, Some(&at("corp.example")), now);
    assert_eq!((routed.state, routed.servers.len()), (None, 1));
    for route in [None, Some(at("other.example"))] {
        let row = super::stub_row(&stub(true), None, route.as_ref(), now);
        assert_eq!(row.state, Some(super::StubState::Pending), "{route:?}");
        assert!(row.servers.is_empty(), "{route:?}");
    }
    let off = super::stub_row(&stub(false), None, Some(&at("corp.example")), now);
    assert_eq!((off.state, off.servers.len()), (None, 0));
    let learned = zone::StubZone::new(
        zone::ZoneId::new("lab-stub").unwrap(),
        dns_proto::Name::from_text("lab.example").unwrap(),
        true,
        zone::StubSource::Learned {
            primaries: vec!["192.0.2.9:53".parse().unwrap()],
        },
    )
    .unwrap();
    let elsewhere = zone::StubInForce {
        learned: Some(Arc::new(lab_learned(now))),
        ..at("other.example")
    };
    let row = super::stub_row(&learned, None, Some(&elsewhere), now);
    assert_eq!(row.state, Some(super::StubState::Pending));
    assert!(row.servers.is_empty() && row.refreshed.is_none());
}

/// The state of a learned stub is read from the clock at each request: fresh within the
/// refresh, due from the refresh, expired from the expire, and due for a refresh later than
/// the clock.
#[test]
fn the_state_of_a_learned_stub_follows_the_clock() {
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_789_137_404);
    let route = lab_route(Some(lab_learned(at)));
    let stub = zone::StubZone::new(
        zone::ZoneId::new("lab-stub").unwrap(),
        dns_proto::Name::from_text("lab.example").unwrap(),
        true,
        zone::StubSource::Learned {
            primaries: vec!["192.0.2.9:53".parse().unwrap()],
        },
    )
    .unwrap();
    let state = |seconds: i64| {
        let now = match u64::try_from(seconds) {
            Ok(later) => at + std::time::Duration::from_secs(later),
            Err(_) => at - std::time::Duration::from_secs(seconds.unsigned_abs()),
        };
        super::stub_row(&stub, None, Some(&route), now).state
    };
    assert_eq!(state(0), Some(super::StubState::Fresh));
    assert_eq!(state(3599), Some(super::StubState::Fresh));
    assert_eq!(state(3600), Some(super::StubState::Due));
    assert_eq!(state(86_399), Some(super::StubState::Due));
    assert_eq!(state(86_400), Some(super::StubState::Expired));
    assert_eq!(state(-60), Some(super::StubState::Due));
    let none = super::stub_row(&stub, None, Some(&lab_route(None)), at);
    assert_eq!(none.state, Some(super::StubState::Unlearned));
    assert!(none.servers.is_empty() && none.timers.is_none());
}

/// One zone with ANAME records gives each owner, in the canonical order, with the state of
/// its set and the time of its last success from the report of the flattening task. An owner
/// that the report does not hold is `missing`, an owner of another zone is not shown, and a
/// zone with no owner, and the list, leave the field out.
#[tokio::test]
async fn one_zone_gives_where_each_aname_owner_stands() {
    let (_dir, mut state, manager, _token) = crate::testing::served_as(Role::Viewer);
    let report: Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>> = Arc::default();
    state.anames = crate::Published::new(Arc::clone(&report));
    let file = |id: &str, name: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content: content.into(),
    };
    let records = |extra: &str| {
        format!(
            "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{extra}"
        )
    };
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("anames").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    file(
                        "flat-zone",
                        "zone.toml",
                        "name = \"flat.test\"\nkind = \"primary\"\n",
                    ),
                    file(
                        "flat-zone",
                        "records.zone",
                        &records("@ IN ANAME ns\nwww IN ANAME ns\n*.dyn IN ANAME ns\n"),
                    ),
                    file(
                        "plain-zone",
                        "zone.toml",
                        "name = \"plain.test\"\nkind = \"primary\"\n",
                    ),
                    file("plain-zone", "records.zone", &records("")),
                ]),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    let revision = manager.zones().zone_view().unwrap().snapshot.revision;
    let router = crate::router(state, crate::Door::Socket);
    let name = |text: &str| dns_proto::Name::from_text(text).unwrap();
    let at = |seconds: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
    let mut owners = std::collections::HashMap::new();
    owners.insert(
        (String::from("flat-zone"), name("flat.test")),
        tadoru_core::AnameOwnerReport {
            state: tadoru_core::AnameSetState::Fresh,
            succeeded: Some(at(1_789_137_400)),
        },
    );
    owners.insert(
        (String::from("flat-zone"), name("www.flat.test")),
        tadoru_core::AnameOwnerReport {
            state: tadoru_core::AnameSetState::Stale,
            succeeded: None,
        },
    );
    owners.insert(
        (String::from("plain-zone"), name("plain.test")),
        tadoru_core::AnameOwnerReport {
            state: tadoru_core::AnameSetState::Fresh,
            succeeded: None,
        },
    );
    let fresh = tadoru_core::AnameReport {
        revision,
        sampled: Some(at(1_789_137_404)),
        owners,
    };
    report.store(Arc::new(fresh.clone()));

    let (status, _, body) = call(&router, get("/api/zones/flat-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        row["anames"],
        serde_json::json!([
            {"owner": "flat.test.", "state": "fresh", "succeeded": 1_789_137_400_u64, "checked": 1_789_137_404_u64},
            {"owner": "*.dyn.flat.test.", "state": "missing"},
            {"owner": "www.flat.test.", "state": "stale", "checked": 1_789_137_404_u64},
        ]),
        "{row}"
    );
    let (_, _, body) = call(&router, get("/api/zones/plain-zone")).await;
    let row: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(row.get("anames").is_none(), "{row}");
    // A report of the revision before says nothing of the owners of this one. Review found
    // its states shown under the view of a later revision.
    report.store(Arc::new(tadoru_core::AnameReport {
        revision: tadoru_core::Revision::new(revision.value() - 1),
        ..fresh
    }));
    let (_, _, body) = call(&router, get("/api/zones/flat-zone")).await;
    let row: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        row["anames"],
        serde_json::json!([
            {"owner": "flat.test.", "state": "pending"},
            {"owner": "*.dyn.flat.test.", "state": "pending"},
            {"owner": "www.flat.test.", "state": "pending"},
        ]),
        "{row}"
    );
    let (_, _, body) = call(&router, get("/api/zones")).await;
    assert!(!body.contains("anames"), "{body}");
}

/// The records and the export of a stub zone are a 404 that says it is a stub zone, which
/// holds no records that the routes read.
#[tokio::test]
async fn the_records_of_a_stub_zone_are_a_404_that_names_it() {
    let (_dir, router, _in_force, _) = with_stubs();
    for path in ["/api/zones/corp-stub/records", "/api/zones/lab-stub/export"] {
        let (status, _, body) = call(&router, get(path)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        assert!(body.contains("is a stub zone"), "{path}: {body}");
    }
    let (status, _, body) = call(&router, get("/api/zones/no-zone/records")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(!body.contains("stub"), "{body}");
}

/// Freeze, thaw and the checkpoint of a stub zone answer the same 404 that names it as a stub,
/// so a client that sees the stub in the list does not read it as gone, and the document of
/// each route says so. Review found "no zone" there. `DELETE` deletes a stub and `PATCH`
/// changes one (`zone_changes.rs`), so the 404 of `PATCH` names a stub zone as an id it takes.
#[tokio::test]
async fn the_changes_of_a_stub_zone_are_a_404_that_names_it() {
    let (_dir, router, _in_force, _) = with_stubs_as(Role::Operator);
    let ask = |method: &str, path: &str, body: &'static str| {
        Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    for (method, path, body) in [
        ("POST", "/api/zones/corp-stub/freeze", ""),
        ("POST", "/api/zones/corp-stub/thaw", ""),
        ("POST", "/api/zones/corp-stub/checkpoint", ""),
    ] {
        let (status, _, answer) = call(&router, ask(method, path, body)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
        assert!(
            answer.contains("is a stub zone"),
            "{method} {path}: {answer}"
        );
    }
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    for (path, method) in [
        ("/api/zones/{id}/records", "get"),
        ("/api/zones/{id}/export", "get"),
        ("/api/zones/{id}/signing", "put"),
        ("/api/zones/{id}/freeze", "post"),
        ("/api/zones/{id}/thaw", "post"),
        ("/api/zones/{id}/checkpoint", "post"),
        ("/api/zones/{id}", "patch"),
    ] {
        let text = document["paths"][path][method]["responses"]["404"]["description"].clone();
        assert!(
            text.as_str().is_some_and(|text| text.contains("stub zone")),
            "{method} {path}: {text}"
        );
    }
}

/// The list holds each zone of an operator by id, with its kind, its state, its freeze, its
/// serving state and its counts. It carries no entity tag, because its states move with no new
/// revision.
#[tokio::test]
async fn the_zones_are_listed_with_their_state() {
    let (_dir, router) = four_zones();
    let (status, tag, body) = call(&router, get("/api/zones")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(tag, None, "an entity tag on the list");
    let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = rows.as_array().unwrap().clone();
    let ids: Vec<&str> = rows.iter().map(|row| row["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        ["dynamic-zone", "frozen-zone", "off-zone", "static-zone"]
    );
    let row = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap().clone();
    assert_eq!(row("dynamic-zone")["state"], "dynamic");
    assert_eq!(row("dynamic-zone")["name"], "dynamic.test.");
    assert_eq!(row("dynamic-zone")["kind"], "primary");
    let frozen = row("frozen-zone");
    assert_eq!(frozen["state"], "frozen", "{frozen}");
    assert_eq!(frozen["frozen_since"], 300);
    let off = row("off-zone");
    assert_eq!(off["enabled"], false);
    assert_eq!(off["serving"], "off", "{off}");
    assert!(
        off["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty())
    );
    let plain = row("static-zone");
    assert_eq!(plain["state"], "static");
    assert_eq!(plain["serial"], 7);
    assert_eq!(plain["records"], 4, "{plain}");
    assert_eq!(plain["records_off"], 1);
    assert!(plain.get("serving").is_none() && plain.get("frozen_since").is_none());
}

/// One zone is read by its id. An id that names no zone is a 404, and a path that is no id
/// is a 400 before anything reads it.
#[tokio::test]
async fn one_zone_is_read_by_its_id() {
    let (_dir, router) = four_zones();
    let (status, tag, body) = call(&router, get("/api/zones/frozen-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(tag.is_some());
    let row: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(row["id"], "frozen-zone");
    assert_eq!(row["state"], "frozen");
    let (status, _, body) = call(&router, get("/api/zones/no-zone")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    for path in [
        "/api/zones/%2e%2e",
        "/api/zones/a.b",
        "/api/zones/a%2Fb",
        "/api/zones/a.b/records",
        "/api/zones/%2e%2e/export",
    ] {
        let (status, _, body) = call(&router, get(path)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
    }
}

/// One zone gives the first serial and the last served serial of the row of its apex in the
/// serial witness, once a start seeds the row from the serial that the zone serves. The list
/// carries neither, and a later serial of the zone moves the served serial and keeps the first.
/// The controls: before the server holds a witness, and while it holds one with no row for the
/// apex, one zone carries neither. Break: leave the fields out of the answer, or swap them, and
/// this fails.
#[tokio::test]
async fn one_zone_gives_the_serials_of_its_row_in_the_witness() {
    let (_dir, state, manager) = four_zones_state(Role::Viewer);
    let live = Arc::clone(&state.live);
    let router = crate::testing::router(state, crate::Door::Socket);
    let read = |body: &str| serde_json::from_str::<serde_json::Value>(body).unwrap();
    let absent = |body: &str| {
        let row = read(body);
        assert!(row.get("served_serial").is_none(), "{body}");
        assert!(row.get("first_serial").is_none(), "{body}");
    };
    let (status, _, body) = call(&router, get("/api/zones/static-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    absent(&body);

    // Held, and the seed of the first start not yet written: no row for the apex.
    manager
        .witness()
        .open_witness(UnixSeconds::new(400))
        .unwrap();
    let (status, _, body) = call(&router, get("/api/zones/static-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    absent(&body);

    let snapshot = manager.snapshot_of(live.revision()).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let (status, _, body) = call(&router, get("/api/zones/static-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = read(&body);
    assert_eq!(row["serial"], 7, "{body}");
    assert_eq!(row["served_serial"], 7, "{body}");
    assert_eq!(row["first_serial"], 7, "{body}");
    let (_, _, body) = call(&router, get("/api/zones")).await;
    assert!(!body.contains("served_serial"), "{body}");
    // The view hook of the tests builds with debug assertions alone.
    #[cfg(debug_assertions)]
    {
        // The zone at the apex as a secondary with no copy, the row of the apex still standing: the
        // read gives no serial of the witness for it, nor a serial of its own.
        let before = manager.zones().zone_view().unwrap();
        let mut unloaded = (*before.snapshot).clone();
        unloaded.zones = Arc::new(
            before
                .snapshot
                .zones
                .with_zone(zone::Zone::unloaded(
                    zone::ZoneId::new("static-zone").unwrap(),
                    dns_proto::Name::from_text("static.test.").unwrap(),
                ))
                .unwrap(),
        );
        config::publish_view_for_tests(
            &manager,
            config::command::view::ZoneView::for_tests(
                Arc::new(unloaded),
                before.zones().cloned().map_err(Clone::clone),
                Some(&before),
            ),
        );
        let (status, _, body) = call(&router, get("/api/zones/static-zone")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        absent(&body);
        assert!(read(&body).get("serial").is_none(), "{body}");
    }
    assert!(!body.contains("first_serial"), "{body}");

    manager
        .submit(
            config::Command {
                id: config::CommandId::new("serial-9").unwrap(),
                origin: tadoru_core::ChangeOrigin::Api {
                    user: "tester".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/static-zone/records.zone"),
                    content: String::from(
                        "$TTL 300\n@ IN SOA ns admin ( 9 3600 600 604800 300 )\n\
                         @ IN NS ns\nns IN A 192.0.2.1\n",
                    ),
                },
            },
            UnixSeconds::new(500),
        )
        .unwrap();
    let (_, _, body) = call(&router, get("/api/zones/static-zone")).await;
    let row = read(&body);
    assert_eq!(row["serial"], 9, "{body}");
    assert_eq!(row["served_serial"], 9, "{body}");
    assert_eq!(row["first_serial"], 7, "{body}");
}

/// The read of one zone takes no lock of the serial witness. Another thread holds the lock, as
/// a writer holds it through a slow sync. Three reads at once and one read that is given up all
/// answer, with the serials, and other blocking work still runs. Break: read the row under the
/// lock of the witness, and the reads miss their time limit.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_zone_reads_its_serials_while_a_writer_holds_the_witness() {
    let (_dir, state, manager) = four_zones_state(Role::Viewer);
    let live = Arc::clone(&state.live);
    let router = crate::testing::router(state, crate::Door::Socket);
    manager
        .witness()
        .open_witness(UnixSeconds::new(400))
        .unwrap();
    let snapshot = manager.snapshot_of(live.revision()).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (holding, held) = std::sync::mpsc::channel::<()>();
    let holder = {
        let manager = Arc::clone(&manager);
        std::thread::spawn(move || {
            let guard = config::hold_witness_for_tests(&manager);
            holding.send(()).unwrap();
            let _ = released.recv();
            drop(guard);
        })
    };
    held.recv().unwrap();
    let read = |id: &'static str| {
        let router = router.clone();
        tokio::spawn(async move { call(&router, get(&format!("/api/zones/{id}"))).await })
    };
    read("static-zone").abort();
    let reads = [
        read("static-zone"),
        read("dynamic-zone"),
        read("static-zone"),
    ];
    let limit = std::time::Duration::from_secs(5);
    let answered = tokio::time::timeout(limit, async {
        let mut answers = Vec::new();
        for read in reads {
            answers.push(read.await.unwrap());
        }
        answers
    })
    .await;
    let other = tokio::time::timeout(limit, tokio::task::spawn_blocking(|| 1)).await;
    // Let the lock go before any assertion, so a read that waits for it ends with the test.
    release.send(()).unwrap();
    holder.join().unwrap();
    let answered = answered.expect("the reads answer while the witness is held");
    for (status, _, body) in answered {
        assert_eq!(status, StatusCode::OK, "{body}");
        let row: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(row["served_serial"], 7, "{body}");
    }
    assert_eq!(other.expect("other blocking work runs").unwrap(), 1);
}

/// The lowercased wire form of `text`, such as `static.test`.
#[cfg(debug_assertions)]
fn apex_wire(text: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in text.split('.').filter(|label| !label.is_empty()) {
        wire.push(u8::try_from(label.len()).unwrap());
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

/// A fenced row and a row past the bound give their serials as the store holds them, though
/// the witness stops both zones. A stub zone gives none, though a row stands at its apex: the
/// witness covers no stub zone. Break: leave out the rows past the bound from the copy, or read
/// a stub zone, and this fails.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_fenced_row_and_a_row_past_the_bound_give_their_serials_and_a_stub_none() {
    let (dir, state, manager) = four_zones_state(Role::Viewer);
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("stub").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    config::Payload::CreateFile {
                        path: std::path::PathBuf::from("zones/corp-stub/zone.toml"),
                        content: "name = \"corp.example\"\nkind = \"stub\"\n".into(),
                    },
                    config::Payload::CreateFile {
                        path: std::path::PathBuf::from("zones/corp-stub/records.zone"),
                        content: "corp.example. 300 IN NS ns.corp.example.\n\
                                  ns.corp.example. 300 IN A 192.0.2.53\n"
                            .into(),
                    },
                ]),
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    let row = |apex: &str, first: u32, serial: u32, state| state::WitnessRow {
        apex: apex_wire(apex),
        first: Serial::new(first),
        serial: Serial::new(serial),
        digest: Some([1; 32]),
        digest_version: 1,
        state,
        zone_id: None,
        served_at: tadoru_core::UnixSeconds::new(300),
        max_expire: Some(604_800),
        spent_at: None,
    };
    let store = state::testing::witness(&dir.path().join("state")).unwrap();
    for written in [
        row("static.test", 3, 5, state::WitnessState::Fenced),
        row("dynamic.test", 0, 1 << 31, state::WitnessState::Served),
        row("corp.example", 2, 4, state::WitnessState::Served),
    ] {
        store.write_row_as_is(&written).unwrap();
    }
    drop(store);
    manager
        .witness()
        .open_witness(UnixSeconds::new(400))
        .unwrap();
    let router = crate::testing::router(state, crate::Door::Socket);
    for (id, serials) in [
        ("static-zone", Some((3, 5))),
        ("dynamic-zone", Some((0, 1_u32 << 31))),
        ("corp-stub", None),
    ] {
        let (status, _, body) = call(&router, get(&format!("/api/zones/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{id}: {body}");
        let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
        match serials {
            Some((first, served)) => {
                assert_eq!(answer["first_serial"], first, "{id}: {body}");
                assert_eq!(answer["served_serial"], served, "{id}: {body}");
            }
            None => {
                assert!(answer.get("first_serial").is_none(), "{id}: {body}");
                assert!(answer.get("served_serial").is_none(), "{id}: {body}");
            }
        }
    }
}

/// A server whose caller is a viewer, with a rule of transfers and a notify list in `[zones]`
/// of `server.toml`, and three primary zones: `own-zone` names two rules of transfers of its
/// own, `default-zone` names none and takes those of `[zones]`, and `closed-zone` holds a
/// `[transfer]` table with no rule, which closes it. The notify lists cross the three:
/// `own-zone` notifies nobody, `default-zone` names two targets of its own, and `closed-zone`
/// takes the list of `[zones]`.
fn replication_zones() -> (tempfile::TempDir, Router, Arc<config::ConfigManager>) {
    let (dir, state, manager, _token) = crate::testing::served_as(Role::Viewer);
    let file = |path: &str, content: &str| (path.to_owned(), content.to_owned());
    let records = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                   ns IN A 192.0.2.1\n";
    let server = file(
        "server.toml",
        "[zones]\nnotify = [\"203.0.113.53\"]\n\n\
         [[zones.transfer.allow]]\nfrom = [\"203.0.113.0/24\"]\n",
    );
    let zones = [
        file(
            "zones/own-zone/zone.toml",
            "name = \"own.test\"\nnotify = []\n\n\
             [[transfer.allow]]\nfrom = [\"198.51.100.0/28\"]\n\n\
             [[transfer.allow]]\nfrom = [\"192.0.2.53\", \"2001:db8::53\"]\n",
        ),
        file("zones/own-zone/records.zone", records),
        file(
            "zones/default-zone/zone.toml",
            "name = \"default.test\"\nnotify = [\"192.0.2.53\", \"[2001:db8::53]:5300\"]\n",
        ),
        file("zones/default-zone/records.zone", records),
        file(
            "zones/closed-zone/zone.toml",
            "name = \"closed.test\"\n\n[transfer]\n",
        ),
        file("zones/closed-zone/records.zone", records),
    ];
    let mut payloads = vec![config::Payload::ReplaceFile {
        path: std::path::PathBuf::from(server.0),
        content: server.1,
    }];
    payloads.extend(
        zones
            .into_iter()
            .map(|(path, content)| config::Payload::CreateFile {
                path: std::path::PathBuf::from(path),
                content,
            }),
    );
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("replication-zones").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(payloads),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    (
        dir,
        crate::testing::router(state, crate::Door::Socket),
        manager,
    )
}

/// The `replication` of `GET /api/zones/{id}` of the zone `id`, read back as JSON.
async fn replication_of(router: &Router, id: &str) -> serde_json::Value {
    let (status, _, body) = call(router, get(&format!("/api/zones/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{id}: {body}");
    let row: serde_json::Value = serde_json::from_str(&body).unwrap();
    row.get("replication")
        .unwrap_or_else(|| panic!("{id} has no replication: {row}"))
        .clone()
}

/// One zone answers the rules of transfers that its `zone.toml` names, and never those that
/// `[zones]` gives it: its own rules in the order of the file, `null` with no `[transfer]`
/// table, and an empty `allow` for a `[transfer]` table with no rule. `[zones]` names a rule,
/// so an answer of the rules that the zone takes fails the second case, and one that reads no
/// rule as no table fails the third. Breaks: `transfer: None`, a filter that drops a
/// `[transfer]` table with no rule, and an empty table for no table.
#[tokio::test]
async fn one_zone_gives_the_rules_of_transfers_of_its_own_file() {
    let (_dir, router, _manager) = replication_zones();
    let own = replication_of(&router, "own-zone").await;
    assert_eq!(
        own["transfer"],
        serde_json::json!({"allow": [
            {"from": ["198.51.100.0/28"], "encrypted": false},
            {"from": ["192.0.2.53", "2001:db8::53"], "encrypted": false},
        ]}),
        "{own}"
    );
    let default = replication_of(&router, "default-zone").await;
    assert!(
        default
            .get("transfer")
            .is_some_and(serde_json::Value::is_null),
        "{default}"
    );
    let closed = replication_of(&router, "closed-zone").await;
    assert_eq!(
        closed["transfer"],
        serde_json::json!({"allow": []}),
        "{closed}"
    );
}

/// One zone answers the notify list that its `zone.toml` names, and never the list that
/// `[zones]` gives it: its own list in the order of the file, each target with its port, an
/// empty list for `notify = []`, and `null` with no `notify`. `[zones]` names a target, so an
/// answer of the list that the zone notifies fails the third case. Each zone holds another
/// state of its rules of transfers, so an answer of one field for the other fails too.
/// Breaks: `notify: None`, a filter that drops an empty list, `Some` of `[]` for no key, and
/// the targets in reverse.
#[tokio::test]
async fn one_zone_gives_the_notify_list_of_its_own_file() {
    let (_dir, router, _manager) = replication_zones();
    let named = replication_of(&router, "default-zone").await;
    assert_eq!(
        named["notify"],
        serde_json::json!(["192.0.2.53:53", "[2001:db8::53]:5300"]),
        "{named}"
    );
    let nobody = replication_of(&router, "own-zone").await;
    assert_eq!(nobody["notify"], serde_json::json!([]), "{nobody}");
    let default = replication_of(&router, "closed-zone").await;
    assert!(
        default
            .get("notify")
            .is_some_and(serde_json::Value::is_null),
        "{default}"
    );
}

/// The list carries no `replication`, so it stays small, and neither does one stub zone,
/// which takes no key of a transfer. A primary zone of the same server is the control.
#[tokio::test]
async fn the_list_and_a_stub_zone_carry_no_replication() {
    let (_dir, router, _manager) = replication_zones();
    let (status, _, body) = call(&router, get("/api/zones")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 3, "{body}");
    for row in rows {
        assert!(row.get("replication").is_none(), "{row}");
    }
    let (_dir, router, _, _) = with_stubs();
    let (status, _, body) = call(&router, get("/api/zones/corp-stub")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stub: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(stub.get("replication").is_none(), "{stub}");
    let primary = replication_of(&router, "home-zone").await;
    assert!(primary["transfer"].is_null(), "{primary}");
    assert!(primary["notify"].is_null(), "{primary}");
}

/// A read of one zone writes nothing: the revision that runs and `zone.toml` stay as they
/// were, byte for byte.
#[tokio::test]
async fn a_read_of_one_zone_writes_nothing() {
    let (_dir, router, manager) = replication_zones();
    let file = manager
        .roots()
        .config
        .path
        .join("zones/closed-zone/zone.toml");
    let before = (
        manager.generations().current().unwrap(),
        std::fs::read(&file).unwrap(),
    );
    for id in ["own-zone", "default-zone", "closed-zone"] {
        replication_of(&router, id).await;
    }
    let after = (
        manager.generations().current().unwrap(),
        std::fs::read(&file).unwrap(),
    );
    assert_eq!(before, after);
}

/// Both routes need a credential: a request with none, and not from the socket, is a 401.
#[tokio::test]
async fn the_zone_routes_need_a_credential() {
    let (_dir, router) = four_zones();
    for path in [
        "/api/zones",
        "/api/zones/static-zone",
        "/api/zones/static-zone/records",
        "/api/zones/static-zone/export",
    ] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
    }
}

/// The kernel's word on the socket proves a reader of the four read routes, with no
/// credential, and `HEAD` of a read follows its `GET`. A caller off the socket with
/// no credential stays a 401, as the test above says.
#[tokio::test]
async fn a_caller_on_the_socket_reads_the_zones() {
    let (_dir, router) = four_zones();
    for (method, path) in [
        ("GET", "/api/zones"),
        ("GET", "/api/zones/static-zone"),
        ("GET", "/api/zones/static-zone/records"),
        ("GET", "/api/zones/static-zone/export"),
        ("HEAD", "/api/zones/static-zone"),
    ] {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
    }
}

/// A path that does not read as text meets the credential first: a 401 without one, and a 400
/// problem with one.
#[tokio::test]
async fn a_path_that_does_not_read_meets_the_credential_first() {
    let (_dir, router) = four_zones();
    for path in [
        "/api/zones/%FF",
        "/api/zones/%FF/records",
        "/api/zones/%FF/export",
        "/api/zones/static-zone/records?limit=many",
    ] {
        let bare = Request::builder().uri(path).body(Body::empty()).unwrap();
        let (status, _, body) = call(&router, bare).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
        let response = router.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json",
            "{path}"
        );
    }
}

/// A zone turned off counts the records that it serves once it is turned on, its record
/// turned off as well. A zone stopped for its journal counts nothing, because the server
/// keeps its name alone.
#[tokio::test]
async fn the_counts_follow_what_the_zone_holds() {
    let (_dir, router) = four_zones();
    let (_, _, body) = call(&router, get("/api/zones/off-zone")).await;
    let off: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(off["records"], 3, "{off}");
    assert_eq!(off["records_off"], 1, "{off}");

    let text = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                ns IN A 192.0.2.1\n;off www IN A 192.0.2.7\n";
    let held = zone::Zone::read(
        zone::ZoneId::new("stopped-zone").unwrap(),
        dns_proto::Name::from_text("stopped.test").unwrap(),
        text,
    )
    .unwrap();
    let stopped = held.with_stopped(Arc::from("its journal is lost"));
    let row = super::row_of(
        &stopped,
        super::ZoneKind::Primary,
        Some((config::ZoneState::Stopped, "its journal is lost")),
    );
    assert_eq!((row.records, row.records_off), (None, None), "{row:?}");
    let row = super::row_of(
        &stopped.clone().with_enabled(true),
        super::ZoneKind::Primary,
        None,
    );
    assert!(row.records.is_none());
}

/// The records of a zone come in pages, each record once across the pages, the record turned
/// off marked as such, and every page under the one version that its entity tag names. A
/// page of no record is a 400.
#[tokio::test]
async fn the_records_are_read_in_pages() {
    let (_dir, router) = four_zones();
    let mut lines = Vec::new();
    let mut from = Some(0);
    let mut versions = std::collections::BTreeSet::new();
    let mut pages = 0;
    while let Some(at) = from {
        let path = match versions.iter().next() {
            Some(version) => {
                format!("/api/zones/static-zone/records?limit=2&from={at}&version={version}")
            }
            None => format!("/api/zones/static-zone/records?limit=2&from={at}"),
        };
        let (status, tag, body) = call(&router, get(&path)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            tag.unwrap(),
            format!("\"{}\"", page["version"].as_str().unwrap())
        );
        versions.insert(page["version"].as_str().unwrap().to_owned());
        for line in page["records"].as_array().unwrap() {
            lines.push((
                line["record"].as_str().unwrap().to_owned(),
                line["off"].as_bool().unwrap(),
            ));
        }
        from = page["next"]
            .as_u64()
            .map(|next| usize::try_from(next).unwrap());
        pages += 1;
    }
    assert_eq!(pages, 3, "{lines:?}");
    assert_eq!(versions.len(), 1, "{versions:?}");
    assert_eq!(lines.len(), 5, "{lines:?}");
    let unique: std::collections::BTreeSet<&String> = lines.iter().map(|(text, _)| text).collect();
    assert_eq!(unique.len(), 5, "a record twice: {lines:?}");
    let off: Vec<&String> = lines
        .iter()
        .filter(|(_, off)| *off)
        .map(|(text, _)| text)
        .collect();
    assert_eq!(off, ["www.static.test. 300 IN A 192.0.2.9"]);
    let (status, _, body) = call(&router, get("/api/zones/static-zone/records?limit=0")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _, body) = call(&router, get("/api/zones/static-zone/records?from=2")).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a page after the first, unbound: {body}"
    );
}

/// Two zones of one revision that both serve their files have two versions, so the version of
/// one zone passes no precondition of another.
#[tokio::test]
async fn two_zones_of_one_revision_have_two_versions() {
    let (_dir, router) = four_zones();
    let version = |body: &str| {
        let page: serde_json::Value = serde_json::from_str(body).unwrap();
        page["version"].as_str().unwrap().to_owned()
    };
    let (_, _, one) = call(&router, get("/api/zones/static-zone/records")).await;
    let (_, _, other) = call(&router, get("/api/zones/off-zone/records")).await;
    assert_ne!(version(&one), version(&other));
    let stale = format!(
        "/api/zones/off-zone/records?limit=1&from=1&version={}",
        version(&one)
    );
    let (status, _, body) = call(&router, get(&stale)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

/// The version of the records follows the journal of the zone: a frozen zone has another
/// version than a zone that took no transaction, and a record that an ACME challenge adds
/// moves the version and shows in the records. A page after it with the version before is a
/// 409.
#[tokio::test]
async fn the_version_follows_the_journal() {
    let (_dir, router, manager) = four_zones_with_manager();
    let version = |body: &str| {
        let page: serde_json::Value = serde_json::from_str(body).unwrap();
        page["version"].as_str().unwrap().to_owned()
    };
    let (_, _, frozen) = call(&router, get("/api/zones/frozen-zone/records")).await;
    let (_, _, before) = call(&router, get("/api/zones/static-zone/records")).await;
    assert_ne!(version(&frozen), version(&before));

    let node = "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                acme_challenge = \"dns-01\"\nacme_names = [\"static.test\"]\n";
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("dns-01").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: config::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                // The zone of the record answers every address, as the authority asks from
                // the internet and the default of query_from holds the private ranges alone.
                payload: config::Payload::Batch(vec![
                    config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("node.toml"),
                        content: node.into(),
                    },
                    config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("server.toml"),
                        content: "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n".into(),
                    },
                ]),
            },
            UnixSeconds::new(400),
        )
        .unwrap();
    let (_, _, moved) = call(&router, get("/api/zones/static-zone/records")).await;
    let value = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
    let snapshot = manager.live().unwrap().snapshot();
    let record = config::command::acme::AcmeRecord::add(&snapshot, "static.test", value).unwrap();
    let outcome = manager.zones().submit_acme_record(
        record,
        tadoru_core::acme::acme_id(),
        UnixSeconds::new(500),
    );
    assert_eq!(outcome, tadoru_core::acme::AcmeOutcome::Applied);
    let (status, tag, after) = call(&router, get("/api/zones/static-zone/records")).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_ne!(version(&after), version(&moved), "the version stayed");
    let stale = format!(
        "/api/zones/static-zone/records?limit=2&from=2&version={}",
        version(&moved)
    );
    let (status, _, body) = call(&router, get(&stale)).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a page joined two versions: {body}"
    );
    let current = format!(
        "/api/zones/static-zone/records?limit=2&from=2&version={}",
        version(&after)
    );
    let (status, _, body) = call(&router, get(&current)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(tag.unwrap(), format!("\"{}\"", version(&after)));
    assert!(
        after.contains(&format!(
            "_acme-challenge.static.test. 60 IN TXT \\\"{value}\\\""
        )),
        "{after}"
    );
}

/// A walk through the pages of one zone goes on where another zone changes: a revision that
/// turns another zone off moves no version of this one, so its next page is no 409. Review
/// found the version moving at every revision.
#[tokio::test]
async fn a_change_of_another_zone_moves_no_version() {
    let (_dir, router, manager) = four_zones_with_manager();
    let version = |body: &str| {
        let page: serde_json::Value = serde_json::from_str(body).unwrap();
        page["version"].as_str().unwrap().to_owned()
    };
    let (_, _, first) = call(&router, get("/api/zones/static-zone/records?limit=1")).await;
    let revision = manager.generations().current().unwrap();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("other-off").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/dynamic-zone/zone.toml"),
                    content: "name = \"dynamic.test\"\nkind = \"primary\"\nenabled = false\n"
                        .into(),
                },
            },
            UnixSeconds::new(400),
        )
        .unwrap();
    assert_ne!(manager.generations().current().unwrap(), revision);
    let next = format!(
        "/api/zones/static-zone/records?limit=1&from=1&version={}",
        version(&first)
    );
    let (status, _, body) = call(&router, get(&next)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(version(&body), version(&first));
}

/// The export of a zone is master file text that reads back into the zone, with its record
/// turned off as an `;off` line, and the version as its entity tag.
#[tokio::test]
async fn the_export_reads_back() {
    let (_dir, router) = four_zones();
    let response = router
        .clone()
        .oneshot(get("/api/zones/static-zone/export"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/dns");
    assert!(response.headers().contains_key(header::ETAG));
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains(";off "), "{text}");
    let zone = zone::Zone::read(
        zone::ZoneId::new("static-zone").unwrap(),
        dns_proto::Name::from_text("static.test").unwrap(),
        &text,
    )
    .unwrap();
    assert_eq!(zone.records(), 4);
    assert_eq!(zone.turned_off().len(), 1);
}

/// A settled zone whose view lacks an input of its version answers a 503 on the records and
/// the export that says so, and not that an update did not settle.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_zone_with_no_inputs_of_its_version_is_a_503_that_says_so() {
    let (_dir, router, manager) = four_zones_with_manager();
    let view = manager.zones().zone_view().unwrap();
    config::publish_view_for_tests(
        &manager,
        config::command::view::ZoneView::for_tests(
            Arc::clone(&view.snapshot),
            Ok(view.zones().unwrap().clone()),
            None,
        ),
    );
    for route in ["records", "export"] {
        let path = format!("/api/zones/static-zone/{route}");
        let (status, _, body) = call(&router, get(&path)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        assert!(body.contains("lacks one of its inputs"), "{path}: {body}");
        assert!(!body.contains("did not settle"), "{path}: {body}");
    }
}

/// A view whose states do not read, such as one whose revision has no record that reads,
/// answers a 503 problem on both routes, never a healthy zone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn states_that_do_not_read_are_a_503() {
    let (_dir, router, manager) = four_zones_with_manager();
    let snapshot = manager.zones().zone_view().unwrap().snapshot.clone();
    config::publish_view_for_tests(
        &manager,
        config::command::view::ZoneView::for_tests(
            snapshot,
            Err(config::command::view::ZonesUnread::NoRecord {
                revision: tadoru_core::Revision::new(3),
            }),
            None,
        ),
    );
    for path in [
        "/api/zones",
        "/api/zones/static-zone",
        "/api/zones/static-zone/records",
        "/api/zones/static-zone/export",
    ] {
        let response = router.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json",
            "{path}"
        );
    }
    // The detail is the words of the cause behind the words of the answer, and nothing else.
    let (_, _, body) = call(&router, get("/api/zones")).await;
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        problem["detail"],
        "the state of the zones is not known: revision 3 has no record that reads, so the \
         state of its zones is not known"
    );
}

/// The records and the export of a zone whose last update did not settle, or of a zone
/// stopped for its journal, are a 503: the records that such a zone serves are not known.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_unsettled_or_stopped_zone_has_no_records_to_read() {
    let (_dir, router, manager) = four_zones_with_manager();
    let view = manager.zones().zone_view().unwrap();
    let mut statuses = view.zones().unwrap().clone();
    let unsettled = zone::ZoneId::new("dynamic-zone").unwrap();
    statuses.get_mut(&unsettled).unwrap().head = config::command::view::ZoneHead::Unsettled;
    let mut snapshot = (*view.snapshot).clone();
    let stopped = zone::ZoneId::new("static-zone").unwrap();
    // The status of a zone that the snapshot holds stopped, as the view builds it.
    let status = statuses.get_mut(&stopped).unwrap();
    status.stopped = true;
    status.serving = Some((config::ZoneState::Stopped, Arc::from("its journal is lost")));
    snapshot.zones = Arc::new(
        snapshot
            .zones
            .with_stopped(&[(stopped, Arc::from("its journal is lost"))]),
    );
    config::publish_view_for_tests(
        &manager,
        config::command::view::ZoneView::for_tests(Arc::new(snapshot), Ok(statuses), Some(&view)),
    );
    for zone in ["dynamic-zone", "static-zone"] {
        for route in ["records", "export"] {
            let path = format!("/api/zones/{zone}/{route}");
            let (status, _, body) = call(&router, get(&path)).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        }
    }
    let (status, _, body) = call(&router, get("/api/zones/off-zone/records")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A record of a type that the reader of a zone file takes in the generic form alone, MB here,
/// comes out in that form, served or turned off, so each line reads back into its record.
#[tokio::test]
async fn a_record_of_a_generic_type_reads_back() {
    let (_dir, router, manager) = four_zones_with_manager();
    let records = "$TTL 300\n@ SOA ns admin ( 7 3600 600 604800 300 )\n@ NS ns\n\
                   ns A 192.0.2.1\nmail TYPE7 \\# 9 026e73047465737400\n\
                   ;off old TYPE7 \\# 9 026e73047465737400\n";
    let file = |name: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/generic-zone/{name}")),
        content: content.into(),
    };
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("generic-zone").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    file("zone.toml", "name = \"generic.test\"\nkind = \"primary\"\n"),
                    file("records.zone", records),
                ]),
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    let (status, _, body) = call(&router, get("/api/zones/generic-zone/records")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: serde_json::Value = serde_json::from_str(&body).unwrap();
    let lines: Vec<(String, bool)> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| {
            (
                line["record"].as_str().unwrap().to_owned(),
                line["off"].as_bool().unwrap(),
            )
        })
        .collect();
    let generic: Vec<&(String, bool)> = lines
        .iter()
        .filter(|(line, _)| line.contains("MB"))
        .collect();
    assert_eq!(generic.len(), 2, "{lines:?}");
    // The lines as they come, the records turned off as their `;off` lines, read back as a
    // zone: the same records, the same records turned off.
    let mut text = String::new();
    for (line, off) in &lines {
        if *off {
            text.push_str(";off ");
        }
        text.push_str(line);
        text.push('\n');
    }
    let read = zone::Zone::read(
        zone::ZoneId::new("generic-zone").unwrap(),
        dns_proto::Name::from_text("generic.test").unwrap(),
        &text,
    )
    .unwrap_or_else(|error| panic!("{text}: {error}"));
    assert_eq!(read.records(), lines.iter().filter(|(_, off)| !off).count());
    assert_eq!(read.turned_off().len(), 1);
}

/// The schema declares the three parameters of a page as optional query parameters.
#[test]
fn the_parameters_of_a_page_are_optional_query_parameters() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let parameters = document["paths"]["/api/zones/{id}/records"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .clone();
    for name in ["from", "limit", "version"] {
        let parameter = parameters
            .iter()
            .find(|parameter| parameter["name"] == name)
            .unwrap_or_else(|| panic!("no parameter {name}"));
        assert_eq!(parameter["in"], "query", "{name}");
        assert_ne!(parameter["required"], true, "{name}");
    }
}

/// The schema declares the counts, the serving state, the serial, the stub, the ANAME owners
/// and the replication of a row as optional and never null.
#[test]
fn the_optional_fields_of_a_row_are_never_null() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let row = &document["components"]["schemas"]["ZoneRow"];
    let required: Vec<&str> = row["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field.as_str().unwrap())
        .collect();
    for field in [
        "records",
        "records_off",
        "serving",
        "serial",
        "stub",
        "anames",
        "replication",
        "ns_ttl",
    ] {
        assert!(!required.contains(&field), "{field} is required");
        let schema = &row["properties"][field];
        assert!(
            !schema.to_string().contains("null"),
            "{field} is nullable: {schema}"
        );
    }
}

/// Each field of `replication` is required and nullable in the structure of the schema, so a
/// client generated from it tells `null`, which takes what `[zones]` names, from a value. The
/// table holds `allow`, never null, and a rule holds `from`, `key`, `client_certificate`, or more
/// than one, so none of them is required alone, and `encrypted` is always there. Control:
/// `#[schema(nullable = false)]` on a field fails it.
#[test]
fn the_fields_of_replication_are_required_and_nullable() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    let row = &schemas["ReplicationRow"];
    let required = |schema: &serde_json::Value| -> Vec<String> {
        schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field.as_str().unwrap().to_owned())
            .collect()
    };
    for field in ["transfer", "notify"] {
        assert!(required(row).iter().any(|name| name == field), "{row}");
        let schema = &row["properties"][field];
        assert!(crate::reference::nullable(schema), "{field}: {schema}");
    }
    let table = &schemas["TransferRow"];
    assert_eq!(required(table), ["allow"]);
    assert!(!crate::reference::nullable(&table["properties"]["allow"]));
    let rule = &schemas["TransferRuleRow"];
    // `encrypted` is always in the answer, and the conditions are there where the rule names them.
    assert_eq!(required(rule), ["encrypted"], "{rule}");
    for field in ["from", "key", "encrypted", "client_certificate"] {
        assert!(
            !crate::reference::nullable(&rule["properties"][field]),
            "{field}: {rule}"
        );
    }
    // A rule of a profile has neither of the two until a profile takes them.
    let profile = &schemas["ProfileRuleRow"];
    assert!(
        profile["required"].as_array().is_none_or(Vec::is_empty),
        "{profile}"
    );
    let fields: Vec<&String> = profile["properties"].as_object().unwrap().keys().collect();
    assert_eq!(fields, ["from", "key"], "{profile}");
}

/// `set` of `ns_ttl` is required and nullable in the schema, so a client tells an inherited
/// zone (`null`) from an override, and `in_force` is a required number. Break:
/// `#[schema(nullable = false)]` on `set`, or `in_force` as an `Option`.
#[test]
fn the_fields_of_ns_ttl_are_required_and_set_is_nullable() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let row = &document["components"]["schemas"]["NsTtlRow"];
    let required: Vec<&str> = row["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field.as_str().unwrap())
        .collect();
    assert_eq!(required, ["set", "in_force"], "{row}");
    assert!(crate::reference::nullable(&row["properties"]["set"]));
    assert!(!crate::reference::nullable(&row["properties"]["in_force"]));
}

/// A zone without `record_expiry` can hold an expiry time all the same: the replay of a journal
/// frame keeps the time of its note whatever the key. The page then gives the comment of the
/// record and no `expires_at`. Break: the expiry time read with no check of the key.
#[test]
fn a_time_of_the_journal_in_a_zone_without_the_key_is_no_expires_at() {
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("example.test.").unwrap(),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
         ns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80\n",
    )
    .unwrap();
    assert!(!zone.record_expiry());
    let www = dns_proto::Record::new(
        dns_proto::Name::from_text("www.example.test.").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(60).unwrap(),
        dns_proto::RData::A([192, 0, 2, 80].into()),
    );
    let notes = zone::Notes::new(
        zone::RecordComment::new("the web"),
        zone::Expiry::new(1_900_000_000),
    );
    let change = zone::Change::default()
        .with_notes(vec![zone::journal::Noted {
            record: www.clone(),
            notes,
        }])
        .unwrap();
    let frame = zone::journal::Transaction::change(
        1,
        (Serial::new(1), Serial::new(1)),
        220,
        [1; 16],
        &change,
    )
    .unwrap();
    let replayed = zone.replay(&frame).unwrap();
    assert_eq!(
        replayed.expiry_of(&www).map(zone::Expiry::get),
        Some(1_900_000_000),
        "the zone holds the time of the journal"
    );
    let lines: Vec<super::RecordLine> = super::lines_of(&replayed)
        .into_iter()
        .map(|line| line.timed(&replayed, None))
        .collect();
    let line = lines
        .iter()
        .find(|line| line.record.starts_with("www.example.test."))
        .unwrap();
    assert_eq!(line.comment.as_deref(), Some("the web"));
    assert_eq!(line.expires_at, None);
}

/// A zone with no copy, as a secondary is before its first transfer, shows no serial and no count
/// of records: its SOA is a stand-in that it never served. It is served `unloaded`, with the words
/// of a secondary in place of the word of its stop. Break: the serial read from the SOA of the
/// zone, which gives the serial of the stand-in, or the stop named `stopped`.
#[test]
fn a_zone_with_no_copy_shows_no_serial() {
    let zone = zone::Zone::unloaded(
        zone::ZoneId::new("copy").unwrap(),
        dns_proto::Name::from_text("copy.test.").unwrap(),
    );
    let row = super::row_of(
        &zone,
        super::ZoneKind::Secondary,
        Some((config::ZoneState::Stopped, zone::Zone::UNLOADED)),
    );
    assert_eq!(row.serial, None);
    assert_eq!((row.records, row.records_off), (None, None));
    assert_eq!(row.served_serial, None);
    assert_eq!(row.serving, Some(crate::routes::ZoneState::Unloaded));
    assert_eq!(
        row.reason.as_deref(),
        Some(crate::zone_secondary::UNLOADED_WORDS)
    );
    // A primary stopped with the same word keeps the word: only a secondary names the stop.
    let primary = super::row_of(
        &zone,
        super::ZoneKind::Primary,
        Some((config::ZoneState::Stopped, zone::Zone::UNLOADED)),
    );
    assert_eq!(primary.serving, Some(crate::routes::ZoneState::Stopped));
    assert_eq!(primary.reason.as_deref(), Some(zone::Zone::UNLOADED));
}

/// A secondary zone serves the signed version that its primary made, so its row says `signed`. Breaks:
/// only a zone that this server signs reads as signed. A zone with no signature reads as signed.
#[test]
fn a_secondary_with_a_signed_copy_is_signed() {
    let id = zone::ZoneId::new("copy").unwrap();
    let name = dns_proto::Name::from_text("copy.test.").unwrap();
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let plain = zone::Zone::read(id.clone(), name.clone(), text).unwrap();
    let signed = |zone: &zone::Zone| super::row_of(zone, super::ZoneKind::Secondary, None).signed;
    assert!(!signed(&plain));
    let records = zone::fixtures::signed_copy(&plain, &[zone::fixtures::CopyChain::Nsec], 1);
    let copy = zone::copy::Copy::whole_signed(id, name, records).unwrap();
    assert!(signed(&copy.into_zone()));
}
