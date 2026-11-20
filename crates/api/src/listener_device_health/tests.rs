//! The field `listener_devices` of the full health: its JSON for each state, its schema, and who
//! gets it (task 18b, reviews DH-P-003 and DH-P-006).

use super::*;
use serde_json::json;
use tadoru_core::{DeviceState, ListenEntry};
use utoipa::OpenApi as _;

/// A GET of `/api/health` on `router`, with `headers`: the status and the body.
async fn health_of(
    router: &axum::Router,
    headers: &[(&str, String)],
) -> (axum::http::StatusCode, String) {
    let mut request = axum::http::Request::builder().uri("/api/health");
    for (name, value) in headers {
        request = request.header(*name, value.as_str());
    }
    let (status, _, body) =
        crate::zones::tests::call(router, request.body(axum::body::Body::empty()).unwrap()).await;
    (status, body)
}

/// The state of `state`, with `faults` published as the binary publishes them.
fn with_faults(state: crate::ApiState, faults: Vec<DeviceFault>) -> crate::ApiState {
    crate::ApiState {
        listener_devices: Some(crate::Published::new(std::sync::Arc::new(
            arc_swap::ArcSwap::from_pointee(faults),
        ))),
        ..state
    }
}

/// An entry of `list` for `entry`, with its live sockets and its states.
fn fault(
    list: ListenList,
    entry: &str,
    sockets: (usize, usize),
    states: Vec<(DeviceHeld, (usize, usize))>,
    restart: Option<&str>,
) -> DeviceFault {
    let counts = |(udp, tcp)| SocketCounts { udp, tcp };
    DeviceFault {
        list,
        entry: ListenEntry::parse(entry, 53).unwrap(),
        restart: restart.map(|text| ListenEntry::parse(text, 53).unwrap()),
        sockets: counts(sockets),
        states: states
            .into_iter()
            .map(|(held, sockets)| DeviceState {
                held,
                sockets: counts(sockets),
            })
            .collect(),
    }
}

/// Two listeners: one with a socket of each state but `renamed`, and one renamed with and
/// without a device of its name.
fn faults() -> Vec<DeviceFault> {
    vec![
        fault(
            ListenList::Listen,
            "192.0.2.1:53@wg0",
            (4, 1),
            vec![
                (DeviceHeld::Gone { index: 7 }, (0, 1)),
                (DeviceHeld::MadeAgain { index: 7, named: 9 }, (2, 0)),
            ],
            Some("192.0.2.1:53@wg1"),
        ),
        fault(
            ListenList::QuicListen,
            "[2001:db8::1]:853@vrf-blue",
            (1, 0),
            vec![
                (
                    DeviceHeld::Renamed {
                        index: 5,
                        name: String::from("vrf-red"),
                        named: Some(6),
                    },
                    (1, 0),
                ),
                (
                    DeviceHeld::Renamed {
                        index: 8,
                        name: String::from("vrf-green"),
                        named: None,
                    },
                    (1, 0),
                ),
            ],
            None,
        ),
    ]
}

/// The field of [`faults`], written by hand: `named` with `made_again` and with `renamed` where a
/// device has the name, `name` with `renamed` alone, and `restart` where the entry has one.
fn expected() -> serde_json::Value {
    json!([
        {
            "listener": "192.0.2.1:53@wg0",
            "setting": "listen",
            "sockets": {"udp": 4, "tcp": 1},
            "states": [
                {"state": "gone", "index": 7, "sockets": {"udp": 0, "tcp": 1}},
                {"state": "made_again", "index": 7, "named": 9, "sockets": {"udp": 2, "tcp": 0}},
            ],
            "restart": "192.0.2.1:53@wg1",
        },
        {
            "listener": "[2001:db8::1]:853@vrf-blue",
            "setting": "quic_listen",
            "sockets": {"udp": 1, "tcp": 0},
            "states": [
                {"state": "renamed", "index": 5, "named": 6, "name": "vrf-red",
                 "sockets": {"udp": 1, "tcp": 0}},
                {"state": "renamed", "index": 8, "name": "vrf-green",
                 "sockets": {"udp": 1, "tcp": 0}},
            ],
        },
    ])
}

/// With published faults, a TCP door with no credential gives `{"live":true}` alone, a credential
/// that proves nobody gives 401 and no field, and a Viewer credential and the socket give the
/// field as written by hand. With no fault, or with nothing published, the key is absent.
/// Break: give the field to the answer with no credential, or swap `index` and `named`.
#[tokio::test]
async fn a_listener_whose_sockets_lose_their_device_is_in_the_full_health() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(tadoru_core::Role::Viewer);
    let published = with_faults(state.clone(), faults());
    let tcp = crate::testing::router(published.clone(), crate::Door::Api);
    let (status, body) = health_of(&tcp, &[]).await;
    assert_eq!(
        (status, body.as_str()),
        (axum::http::StatusCode::OK, r#"{"live":true}"#)
    );
    let wrong = [("authorization", String::from("Bearer not-a-token"))];
    let (status, body) = health_of(&tcp, &wrong).await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.contains("listener_devices"), "{body}");
    assert!(!body.contains("vrf-red"), "{body}");

    let bearer = [("authorization", format!("Bearer {viewer}"))];
    let socket = crate::testing::router(published, crate::Door::Socket);
    for (router, headers) in [(&tcp, &bearer[..]), (&socket, &[][..])] {
        let (status, body) = health_of(router, headers).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["listener_devices"], expected(), "{health}");
    }

    for quiet in [with_faults(state.clone(), Vec::new()), state] {
        let (status, body) =
            health_of(&crate::testing::router(quiet, crate::Door::Socket), &[]).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert!(!body.contains("listener_devices"), "{body}");
    }
}

/// The schema: the keys that each entry and each state always carry are required, the optional
/// ones are not and are never null, and the two closed sets hold their words, written by hand.
/// Break: drop `nullable = false` from one field, or rename a word.
#[test]
fn the_schema_of_the_field_says_what_is_always_there() {
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    let required = |name: &str| {
        let mut keys: Vec<String> = schemas[name]["required"]
            .as_array()
            .unwrap_or_else(|| panic!("{name} has no required keys"))
            .iter()
            .map(|key| key.as_str().unwrap().to_owned())
            .collect();
        keys.sort();
        keys
    };
    assert_eq!(
        required("ListenerDeviceHealth"),
        ["listener", "setting", "sockets", "states"]
    );
    assert_eq!(
        required("ListenerDeviceStateHealth"),
        ["index", "sockets", "state"]
    );
    assert_eq!(required("SocketCountsHealth"), ["tcp", "udp"]);
    for (name, field) in [
        ("ListenerDeviceHealth", "restart"),
        ("ListenerDeviceStateHealth", "named"),
        ("ListenerDeviceStateHealth", "name"),
    ] {
        let schema = &schemas[name]["properties"][field];
        assert!(schema.is_object(), "{name}.{field}: {schema}");
        assert!(
            !schema.to_string().contains("null"),
            "{name}.{field} can be null: {schema}"
        );
    }
    assert_eq!(
        schemas["ListenerDeviceState"]["enum"],
        json!(["gone", "made_again", "renamed"])
    );
    assert_eq!(
        schemas["ListenSetting"]["enum"],
        json!([
            "listen",
            "tls_listen",
            "https_listen",
            "http_listen",
            "quic_listen",
            "http3_listen"
        ])
    );
    let health = &schemas["Health"]["properties"]["listener_devices"];
    assert_eq!(health["type"], "array", "{health}");
}

/// Each list gives the word of its setting in `node.toml`, written by hand, for every list.
/// Break: map two lists to one word.
#[test]
fn each_list_gives_the_word_of_its_setting() {
    let words = [
        (ListenList::Listen, "listen"),
        (ListenList::TlsListen, "tls_listen"),
        (ListenList::HttpsListen, "https_listen"),
        (ListenList::HttpListen, "http_listen"),
        (ListenList::QuicListen, "quic_listen"),
        (ListenList::Http3Listen, "http3_listen"),
    ];
    assert_eq!(words.map(|(list, _)| list), ListenList::ALL);
    for (list, word) in words {
        assert_eq!(list.setting(), word);
        assert_eq!(
            serde_json::to_value(ListenSetting::from(list)).unwrap(),
            json!(word)
        );
    }
}
