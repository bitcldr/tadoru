use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use config::command::ParentKind;
use config::{DsState, DsWait, Payload, ShownState};
use dns_proto::{Algorithm, DigestType, Ds};
use serde_json::{Value, json};
use state::Grants;
use tadoru_core::ParentShowed;
use tadoru_core::rights::Level;
use tadoru_core::{Role, SigningLooks};

use super::super::answered;
use super::super::tests::bare;
use super::*;
use crate::guard::zone_tests::{limited_with, on};
use crate::zones::tests::four_zones_state;

pub(in crate::zone_signing) const DEFAULT: &str = "198.51.100.1:53";
const GONE: &str = "198.51.100.9:53";

pub(in crate::zone_signing) struct Place {
    _dir: tempfile::TempDir,
    pub(in crate::zone_signing) state: ApiState,
    manager: std::sync::Arc<config::ConfigManager>,
    saves: std::cell::Cell<u32>,
}

/// Four zones, a NOTIFY target in `[zones]`, and a look at `static.test` that five servers did not
/// confirm: one for each origin, and one NOTIFY target that no list names.
pub(in crate::zone_signing) fn place() -> Place {
    let (dir, mut state, manager) = four_zones_state(Role::Operator);
    let one = |server: &str, doubt, origin| UnconfirmedServer {
        of: ZoneServer {
            server: server.parse().unwrap(),
            origin,
            from_settings: false,
        },
        doubt,
    };
    let look = ZoneLook {
        apex: String::from("static.test."),
        key_file: [7; 32],
        at: UnixSeconds::new(500),
        whole: true,
        unconfirmed: vec![
            one(DEFAULT, ServerDoubt::OtherKeys, ServerOrigin::NotifyTarget),
            one(GONE, ServerDoubt::OtherSigner, ServerOrigin::NotifyTarget),
            one(
                "192.0.2.1:53",
                ServerDoubt::Behind,
                ServerOrigin::Delegation,
            ),
            one(
                "[2001:db8::2]:53",
                ServerDoubt::Changing,
                ServerOrigin::NsSet,
            ),
            one("192.0.2.3:53", ServerDoubt::Silent, ServerOrigin::History),
        ],
        cut: false,
        rollover: None,
        parent: tadoru_core::ParentShowed::Unknown,
        sources: tadoru_core::LookSources::default(),
        asked_parent: tadoru_core::AskedParent::Public,
        step: None,
    };
    let looks = SigningLooks {
        zones: [(String::from("static-zone"), look)].into(),
        ..SigningLooks::default()
    };
    let looks = std::sync::Arc::new(config::LooksReport::new(looks));
    state.signing_looks = Some(looks);
    let place = Place {
        _dir: dir,
        state,
        manager,
        saves: std::cell::Cell::new(0),
    };
    place.defaults(&format!("notify = [\"{DEFAULT}\"]\n"));
    place
}

impl Place {
    fn save(&self, path: &str, content: String) {
        let path = std::path::PathBuf::from(path);
        let payload = match self._dir.path().join("config").join(&path).exists() {
            true => Payload::ReplaceFile { path, content },
            false => Payload::CreateFile { path, content },
        };
        let made = self.saves.get();
        self.saves.set(made + 1);
        let command = config::Command {
            id: config::CommandId::new(format!("save-{made}")).unwrap(),
            origin: tadoru_core::ChangeOrigin::Api {
                user: "tester".into(),
            },
            authority: tadoru_core::rights::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        let now = UnixSeconds::new(400 + i64::from(made));
        self.manager.submit(command, now).unwrap();
    }

    fn defaults(&self, keys: &str) {
        self.save("server.toml", format!("[zones]\n{keys}"));
    }

    /// `server.toml` with `text` alone.
    pub(in crate::zone_signing) fn server(&self, text: &str) {
        self.save("server.toml", text.to_owned());
    }

    pub(in crate::zone_signing) fn own(&self, keys: &str) {
        let text = format!("name = \"static.test\"\nkind = \"primary\"\n{keys}");
        self.save("zones/static-zone/zone.toml", text);
    }

    pub(in crate::zone_signing) async fn caller(&self, grants: &Grants) -> Caller {
        let (token, _) = limited_with(&self.state, grants);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let client = crate::guard::Client(None, None, false);
        let now = crate::routes::now_seconds;
        crate::auth::reader(&self.state, &headers, client, Needs::Own, now)
            .await
            .unwrap()
    }

    /// The last look in the answer for `caller`, with one record that waits for `wait`.
    fn answer(&self, caller: &Caller, wait: DsWait) -> Result<Value, Problem> {
        let id = zone::ZoneId::new("static-zone").unwrap();
        let ds = Ds::new(7, Algorithm::new(13), DigestType::SHA256, vec![1; 32]);
        let mut shown = bare("static.test", ShownState::Signed);
        shown.ds = vec![(ds, DsState::Wait(wait))];
        shown.key_file = Some([7; 32]);
        let answer = answered(&self.state, caller, (&id, &shown), UnixSeconds::new(500))?;
        Ok(serde_json::to_value(answer).unwrap()["ds"][0]["wait"]["last_look"].take())
    }

    /// The servers that `caller` sees, and how many are withheld.
    fn seen(&self, caller: &Caller) -> (Vec<String>, Option<u64>) {
        let look = self.answer(caller, DsWait::Servers(None)).unwrap();
        let servers = look["unconfirmed"].as_array().unwrap().iter();
        let servers = servers.map(|one| one["server"].as_str().unwrap().to_owned());
        (servers.collect(), look["withheld"].as_u64())
    }
}

pub(in crate::zone_signing) fn zone_and_resolver() -> Grants {
    let apex = dns_proto::Name::from_text("static.test").unwrap();
    Grants::new([(Section::Resolver, Level::View)], [(apex, Level::View)]).unwrap()
}

const PUBLIC: [&str; 2] = ["192.0.2.1:53", "[2001:db8::2]:53"];
/// The server that only the last days name.
const OLD: &str = "192.0.2.3:53";

/// An account that can view the zone alone gets no address of `[zones]` and none that only the last days name,
/// only a count. One that can also view the resolver gets both. An address that no list in force names is
/// counted for both accounts.
/// Breaks: the right on the resolver is not asked. An address with no known source is shown.
#[tokio::test]
async fn an_address_of_the_server_settings_needs_their_right() {
    let place = place();
    let zone_alone = place.caller(&on("static.test", Level::View)).await;
    let look = place.answer(&zone_alone, DsWait::Servers(None)).unwrap();
    let row = |server: &str, reason: &str, origin: &str| json!({"server": server, "reason": reason, "origin": origin});
    assert_eq!(
        look,
        json!({
            "at": 500,
            "whole": true,
            "unconfirmed": [
                row(PUBLIC[0], "behind", "delegation"),
                row(PUBLIC[1], "changing", "ns"),
            ],
            "more": false,
            "withheld": 3,
        })
    );
    let both = place.caller(&zone_and_resolver()).await;
    let look = place.answer(&both, DsWait::Servers(None)).unwrap();
    assert_eq!(look["unconfirmed"][0], row(DEFAULT, "other_keys", "notify"));
    assert_eq!(look["unconfirmed"].as_array().unwrap().len(), 4);
    assert_eq!(look["unconfirmed"][3], row(OLD, "silent", "history"));
    assert_eq!(look["withheld"], 1);
}

/// The lists in force at the read decide, not those of the look. A list of the zone itself is enough,
/// also for an address that `[zones]` names too. An address that left each list is shown to nobody.
/// Breaks: the source of the look counts. `[zones]` hides an address that the zone names.
#[tokio::test]
async fn the_settings_of_the_read_decide() {
    let place = place();
    let zone_alone = place.caller(&on("static.test", Level::View)).await;
    let both = place.caller(&zone_and_resolver()).await;
    let with = |server: &str| {
        let mut servers = vec![server.to_owned()];
        servers.extend(PUBLIC.map(String::from));
        servers
    };
    place.own(&format!("notify = [\"{DEFAULT}\"]\n"));
    assert_eq!(place.seen(&zone_alone), (with(DEFAULT), Some(2)));
    place.own(&format!("notify = [\"{GONE}\"]\n"));
    assert_eq!(place.seen(&zone_alone), (with(GONE), Some(2)));
    assert_eq!(place.seen(&both).1, None);
    place.own("");
    place.defaults("notify = []\n");
    let mut public: Vec<String> = PUBLIC.map(String::from).into();
    assert_eq!(place.seen(&zone_alone), (public.clone(), Some(3)));
    public.push(String::from(OLD));
    assert_eq!(place.seen(&both), (public, Some(2)));
}

/// An account that cannot view the zone gets the answer of a zone that is not there, also where it lost
/// the right while the read ran. Break: the zone is not asked again.
#[tokio::test]
async fn an_account_with_no_right_on_the_zone_gets_no_server() {
    let place = place();
    let other = place.caller(&on("dynamic.test", Level::View)).await;
    let refused = place.answer(&other, DsWait::Servers(None)).unwrap_err();
    assert_eq!(refused.into_response().status(), StatusCode::NOT_FOUND);
}

/// Only a record that waits for a server names servers, and only by a look at this zone with this key
/// file. Breaks: another reason has the look. The apex or the key file is not compared.
#[tokio::test]
async fn only_a_wait_for_a_server_has_the_look() {
    let mut place = place();
    let caller = place.caller(&on("static.test", Level::View)).await;
    let has = |wait| !place.answer(&caller, wait).unwrap().is_null();
    assert!(has(DsWait::Servers(None)) && has(DsWait::ServerList));
    for wait in [
        DsWait::KeyChange,
        DsWait::ParentRouted,
        DsWait::OtherKey,
        DsWait::NotServed,
    ] {
        assert!(!has(wait), "{wait:?}");
    }
    type Edit = fn(&mut ZoneLook);
    let edits: [(Edit, bool); 3] = [
        (|_| {}, true),
        (|look| look.apex = String::from("moved.test."), false),
        (|look| look.key_file = [8; 32], false),
    ];
    let before = SigningLooks::clone(&place.state.signing_looks.as_ref().unwrap().load());
    for (number, (edit, is_there)) in edits.into_iter().enumerate() {
        let mut looks = before.clone();
        edit(looks.zones.get_mut("static-zone").unwrap());
        let looks = std::sync::Arc::new(config::LooksReport::new(looks));
        place.state.signing_looks = Some(looks);
        let look = place.answer(&caller, DsWait::ServerList).unwrap();
        assert_eq!(!look.is_null(), is_there, "{number}");
    }
}

/// What the look saw at the parent is in the answer for a name whose parent the looks ask. Another
/// name reads as `unknown`, and a look at another key file says nothing. No address comes with it.
/// Breaks: the word of an old look stands for a routed name. The tags are left out.
#[tokio::test]
async fn the_answer_says_what_the_parent_showed() {
    let place = place();
    let caller = place.caller(&zone_and_resolver()).await;
    let looks = place.state.signing_looks.clone().unwrap();
    let mut held = SigningLooks::clone(&looks.load());
    held.zones.get_mut("static-zone").unwrap().parent = ParentShowed::ThisKey(vec![7, 9]);
    let mut state = place.state.clone();
    state.signing_looks = Some(std::sync::Arc::new(config::LooksReport::new(held)));
    let id = zone::ZoneId::new("static-zone").unwrap();
    let parent = |kind, key_file| {
        let mut shown = bare("static.test", ShownState::Signed);
        shown.key_file = Some(key_file);
        shown.parent_kind = kind;
        let answer = answered(&state, &caller, (&id, &shown), UnixSeconds::new(500)).unwrap();
        serde_json::to_value(answer).unwrap()["parent"].take()
    };
    assert_eq!(
        parent(Some(ParentKind::Public), [7; 32]),
        serde_json::json!({"at": 500, "seen": "this_key", "tags": [7, 9]})
    );
    for kind in [Some(ParentKind::Routed), Some(ParentKind::LocalUse), None] {
        assert_eq!(
            parent(kind, [7; 32]),
            serde_json::json!({"at": 500, "seen": "unknown"})
        );
    }
    assert_eq!(parent(Some(ParentKind::Public), [8; 32]), Value::Null);
}
