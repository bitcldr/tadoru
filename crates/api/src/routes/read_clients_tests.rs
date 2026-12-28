//! `GET /api/clients`: the policy, the selectors and the file as JSON, the text, an absent and a
//! damaged file, and who may read it.

use std::path::PathBuf;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use serde_json::json;
use tadoru_core::Role;
use tower::ServiceExt as _;

/// The sources the groups below name.
const BLOCKING: &str = "[[source]]\nid = \"strict\"\nurl = \"https://lists.example.com/a\"\n\
[[source]]\nid = \"extra\"\nurl = \"https://lists.example.com/b\"\n";

/// The file of the house: two groups and three clients, with a comment that only the text keeps.
/// The selectors are written out of order, and one subnet is a bare address.
const FILE: &str = "# the devices of the house\n\
[[group]]\n\
name = \"kids\"\n\
sources = [\"strict\"]\n\
mode = \"nxdomain\"\n\
block = [\"games.example.net\"]\n\
allow = [\"school.example.org\"]\n\
\n\
[[group]]\n\
name = \"guests\"\n\
sources = \"all\"\n\
blocking = false\n\
\n\
[[client]]\n\
name = \"kids-tablet\"\n\
addresses = [\"192.0.2.12\", \"192.0.2.10\"]\n\
subnets = [\"198.51.100.0/24\", \"198.51.100.128/25\", \"203.0.113.9\"]\n\
group = \"kids\"\n\
\n\
[[client]]\n\
name = \"desk\"\n\
addresses = [\"192.0.2.11\"]\n\
\n\
[[client]]\n\
name = \"guest-link\"\n\
arrived_on = [\"10.9.9.53\", \"10.9.9.1\"]\n\
group = \"guests\"\n";

struct Answer {
    status: StatusCode,
    kind: Option<String>,
    tag: Option<String>,
    body: String,
}

impl Answer {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

async fn call(router: &axum::Router, request: Request<Body>) -> Answer {
    let response = router.clone().oneshot(request).await.unwrap();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
    };
    let (status, kind, tag) = (response.status(), header("content-type"), header("etag"));
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    Answer {
        status,
        kind,
        tag,
        body: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

/// A read of `/api/clients`, with these headers, from the socket's own uid where `local` is set.
fn read(method: &str, headers: &[(&str, &str)], local: bool) -> Request<Body> {
    let mut request = Request::builder().method(method).uri("/api/clients");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::empty()).unwrap();
    if local {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    request
}

const TEXT: (&str, &str) = ("accept", "text/plain");

fn running(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

fn submit(manager: &config::ConfigManager, id: &str, payload: config::Payload) {
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(id).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            },
            UnixSeconds::new(200),
        )
        .unwrap();
}

fn replaced(manager: &config::ConfigManager, file: &str, text: &str) {
    let payload = config::Payload::ReplaceFile {
        path: PathBuf::from(file),
        content: text.to_owned(),
    };
    // An id of its own for each write, because a second command with one id is the first one sent
    // again.
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let write = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    submit(manager, &format!("write-{write}"), payload);
}

/// The house: its sources and its clients, each written through the write path, so the snapshot
/// and the generation on disk are of one revision.
fn house(manager: &config::ConfigManager) {
    replaced(manager, "blocking.toml", BLOCKING);
    replaced(manager, "clients.toml", FILE);
}

/// The copy of `clients.toml` in the running generation, made writable for a test that damages it.
fn running_copy(manager: &config::ConfigManager) -> PathBuf {
    let copy = manager
        .generations()
        .directory(Revision::new(running(manager)))
        .join("clients.toml");
    let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&copy, permissions).unwrap();
    copy
}

/// The policy names every client with its group, and every group with the sources it resolves
/// to. The point of the route: "which policy is this machine under" is one read rather than two
/// files and the resolution in a person's head.
#[tokio::test]
async fn the_clients_answer_names_every_group_and_what_it_uses() {
    let (_dir, state, manager, token) = crate::testing::served();
    house(&manager);
    let router = crate::testing::router(state, crate::Door::Api);
    let bearer = format!("Bearer {token}");

    let answer = call(&router, read("GET", &[("authorization", &bearer)], false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answered = answer.json();

    // `default` first in both lists, because that is the order the ids number them.
    let clients = answered["clients"].as_array().expect("clients");
    assert_eq!(clients.len(), 4, "{}", answer.body);
    assert_eq!(clients[0]["name"], "default");
    assert_eq!(clients[0]["group"], "default");
    assert_eq!(clients[1]["name"], "kids-tablet");
    assert_eq!(clients[1]["group"], "kids");
    // A client that named no group is in `default`, and the answer says so rather than leaving
    // the field out.
    assert_eq!(clients[2]["name"], "desk");
    assert_eq!(clients[2]["group"], "default");

    let groups = answered["groups"].as_array().expect("groups");
    assert_eq!(groups.len(), 3, "{}", answer.body);
    // The default group nothing declared: every source, and no entries of its own.
    assert_eq!(groups[0]["name"], "default");
    assert_eq!(groups[0]["sources"], "all");
    assert_eq!(groups[0]["resolved_sources"], json!(["strict", "extra"]));
    assert_eq!(groups[0]["blocking"], true);
    assert_eq!(groups[0]["blocks"], 0);
    // No mode of its own, so the `blocking.toml` answer applies and the field is absent. `get`
    // rather than an index, because indexing a missing key also reads as null.
    assert!(groups[0].get("mode").is_none(), "{}", answer.body);

    // The named group resolves to the one source it named, and not to the other one.
    assert_eq!(groups[1]["name"], "kids");
    assert_eq!(groups[1]["sources"], "named");
    assert_eq!(
        groups[1]["resolved_sources"],
        json!(["strict"]),
        "a named list is the list, and `extra` is not in it"
    );
    assert_eq!(groups[1]["blocks"], 1);
    assert_eq!(groups[1]["allows"], 1);
    assert_eq!(groups[1]["mode"], "nxdomain");
    // `nxdomain` answers with no address, so neither address field is there.
    assert!(groups[1].get("block_v4").is_none(), "{}", answer.body);
    assert!(groups[1].get("block_v6").is_none(), "{}", answer.body);

    // `blocking = false` reads as false while the group still names sources. The two are separate
    // keys, and an answer that hid the list would look like `sources = []`.
    assert_eq!(groups[2]["name"], "guests");
    assert_eq!(groups[2]["blocking"], false);
    assert_eq!(groups[2]["sources"], "all");
    assert_eq!(groups[2]["resolved_sources"][1], "extra");
}

/// Each client carries the selectors that pick it, in the order of the table: addresses sorted,
/// subnets longest first, listening addresses sorted. `default` has none. `file` is the file as
/// the revision holds it, and the text is its own bytes with the comment. One tag on both, and a
/// change moves the three together.
#[tokio::test]
async fn the_clients_read_answers_the_selectors_and_the_file() {
    let (_dir, state, manager, token) = crate::testing::served();
    house(&manager);
    let router = crate::testing::router(state, crate::Door::Api);
    let bearer = format!("Bearer {token}");
    let tag = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));

    let answer = call(&router, read("GET", &[("authorization", &bearer)], false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.kind.as_deref(), Some("application/json"));
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
    let answered = answer.json();
    let clients = &answered["clients"];
    for list in ["addresses", "subnets", "arrived_on"] {
        assert_eq!(clients[0][list], json!([]), "default, {list}");
    }
    assert_eq!(clients[1]["addresses"], json!(["192.0.2.10", "192.0.2.12"]));
    // A bare address written in `subnets` is the prefix of one address, the longest, and reads as
    // the address alone.
    assert_eq!(
        clients[1]["subnets"],
        json!(["203.0.113.9", "198.51.100.128/25", "198.51.100.0/24"])
    );
    assert_eq!(clients[1]["arrived_on"], json!([]));
    assert_eq!(clients[2]["addresses"], json!(["192.0.2.11"]));
    assert_eq!(clients[3]["arrived_on"], json!(["10.9.9.1", "10.9.9.53"]));

    // The file keeps what was written: the order, the bare address, the names of the entries.
    let file = &answered["file"];
    assert_eq!(file["client"][0]["name"], "kids-tablet");
    assert_eq!(
        file["client"][0]["addresses"],
        json!(["192.0.2.12", "192.0.2.10"])
    );
    assert_eq!(file["client"][0]["subnets"][2], "203.0.113.9");
    assert_eq!(
        file["client"][2]["arrived_on"],
        json!(["10.9.9.53", "10.9.9.1"])
    );
    assert_eq!(file["group"][0]["block"], json!(["games.example.net"]));
    assert_eq!(file["group"][0]["sources"], json!(["strict"]));
    assert_eq!(file["group"][1]["sources"], "all");
    // A key that an entry leaves out is `null`, and not an empty list.
    assert_eq!(file["client"][1]["name"], "desk");
    assert!(file["client"][1]["subnets"].is_null(), "{}", answer.body);
    // The policy lists `default` and the file does not.
    assert_eq!(file["client"].as_array().map(Vec::len), Some(3));

    let text = call(
        &router,
        read("GET", &[("authorization", &bearer), TEXT], false),
    )
    .await;
    assert_eq!(text.status, StatusCode::OK, "{}", text.body);
    assert_eq!(text.kind.as_deref(), Some("text/plain; charset=utf-8"));
    assert_eq!(text.tag.as_deref(), Some(tag.as_str()));
    assert_eq!(text.body, FILE);

    // A change shows at once in the selectors, the file and the text, with the tag of its revision.
    let moved = FILE.replace("192.0.2.11", "192.0.2.99");
    replaced(&manager, "clients.toml", &moved);
    let tag = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));
    let answer = call(&router, read("GET", &[("authorization", &bearer)], false)).await;
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
    let answered = answer.json();
    assert_eq!(answered["clients"][2]["addresses"], json!(["192.0.2.99"]));
    assert_eq!(
        answered["file"]["client"][1]["addresses"],
        json!(["192.0.2.99"])
    );
    let text = call(
        &router,
        read("GET", &[("authorization", &bearer), TEXT], false),
    )
    .await;
    assert_eq!(text.body, moved);
    assert_eq!(text.tag.as_deref(), Some(tag.as_str()));
}

/// An address mode answers with the addresses, so a caller reads the whole policy. The word
/// alone cannot say which address. Found by review of the first version, which answered the word
/// and dropped the addresses.
#[tokio::test]
async fn a_group_answering_an_address_names_it() {
    let (_dir, state, manager, _token) = crate::testing::served();
    replaced(
        &manager,
        "clients.toml",
        "[[group]]\nname = \"kids\"\nsources = []\nmode = \"address\"\n\
         block_v4 = \"192.0.2.1\"\nblock_v6 = \"2001:db8::1\"\ncname_blocking = false\n\
         canary = false\nprivate_relay = \"block\"\n",
    );
    let router = crate::testing::router(state, crate::Door::Socket);

    let answer = call(&router, read("GET", &[], true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answered = answer.json();
    let kids = &answered["groups"][1];
    assert_eq!(kids["name"], "kids");
    assert_eq!(kids["mode"], "address");
    assert_eq!(kids["block_v4"], "192.0.2.1");
    assert_eq!(kids["block_v6"], "2001:db8::1");
    // `sources = []` is a named list of nothing, which is not the same as `all`.
    assert_eq!(kids["sources"], "named");
    assert_eq!(kids["resolved_sources"], json!([]));
    // The group's own answer about the names inside an answer, and the default group's absence of
    // one. Found by review.
    assert_eq!(kids["cname_blocking"], false, "{}", answer.body);
    // Absent rather than null, which tells "the group wrote nothing" from "the group wrote
    // nothing in particular". Review found `is_null` here, which holds for either.
    let wrote_nothing = |key: &str| {
        !answered["groups"][0]
            .as_object()
            .expect("a group is an object")
            .contains_key(key)
    };
    assert!(wrote_nothing("cname_blocking"), "{}", answer.body);
    // The two built-in answers, in the words the file writes rather than the bool the code checks.
    assert_eq!(kids["canary"], false, "{}", answer.body);
    assert_eq!(kids["private_relay"], "block", "{}", answer.body);
    assert!(
        wrote_nothing("canary") && wrote_nothing("private_relay"),
        "{}",
        answer.body
    );
    // A file with no `[[client]]` answers no `client` key, rather than an empty list that a form
    // would send back as "no clients".
    assert!(answered["file"].get("client").is_none(), "{}", answer.body);
    assert_eq!(answered["file"]["group"][0]["name"], "kids");
}

/// A generation without the file: one `default` client with no selectors, a `file` with no key at
/// all, and empty text, each with the tag.
#[tokio::test]
async fn the_clients_read_of_an_absent_file_is_empty() {
    let (_dir, state, manager, _) = crate::testing::served();
    let path = PathBuf::from("clients.toml");
    if manager
        .file_of(Revision::new(running(&manager)), &path)
        .unwrap()
        .is_some()
    {
        submit(&manager, "gone", config::Payload::DeleteFile { path });
    }
    let router = crate::testing::router(state, crate::Door::Socket);
    let tag = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));

    let answer = call(&router, read("GET", &[], true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
    let answered = answer.json();
    assert_eq!(
        answered["clients"],
        json!([{"name": "default", "group": "default", "addresses": [], "subnets": [], "arrived_on": []}])
    );
    assert_eq!(answered["file"], json!({}));

    let answer = call(&router, read("GET", &[TEXT], true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body, "");
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
}

/// A copy of the file that does not match what was recorded for it fails both answers, because
/// `file` reads the disk. Never a 200 without `file`, which a form would save as no clients. The
/// read before the damage is the control.
#[tokio::test]
async fn a_clients_file_that_does_not_match_its_record_fails_both_answers() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let router = crate::testing::router(state, crate::Door::Socket);
    for headers in [&[][..], &[TEXT][..]] {
        assert_eq!(
            call(&router, read("GET", headers, true)).await.status,
            StatusCode::OK
        );
    }

    let copy = running_copy(&manager);
    std::fs::write(&copy, "# damaged on disk\n").unwrap();

    for headers in [&[][..], &[TEXT][..]] {
        let answer = call(&router, read("GET", headers, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{headers:?}: {}",
            answer.body
        );
        let problem = answer.json();
        assert_eq!(problem["type"], "/problems/storage", "{}", answer.body);
        let detail = problem["detail"].as_str().unwrap();
        assert!(detail.contains("clients.toml of revision"), "{detail}");
        assert!(detail.contains("Roll back"), "{detail}");
        assert!(!detail.contains(&*copy.to_string_lossy()), "{detail}");
    }
}

/// Without its generation, an absent file is not the empty file: both answers are 500.
#[tokio::test]
async fn a_generation_that_is_gone_fails_both_clients_answers() {
    let (_dir, state, manager, _) = crate::testing::served();
    let path = PathBuf::from("clients.toml");
    if manager
        .file_of(Revision::new(running(&manager)), &path)
        .unwrap()
        .is_some()
    {
        submit(&manager, "gone", config::Payload::DeleteFile { path });
    }
    let directory = manager
        .generations()
        .directory(Revision::new(running(&manager)));
    let mut permissions = std::fs::metadata(&directory).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&directory, permissions).unwrap();
    let aside = directory.with_extension("aside");
    std::fs::rename(&directory, &aside).unwrap();
    let router = crate::testing::router(state, crate::Door::Socket);

    for headers in [&[][..], &[TEXT][..]] {
        let answer = call(&router, read("GET", headers, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{headers:?}: {}",
            answer.body
        );
        assert_eq!(answer.json()["type"], "/problems/storage");
    }
    // The tempdir removes the rest; put the directory back so it can.
    std::fs::rename(&aside, &directory).unwrap();
}

/// An edit of `clients.toml` in the config root that no revision adopted is not what runs. The
/// policy, the selectors, `file`, the text and the tag all stay those of the running generation.
#[tokio::test]
async fn an_edit_nobody_adopted_is_not_what_the_clients_read_answers() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let router = crate::testing::router(state, crate::Door::Socket);
    let tag = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));

    let edited = FILE
        .replace("192.0.2.11", "192.0.2.77")
        .replace("name = \"desk\"", "name = \"study\"");
    std::fs::write(manager.roots().config.path.join("clients.toml"), &edited).unwrap();

    let answer = call(&router, read("GET", &[], true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
    let answered = answer.json();
    assert_eq!(answered["clients"][2]["name"], "desk");
    assert_eq!(answered["clients"][2]["addresses"], json!(["192.0.2.11"]));
    assert_eq!(answered["file"]["client"][1]["name"], "desk");
    assert_eq!(
        answered["file"]["client"][1]["addresses"],
        json!(["192.0.2.11"])
    );
    let text = call(&router, read("GET", &[TEXT], true)).await;
    assert_eq!(text.body, FILE);
    assert_eq!(text.tag.as_deref(), Some(tag.as_str()));
}

/// A revision that runs while a later one is on disk: the policy, `file`, the text and the tag are
/// all of the one that runs, because each reads the revision of the one snapshot. A read of the
/// newest generation would mix the two.
#[tokio::test]
async fn every_part_of_the_clients_read_is_of_the_revision_that_runs() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let kept = (*state.live.snapshot()).clone();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let json = call(&router, read("GET", &[], true)).await;
    let text = call(&router, read("GET", &[TEXT], true)).await;
    assert_eq!(json.status, StatusCode::OK, "{}", json.body);

    let later = FILE
        .replace("192.0.2.11", "192.0.2.77")
        .replace("name = \"desk\"", "name = \"study\"");
    replaced(&manager, "clients.toml", &later);
    assert_ne!(running(&manager), kept.revision);
    // The control: the later revision answers its own file.
    let moved = call(&router, read("GET", &[], true)).await.json();
    assert_eq!(moved["clients"][2]["name"], "study");

    state.live.publish(kept);
    let again = call(&router, read("GET", &[], true)).await;
    assert_eq!(again.tag, json.tag);
    let (before, after) = (json.json(), again.json());
    assert_eq!(after["clients"], before["clients"]);
    assert_eq!(after["file"], before["file"]);
    assert_eq!(after["file"]["client"][1]["name"], "desk");
    let again = call(&router, read("GET", &[TEXT], true)).await;
    assert_eq!(again.body, FILE);
    assert_eq!(again.tag, text.tag);
}

async fn patch(
    axum::extract::State(state): axum::extract::State<crate::ApiState>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    let caller = crate::auth::Caller {
        read: std::time::Instant::now(),
        id: String::from("tester"),
        name: String::from("tester"),
        role: Role::Admin,
        rights: tadoru_core::rights::Rights::of_role(Role::Admin),
        how: crate::auth::How::Token,
        acting: tadoru_core::Acting::server(),
        proved: None,
    };
    super::patch_file(
        &state,
        &headers,
        crate::settings_file::SettingsFile::Clients,
        &body,
        &caller,
        Vec::new(),
        None,
    )
    .await
}

/// `file` sent back as a change of the file leaves it as it was: the same clients, groups and
/// selectors, and a key the file left out is still left out. A `client` the answer filled with an
/// empty list would clear every client a later file adds.
#[tokio::test]
async fn the_file_sent_back_as_a_change_leaves_the_file_as_it_was() {
    for text in [
        FILE,
        // No `[[client]]`, and a group with keys left out.
        "[[group]]\nname = \"kids\"\nsources = \"all\"\n",
        // No `[[group]]`, and a client with no group.
        "[[client]]\nname = \"desk\"\naddresses = [\"192.0.2.11\"]\n",
    ] {
        let (_dir, state, manager, _) = crate::testing::served();
        replaced(&manager, "blocking.toml", BLOCKING);
        replaced(&manager, "clients.toml", text);
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        let before = call(&router, read("GET", &[], true)).await.json();

        let change = axum::Router::new()
            .route("/clients", axum::routing::patch(patch))
            .with_state(state);
        let sent = Request::builder()
            .method("PATCH")
            .uri("/clients")
            .header("content-type", "application/json")
            .body(Body::from(before["file"].to_string()))
            .unwrap();
        let answer = call(&change, sent).await;
        assert_eq!(answer.status, StatusCode::OK, "{text}: {}", answer.body);

        let after = call(&router, read("GET", &[], true)).await.json();
        assert_eq!(after["clients"], before["clients"], "{text}");
        assert_eq!(after["groups"], before["groups"], "{text}");
        assert_eq!(after["file"], before["file"], "{text}");
        for key in ["client", "group"] {
            assert_eq!(
                after["file"].get(key).is_some(),
                text.contains(&format!("[[{key}]]")),
                "{text}: {key}"
            );
        }
    }
}

/// What `file` and the text make of bytes that are not the file that was checked. A generation
/// holds a file that was checked as TOML and whose record matches, so neither case reaches the
/// route: these are the two answers for the day one does. `file` refuses both, so the JSON is a
/// 500. The text decodes lossily, as every text read here does, so it shows what is there.
#[test]
fn bytes_that_are_not_the_checked_file_are_refused_as_the_file_and_shown_as_text() {
    assert!(super::clients_file_of(b"[[client]]\nname = \"desk\"\n").is_ok());
    assert!(super::clients_file_of(b"").is_ok());

    let not_toml = b"[[client]\nname = ";
    assert!(super::clients_file_of(not_toml).is_err());
    let unknown = b"[[client]]\nname = \"desk\"\ncolour = \"red\"\n";
    assert!(super::clients_file_of(unknown).is_err());
    let not_utf8 = b"# caf\xe9\n[[client]]\nname = \"desk\"\n";
    assert!(super::clients_file_of(not_utf8).is_err());
    // The refusal names the line alone, which a log line shows, and not the text of the parser,
    // which quotes the key. Break: the message of the parser kept.
    let sentinel = b"[[client]]\nname = \"desk\"\nhunter2 = \"x\"\n";
    let refused = super::clients_file_of(sentinel).unwrap_err();
    assert!(refused.starts_with("line "), "{refused}");
    assert!(!refused.contains("hunter2"), "{refused}");
    assert_eq!(
        super::text_of(not_utf8.to_vec()),
        "# caf\u{fffd}\n[[client]]\nname = \"desk\"\n"
    );
}

/// The socket's own uid reads with no credential, a credential that arrives wins over it, and a
/// connection the socket did not admit, or another door, needs a credential. `HEAD` follows `GET`.
/// A viewer reads both answers, the selectors included, on every door.
#[tokio::test]
async fn the_socket_proves_a_reader_of_clients_and_a_credential_wins() {
    let (_dir, state, manager, viewer) = crate::testing::served_as(Role::Viewer);
    house(&manager);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let viewer = format!("Bearer {viewer}");
    let wrong = ("authorization", "Bearer guess.wrong");

    assert_eq!(
        call(&socket, read("GET", &[], true)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        call(&socket, read("GET", &[TEXT], true)).await.status,
        StatusCode::OK
    );
    let head = call(&socket, read("HEAD", &[], true)).await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.tag.is_some());
    assert_eq!(head.body, "");
    // A credential that arrives is read, and one this server does not know is refused rather than
    // passed over for the kernel's word.
    assert_eq!(
        call(&socket, read("GET", &[wrong], true)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&socket, read("GET", &[("authorization", &viewer)], true))
            .await
            .status,
        StatusCode::OK
    );
    // A connection whose uid the socket did not admit carries no `Local`.
    assert_eq!(
        call(&socket, read("GET", &[], false)).await.status,
        StatusCode::UNAUTHORIZED
    );
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        assert_eq!(
            call(&router, read("GET", &[], true)).await.status,
            StatusCode::UNAUTHORIZED,
            "{door:?}"
        );
        let answer = call(&router, read("GET", &[("authorization", &viewer)], false)).await;
        assert_eq!(answer.status, StatusCode::OK, "{door:?}");
        assert_eq!(answer.json()["clients"][1]["addresses"][0], "192.0.2.10");
        let answer = call(
            &router,
            read("GET", &[("authorization", &viewer), TEXT], false),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{door:?}");
    }
}
