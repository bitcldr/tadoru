//! `GET` and `PUT /api/sign-in-settings/groups`: what the read lists, who gets in, that each change needs the proof,
//! and that a change on anything but the map that its writer saw does nothing and uses no code up.

use super::*;
use crate::entity_tag::nibble;

const PATH: &str = "/api/sign-in-settings/groups";
const HERE: &str = "https://id.example.net/";
const AWAY: &str = "https://away.example.net/tadoru";
const NEW: &str = "https://new.example.net/";

/// What somebody pasted by mistake.
const PASTED: &str = "tadoru-sentinel-t6e";

const CONFLICT: StatusCode = StatusCode::CONFLICT;
const WRONG_VALUE: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;

fn read(session: Builder, query: &str) -> Request<Body> {
    let uri = format!("{PATH}{query}");
    session.uri(uri).body(Body::empty()).unwrap()
}

fn put(session: Builder, body: &Value) -> Request<Body> {
    with_body(session, "PUT", PATH, &body.to_string())
}

fn line(remote: &str, group: &str, gives_admin: bool) -> Value {
    json!({"remote": remote, "group": group, "gives_admin": gives_admin})
}

fn by_host() -> Acting {
    Acting::cli("test", "test")
}

fn gets_role(store: &state::AuthStore, group: &str, role: Role) {
    let now = UnixSeconds::new(now_seconds());
    let host = state::Vouch::Host;
    let changed = store.change_account_group(group, None, Some(role), host, &by_host(), now);
    assert!(matches!(changed, Ok(state::GroupChanged::Applied(_))));
}

/// Bob comes in at `issuer` by a line of its map for `group`, which has the id of the group as its name there.
fn comes_by(store: &state::AuthStore, bob: &str, issuer: &str, group: &str) {
    use state::auth::testing::{put_outside_group, put_outside_identity};
    let now = Some(UnixSeconds::new(now_seconds()));
    put_outside_identity(store, issuer, bob, issuer, now).unwrap();
    put_outside_group(store, issuer, group).unwrap();
}

/// What a refusal must leave: the maps and the histories.
type Left = (String, String);

struct Maps {
    changes: Changes,
    /// A group with the role `admin`, and one with no right.
    chiefs: String,
    crew: String,
    /// The headers of one session of the tester.
    session: axum::http::HeaderMap,
}

impl Maps {
    /// A server whose settings name [`HERE`].
    fn new() -> Self {
        let mut changes = Changes::new();
        changes.submit("here", FILE, &format!("[oidc]\nissuer = \"{HERE}\"\n"));
        let groups = changes.of.state.auth.account_groups().unwrap();
        let id = |name: &str| {
            let found = groups.iter().find(|group| group.group.name == name);
            found.unwrap().group.id.clone()
        };
        let (chiefs, crew) = (id("chiefs"), id("crew"));
        let session = changes.of.sessions.pop().unwrap();
        let session = session.headers_ref().unwrap().clone();
        Self {
            changes,
            chiefs,
            crew,
            session,
        }
    }

    fn own(&self) -> Builder {
        let mut asks = Request::builder();
        *asks.headers_mut().unwrap() = self.session.clone();
        asks
    }

    fn store(&self) -> &state::AuthStore {
        &self.changes.of.state.auth
    }

    async fn listed(&self, query: &str) -> Vec<Value> {
        let answer = self.changes.ask(read(self.own(), query)).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
        let mut body: Value = serde_json::from_str(&answer.1).unwrap();
        serde_json::from_value(body["issuers"].take()).unwrap()
    }

    /// A change of `issuer` that stands on the map of now, with no proof.
    async fn asked(&self, issuer: &str, lines: &[Value]) -> Value {
        let maps = self.listed(&format!("?issuer={issuer}")).await;
        let map = maps.iter().find(|map| map["issuer"] == issuer).unwrap();
        json!({"issuer": issuer, "version": map["version"], "lines": lines})
    }

    async fn sent(&self, mut body: Value, typed: Option<&str>) -> (StatusCode, String) {
        body["proof"] = proof(PASSWORD, typed);
        self.changes.ask(put(self.own(), &body)).await
    }

    fn left(&self) -> Left {
        let maps = self.store().group_maps([]).unwrap();
        (format!("{maps:?}"), self.changes.of.all())
    }
}

/// The read lists the issuer that runs, also with no line, each issuer with a line, and the one that the query names.
/// Each line has the name of its group and says whether it makes an administrator. The answer of a change is the same
/// form, and its version is the one of the next read. A token reads. A query that is no issuer is refused with no part
/// of it. Breaks: leave out the issuer that runs, or call each issuer the one in force.
#[tokio::test]
async fn the_read_lists_the_map_of_each_issuer() {
    let maps = Maps::new();
    let empty = maps.listed("").await;
    assert_eq!(empty.len(), 1, "{empty:?}");
    assert_eq!(empty[0]["issuer"], HERE);
    assert_eq!(empty[0]["in_force"], true);
    assert_eq!(empty[0]["lines"], json!([]));
    let version = empty[0]["version"].as_str().unwrap();
    assert!(version.len() == 64 && version.bytes().all(|octet| nibble(octet).is_some()));

    let lines = [
        line("DNS admins", &maps.chiefs, true),
        line("<b>é</b>", &maps.crew, false),
    ];
    let asked = maps.asked(AWAY, &lines).await;
    let answer = maps.sent(asked, Some(&code(0))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let answered: Value = serde_json::from_str(&answer.1).unwrap();
    let listed = maps.listed("").await;
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(listed[0], answered);
    assert_eq!(
        (&listed[1]["issuer"], &listed[1]["in_force"]),
        (&json!(HERE), &json!(true))
    );
    let mut shown = answered["lines"].as_array().unwrap().clone();
    shown.sort_by_key(|line| line["name"].to_string());
    let named = |line: &Value, name: &str| {
        let mut line = line.clone();
        line["name"] = json!(name);
        line
    };
    assert_eq!(
        shown,
        [named(&lines[0], "chiefs"), named(&lines[1], "crew")]
    );
    assert_eq!(
        (&answered["issuer"], &answered["in_force"]),
        (&json!(AWAY), &json!(false))
    );

    let three = maps.listed(&format!("?issuer={NEW}")).await;
    let issuers: Vec<_> = three.iter().map(|map| map["issuer"].clone()).collect();
    assert_eq!(issuers, [AWAY, HERE, NEW]);
    assert_eq!(
        (&three[2]["in_force"], &three[2]["lines"]),
        (&json!(false), &json!([]))
    );
    let by_token = maps.changes.ask(read(signed(), "")).await;
    assert_eq!(by_token.0, StatusCode::OK, "{by_token:?}");

    for (query, status) in [
        (format!("?issuer=http://{PASTED}/"), WRONG_VALUE),
        (
            format!("?issuer={NEW}&issuer={PASTED}"),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let answer = maps.changes.ask(read(maps.own(), &query)).await;
        assert_eq!(answer.0, status, "{answer:?}");
        assert!(!answer.1.contains(PASTED), "{answer:?}");
    }
}

/// Who gets in: an administrator by the own role or by a group, with a session. A token reads alone. A viewer, an
/// operator, a session that ended, one with no forgery token and the socket with no credential read nothing and change
/// nothing. Break: one row takes the word of the socket, or a section in place of the role.
#[tokio::test]
async fn an_administrator_alone_gets_in() {
    let maps = Maps::new();
    let of = &maps.changes.of;
    let bob = of.before.bob.clone();
    let mut body = maps.asked(HERE, &[line("one", &maps.crew, false)]).await;
    body["proof"] = proof(PASSWORD, None);
    let later = now_seconds() + 600;
    let before = maps.left().0;
    for role in [Role::Viewer, Role::Operator] {
        becomes(maps.store(), &bob, role);
        for request in [
            read(of.session_of(&bob, later), ""),
            put(of.session_of(&bob, later), &body),
        ] {
            let answer = of.ask(request).await;
            assert!(
                is(&answer, StatusCode::FORBIDDEN, "forbidden"),
                "{role:?} {answer:?}"
            );
        }
    }
    let ended = now_seconds() - 1;
    for request in [
        read(Request::builder(), ""),
        put(Request::builder(), &body),
        read(of.session_of(&bob, ended), ""),
        put(of.session_of(&bob, ended), &body),
    ] {
        let answer = of.ask(request).await;
        assert!(
            is(&answer, StatusCode::UNAUTHORIZED, "unauthenticated"),
            "{answer:?}"
        );
    }
    let mut own = maps.own();
    own.headers_mut().unwrap().remove("x-csrf-token");
    let answer = of.ask(put(own, &body)).await;
    assert_eq!(answer.0, StatusCode::FORBIDDEN, "{answer:?}");
    // Before the body is looked at.
    let answer = of.ask(with_body(signed(), "PUT", PATH, "{")).await;
    assert!(is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1), "{answer:?}");
    assert_eq!(setting(&answer.1), None, "{answer:?}");
    assert_eq!(maps.left().0, before);

    let now = UnixSeconds::new(now_seconds());
    let host = state::Vouch::Host;
    let added = maps
        .store()
        .add_group_member(&maps.chiefs, &bob, host, &by_host(), now);
    assert!(matches!(added, Ok(state::MemberAdded::Applied)));
    let answer = of.ask(read(of.session_of(&bob, later), "")).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let answer = of.ask(put(of.session_of(&bob, later), &body)).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// A change with no proof is 403, also one that takes a line away and one that changes nothing, and the log says so
/// once. With the proof each line that comes or goes has one row of the history with the name of its writer, and the
/// code is used. Breaks: ask for the proof only where a line comes, or write no row.
#[tokio::test]
async fn each_change_needs_the_proof() {
    let (logs, _logging) = crate::testing::capture();
    let maps = Maps::new();
    let two = [
        line("one", &maps.chiefs, true),
        line("two", &maps.crew, false),
    ];
    let before = maps.left();
    for lines in [&two[..], &[]] {
        let asked = maps.asked(HERE, lines).await;
        let answer = maps.changes.ask(put(maps.own(), &asked)).await;
        assert!(is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1), "{answer:?}");
        assert_eq!(setting(&answer.1).as_deref(), Some("proof"));
    }
    let said = logs.text();
    let known = said.matches("needs a proof of the person").count();
    assert_eq!(known, 1, "one line for both: {said}");
    assert_eq!(maps.left(), before);

    let typed = code(0);
    let asked = maps.asked(HERE, &two).await;
    let answer = maps.sent(asked, Some(&typed)).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert!(!maps.changes.of.is_good(&typed));
    let bare = maps.asked(HERE, &two[1..]).await;
    let answer = maps.changes.ask(put(maps.own(), &bare)).await;
    assert!(is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1), "{answer:?}");
    let answer = maps.sent(bare.clone(), Some(&typed)).await;
    assert!(
        is(&answer, NOT_RIGHT.0, NOT_RIGHT.1),
        "a code twice: {answer:?}"
    );
    let answer = maps.sent(bare, Some(&recovery_text())).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");

    let rows = maps.store().account_changes(3).unwrap();
    let rows: Vec<_> = rows
        .iter()
        .rev()
        .map(|row| {
            (
                row.action,
                row.name.as_str(),
                row.detail.as_deref().unwrap(),
            )
        })
        .collect();
    let (comes, goes) = (
        state::AccountAction::GroupMap,
        state::AccountAction::GroupUnmap,
    );
    let (one, other) = (format!("{HERE} one"), format!("{HERE} two"));
    let mut came = rows[..2].to_vec();
    came.sort_by_key(|row| row.1);
    assert_eq!(
        came,
        [
            (Some(comes), "chiefs", one.as_str()),
            (Some(comes), "crew", other.as_str())
        ]
    );
    assert_eq!(rows[2], (Some(goes), "chiefs", one.as_str()));
    for row in maps.store().account_changes(3).unwrap() {
        let row = format!("{row:?}");
        assert!(row.contains("tester"), "{row}");
    }
    let said = logs.text();
    assert_eq!(
        said.matches("the map of the groups of a login provider changed")
            .count(),
        2
    );
    assert!(!said.contains(HERE), "{said}");
}

/// A value that the map does not take is refused before the proof is judged, with its place and with no part of it in
/// the answer or in the log. A body and a proof that do not parse get fixed words. The largest map of names with
/// escapes fits. Breaks: the check comes after the proof, or the ordinary reader of JSON.
#[test]
fn a_wrong_change_uses_no_code() {
    let log = crate::node_secrets::tests::traced(false, wrong_changes);
    assert!(!log.contains(PASTED), "{log}");
}

async fn wrong_changes() {
    let maps = Maps::new();
    let crew = maps.crew.as_str();
    let good = maps.asked(HERE, &[]).await;
    let typed = recovery_text();
    let before = maps.left();
    let with = |field: &str, value: Value| {
        let mut body = good.clone();
        body[field] = value;
        body
    };
    let long = format!("{PASTED}{}", "a".repeat(1025 - PASTED.len()));
    let p = PASTED;
    let many: Vec<_> = (0..257)
        .map(|n| line(&format!("{p}{n}"), crew, false))
        .collect();
    let twice = json!([
        line(p, crew, false),
        line("b", crew, false),
        line(p, crew, true)
    ]);
    for (body, named) in [
        (
            with("issuer", json!(format!("http://{p}/"))),
            Some("issuer"),
        ),
        (
            with("issuer", json!(format!("https://id.example.net/?{p}"))),
            Some("issuer"),
        ),
        (with("version", json!(p)), Some("version")),
        (with("version", json!("A".repeat(64))), Some("version")),
        (with("version", json!("a".repeat(66))), Some("version")),
        (with("lines", json!(many)), Some("lines")),
        (with("lines", twice), Some("lines[2]")),
        (
            with(
                "lines",
                json!([line("a", crew, false), line("", crew, false)]),
            ),
            Some("lines[1].remote"),
        ),
        (
            with("lines", json!([line(&long, crew, false)])),
            Some("lines[0].remote"),
        ),
        (with("lines", json!([{"remote": p, "group": crew}])), None),
        (
            with(
                "lines",
                json!([{"remote": "a", "group": crew, "gives_admin": p}]),
            ),
            None,
        ),
        (with(p, json!(1)), None),
    ] {
        for shown in [false, true] {
            let mut body = body.clone();
            if shown {
                body["proof"] = proof(PASSWORD, Some(&typed));
            }
            let answer = maps.changes.ask(put(maps.own(), &body)).await;
            assert_eq!(answer.0, WRONG_VALUE, "{named:?} {answer:?}");
            assert_eq!(setting(&answer.1).as_deref(), named, "{answer:?}");
            assert!(!answer.1.contains(p), "{answer:?}");
        }
    }
    for wrong in [
        json!(p),
        json!({"password": [p]}),
        json!({"password": "a", p: 1}),
    ] {
        let answer = maps
            .changes
            .ask(put(maps.own(), &with("proof", wrong)))
            .await;
        assert!(is(&answer, WRONG_VALUE, "unreadable-body"), "{answer:?}");
        assert!(!answer.1.contains(p), "{answer:?}");
    }
    let broken = format!(r#"{{"proof": {{"password": "{p}"#);
    let answer = maps
        .changes
        .ask(with_body(maps.own(), "PUT", PATH, &broken))
        .await;
    assert!(
        is(&answer, StatusCode::BAD_REQUEST, "unreadable-body"),
        "{answer:?}"
    );
    assert!(!answer.1.contains(p), "{answer:?}");
    assert_eq!(maps.left(), before);
    let of = &maps.changes.of;
    assert_eq!((of.failures(), of.charged()), (0, 0));
    assert!(of.is_good(&typed));

    // 256 names of 1,024 octets, with each character that is not ASCII as an escape.
    let largest: Vec<_> = (0..256)
        .map(|n| line(&format!("{n:04}{}", "é".repeat(510)), crew, false))
        .collect();
    let mut body = with("lines", json!(largest));
    body["proof"] = proof(PASSWORD, Some(&typed));
    let body = body.to_string().replace('é', "\\u00e9");
    assert!(body.len() > 750_000, "{}", body.len());
    let answer = of.ask(with_body(maps.own(), "PUT", PATH, &body)).await;
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.0);
}

/// Each change that does not stand on the map of now is refused, writes nothing and leaves the code good: an older
/// version, a group that got the role `admin` since the read, one that lost it, a group that is gone, and one issuer
/// too many. An empty map for that issuer is fine. Breaks: no look at the version, `gives_admin` is not compared, or
/// the count takes a map with no line too.
#[tokio::test]
async fn a_change_on_another_map_than_the_one_of_now_uses_no_code() {
    let maps = Maps::new();
    let typed = recovery_text();
    let crew = maps.crew.as_str();
    let refused = async |body: Value, status, name: &str, place: Option<&str>| {
        let before = maps.left();
        let answer = maps.sent(body, Some(&typed)).await;
        assert!(is(&answer, status, name), "{answer:?}");
        assert_eq!(setting(&answer.1).as_deref(), place, "{answer:?}");
        assert_eq!(maps.left(), before, "{name}");
        assert!(maps.changes.of.is_good(&typed), "{name}");
    };
    let stale = maps.asked(HERE, &[line("one", crew, false)]).await;
    let bob = maps.changes.of.before.bob.clone();
    comes_by(maps.store(), &bob, HERE, &maps.chiefs);
    refused(stale, CONFLICT, "map-changed", None).await;

    let harmless = maps.asked(HERE, &[line("one", crew, false)]).await;
    gets_role(maps.store(), crew, Role::Admin);
    refused(harmless, CONFLICT, "map-changed", None).await;
    let feared = maps.asked(HERE, &[line("one", crew, true)]).await;
    gets_role(maps.store(), crew, Role::Limited);
    refused(feared, CONFLICT, "map-changed", None).await;

    let gone = [line("one", crew, false), line("two", PASTED, false)];
    let gone = maps.asked(HERE, &gone).await;
    let place = Some("lines[1].group");
    refused(gone, StatusCode::NOT_FOUND, "no-such-group", place).await;

    for n in 2..=state::MAX_ISSUERS_WITH_LINES {
        comes_by(maps.store(), &bob, &format!("https://{n}.example"), crew);
    }
    let one_more = maps.asked(NEW, &[line("one", crew, false)]).await;
    refused(one_more, CONFLICT, "too-many-issuers", None).await;
    let empty = maps.asked(NEW, &[]).await;
    let answer = maps.sent(empty, Some(&typed)).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// The same request again after its answer got lost is a change on an older map, and no guess: 409, and the used code
/// counts nowhere, one of the phone and a recovery code alike. Break: no look at the version before the proof.
#[tokio::test]
async fn a_repeat_after_a_lost_answer_is_no_guess() {
    for typed in [code(0), recovery_text()] {
        let maps = Maps::new();
        let asked = maps.asked(HERE, &[line("one", &maps.crew, false)]).await;
        let answer = maps.sent(asked.clone(), Some(&typed)).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
        let before = maps.left();
        let answer = maps.sent(asked, Some(&typed)).await;
        assert!(is(&answer, CONFLICT, "map-changed"), "{answer:?}");
        assert_eq!(maps.left(), before);
        let of = &maps.changes.of;
        assert_eq!((of.failures(), of.charged()), (0, 0));
    }
}

/// Between the check of the proof and the write, another change lands: the map, what a group gives, the role of the
/// writer, or the group that alone makes the writer an administrator. The write sees it and does nothing, and the lines
/// of the other one stay. Breaks: judge the version, or what a group gives, before the transaction; ask only for a proof
/// that stands and not for an administrator.
#[tokio::test]
async fn the_write_reads_again_what_it_stands_on() {
    for what in ["the map", "the group", "the role", "the membership"] {
        let mut maps = Maps::new();
        let tester = maps.changes.of.tester.clone();
        let mut typed = recovery_text();
        if what == "the membership" {
            // A new role ends the sessions of before, and a group changes no mark of the account.
            becomes(maps.store(), &tester, Role::Operator);
            let now = UnixSeconds::new(now_seconds());
            let host = state::Vouch::Host;
            let added = maps
                .store()
                .add_group_member(&maps.chiefs, &tester, host, &by_host(), now);
            assert!(matches!(added, Ok(state::MemberAdded::Applied)));
            // The new session takes the recovery code.
            let session = maps.changes.of.session_of(&tester, now_seconds() + 600);
            maps.session = session.headers_ref().unwrap().clone();
            typed = code(0);
        }
        let asked = maps.asked(HERE, &[line("one", &maps.crew, false)]).await;
        let (crew, chiefs) = (maps.crew.clone(), maps.chiefs.clone());
        let bob = maps.changes.of.before.bob.clone();
        hooks::after_the_judge(&maps.changes.of.tester, move |store| match what {
            "the map" => comes_by(store, &bob, HERE, &crew),
            "the group" => gets_role(store, &crew, Role::Admin),
            "the role" => becomes(store, &tester, Role::Operator),
            _ => {
                let now = UnixSeconds::new(now_seconds());
                let host = state::Vouch::Host;
                let gone = store.remove_group_member(&chiefs, &tester, host, &by_host(), now);
                assert_eq!(gone.unwrap(), Ok(true));
            }
        });
        let answer = maps.sent(asked, Some(&typed)).await;
        let map = maps.store().group_map(HERE).unwrap();
        let remotes: Vec<_> = map
            .lines
            .iter()
            .map(|line| line.line.remote.as_str())
            .collect();
        if matches!(what, "the role" | "the membership") {
            assert!(
                is(&answer, StatusCode::UNAUTHORIZED, "unauthenticated"),
                "{answer:?}"
            );
            assert_eq!(setting(&answer.1), None, "{answer:?}");
        } else {
            assert!(is(&answer, CONFLICT, "map-changed"), "{what} {answer:?}");
        }
        // A new role is a new mark, so no code of before says anything.
        assert!(
            what == "the role" || maps.changes.of.is_good(&typed),
            "{what}"
        );
        assert_eq!(
            remotes.len(),
            usize::from(what == "the map"),
            "{what} {remotes:?}"
        );
    }
}

/// The time of the request ends while the write waits for its thread: the answer says that the outcome is not known,
/// and the write that comes after it does nothing. Break: the task of the write does not look at the bound.
#[tokio::test]
async fn a_request_whose_time_is_over_writes_nothing() {
    let mut maps = Maps::new();
    maps.changes.of.reads_on_threads(Duration::from_secs(60));
    let typed = recovery_text();
    let mut body = maps.asked(HERE, &[line("one", &maps.crew, false)]).await;
    body["proof"] = proof(PASSWORD, Some(&typed));
    let before = maps.left();
    let idle = Arc::strong_count(&maps.changes.of.state.auth);
    let long = Duration::from_secs(20);
    let stall_next = || {
        let (started, reached) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let stall = crate::zone_records::Stall {
            started,
            release: released,
        };
        crate::routes::HELD_STALL.with(|cell| cell.set(Some(stall)));
        (reached, release)
    };
    // The hash of the password is the first of these tasks, and the write is the second.
    let (hashes, hash) = stall_next();
    let asked = maps.changes.of.send(put(maps.own(), &body));
    let is_there = crate::testing::within(long, || hashes.try_recv().is_ok());
    assert!(is_there.await, "the hash was not reached");
    let (writes, write) = stall_next();
    hash.send(()).unwrap();
    let is_there = crate::testing::within(long, || writes.try_recv().is_ok());
    assert!(is_there.await, "the write was not reached");
    tokio::time::pause();
    tokio::time::advance(crate::REQUEST_TIMEOUT + Duration::from_secs(1)).await;
    tokio::time::resume();
    let answer = asked.await.unwrap();
    assert!(is(&answer, WRITING.0, WRITING.1), "{answer:?}");
    write.send(()).unwrap();
    let auth = &maps.changes.of.state.auth;
    let ended = crate::testing::within(long, || Arc::strong_count(auth) == idle);
    assert!(ended.await);
    assert_eq!(maps.left(), before);
    assert!(maps.changes.of.is_good(&typed));
}

/// A person who is an administrator by a line of the map alone loses that at the next request after the line goes, and
/// the session stays. Break: the lines go, and the memberships stay.
#[tokio::test]
async fn a_line_that_goes_takes_the_right_at_the_next_request() {
    let maps = Maps::new();
    let of = &maps.changes.of;
    let bob = of.before.bob.clone();
    state::auth::testing::put_sign_in_state(maps.store(), Some(HERE), Some([7; 16]), 30).unwrap();
    state::auth::testing::count_outside(maps.store(), true).unwrap();
    comes_by(maps.store(), &bob, HERE, &maps.chiefs);
    let session = of.session_of(&bob, now_seconds() + 600);
    let session = session.headers_ref().unwrap().clone();
    let asks = || {
        let mut asks = Request::builder();
        *asks.headers_mut().unwrap() = session.clone();
        asks
    };
    let answer = of.ask(read(asks(), "")).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let none = maps.asked(HERE, &[]).await;
    let answer = maps.sent(none, Some(&recovery_text())).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let answer = of.ask(read(asks(), "")).await;
    assert!(
        is(&answer, StatusCode::FORBIDDEN, "forbidden"),
        "{answer:?}"
    );
    let own = asks().uri("/api/session").body(Body::empty()).unwrap();
    assert_eq!(of.ask(own).await.0, StatusCode::OK);
}
