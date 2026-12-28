//! What a caller who can view some parts of the configuration reads of the history: the list of the
//! revisions, what a revision changed, and what a rollback changes.

use axum::http::{Method, StatusCode};
use serde_json::Value;
use state::Grants;
use tadoru_core::UnixSeconds;
use tadoru_core::rights::{Level, Section};

use super::zone_tests::{limited_with, send};
use super::*;
use crate::ApiState;

struct Served {
    _dir: tempfile::TempDir,
    state: ApiState,
    manager: std::sync::Arc<config::ConfigManager>,
    router: axum::Router,
}

fn served() -> Served {
    let (dir, state, manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), Door::Api);
    Served {
        _dir: dir,
        state,
        manager,
        router,
    }
}

fn create(path: &str, content: &str) -> config::Payload {
    config::Payload::CreateFile {
        path: path.into(),
        content: content.into(),
    }
}

fn replace(path: &str, content: &str) -> config::Payload {
    config::Payload::ReplaceFile {
        path: path.into(),
        content: content.into(),
    }
}

fn records(serial: u32) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns admin ( {serial} 3600 600 604800 300 )\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n"
    )
}

impl Served {
    /// A change by the person `op`, as the command `name`.
    fn submit(
        &self,
        name: &str,
        at: i64,
        files: Vec<config::Payload>,
    ) -> Result<u64, config::CommandError> {
        let command = config::Command {
            id: config::CommandId::new(name).unwrap(),
            origin: config::ChangeOrigin::Api {
                user: String::from("op-hidden"),
            },
            authority: config::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::Batch(files),
        };
        let made = self.manager.submit(command, UnixSeconds::new(at))?;
        Ok(made.revision.value())
    }

    /// A zone `mine.test` and a zone `hidden.test`, each with its files, in one revision.
    fn two_zones(&self) -> u64 {
        let zone = |id: &str, more: &str| {
            [
                create(
                    &format!("zones/{id}/zone.toml"),
                    &format!("name = \"{id}.test\"\nkind = \"primary\"\n{more}"),
                ),
                create(&format!("zones/{id}/records.zone"), &records(1)),
            ]
        };
        let files = zone("mine", "").into_iter().chain(zone("hidden", ""));
        self.submit("two-hidden", 1000, files.collect()).unwrap()
    }

    async fn read(&self, grants: &Grants, path: &str) -> (Value, String) {
        let (token, _) = limited_with(&self.state, grants);
        let (status, _, body) = send(&self.router, &token, (&Method::GET, path), &[], "").await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        (serde_json::from_str(&body).unwrap(), body)
    }
}

fn history_and(sections: &[Section], zones: &[&str]) -> Grants {
    let view = |section: &Section| (*section, Level::View);
    let sections = sections.iter().chain(&[Section::History]).map(view);
    let zones = zones
        .iter()
        .map(|zone| (dns_proto::Name::from_text(zone).unwrap(), Level::Modify));
    Grants::new(sections, zones).unwrap()
}

/// The sections of a viewer that have a file.
const FILES: [Section; 5] = [
    Section::Zones,
    Section::Blocking,
    Section::Clients,
    Section::Resolver,
    Section::Node,
];

fn files(answer: &Value) -> Vec<&str> {
    let files = answer["files"].as_array().unwrap();
    files
        .iter()
        .map(|one| one["file"].as_str().unwrap())
        .collect()
}

/// An account with a right on one zone and `view` on the history reads the change of its zone in a
/// revision that changed another zone too, on each of the three routes. No octet of an answer names the
/// other one: not its id, its name, its values, the words of the revision or who made it. A viewer reads
/// all of it, with no mark. Break: filter one of the routes not at all, or keep the words of a row.
#[tokio::test]
async fn a_mixed_revision_shows_the_own_zone_alone() {
    let served = served();
    let first = served.two_zones();
    let both = vec![
        replace("zones/mine/records.zone", &records(2)),
        replace("zones/hidden/records.zone", &records(2)),
        replace(
            "zones/hidden/zone.toml",
            "name = \"hidden.test\"\nkind = \"primary\"\ndefault_ttl = 7654321\n",
        ),
        replace("server.toml", "max_retries = 7\n"),
    ];
    let second = served.submit("both-hidden", 2000, both).unwrap();
    let mine = history_and(&[], &["mine.test"]);
    let every = history_and(&FILES, &[]);
    let clean = |what: &str, body: &str| {
        for word in [
            "hidden.",
            "/hidden",
            "-hidden",
            "7654321",
            "max_retries",
            "server.toml",
        ] {
            assert!(!body.contains(word), "{what} says {word}: {body}");
        }
    };

    for (path, of) in [
        (format!("/api/revisions/{second}/changes"), "changes"),
        (format!("/api/revisions/{first}/difference"), "difference"),
    ] {
        let (answer, body) = served.read(&mine, &path).await;
        assert_eq!(files(&answer), ["zones/mine/records.zone"], "{of}");
        assert_eq!(answer["hidden"], true, "{of}");
        clean(of, &body);
        let (answer, _) = served.read(&every, &path).await;
        assert_eq!(files(&answer).len(), 4, "{of}: {answer}");
        assert!(answer.get("hidden").is_none(), "{of}: {answer}");
    }

    let (rows, body) = served.read(&mine, "/api/revisions").await;
    clean("the list", &body);
    let row = &rows[0];
    assert_eq!(row["revision"], second);
    assert_eq!(files(&row["changed"]), ["zones/mine/records.zone"]);
    assert_eq!(row["hidden"], true);
    assert!(row.get("actor").is_none(), "{row}");
    let (rows, _) = served.read(&every, "/api/revisions").await;
    assert_eq!(files(&rows[0]["changed"]).len(), 4);
    assert_eq!(rows[0]["actor"], "op-hidden");
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .all(|row| row.get("hidden").is_none())
    );
}

/// A revision that changed the own zone alone is whole: who made it, its command, the files in its words,
/// and no mark. One that changed a part of the caller's sections is whole too. Break: hide each row.
#[tokio::test]
async fn an_own_revision_is_whole() {
    let served = served();
    served.two_zones();
    let mine = vec![replace("zones/mine/records.zone", &records(3))];
    let own = served.submit("own-change", 2000, mine).unwrap();
    let server = vec![replace("server.toml", "max_retries = 7\n")];
    let settings = served.submit("settings", 3000, server).unwrap();
    let reader = history_and(&[Section::Resolver], &["mine.test"]);
    let (rows, _) = served.read(&reader, "/api/revisions").await;
    for (row, revision) in [(&rows[0], settings), (&rows[1], own)] {
        assert_eq!(row["revision"], revision);
        assert_eq!(row["actor"], "op-hidden", "{row}");
        assert_ne!(row["command"], "hidden", "{row}");
        assert!(row.get("hidden").is_none(), "{row}");
        let file = row["changed"]["files"][0]["file"].as_str().unwrap();
        assert_eq!(row["summary"], format!("a change of {file}"), "{row}");
        let path = format!("/api/revisions/{revision}/changes");
        let (answer, _) = served.read(&reader, &path).await;
        assert_eq!(files(&answer).len(), 1);
        assert!(answer.get("hidden").is_none(), "{answer}");
    }
}

/// The pages of a difference name visible files alone, `next` too, and each of them says that something
/// is hidden. A page holds as many files as the request asks for. Break: cut the page first.
#[tokio::test]
async fn the_pages_hold_visible_files() {
    let served = served();
    let first = served.two_zones();
    let all = vec![
        replace(
            "clients.toml",
            "[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.9\"]\n",
        ),
        replace(
            "zones/mine/zone.toml",
            "name = \"mine.test\"\nkind = \"primary\"\ndefault_ttl = 60\n",
        ),
        replace("zones/mine/records.zone", &records(2)),
        replace("zones/hidden/records.zone", &records(2)),
    ];
    served.submit("all-hidden", 2000, all).unwrap();
    let mine = history_and(&[], &["mine.test"]);
    let path = format!("/api/revisions/{first}/difference?limit=1");
    let (page, body) = served.read(&mine, &path).await;
    assert_eq!(files(&page), ["zones/mine/records.zone"], "{body}");
    assert_eq!(
        (&page["next"], &page["hidden"]),
        (&Value::from("zones/mine/records.zone"), &Value::from(true))
    );
    let after = format!("{path}&after=zones/mine/records.zone");
    let (page, body) = served.read(&mine, &after).await;
    assert_eq!(files(&page), ["zones/mine/zone.toml"], "{body}");
    assert!(page.get("next").is_none(), "{body}");
    assert_eq!(page["hidden"], true);
}

/// A setting of the own zone that names a catalog zone by its id: the setting shows, and fixed words stand
/// in the place of a hidden one. With a right on it, or on every zone, the id shows. Break: give the value.
#[tokio::test]
async fn a_value_names_no_hidden_zone() {
    let served = served();
    let first = served.two_zones();
    let toml = "name = \"mine.test\"\nkind = \"primary\"\ncatalog = \"secret-cat\"\n";
    let files = vec![
        create(
            "zones/secret-cat/zone.toml",
            "name = \"cat.invalid\"\nkind = \"catalog\"\n",
        ),
        replace("zones/mine/zone.toml", toml),
    ];
    let second = served.submit("joins", 2000, files).unwrap();
    let value = async |grants: Grants| {
        let mut values = Vec::new();
        for (path, side) in [
            (format!("/api/revisions/{second}/changes"), "after"),
            (format!("/api/revisions/{first}/difference"), "running"),
        ] {
            let (answer, body) = served.read(&grants, &path).await;
            let files = answer["files"].as_array().unwrap();
            let file = files
                .iter()
                .find(|one| one["file"] == "zones/mine/zone.toml")
                .unwrap();
            assert_eq!(file["settings"][0]["setting"], "catalog", "{body}");
            values.push(file["settings"][0][side].as_str().unwrap().to_owned());
        }
        values.dedup();
        values
    };
    let hidden = value(history_and(&[], &["mine.test"])).await;
    assert_eq!(hidden, ["a zone that this account cannot view"]);
    assert_eq!(
        value(history_and(&[], &["mine.test", "cat.invalid"])).await,
        ["secret-cat"]
    );
    assert_eq!(value(history_and(&FILES, &[])).await, ["secret-cat"]);
}

/// A change that was refused has no record of a revision, so nobody can tell whose zone it was: the row
/// says that something was refused, and no more. A viewer reads the reason. Break: judge a refused row by
/// the zone that has the id.
#[tokio::test]
async fn a_refused_change_tells_nothing() {
    let served = served();
    served.two_zones();
    let bad = vec![replace(
        "zones/hidden/records.zone",
        "nonsense hidden.test\n",
    )];
    served.submit("bad-hidden", 2000, bad).unwrap_err();
    let (rows, body) = served
        .read(&history_and(&[], &["mine.test"]), "/api/revisions")
        .await;
    assert_eq!(rows[0]["state"], "failed", "{body}");
    assert!(!rows[0].to_string().contains("hidden."), "{body}");
    assert!(rows[0].get("problem").is_some(), "{body}");
    assert_eq!(rows[0]["hidden"], true);
    let (rows, _) = served
        .read(&history_and(&FILES, &[]), "/api/revisions")
        .await;
    assert!(rows[0]["problem"].as_str().unwrap().contains("hidden"));
}

impl Served {
    /// A command of its own kind by the person `op`.
    fn command(
        &self,
        name: &str,
        at: i64,
        payload: config::Payload,
    ) -> Result<u64, config::CommandError> {
        let command = config::Command {
            id: config::CommandId::new(name).unwrap(),
            origin: config::ChangeOrigin::Api {
                user: String::from("op-hidden"),
            },
            authority: config::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        Ok(self
            .manager
            .submit(command, UnixSeconds::new(at))?
            .revision
            .value())
    }

    async fn newest(&self, grants: &Grants) -> Value {
        let (rows, _) = self.read(grants, "/api/revisions?limit=1").await;
        rows[0].clone()
    }
}

/// The words of a row name nothing beside its visible files: a setting that names a catalog zone by its
/// id, in a revision of its own, and a file that was written again with the text that it had. Break: give
/// the words of the ledger where each changed file is visible.
#[tokio::test]
async fn the_words_of_a_row_name_its_visible_files_alone() {
    let served = served();
    served.two_zones();
    let cat = "name = \"cat.invalid\"\nkind = \"catalog\"\n";
    let cat = vec![create("zones/hidden-cat/zone.toml", cat)];
    served.submit("cat", 2000, cat).unwrap();
    let join = config::Payload::Set {
        path: "zones/mine/zone.toml".into(),
        setting: String::from("catalog"),
        value: String::from("\"hidden-cat\""),
    };
    served.command("join", 3000, join).unwrap();
    let mine = history_and(&[], &["mine.test"]);
    let row = served.newest(&mine).await;
    assert_eq!(row["summary"], "a change of zones/mine/zone.toml", "{row}");
    assert!(!row.to_string().contains("hidden-cat"), "{row}");

    // The same text again, in a batch and alone. The ledger names both files.
    let same = replace("zones/hidden/records.zone", &records(1));
    let batch = vec![
        replace("zones/mine/records.zone", &records(2)),
        same.clone(),
    ];
    served.submit("batch", 4000, batch).unwrap();
    let row = served.newest(&mine).await;
    assert_eq!(files(&row["changed"]), ["zones/mine/records.zone"], "{row}");
    assert!(!row.to_string().contains("zones/hidden"), "{row}");
    served.command("api:again-hidden", 5000, same).unwrap();
    let row = served.newest(&mine).await;
    assert_eq!(
        (&row["hidden"], &row["command"]),
        (&Value::from(true), &Value::from("hidden")),
        "{row}"
    );
    assert!(!row.to_string().contains("zones/hidden"), "{row}");
}

/// A thaw with no edit changes no file. The owner of the zone reads that the state of a zone changed, and
/// nobody else reads which one. Break: take a row with no file for a whole one, or hide it from the owner.
#[tokio::test]
async fn a_thaw_belongs_to_its_zone() {
    let served = served();
    served.two_zones();
    let by = || {
        let user = String::from("op-hidden");
        (
            config::ChangeOrigin::Api { user },
            config::Authority::Socket,
            tadoru_core::Acting::server(),
        )
    };
    let id = zone::ZoneId::new("hidden").unwrap();
    let zones = served.manager.zones();
    let name = |name: &str| config::CommandId::new(name).unwrap();
    zones
        .freeze(&id, name("f"), by(), UnixSeconds::new(2000))
        .unwrap();
    let thaw = name("api:thaw:hidden:1");
    let as_written = config::ThawSerial::AsWritten;
    zones
        .thaw(&id, thaw, by(), UnixSeconds::new(3000), as_written)
        .unwrap();
    let row = served.newest(&history_and(&[], &["mine.test"])).await;
    assert_eq!(row["hidden"], true, "{row}");
    assert!(!row.to_string().contains("thaw"), "{row}");
    assert!(row.get("actor").is_none(), "{row}");
    let row = served.newest(&history_and(&[], &["hidden.test"])).await;
    assert!(row.get("hidden").is_none(), "{row}");
    assert_eq!(row["summary"], "a change of the state of a zone", "{row}");
    assert_eq!(row["actor"], "op-hidden", "{row}");
}

/// The reason of a refused change of a visible file can name what a check met in another one: a client
/// that takes a list which is not there gets the names of the lists. Break: give the reason with the file.
#[tokio::test]
async fn a_reason_tells_of_no_other_part() {
    let served = served();
    let source = "[[source]]\nid = \"hidden-list\"\npath = \"blocklists/x.txt\"\n";
    let files = vec![
        create("blocklists/x.txt", "ads.example\n"),
        replace("blocking.toml", source),
    ];
    served.submit("lists", 1000, files).unwrap();
    let bad = "[[group]]\nname = \"tv\"\nsources = [\"nothing\"]\n";
    let refused = served
        .submit("bad", 2000, vec![replace("clients.toml", bad)])
        .unwrap_err();
    assert!(refused.to_string().contains("hidden-list"), "{refused}");
    let row = served.newest(&history_and(&[Section::Clients], &[])).await;
    assert_eq!(row["state"], "failed", "{row}");
    assert_eq!(files_of(&row), ["clients.toml"], "{row}");
    assert!(
        row["problem"]
            .as_str()
            .unwrap()
            .starts_with("it was refused"),
        "{row}"
    );
    assert!(!row.to_string().contains("hidden-list"), "{row}");
    let row = served.newest(&history_and(&FILES, &[])).await;
    assert!(
        row["problem"].as_str().unwrap().contains("hidden-list"),
        "{row}"
    );
}

fn files_of(row: &Value) -> Vec<&str> {
    files(&row["changed"])
}

/// A sync of a secondary catalog zone names that zone as its maker. A caller who can view the member
/// alone reads the files of the member, and not who made the change. Break: give the actor of each origin.
#[tokio::test]
async fn a_sync_names_no_hidden_catalog() {
    let served = served();
    served.two_zones();
    let command = config::Command {
        id: config::CommandId::new("catalog:hidden-cat:1").unwrap(),
        origin: config::ChangeOrigin::Catalog {
            zone: String::from("hidden-cat"),
        },
        authority: config::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: replace("zones/mine/records.zone", &records(4)),
    };
    served
        .manager
        .submit(command, UnixSeconds::new(2000))
        .unwrap();
    let row = served.newest(&history_and(&[], &["mine.test"])).await;
    assert_eq!(files_of(&row), ["zones/mine/records.zone"], "{row}");
    assert!(!row.to_string().contains("hidden-cat"), "{row}");
}

/// A revision that changed more files than a row names is whole where the records say that each of them is
/// visible, and hidden where one is not. Break: hide each such row, or believe the names in the row.
#[tokio::test]
async fn a_row_that_counts_files_is_judged_by_the_records() {
    let served = served();
    let many = |last: &str| {
        let zone = |id: String| {
            [
                create(
                    &format!("zones/{id}/zone.toml"),
                    &format!("name = \"{id}.test\"\nkind = \"primary\"\n"),
                ),
                create(&format!("zones/{id}/records.zone"), &records(1)),
            ]
        };
        let own = (0..40).map(|at| format!("a{at}"));
        own.chain([last.to_owned()])
            .flat_map(zone)
            .collect::<Vec<_>>()
    };
    served.submit("many", 1000, many("z-hidden")).unwrap();
    let every = served.newest(&history_and(&[Section::Zones], &[])).await;
    assert!(every.get("hidden").is_none(), "{every}");
    assert_eq!(every["changed"]["more"], 18, "{every}");
    let own: Vec<String> = (0..40).map(|at| format!("a{at}.test")).collect();
    let own: Vec<&str> = own.iter().map(String::as_str).collect();
    let row = served.newest(&history_and(&[], &own)).await;
    assert_eq!(row["hidden"], true, "{row}");
    assert!(row["changed"].get("more").is_none(), "{row}");
    let all: Vec<&str> = own.iter().copied().chain(["z-hidden.test"]).collect();
    let row = served.newest(&history_and(&[], &all)).await;
    assert!(row.get("hidden").is_none(), "{row}");
}

/// The three older roles and the word of the kernel read each route to the byte as an admin does. Break:
/// send one of them through the filter.
#[tokio::test]
async fn the_older_roles_read_the_whole_history() {
    let served = served();
    let first = served.two_zones();
    let more = vec![
        create("note.txt", "x"),
        replace("zones/hidden/records.zone", &records(2)),
        replace("server.toml", "max_retries = 7\n"),
    ];
    let second = served.submit("more", 2000, more).unwrap();
    served
        .submit("bad", 3000, vec![replace("server.toml", "nonsense = 1\n")])
        .unwrap_err();
    let socket = crate::testing::router(served.state.clone(), Door::Socket);
    for path in [
        String::from("/api/revisions"),
        format!("/api/revisions/{second}/changes"),
        format!("/api/revisions/{first}/difference"),
    ] {
        let mut answers = Vec::new();
        for role in [
            tadoru_core::Role::Admin,
            tadoru_core::Role::Operator,
            tadoru_core::Role::Viewer,
        ] {
            let token = super::zone_tests::token_of(&served.state, role, &Grants::default()).0;
            let (status, _, body) =
                send(&served.router, &token, (&Method::GET, &path), &[], "").await;
            assert_eq!(status, StatusCode::OK, "{body}");
            answers.push(body);
        }
        let mut ask = axum::http::Request::builder()
            .uri(&path)
            .body(axum::body::Body::empty())
            .unwrap();
        ask.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let answer = tower::ServiceExt::oneshot(socket.clone(), ask)
            .await
            .unwrap();
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        answers.push(String::from_utf8(body.to_vec()).unwrap());
        assert!(answers[0].contains("note.txt"), "{}", answers[0]);
        answers.dedup();
        assert_eq!(answers.len(), 1, "{path}");
    }
}

/// A random history read by random callers. Each part of the configuration has a word that only its files,
/// its names and its values hold, and each answer holds no word of a part that the caller cannot view.
/// Break: any field of any route that is not filtered.
#[tokio::test]
async fn no_answer_holds_a_word_of_a_hidden_part() {
    let mut seed: u64 = 0x7ad0_16b6;
    let mut dice = move |bound: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % bound
    };
    let served = served();
    let zone = |id: &str| {
        [
            create(
                &format!("zones/{id}/zone.toml"),
                &format!("name = \"{id}.test\"\nkind = \"primary\"\n"),
            ),
            create(&format!("zones/{id}/records.zone"), &records(1)),
        ]
    };
    let mut start: Vec<_> = zone("kiwi").into_iter().chain(zone("plum")).collect();
    start.push(create(
        "zones/mango/zone.toml",
        "name = \"mango.invalid\"\nkind = \"catalog\"\n",
    ));
    served.submit("start", 1000, start).unwrap();
    let mut made = Vec::new();
    for at in 1..40_u32 {
        let mut files = Vec::new();
        for _ in 0..=dice(2) {
            let id = ["kiwi", "plum"][usize::try_from(dice(2)).unwrap()];
            files.push(match dice(5) {
                0 => replace(&format!("zones/{id}/records.zone"), &records(at + 1)),
                1 => replace(
                    &format!("zones/{id}/zone.toml"),
                    &format!("name = \"{id}.test\"\nkind = \"primary\"\ncatalog = \"mango\"\ndefault_ttl = {}\n", 60 + at),
                ),
                2 => replace("server.toml", &format!("rebind_allow = [\"fig{at}.example\"]\n")),
                3 => replace("clients.toml", &format!("[[client]]\nname = \"lime{at}\"\naddresses = [\"192.0.2.9\"]\n")),
                // Refused, with the words of the file in the reason.
                _ => replace(&format!("zones/{id}/records.zone"), &format!("nonsense {id}.test {at}\n")),
            });
        }
        // Two changes of one file in one batch are refused too.
        if let Ok(revision) = served.submit(&format!("c{at}"), 1000 + i64::from(at), files) {
            made.push(revision);
        }
    }
    assert!(made.len() > 10, "{made:?}");
    let parts: [(&str, Option<Section>, &str); 5] = [
        ("kiwi", None, "kiwi.test"),
        ("plum", None, "plum.test"),
        ("mango", None, "mango.invalid"),
        ("fig", Some(Section::Resolver), ""),
        ("lime", Some(Section::Clients), ""),
    ];
    for case in 0..12 {
        let seen: Vec<bool> = parts.iter().map(|_| dice(2) == 0).collect();
        let held = || {
            parts
                .iter()
                .zip(&seen)
                .filter(|(_, seen)| **seen)
                .map(|(part, _)| part)
        };
        let sections: Vec<Section> = held().filter_map(|part| part.1).collect();
        let zones: Vec<&str> = held()
            .filter(|part| part.1.is_none())
            .map(|part| part.2)
            .collect();
        let grants = history_and(&sections, &zones);
        let mut paths = vec![
            String::from("/api/revisions"),
            String::from("/api/revisions?limit=3"),
        ];
        for revision in made.iter().rev().take(9) {
            paths.push(format!("/api/revisions/{revision}/changes"));
            paths.push(format!("/api/revisions/{revision}/difference"));
        }
        let (token, _) = limited_with(&served.state, &grants);
        for path in paths {
            let (_, _, body) = send(&served.router, &token, (&Method::GET, &path), &[], "").await;
            for ((word, ..), seen) in parts.iter().zip(&seen) {
                assert!(
                    *seen || !body.contains(word),
                    "{case} {path} says {word}: {body}"
                );
            }
            let answer: Value = serde_json::from_str(&body).unwrap();
            for row in answer
                .as_array()
                .into_iter()
                .flatten()
                .filter(|row| row["hidden"] == true)
            {
                assert!(
                    row.get("actor").is_none() && row["command"] == "hidden",
                    "{row}"
                );
            }
        }
    }
}

/// The places of the list are not those of the comparisons: with each place of the list taken, a limited
/// account waits, a viewer reads the list, and a comparison answers. Break: take the places of the
/// comparisons, or send a viewer through the filter.
#[tokio::test(start_paused = true)]
async fn a_full_list_holds_no_comparison_back() {
    let served = served();
    let first = served.two_zones();
    served
        .submit(
            "next",
            2000,
            vec![replace("server.toml", "max_retries = 7\n")],
        )
        .unwrap();
    let taken = served.state.narrowing.available_permits();
    let taken = u32::try_from(taken).unwrap();
    let _held = served.state.narrowing.acquire_many(taken).await.unwrap();
    let (limited, _) = limited_with(&served.state, &history_and(&[], &["mine.test"]));
    let (viewer, _) =
        super::zone_tests::token_of(&served.state, tadoru_core::Role::Viewer, &Grants::default());
    let ask = async |token: &str, path: &str| {
        send(&served.router, token, (&Method::GET, path), &[], "")
            .await
            .0
    };
    assert_eq!(
        ask(&limited, "/api/revisions").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(ask(&viewer, "/api/revisions").await, StatusCode::OK);
    let path = format!("/api/revisions/{first}/difference");
    assert_eq!(ask(&viewer, &path).await, StatusCode::OK);
    assert_eq!(ask(&limited, &path).await, StatusCode::OK);
}

/// The other two settings that name a catalog zone. Break: leave one out.
#[tokio::test]
async fn each_setting_that_names_a_zone_is_withheld() {
    let served = served();
    served.two_zones();
    let headers = {
        let (token, _) = limited_with(&served.state, &history_and(&[], &["mine.test"]));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        headers
    };
    let now = crate::routes::now_seconds;
    let client = Client(None, None, false);
    let caller = crate::auth::reader(&served.state, &headers, client, Needs::Own, now)
        .await
        .unwrap();
    let reader = crate::difference::Reader::of(&served.state, &caller).unwrap();
    for (setting, id, wanted) in [
        ("catalog", "hidden", true),
        ("catalog_leaving", "hidden", true),
        ("member_of", "hidden", true),
        ("catalog", "mine", false),
        ("member_of", "gone", true),
        ("name", "hidden", false),
    ] {
        assert_eq!(
            reader.withholds(setting, &Value::from(id)),
            wanted,
            "{setting} {id}"
        );
    }
}

/// A revision of an older build that holds a file under a skipped name: the refusal names the file for a
/// viewer, and not for a caller who can view some parts alone. The switch of an older build needs debug
/// assertions. Break: give everybody the words with the file.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_skipped_name_goes_to_a_viewer_alone() {
    let served = served();
    served.two_zones();
    config::older_build_for_tests(&served.manager, true);
    let old = served
        .submit("old", 2000, vec![create(".hidden-note", "x")])
        .unwrap();
    config::older_build_for_tests(&served.manager, false);
    served
        .submit("next", 3000, vec![replace("server.toml", "# next\n")])
        .unwrap();
    let path = format!("/api/revisions/{old}/difference");
    for (grants, named) in [
        (history_and(&[], &["mine.test"]), false),
        (history_and(&FILES, &[]), true),
    ] {
        let (token, _) = limited_with(&served.state, &grants);
        let (status, _, body) = send(&served.router, &token, (&Method::GET, &path), &[], "").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("/problems/invalid-configuration"), "{body}");
        assert_eq!(body.contains("hidden-note"), named, "{body}");
    }
}

/// A change of the name of a zone shows the old name and the new one, so it takes a right on both. Break:
/// let one of the two names be enough.
#[tokio::test]
async fn a_rename_takes_a_right_on_both_names() {
    let served = served();
    let first = served.two_zones();
    let toml = "name = \"mine-now.test\"\nkind = \"primary\"\n";
    let moved = vec![replace("zones/hidden/zone.toml", toml)];
    let second = served.submit("moved", 2000, moved).unwrap();
    for (zones, seen) in [
        (vec!["mine-now.test"], false),
        (vec!["hidden.test"], false),
        (vec!["mine-now.test", "hidden.test"], true),
    ] {
        let reader = history_and(&[], &zones);
        for path in [
            format!("/api/revisions/{second}/changes"),
            format!("/api/revisions/{first}/difference"),
        ] {
            let (answer, body) = served.read(&reader, &path).await;
            assert_eq!(files(&answer).len(), usize::from(seen), "{zones:?} {body}");
            assert_eq!(answer["hidden"] == true, !seen, "{zones:?} {body}");
        }
        let row = served.newest(&reader).await;
        assert_eq!(row["hidden"] == true, !seen, "{zones:?} {row}");
    }
}
