//! The notes of each record of a page, `comment` and `expires_at`.

use axum::http::StatusCode;
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use super::{bare, json, post, records};
use crate::zones::tests::call;

/// 2099-01-01T00:00:00Z, in seconds since 1970.
const LATE: u64 = 4_070_908_800;

/// A server with `keyed-zone`, which has `record_expiry`, and `plain-zone`, which has not. Each
/// holds the same records: `www` with an expiry mark and a comment, `bare` with neither, and `old`
/// turned off with a comment.
fn noted() -> (tempfile::TempDir, crate::ApiState) {
    let (dir, state, manager, _token) = crate::testing::served_as(Role::Operator);
    let records = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 ) ; the start of the zone\n@ IN NS ns\n\
                   ns IN A 192.0.2.1\n\
                   www IN A 192.0.2.8 ;expires=2099-01-01T00:00:00Z the web server\n\
                   bare IN A 192.0.2.9\n\
                   ;off old IN A 192.0.2.7 ; kept for later\n";
    let mut files = Vec::new();
    for (id, apex, extra) in [
        ("keyed-zone", "keyed.test", "record_expiry = true\n"),
        ("plain-zone", "plain.test", ""),
    ] {
        files.push(config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
            content: format!("name = \"{apex}\"\nkind = \"primary\"\n{extra}"),
        });
        files.push(config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/records.zone")),
            content: records.to_owned(),
        });
    }
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("two-zones").unwrap(),
                origin: tadoru_core::ChangeOrigin::Api {
                    user: "tester".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    (dir, state)
}

/// The line of `page` whose record starts with `owner`.
fn line<'a>(page: &'a serde_json::Value, owner: &str) -> &'a serde_json::Value {
    page["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["record"].as_str().unwrap().starts_with(owner))
        .unwrap_or_else(|| panic!("no line of {owner} in {page}"))
}

/// A page gives the comment and the expiry time of a record that has both, neither on a record
/// with none, the comment of a record turned off, and the comment of the SOA. In a zone without
/// `record_expiry` the mark is part of the comment, after its `;`, as the zone reads it, and
/// `expires_at` is absent. Break: the comment left out.
#[tokio::test]
async fn a_page_gives_the_comment_and_the_expiry_time_of_each_record() {
    let (_dir, state) = noted();
    let router = bare(state);
    let (status, _, body) = call(&router, records("keyed-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page = json(&body);
    let www = line(&page, "www.keyed.test.");
    assert_eq!(www["comment"], "the web server", "{www}");
    assert_eq!(www["expires_at"], LATE, "{www}");
    let bare_line = line(&page, "bare.keyed.test.");
    assert!(
        bare_line.get("comment").is_none() && bare_line.get("expires_at").is_none(),
        "{bare_line}"
    );
    let soa = line(&page, "keyed.test. 300 IN SOA");
    assert_eq!(soa["comment"], "the start of the zone", "{soa}");
    let old = line(&page, "old.keyed.test.");
    assert_eq!(
        (&old["off"], &old["comment"]),
        (
            &serde_json::json!(true),
            &serde_json::json!("kept for later")
        )
    );

    let (status, _, body) = call(&router, records("plain-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page = json(&body);
    let www = line(&page, "www.plain.test.");
    assert!(www.get("expires_at").is_none(), "{www}");
    assert_eq!(
        www["comment"], "expires=2099-01-01T00:00:00Z the web server",
        "the mark is part of the comment, after its `;`: {www}"
    );
}

/// A note through the record route shows in the next page, and moves the version: the notes are
/// inside the version and the entity tag, unlike `modified_at`. A clear takes the field away.
/// Break: the notes read from a copy of the zone older than the version.
#[tokio::test]
async fn a_note_shows_in_the_page_and_moves_the_version() {
    let (_dir, state) = noted();
    let router = bare(state);
    let (_, before, _) = call(&router, records("keyed-zone")).await;
    let note = r#"{"notes": [{"record": "bare.keyed.test. A 192.0.2.9", "comment": "a new note", "expires_at": 4070908800}]}"#;
    let (status, _, body) = call(&router, post("keyed-zone", "k1", note)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, after, body) = call(&router, records("keyed-zone")).await;
    assert_ne!(before, after, "the version moved");
    let page = json(&body);
    let bare_line = line(&page, "bare.keyed.test.");
    assert_eq!(
        (&bare_line["comment"], &bare_line["expires_at"]),
        (&serde_json::json!("a new note"), &serde_json::json!(LATE)),
        "{bare_line}"
    );
    let clear = r#"{"notes": [{"record": "www.keyed.test. A 192.0.2.8", "comment": null}]}"#;
    let (status, _, body) = call(&router, post("keyed-zone", "k2", clear)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, _, body) = call(&router, records("keyed-zone")).await;
    let page = json(&body);
    let www = line(&page, "www.keyed.test.");
    assert!(www.get("comment").is_none(), "{www}");
    assert_eq!(www["expires_at"], LATE, "the time stays: {www}");
}
