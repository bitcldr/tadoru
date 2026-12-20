//! The tests of who owns the list file of an upload, each against a `blocking.toml` written out
//! here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use blocklist::SourceId;
use settings::blocking::{Blocking, Origin};

use super::*;

fn parsed(text: &str) -> Blocking {
    Blocking::from_text(text, Path::new("/nonexistent/tadoru-owner/blocking.toml")).unwrap()
}

fn id(text: &str) -> SourceId {
    SourceId::new(text).unwrap()
}

fn source(id: &str, key: &str) -> String {
    format!("[[source]]\nid = \"{id}\"\n{key}\n\n")
}

#[test]
fn a_new_id_is_new_and_an_uploaded_one_is_its_own() {
    let blocking = parsed(&format!(
        "{}{}",
        source("a", "path = \"blocklists/a.txt\""),
        source("b", "url = \"https://lists.example/b.txt\"")
    ));
    assert_eq!(owner_of(&blocking, &id("c")), Ok(Owner::New));
    match owner_of(&blocking, &id("a")) {
        Ok(Owner::Uploaded(found)) => assert_eq!(found.id().as_str(), "a"),
        other => panic!("the source a, and not {other:?}"),
    }
}

#[test]
fn the_place_written_with_dot_is_the_place() {
    let own = parsed(&source("a", "path = \"./blocklists/a.txt\""));
    assert!(matches!(owner_of(&own, &id("a")), Ok(Owner::Uploaded(_))));
    let other = parsed(&source("b", "path = \"./blocklists/a.txt\""));
    assert_eq!(
        owner_of(&other, &id("a")),
        Err(Unowned::Shared { by: id("b") })
    );
}

#[test]
fn a_source_with_a_url_or_another_path_is_not_uploaded() {
    for (key, origin) in [
        (
            "url = \"https://lists.example/a.txt\"",
            Origin::Url(String::from("https://lists.example/a.txt")),
        ),
        (
            "path = \"lists/a.txt\"",
            Origin::Path(PathBuf::from("lists/a.txt")),
        ),
        (
            "path = \"blocklists/a/b.txt\"",
            Origin::Path(PathBuf::from("blocklists/a/b.txt")),
        ),
        (
            "path = \"Blocklists/a.txt\"",
            Origin::Path(PathBuf::from("Blocklists/a.txt")),
        ),
    ] {
        let blocking = parsed(&source("a", key));
        assert_eq!(
            owner_of(&blocking, &id("a")),
            Err(Unowned::NotUploaded { origin }),
            "{key}"
        );
    }
    let problem = Unowned::NotUploaded {
        origin: Origin::Url(String::from("https://lists.example/a.txt")),
    }
    .problem(&id("a"), crate::list_upload::owner::Act::Upload);
    assert_eq!(
        serde_json::to_value(&problem).unwrap(),
        serde_json::json!({
            "type": "/problems/source-not-uploaded",
            "title": "The source reads its list from somewhere else",
            "status": 409,
            "detail": "source a reads a list at https://lists.example, and an upload writes only \
                       the list of a source that reads blocklists/a.txt. Upload it under another \
                       id, or change the source with PATCH /api/blocking",
            "file": "blocklists/a.txt",
        })
    );
}

#[test]
fn a_file_that_another_source_reads_is_shared() {
    let others = format!(
        "{}{}",
        source("b", "path = \"blocklists/a.txt\""),
        source("c", "path = \"blocklists/a.txt\"")
    );
    // For a new id, and for an id that reads the place itself.
    let new = parsed(&others);
    assert_eq!(
        owner_of(&new, &id("a")),
        Err(Unowned::Shared { by: id("b") })
    );
    let own = parsed(&format!(
        "{}{others}",
        source("a", "path = \"blocklists/a.txt\"")
    ));
    assert_eq!(
        owner_of(&own, &id("a")),
        Err(Unowned::Shared { by: id("b") })
    );
    // The control: a source in another case is not the place.
    let cased = parsed(&source("b", "path = \"Blocklists/a.txt\""));
    assert_eq!(owner_of(&cased, &id("a")), Ok(Owner::New));
    assert_eq!(
        serde_json::to_value(
            Unowned::Shared { by: id("b") }
                .problem(&id("a"), crate::list_upload::owner::Act::Upload)
        )
        .unwrap(),
        serde_json::json!({
            "type": "/problems/list-shared",
            "title": "Another source reads this list",
            "status": 409,
            "detail": "source b reads blocklists/a.txt too, and an upload never changes the list \
                       of another source. Upload it under another id, or change path of source b \
                       first",
            "file": "blocklists/a.txt",
            "source": "b",
        })
    );
}

/// The refusal of a shared file names the other source in `source`, for the upload and the delete,
/// with the words of each act as they were. A source of the id that reads elsewhere names none.
/// Breaks: no `source`; a `source` on `source-not-uploaded` too; the id of the request in `source`.
#[test]
fn a_shared_file_names_the_other_source_in_its_own_member() {
    use crate::list_upload::owner::Act;
    let shared = Unowned::Shared { by: id("reader") };
    let upload = shared.problem(&id("taken"), Act::Upload);
    assert_eq!(upload.source.as_deref(), Some("reader"));
    assert_eq!(
        upload.detail,
        "source reader reads blocklists/taken.txt too, and an upload never changes the list of \
         another source. Upload it under another id, or change path of source reader first"
    );
    let delete = shared.problem(&id("taken"), Act::Delete);
    assert_eq!(delete.source.as_deref(), Some("reader"));
    assert_eq!(
        delete.detail,
        "source reader reads blocklists/taken.txt too, and a delete never removes the list of \
         another source. Change path of source reader first"
    );
    let elsewhere = Unowned::NotUploaded {
        origin: Origin::Url(String::from("https://lists.example/a.txt")),
    };
    for act in [Act::Upload, Act::Delete] {
        let problem = elsewhere.problem(&id("taken"), act);
        assert_eq!(problem.kind, "/problems/source-not-uploaded");
        assert_eq!(problem.source, None, "{act:?}");
        assert!(
            serde_json::to_value(&problem)
                .unwrap()
                .get("source")
                .is_none(),
            "{act:?}"
        );
    }
}

#[test]
fn a_url_source_of_the_id_is_refused_before_a_shared_file() {
    let blocking = parsed(&format!(
        "{}{}",
        source("a", "url = \"https://lists.example/a.txt\""),
        source("b", "path = \"blocklists/a.txt\"")
    ));
    assert!(matches!(
        owner_of(&blocking, &id("a")),
        Err(Unowned::NotUploaded { .. })
    ));
}

/// The place keeps the bound of a list file, 16 MiB, and not the 4 MiB of every other file.
#[test]
fn the_place_is_a_list_file() {
    let place = place_of(&id("a"));
    assert_eq!(place, PathBuf::from("blocklists/a.txt"));
    assert_eq!(settings::max_bytes_of(&place), 16 * 1024 * 1024);
}

/// The words of a source that reads a URL hold its scheme and its host alone: no port, path, query
/// or fragment, which can hold a token.
#[test]
fn a_url_shows_its_scheme_and_host_alone() {
    for (url, shown) in [
        (
            "https://lists.example/a.txt?token=s3cr3t",
            "https://lists.example",
        ),
        (
            "https://lists.example:8443/p/s3cr3t#frag",
            "https://lists.example",
        ),
        ("https://[2001:db8::1]:443/s3cr3t", "https://[2001:db8::1]"),
        ("https://lists.example", "https://lists.example"),
    ] {
        assert_eq!(super::scheme_and_host(url), shown, "{url}");
    }
}
