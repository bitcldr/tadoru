//! Tests of `tadoru zone convert --kind secondary`: the option, the request, each output line and
//! each refusal. Each test names its break.

use super::zone_convert::{self as zc, Convert, ConvertKind};
use crate::cli::tests::{fake_roots, fake_server_of, http, problem};

fn convert_to(kind: ConvertKind) -> Convert {
    Convert {
        kind,
        name_server: None,
        addresses: Vec::new(),
        serial: None,
        primaries: Vec::new(),
        servers: Vec::new(),
        id: None,
    }
}

fn secondary_of(primaries: &[&str]) -> Convert {
    Convert {
        primaries: primaries.iter().map(|text| (*text).to_owned()).collect(),
        ..convert_to(ConvertKind::Secondary)
    }
}

/// The JSON body of a request that the fake server kept.
fn json_of(request: &str) -> serde_json::Value {
    serde_json::from_str(&request[request.find("\r\n\r\n").unwrap() + 4..]).unwrap()
}

fn ok_json(body: &serde_json::Value) -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\n",
        &body.to_string(),
    )
}

/// A fake server: the read of the zone gets an entity tag, every other request gets `answer`.
fn zone_server_of(
    dir: &std::path::Path,
    answer: impl Fn(&str) -> String + Send + 'static,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    fake_server_of(dir, move |request| {
        if request.starts_with("GET ") {
            http(
                "200 OK",
                "Content-Type: application/json\r\nETag: \"7-abc\"\r\n",
                "{}",
            )
        } else {
            answer(request)
        }
    })
}

/// `--kind secondary` is read, and the primaries are read in the order given. Break: the enum
/// has no `secondary` value, so the parse fails.
#[test]
fn the_kind_secondary_is_read_with_its_primaries() {
    use clap::Parser as _;
    let args = crate::Args::try_parse_from([
        "tadoru",
        "zone",
        "convert",
        "corp",
        "--kind",
        "secondary",
        "--primary",
        "10.0.0.53",
        "--primary",
        "[2001:db8::53]:5353",
    ])
    .unwrap();
    let Some(crate::Command::Zone {
        what: super::ZoneCommand::Convert {
            kind, primaries, ..
        },
    }) = args.command
    else {
        panic!("not a convert");
    };
    assert_eq!(kind, ConvertKind::Secondary);
    assert_eq!(primaries, ["10.0.0.53", "[2001:db8::53]:5353"]);
}

/// The body of a secondary holds the kind, the primaries as given, and a new id: nothing else.
/// Break: the body of a secondary carries `serial` or an empty `addresses`, or drops `id`.
#[test]
fn a_convert_to_a_secondary_sends_the_kind_and_the_primaries_alone() {
    let body = |convert: &Convert| -> serde_json::Value {
        serde_json::from_str(&zc::convert_body(convert).unwrap()).unwrap()
    };
    assert_eq!(
        body(&secondary_of(&["10.0.0.53", "[2001:db8::53]:5353"])),
        serde_json::json!({"kind": "secondary", "primaries": ["10.0.0.53", "[2001:db8::53]:5353"]})
    );
    let moved = Convert {
        id: Some(String::from("corp2")),
        ..secondary_of(&["10.0.0.53"])
    };
    assert_eq!(
        body(&moved),
        serde_json::json!({"kind": "secondary", "primaries": ["10.0.0.53"], "id": "corp2"})
    );
}

/// The convert reads the zone, then sends the body against its tag under a key, and prints the
/// words of a secondary. Break: `word` of the kind says `stub`, or the send drops the tag.
#[test]
fn a_convert_to_a_secondary_is_sent_against_the_tag_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let seen = zone_server_of(dir.path(), |_| {
        ok_json(
            &serde_json::json!({"revision": 12, "command": "convert-zone-corp",
            "zone": "corp", "carried": ["enabled"], "dropped": ["records"]}),
        )
    });
    zc::convert_zone(
        &fake_roots(dir.path()),
        "corp",
        &secondary_of(&["10.0.0.53"]),
        false,
    )
    .unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    let post = requests[1].to_ascii_lowercase();
    assert!(
        post.starts_with("post http://localhost/api/zones/corp/convert ")
            && post.contains("if-match: \"7-abc\"")
            && post.contains("idempotency-key: zone-convert-"),
        "{post}"
    );
    assert_eq!(
        json_of(&requests[1]),
        serde_json::json!({"kind": "secondary", "primaries": ["10.0.0.53"]})
    );
    let id = zone::ZoneId::new("corp").unwrap();
    let said = zc::converted_said(
        &id,
        ConvertKind::Secondary,
        &serde_json::json!({"revision": 12, "command": "convert-zone-corp", "zone": "corp",
            "carried": ["enabled"], "dropped": ["records"]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        said,
        "converted zone corp to a secondary as revision 12\ncommand: convert-zone-corp\n\
         carried: enabled\ndropped: records"
    );
}

/// A convert from a secondary to a primary prints the lines of a primary, with the new id. Break:
/// the word of `ConvertKind::Primary` is another word.
#[test]
fn a_convert_of_a_secondary_to_a_primary_says_a_primary() {
    let id = zone::ZoneId::new("corp").unwrap();
    let said = zc::converted_said(
        &id,
        ConvertKind::Primary,
        r#"{"revision": 3, "command": "convert-zone-corp", "zone": "corp2", "carried": [], "dropped": []}"#,
    )
    .unwrap();
    assert_eq!(
        said,
        "converted zone corp as corp2 to a primary as revision 3\ncommand: convert-zone-corp\n\
         carried: none\ndropped: none"
    );
}

/// The check goes to the check route with the same body, and says what it would make. Break: the
/// check line names the old kind or says the convert changed something.
#[test]
fn a_check_of_a_convert_to_a_secondary_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seen = zone_server_of(dir.path(), |_| {
        ok_json(
            &serde_json::json!({"zone": "corp", "unchanged": false, "results_owed": false,
            "carried": ["enabled"], "dropped": []}),
        )
    });
    zc::convert_zone(
        &fake_roots(dir.path()),
        "corp",
        &secondary_of(&["10.0.0.53"]),
        true,
    )
    .unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .starts_with("post http://localhost/api/zones/corp/convert/check "),
        "{}",
        requests[0]
    );
    assert_eq!(
        json_of(&requests[0]),
        serde_json::json!({"kind": "secondary", "primaries": ["10.0.0.53"]})
    );
    let id = zone::ZoneId::new("corp").unwrap();
    let said = zc::checked_said(
        &id,
        ConvertKind::Secondary,
        &serde_json::json!({"zone": "corp", "unchanged": false, "carried": [], "dropped": []})
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        said,
        "zone corp can be converted to a secondary. Nothing was changed\ncarried: none\n\
         dropped: none"
    );
    let said = zc::checked_said(
        &id,
        ConvertKind::Secondary,
        &serde_json::json!({"zone": "corp", "unchanged": true, "command": "convert-zone-corp",
            "revision": 9, "carried": [], "dropped": []})
        .to_string(),
    )
    .unwrap();
    assert!(
        said.starts_with(
            "the convert of zone corp would change nothing: it landed already, as command \
             convert-zone-corp at revision 9\n"
        ),
        "{said}"
    );
}

/// The options that make no sense for a secondary are refused before a request or the roots.
/// Break: the check lets a secondary through with no primary, or with a key of a primary or a
/// static stub.
#[test]
fn the_options_that_a_secondary_refuses_are_refused_before_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let seen = zone_server_of(dir.path(), |_| ok_json(&serde_json::json!({})));
    let with = |change: &dyn Fn(&mut Convert)| {
        let mut convert = secondary_of(&["10.0.0.53"]);
        change(&mut convert);
        zc::convert_zone(&fake_roots(dir.path()), "corp", &convert, false).unwrap_err()
    };
    let records = "--name-server, --address and --serial make the records of a primary, and a \
                   secondary copies its records: leave them out with --kind secondary";
    let said =
        zc::convert_zone(&fake_roots(dir.path()), "corp", &secondary_of(&[]), false).unwrap_err();
    assert_eq!(
        said,
        "--kind secondary needs --primary ADDRESS, once for each primary to copy the zone from"
    );
    let said = with(&|convert| convert.name_server = Some(String::from("ns.corp")));
    assert_eq!(said, records);
    let said = with(&|convert| convert.addresses = vec!["192.0.2.1".parse().unwrap()]);
    assert_eq!(said, records);
    let said = with(&|convert| convert.serial = Some(String::from("date")));
    assert_eq!(said, records);
    let said = with(&|convert| convert.servers = vec![String::from("ns.corp.")]);
    assert_eq!(
        said,
        "--server is the list of a static stub: leave it out with --kind secondary, and give \
         --primary"
    );
    assert!(seen.lock().unwrap().is_empty(), "no request went");
    // The other kinds keep sending what they were given: the server judges them.
    let mut stub = convert_to(ConvertKind::Stub);
    stub.name_server = Some(String::from("ns.corp"));
    assert!(zc::convert_body(&stub).is_ok());
}

/// A secondary with no copy, converted to a primary, is the 409 `zone-unloaded`: the command prints
/// the words of the server and says that nothing changed. Break: the note is dropped, or it is
/// added for a refusal of another type.
#[test]
fn a_secondary_with_no_copy_made_a_primary_is_refused_with_a_note() {
    let dir = tempfile::tempdir().unwrap();
    let _ = zone_server_of(dir.path(), |_| {
        problem(
            "409 Conflict",
            "zone-unloaded",
            "zone corp is a secondary zone that holds no copy yet",
        )
    });
    let said = zc::convert_zone(
        &fake_roots(dir.path()),
        "corp",
        &convert_to(ConvertKind::Primary),
        false,
    )
    .unwrap_err();
    assert!(
        said.contains("holds no copy yet")
            && said.contains("Nothing was changed. Run this again after zone corp loads"),
        "{said}"
    );
    let id = zone::ZoneId::new("corp").unwrap();
    let other = crate::socket::Answer {
        status: 409,
        tag: None,
        retry_after: None,
        body:
            serde_json::json!({"type": "/problems/zone-frozen", "title": "t", "detail": "frozen"})
                .to_string(),
    };
    let said = zc::convert_refused(&other, &id, false, zc::Sent::Check);
    assert!(!said.contains("loads its first copy"), "{said}");
}

/// The 422 `same-kind` of a secondary keeps its words and names a secondary in the note. Break:
/// the note says only "a primary or a stub".
#[test]
fn a_secondary_that_is_one_already_is_refused_with_the_words_of_the_server() {
    let id = zone::ZoneId::new("corp").unwrap();
    let answer = crate::socket::Answer {
        status: 422,
        tag: None,
        retry_after: None,
        body: serde_json::json!({"type": "/problems/same-kind", "title": "t",
            "detail": "zone corp is a secondary zone already. Change its primaries with PATCH"})
        .to_string(),
    };
    let said = zc::convert_refused(&answer, &id, false, zc::Sent::Convert);
    assert!(
        said.starts_with("zone corp is a secondary zone already. Change its primaries with PATCH")
            && said.contains("shows a primary, a stub or a secondary"),
        "{said}"
    );
}
