//! Tests of the secondary zone in `tadoru zone`: `create --kind secondary`, `refresh --full`, and
//! the kind and the state of a secondary in `list`. Each test names its break.

use crate::cli::tests::{fake_roots, fake_server, fake_server_of, http, problem};

/// The words after `tadoru zone`, as the command line reads them.
fn parsed(words: &[&str]) -> Result<super::ZoneCommand, clap::Error> {
    use clap::Parser as _;
    let args = crate::Args::try_parse_from(["tadoru", "zone"].iter().chain(words))?;
    match args.command {
        Some(crate::Command::Zone { what }) => Ok(what),
        other => panic!("{words:?} is not zone: {other:?}"),
    }
}

/// The JSON body of a request that the fake server kept.
fn json_of(request: &str) -> serde_json::Value {
    serde_json::from_str(&request[request.find("\r\n\r\n").unwrap() + 4..]).unwrap()
}

fn created() -> String {
    http(
        "201 Created",
        "Content-Type: application/json\r\n",
        r#"{"revision": 9, "command": "create-zone-corp", "zone": "corp"}"#,
    )
}

/// The options read: `--kind secondary` with each `--primary` in the order given, and a primary
/// by default. Break: `--primary` reads one value only (`num_args`), or the default kind is
/// `secondary`.
#[test]
fn the_options_of_a_secondary_create_are_read() {
    let super::ZoneCommand::Create {
        kind, primaries, ..
    } = parsed(&[
        "create",
        "corp",
        "--name",
        "corp.example",
        "--kind",
        "secondary",
        "--primary",
        "10.0.0.53",
        "--primary",
        "[2001:db8::53]:5353",
    ])
    .unwrap()
    else {
        panic!("not a create");
    };
    assert_eq!(kind, super::CreateKind::Secondary);
    assert_eq!(primaries, ["10.0.0.53", "[2001:db8::53]:5353"]);
    let super::ZoneCommand::Create { kind, .. } =
        parsed(&["create", "lab", "--name", "lab.test"]).unwrap()
    else {
        panic!("not a create");
    };
    assert_eq!(kind, super::CreateKind::Primary);
    assert!(parsed(&["create", "lab", "--name", "lab.test", "--kind", "stub"]).is_err());
}

/// The kind decides which options go together, before any request. Break: the check of a kind
/// takes a primary beside `--kind primary`, or a secondary with no `--primary`.
#[test]
fn the_options_that_the_kind_refuses_are_refused_before_a_request() {
    use super::CreateKind::{Primary, Secondary};
    let primaries = [String::from("10.0.0.53")];
    let address = ["192.0.2.1".parse().unwrap()];
    let said = super::create_kind_checked(Primary, None, &[], &primaries, &[]).unwrap_err();
    assert!(
        said.contains("--primary") && said.contains("--kind secondary"),
        "{said}"
    );
    let said = super::create_kind_checked(Secondary, None, &[], &[], &[]).unwrap_err();
    assert!(said.contains("--kind secondary needs --primary"), "{said}");
    let said =
        super::create_kind_checked(Secondary, Some("ns.corp"), &[], &primaries, &[]).unwrap_err();
    assert!(said.contains("--name-server and --address"), "{said}");
    let said = super::create_kind_checked(Secondary, None, &address, &primaries, &[]).unwrap_err();
    assert!(said.contains("--name-server and --address"), "{said}");
    super::create_kind_checked(Secondary, None, &[], &primaries, &[]).expect("a secondary");
    super::create_kind_checked(Primary, Some("ns.lab"), &address, &[], &[]).expect("a primary");
}

/// `zone create --kind secondary` sends `POST /api/zones` with the id, the name, the kind and the
/// primaries, and no `name_server`, no `addresses`, no `If-Match` and no key, which the server
/// refuses for this kind. It says the zone serves nothing until its first transfer.
/// Break: the body also carries `"addresses": []`.
#[test]
fn a_secondary_create_sends_the_kind_and_the_primaries_alone() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server_of(dir.path(), |_| created());
    super::create_secondary(
        &fake_roots(dir.path()),
        "corp",
        "corp.example",
        &[String::from("10.0.0.53"), String::from("10.0.0.54:5353")],
    )
    .expect("a create that landed");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let post = requests[0].to_ascii_lowercase();
    assert!(
        post.starts_with("post http://localhost/api/zones "),
        "{post}"
    );
    assert!(
        !post.contains("if-match") && !post.contains("idempotency-key"),
        "{post}"
    );
    assert_eq!(
        json_of(&requests[0]),
        serde_json::json!({"id": "corp", "name": "corp.example", "kind": "secondary",
                           "primaries": ["10.0.0.53", "10.0.0.54:5353"]})
    );
}

/// The id is checked before a request goes, and the server must run. Break: the id is not
/// checked.
#[test]
fn a_secondary_create_needs_an_id_and_a_server() {
    let dir = tempfile::tempdir().unwrap();
    let said = super::create_secondary(&fake_roots(dir.path()), "corp", "corp.example", &[])
        .expect_err("no server");
    assert!(said.contains("no server is answering"), "{said}");
    let seen = fake_server_of(dir.path(), |_| created());
    let said = super::create_secondary(&fake_roots(dir.path()), "../x", "x.example", &[])
        .expect_err("a bad id");
    assert!(said.contains("../x is not a zone id"), "{said}");
    assert!(seen.lock().unwrap().is_empty());
}

/// The refusals of a secondary create keep the words of the server, and a zone
/// that exists gets the note that the create can have landed. Break: the create answers `Ok` for
/// a refusal, or uses `answer.body` in place of the problem.
#[test]
fn a_secondary_create_refused_prints_the_words_of_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| {
        problem("409 Conflict", "zone-exists", "zone corp exists")
    });
    let said = super::create_secondary(&fake_roots(dir.path()), "corp", "corp.example", &[])
        .expect_err("a zone that exists");
    assert!(
        said.contains("zone corp exists") && said.contains("can have landed"),
        "{said}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| {
        http(
            "422 Unprocessable Entity",
            "Content-Type: application/problem+json\r\n",
            r#"{"type":"/problems/invalid-zone","title":"t","detail":"nine primaries"}"#,
        )
    });
    let said = super::create_secondary(&fake_roots(dir.path()), "corp", "corp.example", &[])
        .expect_err("nine primaries");
    assert!(said.contains("nine primaries"), "{said}");
}

/// The ok line names the zone, the name, each primary and the revision, and that the zone loads
/// at its first transfer. Break: the line drops the primaries.
#[test]
fn a_secondary_create_says_what_it_made() {
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| created());
    let said = super::create_secondary(
        &fake_roots(dir.path()),
        "corp",
        "corp.example",
        &[String::from("10.0.0.53"), String::from("10.0.0.54")],
    )
    .unwrap();
    assert!(
        said.starts_with(
            "made secondary zone corp for corp.example from 10.0.0.53, 10.0.0.54 as revision 9."
        ) && said.contains("unloaded"),
        "{said}"
    );
}

/// The refresh with `--full` sends `{"full":true}` to the refresh route, no key and no
/// `If-Match`, and prints the ask as one for a whole transfer. Break: the body is `{}`.
#[test]
fn a_full_refresh_sends_full_true() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server_of(dir.path(), |_| {
        http(
            "202 Accepted",
            "Content-Type: application/json\r\n",
            r#"{"zone":"corp","started":true,"running":true,"queued":false,"next_refresh_at":1795680060}"#,
        )
    });
    let said =
        super::refresh_full(&fake_roots(dir.path()), "corp").expect("an ask that the task took");
    assert!(
        said.starts_with("asked zone corp to refresh with a whole transfer: a refresh started\n"),
        "{said}"
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let post = requests[0].to_ascii_lowercase();
    assert!(
        post.starts_with("post http://localhost/api/zones/corp/refresh "),
        "{post}"
    );
    assert!(
        !post.contains("if-match") && !post.contains("idempotency-key"),
        "{post}"
    );
    assert_eq!(json_of(&requests[0]), serde_json::json!({"full": true}));
}

/// `--full` is read, and `zone refresh` with no flag keeps the empty object. Break: `full`
/// defaults to true.
#[test]
fn the_flag_full_is_read() {
    let super::ZoneCommand::Refresh { zone, full } =
        parsed(&["refresh", "corp", "--full"]).unwrap()
    else {
        panic!("not a refresh");
    };
    assert!(full && zone == "corp");
    let super::ZoneCommand::Refresh { full, .. } = parsed(&["refresh", "corp"]).unwrap() else {
        panic!("not a refresh");
    };
    assert!(!full);
}

/// The lines of a full refresh: the ask for a whole transfer, for each answer of the task.
/// Break: the first line stays as a refresh with no `--full` says it.
#[test]
fn a_full_refresh_prints_each_answer() {
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| {
        http(
            "202 Accepted",
            "Content-Type: application/json\r\n",
            r#"{"zone":"corp","started":false,"running":true,"queued":false,"next_refresh_at":1795680060}"#,
        )
    });
    let said = super::refresh_full(&fake_roots(dir.path()), "corp").unwrap();
    assert!(
        said.starts_with(
            "asked zone corp to refresh with a whole transfer: a refresh runs already, and this started nothing\n"
        ) && said.contains("next refresh at: "),
        "{said}"
    );
}

fn refused(status: u16, kind: &str, detail: &str) -> crate::socket::Answer {
    crate::socket::Answer {
        status,
        tag: None,
        retry_after: None,
        body: serde_json::json!({"type": format!("/problems/{kind}"), "title": "t",
                                 "detail": detail})
        .to_string(),
    }
}

/// The refusals of a full refresh. A learned stub is pointed at the refresh with no flag and is
/// not called a primary, a secondary that is off keeps the words of the server, and a busy task
/// says that nothing started. Break: the stub arm is dropped, so the note of a primary shows.
#[test]
fn a_full_refresh_refused_prints_the_words_of_the_server() {
    let id = zone::ZoneId::new("corp").unwrap();
    let said = super::refresh_full_refused(
        &refused(
            409,
            "zone-kind",
            "corp is a stub zone that learns its servers, and only a secondary zone takes a whole transfer. Send no body, or {}",
        ),
        &id,
    );
    assert!(
        said.contains("only a secondary zone takes")
            && said.contains("`tadoru zone refresh corp` without --full")
            && !said.contains("primary holds"),
        "{said}"
    );
    let said = super::refresh_full_refused(
        &refused(
            409,
            "zone-kind",
            "corp is a static stub, whose servers are in its records.zone, so it has nothing to refresh",
        ),
        &id,
    );
    assert!(
        said.contains("--full is for a secondary zone")
            && said.contains("`tadoru zone refresh corp` with no flag refreshes a stub")
            && !said.contains("zone convert"),
        "{said}"
    );
    let said = super::refresh_full_refused(
        &refused(
            409,
            "zone-off",
            "zone.toml turns the secondary zone corp off",
        ),
        &id,
    );
    assert_eq!(said, "zone.toml turns the secondary zone corp off");
    let said = super::refresh_full_refused(&refused(503, "refresh-busy", "the task is busy"), &id);
    assert!(said.contains("Nothing started"), "{said}");
    let said = super::refresh_full_refused(
        &refused(
            409,
            "zone-kind",
            "corp is a primary zone, so it has nothing to refresh",
        ),
        &id,
    );
    assert!(said.contains("needs no refresh"), "{said}");
}

/// A bad id and no server are refused for `--full` too. Break: the id is not checked.
#[test]
fn a_full_refresh_needs_an_id_and_a_server() {
    let dir = tempfile::tempdir().unwrap();
    let said = super::refresh_full(&fake_roots(dir.path()), "corp").expect_err("no server");
    assert!(said.contains("`tadoru zone refresh` works"), "{said}");
    let seen = fake_server_of(dir.path(), |_| created());
    let said = super::refresh_full(&fake_roots(dir.path()), "../x").expect_err("a bad id");
    assert!(said.contains("../x is not a zone id"), "{said}");
    assert!(seen.lock().unwrap().is_empty());
}

/// `zone list` for a secondary: the kind, and for a zone with no copy or an expired one the state
/// is `unloaded` or `expired` with the reason, with no serial and no count. A secondary with a
/// copy reads as a zone that serves. A secondary turned off keeps `off`. Break: the state column
/// takes the `state` word of the row alone.
#[test]
fn a_secondary_zone_lists_its_kind_and_its_state() {
    let rows = serde_json::json!([
        {"id": "fresh", "name": "fresh.example.", "kind": "secondary", "enabled": true,
         "state": "static", "serial": 10, "records": 3, "records_off": 0},
        {"id": "new", "name": "new.example.", "kind": "secondary", "enabled": true,
         "state": "static", "serving": "unloaded",
         "reason": "the secondary zone holds no copy yet, so it answers SERVFAIL for every name until a copy from its primaries loads"},
        {"id": "old", "name": "old.example.", "kind": "secondary", "enabled": true,
         "state": "static", "serving": "expired", "serial": 7,
         "reason": "the copy of the secondary zone passed its deadline with no check of its primaries that worked, so it answers SERVFAIL for every name until a check works or a new copy loads"},
        {"id": "off", "name": "off.example.", "kind": "secondary", "enabled": false,
         "state": "static", "serving": "off", "reason": "zone.toml turns the zone off",
         "serial": 4, "records": 1, "records_off": 0}
    ]);
    let printed = super::zone_lines(rows.as_array().unwrap());
    let expected = [
        "fresh  fresh.example.  secondary  static    serial 10  3 records",
        "new    new.example.    secondary  unloaded                        the secondary zone holds no copy yet, so it answers SERVFAIL for every name until a copy from its primaries loads",
        "old    old.example.    secondary  expired   serial 7              the copy of the secondary zone passed its deadline with no check of its primaries that worked, so it answers SERVFAIL for every name until a check works or a new copy loads",
        "off    off.example.    secondary  static    serial 4   1 record   off: zone.toml turns the zone off",
    ];
    assert_eq!(printed, format!("{}\n", expected.join("\n")), "{printed}");
}

/// A primary that is stopped with the word `unloaded` in its row is not read as a secondary: the
/// state column keeps `static`, and the reason keeps its word. Break: `copy_stop` drops the test
/// of the kind.
#[test]
fn only_a_secondary_takes_the_state_of_a_missing_copy() {
    let rows = serde_json::json!([
        {"id": "p", "name": "p.test.", "kind": "primary", "enabled": true, "state": "static",
         "serving": "unloaded", "reason": "odd"}
    ]);
    assert_eq!(
        super::zone_lines(rows.as_array().unwrap()),
        "p  p.test.  primary  static      unloaded: odd\n"
    );
}

/// `zone refresh` with `full` sends `{"full":true}` through `zone(...)`, and without it `{}`.
/// Break: the dispatch ignores `full` and always takes the old function.
#[test]
fn the_command_sends_full_only_where_the_flag_is_given() {
    for (full, body) in [
        (true, serde_json::json!({"full": true})),
        (false, serde_json::json!({})),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server_of(dir.path(), |_| {
            http(
                "202 Accepted",
                "Content-Type: application/json\r\n",
                r#"{"zone":"corp","started":true,"running":true,"queued":false}"#,
            )
        });
        let code = super::zone(
            super::ZoneCommand::Refresh {
                zone: String::from("corp"),
                full,
            },
            || Ok(fake_roots(dir.path())),
        );
        assert_eq!(code, std::process::ExitCode::SUCCESS);
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(json_of(&requests[0]), body, "full {full}");
    }
}

/// A secondary create with no primary is refused through `zone(...)` before the roots are read,
/// and one with a primary reads them. Break: the roots are read before the check of the kind.
#[test]
fn the_command_refuses_a_secondary_with_no_primary_before_the_roots() {
    for (primaries, reads) in [(Vec::new(), false), (vec![String::from("10.0.0.53")], true)] {
        let read = std::cell::Cell::new(false);
        let code = super::zone(
            super::ZoneCommand::Create {
                zone: String::from("corp"),
                name: Some(String::from("corp.example")),
                kind: super::CreateKind::Secondary,
                name_server: None,
                addresses: Vec::new(),
                primaries,
                primary_pins: Vec::new(),
                primary_client_certificate: false,
                member_names: Vec::new(),
            },
            || {
                read.set(true);
                Err(String::from("no roots in this test"))
            },
        );
        assert_eq!(code, std::process::ExitCode::FAILURE);
        assert_eq!(read.get(), reads);
    }
}
