//! Tests of the local root in `tadoru zone`: `create --kind local-root`, and the column of `list`
//! with whether the walk reads its copy, and `list --json`. Each test names its break.

use crate::cli::tests::{fake_roots, fake_server_of, http, problem};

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
        "200 OK",
        "Content-Type: application/json\r\n",
        r#"{"revision": 12, "command": "create-zone-root", "zone": "root"}"#,
    )
}

/// The name and the primaries of a parsed create.
fn create_of(words: &[&str]) -> (super::CreateKind, Option<String>, Vec<String>) {
    match parsed(words).unwrap() {
        super::ZoneCommand::Create {
            kind,
            name,
            primaries,
            ..
        } => (kind, name, primaries),
        other => panic!("not a create: {other:?}"),
    }
}

/// The local root parses with no `--name`, with `--name .` and with two `--primary`. Every other
/// kind with no `--name` is an error of the command line, also where `--kind` is left at its
/// default. `local_root` is no value of `--kind`, and the help of `create` names `local-root`.
/// Break: `--name` is required for every kind.
#[test]
fn the_local_root_parses_with_no_name() {
    use super::CreateKind::LocalRoot;
    assert_eq!(
        create_of(&["create", "root", "--kind", "local-root"]),
        (LocalRoot, None, Vec::new())
    );
    assert_eq!(
        create_of(&["create", "root", "--kind", "local-root", "--name", "."]),
        (LocalRoot, Some(String::from(".")), Vec::new())
    );
    assert_eq!(
        create_of(&[
            "create",
            "root",
            "--kind",
            "local-root",
            "--primary",
            "192.0.2.53",
            "--primary",
            "[2001:db8::53]:5353",
        ])
        .2,
        ["192.0.2.53", "[2001:db8::53]:5353"]
    );
    for words in [
        vec!["create", "lab"],
        vec!["create", "lab", "--kind", "primary"],
        vec![
            "create",
            "lab",
            "--kind",
            "secondary",
            "--primary",
            "192.0.2.53",
        ],
        vec!["create", "lab", "--kind", "catalog"],
        vec![
            "create",
            "lab",
            "--kind",
            "secondary-catalog",
            "--primary",
            "192.0.2.53",
            "--member-name",
            "lab.example",
        ],
    ] {
        let error = parsed(&words).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument,
            "{words:?}"
        );
        assert!(error.to_string().contains("--name <NAME>"), "{error}");
    }
    assert!(parsed(&["create", "root", "--kind", "local_root"]).is_err());
    let mut command = <crate::Args as clap::CommandFactory>::command();
    let help = command
        .find_subcommand_mut("zone")
        .and_then(|zone| zone.find_subcommand_mut("create"))
        .unwrap()
        .render_long_help()
        .to_string();
    assert!(help.contains("--kind local-root"), "{help}");
    assert!(help.contains("takes no `--name`"), "{help}");
}

/// The name of each kind: the local root is `.` with no name or `.`, and refuses another. Every
/// other kind gives its name back, and refuses none. Break: the refusal of a name other than `.`
/// goes.
#[test]
fn the_name_of_a_local_root_is_the_root() {
    use super::CreateKind::{Catalog, LocalRoot, Primary, Secondary, SecondaryCatalog};
    assert_eq!(super::create_name_checked(LocalRoot, None).unwrap(), ".");
    assert_eq!(
        super::create_name_checked(LocalRoot, Some(".")).unwrap(),
        "."
    );
    assert_eq!(
        super::create_name_checked(LocalRoot, Some("lab.test")).unwrap_err(),
        "a local root is a copy of the root zone, so its name is `.`: take --name out"
    );
    for kind in [Primary, Secondary, Catalog, SecondaryCatalog] {
        assert_eq!(
            super::create_name_checked(kind, Some("lab.test")).unwrap(),
            "lab.test"
        );
        assert_eq!(
            super::create_name_checked(kind, None).unwrap_err(),
            "--name NAME is needed: the name that the zone answers for"
        );
    }
}

/// The flags that a local root refuses, with their words, and those it takes. Break: the arm of
/// the local root goes, so `--address` passes.
#[test]
fn a_local_root_takes_primary_alone() {
    use super::CreateKind::LocalRoot;
    let address = ["192.0.2.1".parse().unwrap()];
    let primary = [String::from("192.0.2.53")];
    let words = "--kind local-root takes --primary alone: the copy of the root holds its own NS \
                 records";
    assert_eq!(
        super::create_kind_checked(LocalRoot, Some("ns.root"), &[], &[], &[]).unwrap_err(),
        words
    );
    assert_eq!(
        super::create_kind_checked(LocalRoot, None, &address, &[], &[]).unwrap_err(),
        words
    );
    let said = super::create_kind_checked(LocalRoot, None, &[], &[], &[String::from("a.example")])
        .unwrap_err();
    assert!(
        said.starts_with("--member-name is for a secondary catalog zone"),
        "{said}"
    );
    super::create_kind_checked(LocalRoot, None, &[], &[], &[]).expect("the built-in list");
    super::create_kind_checked(LocalRoot, None, &[], &primary, &[]).expect("a source");
}

/// The create with no `--primary` sends the id, the name `.` and the kind alone, with no
/// `If-Match` and no key. Break: the body carries `"primaries": []`.
#[test]
fn a_local_root_create_sends_the_name_of_the_root() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server_of(dir.path(), |_| created());
    super::create_local_root(&fake_roots(dir.path()), "root", &[]).unwrap();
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
        serde_json::json!({"id": "root", "name": ".", "kind": "local_root"})
    );
}

/// The create with two `--primary` adds them, in their order. Break: the primaries are dropped.
#[test]
fn a_local_root_create_sends_its_sources() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server_of(dir.path(), |_| created());
    let primaries = [String::from("192.0.2.53"), String::from("192.0.2.54:5353")];
    super::create_local_root(&fake_roots(dir.path()), "root", &primaries).unwrap();
    assert_eq!(
        json_of(&seen.lock().unwrap()[0]),
        serde_json::json!({"id": "root", "name": ".", "kind": "local_root",
                           "primaries": ["192.0.2.53", "192.0.2.54:5353"]})
    );
}

/// The line of each form, word for word. Break: the line names the built-in list where primaries
/// are given.
#[test]
fn a_local_root_create_says_what_it_made() {
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| created());
    let roots = fake_roots(dir.path());
    let tail = "Where the server walks from the root and checks DNSSEC, the walk reads it once a \
                copy loads and passes its checks: `tadoru zone list` shows whether it is in use";
    assert_eq!(
        super::create_local_root(&roots, "root", &[]).unwrap(),
        format!(
            "made the local root root as revision 12, from the built-in list of root servers. \
             {tail}"
        )
    );
    assert_eq!(
        super::create_local_root(
            &roots,
            "root",
            &[String::from("192.0.2.53"), String::from("192.0.2.54")]
        )
        .unwrap(),
        format!("made the local root root as revision 12, from 192.0.2.53, 192.0.2.54. {tail}")
    );
}

/// The refusals keep the words of the server: a zone that exists gets the note that the create
/// can be in place, and a refusal of the sources keeps its words. Break: the create prints the
/// body in place of the problem.
#[test]
fn a_local_root_create_refused_prints_the_words_of_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| {
        problem("409 Conflict", "zone-exists", "zone root exists")
    });
    let said = super::create_local_root(&fake_roots(dir.path()), "root", &[]).unwrap_err();
    assert!(
        said.starts_with("zone root exists. A create of zone root sent before can have landed"),
        "{said}"
    );
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| {
        http(
            "422 Unprocessable Entity",
            "Content-Type: application/problem+json\r\n",
            r#"{"type":"/problems/invalid-zone","title":"t","setting":"primaries","detail":"17 sources"}"#,
        )
    });
    let said = super::create_local_root(&fake_roots(dir.path()), "root", &[]).unwrap_err();
    assert_eq!(said, "17 sources");
}

/// Through `zone(...)`, a local root with `--address`, one with a name that is not `.`, and a
/// primary with no name fail before the roots are read. A local root that passes reads them.
/// Break: the check of the name comes after the roots.
#[test]
fn the_command_refuses_the_flags_of_a_local_root_before_the_roots() {
    let address: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    for (kind, name, addresses, reads) in [
        (super::CreateKind::LocalRoot, None, vec![address], false),
        (
            super::CreateKind::LocalRoot,
            Some("lab.test"),
            Vec::new(),
            false,
        ),
        (super::CreateKind::Primary, None, Vec::new(), false),
        (super::CreateKind::LocalRoot, None, Vec::new(), true),
    ] {
        let read = std::cell::Cell::new(false);
        let code = super::zone(
            super::ZoneCommand::Create {
                zone: String::from("root"),
                name: name.map(str::to_owned),
                kind,
                name_server: None,
                addresses,
                primaries: Vec::new(),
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
        assert_eq!(read.get(), reads, "{kind:?} {name:?}");
    }
}

/// The row of a local root, as `GET /api/zones` gives it.
fn root_row(id: &str, local_root: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"id": id, "name": ".", "kind": "local_root", "state": "static",
                       "serial": 2026121801, "records": 22540, "records_off": 0,
                       "local_root": local_root})
}

/// The column of a local root: `in use`, or `not in use` with the reason of the API, beside a
/// catalog member, and the trailer of a local root that is off after it. Break: a row with no
/// `in_use` reads as one in use.
#[test]
fn the_list_says_whether_the_walk_reads_the_local_root() {
    let mut off = root_row("off", serde_json::json!({"in_use": false, "reason": "off"}));
    off["serving"] = serde_json::json!("off");
    off["reason"] = serde_json::json!("zone.toml turns the zone off");
    let rows = serde_json::json!([
        {"id": "lab-test", "name": "lab.test.", "kind": "primary", "state": "static",
         "serial": 1, "records": 2, "records_off": 0, "member_of": "catalog"},
        root_row("root", serde_json::json!({"in_use": true})),
        root_row("root2", serde_json::json!({"in_use": false, "reason": "unloaded"})),
        root_row("root3", serde_json::json!({"in_use": false, "reason": "no-anchor"})),
        root_row("root4", serde_json::json!({})),
        off,
    ]);
    let expected = [
        "lab-test  lab.test.  primary     static  serial 1           2 records      in catalog catalog",
        "root      .          local_root  static  serial 2026121801  22540 records  in use",
        "root2     .          local_root  static  serial 2026121801  22540 records  not in use: unloaded",
        "root3     .          local_root  static  serial 2026121801  22540 records  not in use: no-anchor",
        "root4     .          local_root  static  serial 2026121801  22540 records",
        "off       .          local_root  static  serial 2026121801  22540 records  not in use: off        off: zone.toml turns the zone off",
    ];
    assert_eq!(
        super::zone_lines(rows.as_array().unwrap()),
        format!("{}\n", expected.join("\n"))
    );
}

/// A list with a local root alone has the column, and a list with no local root and no catalog
/// has none. Break: the column shows only for a catalog.
#[test]
fn a_list_with_a_local_root_alone_has_the_column() {
    let rows = serde_json::json!([
        {"id": "p", "name": "p.test.", "kind": "primary", "state": "static", "serial": 1,
         "records": 1, "records_off": 0},
        root_row("root", serde_json::json!({"in_use": false, "reason": "pending"})),
    ]);
    assert_eq!(
        super::zone_lines(rows.as_array().unwrap()),
        "p     p.test.  primary     static  serial 1           1 record\n\
         root  .        local_root  static  serial 2026121801  22540 records  not in use: pending\n"
    );
    let rows = serde_json::json!([
        {"id": "p", "name": "p.test.", "kind": "primary", "state": "static", "serial": 1,
         "records": 1, "records_off": 0, "serving": "off", "reason": "off"}
    ]);
    assert_eq!(
        super::zone_lines(rows.as_array().unwrap()),
        "p  p.test.  primary  static  serial 1  1 record  off: off\n"
    );
}

/// `zone list --json` prints the body of the server as it came, with the kind, `in_use` and
/// `reason` of the local root, and `zone list` prints the lines of the same rows. Break: `--json`
/// prints the lines.
#[test]
fn the_json_of_the_list_keeps_the_local_root() {
    let dir = tempfile::tempdir().unwrap();
    let body = serde_json::json!([root_row(
        "root",
        serde_json::json!({"in_use": false, "reason": "withdrawn"})
    )])
    .to_string();
    let answer = http("200 OK", "Content-Type: application/json\r\n", &body);
    let seen = fake_server_of(dir.path(), move |_| answer.clone());
    let roots = fake_roots(dir.path());
    let json = super::list_text(&roots, true).unwrap();
    assert_eq!(json, format!("{body}\n"));
    let read: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(read[0]["kind"], "local_root");
    assert_eq!(read[0]["local_root"]["in_use"], false);
    assert_eq!(read[0]["local_root"]["reason"], "withdrawn");
    assert_eq!(
        super::list_text(&roots, false).unwrap(),
        "root  .  local_root  static  serial 2026121801  22540 records  not in use: withdrawn\n"
    );
    let requests = seen.lock().unwrap().clone();
    assert!(
        requests
            .iter()
            .all(|request| request.starts_with("GET http://localhost/api/zones ")),
        "{requests:?}"
    );
}

/// A bad id and no server are refused before any request. Break: the id is not checked.
#[test]
fn a_local_root_create_needs_an_id_and_a_server() {
    let dir = tempfile::tempdir().unwrap();
    let said = super::create_local_root(&fake_roots(dir.path()), "root", &[]).unwrap_err();
    assert!(said.contains("no server is answering"), "{said}");
    let seen = fake_server_of(dir.path(), |_| created());
    let said = super::create_local_root(&fake_roots(dir.path()), "../x", &[]).unwrap_err();
    assert!(said.contains("../x is not a zone id"), "{said}");
    assert!(seen.lock().unwrap().is_empty());
}
