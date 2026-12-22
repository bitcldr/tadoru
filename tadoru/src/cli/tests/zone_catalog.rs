//! Tests of the catalog zones in `tadoru zone`: `create --kind catalog` and `--kind
//! secondary-catalog`, the catalog column of `list`, and `catalog release`. Each test names its
//! break. No test reads the standard input of its process: the confirm reads an `Input` of the test.

use super::zone_catalog::{Input, Plan, ZoneCatalogCommand};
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

/// The first line of a request, in lower case: its method and its path.
fn head_of(request: &str) -> String {
    request
        .lines()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn created() -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\n",
        r#"{"revision": 9, "command": "create-zone-cat", "zone": "cat"}"#,
    )
}

/// An input of the confirm that the test gives: a terminal or not, and its lines.
fn input(terminal: bool, lines: &'static str) -> impl FnOnce() -> Input {
    move || Input {
        terminal,
        lines: Box::new(std::io::Cursor::new(lines)),
        plan: Box::new(std::io::sink()),
        question: Box::new(std::io::sink()),
    }
}

/// A writer whose bytes the test reads after the release: the plan or the question of an input.
#[derive(Clone, Default)]
struct Written(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Written {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// An input that writes the plan to `plan` and the question to `question`.
fn input_to(
    terminal: bool,
    lines: &'static str,
    plan: &Written,
    question: &Written,
) -> impl FnOnce() -> Input {
    let (plan, question) = (plan.clone(), question.clone());
    move || Input {
        terminal,
        lines: Box::new(std::io::Cursor::new(lines)),
        plan: Box::new(plan),
        question: Box::new(question),
    }
}

/// The three lines of the plan of [`held`] for the zone `partner`.
fn plan_text() -> String {
    format!(
        "catalog zone partner holds a plan that waits for you, because it removes at least 3 of \
         its members and more than half of them\nserial 2026113002: 0 to add, 12 to remove, 1 to \
         change, of 20 members in force\ndigest {DIGEST}\n"
    )
}

/// An input that the release must not read: a test whose request needs no confirm takes it.
fn no_input() -> Input {
    panic!("this release asks nothing")
}

const DIGEST: &str = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12";

fn held() -> serde_json::Value {
    serde_json::json!({"reason": "removals", "serial": 2026113002, "digest": DIGEST,
                       "adds": 0, "removes": 12, "changes": 1, "members": 20})
}

/// The read of a secondary catalog zone `partner` with `catalog`.
fn read_of(catalog: serde_json::Value) -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\n",
        &serde_json::json!({"id": "partner", "name": "catalog.partner.example.",
                            "kind": "secondary_catalog", "catalog": catalog})
        .to_string(),
    )
}

fn waits() -> String {
    read_of(serde_json::json!({"state": "held", "reason": "the plan removes 12", "held": held()}))
}

fn synced() -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\n",
        r#"{"last_sync": {"at": 1796032800, "outcome": "applied", "revision": 412, "added": 0, "removed": 12, "changed": 1}}"#,
    )
}

/// A fake server that answers each GET with `read` and each POST with `post`.
fn reads_and_posts(
    dir: &std::path::Path,
    read: String,
    post: String,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    fake_server_of(dir, move |request| match request.starts_with("GET ") {
        true => read.clone(),
        false => post.clone(),
    })
}

/// `zone catalog release partner` with `digest` through [`super::zone_with`], on the fake server
/// of `dir`: its exit code.
fn released(
    dir: &std::path::Path,
    digest: Option<&str>,
    input: impl FnOnce() -> Input,
) -> std::process::ExitCode {
    super::zone_with(
        super::ZoneCommand::Catalog {
            what: ZoneCatalogCommand::Release {
                zone: String::from("partner"),
                digest: digest.map(str::to_owned),
            },
        },
        || Ok(fake_roots(dir)),
        input,
    )
}

/// The options read: the two kinds, `--member-name` in the order given, and the release with
/// and without `--digest`. The word of the API is no value of `--kind`. Break: `--member-name`
/// keeps its last value only (`overrides_with`).
#[test]
fn the_options_of_the_catalog_kinds_are_read() {
    let super::ZoneCommand::Create {
        kind, member_names, ..
    } = parsed(&[
        "create",
        "partner",
        "--name",
        "catalog.partner.example",
        "--kind",
        "secondary-catalog",
        "--primary",
        "192.0.2.53",
        "--member-name",
        "partner.example",
        "--member-name",
        "lab.example",
    ])
    .unwrap()
    else {
        panic!("not a create");
    };
    assert_eq!(kind, super::CreateKind::SecondaryCatalog);
    assert_eq!(member_names, ["partner.example", "lab.example"]);
    let super::ZoneCommand::Create { kind, .. } = parsed(&[
        "create",
        "catalog",
        "--name",
        "catalog.invalid",
        "--kind",
        "catalog",
    ])
    .unwrap() else {
        panic!("not a create");
    };
    assert_eq!(kind, super::CreateKind::Catalog);
    assert!(
        parsed(&[
            "create",
            "p",
            "--name",
            "p.example",
            "--kind",
            "secondary_catalog"
        ])
        .is_err()
    );
    for (words, digest) in [
        (vec!["catalog", "release", "partner"], None),
        (
            vec!["catalog", "release", "partner", "--digest", DIGEST],
            Some(DIGEST),
        ),
    ] {
        let super::ZoneCommand::Catalog {
            what: ZoneCatalogCommand::Release { zone, digest: read },
        } = parsed(&words).unwrap()
        else {
            panic!("not a release");
        };
        assert_eq!(zone, "partner");
        assert_eq!(read.as_deref(), digest);
    }
}

/// The flags that each kind refuses, with their words, before a request. Break: the refusal of
/// `--member-name` on a primary goes.
#[test]
fn each_kind_refuses_the_flags_of_another_before_a_request() {
    use super::CreateKind::{Catalog, Primary, Secondary, SecondaryCatalog};
    let primary = [String::from("192.0.2.53")];
    let names = [String::from("partner.example")];
    let address = ["192.0.2.1".parse().unwrap()];
    let check = super::create_kind_checked;
    for (kind, server, addresses, primaries, member_names, words) in [
        (
            Catalog,
            None,
            &[][..],
            &primary[..],
            &[][..],
            "--kind catalog takes --name alone",
        ),
        (
            Catalog,
            Some("ns.x"),
            &[][..],
            &[][..],
            &[][..],
            "--kind catalog takes --name alone",
        ),
        (
            Catalog,
            None,
            &address[..],
            &[][..],
            &[][..],
            "--kind catalog takes --name alone",
        ),
        (
            Catalog,
            None,
            &[][..],
            &[][..],
            &names[..],
            "--member-name is for a secondary catalog zone",
        ),
        (
            Primary,
            None,
            &[][..],
            &[][..],
            &names[..],
            "--member-name is for a secondary catalog zone",
        ),
        (
            Secondary,
            None,
            &[][..],
            &primary[..],
            &names[..],
            "--member-name is for a secondary catalog zone",
        ),
        (
            SecondaryCatalog,
            None,
            &[][..],
            &[][..],
            &names[..],
            "--kind secondary-catalog needs --primary ADDRESS",
        ),
        (
            SecondaryCatalog,
            None,
            &[][..],
            &primary[..],
            &[][..],
            "--kind secondary-catalog needs --member-name NAME",
        ),
        (
            SecondaryCatalog,
            Some("ns.x"),
            &[][..],
            &primary[..],
            &names[..],
            "--name-server and --address are for a primary",
        ),
        (
            SecondaryCatalog,
            None,
            &address[..],
            &primary[..],
            &names[..],
            "--name-server and --address are for a primary",
        ),
    ] {
        let said = check(kind, server, addresses, primaries, member_names).unwrap_err();
        assert!(said.starts_with(words), "{kind:?}: {said}");
    }
    check(Catalog, None, &[], &[], &[]).expect("a catalog");
    check(SecondaryCatalog, None, &[], &primary, &names).expect("a secondary catalog");
}

/// A catalog create sends `POST /api/zones` with the id, the name and the kind alone, with no
/// `If-Match` and no key. Break: the body carries `"addresses": []`.
#[test]
fn a_catalog_create_sends_the_kind_alone() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server_of(dir.path(), |_| created());
    super::create_catalog(&fake_roots(dir.path()), "cat", "catalog.invalid").unwrap();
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
        serde_json::json!({"id": "cat", "name": "catalog.invalid", "kind": "catalog"})
    );
}

/// A secondary catalog create sends the kind of the API with the primaries and the member
/// names, and a secondary create keeps its body. Break: the kind goes as `secondary-catalog`.
#[test]
fn a_secondary_catalog_create_sends_the_primaries_and_the_member_names() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server_of(dir.path(), |_| created());
    let roots = fake_roots(dir.path());
    let primaries = [String::from("192.0.2.53"), String::from("192.0.2.54:5353")];
    let names = [String::from("partner.example"), String::from(".")];
    super::create_secondary_catalog(&roots, "cat", "catalog.partner.example", &primaries, &names)
        .unwrap();
    super::create_secondary(&roots, "corp", "corp.example", &primaries[..1]).unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(head_of(&requests[0]).starts_with("post http://localhost/api/zones "));
    assert!(
        !requests[0].to_ascii_lowercase().contains("if-match")
            && !requests[0].to_ascii_lowercase().contains("idempotency-key")
    );
    assert_eq!(
        json_of(&requests[0]),
        serde_json::json!({"id": "cat", "name": "catalog.partner.example",
                           "kind": "secondary_catalog",
                           "primaries": ["192.0.2.53", "192.0.2.54:5353"],
                           "member_names": ["partner.example", "."]})
    );
    assert_eq!(
        json_of(&requests[1]),
        serde_json::json!({"id": "corp", "name": "corp.example", "kind": "secondary",
                           "primaries": ["192.0.2.53"]})
    );
}

/// The line of each create, word for word. Break: the member names drop out of the line.
#[test]
fn each_catalog_create_says_what_it_made() {
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| created());
    let roots = fake_roots(dir.path());
    assert_eq!(
        super::create_catalog(&roots, "cat", "catalog.invalid").unwrap(),
        "made catalog zone cat for catalog.invalid as revision 9. It lists each zone whose \
         zone.toml names it in `catalog`: `tadoru zone list` shows them"
    );
    assert_eq!(
        super::create_secondary_catalog(
            &roots,
            "cat",
            "catalog.partner.example",
            &[String::from("192.0.2.53"), String::from("192.0.2.54")],
            &[String::from("example.com."), String::from("lab.example.")],
        )
        .unwrap(),
        "made secondary catalog zone cat for catalog.partner.example from 192.0.2.53, 192.0.2.54 \
         as revision 9. It makes members under example.com., lab.example. once its first \
         transfer ends: `tadoru zone list` shows them"
    );
}

/// The refusals of both creates keep the words of the server, and a zone that exists gets the
/// note that the create can be in place. Break: the create prints the body in place of the
/// problem.
#[test]
fn a_catalog_create_refused_prints_the_words_of_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| {
        problem("409 Conflict", "zone-exists", "zone cat exists")
    });
    let said =
        super::create_catalog(&fake_roots(dir.path()), "cat", "catalog.invalid").unwrap_err();
    assert!(
        said.starts_with("zone cat exists. A create of zone cat sent before can have landed"),
        "{said}"
    );
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| {
        http(
            "422 Unprocessable Entity",
            "Content-Type: application/problem+json\r\n",
            r#"{"type":"/problems/invalid-zone","title":"t","setting":"member_names","detail":"65 names"}"#,
        )
    });
    let said = super::create_secondary_catalog(
        &fake_roots(dir.path()),
        "cat",
        "catalog.example",
        &[String::from("192.0.2.53")],
        &[String::from("a.example")],
    )
    .unwrap_err();
    assert_eq!(said, "65 names");
}

/// Through `zone(...)`, a kind with a flag that it refuses fails before the roots are read,
/// and a create that passes reads them. Break: the roots are read before the check.
#[test]
fn the_command_refuses_the_flags_of_a_catalog_before_the_roots() {
    let primary = || vec![String::from("192.0.2.53")];
    let names = || vec![String::from("partner.example")];
    for (kind, primaries, member_names, reads) in [
        (super::CreateKind::Catalog, primary(), Vec::new(), false),
        (
            super::CreateKind::SecondaryCatalog,
            primary(),
            Vec::new(),
            false,
        ),
        (super::CreateKind::Catalog, Vec::new(), Vec::new(), true),
        (
            super::CreateKind::SecondaryCatalog,
            primary(),
            names(),
            true,
        ),
    ] {
        let read = std::cell::Cell::new(false);
        let code = super::zone(
            super::ZoneCommand::Create {
                zone: String::from("cat"),
                name: Some(String::from("catalog.example")),
                kind,
                name_server: None,
                addresses: Vec::new(),
                primaries,
                primary_pins: Vec::new(),
                primary_client_certificate: false,
                member_names,
            },
            || {
                read.set(true);
                Err(String::from("no roots in this test"))
            },
        );
        assert_eq!(code, std::process::ExitCode::FAILURE);
        assert_eq!(read.get(), reads, "{kind:?}");
    }
}

/// `zone list` gives the kinds of the catalogs as the API words them, and a column with the
/// catalog of each zone: `made by` for `made_by`, `in catalog` for `member_of`, both where both
/// hold, before what a zone answers. Break: `made_by` is not read.
#[test]
fn the_list_names_the_catalog_of_each_zone() {
    let rows = serde_json::json!([
        {"id": "catalog", "name": "catalog.invalid.", "kind": "catalog", "state": "static",
         "serial": 3, "records": 3, "records_off": 0},
        {"id": "lab-test", "name": "lab.test.", "kind": "primary", "state": "static",
         "serial": 1, "records": 2, "records_off": 0, "member_of": "catalog"},
        {"id": "partner", "name": "catalog.partner.example.", "kind": "secondary_catalog",
         "state": "static", "serial": 41, "records": 5, "records_off": 0},
        {"id": "www-partner", "name": "www.partner.example.", "kind": "secondary",
         "state": "static", "serial": 9, "records": 3, "records_off": 0, "made_by": "partner"},
        {"id": "both", "name": "both.partner.example.", "kind": "secondary", "state": "static",
         "serial": 2, "records": 1, "records_off": 0, "made_by": "partner",
         "member_of": "catalog", "serving": "off", "reason": "zone.toml turns the zone off"}
    ]);
    let expected = [
        "catalog      catalog.invalid.          catalog            static  serial 3   3 records",
        "lab-test     lab.test.                 primary            static  serial 1   2 records  in catalog catalog",
        "partner      catalog.partner.example.  secondary_catalog  static  serial 41  5 records",
        "www-partner  www.partner.example.      secondary          static  serial 9   3 records  made by partner",
        "both         both.partner.example.     secondary          static  serial 2   1 record   made by partner, in catalog catalog  off: zone.toml turns the zone off",
    ];
    assert_eq!(
        super::zone_lines(rows.as_array().unwrap()),
        format!("{}\n", expected.join("\n"))
    );
}

/// A list where no zone names a catalog has no catalog column, so the trailer of a zone keeps
/// its place. Break: the column is there in every list.
#[test]
fn a_list_with_no_catalog_has_no_catalog_column() {
    let rows = serde_json::json!([
        {"id": "p", "name": "p.test.", "kind": "primary", "state": "static", "serial": 1,
         "records": 1, "records_off": 0, "serving": "off", "reason": "off"}
    ]);
    assert_eq!(
        super::zone_lines(rows.as_array().unwrap()),
        "p  p.test.  primary  static  serial 1  1 record  off: off\n"
    );
}

/// With `--digest` the release goes at once: one POST with the digest as given, no read, no
/// confirm, no key. Break: a read of the zone goes first.
#[test]
fn a_release_with_a_digest_sends_it_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let seen = reads_and_posts(dir.path(), waits(), synced());
    let upper = DIGEST.to_ascii_uppercase();
    let said = super::zone_catalog::release_zone(
        &fake_roots(dir.path()),
        "partner",
        Some(&upper),
        no_input,
    )
    .unwrap();
    assert_eq!(
        said,
        "released the plan of catalog zone partner as revision 412: 0 added, 12 removed, 1 changed"
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(
        head_of(&requests[0])
            .starts_with("post http://localhost/api/zones/partner/catalog/release "),
        "{requests:?}"
    );
    assert!(!requests[0].to_ascii_lowercase().contains("idempotency-key"));
    assert_eq!(json_of(&requests[0]), serde_json::json!({"digest": upper}));
}

/// A `--digest` that is not 64 hex digits is refused before any request. Break: the local
/// check goes, and the server sees the request.
#[test]
fn a_digest_that_is_not_one_is_refused_before_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let seen = reads_and_posts(dir.path(), waits(), synced());
    let signed = format!("+{}", &DIGEST[1..]);
    let other = format!("{}g", &DIGEST[..63]);
    for digest in [&DIGEST[..63], other.as_str(), signed.as_str()] {
        let said = super::zone_catalog::release_zone(
            &fake_roots(dir.path()),
            "partner",
            Some(digest),
            no_input,
        )
        .unwrap_err();
        assert_eq!(
            said,
            format!(
                "--digest {digest} is not 64 hex digits. Nothing was sent. `tadoru zone catalog \
                 release partner` prints the digest of the plan that waits"
            )
        );
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// The plan lines, for each reason. Break: the reason `changed-elsewhere` reads as an unknown
/// word.
#[test]
fn the_plan_reads_as_three_lines() {
    let id = zone::ZoneId::new("partner").unwrap();
    let mut plan = held();
    let lines = |held: &serde_json::Value| Plan::of(held).unwrap().lines(&id);
    assert_eq!(
        lines(&plan),
        format!(
            "catalog zone partner holds a plan that waits for you, because it removes at least 3 \
             of its members and more than half of them\nserial 2026113002: 0 to add, 12 to \
             remove, 1 to change, of 20 members in force\ndigest {DIGEST}"
        )
    );
    plan["reason"] = serde_json::json!("changed-elsewhere");
    assert!(lines(&plan).starts_with(
        "catalog zone partner holds a plan that waits for you, because the members in force \
         differ from those that its last sync wrote\n"
    ));
    plan["reason"] = serde_json::json!("later");
    assert!(
        lines(&plan).starts_with(
            "catalog zone partner holds a plan that waits for you, because of later\n"
        )
    );
}

/// Without `--digest`, the read, then a yes on a terminal releases the digest of the read. The
/// plan goes to the writer of the plan, standard output, and the question to the other, standard
/// error, after the plan. Breaks: the POST sends a digest that is not the one of the read, or the
/// plan is not written.
#[test]
fn a_release_reads_the_plan_and_sends_its_digest_after_a_yes() {
    let dir = tempfile::tempdir().unwrap();
    let seen = reads_and_posts(dir.path(), waits(), synced());
    let (plan, question) = (Written::default(), Written::default());
    assert_eq!(
        released(dir.path(), None, input_to(true, "yes\n", &plan, &question)),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(plan.text(), plan_text());
    assert_eq!(
        question.text(),
        "release this plan of catalog zone partner? [y/N] "
    );
    let both = Written::default();
    assert_eq!(
        released(dir.path(), None, input_to(true, "y\n", &both, &both)),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        both.text(),
        format!(
            "{}release this plan of catalog zone partner? [y/N] ",
            plan_text()
        )
    );
    let mut requests = seen.lock().unwrap().clone();
    requests.truncate(2);
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(head_of(&requests[0]).starts_with("get http://localhost/api/zones/partner "));
    assert!(
        head_of(&requests[1])
            .starts_with("post http://localhost/api/zones/partner/catalog/release ")
    );
    assert_eq!(json_of(&requests[1]), serde_json::json!({"digest": DIGEST}));
}

/// A no, an empty line or the end of the input sends nothing, and the command fails with the
/// line that nothing was released. Break: the confirm takes an empty line as yes.
#[test]
fn a_declined_release_sends_nothing_and_fails() {
    for lines in ["n\n", "\n", ""] {
        let dir = tempfile::tempdir().unwrap();
        let seen = reads_and_posts(dir.path(), waits(), synced());
        assert_eq!(
            released(dir.path(), None, input(true, lines)),
            std::process::ExitCode::FAILURE,
            "{lines:?}"
        );
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{lines:?}: {requests:?}");
        let said = super::zone_catalog::release_zone(
            &fake_roots(dir.path()),
            "partner",
            None,
            input(true, lines),
        )
        .unwrap_err();
        assert_eq!(
            said,
            "nothing was released. `tadoru zone catalog release partner` reads the plan again"
        );
    }
}

/// The words of a yes. Break: a word that starts with `y` is a yes.
#[test]
fn only_y_and_yes_are_a_yes() {
    for (line, yes) in [
        ("y\n", true),
        ("YES\n", true),
        (" yes \n", true),
        ("Y", true),
        ("\n", false),
        ("n\n", false),
        ("yess\n", false),
        ("yeah\n", false),
        ("", false),
    ] {
        let mut lines = std::io::Cursor::new(line);
        assert_eq!(super::zone_catalog::confirmed(&mut lines), yes, "{line:?}");
    }
}

/// With no terminal, the command reads nothing, sends nothing, and fails with the line to run
/// with the digest of the read, after the plan, and asks nothing. Break: the refusal drops the
/// digest.
#[test]
fn a_release_with_no_terminal_names_the_digest_and_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seen = reads_and_posts(dir.path(), waits(), synced());
    let (plan, question) = (Written::default(), Written::default());
    let said = super::zone_catalog::release_zone(
        &fake_roots(dir.path()),
        "partner",
        None,
        input_to(false, "yes\n", &plan, &question),
    )
    .unwrap_err();
    assert_eq!(
        said,
        format!(
            "standard input is not a terminal, so this cannot ask you, and nothing was released. \
             To release the plan above, run `tadoru zone catalog release partner --digest {DIGEST}`"
        )
    );
    assert_eq!(
        plan.text(),
        plan_text(),
        "the plan comes before the refusal"
    );
    assert_eq!(question.text(), "", "no question without a terminal");
    assert_eq!(
        released(dir.path(), None, input(false, "yes\n")),
        std::process::ExitCode::FAILURE
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "two reads and no release: {requests:?}");
    assert!(requests.iter().all(|request| request.starts_with("GET ")));
}

/// Where no plan waits, the command says the state, with its reason where the read gives one,
/// sends nothing more, and succeeds. Break: a POST goes with no plan.
#[test]
fn a_release_with_no_plan_says_the_state_and_succeeds() {
    for (catalog, line) in [
        (
            serde_json::json!({"state": "valid", "held": null}),
            "no plan of catalog zone partner waits, so nothing was released. Its state is valid",
        ),
        (
            serde_json::json!({"state": "broken", "reason": "two version records", "held": null}),
            "no plan of catalog zone partner waits, so nothing was released. Its state is broken: two version records",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let seen = reads_and_posts(dir.path(), read_of(catalog), synced());
        let said =
            super::zone_catalog::release_zone(&fake_roots(dir.path()), "partner", None, no_input)
                .unwrap();
        assert_eq!(said, line);
        assert_eq!(
            released(dir.path(), None, no_input),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
}

/// A zone of another kind is refused after the read, and a 404 of the read points at the
/// list. Break: the check of the kind goes, and a POST follows.
#[test]
fn a_release_of_another_kind_or_no_zone_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seen = reads_and_posts(
        dir.path(),
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"id": "partner", "kind": "secondary", "catalog": {"held": null}}"#,
        ),
        synced(),
    );
    let said =
        super::zone_catalog::release_zone(&fake_roots(dir.path()), "partner", None, no_input)
            .unwrap_err();
    assert_eq!(
        said,
        "zone partner is a secondary zone, and only a secondary catalog zone has a plan of \
         members to release. Nothing was sent"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| {
        problem("404 Not Found", "zone-not-found", "no zone partner")
    });
    let said =
        super::zone_catalog::release_zone(&fake_roots(dir.path()), "partner", None, no_input)
            .unwrap_err();
    assert_eq!(
        said,
        "no zone partner. `tadoru zone list` shows the zones of the running server"
    );
}

/// A read whose plan this build does not read is refused, and nothing is sent: a short
/// digest, a missing count, no `catalog` object, and no `held` key. Break: `held` with no key reads
/// as no plan.
#[test]
fn a_read_with_a_plan_that_does_not_read_is_refused() {
    let mut short = held();
    short["digest"] = serde_json::json!(&DIGEST[..62]);
    let mut uncounted = held();
    uncounted.as_object_mut().unwrap().remove("removes");
    for read in [
        read_of(serde_json::json!({"state": "held", "held": short})),
        read_of(serde_json::json!({"state": "held", "held": uncounted})),
        read_of(serde_json::json!({"state": "valid"})),
        read_of(serde_json::json!("partner")),
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"id": "partner", "kind": "secondary_catalog"}"#,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let seen = reads_and_posts(dir.path(), read.clone(), synced());
        let said =
            super::zone_catalog::release_zone(&fake_roots(dir.path()), "partner", None, no_input)
                .unwrap_err();
        assert_eq!(
            said, "the read of zone partner names a plan that this build does not read",
            "{read}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "{read}");
    }
}

/// A 200 that names no revision is no release that this can report. Break: a missing
/// revision reads as revision 0.
#[test]
fn a_release_answer_with_no_revision_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let _ = reads_and_posts(
        dir.path(),
        waits(),
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"last_sync": {"at": 1, "outcome": "unknown", "revision": null, "added": 0, "removed": 0, "changed": 0}}"#,
        ),
    );
    let said = super::zone_catalog::release_zone(
        &fake_roots(dir.path()),
        "partner",
        Some(DIGEST),
        no_input,
    )
    .unwrap_err();
    assert_eq!(
        said,
        "the server answered 200 and named no revision, so this cannot say what the release did. \
         `tadoru zone catalog release partner` shows whether a plan still waits"
    );
}

/// The answer of a refusal, with its status, its `Retry-After` and its body.
fn refusal(
    status: u16,
    retry_after: Option<u64>,
    body: serde_json::Value,
) -> crate::socket::Answer {
    crate::socket::Answer {
        status,
        tag: None,
        retry_after,
        body: body.to_string(),
    }
}

fn kind(kind: &str, detail: &str) -> serde_json::Value {
    serde_json::json!({"type": format!("/problems/{kind}"), "title": "t", "detail": detail})
}

/// Each refusal of a release: the words of the server, the plan of now where it moved, the
/// wait where `Retry-After` names it, and the read where the outcome is not known. Break: the arm
/// of a moved plan drops the plan of now.
#[test]
fn each_refusal_of_a_release_keeps_the_words_of_the_server() {
    let id = zone::ZoneId::new("partner").unwrap();
    let said = |answer| super::zone_catalog::release_refused(&answer, &id);
    let mut moved = kind("catalog-moved", "the plan moved");
    moved["held"] = held();
    assert_eq!(
        said(refusal(409, None, moved.clone())),
        format!(
            "the plan moved. The plan that waits now:\ncatalog zone partner holds a plan that \
             waits for you, because it removes at least 3 of its members and more than half of \
             them\nserial 2026113002: 0 to add, 12 to remove, 1 to change, of 20 members in \
             force\ndigest {DIGEST}\nRun `tadoru zone catalog release partner` to read it and \
             confirm it"
        )
    );
    moved["held"] = serde_json::Value::Null;
    assert_eq!(
        said(refusal(409, None, moved)),
        "the plan moved. No plan waits now"
    );
    assert_eq!(
        said(refusal(
            409,
            Some(3600),
            kind("catalog-paced", "it waits for its bound")
        )),
        "it waits for its bound. Try again in 3600 seconds"
    );
    assert_eq!(
        said(refusal(
            409,
            None,
            kind("catalog-paced", "it waits for its bound")
        )),
        "it waits for its bound"
    );
    assert_eq!(
        said(refusal(503, Some(1), kind("refresh-busy", "too many wait"))),
        "too many wait. Try again in 1 second"
    );
    assert_eq!(
        said(refusal(
            503,
            None,
            kind("catalog-release-unknown", "not known")
        )),
        "not known. `tadoru zone catalog release partner` reads the zone again and shows whether \
         a plan still waits. A release names one digest, so sending it again cannot apply \
         another plan"
    );
    for (status, word) in [
        (409, "catalog-not-held"),
        (409, "zone-pending"),
        (409, "zone-kind"),
        (503, "catalog-release-failed"),
        (503, "refresh-not-running"),
        (422, "unreadable-body"),
    ] {
        assert_eq!(
            said(refusal(status, Some(5), kind(word, "the words"))),
            "the words"
        );
    }
}

/// A release whose answer does not come, as a connection that the server closes with no
/// answer, says that running it again is safe and what shows the outcome. Break: the note goes.
#[test]
fn a_release_with_no_answer_says_what_to_run() {
    let dir = tempfile::tempdir().unwrap();
    let _ = reads_and_posts(dir.path(), waits(), String::new());
    let said = super::zone_catalog::release_zone(
        &fake_roots(dir.path()),
        "partner",
        Some(DIGEST),
        no_input,
    )
    .unwrap_err();
    assert!(
        said.ends_with(
            ". A release names one digest, so running this again cannot apply a plan twice: \
             `tadoru zone catalog release partner` shows whether the plan still waits"
        ),
        "{said}"
    );
}

/// A bad id and no server are refused before any request, in both forms. Break: the id is
/// not checked.
#[test]
fn a_release_needs_an_id_and_a_server() {
    let dir = tempfile::tempdir().unwrap();
    for digest in [None, Some(DIGEST)] {
        let said =
            super::zone_catalog::release_zone(&fake_roots(dir.path()), "partner", digest, no_input)
                .unwrap_err();
        assert!(
            said.contains("no server is answering")
                && said.contains("`tadoru zone catalog release` works"),
            "{said}"
        );
    }
    let seen = reads_and_posts(dir.path(), waits(), synced());
    for digest in [None, Some(DIGEST)] {
        let said =
            super::zone_catalog::release_zone(&fake_roots(dir.path()), "../x", digest, no_input)
                .unwrap_err();
        assert!(said.contains("../x is not a zone id"), "{said}");
    }
    assert!(seen.lock().unwrap().is_empty());
}
