//! Tests of `tadoru config validate`, alone and against a running server.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::tests::{adopted, body_of, fake_roots, fake_server, fake_server_of, http, problem};
use crate::cli::*;

/// A broken file names the file, the setting and the problem, and changes
/// nothing. This is the one that runs in a pipeline before a deployment.
#[test]
fn validate_says_what_is_wrong_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 900\n").unwrap();

    let problem = validate(&file, &Roots::platform_defaults(), false, false)
        .problem()
        .expect("900 is outside the range");
    assert!(problem.contains("max_retries"), "{problem}");
    assert!(problem.contains("server.toml"), "{problem}");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "max_retries = 900\n",
        "it changed the file it was asked to check"
    );

    std::fs::write(&file, "max_retries = 3\n").unwrap();
    assert!(
        validate(&file, &Roots::platform_defaults(), false, false)
            .problem()
            .is_none(),
        "3 is inside the range"
    );
}

/// A file this build does not check is refused rather than called valid.
///
/// This reverses what this test asserted before. The write path still carries a file
/// this crate does not read, and a zone file belongs to the zone engine. But
/// `validate` answers one question, "is this file valid?", and answering "valid"
/// about a file nothing looked at is a false pass in the deployment pipeline this
/// command is for. A renamed copy, `server.toml.new`, was the case that found it.
/// Found by review.
#[test]
fn validate_refuses_a_file_it_does_not_know() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, "this is not TOML at all: [[[\n").unwrap();
    let problem = validate(&file, &Roots::platform_defaults(), false, false)
        .problem()
        .unwrap_or_default();
    assert!(
        problem.contains("server.toml"),
        "the refusal has to name the files this build checks: {problem}"
    );

    // The same file under a name this build knows is checked, and fails on content.
    let named = dir.path().join("server.toml");
    std::fs::write(&named, "this is not TOML at all: [[[\n").unwrap();
    assert!(
        validate(&named, &Roots::platform_defaults(), false, false)
            .problem()
            .is_some()
    );
}

/// A file this build does not check fails with `--json` too, with its document on standard
/// output and no word on standard error. It exited 0 once, so a pipeline that read the exit
/// code passed a file that nothing looked at. The control is a file that passes.
#[test]
fn validate_with_json_fails_on_a_file_it_does_not_know() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, "max_retries = 3\n").unwrap();
    assert!(matches!(
        validate(&file, &roots, true, false),
        Outcome::FailedQuietly
    ));
    let named = dir.path().join("server.toml");
    std::fs::write(&named, "max_retries = 3\n").unwrap();
    assert!(matches!(
        validate(&named, &roots, true, false),
        Outcome::Done
    ));
}

/// A server that does not let this user check, 401 or 403, gives no check of the file, so
/// the file is read alone and the answer says so, for a file that passes and for one that
/// does not. A refusal of another status stays a failure: that is the control.
#[test]
fn validate_reads_alone_when_the_server_does_not_let_this_user_check() {
    for (status, kind) in [
        ("401 Unauthorized", "unauthorized"),
        ("403 Forbidden", "forbidden"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let seen = fake_server_of(dir.path(), move |_| {
            problem(status, kind, "this uid is not the server's")
        });
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 3\n").unwrap();
        assert_eq!(
            validate(&file, &roots, false, false).problem(),
            None,
            "{status}"
        );

        std::fs::write(&file, "max_retries = 900\n").unwrap();
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("max_retries"), "{status}: {problem}");
        assert!(
            problem.ends_with(&format!(
                "{} was read alone, because the running server did not let this user check \
                 it: this uid is not the server's",
                file.display()
            )),
            "{status}: {problem}"
        );
        assert_eq!(seen.lock().unwrap().len(), 2, "{status}");
    }

    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let _seen = fake_server(dir.path(), |_| {
        problem(
            "409 Conflict",
            "already-refused",
            "this change was refused before",
        )
    });
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 3\n").unwrap();
    let problem = validate(&file, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("The running server refused"), "{problem}");
}

/// `--alone` reads the file alone with a server running, and asks it nothing. The control is
/// the same file without `--alone`, which the server refuses.
#[test]
fn validate_alone_asks_no_server() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let seen = fake_server(dir.path(), |_| {
        problem(
            "422 Unprocessable Entity",
            "invalid-configuration",
            "not for this node",
        )
    });
    let file = dir.path().join("node.toml");
    std::fs::write(&file, "udp_workers = 3\n").unwrap();
    assert!(validate(&file, &roots, false, false).problem().is_some());
    assert_eq!(seen.lock().unwrap().len(), 1);

    assert_eq!(validate(&file, &roots, false, true).problem(), None);
    assert_eq!(validate(&file, &roots, true, true).problem(), None);
    assert_eq!(seen.lock().unwrap().len(), 1, "--alone asked the server");

    std::fs::write(&file, "udp_workers = \"many\"\n").unwrap();
    let problem = validate(&file, &roots, false, true)
        .problem()
        .unwrap_or_default();
    assert!(
        problem.ends_with("was read alone, because --alone asks for that"),
        "{problem}"
    );
}

/// A bare name means the config file of that name, the same as `edit` means.
///
/// `tadoru config validate server.toml` outside the config root used to answer "No
/// such file or directory" while `tadoru config edit server.toml` worked. Found by
/// the maintainer.
#[test]
fn validate_takes_a_name_as_well_as_a_path() {
    let (dir, roots) = adopted();

    // The name alone, with nothing of that name in the current directory.
    assert!(
        validate(Path::new("server.toml"), &roots, false, false)
            .problem()
            .is_none(),
        "a bare name did not reach the config root"
    );

    // A path still means that path, and a bad one says so.
    let missing = dir.path().join("nowhere/server.toml");
    let problem = validate(&missing, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("nowhere"), "{problem}");

    // A name that is nowhere says both places it looked. `blocking.toml` is a file this
    // build writes, so it is taken out of the config root first: what is under test is a
    // name that is in neither place.
    std::fs::remove_file(roots.config.path.join("blocking.toml")).unwrap();
    let problem = validate(Path::new("blocking.toml"), &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(
        problem.contains("config root") && problem.contains("blocking.toml"),
        "{problem}"
    );

    // And a file in the current directory still wins, so a pipeline that checks the
    // copy it just wrote is unaffected.
    let here = dir.path().join("server.toml");
    std::fs::write(&here, "max_retries = 99\n").unwrap();
    let problem = validate(&here, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("max_retries"), "{problem}");
}

/// A zone validates as a directory, and either file alone says so.
///
/// A zone is the pair: the records are read against the apex `zone.toml` names, and the
/// directory holding them is the zone's identity. `zone.toml` on its own answered
/// "valid" at first, which reported nothing about the records, the pair or the id. That
/// is a false pass in the deployment pipeline this command is for. Review found it.
#[test]
fn validate_refuses_half_a_zone_and_names_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let zone = dir.path().join("zones").join("home-arpa");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
    std::fs::write(
        zone.join("records.zone"),
        "$TTL 300\n\
         @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.home.arpa.\n\
         ns IN A   192.168.1.2\n",
    )
    .unwrap();
    let roots = Roots::platform_defaults();

    // The directory is what validates, and it reads both files.
    assert!(
        validate(&zone, &roots, false, false).problem().is_none(),
        "the zone directory is what this command takes"
    );

    // Either file alone is refused, with the directory to pass instead.
    for name in [settings::zones::META, settings::zones::RECORDS] {
        let problem = validate(&zone.join(name), &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("half a zone"), "{name}: {problem}");
        assert!(
            problem.contains(&zone.display().to_string()),
            "{name}: the refusal has to name the directory: {problem}"
        );
    }

    // A directory whose records do not read is refused on the records, not on the pair.
    std::fs::write(
        zone.join("records.zone"),
        "$TTL 300\n\
         @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.home.arpa.\n\
         ns IN A   not-an-address\n",
    )
    .unwrap();
    let problem = validate(&zone, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("not-an-address"), "{problem}");
}

/// `tadoru config validate` of the folder of a local root takes it, and still names a key of a
/// primary in its `zone.toml`. Break: the check of one zone refuses the kind.
#[test]
fn validate_takes_the_folder_of_a_local_root() {
    let dir = tempfile::tempdir().unwrap();
    let zone = dir.path().join("zones").join("root");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(
        zone.join("zone.toml"),
        "name = \".\"\nkind = \"local_root\"\n",
    )
    .unwrap();
    let roots = Roots::platform_defaults();
    let problem = validate(&zone, &roots, false, true).problem();
    assert!(problem.is_none(), "{problem:?}");
    std::fs::write(
        zone.join("zone.toml"),
        "name = \".\"\nkind = \"local_root\"\nserial = \"increment\"\n",
    )
    .unwrap();
    let problem = validate(&zone, &roots, false, true)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("serial"), "{problem}");
}

/// A relative path that climbs is refused rather than joined to the config root.
///
/// `found` tries a relative path in the config root, so `../../etc/passwd` reached a
/// file outside it while the message said the config root. The name a file is read by
/// decides how it is read, so the two have to agree. Review found it.
#[test]
fn validate_refuses_a_relative_path_that_climbs() {
    let (dir, roots) = adopted();

    // A real file outside the config root, reachable by climbing out of it.
    let outside = dir.path().join("server.toml");
    std::fs::write(&outside, "max_retries = 900\n").unwrap();

    let climbing = Path::new("..").join("server.toml");
    let problem = validate(&climbing, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(
        problem.contains("climbs out of the config root"),
        "{problem}"
    );
    assert!(
        !problem.contains("max_retries"),
        "it read the file outside the config root: {problem}"
    );
}

/// With a server running, `validate` of `node.toml` sends the whole file to the dry run of
/// that server as text, with no condition and no key, and the answer of the server decides.
/// The control is the same file with no server, read alone, which refuses it.
#[test]
fn validate_asks_a_running_server_and_takes_its_answer() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let elsewhere = dir.path().join("new");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let file = elsewhere.join("node.toml");
    // A file that the check of the file alone refuses, so a pass can only be the server's.
    let text = "udp_workers = \"many\"\n";
    std::fs::write(&file, text).unwrap();

    let alone = validate(&file, &roots, false, false)
        .problem()
        .expect("read alone, the file does not parse");
    assert!(
        alone.contains("read alone, because no server answers on")
            && alone.contains(crate::socket::SOCKET),
        "{alone}"
    );

    let seen = fake_server_of(dir.path(), |_| {
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"revision":41,"unchanged":false,"waits_for_restart":["udp_workers"],"results_owed":false}"#,
        )
    });
    assert_eq!(validate(&file, &roots, false, false).problem(), None);
    assert_eq!(validate(&file, &roots, true, false).problem(), None);

    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    let post = requests[0].to_ascii_lowercase();
    assert!(
        post.starts_with("post http://localhost/api/node/check "),
        "{post}"
    );
    assert!(post.contains("content-type: text/plain"), "{post}");
    assert!(!post.contains("if-match"), "{post}");
    assert!(!post.contains("idempotency-key"), "{post}");
    assert_eq!(body_of(&requests[0]), text);

    // `server.toml` goes to its own route.
    let server = elsewhere.join("server.toml");
    std::fs::write(&server, "max_retries = 3\n").unwrap();
    assert_eq!(validate(&server, &roots, false, false).problem(), None);
    let requests = seen.lock().unwrap().clone();
    assert!(
        requests[2]
            .to_ascii_lowercase()
            .starts_with("post http://localhost/api/server/check "),
        "{requests:?}"
    );
}

/// A refusal of the running server is a failure, though the file alone reads, and it names
/// the file that was sent, not the server's own file. The control is the same file with no
/// server, which passes.
#[test]
fn validate_fails_on_a_refusal_of_the_running_server() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 3\n").unwrap();
    assert_eq!(validate(&file, &roots, false, false).problem(), None);

    let _seen = fake_server_of(dir.path(), |_| {
        http(
            "422 Unprocessable Entity",
            "Content-Type: application/problem+json\r\n",
            r#"{"type":"/problems/invalid-configuration","title":"t","detail":"a forward points at this node","file":"/var/lib/tadoru/config/server.toml","setting":"forward","line":1,"results_owed":true}"#,
        )
    });
    let problem = validate(&file, &roots, false, false)
        .problem()
        .expect("the server refused it");
    let expected = format!(
        "{}, setting forward, line 1: a forward points at this node\nThe running server \
         refused {} as its save would. This answer is provisional: a zone owes the result \
         of a change of its records, and the save settles that first, which can change the \
         answer",
        file.display(),
        file.display()
    );
    assert_eq!(problem, expected);
    // The JSON form fails too, with its document on standard output.
    assert_eq!(
        validate(&file, &roots, true, false).problem(),
        Some(String::new())
    );
}

/// An answer of the fake server as the socket client reads it.
fn answer_of(status: u16, body: &str) -> crate::socket::Answer {
    crate::socket::Answer {
        status,
        tag: None,
        retry_after: None,
        body: body.to_string(),
    }
}

/// A 5xx did not check the file: a server that is stopping, busy, or a check that did not
/// finish. It fails, and says that the file was not checked rather than that it is invalid,
/// in the text and in the JSON. The control is a 4xx, which is a refusal of the file.
#[test]
fn validate_fails_when_the_server_will_not_check_now() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 3\n").unwrap();
    let _seen = fake_server(dir.path(), |_| {
        problem(
            "503 Service Unavailable",
            "stopping",
            "the server is stopping",
        )
    });
    let problem = validate(&file, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert_eq!(
        problem,
        format!(
            "The running server did not check {}: the server is stopping",
            file.display()
        )
    );
    assert!(matches!(
        validate(&file, &roots, true, false),
        Outcome::FailedQuietly
    ));

    for (status, kind) in [
        (503, "still-checking"),
        (503, "too-many-changes"),
        (500, "internal"),
    ] {
        let body = format!(r#"{{"type":"/problems/{kind}","title":"t","detail":"not now"}}"#);
        let said = super::server_said(&file, &answer_of(status, &body));
        assert_eq!(
            said.document,
            serde_json::json!({
                "file": file.display().to_string(), "checked": false, "checked_by": "server",
                "status": status, "type": format!("/problems/{kind}"), "problem": "not now",
            }),
            "{kind}"
        );
        assert!(said.text.is_err(), "{kind}");
    }
    let refused = super::server_said(
        &file,
        &answer_of(
            409,
            r#"{"type":"/problems/already-refused","detail":"refused before"}"#,
        ),
    );
    assert_eq!(refused.document["valid"], false);
    assert!(refused.document.get("checked").is_none());
}

/// The JSON of a refusal of the server names the path that was sent, with the status, the
/// type and `results_owed`. The JSON of a file read alone after a 401 says who read it and
/// why.
#[test]
fn the_json_of_a_refusal_and_of_a_fallback_say_what_happened() {
    let file = Path::new("./new/server.toml");
    let said = super::server_said(
        file,
        &answer_of(
            422,
            r#"{"type":"/problems/invalid-configuration","detail":"900 is outside 0 to 10","file":"/var/lib/tadoru/config/server.toml","setting":"max_retries","line":1,"results_owed":true}"#,
        ),
    );
    assert_eq!(
        said.document,
        serde_json::json!({
            "file": "./new/server.toml", "valid": false, "checked_by": "server", "status": 422,
            "type": "/problems/invalid-configuration", "results_owed": true,
            "problem": "./new/server.toml, setting max_retries, line 1: 900 is outside 0 to 10",
        })
    );

    let reason = Alone::NotLetIn(String::from("no credential")).reason();
    let passed: serde_json::Value =
        serde_json::from_str(&super::alone_json("server.toml", &reason, None)).unwrap();
    assert_eq!(
        passed,
        serde_json::json!({
            "file": "server.toml", "valid": true, "checked_by": "file",
            "read_alone": "the running server did not let this user check it: no credential",
        })
    );
    let failed: serde_json::Value = serde_json::from_str(&super::alone_json(
        "server.toml",
        &reason,
        Some("max_retries is out of range"),
    ))
    .unwrap();
    assert_eq!(failed["valid"], false);
    assert_eq!(failed["problem"], "max_retries is out of range");
    assert_eq!(failed["checked_by"], "file");
}

/// A 2xx without a `CheckedChange` says nothing about the file, so it fails, and `--json`
/// still prints one document.
#[test]
fn a_pass_without_an_answer_of_a_check_fails() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 3\n").unwrap();
    let _seen = fake_server(dir.path(), |_| http("200 OK", "", "fine"));
    assert!(matches!(
        validate(&file, &roots, true, false),
        Outcome::FailedQuietly
    ));
    let said = super::server_said(&file, &answer_of(200, "fine"));
    assert_eq!(said.document["valid"], false);
    assert_eq!(said.document["checked_by"], "server");
    assert_eq!(said.document["status"], 200);
    assert!(
        said.document["problem"]
            .as_str()
            .is_some_and(|problem| problem.ends_with("valid: fine")),
        "{}",
        said.document
    );
}

/// A server from before the dry run answers its 404 `not-found` or a 405, so the file is read
/// alone and the answer says why. The control is the 404 `file-missing` of the check itself,
/// which stays a failure.
#[test]
fn validate_reads_alone_when_the_server_has_no_dry_run() {
    for (status, kind) in [
        ("404 Not Found", "not-found"),
        ("405 Method Not Allowed", "method-not-allowed"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let _seen = fake_server_of(dir.path(), move |_| {
            problem(status, kind, "this server serves no POST /api/server/check")
        });
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 3\n").unwrap();
        assert_eq!(
            validate(&file, &roots, false, false).problem(),
            None,
            "{status}"
        );
        std::fs::write(&file, "max_retries = 900\n").unwrap();
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(
            problem
                .contains("was read alone, because the running server has no dry run of this file"),
            "{status}: {problem}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let _seen = fake_server(dir.path(), |_| {
        problem("404 Not Found", "file-missing", "zones/lab is not there")
    });
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 3\n").unwrap();
    let problem = validate(&file, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("The running server refused"), "{problem}");
}

/// A socket that cannot be reached, a path too long for a socket address, reads the file
/// alone and names the reason.
#[test]
fn validate_reads_alone_when_the_socket_cannot_be_reached() {
    let dir = tempfile::tempdir().unwrap();
    let mut roots = fake_roots(dir.path());
    roots.runtime.path = dir.path().join("r".repeat(200));
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 900\n").unwrap();
    let problem = validate(&file, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("max_retries"), "{problem}");
    assert!(
        problem.contains("was read alone, because the running server could not be asked: ")
            && problem.contains("cannot tell whether a server is answering here"),
        "{problem}"
    );
}

/// A server that takes the connection and gives no answer gave no check, so the file is
/// read alone and the answer says why.
#[test]
fn validate_reads_alone_when_the_server_gives_no_answer() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 900\n").unwrap();
    let seen = fake_server_of(dir.path(), |_| String::new());
    let problem = validate(&file, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("max_retries"), "{problem}");
    assert!(
        problem.contains("was read alone, because the running server could not be asked"),
        "{problem}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1, "it did not ask");
}

/// What a running server has no dry run of, a zone, is read alone, and the server is not asked.
/// Every single file that `validate` reads has a dry run.
#[test]
fn validate_reads_a_file_the_server_does_not_check_alone() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let seen = fake_server(dir.path(), |_| {
        http(
            "200 OK",
            "",
            r#"{"unchanged":false,"waits_for_restart":[],"results_owed":false}"#,
        )
    });
    let zone = dir.path().join("lab");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), "this is not toml [[[\n").unwrap();
    let problem = validate(&zone, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(
        problem.contains(
            "was read alone, because a running server checks node.toml, server.toml, \
             blocking.toml and clients.toml over its socket, and not a zone"
        ),
        "{problem}"
    );
    assert!(seen.lock().unwrap().is_empty());
}

/// The lines of a pass name the revision, what the save would make, the settings that wait
/// for a restart, an answer that a zone can change, and the bind that a check does not see.
#[test]
fn a_pass_of_the_server_says_what_the_save_would_do() {
    let passed = serde_json::json!({
        "revision": 41, "unchanged": false, "waits_for_restart": ["udp_workers", "tcp_workers"],
        "results_owed": true,
    });
    assert_eq!(
        super::passed_lines("node.toml", &passed),
        [
            "node.toml: valid. The running server checked it against revision 41",
            "Applied, these wait for a restart: udp_workers, tcp_workers",
            "This answer is provisional: a zone owes the result of a change of its records, \
             and the save settles that first, which can change the answer",
            "The check binds no listener, so a port in use, or a port that the server may \
             not take, is refused only when the change is applied",
        ]
    );
    let unchanged = serde_json::json!({
        "revision": 7, "unchanged": true, "waits_for_restart": [], "results_owed": false,
    });
    assert_eq!(
        super::passed_lines("server.toml", &unchanged),
        [
            "server.toml: valid. The running server checked it against revision 7",
            "Revision 7 runs this already, so applying it makes no revision",
            "The check binds no listener, so a port in use, or a port that the server may \
             not take, is refused only when the change is applied",
        ]
    );
    let repeated = serde_json::json!({
        "revision": 9, "unchanged": true, "command": "api-1f", "waits_for_restart": [],
        "results_owed": false,
    });
    assert_eq!(
        super::passed_lines("server.toml", &repeated)[1],
        "Revision 9 holds this change already, as command api-1f, so applying it makes no \
         revision"
    );
    assert_eq!(
        super::passed_json("server.toml", &passed),
        serde_json::json!({
            "file": "server.toml", "valid": true, "checked_by": "server",
            "listeners_bound": false, "revision": 41, "unchanged": false,
            "waits_for_restart": ["udp_workers", "tcp_workers"], "results_owed": true,
        })
    );
}

/// A `node.toml` that holds a room under the least that a change takes is valid, and the pass says
/// the warning that the start logs, on its own line and in the field `warning` of `--json`, beside
/// what the check left to the write. Another file and a room of 128 MiB give none. Breaks: leave
/// the warning out of the text; look for it in every file.
#[test]
fn a_pass_of_a_small_room_says_its_warning() {
    use crate::cli::config_validate::{Said, valid_text, warning_of};
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("node.toml");
    std::fs::write(&file, "telemetry_memory_mib = 64\n").unwrap();
    assert_eq!(
        validate(&file, &Roots::platform_defaults(), false, true).problem(),
        None
    );
    let warning = warning_of(&file, "telemetry_memory_mib = 64\n").expect("a warning");
    assert!(
        warning.starts_with("telemetry_memory_mib is 64 MiB"),
        "{warning}"
    );
    assert_eq!(warning_of(&file, "telemetry_memory_mib = 128\n"), None);
    assert_eq!(
        warning_of(
            &dir.path().join("server.toml"),
            "telemetry_memory_mib = 64\n"
        ),
        None
    );
    let said = Said {
        deferred: Some("left to the write"),
        warning: Some(&warning),
    };
    let text = valid_text("node.toml", false, "--alone asks for that", &said);
    assert_eq!(
        text,
        format!(
            "node.toml: valid. Read alone, because --alone asks for that\nnode.toml: left to the \
             write\nnode.toml: {warning}\n"
        )
    );
    let json: serde_json::Value = serde_json::from_str(&valid_text(
        "node.toml",
        true,
        "--alone asks for that",
        &said,
    ))
    .unwrap();
    assert_eq!(json["warning"], warning.as_str(), "{json}");
    assert_eq!(json["deferred"], "left to the write", "{json}");
    assert_eq!(json["valid"], true, "{json}");
}
