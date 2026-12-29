//! Tests of `config apply`, `config edit`, `config validate` and `config show` of `blocking.toml`
//! and `clients.toml`, against a server on the socket and with the server stopped.

use super::*;
use crate::cli::config_command::{
    SERVED_FILES, applied_online, apply_online, edit_online_with, edit_with, new_scratch,
    outcome_of, root_flags, route_of, shell_quoted, show,
};
use crate::cli::config_validate::{UNBOUND, passed_lines};

/// The server on the fake socket in `dir`.
fn server_in(dir: &Path) -> crate::socket::Running {
    answering(&fake_roots(dir))
        .unwrap()
        .expect("the fake server answers")
}

/// The first line of a request, such as `GET http://localhost/api/clients HTTP/1.1`.
fn line_of(request: &str) -> &str {
    request.lines().next().unwrap_or_default()
}

/// A text read of a file, with this entity tag and this text.
fn text_read(tag: &str, text: &str) -> String {
    http(
        "200 OK",
        &format!("ETag: {tag}\r\nContent-Type: text/plain; charset=utf-8\r\n"),
        text,
    )
}

/// The `Applied` answer of a change.
fn applied_as(revision: u64) -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\n",
        &format!(r#"{{"revision":{revision},"waits_for_restart":false}}"#),
    )
}

/// Each refusal of a change that the command passes on, with the words that it must carry. A
/// stale revision has its own way back, and its own test.
const REFUSALS: [(&str, &str, &str); 4] = [
    (
        "422 Unprocessable Entity",
        "invalid-configuration",
        "group kids names the source nope, which blocking.toml does not define",
    ),
    (
        "409 Conflict",
        "already-refused",
        "group kids names the source nope, which blocking.toml does not define",
    ),
    (
        "401 Unauthorized",
        "unauthenticated",
        "no credential this server knows",
    ),
    (
        "403 Forbidden",
        "forbidden",
        "the role viewer cannot change the configuration",
    ),
];

/// The two files go to their routes, the two that ran before keep theirs, and any other file is
/// refused with a message that names the four.
#[test]
fn each_file_goes_to_its_route() {
    assert_eq!(route_of("server.toml"), Ok("/api/server"));
    assert_eq!(route_of("node.toml"), Ok("/api/node"));
    assert_eq!(route_of("blocking.toml"), Ok("/api/blocking"));
    assert_eq!(route_of("clients.toml"), Ok("/api/clients"));
    for other in [
        "sign-in.toml",
        "zones/lab/zone.toml",
        "mine.toml",
        "blocking.toml.new",
    ] {
        let refused = route_of(other).expect_err(other);
        assert!(
            refused.contains(SERVED_FILES) && refused.contains(other),
            "{refused}"
        );
        // The refusal of a zone.toml names the commands for the signing, which work on a running server.
        assert_eq!(
            refused.contains("tadoru zone signing on"),
            other.ends_with("/zone.toml"),
            "{refused}"
        );
    }
    for file in settings::checked_files()
        .into_iter()
        // No route carries `sign-in.toml`, so a running server takes it from the disk alone.
        .filter(|file| ![settings::zones::META, settings::sign_in::FILE].contains(file))
    {
        assert!(SERVED_FILES.contains(file), "{file}");
    }
}

/// `apply` of each file reads its text, then sends the whole file as text with no `If-Match` and no
/// key. An answer at the revision of the read is "unchanged".
#[test]
fn an_apply_of_the_two_files_sends_the_file_whole() {
    for (name, route) in [
        ("clients.toml", "/api/clients"),
        ("blocking.toml", "/api/blocking"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |method| match method {
            "GET" => text_read("\"4.ab\"", ""),
            _ => applied_as(5),
        });
        let file = dir.path().join(name);
        let text = if name == "clients.toml" {
            "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n"
        } else {
            "[[block]]\nname = \"ads.example.net\"\n"
        };
        std::fs::write(&file, text).unwrap();
        apply_online(&server_in(dir.path()), file.to_str().unwrap(), None).unwrap();

        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        let get = requests[0].to_ascii_lowercase();
        assert_eq!(
            line_of(&get),
            format!("get http://localhost{route} http/1.1")
        );
        assert!(get.contains("accept: text/plain"), "{get}");
        let put = requests[1].to_ascii_lowercase();
        assert_eq!(
            line_of(&put),
            format!("put http://localhost{route} http/1.1")
        );
        assert!(put.contains("content-type: text/plain"), "{put}");
        assert!(!put.contains("if-match"), "{put}");
        assert!(!put.contains("idempotency-key"), "{put}");
        assert_eq!(body_of(&requests[1]), text);
    }

    // The answer names the revision of the read, so this attempt made none.
    let dir = tempfile::tempdir().unwrap();
    let _seen = fake_server(dir.path(), |method| match method {
        "GET" => text_read(
            "\"4.ab\"",
            "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n",
        ),
        _ => applied_as(4),
    });
    let file = dir.path().join("clients.toml");
    std::fs::write(
        &file,
        "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n",
    )
    .unwrap();
    apply_online(&server_in(dir.path()), file.to_str().unwrap(), None).unwrap();
}

/// What the fake server answers to a request, by its method.
type Answers = fn(&str) -> String;

/// A read that the server refuses, or that names no revision, does not stop `apply`: it makes the
/// file current whatever runs. The write goes, and its answer is reported without the comparison,
/// so a revision the read would have named is not "unchanged".
#[test]
fn an_apply_whose_read_fails_still_sends_the_file() {
    let reads: [Answers; 2] = [
        |method| match method {
            "GET" => problem(
                "500 Internal Server Error",
                "unreadable",
                "clients.toml is damaged",
            ),
            _ => applied_as(4),
        },
        |method| match method {
            "GET" => http("200 OK", "Content-Type: text/plain\r\n", ""),
            _ => applied_as(4),
        },
    ];
    for answer in reads {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), answer);
        let file = dir.path().join("clients.toml");
        std::fs::write(
            &file,
            "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n",
        )
        .unwrap();
        // The line is the answer of the write, with no comparison to make.
        let line = applied_online(&server_in(dir.path()), file.to_str().unwrap(), None).unwrap();
        assert_eq!(line, "revision 4");
        assert!(!line.contains("unchanged"), "{line}");
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(
            requests[1].starts_with("PUT http://localhost/api/clients "),
            "{requests:?}"
        );
        assert!(!requests[1].to_ascii_lowercase().contains("if-match"));
    }
}

/// Each refusal of the write fails the command with the words of the server.
#[test]
fn an_apply_that_the_server_refuses_fails_with_its_words() {
    for (status, kind, detail) in REFUSALS {
        let dir = tempfile::tempdir().unwrap();
        let _seen = fake_server_of(dir.path(), move |request| {
            if request.starts_with("GET ") {
                text_read("\"7.cd\"", "")
            } else {
                problem(status, kind, detail)
            }
        });
        let file = dir.path().join("clients.toml");
        std::fs::write(&file, "[[group]]\nname = \"kids\"\nsources = [\"nope\"]\n").unwrap();
        let outcome = Outcome::from(apply_online(
            &server_in(dir.path()),
            file.to_str().unwrap(),
            None,
        ));
        let problem = outcome.problem().expect("a failure, so exit 1");
        assert!(problem.contains(detail), "{status}: {problem}");
    }
}

/// A local file that is not there is the failure, before anything is asked of the server.
#[test]
fn an_apply_and_a_validate_of_a_missing_file_ask_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| applied_as(5));
    let missing = dir.path().join("away").join("clients.toml");

    let refused = apply_online(&server_in(dir.path()), missing.to_str().unwrap(), None)
        .expect_err("no file to send");
    assert!(
        refused.starts_with(&missing.display().to_string()),
        "{refused}"
    );
    let refused = validate(&missing, &fake_roots(dir.path()), false, false)
        .problem()
        .expect("no file to check");
    assert!(
        refused.contains(&missing.display().to_string()),
        "{refused}"
    );
    assert!(seen.lock().unwrap().is_empty());
}

/// An edit of a file that the server does not hold starts from the empty text of the read, and
/// sends what the editor saved with the tag of that read as it came.
#[test]
fn an_edit_of_an_absent_file_starts_empty_and_sends_the_tag_of_its_read() {
    let dir = tempfile::tempdir().unwrap();
    let opened = dir.path().join("opened");
    let seen = fake_server(dir.path(), |method| match method {
        "GET" => text_read("\"7.0aBcDeF123\"", ""),
        _ => applied_as(8),
    });
    let text = "[[block]]\nname = \"ads.example.net\"\n";
    // The editor records what it was given, then writes the entry.
    let editor = dir.path().join("editor.sh");
    std::fs::write(
        &editor,
        format!(
            "#!/bin/sh\ncp \"$1\" '{}'\nprintf '%s' '{text}' > \"$1\"\n",
            opened.display()
        ),
    )
    .unwrap();
    executable(&editor);

    let roots = fake_roots(dir.path());
    edit_online_with(
        &roots,
        &server_in(dir.path()),
        "blocking.toml",
        editor.to_str().unwrap(),
    )
    .unwrap();

    assert_eq!(std::fs::read_to_string(&opened).unwrap(), "");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(
        line_of(&requests[0]),
        "GET http://localhost/api/blocking HTTP/1.1"
    );
    // The tag goes back byte for byte, its case too.
    let put = &requests[1];
    assert_eq!(line_of(put), "PUT http://localhost/api/blocking HTTP/1.1");
    assert!(put.contains("\r\nif-match: \"7.0aBcDeF123\"\r\n"), "{put}");
    assert!(put.contains("\r\ncontent-type: text/plain\r\n"), "{put}");
    assert_eq!(body_of(&requests[1]), text);
    assert_eq!(scratch_files(dir.path()), Vec::<PathBuf>::new());
}

/// An editor that leaves the empty text empty sends nothing.
#[test]
fn an_edit_that_leaves_an_absent_file_empty_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| text_read("\"7.cd\"", ""));
    let editor = dir.path().join("nothing.sh");
    std::fs::write(&editor, "#!/bin/sh\nexit 0\n").unwrap();
    executable(&editor);
    edit_online_with(
        &fake_roots(dir.path()),
        &server_in(dir.path()),
        "clients.toml",
        editor.to_str().unwrap(),
    )
    .unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// Each refusal of the save fails the edit with the words of the server, keeps what was typed, and
/// says how to send that copy again.
#[test]
fn an_edit_that_the_server_refuses_keeps_the_text_and_says_the_way_back() {
    let text = "[[group]]\nname = \"kids\"\nsources = [\"nope\"]\n";
    for (status, kind, detail) in REFUSALS {
        let dir = tempfile::tempdir().unwrap();
        let _seen = fake_server_of(dir.path(), move |request| {
            if request.starts_with("GET ") {
                text_read("\"7.cd\"", "")
            } else {
                problem(status, kind, detail)
            }
        });
        let editor = editor_writing(dir.path(), text);
        let outcome = Outcome::from(edit_online_with(
            &fake_roots(dir.path()),
            &server_in(dir.path()),
            "clients.toml",
            editor.to_str().unwrap(),
        ));
        let problem = outcome.problem().expect("a failure, so exit 1");
        assert!(problem.contains(detail), "{status}: {problem}");
        let kept = problem
            .lines()
            .last()
            .and_then(|line| line.strip_prefix("what you typed is at "))
            .expect("the last line names the copy");
        assert_eq!(std::fs::read_to_string(kept).unwrap(), text, "{status}");
        let roots = dir.path().display();
        assert!(
            problem.contains(&format!(
                "tadoru --config-dir {roots}/config --state-dir {roots}/state --runtime-dir \
                 {roots} config apply {kept} --as-file clients.toml"
            )),
            "{problem}"
        );
        assert_eq!(scratch_files(dir.path()), vec![PathBuf::from(kept)]);
    }
}

/// A change that landed while somebody typed is not replaced by the way back: the message names a
/// new edit and the copy, and no `apply` of the copy.
#[test]
fn an_edit_whose_revision_moved_says_to_edit_again() {
    let dir = tempfile::tempdir().unwrap();
    let _seen = fake_server(dir.path(), |method| match method {
        "GET" => text_read("\"7.cd\"", ""),
        _ => problem(
            "409 Conflict",
            "stale-revision",
            "this change was written against revision 7, and revision 8 is running",
        ),
    });
    let text = "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n";
    let editor = editor_writing(dir.path(), text);
    let roots = fake_roots(dir.path());
    let problem = edit_online_with(
        &roots,
        &server_in(dir.path()),
        "clients.toml",
        editor.to_str().unwrap(),
    )
    .expect_err("the revision moved");
    assert!(problem.contains("revision 8 is running"), "{problem}");
    assert!(!problem.contains("config apply"), "{problem}");
    assert!(
        problem.contains(&format!(
            "The configuration changed while you typed. Run `tadoru{} config edit clients.toml` \
             again, and carry your change over from the copy",
            root_flags(&roots)
        )),
        "{problem}"
    );
    let kept = problem
        .lines()
        .last()
        .and_then(|line| line.strip_prefix("what you typed is at "))
        .expect("the last line names the copy");
    assert_eq!(std::fs::read_to_string(kept).unwrap(), text);
}

/// The way back names the roots that the command was given, and quotes a path with a space, so it
/// reaches the same server and the same copy when pasted. A root of its default needs no flag.
#[test]
fn the_way_back_names_the_roots_and_quotes_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run here");
    std::fs::create_dir_all(&runtime).unwrap();
    let _seen = fake_server(&runtime, |method| match method {
        "GET" => text_read("\"7.cd\"", ""),
        _ => problem("403 Forbidden", "forbidden", "not this role"),
    });
    let data = dir.path().join("my data");
    let roots = Roots {
        config: Decided {
            path: data.join("config"),
            source: Source::DataDir,
        },
        state: Decided {
            path: data.join("state"),
            source: Source::DataDir,
        },
        runtime: Decided {
            path: runtime.clone(),
            source: Source::Flag,
        },
    };
    let server = answering(&roots).unwrap().expect("the fake server answers");
    let editor = editor_writing(dir.path(), "[[client]]\nname = \"tv\"\n");
    let problem = edit_online_with(&roots, &server, "clients.toml", editor.to_str().unwrap())
        .expect_err("refused");
    let kept = problem
        .lines()
        .last()
        .and_then(|line| line.strip_prefix("what you typed is at "))
        .expect("the last line names the copy");
    let base = dir.path().display();
    assert!(
        problem.contains(&format!(
            "run: tadoru --data-dir '{base}/my data' --runtime-dir '{base}/run here' config \
             apply '{kept}' --as-file clients.toml\n"
        )),
        "{problem}"
    );
    assert!(
        !problem.contains("--config-dir") && !problem.contains("--state-dir"),
        "{problem}"
    );

    // `--data-dir` with `--state-dir` beside it: both, as they were given. A root of its default
    // needs no flag.
    let both = Roots {
        config: Decided {
            path: PathBuf::from("/srv/tadoru/config"),
            source: Source::DataDir,
        },
        state: Decided {
            path: PathBuf::from("/var/lib/other state"),
            source: Source::Flag,
        },
        runtime: Decided {
            path: PathBuf::from("/run/tadoru"),
            source: Source::Default,
        },
    };
    assert_eq!(
        root_flags(&both),
        " --data-dir /srv/tadoru --state-dir '/var/lib/other state'"
    );
}

/// A word that a shell reads as it is stays as it is, and any other is in single quotes.
#[test]
fn a_path_is_quoted_for_the_shell() {
    assert_eq!(
        shell_quoted("/run/tadoru/edit-1-clients.toml"),
        "/run/tadoru/edit-1-clients.toml"
    );
    assert_eq!(shell_quoted("/a b"), "'/a b'");
    assert_eq!(shell_quoted("it's"), "'it'\\''s'");
    assert_eq!(shell_quoted("$HOME"), "'$HOME'");
    assert_eq!(shell_quoted(""), "''");
}

/// `validate` of `clients.toml` goes to its dry run as text, and the answer of the server
/// decides. A pass says nothing about listeners, which this file does not name.
#[test]
fn a_validate_of_clients_toml_asks_the_dry_run_as_text() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let seen = fake_server_of(dir.path(), |_| {
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"revision":9,"unchanged":false,"waits_for_restart":[],"results_owed":false}"#,
        )
    });
    let file = dir.path().join("clients.toml");
    let text = "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n";
    std::fs::write(&file, text).unwrap();
    assert_eq!(validate(&file, &roots, false, false).problem(), None);

    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let post = requests[0].to_ascii_lowercase();
    assert_eq!(
        line_of(&post),
        "post http://localhost/api/clients/check http/1.1"
    );
    assert!(post.contains("content-type: text/plain"), "{post}");
    assert!(!post.contains("if-match"), "{post}");
    assert_eq!(body_of(&requests[0]), text);

    let passed = serde_json::json!({"revision": 9, "unchanged": false});
    assert_eq!(
        passed_lines("clients.toml", &passed),
        vec!["clients.toml: valid. The running server checked it against revision 9"]
    );
    assert_eq!(
        passed_lines("./new/server.toml", &passed)
            .last()
            .map(String::as_str),
        Some(UNBOUND)
    );
}

/// A server without the dry run of `blocking.toml` answers the 404 `not-found` of its fallback, and
/// the file is read alone with the reason. A 404 of another type, and a 400, are refusals of the
/// file.
#[test]
fn a_validate_of_blocking_toml_reads_alone_where_the_server_has_no_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let seen = fake_server(dir.path(), |_| {
        problem("404 Not Found", "not-found", "no route here")
    });
    let file = dir.path().join("blocking.toml");
    std::fs::write(&file, "[[block]]\nname = \"ads.example.net\"\n").unwrap();
    assert_eq!(validate(&file, &roots, false, false).problem(), None);
    let post = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert_eq!(
        line_of(&post),
        "post http://localhost/api/blocking/check http/1.1"
    );
    assert!(post.contains("content-type: text/plain"), "{post}");

    std::fs::write(&file, "mode = \"everything\"\n").unwrap();
    let said = validate(&file, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(
        said.contains("was read alone, because the running server has no dry run of this file"),
        "{said}"
    );

    for (status, kind) in [
        ("404 Not Found", "file-missing"),
        ("400 Bad Request", "unreadable-body"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let _seen = fake_server_of(dir.path(), move |_| problem(status, kind, "refused"));
        let file = dir.path().join("blocking.toml");
        std::fs::write(&file, "[[block]]\nname = \"ads.example.net\"\n").unwrap();
        let said = validate(&file, &fake_roots(dir.path()), false, false)
            .problem()
            .unwrap_or_default();
        assert!(
            said.contains("The running server refused"),
            "{status}: {said}"
        );
    }
}

/// With the server stopped, an edit of a file that the revision does not hold starts from the
/// empty text and adds the file. A zone that is not there is still refused.
#[test]
fn an_offline_edit_adds_a_clients_file_the_revision_does_not_hold() {
    let (dir, roots) = adopted();
    delete(&roots, "clients.toml");
    let text = "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n";
    let editor = editor_writing(dir.path(), text);

    edit_with(&roots, "clients.toml", editor.to_str().unwrap()).unwrap();

    let manager = ConfigManager::open(&roots).unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    let held = manager
        .file_of(revision, Path::new("clients.toml"))
        .unwrap()
        .expect("the revision holds the file");
    assert_eq!(held, text.as_bytes());
    drop(manager);

    let refused = edit_with(&roots, "zones/lab/zone.toml", editor.to_str().unwrap())
        .expect_err("no such zone");
    assert!(
        refused.contains("there is no zones/lab/zone.toml"),
        "{refused}"
    );
}

/// `show` reads a generation that lacks both files: the listing works, and a setting of an absent
/// file names the revision that lacks it.
#[test]
fn show_reads_a_generation_without_the_two_files() {
    let (_dir, roots) = adopted();
    delete(&roots, "clients.toml");
    delete(&roots, "blocking.toml");
    show(&roots, None, false).unwrap();
    show(&roots, None, true).unwrap();
    for setting in ["clients.client", "blocking.mode"] {
        let refused = show(&roots, Some(setting), false).expect_err(setting);
        assert!(refused.starts_with("there is no "), "{refused}");
    }
}

/// Delete `name` from the configuration, where the revision holds it.
fn delete(roots: &Roots, name: &str) {
    let manager = ConfigManager::open(roots).unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    if manager
        .file_of(revision, Path::new(name))
        .unwrap()
        .is_none()
    {
        return;
    }
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(format!("gone-{name}")).unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::DeleteFile {
                    path: PathBuf::from(name),
                },
            },
            UnixSeconds::new(150),
        )
        .unwrap();
}

/// The copies that an edit left in the runtime directory `dir`.
fn scratch_files(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("edit-"))
        })
        .collect();
    found.sort();
    found
}

/// Let the script at `path` run.
fn executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// `config apply` and `config edit` refuse a name that the walk of the config root skips with the
/// words of the write path, before they probe the socket, read the file, ask the server anything,
/// look up `$EDITOR` or open the editor. With a server on the socket, it sees nothing. With a
/// runtime directory that is a file, the probe would fail with words of its own, and the name is
/// refused first.
#[test]
fn apply_and_edit_refuse_a_name_the_walk_skips_before_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| applied_as(4));
    let not_a_directory = dir.path().join("runtime-file");
    std::fs::write(&not_a_directory, "").unwrap();
    let mut probe_fails = fake_roots(dir.path());
    probe_fails.runtime.path.clone_from(&not_a_directory);
    let missing = dir.path().join("no-such-file");
    for roots in [fake_roots(dir.path()), probe_fails] {
        let apply = ConfigCommand::Apply {
            file: missing.to_str().unwrap().to_string(),
            as_file: Some(String::from("notes~")),
        };
        let refused = outcome_of(apply, &roots).problem().unwrap();
        assert_eq!(
            refused,
            format!(
                "{}, setting payload: has a name that ends with `~`, and the walk of the config \
                 root skips such a name, so a command cannot write this path. Choose another name",
                roots.config.path.join("notes~").display()
            )
        );
        let edit = ConfigCommand::Edit {
            file: String::from(".server.toml"),
        };
        let refused = outcome_of(edit, &roots).problem().unwrap();
        assert!(refused.contains("starts with `.`"), "{refused}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "{:?}",
        seen.lock().unwrap()
    );
}

/// A `server.toml` that goes to a running server meets the routes of the forwarders there, under
/// the lock of its write, and not in the command: the route can change between the read of the
/// command and its write. So
/// an apply of a named forwarder is sent, and the answer of the server stands: a revision where
/// its route is SOCKS5 now, and its refusal where it is not, with an edit that keeps the copy.
/// Break: check the file against the routes of a `node.toml` that the command read, which refuse
/// the named entry before any write.
#[test]
fn a_server_file_to_a_running_server_leaves_the_routes_to_its_write() {
    let named = "forwarders = [\"tls://dns.example\"]\n";
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |method| match method {
        "GET" => text_read("\"4.ab\"", ""),
        _ => applied_as(5),
    });
    let file = dir.path().join("server.toml");
    std::fs::write(&file, named).unwrap();
    apply_online(&server_in(dir.path()), file.to_str().unwrap(), None).expect("the write took it");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(body_of(&requests[1]), named);

    let refusal = "server.toml, setting forwarders[0]: tls://dns.example names no addresses";
    let dir = tempfile::tempdir().unwrap();
    let _seen = fake_server_of(dir.path(), move |request| {
        if request.starts_with("GET ") {
            text_read("\"7.cd\"", "")
        } else {
            problem("422 Unprocessable Entity", "invalid-config", refusal)
        }
    });
    let editor = editor_writing(dir.path(), named);
    let outcome = Outcome::from(edit_online_with(
        &fake_roots(dir.path()),
        &server_in(dir.path()),
        "server.toml",
        editor.to_str().unwrap(),
    ));
    let problem = outcome.problem().expect("the refusal of the write");
    assert!(problem.contains(refusal), "{problem}");
    let kept = problem
        .lines()
        .last()
        .and_then(|line| line.strip_prefix("what you typed is at "))
        .expect("the last line names the copy");
    assert_eq!(std::fs::read_to_string(kept).unwrap(), named);
}

/// The two files of a zone have a path, and an edit of each one with the server stopped is in force.
/// Break: the copy that the editor opens takes the path of the file, whose directories are not there.
#[test]
fn a_file_of_a_zone_is_edited() {
    let records = "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. 1 3600 600 86400 300\n@ IN NS ns\n\
                   ns IN A 192.0.2.1\n";
    let (dir, roots) = adopted_with_zone(records);
    let held = |manager: &ConfigManager, name: &str| {
        let revision = manager.generations().current().unwrap().unwrap();
        let held = manager.file_of(revision, Path::new(name)).unwrap();
        String::from_utf8(held.expect("the revision holds the file")).unwrap()
    };
    let zone = std::fs::read_dir(roots.config.path.join("zones"))
        .unwrap()
        .next()
        .expect("one zone")
        .unwrap()
        .file_name();
    let zone = zone.to_str().unwrap();
    let names = ["zone.toml", "records.zone"].map(|file| format!("zones/{zone}/{file}"));
    let manager = ConfigManager::open(&roots).unwrap();
    let texts = names.clone().map(|name| held(&manager, &name));
    drop(manager);

    for (name, before) in names.iter().zip(&texts) {
        let note = if name.ends_with("zone.toml") {
            "# a note\n"
        } else {
            "; a note\n"
        };
        let wanted = format!("{before}{note}");
        let editor = editor_writing(dir.path(), &wanted);
        edit_with(&roots, name, editor.to_str().unwrap()).unwrap();
        let manager = ConfigManager::open(&roots).unwrap();
        assert_eq!(held(&manager, name), wanted, "{name}");
    }
}

/// The copy that an editor opens is a file of the runtime directory itself, whatever path the name has,
/// and only its owner reads it.
/// Break: a part of the path of the name is a part of the path of the copy.
#[test]
fn a_copy_for_an_editor_stays_in_its_directory() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    for name in ["zones/lab/zone.toml", "../../x.toml", "/etc/x.toml", "a/.."] {
        let copy = new_scratch(dir.path(), name, b"text").unwrap();
        assert_eq!(copy.parent(), Some(dir.path()), "{name}");
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}
