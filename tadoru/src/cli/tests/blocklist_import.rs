//! Tests of `tadoru blocklist import` against a running server: the request of a
//! run, its tries with one key, the words of each answer, and the choice between the socket and the
//! path with no server.
//!
//! The fake server here keeps the bytes of each request as they came, so a body that a sender
//! changed shows. Each read has a deadline, and the server ends when the test
//! drops it.

use super::*;
use crate::cli::blocklist_command::{Place, Which, exported, import, import_after};
use crate::cli::blocklist_import as online;
use crate::cli::zone_change as change;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// No wait between tries.
const QUICK: change::Waits = change::Waits {
    floor: std::time::Duration::ZERO,
    cap: std::time::Duration::from_secs(10),
};

/// Three names, one of them a hosts line.
const NAMES: &[u8] =
    b"# from the old server\nads.example.com\n0.0.0.0 tracker.example.net\nclicks.example.org\n";

/// A request that the fake server read: its head as text, and its body as the bytes that came.
#[derive(Debug, Clone)]
struct Seen {
    head: String,
    body: Vec<u8>,
}

impl Seen {
    fn is_post(&self) -> bool {
        self.head.starts_with("POST ")
    }
}

/// A server on the socket of a runtime directory, which answers each request with what its
/// function gives, and keeps each request. A connection that sends nothing, as the probe does, is
/// passed over.
struct Fake {
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Fake {
    fn posts(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.is_post())
            .cloned()
            .collect()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Start a fake server on `runtime`.
fn fake(runtime: &Path, mut answer: impl FnMut(&Seen) -> String + Send + 'static) -> Fake {
    use std::io::Write as _;
    let listener =
        std::os::unix::net::UnixListener::bind(runtime.join(crate::socket::SOCKET)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (kept, stopped) = (Arc::clone(&seen), Arc::clone(&stop));
    let thread = std::thread::spawn(move || {
        while !stopped.load(Ordering::SeqCst) {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                }
                Err(_) => return,
            };
            let Some(request) = request_of(&mut stream) else {
                continue;
            };
            let answered = answer(&request);
            kept.lock().unwrap().push(request);
            let _ = stream.write_all(answered.as_bytes());
        }
    });
    Fake {
        seen,
        stop,
        thread: Some(thread),
    }
}

/// The request on `stream`, read in bytes to the end of its head and then to its declared length,
/// each read within 5 seconds. A connection that ends first gives none.
fn request_of(stream: &mut std::os::unix::net::UnixStream) -> Option<Seen> {
    use std::io::Read as _;
    stream.set_nonblocking(false).ok()?;
    let deadline = Some(std::time::Duration::from_secs(5));
    stream.set_read_timeout(deadline).ok()?;
    stream.set_write_timeout(deadline).ok()?;
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..read]);
        let Some(end) = bytes.windows(4).position(|four| four == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8(bytes[..end].to_vec()).ok()?;
        let length = header_of(&head, "content-length")
            .and_then(|length| length.parse::<usize>().ok())
            .unwrap_or(0);
        if bytes.len() >= end + 4 + length {
            return Some(Seen {
                head,
                body: bytes[end + 4..end + 4 + length].to_vec(),
            });
        }
    }
}

/// The answer of an import that landed.
fn imported(json: &str) -> String {
    http("200 OK", "Content-Type: application/json\r\n", json)
}

/// The answer of `GET /api/blocking` at revision 7, with `text`.
fn blocking_at_7(text: &str) -> String {
    http(
        "200 OK",
        "ETag: \"7.00112233445566778899aabbccddeeff\"\r\nContent-Type: text/plain\r\n",
        text,
    )
}

/// One run of the import of `body` into `which`, against the fake server on `dir`, as the file
/// `names.txt`. The lines, or the refusal, and the notes of the tries sent again.
fn import_into(
    dir: &Path,
    which: Place,
    body: &[u8],
) -> (Result<Vec<String>, String>, Vec<String>) {
    import_with_roots(&fake_roots(dir), which, body)
}

/// The same, with the roots `roots`, whose runtime directory holds the fake server.
fn import_with_roots(
    roots: &Roots,
    which: Place,
    body: &[u8],
) -> (Result<Vec<String>, String>, Vec<String>) {
    let mut notes = Vec::new();
    let said = online::run(
        &fake_running(&roots.runtime.path),
        roots,
        which,
        body,
        "names.txt",
        QUICK,
        &mut |note| notes.push(note.to_owned()),
    );
    (said, notes)
}

/// The fake server on `dir` that answers each POST in turn with `answers`, the last one again past
/// the end, and each GET with an empty `blocking.toml` at revision 7.
fn answering_in_turn(dir: &Path, answers: Vec<String>) -> Fake {
    let posts = AtomicUsize::new(0);
    fake(dir, move |seen| {
        if !seen.is_post() {
            return blocking_at_7("");
        }
        let at = posts.fetch_add(1, Ordering::SeqCst);
        answers[at.min(answers.len() - 1)].clone()
    })
}

/// An answer that is lost: the connection closes with nothing sent.
fn lost() -> String {
    String::new()
}

/// A run sends one `POST` to the route of `into`, with the bytes of the file, as text, a key of its
/// run and no `If-Match`, and says the counts of the answer in the words of the path with no
/// server. Break: send an `If-Match`, or drop the key, and it fails.
#[test]
fn an_import_sends_the_file_with_a_key_of_its_run() {
    let dir = tempfile::tempdir().unwrap();
    let server = answering_in_turn(
        dir.path(),
        vec![imported(
            r#"{"revision": 9, "command": "api:ab12", "added": 2, "already": 1}"#,
        )],
    );
    let (said, notes) = import_into(dir.path(), Place::Block, NAMES);
    assert_eq!(
        said.unwrap(),
        vec!["revision 9: 2 names added to the block list, and 1 was already there"]
    );
    assert!(notes.is_empty(), "{notes:?}");
    let posts = server.posts();
    assert_eq!(posts.len(), 1, "{posts:?}");
    let post = &posts[0];
    assert!(
        post.head
            .starts_with("POST http://localhost/api/blocking/import?into=block HTTP/1.1"),
        "{}",
        post.head
    );
    assert_eq!(
        header_of(&post.head, "content-type").as_deref(),
        Some("text/plain")
    );
    assert!(header_of(&post.head, "if-match").is_none(), "{}", post.head);
    let key = key_of(&post.head).expect("a key");
    let hex = key.strip_prefix("blocklist-import-").expect("the prefix");
    assert_eq!(hex.len(), 32, "{key}");
    assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "{key}");
    assert_eq!(post.body, NAMES);
}

/// Two runs send two keys. Break: a key of fixed text, and they are equal.
#[test]
fn each_run_makes_a_key_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let server = answering_in_turn(
        dir.path(),
        vec![imported(
            r#"{"revision": 9, "command": "api:ab12", "added": 3, "already": 0}"#,
        )],
    );
    import_into(dir.path(), Place::Allow, NAMES).0.unwrap();
    import_into(dir.path(), Place::Allow, NAMES).0.unwrap();
    let posts = server.posts();
    assert_eq!(posts.len(), 2, "{posts:?}");
    assert_ne!(key_of(&posts[0].head), key_of(&posts[1].head));
    assert!(posts[0].head.contains("?into=allow "), "{}", posts[0].head);
}

/// An import whose answer is lost, and whose next answer says that it has not settled, is sent
/// again with the same key, the same route and the same bytes, and the run says the answer of the
/// repeat. The notes say what is sent again, and hold no key. Break: make a key for each try, and
/// the keys differ.
#[test]
fn an_import_whose_answer_is_lost_is_sent_again_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let server = answering_in_turn(
        dir.path(),
        vec![
            lost(),
            problem(
                "503 Service Unavailable",
                "still-writing",
                "the write path has held this for 20 seconds",
            ),
            imported(r#"{"revision": 9, "command": "api:ab12", "repeat": true}"#),
        ],
    );
    let (said, notes) = import_into(dir.path(), Place::Block, NAMES);
    assert_eq!(
        said.unwrap(),
        vec![
            "revision 9: a try of this run whose answer was lost made it, and the server keeps no \
             count of what it added. The file holds 3 names"
        ]
    );
    let posts = server.posts();
    assert_eq!(posts.len(), 3, "{posts:?}");
    let key = key_of(&posts[0].head).expect("a key");
    for post in &posts {
        assert_eq!(key_of(&post.head).as_deref(), Some(key.as_str()));
        assert!(post.head.contains("/api/blocking/import?into=block "));
        assert_eq!(post.body, NAMES);
    }
    assert_eq!(notes.len(), 2, "{notes:?}");
    for note in &notes {
        assert!(note.ends_with(online_again()), "{note}");
        assert!(!note.to_ascii_lowercase().contains(&key), "{note}");
    }
}

/// The note before a try that is sent again.
fn online_again() -> &'static str {
    "Sending it again with the same key, which answers what a try that landed got"
}

/// A keyed import that adds nothing makes a revision of its own, and the run says so. Break: print
/// the words of the path with no server, and it fails.
#[test]
fn a_keyed_import_that_adds_nothing_says_its_revision() {
    let dir = tempfile::tempdir().unwrap();
    let _server = answering_in_turn(
        dir.path(),
        vec![imported(
            r#"{"revision": 10, "command": "api:cd34", "added": 0, "already": 3}"#,
        )],
    );
    let (said, _) = import_into(dir.path(), Place::Block, NAMES);
    assert_eq!(
        said.unwrap(),
        vec![
            "revision 10 records this import: every one of the 3 names were already in the block \
             list, so the entries did not change"
        ]
    );
}

/// An answer of a request with no key that adds nothing reads in the words of the path with no
/// server. No run sends one, and a server of another build can answer so.
#[test]
fn an_unchanged_answer_reads_as_offline() {
    let dir = tempfile::tempdir().unwrap();
    let _server = answering_in_turn(
        dir.path(),
        vec![imported(
            r#"{"revision": 7, "added": 0, "already": 3, "unchanged": true}"#,
        )],
    );
    let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap();
    assert_eq!(
        said,
        vec!["every one of the 3 were already in the block list, so nothing changed"]
    );
}

/// A line that the import cannot take is refused before anything is sent, in the words of the path
/// with no server. Break: send before the read, and the server sees a POST.
#[test]
fn a_bad_line_is_refused_before_anything_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let server = answering_in_turn(dir.path(), vec![imported(r#"{"revision": 9}"#)]);
    let body = b"ads.example.com\nthis is not a name\n";
    let (said, _) = import_into(dir.path(), Place::Block, body);
    let expected = list_import::names_in(body)
        .unwrap_err()
        .said_of("names.txt");
    assert_eq!(said.unwrap_err(), expected);
    assert!(server.posts().is_empty());
}

/// Four lost answers end the run with the words of an import that can have landed: what runs now,
/// read over the same socket, and the command that runs it again with the runtime directory of this
/// run. No word holds the key. Break: say that nothing landed, and it fails.
#[test]
fn four_lost_answers_say_the_import_can_have_landed() {
    let dir = tempfile::tempdir().unwrap();
    let server = answering_in_turn(dir.path(), vec![lost()]);
    let (said, notes) = import_into(dir.path(), Place::Block, NAMES);
    let said = said.unwrap_err();
    let posts = server.posts();
    assert_eq!(posts.len(), 4, "{posts:?}");
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert!(
        said.starts_with("the server gave no settled answer to the import in 4 tries. A try of this run can have landed, and no answer says whether it did. Revision 7 runs now, and 3 of the 3 names of the file are not in its block list."),
        "{said}"
    );
    let again = format!(
        "Running `tadoru --config-dir {} --state-dir {} --runtime-dir {} blocklist import block \
         {}` again is safe",
        dir.path().join("config").display(),
        dir.path().join("state").display(),
        dir.path().display(),
        std::env::current_dir().unwrap().join("names.txt").display()
    );
    assert!(said.contains(&again), "{said}");
    assert!(
        said.contains("one more revision with the same blocking.toml"),
        "{said}"
    );
    let key = key_of(&posts[0].head).unwrap();
    assert!(!said.to_ascii_lowercase().contains(&key), "{said}");
}

/// A 503 with no type, and one of a read of the ledger that did not end, do not say that nothing landed. A
/// full server does.
/// Break: only `still-writing` and `recovery-owed` count as open.
#[test]
fn an_import_after_a_503_that_says_nothing_can_have_landed() {
    const BUSY: &str = "503 Service Unavailable";
    let end_of = |answer: String| {
        let dir = tempfile::tempdir().unwrap();
        let _server = answering_in_turn(dir.path(), vec![answer]);
        import_into(dir.path(), Place::Block, NAMES).0.unwrap_err()
    };
    for answer in [
        http(BUSY, "", ""),
        problem(BUSY, "ledger-unread", "no answer yet"),
    ] {
        let said = end_of(answer);
        assert!(said.contains("A try of this run can have landed"), "{said}");
        assert!(!said.contains("kept nothing"), "{said}");
    }
    let said = end_of(problem(BUSY, "too-many-changes", "it is full"));
    assert!(
        said.contains("The server kept nothing of this run"),
        "{said}"
    );
}

/// The command to run again names each root that the run resolved, each quoted, so a run again
/// after the server stopped writes to the same installation and to no other. Break: name
/// `--runtime-dir` alone, and the words lose the config and the state.
#[test]
fn the_command_to_run_again_names_every_root() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run here");
    std::fs::create_dir_all(&runtime).unwrap();
    let roots = Roots {
        config: config::Decided {
            path: PathBuf::from("/srv/one/config"),
            source: Source::Flag,
        },
        state: config::Decided {
            path: PathBuf::from("/var/lib/two"),
            source: Source::Flag,
        },
        runtime: config::Decided {
            path: runtime.clone(),
            source: Source::Flag,
        },
    };
    let _server = answering_in_turn(&runtime, vec![lost()]);
    let said = import_with_roots(&roots, Place::Allow, NAMES)
        .0
        .unwrap_err();
    let again = format!(
        "Running `tadoru --config-dir /srv/one/config --state-dir /var/lib/two --runtime-dir '{}' \
         blocklist import allow {}` again is safe",
        runtime.display(),
        std::env::current_dir().unwrap().join("names.txt").display()
    );
    assert!(said.contains(&again), "{said}");
}

/// Relative roots are printed absolute, against the directory of the run, so the command to run
/// again reaches this installation from any directory. Break: print the roots as
/// resolved, and the words hold `one/config`.
#[test]
fn the_roots_to_run_again_are_absolute() {
    let dir = tempfile::tempdir().unwrap();
    let relative = |path: &str| config::Decided {
        path: PathBuf::from(path),
        source: Source::DataDir,
    };
    let roots = Roots {
        config: relative("one/config"),
        state: relative("one/state"),
        runtime: config::Decided {
            path: dir.path().to_path_buf(),
            source: Source::Flag,
        },
    };
    let _server = answering_in_turn(dir.path(), vec![lost()]);
    let said = import_with_roots(&roots, Place::Block, NAMES)
        .0
        .unwrap_err();
    let here = std::env::current_dir().unwrap();
    let again = format!(
        "Running `tadoru --config-dir {} --state-dir {} --runtime-dir {} blocklist import block",
        here.join("one/config").display(),
        here.join("one/state").display(),
        dir.path().display()
    );
    assert!(said.contains(&again), "{said}");
}

/// The file in the command to run again is absolute, resolved against the directory of the run, so
/// the command works from any directory. Break: print the file as given, and the path is relative.
#[test]
fn the_file_to_run_again_is_absolute() {
    let dir = tempfile::tempdir().unwrap();
    let _server = answering_in_turn(dir.path(), vec![lost()]);
    let mut notes = Vec::new();
    let said = online::run(
        &fake_running(dir.path()),
        &fake_roots(dir.path()),
        Place::Block,
        NAMES,
        "lists/../names.txt",
        QUICK,
        &mut |note| notes.push(note.to_owned()),
    )
    .unwrap_err();
    let absolute = std::env::current_dir().unwrap().join("lists/../names.txt");
    assert!(absolute.is_absolute());
    assert!(
        said.contains(&format!("blocklist import block {}`", absolute.display())),
        "{said}"
    );
    assert!(!said.contains("block lists/"), "{said}");
}

/// What runs now is read through the socket: where it holds every name of the file, the words say
/// so, and that this does not say that the run added them. Break: read the config root, and the
/// revision is not 7.
#[test]
fn the_words_of_a_lost_import_read_what_runs() {
    let dir = tempfile::tempdir().unwrap();
    let _server = fake(dir.path(), |seen| match seen.is_post() {
        true => lost(),
        false => blocking_at_7(
            "[[block]]\nname = \"ads.example.com\"\n\n[[block]]\nname = \"tracker.example.net\"\n\n[[block]]\nname = \"clicks.example.org\"\n",
        ),
    });
    let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
    assert!(
        said.contains(
            "Revision 7 runs now, and its block list holds every one of the 3 names of the file. \
             That does not say that this run added them"
        ),
        "{said}"
    );
}

/// A wait past the cap stops the run at once, and a 503 that is not this run's own says that the
/// server kept nothing. Break: sleep for the wait the server names, and the run waits 30 seconds.
#[test]
fn a_wait_past_the_cap_stops_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let busy = http(
        "503 Service Unavailable",
        "Retry-After: 30\r\nContent-Type: application/problem+json\r\n",
        r#"{"type": "/problems/too-many-changes", "title": "t", "detail": "too many changes wait"}"#,
    );
    let server = answering_in_turn(dir.path(), vec![busy]);
    let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
    assert_eq!(server.posts().len(), 1);
    assert_eq!(
        said,
        "the server asks for 30 seconds before it takes the import, which is more than this run \
         waits. The server kept nothing of this run. Run this again. The last answer: too many \
         changes wait"
    );
}

/// A moved revision ends the run, which the server kept nothing of. Break: send it again, and the
/// server sees two POSTs.
#[test]
fn a_moved_revision_says_to_run_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = answering_in_turn(
        dir.path(),
        vec![problem(
            "409 Conflict",
            "stale-revision",
            "revision 6, which the import read, no longer runs",
        )],
    );
    let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
    assert_eq!(server.posts().len(), 1);
    assert_eq!(
        said,
        "revision 6, which the import read, no longer runs. The configuration changed while the \
         server read the entries, and it kept nothing of this try. Run this again"
    );
}

/// A refusal that the server keeps under the key settles a try whose answer was lost: the run says
/// that nothing was imported, and not that it can have landed. Break: treat it as any refusal, and
/// the words say that it can have landed.
#[test]
fn the_first_refusal_after_a_lost_answer_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let _server = answering_in_turn(
        dir.path(),
        vec![
            lost(),
            problem(
                "409 Conflict",
                "already-refused",
                "line 2 asks for `reply=IP`, and blocking.toml names no address",
            ),
        ],
    );
    let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
    assert_eq!(
        said,
        "the server refused the first try of this run: line 2 asks for `reply=IP`, and \
         blocking.toml names no address. Nothing was imported"
    );
}

/// A refusal after a try whose answer was lost says nothing of that try, so the words keep that it
/// can have landed: a 401, a 429 with its wait, a 500 that is kept, and a key that has not settled.
/// Break: drop the flag of a lost answer from the words, and each fails.
#[test]
fn a_refusal_after_a_lost_answer_keeps_the_doubt() {
    let cases = [
        (
            problem("401 Unauthorized", "unauthorized", "no credentials"),
            "no credentials. On its socket the server takes the word of root and of the user it \
             runs as. Run this as one of them. A try of this run can have landed",
        ),
        (
            http(
                "429 Too Many Requests",
                "Retry-After: 7\r\nContent-Type: application/problem+json\r\n",
                r#"{"type": "/problems/too-many-requests", "title": "t", "detail": "too many attempts"}"#,
            ),
            "too many attempts. The server asks for 7 seconds before a try again. A try of this \
             run can have landed",
        ),
        (
            problem(
                "500 Internal Server Error",
                "storage",
                "the ledger could not be read",
            ),
            "the ledger could not be read. A try of this run can have landed",
        ),
        (
            problem(
                "409 Conflict",
                "unfinished",
                "it is at accepted, and recovery has not finished it",
            ),
            "it is at accepted, and recovery has not finished it. A try of this run can have \
             landed",
        ),
    ];
    for (answer, start) in cases {
        let dir = tempfile::tempdir().unwrap();
        let _server = answering_in_turn(dir.path(), vec![lost(), answer]);
        let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
        assert!(said.starts_with(start), "{said}");
        assert!(said.contains("Revision 7 runs now"), "{said}");
    }
}

/// A key that has not settled is a doubt on any try. A 401 on the first try is a refusal alone.
#[test]
fn a_refusal_on_the_first_try_is_a_refusal_alone() {
    let dir = tempfile::tempdir().unwrap();
    let _server = answering_in_turn(
        dir.path(),
        vec![problem(
            "403 Forbidden",
            "forbidden",
            "this uid is not trusted",
        )],
    );
    let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
    assert_eq!(
        said,
        "this uid is not trusted. On its socket the server takes the word of root and of the user \
         it runs as. Run this as one of them"
    );
}

/// The command that an answer names stays in the last words, also where a later try lost its
/// answer. Break: keep the words of the last try alone, and the id is gone.
#[test]
fn the_command_that_an_answer_named_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let _server = answering_in_turn(
        dir.path(),
        vec![
            lost(),
            problem(
                "503 Service Unavailable",
                "still-writing",
                "command api:0be1c0a7 has not settled",
            ),
            lost(),
        ],
    );
    let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
    assert!(
        said.contains("The server named the command api:0be1c0a7, which GET /api/revisions on"),
        "{said}"
    );
}

/// A refusal of the reader or of the bound reads as on the path with no server. Break: print the
/// whole problem, and the words gain the file and the line twice.
#[test]
fn a_refusal_of_the_server_reads_as_offline() {
    let refusal = |kind: &str, fields: &str, detail: &str| {
        http(
            "422 Unprocessable Entity",
            "Content-Type: application/problem+json\r\n",
            &format!(
                r#"{{"type": "/problems/{kind}", "title": "t", "detail": "{detail}"{fields}}}"#
            ),
        )
    };
    let cases = [
        (
            refusal(
                "too-many-entries",
                "",
                "this would make at least 10001 entries in the block list, and the file carries 10000. Nothing was imported",
            ),
            "this would make at least 10001 entries in the block list, and the file carries \
             10000. Nothing was imported",
        ),
        (
            refusal(
                "invalid-import",
                r#", "file": "blocking.toml", "line": 2"#,
                "line 2 asks for `reply=IP`. Nothing was imported",
            ),
            "line 2 asks for `reply=IP`. Nothing was imported",
        ),
        (
            refusal(
                "invalid-import",
                r#", "line": 3"#,
                "line 3 is not a name, so nothing was imported",
            ),
            "names.txt line 3 is not a name, so nothing was imported",
        ),
    ];
    for (answer, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let _server = answering_in_turn(dir.path(), vec![answer]);
        let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
        assert_eq!(said, expected);
    }
}

/// The body goes as the bytes of the file, line ends and all, compared with bytes written by hand.
/// A byte that is not UTF-8 never goes: the reader refuses it in any line, a comment too, before
/// anything is sent, so the path with no server and the route agree. Break: send the body through
/// `String::from_utf8_lossy(..).lines()` joined with `\n`, and the bytes differ; skip the read here,
/// and the server sees a POST.
#[test]
fn the_body_goes_as_the_bytes_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let server = answering_in_turn(
        dir.path(),
        vec![imported(
            r#"{"revision": 9, "command": "api:ab12", "added": 1, "already": 0}"#,
        )],
    );
    // `# café`, a line end of CRLF, a name, and no line end at the end.
    let body: Vec<u8> = vec![
        b'#', b' ', b'c', b'a', b'f', 0xC3, 0xA9, b'\r', b'\n', b'a', b'd', b's', b'.', b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
    ];
    let said = import_into(dir.path(), Place::Block, &body).0.unwrap();
    assert_eq!(said, vec!["revision 9: 1 name added to the block list"]);
    let posts = server.posts();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].body, body);

    let unread: Vec<u8> = vec![
        b'#', b' ', b'c', b'a', b'f', 0xE9, b'\n', b'a', b'.', b'b', b'\n',
    ];
    let refused = import_into(dir.path(), Place::Block, &unread)
        .0
        .unwrap_err();
    assert_eq!(
        refused,
        list_import::names_in(&unread)
            .unwrap_err()
            .said_of("names.txt")
    );
    assert_eq!(server.posts().len(), 1, "nothing more was sent");
}

/// A regex import names its route and the address of its rules.
#[test]
fn the_regex_import_says_its_address() {
    let dir = tempfile::tempdir().unwrap();
    let server = answering_in_turn(
        dir.path(),
        vec![imported(
            r#"{"revision": 4, "command": "api:01", "added": 1, "already": 0, "address": "0.0.0.0"}"#,
        )],
    );
    let said = import_into(dir.path(), Place::Regex, b"^ads\\.;reply=IP\n")
        .0
        .unwrap();
    assert_eq!(
        said,
        vec![
            "revision 4: 1 rule added to the pattern rules",
            "the rule that asked for an address answer with 0.0.0.0, which is what blocking.toml \
             holds",
        ]
    );
    assert!(server.posts()[0].head.contains("?into=regex "));
}

/// A 200 that does not read is no success. Break: print "imported" for any 200, and it passes.
#[test]
fn a_success_that_does_not_read_is_no_success() {
    let dir = tempfile::tempdir().unwrap();
    let _server = answering_in_turn(dir.path(), vec![imported("{}")]);
    let said = import_into(dir.path(), Place::Block, NAMES).0.unwrap_err();
    assert!(
        said.starts_with(
            "the server answered 200 and said nothing this build reads about the import"
        ),
        "{said}"
    );
    assert!(said.contains("A try of this run can have landed"), "{said}");
}

/// The roots of a test with an adopted configuration, and a runtime directory that exists.
fn adopted_with_runtime() -> (tempfile::TempDir, Roots) {
    let (dir, roots) = adopted();
    std::fs::create_dir_all(&roots.runtime.path).unwrap();
    (dir, roots)
}

/// The names that `blocking.toml` of the config root blocks.
fn blocked_in(roots: &Roots) -> Vec<String> {
    exported(roots, Which::Block)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// With nothing on the socket and the state root held, the import names the new way out, and
/// writes nothing. Once the root is free, the same import lands with no server, so the path with
/// no server waits for the lock. Break: skip the claim, and the first import lands.
#[test]
fn an_import_beside_a_held_root_names_the_way_out() {
    let (dir, roots) = adopted_with_runtime();
    let file = dir.path().join("names.txt");
    std::fs::write(&file, NAMES).unwrap();
    let held = crate::cli::tests::held_as_server(&roots.state.path);
    let refused = import(&roots, Place::Block, file.to_str().unwrap()).expect_err("the lock");
    assert!(
        refused.ends_with(&format!(
            "this needs the state root to itself. Nothing answers on {}, so a server that is \
                 starting, or another command, holds it. Wait for it to finish, then run this \
                 again. Or a server runs over these roots with its socket in another runtime \
                 directory: give that directory as --runtime-dir",
            roots.runtime.path.join(crate::socket::SOCKET).display()
        )),
        "{refused}"
    );
    assert!(blocked_in(&roots).is_empty());
    drop(held);
    import(&roots, Place::Block, file.to_str().unwrap()).expect("the lock is free");
    assert_eq!(
        blocked_in(&roots),
        vec![
            "ads.example.com",
            "clicks.example.org",
            "tracker.example.net"
        ]
    );
}

/// Leave at `socket` a socket file that nobody listens on, as a server that stopped leaves it.
///
/// The listener closes in this process at once. But a child that another test of this process
/// starts at that moment holds a copy of each open file until its `exec` closes it, and while it
/// does, a connect still lands, so the socket reads as a server. So this waits, within a deadline,
/// until a connect is refused. Once the last copy closes, nothing listens there again.
pub(super) fn stale_socket(socket: &Path) {
    drop(std::os::unix::net::UnixListener::bind(socket).unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match std::os::unix::net::UnixStream::connect(socket) {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => return,
            other => assert!(
                std::time::Instant::now() < deadline,
                "a copy of the listener still takes a connect: {other:?}"
            ),
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// A socket that nobody listens on is no server, so the import takes the path with no server.
/// Break: read a refused connect as a server, and the import fails.
#[test]
fn a_stale_socket_takes_the_path_with_no_server() {
    let (dir, roots) = adopted_with_runtime();
    let socket = roots.runtime.path.join(crate::socket::SOCKET);
    stale_socket(&socket);
    assert!(socket.exists());
    let file = dir.path().join("names.txt");
    std::fs::write(&file, NAMES).unwrap();
    import(&roots, Place::Block, file.to_str().unwrap()).expect("no server");
    assert_eq!(blocked_in(&roots).len(), 3);
}

/// A socket that this user cannot reach is a server this cannot judge: the import refuses, and
/// takes no lock. Root reaches every socket, so the test says so and ends there. Break: read
/// `EACCES` as no server, and the import lands with no server.
#[test]
fn a_socket_this_user_cannot_reach_refuses() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, roots) = adopted_with_runtime();
    let socket = roots.runtime.path.join(crate::socket::SOCKET);
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000)).unwrap();
    let probe = dir.path().join("probe");
    std::fs::write(&probe, "x").unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&probe).is_ok() {
        eprintln!("this runs as root, which reaches every socket");
        return;
    }
    let file = dir.path().join("names.txt");
    std::fs::write(&file, NAMES).unwrap();
    let refused = import(&roots, Place::Block, file.to_str().unwrap()).expect_err("EACCES");
    assert!(
        refused.contains("cannot tell whether a server is answering here"),
        "{refused}"
    );
    assert!(blocked_in(&roots).is_empty());
}

/// A probe whose connect never ends refuses at its deadline, under a paused clock, and the import
/// takes no lock and writes nothing. Break: read the probe's failure as no
/// server, and the import lands with no server.
#[test]
fn a_probe_that_never_ends_refuses_and_writes_nothing() {
    let (dir, roots) = adopted_with_runtime();
    let socket = roots.runtime.path.join(crate::socket::SOCKET);
    let file = dir.path().join("names.txt");
    std::fs::write(&file, NAMES).unwrap();
    let probed = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(crate::socket::Running::on_within(
            &socket,
            std::time::Duration::from_secs(5),
            std::future::pending(),
        ));
    let refused = import_after(&roots, Place::Block, file.to_str().unwrap(), probed)
        .expect_err("no server it can judge");
    assert_eq!(
        refused,
        format!(
            "{}: cannot tell whether a server is answering here: the connect did not end in 5 \
             seconds",
            socket.display()
        )
    );
    assert!(blocked_in(&roots).is_empty());
    let _free = state::owner::testing::take(&roots.state.path).expect("the import took no lock");
}
