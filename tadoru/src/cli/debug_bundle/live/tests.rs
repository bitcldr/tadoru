//! The parts of a running server, with answers of a server that this test writes.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::super::health::{HEALTH, Row, Rule};
use super::*;
use crate::cli::secret::online::LOCK_PID;
use crate::socket::held::PEER_UID;
use settings::shareable::Named;
use std::path::Path;

/// An answer of the test server: a path, a status and a body.
type Said = (&'static str, u16, &'static str);

/// In place of a status: the connection ends in the middle of the body.
const BREAKS: u16 = 0;

/// What the command makes of a server that gives `answers`, and the paths that it asked for. A
/// request for a path with no answer ends with its connection.
fn live_of(answers: &'static [Said]) -> (Live, Vec<String>) {
    let me = rustix::process::getpid().as_raw_nonzero().get();
    live_with(answers, Some(Some(me)), false)
}

/// [`live_of`] with the text of the log asked for.
fn live_with_lines(answers: &'static [Said]) -> (Live, Vec<String>) {
    let me = rustix::process::getpid().as_raw_nonzero().get();
    live_with(answers, Some(Some(me)), true)
}

/// The parts of a server without the text of the log.
fn parts() -> Vec<&'static str> {
    LIVE.into_iter().filter(|part| *part != LINES).collect()
}

/// `parts`, each missing with the word `why`.
fn all(parts: &[&'static str], why: Why) -> Vec<(&'static str, Why)> {
    parts.iter().map(|part| (*part, why)).collect()
}

/// [`live_of`] with `holder` as the process that holds the lock of the state root, or the look at the
/// lock itself, which is not there. No request carries a credential.
fn live_with(
    answers: &'static [Said],
    holder: Option<Option<i32>>,
    log_text: bool,
) -> (Live, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let held = state_root(dir.path());
    live_on(
        dir.path(),
        dir.path(),
        held.as_ref(),
        answers,
        holder,
        log_text,
    )
}

/// [`live_with`] for a server whose socket is in `runtime`, with `state` as the path of the state root
/// and `held` as the directory that the command opened there.
fn live_on(
    runtime: &Path,
    state: &Path,
    held: Option<&OwnedFd>,
    answers: &'static [Said],
    holder: Option<Option<i32>>,
    log_text: bool,
) -> (Live, Vec<String>) {
    let mut roots = Roots::resolve(&config::RootArgs::default(), &config::Bootstrap::default());
    roots.runtime.path = runtime.to_path_buf();
    roots.config.path = runtime.to_path_buf();
    roots.state.path = state.to_path_buf();
    let socket = runtime.join("api.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let ended = Arc::new(AtomicBool::new(false));
    let over = Arc::clone(&ended);
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&heads);
    let server = std::thread::spawn(move || {
        for stream in listener.incoming() {
            if over.load(Ordering::SeqCst) {
                break;
            }
            let (stream, seen) = (stream.unwrap(), Arc::clone(&seen));
            // The child of another test can hold a copy of a connection open, so none waits for
            // the end of another.
            std::thread::spawn(move || answer(stream, answers, &seen));
        }
    });
    LOCK_PID.with(|held| held.set(holder));
    let live = read(&roots, held, log_text, &mut StandIns::default());
    LOCK_PID.with(|held| held.set(None));
    ended.store(true, Ordering::SeqCst);
    // The server can take a connection of `read` only now and end with it, so a refused connection is a good end.
    if let Err(error) = UnixStream::connect(&socket) {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    }
    server.join().unwrap();
    let heads = heads.lock().unwrap();
    let asked = heads.iter().map(|head| {
        for credential in ["authorization", "cookie", "bearer"] {
            assert!(!head.contains(credential), "{head}");
        }
        head.split(' ').nth(1).unwrap().to_owned()
    });
    (live.unwrap(), asked.collect())
}

/// Read one request from `stream` into `seen`, and give its answer.
fn answer(mut stream: UnixStream, answers: &[Said], seen: &Mutex<Vec<String>>) {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    let Some(path) = head.split(' ').nth(1).map(str::to_owned) else {
        return;
    };
    seen.lock().unwrap().push(head);
    if let Some((_, status, body)) = answers.iter().find(|(of, ..)| *of == path) {
        let (status, more) = match *status {
            BREAKS => (200, 1),
            status => (status, 0),
        };
        let length = body.len() + more;
        let head =
            format!("HTTP/1.1 {status} x\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n");
        // The command closes a connection whose answer is past its bound.
        let _ = stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body.as_bytes()));
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// `text` for the rest of the process, for an answer that a test makes.
fn kept(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

fn said<const N: usize>(answers: [Said; N]) -> &'static [Said] {
    Box::leak(Box::new(answers))
}

/// The files by name, and each missing part with its word.
type Shown = (BTreeMap<&'static str, String>, Vec<(&'static str, Why)>);

fn shown(live: Live) -> Shown {
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        live.files
            .into_iter()
            .map(|(name, bytes)| (name, text(bytes)))
            .collect(),
        live.missing
            .iter()
            .map(|missing| (missing.part, missing.why))
            .collect(),
    )
}

const REPORT: &str = r##"{
    "version": "0.1.0-alpha.2", "build": "c1847881", "uptime_seconds": 60,
    "waits_for_restart": ["metrics_listen", "marker", "metrics_listen[123456789]"],
    "counters": {"text": "# TYPE dns_cache_entries gauge\ndns_cache_entries 7\n", "cut": false},
    "log_places": [
        {"level": "warn", "target": "tadoru::zones", "file": "tadoru/src/x.rs", "line": 42,
         "count": 7, "first_at_ms": 1, "last_at_ms": 2, "text": "marker-text"},
        {"level": "marker-level", "target": "marker-target", "file": "/home/marker-file/x.rs", "line": "marker-line",
         "count": 1, "first_at_ms": 1, "last_at_ms": 2}
    ],
    "log_places_left_out": 3, "log_since_ms": 1, "log_lost": 4, "marker": "marker"
}"##;

const HEALTH_ANSWER: &str = r#"{
    "live": true, "revision": 9, "marker": 1,
    "certificates": [{"state": "ok", "expires_at": 1789900123}],
    "dnssec": {"negative_trust_anchors": [{"suffix": "marker.test", "until": 1789900123}]},
    "listener_devices": [{"listener": "[fe80::7%4242]:53", "states": [{"index": 4242, "named": 4243}]}]
}"#;

const REVISIONS_ANSWER: &str = r#"[
    {"revision": 9, "at": 100, "actor": "marker", "command": "api:marker", "origin": "api",
     "state": "failed", "running": false, "restorable": false, "summary": "set marker",
     "problem": "marker is no name", "tag": "\"9.marker\"",
     "changed": {"more": 2, "files": [
        {"file": "server.toml", "change": "replaced", "settings": ["max_retries", "marker"]},
        {"file": "zones/marker/zone.toml", "change": "added", "more_settings": 1},
        {"file": "node.toml", "change": "replaced", "settings": []}]}},
    {"revision": 8, "at": 90, "origin": "marker", "state": "activated", "running": true}
]"#;

/// Each part goes out by its rows: the places with no text, and the changes with no actor, no
/// summary and no words of a refusal. The end of a certificate is its day, a device by its number has
/// the stand-in of that scope, and the end of a trust anchor is hidden as in the configuration. A list
/// of settings that the server left out is no empty list. Breaks: the actor of a change kept, the
/// target of a place kept in any form, a path kept, an exact end, the number of a device.
#[test]
fn each_part_goes_out_with_no_text() {
    let (live, asked) = live_of(&[
        ("/api/debug-report", 200, REPORT),
        ("/api/health", 200, HEALTH_ANSWER),
        ("/api/revisions?limit=50", 200, REVISIONS_ANSWER),
    ]);
    assert_eq!(live.server, "connected");
    let paths = [
        "/api/debug-report",
        "/api/health",
        "/api/revisions?limit=50",
    ];
    assert_eq!(asked, paths);
    assert_eq!(
        serde_json::to_value(&live.version).unwrap(),
        json!({"version": "0.1.0-alpha.2", "build": "c1847881", "uptime_seconds": 60,
               "waits_for_restart": ["metrics_listen", "other", "other"]})
    );
    assert_eq!(live.revision, Some(9));
    assert_eq!(live.missing, [cut("log places", Some(3))]);
    let (files, _) = shown(live);
    for of_a_place in ["text", "level", "target", "file", "line"] {
        assert!(
            REPORT.contains(&format!("marker-{of_a_place}")),
            "{of_a_place}"
        );
    }
    for text in files.values() {
        for hidden in ["marker", "1789900123", "424", "123456789"] {
            assert!(!text.contains(hidden), "{hidden} is in {text}");
        }
    }
    let parsed = |name: &str| serde_json::from_str::<Value>(&files[name]).unwrap();
    assert_eq!(
        parsed("log-places.json"),
        json!({"since_ms": 1, "lost": 4, "left_out": 3, "places": [
            {"level": "warn", "target": "tadoru::zones", "file": "tadoru/src/x.rs", "line": 42,
             "count": 7, "first_at_ms": 1, "last_at_ms": 2},
            {"level": "other", "target": "other", "file": "other", "line": null,
             "count": 1, "first_at_ms": 1, "last_at_ms": 2},
        ]})
    );
    assert_eq!(
        parsed("health.json"),
        json!({"live": true, "revision": 9, "unlisted": 1,
            "certificates": [{"state": "ok", "expires_at": 1_789_862_400}],
            "dnssec": {"negative_trust_anchors": [{"suffix": "zone-1", "until": "set"}]},
            "listener_devices": [{"listener": "linklocal6-1%device-1:53",
                "states": [{"index": "device-1", "named": "device-2"}]}]})
    );
    assert_eq!(
        parsed("revisions.json"),
        json!({"revisions": [
            {"revision": 9, "at": 100, "origin": "api", "state": "failed", "running": false,
             "more_files": 2, "files": [
                {"change": "replaced", "more_settings": null,
                 "of": {"file": "server.toml", "settings": ["max_retries", "other"]}},
                {"change": "added", "more_settings": 1,
                 "of": {"file": "zone.toml", "zone": "zone-2"}},
                {"change": "replaced", "more_settings": null,
                 "of": {"file": "node.toml", "settings": []}}]},
            {"revision": 8, "at": 90, "origin": "other", "state": "activated", "running": true,
             "more_files": null, "files": null},
        ]})
    );
    assert_eq!(
        files["counters.txt"],
        "# TYPE dns_cache_entries gauge\ndns_cache_entries 7\n"
    );
}

/// A part that fails has its word, and the others still come: a server of another version has no
/// route, an answer is no JSON, and one is JSON of another form. No answer but a good one is read.
/// Breaks: one failed part stops the archive, the body of a refusal read.
#[test]
fn a_part_that_fails_leaves_the_others() {
    let (live, _) = live_of(&[
        ("/api/debug-report", 404, "marker"),
        ("/api/health", 200, r#"{"live": true}"#),
        ("/api/revisions?limit=50", 200, "[marker"),
    ]);
    let (files, missing) = shown(live);
    assert_eq!(files.keys().copied().collect::<Vec<_>>(), ["health.json"]);
    assert_eq!(
        missing,
        [
            ("server version", "refused"),
            ("counters", "refused"),
            ("log places", "refused"),
            ("revisions", "damaged"),
        ]
    );
    for status in [400, 401, 403, 405, 429, 500, 503] {
        let (files, missing) = shown(live_of(said([("/api/debug-report", status, REPORT)])).0);
        assert!(files.is_empty(), "{status}: {files:?}");
        let refused = ["server version", "counters", "log places"].map(|part| (part, "refused"));
        assert_eq!(missing[..3], refused, "{status}");
    }
    let (live, _) = live_of(&[
        (
            "/api/debug-report",
            200,
            r#"{"version": "0.1.0", "waits_for_restart": [], "log_places": [], "log_places_left_out": 0}"#,
        ),
        ("/api/health", 200, "[]"),
        ("/api/revisions?limit=50", 200, "{}"),
    ]);
    let (files, missing) = shown(live);
    let names: Vec<_> = files.keys().copied().collect();
    assert_eq!(names, ["log-places.json"]);
    assert_eq!(
        missing,
        [
            ("counters", "not_measured"),
            ("health", "damaged"),
            ("revisions", "damaged"),
        ]
    );
}

/// A constant of the source of the server goes out in its own form alone, because this command can be
/// of another version and has no list of them. Breaks: an address as a version, a target of any
/// crate, a path outside the source.
#[test]
fn a_constant_of_the_server_has_its_form() {
    for (is, good, bad) in [
        (
            is_version as fn(&str) -> bool,
            &["0.1.0", "0.1.0-alpha.12", "1.20.3-rc.1"][..],
            &[
                "192.0.2.7",
                "0.1",
                "0.1.0-marker.1",
                "0.1.0-alpha",
                "0.1.0+marker",
                "",
                "a.b.c",
            ][..],
        ),
        (
            is_build,
            &["c1847881", "68cd086"],
            &["marker", "abc", "C1847881", ""],
        ),
        (
            is_target,
            &["tadoru", "tadoru::zones", "front::listeners::tls13"],
            &[
                "marker",
                "marker::zones",
                "tadoru::a marker",
                "tadoru::",
                "tadoru::192.0.2.7",
                "",
            ],
        ),
        (
            is_source,
            &["tadoru/src/cli/health.rs", "crates/query-log/src/lib.rs"],
            &[
                "/home/marker/x.rs",
                "marker/src/x.rs",
                "tadoru/marker.rs",
                "crates/../marker/src/x.rs",
                "crates/api/marker/x.rs",
                "tadoru/src/marker",
                "tadoru/src/a marker.rs",
                "",
            ],
        ),
    ] {
        for text in good {
            assert!(is(text), "{text}");
        }
        for text in bad {
            assert!(!is(text), "{text}");
        }
    }
}

/// The entry of the manifest for a part that is past its bound.
fn cut(part: &'static str, left_out: Option<usize>) -> Missing {
    Missing {
        left_out,
        ..Missing::new(part, "too_large")
    }
}

const REPORTED: [&str; 3] = ["server version", "counters", "log places"];

/// The answers of a server whose report has `status` and `body`, and whose other parts are good.
fn with_report(status: u16, body: &'static str) -> &'static [Said] {
    said([
        ("/api/debug-report", status, body),
        ("/api/health", 200, r#"{"live": true}"#),
        ("/api/revisions?limit=50", 200, "[]"),
    ])
}

/// A server that does not answer within the deadline is asked nothing more, so one that is stuck costs
/// one deadline. `a_stall_ends_at_the_deadline` holds what a stall is. Break: each part asked in turn.
#[test]
fn a_server_that_stalls_is_asked_once() {
    let mut asked = Vec::new();
    let stalled = |path: &str| {
        asked.push(path.to_owned());
        Err(why_of(Cause::Deadline))
    };
    let live = gathered(stalled, false, &mut StandIns::default()).unwrap();
    assert_eq!(asked, ["/api/debug-report"]);
    assert_eq!(live.server, "connected");
    let (files, missing) = shown(live);
    assert!(files.is_empty(), "{files:?}");
    assert_eq!(missing, all(&parts(), "no_answer"));
}

/// An answer that breaks, or that is past the bound of the memory, costs its own parts alone, for a
/// refusal too. Breaks: `no_answer` for each error, the asking ended by one that broke, no bound.
#[test]
fn an_answer_that_does_not_come_whole_costs_its_parts_alone() {
    let large = kept(format!("{}{REPORT}", " ".repeat(ANSWER_BYTES)));
    for (status, body, why) in [
        (BREAKS, REPORT, "broken_off"),
        (200, large, "too_large"),
        (503, large, "too_large"),
    ] {
        let (live, asked) = live_of(with_report(status, body));
        assert_eq!(live.server, "connected");
        assert_eq!(asked.len(), 3, "{why}");
        let (files, missing) = shown(live);
        let names: Vec<_> = files.keys().copied().collect();
        assert_eq!(names, ["health.json", "revisions.json"], "{why}");
        assert_eq!(missing, REPORTED.map(|part| (part, why)));
    }
}

/// A process that is shown to be no holder of the lock of the state root, or that nothing shows to be
/// one, is asked nothing, so the archive never holds the data of two servers. Breaks: the requests sent
/// with no look at the lock, one word for both.
#[test]
fn a_server_of_another_state_root_is_asked_nothing() {
    let answers = with_report(200, REPORT);
    let me = rustix::process::geteuid().as_raw();
    for (holder, uid, why) in [
        (Some(Some(1)), me, "other_server"),
        (Some(None), me, "other_server"),
        (None, me + 1, "other_server"),
        (None, me, "unproven"),
    ] {
        PEER_UID.with(|peer| peer.set(Some(uid)));
        let (live, asked) = live_with(answers, holder, false);
        PEER_UID.with(|peer| peer.set(None));
        assert_eq!(live.server, "unknown", "{holder:?}");
        assert_eq!(asked, [""; 0], "{holder:?}");
        let (files, missing) = shown(live);
        assert!(files.is_empty(), "{files:?}");
        assert_eq!(missing, all(&parts(), why), "{holder:?}");
    }
}

/// This process with the lock of the state root `root`, as a server has it.
#[cfg(target_os = "linux")]
fn locked(root: &Path) -> std::fs::File {
    let lock = std::fs::File::create(root.join(state::owner::FILE)).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    lock
}

/// The server is one of the directory that the configuration came from: not of the config root where
/// there is no state root, not of a directory that took the path later, and not of the directory that
/// left the path before the read. The lock is a real one. Breaks: the lock of the config root taken, the
/// path opened again for the proof, the path not compared.
#[test]
#[cfg(target_os = "linux")]
fn the_server_is_of_the_directory_that_was_read() {
    let answers = with_report(200, REPORT);
    let [first, second] = [(); 2].map(|()| tempfile::tempdir().unwrap());
    std::fs::write(first.path().join(state::owner::FILE), "").unwrap();
    let lock = locked(second.path());
    let of = |root: &tempfile::TempDir| state_root(root.path());

    let (live, asked) = live_on(
        second.path(),
        second.path(),
        of(&second).as_ref(),
        answers,
        None,
        false,
    );
    assert_eq!((live.server, asked.len()), ("connected", 3));
    std::fs::remove_file(second.path().join("api.sock")).unwrap();

    let absent = second.path().join("absent");
    for (state, held, why) in [
        (absent.as_path(), state_root(&absent), "unproven"),
        (second.path(), of(&first), "other_server"),
        (first.path(), of(&second), "other_server"),
        (first.path(), of(&first), "other_server"),
    ] {
        let (live, asked) = live_on(second.path(), state, held.as_ref(), answers, None, false);
        assert_eq!(live.server, "unknown", "{}", state.display());
        assert_eq!(asked, [""; 0], "{}", state.display());
        assert_eq!(shown(live).1, all(&parts(), why));
        std::fs::remove_file(second.path().join("api.sock")).unwrap();
    }
    drop(lock);
}

/// The revision that runs comes from the health, and from the one row of the changes that runs where the
/// health does not come. Break: none from the changes.
#[test]
fn the_revision_that_runs_is_known_without_the_health() {
    let rows = r#"[{"revision": 9, "running": true}, {"revision": 8, "running": false}]"#;
    let two = r#"[{"revision": 9, "running": true}, {"revision": 8, "running": true}]"#;
    for (status, health, rows, revision) in [
        (BREAKS, "", rows, Some(9)),
        (BREAKS, "", two, None),
        (200, r#"{"live": true, "revision": 7}"#, rows, Some(7)),
    ] {
        let (live, _) = live_of(said([
            ("/api/health", status, health),
            ("/api/revisions?limit=50", 200, rows),
        ]));
        assert_eq!(live.revision, revision, "{rows}");
    }
}

/// An answer that lacks what a part needs is `damaged` for that part, and the others still come.
/// Breaks: an empty file for an answer of another kind, a row of nulls, one bad part for all.
#[test]
fn an_answer_of_another_kind_is_damaged() {
    for (report, health, revisions, damaged) in [
        ("{}", "{}", "[null]", &parts()[..]),
        (
            r#"{"version": "0.1.0", "waits_for_restart": [], "counters": {"text": ""}, "log_places": [7],
                "log_places_left_out": 0}"#,
            r#"{"live": 1}"#,
            "[{}]",
            &parts()[1..],
        ),
        (
            r#"{"version": "0.1.0", "waits_for_restart": [], "counters": {"text": "", "cut": false},
                "log_places": [{}], "log_places_left_out": 0}"#,
            r#"{"live": true}"#,
            "[]",
            &LIVE[2..3],
        ),
        (
            r#"{"counters": {"text": "", "cut": false}, "log_places": [], "log_places_left_out": 0}"#,
            r#"{"live": true}"#,
            r#"[{"revision": 1}]"#,
            &parts()[..1],
        ),
    ] {
        let (live, _) = live_of(said([
            ("/api/debug-report", 200, report),
            ("/api/health", 200, health),
            ("/api/revisions?limit=50", 200, revisions),
        ]));
        let (_, missing) = shown(live);
        assert_eq!(missing, all(damaged, "damaged"), "{report}");
    }
}

/// A long list of a server is cut to its number, and one count in the manifest holds what the server
/// and the command left out. Where the server cut the counters, nobody knows a count. Breaks: no bound
/// of the settings or of the changes, the count of the server alone, a count of the command alone.
#[test]
fn a_long_list_of_the_server_is_cut_and_counted() {
    let place = r#"{"level": "warn", "target": "tadoru::zones", "file": "tadoru/src/x.rs", "line": 4,
        "count": 1, "first_at_ms": 1, "last_at_ms": 1}"#;
    let report = kept(format!(
        r#"{{"version": "0.1.0", "waits_for_restart": [{}"x"], "counters": {{"text": "", "cut": true}},
            "log_places": [{}{place}], "log_places_left_out": 5}}"#,
        r#""x","#.repeat(99_999),
        format!("{place},").repeat(1_999)
    ));
    let rows = kept(format!(
        "[{}{{\"revision\": 1}}]",
        r#"{"revision": 1},"#.repeat(59)
    ));
    let (live, _) = live_of(said([
        ("/api/debug-report", 200, report),
        ("/api/health", 200, r#"{"live": true}"#),
        ("/api/revisions?limit=50", 200, rows),
    ]));
    let version = lines(&live.version).unwrap();
    assert!(version.len() < 7 * 1024, "{}", version.len());
    let missing = live.missing.clone();
    let (files, _) = shown(live);
    let parsed = |name: &str| serde_json::from_str::<Value>(&files[name]).unwrap();
    let places = parsed("log-places.json");
    let left_out = 2_005 - places["places"].as_array().unwrap().len();
    assert!(left_out > 5, "{left_out}");
    assert_eq!(places["left_out"], json!(left_out));
    assert_eq!(
        parsed("revisions.json")["revisions"]
            .as_array()
            .unwrap()
            .len(),
        50
    );
    assert_eq!(
        missing,
        [
            cut("settings that wait for a restart", Some(99_936)),
            cut("counters", None),
            cut("log places", Some(left_out)),
            cut("revisions", Some(10)),
        ]
    );
}

/// The file of the places and the manifest give one count, at its largest too. Break: a count of its
/// own in each.
#[test]
fn the_count_of_the_places_is_one() {
    let report = kept(format!(
        r#"{{"log_places": [{{"level": "warn", "target": "tadoru", "count": 1, "first_at_ms": 1,
            "last_at_ms": 1}}], "log_places_left_out": {}}}"#,
        u64::MAX
    ));
    let (live, _) = live_of(with_report(200, report));
    let missing = live.missing.clone();
    let (files, _) = shown(live);
    let file: Value = serde_json::from_str(&files["log-places.json"]).unwrap();
    assert_eq!(file["left_out"], json!(u64::MAX));
    let count = usize::try_from(u64::MAX).unwrap_or(usize::MAX);
    assert!(
        missing.contains(&cut("log places", Some(count))),
        "{missing:?}"
    );
}

/// The text of the log goes to its own file only where the command asks for it: it then asks with the
/// parameter, and each line stays one line with no control character, no separator of Unicode and no
/// mark of the direction. Without it, the path has no parameter, and a text that a server sends all the
/// same is not copied. Breaks: the parameter always, the text copied where nobody asked, a line of the
/// log that starts a line of its own, a separator or a mark left as it is.
#[test]
fn the_text_of_the_log_comes_only_where_asked() {
    let report = r#"{"version": "0.1.0", "waits_for_restart": [], "log_places": [], "log_places_left_out": 0,
        "log_lines": ["WARN 192.0.2.7 marker", "ERROR a\nb\u001b[2J \u00e9",
        "\u2027\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u202f\u2065\u2066\u2067\u2068\u2069\u206a"],
        "log_lines_left_out": 4}"#;
    let answers = said([
        ("/api/debug-report", 200, report),
        ("/api/debug-report?log_text=true", 200, report),
        ("/api/health", 200, r#"{"live": true}"#),
        ("/api/revisions?limit=50", 200, "[]"),
    ]);
    let (live, asked) = live_of(answers);
    assert_eq!(asked[0], "/api/debug-report");
    let (files, missing) = shown(live);
    assert!(!files.contains_key("log-lines.txt"), "{files:?}");
    assert!(files.values().all(|text| !text.contains("marker")));
    assert_eq!(missing, [("counters", "not_measured")]);

    let (live, asked) = live_with_lines(answers);
    assert_eq!(asked[0], "/api/debug-report?log_text=true");
    assert_eq!(live.missing[1..], [cut(LINES, Some(4))]);
    let (mut files, _) = shown(live);
    assert_eq!(
        files.remove("log-lines.txt").as_deref(),
        Some(
            "WARN 192.0.2.7 marker\nERROR a\\nb\\u{1b}[2J \u{e9}\n\
             \u{2027}\\u{2028}\\u{2029}\\u{202a}\\u{202b}\\u{202c}\\u{202d}\\u{202e}\u{202f}\
             \u{2065}\\u{2066}\\u{2067}\\u{2068}\\u{2069}\u{206a}\n"
        )
    );
    assert!(files.values().all(|text| !text.contains("marker")));
}

/// The file of the text stays under 1 MiB with its escapes, and keeps the newest lines. A text that does
/// not come has the word of its answer. Breaks: no bound, the bound before the escapes, the oldest lines
/// kept, no word for the text.
#[test]
fn the_text_of_the_log_is_cut_or_missing_with_its_word() {
    let path = "/api/debug-report?log_text=true";
    let line = format!("{{}}{}", "\\u0001".repeat(500));
    let texts: Vec<_> = (100..600)
        .map(|number| format!("\"{}\"", line.replace("{}", &number.to_string())))
        .collect();
    let with = |lines: &str| {
        let head = r#"{"version": "0.1.0", "waits_for_restart": [], "log_places": [], "log_places_left_out": 0"#;
        kept(format!("{head}{lines}}}"))
    };
    let long = with(&format!(
        ", \"log_lines\": [{}], \"log_lines_left_out\": 2",
        texts.join(",")
    ));
    let (live, _) = live_with_lines(said([(path, 200, long)]));
    let missing = live.missing.clone();
    let (files, _) = shown(live);
    let text = &files["log-lines.txt"];
    let lines: Vec<_> = text.lines().collect();
    assert!(
        (1_000_000..=LINES_BYTES).contains(&text.len()),
        "{}",
        text.len()
    );
    assert!(lines[lines.len() - 1].starts_with("599"));
    assert!(
        missing.contains(&cut(LINES, Some(502 - lines.len()))),
        "{missing:?}"
    );

    for (status, body, why) in [
        (404, "", "refused"),
        (BREAKS, "", "broken_off"),
        (200, with(""), "damaged"),
        (
            200,
            with(", \"log_lines\": [7], \"log_lines_left_out\": 0"),
            "damaged",
        ),
    ] {
        let (live, _) = live_with_lines(said([(path, status, body)]));
        assert!(live.missing.contains(&Missing::new(LINES, why)), "{why}");
        assert!(live.files.iter().all(|(name, _)| *name != "log-lines.txt"));
    }
    let (live, _) = live_with(said([]), Some(Some(1)), true);
    assert_eq!(shown(live).1, all(&LIVE, "other_server"));
}

/// The type that `schema` names, with its name in the document where it has one. A field that can be
/// null is one of null and a type.
fn resolved(schema: &Value, schemas: &Value) -> (Option<String>, Value) {
    let any = ["oneOf", "anyOf", "allOf"]
        .iter()
        .find_map(|key| schema[*key].as_array());
    let schema = any
        .and_then(|any| any.iter().find(|one| one["type"] != "null"))
        .unwrap_or(schema);
    let Some(reference) = schema["$ref"].as_str() else {
        return (None, schema.clone());
    };
    let name = reference.rsplit('/').next().unwrap();
    (Some(name.to_owned()), schemas[name].clone())
}

fn is(schema: &Value, kind: &str) -> bool {
    let kinds = schema["type"].as_array();
    schema["type"] == kind || kinds.is_some_and(|kinds| kinds.iter().any(|one| one == kind))
}

/// Hold `rows` against the schema `of` of the document: each field has a row of its type, and no row
/// names a field that is gone.
fn hold(rows: &[Row], of: &Value, schemas: &Value, at: &str) {
    let fields = of["properties"].as_object().unwrap();
    for row in rows {
        assert!(fields.contains_key(row.key), "{at}.{} is no field", row.key);
    }
    for (key, schema) in fields {
        let at = format!("{at}.{key}");
        let row = rows.iter().find(|row| row.key == key);
        let row = row.unwrap_or_else(|| panic!("{at} has no row"));
        let (mut name, mut schema) = resolved(schema, schemas);
        let list = is(&schema, "array");
        if list {
            (name, schema) = resolved(&schema["items"], schemas);
        }
        let fits = match row.rule {
            Rule::Number => is(&schema, "integer") || is(&schema, "number"),
            Rule::Day | Rule::Named(Named::Scope) => is(&schema, "integer"),
            Rule::Set => schema["enum"].is_null(),
            Rule::Flag => is(&schema, "boolean"),
            Rule::Word(set) => {
                assert_eq!(name.as_deref(), Some(set), "{at}");
                !api::reference::words(set).is_empty()
            }
            Rule::OneOf(_) | Rule::Named(_) | Rule::WordOr(..) => {
                is(&schema, "string") && schema["enum"].is_null()
            }
            Rule::Count => list,
            Rule::Table(rows) => {
                hold(rows, &schema, schemas, &at);
                true
            }
            Rule::Out => true,
        };
        assert!(fits, "{at} is not what its row says: {schema}");
    }
}

/// Each field of the health has a decision, so a new one fails here until somebody makes it. Breaks:
/// a row removed, a text under the rule of a number.
#[test]
fn each_field_of_the_health_has_a_row() {
    let document = api::reference::document();
    let schemas = &document["components"]["schemas"];
    hold(HEALTH, &schemas["Health"], schemas, "health");
    for set in ["LogLevel", "Change", "RevisionOrigin", "RevisionState"] {
        assert!(!api::reference::words(set).is_empty(), "{set}");
    }
}

/// `text` in the form of each field of `rows`, and in a field with no row.
fn filled(rows: &[Row], text: &str) -> Value {
    let mut fields = serde_json::Map::new();
    for row in rows {
        let value = match row.rule {
            Rule::Table(rows) => json!([filled(rows, text), text]),
            Rule::Count | Rule::Named(_) => json!([text, text]),
            _ => json!(text),
        };
        fields.insert(row.key.to_owned(), value);
    }
    fields.insert(format!("{text}-key"), json!(text));
    fields.into()
}

/// An answer with a marker in each text and at each place of a text shows none, and a value of a type
/// that the row does not expect is `other`. Break: `problem` copied.
#[test]
fn no_text_of_the_health_goes_out() {
    for text in [
        "marker",
        "192.0.2.77:53@marker",
        "marker.test.",
        "a \"marker\"",
    ] {
        let answer = filled(HEALTH, text);
        let shown = health::shared(HEALTH, &answer, &mut StandIns::default()).to_string();
        assert!(!shown.contains("marker"), "{shown}");
        assert!(!shown.contains("192.0.2"), "{shown}");
        assert!(shown.contains("\"unlisted\":1"), "{shown}");
    }
}

/// A list of the health is cut at a whole entry and says how many it left out. Break: no bound.
#[test]
fn a_long_list_of_the_health_is_cut() {
    let zones: Vec<_> = (0..300)
        .map(|n| json!({"zone": format!("marker-{n}"), "state": "expired"}))
        .collect();
    let answer = json!({"zones": zones});
    let shown = health::shared(HEALTH, &answer, &mut StandIns::default());
    let shown = shown["zones"].as_array().unwrap();
    assert_eq!(shown.len(), 257);
    assert_eq!(shown[255], json!({"zone": "zone-256", "state": "expired"}));
    assert_eq!(shown[256], json!({"left_out": 44}));
}
