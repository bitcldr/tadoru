//! The change of a key of a zone through the API of the binary: the start, the choice of the key that stays, a
//! statement, each repeat, and what the audit has of them. The commands of the command line do the same with no
//! terminal.

use base64::Engine as _;
use serde_json::{Value, json};
use sha2::Digest as _;

use crate::lists;
use crate::resign::{META, RECORDS, put_key, signed_serial};
use crate::server::{Root, Whole};

const SIGNING: &str = "/api/zones/example-test/signing";
const PASSPHRASE: &str = "a long enough passphrase";

/// A caller of the API: the user of the socket, or an account with its session.
struct Caller<'s> {
    server: &'s Whole<'s>,
    root: &'s Root,
    session: Vec<(&'static str, String)>,
}

impl Caller<'_> {
    /// The status, the type of the problem and the body of a POST below the route of the start.
    fn post(&self, route: &str, key: Option<&str>, body: &Value) -> (u16, String, Value) {
        let path = format!("{SIGNING}/rollover{route}");
        let mut headers = vec![("Content-Type", "application/json")];
        headers.extend(self.session.iter().map(|(name, value)| (*name, &**value)));
        headers.extend(key.map(|key| ("Idempotency-Key", key)));
        let socket = self.root.node.socket();
        let body = body.to_string();
        let (status, _, answer) = lists::request(&socket, "POST", &path, &headers, body.as_bytes());
        let answer = lists::json(&answer);
        let kind = answer["type"].as_str().unwrap_or_default();
        (status, kind.replace("/problems/", ""), answer)
    }

    fn signing(&self) -> Value {
        self.server.api("GET", SIGNING, "")
    }

    fn keys(&self) -> usize {
        self.signing()["keys"].as_array().map_or(0, Vec::len)
    }

    fn seen(&self) -> String {
        let seen = &self.signing()["rollover"]["seen"];
        seen.as_str().expect("the mark of the step").to_owned()
    }

    /// The rows of the audit of `ledger` whose action is `action`.
    fn rows(&self, ledger: &str, action: &str) -> usize {
        self.details(ledger, action).len()
    }

    /// What each of those rows says.
    fn details(&self, ledger: &str, action: &str) -> Vec<Value> {
        let page = self.server.api("GET", "/api/audit?limit=200", "");
        let rows = page["rows"].as_array().expect("the rows").iter();
        rows.filter(|row| row["ledger"] == ledger && row["action"] == action)
            .map(|row| row["detail"].clone())
            .collect()
    }
}

/// A new operator with its session.
fn operator(root: &Root) -> Vec<(&'static str, String)> {
    let file = root.node.dir.join("passphrase");
    std::fs::write(&file, PASSPHRASE).expect("the passphrase");
    let done = std::process::Command::new(lists::NEW)
        .args([
            "accounts",
            "add",
            "olga",
            "--role",
            "operator",
            "--password-file",
        ])
        .arg(&file)
        .arg("--data-dir")
        .arg(&root.node.dir)
        .arg("--runtime-dir")
        .arg(root.node.dir.join("run"))
        .output()
        .expect("the command runs");
    assert!(done.status.success(), "{done:?}");
    let login = json!({"user": "olga", "password": PASSPHRASE}).to_string();
    let json = [("Content-Type", "application/json")];
    let socket = root.node.socket();
    let (status, headers, answer) =
        lists::request(&socket, "POST", "/api/session", &json, login.as_bytes());
    assert_eq!(status, 200, "{answer}");
    let cookie = headers
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .and_then(|(_, cookie)| cookie.split(';').next())
        .expect("a cookie");
    let csrf = lists::json(&answer)["csrf"].as_str().map(String::from);

    vec![
        ("Cookie", cookie.to_owned()),
        ("X-CSRF-Token", csrf.expect("the forgery token")),
    ]
}

/// Say in the store of the stopped server that the first DS wait of the zone is over for its key. No test can
/// wait for the days that it takes.
fn end_the_first_wait(root: &Root, dnskey: &str) {
    let mut parts = dnskey.split(' ');
    let mut number = || parts.next().and_then(|part| part.parse::<u16>().ok());
    let (flags, protocol, algorithm) = (number(), number(), number());
    let mut data = flags.expect("the flags").to_be_bytes().to_vec();
    data.extend(
        [protocol, algorithm].map(|part| u8::try_from(part.expect("a part")).expect("a u8")),
    );
    let key = dnskey.rsplit(' ').next().expect("the key");
    let key = base64::engine::general_purpose::STANDARD.decode(key);
    data.extend(key.expect("base64"));
    let digest = sha2::Sha256::digest(&data).to_vec();
    let store = rusqlite::Connection::open(root.state().join("state.sqlite")).expect("the store");
    let changed = store
        .execute(
            "UPDATE served_signed SET ds_ready = ?1, ds_ready_at = 1",
            [digest],
        )
        .expect("the row");
    assert_eq!(changed, 1);
}

/// A person changes the one key of a zone and thinks again. No request makes a second new key, no late request
/// changes a goal, and the audit has one row for each thing that was done.
/// Breaks: a repeat with no key makes a second key. An operator starts the change of a key that the parent names.
/// The mark of the step is not given to the config manager. The audit has the start as a change of records.
#[test]
fn a_person_changes_a_key_and_thinks_again() {
    let clock = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", clock.path());
    let files = [
        ("zones/example-test/zone.toml", META),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let mut root = Root::new(&line, &files);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    put_key(&root.state());
    let server = root.start();
    signed_serial(&server).expect("the first version");
    let signing = server.api("GET", SIGNING, "");
    let dnskey = signing["keys"][0]["dnskey"].as_str().expect("the key");
    let start = json!({"role": "csk", "key_file": signing["key_file"]});
    let person = Caller {
        server: &server,
        root: &root,
        session: Vec::new(),
    };
    let early = person.post("", None, &start);
    assert_eq!((early.0, &*early.1), (409, "signing-refused"), "{early:?}");
    let idle = json!({"seen": "0".repeat(32)});
    let none = person.post("/finish", None, &idle);
    assert_eq!((none.0, &*none.1), (409, "no-rollover"), "{none:?}");
    server.stop();

    end_the_first_wait(&root, dnskey);
    let server = root.start();
    let person = Caller {
        server: &server,
        root: &root,
        session: Vec::new(),
    };
    let olga = Caller {
        session: operator(&root),
        ..person
    };
    let lower = olga.post("", None, &start);
    assert_eq!((lower.0, &*lower.1), (403, "not-permitted"), "{lower:?}");
    let other = json!({"role": "csk", "key_file": "0".repeat(32)});
    let other = person.post("", None, &other);
    assert_eq!((other.0, &*other.1), (409, "signing-changed"), "{other:?}");
    assert_eq!(
        (person.keys(), person.rows("configuration", "keys")),
        (1, 0)
    );

    let started = person.post("", Some("the start"), &start);
    assert_eq!(started.0, 200, "{started:?}");
    assert_eq!(started.2["ds"]["state"], "wait", "{started:?}");
    assert_eq!(person.post("", Some("the start"), &start), started);
    let second = person.post("", None, &start);
    assert_eq!((second.0, &*second.1), (409, "rollover-runs"), "{second:?}");
    assert_eq!(
        (person.keys(), person.rows("configuration", "keys")),
        (2, 1)
    );

    let tag = started.2["tag"].as_u64().expect("the tag");
    let detail = person.details("configuration", "keys").remove(0);
    let detail = detail.as_str().expect("the words of the row");
    assert!(
        detail.ends_with(&format!("the new key has the tag {tag}")),
        "{detail}"
    );

    let first = json!({"seen": person.seen()});
    let same = person.post("/finish", None, &first);
    assert_eq!(same.0, 200, "{same:?}");
    let said = same.2["said"].as_str().expect("the sentence");
    assert!(said.contains("nothing changed"), "{said}");
    let lower = olga.post("/cancel", None, &first);
    assert_eq!((lower.0, &*lower.1), (403, "not-permitted"), "{lower:?}");
    let canceled = person.post("/cancel", Some("the cancel"), &first);
    assert_eq!(canceled.0, 200, "{canceled:?}");
    assert_eq!(person.post("/cancel", Some("the cancel"), &first), canceled);
    assert_eq!(person.signing()["rollover"]["goal"], "cancel");
    for route in ["/finish", "/cancel"] {
        let late = person.post(route, None, &first);
        assert_eq!((late.0, &*late.1), (409, "signing-changed"), "{late:?}");
    }
    assert_eq!(person.signing()["rollover"]["goal"], "cancel");
    assert_eq!(person.rows("overrides", "cancel-rollover"), 1);
    assert_eq!(person.rows("overrides", "finish"), 0);

    let now = json!({"seen": person.seen()});
    let finished = person.post("/finish", None, &now);
    assert_eq!(finished.0, 200, "{finished:?}");
    assert_eq!(person.signing()["rollover"]["goal"], "finish");
    assert_eq!(person.rows("overrides", "finish"), 1);

    // No look can have the parent in it, because nothing here reaches one.
    let parent = json!({"seen": first["seen"], "fact": "parent_names_staying_key", "names_servers": false,
        "confirm": "example.test"});
    let late = person.post("/confirm", None, &parent);
    assert_eq!((late.0, &*late.1), (409, "signing-changed"), "{late:?}");
    assert_eq!(person.rows("overrides", "state-parent"), 0);
    server.stop();
}

/// Run `tadoru zone signing` with `words`, with no terminal and an empty input. It gives the exit code and all that
/// it printed.
fn ran(root: &Root, words: &str) -> (Option<i32>, String) {
    let done = std::process::Command::new(lists::NEW)
        .args(["zone", "signing"])
        .args(words.split(' '))
        .arg("--data-dir")
        .arg(&root.node.dir)
        .arg("--runtime-dir")
        .arg(root.node.dir.join("run"))
        .env("TADORU_TEST_SIGNING", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("the command runs");
    let printed = [done.stdout, done.stderr].concat();
    (
        done.status.code(),
        String::from_utf8(printed).expect("text"),
    )
}

/// The read of the signing of the zone, once the server serves it signed.
fn signed(server: &Whole<'_>) -> Value {
    for _ in 0..200 {
        let read = server.api("GET", SIGNING, "");
        if read["state"] == "signed" {
            return read;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the zone is not signed: {}", server.api("GET", SIGNING, ""));
}

/// A script starts the change of a key of each role: with no terminal and an empty input, the command exits with 0
/// and the server has one key more. The choice of the key that stays needs no terminal either, and a statement
/// that the server does not ask for changes nothing. `show --json` has the change as the API gives it.
/// Breaks: the start asks for the name. It sends another role than the one of the command line.
#[test]
fn a_script_changes_a_key_of_each_role() {
    let clock = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", clock.path());
    for role in ["csk", "ksk", "zsk"] {
        let is_split = role != "csk";
        let meta = match is_split {
            true => format!("{META}split_keys = true\n"),
            false => META.to_owned(),
        };
        let files = [
            ("zones/example-test/zone.toml", &*meta),
            ("zones/example-test/records.zone", RECORDS),
        ];
        let mut root = Root::new(&line, &files);
        root.variable("TADORU_TEST_SIGNING", String::from("1"));
        let server = root.start();
        let (code, said) = ran(&root, "on example-test --new-key");
        assert_eq!(code, Some(0), "{role}: {said}");
        let read = signed(&server);
        let keys = read["keys"].as_array().expect("the keys");
        assert_eq!(keys.len(), 1 + usize::from(is_split), "{read}");
        let of_parent = keys.iter().find(|key| key["role"] != "zsk");
        let dnskey = of_parent.expect("a key")["dnskey"].as_str();
        let dnskey = dnskey.expect("its record").to_owned();
        let start = format!("rollover start example-test --role {role}");
        let (code, said) = ran(&root, &start);
        assert_eq!(code, Some(1), "{role}: {said}");
        assert!(said.contains("nothing was changed"), "{role}: {said}");
        server.stop();
        let (code, said) = ran(&root, &start);
        assert_eq!(code, Some(1), "{role}: {said}");
        assert!(said.contains("Start the server"), "{role}: {said}");

        end_the_first_wait(&root, &dnskey);
        let server = root.start();
        signed(&server);
        let (code, said) = ran(&root, &start);
        assert_eq!(code, Some(0), "{role}: {said}");
        assert_eq!(said.contains("IN DS"), role != "zsk", "{said}");
        let read = server.api("GET", SIGNING, "");
        assert_eq!(read["rollover"]["role"], role, "{read}");
        let now = read["keys"].as_array().map(Vec::len);
        assert_eq!(now, Some(keys.len() + 1), "{read}");

        let (code, said) = ran(&root, "rollover cancel example-test");
        assert_eq!(code, Some(0), "{role}: {said}");
        let word = "rollover confirm example-test --parent --confirm example.test";
        let (code, said) = ran(&root, word);
        assert_eq!(code, Some(1), "{role}: {said}");
        assert!(said.contains("nothing was changed"), "{role}: {said}");
        let read = server.api("GET", SIGNING, "");
        assert_eq!(read["rollover"]["goal"], "cancel", "{read}");
        let (code, shown) = ran(&root, "show example-test --json");
        // A look can end between the two reads, so only the mark of the step compares.
        let shown = &lists::json(&shown)["rollover"]["seen"];
        assert_eq!((code, shown), (Some(0), &read["rollover"]["seen"]));
        let (code, shown) = ran(&root, "show example-test");
        assert_eq!(code, Some(0), "{shown}");
        assert!(shown.contains("choice: the old key stays"), "{shown}");
        server.stop();
    }
}
