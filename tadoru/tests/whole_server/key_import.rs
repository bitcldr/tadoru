//! `tadoru zone signing import` and `on --new-key` in the binary, with the server running and stopped.

use std::io::{PipeReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine as _;
use dns_proto::Name;

use crate::held::{APEX, command as end_hold, hold, refuses};
use crate::lists::{self, NEW};
use crate::resign::{META, RECORDS, put_key, signed_serial};
use crate::server::Root;

const PLAIN: &str = "name = \"example.test\"\nkind = \"primary\"\n";

/// A private key that a person has, in a file of its own.
struct Own {
    pem: String,
    path: PathBuf,
}

impl Own {
    fn new(dir: &Path, name: &str) -> Self {
        let apex = Name::from_text(APEX).expect("a name");
        let (octets, _) = config::key_file_for_tests(&apex);
        let text = String::from_utf8(octets).expect("text");
        // The private key is the longest value of the file.
        let private = text.split('"').max_by_key(|part| part.len());
        let body = private.expect("a value");
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        let path = dir.join(name);
        std::fs::write(&path, &pem).expect("the key");
        Self { pem, path }
    }

    fn body(&self) -> &str {
        self.pem.lines().nth(1).expect("the key")
    }

    /// The private part in each form that a careless text can have.
    fn needles(&self) -> Vec<Vec<u8>> {
        let der = base64::engine::general_purpose::STANDARD.decode(self.body());
        let der = der.expect("base64");
        // The scalar of a P-256 key stands at this place of its PKCS #8 form.
        let scalar = &der[36..68];
        let hex: String = scalar.iter().map(|octet| format!("{octet:02x}")).collect();
        let list = format!("{:?}", &scalar[..8]);
        let part = &self.body()[52..84];
        vec![
            part.as_bytes().to_vec(),
            // The form that the name of a command can have.
            part.replace('+', "-").replace('/', "_").into_bytes(),
            scalar.to_vec(),
            hex.to_uppercase().into_bytes(),
            hex.into_bytes(),
            list.trim_matches(['[', ']']).as_bytes().to_vec(),
        ]
    }
}

/// What `tadoru zone signing` with `words` says on both outputs, and whether it succeeded.
pub fn signing(root: &Root, words: &[&str], input: Stdio) -> (bool, String) {
    let temporary = root.node.dir.join("temporary");
    std::fs::create_dir_all(&temporary).expect("a directory");
    let output = Command::new(NEW)
        .args(["zone", "signing"])
        .args(words)
        .arg("--data-dir")
        .arg(&root.node.dir)
        .arg("--runtime-dir")
        .arg(root.node.dir.join("run"))
        .env("TADORU_TEST_SIGNING", "1")
        .env("RUST_LOG", "trace")
        .env("TMPDIR", temporary)
        .stdin(input)
        .output()
        .expect("the command runs");
    let said = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8(said).expect("text"),
    )
}

fn import(root: &Root, file: &Path, more: &[&str]) -> (bool, String) {
    let file = file.to_str().expect("a path");
    let words = [&["import", "example-test", "--key-file", file], more].concat();
    signing(root, &words, Stdio::null())
}

/// A pipe with `text` in it and no writer, twice: for a command, and for a look at what it left.
fn piped(text: &str) -> (PipeReader, PipeReader) {
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(text.as_bytes()).expect("a write");
    (reader.try_clone().expect("a second end"), reader)
}

/// Each file below `dir`, but for the key file and the retired ones in `place`. A prepared key file is no
/// exception, because each command here ends.
fn files(dir: &Path, place: &Path, all: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).expect("a directory") {
        let entry = entry.expect("an entry");
        let (path, kind) = (entry.path(), entry.file_type().expect("a type"));
        let name = entry.file_name();
        let is_key = name.to_str().is_some_and(|name| {
            let number = name.strip_prefix("keys.retired-");
            let number = number.and_then(|rest| rest.strip_suffix(".toml"));
            name == "keys.toml"
                || number.is_some_and(|number| {
                    !number.is_empty() && number.bytes().all(|octet| octet.is_ascii_digit())
                })
        });
        let is_key = is_key && dir == place;
        if kind.is_dir() {
            files(&path, place, all);
        } else if kind.is_file() && !is_key {
            let octets = std::fs::read(&path).expect("a file");
            all.push((path, octets));
        }
    }
}

/// Nothing of `keys` is in `said` or in a file of `root` that is no key file.
fn shows_nothing(root: &Root, keys: &[&Own], said: &str, case: &str) {
    let mut all = vec![(PathBuf::from("the output"), said.as_bytes().to_vec())];
    let place = root.state().join("secrets/dnssec/example-test");
    files(&root.node.dir, &place, &mut all);
    assert!(all.len() > 5, "{case}");
    for needle in keys.iter().flat_map(|key| key.needles()) {
        for (path, octets) in &all {
            let is_in = octets.windows(needle.len()).any(|part| part == needle);
            assert!(!is_in, "{case}: a private key is in {}", path.display());
        }
    }
}

/// A key comes from a file and from standard input while no server runs. The key that is there keeps its
/// file under another name. No key is in an output, a log, the ledger or a temporary file, after a good
/// import and after each bad one.
/// Breaks: the words of a bad key have a part of it. The file of before goes.
#[test]
fn a_key_comes_with_the_server_stopped_and_shows_nowhere() {
    let own = tempfile::tempdir().expect("a directory");
    let (first, second) = (Own::new(own.path(), "a.pem"), Own::new(own.path(), "b.pem"));
    let keys = [&first, &second];
    let zone = [
        ("zones/example-test/zone.toml", PLAIN),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let root = {
        let mut root = Root::new("", &zone);
        root.variable("TADORU_TEST_SIGNING", String::from("1"));
        root
    };
    let place = root.state().join("secrets/dnssec/example-test");

    // A start makes the state root, and the stopped command needs one.
    root.start().stop();
    let words = ["import", "example-test", "--key-file", "-"];

    let body = first.body();
    let bad = [
        (
            "encrypted",
            block("ENCRYPTED PRIVATE KEY", body),
            "Take the encryption off",
        ),
        (
            "the old form",
            block("EC PRIVATE KEY", body),
            "openssl pkcs8 -topk8",
        ),
        (
            "a cut",
            block("PRIVATE KEY", &body[..100]),
            "it with --algorithm",
        ),
        (
            "no base64",
            block("PRIVATE KEY", &format!("{body}*")),
            "openssl genpkey",
        ),
        ("two keys", first.pem.repeat(2), "the private key alone"),
        ("no block", String::from(body), "openssl genpkey"),
        (
            "too long",
            format!("{}{}", first.pem, " ".repeat(9000)),
            "the private key alone",
        ),
    ];
    let file = own.path().join("bad.pem");
    for (case, text, way) in &bad {
        std::fs::write(&file, text).expect("the bad key");
        let (done, said) = import(&root, &file, &[]);
        assert!(!done && said.contains(way), "{case}: {said}");
        shows_nothing(&root, &keys, &said, case);
    }
    let (done, said) = import(&root, &first.path, &["--algorithm", "ed25519"]);
    assert!(!done && said.contains("--algorithm"), "{said}");
    shows_nothing(&root, &keys, &said, "another algorithm");
    assert!(!place.join("keys.toml").exists());

    let (input, _left) = piped(&first.pem);
    let (done, said) = signing(&root, &words, input.into());
    assert!(done && said.contains("is in its place\n"), "{said}");
    assert!(
        said.contains("IN DS") && said.contains("state wait"),
        "{said}"
    );
    shows_nothing(&root, &keys, &said, "the first key");
    let before = std::fs::read(place.join("keys.toml")).expect("the key file");

    let (done, said) = import(&root, &first.path, &[]);
    assert!(done && said.contains("in its place already"), "{said}");
    let (done, said) = import(&root, &second.path, &[]);
    assert!(done, "{said}");
    let retired = said
        .split_whitespace()
        .find(|word| word.contains("keys.retired-"));
    let retired = root
        .state()
        .join(retired.expect("the name of the old file"));
    assert!(std::fs::read(retired).expect("the old file") == before);
    shows_nothing(&root, &keys, &said, "the second key");

    let server = root.start();
    let (done, said) = signing(&root, &["show", "example-test"], Stdio::null());
    assert!(done && said.contains("its key is in its place"), "{said}");
    server.stop();
    shows_nothing(&root, &keys, &said, "a start");
}

/// One block of PEM with `body`.
fn block(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// The status and the body of `POST` of `key` on the import of the zone, on the socket.
fn post(root: &Root, headers: &[(&str, &str)], key: &[u8]) -> (u16, String) {
    let path = "/api/zones/example-test/signing/keys/import";
    let (status, _, answer) = lists::request(&root.node.socket(), "POST", path, headers, key);
    (status, answer)
}

/// While the server runs, the command sends the key to it over the socket, and so does a program of the
/// user of the server. The same key again changes nothing, and another key file under the command id of
/// the first one is refused. A signed zone takes no key. No answer of a route of the signing, no output
/// of a command, no log line of the server at its most detailed, and no file but the key files has a part
/// of a private key, or of an input that was refused.
/// Breaks: a refusal holds its input. The identity of the command holds the body, or nothing of the key.
/// The command takes the way of a stopped server first. A token on the socket imports.
#[test]
fn a_key_comes_over_the_socket_and_shows_nowhere() {
    let own = tempfile::tempdir().expect("a directory");
    let (first, second) = (Own::new(own.path(), "a.pem"), Own::new(own.path(), "b.pem"));
    let third = Own::new(own.path(), "c.pem");
    let keys = [&first, &second, &third];
    let witness = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", witness.path());
    let zone = [
        ("zones/example-test/zone.toml", PLAIN),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let mut root = Root::new(&line, &zone);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    root.variable("TADORU_LOG", String::from("trace"));
    let place = root.state().join("secrets/dnssec/example-test");
    let server = root.start();
    // Each answer and each output of the whole test, for one search at its end.
    let mut all = String::new();

    // A broken file that holds a part of a key.
    let file = own.path().join("bad.pem");
    let body = first.body();
    for (text, way) in [
        (
            block("ENCRYPTED PRIVATE KEY", body),
            "Take the encryption off",
        ),
        (block("PRIVATE KEY", &body[..100]), "it with --algorithm"),
        (first.pem.repeat(2), "the private key alone"),
        (
            format!("{}{}", first.pem, " ".repeat(9000)),
            "the private key alone",
        ),
    ] {
        std::fs::write(&file, &text).expect("the bad key");
        let (done, said) = import(&root, &file, &[]);
        assert!(!done && said.contains(way), "{said}");
        all.push_str(&said);
        let (status, answer) = post(&root, &[], text.as_bytes());
        assert!(status == 422 || status == 413, "{status} {answer}");
        all.push_str(&answer);
    }
    assert!(!place.join("keys.toml").exists());

    let words = ["import", "example-test", "--key-file", "-"];
    let (input, _left) = piped(&first.pem);
    let (done, said) = signing(&root, &words, input.into());
    assert!(done && said.contains("is in its place\n"), "{said}");
    assert!(said.contains("needs a passphrase"), "{said}");
    all.push_str(&said);
    let (done, said) = import(&root, &first.path, &[]);
    assert!(done && said.contains("in its place already"), "{said}");
    all.push_str(&said);

    let named = [("Idempotency-Key", "one")];
    let (status, made) = post(&root, &named, second.pem.as_bytes());
    assert_eq!(status, 200, "{made}");
    assert!(made.contains(r#""outcome":"made""#), "{made}");
    assert!(made.contains("backup_needs_passphrase"), "{made}");
    let before = std::fs::read(place.join("keys.toml")).expect("the key file");
    // The same key in DER is the same request.
    let der = base64::engine::general_purpose::STANDARD.decode(second.body());
    let again = post(&root, &named, &der.expect("base64"));
    assert_eq!(again, (200, made.clone()));
    let (status, other) = post(&root, &named, third.pem.as_bytes());
    assert_eq!(status, 422, "{other}");
    assert!(other.contains("names another command"), "{other}");
    // Another algorithm with the same header is the same command too.
    let random = ring::rand::SystemRandom::new();
    let edwards = ring::signature::Ed25519KeyPair::generate_pkcs8(&random).expect("a key");
    let path = "/api/zones/example-test/signing/keys/import?algorithm=ed25519";
    let socket = root.node.socket();
    let (status, _, refused) = lists::request(&socket, "POST", path, &named, edwards.as_ref());
    assert_eq!(status, 422, "{refused}");
    assert!(refused.contains("names another command"), "{refused}");
    assert!(std::fs::read(place.join("keys.toml")).expect("the key file") == before);
    all.push_str(&made);
    all.push_str(&other);

    let (done, said) = signing(&root, &["on", "example-test"], Stdio::null());
    assert!(done, "{said}");
    signed_serial(&server).expect("the signed version");
    all.push_str(&said);
    let (done, said) = import(&root, &first.path, &[]);
    assert!(!done && said.contains("is a rollover"), "{said}");
    all.push_str(&said);
    let (status, refused) = post(&root, &[], first.pem.as_bytes());
    assert_eq!(status, 409, "{refused}");
    all.push_str(&refused);

    let credential = server.administrator();
    let (status, refused) = post(
        &root,
        &[(credential.0, credential.1.as_str())],
        first.pem.as_bytes(),
    );
    assert_eq!(status, 403, "{refused}");
    all.push_str(&refused);

    for path in [
        "/api/zones/example-test/signing",
        "/api/audit",
        "/api/revisions",
        "/api/health",
        "/api/debug-report?log_text=true",
    ] {
        let (status, answer) = server.request("GET", path, "");
        assert_eq!(status, 200, "{path}: {answer}");
        all.push_str(&answer);
    }
    let (status, answer) = server.request(
        "POST",
        "/api/zone-signing/override/check",
        &format!("{{\"apex\":\"{APEX}\"}}"),
    );
    assert_eq!(status, 200, "{answer}");
    all.push_str(&answer);
    let (done, said) = signing(&root, &["show", "example-test"], Stdio::null());
    assert!(done, "{said}");
    all.push_str(&said);
    all.push_str(&server.logged());
    assert!(
        all.contains("an import of a signing key ended"),
        "the log was not read"
    );
    server.stop();
    shows_nothing(&root, &keys, &all, "over the socket");
}

/// A held name with no key file gets a new key while no server runs. The hold stays, and the zone is
/// signed with that key after a person ended the hold.
/// Breaks: the command ends the hold. It makes a key beside the one that signed the zone. It says that a
/// zone that is not held can get one.
#[test]
fn a_held_name_gets_a_new_key() {
    let witness = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", witness.path());
    let zone = [
        ("zones/example-test/zone.toml", META),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let mut root = Root::new(&line, &zone);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    put_key(&root.state());
    let on = |more: &[&str]| {
        let words = [&["on", "example-test"], more].concat();
        signing(&root, &words, Stdio::null())
    };
    let server = root.start();
    let first = signed_serial(&server).expect("the first version");
    let (done, said) = on(&["--new-key"]);
    assert!(!done && said.contains("is a rollover"), "{said}");
    server.stop();
    let (done, said) = on(&["--new-key"]);
    assert!(!done && said.contains("is not held"), "{said}");

    hold(&root);
    let (done, said) = on(&["--new-key"]);
    assert!(!done && said.contains("Serve it"), "{said}");
    let keys = root.state().join("secrets/dnssec/example-test/keys.toml");
    std::fs::remove_file(&keys).expect("the key goes");
    let (done, said) = on(&[]);
    assert!(!done && said.contains("--new-key"), "{said}");
    assert!(!keys.exists());
    let (done, said) = on(&["--new-key"]);
    assert!(done && said.contains("is still held"), "{said}");
    assert!(keys.exists());

    let server = root.start();
    assert!(refuses(&server));
    end_hold(&root, &["--serve", "--confirm", APEX]).expect("the end of the hold");
    let next = signed_serial(&server).expect("the new version");
    assert!(next > first, "{next}");
    server.stop();
}

/// While the server runs, the command turns the signing of a plain zone on over the socket. The zone is served
/// signed when the command ends. The same command again changes nothing, and a key file that is there leaves its
/// place for `--new-key`. A held name gets its key there too, and its hold stays. With no server, a name that is
/// not held is refused.
/// Breaks: the command takes the way of a stopped server first. The word of the kernel does not count as an
/// admin. The setting that was asked does not go.
#[test]
fn signing_is_turned_on_over_the_socket() {
    let witness = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", witness.path());
    let zone = [
        ("zones/example-test/zone.toml", PLAIN),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let mut root = Root::new(&line, &zone);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    let on = |more: &[&str]| {
        let words = [&["on", "example-test"], more].concat();
        signing(&root, &words, Stdio::null())
    };
    let server = root.start();
    let keys = root.state().join("secrets/dnssec/example-test");
    let (done, said) = on(&["--algorithm", "ed25519", "--signature-days", "40"]);
    assert!(done && said.contains("in force as revision"), "{said}");
    assert!(!said.contains("start the server"), "{said}");
    let first = signed_serial(&server).expect("the first version");
    let meta = root.node.config().join("zones/example-test/zone.toml");
    let meta = std::fs::read_to_string(meta).expect("the settings");
    assert!(meta.contains("ed25519") && meta.contains("40"), "{meta}");
    let (done, said) = on(&[]);
    assert!(
        done && said.contains("already, so nothing changed"),
        "{said}"
    );
    server.stop();

    hold(&root);
    let server = root.start();
    assert!(refuses(&server));
    std::fs::remove_file(keys.join("keys.toml")).expect("the key goes");
    let (done, said) = on(&["--new-key"]);
    assert!(
        done && said.contains("Then run `tadoru zone signing override"),
        "{said}"
    );
    assert!(
        keys.join("keys.toml").exists() && refuses(&server),
        "{said}"
    );
    end_hold(&root, &["--serve", "--confirm", APEX]).expect("the end of the hold");
    let next = signed_serial(&server).expect("the new version");
    assert!(next > first, "{next}");
    server.stop();
    let (done, said) = on(&["--new-key"]);
    assert!(
        !done && said.contains("Start the server, and run this again"),
        "{said}"
    );
}
