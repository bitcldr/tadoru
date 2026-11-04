//! An RFC 2136 update through the built binary: it is answered over TCP, the query path serves it
//! at once, and the next start serves it again from the journal
//! (`09-authoritative-zones/05-dynamic-updates.md`). A frozen zone refuses one
//! (`09-authoritative-zones/06-freeze-thaw.md`).

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The apex of the zone of this test, as it goes on the wire.
const APEX: &[u8] = b"\x03lab\x04test\x00";

/// A server this test started, killed when the test ends if it still runs.
struct Server {
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Start the server on these roots, and wait for its socket to answer. Gives `None` where the
/// server ended first, such as where another program took its port after `port` chose it. What it
/// wrote to stderr is in `stderr.log` in `dir`.
fn start(dir: &Path, runtime: &Path) -> Option<Server> {
    let log = std::fs::File::create(dir.join("stderr.log")).expect("the log can be made");
    let process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .expect("the server starts");
    let mut server = Server { process };
    let socket = runtime.join("api.sock");
    for _ in 0..200 {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            return Some(server);
        }
        if server.process.try_wait().expect("a status").is_some() {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let logged = std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default();
    panic!(
        "the server did not answer on {}:\n{logged}",
        socket.display()
    );
}

/// Write `node.toml` with a free port and start the server, with a fresh port where a start ended
/// because its port was taken. Gives the server and the address that it listens on.
fn started(dir: &Path, runtime: &Path) -> (Server, String) {
    for _ in 0..3 {
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            dir.join("config").join("node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml can be written");
        if let Some(server) = start(dir, runtime) {
            return (server, listen);
        }
    }
    let logged = std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default();
    panic!("the server ended at each of three starts:\n{logged}");
}

/// Stop the server the way a supervisor does, and wait for it to end.
fn stop(mut server: Server) {
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(server.process.id().to_string())
        .status()
        .expect("kill runs");
    assert!(sent.success(), "SIGTERM was not sent");
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(15) {
        if server.process.try_wait().expect("a status").is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the server did not stop after SIGTERM");
}

/// Send an update that adds `a.lab.test A 192.0.2.<last>` over TCP, and give the code of the
/// answer.
fn update(listen: &str, last: u8) -> u8 {
    update_answer(listen, last, false)[3] & 0x0f
}

/// Send the update of [`update`] over TCP, with an OPT record where `edns` says so, and give the
/// answer.
fn update_answer(listen: &str, last: u8, edns: bool) -> Vec<u8> {
    let mut message = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, u8::from(edns)];
    message.extend_from_slice(APEX);
    message.extend_from_slice(&[0, 6, 0, 1]);
    message.extend_from_slice(b"\x01a");
    message.extend_from_slice(APEX);
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
    if edns {
        // The root, type OPT, a payload of 1232 bytes, and no option.
        message.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    let mut stream = TcpStream::connect(listen).expect("the server takes a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let length = u16::try_from(message.len()).expect("a short message");
    stream
        .write_all(&length.to_be_bytes())
        .expect("the length goes out");
    stream.write_all(&message).expect("the update goes out");
    let mut prefix = [0u8; 2];
    stream
        .read_exact(&mut prefix)
        .expect("an answer comes back");
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut answer).expect("the whole answer");
    assert_eq!(answer[..2], [0x51, 0x52], "the answer of the update");
    answer
}

/// The code and the text of each Extended DNS Error of `answer`, an answer to an update: the
/// header, the zone section where it has one, and the OPT record where it has one.
fn extended_errors(answer: &[u8]) -> Vec<(u16, String)> {
    let word = |at: usize| u16::from_be_bytes([answer[at], answer[at + 1]]);
    if word(10) == 0 {
        return Vec::new();
    }
    let mut at = 12;
    if word(4) == 1 {
        at = past_name(answer, at) + 4;
    }
    // The name of the OPT record, then its type, class and lifetime, then the length of its data.
    at = past_name(answer, at);
    assert_eq!(word(at), 41, "the additional record is the OPT record");
    let end = at + 10 + usize::from(word(at + 8));
    at += 10;
    let mut errors = Vec::new();
    while at + 4 <= end {
        let (code, length) = (word(at), usize::from(word(at + 2)));
        let data = &answer[at + 4..at + 4 + length];
        if code == 15 {
            let text = String::from_utf8(data[2..].to_vec()).expect("the text is UTF-8");
            errors.push((u16::from_be_bytes([data[0], data[1]]), text));
        }
        at += 4 + length;
    }
    errors
}

/// Whether the server answers `a.lab.test A` with 192.0.2.9.
fn serves(listen: &str, id: u16) -> bool {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("a read timeout");
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(b"\x01a");
    query.extend_from_slice(APEX);
    query.extend_from_slice(&[0, 1, 0, 1]);
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 512];
    let Ok((read, _)) = socket.recv_from(&mut reply) else {
        return false;
    };
    read >= 16
        && u16::from_be_bytes([reply[0], reply[1]]) == id
        && reply[3] & 0x0f == 0
        && u16::from_be_bytes([reply[6], reply[7]]) == 1
        && reply[read - 4..read] == [192, 0, 2, 9]
}

/// Write the zone `lab.test` at serial 1, which takes an update of an A record from 127.0.0.1,
/// under `dir`. Gives the runtime root.
fn lab_zone(dir: &Path) -> std::path::PathBuf {
    let config = dir.join("config");
    let runtime = dir.join("run");
    let zone = config.join("zones").join("lab-test");
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    std::fs::write(
        zone.join("zone.toml"),
        "name = \"lab.test\"\nkind = \"primary\"\n[[update.allow]]\nfrom = [\"127.0.0.1\"]\n\
         names = [\"*.lab.test\"]\ntypes = [\"A\"]\n",
    )
    .expect("zone.toml can be written");
    std::fs::write(
        zone.join("records.zone"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .expect("records.zone can be written");
    runtime
}

/// The offset just past the name that starts at `at` in `message`.
fn past_name(message: &[u8], mut at: usize) -> usize {
    loop {
        let length = message[at];
        if length == 0 {
            return at + 1;
        }
        if length & 0xc0 == 0xc0 {
            return at + 2;
        }
        at += 1 + usize::from(length);
    }
}

/// The serial of the SOA of `lab.test` that the server answers.
fn served_serial(listen: &str) -> u32 {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("a read timeout");
    let mut query = vec![0x53, 0x4f, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(APEX);
    query.extend_from_slice(&[0, 6, 0, 1]);
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 512];
    let (read, _) = socket.recv_from(&mut reply).expect("an answer comes back");
    let reply = &reply[..read];
    assert_eq!(reply[..2], [0x53, 0x4f], "the answer of the query");
    assert_eq!(reply[3] & 0x0f, 0, "NOERROR");
    assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1, "one answer");
    // The question, then the owner, type, class, lifetime and length of the answer.
    let rdata = past_name(reply, past_name(reply, 12) + 4) + 10;
    let serial = past_name(reply, past_name(reply, rdata));
    u32::from_be_bytes(reply[serial..serial + 4].try_into().expect("four bytes"))
}

/// The seconds since 1970, modulo 2^32, as a serial of `unixtime` reads them.
fn unix_serial() -> u32 {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    u32::try_from(seconds % (1 << 32)).expect("modulo 2^32")
}

/// Whether serial `a` is ahead of serial `b` by RFC 1982 arithmetic.
fn ahead(a: u32, b: u32) -> bool {
    let distance = a.wrapping_sub(b);
    distance != 0 && distance < 1 << 31
}

/// Whether `serial` is what `unixtime` writes after `old` at some moment from `before` to
/// `after`, a window that the clock did not move back in: the time where it is ahead of `old`, or
/// `old` plus 1 where it is not. The window is a few milliseconds, so either all of it is ahead of
/// `old` or the test does not tell which, and then both are right.
fn unixtime_gives(serial: u32, old: u32, before: u32, after: u32) -> bool {
    let in_window = serial.wrapping_sub(before) <= after.wrapping_sub(before);
    let all_ahead = ahead(before, old) && ahead(after, old);
    (in_window && ahead(serial, old)) || (!all_ahead && serial == old.wrapping_add(1))
}

/// Under `[zones] serial = "unixtime"`, an update on the wire moves the serial to the time of the
/// update (`09-authoritative-zones/08-zone-defaults.md`).
#[test]
fn an_update_moves_the_serial_by_the_scheme_of_server_toml() {
    let dir = std::env::temp_dir().join(format!("tadoru-update-scheme-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let runtime = lab_zone(&dir);
    std::fs::write(
        dir.join("config").join("server.toml"),
        "[zones]\nserial = \"unixtime\"\n",
    )
    .expect("server.toml can be written");

    let (server, listen) = started(&dir, &runtime);
    assert_eq!(served_serial(&listen), 1, "the serial of the file");
    // A wall clock that moves back during the update leaves no window to hold the serial to, so
    // that try counts for nothing and the next one adds another record. The first try starts at 1,
    // which every time is ahead of, so it must give the time and not 2.
    let mut checked = false;
    for last in [9, 10] {
        let old = served_serial(&listen);
        let before = unix_serial();
        assert_eq!(update(&listen, last), 0, "the update answers NOERROR");
        let after = unix_serial();
        let serial = served_serial(&listen);
        if !ahead(after, before) && after != before {
            continue;
        }
        assert!(
            unixtime_gives(serial, old, before, after),
            "{serial} after {old} is not what unixtime gives between {before} and {after}"
        );
        checked = true;
        break;
    }
    assert!(checked, "the clock moved back during both tries");
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An update on the wire answers NOERROR, the next query serves it, and so does the next start.
/// Before the update the name is not served.
#[test]
fn an_update_on_the_wire_is_served_and_survives_a_restart() {
    let dir = std::env::temp_dir().join(format!("tadoru-dynamic-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let runtime = lab_zone(&dir);

    let (server, listen) = started(&dir, &runtime);
    assert!(
        !serves(&listen, 1),
        "the name is not there before the update"
    );
    assert_eq!(update(&listen, 9), 0, "the update answers NOERROR");
    assert!(serves(&listen, 2), "the query path serves the update");
    stop(server);

    let server = start(&dir, &runtime).expect("the next start on the same port");
    assert!(serves(&listen, 3), "the next start serves the update");
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A frozen zone answers an update over TCP with REFUSED, Extended DNS Error 18 and the text
/// `zone frozen`, and still serves its records. The freeze is made with the server stopped, so the
/// next start publishes it to the query path.
#[test]
fn a_frozen_zone_refuses_an_update_with_code_18() {
    let dir = std::env::temp_dir().join(format!("tadoru-frozen-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let runtime = lab_zone(&dir);

    let (server, listen) = started(&dir, &runtime);
    assert_eq!(update(&listen, 9), 0, "the update answers NOERROR");
    stop(server);
    let frozen = Command::new(BINARY)
        .args(["zone", "freeze", "lab-test", "--data-dir"])
        .arg(&dir)
        .arg("--runtime-dir")
        .arg(&runtime)
        .output()
        .expect("the freeze runs");
    assert!(
        frozen.status.success(),
        "the freeze: {}",
        String::from_utf8_lossy(&frozen.stderr)
    );

    let server = start(&dir, &runtime).expect("the next start on the same port");
    let answer = update_answer(&listen, 10, true);
    assert_eq!(answer[3] & 0x0f, 5, "REFUSED");
    assert_eq!(
        extended_errors(&answer),
        [(18, String::from("zone frozen"))],
        "code 18 with its text"
    );
    assert!(serves(&listen, 4), "the frozen zone serves its records");
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run `tadoru zone <verb> lab-test` against these roots, with these flags, and give whether it
/// succeeded and what it said.
fn zone_command(dir: &Path, runtime: &Path, verb: &str, flags: &[&str]) -> (bool, String) {
    let output = Command::new(BINARY)
        .args(["zone", verb, "lab-test"])
        .args(flags)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .output()
        .expect("the command runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), said)
}

/// `tadoru zone freeze` and `tadoru zone thaw` work against the running server, over its socket:
/// the freeze refuses the next update with code 18, a second freeze is refused and says that the
/// first can have landed, a thaw of an edit at the serial of the freeze is refused and one with
/// `--serial-bump` takes it, the zone takes updates again, and a second thaw is refused the same way.
#[test]
fn a_zone_freezes_and_thaws_while_the_server_runs() {
    let dir = std::env::temp_dir().join(format!("tadoru-online-freeze-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let runtime = lab_zone(&dir);
    let (server, listen) = started(&dir, &runtime);
    assert_eq!(update(&listen, 9), 0, "the update answers NOERROR");

    let (ok, said) = zone_command(&dir, &runtime, "freeze", &[]);
    assert!(ok, "the freeze: {said}");
    assert!(said.contains("froze zone lab-test at serial"), "{said}");
    let answer = update_answer(&listen, 10, true);
    assert_eq!(answer[3] & 0x0f, 5, "REFUSED");
    assert_eq!(
        extended_errors(&answer),
        [(18, String::from("zone frozen"))],
        "code 18 with its text"
    );
    let (ok, said) = zone_command(&dir, &runtime, "freeze", &[]);
    assert!(!ok, "a second freeze: {said}");
    assert!(
        said.contains("frozen already") && said.contains("can have landed"),
        "{said}"
    );

    // An edit in the configuration root that keeps the serial: the thaw refuses it, and the thaw
    // that asks for the bump takes it.
    let records = dir.join("config/zones/lab-test/records.zone");
    let text = std::fs::read_to_string(&records).expect("records.zone reads");
    std::fs::write(&records, format!("{text}www IN A 192.0.2.80\n")).expect("the edit");
    let (ok, said) = zone_command(&dir, &runtime, "thaw", &[]);
    assert!(!ok, "a thaw at the serial of the freeze: {said}");
    let (ok, said) = zone_command(&dir, &runtime, "thaw", &["--serial-bump"]);
    assert!(ok, "the thaw: {said}");
    assert!(said.contains("thawed zone lab-test as revision"), "{said}");
    assert_eq!(update(&listen, 11), 0, "the thawed zone takes the update");
    let (ok, said) = zone_command(&dir, &runtime, "thaw", &[]);
    assert!(!ok, "a second thaw: {said}");
    assert!(
        said.contains("not frozen") && said.contains("can have landed"),
        "{said}"
    );
    stop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run `tadoru zone <args>` against these roots, and give whether it succeeded and what it said.
fn zone_cli(dir: &Path, runtime: &Path, args: &[&str]) -> (bool, String) {
    let output = Command::new(BINARY)
        .arg("zone")
        .args(args)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .output()
        .expect("the command runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), said)
}

/// The line of zone `id` in the output of `tadoru zone list`, or an empty line where it has none.
fn listed(said: &str, id: &str) -> String {
    said.lines()
        .find(|line| line.split_whitespace().next() == Some(id))
        .unwrap_or_default()
        .to_owned()
}

/// `tadoru zone list`, `create`, `delete`, `enable` and `disable` work against the running server
/// over its socket. A second create and a second delete are refused and say that the first can
/// have landed. A second disable changes nothing. A frozen zone is listed with the time of its
/// freeze, and its delete is refused. A create over the id of a stub zone is refused, and says that
/// the id can name a stub. A disable and an enable turn a stub off and on. With the server stopped,
/// each says that it needs the server.
#[test]
fn the_zone_commands_work_while_the_server_runs() {
    let dir = std::env::temp_dir().join(format!("tadoru-zone-commands-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let runtime = lab_zone(&dir);
    let stub = dir.join("config/zones/corp-stub");
    std::fs::create_dir_all(&stub).expect("the stub directory can be made");
    std::fs::write(
        stub.join("zone.toml"),
        "name = \"corp.example\"\nkind = \"stub\"\n",
    )
    .expect("zone.toml of the stub can be written");
    std::fs::write(
        stub.join("records.zone"),
        "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.53\n",
    )
    .expect("records.zone of the stub can be written");
    let (server, _listen) = started(&dir, &runtime);

    // A stub zone: the list names it with its kind where the server lists stubs, a create refuses
    // its id and says that the id can name a stub, a disable and an enable turn it off and on
    // (review A-SN-002), and a delete deletes it, as the maintainer decided on 2026-10-21.
    let (ok, said) = zone_cli(&dir, &runtime, &["list"]);
    assert!(ok, "the list: {said}");
    let corp = listed(&said, "corp-stub");
    assert!(corp.is_empty() || corp.contains(" stub "), "{said}");
    let create = [
        "create",
        "corp-stub",
        "--name",
        "corp.example",
        "--name-server",
        "ns.corp.example",
    ];
    let (ok, said) = zone_cli(&dir, &runtime, &create);
    assert!(!ok, "a create over a stub: {said}");
    assert!(said.contains("stub zone"), "{said}");
    for (args, state) in [
        (["disable", "corp-stub"], "off"),
        (["enable", "corp-stub"], "on"),
    ] {
        let (ok, said) = zone_cli(&dir, &runtime, &args);
        assert!(ok, "{args:?} of a stub: {said}");
        assert!(
            said.contains(&format!("turned zone corp-stub {state}")),
            "{args:?}: {said}"
        );
    }
    let (ok, said) = zone_cli(&dir, &runtime, &["delete", "corp-stub"]);
    assert!(ok, "a delete of a stub: {said}");
    let (ok, said) = zone_cli(&dir, &runtime, &["list"]);
    assert!(ok, "the list: {said}");
    assert!(listed(&said, "corp-stub").is_empty(), "{said}");

    let (ok, said) = zone_cli(&dir, &runtime, &["list"]);
    assert!(ok, "the list: {said}");
    let lab = listed(&said, "lab-test");
    assert!(
        lab.contains("lab.test.") && lab.contains("dynamic"),
        "{said}"
    );
    assert!(lab.contains("serial 1"), "{said}");

    let create = [
        "create",
        "new-test",
        "--name",
        "new.test",
        "--name-server",
        "ns.new.test",
        "--address",
        "192.0.2.5",
    ];
    let (ok, said) = zone_cli(&dir, &runtime, &create);
    assert!(ok, "the create: {said}");
    assert!(
        said.contains("made zone new-test for new.test as revision"),
        "{said}"
    );
    let (ok, said) = zone_cli(&dir, &runtime, &create);
    assert!(!ok, "a second create: {said}");
    assert!(
        said.contains("exists") && said.contains("can have landed"),
        "{said}"
    );
    let (ok, said) = zone_cli(&dir, &runtime, &["list", "--json"]);
    assert!(ok, "the list as JSON: {said}");
    let rows: serde_json::Value = serde_json::from_str(said.trim()).expect("the list is JSON");
    assert!(
        rows.as_array()
            .expect("a list")
            .iter()
            .any(|row| row["id"] == "new-test" && row["state"] == "static"),
        "{said}"
    );

    let (ok, said) = zone_cli(&dir, &runtime, &["disable", "new-test"]);
    assert!(ok, "the disable: {said}");
    assert!(
        said.contains("turned zone new-test off as revision"),
        "{said}"
    );
    let (ok, said) = zone_cli(&dir, &runtime, &["disable", "new-test"]);
    assert!(ok, "a second disable: {said}");
    assert!(said.contains("off already"), "{said}");
    let (_, said) = zone_cli(&dir, &runtime, &["list"]);
    assert!(listed(&said, "new-test").contains("off: "), "{said}");
    let (ok, said) = zone_cli(&dir, &runtime, &["enable", "new-test"]);
    assert!(ok, "the enable: {said}");
    assert!(
        said.contains("turned zone new-test on as revision"),
        "{said}"
    );
    let (_, said) = zone_cli(&dir, &runtime, &["list"]);
    assert!(!listed(&said, "new-test").contains("off: "), "{said}");

    let (ok, said) = zone_cli(&dir, &runtime, &["freeze", "lab-test"]);
    assert!(ok, "the freeze: {said}");
    let (_, said) = zone_cli(&dir, &runtime, &["list"]);
    let lab = listed(&said, "lab-test");
    assert!(
        lab.contains("frozen since ") && lab.contains(" UTC"),
        "{said}"
    );
    let (ok, said) = zone_cli(&dir, &runtime, &["delete", "lab-test"]);
    assert!(!ok, "a delete of a frozen zone: {said}");
    assert!(said.contains("frozen"), "{said}");

    let (ok, said) = zone_cli(&dir, &runtime, &["delete", "new-test"]);
    assert!(ok, "the delete: {said}");
    assert!(said.contains("deleted zone new-test as revision"), "{said}");
    let (ok, said) = zone_cli(&dir, &runtime, &["delete", "new-test"]);
    assert!(!ok, "a second delete: {said}");
    assert!(said.contains("can have landed"), "{said}");
    let (_, said) = zone_cli(&dir, &runtime, &["list"]);
    assert!(listed(&said, "new-test").is_empty(), "{said}");

    stop(server);
    for args in [
        &["list"][..],
        &["create", "other-test", "--name", "other.test"],
        &["delete", "lab-test"],
        &["enable", "lab-test"],
        &["disable", "lab-test"],
    ] {
        let (ok, said) = zone_cli(&dir, &runtime, args);
        assert!(!ok, "{args:?} with no server: {said}");
        assert!(said.contains("no server is answering"), "{args:?}: {said}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
