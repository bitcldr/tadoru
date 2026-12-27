//! A held zone in the binary, and the command with which a person ends the hold.

use std::os::unix::fs::MetadataExt as _;
use std::process::{Command, Stdio};

use dns_proto::{RData, Rcode, RecordType};

use crate::lists::{NEW, wire};
use crate::resign::{META, RECORDS, put_key, signed_serial};
use crate::server::{Over, Root, Whole};

pub const APEX: &str = "example.test";

/// Hold the name in the state of the stopped server of `root`, as a start does where nothing says which
/// key the parent zone names.
pub fn hold(root: &Root) {
    let state = rusqlite::Connection::open(root.state().join("state.sqlite"));
    let held = state.expect("the state file").execute(
        "INSERT INTO signing_holds (apex, name, word, restore_id, since)
         VALUES (?1, ?2, 'node', NULL, 1)",
        rusqlite::params![wire(APEX), APEX],
    );
    assert_eq!(held.expect("the hold"), 1);
}

/// What `tadoru zone signing override example.test` with `options` says, or its problem.
pub fn command(root: &Root, options: &[&str]) -> Result<String, String> {
    command_to(root, options, Stdio::piped())
}

/// [`command`], whose standard output is `out`.
fn command_to(root: &Root, options: &[&str], out: Stdio) -> Result<String, String> {
    let output = Command::new(NEW)
        .args(["zone", "signing", "override", APEX])
        .args(options)
        .arg("--data-dir")
        .arg(&root.node.dir)
        .arg("--runtime-dir")
        .arg(root.node.dir.join("run"))
        .env("TADORU_TEST_SIGNING", "1")
        .stdin(Stdio::null())
        .stdout(out)
        .output()
        .expect("the command runs");
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    match output.status.success() {
        true => Ok(said),
        false => Err(format!("{said}{}", String::from_utf8_lossy(&output.stderr))),
    }
}

/// The end of each act in the ledger, from the first to the last, and how its person came in, where the
/// row names the user of the kernel that runs this test.
fn own_acts(root: &Root) -> Vec<String> {
    let user = std::fs::metadata("/proc/self").expect("the process").uid();
    let state = rusqlite::Connection::open(root.state().join("state.sqlite")).expect("the state");
    let mut rows = state
        .prepare(
            "SELECT state || ' ' || how FROM signing_overrides
             WHERE actor = ?1 AND actor_id = ?1 ORDER BY rowid",
        )
        .expect("the rows");
    let acts = rows.query_map([format!("uid:{user}")], |row| row.get(0));
    acts.expect("the acts")
        .collect::<Result<_, _>>()
        .expect("a row")
}

pub fn refuses(server: &Whole<'_>) -> bool {
    let answer = server.ask(Over::Udp, APEX, RecordType::SOA);
    answer.rcode() == Rcode::SERVFAIL && answer.answers.is_empty()
}

/// A held zone answers nothing until a person types its name after the preview. Then it serves the
/// version of its row, or a new one where another key file stands. With the server stopped, the command
/// serves the version of the row alone, at the next start.
/// Breaks: the command asks another route, or without the `ask`. The word of the kernel does not count
/// there. The row of an act does not name the user. The stopped command makes no act, or acts where its preview did
/// not print, or its version does not serve at the start.
#[test]
fn a_person_ends_the_hold_of_a_zone() {
    let witness = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", witness.path());
    let files = [
        ("zones/example-test/zone.toml", META),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let mut root = Root::new(&line, &files);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    put_key(&root.state());
    let server = root.start();
    let first = signed_serial(&server).expect("the first version");
    server.stop();

    hold(&root);
    let server = root.start();
    assert!(refuses(&server));
    for options in [
        &["--serve"][..],
        &["--serve", "--confirm", "other.test"],
        &["--delete-zone", "--confirm", APEX],
    ] {
        let said = command(&root, options).expect_err("a refusal");
        assert!(
            said.contains("is held since") && said.contains("nothing was changed"),
            "{said}"
        );
    }
    assert!(refuses(&server));
    let said = command(&root, &["--serve", "--confirm", APEX]).expect("the end of the hold");
    assert!(said.contains(&format!("the serial {first}")), "{said}");
    assert_eq!(signed_serial(&server), Some(first));
    let again = command(&root, &["--serve", "--confirm", APEX]).expect_err("nothing is held");
    assert!(again.contains("nothing is held"), "{again}");
    server.stop();
    assert_eq!(own_acts(&root), ["applied socket"]);

    hold(&root);
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let said = command_to(&root, &["--serve", "--confirm", APEX], writer.into());
    let said = said.expect_err("a preview that nobody reads");
    assert!(said.contains("did not print"), "{said}");
    assert_eq!(own_acts(&root), ["applied socket"]);
    let said = command(&root, &["--serve", "--confirm", APEX]).expect("the stopped act");
    assert!(said.contains("Start the server"), "{said}");
    assert_eq!(own_acts(&root), ["applied socket", "applied cli"]);
    let server = root.start();
    assert_eq!(signed_serial(&server), Some(first));
    server.stop();

    hold(&root);
    put_key(&root.state());
    let said = command(&root, &["--serve", "--confirm", APEX]).expect_err("no signature is made");
    assert!(said.contains("only a running server"), "{said}");
    let server = root.start();
    assert!(refuses(&server));
    command(&root, &["--serve", "--confirm", APEX]).expect("a new version");
    let next = signed_serial(&server).expect("the new version");
    assert!(next > first, "{next}");
    server.stop();
    let server = root.start();
    assert_eq!(signed_serial(&server), Some(next));
    server.stop();
}

/// The serial of the zone, which answers with no key.
fn plain_serial(server: &Whole<'_>) -> u32 {
    let keys = server.ask(Over::Udp, APEX, RecordType::DNSKEY);
    assert!(keys.rcode() == Rcode::NOERROR && keys.answers.is_empty());
    let soa = server.ask(Over::Udp, APEX, RecordType::SOA);
    let serial = soa.answers.iter().find_map(|record| match &record.rdata {
        RData::Soa(soa) => Some(soa.serial.value()),
        _ => None,
    });
    serial.expect("the SOA record")
}

/// `--leave` ends the signing of a zone that serves, once its person typed the name. The zone then
/// answers with no signature and a later serial, also after a start, and the text of its `zone.toml`
/// stays but for the one key. With the server stopped the way is closed for such a zone. Where the zone
/// asks for no signature and its name is held, `--leave` ends the hold, also with the server stopped.
/// Breaks: the route takes the way to serve. The stopped command makes the act for a signed zone, or
/// for none.
#[test]
fn a_person_ends_the_signing_of_a_zone() {
    let witness = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", witness.path());
    let files = [
        ("zones/example-test/zone.toml", META),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let mut root = Root::new(&line, &files);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    put_key(&root.state());
    let server = root.start();
    let first = signed_serial(&server).expect("the first version");
    server.stop();

    let said = command(&root, &["--leave", "--confirm", APEX]).expect_err("a closed way");
    assert!(said.contains("Start the server first"), "{said}");
    assert!(own_acts(&root).is_empty());

    let server = root.start();
    let said = command(&root, &["--leave"]).expect_err("no name was typed");
    assert!(said.contains("nothing was changed"), "{said}");
    assert_eq!(signed_serial(&server), Some(first));
    let said = command(&root, &["--leave", "--confirm", APEX]).expect("the end of the signing");
    assert!(said.contains("the signing ended"), "{said}");
    let last = plain_serial(&server);
    assert!(last > first, "{last}");
    server.stop();
    assert_eq!(own_acts(&root), ["applied socket"]);

    // The zone asks for no signature now, and its name is held again.
    hold(&root);
    let server = root.start();
    assert!(refuses(&server));
    let said = command(&root, &["--leave", "--confirm", APEX]).expect("the end of the hold");
    assert!(said.contains("the signing ended"), "{said}");
    assert_eq!(plain_serial(&server), last);
    server.stop();
    assert_eq!(own_acts(&root), ["applied socket", "applied socket"]);

    hold(&root);
    let said = command(&root, &["--leave", "--confirm", APEX]).expect("the stopped act");
    assert!(
        said.contains("gives what stands at the name from its next start"),
        "{said}"
    );
    let acts = own_acts(&root);
    assert_eq!(acts, ["applied socket", "applied socket", "applied cli"]);
    let server = root.start();
    assert_eq!(plain_serial(&server), last);
    server.stop();
}
