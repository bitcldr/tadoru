//! A signed zone on a new machine: the restore of its backup, the raise of its serial, the start, the
//! end of the hold by a person, and then the secondaries that knew the old machine.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use dns_proto::{RData, RecordType};

use crate::held::{APEX, command, refuses};
use crate::lists::{NEW, said};
use crate::resign::{put_key, signed_serial};
use crate::server::{Over, Root, Whole};

const PRIMARY: &str = "name = \"example.test\"\nkind = \"primary\"\n\n[signing]\nenabled = true\n\n\
                       [[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n";

/// The records of the zone, whose source has the serial `serial`. One record changes with it, because a
/// source with another serial alone gives no new version.
fn records(serial: u32) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
         version IN TXT {serial}\n"
    )
}

/// The roots of a server that signs or takes a signed zone, with the clock that `witness` proves.
fn root(witness: &Path, zone: &str, records: Option<&str>) -> Root {
    let mut files = vec![("zones/example-test/zone.toml", zone)];
    files.extend(records.map(|records| ("zones/example-test/records.zone", records)));
    let mut root = Root::new(&clock(witness), &files);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    root
}

fn clock(witness: &Path) -> String {
    format!("clock_synchronized_file = {witness:?}\n")
}

/// Run a command on the stopped node of `root`: what it says, or its problem.
fn try_run(root: &Root, args: &[&str]) -> Result<String, String> {
    let output = Command::new(NEW)
        .args(args)
        .arg("--data-dir")
        .arg(&root.node.dir)
        .arg("--runtime-dir")
        .arg(root.node.dir.join("run"))
        .env("TADORU_TEST_SIGNING", "1")
        .stdin(Stdio::null())
        .output()
        .expect("the command runs");
    let words = said(&output);
    match output.status.success() {
        true => Ok(words),
        false => Err(words),
    }
}

/// [`try_run`] of a command that works.
fn run(root: &Root, args: &[&str]) -> String {
    try_run(root, args).unwrap_or_else(|problem| panic!("{args:?}: {problem}"))
}

/// The signed serial of `server` once `wanted` takes it, within some seconds.
fn reaches(server: &Whole<'_>, wanted: impl Fn(u32) -> bool) -> u32 {
    let mut last = None;
    for _ in 0..100 {
        last = signed_serial(server);
        match last {
            Some(serial) if wanted(serial) => return serial,
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    panic!("the server serves {last:?}");
}

/// Start `secondary`, ask it to look at its primary as a person can, and stop it once it serves the
/// signed zone at `serial`. With a fresh copy it asks nobody by itself before its REFRESH. It gives the
/// last try, which ended before the stop.
fn follows(secondary: &Root, serial: u32) -> serde_json::Value {
    let server = secondary.start();
    let tried = (0..200).find_map(|_| {
        // The task does not follow the zone in the first moment, and then the ask is refused.
        let (status, answer) = server.request("POST", "/api/zones/example-test/refresh", "{}");
        assert!([202, 409, 503].contains(&status), "{status} {answer}");
        let row = server.api("GET", "/api/zones/example-test", "");
        let tried = row["secondary"]["last_try"].clone();
        if tried.is_null() {
            std::thread::sleep(Duration::from_millis(100));
        }
        (!tried.is_null()).then_some(tried)
    });
    let tried = tried.expect("a try of the secondary");
    reaches(&server, |served| served == serial);
    server.stop();
    tried
}

/// The data of the one DNSKEY record that `server` gives.
fn key(server: &Whole<'_>) -> RData<'static> {
    let answer = server.ask(Over::Udp, APEX, RecordType::DNSKEY);
    assert_eq!(answer.answers.len(), 1, "{answer:?}");
    answer.answers[0].rdata.clone()
}

/// A new machine takes the backup of a node that signs. The zone answers nothing before the raise, and
/// after it nothing before a person ends the hold, which is refused while the raise is missing. Then the
/// zone serves with the key of the old machine, past the raised serial. A secondary with no copy, one
/// behind the backup and one at its serial take that version. One that is ahead of it keeps its copy,
/// until a raise to its own serial.
/// Breaks: the restore writes no hold, or takes the key file for one of this node. The row of the old
/// machine comes in as one that serves. The signer counts from the source.
#[test]
fn a_signed_zone_comes_back_on_a_new_machine() {
    let witness = tempfile::NamedTempFile::new().expect("a file");
    let old = root(witness.path(), PRIMARY, Some(&records(1)));
    put_key(&old.state());
    let copy = format!(
        "name = \"example.test\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\nzonemd = \"off\"\n",
        old.node.listen
    );
    let secondary = || root(witness.path(), &copy, None);
    let (none, behind, at, ahead) = (secondary(), secondary(), secondary(), secondary());

    // Each version of the old machine, with the secondary that saw it as the last one.
    let sign = |serial: u32, seen: &Root| {
        old.node
            .write("zones/example-test/records.zone", &records(serial));
        let server = old.start();
        let served = reaches(&server, |served| served >= serial);
        follows(seen, served);
        let key = key(&server);
        server.stop();
        (served, key)
    };
    let (first, _) = sign(1, &behind);
    let (backed, old_key) = sign(100, &at);
    assert!(first < backed, "{first} {backed}");
    let keep = tempfile::tempdir().expect("a directory");
    let path = |name: &str| keep.path().join(name).to_str().expect("a path").to_owned();
    let (archive, passphrase) = (path("backup.tar.gz"), path("passphrase"));
    std::fs::write(&passphrase, "a long enough passphrase\n").expect("the passphrase");
    let bare = try_run(&old, &["backup", "--output", &archive]).expect_err("a key with no seal");
    assert!(bare.contains("passphrase"), "{bare}");
    let sealed = ["--passphrase-file", passphrase.as_str()];
    run(
        &old,
        &[&["backup", "--output", &archive], &sealed[..]].concat(),
    );
    let (far, _) = sign(50_000, &ahead);

    let new = old.on_a_new_machine();
    let words = run(
        &new,
        &[&["restore", "--yes", &archive], &sealed[..]].concat(),
    );
    let server = new.start();
    assert!(refuses(&server), "{words}");
    let said = command(&new, &["--serve", "--confirm", APEX]).expect_err("the raise is missing");
    assert!(said.contains("witness raise"), "{said}");
    assert!(refuses(&server));
    server.stop();

    let printed = words.split("witness raise example.test. ").nth(1);
    let printed = printed.and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next());
    let printed = printed.unwrap_or_else(|| panic!("no raise in: {words}"));
    let raised: u32 = printed.parse().expect("a serial");
    assert!(backed < raised && raised < far, "{backed} {raised} {far}");
    run(&new, &["zone", "witness", "raise", APEX, printed]);
    let server = new.start();
    assert!(refuses(&server), "nobody ended the hold");
    let said = command(&new, &["--serve", "--confirm", APEX]).expect("the end of the hold");
    assert!(said.contains("came from a backup"), "{said}");
    let served = signed_serial(&server).expect("a signed version");
    assert!(served > raised, "{served} {raised}");
    assert_eq!(key(&server), old_key);
    for secondary in [&none, &behind, &at] {
        follows(secondary, served);
    }
    let tried = follows(&ahead, far);
    let words = tried["detail"].as_str().expect("the words of the try");
    assert!(
        tried["outcome"] == "failed" && words.contains(&served.to_string()),
        "{tried}"
    );
    server.stop();

    run(&new, &["zone", "witness", "raise", APEX, &far.to_string()]);
    let server = new.start();
    let past = signed_serial(&server).expect("a signed version");
    assert!(past > far, "{past} {far}");
    follows(&ahead, past);
    server.stop();
}
