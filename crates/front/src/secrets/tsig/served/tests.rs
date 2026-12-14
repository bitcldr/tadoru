//! The keys of TSIG that the server serves: the start over a real directory, the changes of the
//! secret task, the faults of `files` for the steps that a test process cannot make fail, and the
//! replay book.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::Digest;

use super::*;
use crate::outbound_ways::tests::logged;
use crate::secrets::files::Step;
use crate::secrets::files::hooks::When;

/// A secret whose octets, in base64 and in hex, no print or line may hold.
const MARKER: &[u8] = b"MARKER-7b-secret-octets";

/// The time of creation of the keys of a test.
const NOW: u64 = 1_796_032_800;

fn tsig_dir(root: &Path) -> PathBuf {
    root.join("secrets/tsig")
}

fn key_file(root: &Path) -> PathBuf {
    tsig_dir(root).join("keys.toml")
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn on_disk(root: &Path) -> Option<Vec<u8>> {
    std::fs::read(key_file(root)).ok()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// A key file of `names`, each of `hmac-sha256` with the marker as its secret, written by the
/// writer of the file.
fn written(files: &Files, names: &[&str]) {
    let mut file = KeyFile::new();
    for text in names {
        file.add(FileKey::new(&name(text), TsigAlgorithm::HmacSha256, MARKER, NOW, false).unwrap())
            .unwrap();
    }
    assert!(matches!(
        files.tsig().write(&file),
        Outcome::Committed { synced: Ok(()), .. }
    ));
}

fn given(name_text: &str, algorithm: TsigAlgorithm, secret: &[u8]) -> NewKey {
    NewKey {
        name: name(name_text),
        algorithm,
        secret: KeySecret::Given(Zeroizing::new(secret.to_vec())),
    }
}

fn made(name_text: &str, algorithm: TsigAlgorithm) -> NewKey {
    NewKey {
        name: name(name_text),
        algorithm,
        secret: KeySecret::Make,
    }
}

/// The names that `keys` serves, in presentation form.
fn served_names(keys: &TsigKeys) -> Vec<String> {
    keys.iter().map(|key| key.name().to_string()).collect()
}

/// The names that the file holds, read again from the disk.
fn names_on_disk(files: &Files) -> Vec<String> {
    match files.tsig().read() {
        Held::Set(file) => file.iter().map(|key| key.name().to_string()).collect(),
        Held::Unset => Vec::new(),
        Held::Unreadable(fault) => panic!("the file does not read: {fault:?}"),
    }
}

fn fault_of(held: &Held) -> Option<TsigFileFault> {
    match held {
        Held::Unreadable(fault) => Some(*fault),
        Held::Unset | Held::Set(_) => None,
    }
}

/// HMAC of RFC 2104 over `message` with `key`, for a hash of `block` octets, written here from the
/// RFC and not through the HMAC of the server.
fn rfc2104<D: Digest>(block: usize, key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut padded = vec![0u8; block];
    if key.len() > block {
        let hashed = D::digest(key);
        padded[..hashed.len()].copy_from_slice(&hashed);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let inner_pad: Vec<u8> = padded.iter().map(|octet| octet ^ 0x36).collect();
    let outer_pad: Vec<u8> = padded.iter().map(|octet| octet ^ 0x5c).collect();
    let inner = D::new()
        .chain_update(&inner_pad)
        .chain_update(message)
        .finalize();
    D::new()
        .chain_update(&outer_pad)
        .chain_update(inner)
        .finalize()
        .to_vec()
}

/// The full HMAC of the hash of `algorithm`, by the formula of RFC 2104.
fn full_hmac(algorithm: TsigAlgorithm, key: &[u8], message: &[u8]) -> Vec<u8> {
    match algorithm.output_len() {
        28 => rfc2104::<sha2::Sha224>(64, key, message),
        32 => rfc2104::<sha2::Sha256>(64, key, message),
        48 => rfc2104::<sha2::Sha384>(128, key, message),
        64 => rfc2104::<sha2::Sha512>(128, key, message),
        other => panic!("no hash here of {other} octets"),
    }
}

/// The MAC of the key that `keys` serves for `name`, over `message`.
fn mac_of(keys: &TsigKeys, name_text: &str, message: &[u8]) -> tadoru_core::TsigMac {
    let key = keys.get(&name(name_text)).expect("the set serves the key");
    let mut hmac = key.hmac();
    hmac.update(message);
    hmac.finish()
}

/// Each entry of the book, one MAC for each message, with Time Signed `NOW` and Fudge 300.
///
/// The fixture of `tadoru-core` that it calls exists in a debug build alone, so this helper and
/// each test that calls it are behind `debug_assertions` too. A test build of the release profile
/// still builds the other tests.
#[cfg(debug_assertions)]
fn enter(
    served: &TsigServed,
    name_text: &str,
    message: &[u8],
) -> Result<(), tadoru_core::tsig::NotBooked> {
    let keys = served.keys().load_full();
    let key = keys.get(&name(name_text)).expect("the set serves the key");
    let mac = mac_of(&keys, name_text, message);
    served.replays().enter_for_tests(key, &mac, NOW, 300, NOW)
}

fn changes(files: &Files, served: &TsigServed) -> (TsigFile, TsigServed) {
    (files.tsig(), served.clone())
}

fn change<'a>(pair: &'a (TsigFile, TsigServed)) -> Changes<'a> {
    Changes {
        file: &pair.0,
        served: &pair.1,
    }
}

/// A start over a file that does not read serves no key, names its word in the health and in a
/// warn line, and holds no path or octet in the line. The control, a file that reads, serves its
/// keys with no fault.
/// Break: publish a part of a damaged file, leave the health `None`, or stop the start.
#[test]
fn a_start_with_a_damaged_file_serves_no_key_and_names_its_word() {
    for case in ["not_toml", "wrong_mode", "directory_wrong_mode", "control"] {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        written(&files, &["a.example", "b.example"]);
        match case {
            "not_toml" => {
                std::fs::write(key_file(dir.path()), b"version = [[ not toml").unwrap();
            }
            "wrong_mode" => set_mode(&key_file(dir.path()), 0o644),
            "directory_wrong_mode" => set_mode(&tsig_dir(dir.path()), 0o755),
            _ => {}
        }
        let mut opened = None;
        let log = logged(|| opened = Some(TsigServed::open(&files)));
        let served = opened.unwrap();
        let keys = served.keys().load_full();
        let fault = **served.health().load();
        let expected = match case {
            "not_toml" => Some(TsigFileFault::NotToml),
            "wrong_mode" => Some(TsigFileFault::WrongMode),
            "directory_wrong_mode" => Some(TsigFileFault::DirectoryWrongMode),
            _ => None,
        };
        assert_eq!(fault, expected, "{case}");
        assert_eq!(fault_of(&served.held()), expected, "{case}");
        match expected {
            Some(fault) => {
                assert!(keys.is_empty(), "{case}");
                assert!(
                    log.contains("the TSIG key file does not read"),
                    "{case}: {log}"
                );
                assert!(log.contains(fault.word()), "{case}: {log}");
            }
            None => {
                assert_eq!(served_names(&keys), ["a.example.", "b.example."], "{case}");
                assert!(!log.contains("does not read"), "{case}: {log}");
            }
        }
        assert!(!log.contains(&dir.path().display().to_string()), "{log}");
        assert!(!log.contains(&STANDARD.encode(MARKER)), "{log}");
    }
}

/// With no file, and with no directory, the server serves no key and names no fault.
/// Break: a fault for an absent file.
#[test]
fn no_file_serves_no_key_and_no_fault() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let served = TsigServed::open(&files);
    assert!(served.keys().load().is_empty());
    assert_eq!(**served.health().load(), None);
    assert!(matches!(*served.held(), Held::Unset));
    std::fs::create_dir_all(tsig_dir(dir.path())).unwrap();
    set_mode(&dir.path().join("secrets"), 0o700);
    set_mode(&tsig_dir(dir.path()), 0o700);
    let served = TsigServed::open(&files);
    assert_eq!(**served.health().load(), None);
    assert!(matches!(*served.held(), Held::Unset));
}

/// A key that the secret task adds is in the set of the next load after its answer, with the
/// octets of its request: its MAC over "Hi There" with the key of RFC 4231 test case 1 is the
/// MAC of that case, written here by hand. The file holds it. A remove takes it out of both.
/// Break: publish nothing after the write, or publish the set of before.
#[tokio::test]
async fn a_write_reaches_the_next_load_of_the_set() {
    // RFC 4231 section 4.2, HMAC-SHA-256.
    const CASE_1: [u8; 32] = [
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1,
        0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32,
        0xcf, 0xf7,
    ];
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let served = TsigServed::open(&files);
    let (secrets, stopper, _) = crate::secrets::spawn(
        &tokio::runtime::Handle::current(),
        files.clone(),
        crate::secrets::SecretBook::unset(),
        (None, None),
        served.clone(),
    );
    let keys = served.keys();
    assert!(keys.load().is_empty());

    let added = secrets
        .add_key(given("XFR.example", TsigAlgorithm::HmacSha256, &[0x0b; 20]))
        .await
        .unwrap();
    assert_eq!(
        (added.name.to_string(), added.secret_octets, added.made),
        (String::from("xfr.example."), 20, false)
    );
    assert!(added.secret.is_none());
    assert!(added.durable);
    let mac = mac_of(&keys.load(), "xfr.example", b"Hi There");
    assert!(mac.matches(&CASE_1));
    assert_eq!(names_on_disk(&files), ["xfr.example."]);
    assert!(matches!(
        &*served.held(),
        Held::Set(file) if file.get(&name("xfr.example")).is_some_and(|key| key.created_at() > NOW)
    ));

    let removed = secrets.remove_key(name("Xfr.Example")).await.unwrap();
    assert_eq!(removed, KeyRemoved { durable: true });
    assert!(keys.load().is_empty());
    assert!(names_on_disk(&files).is_empty());
    assert_eq!(
        secrets.remove_key(name("xfr.example")).await.unwrap_err(),
        KeyFailure::NotHeld
    );
    stopper.stop().await;
}

/// A remove takes the entries of its key out of the replay book and leaves those of the other
/// keys, and the key made again under the name starts with an empty share. An add takes nothing
/// out.
/// Break: drop the call of `retain` from the publish.
#[cfg(debug_assertions)]
#[test]
fn the_entries_of_a_removed_key_leave_the_book() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    written(&files, &["one.example", "two.example"]);
    let served = TsigServed::open(&files);
    let pair = changes(&files, &served);
    enter(&served, "one.example", b"first").unwrap();
    enter(&served, "one.example", b"second").unwrap();
    enter(&served, "two.example", b"third").unwrap();
    assert_eq!(served.replays().len(), 3);

    // The control: an add keeps every entry, and a copy still finds its entry.
    change(&pair)
        .add(
            given("three.example", TsigAlgorithm::HmacSha256, MARKER),
            NOW,
        )
        .unwrap();
    assert_eq!(served.replays().len(), 3);
    assert_eq!(
        enter(&served, "one.example", b"first"),
        Err(tadoru_core::tsig::NotBooked::Replayed)
    );

    change(&pair).remove(&name("ONE.example")).unwrap();
    assert_eq!(served.replays().len(), 1);
    assert_eq!(
        enter(&served, "two.example", b"third"),
        Err(tadoru_core::tsig::NotBooked::Replayed)
    );
    change(&pair)
        .add(given("one.example", TsigAlgorithm::HmacSha256, MARKER), NOW)
        .unwrap();
    assert_eq!(enter(&served, "one.example", b"first"), Ok(()));
    assert_eq!(served.replays().len(), 2);
}

/// A step before the rename that fails leaves the file, the set and the book as they were.
/// Break: publish before the commit.
#[cfg(debug_assertions)]
#[test]
fn a_failed_write_changes_neither_the_file_nor_the_set() {
    let steps = [
        (Step::OpenRoot, When::Before),
        (Step::OpenDirectory, When::Before),
        (Step::Create, When::Before),
        (Step::Write, When::Before),
        (Step::SyncFile, When::Before),
        (Step::Rename, When::Before),
    ];
    for (step, when) in steps {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        written(&files, &["one.example"]);
        let served = TsigServed::open(&files);
        enter(&served, "one.example", b"first").unwrap();
        let before = on_disk(dir.path());
        let pair = changes(&files, &served);
        files.faults.fail(step, when);
        let added = change(&pair).add(given("two.example", TsigAlgorithm::HmacSha256, MARKER), NOW);
        assert!(
            matches!(added, Err(KeyFailure::Unwritten(failed)) if failed.step == step),
            "{step:?}: {added:?}"
        );
        let removed = change(&pair).remove(&name("one.example"));
        assert!(matches!(removed, Err(KeyFailure::Unwritten(_))), "{step:?}");
        assert_eq!(on_disk(dir.path()), before, "{step:?}");
        assert_eq!(
            served_names(&served.keys().load()),
            ["one.example."],
            "{step:?}"
        );
        assert_eq!(served.replays().len(), 1, "{step:?}");
        assert_eq!(**served.health().load(), None, "{step:?}");
        files.faults.clear();
    }
}

/// A write that ends where nothing knows what the disk holds serves no key, names `unsettled`, and
/// keeps the book. The next change reads the disk again: it serves the keys there, whose entries
/// still stand, and adds its own. Both cases: the rename did not take, and the rename took and
/// the look after it failed, so the disk holds the key of the write that answered `Unknown`.
/// Break: keep the set of before after `Unknown`, retain the book with the empty set, or base the
/// next change on the set of before instead of the disk.
#[cfg(debug_assertions)]
#[test]
fn an_unknown_write_serves_no_key_until_the_disk_is_read_again() {
    let cases: [(When, &[&str]); 2] = [
        (When::Before, &["one.example.", "three.example."]),
        (
            When::After,
            &["one.example.", "two.example.", "three.example."],
        ),
    ];
    for (when, after) in cases {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        written(&files, &["one.example"]);
        let served = TsigServed::open(&files);
        enter(&served, "one.example", b"first").unwrap();
        let pair = changes(&files, &served);
        files.faults.fail(Step::Rename, when);
        files.faults.fail(Step::Look, When::Before);
        let added = change(&pair).add(given("two.example", TsigAlgorithm::HmacSha256, MARKER), NOW);
        assert!(
            matches!(added, Err(KeyFailure::Unknown(failed)) if failed.step == Step::Rename),
            "{when:?}: {added:?}"
        );
        assert!(served.keys().load().is_empty(), "{when:?}");
        assert_eq!(
            **served.health().load(),
            Some(TsigFileFault::Unsettled),
            "{when:?}"
        );
        assert_eq!(served.replays().len(), 1, "{when:?}");
        files.faults.clear();

        change(&pair)
            .add(
                given("three.example", TsigAlgorithm::HmacSha256, MARKER),
                NOW,
            )
            .unwrap();
        assert_eq!(served_names(&served.keys().load()), after, "{when:?}");
        assert_eq!(names_on_disk(&files), after, "{when:?}");
        assert_eq!(**served.health().load(), None, "{when:?}");
        assert_eq!(
            enter(&served, "one.example", b"first"),
            Err(tadoru_core::tsig::NotBooked::Replayed),
            "{when:?}"
        );
    }
}

/// The gauge of the keys follows each publish of the set: two keys at the start, then 0 after a
/// write whose result is not known, which calls `unsettle`, then the keys that the next change
/// reads from the disk. A start over a file that does not read shows 0, and the stand-in handle
/// of the secret task, which serves nothing, sets nothing. Break: the gauge counts `Held::Set`
/// alone, so it stays at 2 for a set that does not read. Break: every publish sets it, so the
/// stand-in hides the keys of the start.
#[cfg(debug_assertions)]
#[test]
fn the_gauge_of_the_keys_follows_each_publish() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let gauge = || {
        let page = handle.render();
        page.lines()
            .find_map(|line| line.strip_prefix("dns_tsig_keys "))
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("no gauge in {page}"))
    };
    metrics::with_local_recorder(&recorder, || {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        written(&files, &["one.example", "two.example"]);
        let served = TsigServed::open(&files);
        assert_eq!(gauge(), "2");
        let _stand_in = TsigServed::of(Held::Unset);
        assert_eq!(gauge(), "2", "the stand-in sets nothing");
        let pair = changes(&files, &served);
        files.faults.fail(Step::Rename, When::Before);
        files.faults.fail(Step::Look, When::Before);
        let added = change(&pair).add(
            given("three.example", TsigAlgorithm::HmacSha256, MARKER),
            NOW,
        );
        assert!(matches!(added, Err(KeyFailure::Unknown(_))), "{added:?}");
        assert_eq!(gauge(), "0", "a write whose result is not known");
        files.faults.clear();
        change(&pair)
            .add(
                given("four.example", TsigAlgorithm::HmacSha256, MARKER),
                NOW,
            )
            .unwrap();
        assert_eq!(gauge(), "3");
        let damaged = tempfile::tempdir().unwrap();
        let other = Files::new(damaged.path().to_owned());
        written(&other, &["one.example"]);
        set_mode(&key_file(damaged.path()), 0o644);
        let _served = TsigServed::open(&other);
        assert_eq!(gauge(), "0", "a file that does not read");
    });
}

/// A write while the file does not read is refused, and the file stays as it is. Once the mode is
/// set right by hand, the next write reads the file again and keeps its keys. The same holds for
/// a fault of the text.
/// Break: write the new set over a file that the server cannot read, or read it again only for
/// `unsettled`.
#[test]
fn a_write_over_a_file_that_does_not_read_is_refused_and_the_file_stays() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    written(&files, &["one.example"]);
    set_mode(&key_file(dir.path()), 0o644);
    let served = TsigServed::open(&files);
    let pair = changes(&files, &served);
    let before = on_disk(dir.path());
    for _ in 0..2 {
        assert_eq!(
            change(&pair)
                .add(given("two.example", TsigAlgorithm::HmacSha256, MARKER), NOW)
                .unwrap_err(),
            KeyFailure::Unreadable(TsigFileFault::WrongMode)
        );
        assert_eq!(
            change(&pair).remove(&name("one.example")).unwrap_err(),
            KeyFailure::Unreadable(TsigFileFault::WrongMode)
        );
    }
    assert_eq!(on_disk(dir.path()), before);
    assert!(served.keys().load().is_empty());

    set_mode(&key_file(dir.path()), 0o600);
    change(&pair)
        .add(given("two.example", TsigAlgorithm::HmacSha256, MARKER), NOW)
        .unwrap();
    assert_eq!(names_on_disk(&files), ["one.example.", "two.example."]);
    assert_eq!(
        served_names(&served.keys().load()),
        ["one.example.", "two.example."]
    );
    assert_eq!(**served.health().load(), None);

    // A text that is not TOML, and its fix.
    let good = on_disk(dir.path()).unwrap();
    std::fs::write(key_file(dir.path()), b"version = 2\n").unwrap();
    let served = TsigServed::open(&files);
    let pair = changes(&files, &served);
    assert_eq!(
        change(&pair).remove(&name("one.example")).unwrap_err(),
        KeyFailure::Unreadable(TsigFileFault::Version)
    );
    std::fs::write(key_file(dir.path()), &good).unwrap();
    change(&pair).remove(&name("one.example")).unwrap();
    assert_eq!(names_on_disk(&files), ["two.example."]);
}

/// Each refusal of an add leaves the file and the set as they were, beside the add that passes.
/// Break: leave one check out, or write before it.
#[test]
fn each_refusal_of_an_add_leaves_the_file_and_the_set() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    written(&files, &["one.example"]);
    let served = TsigServed::open(&files);
    let pair = changes(&files, &served);
    let before = on_disk(dir.path());
    let refused = [
        (
            given("ONE.Example", TsigAlgorithm::HmacSha512, MARKER),
            KeyFailure::Exists,
        ),
        (
            made("old.example", TsigAlgorithm::HmacSha1),
            KeyFailure::Old(TsigAlgorithm::HmacSha1),
        ),
        (
            made("old.example", TsigAlgorithm::HmacSha1Trunc96),
            KeyFailure::Old(TsigAlgorithm::HmacSha1Trunc96),
        ),
        (
            given(".", TsigAlgorithm::HmacSha256, MARKER),
            KeyFailure::Key(TsigKeyProblem::Root),
        ),
        (
            given("short.example", TsigAlgorithm::HmacSha256, &[7; 15]),
            KeyFailure::Key(TsigKeyProblem::SecretTooShort { octets: 15 }),
        ),
        (
            given("long.example", TsigAlgorithm::HmacSha256, &[7; 513]),
            KeyFailure::Key(TsigKeyProblem::SecretTooLong { octets: 513 }),
        ),
    ];
    for (new, failure) in refused {
        assert_eq!(change(&pair).add(new, NOW).unwrap_err(), failure);
        assert_eq!(on_disk(dir.path()), before, "{failure:?}");
        assert_eq!(served_names(&served.keys().load()), ["one.example."]);
    }
    // The controls: an old algorithm with the secret of its peer, and the shortest secret.
    change(&pair)
        .add(given("old.example", TsigAlgorithm::HmacSha1, &[7; 16]), NOW)
        .unwrap();
    change(&pair)
        .add(
            given("short.example", TsigAlgorithm::HmacSha256, &[7; 16]),
            NOW,
        )
        .unwrap();
    assert_eq!(served.keys().load().len(), 3);

    // The most keys that the file takes, and one more.
    for index in 3..TsigKeys::MAX {
        change(&pair)
            .add(
                given(
                    &format!("k{index}.example"),
                    TsigAlgorithm::HmacSha256,
                    MARKER,
                ),
                NOW,
            )
            .unwrap();
    }
    assert_eq!(served.keys().load().len(), TsigKeys::MAX);
    let full = on_disk(dir.path());
    assert_eq!(
        change(&pair)
            .add(
                given("more.example", TsigAlgorithm::HmacSha256, MARKER),
                NOW
            )
            .unwrap_err(),
        KeyFailure::Full
    );
    assert_eq!(on_disk(dir.path()), full);
}

/// A made secret has the length of the output of its hash, is marked as made in the answer and in
/// the file, and keys the served key: its MAC is the HMAC that RFC 2104 gives from the octets of
/// the answer. Two made secrets differ.
/// Break: a fixed or a short secret, `made` false, or a served key of other octets.
#[test]
fn a_made_secret_has_the_length_of_the_hash_and_keys_the_served_key() {
    let lengths = [
        (TsigAlgorithm::HmacSha224, 28),
        (TsigAlgorithm::HmacSha256, 32),
        (TsigAlgorithm::HmacSha256Trunc128, 32),
        (TsigAlgorithm::HmacSha384, 48),
        (TsigAlgorithm::HmacSha384Trunc192, 48),
        (TsigAlgorithm::HmacSha512, 64),
        (TsigAlgorithm::HmacSha512Trunc256, 64),
    ];
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let served = TsigServed::open(&files);
    let pair = changes(&files, &served);
    let mut seen = Vec::new();
    for (index, (algorithm, length)) in lengths.into_iter().enumerate() {
        let text = format!("made{index}.example");
        let added = change(&pair).add(made(&text, algorithm), NOW).unwrap();
        assert!(added.made, "{algorithm:?}");
        assert_eq!(added.secret_octets, length, "{algorithm:?}");
        let octets = STANDARD
            .decode(added.secret.as_ref().unwrap().expose())
            .unwrap();
        assert_eq!(octets.len(), length, "{algorithm:?}");
        let expected = full_hmac(algorithm, &octets, b"a message");
        assert!(
            mac_of(&served.keys().load(), &text, b"a message").matches(&expected),
            "{algorithm:?}"
        );
        assert!(matches!(
            files.tsig().read(),
            Held::Set(file) if file.get(&name(&text)).is_some_and(FileKey::made)
        ));
        seen.push(octets);
    }
    let second = change(&pair)
        .add(made("again.example", TsigAlgorithm::HmacSha256), NOW)
        .unwrap();
    let again = STANDARD.decode(second.secret.unwrap().expose()).unwrap();
    assert_ne!(again, seen[1]);
}

/// No print of a change holds an octet of a secret, given or made, and no line of a run does.
/// Break: derive `Debug` of `KeySecret` or `MadeSecret`, or log the secret of a change.
#[test]
fn no_octet_of_a_secret_is_in_a_print_or_a_line() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let mut prints = String::new();
    let mut made_text = String::new();
    let log = logged(|| {
        let served = TsigServed::open(&files);
        let pair = changes(&files, &served);
        let new = given("given.example", TsigAlgorithm::HmacSha256, MARKER);
        prints.push_str(&format!("{new:?}"));
        prints.push_str(&format!("{:?}", change(&pair).add(new, NOW)));
        let added = change(&pair)
            .add(made("made.example", TsigAlgorithm::HmacSha256), NOW)
            .unwrap();
        made_text = added.secret.as_ref().unwrap().expose().to_owned();
        prints.push_str(&format!("{added:?}"));
        // A sync that fails after the rename, which logs a line.
        files.faults.fail(Step::SyncTsig, When::Before);
        let uncertain = change(&pair)
            .add(
                given("late.example", TsigAlgorithm::HmacSha256, MARKER),
                NOW,
            )
            .unwrap();
        assert!(!uncertain.durable);
        prints.push_str(&format!("{uncertain:?}{:?}", served.held()));
    });
    assert!(log.contains("the sync after it failed"), "{log}");
    assert!(prints.contains("<redacted>"), "{prints}");
    let made_octets = STANDARD.decode(&made_text).unwrap();
    for text in [&prints, &log] {
        for secret in [MARKER, &made_octets[..]] {
            assert!(!text.contains(&STANDARD.encode(secret)), "{text}");
            let hex: String = secret.iter().map(|octet| format!("{octet:02x}")).collect();
            assert!(!text.contains(&hex), "{text}");
        }
        assert!(!text.contains("MARKER"), "{text}");
    }
}

/// A change of the keys waits for a change of a secret of the node that the task runs, so the two
/// never write `secrets/` at once. While the write of the node is held at its rename, the add is in
/// the queue of the task, and it has not answered, reached a step of a file, or written the key
/// file. It answers once the write of the node goes on.
/// Break: run a change of the keys outside the one task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_changes_of_the_keys_and_of_the_node_share_one_writer() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let served = TsigServed::open(&files);
    let (secrets, stopper, _) = crate::secrets::spawn(
        &tokio::runtime::Handle::current(),
        files.clone(),
        crate::secrets::SecretBook::unset(),
        (None, None),
        served.clone(),
    );
    let (reached, release) = files.faults.hold(Step::Rename);
    let writer = secrets.clone();
    let node = tokio::spawn(async move {
        writer
            .write(
                tadoru_core::NodeSecret::OutboundProxyPassword,
                tadoru_core::Secret::new("a password"),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), reached)
        .await
        .expect("the write of the node reached its hold")
        .unwrap();
    let adder = secrets.clone();
    let add = tokio::spawn(async move {
        adder
            .add_key(given("one.example", TsigAlgorithm::HmacSha256, MARKER))
            .await
    });
    // The add is in the queue of the task once it took a place of the channel. The deadline only
    // bounds the wait.
    let queued = tokio::time::Instant::now();
    while secrets.asks.capacity() == secrets.asks.max_capacity() {
        assert!(
            queued.elapsed() < Duration::from_secs(10),
            "the add reached the queue of the task"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The overlap: the node write is still held, and the add waits behind it.
    assert!(!add.is_finished());
    assert_eq!(files.faults.seen().last(), Some(&Step::Rename));
    assert!(served.keys().load().is_empty());
    assert!(on_disk(dir.path()).is_none());
    release.send(()).unwrap();
    assert!(matches!(
        node.await.unwrap(),
        Ok(crate::secrets::Done::Committed { .. })
    ));
    let added = tokio::time::timeout(Duration::from_secs(10), add)
        .await
        .expect("the add answers once the node write ended")
        .unwrap()
        .unwrap();
    assert_eq!(added.name.to_string(), "one.example.");
    stopper.stop().await;
}

/// A change of the keys that waits at the stop, or comes after it, is answered `Stopping`.
/// Break: leave a change of the keys unanswered at the stop.
#[tokio::test]
async fn a_change_of_the_keys_after_the_stop_is_stopping() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let served = TsigServed::open(&files);
    let (secrets, stopper, _) = crate::secrets::spawn(
        &tokio::runtime::Handle::current(),
        files.clone(),
        crate::secrets::SecretBook::unset(),
        (None, None),
        served.clone(),
    );
    stopper.stop().await;
    assert_eq!(
        secrets
            .add_key(given("one.example", TsigAlgorithm::HmacSha256, MARKER))
            .await
            .unwrap_err(),
        KeyFailure::Stopping
    );
    assert_eq!(
        secrets.remove_key(name("one.example")).await.unwrap_err(),
        KeyFailure::Stopping
    );
    assert!(on_disk(dir.path()).is_none());
}

/// A small generator with a seed, so each run tries the same changes.
struct Seeded(u64);

impl Seeded {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % bound
    }
}

/// Generated runs of adds and removes, with names in mixed case, against a map: after each
/// change, the answer is the one of the map, and the set served and the file read again hold the
/// names and the algorithms of the map.
/// Break: a lost publish, a base of the file of before, or a compare of names with their case.
#[test]
fn generated_changes_keep_the_set_the_file_and_a_model_together() {
    const NAMES: [&str; 5] = [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "e.example",
    ];
    let mut seeded = Seeded(0x7b7b_0001);
    for _ in 0..64 {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        let served = TsigServed::open(&files);
        let pair = changes(&files, &served);
        let mut model: BTreeMap<String, TsigAlgorithm> = BTreeMap::new();
        for _ in 0..12 {
            let lower = NAMES[seeded.below(NAMES.len())];
            let text: String = lower
                .chars()
                .map(|letter| match seeded.below(2) {
                    0 => letter.to_ascii_uppercase(),
                    _ => letter,
                })
                .collect();
            if seeded.below(3) == 0 {
                let answer = change(&pair).remove(&name(&text));
                match model.remove(lower) {
                    Some(_) => assert_eq!(answer, Ok(KeyRemoved { durable: true }), "{text}"),
                    None => assert_eq!(answer, Err(KeyFailure::NotHeld), "{text}"),
                }
            } else {
                let algorithm = TsigAlgorithm::ALL[seeded.below(TsigAlgorithm::ALL.len())];
                let secret = vec![u8::try_from(seeded.below(256)).unwrap(); 16 + seeded.below(48)];
                let answer = change(&pair).add(given(&text, algorithm, &secret), NOW);
                match model.contains_key(lower) {
                    true => assert_eq!(answer.unwrap_err(), KeyFailure::Exists, "{text}"),
                    false => {
                        assert_eq!(answer.unwrap().name.to_string(), format!("{lower}."));
                        model.insert(lower.to_owned(), algorithm);
                    }
                }
            }
            let expected: Vec<(String, TsigAlgorithm)> = model
                .iter()
                .map(|(text, algorithm)| (format!("{text}."), *algorithm))
                .collect();
            let keys = served.keys().load_full();
            let served_pairs: Vec<(String, TsigAlgorithm)> = keys
                .iter()
                .map(|key| (key.name().to_string(), key.algorithm()))
                .collect();
            assert_eq!(served_pairs, expected);
            let on_disk: Vec<(String, TsigAlgorithm)> = match files.tsig().read() {
                Held::Set(file) => file
                    .iter()
                    .map(|key| (key.name().to_string(), key.algorithm()))
                    .collect(),
                Held::Unset => Vec::new(),
                Held::Unreadable(fault) => panic!("{fault:?}"),
            };
            assert_eq!(on_disk, expected);
        }
    }
}

/// A change of the keys whose work panics after the rename took answers `Unknown` at
/// `Step::Ended`, serves no key, names `unsettled`, and keeps the book. The task takes the next
/// change, which reads the disk again: it serves the key of the change that panicked, whose file
/// is on the disk, and the entry of before still stands.
/// Break: leave out the call of `ended` where the work of a change of the keys panicked.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_change_that_panicked_serves_no_key_until_the_disk_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    written(&files, &["one.example"]);
    let served = TsigServed::open(&files);
    enter(&served, "one.example", b"first").unwrap();
    let (secrets, stopper, _) = crate::secrets::spawn(
        &tokio::runtime::Handle::current(),
        files.clone(),
        crate::secrets::SecretBook::unset(),
        (None, None),
        served.clone(),
    );
    files.faults.after_step(Step::Rename, || {
        panic!("a test asked the change of the keys to panic after its rename")
    });
    let panicked = secrets
        .add_key(given("two.example", TsigAlgorithm::HmacSha256, MARKER))
        .await;
    assert_eq!(
        panicked.unwrap_err(),
        KeyFailure::Unknown(Failed {
            step: Step::Ended,
            cause: crate::secrets::Cause::System(None),
        })
    );
    assert!(served.keys().load().is_empty());
    assert_eq!(**served.health().load(), Some(TsigFileFault::Unsettled));
    assert_eq!(served.replays().len(), 1);
    assert_eq!(names_on_disk(&files), ["one.example.", "two.example."]);

    secrets
        .add_key(given("three.example", TsigAlgorithm::HmacSha256, MARKER))
        .await
        .unwrap();
    // The order of the set and of the file: by the length of a label first, as on the wire.
    let all = ["one.example.", "two.example.", "three.example."];
    assert_eq!(served_names(&served.keys().load()), all);
    assert_eq!(names_on_disk(&files), all);
    assert_eq!(**served.health().load(), None);
    assert_eq!(
        enter(&served, "one.example", b"first"),
        Err(tadoru_core::tsig::NotBooked::Replayed)
    );
    stopper.stop().await;
}
