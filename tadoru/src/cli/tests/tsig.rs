//! Tests of `tadoru tsig` with the server stopped: the clause of a made secret, each form of a
//! given secret, the rules of a name and of the set, the list, a file that does not read, the
//! owner rule, a held lock, each fault of a write, and no secret in any word.

use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use base64::Engine as _;
use config::{Decided, Source as RootSource};

use super::*;
use crate::cli::secret::{EUID, OWNER};
// The faults of the files of the secrets are a hook of `front`, in a build with debug assertions
// alone.
#[cfg(debug_assertions)]
use crate::{
    cli::secret::FILES_HOOK,
    secrets::{INJECTED, When},
};

/// A marker that no fixed text of the command holds.
const MARKER: &[u8] = b"MARKER-7s1g-key";

/// The roots of a test in `dir`, with a state root that a start took once.
fn stopped() -> (tempfile::TempDir, Roots) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |path: PathBuf| Decided {
        path,
        source: RootSource::Flag,
    };
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    std::fs::create_dir_all(dir.path().join("state")).unwrap();
    drop(crate::cli::tests::owned(&dir.path().join("state")));
    let roots = Roots {
        config: decided(dir.path().join("config")),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    (dir, roots)
}

fn name(text: &str) -> KeyName {
    key_name(text).unwrap()
}

fn key_file(roots: &Roots) -> PathBuf {
    roots.state.path.join("secrets/tsig/keys.toml")
}

/// The entries of the key file, as TOML.
fn entries(roots: &Roots) -> Vec<toml::Table> {
    let text = std::fs::read_to_string(key_file(roots)).unwrap();
    let table: toml::Table = toml::from_str(&text).unwrap();
    match table.get("key") {
        None => Vec::new(),
        Some(keys) => keys
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key.as_table().unwrap().clone())
            .collect(),
    }
}

/// What a command wrote to its output, and what it told.
struct Ran {
    told: Told,
    out: Vec<u8>,
}

/// Run `add` with `source`, and `input` as standard input, and read what it wrote.
fn add_with(
    roots: &Roots,
    key: &str,
    algorithm: TsigAlgorithm,
    source: Option<&Source>,
    input: Option<OwnedFd>,
) -> Ran {
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    let stdin = std::io::stdin();
    let input = input.as_ref().map_or(stdin.as_fd(), |fd| fd.as_fd());
    let told = add(roots, &name(key), algorithm, source, input, writer.as_fd());
    drop(writer);
    let mut out = Vec::new();
    std::fs::File::from(reader).read_to_end(&mut out).unwrap();
    Ran { told, out }
}

fn made(roots: &Roots, key: &str, algorithm: TsigAlgorithm) -> Ran {
    add_with(roots, key, algorithm, None, None)
}

/// A secret file of `form` in `dir` that holds `bytes`.
fn source(dir: &Path, form: Form, bytes: &[u8]) -> Source {
    let path = dir.join("given");
    std::fs::write(&path, bytes).unwrap();
    Source { path, form }
}

fn base64_of(octets: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(octets)
}

/// A secret of `length` octets that starts with the marker.
fn marked(length: usize) -> Vec<u8> {
    let mut octets = MARKER.to_vec();
    octets.resize(length, b'k');
    octets
}

fn refused(told: &Told) -> &str {
    match told {
        Err(stop) => {
            assert_eq!(stop.code, 1);
            &stop.text
        }
        Ok(said) => panic!("it went on: {said:?}"),
    }
}

/// The base64 of the clause on `out`, which must be the whole clause of `key` and `algorithm`.
fn clause_secret(out: &[u8], key: &str, algorithm: TsigAlgorithm) -> String {
    let text = std::str::from_utf8(out).unwrap();
    let head = format!(
        "key \"{key}\" {{\n    algorithm {};\n    secret \"",
        algorithm.name()
    );
    let rest = text.strip_prefix(&head).unwrap_or_else(|| panic!("{text}"));
    let secret = rest
        .strip_suffix("\";\n};\n")
        .unwrap_or_else(|| panic!("{text}"));
    secret.to_owned()
}

/// `add` with no secret prints the clause alone, and the file holds the same secret, made by the
/// server, of the length of the hash, for each algorithm that makes one. Break: a clause of
/// another secret than the file's, or `made` written false.
#[test]
fn a_made_secret_is_printed_once_as_a_key_clause_and_kept() {
    let (_dir, roots) = stopped();
    let making: Vec<TsigAlgorithm> = TsigAlgorithm::ALL
        .into_iter()
        .filter(|algorithm| {
            !matches!(
                algorithm,
                TsigAlgorithm::HmacSha1 | TsigAlgorithm::HmacSha1Trunc96
            )
        })
        .collect();
    for (index, algorithm) in making.iter().enumerate() {
        let key = format!("k{index}.example.com");
        let ran = made(&roots, &key, *algorithm);
        assert_eq!(ran.told, Ok(None));
        let secret = clause_secret(&ran.out, &key, *algorithm);
        let octets = base64::engine::general_purpose::STANDARD
            .decode(&secret)
            .unwrap();
        assert_eq!(octets.len(), algorithm.output_len(), "{algorithm:?}");
        let entry = entries(&roots)
            .into_iter()
            .find(|entry| entry["name"].as_str() == Some(&key))
            .unwrap();
        assert_eq!(entry["secret"].as_str(), Some(secret.as_str()));
        assert_eq!(entry["made"].as_bool(), Some(true));
        assert_eq!(entry["algorithm"].as_str(), Some(algorithm.name()));
    }
    // The file is of mode 0600, in directories of mode 0700.
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&key_file(&roots)), 0o600);
    assert_eq!(mode(&roots.state.path.join("secrets/tsig")), 0o700);
    assert_eq!(mode(&roots.state.path.join("secrets")), 0o700);
}

/// No secret is made for `hmac-sha1` or `hmac-sha1-96`: the refusal comes before the state root is
/// opened, so a root that is not there does not word it. With a secret, the key is added. Break:
/// a secret made for an old algorithm.
#[test]
fn no_secret_is_made_for_an_old_algorithm() {
    let (dir, roots) = stopped();
    let mut nowhere = roots.clone();
    nowhere.state.path = dir.path().join("not-there");
    for algorithm in [TsigAlgorithm::HmacSha1, TsigAlgorithm::HmacSha1Trunc96] {
        let ran = made(&nowhere, "old.example.com", algorithm);
        assert_eq!(
            refused(&ran.told),
            format!(
                "nothing changed: no secret is made for {}, which takes the secret of the old \
                 peer. Give it with --secret-file or --secret-text-file",
                algorithm.name()
            )
        );
        assert!(ran.out.is_empty());
    }
    let given = source(dir.path(), Form::Text, &marked(20));
    let ran = add_with(
        &roots,
        "old.example.com",
        TsigAlgorithm::HmacSha1,
        Some(&given),
        None,
    );
    assert_eq!(
        ran.told,
        Ok(Some(String::from(
            "the key old.example.com is added: hmac-sha1, 20 octets"
        )))
    );
}

/// A secret given in each form, with each final line break, is kept as its octets, not made, and
/// the line names no byte of it. Break: a text read as base64, or no trim of the line break.
#[test]
fn a_given_secret_is_kept_in_each_form() {
    let (dir, roots) = stopped();
    let octets = marked(24);
    let cases: [(Form, Vec<u8>); 4] = [
        (
            Form::Base64,
            format!("{}\n", base64_of(&octets)).into_bytes(),
        ),
        (
            Form::Base64,
            format!("{}\r\n", base64_of(&octets)).into_bytes(),
        ),
        (Form::Text, [&octets[..], b"\n"].concat()),
        (Form::Text, octets.clone()),
    ];
    for (index, (form, bytes)) in cases.iter().enumerate() {
        let key = format!("given{index}.example.com");
        let given = source(dir.path(), *form, bytes);
        let ran = add_with(&roots, &key, TsigAlgorithm::HmacSha256, Some(&given), None);
        assert_eq!(
            ran.told,
            Ok(Some(format!(
                "the key {key} is added: hmac-sha256, 24 octets"
            )))
        );
        assert!(ran.out.is_empty());
        let entry = entries(&roots)
            .into_iter()
            .find(|entry| entry["name"].as_str() == Some(&key))
            .unwrap();
        assert_eq!(entry["secret"].as_str(), Some(base64_of(&octets).as_str()));
        assert_eq!(entry["made"].as_bool(), Some(false));
    }
}

/// `-` reads the secret from standard input.
#[test]
fn a_secret_reads_from_standard_input() {
    let (_dir, roots) = stopped();
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    let mut writer = std::fs::File::from(writer);
    writer
        .write_all(format!("{}\n", base64_of(&marked(32))).as_bytes())
        .unwrap();
    drop(writer);
    let given = Source {
        path: PathBuf::from("-"),
        form: Form::Base64,
    };
    let ran = add_with(
        &roots,
        "piped.example.com",
        TsigAlgorithm::HmacSha256,
        Some(&given),
        Some(reader),
    );
    assert!(ran.told.is_ok(), "{:?}", ran.told);
    assert_eq!(
        entries(&roots)[0]["secret"].as_str(),
        Some(base64_of(&marked(32)).as_str())
    );
}

/// A secret file that breaks a rule stops the command before the state root is opened, and leaves
/// no key file. Break: the read after the lock, with a refusal that writes the directories.
#[test]
fn a_bad_secret_stops_before_anything_is_written() {
    let (dir, roots) = stopped();
    let given = source(dir.path(), Form::Text, &marked(8));
    let ran = add_with(
        &roots,
        "short.example.com",
        TsigAlgorithm::HmacSha256,
        Some(&given),
        None,
    );
    let text = refused(&ran.told);
    assert!(
        text.starts_with("nothing changed: a secret takes at least 16 octets"),
        "{text}"
    );
    assert!(
        !text.contains(std::str::from_utf8(MARKER).unwrap()),
        "{text}"
    );
    assert!(!roots.state.path.join("secrets").exists());
}

/// The parser: the two secret flags conflict, the algorithm reads in any case and refuses a name
/// that it does not carry, and a name follows the rules of a key. Break: `conflicts_with` left out.
#[test]
fn the_flags_and_the_name_parse_by_their_rules() {
    use clap::Parser as _;
    let parses = |words: &[&str]| {
        crate::Args::try_parse_from(std::iter::once("tadoru").chain(words.iter().copied()))
    };
    assert!(parses(&["tsig", "list"]).is_ok());
    assert!(parses(&["tsig", "remove", "xfr.example.com"]).is_ok());
    assert!(parses(&["tsig", "add", "xfr.example.com", "--secret-file", "-"]).is_ok());
    assert!(parses(&["tsig", "add", "x.example", "--secret-text-file", "a"]).is_ok());
    assert!(
        parses(&[
            "tsig",
            "add",
            "x.example",
            "--secret-file",
            "a",
            "--secret-text-file",
            "b"
        ])
        .is_err()
    );
    assert!(parses(&["tsig", "add", "x.example", "--algorithm", "HMAC-SHA512"]).is_ok());
    assert!(parses(&["tsig", "add", "x.example", "--algorithm", "hmac-md5"]).is_err());
    assert!(parses(&["tsig", "add"]).is_err());

    assert_eq!(
        algorithm("Hmac-Sha384-192"),
        Ok(TsigAlgorithm::HmacSha384Trunc192)
    );
    assert_eq!(key_name(".").unwrap_err(), "a key name cannot be the root");
    assert_eq!(
        key_name("a..b").unwrap_err(),
        "the name is not a domain name. Write it as labels joined by dots"
    );
    // 128 octets in wire format pass, and 129 do not: two labels of 63 is 2 + 126 + 1 = 129.
    let label = "a".repeat(63);
    assert_eq!(
        key_name(&format!("{label}.{}", "b".repeat(62)))
            .unwrap()
            .0
            .wire_len(),
        128
    );
    assert_eq!(
        key_name(&format!("{label}.{label}")).unwrap_err(),
        "a key name takes at most 128 octets in wire format, and this one has 129"
    );
    assert_eq!(name("XFR.Example.COM.").presented(), "xfr.example.com");
    assert_eq!(name("a\\032b.example").presented(), "a\\032b.example");
}

/// A name that the file holds in any case is `exists`, and a file of 256 keys is full. The file
/// stays as it was after each. Break: a check of the name in its case.
#[test]
fn a_name_in_place_and_a_full_file_are_refused() {
    let (dir, roots) = stopped();
    let given = source(dir.path(), Form::Text, &marked(20));
    let first = add_with(
        &roots,
        "XFR.example.com",
        TsigAlgorithm::HmacSha256,
        Some(&given),
        None,
    );
    assert_eq!(
        first.told,
        Ok(Some(String::from(
            "the key xfr.example.com is added: hmac-sha256, 20 octets"
        )))
    );
    let before = std::fs::read(key_file(&roots)).unwrap();
    let again = made(&roots, "xfr.EXAMPLE.com", TsigAlgorithm::HmacSha256);
    assert_eq!(
        refused(&again.told),
        "nothing changed: a key of the name xfr.example.com is in place, in some case. Remove it \
         first to replace it"
    );
    assert!(again.out.is_empty());
    assert_eq!(std::fs::read(key_file(&roots)).unwrap(), before);

    let mut full = KeyFile::new();
    for index in 0..tadoru_core::TsigKeys::MAX {
        let key = Name::from_text(&format!("k{index}.example")).unwrap();
        full.add(FileKey::new(&key, TsigAlgorithm::HmacSha256, &marked(16), 1, false).unwrap())
            .unwrap();
    }
    let written = Files::new(roots.state.path.clone()).tsig().write(&full);
    assert!(matches!(written, Outcome::Committed { synced: Ok(()), .. }));
    let before = std::fs::read(key_file(&roots)).unwrap();
    let past = made(&roots, "one-more.example", TsigAlgorithm::HmacSha256);
    assert_eq!(
        refused(&past.told),
        "nothing changed: the key file holds 256 keys, the most it takes. Remove one first"
    );
    assert!(past.out.is_empty());
    assert_eq!(std::fs::read(key_file(&roots)).unwrap(), before);
}

/// `remove` takes the name in any case and removes that key alone. A name that the file does not
/// hold is refused, and the last removal leaves a file with no key. Break: a removal of the wrong
/// key, or a removal of a missing key worded as done.
#[test]
fn remove_takes_the_name_in_any_case() {
    let (_dir, roots) = stopped();
    assert!(
        made(&roots, "a.example", TsigAlgorithm::HmacSha256)
            .told
            .is_ok()
    );
    assert!(
        made(&roots, "b.example", TsigAlgorithm::HmacSha256)
            .told
            .is_ok()
    );
    assert_eq!(
        remove(&roots, &name("A.EXAMPLE")),
        Ok(Some(String::from("the key a.example is removed")))
    );
    let names: Vec<String> = entries(&roots)
        .iter()
        .map(|entry| entry["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["b.example"]);
    assert_eq!(
        refused(&remove(&roots, &name("a.example"))),
        "nothing changed: no key has the name a.example, in any case. `tadoru tsig list` names \
         each key"
    );
    assert!(remove(&roots, &name("b.example")).is_ok());
    assert!(entries(&roots).is_empty());
    let text = std::fs::read_to_string(key_file(&roots)).unwrap();
    assert!(text.contains("version = 1"), "{text}");
}

/// The list with the server stopped: no file, then one line for each key in the order of the
/// names, with no secret. Break: a line that holds the secret, or the list refused while stopped.
#[test]
fn the_list_reads_the_file_with_the_server_stopped() {
    let (dir, roots) = stopped();
    assert_eq!(list(&roots), Ok(Some(String::from("no TSIG key"))));
    let given = source(dir.path(), Form::Text, &marked(20));
    assert!(
        add_with(
            &roots,
            "b.example",
            TsigAlgorithm::HmacSha1,
            Some(&given),
            None
        )
        .told
        .is_ok()
    );
    let ran = made(&roots, "a.example", TsigAlgorithm::HmacSha512);
    let secret = clause_secret(&ran.out, "a.example", TsigAlgorithm::HmacSha512);
    let shown = list(&roots).unwrap().unwrap();
    let lines: Vec<&str> = shown.lines().collect();
    assert_eq!(lines.len(), 2, "{shown}");
    assert!(
        lines[0].starts_with("a.example: hmac-sha512, 64 octets, made by the server, added 20"),
        "{shown}"
    );
    assert!(
        lines[1].starts_with("b.example: hmac-sha1, 20 octets, given, added 20"),
        "{shown}"
    );
    assert!(!shown.contains(&secret), "{shown}");
    assert!(!shown.contains(std::str::from_utf8(MARKER).unwrap()));
    // The time is the one of the file, in UTC.
    assert_eq!(
        listed(
            "a.example",
            TsigAlgorithm::HmacSha256,
            32,
            true,
            1_796_032_800
        ),
        "a.example: hmac-sha256, 32 octets, made by the server, added 2026-11-30 10:00:00 UTC"
    );
}

/// A key file that does not read: the list names its word and ends with 1, and a change is
/// refused and leaves the file byte for byte. Break: a write over a file that does not read.
#[test]
fn a_key_file_that_does_not_read_is_named_and_kept() {
    let (_dir, roots) = stopped();
    assert!(
        made(&roots, "a.example", TsigAlgorithm::HmacSha256)
            .told
            .is_ok()
    );
    let file = key_file(&roots);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = std::fs::read(&file).unwrap();
    assert_eq!(
        refused(&list(&roots)),
        "the key file does not read (wrong_mode): the mode of the key file is not 0600. Each \
         change of the keys refuses until the file reads again"
    );
    let words = "nothing changed: the key file does not read (wrong_mode): the mode of the key \
                 file is not 0600. A change would replace keys that this command cannot see. Fix \
                 the file, then run this again";
    let ran = made(&roots, "b.example", TsigAlgorithm::HmacSha256);
    assert_eq!(refused(&ran.told), words);
    assert!(ran.out.is_empty());
    assert_eq!(refused(&remove(&roots, &name("a.example"))), words);
    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

/// A directory at the key file, and `secrets/tsig` of mode 0755: the read refuses each before any
/// write, with the word of the fault, and leaves the directory as it was. Break: a write over a
/// key file that did not read as one.
#[test]
fn a_directory_in_the_way_is_refused_and_kept() {
    let (_dir, roots) = stopped();
    let tsig = roots.state.path.join("secrets/tsig");
    std::fs::create_dir_all(&tsig).unwrap();
    std::fs::set_permissions(
        roots.state.path.join("secrets"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::set_permissions(&tsig, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(key_file(&roots)).unwrap();
    std::fs::write(key_file(&roots).join("inside"), b"kept").unwrap();
    let ran = made(&roots, "a.example", TsigAlgorithm::HmacSha256);
    assert_eq!(refused(&ran.told), DIRECTORY_AT_FILE);
    assert!(ran.out.is_empty());
    assert_eq!(
        refused(&remove(&roots, &name("a.example"))),
        DIRECTORY_AT_FILE
    );
    assert_eq!(
        std::fs::read(key_file(&roots).join("inside")).unwrap(),
        b"kept"
    );
    let names: Vec<_> = std::fs::read_dir(&tsig)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from("keys.toml")]);

    std::fs::remove_dir_all(key_file(&roots)).unwrap();
    std::fs::set_permissions(&tsig, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ran = made(&roots, "a.example", TsigAlgorithm::HmacSha256);
    assert_eq!(refused(&ran.told), WRONG_MODE);
    assert!(ran.out.is_empty());
    assert_eq!(refused(&remove(&roots, &name("a.example"))), WRONG_MODE);
    assert_eq!(std::fs::read_dir(&tsig).unwrap().count(), 0);
    assert_eq!(
        std::fs::metadata(&tsig).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

/// The words of a directory at the key file.
const DIRECTORY_AT_FILE: &str = "nothing changed: the key file does not read (not_a_file): the key \
                                 file is not a regular file. A change would replace keys that \
                                 this command cannot see. Fix the file, then run this again";
/// The words of `secrets/tsig` of mode 0755.
const WRONG_MODE: &str = "nothing changed: the key file does not read (directory_wrong_mode): the \
                          mode of a directory of the key file is not 0700. A change would replace \
                          keys that this command cannot see. Fix the file, then run this again";

/// The words of a write that did not take: a directory at the key file, which a rename cannot
/// replace, names the way to move it, and a directory that a look judges names what to fix.
/// Breaks: the move advice left out; the words of a judged directory left out.
#[test]
fn a_write_that_did_not_take_has_its_words() {
    let root = Path::new("/var/lib/tadoru");
    assert_eq!(
        unchanged(
            root,
            Failed {
                step: Step::Rename,
                cause: Cause::System(Some(rustix::io::Errno::ISDIR.raw_os_error())),
            }
        ),
        "nothing changed: a directory stands at /var/lib/tadoru/secrets/tsig/keys.toml, and this \
         command does not remove a directory. With the server stopped, move it away as this \
         account, as in `mv /var/lib/tadoru/secrets/tsig/keys.toml \
         /var/lib/tadoru/keys.toml.moved`, then run this again"
    );
    assert_eq!(
        unchanged(
            root,
            Failed {
                step: Step::Create,
                cause: Cause::Judged(tadoru_core::SecretFault::DirectoryWrongMode),
            }
        ),
        "nothing changed: the temporary file could not be made: the mode of a directory of the \
         secrets is not 0700. Nothing here changes the owner or the mode of a directory of the \
         secrets: fix it as the troubleshooting page says for a secret of the node that is \
         unreadable, then run this again"
    );
    assert_eq!(
        unchanged(
            root,
            Failed {
                step: Step::Create,
                cause: Cause::System(Some(rustix::io::Errno::ISDIR.raw_os_error())),
            }
        ),
        "nothing changed: the temporary file could not be made (os error 21)"
    );
}

/// Root, or any user that is not the owner, with nobody on the socket: each command refuses with
/// the words of the owner rule, and nothing is written. Break: the owner rule left out.
#[test]
fn another_user_with_the_server_stopped_is_refused() {
    let (dir, roots) = stopped();
    let owner = rustix::process::geteuid().as_raw();
    let given = source(dir.path(), Form::Text, &marked(20));
    for euid in [0, owner + 1] {
        EUID.with(|cell| cell.set(Some(euid)));
        OWNER.with(|cell| cell.set(Some(owner)));
        let why = match euid {
            0 => {
                "a secret that root writes is a file of root, which the server of that user \
                 cannot read"
            }
            _ => "the server of that user reads only its own files",
        };
        let words = |command: &str| {
            format!(
                "{} belongs to user {owner}, and {why}. Run it as that user, with the server \
                 stopped, as in `sudo -u tadoru {command}`",
                roots.state.path.display()
            )
        };
        let ran = made(&roots, "a.example", TsigAlgorithm::HmacSha256);
        assert_eq!(refused(&ran.told), words("tadoru tsig add a.example"));
        assert!(ran.out.is_empty());
        let ran = add_with(
            &roots,
            "a.example",
            TsigAlgorithm::HmacSha256,
            Some(&given),
            None,
        );
        assert_eq!(refused(&ran.told), words("tadoru tsig add a.example"));
        assert_eq!(
            refused(&remove(&roots, &name("A.example"))),
            words("tadoru tsig remove a.example")
        );
        assert_eq!(refused(&list(&roots)), words("tadoru tsig list"));
        assert!(!roots.state.path.join("secrets").exists());
    }
    EUID.with(|cell| cell.set(None));
    OWNER.with(|cell| cell.set(None));
}

/// A state root whose lock somebody holds, with nobody on the socket, is refused, and nothing is
/// written. Break: a write without the lock.
#[test]
fn a_held_lock_with_nobody_on_the_socket_is_refused() {
    let (_dir, roots) = stopped();
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let ran = made(&roots, "a.example", TsigAlgorithm::HmacSha256);
    assert!(
        refused(&ran.told).starts_with("the state root is locked, and no server answers on "),
        "{:?}",
        ran.told
    );
    assert!(ran.out.is_empty());
    assert!(refused(&list(&roots)).starts_with("the state root is locked"));
    assert!(refused(&remove(&roots, &name("a.example"))).starts_with("the state root is locked"));
    assert!(!roots.state.path.join("secrets").exists());
}

/// A closed standard output: the key is in place, and the words say that its secret did not
/// arrive. Break: a write error ignored.
#[test]
fn a_made_secret_that_does_not_reach_its_output_says_so() {
    let (_dir, roots) = stopped();
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    drop(reader);
    let told = add(
        &roots,
        &name("lost.example"),
        TsigAlgorithm::HmacSha256,
        None,
        std::io::stdin().as_fd(),
        writer.as_fd(),
    );
    assert_eq!(
        refused(&told),
        "the key lost.example is added, and its secret did not reach standard output: Broken \
         pipe (os error 32). Remove the key and make it again"
    );
    assert_eq!(entries(&roots).len(), 1);
}

/// Set `faults` on the files of the next command.
#[cfg(debug_assertions)]
fn faulted(faults: &'static [(Step, When)]) {
    FILES_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |files: &Result<Files, Stop>| {
            for (step, when) in faults {
                files.as_ref().unwrap().faults.fail(*step, *when);
            }
        }));
    });
}

/// Each fault of a write: a rename that did not take, one that a look cannot judge (a made secret
/// is then lost), and a sync after the rename that failed, where the clause still goes out and the
/// command ends with 1. Break: the clause dropped on a failed sync, or the lost secret not said.
#[cfg(debug_assertions)]
#[test]
fn each_fault_of_a_write_has_its_words() {
    let (dir, roots) = stopped();
    faulted(&[(Step::Rename, When::Before)]);
    let ran = made(&roots, "a.example", TsigAlgorithm::HmacSha256);
    assert_eq!(
        refused(&ran.told),
        format!(
            "nothing changed: the temporary file could not be renamed over the secret (os error \
             {INJECTED})"
        )
    );
    assert!(ran.out.is_empty());

    faulted(&[(Step::Rename, When::Before), (Step::Look, When::Before)]);
    let ran = made(&roots, "a.example", TsigAlgorithm::HmacSha256);
    assert_eq!(
        refused(&ran.told),
        format!(
            "it is not known whether the key a.example was added: the temporary file could not \
             be renamed over the secret (os error {INJECTED}). `tadoru tsig list` shows whether \
             it is there. The secret that was made is lost: where the list shows the key, remove \
             it and make it again"
        )
    );
    assert!(ran.out.is_empty());

    faulted(&[(Step::Rename, When::Before), (Step::Look, When::Before)]);
    let given = source(dir.path(), Form::Text, &marked(20));
    let ran = add_with(
        &roots,
        "a.example",
        TsigAlgorithm::HmacSha256,
        Some(&given),
        None,
    );
    assert!(
        refused(&ran.told).ends_with("Where it is not there, run this again"),
        "{:?}",
        ran.told
    );

    faulted(&[(Step::SyncTsig, When::Before)]);
    let ran = made(&roots, "a.example", TsigAlgorithm::HmacSha256);
    assert_eq!(
        refused(&ran.told),
        format!(
            "the key a.example is in place, and a crash can still lose it: secrets/tsig did not \
             sync (os error {INJECTED}). After a crash, `tadoru tsig list` shows whether it is \
             there. Where it is gone, add it again"
        )
    );
    let secret = clause_secret(&ran.out, "a.example", TsigAlgorithm::HmacSha256);
    assert_eq!(entries(&roots)[0]["secret"].as_str(), Some(secret.as_str()));

    faulted(&[(Step::SyncTsig, When::Before)]);
    assert_eq!(
        refused(&remove(&roots, &name("a.example"))),
        format!(
            "the key a.example is removed, and a crash can still bring it back: secrets/tsig did \
             not sync (os error {INJECTED}). Run this again"
        )
    );
    assert!(entries(&roots).is_empty());

    faulted(&[(Step::Create, When::Before)]);
    let ran = made(&roots, "c.example", TsigAlgorithm::HmacSha256);
    assert_eq!(
        refused(&ran.told),
        format!("nothing changed: the temporary file could not be made (os error {INJECTED})")
    );
}

/// The clause is the form that BIND reads, built at its exact length.
#[test]
fn the_clause_is_built_at_its_length() {
    let clause = clause(
        "xfr.example.com",
        TsigAlgorithm::HmacSha256Trunc128,
        "c2VjcmV0",
    );
    assert_eq!(
        std::str::from_utf8(&clause).unwrap(),
        "key \"xfr.example.com\" {\n    algorithm hmac-sha256-128;\n    secret \"c2VjcmV0\";\n};\n"
    );
    assert_eq!(clause.capacity(), clause.len());
}

/// The configuration of `roots` adopted with a zone `home` whose second rule names
/// `held.example` and `xfr.example.com`, and a rule of `[zones]` that names `xfr.example.com`.
/// The revision that it became.
fn adopted_naming(roots: &Roots) -> u64 {
    config::prepare(roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = config::ConfigManager::open(roots).unwrap();
    let file = |path: &str, content: &str| match path {
        "server.toml" => config::Payload::ReplaceFile {
            path: PathBuf::from(path),
            content: content.to_owned(),
        },
        _ => config::Payload::CreateFile {
            path: PathBuf::from(path),
            content: content.to_owned(),
        },
    };
    let applied = manager
        .submit(
            config::Command {
                id: config::CommandId::new("rules").unwrap(),
                origin: tadoru_core::ChangeOrigin::Api {
                    user: "tester".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    file(
                        "zones/home/zone.toml",
                        "name = \"home.arpa\"\n\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n\n\
                         [[transfer.allow]]\nkey = [\"held.example\", \"XFR.example.com.\"]\n",
                    ),
                    file(
                        "zones/home/records.zone",
                        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                         ns IN A 192.0.2.1\n",
                    ),
                    file(
                        "server.toml",
                        "[[zones.transfer.allow]]\nkey = [\"xfr.example.com\"]\n",
                    ),
                ]),
            },
            UnixSeconds::new(400),
        )
        .unwrap();
    applied.revision.value()
}

/// With the server stopped, the list names each setting of the active configuration that names a
/// key, and `remove` of such a key refuses and leaves the file. A key that no rule names is
/// removed. Breaks: the list with no use, and a remove that skips the check.
#[test]
fn with_the_server_stopped_the_uses_of_the_active_configuration_count() {
    let (_dir, roots) = stopped();
    adopted_naming(&roots);
    // A name that a rule names is in use before the server holds a key of it, as the route answers
    // it. Break: the check of the key before the check of the uses.
    let told = remove(&roots, &name("held.example"));
    let words = refused(&told);
    assert!(
        words.starts_with("nothing changed: the active configuration names the key held.example"),
        "{words}"
    );
    for key in ["free.example", "held.example", "xfr.example.com"] {
        assert!(
            made(&roots, key, TsigAlgorithm::HmacSha256).told.is_ok(),
            "{key}"
        );
    }
    let shown = list(&roots).unwrap().unwrap();
    let line = |key: &str| {
        shown
            .lines()
            .find(|line| line.starts_with(&format!("{key}: ")))
            .unwrap_or_else(|| panic!("no line of {key}: {shown}"))
    };
    assert!(!line("free.example").contains("used by"), "{shown}");
    assert!(
        line("held.example").ends_with(", used by zone home at transfer.allow[1].key"),
        "{shown}"
    );
    assert!(
        line("xfr.example.com").ends_with(
            ", used by server.toml at zones.transfer.allow[0].key, used by zone home at \
             transfer.allow[1].key"
        ),
        "{shown}"
    );
    let before = std::fs::read(key_file(&roots)).unwrap();
    let told = remove(&roots, &name("XFR.example.com"));
    let words = refused(&told);
    assert!(
        words.starts_with(
            "nothing changed: the active configuration names the key xfr.example.com, at \
             server.toml at zones.transfer.allow[0].key, zone home at transfer.allow[1].key"
        ),
        "{words}"
    );
    assert_eq!(std::fs::read(key_file(&roots)).unwrap(), before);
    assert!(remove(&roots, &name("free.example")).is_ok(), "the control");
    assert_eq!(entries(&roots).len(), 2);
}

/// A generation whose file does not read leaves the uses not known: the list ends with 1 with its
/// keys, a remove refuses, and the words name the state root and never the descriptor that the
/// reader reads through. Breaks: an unread generation read as one with no use, and the path of
/// the descriptor left in the words.
#[test]
fn a_generation_that_does_not_read_refuses_the_remove() {
    let (_dir, roots) = stopped();
    let revision = adopted_naming(&roots);
    assert!(
        made(&roots, "free.example", TsigAlgorithm::HmacSha256)
            .told
            .is_ok()
    );
    let meta = config::Generations::new(&roots.state.path)
        .directory(Revision::new(revision))
        .join("zones/home/zone.toml");
    let mut permissions = std::fs::metadata(&meta).unwrap().permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(&meta, permissions).unwrap();
    std::fs::write(
        &meta,
        "name = \"home.arpa\"\n# other bytes than the record\n",
    )
    .unwrap();
    let shown = roots.state.path.display().to_string();
    // A key file that holds no key keeps the fault and its exit code. Break: `no TSIG key` and
    // exit 0 where the file is empty.
    let saved = std::fs::read(key_file(&roots)).unwrap();
    std::fs::write(key_file(&roots), "version = 1\n").unwrap();
    let told = list(&roots);
    let words = refused(&told);
    assert!(
        words.starts_with("the settings that name the keys are not known")
            && words.ends_with("The key file holds no key"),
        "{words}"
    );
    std::fs::write(key_file(&roots), &saved).unwrap();
    let told = list(&roots);
    let words = refused(&told);
    assert!(
        words.starts_with("the settings that name the keys are not known"),
        "{words}"
    );
    assert!(words.contains("free.example: hmac-sha256"), "{words}");
    assert!(words.contains(&shown), "{words}");
    assert!(!words.contains("/proc/self/fd/"), "{words}");
    let before = std::fs::read(key_file(&roots)).unwrap();
    let told = remove(&roots, &name("free.example"));
    let words = refused(&told);
    assert!(
        words.starts_with(
            "nothing changed: whether a setting names the key free.example is not known"
        ),
        "{words}"
    );
    assert!(words.contains(&shown), "{words}");
    assert!(!words.contains("/proc/self/fd/"), "{words}");
    assert_eq!(std::fs::read(key_file(&roots)).unwrap(), before);
}

/// A configuration that does not read is a fault of the list also with no key file at all.
/// Break: `no TSIG key` and exit 0 where there is no file.
#[test]
fn a_generation_that_does_not_read_fails_the_list_with_no_key_file() {
    let (_dir, roots) = stopped();
    let revision = adopted_naming(&roots);
    let meta = config::Generations::new(&roots.state.path)
        .directory(Revision::new(revision))
        .join("zones/home/zone.toml");
    let mut permissions = std::fs::metadata(&meta).unwrap().permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(&meta, permissions).unwrap();
    std::fs::write(&meta, "# other bytes than the record\n").unwrap();
    assert!(!key_file(&roots).exists());
    let told = list(&roots);
    let words = refused(&told);
    assert!(
        words.starts_with("the settings that name the keys are not known")
            && words.ends_with("The key file holds no key"),
        "{words}"
    );
}
