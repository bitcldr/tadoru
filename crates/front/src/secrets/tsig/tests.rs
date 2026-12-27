//! The key file of TSIG, on a real directory, with the faults of `files` for the steps that a
//! test process cannot make fail.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::super::files::hooks::{INJECTED, When};
use super::super::files::judge_directory;
use super::*;

/// A secret whose octets, and whose base64, no print may hold.
const MARKER: &[u8] = b"MARKER-7a-secret-octets";

fn tsig(root: &Path) -> PathBuf {
    root.join("secrets/tsig")
}

fn file(root: &Path) -> PathBuf {
    tsig(root).join("keys.toml")
}

fn temporary(root: &Path) -> PathBuf {
    tsig(root).join(".keys.toml.tmp")
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A state root whose `secrets/` and `secrets/tsig/` exist, with mode 0700.
fn made(root: &Path) {
    std::fs::create_dir_all(tsig(root)).unwrap();
    set_mode(&root.join("secrets"), 0o700);
    set_mode(&tsig(root), 0o700);
}

/// A key file with `bytes`, at `file_mode`.
fn put(root: &Path, bytes: &[u8], file_mode: u32) {
    made(root);
    std::fs::write(file(root), bytes).unwrap();
    set_mode(&file(root), file_mode);
}

fn on_disk(root: &Path) -> Option<Vec<u8>> {
    std::fs::read(file(root)).ok()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn key(text: &str, algorithm: TsigAlgorithm, secret: &[u8]) -> FileKey {
    FileKey::new(&name(text), algorithm, secret, 1_796_032_800, true).unwrap()
}

fn base64_of(octets: &[u8]) -> String {
    STANDARD.encode(octets)
}

/// The text of one entry, with each field as it is given.
fn entry(name: &str, algorithm: &str, secret: &str) -> String {
    format!(
        "\n[[key]]\nname = \"{name}\"\nalgorithm = \"{algorithm}\"\nsecret = \"{secret}\"\n\
         created_at = 1796032800\nmade = false\n"
    )
}

/// A file of version 1 with `entries`.
fn text_of(entries: &[String]) -> String {
    format!("version = 1\n{}", entries.concat())
}

fn good_entry(index: usize) -> String {
    entry(
        &format!("key{index}.example"),
        "hmac-sha256",
        &base64_of(MARKER),
    )
}

fn held(root: &Path) -> Held {
    Files::new(root.to_owned()).tsig().open().held
}

fn fault(held: &Held) -> Option<TsigFileFault> {
    match held {
        Held::Unreadable(fault) => Some(*fault),
        _ => None,
    }
}

fn set(held: Held) -> KeyFile {
    match held {
        Held::Set(keys) => keys,
        other => panic!("not set: {other:?}"),
    }
}

fn committed<T: std::fmt::Debug>(outcome: Outcome<T>) -> Result<(), Failed> {
    match outcome {
        Outcome::Committed { synced, .. } => synced,
        other => panic!("not committed: {other:?}"),
    }
}

fn uncommitted<T: std::fmt::Debug>(outcome: Outcome<T>) -> Failed {
    match outcome {
        Outcome::Uncommitted(failed) => failed,
        other => panic!("not uncommitted: {other:?}"),
    }
}

/// No print of what a read gives holds the octets of a secret, as text, as the numbers of a
/// derived `Debug`, or as base64.
fn holds_no_secret(text: &str) {
    assert!(
        !text.contains(std::str::from_utf8(MARKER).unwrap()),
        "{text}"
    );
    let numbers = format!("{:?}", &MARKER[..4]);
    assert!(!text.contains(numbers.trim_matches(['[', ']'])), "{text}");
    assert!(!text.contains(&base64_of(MARKER)), "{text}");
}

/// A write makes both directories with 0700 and the file with 0600 in its form, and
/// a start reads each key back: its name in lower case, its algorithm, its secret, its time and
/// whether it was made. The set that the server serves keys the same HMAC.
/// Break: skip the `fchmod` of the temporary file under a umask of 022, or write the name with
/// its last dot and read it without.
#[test]
fn a_write_and_a_read_give_the_keys_back() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let mut keys = KeyFile::new();
    keys.add(key("XFR.example.com", TsigAlgorithm::HmacSha256, MARKER))
        .unwrap();
    keys.add(
        FileKey::new(
            &name("old.example.com"),
            TsigAlgorithm::HmacSha1,
            &[0x11; 16],
            7,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    // A label with a dot, a quote, a backslash and an octet outside ASCII.
    keys.add(key(
        "a\\.b\\\"c\\\\d\\255.example",
        TsigAlgorithm::HmacSha512Trunc256,
        &[0xee; 512],
    ))
    .unwrap();
    assert_eq!(committed(files.tsig().write(&keys)), Ok(()));
    assert_eq!(mode(&file(dir.path())), 0o600);
    assert_eq!(mode(&dir.path().join("secrets")), 0o700);
    assert_eq!(mode(&tsig(dir.path())), 0o700);
    assert!(!temporary(dir.path()).exists());

    let text = String::from_utf8(on_disk(dir.path()).unwrap()).unwrap();
    assert!(text.starts_with(HEAD), "{text}");
    assert!(
        text.contains(&format!(
            "\n[[key]]\nname = \"xfr.example.com\"\nalgorithm = \"hmac-sha256\"\nsecret = \"{}\"\n\
             created_at = 1796032800\nmade = true\n",
            base64_of(MARKER)
        )),
        "{text}"
    );

    let read = set(held(dir.path()));
    assert_eq!(read.len(), 3);
    for (before, after) in keys.iter().zip(read.iter()) {
        assert!(before.name().eq_exact(after.name()));
        assert_eq!(before.algorithm(), after.algorithm());
        assert_eq!(&before.secret[..], &after.secret[..]);
        assert_eq!(before.created_at(), after.created_at());
        assert_eq!(before.made(), after.made());
    }
    let xfr = read.get(&name("xfr.EXAMPLE.com")).unwrap();
    assert_eq!(xfr.secret_octets(), MARKER.len());
    assert!(xfr.name().eq_exact(&name("xfr.example.com")));

    let served = read.keys();
    assert_eq!(served.len(), 3);
    let mut hmac = served.get(&name("xfr.example.com")).unwrap().hmac();
    hmac.update(b"a message");
    let expected = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, MARKER),
        b"a message",
    );
    assert!(hmac.finish().matches(expected.as_ref()));
}

/// Each fault of the file gives its word and no key at all, the same at a start and at a read
/// again, and no print of the answer holds the secret. The control of each group reads.
/// Break: open without `O_NOFOLLOW`, take a mode of 0400, skip `deny_unknown_fields`, or decode
/// base64 without its padding.
#[test]
fn each_fault_of_the_file_has_its_word() {
    let good = base64_of(MARKER);
    let long_label = "a".repeat(63);
    // 129 octets in wire format: 1 + 63 + 1 + 63 + 1 for the root.
    let too_long = format!("{long_label}.{long_label}");
    type Setup = Box<dyn Fn(&Path)>;
    let text =
        |text: String| -> Setup { Box::new(move |root: &Path| put(root, text.as_bytes(), 0o600)) };
    let one = |name: &str, algorithm: &str, secret: &str| {
        text(text_of(&[entry(name, algorithm, secret)]))
    };
    let cases: Vec<(&str, Setup, TsigFileFault)> = vec![
        (
            "a link",
            Box::new(|root: &Path| {
                made(root);
                let target = root.join("target");
                std::fs::write(&target, text_of(&[good_entry(0)])).unwrap();
                set_mode(&target, 0o600);
                std::os::unix::fs::symlink(&target, file(root)).unwrap();
            }),
            TsigFileFault::Link,
        ),
        (
            "a directory",
            Box::new(|root: &Path| {
                made(root);
                std::fs::create_dir(file(root)).unwrap();
            }),
            TsigFileFault::NotAFile,
        ),
        // rustix has no `mknodat` on macOS.
        #[cfg(not(target_os = "macos"))]
        (
            "a FIFO",
            Box::new(|root: &Path| {
                made(root);
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    file(root),
                    rustix::fs::FileType::Fifo,
                    Mode::from_raw_mode(0o600),
                    0,
                )
                .unwrap();
            }),
            TsigFileFault::NotAFile,
        ),
        (
            "a socket",
            Box::new(|root: &Path| {
                made(root);
                drop(std::os::unix::net::UnixListener::bind(file(root)).unwrap());
            }),
            TsigFileFault::NotAFile,
        ),
        (
            "mode 0644",
            Box::new(|root: &Path| put(root, text_of(&[good_entry(0)]).as_bytes(), 0o644)),
            TsigFileFault::WrongMode,
        ),
        (
            "mode 0400",
            Box::new(|root: &Path| put(root, text_of(&[good_entry(0)]).as_bytes(), 0o400)),
            TsigFileFault::WrongMode,
        ),
        (
            "mode 0700",
            Box::new(|root: &Path| put(root, text_of(&[good_entry(0)]).as_bytes(), 0o700)),
            TsigFileFault::WrongMode,
        ),
        (
            "512 KiB and one byte",
            {
                let mut padded = text_of(&[good_entry(0)]);
                padded.push('#');
                padded.push_str(&"x".repeat(LARGEST + 1 - padded.len()));
                text(padded)
            },
            TsigFileFault::TooLarge,
        ),
        (
            "not UTF-8",
            Box::new(|root: &Path| {
                let mut bytes = text_of(&[good_entry(0)]).into_bytes();
                bytes.extend_from_slice(b"# \xff\n");
                put(root, &bytes, 0o600);
            }),
            TsigFileFault::NotToml,
        ),
        (
            "not TOML",
            text(format!("version = 1\n[[key]\nsecret = \"{good}\"\n")),
            TsigFileFault::NotToml,
        ),
        ("empty", text(String::new()), TsigFileFault::Version),
        ("no version", text(good_entry(0)), TsigFileFault::Version),
        (
            "version 2",
            text(format!("version = 2\n{}", good_entry(0))),
            TsigFileFault::Version,
        ),
        (
            "version \"1\"",
            text(format!("version = \"1\"\n{}", good_entry(0))),
            TsigFileFault::Version,
        ),
        (
            "an empty label",
            one("a..example", "hmac-sha256", &good),
            TsigFileFault::BadEntry,
        ),
        (
            "an empty name",
            one("", "hmac-sha256", &good),
            TsigFileFault::BadEntry,
        ),
        (
            "the root",
            one(".", "hmac-sha256", &good),
            TsigFileFault::BadEntry,
        ),
        (
            "129 octets",
            one(&too_long, "hmac-sha256", &good),
            TsigFileFault::BadEntry,
        ),
        (
            "hmac-md5",
            one("a.example", "hmac-md5", &good),
            TsigFileFault::BadEntry,
        ),
        (
            "base64 without its padding",
            one("a.example", "hmac-sha256", good.trim_end_matches('=')),
            TsigFileFault::BadEntry,
        ),
        (
            "base64 with a space",
            one("a.example", "hmac-sha256", &format!(" {good}")),
            TsigFileFault::BadEntry,
        ),
        (
            "base64 with bits after its end",
            // 16 octets are 22 digits and `==`; the last digit carries 4 bits of nothing.
            one("a.example", "hmac-sha256", "AAAAAAAAAAAAAAAAAAAAAB=="),
            TsigFileFault::BadEntry,
        ),
        (
            "15 octets",
            one("a.example", "hmac-sha256", &base64_of(&[1; 15])),
            TsigFileFault::BadEntry,
        ),
        (
            "513 octets",
            one("a.example", "hmac-sha256", &base64_of(&[1; 513])),
            TsigFileFault::BadEntry,
        ),
        (
            "a field that an entry does not take",
            text(format!("{}comment = \"x\"\n", text_of(&[good_entry(0)]))),
            TsigFileFault::BadEntry,
        ),
        (
            "a field that the file does not take",
            text(format!("version = 1\nkeys = []\n{}", good_entry(0))),
            TsigFileFault::BadEntry,
        ),
        (
            "an entry with no `made`",
            text(text_of(&[good_entry(0).replace("made = false\n", "")])),
            TsigFileFault::BadEntry,
        ),
        (
            "a negative time",
            text(text_of(&[good_entry(0).replace("1796032800", "-1")])),
            TsigFileFault::BadEntry,
        ),
        (
            "`made` as text",
            text(text_of(&[
                good_entry(0).replace("made = false", "made = \"no\"")
            ])),
            TsigFileFault::BadEntry,
        ),
        (
            "`key` as a table",
            text("version = 1\n[key]\nname = \"a.example\"\n".to_owned()),
            TsigFileFault::BadEntry,
        ),
        (
            "two names in two cases",
            text(text_of(&[
                entry("a.example", "hmac-sha256", &good),
                entry("A.EXAMPLE.", "hmac-sha512", &good),
            ])),
            TsigFileFault::Duplicate,
        ),
        (
            "257 keys",
            text(text_of(&(0..257).map(good_entry).collect::<Vec<_>>())),
            TsigFileFault::TooMany,
        ),
    ];
    for (case, setup, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        setup(dir.path());
        let opened = held(dir.path());
        assert_eq!(fault(&opened), Some(expected), "{case}");
        holds_no_secret(&format!("{opened:?}"));
        let again = Files::new(dir.path().to_owned()).tsig().read();
        assert_eq!(fault(&again), Some(expected), "{case}");
    }

    // The controls: each form that a case above changes, as it should be, reads.
    let controls = [
        ("one key", text_of(&[good_entry(0)])),
        (
            "a name with its last dot",
            text_of(&[entry("a.example.", "HMAC-SHA256", &good)]),
        ),
        ("no key", "version = 1\n".to_owned()),
        (
            "16 octets",
            text_of(&[entry("a.example", "hmac-sha256", &base64_of(&[1; 16]))]),
        ),
        (
            "512 octets",
            text_of(&[entry("a.example", "hmac-sha256", &base64_of(&[1; 512]))]),
        ),
        (
            "128 octets",
            text_of(&[entry(
                &format!("{long_label}.{}", "a".repeat(62)),
                "hmac-sha256",
                &good,
            )]),
        ),
        (
            "256 keys",
            text_of(&(0..256).map(good_entry).collect::<Vec<_>>()),
        ),
    ];
    for (case, text) in controls {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), text.as_bytes(), 0o600);
        assert!(matches!(held(dir.path()), Held::Set(_)), "{case}");
    }
    let dir = tempfile::tempdir().unwrap();
    let mut padded = text_of(&[good_entry(0)]);
    padded.push('#');
    padded.push_str(&"x".repeat(LARGEST - padded.len() - 1));
    padded.push('\n');
    assert_eq!(padded.len(), LARGEST);
    put(dir.path(), padded.as_bytes(), 0o600);
    assert_eq!(set(held(dir.path())).len(), 1, "512 KiB exactly");
}

/// A read that fails after the checks gives `unread`, and the next read gives the keys.
/// Break: answer `Unset` where the read of the file fails.
#[test]
fn a_file_that_does_not_read_is_unread() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), text_of(&[good_entry(0)]).as_bytes(), 0o600);
    let files = Files::new(dir.path().to_owned());
    files.faults.fail(Step::Read, When::Before);
    assert_eq!(
        fault(&files.tsig().open().held),
        Some(TsigFileFault::Unread)
    );
    assert_eq!(fault(&files.tsig().read()), Some(TsigFileFault::Unread));
    files.faults.clear();
    assert_eq!(set(files.tsig().read()).len(), 1);
}

/// The owner and the mode, judged apart from the file, so a test can name an owner that it
/// cannot make.
/// Break: take root as an owner beside the service account, or `>=` for the bound of the size.
#[test]
fn the_judge_of_the_file_takes_the_service_account_and_0600_alone() {
    let largest = LARGEST as u64;
    assert_eq!(judge_file(true, 998, 0o100600, 0, 998), Ok(()));
    assert_eq!(judge_file(true, 998, 0o100600, largest, 998), Ok(()));
    assert_eq!(
        judge_file(true, 998, 0o100600, largest + 1, 998),
        Err(TsigFileFault::TooLarge)
    );
    assert_eq!(
        judge_file(true, 0, 0o100600, 1, 998),
        Err(TsigFileFault::WrongOwner)
    );
    assert_eq!(
        judge_file(true, 1000, 0o100600, 1, 998),
        Err(TsigFileFault::WrongOwner)
    );
    assert_eq!(
        judge_file(true, 998, 0o104600, 1, 998),
        Err(TsigFileFault::WrongMode)
    );
    assert_eq!(
        judge_file(false, 998, 0o600, 1, 998),
        Err(TsigFileFault::NotAFile)
    );
    // The owner of a directory is judged by the walk of `files`, and its word carries over.
    assert_eq!(
        judge_directory(0, 0o40700, 998),
        Err(SecretFault::DirectoryWrongOwner)
    );
    assert_eq!(
        directory_fault(Failed {
            step: Step::OpenDirectory,
            cause: Cause::Judged(SecretFault::DirectoryWrongOwner),
        }),
        TsigFileFault::DirectoryWrongOwner
    );
}

/// Each fault of `secrets/` or of `secrets/tsig/` gives its word. Nothing is read, removed or
/// repaired, and a write is refused with the same judgment.
/// Break: set the mode of a directory that the walk found, or walk `secrets/node/` in place of
/// `secrets/tsig/`.
#[test]
fn each_fault_of_a_directory_has_its_word() {
    type Setup = fn(&Path);
    let cases: [(&str, Setup, TsigFileFault); 7] = [
        (
            "tsig 0755",
            |root| set_mode(&tsig(root), 0o755),
            TsigFileFault::DirectoryWrongMode,
        ),
        (
            "secrets 0750",
            |root| set_mode(&root.join("secrets"), 0o750),
            TsigFileFault::DirectoryWrongMode,
        ),
        (
            "tsig a link",
            |root| {
                let elsewhere = root.join("elsewhere");
                std::fs::rename(tsig(root), &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, tsig(root)).unwrap();
            },
            TsigFileFault::DirectoryLink,
        ),
        (
            "secrets a link",
            |root| {
                let elsewhere = root.join("elsewhere");
                std::fs::rename(root.join("secrets"), &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, root.join("secrets")).unwrap();
            },
            TsigFileFault::DirectoryLink,
        ),
        (
            "tsig a file",
            |root| {
                std::fs::remove_dir_all(tsig(root)).unwrap();
                std::fs::write(tsig(root), b"").unwrap();
            },
            TsigFileFault::DirectoryNotADirectory,
        ),
        (
            "secrets a file",
            |root| {
                std::fs::rename(root.join("secrets"), root.join("elsewhere")).unwrap();
                std::fs::write(root.join("secrets"), b"").unwrap();
            },
            TsigFileFault::DirectoryNotADirectory,
        ),
        (
            "tsig with no search",
            |root| set_mode(&tsig(root), 0o600),
            TsigFileFault::DirectoryWrongMode,
        ),
    ];
    for (case, setup, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), text_of(&[good_entry(0)]).as_bytes(), 0o600);
        std::fs::write(temporary(dir.path()), b"half").unwrap();
        setup(dir.path());
        let files = Files::new(dir.path().to_owned());
        let opened = files.tsig().open();
        assert_eq!(fault(&opened.held), Some(expected), "{case}");
        assert!(!opened.removed, "{case}");
        assert_eq!(fault(&files.tsig().read()), Some(expected), "{case}");
        let failed = uncommitted(files.tsig().write(&KeyFile::new()));
        assert_eq!(
            failed.cause,
            Cause::Judged(expected_secret(expected)),
            "{case}"
        );
        // Owner rights back for the looks of the test; the code changed nothing.
        for directory in [dir.path().join("elsewhere"), tsig(dir.path())] {
            if directory.is_dir() && !directory.is_symlink() {
                set_mode(&directory, 0o700);
            }
        }
        let real = match case {
            "tsig a link" => dir.path().join("elsewhere"),
            "secrets a link" | "secrets a file" => dir.path().join("elsewhere/tsig"),
            _ => tsig(dir.path()),
        };
        if case != "tsig a file" {
            assert_eq!(
                std::fs::read(real.join("keys.toml")).unwrap(),
                text_of(&[good_entry(0)]).into_bytes(),
                "{case}"
            );
            assert!(real.join(".keys.toml.tmp").exists(), "{case}");
        }
    }

    // A directory that does not open, by a code of the system, at the root or below it.
    for step in [Step::OpenRoot, Step::OpenDirectory] {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), text_of(&[good_entry(0)]).as_bytes(), 0o600);
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(step, When::Before);
        assert_eq!(
            fault(&files.tsig().open().held),
            Some(TsigFileFault::DirectoryUnread),
            "{step:?}"
        );
        assert_eq!(
            fault(&files.tsig().read()),
            Some(TsigFileFault::DirectoryUnread),
            "{step:?}"
        );
    }

    // The control, and no directory at all, which holds no key and no fault.
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(held(dir.path()), Held::Unset));
    made(dir.path());
    assert!(matches!(held(dir.path()), Held::Unset));
    put(dir.path(), text_of(&[good_entry(0)]).as_bytes(), 0o600);
    assert_eq!(set(held(dir.path())).len(), 1);
}

/// The word of `SecretFault` that the walk of `files` gives for a word of a directory here.
fn expected_secret(fault: TsigFileFault) -> SecretFault {
    match fault {
        TsigFileFault::DirectoryLink => SecretFault::DirectoryLink,
        TsigFileFault::DirectoryNotADirectory => SecretFault::DirectoryNotADirectory,
        TsigFileFault::DirectoryWrongMode => SecretFault::DirectoryWrongMode,
        other => panic!("not a word of a directory: {other:?}"),
    }
}

/// The name of the longest key, 128 octets in wire format, in its longest form: each octet is
/// written as `\DDD` in the file. Two octets above 127 make it different for each index.
fn longest(index: usize) -> Name<'static> {
    let mut wire = vec![63, 0x80 + u8::try_from(index / 128).unwrap()];
    wire.push(0x80 + u8::try_from(index % 128).unwrap());
    wire.extend([0; 61]);
    wire.push(62);
    wire.extend([0; 62]);
    wire.push(0);
    Name::parse(&wire, 0).unwrap().0.into_owned()
}

/// A file of 256 keys of the longest secrets and of the longest names in their longest form is
/// written within 512 KiB and reads, the file refuses a 257th key and a name in another case, and
/// a file of 257 is `too_many`.
/// Break: `>` in place of `>=` in `KeyFile::add`, `>=` in place of `>` for the count of a file, or
/// a bound of 256 KiB.
#[test]
fn a_file_of_256_keys_reads_and_one_of_257_is_too_many() {
    let mut keys = KeyFile::new();
    for index in 0..256 {
        let longest = longest(index);
        assert_eq!(longest.wire_len(), TsigKey::NAME_MAX);
        keys.add(
            FileKey::new(
                &longest,
                TsigAlgorithm::HmacSha512,
                &[0xa5; TsigKey::SECRET_MAX],
                FileKey::LATEST,
                false,
            )
            .unwrap(),
        )
        .unwrap();
    }
    let next = || {
        FileKey::new(
            &longest(256),
            TsigAlgorithm::HmacSha512,
            &[0xa5; 16],
            0,
            false,
        )
        .unwrap()
    };
    assert_eq!(keys.add(next()), Err(TsigNotAdded::TooMany));
    assert_eq!(
        keys.add(FileKey::new(&longest(0), TsigAlgorithm::HmacSha256, MARKER, 0, true).unwrap()),
        Err(TsigNotAdded::Duplicate)
    );
    let mut cased = KeyFile::new();
    cased
        .add(key("a.example", TsigAlgorithm::HmacSha256, MARKER))
        .unwrap();
    assert_eq!(
        cased.add(key("A.EXAMPLE", TsigAlgorithm::HmacSha384, MARKER)),
        Err(TsigNotAdded::Duplicate)
    );

    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    assert_eq!(committed(files.tsig().write(&keys)), Ok(()));
    let written = on_disk(dir.path()).unwrap();
    // Every name in its longest form: the worst case, between 60 and 80 % of the bound.
    assert!(written.len() <= LARGEST, "{}", written.len());
    assert!(written.len() * 10 > LARGEST * 6, "{}", written.len());
    assert!(written.len() * 10 < LARGEST * 8, "{}", written.len());
    let read = set(files.tsig().open().held);
    assert_eq!(read.len(), 256);
    assert_eq!(read.keys().len(), 256);

    // One entry more, by hand, as the server never writes it.
    let mut text = String::from_utf8(written).unwrap();
    text.push_str(&format!(
        "\n[[key]]\nname = {}\nalgorithm = \"hmac-sha512\"\nsecret = \"{}\"\ncreated_at = 0\n\
         made = false\n",
        quoted(&longest(256)),
        base64_of(&[0xa5; 16])
    ));
    put(dir.path(), text.as_bytes(), 0o600);
    assert_eq!(
        fault(&files.tsig().open().held),
        Some(TsigFileFault::TooMany)
    );
}

/// A start removes the temporary file that a stopped write left, never reads it as the keys, and
/// leaves a file that it does not know. A read again removes nothing.
/// Break: skip the removal, remove each file of the directory, or read the temporary file where
/// the key file is missing.
#[test]
fn a_start_removes_a_stopped_write_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), text_of(&[good_entry(0)]).as_bytes(), 0o600);
    let half = text_of(&[good_entry(1), good_entry(2)]);
    std::fs::write(temporary(dir.path()), &half).unwrap();
    set_mode(&temporary(dir.path()), 0o600);
    std::fs::write(tsig(dir.path()).join("other"), b"kept").unwrap();
    let files = Files::new(dir.path().to_owned());

    assert_eq!(set(files.tsig().read()).len(), 1);
    assert!(temporary(dir.path()).exists(), "a read removes nothing");

    let opened = files.tsig().open();
    assert!(opened.removed);
    assert!(opened.left.is_none());
    assert_eq!(set(opened.held).len(), 1);
    assert!(!temporary(dir.path()).exists());
    assert!(tsig(dir.path()).join("other").exists());

    // A temporary file alone: no key, and it goes.
    std::fs::remove_file(file(dir.path())).unwrap();
    std::fs::write(temporary(dir.path()), &half).unwrap();
    set_mode(&temporary(dir.path()), 0o600);
    let opened = files.tsig().open();
    assert!(opened.removed);
    assert!(matches!(opened.held, Held::Unset));
    assert!(!temporary(dir.path()).exists());

    // A removal that fails is named, and the keys of before still read.
    put(dir.path(), text_of(&[good_entry(0)]).as_bytes(), 0o600);
    std::fs::write(temporary(dir.path()), &half).unwrap();
    files.faults.fail(Step::RemoveLeftover, When::Before);
    let opened = files.tsig().open();
    assert!(!opened.removed);
    assert_eq!(
        opened.left.map(|failed| failed.step),
        Some(Step::RemoveLeftover)
    );
    assert_eq!(set(opened.held).len(), 1);
    // The temporary name of a secret of the node is another name.
    assert_ne!(
        tadoru_core::ServerSecret::from(tadoru_core::NodeSecret::TlsPkcs12Password)
            .temporary_name(),
        TEMPORARY
    );
}

/// A write that fails after its file was written, with a clean-up that fails too, leaves the
/// temporary file. The next start removes it and reads the keys of before.
/// Break: read the temporary file at a start.
#[test]
fn a_failed_clean_up_leaves_a_file_that_the_start_removes() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), text_of(&[good_entry(0)]).as_bytes(), 0o600);
    let files = Files::new(dir.path().to_owned());
    files.faults.fail(Step::SyncFile, When::Before);
    files.faults.fail(Step::CleanUp, When::Before);
    let mut keys = KeyFile::new();
    keys.add(key("new.example", TsigAlgorithm::HmacSha256, MARKER))
        .unwrap();
    uncommitted(files.tsig().write(&keys));
    assert!(temporary(dir.path()).exists());

    let opened = Files::new(dir.path().to_owned()).tsig().open();
    assert!(opened.removed);
    let read = set(opened.held);
    assert!(read.get(&name("key0.example")).is_some());
    assert!(read.get(&name("new.example")).is_none());
    assert!(!temporary(dir.path()).exists());
}

/// Each step before the commit that fails keeps the file of before and leaves no temporary file.
/// A rename that took is a commit, a sync that fails after it is a commit with its error, and a
/// rename whose look fails is unknown. A write syncs `secrets/tsig/`, and a write of a secret of
/// the node still syncs `secrets/node/`.
/// Break: rename before the sync of the file, or sync the directory of the node after a write of
/// the key file.
#[test]
fn every_fault_of_a_write_leaves_the_old_file_or_the_new_one() {
    let mut keys = KeyFile::new();
    keys.add(key("new.example", TsigAlgorithm::HmacSha256, MARKER))
        .unwrap();
    let old = text_of(&[good_entry(0)]).into_bytes();
    for step in [
        Step::OpenRoot,
        Step::OpenDirectory,
        Step::RemoveLeftover,
        Step::Create,
        Step::Write,
        Step::SyncFile,
        Step::Rename,
    ] {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), &old, 0o600);
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(step, When::Before);
        assert_eq!(uncommitted(files.tsig().write(&keys)).step, step);
        assert_eq!(on_disk(dir.path()).as_ref(), Some(&old), "{step:?}");
        assert!(!temporary(dir.path()).exists(), "{step:?}");
    }

    for step in [Step::SyncTsig, Step::SyncSecrets, Step::SyncRoot] {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), &old, 0o600);
        let files = Files::new(dir.path().to_owned());
        files.faults.fail(step, When::Before);
        assert_eq!(
            committed(files.tsig().write(&keys)),
            Err(Failed {
                step,
                cause: Cause::System(Some(INJECTED)),
            })
        );
        assert!(set(files.tsig().read()).get(&name("new.example")).is_some());
    }

    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), &old, 0o600);
    let files = Files::new(dir.path().to_owned());
    files.faults.fail(Step::Rename, When::After);
    assert_eq!(committed(files.tsig().write(&keys)), Ok(()));
    assert!(set(files.tsig().read()).get(&name("new.example")).is_some());
    let seen = files.faults.seen();
    assert!(seen.contains(&Step::SyncTsig), "{seen:?}");
    assert!(!seen.contains(&Step::SyncNode), "{seen:?}");

    files.faults.clear();
    files.faults.fail(Step::Rename, When::Before);
    files.faults.fail(Step::Look, When::Before);
    assert!(matches!(
        files.tsig().write(&KeyFile::new()),
        Outcome::Unknown(_)
    ));

    files.faults.clear();
    let node = files.write(
        tadoru_core::NodeSecret::TlsPkcs12Password,
        &tadoru_core::Secret::new("a value"),
    );
    assert_eq!(committed(node), Ok(()));
    let seen = files.faults.seen();
    assert!(seen.contains(&Step::SyncNode), "{seen:?}");
    assert!(!seen.contains(&Step::SyncTsig), "{seen:?}");
}

/// A small generator with a seed, so each run tries the same sets.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next()).unwrap() % bound
    }
}

/// A name of one to three labels, from octets that the form of a name must escape and octets that
/// it need not, in both cases.
fn any_name(seeded: &mut Seeded) -> Name<'static> {
    const OCTETS: &[u8] = b"abcXYZ09-_.\\\"' \x00\xff\x7f;@$()";
    let mut wire = Vec::new();
    for _ in 0..=seeded.below(3) {
        let length = 1 + seeded.below(20);
        wire.push(u8::try_from(length).unwrap());
        for _ in 0..length {
            wire.push(OCTETS[seeded.below(OCTETS.len())]);
        }
    }
    wire.push(0);
    Name::parse(&wire, 0).unwrap().0.into_owned()
}

/// Each set that the generator makes is written and read back whole: the names, the algorithms,
/// the secrets of each length, the times, and `made`. A time past the largest integer of TOML is
/// kept as the largest.
/// Break: leave `"` unescaped in a name, or write the time past `i64::MAX`.
#[test]
fn each_generated_set_is_read_back_as_it_was_written() {
    let mut seeded = Seeded(0x7a7a_0001);
    for round in 0..64 {
        let mut keys = KeyFile::new();
        for _ in 0..seeded.below(6) {
            let algorithm = TsigAlgorithm::ALL[seeded.below(TsigAlgorithm::ALL.len())];
            let length = TsigKey::SECRET_MIN + seeded.below(TsigKey::SECRET_MAX - 15);
            let secret: Vec<u8> = (0..length)
                .map(|_| u8::try_from(seeded.below(256)).unwrap())
                .collect();
            let created_at = match seeded.below(3) {
                0 => u64::MAX,
                1 => 0,
                _ => seeded.next(),
            };
            let made = seeded.below(2) == 0;
            let entry =
                FileKey::new(&any_name(&mut seeded), algorithm, &secret, created_at, made).unwrap();
            // Two names that fold to one are one key.
            let _ = keys.add(entry);
        }
        let read = parse(&render(&keys)).unwrap_or_else(|fault| panic!("round {round}: {fault:?}"));
        assert_eq!(read.len(), keys.len(), "round {round}");
        for (before, after) in keys.iter().zip(read.iter()) {
            assert!(before.name().eq_exact(after.name()), "round {round}");
            assert_eq!(before.algorithm(), after.algorithm());
            assert_eq!(&before.secret[..], &after.secret[..]);
            assert_eq!(before.created_at(), after.created_at());
            assert!(after.created_at() <= FileKey::LATEST);
            assert_eq!(before.made(), after.made());
        }
    }
}

/// Every octet of a written file, changed to each of a few others, reads as keys or as one word,
/// and never panics.
/// Break: index the text of an entry without a check of its bounds.
#[test]
fn every_changed_octet_of_a_file_reads_as_keys_or_as_a_word() {
    let mut keys = KeyFile::new();
    keys.add(key("a.example", TsigAlgorithm::HmacSha256, MARKER))
        .unwrap();
    keys.add(key("b.example", TsigAlgorithm::HmacSha1Trunc96, &[3; 20]))
        .unwrap();
    let written = render(&keys);
    for at in 0..written.len() {
        for octet in [b'"', b'=', b'\n', b'[', b'\\', b'A', b'0', 0xff, 0] {
            let mut changed = written.to_vec();
            changed[at] = octet;
            if let Ok(read) = parse(&changed) {
                assert!(read.len() <= 2, "{at} {octet}");
            }
        }
    }
}

/// No print of a key, of a file of keys, of what a start found, or of a failed write holds an
/// octet of a secret or its base64.
/// Break: derive `Debug` for `FileKey`.
#[test]
fn no_print_holds_a_secret() {
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path().to_owned());
    let mut keys = KeyFile::new();
    keys.add(key("a.example", TsigAlgorithm::HmacSha256, MARKER))
        .unwrap();
    holds_no_secret(&format!("{keys:?}"));
    assert_eq!(committed(files.tsig().write(&keys)), Ok(()));
    let opened = files.tsig().open();
    holds_no_secret(&format!("{opened:?}"));
    files.faults.fail(Step::SyncFile, When::Before);
    let failed = uncommitted(files.tsig().write(&keys));
    holds_no_secret(&format!("{failed:?} {failed}"));
    let printed = format!("{:?}", set(opened.held).get(&name("a.example")).unwrap());
    assert!(printed.contains("secret_octets: 23"), "{printed}");
}

/// An error of a member names no secret of another entry: the members are read from the parsed
/// table, which has no text. The control shows that `toml::from_str` keeps the whole text in the
/// same error.
/// Break: read the members with `toml::from_str` of the text.
#[test]
fn an_error_of_a_member_holds_no_copy_of_the_file() {
    let text = text_of(&[
        good_entry(0),
        good_entry(1).replace("made = false", "made = \"no\""),
    ]);
    let error = match members(&text) {
        Ok(Err(error)) => error,
        Ok(Ok(_)) => panic!("the members read"),
        Err(fault) => panic!("{fault:?}"),
    };
    holds_no_secret(&format!("{error:?} {error}"));
    let whole = toml::from_str::<Document>(&text).err().unwrap();
    assert!(format!("{whole:?}").contains(&base64_of(MARKER)));
    assert_eq!(parse(text.as_bytes()).err(), Some(TsigFileFault::BadEntry));
}

/// The variable that makes a run of the test below the child process that writes, in the state
/// root that it names.
const UMASK_CHILD: &str = "TADORU_TEST_TSIG_UMASK_ROOT";

/// A write under a umask of 0277, which narrows a new file of 0600 to 0400, still commits a file
/// of 0600 that reads. The write runs in a child process, alone on one thread, so the umask of
/// the process reaches no other test.
/// Break: drop the `fchmod` of the temporary file.
#[test]
fn a_write_under_a_narrow_umask_makes_a_file_of_0600() {
    if let Some(root) = std::env::var_os(UMASK_CHILD) {
        rustix::process::umask(Mode::from_raw_mode(0o277));
        let mut keys = KeyFile::new();
        keys.add(key("a.example", TsigAlgorithm::HmacSha256, MARKER))
            .unwrap();
        assert_eq!(
            committed(Files::new(PathBuf::from(root)).tsig().write(&keys)),
            Ok(())
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    made(dir.path());
    let (_, module) = module_path!().split_once("::").unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg(format!(
            "{module}::a_write_under_a_narrow_umask_makes_a_file_of_0600"
        ))
        .arg("--test-threads=1")
        .env(UMASK_CHILD, dir.path())
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    assert!(file(dir.path()).exists(), "the child wrote nothing");
    assert_eq!(mode(&file(dir.path())), 0o600);
    assert!(set(held(dir.path())).get(&name("a.example")).is_some());
}
