//! The record of the lists that a pass owes, on its own: written and read back, its bounds, and
//! each form that does not read.

use super::*;
use tadoru_core::UnixSeconds;

/// Where the records of these tests were written.
fn at() -> Written {
    Written {
        revision: 3,
        command: Some(String::from("fs:0123")),
    }
}

fn state() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn unusable(state: &Path) -> String {
    match Record::read(state) {
        Record::Unusable(why) => why,
        other => panic!("it read: {other:?}"),
    }
}

/// A record of two lists, one of them a long path with characters that TOML escapes, reads back
/// as written, and a record of none deletes the file.
#[test]
fn a_record_is_written_and_read_back() {
    let dir = state();
    let mut owed = Pending::default();
    let long = format!("blocklists/{}\"\\\u{e9}.txt", "a".repeat(200));
    owed.owe(Path::new("blocklists/x.txt"), [0xab; 32]);
    owed.owe(Path::new(&long), [7; 32]);
    publish(dir.path(), &at(), &owed).unwrap();
    let Record::Kept(written, back) = Record::read(dir.path()) else {
        panic!("it did not read");
    };
    assert_eq!(back, owed);
    assert_eq!(written, at());
    assert!(back.owes(Path::new(&long), &[7; 32]));
    assert!(!back.owes(Path::new(&long), &[8; 32]));
    let text = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
    assert!(text.contains(&"ab".repeat(32)), "{text}");
    assert!(!dir.path().join(NEW).exists());

    publish(dir.path(), &at(), &Pending::default()).unwrap();
    assert!(matches!(Record::read(dir.path()), Record::Absent));
    // A delete of a record that is not there is no failure.
    publish(dir.path(), &at(), &Pending::default()).unwrap();
}

/// A record of more lists than the bound, or more bytes than the bound, is refused before it is
/// written, and the record before it stays.
#[test]
fn a_record_past_its_bounds_is_not_written() {
    let dir = state();
    let mut one = Pending::default();
    one.owe(Path::new("blocklists/x.txt"), [1; 32]);
    publish(dir.path(), &at(), &one).unwrap();

    let mut many = Pending::default();
    for at in 0..=MAX_LISTS {
        many.owe(Path::new(&format!("blocklists/{at}.txt")), [1; 32]);
    }
    let error = publish(dir.path(), &at(), &many).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("10001 lists, and it holds 10000"),
        "{error}"
    );

    let mut long = Pending::default();
    for at in 0..MAX_LISTS {
        let name = format!("blocklists/{at}-{}.txt", "b".repeat(400));
        long.owe(Path::new(&name), [1; 32]);
    }
    let error = publish(dir.path(), &at(), &long).unwrap_err();
    assert!(error.to_string().contains("4194304"), "{error}");
    let Record::Kept(_, kept) = Record::read(dir.path()) else {
        panic!("the record before went");
    };
    assert_eq!(kept, one);
}

/// A record of exactly 4 MiB reads, and one byte more does not.
#[test]
fn a_record_reads_at_its_bound_and_not_past_it() {
    let dir = state();
    let mut owed = Pending::default();
    owed.owe(Path::new("blocklists/x.txt"), [2; 32]);
    publish(dir.path(), &at(), &owed).unwrap();
    let path = dir.path().join(FILE);
    let mut text = std::fs::read(&path).unwrap();
    let bound = usize::try_from(MAX_BYTES).unwrap();
    let mut padded = b"#".to_vec();
    padded.resize(bound - text.len() - 1, b'#');
    padded.push(b'\n');
    padded.append(&mut text);
    assert_eq!(padded.len(), bound);
    std::fs::write(&path, &padded).unwrap();
    assert!(matches!(Record::read(dir.path()), Record::Kept(_, back) if back == owed));
    padded.insert(0, b'#');
    std::fs::write(&path, &padded).unwrap();
    assert!(unusable(dir.path()).contains("larger than"));
}

/// Each form that does not read is `Unusable`, with a reason that quotes no line of it: text that
/// is not TOML, another version, a digest that is not 64 lowercase hex digits, an unknown key,
/// more lists than the bound, no revision, and bytes that are not text. Whether a record is of this
/// history is the ledger's to say (`command/witness/owed_lists.rs`).
#[test]
fn each_form_that_does_not_read_is_unusable() {
    let dir = state();
    let mut owed = Pending::default();
    owed.owe(Path::new("blocklists/x.txt"), [3; 32]);
    publish(dir.path(), &at(), &owed).unwrap();
    let path = dir.path().join(FILE);
    let good = std::fs::read_to_string(&path).unwrap();
    let revision = good
        .lines()
        .find(|line| line.starts_with("revision"))
        .unwrap()
        .to_string();
    let many: String = (0..=MAX_LISTS)
        .map(|at| format!("\"{at}\" = \"{}\"\n", "0".repeat(64)))
        .collect();
    let cases = [
        ("secret = [", "not a record"),
        (&*good.replace("version = 1", "version = 2"), "version is 2"),
        (
            &*good.replace(&"03".repeat(32), &"03".repeat(31)),
            "64 lowercase",
        ),
        (
            &*good.replace(&"03".repeat(32), &"0A".repeat(32)),
            "64 lowercase",
        ),
        (&*format!("{good}other = 1\n"), "not a record"),
        (
            &*format!("version = 1\n{revision}\n[lists]\n{many}"),
            "more than 10000",
        ),
        (&*good.replace(&revision, ""), "not a record"),
    ];
    for (text, why) in cases {
        std::fs::write(&path, text).unwrap();
        let said = unusable(dir.path());
        assert!(said.contains(why), "{why}: {said}");
        assert!(!said.contains("secret"), "{said}");
    }
    std::fs::write(&path, b"version = \xff\n").unwrap();
    assert!(unusable(dir.path()).contains("not text"));
}

/// A link at the name is not followed, and a directory, a pipe and an empty name aside are no
/// record. The read of a pipe does not wait for a writer.
#[cfg(unix)]
#[test]
fn a_link_a_directory_or_a_pipe_is_no_record() {
    let dir = state();
    let path = dir.path().join(FILE);
    let mut owed = Pending::default();
    owed.owe(Path::new("blocklists/x.txt"), [4; 32]);
    publish(dir.path(), &at(), &owed).unwrap();
    std::fs::rename(&path, dir.path().join("real.toml")).unwrap();
    std::os::unix::fs::symlink("real.toml", &path).unwrap();
    assert!(unusable(dir.path()).contains("link"));
    std::fs::remove_file(&path).unwrap();

    std::fs::create_dir(&path).unwrap();
    assert!(unusable(dir.path()).contains("not a regular file"));
    std::fs::remove_dir(&path).unwrap();

    // rustix has no `mknodat` on macOS, so the tool makes the pipe.
    let made = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");
    assert!(unusable(dir.path()).contains("not a regular file"));
}

/// The way out moves the record aside under the time in UTC, with a number where that name is
/// taken, whatever kind of entry it is, and says where. With no record it moves nothing.
#[cfg(unix)]
#[test]
fn a_record_is_set_aside_under_its_time() {
    let dir = state();
    assert_eq!(set_aside(dir.path(), UnixSeconds::new(0)).unwrap(), None);
    std::fs::write(dir.path().join(FILE), "damaged").unwrap();
    let first = set_aside(dir.path(), UnixSeconds::new(86_399))
        .unwrap()
        .unwrap();
    assert_eq!(
        first,
        dir.path()
            .join(format!("{FILE}.set-aside-19700101T235959Z"))
    );
    assert_eq!(std::fs::read(&first).unwrap(), b"damaged");
    std::fs::create_dir(dir.path().join(FILE)).unwrap();
    let second = set_aside(dir.path(), UnixSeconds::new(86_399))
        .unwrap()
        .unwrap();
    assert_eq!(
        second,
        dir.path()
            .join(format!("{FILE}.set-aside-19700101T235959Z.1"))
    );
    assert!(second.is_dir());
    assert!(matches!(Record::read(dir.path()), Record::Absent));
}

/// Two thousand inputs made from a record by truncation and by a byte flipped, and of random
/// bytes, from a fixed seed: none panics, and none reads as more lists than the record held.
#[test]
fn a_damaged_record_never_panics() {
    let dir = state();
    let mut owed = Pending::default();
    owed.owe(Path::new("blocklists/x.txt"), [5; 32]);
    owed.owe(Path::new("blocklists/y.txt"), [6; 32]);
    publish(dir.path(), &at(), &owed).unwrap();
    let path = dir.path().join(FILE);
    let good = std::fs::read(&path).unwrap();
    let mut seed: u64 = 0x5eed;
    let mut next = || {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        seed >> 33
    };
    for round in 0..2000 {
        let mut bytes = good.clone();
        match round % 3 {
            0 => bytes.truncate(usize::try_from(next()).unwrap() % good.len()),
            1 => {
                let at = usize::try_from(next()).unwrap() % bytes.len();
                bytes[at] ^= 1 << (next() % 8);
            }
            _ => {
                bytes = (0..next() % 300)
                    .map(|_| u8::try_from(next() % 256).unwrap())
                    .collect();
            }
        }
        std::fs::write(&path, &bytes).unwrap();
        match Record::read(dir.path()) {
            // A flip in a digest or a path can make a record of other lists that reads: the form
            // decides, and a record that names other bytes owes nothing that is there.
            Record::Kept(_, back) => assert!(back.len() <= 2, "{round}"),
            Record::Unusable(_) | Record::Unreadable(_) | Record::Absent => {}
        }
    }
}
