//! Tests of the reader of the secret of `tadoru tsig add`: each form, the final line break, every
//! refusal, a terminal, and no byte of the input in any of its words.

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};

use super::*;

/// A marker that no fixed text of the command holds.
const MARKER: &[u8] = b"MARKER-7s1g-input";

/// A file in `dir` that holds `bytes`.
fn file(dir: &Path, bytes: &[u8]) -> PathBuf {
    let path = dir.join("secret");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn read(path: &Path, form: Form) -> Result<Vec<u8>, String> {
    let source = Source {
        path: path.to_path_buf(),
        form,
    };
    read_secret(&source, std::io::stdin().as_fd())
        .map(|octets| octets.expose().to_vec())
        .map_err(|stop| stop.text)
}

/// A secret of `length` octets that holds the marker, as base64.
fn marked(length: usize) -> Vec<u8> {
    let mut octets = MARKER.to_vec();
    octets.resize(length, b'x');
    octets
}

fn base64_of(octets: &[u8]) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .encode(octets)
        .into_bytes()
}

/// A refusal holds no byte of the input: not the marker, not its base64.
fn holds_none(text: &str) {
    let marker = String::from_utf8_lossy(MARKER);
    assert!(!text.contains(&*marker), "{text}");
    let encoded = String::from_utf8(base64_of(MARKER)).unwrap();
    assert!(!text.contains(&encoded[..12]), "{text}");
}

/// Base64 reads with no line break, with one `\n` and with one `\r\n`, and two line breaks are
/// one too many. Break: no trim, or a trim of every line break.
#[test]
fn base64_reads_with_one_final_line_break_removed() {
    let dir = tempfile::tempdir().unwrap();
    let octets = marked(32);
    for end in [&b""[..], b"\n", b"\r\n"] {
        let mut text = base64_of(&octets);
        text.extend_from_slice(end);
        assert_eq!(
            read(&file(dir.path(), &text), Form::Base64).unwrap(),
            octets
        );
    }
    let mut text = base64_of(&octets);
    text.extend_from_slice(b"\n\n");
    let refused = read(&file(dir.path(), &text), Form::Base64).unwrap_err();
    assert!(refused.contains("is not base64 of RFC 4648"), "{refused}");
}

/// Each base64 that the rule refuses: no padding, bits past the end, a digit outside the alphabet,
/// a space, too short and too long, and an input past the buffer. No refusal names a byte of it.
/// Break: a decoder that takes no padding, or a refusal that quotes the input.
#[test]
fn base64_refuses_each_text_off_the_rule_and_names_none_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let good = String::from_utf8(base64_of(&marked(32))).unwrap();
    let odd = String::from_utf8(base64_of(&marked(31))).unwrap();
    assert!(odd.ends_with("=="));
    let not_base64 = "is not base64 of RFC 4648 section 4 with its padding";
    for (text, words) in [
        (good.trim_end_matches('=').to_owned(), not_base64),
        // The last of 31 octets in `QR==` has bits past its end: `QQ==` is canonical.
        (format!("{}QR==", &odd[..odd.len() - 4]), not_base64),
        (format!("*{}", &good[1..]), not_base64),
        (format!("{good} "), not_base64),
        (
            String::from_utf8(base64_of(&marked(15))).unwrap(),
            "takes at least 16 octets, and the one in the secret file",
        ),
        (
            String::from_utf8(base64_of(&marked(513))).unwrap(),
            "takes at most 512 octets, and the one in the secret file",
        ),
        (
            "A".repeat(4000),
            "holds more than a secret of 512 octets takes",
        ),
    ] {
        let refused = read(&file(dir.path(), text.as_bytes()), Form::Base64).unwrap_err();
        assert!(
            refused.starts_with("nothing changed: ") && refused.contains(words),
            "{refused}"
        );
        holds_none(&refused);
    }
    // The longest base64 that the rule takes, 512 octets, reads.
    let longest = marked(512);
    assert_eq!(
        read(&file(dir.path(), &base64_of(&longest)), Form::Base64).unwrap(),
        longest
    );
}

/// A text is its UTF-8, with one final line break removed. Break: a text read as base64.
#[test]
fn a_text_is_its_octets() {
    let dir = tempfile::tempdir().unwrap();
    let text = "a long phrase that the peer also holds, é".as_bytes();
    for end in [&b""[..], b"\n", b"\r\n"] {
        let mut bytes = text.to_vec();
        bytes.extend_from_slice(end);
        assert_eq!(read(&file(dir.path(), &bytes), Form::Text).unwrap(), text);
    }
    assert_eq!(
        read(&file(dir.path(), &[b'x'; 512]), Form::Text).unwrap(),
        [b'x'; 512]
    );
    assert_eq!(
        read(&file(dir.path(), &[b'x'; 16]), Form::Text).unwrap(),
        [b'x'; 16]
    );
}

/// Each text that the rule refuses, with its words and no byte of it. Break: the NUL or the CR
/// check left out, or the length rule off by one.
#[test]
fn a_text_refuses_each_break_of_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let with = |inner: &[u8]| {
        let mut bytes = marked(20);
        bytes.extend_from_slice(inner);
        bytes.extend_from_slice(b"tail");
        bytes
    };
    for (bytes, words) in [
        (with(b"\0"), "holds a NUL"),
        (with(b"\n"), "holds a line break before its end"),
        (with(b"\r"), "holds a line break before its end"),
        (with(b"\xff"), "is not UTF-8"),
        (
            marked(15),
            "takes at least 16 octets, and the one in the secret file",
        ),
        (
            marked(513),
            "takes at most 512 octets, and the one in the secret file",
        ),
        (marked(515), "holds more than a secret of 512 octets takes"),
    ] {
        let refused = read(&file(dir.path(), &bytes), Form::Text).unwrap_err();
        assert!(
            refused.starts_with("nothing changed: ") && refused.contains(words),
            "{words}: {refused}"
        );
        holds_none(&refused);
    }
    // 513 octets with a final line break is still 513.
    let mut long = marked(513);
    long.push(b'\n');
    let refused = read(&file(dir.path(), &long), Form::Text).unwrap_err();
    assert!(refused.contains("has 513"), "{refused}");
}

/// A file that does not open says so with its path and the error of the system.
#[test]
fn a_file_that_does_not_open_names_its_path() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let refused = read(&missing, Form::Base64).unwrap_err();
    assert_eq!(
        refused,
        format!(
            "nothing changed: the secret file {} could not be opened: No such file or directory \
             (os error 2)",
            missing.display()
        )
    );
}

/// A pipe on standard input reads for `-`, and a terminal there, or at a path, is refused before
/// anything is read. Break: a terminal read as a pipe.
#[test]
fn standard_input_reads_a_pipe_and_refuses_a_terminal() {
    let source = |form| Source {
        path: PathBuf::from("-"),
        form,
    };
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    let mut writer = std::fs::File::from(writer);
    writer.write_all(b"a text of twenty octets\n").unwrap();
    drop(writer);
    assert_eq!(
        read_secret(&source(Form::Text), reader.as_fd())
            .unwrap()
            .expose()
            .to_vec(),
        b"a text of twenty octets"
    );

    let (_main, other) = terminal();
    let refused = read_secret(&source(Form::Base64), other.as_fd()).unwrap_err();
    assert_eq!(
        refused.text,
        "nothing changed: standard input is a terminal, and a secret is not typed where it can \
         show. Pipe it in, as in `tadoru tsig add NAME --secret-file - < old.key`"
    );
    let name = rustix::pty::ptsname(&_main, Vec::new()).unwrap();
    let at = Source {
        path: PathBuf::from(name.to_str().unwrap()),
        form: Form::Text,
    };
    let refused = read_secret(&at, std::io::stdin().as_fd()).unwrap_err();
    assert!(refused.text.contains("is a terminal"), "{}", refused.text);
}

/// A pseudoterminal: its main end and its other end.
fn terminal() -> (OwnedFd, OwnedFd) {
    use rustix::pty::OpenptFlags;
    let main = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .unwrap();
    rustix::pty::grantpt(&main).unwrap();
    rustix::pty::unlockpt(&main).unwrap();
    let name = rustix::pty::ptsname(&main, Vec::new()).unwrap();
    let other = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    (main, other)
}

/// No `Debug` of the types of the command holds a byte of a secret: not the secret that a file
/// gave, in either form, not its source, and not the command line that names the file. Break: a
/// derived `Debug` on `GivenSecret`.
#[test]
fn no_debug_holds_a_secret() {
    use clap::Parser as _;

    #[derive(clap::Parser, Debug)]
    struct Line {
        #[command(subcommand)]
        what: crate::cli::TsigCommand,
    }

    let dir = tempfile::tempdir().unwrap();
    let octets = marked(40);
    for (form, bytes) in [
        (Form::Text, octets.clone()),
        (Form::Base64, base64_of(&octets)),
    ] {
        let path = file(dir.path(), &bytes);
        let source = Source {
            path: path.clone(),
            form,
        };
        let given = read_secret(&source, std::io::stdin().as_fd()).unwrap();
        assert_eq!(given.expose(), &octets[..]);
        let shown = format!("{given:?} {source:?}");
        assert_eq!(format!("{given:?}"), "GivenSecret(<40 octets>)");
        holds_none(&shown);
        let flag = match form {
            Form::Text => "--secret-text-file",
            Form::Base64 => "--secret-file",
        };
        let line = Line::try_parse_from(["tsig", "add", "x.example", flag, path.to_str().unwrap()])
            .unwrap();
        holds_none(&format!("{line:?}"));
    }
}
