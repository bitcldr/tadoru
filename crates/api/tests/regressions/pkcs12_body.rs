//! The seeds of the fuzz target `pkcs12_body`, written and replayed here, the replay of its
//! regressions, and the cases of the oracle.

use std::path::PathBuf;

use api::node_pkcs12::body::Unread;

#[path = "../support/pkcs12_body.rs"]
mod oracle;

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("pkcs12_body")
}

/// What a seed must read to: the path and the password, or the refusal.
type Wanted = Result<(String, String), Unread>;

fn read(file: &str, password: &str) -> Wanted {
    Ok((file.to_owned(), password.to_owned()))
}

/// Each seed, by its name, and what it must read to. Each password is sent with escapes too, so
/// the fuzzer starts from the bodies that the fixed reader decodes.
fn seeds() -> Vec<(&'static str, Vec<u8>, Wanted)> {
    let longest = "p".repeat(oracle::PASSWORD_LONGEST);
    let path = format!("/{}", "f".repeat(oracle::FILE_LONGEST - 1));
    vec![
        (
            "plain",
            br#"{"file":"/srv/tls.p12","password":"pass"}"#.to_vec(),
            read("/srv/tls.p12", "pass"),
        ),
        (
            "reversed-spaced",
            b" \n{ \"password\" :\t\"pass\" , \"file\" : \"/a\" } \r\n".to_vec(),
            read("/a", "pass"),
        ),
        (
            "escapes",
            br#"{"file":"/a\/b","password":"a\"b\\c\/d\u00e9\b\f\t"}"#.to_vec(),
            read("/a/b", "a\"b\\c/d\u{e9}\u{8}\u{c}\t"),
        ),
        (
            "surrogates",
            br#"{"file":"/a","password":"\ud83d\ude00 \u00C9"}"#.to_vec(),
            read("/a", "\u{1f600} \u{c9}"),
        ),
        (
            "escaped-names",
            br#"{"fil\u0065":"/a","pass\u0077ord":"p"}"#.to_vec(),
            read("/a", "p"),
        ),
        (
            "line-break",
            br#"{"file":"/a","password":"pass\nword"}"#.to_vec(),
            read("/a", "pass\nword"),
        ),
        (
            "empty-strings",
            br#"{"file":"","password":""}"#.to_vec(),
            read("", ""),
        ),
        (
            "longest",
            format!(r#"{{"file":"{path}","password":"{longest}"}}"#).into_bytes(),
            read(&path, &longest),
        ),
        (
            "password-too-long",
            format!(r#"{{"file":"/a","password":"{longest}p"}}"#).into_bytes(),
            Err(Unread::PasswordTooLong),
        ),
        (
            "password-too-long-cut",
            format!(r#"{{"password":"{longest}pp"#).into_bytes(),
            Err(Unread::PasswordTooLong),
        ),
        (
            "file-too-long",
            format!(r#"{{"password":"p","file":"{path}f"}}"#).into_bytes(),
            Err(Unread::FileTooLong),
        ),
        ("empty", Vec::new(), Err(Unread::Unreadable)),
        ("empty-object", b"{}".to_vec(), Err(Unread::Unreadable)),
        (
            "array",
            br#"["/a","pass"]"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "no-password",
            br#"{"file":"/a"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "no-file",
            br#"{"password":"pass"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "duplicate-password",
            br#"{"file":"/a","password":"pass","password":"other"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "duplicate-file",
            br#"{"file":"/a","file":"/a","password":"pass"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "unknown-member",
            br#"{"file":"/a","password":"pass","value":"x"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "other-case",
            br#"{"file":"/a","Password":"pass"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "number",
            br#"{"file":"/a","password":1234}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "null",
            br#"{"file":null,"password":"pass"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "object-value",
            br#"{"file":"/a","password":{"password":"pass"}}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "trailing",
            br#"{"file":"/a","password":"pass"} x"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "trailing-comma",
            br#"{"file":"/a","password":"pass",}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "second-object",
            br#"{"file":"/a","password":"pass"}{}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "truncated",
            br#"{"file":"/a","password":"pass"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "not-utf8",
            b"{\"file\":\"/a\",\"password\":\"pa\xffss\"}".to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "lone-surrogate",
            br#"{"file":"/a","password":"\ud83d"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "control",
            b"{\"file\":\"/a\",\"password\":\"pa\x01ss\"}".to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "unknown-escape",
            br#"{"file":"/a","password":"pa\qss"}"#.to_vec(),
            Err(Unread::Unreadable),
        ),
        (
            "form-feed",
            b"{\"file\":\"1/a\",\"password\":\"pass\"\x0c}".to_vec(),
            Err(Unread::Unreadable),
        ),
        // Both members past their bounds: the reader names the first, in either order.
        (
            "both-long-file-first",
            format!(r#"{{"file":"{path}ff","password":"{longest}p"}}"#).into_bytes(),
            Err(Unread::FileTooLong),
        ),
        (
            "both-long-password-first",
            format!(r#"{{"password":"{longest}p","file":"{path}ff"}}"#).into_bytes(),
            Err(Unread::PasswordTooLong),
        ),
        // Long bodies with a fault and no member past its bound are unreadable, not too long.
        ("long-blanks", vec![b' '; 1038], Err(Unread::Unreadable)),
        (
            "long-unknown-member",
            format!(r#"{{"other":"{longest}pp"}}"#).into_bytes(),
            Err(Unread::Unreadable),
        ),
        (
            "long-after-a-fault",
            format!(r#"{{"file":1,"password":"{longest}pp"}}"#).into_bytes(),
            Err(Unread::Unreadable),
        ),
        (
            "longest-then-bad-escape",
            format!("\n\n{{\"password\":\"{longest}\\q\"}}").into_bytes(),
            Err(Unread::Unreadable),
        ),
        // A password that passes its bound before a fault is too long: the fault is not read.
        (
            "long-then-bad-escape",
            format!("\n\n{{\"password\":\"{longest}p\\q\"}}").into_bytes(),
            Err(Unread::PasswordTooLong),
        ),
        (
            "long-then-control",
            format!("{{\"file\":\"/a\",\"password\":\"{longest}p\u{1}\"}}").into_bytes(),
            Err(Unread::PasswordTooLong),
        ),
        (
            "long-escape-passes",
            format!(r#"{{"password":"{longest}\u00e9","file":"/a"}}"#).into_bytes(),
            Err(Unread::PasswordTooLong),
        ),
        (
            "long-not-utf8",
            [
                &b"{\"file\":\"/a\",\"password\":\"\xff"[..],
                longest.as_bytes(),
                b"\"}",
            ]
            .concat(),
            Err(Unread::PasswordTooLong),
        ),
        // A byte past ASCII as a digit of `\u` is a fault before the long text after it.
        (
            "not-ascii-digit-before-long",
            [
                &b"{\"file\":\"/a\",\"password\":\"\\u\x8e\x8e\x8e\x8e"[..],
                longest.as_bytes(),
                b"p\"}",
            ]
            .concat(),
            Err(Unread::Unreadable),
        ),
        // A text that is not UTF-8 ends before the long password, so it is the first fault.
        (
            "not-utf8-before-long",
            [
                &b"{\"file\":\"/\xff\",\"password\":\""[..],
                longest.as_bytes(),
                b"p\"}",
            ]
            .concat(),
            Err(Unread::Unreadable),
        ),
    ]
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the
/// files. Each holds the oracle and reads to what it was written for.
#[test]
fn pkcs12_body_seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for (name, bytes, wanted) in seeds() {
        oracle::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(oracle::wanted(&bytes), Ok(wanted.clone()), "{name}");
        let read = api::node_pkcs12::body::read(&bytes)
            .map(|body| (body.file.clone(), body.password.expose().to_owned()));
        assert_eq!(read, wanted, "{name}");
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &bytes).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(bytes),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p api seeds"
        );
    }
}

/// The oracle keeps each member, so it tells a duplicate and a member of another name from the two
/// members, which a `serde_json::Map` does not, and it refuses each value that is not a string.
/// Break: read the object as a `serde_json::Map`.
#[test]
fn the_oracle_keeps_each_member() {
    let both = Ok(Ok((String::from("/a"), String::from("p"))));
    assert_eq!(oracle::wanted(br#"{"file":"/a","password":"p"}"#), both);
    assert_eq!(oracle::wanted(br#" {"password":"p","file":"/a"} "#), both);
    for body in [
        &br#"{"file":"/a","password":"p","password":"p"}"#[..],
        br#"{"file":"/a","password":"p","x":null}"#,
        br#"{"file":"/a","password":["p"]}"#,
        br#"{"file":"/a"}"#,
        br#"["file","password"]"#,
        br#"{"file":"/a","password":"p"} ]"#,
    ] {
        assert_eq!(
            oracle::wanted(body),
            Ok(Err(Unread::Unreadable)),
            "{}",
            body.escape_ascii()
        );
    }
}

/// The input that the fuzzer found in the oracle, under `regressions/`: a byte past ASCII as a digit
/// of `\u`, then a password past its bound. The escape is the first fault, so the body is
/// unreadable. Break: read each byte past ASCII as the hex digit `a` in the walk.
#[test]
fn a_digit_past_ascii_is_a_fault_before_the_bound() {
    let bytes = std::fs::read(fuzz_dir("regressions").join("not-ascii-digit-then-long"))
        .expect("the regression file");
    assert_eq!(oracle::wanted(&bytes), Ok(Err(Unread::Unreadable)));
    oracle::check(&bytes).unwrap_or_else(|error| panic!("{error}"));
}

/// Each answer of the reader holds nothing of the input that the route does not take: a refusal
/// prints its name alone, and a body that reads prints `<redacted>` for its password. Break: print
/// the password in the `Debug` of the body.
#[test]
fn each_answer_holds_nothing_of_the_input() {
    let body = api::node_pkcs12::body::read(br#"{"file":"/a","password":"hunter2"}"#);
    assert!(oracle::holds_nothing(&body).is_ok());
    assert!(!format!("{body:?}").contains("hunter2"));
    for refusal in [
        Unread::Unreadable,
        Unread::PasswordTooLong,
        Unread::FileTooLong,
    ] {
        assert!(oracle::holds_nothing(&Err(refusal)).is_ok(), "{refusal:?}");
    }
}

/// Every file under `regressions/pkcs12_body/` holds the oracle. The input that the fuzzer found
/// under a planted break is the seed `form-feed`.
#[test]
fn every_pkcs12_body_regression_holds() {
    let dir = fuzz_dir("regressions");
    for (name, bytes) in super::inputs(&dir) {
        if let Err(error) = oracle::check(&bytes) {
            panic!("{name}: {error}");
        }
    }
}
