//! Tests of the reader of an answer: each closed word read in
//! place, and a fixed refusal of a word that this command does not know, of an escape, and of a
//! value of the wrong type, in each field.
//!
//! No test here can see the memory of the parser. So the tests hold the refusal path, and one test
//! holds the shape of the code: no error of the parser goes up with `?` or into a `format!`.

use super::*;

const MARKER: &str = "MARKER-r3p1";
/// The marker written with an escape, as a process that escapes it on purpose sends it.
const ESCAPED: &str = "MARKER-r3p\\u0031";

fn list_with(entry: &str) -> String {
    format!(r#"{{"secrets":[{entry}]}}"#)
}

/// The words of the server read as this command's own: a full list, a change, a problem.
#[test]
fn the_words_of_the_server_read() {
    let listed = list_with(
        r#"{"name":"tls_pkcs12_password","set":true,"readable":true,"changed_at":1763100000},{"name":"outbound_proxy_password","set":true,"readable":false,"reason":"wrong_mode"}"#,
    );
    assert_eq!(
        entries(listed.as_bytes()),
        Some(vec![
            Listed {
                secret: ListedSecret::TlsPkcs12Password,
                state: ListedState::Set {
                    changed_at: Some(UnixSeconds::new(1_763_100_000)),
                },
            },
            Listed {
                secret: ListedSecret::OutboundProxyPassword,
                state: ListedState::Unreadable(ListedFault::File(SecretFault::WrongMode)),
            },
        ])
    );
    assert_eq!(
        changed(br#"{"reload":"failed","reason":"moved"}"#),
        Some(Reload::Failed(Some(Failure::Moved)))
    );
    assert_eq!(changed(br#"{"reload":"none"}"#), Some(Reload::None));
    assert_eq!(
        kind(br#"{"type":"/problems/secret-uncertain","detail":"x"}"#),
        Some(Kind::Uncertain)
    );
    assert_eq!(kind(br#"{"type":"/problems/another"}"#), Some(Kind::Other));
    // Fields that do not fit one another are no state of a secret.
    for odd in [
        r#""set":false,"readable":false,"reason":"link""#,
        r#""set":true,"readable":false"#,
        r#""set":true,"readable":true,"reason":"link""#,
    ] {
        let listed = list_with(&format!(r#"{{"name":"tsig_keys",{odd}}}"#));
        assert_eq!(entries(listed.as_bytes()), None, "{odd}");
    }
    let newer = list_with(r#"{"name":"a_newer_name","set":false,"readable":true}"#);
    assert_eq!(names(newer.as_bytes()), Some(vec!["a_newer_name"]));
}

/// A word that this command does not know, the marker with an escape, and a value of the wrong
/// type are each refused, in each field of each answer. Break: read a word with the derive of an
/// enum, or let an escape through.
#[test]
fn an_unknown_word_or_an_escape_in_any_field_is_refused() {
    for bad in [
        format!("\"{MARKER}\""),
        format!("\"{ESCAPED}\""),
        format!("[\"{MARKER}\"]"),
        String::from("1.5"),
    ] {
        let fields = [
            format!(r#"{{"name":{bad},"set":true,"readable":true}}"#),
            format!(r#"{{"name":"tls_pkcs12_password","set":{bad},"readable":true}}"#),
            format!(r#"{{"name":"tls_pkcs12_password","set":true,"readable":{bad}}}"#),
            format!(
                r#"{{"name":"tls_pkcs12_password","set":true,"readable":true,"changed_at":{bad}}}"#
            ),
            format!(
                r#"{{"name":"tls_pkcs12_password","set":true,"readable":false,"reason":{bad}}}"#
            ),
        ];
        for entry in &fields {
            let listed = list_with(entry);
            assert_eq!(entries(listed.as_bytes()), None, "{listed}");
        }
        // The names alone read any plain word, and nothing else.
        let named = list_with(&fields[0]);
        let read = names(named.as_bytes());
        assert!(
            read.is_none() || read == Some(vec![MARKER]),
            "{named}: {read:?}"
        );
        for body in [
            format!(r#"{{"reload":{bad}}}"#),
            format!(r#"{{"reload":"failed","reason":{bad}}}"#),
        ] {
            assert_eq!(changed(body.as_bytes()), None, "{body}");
        }
        // A type that this command does not know is a problem of another kind, in fixed words.
        let problem = format!(r#"{{"type":{bad}}}"#);
        let read = kind(problem.as_bytes());
        assert!(
            matches!(read, None | Some(Kind::Other)),
            "{problem}: {read:?}"
        );
    }
}

/// A backslash anywhere in an answer refuses it whole, before the parser sees it: also in a field
/// that this command does not read, such as the `detail` of a problem. Break: scan only the words.
#[test]
fn a_backslash_anywhere_refuses_the_answer() {
    assert_eq!(plain(br#"{"detail":"a\"b"}"#), None);
    assert_eq!(
        kind(br#"{"type":"/problems/busy","detail":"MARKER-r3\u0070"}"#),
        None
    );
    assert_eq!(changed(br#"{"reload":"none","other":"\"}"#), None);
    assert_eq!(names(br#"{"secrets":[],"x":"\n"}"#), None);
    assert_eq!(plain(b"\xff"), None);
    assert_eq!(plain(br#"{"type":"x"}"#), Some(r#"{"type":"x"}"#));
}

/// Every word of the list reads as its fault, so a list of a server of this release always
/// reads. Break: drop a fault from `FAULTS`.
#[test]
fn every_fault_of_the_list_reads() {
    let every = |fault: SecretFault| match fault {
        SecretFault::Link
        | SecretFault::HardLink
        | SecretFault::NotAFile
        | SecretFault::WrongOwner
        | SecretFault::WrongMode
        | SecretFault::Empty
        | SecretFault::TooLarge
        | SecretFault::NotUtf8
        | SecretFault::BadCharacter
        | SecretFault::Unread
        | SecretFault::DirectoryLink
        | SecretFault::DirectoryNotADirectory
        | SecretFault::DirectoryWrongOwner
        | SecretFault::DirectoryWrongMode
        | SecretFault::DirectoryUnread
        | SecretFault::Unsettled => fault,
    };
    for fault in FAULTS {
        if let ListedFault::File(fault) = fault {
            every(fault);
        }
        assert_eq!(super::fault(fault.word()), Some(fault));
    }
    let mut words: Vec<&str> = FAULTS.iter().map(|fault| fault.word()).collect();
    words.sort_unstable();
    words.dedup();
    assert_eq!(words.len(), FAULTS.len());
}

/// The shape of the code that reads an answer: each parse of `serde_json` in the reader ends in
/// `.ok()`, so its error is dropped unread, and neither the reader nor the commands over the socket
/// pass an error of the parser up with `?` or put one in a `format!`. Break: write
/// `serde_json::from_str(..)?` or `.map_err(|error| format!("{error}"))` in the reader.
#[test]
fn no_error_of_the_parser_is_kept_or_shown() {
    let reader = include_str!("../secret/reply.rs");
    let code = reader.split("#[cfg(test)]").next().unwrap();
    let parses: Vec<&str> = code
        .lines()
        .filter(|line| line.contains("serde_json::"))
        .filter(|line| !line.trim_start().starts_with("use "))
        .collect();
    assert_eq!(parses.len(), 3, "{parses:?}");
    for line in parses {
        assert!(
            line.trim_end().ends_with(".ok()?;") || line.trim_end().ends_with(".ok()"),
            "{line}"
        );
    }
    let online = include_str!("../secret/online.rs");
    let online = online.split("#[cfg(test)]").next().unwrap();
    assert!(
        !online.contains("serde_json"),
        "online reads an answer only through reply"
    );
    assert!(!code.contains("map_err"), "the reader keeps no error");
    assert!(!code.contains("format!"), "the reader builds no text");
}
