//! Tests of the two options of `zone create` for a secondary zone over TLS or QUIC,
//! `--primary-pin` and `--primary-client-certificate`: how they read, the body that they make,
//! the refusals before a request, and no byte of a pin in a refusal. Each test names its break.

use crate::cli::tests::{fake_roots, fake_server_of, http};

use super::{CreateKind, Xot, ZoneCommand};

/// A pin that reads: the last character of 43 carries four bits, so its two low bits are zero.
const PIN: &str = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=";
/// A second pin that reads.
const OTHER: &str = "Rk3dXJ9a2yQe6LwT3rR1uH5pZcVnPs8mN2v8w1b4k5Q=";
const TLS: &str = "tls://ns1.corp.example (10.0.0.53)";

fn parsed(words: &[&str]) -> Result<ZoneCommand, clap::Error> {
    use clap::Parser as _;
    let args = crate::Args::try_parse_from(["tadoru", "zone"].iter().chain(words))?;
    match args.command {
        Some(crate::Command::Zone { what }) => Ok(what),
        other => panic!("{words:?} is not zone: {other:?}"),
    }
}

fn json_of(request: &str) -> serde_json::Value {
    serde_json::from_str(&request[request.find("\r\n\r\n").unwrap() + 4..]).unwrap()
}

fn created() -> String {
    http(
        "201 Created",
        "Content-Type: application/json\r\n",
        r#"{"revision": 9, "command": "create-zone-corp", "zone": "corp"}"#,
    )
}

fn xot(pins: &[&str], certificate: bool) -> Xot {
    Xot {
        pins: pins.iter().map(|pin| (*pin).to_owned()).collect(),
        certificate,
    }
}

/// The options read: each `--primary-pin` in the order given, and the flag, with none by default.
/// Break: `--primary-pin` reads one value only, or the flag defaults to true.
#[test]
fn the_options_are_read() {
    let ZoneCommand::Create {
        primary_pins,
        primary_client_certificate,
        ..
    } = parsed(&[
        "create",
        "corp",
        "--name",
        "corp.example",
        "--kind",
        "secondary",
        "--primary",
        TLS,
        "--primary-pin",
        PIN,
        "--primary-pin",
        OTHER,
        "--primary-client-certificate",
    ])
    .unwrap()
    else {
        panic!("not a create");
    };
    assert_eq!(primary_pins, [PIN, OTHER]);
    assert!(primary_client_certificate);
    let ZoneCommand::Create {
        primary_pins,
        primary_client_certificate,
        ..
    } = parsed(&["create", "lab", "--name", "lab.test"]).unwrap()
    else {
        panic!("not a create");
    };
    assert!(primary_pins.is_empty() && !primary_client_certificate);
}

/// The body carries `primary_pins` in the order given and `primary_client_certificate: true`
/// where the options are given, and neither key where they are not: never `null`, `[]` or `false`,
/// which the server refuses for plain primaries. Break: send `false` or `[]` by default.
#[test]
fn the_body_carries_the_keys_that_were_given_and_no_other() {
    let primaries = [String::from(TLS)];
    for (given, wanted) in [
        (
            xot(&[PIN, OTHER], true),
            serde_json::json!({"id": "corp", "name": "corp.example", "kind": "secondary",
                "primaries": [TLS], "primary_pins": [PIN, OTHER],
                "primary_client_certificate": true}),
        ),
        (
            xot(&[PIN], false),
            serde_json::json!({"id": "corp", "name": "corp.example", "kind": "secondary",
                "primaries": [TLS], "primary_pins": [PIN]}),
        ),
        (
            xot(&[], true),
            serde_json::json!({"id": "corp", "name": "corp.example", "kind": "secondary",
                "primaries": [TLS], "primary_client_certificate": true}),
        ),
        (
            xot(&[], false),
            serde_json::json!({"id": "corp", "name": "corp.example", "kind": "secondary",
                "primaries": [TLS]}),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server_of(dir.path(), |_| created());
        let said = super::create_secondary_over(
            &fake_roots(dir.path()),
            "corp",
            "corp.example",
            &primaries,
            &given,
        )
        .unwrap();
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(json_of(&requests[0]), wanted);
        assert_eq!(
            said.contains("tadoru transfer identity"),
            given.certificate,
            "{said}"
        );
    }
}

/// A secondary catalog zone sends neither key, and the options are refused for it before a
/// request. Break: `post_copy` sends the options for every kind.
#[test]
fn a_secondary_catalog_zone_takes_neither_option() {
    let primaries = [String::from(TLS)];
    let said = xot(&[PIN], false)
        .checked(CreateKind::SecondaryCatalog, &primaries)
        .unwrap_err();
    assert!(
        said.contains("--primary-pin is for a secondary zone"),
        "{said}"
    );
}

/// Each refusal before a request, with its words, and no byte of a pin in any of them. A pin whose
/// last character sets the pad bits, one that is short, unpadded, in the URL alphabet, or of 31
/// octets, a ninth pin, a kind other than secondary, and a plain primary beside an option, alone
/// or in a mix. Break: check no pad bits (`from_text` in place of a length check), or let a kind
/// other than secondary through.
#[test]
fn the_refusals_come_before_a_request_and_repeat_no_pin() {
    let tls = [String::from(TLS)];
    let secondary = CreateKind::Secondary;
    let bad = [
        // The last character before the padding sets one of the two bits that must be zero.
        "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs9=",
        "MARKER-PIN-SHORT",
        "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8",
        "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnP-8=",
        "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPw==",
    ];
    for pin in bad {
        let said = xot(&[pin], false).checked(secondary, &tls).unwrap_err();
        assert!(
            said.contains("--primary-pin takes the SHA-256"),
            "{pin}: {said}"
        );
        assert!(!said.contains(pin) && !said.contains("MARKER"), "{said}");
    }
    let nine = vec![PIN; 9];
    let said = xot(&nine, false).checked(secondary, &tls).unwrap_err();
    assert!(said.contains("at most 8 pins"), "{said}");
    for kind in [
        CreateKind::Primary,
        CreateKind::SecondaryCatalog,
        CreateKind::Catalog,
        CreateKind::LocalRoot,
    ] {
        let said = xot(&[PIN], false).checked(kind, &tls).unwrap_err();
        assert!(said.contains("is for a secondary zone"), "{said}");
        let said = xot(&[], true).checked(kind, &tls).unwrap_err();
        assert!(
            said.starts_with("--primary-client-certificate is for a secondary zone"),
            "{said}"
        );
    }
    let plain = [String::from("10.0.0.53")];
    let mixed = [String::from(TLS), String::from("10.0.0.54")];
    let other_scheme = [String::from("http://ns1.corp.example")];
    for primaries in [&plain[..], &mixed[..], &other_scheme[..]] {
        for given in [xot(&[PIN], false), xot(&[], true)] {
            let said = given.checked(secondary, primaries).unwrap_err();
            assert!(
                said.contains("every --primary to be of the form tls://"),
                "{said}"
            );
        }
    }
    xot(&[PIN, OTHER], true).checked(secondary, &tls).unwrap();
    xot(&[], false).checked(secondary, &plain).unwrap();
    xot(&[], false).checked(CreateKind::Primary, &[]).unwrap();
}

/// Through the command, a refused option sends no request and a good one sends one request with the
/// keys. Break: the check runs after the request.
#[test]
fn the_command_checks_before_it_asks() {
    let run = |words: &[&str]| {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server_of(dir.path(), |_| created());
        let command = parsed(words).unwrap();
        let roots = fake_roots(dir.path());
        let code = super::zone(command, || Ok(roots));
        let requests = seen.lock().unwrap().clone();
        (format!("{code:?}"), requests)
    };
    let (code, requests) = run(&[
        "create",
        "corp",
        "--name",
        "corp.example",
        "--primary-pin",
        PIN,
    ]);
    assert!(requests.is_empty(), "{requests:?}");
    assert!(code.contains('1'), "{code}");
    let (code, requests) = run(&[
        "create",
        "corp",
        "--name",
        "corp.example",
        "--kind",
        "secondary",
        "--primary",
        TLS,
        "--primary-pin",
        PIN,
        "--primary-client-certificate",
    ]);
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(code.contains('0'), "{code}");
    assert_eq!(
        json_of(&requests[0])["primary_pins"],
        serde_json::json!([PIN])
    );
}

/// A refusal of the server for a pin keeps its words. Break: the create drops the words of the
/// problem.
#[test]
fn a_refusal_of_the_server_names_the_place() {
    let dir = tempfile::tempdir().unwrap();
    let _ = fake_server_of(dir.path(), |_| {
        http(
            "422 Unprocessable Entity",
            "Content-Type: application/problem+json\r\n",
            r#"{"type":"/problems/invalid-zone","title":"t","detail":"primary_pins[1]: a pin does not read"}"#,
        )
    });
    let said = super::create_secondary_over(
        &fake_roots(dir.path()),
        "corp",
        "corp.example",
        &[String::from(TLS)],
        &xot(&[PIN], false),
    )
    .unwrap_err();
    assert!(
        said.contains("primary_pins[1]: a pin does not read"),
        "{said}"
    );
}

/// A value that starts with a hyphen, such as a key that was pasted at the wrong place, is the
/// value of `--primary-pin`, so clap does not print it as an unknown flag: it parses, and the
/// check refuses it with words that repeat none of it. Break: drop `allow_hyphen_values`, which
/// makes clap print the whole value in its error.
#[test]
fn a_pasted_key_is_a_value_that_the_check_refuses_without_repeating_it() {
    let pasted = "-----BEGIN PRIVATE KEY-----\nMARKER";
    let ZoneCommand::Create { primary_pins, .. } = parsed(&[
        "create",
        "corp",
        "--name",
        "corp.example",
        "--kind",
        "secondary",
        "--primary",
        TLS,
        "--primary-pin",
        pasted,
    ])
    .unwrap_or_else(|error| panic!("a value, not a flag: {error}")) else {
        panic!("not a create");
    };
    assert_eq!(primary_pins, [pasted]);
    let said = xot(&[pasted], false)
        .checked(CreateKind::Secondary, &[String::from(TLS)])
        .unwrap_err();
    assert!(said.contains("--primary-pin takes the SHA-256"), "{said}");
    assert!(
        !said.contains("MARKER") && !said.contains("PRIVATE"),
        "{said}"
    );
}
