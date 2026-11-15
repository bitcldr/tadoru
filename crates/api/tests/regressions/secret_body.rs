//! The seeds of the fuzz target `secret_body`, written and replayed here, the replay of its
//! regressions, and the cases of the oracle (11.07 task 8a, review SR-P-004).

use std::path::PathBuf;

#[path = "../support/secret_body.rs"]
mod oracle;

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("secret_body")
}

/// Each seed, by its name, and the value that it must read to, or `None` for a refusal.
fn seeds() -> Vec<(&'static str, Vec<u8>, Option<&'static str>)> {
    let longest = format!("{{\"value\":\"{}\"}}", "a".repeat(1024));
    vec![
        ("plain", br#"{"value":"pass"}"#.to_vec(), Some("pass")),
        (
            "spaced",
            b" \n{ \"value\" :\t\"pass\" } \r\n".to_vec(),
            Some("pass"),
        ),
        (
            "escapes",
            br#"{"value":"a\"b\\c\/d\u00e9"}"#.to_vec(),
            Some("a\"b\\c/dé"),
        ),
        (
            "surrogates",
            br#"{"value":"\ud83d\ude00"}"#.to_vec(),
            Some("😀"),
        ),
        (
            "line-break",
            br#"{"value":"pass\nword"}"#.to_vec(),
            Some("pass\nword"),
        ),
        ("longest", longest.into_bytes(), None),
        ("empty", Vec::new(), None),
        ("array", br#"["pass"]"#.to_vec(), None),
        ("nested-array", br#"[["pass"]]"#.to_vec(), None),
        ("no-member", b"{}".to_vec(), None),
        (
            "duplicate",
            br#"{"value":"pass","value":"other"}"#.to_vec(),
            None,
        ),
        (
            "unknown-member",
            br#"{"value":"pass","other":1}"#.to_vec(),
            None,
        ),
        ("other-case", br#"{"Value":"pass"}"#.to_vec(), None),
        ("number", br#"{"value":1}"#.to_vec(), None),
        (
            "object-value",
            br#"{"value":{"value":"pass"}}"#.to_vec(),
            None,
        ),
        ("trailing", br#"{"value":"pass"} x"#.to_vec(), None),
        ("second-object", br#"{"value":"pass"}{}"#.to_vec(), None),
        ("truncated", br#"{"value":"pass"#.to_vec(), None),
        ("not-utf8", b"{\"value\":\"pa\xffss\"}".to_vec(), None),
        ("lone-surrogate", br#"{"value":"\ud83d"}"#.to_vec(), None),
    ]
}

/// The longest seed reads too: the rule of 1024 bytes is the route's, not the reader's.
fn longest() -> String {
    "a".repeat(1024)
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the
/// files. Each holds the oracle and reads to what it was written for.
#[test]
fn secret_body_seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for (name, bytes, value) in seeds() {
        oracle::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        let read = api::node_secrets::body::read(&bytes).ok();
        let wanted = match name {
            "longest" => Some(longest()),
            _ => value.map(str::to_owned),
        };
        assert_eq!(
            read.as_ref().map(|secret| secret.expose()),
            wanted.as_deref(),
            "{name}"
        );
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

/// The oracle tells a duplicate and a member of another name from the one member, which a
/// `serde_json::Map` does not. Break: read the object as a `serde_json::Value`.
#[test]
fn the_oracle_keeps_each_member() {
    assert_eq!(oracle::expected(br#"{"value":"a"}"#).as_deref(), Some("a"));
    assert_eq!(oracle::expected(br#"{"value":"a","value":"a"}"#), None);
    assert_eq!(oracle::expected(br#"{"value":"a","x":null}"#), None);
    assert_eq!(oracle::expected(br#"["value"]"#), None);
    assert_eq!(oracle::expected(br#"{"value":"a"} ]"#), None);
}

/// Every file under `regressions/secret_body/` holds the oracle. The target has found no crash,
/// so the directory holds no input, and this says so rather than passing on nothing.
#[test]
fn every_secret_body_regression_holds() {
    let dir = fuzz_dir("regressions");
    assert!(
        super::inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, bytes) in super::inputs(&dir) {
        if let Err(error) = oracle::check(&bytes) {
            panic!("{name}: {error}");
        }
    }
}
