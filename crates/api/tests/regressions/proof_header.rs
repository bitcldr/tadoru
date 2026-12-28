//! The seeds of the fuzz target `proof_header`, written and replayed here, and the replay of its regressions.

use std::path::PathBuf;

#[path = "../support/proof_header.rs"]
mod oracle;

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("proof_header")
}

fn json(text: &str) -> Vec<u8> {
    [b"\x01", text.as_bytes()].concat()
}

/// Each seed, by its name, and whether it is a proof.
fn seeds() -> Vec<(&'static str, Vec<u8>, bool)> {
    let raw = |tail: &str| {
        let mut data = vec![0];
        data.extend(oracle::encode(br#"{"password":"a"}"#));
        data.extend_from_slice(tail.as_bytes());
        data
    };
    vec![
        ("password", json(r#"{"password":"a long one"}"#), true),
        (
            "with-code",
            json(r#"{"password":"a","code":"123 456"}"#),
            true,
        ),
        (
            "null-code",
            json(r#"{"code":null,"password":"\u00e9\ud83d\ude00"}"#),
            true,
        ),
        ("blanks", json(" {\n\"password\" : \"\" } "), true),
        ("no-password", json(r#"{"code":"123456"}"#), false),
        ("twice", json(r#"{"password":"a","password":"b"}"#), false),
        (
            "other-member",
            json(r#"{"password":"a","user":"b"}"#),
            false,
        ),
        ("number", json(r#"{"password":1}"#), false),
        ("array", json(r#"["a","123456"]"#), false),
        ("two-values", json(r#"{"password":"a"}{}"#), false),
        (
            "not-utf8",
            [b"\x01{\"password\":\"", &b"\xff\"}"[..]].concat(),
            false,
        ),
        ("raw", raw(""), true),
        ("padding", raw("=="), false),
        ("one-letter-more", raw("AAA"), false),
        ("loose-bits", b"\x00e30B".to_vec(), false),
        ("empty", vec![0], false),
    ]
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the files. Break: the
/// reader takes a list for an object.
#[test]
fn proof_header_seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for (name, bytes, reads) in seeds() {
        oracle::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        let value = oracle::value(&bytes).expect("a seed has a first octet");
        assert_eq!(oracle::expected(&value), reads, "{name}");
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

/// Every file under `regressions/proof_header/` holds the oracle. The target found no crash yet, so the directory
/// holds no input, and this says so rather than passing on nothing.
#[test]
fn every_proof_header_regression_holds() {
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
