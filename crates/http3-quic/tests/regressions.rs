//! The seeds of the fuzz targets `frame_read` and `head_read`, written and held here, every input
//! that ever failed them, replayed, and a sweep of streams made of pieces of frames, through the
//! oracle of `tests/support/frame_read.rs` (ADR-367) and the rules of `tests/support/head_read.rs`
//! (ADR-369).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

#[path = "support/frame_read.rs"]
mod frame_read;

#[path = "support/head_read.rs"]
mod head_read;

fn fuzz_dir(kind: &str) -> PathBuf {
    fuzz_dir_of(kind, "frame_read")
}

/// The directory of `kind`, seeds or regressions, of the fuzz target `target`.
fn fuzz_dir_of(kind: &str, target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join(target)
}

/// Every input file of `dir`, in a stable order, the README left out.
fn inputs(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !path.is_file()
            || name.starts_with('.')
            || path.extension().is_some_and(|extension| extension == "md")
        {
            continue;
        }
        found.push((name, std::fs::read(&path).unwrap()));
    }
    found.sort();
    found
}

/// A request stream (first octet 0) or a unidirectional one (1), each read cut to `cut`.
fn input(kind: u8, cut: u8, stream: &[u8]) -> Vec<u8> {
    [[kind, cut].as_slice(), stream].concat()
}

/// The seeds, by name: the cases of the rules, each read whole and in cut reads.
fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let request = [
        [0x01, 0x03, 0xa1, 0xa2, 0xa3].as_slice(),
        &[0x00, 0x40, 0x05, 1, 2, 3, 4, 5],
        &[0x00, 0x00],
        &[0x21, 0xc0, 0, 0, 0, 0, 0, 0, 0x02, 0xb1, 0xb2],
        &[0x01, 0x01, 0xc1],
    ]
    .concat();
    let padded = [
        0x00, 0x04, 0x00, 0x0d, 0x0a, 0x00, 0x21, 0xc0, 0, 0, 0, 0x40, 0, 0, 0,
    ];
    let mut long = vec![0x01, 0x80, 0x00, 0x44, 0x01];
    long.extend([0; 64]);
    let mut raw = vec![0x02];
    raw.extend(vec![0; 16 * 1024 + 1]);
    vec![
        ("request", input(0, 0, &request)),
        ("request-cut", input(0, 1, &request)),
        ("control-padded", input(1, 0, &padded)),
        ("control-padded-cut", input(1, 1, &padded)),
        ("headers-long", input(0, 0, &long)),
        ("webtransport", input(0, 0, &[0x40, 0x41, 0x00])),
        ("goaway-empty", input(1, 0, &[0x00, 0x07, 0x00])),
        ("qpack-past-life", input(1, 200, &raw)),
        ("cut-in-a-head", input(0, 0, &[0x00, 0xc0, 0, 0])),
        ("empty", input(1, 0, &[])),
    ]
}

/// The seeds: written where `TADORU_WRITE_FUZZ_SEEDS` is set, else held to the files, and each
/// holds the oracle.
#[test]
fn frame_read_seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    for (name, bytes) in seeds() {
        let path = dir.join(name);
        if write {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "{name}: run TADORU_WRITE_FUZZ_SEEDS=1"
        );
        frame_read::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
    let names: Vec<String> = seeds().iter().map(|(name, _)| (*name).to_owned()).collect();
    for (name, _) in inputs(&dir) {
        assert!(names.contains(&name), "a seed file with no seed: {name}");
    }
}

#[test]
fn every_regression_of_frame_read_holds() {
    for (name, bytes) in inputs(&fuzz_dir("regressions")) {
        frame_read::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

/// Streams made of pieces that the rules care about, in an order and with cuts from a fixed
/// generator, held to the oracle.
#[test]
fn a_sweep_of_streams_holds_the_oracle() {
    let pieces: [&[u8]; 14] = [
        &[0x00, 0x00],
        &[0x00, 0x02, 7, 7],
        &[0x01, 0x02, 0xa1, 0xa2],
        &[0x0d, 0x01, 0x00],
        &[0x07, 0x02, 0x40, 0x09],
        &[0x03, 0x02, 0x00, 0x00],
        &[0x21, 0xc0, 0, 0, 0, 0, 0, 0, 0x01, 0xb1],
        &[0xc0, 0, 0, 0, 0, 0, 0, 0x21, 0x00],
        &[0x01, 0x80, 0x00, 0x44, 0x01],
        &[0x04, 0x80, 0x00, 0x40, 0x01],
        &[0x40, 0x41],
        &[0x0d, 0x00],
        &[0x00, 0xc0],
        &[0x40],
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let kind = u8::try_from(next() % 2).unwrap();
        let cut = u8::try_from(next() % 6).unwrap();
        let mut stream = Vec::new();
        if kind == 1 {
            stream.push(if next() % 4 == 0 { 0x02 } else { 0x00 });
        }
        for _ in 0..next() % 6 {
            stream.extend(pieces[usize::try_from(next() % 14).unwrap()]);
        }
        let bytes = input(kind, cut, &stream);
        frame_read::check(&bytes).unwrap_or_else(|error| panic!("{bytes:02x?}: {error}"));
    }
}

/// The seeds of `head_read`, written by the writer of field sections where
/// `TADORU_WRITE_FUZZ_SEEDS` is set, else held to the files. Each holds the rules, and the reader
/// gives each its verdict.
#[test]
fn head_read_seeds_are_written_and_hold() {
    let dir = fuzz_dir_of("seeds", "head_read");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    let seeds = head_read::seeds();
    for (name, bytes, malformed) in &seeds {
        let path = dir.join(name);
        if write {
            std::fs::write(&path, bytes).unwrap();
        }
        assert_eq!(
            &std::fs::read(&path).unwrap(),
            bytes,
            "{name}: run TADORU_WRITE_FUZZ_SEEDS=1"
        );
        head_read::check(bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            http3_quic::head::malformed_request(&head_read::frame(bytes)),
            Some(*malformed),
            "{name}"
        );
    }
    let names: Vec<&str> = seeds.iter().map(|(name, ..)| *name).collect();
    for (name, _) in inputs(&dir) {
        assert!(
            names.contains(&name.as_str()),
            "a seed file with no seed: {name}"
        );
    }
}

#[test]
fn every_regression_of_head_read_holds() {
    for (name, bytes) in inputs(&fuzz_dir_of("regressions", "head_read")) {
        head_read::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}
