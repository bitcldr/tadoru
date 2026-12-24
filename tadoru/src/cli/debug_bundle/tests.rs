//! The tests of the parts of the archive that need no server.

use serde_json::{Value, json};

use super::*;

/// The build of a kernel can name the machine, so only the version goes out. Break: the whole text
/// kept.
#[test]
fn a_kernel_shows_its_version_alone() {
    let kernel = versions::kernel_of;
    assert_eq!(
        kernel("6.12.120-marker-host.x86_64\n").as_deref(),
        Some("6.12.120")
    );
    assert_eq!(kernel("6.12.").as_deref(), Some("6.12"));
    assert_eq!(kernel("6.12").as_deref(), Some("6.12"));
    assert_eq!(kernel("marker-6.12"), None);
    assert_eq!(kernel(""), None);
}

/// Break: the figure given in the unit of the file.
#[test]
fn the_memory_is_in_bytes() {
    let memory = versions::memory_of;
    assert_eq!(
        memory("MemFree: 1 kB\nMemTotal:       2048 kB\n"),
        Some(2_097_152)
    );
    assert_eq!(memory("MemTotal: 2048\n"), None);
    assert_eq!(memory("MemTotal: 99999999999999999999 kB\n"), None);
    assert_eq!(memory(""), None);
}

/// A list of the file stays under its bound, as the bytes that the file holds, and the manifest says
/// how many entries did not fit. Breaks: no bound, the count left out, the indent not counted.
#[test]
fn a_long_list_is_cut_and_counted() {
    let entries: Vec<Value> = (0..200).map(|n| json!({"file": "zone", "n": n})).collect();
    let room = 2_000;
    let mut missing = Vec::new();
    let kept = configuration::fitted("settings", entries.clone(), room, &mut missing);
    assert!(!kept.is_empty() && kept.len() < 200, "{}", kept.len());
    assert_eq!(kept, entries[..kept.len()]);
    let written = |list: &[Value]| {
        let whole = json(&json!({"settings": {"files": list}})).unwrap();
        let empty = json(&json!({"settings": {"files": []}})).unwrap();
        whole.len() - empty.len()
    };
    assert!(written(&kept) <= room + 8, "{}", written(&kept));
    assert_eq!(
        missing,
        [Missing {
            part: "settings",
            why: "too_large",
            left_out: Some(200 - kept.len()),
        }]
    );

    let mut missing = Vec::new();
    let all = configuration::fitted("settings", entries.clone(), 1 << 20, &mut missing);
    assert_eq!(all, entries);
    assert_eq!(missing, []);
}

/// The person reads this text before the archive goes out, so it stays short, and it says what the
/// check cannot see.
#[test]
fn the_readme_says_what_to_know() {
    assert!(README.len() <= 4096, "{}", README.len());
    let one_line = README.split_whitespace().collect::<Vec<_>>().join(" ");
    for text in [
        "READ IT BEFORE YOU SHARE IT",
        "The check reads one file at a time, so it misses a conflict between two files",
    ] {
        assert!(one_line.contains(text), "{text}");
    }
    assert!(README.is_ascii());
    for name in ["manifest.json", "versions.json", "config.json"] {
        assert!(README.contains(name), "{name}");
    }
}

/// No file of the command names a socket of the network. The probe of the socket of the server is in
/// the module that every command shares. Break: a `TcpStream` named in one of the files.
#[test]
fn no_file_of_the_command_names_the_network() {
    let parts = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli/debug_bundle");
    let mut files = vec![parts.with_extension("rs")];
    files.extend(
        std::fs::read_dir(&parts)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| !path.ends_with("tests.rs")),
    );
    assert!(files.len() >= 3, "{files:?}");
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for word in [
            "TcpStream",
            "TcpListener",
            "TcpSocket",
            "UdpSocket",
            "outbound",
            "reqwest",
            "hyper",
        ] {
            assert!(!text.contains(word), "{word} is in {}", file.display());
        }
    }
}
