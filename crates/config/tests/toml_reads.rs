//! Every `toml_edit` document of the write path is read through `config::toml_text`.
//!
//! `toml_edit` 0.23.10 panics on some text that does not read, and `toml_text` reads it with the
//! `toml` crate first. Clippy refuses `Document::parse` (see `clippy.toml`), but it cannot name
//! `FromStr for DocumentMut`, so this test scans the sources for a parse that skips the helper.

#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// The text up to the first `#[cfg(test)]` that opens a module. A `#[cfg(test)]` on an item, such
/// as a function or an alias, does not end the code.
fn code_of(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let end = (0..lines.len())
        .find(|&at| {
            lines[at] == "#[cfg(test)]"
                && lines[at + 1..]
                    .iter()
                    .find(|line| !line.starts_with("#["))
                    .is_some_and(|line| line.starts_with("mod ") || line.starts_with("pub mod "))
        })
        .unwrap_or(lines.len());
    lines[..end].join("\n")
}

/// The reasons why `code` parses a `toml_edit` document by itself: a named parse, or a `.parse(`
/// within two lines of a mention of `DocumentMut`.
fn raw_parses(code: &str) -> Vec<String> {
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if line.starts_with("//") {
            continue;
        }
        let named = line.contains("parse::<toml_edit::DocumentMut>")
            || line.contains("toml_edit::Document::")
            || line.contains("toml_edit::ImDocument")
            || line.contains("Document::parse");
        let built = line.contains("DocumentMut")
            && lines[at..lines.len().min(at + 3)]
                .iter()
                .any(|near| near.contains(".parse("));
        if named || built {
            found.push(format!("line {}: {line}", at + 1));
        }
    }
    found
}

#[test]
fn no_toml_edit_document_is_parsed_outside_toml_text() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.push(root.join("../../tadoru/src/cli.rs"));
    let mut bad = Vec::new();
    for file in &files {
        if file.file_name().is_some_and(|name| name == "toml_text.rs")
            || file
                .components()
                .any(|part| part.as_os_str() == "toml_text")
        {
            continue;
        }
        let text = fs::read_to_string(file).expect("source file");
        for reason in raw_parses(&code_of(&text)) {
            bad.push(format!("{}: {reason}", file.display()));
        }
    }
    assert!(
        bad.is_empty(),
        "read a toml_edit document through config::toml_text:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_scan_sees_a_direct_parse() {
    assert!(!raw_parses("let d: toml_edit::DocumentMut = text.parse()?;").is_empty());
    assert!(!raw_parses("text.parse::<toml_edit::DocumentMut>()").is_empty());
    assert!(!raw_parses("toml_edit::Document::parse(text)").is_empty());
    assert!(raw_parses("config::toml_text::editable(text)").is_empty());
}

#[test]
fn the_code_ends_at_the_test_module_and_not_at_a_test_item() {
    let text =
        "#[cfg(test)]\ntype A = u8;\nfn f() {}\n#[cfg(test)]\n#[allow(x)]\nmod tests;\nfn g() {}\n";
    assert_eq!(code_of(text), "#[cfg(test)]\ntype A = u8;\nfn f() {}");
}
