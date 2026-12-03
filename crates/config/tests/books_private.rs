//! No field of a book of the applier is `pub`.
//!
//! The scan reads each book file, takes each line of a field of its struct (a line at the indent
//! of four spaces that holds a `name:` and starts with a visibility or a name), and fails where
//! one starts with `pub`. It also fails where it finds no field, so a scan that reads nothing
//! cannot pass. No book allows a public field: the list of each is empty, and a public field that
//! the list does not name fails. A name in a list that is no longer public fails too, so a list
//! that is filled again must name a field that is public.

#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;

/// The book files with the fields that the scan must find in each, and the fields that may still
/// be public.
const BOOKS: [(&str, &[&str], &[&str]); 2] = [
    (
        "src/command/witness/book.rs",
        &["whole_zone_times", "histories_said"],
        &[],
    ),
    (
        "src/command/journal/book.rs",
        &[
            "stopped",
            "differing",
            "view_prepared",
            "thaw_problem",
            "start_stops",
            "times",
            "generations",
        ],
        &[],
    ),
];

/// The names of the fields of the first struct of `text` that are not `pub`, and the names of
/// those that are.
fn fields(text: &str) -> (Vec<String>, Vec<String>) {
    let mut private = Vec::new();
    let mut public = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("pub(in crate::command) struct ") || line.starts_with("struct ") {
            inside = true;
            continue;
        }
        if inside && line == "}" {
            break;
        }
        let Some(rest) = line.strip_prefix("    ") else {
            continue;
        };
        if !inside || rest.starts_with("//") || rest.starts_with(' ') || rest.starts_with('#') {
            continue;
        }
        if rest.starts_with("pub ") || rest.starts_with("pub(") {
            let after = rest
                .strip_prefix("pub ")
                .or_else(|| rest.split_once(") ").map(|(_, tail)| tail))
                .unwrap_or(rest);
            let name = after.split_once(':').map_or(after, |(head, _)| head);
            public.push(name.to_owned());
        } else if let Some((name, _)) = rest.split_once(':') {
            private.push(name.to_owned());
        }
    }
    (private, public)
}

#[test]
fn no_field_of_a_listed_book_is_public() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (file, names, allowed) in BOOKS {
        let text = fs::read_to_string(root.join(file)).expect("a book file");
        let (private, public) = fields(&text);
        for name in &public {
            assert!(
                allowed.contains(&name.as_str()),
                "{file} has a public field {name} that is not allowed: {public:?}"
            );
        }
        for name in allowed {
            assert!(
                public.iter().any(|found| found == name),
                "{file} allows {name}, which is no longer public: shrink the list"
            );
        }
        for name in names {
            assert!(
                private.iter().any(|found| found == name),
                "{file} has no field {name}: found {private:?}"
            );
        }
    }
}

#[test]
fn the_scan_tells_a_public_field_from_a_private_one() {
    let text = "pub(in crate::command) struct B {\n    /// doc\n    pub(in crate::command) a: u8,\n    b:\n        u8,\n    published: u8,\n}\n";
    let (private, public) = fields(text);
    assert_eq!(private, ["b", "published"]);
    assert_eq!(public, ["a"]);
}
