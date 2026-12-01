//! No field of a book of the applier is `pub`.
//!
//! The scan reads each book file, takes each line of a field of its struct (a line at the indent
//! of four spaces that holds a `name:` and starts with a visibility or a name), and fails where
//! one starts with `pub`. It also fails where it finds no field, so a scan that reads nothing
//! cannot pass. The book of the zones is not listed yet: its fields `stopped`, `differing`,
//! `start_stops` and `times` are still `pub(in crate::command)`.

#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;

/// The book files with the fields that the scan must find in each.
const BOOKS: [(&str, &[&str]); 1] = [(
    "src/command/witness/book.rs",
    &["whole_zone_times", "histories_said"],
)];

/// The names of the fields of the first struct of `text` that are not `pub`, and the lines that
/// are.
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
        if rest.starts_with("pub") {
            public.push(line.to_owned());
        } else if let Some((name, _)) = rest.split_once(':') {
            private.push(name.to_owned());
        }
    }
    (private, public)
}

#[test]
fn no_field_of_a_listed_book_is_public() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (file, names) in BOOKS {
        let text = fs::read_to_string(root.join(file)).expect("a book file");
        let (private, public) = fields(&text);
        assert!(public.is_empty(), "{file} has a public field: {public:?}");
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
    let text = "pub(in crate::command) struct B {\n    /// doc\n    pub(in crate::command) a: u8,\n    b:\n        u8,\n}\n";
    let (private, public) = fields(text);
    assert_eq!(private, ["b"]);
    assert_eq!(public.len(), 1);
}
