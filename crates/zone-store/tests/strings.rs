//! No string of `zone-store` holds a run of spaces between two words: the errors of a journal, of
//! the file of what a stub zone learned and of the file of the zone clock, which a person reads in
//! a refusal, a log line or on standard error. `config`, `file-io` and `cert-files` hold the same
//! scan over their own sources.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

/// The lines of the Rust source `text`, from 1, where a string holds a run of two spaces or
/// more between two characters that are neither a space nor its quote. A string carries over
/// lines, so a line that `\` continues is read as part of the string. A raw string and a char
/// literal are passed over, and so is a comment. A run at the start of a line passes, and so does
/// every run of a string that holds `\n`: that string is a text of several lines, such as TOML
/// or a zone file, whose columns line up on purpose. A message holds no `\n`.
fn spaced_lines(text: &str) -> Vec<usize> {
    enum At {
        Code,
        Text,
        Raw(usize),
    }
    let bytes = text.as_bytes();
    let ident = |at: usize| {
        at.checked_sub(1)
            .and_then(|before| bytes.get(before))
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    };
    let mut at = At::Code;
    let (mut line, mut i) = (1, 0);
    let mut found = Vec::new();
    // The runs of the string being read, and whether it holds `\n`.
    let mut runs: Vec<usize> = Vec::new();
    let mut lines_of_text = false;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        match at {
            At::Code if bytes[i..].starts_with(b"//") => {
                while bytes.get(i).is_some_and(|byte| *byte != b'\n') {
                    i += 1;
                }
                continue;
            }
            At::Code if byte == b'\'' => {
                // A char literal such as '"' or '\'', or else a lifetime.
                i += match (bytes.get(i + 1), bytes.get(i + 2)) {
                    (Some(b'\\'), _) => bytes[i + 3..]
                        .iter()
                        .position(|byte| *byte == b'\'')
                        .map_or(1, |end| end + 4),
                    (_, Some(b'\'')) => 3,
                    _ => 1,
                };
                continue;
            }
            At::Code
                if byte == b'r'
                    && matches!(bytes.get(i + 1), Some(b'"' | b'#'))
                    && (!ident(i) || (bytes[i - 1] == b'b' && !ident(i - 1))) =>
            {
                let hashes = bytes[i + 1..]
                    .iter()
                    .take_while(|byte| **byte == b'#')
                    .count();
                if bytes.get(i + 1 + hashes) == Some(&b'"') {
                    at = At::Raw(hashes);
                    i += hashes + 2;
                } else {
                    i += 1;
                }
                continue;
            }
            At::Code => {
                if byte == b'"' {
                    at = At::Text;
                    runs.clear();
                    lines_of_text = false;
                }
            }
            At::Raw(hashes) => {
                let closes = byte == b'"'
                    && bytes[i + 1..]
                        .iter()
                        .take(hashes)
                        .filter(|b| **b == b'#')
                        .count()
                        == hashes;
                if closes {
                    at = At::Code;
                    i += hashes + 1;
                    continue;
                }
            }
            At::Text => match byte {
                b'\\' => {
                    match bytes.get(i + 1) {
                        Some(b'\n') => line += 1,
                        Some(b'n') => lines_of_text = true,
                        _ => {}
                    }
                    i += 2;
                    continue;
                }
                b'"' => {
                    at = At::Code;
                    if !lines_of_text {
                        found.append(&mut runs);
                    }
                }
                b' ' if bytes.get(i + 1) == Some(&b' ') => {
                    let before = i.checked_sub(1).map_or(b'\n', |before| bytes[before]);
                    let mut end = i;
                    while bytes.get(end) == Some(&b' ') {
                        end += 1;
                    }
                    let after = bytes.get(end).copied().unwrap_or(b'"');
                    if !matches!(before, b' ' | b'"' | b'\n') && after != b'"' {
                        runs.push(line);
                    }
                    i = end;
                    continue;
                }
                _ => {}
            },
        }
        i += 1;
    }
    found.dedup();
    found
}

/// The scan finds a run in a string of one line and in the second line of a string that `\`
/// continues. It passes the indent at the start of a line, a text of several lines whose columns
/// line up, a run next to a quote, a raw string, a char literal of a quote, and a comment that
/// holds quotes.
#[test]
fn the_scan_finds_a_run_of_spaces_and_passes_the_rest() {
    let bad = "fn a() {\n    let x = \"one  two\";\n    let y = \"three \\\n             four  five\";\n}\n";
    assert_eq!(spaced_lines(bad), [2, 4]);
    let good = [
        "let a = \"one \\\n         two\";\n",
        "let b = \"[\\n  \\\"x\\\"]\";\n",
        "let z = \"$TTL 300\\n\\\n         @  IN SOA ns admin 1 2 3 4 5\\n\";\n",
        "let c = '\"';  // a  \"quote\"  here\n",
        "let d = r#\"a  \"b\"  c\"#;\n",
        "let e = \"  lead\";\nlet f = \"trail  \";\n",
        "let g = '\\'';  let h = \"ok\";\n",
        "fn i<'a>(j: &'a str) -> &'a str { j }\n",
    ];
    for text in good {
        assert_eq!(spaced_lines(text), Vec::<usize>::new(), "{text}");
    }
}

/// No string of this crate holds a run of spaces between two words. A message split over lines
/// ends each line with `\` so the next line's indent goes, and a lost `\` joins the words with the
/// indent between them. Break: two spaces between two words of a reason of `ClockUnread`.
#[test]
fn no_string_holds_a_run_of_spaces() {
    fn files(dir: &Path, into: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, into);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                into.push(path);
            }
        }
    }
    let mut sources = Vec::new();
    files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut sources,
    );
    assert!(sources.len() >= 15, "the scan found the sources");
    let found: Vec<String> = sources
        .iter()
        .flat_map(|path| {
            let text = std::fs::read_to_string(path).unwrap();
            spaced_lines(&text)
                .into_iter()
                .map(move |line| format!("{}:{line}", path.display()))
        })
        .collect();
    assert!(found.is_empty(), "a run of spaces in a string: {found:?}");
}
