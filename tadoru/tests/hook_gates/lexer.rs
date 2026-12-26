//! The Rust files of the repository, and the lexer that tells their code from comments and literals.

use std::fs;
use std::path::{Path, PathBuf};

/// The Rust files under `directory`, but not the build output or the fuzz workspaces, which have
/// their own manifests and no hooks.
pub fn collect(directory: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != "fuzz" {
                collect(&path, files);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && name != "hook_gates.rs"
        {
            files.push(path);
        }
    }
}

/// How the lexer sees a byte of the source.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// Code, where a `cfg(` is an attribute or a macro.
    Code,
    /// A string or a char literal, with its quotes, where a `cfg(` is only text.
    Literal,
}

/// `source` without its comments, and the kind of each byte of the result. The lexer knows `//`
/// and nested `/* */` comments, strings with `\"` escapes, raw strings (`r"..."`, `r#"..."#`, and
/// the `b` and `c` forms), and char literals (`'"'`, `'\''`), and tells a char literal from a
/// lifetime. A comment goes, and its newlines stay, so a line number is still the line of the
/// source. A block comment between two words leaves a space, so they stay two words.
pub fn lex(source: &str) -> (String, Vec<Kind>) {
    let bytes = source.as_bytes();
    let (mut flat, mut kinds) = (
        Vec::with_capacity(bytes.len()),
        Vec::with_capacity(bytes.len()),
    );
    let mut at = 0;
    let identifier = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80;
    while at < bytes.len() {
        let byte = bytes[at];
        let (end, kind) = match byte {
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                at += bytes[at..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .unwrap_or(bytes.len() - at);
                continue;
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                let mut depth = 0_usize;
                while at < bytes.len() {
                    if bytes[at..].starts_with(b"/*") {
                        depth += 1;
                        at += 2;
                    } else if bytes[at..].starts_with(b"*/") {
                        depth -= 1;
                        at += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        if bytes[at] == b'\n' {
                            flat.push(b'\n');
                            kinds.push(Kind::Code);
                        }
                        at += 1;
                    }
                }
                let word = |byte: Option<&u8>| byte.is_some_and(|byte| identifier(*byte));
                if word(flat.last()) && word(bytes.get(at)) {
                    flat.push(b' ');
                    kinds.push(Kind::Code);
                }
                continue;
            }
            b'"' => (string_end(bytes, at + 1), Kind::Literal),
            b'r' | b'b' | b'c' if raw_string_end(bytes, at, identifier).is_some() => (
                raw_string_end(bytes, at, identifier).unwrap_or(at + 1),
                Kind::Literal,
            ),
            b'\'' => match char_end(source, at) {
                Some(end) => (end, Kind::Literal),
                None => (at + 1, Kind::Code),
            },
            _ => (at + 1, Kind::Code),
        };
        flat.extend_from_slice(&bytes[at..end]);
        kinds.extend(std::iter::repeat_n(kind, end - at));
        at = end;
    }
    (String::from_utf8(flat).expect("whole characters"), kinds)
}

/// The index after the closing quote of a string whose body starts at `from`.
fn string_end(bytes: &[u8], from: usize) -> usize {
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return at + 1,
            _ => at += 1,
        }
    }
    bytes.len()
}

/// The index after a raw string (`r"`, `r#"`, `br"`, `cr#"`) that starts at `at`, or `None` where
/// no raw string starts there.
fn raw_string_end(bytes: &[u8], at: usize, identifier: impl Fn(u8) -> bool) -> Option<usize> {
    if at > 0 && identifier(bytes[at - 1]) {
        return None;
    }
    let mut open = at;
    if bytes[open] != b'r' {
        open += 1;
        if bytes.get(open) != Some(&b'r') {
            return None;
        }
    }
    open += 1;
    let hashes = bytes[open..].iter().take_while(|b| **b == b'#').count();
    open += hashes;
    if bytes.get(open) != Some(&b'"') {
        return None;
    }
    let mut close = vec![b'"'];
    close.extend(std::iter::repeat_n(b'#', hashes));
    let body = open + 1;
    Some(
        bytes[body..]
            .windows(close.len())
            .position(|window| window == close.as_slice())
            .map_or(bytes.len(), |found| body + found + close.len()),
    )
}

/// The index after the char literal that starts at `at`, or `None` where the quote opens a
/// lifetime.
fn char_end(source: &str, at: usize) -> Option<usize> {
    let rest = &source[at + 1..];
    let mut chars = rest.chars();
    let first = chars.next()?;
    if first == '\\' {
        // The escaped char may be a quote (`'\''`), so the closing quote is the next one after it.
        let from = 1 + chars.next()?.len_utf8();
        return rest[from..]
            .find('\'')
            .map(|close| at + 1 + from + close + 1);
    }
    (chars.next() == Some('\'')).then(|| at + 1 + first.len_utf8() + 1)
}
