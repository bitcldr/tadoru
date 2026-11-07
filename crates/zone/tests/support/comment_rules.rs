//! The comment of a record and its `;expires=` mark (ADR-334 points 1 and 2) as the fuzz target
//! `zone_read` holds them. The target includes this file by its path, and no crate exports it. It
//! reads a text in a pass of its own, apart from the cut of `src/master.rs`, and shares no code
//! with it.

use std::ops::Range;

/// The blanks of a comment: a space, a tab and a CR.
fn blank(letter: char) -> bool {
    matches!(letter, ' ' | '\t' | '\r')
}

/// The byte where the comment of `line` starts, or `None` where it has none. A `;` outside a
/// quoted string starts it. A `"` opens or closes a quoted string, and a backslash takes the byte
/// after it, in a quoted string too.
fn comment_start(line: &[u8]) -> Option<usize> {
    let mut quoted = false;
    let mut at = 0;
    while at < line.len() {
        match line[at] {
            b'\\' => {
                at += 2;
                continue;
            }
            b'"' => quoted = !quoted,
            b';' if !quoted => return Some(at),
            _ => {}
        }
        at += 1;
    }
    None
}

/// Where the record of an `;off` line starts in `line`, after the blanks and the mark, or `None`
/// where the line is no `;off` line.
fn off_body(line: &str) -> Option<usize> {
    let blanks = line.len() - line.trim_start_matches([' ', '\t', '\r']).len();
    line[blanks..]
        .starts_with(";off ")
        .then_some(blanks + ";off ".len())
}

/// The comment and the time word of the `;expires=` mark of the record of the entry whose bytes
/// are `span` in `text`, from a zone that read, where `expiry` says that the zone has
/// `record_expiry` (ADR-334 points 1 and 2). The comment is the text of the comment of the last
/// line of the entry after its marks, with the blanks at both ends removed: after a `;refreshed=`
/// mark and its time where it opens with one, then after an `;expires=` mark and its time where the
/// zone has the key and the mark stands first, or right after the blanks after the first mark. With
/// no mark, the comment is the text after its `;`. `None` where the line has no comment, or one of
/// blanks alone. The time word is `None` where the line has no `;expires=` mark.
///
/// The last line of an entry closes every parenthesis, and a comment runs to the end of its line,
/// so a comment on it stands outside them. On an `;off` line the comment follows the record after
/// the mark.
pub fn notes_of(text: &str, span: Range<usize>, expiry: bool) -> (Option<String>, Option<String>) {
    let entry = &text[span];
    let entry = entry.strip_suffix('\n').unwrap_or(entry);
    let line = entry.rsplit('\n').next().unwrap_or(entry);
    let from = off_body(line).unwrap_or(0);
    let Some(start) = comment_start(line[from..].as_bytes()) else {
        return (None, None);
    };
    let comment = &line[from + start..];
    let word = |mark: &str| mark.find(blank).unwrap_or(mark.len());
    let (after, refreshed) = match comment.strip_prefix(";refreshed=") {
        Some(mark) => (&mark[word(mark)..], true),
        None => (comment, false),
    };
    let place = match refreshed {
        true => after.trim_start_matches(blank),
        false => after,
    };
    let (after, time) = match place.strip_prefix(";expires=").filter(|_| expiry) {
        Some(mark) => (&mark[word(mark)..], Some(mark[..word(mark)].to_owned())),
        None if refreshed => (after, None),
        None => (&comment[1..], None),
    };
    let after = after.trim_matches(blank);
    ((!after.is_empty()).then(|| after.to_owned()), time)
}

/// `text`, one file, with every comment taken out: each line ends where its comment starts. A
/// line that opens with the mark `;off ` after blanks, where no parenthesis is open, keeps the mark
/// and its record, and loses the comment after the record. Every other comment goes from its `;`,
/// a mark of a time included. The parentheses count as in `escape_rules.rs`: outside a quoted
/// string and a comment, and on an `;off` line for that line alone.
pub fn without_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut depth = 0usize;
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let off = match depth {
            0 => off_body(line),
            _ => None,
        };
        let from = off.unwrap_or(0);
        let end = comment_start(line[from..].as_bytes()).map_or(line.len(), |at| from + at);
        let kept = &line[..end];
        if off.is_none() {
            let mut quoted = false;
            let bytes = kept.as_bytes();
            let mut at = 0;
            while at < bytes.len() {
                match bytes[at] {
                    b'\\' => at += 1,
                    b'"' => quoted = !quoted,
                    b'(' if !quoted => depth += 1,
                    b')' if !quoted => depth = depth.saturating_sub(1),
                    _ => {}
                }
                at += 1;
            }
        }
        out.push_str(kept);
    }
    out
}
