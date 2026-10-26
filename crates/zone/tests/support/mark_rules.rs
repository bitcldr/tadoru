//! The rule of a second mark (ADR-156) as the fuzz target `zone_read` and the replay of the
//! regressions in `tests/regressions.rs` hold it, so both check the same thing. Each includes this
//! file by its path, and no crate exports it. It follows the reader in `src/master.rs` and shares
//! no code with it.

const MARK: &str = ";refreshed=";

/// Whether `comment`, which opens with `;refreshed=`, holds a second mark.
///
/// A second mark stands inside the word of the time, or at the start of a later word that blanks
/// delimit. `;refreshed=` inside a later word, such as a URL, is plain comment. Where `comment`
/// does not open with the mark, it holds none.
pub fn second_mark(comment: &str) -> bool {
    let blank = |letter: char| matches!(letter, ' ' | '\t' | '\r');
    let Some(after) = comment.strip_prefix(MARK) else {
        return false;
    };
    let (word, rest) = after.split_at(after.find(blank).unwrap_or(after.len()));
    word.contains(MARK) || rest.split(blank).any(|later| later.starts_with(MARK))
}

/// Whether the refusal of a second mark on `line` is right.
///
/// The comment of a line starts at its first `;`, if nothing before it can hide that `;` in a
/// quote or after a backslash, and the line is no `;off` line. Then that comment must hold a
/// second mark. Otherwise the line does not say where its comment starts, and any `;refreshed=`
/// in it may open the comment.
pub fn twice_holds(line: &str) -> bool {
    if let Some(first) = line.find(';') {
        let before = &line[..first];
        let off = line.trim_start_matches([' ', '\t']).starts_with(";off ");
        if !before.contains(['"', '\\']) && !off {
            return second_mark(&line[first..]);
        }
    }
    line.match_indices(MARK)
        .any(|(at, _)| second_mark(&line[at..]))
}
