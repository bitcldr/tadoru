//! Fuzz the line reader: any bytes in, one answer out, and never a panic.
//!
//! A source is a megabyte of text from a host somebody else runs, so this is the code that
//! meets bytes nobody here wrote. Not panicking on them is the same rule `dns-proto`
//! follows, for the same reason.
//!
//! What this target holds the reader to:
//!
//! - It answers. Every line becomes at least one of block, allow, ignored, unsupported or
//!   invalid, because a caller counts what it is given and a line that yields nothing is a
//!   line missing from the counts.
//! - A name it accepted is a name this server can look up: inside 253 bytes, every label
//!   inside 63, and no empty label.
//! - A name it accepted reads back as itself, and keys the way it is stored. A rule stored
//!   as bytes nothing searches for is a rule that blocks nothing.
//! - A source that asks for the subtree gets it. A `*.name` line asks for it as well, so the
//!   flag is never weaker than the setting.
//!
//! `docs/04-blocking-and-first-deploy/01-blocklist-engine.md` has the forms.

#![no_main]

use blocklist::{Format, Key, Line, Name, Reading, read_each, read_line};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The first byte chooses the source's own subtree setting, so both are exercised. The
    // rest is the line.
    let (settings, line) = data.split_first().unwrap_or((&0, &[]));
    let reading = Reading {
        // Both dialects, so the Adblock reader is fuzzed as well as the classifier
        // (`04-blocking-and-first-deploy/03-abp-syntax.md`).
        format: match settings & 2 == 2 {
            true => Format::Abp,
            false => Format::Auto,
        },
        subtree: settings & 1 == 1,
        // The line reader does not read the action: the compile applies it, which
        // `list_compile` fuzzes.
        ..Reading::default()
    };

    let mut answers = 0;
    read_each(line, reading, |read| {
        answers += 1;
        check(read, reading);
    });
    assert!(answers > 0, "a line produced no answer at all");

    // `read_line` is the single-answer door, and it answers under the same rules.
    check(read_line(line, reading), reading);
});

/// What has to hold of one answer.
fn check(read: Line, reading: Reading) {
    let (name, subtree) = match read {
        Line::Block { name, subtree }
        | Line::Allow { name, subtree }
        // A cancellation names a rule, so its name is held to the same rules as one. Which
        // side it cancels does not change what the name has to be, so `allow` is ignored
        // here rather than named.
        | Line::Cancel { name, subtree, .. } => (name, subtree),
        Line::Ignored | Line::Unsupported(_) | Line::Invalid(_) => return,
    };

    // A rule this server holds is a name this server can look up.
    let text = name.to_string();
    assert!(!text.is_empty(), "an accepted name is empty");
    assert!(
        text.len() <= Name::MAX_TEXT,
        "{text} is {} bytes, past the limit",
        text.len()
    );
    for label in name.labels() {
        assert!(!label.is_empty(), "{text} has an empty label");
        assert!(label.len() <= Name::MAX_LABEL, "{text} has a long label");
    }

    // The text form reads back as the same name, and the key a request builds is the bytes
    // the set holds.
    let again = Name::new(text.as_bytes()).expect("a name this reader accepted parses again");
    assert_eq!(again, name, "{text} does not read back as itself");
    assert_eq!(
        Key::from(&name).encoded(),
        name.encoded(),
        "{text} keys differently from the way it is stored"
    );

    // A `*.name` line covers the subtree whatever the setting says, so the flag is never
    // weaker than the setting.
    assert!(
        subtree || !reading.subtree,
        "{text} lost the subtree the setting asked for"
    );
}
