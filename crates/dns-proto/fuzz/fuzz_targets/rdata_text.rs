//! Fuzz the text form of record data (RFC 1035 section 5.1), which a zone file holds (ADR-066).
//!
//! The first two bytes of each input choose the type, and the rest is the text of the data, cut
//! into words the way the tokenizer of `zone` cuts them: a space between words, a quote around a
//! quoted word, a backslash that escapes the byte after it, and a bare `key=` with a quoted value
//! right after it as one paired word.
//!
//! Checks that reading never panics, that what reads writes its wire form and parses back to the
//! same bytes, and that the text the data writes is one line of words that reads back to the same
//! bytes, where this build reads the text form of that type. Bytes rather than equality of the
//! data, because a name compares without case and a writer that changed the case would pass.
//! Text that the tokenizer of `zone` refuses, or holds a comment or a parenthesis, is passed over.

#![no_main]

use dns_proto::text::{TextError, Word};
use dns_proto::{Name, RData, RecordType};
use libfuzzer_sys::fuzz_target;

/// The end of a quoted word: the index of its closing quote, past each escape, from the byte after
/// the opening quote. `None` where no quote closes it on the text, which the tokenizer of `zone`
/// refuses as an unterminated string.
fn quoted(bytes: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => return Some(at),
            // A string that runs to the end of its line is a missing quote.
            b'\n' => return None,
            // An escape does not carry the line end either.
            b'\\' if bytes.get(at + 1) == Some(&b'\n') => return None,
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
    None
}

/// Whether a bare word ends in an `=` that no backslash escapes.
fn ends_in_equals(word: &[u8]) -> bool {
    let Some((b'=', before)) = word.split_last() else {
        return false;
    };
    before
        .iter()
        .rev()
        .take_while(|byte| **byte == b'\\')
        .count()
        % 2
        == 0
}

/// Whether a byte ends a bare word in a master file: a space, a quote, or the syntax of a line.
fn ends_a_word(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\r' | b'"' | b';' | b'(' | b')' | b'\n'
    )
}

/// The words of `text`, as the tokenizer of `zone` cuts them, or `None` where the text is not one
/// line of record data that it reads as words alone: a quote that does not close, two words with
/// no space between, a comment, a parenthesis, or a line end outside quotes.
fn words(text: &str) -> Option<Vec<Word>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    // Whether the word before ended at `at`, so a word starting here joins it.
    let mut joined = false;
    while at < bytes.len() {
        match bytes[at] {
            b' ' | b'\t' | b'\r' => {
                at += 1;
                joined = false;
            }
            b';' | b'(' | b')' | b'\n' => return None,
            _ if joined => return None,
            b'"' => {
                let end = quoted(bytes, at + 1)?;
                let inner = std::str::from_utf8(&bytes[at + 1..end]).ok()?;
                out.push(Word::new(inner, true));
                at = end + 1;
                joined = true;
            }
            _ => {
                let start = at;
                let mut stop = None;
                while at < bytes.len() && !ends_a_word(bytes[at]) {
                    if bytes[at] == b'\\' {
                        match bytes.get(at + 1) {
                            // The tokenizer drops a backslash at the end of the text.
                            None => {
                                stop = Some(at);
                                at += 1;
                                break;
                            }
                            // And refuses one before the end of the line.
                            Some(b'\n') => return None,
                            Some(_) => at += 2,
                        }
                    } else {
                        at += 1;
                    }
                }
                let at_end = at.min(bytes.len());
                let bare = &bytes[start..stop.unwrap_or(at_end)];
                if ends_in_equals(bare) && bytes.get(at_end) == Some(&b'"') {
                    let end = quoted(bytes, at_end + 1)?;
                    let paired = std::str::from_utf8(&bytes[start..end]).ok()?;
                    out.push(Word::new_paired(paired.replacen("=\"", "=", 1)));
                    at = end + 1;
                } else {
                    out.push(Word::new(std::str::from_utf8(bare).ok()?, false));
                    at = at_end;
                }
                joined = true;
            }
        }
    }
    Some(out)
}

/// The wire form of data, whose bytes keep the case of each name.
fn wire_of(rdata: &RData<'_>) -> Vec<u8> {
    let mut wire = Vec::new();
    rdata.write(&mut wire);
    wire
}

fuzz_target!(|data: &[u8]| {
    let (control, rest) = if data.len() >= 2 {
        (&data[..2], &data[2..])
    } else {
        (&[0u8, 1][..], data)
    };
    let rtype = RecordType::new(u16::from_be_bytes([control[0], control[1]]));
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let origin = Name::from_text("example.test.").expect("a name");
    let Some(read) = words(text) else {
        return;
    };
    let Ok(rdata) = RData::from_text(rtype, &read, &origin) else {
        return;
    };
    assert_eq!(rdata.record_type(), rtype, "{text}");

    // The wire form parses back to the same bytes, so a name keeps its case as well.
    let wire = wire_of(&rdata);
    let back = RData::parse(&wire, rtype, 0..wire.len()).expect("the wire form of data that read");
    assert_eq!(wire_of(&back), wire, "{text} through the wire");

    // The text the data writes is one line of words, and it reads back to the same bytes, where
    // the type has a text form here.
    let written = rdata.to_string();
    let again = words(&written)
        .unwrap_or_else(|| panic!("{text} wrote {written}, which a zone line does not hold"));
    match RData::from_text(rtype, &again, &origin) {
        Ok(again) => assert_eq!(wire_of(&again), wire, "{text} wrote {written}"),
        Err(TextError::NoTextForm { .. }) => {}
        Err(error) => panic!("{text} wrote {written}, which does not read: {error}"),
    }
});
