//! The oracle of the fuzz target `login_code_parse`: what `LoginCode::parse` must give for any text,
//! read here again as text and with no arithmetic on bits. The target and `tests/login_code.rs`
//! share this file, so a replay under `cargo test` checks what the fuzzer checks.
//!
//! A text of at most 64 octets holds a code where six digits, or 16 characters of base32 in any
//! case, are left once the blanks and the `-` are out. A code has one text, and that text reads to
//! the same code.

use tadoru_core::totp::LoginCode;

/// The one text of the code that `text` holds, or `None` where it must be refused.
pub fn expected(text: &str) -> Option<String> {
    if text.len() > 64 {
        return None;
    }
    let left: String = text
        .split(['-', ' ', '\t', '\n', '\r', '\u{c}'])
        .collect::<String>()
        .to_ascii_lowercase();
    let all = |of: &str| left.chars().all(|letter| of.contains(letter));
    if left.len() == 6 && all("0123456789") {
        return Some(left);
    }
    (left.len() == 16 && all("abcdefghijklmnopqrstuvwxyz234567"))
        .then(|| [&left[..4], &left[4..8], &left[8..12], &left[12..]].join("-"))
}

/// The one text of the code that the reader found.
pub fn read(text: &str) -> Option<String> {
    let text = match LoginCode::parse(text)? {
        LoginCode::Totp(code) => code.text(),
        LoginCode::Recovery(code) => code.text(),
    };
    Some(text.expose().to_owned())
}

/// `LoginCode::parse` on the text of `data` against [`expected`]. Octets that are not UTF-8 are no
/// text, as a JSON body refuses them before this reader.
pub fn check(data: &[u8]) -> Result<(), String> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let found = read(text);
    let expected = expected(text);
    if found != expected {
        return Err(format!("{text:?} reads to {found:?}, not {expected:?}"));
    }
    if let Some(code) = found
        && read(&code).as_ref() != Some(&code)
    {
        return Err(format!("the text {code:?} does not read to itself"));
    }
    Ok(())
}
