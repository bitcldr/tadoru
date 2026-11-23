//! The oracle of the fuzz target `presented_parse`: what `Presented::parse` must give for any
//! text, read here again by the position of the first dot. The target and `tests/regressions.rs`
//! share this file, so a replay under `cargo test` checks what the fuzzer checks.
//!
//! A presented token is `<id>.<secret>`, cut at the first dot, so a dot in the secret stays in the
//! secret. It is refused where there is no dot, where the id or the secret is empty, and where the
//! id is longer than 64 bytes, because the id reaches a map of failed attempts before anything has
//! proved the caller. What it reads joins back to the text it came from, and the secret is held
//! as a secret: it shows in no `Debug` text, it matches its own hash, and no longer or shorter
//! secret does.

use tadoru_core::{Presented, Secret, hash_token, token_matches};

/// The longest id that the reader takes, as the reader of the failed attempts bounds it.
const LONGEST_ID: usize = 64;

/// The input: bit 0 of the first octet trims the text first, as the reader of `Authorization:
/// Bearer` does, and the rest is the text, which must be UTF-8, as the reader of a cookie requires.
pub fn decode(data: &[u8]) -> Option<String> {
    let (&control, rest) = data.split_first()?;
    let text = std::str::from_utf8(rest).ok()?;
    Some(if control & 1 != 0 { text.trim() } else { text }.to_owned())
}

/// The halves that the text must read to, or `None` where it must be refused.
pub fn expected(text: &str) -> Option<(&str, &str)> {
    let dot = text.bytes().position(|byte| byte == b'.')?;
    let (id, rest) = text.split_at(dot);
    let secret = &rest[1..];
    (!id.is_empty() && !secret.is_empty() && id.len() <= LONGEST_ID).then_some((id, secret))
}

/// `Presented::parse` on the text of `data` against [`expected`]. An error names the case, and
/// holds the id and no secret.
pub fn check(data: &[u8]) -> Result<(), String> {
    let Some(text) = decode(data) else {
        return Ok(());
    };
    let read = Presented::parse(&text);
    let Some((id, secret)) = expected(&text) else {
        return match read {
            None => Ok(()),
            Some(read) => Err(format!(
                "read a token from a text that is none: id {}",
                read.id
            )),
        };
    };
    let Some(read) = read else {
        return Err(format!("refused a token of the id {id}"));
    };
    if read.id != id {
        return Err(format!(
            "the id read is {}, and the text names {id}",
            read.id
        ));
    }
    if read.secret.expose() != secret {
        return Err(format!(
            "the secret read is not the text after the first dot, id {id}"
        ));
    }
    if format!("{}.{}", read.id, read.secret.expose()) != text {
        return Err(format!("the halves do not join to the text, id {id}"));
    }
    // The text of the token, read again, is the same token.
    let again = Presented::parse(&format!("{}.{}", read.id, read.secret.expose()));
    if again.as_ref().map(|token| (&token.id, &token.secret)) != Some((&read.id, &read.secret)) {
        return Err(format!(
            "the halves, joined and read again, differ, id {id}"
        ));
    }
    // The secret is no part of what a log line or an error can show.
    let other = Presented {
        id: read.id.clone(),
        secret: Secret::new("another secret"),
    };
    if format!("{read:?}") != format!("{other:?}") {
        return Err(format!(
            "the Debug text of the token depends on its secret, id {id}"
        ));
    }
    // The verifier: its own hash, and no other secret's.
    let stored = hash_token(&read.secret);
    if stored.len() != 64 || !stored.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "the stored form is not 64 hexadecimal digits, id {id}"
        ));
    }
    if !token_matches(&read.secret, &stored) {
        return Err(format!("a secret does not match its own hash, id {id}"));
    }
    let shorter = secret.char_indices().next_back().map_or(0, |(at, _)| at);
    for changed in [format!("{secret}x"), secret[..shorter].to_owned()] {
        if changed != secret && token_matches(&Secret::new(changed), &stored) {
            return Err(format!("a changed secret matches the hash, id {id}"));
        }
    }
    Ok(())
}
