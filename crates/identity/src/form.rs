//! `application/x-www-form-urlencoded`, as RFC 6749 appendix B uses it: the writer of the requests
//! and the reader of a query.

use zeroize::Zeroizing;

/// `text` with each octet encoded but the letters, the digits and `*-._`. A blank is `+`.
///
/// The text is made at its largest size at once, so no growth leaves a copy behind.
pub(crate) fn encode(text: &str) -> Zeroizing<String> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Zeroizing::new(String::with_capacity(text.len() * 3));
    for octet in text.bytes() {
        match octet {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(char::from(octet));
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(char::from(DIGITS[usize::from(octet >> 4)]));
                out.push(char::from(DIGITS[usize::from(octet & 0x0f)]));
            }
        }
    }
    out
}

/// The members as `name=value`, with `&` between them.
pub(crate) fn body(members: &[(&str, &str)]) -> Zeroizing<String> {
    let most = members
        .iter()
        .map(|(name, value)| (name.len() + value.len()) * 3 + 2)
        .sum();
    let mut out = Zeroizing::new(String::with_capacity(most));
    for (name, value) in members {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(&encode(name));
        out.push('=');
        out.push_str(&encode(value));
    }
    out
}

/// The members of a query, or `None` where a `%` has no two hexadecimal digits after it, or where a
/// name or a value is no UTF-8. An empty part between two `&` is no member.
pub(crate) fn members(query: &str) -> Option<Vec<(Zeroizing<String>, Zeroizing<String>)>> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            Some((decode(name)?, decode(value)?))
        })
        .collect()
}

fn decode(text: &str) -> Option<Zeroizing<String>> {
    let mut octets = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut left = text.bytes();
    while let Some(octet) = left.next() {
        octets.push(match octet {
            b'+' => b' ',
            b'%' => digit(left.next()?)? << 4 | digit(left.next()?)?,
            other => other,
        });
    }
    let text = std::str::from_utf8(&octets).ok()?;
    Some(Zeroizing::new(text.to_owned()))
}

fn digit(octet: u8) -> Option<u8> {
    char::from(octet)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}
