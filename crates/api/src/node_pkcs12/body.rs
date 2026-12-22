//! The fixed reader of the body of `PUT /api/node/pkcs12`: one JSON object with the two members
//! `file` and `password`, each a string, each once, and no other. It reads the object by hand, so
//! the password is decoded once, into a buffer that is wiped, and no buffer of `serde_json` holds a
//! copy of it. Every refusal holds nothing of the body.

use tadoru_core::{NodeSecret, Secret};

use crate::secret_decode::{Undecoded, decode};

/// The longest path that `file` holds, in bytes.
pub(crate) const FILE_LONGEST: usize = 4096;
/// The longest name of a member that the reader takes.
const NAME_LONGEST: usize = 16;

/// What the body holds.
#[derive(Debug)]
pub(crate) struct Body {
    pub(crate) file: String,
    pub(crate) password: Secret,
}

/// Why a body did not read. None holds a byte of the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unread {
    /// The body is not the object of two strings.
    Unreadable,
    /// The password is longer than a secret of the node can be.
    PasswordTooLong,
    /// The path is longer than 4,096 bytes.
    FileTooLong,
}

/// Read the body.
pub(crate) fn read(input: &[u8]) -> Result<Body, Unread> {
    let mut place = blank(input, 0);
    expect(input, place, b'{')?;
    place = blank(input, place + 1);
    let mut file = None;
    let mut password = None;
    loop {
        let (name, next) = decode(input, place, NAME_LONGEST).map_err(|_| Unread::Unreadable)?;
        place = blank(input, next);
        expect(input, place, b':')?;
        place = blank(input, place + 1);
        match name.as_slice() {
            b"file" if file.is_none() => {
                let (text, next) =
                    decode(input, place, FILE_LONGEST).map_err(|undecoded| match undecoded {
                        Undecoded::TooLong => Unread::FileTooLong,
                        Undecoded::Malformed => Unread::Unreadable,
                    })?;
                let text = String::from_utf8(text.to_vec()).map_err(|_| Unread::Unreadable)?;
                file = Some(text);
                place = next;
            }
            b"password" if password.is_none() => {
                // One byte past the longest secret, so a longer one is told from a malformed one.
                let (text, next) = decode(input, place, NodeSecret::LARGEST).map_err(
                    |undecoded| match undecoded {
                        Undecoded::TooLong => Unread::PasswordTooLong,
                        Undecoded::Malformed => Unread::Unreadable,
                    },
                )?;
                password = Some(Secret::from_utf8(text).ok_or(Unread::Unreadable)?);
                place = next;
            }
            _ => return Err(Unread::Unreadable),
        }
        place = blank(input, place);
        match input.get(place) {
            Some(b',') => place = blank(input, place + 1),
            Some(b'}') => {
                place = blank(input, place + 1);
                break;
            }
            _ => return Err(Unread::Unreadable),
        }
    }
    if place != input.len() {
        return Err(Unread::Unreadable);
    }
    match (file, password) {
        (Some(file), Some(password)) => Ok(Body { file, password }),
        _ => Err(Unread::Unreadable),
    }
}

/// The place of the first byte at or after `place` that is no blank of JSON.
fn blank(input: &[u8], mut place: usize) -> usize {
    while matches!(input.get(place), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        place += 1;
    }
    place
}

fn expect(input: &[u8], place: usize, byte: u8) -> Result<(), Unread> {
    match input.get(place) == Some(&byte) {
        true => Ok(()),
        false => Err(Unread::Unreadable),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{Unread, read};

    /// The two members read, in either order, with blanks and escapes. Break: decode the password
    /// through `serde_json`, which then differs on a surrogate pair written raw.
    #[test]
    fn the_two_members_read() {
        let body = br#" { "password" : "a\"b\\c\u00e9\ud83d\ude00" , "file":"/srv/b.p12" } "#;
        let read = read(body).unwrap();
        assert_eq!(read.file, "/srv/b.p12");
        assert_eq!(read.password.expose(), "a\"b\\c\u{e9}\u{1f600}");
    }

    /// A third member, a repeat, a number, an array, a missing member, an object that is not
    /// closed and text after it are refused as unreadable, with nothing of the body. Break: take
    /// the last of two `password` members.
    #[test]
    fn every_other_body_is_unreadable() {
        for body in [
            &br#"{"file":"/a","password":"p","extra":"x"}"#[..],
            br#"{"file":"/a","password":"p","password":"q"}"#,
            br#"{"file":"/a","password":7}"#,
            br#"{"file":["/a"],"password":"p"}"#,
            br#"{"file":"/a"}"#,
            br#"{"file":"/a","password":"p""#,
            br#"{"file":"/a","password":"p"} x"#,
            br#"["file","password"]"#,
            b"",
        ] {
            assert!(
                matches!(read(body), Err(Unread::Unreadable)),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// A password past 1,024 bytes and a path past 4,096 are told apart from a body that is not
    /// one. Break: read both as unreadable.
    #[test]
    fn a_member_too_long_says_which() {
        let long = format!(r#"{{"file":"/a","password":"{}"}}"#, "x".repeat(1025));
        assert_eq!(read(long.as_bytes()).unwrap_err(), Unread::PasswordTooLong);
        let longest = format!(r#"{{"file":"/a","password":"{}"}}"#, "x".repeat(1024));
        assert!(read(longest.as_bytes()).is_ok());
        let path = format!(r#"{{"file":"/{}","password":"p"}}"#, "x".repeat(4096));
        assert_eq!(read(path.as_bytes()).unwrap_err(), Unread::FileTooLong);
    }

    /// A seeded walk over bodies made of the two members with random text: the reader agrees with
    /// the decoder of `serde_json` on every body that `serde_json` reads as the object of two
    /// strings, and refuses every body that it does not. No refusal panics. Break: skip the check of
    /// a lone surrogate in the decoder.
    #[test]
    fn the_reader_agrees_with_serde_json_on_random_bodies() {
        let pieces: [&str; 14] = [
            "a",
            "\u{e9}",
            "\u{1f600}",
            "\\\"",
            "\\\\",
            "\\n",
            "\\u00e9",
            "\\ud83d\\ude00",
            "\\udc00",
            "\\ud800",
            "\\q",
            "\u{1}",
            " ",
            "\"",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..2_000 {
            let mut password = String::new();
            for _ in 0..next() % 6 {
                password.push_str(pieces[usize::try_from(next() % 14).unwrap()]);
            }
            let body = match next() % 3 {
                0 => format!(r#"{{"file":"/srv/b.p12","password":"{password}"}}"#),
                1 => format!(r#"{{ "password" : "{password}" , "file" : "/a" }}"#),
                _ => format!(r#"{{"file":"/a","password":"{password}","file":"/b"}}"#),
            };
            let theirs: Result<std::collections::BTreeMap<String, String>, _> =
                serde_json::from_str(&body);
            let ours = read(body.as_bytes());
            let repeated = body.matches("\"file\"").count() > 1;
            match (ours, theirs) {
                (Ok(read), Ok(map)) if !repeated => {
                    assert_eq!(
                        Some(read.password.expose()),
                        map.get("password").map(String::as_str),
                        "{body}"
                    );
                    assert_eq!(Some(&read.file), map.get("file"), "{body}");
                }
                (Err(_), Err(_)) => {}
                (Err(_), Ok(_)) if repeated => {}
                (ours, theirs) => panic!("{body}: ours {ours:?}, theirs {theirs:?}"),
            }
        }
    }
}
