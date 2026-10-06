//! Base64 with the standard alphabet and padding ([RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648)
//! section 4), which the master file form of a key, a signature and a DHCID record uses.

use core::fmt;

/// Bytes in base64, as the master file form writes them.
pub(crate) fn write(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (at, byte)| {
            word | u32::from(*byte) << (16 - 8 * at)
        });
        for at in 0..4 {
            match at <= chunk.len() {
                true => {
                    let index = (word >> (18 - 6 * at)) & 0x3f;
                    fmt::Write::write_char(f, char::from(ALPHABET[index as usize]))?;
                }
                false => f.write_str("=")?,
            }
        }
    }
    Ok(())
}

/// Base64 back to bytes, strict: whole groups of four, padding at the end alone, and the bits it
/// pads zero. `None` otherwise, so each text has one reading and [`write`] gives it back.
pub(crate) fn read(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    let body = &bytes[..bytes.len() - padding];
    if padding > 2 || body.contains(&b'=') {
        return None;
    }
    let value = |byte: u8| -> Option<u32> {
        let found = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        Some(u32::from(found))
    };
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for chunk in body.chunks(4) {
        let digits: Vec<u32> = chunk
            .iter()
            .map(|byte| value(*byte))
            .collect::<Option<_>>()?;
        let word = digits
            .iter()
            .enumerate()
            .fold(0u32, |word, (at, digit)| word | digit << (18 - 6 * at));
        // A chunk holds two to four digits: groups of four, less at most two padding characters.
        // So `whole` is 1 to 3.
        let whole = digits.len() - 1;
        // The bits below the last whole byte are padding, and they must be zero.
        let unused = 24 - 8 * whole as u32;
        if word & ((1 << unused) - 1) != 0 {
            return None;
        }
        for at in 0..whole {
            out.push((word >> (16 - 8 * at)) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Base64 pads a last group of one or two bytes, and leaves a group of three alone.
    #[test]
    fn base64_pads_the_last_group() {
        struct B<'a>(&'a [u8]);
        impl fmt::Display for B<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write(f, self.0)
            }
        }
        assert_eq!(B(b"f").to_string(), "Zg==");
        assert_eq!(B(b"fo").to_string(), "Zm8=");
        assert_eq!(B(b"foo").to_string(), "Zm9v");
        assert_eq!(B(b"foobar").to_string(), "Zm9vYmFy");
    }

    /// Each text has one reading, and the writer gives it back.
    #[test]
    fn strict_base64_reads_back_what_it_wrote() {
        assert_eq!(read("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(read("Zg==").unwrap(), b"f");
        for refused in ["Zg", "Zh==", "Z===", "Zg=a", "Zm9v!mFy"] {
            assert!(read(refused).is_none(), "{refused}");
        }
    }
}
