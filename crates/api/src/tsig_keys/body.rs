//! The reader of the body of `POST /api/tsig-keys`: one JSON object of at most four members, each
//! a string: `name`, `algorithm`, `secret_base64` and `secret_text`.
//!
//! A parser of its own, in place of `serde_json`, which decodes a string with an escape into a
//! scratch buffer that grows and is never wiped. So a secret sent with `\u` escapes would leave
//! copies behind. Here each decoded string goes into one buffer of its final room, reserved at the
//! length of its raw text before the first byte, which a decoded JSON string never passes: an
//! escape of 2, 6 or 12 bytes gives at most 1, 3 or 4. So no buffer grows, and each is wiped at its
//! drop, also where a later member fails.
//!
//! The grammar is RFC 8259 for one flat object of strings: whitespace, `{`, members of a string key
//! and a string value, `,` between them, `}`, whitespace. Nothing else reads, not a number, a
//! nested value or `null`. Every refusal is the one [`Unreadable`], which holds nothing of the
//! input.

use zeroize::Zeroizing;

/// The body does not read. It holds nothing of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

/// The members of a body that reads, each decoded into its own wiped buffer.
///
/// Both forms of a secret can be here: the rule of one form at most is the handler's, which answers
/// it with its own refusal.
pub struct Body {
    pub name: Zeroizing<String>,
    pub algorithm: Option<Zeroizing<String>>,
    pub secret_base64: Option<Zeroizing<String>>,
    pub secret_text: Option<Zeroizing<String>>,
}

/// The members read so far.
#[derive(Default)]
struct Members {
    name: Option<Zeroizing<String>>,
    algorithm: Option<Zeroizing<String>>,
    secret_base64: Option<Zeroizing<String>>,
    secret_text: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Body {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let length = |member: &Option<Zeroizing<String>>| member.as_ref().map(|text| text.len());
        formatter
            .debug_struct("Body")
            .field("name", &self.name.as_str())
            .field("algorithm", &self.algorithm.as_deref().map(String::as_str))
            .field("secret_base64_bytes", &length(&self.secret_base64))
            .field("secret_text_bytes", &length(&self.secret_text))
            .finish()
    }
}

/// The longest member name, in decoded bytes: `secret_base64`.
const KEY_ROOM: usize = 16;

/// Read `body`.
pub fn read(body: &[u8]) -> Result<Body, Unreadable> {
    let mut reader = Reader { bytes: body, at: 0 };
    let mut read = Members::default();
    reader.space();
    reader.expect(b'{')?;
    reader.space();
    if reader.peek() == Some(b'}') {
        reader.at += 1;
    } else {
        loop {
            reader.space();
            let key = reader.string(KEY_ROOM)?;
            reader.space();
            reader.expect(b':')?;
            reader.space();
            let slot = match key.as_bytes() {
                b"name" => &mut read.name,
                b"algorithm" => &mut read.algorithm,
                b"secret_base64" => &mut read.secret_base64,
                b"secret_text" => &mut read.secret_text,
                _ => return Err(Unreadable),
            };
            if slot.is_some() {
                return Err(Unreadable);
            }
            let room = reader.raw_len()?;
            *slot = Some(reader.string(room)?);
            reader.space();
            match reader.next()? {
                b',' => {}
                b'}' => break,
                _ => return Err(Unreadable),
            }
        }
    }
    reader.space();
    if reader.at != body.len() {
        return Err(Unreadable);
    }
    let Members {
        name,
        algorithm,
        secret_base64,
        secret_text,
    } = read;
    Ok(Body {
        name: name.ok_or(Unreadable)?,
        algorithm,
        secret_base64,
        secret_text,
    })
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Result<u8, Unreadable> {
        let byte = self.peek().ok_or(Unreadable)?;
        self.at += 1;
        Ok(byte)
    }

    fn expect(&mut self, wanted: u8) -> Result<(), Unreadable> {
        match self.next()? {
            byte if byte == wanted => Ok(()),
            _ => Err(Unreadable),
        }
    }

    /// The whitespace of RFC 8259 section 2.
    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// The length of the raw text of the string that starts here, between its quotes, without
    /// reading it: the room that its decoded form never passes.
    fn raw_len(&self) -> Result<usize, Unreadable> {
        let rest = self.bytes.get(self.at..).ok_or(Unreadable)?;
        if rest.first() != Some(&b'"') {
            return Err(Unreadable);
        }
        let mut index = 1;
        loop {
            match rest.get(index) {
                None => return Err(Unreadable),
                Some(b'"') => return Ok(index - 1),
                Some(b'\\') => index += 2,
                Some(_) => index += 1,
            }
        }
    }

    /// The string that starts here, decoded into a buffer of `room` bytes that never grows. A
    /// string that needs more is refused.
    fn string(&mut self, room: usize) -> Result<Zeroizing<String>, Unreadable> {
        self.expect(b'"')?;
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(room));
        let reserved = out.capacity();
        let push = |out: &mut Vec<u8>, piece: &[u8]| {
            if out.len() + piece.len() > room {
                return Err(Unreadable);
            }
            out.extend_from_slice(piece);
            Ok(())
        };
        let start = self.at;
        loop {
            let byte = self.next()?;
            match byte {
                b'"' => break,
                b'\\' => {
                    // Wiped when it drops, on an early return too.
                    let mut utf8 = Zeroizing::new([0u8; 4]);
                    let character = match self.next()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode()?,
                        _ => return Err(Unreadable),
                    };
                    push(&mut out, character.encode_utf8(&mut utf8[..]).as_bytes())?;
                }
                // A control character goes in a string only as an escape (RFC 8259 section 7).
                0x00..=0x1F => return Err(Unreadable),
                plain => push(&mut out, &[plain])?,
            }
        }
        debug_assert_eq!(out.capacity(), reserved, "a decoded string grew");
        // The raw text must be UTF-8, which the escapes alone cannot break: a lone surrogate is
        // refused in `unicode`.
        let raw = self
            .bytes
            .get(start..self.at.saturating_sub(1))
            .ok_or(Unreadable)?;
        std::str::from_utf8(raw).map_err(|_| Unreadable)?;
        let bytes = std::mem::take(&mut *out);
        match String::from_utf8(bytes) {
            Ok(text) => Ok(Zeroizing::new(text)),
            Err(refused) => {
                // Wiped as it drops.
                drop(Zeroizing::new(refused.into_bytes()));
                Err(Unreadable)
            }
        }
    }

    /// The character of a `\u` escape, with the second half of a surrogate pair read here too.
    fn unicode(&mut self) -> Result<char, Unreadable> {
        let first = self.hex4()?;
        let point = match first {
            0xD800..=0xDBFF => {
                self.expect(b'\\')?;
                self.expect(b'u')?;
                let second = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&second) {
                    return Err(Unreadable);
                }
                0x1_0000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(second) - 0xDC00)
            }
            0xDC00..=0xDFFF => return Err(Unreadable),
            other => u32::from(other),
        };
        char::from_u32(point).ok_or(Unreadable)
    }

    fn hex4(&mut self) -> Result<u16, Unreadable> {
        let mut value = 0u16;
        for _ in 0..4 {
            let digit = match self.next()? {
                byte @ b'0'..=b'9' => byte - b'0',
                byte @ b'a'..=b'f' => byte - b'a' + 10,
                byte @ b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(Unreadable),
            };
            value = value * 16 + u16::from(digit);
        }
        Ok(value)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
