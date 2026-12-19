//! A reader of JSON for the answers of the routes of the TSIG keys, that copies and decodes nothing.
//!
//! An answer can hold a secret, so no part of it may go where nothing wipes it. A parser that
//! decodes strings, or that words its errors, copies the text that it reads: `serde_json` decodes
//! an escaped string into a buffer of its own, and writes the string of a value of the wrong type
//! into its error, and neither is wiped. This one only finds where each value begins and ends. A
//! value is a slice of the answer, a string with its escapes still in it, and an error is `None`.
//! The vectors that it makes hold slices, not text.
//!
//! It reads RFC 8259 with four limits more, for what the routes write. Only a string that is the
//! value of a member can hold an escape, and only `\\` and `\"`, which a key name in presentation
//! form needs. A member name twice in one object refuses the answer, and so do more than
//! [`MEMBERS`] members in one. Values nest at most [`DEPTH`] deep, and an answer holds at most
//! [`VALUES`] values.

/// How deep values nest at most. A list nests five deep: the answer, `keys`, a key, `used_by`, and
/// a use.
const DEPTH: usize = 8;

/// The most members of one object. An object of these routes holds at most seven, and a cap keeps
/// the check of a member twice short.
const MEMBERS: usize = 64;

/// The most values in one answer. The largest list holds three at the top, eight for each of 256
/// keys (its object and its seven members), and three for each of its settings of `used_by` (its
/// object, `zone` and `setting`).
const VALUES: usize = 250_000;

const _: () = assert!(3 + tadoru_core::TsigKeys::MAX * 8 + 3 * super::online::MOST_USES <= VALUES);

/// One value of an answer. Its `Debug` shows the shape alone, and no text of the answer.
#[derive(PartialEq, Eq)]
pub(super) enum Json<'a> {
    /// The members of an object, in order.
    Object(Vec<(&'a str, Json<'a>)>),
    Array(Vec<Json<'a>>),
    /// A string, between its quotes, with its escapes still in it.
    String(&'a str),
    /// A number, `true`, `false` or `null`, as its text.
    Scalar(&'a str),
}

impl std::fmt::Debug for Json<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Object(members) => {
                write!(formatter, "Object(")?;
                formatter
                    .debug_list()
                    .entries(members.iter().map(|(_, value)| value))
                    .finish()?;
                write!(formatter, ")")
            }
            Self::Array(values) => {
                write!(formatter, "Array(")?;
                formatter.debug_list().entries(values).finish()?;
                write!(formatter, ")")
            }
            Self::String(text) => write!(formatter, "String(<{} bytes>)", text.len()),
            Self::Scalar(text) => write!(formatter, "Scalar(<{} bytes>)", text.len()),
        }
    }
}

impl<'a> Json<'a> {
    /// The value of the member `name`, where this is an object that has one.
    pub(super) fn member(&self, name: &str) -> Option<&Json<'a>> {
        match self {
            Self::Object(members) => members
                .iter()
                .find_map(|(key, value)| (*key == name).then_some(value)),
            _ => None,
        }
    }

    pub(super) fn array(&self) -> Option<&[Json<'a>]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }
}

/// The answer `body`, where it is UTF-8 and one object, by the rules above.
pub(super) fn object(body: &[u8]) -> Option<Json<'_>> {
    let text = std::str::from_utf8(body).ok()?;
    let mut reader = Reader {
        text,
        at: 0,
        values: 0,
    };
    reader.space();
    if reader.peek() != Some(b'{') {
        return None;
    }
    let value = reader.value(0, false)?;
    reader.space();
    (reader.at == text.len()).then_some(value)
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    values: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// Step over `byte`, past white space before it.
    fn take(&mut self, byte: u8) -> Option<()> {
        self.space();
        (self.peek() == Some(byte)).then(|| self.at += 1)
    }

    /// One value at `depth`. `escapes` says whether a string here can hold an escape.
    fn value(&mut self, depth: usize, escapes: bool) -> Option<Json<'a>> {
        if depth >= DEPTH {
            return None;
        }
        self.values += 1;
        if self.values > VALUES {
            return None;
        }
        self.space();
        match self.peek()? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string(escapes).map(Json::String),
            _ => self.scalar().map(Json::Scalar),
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json<'a>> {
        self.at += 1;
        let mut members: Vec<(&'a str, Json<'a>)> = Vec::new();
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Some(Json::Object(members));
        }
        loop {
            self.space();
            if self.peek() != Some(b'"') {
                return None;
            }
            if members.len() == MEMBERS {
                return None;
            }
            let name = self.string(false)?;
            if members.iter().any(|(seen, _)| *seen == name) {
                return None;
            }
            self.take(b':')?;
            let value = self.value(depth + 1, true)?;
            members.push((name, value));
            self.space();
            match self.peek()? {
                b',' => self.at += 1,
                b'}' => {
                    self.at += 1;
                    return Some(Json::Object(members));
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Json<'a>> {
        self.at += 1;
        let mut values = Vec::new();
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Some(Json::Array(values));
        }
        loop {
            values.push(self.value(depth + 1, false)?);
            self.space();
            match self.peek()? {
                b',' => self.at += 1,
                b']' => {
                    self.at += 1;
                    return Some(Json::Array(values));
                }
                _ => return None,
            }
        }
    }

    /// A string, as the slice between its quotes. Where `escapes` is false, it holds no backslash.
    /// A control byte is refused, as JSON asks.
    fn string(&mut self, escapes: bool) -> Option<&'a str> {
        self.at += 1;
        let start = self.at;
        let bytes = self.text.as_bytes();
        loop {
            match *bytes.get(self.at)? {
                b'"' => break,
                b'\\' if escapes && matches!(bytes.get(self.at + 1), Some(b'\\' | b'"')) => {
                    self.at += 2;
                }
                b'\\' | 0x00..=0x1f => return None,
                _ => self.at += 1,
            }
        }
        let text = self.text.get(start..self.at)?;
        self.at += 1;
        Some(text)
    }

    /// `true`, `false`, `null`, or a number by the grammar of RFC 8259 section 6.
    fn scalar(&mut self) -> Option<&'a str> {
        let rest = self.text.get(self.at..)?;
        for word in ["true", "false", "null"] {
            if rest.starts_with(word) {
                self.at += word.len();
                return Some(word);
            }
        }
        let start = self.at;
        let bytes = self.text.as_bytes();
        let digits = |at: &mut usize| {
            let from = *at;
            while bytes.get(*at).is_some_and(u8::is_ascii_digit) {
                *at += 1;
            }
            *at > from
        };
        let mut at = self.at;
        if bytes.get(at) == Some(&b'-') {
            at += 1;
        }
        match bytes.get(at) {
            Some(b'0') => at += 1,
            Some(b'1'..=b'9') => {
                digits(&mut at);
            }
            _ => return None,
        }
        if bytes.get(at) == Some(&b'.') {
            at += 1;
            if !digits(&mut at) {
                return None;
            }
        }
        if matches!(bytes.get(at), Some(b'e' | b'E')) {
            at += 1;
            if matches!(bytes.get(at), Some(b'+' | b'-')) {
                at += 1;
            }
            if !digits(&mut at) {
                return None;
            }
        }
        self.at = at;
        self.text.get(start..at)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../tests/tsig_json.rs"]
mod tests;
