//! The text of a key file: a small part of TOML with one spelling for each content.
//!
//! The reader is by hand and not a TOML crate, because such a crate copies each string into memory
//! that nothing wipes, and quotes a line of the file in its errors. This one borrows each field
//! from the buffer of its caller.

use dns_proto::Name;
use zeroize::Zeroizing;

use crate::base64;
use crate::error::{KeyFileError, KeySetError};
use crate::key::{KeyRole, SigningAlgorithm};
use crate::key_file::{KeyFile, KeyMode, RolloverState, StoredKey};

/// The form that this build writes and reads.
const VERSION: &[u8] = b"1";

/// The longest version, in digits. Each later form keeps a first line `version = N` with a number
/// of at most this length, so that an older build knows a later file from a damaged one.
const VERSION_DIGITS: usize = 9;

/// Room for the text of the head without the apex, and for that of a key without its base64.
const HEAD_ROOM: usize = 160;
const KEY_ROOM: usize = 80;

/// The longest apex in the file: 255 octets, of which each one takes `\\` and three digits.
const APEX_MAX: usize = 255 * 5;

/// The lines up to the apex, and room for them.
pub(crate) const APEX_LINES: usize = 3;
pub(crate) const APEX_OCTETS: usize = HEAD_ROOM + APEX_MAX;

/// Each legal set fits in the file.
const _: () = assert!(
    HEAD_ROOM + APEX_MAX + KeyFile::MAX_KEYS * (KEY_ROOM + base64::MAX_TEXT) <= KeyFile::MAX_OCTETS
);

pub(crate) struct Head {
    pub(crate) revision: u64,
    pub(crate) algorithm: SigningAlgorithm,
    pub(crate) mode: KeyMode,
}

/// One key of the text. `private` is its base64, not decoded yet.
pub(crate) struct Entry<'a> {
    pub(crate) tag: u16,
    pub(crate) role: KeyRole,
    pub(crate) state: RolloverState,
    pub(crate) private: &'a [u8],
}

const ALGORITHMS: [(SigningAlgorithm, &str); 3] = [
    (SigningAlgorithm::RsaSha256, "rsasha256"),
    (SigningAlgorithm::EcdsaP256Sha256, "ecdsap256sha256"),
    (SigningAlgorithm::Ed25519, "ed25519"),
];
const MODES: [(KeyMode, &str); 2] = [(KeyMode::Csk, "csk"), (KeyMode::KskZsk, "ksk-zsk")];
const ROLES: [(KeyRole, &str); 3] = [
    (KeyRole::Zsk, "zsk"),
    (KeyRole::Ksk, "ksk"),
    (KeyRole::Csk, "csk"),
];
const STATES: [(RolloverState, &str); 3] = [
    (RolloverState::Incoming, "incoming"),
    (RolloverState::Active, "active"),
    (RolloverState::Outgoing, "outgoing"),
];

/// The word of `value`. A test holds that each table names each value.
fn word<T: PartialEq>(table: &[(T, &'static str)], value: &T) -> &'static str {
    table
        .iter()
        .find(|(of, _)| of == value)
        .map_or("", |(_, word)| word)
}

fn value<T: Copy>(table: &[(T, &'static str)], word: &[u8]) -> Option<T> {
    table
        .iter()
        .find(|(_, of)| of.as_bytes() == word)
        .map(|(value, _)| *value)
}

/// The canonical text of `apex` as a TOML string without its quotes: the presentation form in lower
/// case, which is printable ASCII, with an escape before each `\` and `"`.
fn apex_text(apex: &Name<'_>) -> String {
    let mut text = String::with_capacity(APEX_MAX);
    for character in apex.to_string().chars() {
        if matches!(character, '\\' | '"') {
            text.push('\\');
        }
        text.push(character.to_ascii_lowercase());
    }
    text
}

fn revision_text(revision: u64) -> String {
    revision.to_string()
}

/// The whole file, in one buffer that is wiped and never grows.
pub(crate) fn write(head: &Head, apex: &Name<'_>, keys: &[StoredKey]) -> Zeroizing<Vec<u8>> {
    let room: usize = keys
        .iter()
        .map(|key| KEY_ROOM + base64::encoded_len(key.stored().octets().len()))
        .sum();
    let mut out = Zeroizing::new(Vec::with_capacity(HEAD_ROOM + APEX_MAX + room));
    let head = format!(
        "version = 1\nrevision = {}\napex = \"{}\"\nalgorithm = \"{}\"\nmode = \"{}\"\nkeys = {}\n",
        revision_text(head.revision),
        apex_text(apex),
        word(&ALGORITHMS, &head.algorithm),
        word(&MODES, &head.mode),
        keys.len(),
    );
    out.extend_from_slice(head.as_bytes());
    for key in keys {
        let public = format!(
            "\n[[key]]\ntag = {}\nrole = \"{}\"\nstate = \"{}\"\nprivate = \"",
            key.key().dnskey().key_tag(),
            word(&ROLES, &key.key().role()),
            word(&STATES, &key.state()),
        );
        out.extend_from_slice(public.as_bytes());
        base64::encode(key.stored().octets(), &mut out);
        out.extend_from_slice(b"\"\n");
    }
    out
}

/// Reads the first line, and gives what follows it. An error where the file is not of this form.
pub(crate) fn version(text: &[u8]) -> Result<&[u8], KeyFileError> {
    let mut lines = Lines(text);
    let version = lines.field("version").ok_or(KeyFileError::NotTheForm)?;
    let number = (1..=VERSION_DIGITS).contains(&version.len())
        && version.iter().all(u8::is_ascii_digit)
        && version[0] != b'0';
    match number {
        true if version == VERSION => Ok(lines.0),
        true => Err(KeyFileError::Version),
        false => Err(KeyFileError::NotTheForm),
    }
}

/// Reads the revision from what follows the first line, and nothing after the apex.
pub(crate) fn revision_of(text: &[u8], apex: &Name<'_>) -> Result<u64, KeyFileError> {
    Lines(text).revision_of(apex)
}

/// The revision that `written` says, in the one spelling that [`write`] gives and in its range.
fn canonical(revision: u64, written: &[u8]) -> Result<u64, KeyFileError> {
    if !(1..=KeyFile::MAX_REVISION).contains(&revision) {
        return Err(KeySetError::Revision.into());
    }
    match revision_text(revision).as_bytes() == written {
        true => Ok(revision),
        false => Err(KeyFileError::NotTheForm),
    }
}

/// Reads the apex from what follows the first line, and nothing after it. The text of the apex must be
/// the one that [`write`] gives, so an apex has one spelling here too.
pub(crate) fn apex_of(text: &[u8]) -> Result<Name<'static>, KeyFileError> {
    let form = KeyFileError::NotTheForm;
    let mut lines = Lines(text);
    let (revision, revision_text) = lines.revision()?;
    let written = lines.string("apex").ok_or(form)?;
    if written.len() > APEX_MAX {
        return Err(form);
    }
    let mut name = String::with_capacity(written.len());
    let mut octets = written.iter().copied();
    while let Some(octet) = octets.next() {
        let octet = match octet {
            b'\\' => octets.next().ok_or(form)?,
            octet => octet,
        };
        name.push(char::from(octet));
    }
    let apex = Name::from_text(&name).ok_or(form)?;
    canonical(revision, revision_text)?;
    match apex_text(&apex).as_bytes() == written {
        true => Ok(apex),
        false => Err(form),
    }
}

/// Reads what follows the first line. The keys are not decoded.
pub(crate) fn read<'a>(
    text: &'a [u8],
    apex: &Name<'_>,
) -> Result<(Head, Vec<Entry<'a>>), KeyFileError> {
    let mut lines = Lines(text);
    let form = KeyFileError::NotTheForm;
    let revision = lines.revision_of(apex)?;
    let head = Head {
        revision,
        algorithm: lines.word("algorithm", &ALGORITHMS).ok_or(form)?,
        mode: lines.word("mode", &MODES).ok_or(form)?,
    };
    let count = lines.number("keys").ok_or(form)?;
    if !(1..=KeyFile::MAX_KEYS as u64).contains(&count) {
        return Err(KeySetError::Count.into());
    }
    let entries = (0..count)
        .map(|_| lines.entry())
        .collect::<Option<Vec<_>>>()
        .ok_or(form)?;
    match lines.0.is_empty() {
        true => Ok((head, entries)),
        false => Err(form),
    }
}

/// The lines that are not read yet. Each one ends with a line feed, the last one too.
struct Lines<'a>(&'a [u8]);

impl<'a> Lines<'a> {
    fn line(&mut self) -> Option<&'a [u8]> {
        let end = self.0.iter().position(|octet| *octet == b'\n')?;
        let line = &self.0[..end];
        self.0 = &self.0[end + 1..];
        Some(line)
    }

    /// The value of the next line, `name = value`.
    fn field(&mut self, name: &str) -> Option<&'a [u8]> {
        self.line()?
            .strip_prefix(name.as_bytes())?
            .strip_prefix(b" = ")
    }

    /// The revision of a file of the zone `apex`.
    fn revision_of(&mut self, apex: &Name<'_>) -> Result<u64, KeyFileError> {
        let (revision, written) = self.revision()?;
        // Compared as text, so nothing of a line that can hold anything is copied.
        match self.string("apex").ok_or(KeyFileError::NotTheForm)? == apex_text(apex).as_bytes() {
            true => canonical(revision, written),
            false => Err(KeyFileError::OtherApex),
        }
    }

    /// The number of the line of the revision, with its text, which is not checked yet.
    fn revision(&mut self) -> Result<(u64, &'a [u8]), KeyFileError> {
        let form = KeyFileError::NotTheForm;
        let written = self.field("revision").ok_or(form)?;
        let text = std::str::from_utf8(written).map_err(|_| form)?;
        Ok((text.parse().map_err(|_| form)?, written))
    }

    fn string(&mut self, name: &str) -> Option<&'a [u8]> {
        self.field(name)?.strip_prefix(b"\"")?.strip_suffix(b"\"")
    }

    fn number(&mut self, name: &str) -> Option<u64> {
        std::str::from_utf8(self.field(name)?).ok()?.parse().ok()
    }

    fn word<T: Copy>(&mut self, name: &str, table: &[(T, &'static str)]) -> Option<T> {
        value(table, self.string(name)?)
    }

    fn entry(&mut self) -> Option<Entry<'a>> {
        if !self.line()?.is_empty() || self.line()? != b"[[key]]" {
            return None;
        }
        Some(Entry {
            tag: self.number("tag")?.try_into().ok()?,
            role: self.word("role", &ROLES)?,
            state: self.word("state", &STATES)?,
            private: self.string("private")?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::NewKeyAlgorithm;

    /// The room holds the longest head and the longest key, so the buffer never moves. Break: a
    /// smaller room.
    #[test]
    fn the_buffer_of_a_file_never_grows() {
        let longest = ["\\200".repeat(63), "\\200".repeat(63), "\\200".repeat(63)].join(".")
            + "."
            + &"\\200".repeat(61);
        let apex = Name::from_text(&longest).unwrap();
        assert_eq!(apex.wire().len(), 255);
        assert!(apex_text(&apex).len() <= APEX_MAX);
        let head = Head {
            revision: u64::MAX,
            algorithm: SigningAlgorithm::EcdsaP256Sha256,
            mode: KeyMode::KskZsk,
        };
        let key = |state| {
            StoredKey::generate(NewKeyAlgorithm::EcdsaP256Sha256, KeyRole::Zsk, state).unwrap()
        };
        let keys = [RolloverState::Incoming, RolloverState::Outgoing].map(key);
        let fixed = write(&head, &apex, &[]).len() - apex_text(&apex).len();
        assert!(fixed <= HEAD_ROOM, "{fixed}");
        let text = write(&head, &apex, &keys);
        let bases: usize = keys
            .iter()
            .map(|key| base64::encoded_len(key.stored().octets().len()))
            .sum();
        let used = text.len() - write(&head, &apex, &[]).len() - bases;
        // A tag has 1 to 5 digits.
        assert!(used + 2 * 4 <= 2 * KEY_ROOM, "{used}");
        let room = HEAD_ROOM + APEX_MAX + 2 * KEY_ROOM + bases;
        assert_eq!(text.capacity(), room);
    }

    /// Each value of an enum has its own word, which reads back. Break: a value left out.
    #[test]
    fn each_value_has_a_word() {
        for algorithm in [
            SigningAlgorithm::RsaSha256,
            SigningAlgorithm::EcdsaP256Sha256,
            SigningAlgorithm::Ed25519,
        ] {
            let word = word(&ALGORITHMS, &algorithm);
            assert_eq!(value(&ALGORITHMS, word.as_bytes()), Some(algorithm));
        }
        for role in [KeyRole::Zsk, KeyRole::Ksk, KeyRole::Csk] {
            assert_eq!(value(&ROLES, word(&ROLES, &role).as_bytes()), Some(role));
        }
        for state in [
            RolloverState::Incoming,
            RolloverState::Active,
            RolloverState::Outgoing,
        ] {
            assert_eq!(
                value(&STATES, word(&STATES, &state).as_bytes()),
                Some(state)
            );
        }
        for mode in [KeyMode::Csk, KeyMode::KskZsk] {
            assert_eq!(value(&MODES, word(&MODES, &mode).as_bytes()), Some(mode));
        }
    }
}
