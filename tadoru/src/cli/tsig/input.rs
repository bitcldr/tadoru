//! The reader of the secret of `tadoru tsig add`: a file or standard input, straight from the
//! descriptor into one buffer of a fixed size, wiped at its drop, with no buffered reader and no
//! copy.
//!
//! A secret never comes from the command line, where `ps` and the history of the shell show it, and
//! never from a terminal, where it would show as it is typed. Every refusal is fixed words with the
//! place that was read and a code of the system at most, never a byte of what was read.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use tadoru_core::TsigKey;
use zeroize::Zeroizing;

use crate::cli::secret::Stop;

/// The form of the secret in its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// The base64 of RFC 4648 section 4, with its padding.
    Base64,
    /// Text, whose octets are its UTF-8.
    Text,
}

/// Where the secret is read from: a path, or `-` for standard input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Source {
    pub(crate) path: PathBuf,
    pub(crate) form: Form,
}

impl Source {
    fn is_input(&self) -> bool {
        self.path == Path::new("-")
    }

    /// The place, for the words of a refusal.
    fn shown(&self) -> String {
        match self.is_input() {
            true => String::from("standard input"),
            false => format!("the secret file {}", self.path.display()),
        }
    }
}

/// The room of a secret in base64: the base64 of the longest secret, a final `\r\n`, and one byte
/// that tells a longer input.
const BASE64_ROOM: usize = 684 + 3;
/// The room of a secret as text: the longest secret, a final `\r\n`, and one byte more.
const TEXT_ROOM: usize = TsigKey::SECRET_MAX + 3;

/// The octets of a secret that a file gave, wiped at its drop. Its `Debug` prints no octet.
pub(crate) struct GivenSecret(Zeroizing<Vec<u8>>);

impl GivenSecret {
    /// The octets of the secret.
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for GivenSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "GivenSecret(<{} octets>)", self.0.len())
    }
}

/// The octets of the secret of `source`, by the rules of a key: 16 to 512 octets, and for a text,
/// UTF-8 with no NUL and no line break. `input` is standard input, for `-`.
pub(crate) fn read_secret(source: &Source, input: BorrowedFd<'_>) -> Result<GivenSecret, Stop> {
    let opened;
    let descriptor = match source.is_input() {
        true => input,
        false => {
            opened = open(source)?;
            opened.as_fd()
        }
    };
    let example = "tadoru tsig add NAME --secret-file - < old.key";
    no_terminal(descriptor, &source.shown(), example).map_err(Stop::failed)?;
    let room = match source.form {
        Form::Base64 => BASE64_ROOM,
        Form::Text => TEXT_ROOM,
    };
    let bytes = read_bytes(descriptor, room, source)?;
    let octets = match source.form {
        Form::Base64 => decoded(&bytes, source)?,
        Form::Text => text(bytes, source)?,
    };
    length_rule(octets.len(), source)?;
    Ok(GivenSecret(octets))
}

/// Refuses a terminal at `descriptor`, which `shown` names. `example` is a command that pipes the secret in.
pub(crate) fn no_terminal(
    descriptor: BorrowedFd<'_>,
    shown: &str,
    example: &str,
) -> Result<(), String> {
    match std::io::IsTerminal::is_terminal(&descriptor) {
        false => Ok(()),
        true => Err(format!(
            "nothing changed: {shown} is a terminal, and a secret is not typed where it can show. Pipe \
             it in, as in `{example}`"
        )),
    }
}

fn open(source: &Source) -> Result<OwnedFd, Stop> {
    rustix::fs::open(
        &source.path,
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| {
        Stop::failed(format!(
            "nothing changed: {} could not be opened: {}",
            source.shown(),
            std::io::Error::from(errno)
        ))
    })
}

/// The bytes of `descriptor` until its end, into one buffer of `room`, with one final line break
/// removed. An input that fills the buffer is refused at once, and the rest of it is not read.
fn read_bytes(
    descriptor: BorrowedFd<'_>,
    room: usize,
    source: &Source,
) -> Result<Zeroizing<Vec<u8>>, Stop> {
    let mut bytes = Zeroizing::new(vec![0u8; room]);
    let mut filled = 0;
    loop {
        if filled == bytes.len() {
            return Err(Stop::failed(format!(
                "nothing changed: {} holds more than a secret of {} octets takes",
                source.shown(),
                TsigKey::SECRET_MAX
            )));
        }
        match rustix::io::read(descriptor, &mut bytes[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(Errno::INTR) => {}
            Err(errno) => {
                return Err(Stop::failed(format!(
                    "nothing changed: {} could not be read: {}",
                    source.shown(),
                    std::io::Error::from(errno)
                )));
            }
        }
    }
    bytes.truncate(filled);
    // One final `\n` or `\r\n`, and nothing more.
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(filled - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(filled - 1);
    }
    Ok(bytes)
}

/// The octets of base64 text, decoded into a buffer of their bound that never grows.
fn decoded(text: &[u8], source: &Source) -> Result<Zeroizing<Vec<u8>>, Stop> {
    // The room is one octet more than the rule takes, and the three that the decoder asks for. The
    // longest text that the buffer of the read keeps decodes to fewer.
    let mut octets = Zeroizing::new(vec![0u8; TsigKey::SECRET_MAX + 3]);
    let written = base64::engine::general_purpose::STANDARD
        .decode_slice(text, &mut octets[..])
        .map_err(|_| {
            Stop::failed(format!(
                "nothing changed: the secret in {} is not base64 of RFC 4648 section 4 with its \
                 padding",
                source.shown()
            ))
        })?;
    octets.truncate(written);
    Ok(octets)
}

/// The octets of a secret given as text: UTF-8 with no NUL and no line break, kept with no copy.
fn text(bytes: Zeroizing<Vec<u8>>, source: &Source) -> Result<Zeroizing<Vec<u8>>, Stop> {
    let refused = |why: &str| {
        Stop::failed(format!(
            "nothing changed: the secret text in {} {why}",
            source.shown()
        ))
    };
    if std::str::from_utf8(&bytes).is_err() {
        return Err(refused("is not UTF-8"));
    }
    if bytes.contains(&0) {
        return Err(refused("holds a NUL"));
    }
    if bytes.iter().any(|byte| matches!(byte, b'\n' | b'\r')) {
        return Err(refused("holds a line break before its end"));
    }
    Ok(bytes)
}

/// The rule of the length of a given secret, as the route holds it.
fn length_rule(octets: usize, source: &Source) -> Result<(), Stop> {
    let (bound, word) = match octets {
        _ if octets < TsigKey::SECRET_MIN => (TsigKey::SECRET_MIN, "least"),
        _ if octets > TsigKey::SECRET_MAX => (TsigKey::SECRET_MAX, "most"),
        _ => return Ok(()),
    };
    Err(Stop::failed(format!(
        "nothing changed: a secret takes at {word} {bound} octets, and the one in {} has {octets}",
        source.shown()
    )))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../tests/tsig_input.rs"]
mod tests;
