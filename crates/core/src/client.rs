//! What a client is called, and the number the query path carries instead.
//!
//! Two types, and the split is what each one is for. A [`ClientName`] is what an
//! operator wrote and what a log row shows. A [`ClientId`] is where that name sits
//! in one revision's table, so a request carries a number and the writer turns it
//! back into a name.
//!
//! In `core` because `config` builds the table and `pipeline` reads it, and neither
//! crate can name a type inside the other (`00-project/01-architecture.md`).
//!
//! See `docs/04-blocking-and-first-deploy/05-client-identity.md`.

/// Why some text is not a client name.
///
/// A detail enum rather than a crate error, the same as `blocklist::IdProblem`
/// (`06-rust-style.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameProblem {
    Empty,
    TooLong { bytes: usize, limit: usize },
    Character { byte: u8 },
}

impl core::fmt::Display for NameProblem {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => write!(out, "it is empty"),
            Self::TooLong { bytes, limit } => {
                write!(out, "it is {bytes} bytes, and a client name holds {limit}")
            }
            Self::Character { byte } => write!(
                out,
                "it holds the byte {byte:#04x}, and a client name holds lower case letters, \
                 digits and -"
            ),
        }
    }
}

/// What a client is called.
///
/// One word an operator reads: it names the client in `clients.toml`, the group it
/// joins (`06-client-groups.md`), and the column a query log row carries. So it is
/// checked like a name rather than kept as a string.
///
/// The same alphabet as a blocklist source id, for one reason: a reader of a log
/// row meets both, and two spellings of "a name in this server" is one thing
/// written twice.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientName(String);

impl ClientName {
    /// The longest name, in bytes.
    pub const MAX: usize = 40;

    /// The client every query that matches no selector gets.
    ///
    /// Reserved. A `[[client]]` that takes this name is refused, because the
    /// fallback is not a client to declare: it has no selectors, and a second thing
    /// with this name makes a log row ambiguous.
    pub const FALLBACK: &'static str = "default";

    /// Read one name.
    ///
    /// Uniqueness is not checked here. One file holds the clients, and the file is
    /// what knows whether a name is in it twice.
    pub fn new(text: &str) -> Result<Self, NameProblem> {
        if text.is_empty() {
            return Err(NameProblem::Empty);
        }
        if text.len() > Self::MAX {
            return Err(NameProblem::TooLong {
                bytes: text.len(),
                limit: Self::MAX,
            });
        }
        for byte in text.bytes() {
            let allowed = byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
            if !allowed {
                return Err(NameProblem::Character { byte });
            }
        }
        Ok(Self(String::from(text)))
    }

    /// The name of the fallback client, which every table holds at index zero.
    pub fn fallback() -> Self {
        Self(String::from(Self::FALLBACK))
    }

    /// Whether this is the name of the fallback client.
    pub fn is_fallback(&self) -> bool {
        self.0 == Self::FALLBACK
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for ClientName {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(&self.0)
    }
}

/// Which client, as a place in one revision's table.
///
/// A number rather than a name, because the query path answers "who asked" for
/// every query and a name is an allocation. The log writer asks the table what the
/// number means, so the row still carries the word an operator wrote.
///
/// An id belongs to the table it came from. Two revisions can number their clients
/// differently, so an id is never stored and never sent anywhere: a snapshot holds
/// the table and the ids together, which is how `07-hot-reload.md` already
/// publishes a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(u16);

impl ClientId {
    /// The fallback client, which every table holds at index zero.
    ///
    /// A table with no clients in it still has this one, so "who asked" always has
    /// an answer and the caller never handles an absent client.
    pub const FALLBACK: Self = Self(0);

    /// How many clients one table can number.
    pub const MAX: usize = u16::MAX as usize;

    /// The client at one place in the table, or `None` past what an id can count.
    ///
    /// The bound is the width of the number rather than a policy. `clients.toml`
    /// carries its own, much smaller, limit on how many clients a file names.
    pub fn at(index: usize) -> Option<Self> {
        u16::try_from(index).ok().map(Self)
    }

    /// Where in the table this is.
    pub fn index(self) -> usize {
        usize::from(self.0)
    }
}

impl Default for ClientId {
    /// The fallback client. A query nothing matched is that client, not an absent
    /// one.
    fn default() -> Self {
        Self::FALLBACK
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_lower_case_letters_digits_and_hyphens() {
        assert_eq!(
            ClientName::new("kids-tablet").map(|name| name.to_string()),
            Ok(String::from("kids-tablet"))
        );
        assert_eq!(ClientName::new(""), Err(NameProblem::Empty));
        assert_eq!(
            ClientName::new("Kids"),
            Err(NameProblem::Character { byte: b'K' })
        );
        assert_eq!(
            ClientName::new("kids tablet"),
            Err(NameProblem::Character { byte: b' ' })
        );
        assert_eq!(
            ClientName::new(&"a".repeat(ClientName::MAX + 1)),
            Err(NameProblem::TooLong {
                bytes: ClientName::MAX + 1,
                limit: ClientName::MAX
            })
        );
    }

    /// `default` is a name this type reads. The file is what refuses it, because
    /// the refusal names the file and the client (`05-client-identity.md`).
    #[test]
    fn the_fallback_name_is_a_name_this_type_reads() {
        let name = ClientName::new(ClientName::FALLBACK).expect("a name");
        assert!(name.is_fallback());
        assert_eq!(name, ClientName::fallback());
        assert!(!ClientName::new("kids").expect("a name").is_fallback());
    }

    #[test]
    fn an_id_is_a_place_in_the_table() {
        assert_eq!(ClientId::FALLBACK.index(), 0);
        assert_eq!(ClientId::default(), ClientId::FALLBACK);
        assert_eq!(ClientId::at(7).expect("in range").index(), 7);
        assert_eq!(ClientId::at(ClientId::MAX + 1), None);
    }
}
