//! The transport of the transfer that a copy came over: plain TCP, TLS or QUIC. The load of a copy
//! knows it and writes it in the header of `secondary.zone`, so a start reads it back, and the
//! stamp of the copy carries it ([`CopyStamp::over`](super::CopyStamp::over)).
//!
//! The header holds it as an optional line, `;over=tls` or `;over=quic`, and a copy over plain TCP
//! holds no line. A build that does not know the line reads it as a comment and serves the copy. So
//! a later build can write a word that this build does not know, and this build reads it as
//! [`StoredOver::Unknown`] and still serves the copy.

/// The transport of the transfer of a copy, as a load knows it and the writer writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CopyOver {
    /// Plain DNS over TCP: no line in the header.
    Tcp,
    /// DNS over TLS: the line `;over=tls`.
    Tls,
    /// DNS over QUIC: the line `;over=quic`.
    Quic,
}

impl CopyOver {
    /// The word of the transport: `tcp`, `tls` or `quic`.
    pub fn word(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Quic => "quic",
        }
    }
}

/// The transport that a header or a stamp holds: one that this build knows, or a word that a later
/// build wrote and this build does not know. The writer takes a [`CopyOver`] alone, so no build
/// writes `Unknown` back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoredOver {
    Known(CopyOver),
    Unknown,
}

impl StoredOver {
    /// The word of the transport, or `unknown` for a word that this build does not know.
    pub fn word(self) -> &'static str {
        match self {
            Self::Known(over) => over.word(),
            Self::Unknown => "unknown",
        }
    }
}

impl From<CopyOver> for StoredOver {
    fn from(over: CopyOver) -> Self {
        Self::Known(over)
    }
}

/// The most octets of a word of the line of the transport.
pub(super) const WORD: usize = 16;

/// The transport that `value` names, the value of a line `;over=` with its line feed, or `None`
/// where it is not a word and its line feed: 1 to [`WORD`] octets, each a lower-case ASCII letter,
/// a digit or `-`, the first a letter. `tls` and `quic` are the transports that this build knows.
/// Every other word is [`StoredOver::Unknown`], `tcp` among them, since no build writes a line for
/// a copy over plain TCP.
pub(super) fn read_word(value: &str) -> Option<StoredOver> {
    let word = value.strip_suffix('\n')?;
    let well_formed = (1..=WORD).contains(&word.len())
        && word.starts_with(|first: char| first.is_ascii_lowercase())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    well_formed.then_some(match word {
        "tls" => StoredOver::Known(CopyOver::Tls),
        "quic" => StoredOver::Known(CopyOver::Quic),
        _ => StoredOver::Unknown,
    })
}
