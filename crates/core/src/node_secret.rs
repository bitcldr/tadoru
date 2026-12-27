//! The secrets of one node: the closed set of their names, the rule of a value, and the closed sets
//! of words that say why a secret is unreadable, why a value is refused, and what its reload did.
//!
//! Every type here is a name or a word of a closed set. None of them holds a value or a byte of
//! one, so each can go into an answer, a log line or the health as it is. The files, the task that
//! writes them and the routes live in the binary and in `api`.

use crate::{PasswordMisfit, Secret};

/// A secret of the node, by its name. The set is closed: a name outside it is not a secret.
///
/// The name is also the name of its file, `secrets/node/<name>` under the state root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeSecret {
    /// The password of the PKCS #12 file that `tls_pkcs12_file` names.
    TlsPkcs12Password,
    /// The password of the user of `outbound_proxy`.
    OutboundProxyPassword,
}

impl NodeSecret {
    /// Every name, in the order of [`NodeSecret::index`].
    pub const ALL: [Self; 2] = [Self::TlsPkcs12Password, Self::OutboundProxyPassword];

    /// The longest value, in bytes.
    pub const LARGEST: usize = 1024;

    /// The name, as the routes, the command and the file spell it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::TlsPkcs12Password => "tls_pkcs12_password",
            Self::OutboundProxyPassword => "outbound_proxy_password",
        }
    }

    /// The secret of a name, exactly as [`NodeSecret::name`] spells it.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|secret| secret.name() == name)
    }

    /// The place of the name in [`NodeSecret::ALL`], for a table with one entry for each name.
    pub const fn index(self) -> usize {
        match self {
            Self::TlsPkcs12Password => 0,
            Self::OutboundProxyPassword => 1,
        }
    }

    /// Whether `value` can be this secret: 1 to 1024 bytes of UTF-8, with no NUL and no line
    /// break. One rule for the routes, the command, the task and the read of a file.
    pub fn check(self, value: &Secret) -> Result<(), BadValue> {
        check_length(value)?;
        let text = value.expose();
        if text.contains('\0') {
            return Err(BadValue::Nul);
        }
        if text.contains(['\n', '\r']) {
            return Err(BadValue::LineBreak);
        }
        Ok(())
    }
}

impl std::fmt::Display for NodeSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

/// The bounds of the length of a value, one rule for a secret of the node and a shared one.
pub(crate) fn check_length(value: &Secret) -> Result<(), BadValue> {
    match value.len() {
        0 => Err(BadValue::Empty),
        length if length > NodeSecret::LARGEST => Err(BadValue::TooLong),
        _ => Ok(()),
    }
}

/// Why a value cannot be a secret. No text holds a part of the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BadValue {
    #[error("the value is empty")]
    Empty,
    #[error("the value is longer than 1024 bytes")]
    TooLong,
    #[error("the value holds a NUL")]
    Nul,
    #[error("the value holds a line break")]
    LineBreak,
    /// Of a shared secret alone.
    #[error("the value holds a character that is not printable ASCII")]
    NotPrintable,
}

/// Why a secret is unreadable, not absent: one word of a closed set, which the health shows.
///
/// A start reads a file only where it and the directories above it pass their checks. The words
/// that start with `directory_` are about `secrets/` or the directory of the file below it, and then
/// every name of that directory has the same word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFault {
    /// The file is a symbolic link.
    Link,
    /// The file has a second name, a hard link. Of a shared secret alone. The health has the word of
    /// [`SecretFault::Link`] for it.
    HardLink,
    /// The file is not a regular file.
    NotAFile,
    /// Another user than the one that runs the server owns the file.
    WrongOwner,
    /// The mode of the file is not 0600.
    WrongMode,
    /// The file is empty.
    Empty,
    /// The file is larger than 1024 bytes.
    TooLarge,
    /// The file is not UTF-8.
    NotUtf8,
    /// The file holds a character that its secret cannot hold, such as a NUL or a line break.
    BadCharacter,
    /// The file does not open or read.
    Unread,
    /// `secrets/` or a directory below it is a symbolic link.
    DirectoryLink,
    /// `secrets/` or a directory below it is not a directory.
    DirectoryNotADirectory,
    /// Another user than the one that runs the server owns `secrets/` or a directory below it.
    DirectoryWrongOwner,
    /// The mode of `secrets/` or a directory below it is not 0700.
    DirectoryWrongMode,
    /// `secrets/` or a directory below it does not open.
    DirectoryUnread,
    /// A write or a clear ended in a state the server does not know, and the look at the disk
    /// after it failed. The next change of the name reads the disk again.
    Unsettled,
}

impl SecretFault {
    /// The word of the health.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Link | Self::HardLink => "link",
            Self::NotAFile => "not_a_file",
            Self::WrongOwner => "wrong_owner",
            Self::WrongMode => "wrong_mode",
            Self::Empty => "empty",
            Self::TooLarge => "too_large",
            Self::NotUtf8 => "not_utf8",
            Self::BadCharacter => "bad_character",
            Self::Unread => "unread",
            Self::DirectoryLink => "directory_link",
            Self::DirectoryNotADirectory => "directory_not_a_directory",
            Self::DirectoryWrongOwner => "directory_wrong_owner",
            Self::DirectoryWrongMode => "directory_wrong_mode",
            Self::DirectoryUnread => "directory_unread",
            Self::Unsettled => "unsettled",
        }
    }
}

/// A sentence for a person, as a log line gives it.
impl std::fmt::Display for SecretFault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Link => "the file is a symbolic link",
            Self::HardLink => "the file has a second name, a hard link",
            Self::NotAFile => "the file is not a regular file",
            Self::WrongOwner => "the file is not owned by the user that runs the server",
            Self::WrongMode => "the mode of the file is not 0600",
            Self::Empty => "the file is empty",
            Self::TooLarge => "the file is larger than 1024 bytes",
            Self::NotUtf8 => "the file is not UTF-8",
            Self::BadCharacter => {
                "the file holds a character that the secret cannot hold, such as a line break"
            }
            Self::Unread => "the file does not read",
            Self::DirectoryLink => "a directory of the secrets is a symbolic link",
            Self::DirectoryNotADirectory => "a directory of the secrets is not a directory",
            Self::DirectoryWrongOwner => {
                "a directory of the secrets is not owned by the user that runs the server"
            }
            Self::DirectoryWrongMode => "the mode of a directory of the secrets is not 0700",
            Self::DirectoryUnread => "a directory of the secrets does not open",
            Self::Unsettled => "the last change did not end in a known state",
        })
    }
}

/// A secret that is unreadable, for the health.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretProblem {
    pub name: NodeSecret,
    pub fault: SecretFault,
}

/// Why a source of the running revision refused a value that was tried on it before the write. The
/// try of the certificate file makes the first two, and the outbound proxy the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The MAC of the file, or a safe or a key under a second password, refused the value.
    #[error("the file of the running certificate source does not open with this value")]
    DoesNotOpen,
    /// Every other refusal of the try: the file does not open or read, its owner, mode or size,
    /// its structure, a bound, its bags or its chain, or the judge of its chain and key. The value
    /// is not known to serve, so it is not written.
    #[error("the running certificate source cannot serve with this value")]
    CannotServe,
    /// The kind of the running proxy cannot carry the value, by
    /// [`ProxyKind::carries_password`](crate::ProxyKind::carries_password).
    #[error("{0}")]
    Proxy(PasswordMisfit),
}

/// Why the reload after a commit failed. The value stays committed, and the old certificate
/// serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReloadFailure {
    #[error("the file of the certificate source does not open with the value")]
    DoesNotOpen,
    /// The file of the source is refused for another cause than the password, such as a key that
    /// is not the key of its leaf. The health says why.
    #[error("the certificate source cannot serve with the value, and the health says why")]
    Refused,
    #[error("the revision or the source moved before the publish, so the next reload takes it")]
    Moved,
}

/// What the reload after a commit did, which the answer of a write or a clear carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reload {
    /// The certificate opened with the new value, and serves the next handshake.
    Served,
    /// The value is in place, and the reload failed.
    Failed(ReloadFailure),
    /// A route reads this secret, and its next request takes it.
    NextRequest,
    /// No source of this revision reads this secret.
    None,
}

impl Reload {
    /// The word of the answer.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::Failed(_) => "failed",
            Self::NextRequest => "next_request",
            Self::None => "none",
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The bounds of a value, each refusal with its variant.
    /// Break: let 1025 bytes through, or drop `\r` from the line breaks.
    #[test]
    fn a_value_is_one_to_1024_bytes_with_no_nul_and_no_line_break() {
        let secret = NodeSecret::TlsPkcs12Password;
        let check = |text: &str| secret.check(&Secret::new(text));
        assert_eq!(check(""), Err(BadValue::Empty));
        assert_eq!(check(&"a".repeat(1025)), Err(BadValue::TooLong));
        assert_eq!(check("pass\0word"), Err(BadValue::Nul));
        assert_eq!(check("pass\nword"), Err(BadValue::LineBreak));
        assert_eq!(check("pass\rword"), Err(BadValue::LineBreak));
        assert_eq!(check("password\n"), Err(BadValue::LineBreak));
        assert_eq!(check("a"), Ok(()));
        assert_eq!(check(&"a".repeat(1024)), Ok(()));
        // 1023 bytes in characters of 3 bytes, and one more character past the bound.
        assert_eq!(check(&"€".repeat(341)), Ok(()));
        assert_eq!(check(&"€".repeat(342)), Err(BadValue::TooLong));
    }

    /// Each name reads back exactly as it is spelled, and nothing else does.
    /// Break: compare the names without case.
    #[test]
    fn a_name_reads_back_exactly() {
        assert_eq!(NodeSecret::TlsPkcs12Password.name(), "tls_pkcs12_password");
        assert_eq!(
            NodeSecret::OutboundProxyPassword.name(),
            "outbound_proxy_password"
        );
        // The order is the contract of the list of the routes, written here by hand.
        assert_eq!(
            NodeSecret::ALL,
            [
                NodeSecret::TlsPkcs12Password,
                NodeSecret::OutboundProxyPassword
            ]
        );
        for secret in NodeSecret::ALL {
            assert_eq!(NodeSecret::from_name(secret.name()), Some(secret));
            assert_eq!(NodeSecret::ALL[secret.index()], secret);
        }
        for other in [
            "TLS_PKCS12_PASSWORD",
            "",
            "tls_pkcs12_password ",
            "tls_pkcs12",
            "OUTBOUND_PROXY_PASSWORD",
            "outbound_proxy",
        ] {
            assert_eq!(NodeSecret::from_name(other), None, "{other:?}");
        }
    }

    /// The words of the health are the contract of the schema, written here by hand.
    /// Break: change a word.
    #[test]
    fn each_fault_has_its_word() {
        let words = [
            (SecretFault::Link, "link"),
            (SecretFault::HardLink, "link"),
            (SecretFault::NotAFile, "not_a_file"),
            (SecretFault::WrongOwner, "wrong_owner"),
            (SecretFault::WrongMode, "wrong_mode"),
            (SecretFault::Empty, "empty"),
            (SecretFault::TooLarge, "too_large"),
            (SecretFault::NotUtf8, "not_utf8"),
            (SecretFault::BadCharacter, "bad_character"),
            (SecretFault::Unread, "unread"),
            (SecretFault::DirectoryLink, "directory_link"),
            (
                SecretFault::DirectoryNotADirectory,
                "directory_not_a_directory",
            ),
            (SecretFault::DirectoryWrongOwner, "directory_wrong_owner"),
            (SecretFault::DirectoryWrongMode, "directory_wrong_mode"),
            (SecretFault::DirectoryUnread, "directory_unread"),
            (SecretFault::Unsettled, "unsettled"),
        ];
        for (fault, word) in words {
            assert_eq!(fault.word(), word);
        }
        let reloads = [
            (Reload::Served, "served"),
            (Reload::Failed(ReloadFailure::Moved), "failed"),
            (Reload::NextRequest, "next_request"),
            (Reload::None, "none"),
        ];
        for (reload, word) in reloads {
            assert_eq!(reload.word(), word);
        }
    }
}
