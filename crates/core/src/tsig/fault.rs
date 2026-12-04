//! Why the key file of TSIG does not read: one word of a closed set, which the health shows.

/// Why the key file is unreadable, not absent.
///
/// A start reads the file only where it and the directories above it pass their checks, and a file
/// with any fault gives the server no key at all. The words that start with `directory_` are about
/// `secrets/` or `secrets/tsig/`. No word holds a path, a mode, a user, a name of a key or an octet
/// of a value, so each can go into an answer, a log line or the health as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TsigFileFault {
    /// The file is a symbolic link.
    Link,
    /// The file is not a regular file.
    NotAFile,
    /// Another user than the one that runs the server owns the file.
    WrongOwner,
    /// The mode of the file is not 0600.
    WrongMode,
    /// The file is larger than 512 KiB.
    TooLarge,
    /// The file does not open or read.
    Unread,
    /// The file is not UTF-8, or not TOML.
    NotToml,
    /// `version` is absent, or not 1.
    Version,
    /// An entry has a bad name, algorithm, base64 or length, or the file has a field that it does
    /// not take.
    BadEntry,
    /// Two entries have one name, in any case.
    Duplicate,
    /// More than 256 entries.
    TooMany,
    /// `secrets/` or `secrets/tsig/` is a symbolic link.
    DirectoryLink,
    /// `secrets/` or `secrets/tsig/` is not a directory.
    DirectoryNotADirectory,
    /// Another user than the one that runs the server owns `secrets/` or `secrets/tsig/`.
    DirectoryWrongOwner,
    /// The mode of `secrets/` or `secrets/tsig/` is not 0700.
    DirectoryWrongMode,
    /// `secrets/` or `secrets/tsig/` does not open.
    DirectoryUnread,
    /// A write ended in a state that the server does not know, and the look at the disk after it
    /// failed.
    Unsettled,
}

impl TsigFileFault {
    /// Every word: those of the file, then those of a directory, then `unsettled`.
    pub const ALL: [Self; 17] = [
        Self::Link,
        Self::NotAFile,
        Self::WrongOwner,
        Self::WrongMode,
        Self::TooLarge,
        Self::Unread,
        Self::NotToml,
        Self::Version,
        Self::BadEntry,
        Self::Duplicate,
        Self::TooMany,
        Self::DirectoryLink,
        Self::DirectoryNotADirectory,
        Self::DirectoryWrongOwner,
        Self::DirectoryWrongMode,
        Self::DirectoryUnread,
        Self::Unsettled,
    ];

    /// The word of the health.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::NotAFile => "not_a_file",
            Self::WrongOwner => "wrong_owner",
            Self::WrongMode => "wrong_mode",
            Self::TooLarge => "too_large",
            Self::Unread => "unread",
            Self::NotToml => "not_toml",
            Self::Version => "version",
            Self::BadEntry => "bad_entry",
            Self::Duplicate => "duplicate",
            Self::TooMany => "too_many",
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
impl std::fmt::Display for TsigFileFault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Link => "the key file is a symbolic link",
            Self::NotAFile => "the key file is not a regular file",
            Self::WrongOwner => "the key file is not owned by the user that runs the server",
            Self::WrongMode => "the mode of the key file is not 0600",
            Self::TooLarge => "the key file is larger than 512 KiB",
            Self::Unread => "the key file does not read",
            Self::NotToml => "the key file is not UTF-8 or not TOML",
            Self::Version => "the key file has no version 1",
            Self::BadEntry => "a key of the key file, or one of its fields, is not valid",
            Self::Duplicate => "two keys of the key file have one name",
            Self::TooMany => "the key file holds more than 256 keys",
            Self::DirectoryLink => "a directory of the key file is a symbolic link",
            Self::DirectoryNotADirectory => "a directory of the key file is not a directory",
            Self::DirectoryWrongOwner => {
                "a directory of the key file is not owned by the user that runs the server"
            }
            Self::DirectoryWrongMode => "the mode of a directory of the key file is not 0700",
            Self::DirectoryUnread => "a directory of the key file does not open",
            Self::Unsettled => "the last change of the keys did not end in a known state",
        })
    }
}
