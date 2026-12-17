//! The columns of the log that a redaction clears.

/// What a column holds, for a redaction that clears it.
///
/// An enum and not a column name, so a caller cannot ask this store to write a
/// statement of their own choosing.
///
/// One variant covers every database column that holds the same fact. `Client` is who
/// asked, which is the address, the name `clients.toml` gives it and the group that name
/// is in. An operator who turns off one of them and keeps the other keeps the answer to
/// "which machine".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    /// The name that was asked for, and every column that names part of it: the rule, the name
    /// and the chain of a block, the upstream that answered, and the path of the answer.
    Name,
    /// Who asked: the address, the client the operator named, and that client's group.
    Client,
}

impl Column {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Client => "client",
        }
    }

    /// The column a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "name" => Some(Self::Name),
            "client" => Some(Self::Client),
            _ => None,
        }
    }
}
