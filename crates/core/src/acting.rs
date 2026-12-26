//! Who made a change, and how the server knows it: the facts that each row of a ledger holds.

use std::net::IpAddr;

#[cfg(test)]
mod tests;

/// How somebody came to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WayIn {
    /// The session of a browser.
    Session,
    /// A bearer token.
    Token,
    /// The word of the kernel on the socket.
    Socket,
    /// The command line on the host, which opened the state file by itself.
    Cli,
    /// The server, for itself.
    Server,
}

impl WayIn {
    pub const ALL: [Self; 5] = [
        Self::Session,
        Self::Token,
        Self::Socket,
        Self::Cli,
        Self::Server,
    ];

    /// The word that a ledger holds.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Token => "token",
            Self::Socket => "socket",
            Self::Cli => "cli",
            Self::Server => "server",
        }
    }

    /// The way of a word of a ledger, or `None` for a word that this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|way| way.label() == label)
    }
}

/// Who acts, for the row of a ledger.
///
/// It has no default, and each write of a ledger takes one, so a new write cannot leave it out. The
/// fields are private, because each way has facts of its own: only a session and a token have a
/// credential and a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acting {
    id: String,
    name: String,
    how: WayIn,
    credential: Option<String>,
    client: Option<IpAddr>,
}

impl Acting {
    /// The word of a ledger for the setup token.
    pub const SETUP: &'static str = "setup";

    /// An account with a session. `credential` is the public identifier of the session and never its
    /// secret. `client` is `None` for a session that came over the socket.
    pub fn session(
        id: impl Into<String>,
        name: impl Into<String>,
        credential: impl Into<String>,
        client: Option<IpAddr>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            how: WayIn::Session,
            credential: Some(credential.into()),
            client,
        }
    }

    /// An account with a bearer token. `credential` is the public identifier of the token and never
    /// its secret. `client` is `None` for a token that came over the socket.
    pub fn token(
        id: impl Into<String>,
        name: impl Into<String>,
        credential: impl Into<String>,
        client: Option<IpAddr>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            how: WayIn::Token,
            credential: Some(credential.into()),
            client,
        }
    }

    /// The user that the kernel names on the socket, such as `uid:998`.
    pub fn socket(user: impl Into<String>) -> Self {
        Self::without_account(user.into(), WayIn::Socket)
    }

    /// The command line on the host. `id` is the user of the kernel or a word of the ledger. `name` is
    /// for a reader alone, because it can come from the environment of the process.
    pub fn cli(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            how: WayIn::Cli,
            credential: None,
            client: None,
        }
    }

    /// The setup token, which acts as no account. `credential` is its public identifier.
    pub fn setup(credential: impl Into<String>, client: Option<IpAddr>) -> Self {
        Self::token(Self::SETUP, Self::SETUP, credential, client)
    }

    /// The server, for itself.
    pub fn server() -> Self {
        Self::without_account(WayIn::Server.label().to_string(), WayIn::Server)
    }

    fn without_account(who: String, how: WayIn) -> Self {
        Self {
            id: who.clone(),
            name: who,
            how,
            credential: None,
            client: None,
        }
    }

    /// The identifier of the account, the user of the kernel, or the word for the server. It does not
    /// move when an account gets another name.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The name at the time, for a person who reads the row.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn how(&self) -> WayIn {
        self.how
    }

    /// The public identifier of the session or the token.
    pub fn credential(&self) -> Option<&str> {
        self.credential.as_deref()
    }

    /// The address of the caller. The one that a trusted proxy named, where there is one.
    pub fn client(&self) -> Option<IpAddr> {
        self.client
    }
}
