//! The secrets that are the same on every node: the closed set of their names and the rule of a
//! value. [`ServerSecret`] is a name of either set, for the code that keeps both in files.
//!
//! The set is a type of its own beside [`NodeSecret`], so a route or a command that takes a secret of
//! the node cannot take one of these.

use crate::Secret;
use crate::node_secret::{BadValue, NodeSecret, check_length};

/// A secret that all nodes share, by its name. The set is closed: a name outside it is not a secret.
///
/// The name is also the name of its file, `secrets/shared/<name>` under the state root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SharedSecret {
    /// The secret of this server as a client of an OpenID Connect provider.
    OidcClientSecret,
}

impl SharedSecret {
    /// Every name, in the order of [`SharedSecret::index`].
    pub const ALL: [Self; 1] = [Self::OidcClientSecret];

    /// The name, as the file spells it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OidcClientSecret => "oidc_client_secret",
        }
    }

    /// The secret of a name, exactly as [`SharedSecret::name`] spells it.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|secret| secret.name() == name)
    }

    /// The place of the name in [`SharedSecret::ALL`], for a table with one entry for each name.
    pub const fn index(self) -> usize {
        match self {
            Self::OidcClientSecret => 0,
        }
    }

    /// Whether `value` can be this secret: 1 to 1024 bytes of printable ASCII, from the space to `~`,
    /// which is what a client secret can hold (RFC 6749 appendix A.2). One rule for every write and
    /// for the read of a file.
    pub fn check(self, value: &Secret) -> Result<(), BadValue> {
        check_length(value)?;
        match value
            .expose()
            .bytes()
            .all(|byte| (b' '..=b'~').contains(&byte))
        {
            true => Ok(()),
            false => Err(BadValue::NotPrintable),
        }
    }
}

impl std::fmt::Display for SharedSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

/// A secret of the server that lies in a file of its own: of the node, or shared by all nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServerSecret {
    Node(NodeSecret),
    Shared(SharedSecret),
}

impl ServerSecret {
    /// Every name of both sets.
    pub fn all() -> impl Iterator<Item = Self> {
        let node = NodeSecret::ALL.into_iter().map(Self::Node);
        node.chain(SharedSecret::ALL.into_iter().map(Self::Shared))
    }

    /// The name, which is also the name of the file.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Node(secret) => secret.name(),
            Self::Shared(secret) => secret.name(),
        }
    }

    /// The directory of the file, below `secrets/` of the state root.
    pub const fn directory(self) -> &'static str {
        match self {
            Self::Node(_) => "node",
            Self::Shared(_) => "shared",
        }
    }

    /// The name of the temporary file of a write, in the same directory. A write renames it over the
    /// file, so what it holds is not in force.
    pub fn temporary_name(self) -> String {
        format!(".{}.tmp", self.name())
    }

    /// Whether `value` can be this secret, by the rule of its set.
    pub fn check(self, value: &Secret) -> Result<(), BadValue> {
        match self {
            Self::Node(secret) => secret.check(value),
            Self::Shared(secret) => secret.check(value),
        }
    }
}

impl From<NodeSecret> for ServerSecret {
    fn from(secret: NodeSecret) -> Self {
        Self::Node(secret)
    }
}

impl From<SharedSecret> for ServerSecret {
    fn from(secret: SharedSecret) -> Self {
        Self::Shared(secret)
    }
}

impl std::fmt::Display for ServerSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Each name reads back in its own set, and the other set refuses it.
    /// Break: let `NodeSecret::from_name` take the names of `SharedSecret` too.
    #[test]
    fn a_name_of_one_set_is_refused_in_the_other() {
        assert_eq!(SharedSecret::OidcClientSecret.name(), "oidc_client_secret");
        for secret in SharedSecret::ALL {
            assert_eq!(SharedSecret::from_name(secret.name()), Some(secret));
            assert_eq!(SharedSecret::ALL[secret.index()], secret);
            assert_eq!(NodeSecret::from_name(secret.name()), None);
        }
        for secret in NodeSecret::ALL {
            assert_eq!(SharedSecret::from_name(secret.name()), None);
        }
        for other in ["", "OIDC_CLIENT_SECRET", "oidc_client_secret ", "oidc"] {
            assert_eq!(SharedSecret::from_name(other), None, "{other:?}");
        }
    }

    /// The bounds of a value: the length, and each byte alone. The control is the rule of a secret of
    /// the node, which takes a character outside ASCII.
    /// Break: let 1025 bytes through, or take the rule of the node.
    #[test]
    fn a_shared_value_is_one_to_1024_bytes_of_printable_ascii() {
        let check = |text: &str| SharedSecret::OidcClientSecret.check(&Secret::new(text));
        assert_eq!(check(""), Err(BadValue::Empty));
        assert_eq!(check("a"), Ok(()));
        assert_eq!(check(&"a".repeat(1024)), Ok(()));
        assert_eq!(check(&"a".repeat(1025)), Err(BadValue::TooLong));
        for byte in 0..=127u8 {
            let expected = match byte {
                0x20..=0x7e => Ok(()),
                _ => Err(BadValue::NotPrintable),
            };
            let text = format!("a{}b", char::from(byte));
            assert_eq!(check(&text), expected, "{byte:#04x}");
        }
        assert_eq!(check("pässword"), Err(BadValue::NotPrintable));
        assert_eq!(
            NodeSecret::TlsPkcs12Password.check(&Secret::new("pässword")),
            Ok(())
        );
    }

    /// The paths are the contract with a backup, written here by hand.
    /// Break: give a shared secret the directory of the node.
    #[test]
    fn each_secret_has_its_file_and_its_temporary_file() {
        let paths: Vec<(&str, &str, String)> = ServerSecret::all()
            .map(|secret| (secret.directory(), secret.name(), secret.temporary_name()))
            .collect();
        let expected = [
            ("node", "tls_pkcs12_password", ".tls_pkcs12_password.tmp"),
            (
                "node",
                "outbound_proxy_password",
                ".outbound_proxy_password.tmp",
            ),
            ("shared", "oidc_client_secret", ".oidc_client_secret.tmp"),
        ]
        .map(|(directory, name, temporary)| (directory, name, temporary.to_owned()));
        assert_eq!(paths, expected);
    }
}
