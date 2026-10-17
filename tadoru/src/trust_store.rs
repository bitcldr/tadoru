//! The trust store of the machine, read once at start, for the clients of the encrypted
//! forwarders.
//!
//! The binary reads it with `rustls-native-certs`, the call the blocklist fetch makes, and builds
//! the three TLS clients of `resolver::TlsClients` from it. The resolver reads no file
//! (`08-encrypted-transports/04-encrypted-forwarders.md`).

use resolver::TlsClients;
use rustls::pki_types::CertificateDer;

/// What the trust store of this machine gave.
pub(crate) enum TrustStore {
    /// At least one root this build can use, and the clients built on them. The roots stay for
    /// the client of the ACME authority.
    Loaded {
        clients: TlsClients,
        roots: rustls::RootCertStore,
    },
    /// No root this build can use. `unparsed` counts the certificates that did not parse, and
    /// `errors` holds what went wrong reading the store.
    Empty {
        unparsed: usize,
        errors: Vec<String>,
    },
}

impl TrustStore {
    /// Read the trust store of this machine.
    pub(crate) fn load() -> Self {
        let found = rustls_native_certs::load_native_certs();
        let errors = found.errors.iter().map(ToString::to_string).collect();
        Self::from(found.certs, errors)
    }

    /// The store that these certificates make, with `errors` from the read.
    fn from(certificates: Vec<CertificateDer<'static>>, errors: Vec<String>) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        let (_, unparsed) = roots.add_parsable_certificates(certificates);
        if roots.is_empty() {
            return Self::Empty { unparsed, errors };
        }
        match TlsClients::new(roots.clone()) {
            Ok(clients) => Self::Loaded { clients, roots },
            // The `ring` provider has both versions the clients ask for, so this does not happen.
            // A store it cannot use is still no store.
            Err(error) => Self::Empty {
                unparsed,
                errors: vec![error.to_string()],
            },
        }
    }

    /// The clients, or `None` where the store gave no root.
    pub(crate) fn clients(&self) -> Option<&TlsClients> {
        match self {
            Self::Loaded { clients, .. } => Some(clients),
            Self::Empty { .. } => None,
        }
    }

    /// The roots, empty where the store gave none. An ACME order then fails at its first
    /// handshake, and the warning of the failed order says so.
    pub(crate) fn roots(&self) -> rustls::RootCertStore {
        match self {
            Self::Loaded { roots, .. } => roots.clone(),
            Self::Empty { .. } => rustls::RootCertStore::empty(),
        }
    }

    /// Refuse a revision that names an encrypted forwarder, in `forwarders` or in the `to` of a
    /// `[[forward]]`, where the store gave no root. Every handshake would fail, and the refusal at
    /// the file says why rather than a log of failures.
    pub(crate) fn refusal(&self, server: &config::Server) -> Result<(), String> {
        let Self::Empty { unparsed, errors } = self else {
            return Ok(());
        };
        let encrypted =
            |forwarder: &config::Forwarder| matches!(forwarder, config::Forwarder::Encrypted(_));
        let in_forwarders = server
            .forwarders()
            .iter()
            .position(encrypted)
            .map(|at| format!("forwarders[{at}]"));
        let in_forwards = || {
            server
                .forwards()
                .iter()
                .enumerate()
                .find_map(|(at, forward)| {
                    forward
                        .to()
                        .position(encrypted)
                        .map(|which| format!("forward[{at}].to[{which}]"))
                })
        };
        let Some(setting) = in_forwarders.or_else(in_forwards) else {
            return Ok(());
        };
        let mut message = format!(
            "server.toml: {setting} is encrypted, and the trust store of this machine holds \
             no certificate this build can use, so no certificate of a forwarder can be checked. \
             Certificates that did not parse: {unparsed}. Install the CA bundle of the system, such as \
             the ca-certificates package, and restart the server"
        );
        if !errors.is_empty() {
            message.push_str(&format!(". The store said: {}", errors.join("; ")));
        }
        Err(message)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn server(text: &str) -> config::Server {
        let raw: config::raw::Server = toml::from_str(text).unwrap();
        config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
    }

    /// An empty store refuses a revision with an encrypted forwarder, and the message names the
    /// trust store and the count of certificates that did not parse. A plain list stays.
    #[test]
    fn an_empty_store_refuses_an_encrypted_forwarder() {
        let empty = TrustStore::from(
            vec![CertificateDer::from(vec![0x30, 0x00])],
            vec![String::from("no such directory")],
        );
        assert!(empty.clients().is_none());
        let encrypted = server("forwarders = [\"tls://dns.quad9.net (9.9.9.9)\"]\n");
        let refusal = empty.refusal(&encrypted).unwrap_err();
        assert!(refusal.contains("trust store"), "{refusal}");
        assert!(refusal.contains("did not parse: 1"), "{refusal}");
        assert!(refusal.contains("no such directory"), "{refusal}");
        assert!(refusal.contains("forwarders[0]"), "{refusal}");
        assert!(
            !refusal.contains('\\') && !refusal.contains('\n'),
            "the message is one line with no stray backslash: {refusal:?}"
        );

        let plain = server("forwarders = [\"9.9.9.9\"]\n");
        assert!(empty.refusal(&plain).is_ok());

        // An encrypted destination of a forward needs the store as much.
        let forward = server(
            "[[forward]]\nsuffix = \"corp.example\"\nto = [\"tls://dns.corp.example (192.0.2.53)\"]\n",
        );
        let refusal = empty.refusal(&forward).unwrap_err();
        assert!(refusal.contains("forward[0].to[0]"), "{refusal}");
        let plain_forward =
            server("[[forward]]\nsuffix = \"corp.example\"\nto = [\"192.0.2.53\"]\n");
        assert!(empty.refusal(&plain_forward).is_ok());
    }

    /// A store with a root this build can parse loads the clients and refuses nothing.
    #[test]
    fn a_store_with_a_root_loads_the_clients() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec![String::from("root.test")])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let loaded = TrustStore::from(vec![certificate.der().clone()], Vec::new());
        assert!(loaded.clients().is_some());
        let encrypted = server("forwarders = [\"tls://dns.quad9.net (9.9.9.9)\"]\n");
        assert!(loaded.refusal(&encrypted).is_ok());
    }
}
