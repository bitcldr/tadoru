//! The requests to a provider.
//!
//! Only the files here open a connection. Each request is one connection of its own, which nothing
//! keeps, and no task runs on beside it: a request that is dropped closes its socket. What the
//! system took from it already still goes out, and a lookup of the system that runs still ends by itself.
//! A redirect is never followed, and no request is sent a second time.
//!
//! An address inside the house is allowed, because a provider often runs there. The certificate has
//! to name the host in each case.

mod bounded;
pub(crate) mod exchange;
mod problem;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use outbound::Credential;
use tadoru_core::{RequestKind, Routes};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::Resumption;
use tokio_rustls::rustls::crypto::ring::default_provider;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::flow::{Provider, Registration};
use crate::metadata::Metadata;
use exchange::{Ask, Net};
pub use problem::{AskProblem, AskReason, AskStep, HandshakeProblem};

/// The time of all requests of one login together.
const LOGIN_TIME: Duration = Duration::from_secs(15);

/// How a request leaves this machine: the routes of now, the kind that selects one of them, and the
/// password of the proxy.
#[derive(Clone, Copy)]
pub struct AskWay<'a> {
    pub routes: &'a Routes,
    pub kind: RequestKind,
    /// The password for a proxy with a user. A direct request does not read it.
    pub password: Option<&'a Credential>,
}

/// The one end of a login. Every request of the login gets the same one, so a slow first request
/// leaves less time for the next.
#[derive(Debug, Clone, Copy)]
pub struct AskDeadline(Instant);

impl AskDeadline {
    /// 15 seconds from now.
    pub fn start() -> Self {
        Self::after(LOGIN_TIME)
    }

    pub(crate) fn after(time: Duration) -> Self {
        let now = Instant::now();
        Self(now.checked_add(time).unwrap_or(now))
    }
}

/// The client of the login providers.
#[derive(Clone)]
pub struct ProviderClient {
    tls: TlsConnector,
    agent: String,
    net: Net,
}

impl fmt::Debug for ProviderClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderClient")
            .field("agent", &self.agent)
            .finish_non_exhaustive()
    }
}

impl ProviderClient {
    /// A client that trusts `roots`, and that names itself `tadoru/<version>`.
    pub fn new(roots: RootCertStore, version: &str) -> Self {
        Self::with_net(roots, version, Net::system())
    }

    pub(crate) fn with_net(roots: RootCertStore, version: &str, net: Net) -> Self {
        // The provider is named, so no provider of the process is needed. It has both versions that
        // this asks for, so the fallback is never taken.
        let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|_| ClientConfig::builder())
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        // Each request checks the certificate again.
        config.resumption = Resumption::disabled();
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            agent: format!("tadoru/{version}"),
            net,
        }
    }

    /// The TLS configuration of each request, for the test of what the library logs with it.
    #[cfg(test)]
    pub(crate) fn tls(&self) -> &TlsConnector {
        &self.tls
    }

    /// The provider of these settings, from its metadata.
    pub async fn provider(
        &self,
        registration: &Arc<Registration>,
        way: AskWay<'_>,
        end: AskDeadline,
    ) -> Result<Provider, AskProblem> {
        let step = AskStep::Metadata;
        let url = registration.metadata_url();
        let body = self.exchange(Ask::get(&url), way, end).await;
        let read = body.and_then(|answer| {
            let metadata = Metadata::read(&answer.good()?, &registration.parts().issuer)
                .map_err(AskReason::Metadata)?;
            Provider::new(Arc::clone(registration), metadata).map_err(AskReason::Provider)
        });
        read.map_err(|reason| AskProblem { step, reason })
    }
}
