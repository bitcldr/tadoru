//! The four requests to a provider: its metadata, its keys, the tokens of a code, and userinfo.
//!
//! Only the files here open a connection. Each request is one connection of its own, which nothing
//! keeps, and no task runs on beside it: a request that is dropped closes its socket. What the
//! system took from it already still goes out, and a lookup of the system that runs still ends by itself.
//! A redirect is never followed, and no request is sent a second time.
//!
//! An address inside the house is allowed, because a provider often runs there. A link-local, an
//! unspecified and a multicast address are refused, where they stand in the settings and where a
//! lookup of this machine gives them. Through a proxy the proxy looks the name up, so it has to
//! guard this. The certificate has to name the host in each case.

mod bounded;
pub(crate) mod exchange;
mod problem;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use outbound::Credential;
use tadoru_core::login_provider::{HttpsUrl, Issuer};
use tadoru_core::{RequestKind, Routes};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::Resumption;
use tokio_rustls::rustls::crypto::ring::default_provider;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::flow::{Grant, Provider, Registration, usable};
use crate::keys::KeySet;
use crate::metadata::Metadata;
use crate::redemption::{CheckedPerson, OauthError, ProviderKeys, Redemption, Who, token_request};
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

    /// The time of the end, for what a caller does beside the requests.
    pub fn instant(self) -> Instant {
        self.0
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

    /// The metadata and the keys of a provider that somebody wants to set up, to say whether
    /// this server can use them.
    ///
    /// It takes no registration, and so no secret: nothing that it sends can carry one. Nothing of
    /// the answer is kept.
    pub async fn check(
        &self,
        issuer: &Issuer,
        metadata_url: Option<&HttpsUrl>,
        way: AskWay<'_>,
        end: AskDeadline,
    ) -> Result<Metadata, AskProblem> {
        let step = AskStep::Metadata;
        let url = metadata_url
            .cloned()
            .unwrap_or_else(|| issuer.metadata_url());
        let body = self.exchange(Ask::get(&url), way, end).await;
        let read = body.and_then(|answer| {
            let metadata = Metadata::read(&answer.good()?, issuer).map_err(AskReason::Metadata)?;
            usable(&metadata, issuer).map_err(AskReason::Provider)?;
            Ok(metadata)
        });
        let metadata = read.map_err(|reason| AskProblem { step, reason })?;
        let step = AskStep::Keys;
        let answer = self.exchange(Ask::get(metadata.jwks_uri()), way, end).await;
        let read = answer.and_then(|answer| {
            let keys = KeySet::read(&metadata, &answer.good()?).map_err(AskReason::Keys)?;
            match keys.has_usable() {
                true => Ok(()),
                false => Err(AskReason::NoSigningKey),
            }
        });
        read.map_err(|reason| AskProblem { step, reason })?;
        Ok(metadata)
    }

    /// The keys of `provider`, for its settings alone.
    pub async fn keys(
        &self,
        provider: &Provider,
        way: AskWay<'_>,
        end: AskDeadline,
    ) -> Result<ProviderKeys, AskProblem> {
        let step = AskStep::Keys;
        let metadata = provider.metadata();
        let answer = self.exchange(Ask::get(metadata.jwks_uri()), way, end).await;
        let read = answer.and_then(|answer| {
            let keys = KeySet::read(metadata, &answer.good()?).map_err(AskReason::Keys)?;
            Ok(ProviderKeys {
                mark: provider.registration().mark,
                jwks_uri: metadata.jwks_uri().clone(),
                keys,
            })
        });
        read.map_err(|reason| AskProblem { step, reason })
    }

    /// Redeem the code of `grant`, in one request.
    ///
    /// A request that fails can have reached the provider, which then takes the code no more. So the
    /// caller starts a new login, and never asks again.
    pub async fn redeem(
        &self,
        grant: Grant,
        way: AskWay<'_>,
        end: AskDeadline,
    ) -> Result<Redemption, AskProblem> {
        let step = AskStep::Token;
        let (form, authorization) = token_request(&grant);
        let ask = Ask {
            url: grant.provider().metadata().token_endpoint(),
            authorization,
            form: Some(form),
        };
        let answer = self.exchange(ask, way, end).await;
        let read = answer.and_then(|answer| {
            if let 400 | 401 = answer.status {
                let refused = OauthError::read(&answer.body).map(AskReason::Refused);
                return Err(refused.unwrap_or(AskReason::Status(answer.status)));
            }
            Redemption::read(grant, &answer.good()?).map_err(AskReason::Tokens)
        });
        read.map_err(|reason| AskProblem { step, reason })
    }

    /// The person of `checked`, with what the userinfo endpoint of the same provider adds.
    ///
    /// The access token of `checked` goes there and nowhere else. An answer that is not of the person
    /// of the ID token gives no person at all. Where the ID token has the groups, nothing is asked, and
    /// the access token stays here.
    pub async fn userinfo<T: Who>(
        &self,
        checked: CheckedPerson<'_, T>,
        way: AskWay<'_>,
        end: AskDeadline,
    ) -> Result<T, AskProblem> {
        if checked.has_groups() {
            return Ok(checked.finish());
        }
        let step = AskStep::Userinfo;
        let read = match checked.provider().metadata().userinfo_endpoint() {
            None => Err(AskReason::NoUserinfo),
            Some(url) => {
                let ask = Ask {
                    url,
                    authorization: Some(checked.bearer()),
                    form: None,
                };
                self.exchange(ask, way, end)
                    .await
                    .and_then(exchange::Answer::good)
            }
        };
        read.and_then(|body| checked.with_userinfo(&body).map_err(AskReason::Userinfo))
            .map_err(|reason| AskProblem { step, reason })
    }
}
