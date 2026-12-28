//! The task of the sign-in: it asks the provider, and it alone uses the client secret.
//!
//! `api` sends an ask over a channel and gets a closed answer, with no secret and no token. Before
//! each ask the task reads the settings and the secret of now, and it sends the secret only to the
//! provider that the secret was set for. Else no request of the login goes out.
//!
//! The metadata and the keys of one provider are kept for 24 hours, for the settings, the secret and
//! the mark that they were read with. A change of one of them reads them again. At most four logins
//! ask the provider at once.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use api::sign_in::{Ask, Begin, Begun, Check, Checked, Failed, Finish, Groups, Person, Purpose};
use identity::{
    AskDeadline, AskReason, CallbackProblem, EndpointsDigest, FlowProblem, LoginStart, Mark,
    PersonGroups, Provider, ProviderClient, ProviderKeys, RedirectUri, Registration,
    RegistrationParts, TokenProblem, Verifier,
};
use rustls::RootCertStore;
use settings::sign_in::Oidc;
use tadoru_core::login_provider::HttpsUrl;
use tadoru_core::{Secret, SharedSecret, SignInWithheld};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::outbound_ways::SignInWay;
use crate::secrets::{Held, SecretBook};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::sign_in";

/// The most logins that ask the provider at once.
const AT_ONCE: usize = 4;
/// How long a login waits for its place.
const PLACE_WAIT: Duration = Duration::from_secs(5);
/// How long the metadata and the keys are kept.
const KEPT: Duration = Duration::from_secs(24 * 60 * 60);
/// The least time between two reads of the keys for a key that is not there.
const KEYS_AGAIN: Duration = Duration::from_secs(60);

/// The settings of the sign-in of now.
pub struct Current {
    pub oidc: Oidc,
    pub console_url: Option<HttpsUrl>,
}

/// What the task reads.
pub struct Sources {
    /// The settings of now.
    pub settings: Box<dyn Fn() -> Current + Send + Sync>,
    /// The secrets as the store holds them now.
    pub book: Arc<SecretBook>,
    /// The way out, for the routes and the password of the proxy.
    pub way: SignInWay,
    /// The roots of the trust store of the machine, read on a blocking thread.
    pub roots: Arc<dyn Fn() -> RootCertStore + Send + Sync>,
    /// The version that the requests name.
    pub version: &'static str,
}

/// What the settings and the secret of one moment allow.
struct Ready {
    current: Current,
    secret: Secret,
    /// The generation of the secret in the book.
    generation: u64,
    redirect_uri: RedirectUri,
}

/// Whether a login can start, and with what.
fn ready(current: Current, book: &SecretBook) -> Result<Ready, SignInWithheld> {
    let oidc = &current.oidc;
    if !oidc.enabled() || oidc.issuer().is_none() {
        return Err(SignInWithheld::Off);
    }
    let redirect_uri = current
        .console_url
        .as_ref()
        .and_then(|console| RedirectUri::of(console).ok())
        .ok_or(SignInWithheld::NoConsoleUrl)?;
    let book = book.load();
    let entry = book.entry(SharedSecret::OidcClientSecret);
    let secret = match &entry.held {
        Held::Set { value, .. } => value.clone(),
        Held::Unset => return Err(SignInWithheld::SecretNotSet),
        Held::Unreadable(_) => return Err(SignInWithheld::SecretUnreadable),
    };
    // The secret goes to the provider that it was set for, and to no other one.
    let binding = entry
        .binding
        .as_ref()
        .ok_or(SignInWithheld::SecretNotBound)?;
    let fits = binding.fits(
        oidc.issuer().map_or("", |issuer| issuer.as_str()),
        oidc.client_id(),
        oidc.metadata_url().map_or("", |url| url.as_str()),
    );
    if !fits {
        return Err(SignInWithheld::SecretOtherProvider);
    }
    let generation = entry.generation;
    Ok(Ready {
        secret,
        generation,
        redirect_uri,
        current,
    })
}

/// The roots of the trust store of the machine. A file of it that does not read is left out.
pub fn machine_roots() -> RootCertStore {
    let (certificates, problems) = cert_files::trust_store::read().into_parts();
    for problem in problems {
        tracing::warn!(target: TARGET, problem, "a part of the trust store does not read");
    }
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(certificates);
    roots
}

/// Why no login over the provider can start now, for the health report. `None` where one can.
pub fn withheld(current: Current, book: &SecretBook) -> Option<SignInWithheld> {
    ready(current, book).err()
}

/// What a kept provider was read for.
#[derive(PartialEq, Eq)]
struct Key {
    mark: [u8; 16],
    generation: u64,
    issuer: String,
    metadata_url: String,
    client_id: String,
    client_auth: tadoru_core::login_provider::ClientAuth,
    scopes: Vec<String>,
    groups_claim: String,
    redirect_uri: String,
}

impl Key {
    fn of(mark: [u8; 16], ready: &Ready) -> Self {
        let oidc = &ready.current.oidc;
        Self {
            mark,
            generation: ready.generation,
            issuer: oidc
                .issuer()
                .map_or("", |issuer| issuer.as_str())
                .to_owned(),
            metadata_url: oidc
                .metadata_url()
                .map_or("", |url| url.as_str())
                .to_owned(),
            client_id: oidc.client_id().to_owned(),
            client_auth: oidc.client_auth(),
            scopes: oidc.scopes().to_vec(),
            groups_claim: oidc.groups_claim().to_owned(),
            redirect_uri: ready.redirect_uri.as_str().to_owned(),
        }
    }
}

struct Kept {
    key: Key,
    read: Instant,
    client: ProviderClient,
    provider: Arc<Provider>,
    keys: Option<(Arc<ProviderKeys>, Instant)>,
}

struct Task {
    sources: Sources,
    places: Semaphore,
    kept: Mutex<Option<Kept>>,
}

/// The handle of the stop of the task.
pub struct Stopper {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Stopper {
    /// Stop: each ask that runs ends with no answer, which its caller reads as a provider that is
    /// down.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        if let Err(error) = self.task.await {
            tracing::error!(target: TARGET, error = crate::ended(&error).to_string().as_str(), "the task of the sign-in ended without its answer");
        }
    }
}

/// Start the task over `asks`.
pub fn spawn(
    runtime: &tokio::runtime::Handle,
    sources: Sources,
    asks: mpsc::Receiver<Ask>,
) -> Stopper {
    let task = Arc::new(Task {
        sources,
        places: Semaphore::new(AT_ONCE),
        kept: Mutex::new(None),
    });
    let (stop, stopped) = oneshot::channel();
    Stopper {
        stop,
        task: runtime.spawn(run(task, asks, stopped)),
    }
}

async fn run(task: Arc<Task>, mut asks: mpsc::Receiver<Ask>, mut stopped: oneshot::Receiver<()>) {
    let mut running = JoinSet::new();
    loop {
        let ask = tokio::select! {
            biased;
            _ = &mut stopped => break,
            Some(_) = running.join_next() => continue,
            ask = asks.recv() => match ask {
                Some(ask) => ask,
                None => break,
            },
        };
        let working = Arc::clone(&task);
        running.spawn(async move { working.answer(ask).await });
    }
    running.shutdown().await;
}

impl Task {
    /// Run one ask. A caller that goes away ends its requests.
    async fn answer(&self, ask: Ask) {
        match ask {
            Ask::Check { check, mut reply } => {
                let answer = tokio::select! {
                    () = reply.closed() => return,
                    answer = self.check(check) => answer,
                };
                let _ = reply.send(answer);
            }
            Ask::Begin { begin, mut reply } => {
                let answer = tokio::select! {
                    () = reply.closed() => return,
                    answer = self.begin(begin) => answer,
                };
                let _ = reply.send(answer);
            }
            Ask::Finish { finish, mut reply } => {
                let answer = tokio::select! {
                    () = reply.closed() => return,
                    answer = self.finish(finish) => answer,
                };
                let _ = reply.send(answer);
            }
        }
    }

    /// A place among the asks of the provider, within [`PLACE_WAIT`].
    async fn place(&self) -> Result<tokio::sync::SemaphorePermit<'_>, Failed> {
        match tokio::time::timeout(PLACE_WAIT, self.places.acquire()).await {
            Ok(Ok(place)) => Ok(place),
            Ok(Err(_)) | Err(_) => Err(Failed::ProviderDown),
        }
    }

    fn ready(&self) -> Result<Ready, Failed> {
        ready((self.sources.settings)(), &self.sources.book).map_err(Failed::NotSetUp)
    }

    async fn client(&self) -> Result<ProviderClient, Failed> {
        let read = Arc::clone(&self.sources.roots);
        let roots = tokio::task::spawn_blocking(move || read())
            .await
            .map_err(|error| logged("trust store", &crate::ended(&error).to_string()))?;
        Ok(ProviderClient::new(roots, self.sources.version))
    }

    fn route(&self) -> Result<crate::outbound_ways::SignInRoute, Failed> {
        self.sources.way.now().ok_or(Failed::ProviderDown)
    }

    async fn check(&self, check: Check) -> Result<Checked, Failed> {
        let _place = self.place().await?;
        let end = AskDeadline::start();
        let route = self.route()?;
        let client = self.client().await?;
        let metadata = client
            .check(&check.issuer, check.metadata_url.as_ref(), route.way(), end)
            .await
            .map_err(|problem| logged("check", &problem.to_string()))?;
        let origin = |url: &HttpsUrl| url.origin();
        Ok(Checked {
            authorization: origin(metadata.authorization_endpoint()),
            token: origin(metadata.token_endpoint()),
            keys: origin(metadata.jwks_uri()),
            userinfo: metadata.userinfo_endpoint().map(origin),
            client_auth_not_listed: metadata.client_auth(check.client_auth) == identity::Listed::No,
        })
    }

    /// The provider of `ready` under `mark`: the kept one, or one that is read now.
    async fn provider(
        &self,
        mark: [u8; 16],
        ready: &Ready,
        end: AskDeadline,
    ) -> Result<(ProviderClient, Arc<Provider>), Failed> {
        let key = Key::of(mark, ready);
        if let Some(kept) = self.kept().as_ref()
            && kept.key == key
            && kept.read.elapsed() < KEPT
        {
            return Ok((kept.client.clone(), Arc::clone(&kept.provider)));
        }
        let oidc = &ready.current.oidc;
        let issuer = oidc
            .issuer()
            .ok_or(Failed::NotSetUp(SignInWithheld::Off))?
            .clone();
        let registration = Registration::new(RegistrationParts {
            mark: Mark::new(mark),
            issuer,
            metadata_url: oidc.metadata_url().cloned(),
            redirect_uri: ready.redirect_uri.clone(),
            client_id: oidc.client_id().to_owned(),
            client_secret: ready.secret.clone(),
            client_auth: oidc.client_auth(),
            scopes: oidc.scopes().to_vec(),
            groups_claim: oidc.groups_claim().to_owned(),
        })
        .map_err(|problem| logged("settings", &problem.to_string()))?;
        let client = self.client().await?;
        let provider = client
            .provider(&Arc::new(registration), self.route()?.way(), end)
            .await
            .map_err(|problem| logged("metadata", &problem.to_string()))?;
        let provider = Arc::new(provider);
        *self.kept() = Some(Kept {
            key,
            read: Instant::now(),
            client: client.clone(),
            provider: Arc::clone(&provider),
            keys: None,
        });
        Ok((client, provider))
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, Option<Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The keys of `provider`: the kept ones, or ones that are read now. `again` reads them although
    /// some are kept, at most once in [`KEYS_AGAIN`].
    async fn keys(
        &self,
        client: &ProviderClient,
        provider: &Arc<Provider>,
        again: bool,
        end: AskDeadline,
    ) -> Result<Arc<ProviderKeys>, Failed> {
        let same = |kept: &Kept| Arc::ptr_eq(&kept.provider, provider);
        if let Some(kept) = self.kept().as_ref().filter(|kept| same(kept))
            && let Some((keys, read)) = &kept.keys
            && (!again || read.elapsed() < KEYS_AGAIN)
        {
            return Ok(Arc::clone(keys));
        }
        let keys = client
            .keys(provider, self.route()?.way(), end)
            .await
            .map_err(|problem| logged("keys", &problem.to_string()))?;
        let keys = Arc::new(keys);
        if let Some(kept) = self.kept().as_mut().filter(|kept| same(kept)) {
            kept.keys = Some((Arc::clone(&keys), Instant::now()));
        }
        Ok(keys)
    }

    async fn begin(&self, begin: Begin) -> Result<Begun, Failed> {
        let _place = self.place().await?;
        let end = AskDeadline::start();
        let ready = self.ready()?;
        let (_, provider) = self.provider(begin.mark, &ready, end).await?;
        let start = provider.start(
            begin.state,
            begin.nonce,
            Verifier::new(begin.verifier),
            purpose(begin.purpose),
        );
        let address = provider
            .address(&start)
            .map_err(|problem| flow("address", problem))?;
        Ok(Begun {
            address,
            endpoints: start.endpoints.octets(),
        })
    }

    async fn finish(&self, finish: Finish) -> Result<Person, Failed> {
        let _place = self.place().await?;
        let end = AskDeadline::start();
        let ready = self.ready()?;
        let Finish {
            start,
            endpoints,
            query,
            now,
            clock,
        } = finish;
        let (client, provider) = self.provider(start.mark, &ready, end).await?;
        let oidc = &ready.current.oidc;
        let began = LoginStart {
            mark: Mark::new(start.mark),
            issuer: oidc
                .issuer()
                .ok_or(Failed::NotSetUp(SignInWithheld::Off))?
                .clone(),
            client_id: oidc.client_id().to_owned(),
            redirect_uri: ready.redirect_uri.clone(),
            state: start.state,
            nonce: start.nonce,
            verifier: Verifier::new(start.verifier),
            purpose: purpose(start.purpose),
            endpoints: EndpointsDigest::new(endpoints),
        };
        let confirmation = matches!(start.purpose, Purpose::Confirmation { .. });
        let grant = provider
            .check_callback(began, query.expose())
            .map_err(callback)?;
        let redemption = client
            .redeem(grant, self.route()?.way(), end)
            .await
            .map_err(|problem| match problem.reason {
                AskReason::Refused(_) => {
                    logged("token", &problem.to_string());
                    Failed::Refused
                }
                _ => logged("token", &problem.to_string()),
            })?;
        let mut keys = self.keys(&client, &provider, false, end).await?;
        let mut again = false;
        let userinfo = |problem: identity::AskProblem| logged("userinfo", &problem.to_string());
        loop {
            // One token is checked a second time with newer keys, and never sent again.
            let failed = if confirmation {
                match redemption.confirmation(&keys, now, clock) {
                    Ok(checked) => {
                        let route = self.route()?;
                        let who = client.userinfo(checked, route.way(), end).await;
                        return who.map(|who| person(who.person())).map_err(userinfo);
                    }
                    Err(problem) => problem,
                }
            } else {
                match redemption.login(&keys, now, clock) {
                    Ok(checked) => {
                        let route = self.route()?;
                        let who = client.userinfo(checked, route.way(), end).await;
                        return who.map(|who| person(who.person())).map_err(userinfo);
                    }
                    Err(problem) => problem,
                }
            };
            if again || !failed.newer_keys_help() {
                logged("id token", &failed.to_string());
                return Err(match failed {
                    TokenProblem::ClockWrong => Failed::ClockWrong,
                    _ => Failed::ProviderDown,
                });
            }
            again = true;
            keys = self.keys(&client, &provider, true, end).await?;
        }
    }
}

fn purpose(of: Purpose) -> identity::Purpose {
    match of {
        Purpose::Login => identity::Purpose::Login,
        Purpose::Confirmation { started_at } => identity::Purpose::Confirmation { started_at },
    }
}

fn person(of: &identity::Person) -> Person {
    Person {
        issuer: of.issuer().clone(),
        subject: of.subject().to_owned(),
        preferred_username: of.preferred_username().map(str::to_owned),
        name: of.name().map(str::to_owned),
        groups: match of.groups() {
            PersonGroups::Sent { names, cut } => Groups::Sent {
                names: names.clone(),
                cut: *cut,
            },
            PersonGroups::NotSent => Groups::NotSent,
            PersonGroups::Unreadable => Groups::Unreadable,
        },
    }
}

/// One line of the log with the step and the reason, which hold no code, token or claim.
fn logged(step: &str, reason: &str) -> Failed {
    tracing::warn!(target: TARGET, step, reason, "a request to the sign-in provider failed");
    Failed::ProviderDown
}

fn flow(step: &str, problem: FlowProblem) -> Failed {
    let failed = logged(step, &problem.to_string());
    match problem {
        FlowProblem::OtherSettings | FlowProblem::OtherEndpoints => Failed::ProviderChanged,
        _ => failed,
    }
}

fn callback(problem: CallbackProblem) -> Failed {
    logged("callback", &problem.to_string());
    match problem {
        CallbackProblem::OtherSettings | CallbackProblem::OtherEndpoints => Failed::ProviderChanged,
        CallbackProblem::AccessDenied | CallbackProblem::Refused => Failed::Refused,
        CallbackProblem::Query
        | CallbackProblem::Repeated
        | CallbackProblem::State
        | CallbackProblem::Issuer
        | CallbackProblem::NoIssuer
        | CallbackProblem::Code => Failed::Expired,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
