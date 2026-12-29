//! The channel to the task of the sign-in, which asks the provider and holds the client secret.
//!
//! A route sends an ask and waits on a oneshot, as at the other tasks of the binary. No type here
//! holds the client secret, a token, or a claim other than those of the person, so this crate never
//! sees one, and it depends on no code of the outside protocol.

use std::fmt;

use tadoru_core::login_provider::{ClientAuth, HttpsUrl, Issuer};
use tadoru_core::{Clock, Secret, UnixSeconds};
use tokio::sync::{mpsc, oneshot};

/// The asks that wait for the task. The task runs a bounded number of them at once, and a caller
/// that goes away leaves the queue.
const WAITING: usize = 8;

/// The end of the channel that the API holds.
#[derive(Debug, Clone)]
pub struct SignInControl {
    asks: mpsc::Sender<Ask>,
}

impl SignInControl {
    /// The API's end and the binary's end of a new channel.
    pub fn channel() -> (Self, mpsc::Receiver<Ask>) {
        let (asks, received) = mpsc::channel(WAITING);
        (Self { asks }, received)
    }

    /// Ask the provider of `check` for its metadata and its keys. Nothing is kept and no secret is
    /// sent.
    pub async fn check(&self, check: Check) -> Result<Checked, Failed> {
        let (reply, answer) = oneshot::channel();
        self.ask(Ask::Check { check, reply }).await?;
        answer.await.unwrap_or(Err(Failed::ProviderDown))
    }

    /// The address that the browser goes to, for a login that starts.
    pub async fn begin(&self, begin: Begin) -> Result<Begun, Failed> {
        let (reply, answer) = oneshot::channel();
        self.ask(Ask::Begin { begin, reply }).await?;
        answer.await.unwrap_or(Err(Failed::ProviderDown))
    }

    /// The person of the answer that the browser brought back.
    pub async fn finish(&self, finish: Finish) -> Result<Person, Failed> {
        let (reply, answer) = oneshot::channel();
        self.ask(Ask::Finish { finish, reply }).await?;
        answer.await.unwrap_or(Err(Failed::ProviderDown))
    }

    async fn ask(&self, ask: Ask) -> Result<(), Failed> {
        self.asks.send(ask).await.map_err(|_| Failed::ProviderDown)
    }
}

/// One ask of the task.
#[derive(Debug)]
pub enum Ask {
    Check {
        check: Check,
        reply: oneshot::Sender<Result<Checked, Failed>>,
    },
    Begin {
        begin: Begin,
        reply: oneshot::Sender<Result<Begun, Failed>>,
    },
    Finish {
        finish: Finish,
        reply: oneshot::Sender<Result<Person, Failed>>,
    },
}

/// The settings to try, which need not be the settings in force.
#[derive(Debug, Clone)]
pub struct Check {
    pub issuer: Issuer,
    pub metadata_url: Option<HttpsUrl>,
    pub client_auth: ClientAuth,
}

/// The origins that a login of these settings would use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub authorization: String,
    pub token: String,
    pub keys: String,
    pub userinfo: Option<String>,
    /// The metadata say that the provider does not take the way of the client that was asked for.
    pub client_auth_not_listed: bool,
}

/// What a login is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Login,
    /// A fresh login of a person who has a session, which began at this time of the server.
    Confirmation {
        started_at: UnixSeconds,
    },
}

/// The start of a login. The caller makes `state`, `nonce` and `verifier` from what it keeps.
#[derive(Clone)]
pub struct Begin {
    /// The mark of the settings in force, which the cache of the provider and each later step of the
    /// same login hold to.
    pub mark: [u8; 16],
    pub state: Secret,
    pub nonce: Secret,
    pub verifier: [u8; 32],
    pub purpose: Purpose,
}

/// A value of a login that no line of a log may hold.
struct Hidden;

impl fmt::Debug for Hidden {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("..")
    }
}

impl fmt::Debug for Begin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Begin")
            .field("state", &self.state)
            .field("nonce", &self.nonce)
            .field("verifier", &Hidden)
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

/// What the browser is sent to, and what the caller keeps beside the values of [`Begin`].
#[derive(Clone)]
pub struct Begun {
    pub address: String,
    /// The digest of the endpoints of the provider of this login.
    pub endpoints: [u8; 32],
}

/// The address holds the state and the nonce, so it shows none of itself.
impl fmt::Debug for Begun {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Begun")
            .field("address", &Hidden)
            .finish_non_exhaustive()
    }
}

/// The end of a login: the values of its start, and what the browser brought back.
#[derive(Debug, Clone)]
pub struct Finish {
    pub start: Begin,
    pub endpoints: [u8; 32],
    /// The query of the callback, without its `?`.
    pub query: Secret,
    pub now: UnixSeconds,
    pub clock: Clock,
}

/// A person that the provider vouches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub issuer: Issuer,
    /// The `sub` claim.
    pub subject: String,
    pub preferred_username: Option<String>,
    pub name: Option<String>,
    pub groups: Groups,
}

/// What the provider says of the groups of a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Groups {
    /// It sent no claim of them.
    NotSent,
    /// It sent the claim in a form that does not read.
    Unreadable,
    Sent {
        names: Vec<String>,
        /// The provider sent more than are kept.
        cut: bool,
    },
}

/// Why a login or a check has no answer: a closed list, with no text of the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// The settings or the secret do not allow a login here.
    NotSetUp(Withheld),
    /// The provider did not answer, or not in a way that this server can use.
    ProviderDown,
    /// The person or the provider said no.
    Refused,
    /// The settings or the endpoints of the provider changed since the login began.
    ProviderChanged,
    /// The answer does not belong to the login that the caller keeps.
    Expired,
    /// The clock of this server is wrong.
    ClockWrong,
}

pub use tadoru_core::SignInWithheld as Withheld;

#[cfg(test)]
mod tests {
    use super::*;

    /// No `Debug` of what goes over the channel shows a state, a nonce, a verifier, a code or the
    /// address of the browser. Break: derive `Debug` for a start or for its answer.
    #[test]
    fn no_debug_of_the_channel_shows_a_value_of_a_login() {
        let secret = |text: &str| Secret::new(text.to_owned());
        let begin = Begin {
            mark: [1; 16],
            state: secret("marked-state"),
            nonce: secret("marked-nonce"),
            verifier: [222; 32],
            purpose: Purpose::Login,
        };
        let begun = Begun {
            address: String::from("https://id.example/?state=marked-state&nonce=marked-nonce"),
            endpoints: [1; 32],
        };
        let finish = Finish {
            start: begin.clone(),
            endpoints: [1; 32],
            query: secret("code=marked-code&state=marked-state"),
            now: UnixSeconds::new(1),
            clock: Clock::Synchronized,
        };
        let (reply, _answer) = oneshot::channel();
        let first = Ask::Begin {
            begin: begin.clone(),
            reply,
        };
        let (reply, _answer) = oneshot::channel();
        let last = Ask::Finish {
            finish: finish.clone(),
            reply,
        };
        let shown = format!("{begin:?} {begun:?} {finish:?} {first:?} {last:?}");
        for marked in ["marked", "222"] {
            assert!(!shown.contains(marked), "{shown}");
        }
    }
}
