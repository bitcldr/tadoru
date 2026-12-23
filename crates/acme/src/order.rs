//! The order machine: one ACME order from the directory to the certificate (RFC 8555 section 7).
//!
//! It takes one answer of the authority and returns the next step. It never touches a socket or a
//! clock, so a test drives it with canned answers, and a fuzz target with any answers. The task
//! sends each request, waits each wait, and holds the time limits of the whole order.
//!
//! The steps follow the flow of section 7: the directory, a nonce, the account, the order, each
//! authorization and its challenge, the finalize call, and the download. Each status that the
//! authority reports is checked against the moves of section 7.1.6, and a move the RFC does not
//! allow ends the order.

use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use crate::der::{self, CertificateKey};
use crate::jws::{self, AccountKey, Signer};

/// How often a request is sent again after a `badNonce` answer (RFC 8555 section 6.5). The fourth
/// `badNonce` ends the order.
pub(crate) const BAD_NONCE_RETRIES: u8 = 3;

/// The longest wait that a `Retry-After` asks for inside one order. A longer one counts as this.
const MAX_POLL_WAIT: Duration = Duration::from_secs(60);

/// The waits of a poll without a `Retry-After`, in order. The last one repeats.
const POLL_WAITS: [Duration; 4] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
];

/// The problem type of an answer that refuses a nonce.
pub(crate) const BAD_NONCE: &str = "urn:ietf:params:acme:error:badNonce";

/// The problem type of a key that has no account yet (RFC 8555 section 7.3.1).
pub(crate) const ACCOUNT_DOES_NOT_EXIST: &str = "urn:ietf:params:acme:error:accountDoesNotExist";

/// The challenge this node answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    /// HTTP-01, on port 80 (RFC 8555 section 8.3).
    Http01,
    /// TLS-ALPN-01, on port 443 (RFC 8737).
    TlsAlpn01,
    /// DNS-01, a TXT record in the zone of the name (RFC 8555 section 8.4).
    Dns01,
}

impl ChallengeKind {
    /// The name of the challenge in an authorization.
    pub fn wire(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::Dns01 => "dns-01",
        }
    }
}

/// The TXT record that answers a DNS-01 challenge (RFC 8555 section 8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns01Record {
    /// `_acme-challenge.` before the name, in lower case and without a final dot.
    pub owner: String,
    /// The base64url, without padding, of the SHA-256 digest of the key authorization.
    pub value: String,
}

/// The record of the DNS-01 challenge of `name`, whose key authorization is `key_authorization`.
///
/// A wildcard `*.example.net` has the record name of `example.net`, because its authorization
/// names the base name (RFC 8555 sections 7.1.4 and 8.4). So a name and its wildcard share one
/// owner, with one value each.
pub fn dns01_record(name: &str, key_authorization: &str) -> Dns01Record {
    let base = name.strip_prefix("*.").unwrap_or(name);
    let base = base.strip_suffix('.').unwrap_or(base);
    let digest = ring::digest::digest(&ring::digest::SHA256, key_authorization.as_bytes());
    Dns01Record {
        owner: format!("_acme-challenge.{}", base.to_ascii_lowercase()),
        value: jws::base64url(digest.as_ref()),
    }
}

/// What one order asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The URL of the directory.
    pub directory: String,
    /// The names of the certificate, in lower case and without a final dot.
    pub names: Vec<String>,
    /// The `mailto:` addresses of the account.
    pub contact: Vec<String>,
    /// The challenge this node answers.
    pub challenge: ChallengeKind,
    /// The certificate ID of the certificate this order replaces (RFC 9773 section 5).
    pub replaces: Option<String>,
    /// The addresses that the wait for the name servers of DNS-01 leaves out, sorted, and empty
    /// for another challenge. A change of them is a new plan, so it orders again at once.
    pub dns01_skip: Vec<std::net::IpAddr>,
}

/// The method of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// The directory.
    Get,
    /// A fresh nonce (RFC 8555 section 7.2).
    Head,
    /// Every other request, with a JWS body of type `application/jose+json`.
    Post,
}

/// One request to the authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub url: String,
    /// The JWS of a POST, and nothing for a GET or a HEAD.
    pub body: Option<String>,
}

/// One answer of the authority, as the task read it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// The HTTP status code.
    pub status: u16,
    /// The `Replay-Nonce` header field.
    pub nonce: Option<String>,
    /// The `Location` header field.
    pub location: Option<String>,
    /// The `Retry-After` header field, as a wait.
    pub retry_after: Option<Duration>,
    /// The body.
    pub body: Vec<u8>,
}

/// A challenge that the node must answer before the authority checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub kind: ChallengeKind,
    /// The name the authority checks.
    pub name: String,
    /// The token, which holds base64url characters alone (RFC 8555 section 8.3).
    pub token: String,
    /// The token, a period, and the thumbprint of the account key (RFC 8555 section 8.1).
    pub key_authorization: String,
}

/// The certificate an order issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The chain, in PEM, leaf first, as the authority returned it.
    pub chain: Vec<u8>,
    /// The URL of the order.
    pub order: String,
    /// The URL of the account, which the next order uses as `kid`.
    pub account: String,
}

/// Why an order ended without a certificate.
///
/// Its `Display` and its `Debug` give the step and a category alone. Where the problem came from is
/// kept in a type that only this crate builds, so no answer of the authority can pass for a problem
/// of this client. A problem of this client shows its own words. A problem document of the
/// authority shows its type where RFC 8555 section 6.7 or RFC 9773 names it, and "a problem that
/// this server does not know" otherwise: the detail of the authority and a type that no list names
/// never show, because both are text of the authority. An answer with no problem document shows the
/// status of the real answer.
#[derive(Clone, PartialEq, Eq)]
pub struct Problem {
    /// The step the order was at, for the warning in the log.
    pub step: &'static str,
    /// Where the problem came from.
    origin: Origin,
    /// The `Retry-After` of the answer, where one came with the problem.
    pub retry_after: Option<Duration>,
}

/// Where a [`Problem`] came from. Only [`Problem::client`] makes `Client`.
#[derive(Clone, PartialEq, Eq)]
enum Origin {
    /// A failure that this client found, in its own words, which hold no text of the authority.
    Client(String),
    /// A problem document of the authority: its type, `about:blank` where it names none (RFC
    /// 7807 section 4.2), and its detail, which never shows.
    Authority { kind: String, detail: String },
    /// An answer that is not a success and holds no problem document, by the status of the
    /// answer itself.
    Status(u16),
}

impl Problem {
    /// The problem type of a rate limit, which the task waits out (RFC 8555 section 6.7).
    pub const RATE_LIMITED: &'static str = "urn:ietf:params:acme:error:rateLimited";

    /// The types of RFC 8555 section 6.7 and of the renewal information of RFC 9773, by the part
    /// after `urn:ietf:params:acme:error:`.
    const KNOWN: [&'static str; 25] = [
        "accountDoesNotExist",
        "alreadyReplaced",
        "alreadyRevoked",
        "badCSR",
        "badNonce",
        "badPublicKey",
        "badRevocationReason",
        "badSignatureAlgorithm",
        "caa",
        "compound",
        "connection",
        "dns",
        "externalAccountRequired",
        "incorrectResponse",
        "invalidContact",
        "malformed",
        "orderNotReady",
        "rateLimited",
        "rejectedIdentifier",
        "serverInternal",
        "tls",
        "unauthorized",
        "unsupportedContact",
        "unsupportedIdentifier",
        "userActionRequired",
    ];

    fn client(step: &'static str, detail: impl Into<String>) -> Self {
        Self {
            step,
            origin: Origin::Client(detail.into()),
            retry_after: None,
        }
    }

    /// The problem document of the authority at `step`.
    fn authority(
        step: &'static str,
        document: ProblemDocument,
        retry_after: Option<Duration>,
    ) -> Self {
        Self {
            step,
            origin: Origin::Authority {
                kind: document.kind.unwrap_or_else(|| String::from("about:blank")),
                detail: document.detail.unwrap_or_default(),
            },
            retry_after,
        }
    }

    /// The problem of an answer of `status` with no problem document, at `step`.
    fn status(step: &'static str, status: u16, retry_after: Option<Duration>) -> Self {
        Self {
            step,
            origin: Origin::Status(status),
            retry_after,
        }
    }

    /// Whether the authority named this problem with the type `kind`.
    #[must_use]
    pub fn is(&self, kind: &str) -> bool {
        matches!(&self.origin, Origin::Authority { kind: named, .. } if named == kind)
    }

    /// The type of this problem in words that hold no text of the authority.
    fn category(&self) -> String {
        match &self.origin {
            Origin::Client(_) => String::from("a failure that this client found"),
            Origin::Authority { kind, .. } => match kind
                .strip_prefix("urn:ietf:params:acme:error:")
                .filter(|name| Self::KNOWN.contains(name))
            {
                Some(name) => format!("the problem {name} of the authority"),
                None => String::from("a problem that this server does not know"),
            },
            Origin::Status(status) => format!("HTTP {status} and no problem document"),
        }
    }

    /// The detail of the problem, of this client or of the authority, for a test to read.
    #[cfg(test)]
    pub(crate) fn detail(&self) -> &str {
        match &self.origin {
            Origin::Client(detail) | Origin::Authority { detail, .. } => detail,
            Origin::Status(_) => "",
        }
    }

    /// The type that the authority named, for a test to read.
    #[cfg(test)]
    pub(crate) fn kind(&self) -> Option<&str> {
        match &self.origin {
            Origin::Authority { kind, .. } => Some(kind),
            Origin::Client(_) | Origin::Status(_) => None,
        }
    }

    /// Whether this client found the problem, for a test to read.
    #[cfg(test)]
    pub(crate) fn is_client(&self) -> bool {
        matches!(self.origin, Origin::Client(_))
    }

    /// A problem of `kind` from the authority with no detail, for a test of a caller.
    #[cfg(test)]
    pub(crate) fn of_kind(step: &'static str, kind: &str, retry_after: Option<Duration>) -> Self {
        Self {
            step,
            origin: Origin::Authority {
                kind: kind.to_owned(),
                detail: String::new(),
            },
            retry_after,
        }
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.origin {
            Origin::Client(detail) => write!(f, "the {} step failed: {detail}", self.step),
            Origin::Authority { .. } | Origin::Status(_) => {
                write!(f, "the {} step failed with {}", self.step, self.category())
            }
        }
    }
}

impl std::fmt::Debug for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Problem")
            .field("step", &self.step)
            .field("category", &self.category())
            .field("retry_after", &self.retry_after)
            .finish_non_exhaustive()
    }
}

/// What the task does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send this request, and hand its answer to [`Order::step`].
    Send(Request),
    /// Wait this long, then send the request.
    Wait { until: Duration, then: Request },
    /// Serve this challenge, then send the request that asks the authority to check it.
    Respond { challenge: Challenge, then: Request },
    /// Publish the record of each of these DNS-01 challenges and wait until the name servers hold
    /// them, then send the request that asks the authority to check the first. A name and its
    /// wildcard share one record name, so every record of the order stands before any check starts.
    /// The machine then asks for each other check in
    /// turn, and polls the authorizations after the last.
    Publish {
        challenges: Vec<Challenge>,
        then: Request,
    },
    /// The order issued a certificate.
    Issued(Issued),
    /// The order ended without one.
    Failed(Problem),
}

/// The status of an order (RFC 8555 section 7.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrderStatus {
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
}

impl OrderStatus {
    /// Whether an order can move from `self` to `next`. A status can stay as it is while the
    /// client polls (RFC 8555 section 7.1.6, figure 3).
    ///
    /// The client reads the status, it does not watch it. So an order that was `ready` before the
    /// finalize call can read `valid` in the answer to that call, because the authority went
    /// through `processing` while it answered. Let's Encrypt does this when it issues at once.
    pub fn may_become(self, next: Self) -> bool {
        use OrderStatus::*;
        self == next
            || matches!(
                (self, next),
                (Pending, Ready | Invalid)
                    | (Ready, Processing | Valid | Invalid)
                    | (Processing, Valid | Invalid)
            )
    }
}

/// The status of an authorization (RFC 8555 section 7.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorizationStatus {
    Pending,
    Valid,
    Invalid,
    Deactivated,
    Expired,
    Revoked,
}

impl AuthorizationStatus {
    /// Whether an authorization can move from `self` to `next` (RFC 8555 section 7.1.6, figure 2).
    pub fn may_become(self, next: Self) -> bool {
        use AuthorizationStatus::*;
        self == next
            || matches!(
                (self, next),
                (Pending, Valid | Invalid) | (Valid, Deactivated | Expired | Revoked)
            )
    }
}

/// The directory object (RFC 8555 section 7.1.1).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
    #[serde(default)]
    meta: Meta,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Meta {
    #[serde(default)]
    external_account_required: bool,
}

/// An order object (RFC 8555 section 7.1.3).
#[derive(Debug, Clone, Deserialize)]
struct OrderObject {
    status: OrderStatus,
    /// The identifiers of the order, a wildcard with its `*.` (RFC 8555 section 7.1.3).
    #[serde(default)]
    identifiers: Vec<Identifier>,
    #[serde(default)]
    authorizations: Vec<String>,
    #[serde(default)]
    finalize: Option<String>,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    error: Option<ProblemDocument>,
}

/// An authorization object (RFC 8555 section 7.1.4).
#[derive(Debug, Clone, Deserialize)]
struct AuthorizationObject {
    status: AuthorizationStatus,
    identifier: Identifier,
    /// Whether the authorization is for the wildcard of the name the identifier holds
    /// (RFC 8555 section 7.1.4).
    #[serde(default)]
    wildcard: bool,
    #[serde(default)]
    challenges: Vec<ChallengeObject>,
}

#[derive(Debug, Clone, Deserialize)]
struct Identifier {
    value: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ChallengeObject {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    error: Option<ProblemDocument>,
}

/// The answer to the POST that asks for a check: the status of the challenge, and its error.
#[derive(Debug, Clone, Default, Deserialize)]
struct ChallengeAnswer {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    error: Option<ProblemDocument>,
}

/// A problem document (RFC 8555 section 6.7, RFC 7807).
#[derive(Debug, Clone, Deserialize)]
struct ProblemDocument {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    detail: Option<String>,
}

/// The problem of an answer that is not a success, at `step` (RFC 8555 section 6.7). A body that is
/// not a problem document gives the HTTP status as the type.
pub(crate) fn problem_of(step: &'static str, answer: &Answer) -> Problem {
    match serde_json::from_slice::<ProblemDocument>(&answer.body) {
        Ok(document) => Problem::authority(step, document, answer.retry_after),
        Err(_) => Problem::status(step, answer.status, answer.retry_after),
    }
}

/// Where the machine is, and what the next answer is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Directory,
    Nonce,
    FindAccount,
    NewAccount,
    NewOrder,
    Authorization(usize),
    Challenge(usize),
    PollAuthorization(usize),
    PollOrder,
    Finalize,
    Download,
    Done,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Nonce => "nonce",
            Self::FindAccount | Self::NewAccount => "account",
            Self::NewOrder => "order",
            Self::Authorization(_) | Self::PollAuthorization(_) => "authorization",
            Self::Challenge(_) => "challenge",
            Self::PollOrder => "order",
            Self::Finalize => "finalize",
            Self::Download => "download",
            Self::Done => "done",
        }
    }
}

/// A POST the machine signed, kept so that a `badNonce` answer can sign it again.
#[derive(Debug, Clone)]
struct Post {
    url: String,
    payload: Vec<u8>,
    by_key: bool,
}

/// The name of the plan that an authorization is for: the identifier in lower case, with `*.` in
/// front where the authorization is for the wildcard (RFC 8555 section 7.1.4).
fn planned_name(object: &AuthorizationObject) -> String {
    let name = object.identifier.value.to_ascii_lowercase();
    match object.wildcard {
        true => format!("*.{name}"),
        false => name,
    }
}

/// One order, from the directory to the certificate.
#[derive(Debug)]
pub struct Order<'a> {
    plan: Plan,
    account_key: &'a AccountKey,
    certificate_key: &'a CertificateKey,
    stage: Stage,
    directory: Option<Directory>,
    nonce: Option<String>,
    /// The POST that waits for a nonce, or that a `badNonce` answer sends again.
    post: Option<(Stage, Post)>,
    bad_nonces: u8,
    polls: usize,
    account: Option<String>,
    order: Option<String>,
    order_status: Option<OrderStatus>,
    authorizations: Vec<String>,
    authorization_status: Vec<Option<AuthorizationStatus>>,
    /// The name of the plan that each authorization is for, once it was read.
    authorization_names: Vec<Option<String>>,
    finalize: Option<String>,
    /// The DNS-01 challenges of the pending authorizations, read before any is answered: the index
    /// of the authorization, the challenge, and the URL that asks for its check.
    pending: Vec<(usize, Challenge, String)>,
    /// Whether [`Step::Publish`] went out, after which a pending authorization is polled.
    published: bool,
    /// The longest `Retry-After` of the answers to the checks that the publish asked for, so the
    /// first poll waits for each of them.
    challenge_wait: Duration,
}

impl<'a> Order<'a> {
    /// An order of `plan`, signed by `account_key`, for a certificate of `certificate_key`.
    pub fn new(
        plan: Plan,
        account_key: &'a AccountKey,
        certificate_key: &'a CertificateKey,
    ) -> Self {
        Self {
            plan,
            account_key,
            certificate_key,
            stage: Stage::Directory,
            directory: None,
            nonce: None,
            post: None,
            bad_nonces: 0,
            polls: 0,
            account: None,
            order: None,
            order_status: None,
            authorizations: Vec::new(),
            authorization_status: Vec::new(),
            authorization_names: Vec::new(),
            finalize: None,
            pending: Vec::new(),
            published: false,
            challenge_wait: Duration::ZERO,
        }
    }

    /// The first step: read the directory. A second call starts the order over, with nothing kept
    /// from the first.
    pub fn start(&mut self) -> Step {
        *self = Self::new(self.plan.clone(), self.account_key, self.certificate_key);
        Step::Send(Request {
            method: Method::Get,
            url: self.plan.directory.clone(),
            body: None,
        })
    }

    /// The step after `answer`, which answers the last request the machine asked for.
    pub fn step(&mut self, answer: &Answer) -> Step {
        if let Some(nonce) = &answer.nonce {
            self.nonce = Some(nonce.clone());
        }
        let stage = self.stage;
        let step = match stage {
            Stage::Done => Err(Problem::client("done", "the order already ended")),
            Stage::Directory => self.on_directory(answer),
            Stage::Nonce => self.on_nonce(answer),
            _ if !(200..300).contains(&answer.status) => self.on_error(stage, answer),
            Stage::FindAccount | Stage::NewAccount => self.on_account(answer),
            Stage::NewOrder => self.on_order(answer),
            Stage::Authorization(index) | Stage::PollAuthorization(index) => {
                self.on_authorization(index, answer)
            }
            Stage::Challenge(index) => self.on_challenge(index, answer),
            Stage::PollOrder | Stage::Finalize => self.on_order_status(answer),
            Stage::Download => self.on_download(answer),
        };
        match step {
            Ok(step) => {
                if matches!(step, Step::Issued(_) | Step::Failed(_)) {
                    self.stage = Stage::Done;
                }
                step
            }
            Err(problem) => {
                self.stage = Stage::Done;
                Step::Failed(problem)
            }
        }
    }

    fn directory(&self) -> Result<&Directory, Problem> {
        self.directory
            .as_ref()
            .ok_or_else(|| Problem::client(self.stage.name(), "no directory was read"))
    }

    fn on_directory(&mut self, answer: &Answer) -> Result<Step, Problem> {
        if answer.status != 200 {
            return Err(Problem::client(
                "directory",
                format!("the directory answered HTTP {}", answer.status),
            ));
        }
        let directory: Directory = read(&answer.body, "directory")?;
        if directory.meta.external_account_required {
            return Err(Problem::client(
                "directory",
                format!(
                    "{} requires external account binding, which this server does not support",
                    tadoru_core::redact::shown(&self.plan.directory)
                ),
            ));
        }
        self.directory = Some(directory);
        let payload = json!({ "onlyReturnExisting": true }).to_string();
        self.post(
            Stage::FindAccount,
            self.directory()?.new_account.clone(),
            payload.into_bytes(),
            true,
        )
    }

    fn on_nonce(&mut self, answer: &Answer) -> Result<Step, Problem> {
        if answer.nonce.is_none() {
            return Err(Problem::client(
                "nonce",
                "the authority sent no Replay-Nonce",
            ));
        }
        let (stage, post) = self
            .post
            .take()
            .ok_or_else(|| Problem::client("nonce", "no request waits for a nonce"))?;
        self.post(stage, post.url, post.payload, post.by_key)
    }

    /// An answer that is not a success: `badNonce` sends the request again, a missing account
    /// creates it, and anything else ends the order.
    fn on_error(&mut self, stage: Stage, answer: &Answer) -> Result<Step, Problem> {
        let problem = problem_of(stage.name(), answer);
        if problem.is(BAD_NONCE) && self.bad_nonces < BAD_NONCE_RETRIES {
            self.bad_nonces += 1;
            let (stage, post) = self
                .post
                .take()
                .ok_or_else(|| Problem::client(stage.name(), "no request to send again"))?;
            return self.post(stage, post.url, post.payload, post.by_key);
        }
        if stage == Stage::FindAccount && problem.is(ACCOUNT_DOES_NOT_EXIST) {
            let mut payload = json!({ "termsOfServiceAgreed": true });
            if !self.plan.contact.is_empty() {
                payload["contact"] = json!(self.plan.contact);
            }
            let url = self.directory()?.new_account.clone();
            return self.post(
                Stage::NewAccount,
                url,
                payload.to_string().into_bytes(),
                true,
            );
        }
        Err(problem)
    }

    fn on_account(&mut self, answer: &Answer) -> Result<Step, Problem> {
        let account = answer
            .location
            .clone()
            .ok_or_else(|| Problem::client("account", "the account answer has no Location"))?;
        self.account = Some(account);
        let identifiers: Vec<_> = self
            .plan
            .names
            .iter()
            .map(|name| json!({ "type": "dns", "value": name }))
            .collect();
        let mut payload = json!({ "identifiers": identifiers });
        if let Some(replaces) = &self.plan.replaces {
            payload["replaces"] = json!(replaces);
        }
        let url = self.directory()?.new_order.clone();
        self.post(
            Stage::NewOrder,
            url,
            payload.to_string().into_bytes(),
            false,
        )
    }

    fn on_order(&mut self, answer: &Answer) -> Result<Step, Problem> {
        let order = answer
            .location
            .clone()
            .ok_or_else(|| Problem::client("order", "the order answer has no Location"))?;
        let object: OrderObject = read(&answer.body, "order")?;
        // The order names the identifiers that it is for, and they are the names of the plan, in
        // any case (RFC 8555 section 7.1.3). Its authorizations are not one per identifier, so
        // their count says nothing, and every one is read. Review found the first version refusing
        // an order with more, and one that left out its identifiers passing unchecked.
        let mut named: Vec<String> = object
            .identifiers
            .iter()
            .map(|identifier| identifier.value.to_ascii_lowercase())
            .collect();
        let mut planned = self.plan.names.clone();
        named.sort();
        named.dedup();
        planned.sort();
        planned.dedup();
        if named != planned {
            return Err(Problem::client(
                "order",
                match named.is_empty() {
                    true => String::from("the order names no identifiers"),
                    // The names of the order are text of the authority, so the problem names the
                    // ones this server asked for alone.
                    false => format!(
                        "the order is for other names than this server asked for, which are {}",
                        planned.join(", ")
                    ),
                },
            ));
        }
        self.order = Some(order);
        self.authorization_status = vec![None; object.authorizations.len()];
        self.authorization_names = vec![None; object.authorizations.len()];
        self.authorizations = object.authorizations.clone();
        self.finalize = object.finalize.clone();
        self.observe_order(&object)?;
        // An order that is ready at once still has its authorizations read, so the check that each
        // name has one holds for it too. Review found a ready order finalized unread.
        match object.status {
            OrderStatus::Pending | OrderStatus::Ready => self.read_authorization(0, None),
            _ => self.after_authorizations(&object, answer),
        }
    }

    /// Read authorization `index`, after `wait` where one is given, or go on past the last one.
    fn read_authorization(
        &mut self,
        index: usize,
        wait: Option<Duration>,
    ) -> Result<Step, Problem> {
        let Some(url) = self.authorizations.get(index).cloned() else {
            if !self.published && !self.pending.is_empty() {
                return self.publish();
            }
            let order = self.order_url()?;
            self.polls = 0;
            return self.post(Stage::PollOrder, order, Vec::new(), false);
        };
        let stage = match wait {
            Some(_) => Stage::PollAuthorization(index),
            None => Stage::Authorization(index),
        };
        let step = self.post(stage, url, Vec::new(), false)?;
        Ok(match (wait, step) {
            (Some(until), Step::Send(then)) => Step::Wait { until, then },
            (_, step) => step,
        })
    }

    fn on_authorization(&mut self, index: usize, answer: &Answer) -> Result<Step, Problem> {
        let object: AuthorizationObject = read(&answer.body, "authorization")?;
        // The wildcard comes from the field alone, and the identifier holds the name below it
        // (RFC 8555 section 7.1.4). Found by review.
        if object.identifier.value.contains('*') {
            return Err(Problem::client(
                "authorization",
                String::from("an authorization names a wildcard, and an identifier holds none"),
            ));
        }
        let name = planned_name(&object);
        if !self.plan.names.contains(&name) {
            return Err(Problem::client(
                "authorization",
                String::from("an authorization for a name that the order did not ask for"),
            ));
        }
        self.match_authorization(index, &name)?;
        let seen = self
            .authorization_status
            .get_mut(index)
            .ok_or_else(|| Problem::client("authorization", "an authorization out of range"))?;
        if let Some(before) = *seen
            && !before.may_become(object.status)
        {
            return Err(Problem::client(
                "authorization",
                format!(
                    "an authorization moved from {before:?} to {:?}",
                    object.status
                ),
            ));
        }
        *seen = Some(object.status);
        match object.status {
            AuthorizationStatus::Valid => {
                self.polls = 0;
                self.read_authorization(index + 1, None)
            }
            AuthorizationStatus::Pending
                if matches!(self.stage, Stage::PollAuthorization(_)) || self.published =>
            {
                let wait = self.poll_wait(answer);
                self.read_authorization(index, Some(wait))
            }
            // DNS-01 reads every authorization before it answers any, because a name and its
            // wildcard share one record name. Answered in turn, the second value would appear while
            // a resolver of the authority can still hold the first set.
            AuthorizationStatus::Pending if self.plan.challenge == ChallengeKind::Dns01 => {
                let (challenge, url) = self.challenge_of(&object)?;
                self.pending.push((index, challenge, url));
                self.read_authorization(index + 1, None)
            }
            AuthorizationStatus::Pending => self.respond(index, &object),
            status => {
                let error = object
                    .challenges
                    .iter()
                    .find(|challenge| challenge.kind == self.plan.challenge.wire())
                    .and_then(|challenge| challenge.error.clone());
                // The error of the authority where it sent one, and the words of this client, with
                // the name of the plan, where it sent none.
                Err(match error {
                    Some(error) => Problem::authority("authorization", error, None),
                    None => Problem::client(
                        "authorization",
                        format!(
                            "the authorization of {} is {status:?}",
                            planned_name(&object)
                        ),
                    ),
                })
            }
        }
    }

    /// Hold authorization `index` to `name`, the name it was for when it was read before. Two
    /// authorizations can be for one name (RFC 8555 section 7.1.3), and the finalize asks that every
    /// name has one.
    fn match_authorization(&mut self, index: usize, name: &str) -> Result<(), Problem> {
        let named = self
            .authorization_names
            .get_mut(index)
            .ok_or_else(|| Problem::client("authorization", "an authorization out of range"))?;
        match named {
            Some(before) if before == name => Ok(()),
            Some(before) => Err(Problem::client(
                "authorization",
                format!("an authorization for {before} is now for {name}"),
            )),
            None => {
                *named = Some(name.to_owned());
                Ok(())
            }
        }
    }

    /// The names of the plan that no authorization of the order is for.
    fn uncovered(&self) -> Vec<&str> {
        self.plan
            .names
            .iter()
            .filter(|planned| {
                !self
                    .authorization_names
                    .iter()
                    .flatten()
                    .any(|seen| seen == *planned)
            })
            .map(String::as_str)
            .collect()
    }

    /// Serve the challenge of a pending authorization, and ask the authority to check it.
    fn respond(&mut self, index: usize, object: &AuthorizationObject) -> Result<Step, Problem> {
        let (challenge, url) = self.challenge_of(object)?;
        let then = match self.post(Stage::Challenge(index), url, b"{}".to_vec(), false)? {
            Step::Send(request) => request,
            other => return Ok(other),
        };
        Ok(Step::Respond { challenge, then })
    }

    /// Every DNS-01 challenge that the order read, and the request that asks for the check of the
    /// first.
    fn publish(&mut self) -> Result<Step, Problem> {
        self.published = true;
        let (index, url) = match self.pending.first() {
            Some((index, _, url)) => (*index, url.clone()),
            None => return Err(Problem::client("challenge", "no challenge to publish")),
        };
        let then = match self.post(Stage::Challenge(index), url, b"{}".to_vec(), false)? {
            Step::Send(request) => request,
            other => return Ok(other),
        };
        Ok(Step::Publish {
            challenges: self
                .pending
                .iter()
                .map(|(_, challenge, _)| challenge.clone())
                .collect(),
            then,
        })
    }

    /// The challenge of the kind of the plan in a pending authorization, and the URL that asks
    /// for its check. The name is the one of the plan, so a wildcard keeps its `*.`.
    fn challenge_of(&self, object: &AuthorizationObject) -> Result<(Challenge, String), Problem> {
        let name = planned_name(object);
        let wanted = self.plan.challenge.wire();
        let challenge = object
            .challenges
            .iter()
            .find(|challenge| challenge.kind == wanted)
            .ok_or_else(|| {
                Problem::client(
                    "authorization",
                    format!("the authorization of {name} offers no {wanted}"),
                )
            })?;
        let token = challenge.token.clone().unwrap_or_default();
        if token.is_empty()
            || !token
                .bytes()
                .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-' || octet == b'_')
        {
            return Err(Problem::client(
                "challenge",
                format!("the challenge of {name} has a token that is not base64url"),
            ));
        }
        Ok((
            Challenge {
                kind: self.plan.challenge,
                name,
                key_authorization: self.account_key.key_authorization(&token),
                token,
            },
            challenge.url.clone(),
        ))
    }

    fn on_challenge(&mut self, index: usize, answer: &Answer) -> Result<Step, Problem> {
        // A check that the authority calls invalid at once ends the order here, with its error,
        // rather than after the next poll. Found by review.
        let checked: ChallengeAnswer = serde_json::from_slice(&answer.body).unwrap_or_default();
        if checked.status.as_deref() == Some("invalid") {
            let error = checked.error;
            return Err(match error {
                Some(error) => Problem::authority("challenge", error, None),
                None => Problem::client("challenge", "the authority calls the challenge invalid"),
            });
        }
        // After the records of DNS-01 stand, each check is asked for in turn, and the
        // authorizations are polled after the last, from the first that was pending. The first
        // poll waits for the longest `Retry-After` that any of those answers named.
        if self.published {
            let named = answer.retry_after.unwrap_or_default().min(MAX_POLL_WAIT);
            self.challenge_wait = self.challenge_wait.max(named);
            let at = self
                .pending
                .iter()
                .position(|(pending, ..)| *pending == index);
            if let Some((next, _, url)) = at.and_then(|at| self.pending.get(at + 1)).cloned() {
                return self.post(Stage::Challenge(next), url, b"{}".to_vec(), false);
            }
            let first = self.pending.first().map_or(index, |(first, ..)| *first);
            self.polls = 0;
            let wait = self.poll_wait(answer).max(self.challenge_wait);
            return self.read_authorization(first, Some(wait));
        }
        // The challenge answer says the check started. The authorization says how it ended.
        self.polls = 0;
        let wait = self.poll_wait(answer);
        self.read_authorization(index, Some(wait))
    }

    fn on_order_status(&mut self, answer: &Answer) -> Result<Step, Problem> {
        let object: OrderObject = read(&answer.body, "order")?;
        self.observe_order(&object)?;
        self.after_authorizations(&object, answer)
    }

    /// The order after its authorizations: finalize it when it is ready, poll it while it is
    /// pending or processing, and download the certificate when it is valid.
    fn after_authorizations(
        &mut self,
        object: &OrderObject,
        answer: &Answer,
    ) -> Result<Step, Problem> {
        match object.status {
            OrderStatus::Ready if self.stage != Stage::Finalize => {
                // Every name of the plan has an authorization before the CSR names it.
                let uncovered = self.uncovered();
                if !uncovered.is_empty() {
                    return Err(Problem::client(
                        "finalize",
                        format!(
                            "the order is ready, and no authorization of it is for {}",
                            uncovered.join(", ")
                        ),
                    ));
                }
                let csr = der::csr(self.certificate_key, &self.plan.names)
                    .map_err(|error| Problem::client("finalize", error.to_string()))?;
                let payload = json!({ "csr": jws::base64url(&csr) }).to_string();
                let url = object
                    .finalize
                    .clone()
                    .or_else(|| self.finalize.clone())
                    .ok_or_else(|| {
                        Problem::client("finalize", "the order names no finalize URL")
                    })?;
                self.polls = 0;
                self.post(Stage::Finalize, url, payload.into_bytes(), false)
            }
            OrderStatus::Valid => {
                let url = object.certificate.clone().ok_or_else(|| {
                    Problem::client("download", "a valid order names no certificate")
                })?;
                self.post(Stage::Download, url, Vec::new(), false)
            }
            OrderStatus::Invalid => {
                let error = object.error.clone();
                Err(match error {
                    Some(error) => Problem::authority(self.stage.name(), error, None),
                    None => Problem::client(self.stage.name(), "the order is invalid"),
                })
            }
            _ => {
                let wait = self.poll_wait(answer);
                let order = self.order_url()?;
                let step = self.post(Stage::PollOrder, order, Vec::new(), false)?;
                Ok(match step {
                    Step::Send(then) => Step::Wait { until: wait, then },
                    step => step,
                })
            }
        }
    }

    fn on_download(&mut self, answer: &Answer) -> Result<Step, Problem> {
        if !answer.body.starts_with(b"-----BEGIN CERTIFICATE-----") {
            return Err(Problem::client(
                "download",
                "the certificate is not a PEM chain",
            ));
        }
        Ok(Step::Issued(Issued {
            chain: answer.body.clone(),
            order: self.order_url()?,
            account: self
                .account
                .clone()
                .ok_or_else(|| Problem::client("download", "no account URL"))?,
        }))
    }

    /// Record the status of the order, and end it where the move is one the RFC does not allow.
    fn observe_order(&mut self, object: &OrderObject) -> Result<(), Problem> {
        if let Some(before) = self.order_status
            && !before.may_become(object.status)
        {
            return Err(Problem::client(
                self.stage.name(),
                format!("the order moved from {before:?} to {:?}", object.status),
            ));
        }
        self.order_status = Some(object.status);
        Ok(())
    }

    fn order_url(&self) -> Result<String, Problem> {
        self.order
            .clone()
            .ok_or_else(|| Problem::client(self.stage.name(), "no order URL"))
    }

    /// The wait before the next poll: the `Retry-After` of the answer, at most a minute, or the
    /// next of the fixed waits.
    fn poll_wait(&mut self, answer: &Answer) -> Duration {
        let fixed = POLL_WAITS[self.polls.min(POLL_WAITS.len() - 1)];
        self.polls = self.polls.saturating_add(1);
        answer
            .retry_after
            .map_or(fixed, |wait| wait.min(MAX_POLL_WAIT))
    }

    /// Sign a POST to `url` and send it, or fetch a nonce first where none is left. `by_key`
    /// signs with the JWK, for the account requests, and otherwise with the account URL.
    fn post(
        &mut self,
        stage: Stage,
        url: String,
        payload: Vec<u8>,
        by_key: bool,
    ) -> Result<Step, Problem> {
        let post = Post {
            url,
            payload,
            by_key,
        };
        let Some(nonce) = self.nonce.take() else {
            let new_nonce = self.directory()?.new_nonce.clone();
            self.post = Some((stage, post));
            self.stage = Stage::Nonce;
            return Ok(Step::Send(Request {
                method: Method::Head,
                url: new_nonce,
                body: None,
            }));
        };
        let account;
        let signer = match post.by_key {
            true => Signer::Jwk,
            false => {
                account = self
                    .account
                    .clone()
                    .ok_or_else(|| Problem::client(stage.name(), "no account URL"))?;
                Signer::Kid(&account)
            }
        };
        let body = self
            .account_key
            .sign(&post.url, &nonce, signer, &post.payload)
            .map_err(|error| Problem::client(stage.name(), error.to_string()))?;
        let request = Request {
            method: Method::Post,
            url: post.url.clone(),
            body: Some(body),
        };
        self.post = Some((stage, post));
        self.stage = stage;
        Ok(Step::Send(request))
    }
}

/// `body` as the JSON object of `step`.
fn read<T: for<'de> Deserialize<'de>>(body: &[u8], step: &'static str) -> Result<T, Problem> {
    serde_json::from_slice(body)
        // The place of the error alone: the message of `serde_json` can quote a value of the
        // authority.
        .map_err(|error| {
            Problem::client(
                step,
                format!(
                    "the {step} does not read as JSON of its kind, at line {} column {}",
                    error.line(),
                    error.column()
                ),
            )
        })
}

#[cfg(test)]
mod tests;
