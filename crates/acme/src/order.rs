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
/// Its `Display` and its `Debug` give the step and a category alone (task 8s, kind K4). Where the
/// problem came from is kept in a type that only this crate builds, so no answer of the authority
/// can pass for a problem of this client (ADR-011, review LS2-001). A problem of this client shows
/// its own words. A problem document of the authority shows its type where RFC 8555 section 6.7 or
/// RFC 9773 names it, and "a problem that this server does not know" otherwise: the detail of the
/// authority and a type that no list names never show, because both are text of the authority. An
/// answer with no problem document shows the status of the real answer.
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
    /// wildcard share one record name, so every record of the order stands before any check starts
    /// (`09-authoritative-zones/09-acme-dns01.md`). The machine then asks for each other check in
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
                    config::url::shown(&self.plan.directory)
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
                    // ones this server asked for alone (task 8s).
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
                // The error of the authority where it sent one, and the words of this client,
                // with the name of the plan, where it sent none (reviews LS2-001, LS2-A-007).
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
        // authority (task 8s).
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::Value;

    const DIRECTORY: &str = "https://ca.test/dir";

    fn plan() -> Plan {
        Plan {
            directory: DIRECTORY.to_owned(),
            names: vec!["dns.example.net".to_owned()],
            contact: vec!["mailto:admin@example.net".to_owned()],
            challenge: ChallengeKind::Http01,
            replaces: None,
            dns01_skip: Vec::new(),
        }
    }

    fn keys() -> (AccountKey, CertificateKey) {
        (
            AccountKey::generate().unwrap().0,
            CertificateKey::generate().unwrap().0,
        )
    }

    /// An answer with this status and body, a fresh nonce, and no other header.
    fn answer(status: u16, body: Value) -> Answer {
        Answer {
            status,
            nonce: Some(format!("nonce-{status}-{}", body.to_string().len())),
            location: None,
            retry_after: None,
            body: body.to_string().into_bytes(),
        }
    }

    fn located(mut answer: Answer, location: &str) -> Answer {
        answer.location = Some(location.to_owned());
        answer
    }

    fn directory() -> Answer {
        let mut answer = answer(
            200,
            serde_json::json!({
                "newNonce": "https://ca.test/nonce",
                "newAccount": "https://ca.test/account",
                "newOrder": "https://ca.test/order",
                "meta": { "termsOfService": "https://ca.test/terms" },
            }),
        );
        answer.nonce = None;
        answer
    }

    fn order_object(status: &str) -> Value {
        serde_json::json!({
            "status": status,
            "identifiers": [{ "type": "dns", "value": "dns.example.net" }],
            "authorizations": ["https://ca.test/authz/1"],
            "finalize": "https://ca.test/order/1/finalize",
            "certificate": "https://ca.test/cert/1",
        })
    }

    fn authorization(status: &str) -> Value {
        serde_json::json!({
            "status": status,
            "identifier": { "type": "dns", "value": "dns.example.net" },
            "challenges": [
                { "type": "tls-alpn-01", "url": "https://ca.test/chall/2", "token": "other" },
                { "type": "http-01", "url": "https://ca.test/chall/1", "token": "token_1-A" },
            ],
        })
    }

    fn decode(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (mut bits, mut count, mut out) = (0u32, 0, Vec::new());
        for byte in text.bytes() {
            bits = (bits << 6) | ALPHABET.iter().position(|letter| *letter == byte).unwrap() as u32;
            count += 6;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
        }
        out
    }

    /// The URL, the protected header and the payload of a signed request.
    fn opened(request: &Request) -> (String, Value, Vec<u8>) {
        assert_eq!(request.method, Method::Post);
        let body: Value = serde_json::from_str(request.body.as_ref().unwrap()).unwrap();
        let header = serde_json::from_slice(&decode(body["protected"].as_str().unwrap())).unwrap();
        (
            request.url.clone(),
            header,
            decode(body["payload"].as_str().unwrap()),
        )
    }

    fn sent(step: Step) -> Request {
        match step {
            Step::Send(request) => request,
            other => panic!("expected a request, got {other:?}"),
        }
    }

    /// An order that already holds an account, at the point where it reads its authorization.
    fn at_authorization<'a>(order: &mut Order<'a>) -> Request {
        assert_eq!(sent(order.start()).method, Method::Get);
        assert_eq!(sent(order.step(&directory())).method, Method::Head);
        sent(order.step(&answer(200, Value::Null)));
        sent(order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1")));
        sent(order.step(&located(
            answer(201, order_object("pending")),
            "https://ca.test/order/1",
        )))
    }

    /// An order whose answer to the new order is `object`, at the point where it reads its first
    /// authorization, or at what the machine does instead.
    fn at_order(order: &mut Order<'_>, object: Value) -> Step {
        assert_eq!(sent(order.start()).method, Method::Get);
        assert_eq!(sent(order.step(&directory())).method, Method::Head);
        sent(order.step(&answer(200, Value::Null)));
        sent(order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1")));
        order.step(&located(answer(201, object), "https://ca.test/order/1"))
    }

    /// An order of two names and `authorizations`, for `dns.example.net` and `doh.example.net`.
    fn two_names(status: &str, authorizations: &[&str]) -> Value {
        let mut object = order_object(status);
        object["identifiers"] = serde_json::json!([
            { "type": "dns", "value": "doh.example.net" },
            { "type": "dns", "value": "DNS.example.net" },
        ]);
        object["authorizations"] = serde_json::json!(authorizations);
        object
    }

    /// The plan of `dns.example.net` and `doh.example.net`.
    fn two_planned() -> Plan {
        Plan {
            names: vec!["dns.example.net".to_owned(), "doh.example.net".to_owned()],
            ..plan()
        }
    }

    /// The authorization of `name` at `status`, with an HTTP-01 challenge at `chall/<name>`.
    fn authorization_of(name: &str, status: &str) -> Value {
        serde_json::json!({
            "status": status,
            "identifier": { "type": "dns", "value": name },
            "challenges": [
                { "type": "http-01", "url": format!("https://ca.test/chall/{name}"), "token": "t" },
            ],
        })
    }

    /// An order may hold more authorizations than names, two of them for one name (RFC 8555
    /// section 7.1.3). The machine reads every one, and finalizes once each name has one.
    #[test]
    fn an_order_with_more_authorizations_than_names_reads_every_one() {
        let (account_key, certificate_key) = keys();
        let mut order = Order::new(two_planned(), &account_key, &certificate_key);
        let three = [
            "https://ca.test/authz/1",
            "https://ca.test/authz/2",
            "https://ca.test/authz/3",
        ];
        let read = sent(at_order(&mut order, two_names("pending", &three)));
        assert_eq!(read.url, three[0]);
        for (at, name) in ["dns.example.net", "dns.example.net"].iter().enumerate() {
            let next = sent(order.step(&answer(200, authorization_of(name, "valid"))));
            assert_eq!(next.url, three[at + 1]);
        }
        let poll = sent(order.step(&answer(200, authorization_of("doh.example.net", "valid"))));
        assert_eq!(poll.url, "https://ca.test/order/1");
        let finalize = sent(order.step(&answer(200, two_names("ready", &three))));
        let (url, _, payload) = opened(&finalize);
        assert_eq!(url, "https://ca.test/order/1/finalize");
        let csr = decode(
            serde_json::from_slice::<Value>(&payload).unwrap()["csr"]
                .as_str()
                .unwrap(),
        );
        assert!(csr.windows(15).any(|window| window == b"doh.example.net"));
    }

    /// The order names the identifiers of the plan, in any case, and an order without them is
    /// refused. Every name needs an authorization before the finalize, and the problem names the
    /// one without. A new order that is ready at once has its authorizations read first.
    #[test]
    fn an_order_holds_the_names_of_the_plan() {
        let (account_key, certificate_key) = keys();
        let one = ["https://ca.test/authz/1"];
        for (identifiers, says) in [
            (
                serde_json::json!([{ "type": "dns", "value": "hunter2.example.net" }]),
                "is for other names than this server asked for, which are dns.example.net",
            ),
            (serde_json::json!([]), "names no identifiers"),
        ] {
            let mut order = Order::new(two_planned(), &account_key, &certificate_key);
            let mut object = two_names("pending", &one);
            object["identifiers"] = identifiers;
            let Step::Failed(problem) = at_order(&mut order, object) else {
                panic!("{says}: the order is refused");
            };
            assert!(problem.detail().contains(says), "{}", problem.detail());
            // The names of the order are text of the authority (task 8s).
            assert!(
                !problem.detail().contains("hunter2"),
                "{}",
                problem.detail()
            );
        }
        let mut order = Order::new(two_planned(), &account_key, &certificate_key);
        let mut object = two_names("pending", &one);
        object.as_object_mut().unwrap().remove("identifiers");
        assert!(matches!(at_order(&mut order, object), Step::Failed(_)));

        // Two authorizations for one name leave the other without one.
        let mut order = Order::new(two_planned(), &account_key, &certificate_key);
        let two = ["https://ca.test/authz/1", "https://ca.test/authz/2"];
        sent(at_order(&mut order, two_names("pending", &two)));
        sent(order.step(&answer(200, authorization_of("dns.example.net", "valid"))));
        let poll = sent(order.step(&answer(200, authorization_of("DNS.example.net", "valid"))));
        assert_eq!(poll.url, "https://ca.test/order/1");
        let Step::Failed(problem) = order.step(&answer(200, two_names("ready", &two))) else {
            panic!("a name without an authorization is not finalized");
        };
        assert_eq!(problem.step, "finalize");
        assert!(
            problem
                .detail()
                .contains("no authorization of it is for doh.example.net"),
            "{}",
            problem.detail()
        );

        // A new order that is ready at once reads its authorization before the finalize.
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        let read = sent(at_order(&mut order, order_object("ready")));
        assert_eq!(read.url, "https://ca.test/authz/1");
        let poll = sent(order.step(&answer(200, authorization("valid"))));
        assert_eq!(poll.url, "https://ca.test/order/1");
        let finalize = sent(order.step(&answer(200, order_object("ready"))));
        assert_eq!(finalize.url, "https://ca.test/order/1/finalize");

        // An authorization that names another name when it is read again ends the order.
        let mut order = Order::new(two_planned(), &account_key, &certificate_key);
        sent(at_order(&mut order, two_names("pending", &one)));
        let Step::Respond { .. } =
            order.step(&answer(200, authorization_of("dns.example.net", "pending")))
        else {
            panic!("the pending authorization is answered");
        };
        let Step::Wait { .. } =
            order.step(&answer(200, serde_json::json!({ "status": "processing" })))
        else {
            panic!("the authorization is polled");
        };
        let Step::Failed(problem) =
            order.step(&answer(200, authorization_of("doh.example.net", "valid")))
        else {
            panic!("an authorization does not change its name");
        };
        assert!(
            problem.detail().contains("is now for doh.example.net"),
            "{}",
            problem.detail()
        );
    }

    /// A whole order of HTTP-01 against canned answers: directory, nonce, account lookup, a new
    /// account, the order, the authorization, the challenge, finalize, a poll, and the download.
    #[test]
    fn a_whole_order_issues_a_certificate() {
        let (account_key, certificate_key) = keys();
        let mut order = Order::new(plan(), &account_key, &certificate_key);

        let first = sent(order.start());
        assert_eq!((first.method, first.url.as_str()), (Method::Get, DIRECTORY));
        let nonce = sent(order.step(&directory()));
        assert_eq!(
            (nonce.method, nonce.url.as_str()),
            (Method::Head, "https://ca.test/nonce")
        );

        let lookup = sent(order.step(&answer(200, Value::Null)));
        let (url, header, payload) = opened(&lookup);
        assert_eq!(url, "https://ca.test/account");
        assert!(header.get("jwk").is_some() && header.get("kid").is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(&payload).unwrap()["onlyReturnExisting"],
            true
        );

        let missing = answer(
            400,
            serde_json::json!({ "type": ACCOUNT_DOES_NOT_EXIST, "detail": "no account" }),
        );
        let create = sent(order.step(&missing));
        let (_, header, payload) = opened(&create);
        assert_eq!(
            header["nonce"],
            missing.nonce.clone().unwrap(),
            "the nonce of the error"
        );
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["termsOfServiceAgreed"], true);
        assert_eq!(payload["contact"][0], "mailto:admin@example.net");

        let new_order =
            sent(order.step(&located(answer(201, Value::Null), "https://ca.test/acct/1")));
        let (url, header, payload) = opened(&new_order);
        assert_eq!(url, "https://ca.test/order");
        assert_eq!(header["kid"], "https://ca.test/acct/1");
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["identifiers"][0]["value"], "dns.example.net");
        assert!(payload.get("replaces").is_none());

        let read = sent(order.step(&located(
            answer(201, order_object("pending")),
            "https://ca.test/order/1",
        )));
        let (url, _, payload) = opened(&read);
        assert_eq!(
            (url.as_str(), payload.len()),
            ("https://ca.test/authz/1", 0),
            "POST-as-GET"
        );

        let Step::Respond { challenge, then } = order.step(&answer(200, authorization("pending")))
        else {
            panic!("the pending authorization asks for a response");
        };
        assert_eq!(challenge.kind, ChallengeKind::Http01);
        assert_eq!(challenge.name, "dns.example.net");
        assert_eq!(challenge.token, "token_1-A");
        assert_eq!(
            challenge.key_authorization,
            account_key.key_authorization("token_1-A")
        );
        let (url, _, payload) = opened(&then);
        assert_eq!(
            (url.as_str(), payload.as_slice()),
            ("https://ca.test/chall/1", &b"{}"[..])
        );

        let Step::Wait { until, then } =
            order.step(&answer(200, serde_json::json!({ "status": "processing" })))
        else {
            panic!("the challenge started, so the authorization is polled");
        };
        assert_eq!(until, Duration::from_secs(2));
        assert_eq!(then.url, "https://ca.test/authz/1");

        let poll = sent(order.step(&answer(200, authorization("valid"))));
        assert_eq!(poll.url, "https://ca.test/order/1");

        let finalize = sent(order.step(&answer(200, order_object("ready"))));
        let (url, _, payload) = opened(&finalize);
        assert_eq!(url, "https://ca.test/order/1/finalize");
        let csr = decode(
            serde_json::from_slice::<Value>(&payload).unwrap()["csr"]
                .as_str()
                .unwrap(),
        );
        assert_eq!(csr.first(), Some(&0x30), "a DER SEQUENCE");

        let mut processing = answer(200, order_object("processing"));
        processing.retry_after = Some(Duration::from_secs(600));
        let Step::Wait { until, then } = order.step(&processing) else {
            panic!("a processing order is polled");
        };
        assert_eq!(
            until, MAX_POLL_WAIT,
            "a Retry-After past a minute counts as a minute"
        );
        assert_eq!(then.url, "https://ca.test/order/1");

        let download = sent(order.step(&answer(200, order_object("valid"))));
        assert_eq!(download.url, "https://ca.test/cert/1");

        let mut chain = answer(200, Value::Null);
        chain.body = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_vec();
        let Step::Issued(issued) = order.step(&chain) else {
            panic!("the chain ends the order");
        };
        assert_eq!(issued.order, "https://ca.test/order/1");
        assert_eq!(issued.account, "https://ca.test/acct/1");
        assert_eq!(issued.chain, chain.body);
        assert!(
            matches!(order.step(&chain), Step::Failed(_)),
            "an ended order stays ended"
        );
    }

    /// Each move of RFC 8555 section 7.1.6 that the RFC allows, and none that it does not.
    #[test]
    fn the_status_moves_follow_rfc_8555() {
        use OrderStatus as O;
        let all = [O::Pending, O::Ready, O::Processing, O::Valid, O::Invalid];
        let allowed = [
            (O::Pending, O::Ready),
            (O::Pending, O::Invalid),
            (O::Ready, O::Processing),
            (O::Ready, O::Valid),
            (O::Ready, O::Invalid),
            (O::Processing, O::Valid),
            (O::Processing, O::Invalid),
        ];
        for from in all {
            for to in all {
                let expected = from == to || allowed.contains(&(from, to));
                assert_eq!(from.may_become(to), expected, "order {from:?} to {to:?}");
            }
        }
        use AuthorizationStatus as A;
        let all = [
            A::Pending,
            A::Valid,
            A::Invalid,
            A::Deactivated,
            A::Expired,
            A::Revoked,
        ];
        let allowed = [
            (A::Pending, A::Valid),
            (A::Pending, A::Invalid),
            (A::Valid, A::Deactivated),
            (A::Valid, A::Expired),
            (A::Valid, A::Revoked),
        ];
        for from in all {
            for to in all {
                let expected = from == to || allowed.contains(&(from, to));
                assert_eq!(
                    from.may_become(to),
                    expected,
                    "authorization {from:?} to {to:?}"
                );
            }
        }
    }

    /// An order that was ready and then reads pending moved back, which the RFC does not allow,
    /// so the order ends. An authorization that was valid and then reads pending ends it too.
    #[test]
    fn a_forbidden_move_ends_the_order() {
        let (account_key, certificate_key) = keys();
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        sent(order.step(&answer(200, authorization("valid"))));
        sent(order.step(&answer(200, order_object("ready"))));
        let Step::Failed(problem) = order.step(&answer(200, order_object("pending"))) else {
            panic!("ready to pending is not a move");
        };
        assert!(problem.is_client());
        assert!(
            problem.detail().contains("Ready to Pending"),
            "{}",
            problem.detail()
        );

        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        let Step::Respond { .. } = order.step(&answer(200, authorization("pending"))) else {
            panic!("a response");
        };
        let Step::Wait { .. } = order.step(&answer(200, Value::Null)) else {
            panic!("a poll");
        };
        assert!(matches!(
            order.step(&answer(200, authorization("valid"))),
            Step::Send(_)
        ));

        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        let Step::Respond { .. } = order.step(&answer(200, authorization("pending"))) else {
            panic!("a response");
        };
        order.step(&answer(200, Value::Null));
        let Step::Failed(problem) = order.step(&answer(200, authorization("revoked"))) else {
            panic!("pending to revoked is not a move");
        };
        assert!(
            problem.detail().contains("Pending to Revoked"),
            "{}",
            problem.detail()
        );
    }

    /// A problem shows its step and a category alone, in its `Display` and its `Debug`, whatever
    /// the authority sends: the detail of each document holds a sentinel, and the type of this
    /// client, a status written as a type and a document with no type read as unknown (reviews
    /// LS2-001, LS2-002, LS2-A-004). Breaks: the arm of a status read from the type; the filter of
    /// the known types; a derived `Debug`.
    #[test]
    fn a_problem_shows_its_step_and_a_category_alone() {
        let document = |kind: Option<&str>| ProblemDocument {
            kind: kind.map(str::to_owned),
            detail: Some(String::from("hunter2 at https://user:hunter2@ca.test/x")),
        };
        let unknown = "a problem that this server does not know";
        let cases = [
            (
                Problem::authority(
                    "order",
                    document(Some("urn:ietf:params:acme:error:rateLimited")),
                    None,
                ),
                String::from("the order step failed with the problem rateLimited of the authority"),
            ),
            (
                Problem::authority(
                    "order",
                    document(Some("urn:ietf:params:acme:error:hunter2")),
                    None,
                ),
                format!("the order step failed with {unknown}"),
            ),
            (
                Problem::authority("order", document(Some("urn:example:hunter2")), None),
                format!("the order step failed with {unknown}"),
            ),
            (
                Problem::authority("order", document(Some("tadoru:acme:client")), None),
                format!("the order step failed with {unknown}"),
            ),
            (
                Problem::authority("order", document(Some("http:403")), None),
                format!("the order step failed with {unknown}"),
            ),
            (
                Problem::authority("order", document(Some("http:12345678901234567890")), None),
                format!("the order step failed with {unknown}"),
            ),
            (
                Problem::authority("order", document(None), None),
                format!("the order step failed with {unknown}"),
            ),
            (
                Problem::status("directory", 403, None),
                String::from("the directory step failed with HTTP 403 and no problem document"),
            ),
            (
                Problem::client("order", "the order is invalid"),
                String::from("the order step failed: the order is invalid"),
            ),
        ];
        for (problem, said) in &cases {
            assert_eq!(&problem.to_string(), said);
            let debug = format!("{problem:?}");
            assert!(!debug.contains("hunter2"), "{debug}");
            assert!(debug.starts_with("Problem { step: "), "{debug}");
        }
        assert_eq!(
            format!("{:?}", Problem::status("directory", 403, None)),
            "Problem { step: \"directory\", category: \"HTTP 403 and no problem document\", \
             retry_after: None, .. }"
        );
        // An answer that holds no document has the status of the answer, not of its body.
        let problem = problem_of("order", &answer(403, serde_json::json!("http:200")));
        assert_eq!(
            problem.to_string(),
            "the order step failed with HTTP 403 and no problem document"
        );
    }

    /// An invalid challenge, authorization or order whose error names no type is a problem of the
    /// authority, never one of this client, so its detail stays out of both forms (review
    /// LS2-001). Break: an error with no type read as a problem of this client.
    #[test]
    fn an_error_with_no_type_is_the_authoritys() {
        let (account_key, certificate_key) = keys();
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        order.step(&answer(200, authorization("pending")));
        order.step(&answer(200, Value::Null));
        let mut invalid = authorization("invalid");
        invalid["challenges"][1]["error"] = serde_json::json!({ "detail": "hunter2" });
        let Step::Failed(problem) = order.step(&answer(200, invalid)) else {
            panic!("an invalid authorization ends the order");
        };
        assert!(!problem.is_client());
        assert_eq!(problem.kind(), Some("about:blank"));
        for shown in [problem.to_string(), format!("{problem:?}")] {
            assert!(!shown.contains("hunter2"), "{shown}");
        }
        // With no error at all, the words are the client's, and name the name of the plan.
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        order.step(&answer(200, authorization("pending")));
        order.step(&answer(200, Value::Null));
        let Step::Failed(problem) = order.step(&answer(200, authorization("invalid"))) else {
            panic!("an invalid authorization ends the order");
        };
        assert!(problem.is_client());
        assert!(problem.to_string().contains("dns.example.net"), "{problem}");
    }

    /// An invalid authorization ends the order with the error of its challenge.
    #[test]
    fn an_invalid_authorization_names_the_error_of_its_challenge() {
        let (account_key, certificate_key) = keys();
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        order.step(&answer(200, authorization("pending")));
        order.step(&answer(200, Value::Null));
        let mut invalid = authorization("invalid");
        invalid["challenges"][1]["error"] = serde_json::json!({
            "type": "urn:ietf:params:acme:error:connection",
            "detail": "port 80 timed out",
        });
        let Step::Failed(problem) = order.step(&answer(200, invalid)) else {
            panic!("an invalid authorization ends the order");
        };
        assert_eq!(
            problem.kind(),
            Some("urn:ietf:params:acme:error:connection")
        );
        assert_eq!(problem.detail(), "port 80 timed out");
        assert_eq!(problem.step, "authorization");
    }

    /// A `badNonce` answer sends the same request again with its own nonce, three times. The
    /// fourth ends the order.
    #[test]
    fn a_bad_nonce_is_sent_again_three_times() {
        let (account_key, certificate_key) = keys();
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        let read = at_authorization(&mut order);
        let (url, _, payload) = opened(&read);
        for attempt in 0..3 {
            let mut bad = answer(400, serde_json::json!({ "type": BAD_NONCE }));
            bad.nonce = Some(format!("fresh-{attempt}"));
            let again = sent(order.step(&bad));
            let (again_url, header, again_payload) = opened(&again);
            assert_eq!((again_url, again_payload), (url.clone(), payload.clone()));
            assert_eq!(header["nonce"], format!("fresh-{attempt}"));
        }
        let Step::Failed(problem) =
            order.step(&answer(400, serde_json::json!({ "type": BAD_NONCE })))
        else {
            panic!("the fourth badNonce ends the order");
        };
        assert_eq!(problem.kind(), Some(BAD_NONCE));
    }

    /// A rate limit ends the order with its `Retry-After`, which the task waits out.
    #[test]
    fn a_rate_limit_carries_its_retry_after() {
        let (account_key, certificate_key) = keys();
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        order.start();
        order.step(&directory());
        order.step(&answer(200, Value::Null));
        order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1"));
        let mut limited = answer(
            429,
            serde_json::json!({ "type": Problem::RATE_LIMITED, "detail": "too many certificates" }),
        );
        limited.retry_after = Some(Duration::from_secs(3600));
        let Step::Failed(problem) = order.step(&limited) else {
            panic!("a rate limit ends the order");
        };
        assert_eq!(problem.kind(), Some(Problem::RATE_LIMITED));
        assert_eq!(problem.retry_after, Some(Duration::from_secs(3600)));
        assert_eq!(problem.step, "order");
    }

    /// An order that replaces a certificate names it, as RFC 9773 section 5 asks.
    #[test]
    fn a_renewal_names_what_it_replaces() {
        let (account_key, certificate_key) = keys();
        let plan = Plan {
            replaces: Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".to_owned()),
            ..plan()
        };
        let mut order = Order::new(plan, &account_key, &certificate_key);
        order.start();
        order.step(&directory());
        order.step(&answer(200, Value::Null));
        let new_order =
            sent(order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1")));
        let (_, _, payload) = opened(&new_order);
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["replaces"], "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");
    }

    /// The refusals: external account binding, a token that is not base64url, an authorization
    /// for a name the order did not ask for, and a directory that does not read.
    #[test]
    fn what_the_machine_refuses() {
        let (account_key, certificate_key) = keys();

        let mut order = Order::new(plan(), &account_key, &certificate_key);
        order.start();
        let mut binding = directory();
        let mut body: Value = serde_json::from_slice(&binding.body).unwrap();
        body["meta"]["externalAccountRequired"] = Value::Bool(true);
        binding.body = body.to_string().into_bytes();
        let Step::Failed(problem) = order.step(&binding) else {
            panic!("external account binding is not built");
        };
        assert!(
            problem.detail().contains("external account binding"),
            "{}",
            problem.detail()
        );

        for (field, value) in [
            ("token", serde_json::json!("../../etc/passwd")),
            ("token", serde_json::json!("")),
        ] {
            let mut order = Order::new(plan(), &account_key, &certificate_key);
            at_authorization(&mut order);
            let mut object = authorization("pending");
            object["challenges"][1][field] = value;
            let Step::Failed(problem) = order.step(&answer(200, object)) else {
                panic!("a token that is not base64url");
            };
            assert!(
                problem.detail().contains("base64url"),
                "{}",
                problem.detail()
            );
        }

        for status in ["pending", "valid"] {
            let mut order = Order::new(plan(), &account_key, &certificate_key);
            at_authorization(&mut order);
            let mut object = authorization(status);
            object["identifier"]["value"] = serde_json::json!("other.example.net");
            let Step::Failed(problem) = order.step(&answer(200, object)) else {
                panic!("a {status} authorization for a name the order did not ask for");
            };
            assert!(
                problem.detail().contains("did not ask for"),
                "{}",
                problem.detail()
            );
        }

        // A second start forgets the first attempt: it reads the directory, then a nonce again.
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        assert_eq!(sent(order.start()).method, Method::Get);
        assert_eq!(sent(order.step(&directory())).method, Method::Head);

        let mut order = Order::new(plan(), &account_key, &certificate_key);
        order.start();
        let mut broken = directory();
        broken.body = b"not json".to_vec();
        assert!(matches!(order.step(&broken), Step::Failed(_)));
    }

    /// The plan of a DNS-01 order for `names`.
    fn dns01_plan(names: &[&str]) -> Plan {
        Plan {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            challenge: ChallengeKind::Dns01,
            ..plan()
        }
    }

    /// An authorization of `example.net`, or of its wildcard, with an HTTP-01 challenge and a
    /// DNS-01 one at `chall/<at>`.
    fn dns01_authorization(status: &str, wildcard: bool, at: u8) -> Value {
        serde_json::json!({
            "status": status,
            "identifier": { "type": "dns", "value": "example.net" },
            "wildcard": wildcard,
            "challenges": [
                { "type": "http-01", "url": format!("https://ca.test/chall/h{at}"), "token": "h" },
                {
                    "type": "dns-01",
                    "url": format!("https://ca.test/chall/{at}"),
                    "token": format!("token_{at}"),
                },
            ],
        })
    }

    /// An order of two authorizations, `authz/1` and `authz/2`.
    fn two_authorizations(status: &str) -> Value {
        let mut object = order_for(&["example.net", "*.example.net"]);
        object["status"] = serde_json::json!(status);
        object["authorizations"] =
            serde_json::json!(["https://ca.test/authz/1", "https://ca.test/authz/2"]);
        object
    }

    /// A pending order of one authorization, `authz/1`, for the identifiers `names`.
    fn order_for(names: &[&str]) -> Value {
        let mut object = order_object("pending");
        object["identifiers"] = names
            .iter()
            .map(|name| serde_json::json!({ "type": "dns", "value": name }))
            .collect();
        object
    }

    /// An order of two authorizations at the point where it reads the first.
    fn at_two_authorizations(order: &mut Order<'_>) -> Request {
        assert_eq!(sent(order.start()).method, Method::Get);
        assert_eq!(sent(order.step(&directory())).method, Method::Head);
        sent(order.step(&answer(200, Value::Null)));
        sent(order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1")));
        sent(order.step(&located(
            answer(201, two_authorizations("pending")),
            "https://ca.test/order/1",
        )))
    }

    /// DNS-01 reads every authorization first, publishes every record at once, and then asks for
    /// each check in turn. A name and its wildcard share one record name with a value each, and the
    /// wildcard keeps its `*.` in the challenge and in the CSR. A pending authorization after the
    /// publish is polled rather than answered again.
    #[test]
    fn a_dns01_order_publishes_every_record_before_any_check() {
        let (account_key, certificate_key) = keys();
        let plan = dns01_plan(&["example.net", "*.example.net"]);
        let mut order = Order::new(plan, &account_key, &certificate_key);
        assert_eq!(
            at_two_authorizations(&mut order).url,
            "https://ca.test/authz/1"
        );
        let next = sent(order.step(&answer(200, dns01_authorization("pending", false, 1))));
        assert_eq!(next.url, "https://ca.test/authz/2", "read before any check");
        let Step::Publish { challenges, then } =
            order.step(&answer(200, dns01_authorization("pending", true, 2)))
        else {
            panic!("every pending authorization is read, so the records go out");
        };
        let names: Vec<&str> = challenges.iter().map(|one| one.name.as_str()).collect();
        assert_eq!(names, ["example.net", "*.example.net"]);
        assert!(
            challenges
                .iter()
                .all(|one| one.kind == ChallengeKind::Dns01)
        );
        let records: Vec<Dns01Record> = challenges
            .iter()
            .map(|one| dns01_record(&one.name, &one.key_authorization))
            .collect();
        assert_eq!(records[0].owner, "_acme-challenge.example.net");
        assert_eq!(records[1].owner, records[0].owner, "one record name");
        assert_ne!(records[1].value, records[0].value, "a value each");
        let (url, _, payload) = opened(&then);
        assert_eq!(
            (url.as_str(), payload.as_slice()),
            ("https://ca.test/chall/1", &b"{}"[..])
        );

        let second = sent(order.step(&answer(200, serde_json::json!({ "status": "pending" }))));
        let (url, _, payload) = opened(&second);
        assert_eq!(
            (url.as_str(), payload.as_slice()),
            ("https://ca.test/chall/2", &b"{}"[..])
        );
        let Step::Wait { then, .. } =
            order.step(&answer(200, serde_json::json!({ "status": "processing" })))
        else {
            panic!("after the last check, the authorizations are polled");
        };
        assert_eq!(then.url, "https://ca.test/authz/1");
        let next = sent(order.step(&answer(200, dns01_authorization("valid", false, 1))));
        assert_eq!(next.url, "https://ca.test/authz/2");
        let Step::Wait { then, .. } =
            order.step(&answer(200, dns01_authorization("pending", true, 2)))
        else {
            panic!("a pending authorization after the publish is polled");
        };
        assert_eq!(then.url, "https://ca.test/authz/2");
        let poll = sent(order.step(&answer(200, dns01_authorization("valid", true, 2))));
        assert_eq!(poll.url, "https://ca.test/order/1");

        let finalize = sent(order.step(&answer(200, two_authorizations("ready"))));
        let (url, _, payload) = opened(&finalize);
        assert_eq!(url, "https://ca.test/order/1/finalize");
        let csr = decode(
            serde_json::from_slice::<Value>(&payload).unwrap()["csr"]
                .as_str()
                .unwrap(),
        );
        assert!(csr.windows(13).any(|window| window == b"*.example.net"));
    }

    /// An authorization that is valid already publishes nothing, and an order whose authorizations
    /// are all valid goes to the order without a publish.
    #[test]
    fn a_dns01_order_publishes_the_pending_authorizations_alone() {
        let (account_key, certificate_key) = keys();
        let plan = dns01_plan(&["example.net", "*.example.net"]);
        let mut order = Order::new(plan.clone(), &account_key, &certificate_key);
        at_two_authorizations(&mut order);
        sent(order.step(&answer(200, dns01_authorization("valid", false, 1))));
        let Step::Publish { challenges, then } =
            order.step(&answer(200, dns01_authorization("pending", true, 2)))
        else {
            panic!("the pending one is published");
        };
        assert_eq!(challenges.len(), 1);
        assert_eq!(challenges[0].name, "*.example.net");
        assert_eq!(then.url, "https://ca.test/chall/2");

        let mut order = Order::new(plan, &account_key, &certificate_key);
        at_two_authorizations(&mut order);
        sent(order.step(&answer(200, dns01_authorization("valid", false, 1))));
        let poll = sent(order.step(&answer(200, dns01_authorization("valid", true, 2))));
        assert_eq!(poll.url, "https://ca.test/order/1");
    }

    /// An authorization of a wildcard is matched to the `*.` name of the plan, so a plan without
    /// the wildcard refuses it, and one with the wildcard alone refuses the name below it.
    #[test]
    fn a_wildcard_authorization_matches_the_wildcard_of_the_plan() {
        let (account_key, certificate_key) = keys();
        for (names, wildcard) in [
            (&["example.net"][..], true),
            (&["*.example.net"][..], false),
        ] {
            let mut order = Order::new(dns01_plan(names), &account_key, &certificate_key);
            sent(at_order(&mut order, order_for(names)));
            let Step::Failed(problem) =
                order.step(&answer(200, dns01_authorization("pending", wildcard, 1)))
            else {
                panic!("{names:?}: the authorization is not one the order asked for");
            };
            assert!(
                problem
                    .detail()
                    .contains("a name that the order did not ask for"),
                "{names:?}: {}",
                problem.detail()
            );
        }
    }

    /// A DNS-01 order of a name and its wildcard at its publish, with the request of the first check.
    fn published(order: &mut Order<'_>) -> Request {
        at_two_authorizations(order);
        sent(order.step(&answer(200, dns01_authorization("pending", false, 1))));
        let Step::Publish { then, .. } =
            order.step(&answer(200, dns01_authorization("pending", true, 2)))
        else {
            panic!("both are pending, so the records go out");
        };
        then
    }

    /// A check that the authority calls invalid in its answer ends the order with its error, the
    /// first as the last, and no later check is asked for.
    #[test]
    fn an_invalid_check_ends_a_dns01_order() {
        let (account_key, certificate_key) = keys();
        let invalid = serde_json::json!({
            "status": "invalid",
            "error": { "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "no TXT" },
        });
        let plan = dns01_plan(&["example.net", "*.example.net"]);
        let mut order = Order::new(plan.clone(), &account_key, &certificate_key);
        published(&mut order);
        let Step::Failed(problem) = order.step(&answer(200, invalid.clone())) else {
            panic!("the first check is invalid, so the second is not asked for");
        };
        assert_eq!(
            (
                problem.step,
                problem.kind().unwrap_or_default(),
                problem.detail()
            ),
            (
                "challenge",
                "urn:ietf:params:acme:error:incorrectResponse",
                "no TXT"
            )
        );
        let mut order = Order::new(plan, &account_key, &certificate_key);
        published(&mut order);
        sent(order.step(&answer(200, serde_json::json!({ "status": "pending" }))));
        let Step::Failed(problem) = order.step(&answer(200, invalid)) else {
            panic!("the last check is invalid, so nothing is polled");
        };
        assert_eq!(problem.detail(), "no TXT");
    }

    /// The first poll after the checks waits for the longest `Retry-After` of their answers, at
    /// most a minute.
    #[test]
    fn the_first_poll_waits_for_the_longest_retry_after_of_the_checks() {
        let (account_key, certificate_key) = keys();
        let mut order = Order::new(
            dns01_plan(&["example.net", "*.example.net"]),
            &account_key,
            &certificate_key,
        );
        published(&mut order);
        let mut first = answer(200, serde_json::json!({ "status": "pending" }));
        first.retry_after = Some(Duration::from_secs(30));
        sent(order.step(&first));
        let Step::Wait { until, .. } =
            order.step(&answer(200, serde_json::json!({ "status": "pending" })))
        else {
            panic!("the authorizations are polled");
        };
        assert_eq!(until, Duration::from_secs(30));
    }

    /// A pending authorization that offers no DNS-01 challenge ends the order, and so does one that
    /// turns invalid after the publish, with the error of its DNS-01 challenge.
    #[test]
    fn a_dns01_authorization_without_the_challenge_or_turned_invalid_ends_the_order() {
        let (account_key, certificate_key) = keys();
        let plan = dns01_plan(&["example.net", "*.example.net"]);
        let mut order = Order::new(plan.clone(), &account_key, &certificate_key);
        at_two_authorizations(&mut order);
        let mut http_alone = dns01_authorization("pending", false, 1);
        http_alone["challenges"] = serde_json::json!([
            { "type": "http-01", "url": "https://ca.test/chall/h1", "token": "h" },
        ]);
        let Step::Failed(problem) = order.step(&answer(200, http_alone)) else {
            panic!("no DNS-01 challenge to answer");
        };
        assert!(
            problem.detail().contains("offers no dns-01"),
            "{}",
            problem.detail()
        );

        let mut order = Order::new(plan, &account_key, &certificate_key);
        published(&mut order);
        sent(order.step(&answer(200, serde_json::json!({ "status": "pending" }))));
        order.step(&answer(200, serde_json::json!({ "status": "pending" })));
        let mut invalid = dns01_authorization("invalid", false, 1);
        invalid["challenges"][1]["error"] =
            serde_json::json!({ "type": "urn:ietf:params:acme:error:dns", "detail": "SERVFAIL" });
        let Step::Failed(problem) = order.step(&answer(200, invalid)) else {
            panic!("the authorization turned invalid");
        };
        assert_eq!(
            (problem.kind().unwrap_or_default(), problem.detail()),
            ("urn:ietf:params:acme:error:dns", "SERVFAIL")
        );
    }

    /// An identifier never holds a wildcard, which comes from the `wildcard` field alone. A base in
    /// capitals still matches the wildcard of the plan.
    #[test]
    fn an_identifier_with_a_star_is_refused() {
        let (account_key, certificate_key) = keys();
        for wildcard in [false, true] {
            let mut order = Order::new(
                dns01_plan(&["example.net", "*.example.net"]),
                &account_key,
                &certificate_key,
            );
            at_two_authorizations(&mut order);
            let mut starred = dns01_authorization("pending", wildcard, 1);
            starred["identifier"]["value"] = serde_json::json!("*.example.net");
            let Step::Failed(problem) = order.step(&answer(200, starred)) else {
                panic!("an identifier with a star is refused, wildcard {wildcard}");
            };
            assert!(
                problem
                    .detail()
                    .contains("names a wildcard, and an identifier holds none"),
                "{}",
                problem.detail()
            );
            assert!(
                !problem.detail().contains("example.net"),
                "{}",
                problem.detail()
            );
        }
        let mut order = Order::new(
            dns01_plan(&["*.example.net"]),
            &account_key,
            &certificate_key,
        );
        sent(at_order(&mut order, order_for(&["*.example.net"])));
        let mut capitals = dns01_authorization("pending", true, 1);
        capitals["identifier"]["value"] = serde_json::json!("EXAMPLE.net");
        let Step::Publish { challenges, .. } = order.step(&answer(200, capitals)) else {
            panic!("the base in capitals matches the wildcard of the plan");
        };
        assert_eq!(challenges[0].name, "*.example.net");
    }

    /// The value of section 8.4 for the key authorization of the fixed key of `jws`. The digest
    /// came from `openssl dgst -sha256 -binary` and `openssl base64`, with `+/` turned into `-_`
    /// and the padding cut, and from the `hashlib` and `base64` modules of Python.
    #[test]
    fn the_dns01_value_is_the_digest_of_the_key_authorization() {
        let key_authorization = "token-1.QjDP0FWh952EF40bmXYMXM556ZDJiKxwrdiuItSbFDE";
        assert_eq!(
            dns01_record("dns.example.net", key_authorization),
            Dns01Record {
                owner: "_acme-challenge.dns.example.net".to_owned(),
                value: "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk".to_owned(),
            }
        );
        assert_eq!(ChallengeKind::Dns01.wire(), "dns-01");
    }

    /// A wildcard shares the record name of its base name, and the name is read in lower case and
    /// without a final dot. Only the leading `*.` goes.
    #[test]
    fn the_record_name_of_a_wildcard_is_the_name_below_it() {
        for name in [
            "*.example.net",
            "example.net",
            "*.Example.NET.",
            "EXAMPLE.net.",
        ] {
            assert_eq!(
                dns01_record(name, "k").owner,
                "_acme-challenge.example.net",
                "{name}"
            );
        }
        assert_eq!(
            dns01_record("www.*.example.net", "k").owner,
            "_acme-challenge.www.*.example.net"
        );
    }
}
