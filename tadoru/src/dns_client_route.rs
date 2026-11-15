//! The task that answers the DNS client of the API (`11-console-parity/03-dns-client.md`,
//! ADR-338).
//!
//! The API holds one end of a channel ([`api::dns_client::DnsClientControl`]), and this task is at
//! the other, as for the blocking search. `api` does not depend on `resolver`, so this task runs
//! the rule of the target, accepts the query, asks the server, and hands the octets of the reply
//! back for the handler to convert.
//!
//! Each ask runs in a task of its own, which a supervisor watches, so a panic fails that query
//! alone and the next one runs. Inside it, the network part runs in a task of its own as well, so
//! the task of the ask outlives a panic there. That task keeps the cleanup's share of the permit
//! until the network part has ended and no socket of the query is open ("The path of the permit",
//! decision 518).
//!
//! The task writes the line of each query, and counts its attempts in
//! `dns_client_attempts_total`, because the handler can be gone before the query ends. A line holds
//! no text from outside the code that no check bounded: the problems of an attempt go through
//! [`logged_problem`], and the answer of the route keeps them whole.

use std::borrow::Cow;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use api::dns_client::{
    Accepted, DnsClientActor, DnsClientAsk, DnsClientAttempt, DnsClientAttemptOutcome,
    DnsClientRequest, DnsClientServer, Expired, RefusedAddress, Unanswered, Unconverted,
};
use dns_proto::IpNet;
use resolver::Recursion;
use resolver::dns_client::{
    AfterTruncation, Attempt, AttemptOutcome, Broken, ClientEdns, ClientProtocol, ClientQuery,
    ClientReply, ClientServer, Gate, Lingering, Local, Timeout, Transports,
};
use tadoru_core::destination::{self, DnsListener};
use tadoru_core::{ClientTarget, ClientTransport, Encryption, Transport};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

/// The part of the deadline of a query that is kept for the conversion of its reply (review
/// DC-C-003). The network part ends this long before the deadline.
const CONVERSION: Duration = Duration::from_secs(1);

/// How long past the deadline a socket of a query can stay open before the task says so. The
/// permit stays taken after the line too.
const DRAIN_WARNING: Duration = Duration::from_secs(10);

/// The problem of a host name, which task 15 looks up.
const NOT_LOOKED_UP: &str = "this server does not look a host name up yet";

/// The problem of a query whose network part did not end by its deadline.
const NOT_ENDED: &str = "the query did not end by its deadline";

/// What the task needs for every query.
pub(crate) struct Asking {
    /// The snapshot that runs: the prefixes of `rebind_nat64` and the outbound rules of the one
    /// that accepts a query, and `store_names` as each line is written.
    pub(crate) live: Arc<config::Live>,
    /// The DNS listeners that serve now, which the reconciler publishes.
    pub(crate) listeners: watch::Receiver<Arc<[DnsListener]>>,
    /// The socket budget of the run and the TLS clients, built once. Each query adds the outbound
    /// rules of the snapshot that accepts it.
    pub(crate) transports: Transports,
}

/// What one query needs for its network part, owned, so the part runs in a task of its own.
pub(crate) struct Network {
    query: ClientQuery,
    listeners: watch::Receiver<Arc<[DnsListener]>>,
    nat64: Vec<IpNet>,
    transports: Transports,
    lingering: Lingering,
    until: Instant,
}

/// Answer each ask of the DNS client until the API's end of the channel is gone.
pub(crate) async fn answer(asking: Asking, asks: mpsc::Receiver<DnsClientAsk>) {
    answer_with(asking, asks, |network: Network| async move {
        let gate = Gate::Route {
            listeners: &network.listeners,
            nat64: &network.nat64,
        };
        resolver::dns_client::ask(
            &network.query,
            gate,
            &network.transports,
            &network.lingering,
            network.until,
        )
        .await
    })
    .await;
}

/// The same, with the network part given, so a test can make it panic or wait.
async fn answer_with<F, Fut>(asking: Asking, mut asks: mpsc::Receiver<DnsClientAsk>, network: F)
where
    F: Fn(Network) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = ClientReply> + Send + 'static,
{
    let asking = Arc::new(asking);
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            ask = asks.recv() => match ask {
                Some(ask) => {
                    tasks.spawn(one(ask, Arc::clone(&asking), network.clone()));
                }
                None => break,
            },
            Some(ended) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = ended {
                    failed(&error);
                }
            }
        }
    }
    // A query in flight at a stop ends with the runtime.
    tasks.detach_all();
    tracing::debug!("the task that answers the DNS client stopped");
}

/// The line of a task of the DNS client that panicked or was cancelled. It names the task alone:
/// the message of a panic goes to standard error.
fn failed(error: &tokio::task::JoinError) {
    tracing::error!(error = %crate::ended(error), "a query of the DNS client failed");
}

/// What the rule of the target decided for the addresses of a request.
enum Decided {
    /// The first address that the rule takes, with the server pinned to it.
    Pinned(ClientServer),
    /// A host name, which task 15 looks up.
    Named,
    /// No address passes.
    Refused(Vec<RefusedAddress>),
}

/// Step 5 of the admission: the rule of the target on the addresses of `target`, for the transport
/// of its first attempt, against the listeners that serve at this moment.
fn decide(
    target: &ClientTarget,
    listeners: &watch::Receiver<Arc<[DnsListener]>>,
    nat64: &[IpNet],
) -> Decided {
    if let ClientTarget::Named(_) = target {
        return Decided::Named;
    }
    let bound = Arc::clone(&listeners.borrow());
    let (port, transport) = (target.port(), target.transport());
    let mut refused = Vec::new();
    for address in target.addresses() {
        match destination::client_allowed(address, port, transport, &bound, nat64) {
            Ok(()) => match ClientServer::pinned(target, address) {
                Ok(server) => return Decided::Pinned(server),
                Err(unlisted) => {
                    // An address of the target is always listed. Refused, never asked.
                    tracing::error!(
                        address = %unlisted.address(),
                        "an address of the target of the DNS client did not pin"
                    );
                    break;
                }
            },
            Err(refusal) => refused.push(RefusedAddress { address, refusal }),
        }
    }
    Decided::Refused(refused)
}

/// One ask, from its decision to the moment that no socket of its query is open.
async fn one<F, Fut>(ask: DnsClientAsk, asking: Arc<Asking>, network: F)
where
    F: Fn(Network) -> Fut + Send + 'static,
    Fut: Future<Output = ClientReply> + Send + 'static,
{
    let snapshot = asking.live.snapshot();
    let nat64 = snapshot.server.rebinding().nat64();
    #[cfg(test)]
    trip(Trip::BeforeAccept, ask.request());
    let server = match decide(&ask.request().target, &asking.listeners, nat64) {
        Decided::Pinned(server) => Some(server),
        Decided::Named => None,
        Decided::Refused(refused) => {
            log_refused(&asking.live, ask.request(), ask.actor(), &refused);
            ask.refuse(refused);
            return;
        }
    };
    let Accepted {
        request,
        actor,
        deadline,
        permit,
        reply,
    } = match ask.accept() {
        Ok(accepted) => accepted,
        Err(Expired { .. }) => {
            tracing::warn!(
                "a query of the DNS client came to its task after its handler stopped waiting"
            );
            return;
        }
    };
    #[cfg(test)]
    trip(Trip::AfterAccept, &request);
    let started = Instant::now();
    let Some(server) = server else {
        // No socket opens, so the permit can go when this returns.
        let shown = named_server(&request.target);
        let ended = Ended {
            server: &shown,
            outcome: "unresolved",
            attempts: &[],
            elapsed: started.elapsed(),
        };
        reply.send(Unconverted::unanswered(
            shown.clone(),
            Vec::new(),
            Unanswered::Unresolved,
            Some(NOT_LOOKED_UP.to_owned()),
        ));
        log_ended(&asking.live, &request, &actor, &ended);
        return;
    };
    let lingering = Lingering::default();
    let node = &snapshot.node;
    let part = Network {
        query: client_query(&request, server),
        listeners: asking.listeners.clone(),
        nat64: nat64.to_vec(),
        transports: asking
            .transports
            .clone()
            .with_excluded_ports(node.exclude_ports())
            .with_sources(node.outbound_addresses()),
        lingering: lingering.clone(),
        until: deadline - CONVERSION,
    };
    let live = Arc::clone(&asking.live);
    let running = tokio::spawn(async move {
        let server = part.query.server.clone();
        let shown = server_of(&server);
        match tokio::time::timeout_at(deadline, network(part)).await {
            Ok(asked) => {
                reply.send(unconverted(&server, &asked));
                let attempts: Vec<&Attempt> = asked.attempts().collect();
                for attempt in &attempts {
                    count(attempt);
                }
                let ended = Ended {
                    server: &shown,
                    outcome: asked.outcome().label(),
                    attempts: &attempts,
                    elapsed: started.elapsed(),
                };
                log_ended(&live, &request, &actor, &ended);
            }
            Err(_) => {
                // `ask` ends by its own deadline, so this is a fault of the code. The attempts are
                // cancelled, and their sockets stay in the register until they close.
                tracing::error!("a query of the DNS client did not end by its deadline");
                reply.send(Unconverted::unanswered(
                    shown.clone(),
                    Vec::new(),
                    Unanswered::Timeout,
                    Some(NOT_ENDED.to_owned()),
                ));
                let ended = Ended {
                    server: &shown,
                    outcome: "timeout",
                    attempts: &[],
                    elapsed: started.elapsed(),
                };
                log_ended(&live, &request, &actor, &ended);
            }
        }
    });
    if let Err(error) = running.await {
        failed(&error);
    }
    drained(&lingering, deadline + DRAIN_WARNING).await;
    drop(permit);
}

/// Wait until no socket of the query is open. Past `warn_at`, say once that a socket is still
/// open, and wait on: the permit never goes back while one is.
async fn drained(lingering: &Lingering, warn_at: Instant) {
    if tokio::time::timeout_at(warn_at, lingering.closed())
        .await
        .is_err()
    {
        tracing::warn!(
            "a socket of a query of the DNS client is still open, so the DNS client stays busy"
        );
        lingering.closed().await;
    }
}

/// The query of `request`, to `server`.
fn client_query(request: &DnsClientRequest, server: ClientServer) -> ClientQuery {
    ClientQuery {
        question: request.question.clone(),
        server,
        recursion: match request.recursion {
            true => Recursion::Desired,
            false => Recursion::Clear,
        },
        checking_disabled: request.checking_disabled,
        edns: request.edns.map(|edns| ClientEdns {
            payload_size: edns.payload_size,
            dnssec_ok: edns.dnssec,
        }),
        after_truncation: match request.tcp_after_truncation {
            true => AfterTruncation::AskOverTcp,
            false => AfterTruncation::Keep,
        },
        attempt_time: request.attempt_time,
    }
}

/// The server of the answer, pinned to its address.
fn server_of(server: &ClientServer) -> DnsClientServer {
    let (certificate_name, path) = match server.protocol() {
        ClientProtocol::Plain(_) => (None, None),
        ClientProtocol::Encrypted { name, protocol } => (Some(name.to_string()), path_of(protocol)),
    };
    DnsClientServer {
        address: Some(server.address().ip()),
        port: server.address().port(),
        certificate_name,
        path,
        host_name: None,
        resolved: Vec::new(),
    }
}

/// The server of the answer to a host name that was not looked up: no address, and the name,
/// the port and the path that the request named.
fn named_server(target: &ClientTarget) -> DnsClientServer {
    let (host_name, certificate_name) = match target {
        ClientTarget::Named(named) => {
            let name = named.name().as_str().to_owned();
            let certificate = match named.protocol() {
                ClientTransport::Plain(_) => None,
                ClientTransport::Encrypted(_) => Some(name.clone()),
            };
            (Some(name), certificate)
        }
        ClientTarget::Plain(_) | ClientTarget::Encrypted(_) => (None, None),
    };
    DnsClientServer {
        address: None,
        port: target.port(),
        certificate_name,
        path: target.path().map(|path| path.as_str().to_owned()),
        host_name,
        resolved: Vec::new(),
    }
}

/// The path of a DoH server.
fn path_of(protocol: &Encryption) -> Option<String> {
    match protocol {
        Encryption::Https { path } => Some(path.as_str().to_owned()),
        Encryption::Tls | Encryption::Quic => None,
    }
}

/// What the attempts gave, as the handler converts it.
fn unconverted(server: &ClientServer, reply: &ClientReply) -> Unconverted {
    let shown = server_of(server);
    let attempts = reply.attempts().map(attempt_of).collect();
    if let Some(answer) = reply.message() {
        return Unconverted::answered(shown, attempts, answer.octets().to_vec());
    }
    let (outcome, problem) = match reply.outcome() {
        AttemptOutcome::Timeout(_) => (Unanswered::Timeout, None),
        AttemptOutcome::Unreachable(_) => (Unanswered::Unreachable, None),
        AttemptOutcome::Refused { .. } => (Unanswered::Refused, None),
        AttemptOutcome::Tls(_) => (Unanswered::Tls, None),
        AttemptOutcome::Http { .. } => (Unanswered::Http, None),
        AttemptOutcome::Malformed(_) => (Unanswered::Malformed, None),
        AttemptOutcome::Local(_) => (Unanswered::Local, None),
        // `ClientReply` gives a message wherever its outcome answered, so this does not come.
        AttemptOutcome::Answered(_) => (
            Unanswered::Malformed,
            Some(String::from("the reply was lost")),
        ),
    };
    Unconverted::unanswered(shown, attempts, outcome, problem)
}

/// One attempt, as the answer shows it.
fn attempt_of(attempt: &Attempt) -> DnsClientAttempt {
    let outcome = attempt.outcome();
    let (status, content_type) = match outcome {
        AttemptOutcome::Http {
            status,
            content_type,
        } => (Some(*status), content_type.clone()),
        // Only `200` with `application/dns-message` answers over DoH. The type that the server
        // wrote is not kept, so it is not shown.
        AttemptOutcome::Answered(_) if attempt.transport() == Transport::Https => (Some(200), None),
        _ => (None, None),
    };
    let size = match outcome {
        AttemptOutcome::Answered(answer) => {
            Some(u32::try_from(answer.octets().len()).unwrap_or(u32::MAX))
        }
        _ => None,
    };
    DnsClientAttempt {
        transport: attempt.transport().into(),
        outcome: outcome_of(outcome),
        problem: match outcome {
            AttemptOutcome::Answered(_) => None,
            other => Some(other.to_string()),
        },
        handshake_us: attempt.handshake().map(micros),
        elapsed_us: micros(attempt.elapsed()),
        size,
        status,
        content_type,
        dropped_datagrams: (attempt.transport() == Transport::Udp)
            .then(|| attempt.dropped_datagrams()),
        age: attempt.age(),
    }
}

/// The word of an attempt's outcome in the answer.
fn outcome_of(outcome: &AttemptOutcome) -> DnsClientAttemptOutcome {
    match outcome {
        AttemptOutcome::Answered(_) => DnsClientAttemptOutcome::Answered,
        AttemptOutcome::Timeout(_) => DnsClientAttemptOutcome::Timeout,
        AttemptOutcome::Unreachable(_) => DnsClientAttemptOutcome::Unreachable,
        AttemptOutcome::Refused { .. } => DnsClientAttemptOutcome::Refused,
        AttemptOutcome::Tls(_) => DnsClientAttemptOutcome::Tls,
        AttemptOutcome::Http { .. } => DnsClientAttemptOutcome::Http,
        AttemptOutcome::Malformed(_) => DnsClientAttemptOutcome::Malformed,
        AttemptOutcome::Local(_) => DnsClientAttemptOutcome::Local,
    }
}

/// Whole microseconds, saturating.
fn micros(time: Duration) -> u64 {
    u64::try_from(time.as_micros()).unwrap_or(u64::MAX)
}

/// Count `attempt` in `dns_client_attempts_total`, by its transport and its outcome.
fn count(attempt: &Attempt) {
    metrics::counter!(
        resolver::telemetry::DNS_CLIENT_ATTEMPTS,
        "transport" => attempt.transport().label(),
        "outcome" => attempt.outcome().label(),
    )
    .increment(1);
}

/// What the line of the end of a query says of it.
struct Ended<'a> {
    server: &'a DnsClientServer,
    /// The outcome of the network part. The conversion of the handler can still give `too-large`,
    /// `malformed` or `timeout` after it.
    outcome: &'static str,
    attempts: &'a [&'a Attempt],
    elapsed: Duration,
}

/// The line of the end of a query, at `info`. The name of the question, the host name of the target
/// and the problems of the attempts come only while `store_names` is on, as the snapshot that runs
/// says at this moment.
fn log_ended(
    live: &config::Live,
    request: &DnsClientRequest,
    actor: &DnsClientActor,
    ended: &Ended<'_>,
) {
    let server = match ended.server.address {
        Some(address) => std::net::SocketAddr::new(address, ended.server.port).to_string(),
        None => format!("port {}", ended.server.port),
    };
    let attempts = ended
        .attempts
        .iter()
        .map(|attempt| {
            format!(
                "{} {} {}us",
                attempt.transport().label(),
                attempt.outcome().label(),
                micros(attempt.elapsed())
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let question = &request.question;
    let elapsed_ms = u64::try_from(ended.elapsed.as_millis()).unwrap_or(u64::MAX);
    if live.snapshot().server.store_names() {
        let problems = ended
            .attempts
            .iter()
            .filter(|attempt| !matches!(attempt.outcome(), AttemptOutcome::Answered(_)))
            .map(|attempt| logged_problem(attempt.outcome()))
            .collect::<Vec<_>>()
            .join("; ");
        let host = ended
            .server
            .host_name
            .as_deref()
            .or(ended.server.certificate_name.as_deref())
            .unwrap_or("");
        tracing::info!(
            actor = actor.as_str(),
            %server,
            transport = request.target.transport().label(),
            qtype = %question.qtype(),
            class = %question.qclass(),
            outcome = ended.outcome,
            %attempts,
            elapsed_ms,
            name = %question.name(),
            host,
            %problems,
            "a query of the DNS client ended"
        );
    } else {
        tracing::info!(
            actor = actor.as_str(),
            %server,
            transport = request.target.transport().label(),
            qtype = %question.qtype(),
            class = %question.qclass(),
            outcome = ended.outcome,
            %attempts,
            elapsed_ms,
            "a query of the DNS client ended"
        );
    }
}

/// The line of a target that the rule refused, at `warn`, with each address and its rule. The name
/// of the question comes only while `store_names` is on.
fn log_refused(
    live: &config::Live,
    request: &DnsClientRequest,
    actor: &DnsClientActor,
    refused: &[RefusedAddress],
) {
    let shown = refused
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let transport = request.target.transport().label();
    let port = request.target.port();
    if live.snapshot().server.store_names() {
        tracing::warn!(
            actor = actor.as_str(),
            transport,
            port,
            refused = %shown,
            name = %request.question.name(),
            "the DNS client refused a target"
        );
    } else {
        tracing::warn!(
            actor = actor.as_str(),
            transport,
            port,
            refused = %shown,
            "the DNS client refused a target"
        );
    }
}

/// The problem of an attempt as a line of the log holds it: text that this code wrote, with
/// numbers and the words of its rules. A reason of a library and a text that a server sent never
/// reach the log, because either can quote a name or anything else (review CT-P-001). The answer
/// of the route keeps them whole. Each arm names its variant, so a new one does not compile until
/// it is sorted.
fn logged_problem(outcome: &AttemptOutcome) -> Cow<'static, str> {
    match outcome {
        AttemptOutcome::Answered(_) => Cow::Borrowed("the reply answers the attempt"),
        AttemptOutcome::Timeout(timeout) => match timeout {
            Timeout::AfterDropped { count, last } => Cow::Owned(format!(
                "no reply that answers came back in time, {count} datagrams were dropped, and \
                 the last one broke a rule: {}",
                logged_broken(last)
            )),
            Timeout::Silent | Timeout::NoTimeLeft | Timeout::Partial { .. } => {
                Cow::Owned(timeout.to_string())
            }
        },
        AttemptOutcome::Unreachable(_) | AttemptOutcome::Refused { .. } => {
            Cow::Owned(outcome.to_string())
        }
        AttemptOutcome::Tls(_) => Cow::Borrowed("TLS failed"),
        AttemptOutcome::Http { status, .. } => Cow::Owned(format!(
            "the HTTP reply has the status {status}, not 200 with application/dns-message"
        )),
        AttemptOutcome::Malformed(broken) => logged_broken(broken),
        AttemptOutcome::Local(local) => match local {
            Local::Unsent(_) => Cow::Borrowed("the query was not sent"),
            Local::NoSocketsLeft { .. } | Local::Bind(_) | Local::Socket(_) => {
                Cow::Owned(local.to_string())
            }
        },
    }
}

/// A broken rule of a reply as a line of the log holds it. Each text is the words of the rule and
/// numbers, and the static words of a `ProtoError`, but for HTTP/2, whose text is that of h2.
fn logged_broken(broken: &Broken) -> Cow<'static, str> {
    match broken {
        Broken::Http(_) => Cow::Borrowed("the reply broke a rule of HTTP/2"),
        Broken::TooLong { .. }
        | Broken::NoHeader(_)
        | Broken::Id { .. }
        | Broken::NotResponse
        | Broken::Opcode(_)
        | Broken::Questions(_)
        | Broken::QuestionUnreadable(_)
        | Broken::QuestionType(_)
        | Broken::QuestionClass(_)
        | Broken::QuestionName
        | Broken::Unreadable(_)
        | Broken::Keepalive
        | Broken::Framing { .. }
        | Broken::Stopped { .. }
        | Broken::Closed { .. } => Cow::Owned(broken.to_string()),
    }
}

/// Where a test makes the task of an ask panic: before its acceptance, or after it and before the
/// network part starts.
#[cfg(test)]
#[derive(Clone, Copy)]
enum Trip {
    BeforeAccept,
    AfterAccept,
}

#[cfg(test)]
impl Trip {
    /// The question name that sets it off.
    const fn name(self) -> &'static str {
        match self {
            Self::BeforeAccept => "panic-before-accept.test.",
            Self::AfterAccept => "panic-after-accept.test.",
        }
    }
}

/// Panic where the question of `request` names `at`.
#[cfg(test)]
fn trip(at: Trip, request: &DnsClientRequest) {
    assert!(
        request.question.name().to_string() != at.name(),
        "a test trips the task of an ask"
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
