//! `tadoru dig`: one question to one DNS server, asked from this process
//! (`11-console-parity/03-dns-client.md`, "`tadoru dig`", ADR-338 point 6).
//!
//! The query is the one of the route. The options are the fields of its body, and
//! [`DnsClientQuery::check`] reads them, so `--server` reads through `ClientTarget::parse` and each
//! bound is the bound of the route. The server is pinned to one address, [`resolver::dns_client::ask`]
//! runs with [`Gate::Local`] and the TLS clients of the trust store of this machine, and the reply
//! converts as the route converts it. No rule of the target, no admission and no role apply: the
//! command speaks for the person who runs it, as any DNS tool on the machine does. It needs no
//! running server, no account and no socket.

// Task 18 of `03-dns-client.md` adds the command that calls these. Until then only the tests do.
#![cfg_attr(not(test), allow(dead_code))]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use api::dns_client::{
    DnsClientControl, DnsClientQuery, DnsClientReply, DnsClientRequest, QueryRefusal, Unanswered,
    Unconverted,
};
use resolver::dns_client::{ClientQuery, ClientReply, ClientServer, Gate, Lingering, Transports};
use tadoru_core::{ClientTarget, NamedTarget};
use tokio::time::Instant;

use crate::dns_client_route::{
    CONVERSION, NOT_ENDED, client_query, named_server, shown_server, unconverted,
};

/// The server where `--server` names none and the config root holds no `node.toml`: plain DNS on
/// loopback.
const FALLBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);

/// Why `tadoru dig` asked nothing, or has no answer to show.
#[derive(Debug)]
pub(crate) enum NotAsked {
    /// An option is not one that the DNS client asks. The refusal names its field.
    Query(QueryRefusal),
    /// No `--server`, and the default server could not be read: the words say why.
    Server(String),
    /// The conversion of the reply failed.
    Conversion,
}

/// Ask the question of `options` and give the answer that the route gives for the same reply.
///
/// - Where `options` names no server, `default` gives one, an address and a port of plain DNS
///   ([`default_server`] in the command).
/// - The options are checked as the body of the route, so a refusal names its field.
/// - A host name is looked up through `lookup`, which the command makes the resolver of this
///   machine ([`machine_lookup`]), within the time of one attempt. The first address it gives is
///   pinned, and every attempt goes to it.
/// - [`resolver::dns_client::ask`] runs with [`Gate::Local`] and `transports`, whose TLS clients
///   check each certificate. One deadline holds the query, as on the route.
pub(crate) async fn ask<D, L, LFut>(
    options: DnsClientQuery,
    default: D,
    transports: &Transports,
    lookup: L,
) -> Result<DnsClientReply, NotAsked>
where
    D: FnOnce() -> Result<SocketAddr, String>,
    L: FnOnce(String, u16) -> LFut,
    LFut: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let network = |query: ClientQuery, until: Instant| async move {
        let lingering = Lingering::default();
        resolver::dns_client::ask(&query, Gate::Local, transports, &lingering, until).await
    };
    ask_with(options, default, lookup, network).await
}

/// [`ask`] with the network part given, so a test can make it never end.
///
/// The lookup ends by its own cut, in [`pin`]. The network part ends by `until` as `ask` promises,
/// and a backstop cuts it there all the same, as the route does: a fault of a driver then answers
/// `timeout` with the words of the route, and the command does not hang (review DG-A-005).
async fn ask_with<D, L, LFut, N, NFut>(
    options: DnsClientQuery,
    default: D,
    lookup: L,
    network: N,
) -> Result<DnsClientReply, NotAsked>
where
    D: FnOnce() -> Result<SocketAddr, String>,
    L: FnOnce(String, u16) -> LFut,
    LFut: Future<Output = std::io::Result<Vec<IpAddr>>>,
    N: FnOnce(ClientQuery, Instant) -> NFut,
    NFut: Future<Output = ClientReply>,
{
    let request = prepared(options, default)?;
    let deadline = Instant::now() + DnsClientControl::QUERY_TIME;
    let until = deadline - CONVERSION;
    let ran = match pin(&request, until, lookup).await {
        Ok((server, resolved)) => {
            let shown = shown_server(&server, &request.target, resolved.as_deref());
            let query = client_query(&request, server);
            match tokio::time::timeout_at(until, network(query, until)).await {
                Ok(reply) => unconverted(shown, &reply),
                Err(_) => Unconverted::unanswered(
                    shown,
                    Vec::new(),
                    Unanswered::Timeout,
                    Some(NOT_ENDED.to_owned()),
                ),
            }
        }
        Err(unasked) => *unasked,
    };
    ran.convert(deadline, ())
        .await
        .map_err(|_| NotAsked::Conversion)
}

/// The request of `options`, with the server that `default` gives where they name none, checked
/// as the route checks its body.
fn prepared<D>(mut options: DnsClientQuery, default: D) -> Result<DnsClientRequest, NotAsked>
where
    D: FnOnce() -> Result<SocketAddr, String>,
{
    if options.server.is_none() {
        options.server = Some(default().map_err(NotAsked::Server)?.to_string());
    }
    options.check().map_err(NotAsked::Query)
}

/// The server of `request`, pinned to one address, with every address of the lookup where the
/// target named a host name. Where no address is there to pin, the answer with no attempt.
async fn pin<L, LFut>(
    request: &DnsClientRequest,
    until: Instant,
    lookup: L,
) -> Result<(ClientServer, Option<Vec<IpAddr>>), Box<Unconverted>>
where
    L: FnOnce(String, u16) -> LFut,
    LFut: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let target = &request.target;
    let unasked = |resolved: &[IpAddr], outcome, problem: String| {
        Box::new(Unconverted::unanswered(
            named_server(target, resolved),
            Vec::new(),
            outcome,
            Some(problem),
        ))
    };
    let ClientTarget::Named(named) = target else {
        // An address, or an entry with its addresses: the first that the text names.
        let pinned = target
            .addresses()
            .next()
            .and_then(|first| ClientServer::pinned(target, first).ok());
        return match pinned {
            Some(server) => Ok((server, None)),
            None => Err(unasked(
                &[],
                Unanswered::Local,
                String::from("the server names no address to ask"),
            )),
        };
    };
    let allowance = request.attempt_time.value();
    let looked = tokio::time::timeout_at(
        (Instant::now() + allowance).min(until),
        lookup(named.name().as_str().to_owned(), named.port()),
    )
    .await;
    let addresses = match looked {
        Err(_) => {
            return Err(unasked(
                &[],
                Unanswered::Timeout,
                format!(
                    "the resolver of this machine gave no address for the host name in {} ms",
                    allowance.as_millis()
                ),
            ));
        }
        Ok(Err(error)) => {
            return Err(unasked(
                &[],
                Unanswered::Unresolved,
                format!("the resolver of this machine gave no address for the host name: {error}"),
            ));
        }
        Ok(Ok(addresses)) => addresses,
    };
    match first_of(named, &addresses) {
        Some(server) => Ok((server, Some(addresses))),
        None => Err(unasked(
            &[],
            Unanswered::Unresolved,
            String::from("the resolver of this machine gave no address for the host name"),
        )),
    }
}

/// The server of a host name, pinned to the first address that its lookup gave.
fn first_of(named: &NamedTarget, addresses: &[IpAddr]) -> Option<ClientServer> {
    let first = *addresses.first()?;
    // A host name takes any address, so this pins.
    ClientServer::pinned(&ClientTarget::Named(named.clone()), first).ok()
}

/// The addresses of `host` from the resolver of this machine, in the order that it gives them,
/// each once.
///
/// The lookup runs on a blocking thread that a timeout cannot stop, so the command shuts its
/// runtime down without waiting for it.
pub(crate) async fn machine_lookup(host: String, port: u16) -> std::io::Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    for found in tokio::net::lookup_host((host.as_str(), port)).await? {
        if !addresses.contains(&found.ip()) {
            addresses.push(found.ip());
        }
    }
    Ok(addresses)
}

/// The server that `tadoru dig` asks where `--server` names none: the first address of `listen` in
/// `node.toml` of `config_root` that names no device, as the file writes it. The file refuses a
/// wildcard address there, so the address is one that the server answers on. An entry with `@` and
/// a device answers only what comes in on that device, and a query from this machine may not, so
/// such an entry is skipped (review DG-A-006). Where the config root holds no `node.toml`,
/// `127.0.0.1:53`.
///
/// The file is read as the server reads it before its lock: a regular file, with no link followed
/// and no pipe waited on. A file that does not read is a refusal, which says to name a server.
pub(crate) fn default_server(config_root: &Path) -> Result<SocketAddr, String> {
    let file = config_root.join(config::node::FILE);
    if let Err(error) = std::fs::symlink_metadata(&file)
        && error.kind() == std::io::ErrorKind::NotFound
    {
        return Ok(FALLBACK);
    }
    let node = config::Node::read_regular(&file)
        .map_err(|error| format!("{error}. Name the server with --server"))?;
    if node.listen().is_empty() {
        return Err(format!(
            "{} listens nowhere, so this server has no address to ask. Name the server with \
             --server",
            file.display()
        ));
    }
    match node.listen().iter().find(|entry| entry.device().is_none()) {
        Some(first) => Ok(first.address()),
        None => Err(format!(
            "every address of listen in {} names a device, which a query from this machine may not \
             come in on. Name the server with --server",
            file.display()
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/dig.rs"]
mod tests;
