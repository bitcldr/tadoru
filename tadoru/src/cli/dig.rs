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
//!
//! [`dig`] runs the command: its flags ([`DigArgs`]), the output as text or JSON ([`text`]), and
//! the exit code of the outcome.

use std::future::Future;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use api::dns_client::{
    DnsClientControl, DnsClientQuery, DnsClientReply, DnsClientRequest, QueryRefusal, Unanswered,
    Unconverted,
};
use config::{Bootstrap, RootArgs, Roots};
use resolver::dns_client::{ClientQuery, ClientReply, ClientServer, Gate, Lingering, Transports};
use tadoru_core::{ClientTarget, NamedTarget, Transport};
use tokio::time::Instant;

use crate::dns_client_route::{
    CONVERSION, NOT_ENDED, client_query, named_server, shown_server, unconverted,
};
use crate::trust_store::TrustStore;

mod text;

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

/// The exit code of a run that the command refused: a flag that does not parse, which clap refuses
/// with the same code, an option that the checks refuse, or a default server that does not read
/// (decision 730). 0 is the code of the outcome `answered`, and 1 of every other outcome.
const REFUSED_TO_RUN: u8 = 2;

/// `tadoru dig`: the question, the server and the bits of one query, as the flags give them.
#[derive(Debug, Clone, clap::Args)]
pub struct DigArgs {
    /// The name, then the type, `A` without one. `@` and a server, anywhere among them, names the
    /// server as `--server` does, as in `@192.0.2.53`.
    #[arg(value_name = "WORD", required = true, num_args = 1..=3)]
    words: Vec<String>,
    /// The server: an address with a port or without one, `tcp://` and an address, an entry in the
    /// form of `forwarders` after `tls://`, `https://`, `quic://` or `h3://`, or a host name alone
    /// or after a scheme. Without it, the first address of `listen` in `node.toml` that names no
    /// device.
    #[arg(long, value_name = "SERVER")]
    server: Option<String>,
    /// `udp`, `tcp`, `tls`, `https`, `quic` or `h3`. Without it, `udp` or the scheme of the server.
    #[arg(long, value_name = "WORD")]
    transport: Option<String>,
    /// `IN`, the default, or `CH`.
    #[arg(long, value_name = "CLASS")]
    class: Option<String>,
    /// Clear the RD bit, which is set without it.
    #[arg(long)]
    no_recursion: bool,
    /// Set the CD bit.
    #[arg(long)]
    checking_disabled: bool,
    /// Set the DO bit. It needs the OPT record.
    #[arg(long)]
    dnssec: bool,
    /// Send no OPT record.
    #[arg(long)]
    no_edns: bool,
    /// The payload size of the OPT record, 512 to 4096. 1232 without it.
    #[arg(long, value_name = "OCTETS")]
    payload_size: Option<u64>,
    /// Keep a UDP reply that is cut short (TC), and do not ask again over TCP.
    #[arg(long)]
    no_tcp_retry: bool,
    /// The time of one attempt in milliseconds, 100 to 5000. 3000 without it.
    #[arg(long, value_name = "MS")]
    timeout: Option<u64>,
    /// Print the answer as `POST /api/dns-client` gives it.
    #[arg(long)]
    json: bool,
}

impl DigArgs {
    /// The options of the query, as the fields of the body of the route. A server named twice, no
    /// name, or a word past the type is refused, with the words to say so.
    fn options(self) -> Result<DnsClientQuery, &'static str> {
        let mut server = self.server;
        let mut words = Vec::new();
        for word in self.words {
            match word.strip_prefix('@') {
                Some(_) if server.is_some() => {
                    return Err("the server is named twice. Name it once, with --server or with @");
                }
                Some(at) => server = Some(at.to_owned()),
                None => words.push(word),
            }
        }
        let mut words = words.into_iter();
        let Some(name) = words.next() else {
            return Err("no name to ask about. Write the name, and the type after it");
        };
        let qtype = words.next();
        if words.next().is_some() {
            return Err("a word past the type. Write the name, and the type after it");
        }
        Ok(DnsClientQuery {
            server,
            transport: self.transport,
            name: Some(name),
            qtype,
            class: self.class,
            recursion: Some(!self.no_recursion),
            checking_disabled: Some(self.checking_disabled),
            dnssec: Some(self.dnssec),
            edns: Some(!self.no_edns),
            payload_size: self.payload_size,
            tcp_after_truncation: Some(!self.no_tcp_retry),
            timeout_ms: self.timeout,
        })
    }
}

/// Run `tadoru dig`: ask, print the answer as text or as JSON, and give the exit code of its
/// outcome. The config root comes from `roots` alone ([`config_root`]).
pub fn dig(args: DigArgs, roots: &RootArgs) -> std::process::ExitCode {
    let json = args.json;
    let finished = match args.options() {
        Ok(options) => run(options, &config_root(roots), json),
        Err(words) => refused_to_run(words),
    };
    // Nothing is left to say where a write fails, such as to a closed pipe, so the code stays the
    // code of the outcome.
    let _ = std::io::stdout()
        .lock()
        .write_all(finished.stdout.as_bytes());
    let _ = std::io::stderr()
        .lock()
        .write_all(finished.stderr.as_bytes());
    std::process::ExitCode::from(finished.code)
}

/// The config root of the command: the flags, then the built-in default, as `config validate`
/// reads it. `bootstrap.toml` never moves the config root, so the command reads no such file, and
/// a damaged one, a link or a pipe in its place stops no query (review DG-X-002).
pub(crate) fn config_root(roots: &RootArgs) -> PathBuf {
    Roots::resolve(roots, &Bootstrap::default()).config.path
}

/// Ask with the transports of this machine, in a runtime of its own, and say what the answer is.
///
/// The options are checked first, so a refused one reads no file but `node.toml`. The trust store
/// of the machine is read only for an encrypted transport, so a plain query reads no file of it
/// (review DG-Y-001). That read is bounded, `config::trust_store`, so a pipe named by
/// `SSL_CERT_FILE` is refused at once rather than waited for (task 18a).
fn run(options: DnsClientQuery, config_root: &Path, json: bool) -> Finished {
    let request = match prepared(options, || default_server(config_root)) {
        Ok(request) => request,
        Err(not_asked) => return finished(Err(not_asked), json),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return Finished {
                stdout: String::new(),
                stderr: format!("tadoru dig: this needs a runtime to ask a server: {error}\n"),
                code: 1,
            };
        }
    };
    let (transports, store_words) = transports_for(request.target.transport(), TrustStore::load);
    let asked = runtime.block_on(ask(request, &transports, machine_lookup));
    // A lookup of the machine runs on a blocking thread that its timeout does not stop, and the
    // answer is in already.
    runtime.shutdown_background();
    let mut done = finished(asked, json);
    done.stderr.insert_str(0, &store_words);
    done
}

/// The transports of a query whose first attempt goes over `transport`: with the TLS clients of the
/// trust store that `load` reads for an encrypted transport, and with none for UDP or TCP, which
/// never call `load`. Also the lines for standard error, one for each error of the store, such as
/// a file it refused, so the reason of a failed handshake is on the screen (review TB-A-001). Each
/// is escaped, since a path can hold any character but `/` and NUL.
fn transports_for(transport: Transport, load: impl FnOnce() -> TrustStore) -> (Transports, String) {
    let transports = Transports::new(resolver::SocketBudget::default());
    if !transport.is_encrypted() {
        return (transports, String::new());
    }
    let store = load();
    let words = store
        .errors()
        .iter()
        // A path can hold a control or format character, so each line is escaped as the
        // words of a server are (review TB-Z-001).
        .map(|error| format!("tadoru dig: {}\n", text::shown(error)))
        .collect();
    let transports = match store.clients() {
        Some(clients) => transports.with_tls(clients),
        None => transports,
    };
    (transports, words)
}

/// What the command writes to standard output and to standard error, and its exit code.
#[derive(Debug, PartialEq, Eq)]
struct Finished {
    stdout: String,
    stderr: String,
    code: u8,
}

/// What the command says for `asked`: the answer as JSON or as text, the reason of a failure on
/// standard error, and the exit code of decision 730. Pure, so a test reads each case.
fn finished(asked: Result<DnsClientReply, NotAsked>, json: bool) -> Finished {
    let reply = match asked {
        Ok(reply) => reply,
        Err(NotAsked::Query(refusal)) => return refused_to_run(&refused(&refusal)),
        Err(NotAsked::Server(words)) => return refused_to_run(&words),
        Err(NotAsked::Conversion) => {
            return Finished {
                stdout: String::new(),
                stderr: String::from("tadoru dig: the conversion of the reply failed\n"),
                code: 1,
            };
        }
    };
    Finished {
        stdout: match json {
            true => text::json(&reply),
            false => text::text(&reply),
        },
        stderr: text::failure(&reply)
            .map(|why| format!("tadoru dig: {why}\n"))
            .unwrap_or_default(),
        code: text::exit_code(&reply),
    }
}

/// A run that the command refused, with why on standard error.
fn refused_to_run(words: &str) -> Finished {
    Finished {
        stdout: String::new(),
        stderr: format!("tadoru dig: {}\n", text::shown(words)),
        code: REFUSED_TO_RUN,
    }
}

/// The words of a refusal of an option, with the flag or the argument that it is about in place of
/// the field of the body.
fn refused(refusal: &QueryRefusal) -> String {
    let flag = match refusal.field() {
        "server" => "--server",
        "transport" => "--transport",
        "name" => "the name",
        "type" => "the type",
        "class" => "--class",
        "dnssec" => "--dnssec",
        "payload_size" => "--payload-size",
        "timeout_ms" => "--timeout",
        other => other,
    };
    match refusal {
        QueryRefusal::DnssecWithoutEdns => {
            String::from("--dnssec: the DO bit lives in the OPT record, which --no-edns leaves out")
        }
        QueryRefusal::PayloadWithoutEdns => String::from(
            "--payload-size: a query with no OPT record has no payload size, and --no-edns \
             leaves the record out",
        ),
        _ => {
            let said = refusal.to_string();
            let words = said
                .strip_prefix(&format!("{}: ", refusal.field()))
                .unwrap_or(&said);
            format!("{flag}: {words}")
        }
    }
}

/// Ask the question of a checked `request` ([`prepared`]) and give the answer that the route gives
/// for the same reply.
///
/// - A host name is looked up through `lookup`, which the command makes the resolver of this
///   machine ([`machine_lookup`]), within the time of one attempt. The first address it gives is
///   pinned, and every attempt goes to it.
/// - [`resolver::dns_client::ask`] runs with [`Gate::Local`] and `transports`, whose TLS clients
///   check each certificate. One deadline holds the query, as on the route.
pub(crate) async fn ask<L, LFut>(
    request: DnsClientRequest,
    transports: &Transports,
    lookup: L,
) -> Result<DnsClientReply, NotAsked>
where
    L: FnOnce(String, u16) -> LFut,
    LFut: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let network = |query: ClientQuery, until: Instant| async move {
        let lingering = Lingering::default();
        resolver::dns_client::ask(&query, Gate::Local, transports, &lingering, until).await
    };
    asked(request, lookup, network).await
}

/// [`ask`] with the network part given, so a test can make it never end: the pin, the network part
/// under its backstop, and the conversion.
///
/// The lookup ends by its own cut, in [`pin`]. The network part ends by `until` as `ask` promises,
/// and a backstop cuts it there all the same, as the route does: a fault of a driver then answers
/// `timeout` with the words of the route, and the command does not hang (review DG-A-005).
async fn asked<L, LFut, N, NFut>(
    request: DnsClientRequest,
    lookup: L,
    network: N,
) -> Result<DnsClientReply, NotAsked>
where
    L: FnOnce(String, u16) -> LFut,
    LFut: Future<Output = std::io::Result<Vec<IpAddr>>>,
    N: FnOnce(ClientQuery, Instant) -> NFut,
    NFut: Future<Output = ClientReply>,
{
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
/// as the route checks its body, so a refusal names its field.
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
