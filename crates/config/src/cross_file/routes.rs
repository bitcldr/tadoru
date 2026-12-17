//! The routes of the forwarders of `server.toml`, by the proxy settings of `node.toml`.
//!
//! The one selector, [`Routes::select`], runs on the whole target of each entry of `forwarders`
//! and of each `to`, as each connection runs it. An entry is refused where its target splits
//! between two routes, where it is of QUIC or HTTP/3 and its route is a proxy, which carries TCP
//! alone, and where its name is under `onion` with addresses. An encrypted entry with no list of
//! addresses becomes the named form, [`tadoru_core::Addresses::ByProxy`], where its route is a
//! SOCKS5 proxy, which resolves the name. Every other such entry keeps the refusal of today.
//!
//! The boundary: the forwarders alone. A list, a request of ACME and the update check select the
//! route of each URL at its request, and refuse a name under `onion` there before any lookup. Their
//! targets are one host each, so none can split, and none is of QUIC.

use std::path::Path;

use tadoru_core::{
    Encryption, Forwarder, ForwarderError, PeerName, ProxyKind, RequestKind, Route, RouteProblem,
    Routes, Target,
};

use crate::error::ConfigError;
use crate::node::Node;
use crate::server::{Entry, Server, Unrouted, entry_refused, shown_forwarder, unrouted_entry};

/// The `Server` of `server`, each forwarder on its route by `routes`, or the refusal of the first
/// entry that its route does not take. The check of one file passes [`Routes::direct`]. The read
/// of a set passes the routes of its `node.toml`, the history included, so a generation whose two
/// files disagree is refused as well.
///
/// `judged` is the generation that is checked, which decides one refusal alone: that of a listed
/// entry under `onion`, which a build before this one took. Every other check of a route runs on
/// every generation.
pub(crate) fn routed(
    server: Unrouted,
    routes: &Routes,
    judged: Judged,
) -> Result<Server, ConfigError> {
    routed_noting(server, routes, judged, &mut Vec::new())
}

/// The `Server` of `server` where `routing` holds the routes of its forwarders, or defers them.
pub(crate) fn routed_by(
    server: Unrouted,
    routing: Routing<'_>,
    judged: Judged,
) -> Result<Server, ConfigError> {
    server.finish(|file, entry| entry_routed(file, routing, judged, entry, &mut Vec::new()))
}

/// What the check of one `server.toml` holds the routes of its forwarders to.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Routing<'a> {
    /// The routes of the `node.toml` that the file pairs with.
    Node(&'a Routes),
    /// No route is judged here, because the check of the set judges them, with its own
    /// `node.toml` and under the lock of the write: a reader that takes a value out of a text that
    /// a write judged or will judge, such as the anchors of the running generation, and the check
    /// of one file whose set is not known yet, such as `tadoru config apply` to a running server.
    /// An entry with no list of addresses reads as the named form, and every
    /// check of an entry that needs no route still runs: the text of the named form, QUIC or
    /// HTTP/3 with no list, and a listed entry under `onion` by `judged`.
    Deferred,
}

/// [`routed`], with each listed entry under `onion` that a generation judged as running serves
/// put in `kept`, for a caller that prints the warning itself: the restore, which runs before
/// any log is open.
pub(crate) fn routed_noting(
    server: Unrouted,
    routes: &Routes,
    judged: Judged,
    kept: &mut Vec<KeptOnion>,
) -> Result<Server, ConfigError> {
    server.finish(|file, entry| entry_routed(file, Routing::Node(routes), judged, entry, kept))
}

/// The words of the warning of a listed entry under `onion` that a running generation serves.
/// The log of a start and the report of a restore say the same.
const KEPT_WORDS: &str = "a forwarder under onion with addresses is served as before, and its \
                          addresses go past Tor. The next change of the configuration is refused \
                          until the entry is taken out, so take it out";

/// A listed entry under `onion` that a generation judged as running serves, with a warning. It
/// shows the entry by its scheme and host alone, as each refusal does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptOnion {
    file: std::path::PathBuf,
    setting: String,
    entry: String,
}

/// The line of a report, `warning: <file>, setting <setting>, entry <entry>: <words>`.
impl std::fmt::Display for KeptOnion {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "warning: {}, setting {}, entry {}: {KEPT_WORDS}",
            self.file.display(),
            self.setting,
            self.entry
        )
    }
}

/// Which generation the routes of its forwarders are checked for, for a listed entry under
/// `onion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Judged {
    /// A generation that a change or a rollback makes, a config root that `load` reads, and the
    /// check of one file: the entry is refused.
    New,
    /// The generation that runs, read again from its directory (`ConfigManager::snapshot_of`), as
    /// at a start, and the one that a restore makes active, which the start after it reads so.
    /// The entry is served as before, and a warning names the way out, so a
    /// server of an older build that holds one still starts. A change that keeps it is refused.
    Running,
    /// A generation of the history, which a backup carries: the entry passes, and a rollback to it
    /// refuses it, as for a list of proxies that trusts a whole family. A reader that takes one
    /// value out of a text that a write took, such as the anchors of the generation that runs,
    /// judges it so too: it serves nothing, so it warns of nothing.
    History,
}

/// Whether the routes of `node` take the entry `text` of a list of forwarders, in the form that an
/// operator writes it. It answers as a save of `server.toml` with that one entry in `forwarders`
/// does, because it runs the same check of one entry on its route ([`entry_routed`]): an entry
/// that reads, that its route takes whole, that is not of QUIC or HTTP/3 over a proxy, that is not
/// a name under `onion` with addresses, and that has its list of addresses where its route is not
/// a SOCKS5 proxy. The console and the catalog of forwarders read it, so none copies the rule.
pub fn entry_usable(node: &Node, text: &str) -> bool {
    let file = Path::new("server.toml");
    let Ok(entry) = unrouted_entry(file, "forwarders[0]".to_owned(), text) else {
        return false;
    };
    entry_routed(
        file,
        Routing::Node(node.routes()),
        Judged::New,
        entry,
        &mut Vec::new(),
    )
    .is_ok()
}

/// One entry on its route, or its refusal. The refusal names `server.toml` and the entry, and
/// shows the entry by its scheme and host alone, because a path can hold a token.
fn entry_routed(
    file: &Path,
    routing: Routing<'_>,
    judged: Judged,
    entry: Entry,
    kept: &mut Vec<KeptOnion>,
) -> Result<Forwarder, ConfigError> {
    let Entry {
        setting,
        text,
        read,
    } = entry;
    let refuse = |problem: String| ConfigError::invalid(file, &setting, problem);
    let shown = shown_forwarder(&text);
    let Some(read) = read else {
        let named = match routing {
            Routing::Node(routes) => named(routes, &text),
            Routing::Deferred => named_deferred(&text),
        };
        return named.map_err(|why| match why {
            Why::Today => today(file, &setting, &text),
            Why::Entry(error) => entry_refused(file, &setting, &text, &error),
            Why::Said(problem) => refuse(problem),
        });
    };
    let onion = onion(&read);
    match (onion, judged) {
        (true, Judged::New) if !older_build::on() => {
            return Err(refuse(format!(
                "{shown} is a name under onion with addresses, and a name under onion is reached \
                 through Tor alone, so the addresses would go past Tor. Write it with no \
                 addresses, and send the forwarders through a SOCKS5 proxy: outbound_proxy and \
                 forwarders in outbound_proxy_for of node.toml"
            )));
        }
        (true, Judged::Running) => {
            tracing::warn!(
                file = %file.display(),
                setting = %setting,
                entry = %shown,
                "{KEPT_WORDS}"
            );
            kept.push(KeptOnion {
                file: file.to_path_buf(),
                setting: setting.clone(),
                entry: shown.clone(),
            });
        }
        (true, Judged::New | Judged::History) | (false, _) => {}
    }
    let Routing::Node(routes) = routing else {
        return Ok(read);
    };
    match routes.select(RequestKind::Forwarders, &Target::forwarder(&read)) {
        // A listed entry under `onion` that the refusal above lets through, on a direct route: a
        // split or QUIC through a proxy is still refused.
        Err(RouteProblem::OnionDirect(_)) if onion => Ok(read),
        Err(problem) => Err(refuse(problem.to_string())),
        Ok(Route::Proxy { .. }) if over_udp(&read) => Err(refuse(tcp_alone(&shown))),
        Ok(_) => Ok(read),
    }
}

/// Why an entry of the named form is refused.
enum Why {
    /// Its route is not a SOCKS5 proxy: the refusal of today, no list of addresses.
    Today,
    /// Its text does not read as the named form, on a SOCKS5 route.
    Entry(ForwarderError),
    /// Any other refusal, in its words.
    Said(String),
}

/// The named form of `text`, where its route is a SOCKS5 proxy, or why not.
fn named(routes: &Routes, text: &str) -> Result<Forwarder, Why> {
    // Without a SOCKS5 proxy for the forwarders, no route of this entry can be one, so the text is
    // not read further and keeps the refusal of today, whatever else it holds.
    let socks = routes
        .proxy()
        .is_some_and(|proxy| proxy.kind() == ProxyKind::Socks5)
        && routes.kinds().contains(&RequestKind::Forwarders);
    // The route first, on the name and port alone, and the named form only on a SOCKS5 route, so an
    // entry on any other route keeps the refusal of today, whatever else it holds. A text whose
    // name or port does not read has no target: on a SOCKS5 proxy for the forwarders it says its
    // fault, and else it keeps that refusal too.
    let target = match Target::of_named(text) {
        Ok(target) => target,
        Err(error) if socks => return Err(Why::Entry(error)),
        Err(_) => return Err(Why::Today),
    };
    let shown = shown_forwarder(text);
    match routes.select(RequestKind::Forwarders, &target) {
        Err(problem) => Err(Why::Said(problem.to_string())),
        Ok(Route::Proxy { proxy, .. }) if proxy.kind() == ProxyKind::Socks5 => {
            let entry = Forwarder::parse_by_proxy(text).map_err(Why::Entry)?;
            match over_udp(&entry) {
                true => Err(Why::Said(tcp_alone(&shown))),
                false => Ok(entry),
            }
        }
        Ok(_) if under_onion(target.identity()) => Err(Why::Said(format!(
            "{shown} is a name under onion, which is reached through Tor alone, by a SOCKS5 proxy \
             with forwarders in outbound_proxy_for"
        ))),
        Ok(_) => Err(Why::Today),
    }
}

/// The refusal of today of an entry with no list of addresses, where its route is not a SOCKS5
/// proxy. Where the entry names a host, the words add the other way out, which a change of
/// `node.toml` can have taken away: a SOCKS5 proxy for the forwarders looks the name up.
fn today(file: &Path, setting: &str, text: &str) -> ConfigError {
    let mut refused = entry_refused(file, setting, text, &ForwarderError::NoAddressList);
    let host =
        Target::of_named(text).is_ok_and(|target| matches!(target.identity(), PeerName::Host(_)));
    if host {
        refused.problem.push_str(
            ". Or send the forwarders through a SOCKS5 proxy, which looks the name up: \
             outbound_proxy and forwarders in outbound_proxy_for of node.toml",
        );
    }
    refused
}

/// The named form of `text` where the routes are left to the check of the set: its text is read
/// as the named form, and QUIC and HTTP/3 are refused, because no route can carry them with no
/// list of addresses. A direct route never takes the named form, and a proxy carries TCP alone.
fn named_deferred(text: &str) -> Result<Forwarder, Why> {
    let entry = Forwarder::parse_by_proxy(text).map_err(Why::Entry)?;
    match over_udp(&entry) {
        true => Err(Why::Said(format!(
            "{} names no addresses, which only a SOCKS5 proxy takes, and a proxy carries TCP \
             alone. Write it as tls:// or https://, or write its addresses in parentheses after \
             the name",
            shown_forwarder(text)
        ))),
        false => Ok(entry),
    }
}

/// The refusal of an entry of QUIC or HTTP/3 whose route is a proxy.
fn tcp_alone(shown: &str) -> String {
    format!(
        "{shown} goes through the proxy of outbound_proxy, and a proxy carries TCP alone, so this \
         forwarder cannot go through it. Write it as tls:// or https://, put it in \
         outbound_proxy_bypass, or take forwarders out of outbound_proxy_for"
    )
}

/// Whether the entry asks over QUIC: `quic://` and `h3://`.
fn over_udp(entry: &Forwarder) -> bool {
    matches!(
        entry,
        Forwarder::Encrypted(entry)
            if matches!(entry.protocol(), Encryption::Quic | Encryption::Http3 { .. })
    )
}

/// Whether the name of an encrypted entry is under `onion`.
fn onion(entry: &Forwarder) -> bool {
    matches!(entry, Forwarder::Encrypted(entry) if under_onion(entry.name()))
}

/// Whether `name` is the name `onion` or a name under it, by whole labels.
fn under_onion(name: &PeerName) -> bool {
    match name {
        PeerName::Host(host) => host.as_str() == "onion" || host.as_str().ends_with(".onion"),
        PeerName::Address(_) => false,
    }
}

/// A build from before the refusal of a listed forwarder under `onion` in a new generation took
/// one. A test can judge as such a build on its own thread, so it can make the running generation
/// that such a build left: a test of this crate with [`older_build::with`], and a test of the
/// binary with `config::take_onion_as_an_older_build_for_tests`. Only in a test build with debug
/// assertions, as `admit_any_count_for_tests`: the release binary holds no way past the refusal.
pub(crate) mod older_build {
    /// Whether this thread judges as a build from before the refusal of a listed `onion` forwarder.
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    pub(crate) fn on() -> bool {
        false
    }

    /// Whether this thread judges as a build from before the refusal of a listed `onion` forwarder,
    /// as a test set it.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn on() -> bool {
        ON.with(std::cell::Cell::get)
    }

    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    thread_local! {
        static ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Judge as a build from before the refusal of a listed `onion` forwarder on this thread while
    /// `on` holds.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn set(on: bool) {
        ON.with(|held| held.set(on));
    }

    /// Run `body` as a build from before the refusal of a listed `onion` forwarder, on this thread.
    #[cfg(test)]
    pub(crate) fn with<T>(body: impl FnOnce() -> T) -> T {
        set(true);
        let given = body();
        set(false);
        given
    }
}

/// Make each new generation on this thread take a listed forwarder under `onion` while `on` holds,
/// as a build from before the refusal of a listed `onion` forwarder did. For a test of a server, a
/// start or an archive that such a build left.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn take_onion_as_an_older_build_for_tests(on: bool) {
    older_build::set(on);
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn take_onion_as_an_older_build_for_tests() {}

#[cfg(test)]
mod tests;
