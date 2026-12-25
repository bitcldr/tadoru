//! The checks that need two files in front of them.
//!
//! One file at a time cannot catch everything. `blocking.toml` defines the sources and
//! `clients.toml` names them, so a group naming a source that does not exist is a mistake neither
//! file can see alone. This is the check for two files that refer to each other.
//!
//! `server.toml` and the zone files are the second such pair. A `[[forward]]` and a zone that
//! both answer one name are two answers for it, and neither file sees the other.
//! A `[[negative_trust_anchor]]` inside
//! a zone is an entry that never acts, for the same reason.
//!
//! The checks of the groups ([`check_groups`]) run where a whole revision is checked. That is
//! `command::validate`, which the write path, every start and the recovery go through. The
//! recovery of a command whose revision already runs checks nothing. The checks
//! of the zones ([`check_zones`]) run on the zones as they are served, with the journals replayed.
//! That is in the check of an update, of a generation and of a staged one, and at the start.
//! The files alone can lack a cut that an update
//! added. `load` in this crate reads a config root as one set and runs both. So does `check_set`,
//! which a restore runs on the staged copy before it replaces anything. Neither reads a journal.
//!
//! `node.toml` and `server.toml` are the third pair. The proxy settings of the node decide the
//! route of each forwarder, and so whether an entry with no list of addresses is the named form.
//! That check makes the `Server` itself, so it runs
//! where the set is read: `routed`, from `command::validate`, `load` and `check_set`.
//!
//! A check here is only for a pair of files that can disagree. Two files that cannot are
//! checked one at a time, in their own modules, and stay there.

use std::collections::BTreeSet;
use std::path::Path;

use blocklist::SourceId;
use tadoru_core::GroupName;
use zone::Zones;

use crate::blocking::Blocking;
use crate::clients::{Checked, Selection};
use crate::error::ConfigError;
use crate::node::Node;
use crate::server::Server;

pub(crate) mod routes;

pub use routes::{Judged, Routing, routed, routed_by, routed_noting};
pub use routes::{KeptOnion, entry_usable};

/// How many source ids a refusal names before it counts the rest.
///
/// Eight, which is enough to see the id you meant to type. A file with sixty-four sources
/// would otherwise put over two kilobytes of ids in one log line, because an id holds up to
/// forty characters. The operator reads the first few of them anyway.
const IDS_IN_A_MESSAGE: usize = 8;

/// Check the files of one revision against each other: the groups ([`check_groups`]), then the
/// zones ([`check_zones`]).
///
/// The config root is the argument rather than one file, because a refusal names the file
/// the mistake is in and that is not always the same file.
pub fn check(
    root: &Path,
    blocking: &Blocking,
    clients: &Checked,
    node: Option<&Node>,
    server: &Server,
    zones: &Zones,
    stubs: &zone::Stubs,
) -> Result<(), ConfigError> {
    check_groups(root, blocking, clients)?;
    check_zones(root, node, server, zones, stubs)
}

/// [`check`] for a generation of the history, which a rollback can make active again
/// (`crate::check_set_of_history`).
///
/// One check reads its zones in another way. A `[[forward]]` below the name of a zone passes where
/// the files lack a cut at or above it, because the journal of the zone can hold one that an update
/// added, and the archive of a restore carries no journal. A forward at the name of a zone is
/// still refused, because no update moves the name of a zone. Every other check runs as for the
/// generation that is made active, on every zone at its files: the ANAMEs of the zone that the
/// forward is in, and the chains of other zones that enter it, included. Review found the zone
/// held by its name alone, which dropped those checks. The stub zones and the rule that reads
/// `node.toml` are left out, as [`check_zones`] says: a rollback checks the whole generation at its
/// time.
pub fn check_history(
    root: &Path,
    blocking: &Blocking,
    clients: &Checked,
    server: &Server,
    zones: &Zones,
) -> Result<(), ConfigError> {
    check_groups(root, blocking, clients)?;
    zones_read_as(
        root,
        None,
        server,
        zones,
        &zone::Stubs::default(),
        Cuts::OrInTheJournal,
    )
}

/// Where a check of the zones finds the cuts of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cuts {
    /// In the zones as they are passed: at their files, or with their journals replayed.
    AsPassed,
    /// There, or in a journal that the check cannot read: a generation of the history.
    OrInTheJournal,
}

/// Check `blocking.toml` and `clients.toml` against each other.
///
/// Two checks, one per direction. Every source a group names is a source `blocking.toml` defines.
/// And every group a pattern rule names is a group `clients.toml` declares. A group with `sources =
/// "all"` names no source and a rule with no `groups` names no group, so neither can be wrong,
/// which is the point of leaving them out.
///
/// Both read names. What the two files build together is [`crate::patterns::compile`], which
/// runs after this, so a rule that names a group with a typo hears about the typo rather than
/// about a group nobody declared.
pub fn check_groups(
    root: &Path,
    blocking: &Blocking,
    clients: &Checked,
) -> Result<(), ConfigError> {
    every_source_a_group_names_exists(root, blocking, clients)
        .and_then(|()| every_group_a_pattern_names_exists(root, blocking, clients))
        .map_err(ConfigError::from_the_groups)
}

/// Check `server.toml`, and the recursion lists and the listeners of `node.toml`, against the zones
/// of the set.
///
/// `node` is the `node.toml` of the revision that the caller judges, which the rule of an ANAME
/// behind a forward reads. `None` leaves that rule out, for a generation of the history, which a
/// rollback checks whole at its time, as the stubs of such a generation are left out
/// (`crate::check_set_of_history`). The rule reads one node: in a cluster, each node judges a
/// generation by its own `node.toml`.
///
/// A stopped zone takes part by its name alone. It answers SERVFAIL for every name in it. Its files
/// can lack what its journal holds, so what it delegates and what its ANAMEs ask for are not known.
/// So stopping a zone never adds a refusal. A name that the set withholds with no zone there adds
/// none either: the files stand as if it were not withheld ([`Zones::as_configured`]).
///
/// The stub zones `stubs` are checked against the zones here too ([`zone::Stubs::check_against`]),
/// on every set as it is served: an update that removes the cut above a stub is refused, and one
/// that adds a cut lets a revision add a stub at it.
pub fn check_zones(
    root: &Path,
    node: Option<&Node>,
    server: &Server,
    zones: &Zones,
    stubs: &zone::Stubs,
) -> Result<(), ConfigError> {
    zones_read_as(root, node, server, zones, stubs, Cuts::AsPassed)
}

/// [`check_zones`], with the cuts of the zones found as `cuts` says.
fn zones_read_as(
    root: &Path,
    node: Option<&Node>,
    server: &Server,
    zones: &Zones,
    stubs: &zone::Stubs,
    cuts: Cuts,
) -> Result<(), ConfigError> {
    let configured = zones.as_configured();
    let zones = configured.as_ref();
    no_forward_lands_in_a_zone(root, server, zones, cuts)?;
    stubs
        .check_against(zones)
        .map_err(|error| crate::zones::stub_set_refused(root, &error))?;
    every_stub_has_a_way_in(root, server, zones, stubs)?;
    no_negative_anchor_lands_where_nothing_validates(root, server, zones)?;
    every_aname_target_has_a_route(root, server, zones)?;
    no_aname_target_is_narrower_than_its_owner(root, server, zones)?;
    match node {
        Some(node) => no_private_aname_route_serves_a_wider_owner(root, node, server, zones, stubs),
        None => Ok(()),
    }
}

/// What the write path knows of the place of the telemetry store that the running revision asks
/// for, which [`telemetry_memory_holds_log`] compares the revision with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningPlace {
    /// No revision runs: there is no place to compare with.
    NoRevision,
    /// A revision runs, and its `node.toml` does not read, so its place is not known.
    Unknown,
    /// The place that the `node.toml` of the running revision asks for.
    Asked(
        tadoru_core::query_log_settings::Storage,
        tadoru_core::query_log_settings::Room,
    ),
}

/// The least room of a store in memory, judged on the node where a change moves the place that
/// `node` asks for.
///
/// A change of `telemetry_memory_mib` under
/// [`tadoru_core::query_log_settings::Room::LEAST_IN_MEMORY`] is refused in either storage, and so
/// is a change to memory that keeps such a room. A place that the change keeps passes, so a
/// `node.toml` that holds a smaller room already still takes a change of another setting. So does a
/// running place that is not known, because a place not known is not a place that changed. The
/// parse of `node.toml` keeps its wider range, so a stored file with a smaller room still loads
/// and runs: on the disk the room does nothing, and in memory the start turns the query log off
/// while DNS answers.
///
/// The check reads the place that the revision asks for, never the place where the store runs, so a
/// revision that waits for a restart is judged as the next start runs it. It is not part of
/// [`check`], which every start and the recovery run, for the reason above.
///
/// The refusal names `telemetry_memory_mib` where the change moved the room or no revision runs,
/// and `telemetry_storage` where it moved the storage to memory alone.
pub fn telemetry_memory_holds_log(
    root: &Path,
    running: RunningPlace,
    node: &Node,
) -> Result<(), ConfigError> {
    use tadoru_core::query_log_settings::{Room, Storage};
    let (storage, room) = (node.telemetry_storage(), node.telemetry_memory_mib());
    let least = Room::LEAST_IN_MEMORY;
    if room.mib() >= least {
        return Ok(());
    }
    let setting = match running {
        RunningPlace::Unknown => return Ok(()),
        RunningPlace::Asked(_, had) if had != room => "telemetry_memory_mib",
        RunningPlace::Asked(was, _) if was != storage && storage == Storage::Memory => {
            "telemetry_storage"
        }
        RunningPlace::Asked(..) => return Ok(()),
        RunningPlace::NoRevision => "telemetry_memory_mib",
    };
    let mib = room.mib();
    let default = Room::DEFAULT.mib();
    // The ways out, each one that the write path then takes. A key that a `PATCH` leaves out keeps
    // its value, so the default comes back by a `null`. The room that runs is a way out only where
    // the same change with that room passes: a room of the least or more, a storage that stays, or
    // a change to the disk.
    let keep = match running {
        RunningPlace::Asked(was, had)
            if had.mib() >= least || was == storage || storage == Storage::Disk =>
        {
            ", keep the room that runs,"
        }
        _ => ",",
    };
    let problem = match (setting, storage) {
        ("telemetry_storage", _) => format!(
            "a query log in memory needs telemetry_memory_mib of {least} MiB or more, and this \
             change moves the query log to memory with {mib} MiB. Raise telemetry_memory_mib to \
             {least} MiB or more in the same change, or keep telemetry_storage = \"disk\""
        ),
        (_, Storage::Memory) => format!(
            "a query log in memory needs telemetry_memory_mib of {least} MiB or more, and this \
             change asks for {mib} MiB. Raise it to {least} MiB or more{keep} or remove it (null \
             in a PATCH) for the default of {default} MiB"
        ),
        (_, Storage::Disk) => format!(
            "a change of telemetry_memory_mib takes {least} to {most} MiB, and this change asks \
             for {mib} MiB. Raise it to {least} MiB or more{keep} or remove it (null in a PATCH) \
             for the default of {default} MiB",
            most = Room::MOST,
        ),
    };
    Err(ConfigError::invalid(&root.join(crate::node::FILE), setting, problem).from_its_file())
}

/// Check `server.toml` against the stub zones of the set.
///
/// Apart from [`check_zones`], because these checks read `server.toml` and the stubs alone, and
/// no update changes either.
pub fn check_stubs(root: &Path, server: &Server, stubs: &zone::Stubs) -> Result<(), ConfigError> {
    no_forward_at_the_apex_of_a_stub(root, server, stubs)
}

/// A static stub that is on, with no server that this server can ask, is refused: the stub would
/// answer SERVFAIL for every name. Review found such stubs accepted. A server counts as a way in
/// where:
///
/// - it is inside the stub and `records.zone` gives it an address in a family that `server.toml`
///   uses, IPv4 alone where `ipv6` is off;
/// - it is outside the stub, the server recurses or forwards to an upstream, and the route of its
///   name gives an address, as the walk of the stub finds it: a name under a
///   `[[forward]]` or another stub, or of the ordinary route, counts, and a name under a zone of
///   this server counts where the zone holds an address for it in a family in use, its glue at a
///   cut included.
///
/// A server outside the stub gets no address without an ordinary route, because the walk then has
/// nothing to look it up with. A stopped zone counts as a way, because its files can lack what its
/// journal holds, so stopping a zone adds no refusal.
fn every_stub_has_a_way_in(
    root: &Path,
    server: &Server,
    zones: &Zones,
    stubs: &zone::Stubs,
) -> Result<(), ConfigError> {
    use dns_proto::RecordType;
    let ordinary = match server.resolving() {
        crate::Resolving::Recurse => true,
        crate::Resolving::Forward(list) => !list.is_empty(),
    };
    let families: &[RecordType] = match server.ipv6() {
        crate::Ipv6::Disabled => &[RecordType::A],
        crate::Ipv6::Enabled | crate::Ipv6::Preferred => &[RecordType::A, RecordType::AAAA],
    };
    let in_use = |address: &std::net::IpAddr| match address {
        std::net::IpAddr::V4(_) => true,
        std::net::IpAddr::V6(_) => families.contains(&RecordType::AAAA),
    };
    for stub in stubs.iter().filter(|stub| stub.enabled()) {
        let zone::StubSource::Static(servers) = stub.source() else {
            continue;
        };
        let way =
            servers
                .servers()
                .iter()
                .any(|named| match named.name().is_subdomain_of(stub.apex()) {
                    true => named.addresses().iter().any(in_use),
                    false => ordinary && reached(server, zones, stubs, named.name(), families),
                });
        if !way {
            return Err(ConfigError::invalid(
                &root
                    .join(crate::zones::DIR)
                    .join(stub.id().as_str())
                    .join(crate::zones::RECORDS),
                "zones",
                format!(
                    "names no server of the stub zone {} that this server can ask. A server inside \
                     the zone needs an address of a family that `server.toml` uses, and a server \
                     outside it needs recursion or an upstream, and an address in the zone of this \
                     server that holds its name. Write such an address, or give the server a way \
                     to one",
                    stub.id()
                ),
            ));
        }
    }
    Ok(())
}

/// Whether the route of `name`, a server of a stub named outside it, gives an address of one of
/// `families`, in the order of the query path: a zone of an operator, and below a cut of it a stub
/// or a forward, then a zone of this build at or below the cut, then the glue; else a stub or a
/// forward, then a zone of this build, then the ordinary route. A stub or a forward routes the
/// name, and so does the ordinary route. A zone counts where it holds an address.
fn reached(
    server: &Server,
    zones: &Zones,
    stubs: &zone::Stubs,
    name: &dns_proto::Name<'_>,
    families: &[dns_proto::RecordType],
) -> bool {
    use dns_proto::RecordType;
    // The stub or the forward of the longest apex, as `Policy::elsewhere` picks it. A forward gives
    // the address. A stub gives it only where its own walk can start with no route of a private
    // name, because the walk of a stub that a server of another stub is named under takes none.
    // Review found two stubs named under each other accepted.
    let stub = stubs.covering(name);
    let forward = server
        .forwards()
        .iter()
        .filter(|forward| name.is_subdomain_of(forward.suffix()))
        .max_by_key(|forward| forward.suffix().label_count());
    let elsewhere = match (stub, forward) {
        (Some(stub), Some(forward)) if !stub.apex().is_subdomain_of(forward.suffix()) => Some(true),
        (Some(stub), _) => Some(asked_directly(server, zones, stubs, stub, families)),
        (None, Some(_)) => Some(true),
        (None, None) => None,
    };
    let addressed = |zone: &zone::Zone| {
        zone.stopped().is_some()
            || families.iter().any(|rtype| {
                let sendable = |record: &dns_proto::Record<'_>| match record.rdata {
                    dns_proto::RData::A(address) => {
                        dns_proto::ip_net::sendable(std::net::IpAddr::V4(address))
                    }
                    dns_proto::RData::Aaaa(address) => {
                        dns_proto::ip_net::sendable(std::net::IpAddr::V6(address))
                    }
                    _ => false,
                };
                match zone.look_up(name, *rtype) {
                    zone::Found::Data(records) => records.iter().any(sendable),
                    zone::Found::Made(records) => records.iter().any(sendable),
                    zone::Found::Referral(cut) => cut
                        .glue()
                        .chain(cut.sibling_glue())
                        .filter(|record| record.name == *name && record.record_type() == *rtype)
                        .any(sendable),
                    _ => false,
                }
            })
    };
    if zone::under_resolver_arpa(name)
        && let Some(built) = zones.covering_in(name, zone::Origin::BuiltIn)
    {
        return addressed(built);
    }
    if let Some(zone) = zones.covering_in(name, zone::Origin::Operator) {
        if zone.stopped().is_some() {
            return true;
        }
        let zone::Found::Referral(cut) = zone.look_up(name, RecordType::A) else {
            return addressed(zone);
        };
        if let Some(way) = elsewhere {
            return way;
        }
        return match zones
            .covering_in(name, zone::Origin::BuiltIn)
            .filter(|built| built.apex().is_subdomain_of(cut.name()))
        {
            Some(built) => addressed(built),
            None => addressed(zone),
        };
    }
    if let Some(way) = elsewhere {
        return way;
    }
    zones
        .covering_in(name, zone::Origin::BuiltIn)
        .is_none_or(addressed)
}

/// Whether the walk of `stub` can start with no route of a private name, as the walk of a stub
/// that a server of another stub is named under does: a server inside it with an address of one of
/// `families`, or a server outside it whose name is under no private name of this server, with an
/// ordinary route to look it up. A learned stub counts, because its servers come with each refresh.
fn asked_directly(
    server: &Server,
    zones: &Zones,
    stubs: &zone::Stubs,
    stub: &zone::StubZone,
    families: &[dns_proto::RecordType],
) -> bool {
    let zone::StubSource::Static(servers) = stub.source() else {
        return true;
    };
    let ordinary = match server.resolving() {
        crate::Resolving::Recurse => true,
        crate::Resolving::Forward(list) => !list.is_empty(),
    };
    let in_use = |address: &std::net::IpAddr| match address {
        std::net::IpAddr::V4(_) => true,
        std::net::IpAddr::V6(_) => families.contains(&dns_proto::RecordType::AAAA),
    };
    let private = |name: &dns_proto::Name<'_>| {
        zones
            .iter()
            .any(|zone| zone.enabled() && name.is_subdomain_of(zone.apex()))
            || server
                .forwards()
                .iter()
                .any(|forward| name.is_subdomain_of(forward.suffix()))
            || stubs
                .iter()
                .any(|other| other.enabled() && name.is_subdomain_of(other.apex()))
    };
    servers
        .servers()
        .iter()
        .any(|named| match named.name().is_subdomain_of(stub.apex()) {
            true => named.addresses().iter().any(in_use),
            false => ordinary && !private(named.name()),
        })
}

/// A `[[forward]]` whose suffix is the apex of a stub zone that is on is refused: the two would
/// both answer one name. A forward inside a stub, or a stub inside a forward, is not, because the
/// longest apex wins. A stub that is off
/// hides no name, so it does not count. The refusal names `server.toml`, as the refusal of a
/// forward at a zone does, and the text names the stub.
fn no_forward_at_the_apex_of_a_stub(
    root: &Path,
    server: &Server,
    stubs: &zone::Stubs,
) -> Result<(), ConfigError> {
    for (at, forward) in server.forwards().iter().enumerate() {
        let Some(stub) = stubs
            .iter()
            .find(|stub| stub.enabled() && stub.apex() == forward.suffix())
        else {
            continue;
        };
        return Err(ConfigError::invalid(
            &root.join(crate::server::FILE),
            &format!("forward[{at}].suffix"),
            format!(
                "is the name of the stub zone {}. A forward and a stub cannot both answer one \
                 name. Delete the forward, or turn the stub off",
                stub.id()
            ),
        ));
    }
    Ok(())
}

/// A `[[forward]]` that points at one of this node's own listeners is refused.
///
/// Not from [`check`], and that is the whole point of a separate function. `server.toml` is shared
/// and every node runs the same copy, while `listen` is node-local.
/// A generation cannot be refused for naming an address that is
/// this node's own, because the next node's listeners are different. So this runs in the preflight
/// that binds what a new generation needs, before the generation becomes current on this node.
///
/// The comparison is the whole endpoint, the address and the port. `127.0.0.1:5300` and
/// `127.0.0.1:53` are two servers on one machine, and only one of them is this one.
///
/// It reads both lists. `forwarders` is where every name no zone and no suffix covers goes, so an
/// entry of this node's own is the same loop with more traffic through it: every unanswerable query
/// re-enters this server and amplifies itself. Review found the check reading `[[forward]]` alone.
///
/// What this cannot catch is a loop with one end elsewhere: a router that forwards the suffix back
/// here, or a rule that rewrites the destination. The log says the forward timed out, and
/// `docs/server/troubleshooting.md` says to look at the router.
pub fn no_forward_points_here(
    root: &Path,
    server: &Server,
    node: &crate::node::Node,
) -> Result<(), ConfigError> {
    use tadoru_core::ListenEntry;
    let mine: Vec<(std::net::IpAddr, u16, u32)> = node
        .listen()
        .iter()
        .map(ListenEntry::address)
        .map(endpoint)
        .collect();
    // An encrypted destination reaches the listener of its own transport: TLS reaches
    // `tls_listen`, HTTPS reaches `https_listen` over TCP, QUIC reaches `quic_listen`, and HTTP/3
    // reaches `http3_listen` over UDP. An `h3://` entry does not meet `https_listen`, which is TCP,
    // nor `quic_listen`, whose ALPN is `doq`. Each also meets `listen`, which is an address of
    // this machine. The root hints and a plain destination,
    // or `tcp://`, of `forwarders` or of `[[forward]]`, are plain, and an encrypted listener does
    // not answer them, so they meet `listen` alone, which takes TCP too.
    let with = |extra: &[ListenEntry]| -> Vec<(std::net::IpAddr, u16, u32)> {
        node.listen()
            .iter()
            .chain(extra)
            .map(ListenEntry::address)
            .map(endpoint)
            .collect()
    };
    let tls = with(node.tls_listen());
    let https = with(node.https_listen());
    let quic = with(node.quic_listen());
    let http3 = with(node.http3_listen());
    // The first socket of `forwarder` that a listener of its transport on this machine holds.
    let loops = |forwarder: &tadoru_core::Forwarder| -> Option<std::net::SocketAddr> {
        let (sockets, listeners): (Vec<std::net::SocketAddr>, _) = match forwarder {
            tadoru_core::Forwarder::Plain(address) | tadoru_core::Forwarder::Tcp(address) => {
                (vec![*address], &mine)
            }
            tadoru_core::Forwarder::Encrypted(entry) => (
                entry.sockets().collect(),
                match entry.protocol() {
                    tadoru_core::Encryption::Tls => &tls,
                    tadoru_core::Encryption::Https { .. } => &https,
                    tadoru_core::Encryption::Quic => &quic,
                    tadoru_core::Encryption::Http3 { .. } => &http3,
                },
            ),
        };
        sockets
            .into_iter()
            .find(|socket| listeners.contains(&endpoint(*socket)))
    };
    for (at, forwarder) in server.forwarders().iter().enumerate() {
        let Some(destination) = loops(forwarder) else {
            continue;
        };
        return Err(ConfigError::invalid(
            &root.join(crate::server::FILE),
            &format!("forwarders[{at}]"),
            format!(
                "names {destination}, which is this server's own listener. Every name no zone \
                 holds comes back here and waits for itself. Name the resolver that answers for \
                 this network, or empty the list to answer nothing but your own names"
            ),
        ));
    }
    // A root hint of the operator's own is asked on port 53, and one that is this server's own
    // listener is the same loop: priming asks this server for the root, and this server asks
    // itself. The built-in list names the root's operator's servers, and no node of this build is
    // one of them. Found by review.
    for (at, hint) in server.root_hints().unwrap_or_default().iter().enumerate() {
        let asked = std::net::SocketAddr::new(*hint, 53);
        if !mine.contains(&endpoint(asked)) {
            continue;
        }
        return Err(ConfigError::invalid(
            &root.join(crate::server::FILE),
            &format!("root_hints[{at}]"),
            format!(
                "names {hint}, and this server listens on {asked}. Priming would ask this server \
                 for the root, and this server would ask itself. Name the root's own servers"
            ),
        ));
    }
    for (at, forward) in server.forwards().iter().enumerate() {
        let Some(mine) = forward.to().find_map(loops) else {
            continue;
        };
        return Err(ConfigError::invalid(
            &root.join(crate::server::FILE),
            &format!("forward[{at}].to"),
            format!(
                "names {mine}, which is this server's own listener. A query for {} comes back \
                 here and waits for itself. Name the resolver that holds those names, or delete \
                 the entry",
                forward.suffix()
            ),
        ));
    }
    Ok(())
}

/// The zones that take the record of each name of `acme_names`, where `acme_challenge` is
/// `dns-01`.
///
/// The record of a name stands at `_acme-challenge.` and the name, a wildcard without its `*.`. The
/// zone of an operator that answers that owner on the query path takes it. Where the owner is a
/// CNAME, the record goes to the target, which such a zone must answer too, because the authority
/// follows the alias. Each zone on that way is refused where the authority could not read the
/// record, or where the server could not write it: turned off, answered by a built-in zone ahead
/// of it, split by `$INCLUDE`, narrowed by `query_from`, an owner at or below a cut or below a
/// DNAME, and an owner that holds data of another type than TXT.
///
/// Not from [`check`], for the reason of [`no_forward_points_here`]: `node.toml` is the file of one
/// node, and every node runs the same generation. So the preflight runs this, on the zones of the
/// snapshot that is about to be served.
pub fn acme_dns01(
    root: &Path,
    server: &Server,
    node: &crate::node::Node,
    zones: &Zones,
) -> Result<(), ConfigError> {
    acme_dns01_with(root, server, node, Dns01Zones::alone(zones))
}

/// [`acme_dns01`] over `zones`, where its secondaries and its catalog zones take no record
/// either: each keeps no journal, so the server writes no record into it. The preflight gives the
/// zones of its snapshot.
pub fn acme_dns01_with(
    root: &Path,
    server: &Server,
    node: &crate::node::Node,
    zones: Dns01Zones<'_>,
) -> Result<(), ConfigError> {
    let Dns01Zones { zones, no_journal } = zones;
    let Some(acme) = node.acme() else {
        return Ok(());
    };
    if !matches!(acme.challenge(), crate::AcmeChallenge::Dns01 { .. }) {
        return Ok(());
    }
    let file = root.join(crate::node::FILE);
    let refuse = |name: &str, why: Dns01Unplaced| {
        ConfigError::invalid(&file, "acme_names", format!("{name:?} {why}"))
    };
    for name in acme.names() {
        // The kind of the zone first, which the rule of the name servers does not change.
        dns01_place(server, zones, name, Routes::NotAsked)
            .and_then(|(zone, owner)| no_journal.takes(zone, owner))
            .and_then(|_| dns01_place(server, zones, name, Routes::Asked))
            .map_err(|why| refuse(name, why))?;
    }
    Ok(())
}

/// The zones of a revision in which a record of a challenge can have its place, and the ids of
/// those that keep no journal ([`NoJournal`]).
#[derive(Debug, Clone, Copy)]
pub struct Dns01Zones<'a> {
    zones: &'a Zones,
    no_journal: NoJournal<'a>,
}

impl<'a> Dns01Zones<'a> {
    /// The zones of `snapshot`, with the ids of its secondaries and its catalog zones.
    pub fn of(snapshot: &'a crate::Snapshot) -> Self {
        Self {
            zones: &snapshot.zones,
            no_journal: NoJournal::of(snapshot),
        }
    }

    /// `zones`, with no zone kept apart.
    pub fn alone(zones: &'a Zones) -> Self {
        Self {
            zones,
            no_journal: NoJournal::default(),
        }
    }
}

/// The ids of the zones of a revision that keep no journal, the secondaries and the catalog zones,
/// in which a record of a challenge has no place. Empty by default.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoJournal<'a> {
    secondaries: Option<&'a std::collections::HashSet<zone::ZoneId>>,
    catalogs: Option<&'a std::collections::HashSet<zone::ZoneId>>,
}

impl<'a> NoJournal<'a> {
    /// The zones of `snapshot` that keep no journal.
    pub fn of(snapshot: &'a crate::Snapshot) -> Self {
        Self {
            secondaries: Some(&snapshot.secondaries),
            catalogs: Some(&snapshot.catalogs),
        }
    }

    /// The place `owner` of `zone`, which [`dns01_place`] gave, where `zone` keeps a journal, or
    /// why it takes no record of a challenge.
    pub fn takes<'z>(
        self,
        zone: &'z zone::Zone,
        owner: dns_proto::Name<'static>,
    ) -> Result<(&'z zone::Zone, dns_proto::Name<'static>), Dns01Unplaced> {
        let held = |ids: Option<&std::collections::HashSet<zone::ZoneId>>| {
            ids.is_some_and(|ids| ids.contains(zone.id()))
        };
        let why = if held(self.catalogs) {
            "is a catalog zone, whose records the server builds, so it takes no record of a \
             challenge"
        } else if held(self.secondaries) {
            "is a secondary zone, whose records come from its primaries, so it takes no record of \
             a challenge"
        } else {
            return Ok((zone, owner));
        };
        Err(Dns01Unplaced::OwnerUntaken {
            owner,
            zone: zone.id().clone(),
            why: String::from(why),
        })
    }
}

/// The lifetime of the record of a dns-01 challenge, in seconds. A resolver of the authority holds a
/// value no longer than this.
pub const DNS01_LIFETIME: u32 = 60;

/// Whether [`dns01_place`] reads the rule of the name servers as well. The preflight asks it, and
/// the add of the applier, which the wait follows, does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Routes {
    Asked,
    NotAsked,
}

/// Where the record of dns-01 for `name` goes: the zone that takes it, and its owner, the target
/// of a CNAME at `_acme-challenge.<name>` where there is one. Or why it cannot go anywhere, whose
/// words follow the quoted name. The preflight and the add of a record call this one function.
/// The TXT set at the owner keeps one lifetime, so a set of another lifetime than
/// [`DNS01_LIFETIME`] cannot take the record.
pub fn dns01_place<'z>(
    server: &Server,
    zones: &'z Zones,
    name: &str,
    routes: Routes,
) -> Result<(&'z zone::Zone, dns_proto::Name<'static>), Dns01Unplaced> {
    let base = name.strip_prefix("*.").unwrap_or(name);
    let Some(owner) = dns_proto::Name::from_text(&format!("_acme-challenge.{base}")) else {
        return Err(Dns01Unplaced::TooLong);
    };
    let owner = owner.into_owned();
    let zone = match answering(zones, &owner) {
        Ok(zone) => zone,
        Err(cause) => return Err(Dns01Unplaced::OwnerUnanswered { owner, cause }),
    };
    let alias =
        takes(server, zones, zone, &owner, routes).map_err(|why| Dns01Unplaced::OwnerUntaken {
            owner: owner.clone(),
            zone: zone.id().clone(),
            why,
        })?;
    let Some(target) = alias else {
        return kept_lifetime(zone, owner);
    };
    let target = target.clone().into_owned();
    let to = match answering(zones, &target) {
        Ok(to) => to,
        Err(cause) => {
            return Err(Dns01Unplaced::TargetUnanswered {
                owner,
                target,
                cause,
            });
        }
    };
    match takes(server, zones, to, &target, routes) {
        Ok(None) => kept_lifetime(to, target),
        Ok(Some(_)) => Err(Dns01Unplaced::TargetAliased {
            owner,
            target,
            zone: to.id().clone(),
        }),
        Err(why) => Err(Dns01Unplaced::TargetUntaken {
            owner,
            target,
            zone: to.id().clone(),
            why,
        }),
    }
}

/// Why the record of dns-01 for a name has no place. `Display` gives the words that follow the
/// quoted name in a refusal of the preflight and of the add of a record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Dns01Unplaced {
    /// `_acme-challenge.` and the name are longer than a name can be.
    TooLong,
    /// No zone of an operator answers the owner on the query path.
    OwnerUnanswered {
        owner: dns_proto::Name<'static>,
        cause: Dns01Unanswered,
    },
    /// The zone that answers the owner cannot take the record there, for this reason in words.
    OwnerUntaken {
        owner: dns_proto::Name<'static>,
        zone: zone::ZoneId,
        why: String,
    },
    /// The owner is a CNAME to `target`, and no zone of an operator answers the target.
    TargetUnanswered {
        owner: dns_proto::Name<'static>,
        target: dns_proto::Name<'static>,
        cause: Dns01Unanswered,
    },
    /// The owner is a CNAME to `target`, and the zone that answers the target cannot take the
    /// record there, for this reason in words.
    TargetUntaken {
        owner: dns_proto::Name<'static>,
        target: dns_proto::Name<'static>,
        zone: zone::ZoneId,
        why: String,
    },
    /// The owner is a CNAME to `target`, and the zone of the target holds a CNAME at the target
    /// too.
    TargetAliased {
        owner: dns_proto::Name<'static>,
        target: dns_proto::Name<'static>,
        zone: zone::ZoneId,
    },
    /// The TXT set at `at`, the owner or the target of its alias, has a lifetime of `seconds`,
    /// which is not [`DNS01_LIFETIME`].
    Lifetime {
        at: dns_proto::Name<'static>,
        zone: zone::ZoneId,
        seconds: u32,
    },
}

/// Why no zone of an operator answers a name of dns-01 on the query path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dns01Unanswered {
    /// No zone of an operator is at or above the name.
    Nowhere,
    /// The zone of an operator with the longest apex above the name is turned off.
    TurnedOff { zone: zone::ZoneId },
    /// The built-in zone at `apex` answers the name ahead of every zone of an operator, as the one
    /// of `resolver.arpa` does.
    BuiltIn { apex: dns_proto::Name<'static> },
}

impl Dns01Unanswered {
    /// What the refusal says of `name` where a zone turned off or a built-in zone is the cause.
    /// [`Dns01Unanswered::Nowhere`] is said by the caller, which knows whether the name is the
    /// owner or the target of an alias.
    fn said(
        &self,
        f: &mut std::fmt::Formatter<'_>,
        name: &dns_proto::Name<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::Nowhere => write!(f, "{name} is in no zone of this server"),
            Self::TurnedOff { zone } => write!(
                f,
                "is in the zone {zone}, which is turned off. A zone turned off answers nothing, so \
                 turn it on or let another zone hold {name}"
            ),
            Self::BuiltIn { apex } => write!(
                f,
                "is answered by the built-in zone {apex} of this server at {name}, ahead of every \
                 zone of yours. The record would never be seen"
            ),
        }
    }
}

impl std::fmt::Display for Dns01Unplaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong => {
                f.write_str("is too long for the name of its record, _acme-challenge. and the name")
            }
            Self::OwnerUnanswered {
                owner,
                cause: Dns01Unanswered::Nowhere,
            } => write!(
                f,
                "has its record at {owner}, which is in no zone of this server. Add a zone that \
                 holds it, or set another acme_challenge"
            ),
            Self::OwnerUnanswered { owner, cause } => cause.said(f, owner),
            Self::OwnerUntaken { owner, zone, why } => {
                write!(f, "has its record at {owner}, and the zone {zone} {why}")
            }
            Self::TargetUnanswered {
                owner,
                target,
                cause: Dns01Unanswered::Nowhere,
            } => write!(
                f,
                "has its record at {owner}, a CNAME to {target}, and no zone of this server holds \
                 the target. The server writes the record at the target, so a zone of yours must \
                 hold it"
            ),
            Self::TargetUnanswered {
                owner,
                target,
                cause,
            } => {
                write!(
                    f,
                    "has its record at {owner}, a CNAME to {target}. The target "
                )?;
                cause.said(f, target)
            }
            Self::TargetUntaken {
                owner,
                target,
                zone,
                why,
            } => write!(
                f,
                "has its record at {owner}, a CNAME to {target}, and the zone {zone} {why}"
            ),
            Self::TargetAliased {
                owner,
                target,
                zone,
            } => write!(
                f,
                "has its record at {owner}, a CNAME to {target}, and the zone {zone} holds a CNAME \
                 at {target} as well. Point the alias at the name that takes the record"
            ),
            Self::Lifetime { at, zone, seconds } => write!(
                f,
                "has its record at {at}, where the TXT set of the zone {zone} has a lifetime of \
                 {seconds} seconds. The record of a challenge has {DNS01_LIFETIME}, and a set \
                 keeps one lifetime, so give the set {DNS01_LIFETIME} seconds or point the \
                 challenge elsewhere with a CNAME"
            ),
        }
    }
}

/// `zone` and `owner`, where the TXT set that `zone` holds at `owner` has the lifetime of the record
/// of a challenge, or where it holds none. A set keeps one lifetime, so an add to a set of another
/// would change every record of it. A wildcard does not count, because the record makes
/// the owner a name of its own.
fn kept_lifetime<'z>(
    zone: &'z zone::Zone,
    owner: dns_proto::Name<'static>,
) -> Result<(&'z zone::Zone, dns_proto::Name<'static>), Dns01Unplaced> {
    if let zone::Found::Data(set) = zone.look_up(&owner, dns_proto::RecordType::TXT)
        && let Some(held) = set.iter().find(|held| held.ttl.seconds() != DNS01_LIFETIME)
    {
        return Err(Dns01Unplaced::Lifetime {
            at: owner,
            zone: zone.id().clone(),
            seconds: held.ttl.seconds(),
        });
    }
    Ok((zone, owner))
}

/// The zone of an operator that answers `name` on the query path, or why none does.
///
/// The query path decides, so a zone turned off below an enabled zone leaves the name to the zone
/// above, as a query does. Where no zone of an operator answers, the one with the longest apex
/// above the name, turned off or not, says why. Review found the first version refusing a name that
/// the zone above answers.
fn answering<'z>(
    zones: &'z Zones,
    name: &dns_proto::Name<'_>,
) -> Result<&'z zone::Zone, Dns01Unanswered> {
    match zones.covering_query(name) {
        Some(served) if served.origin() == zone::Origin::Operator => return Ok(served),
        // The built-in zone of `resolver.arpa` answers ahead of every zone of an operator, and the
        // refusal names it, whatever zone of an operator is above. Review found the first version
        // saying no zone or a zone turned off there.
        Some(served) if zone::under_resolver_arpa(name) => {
            return Err(Dns01Unanswered::BuiltIn {
                apex: served.apex().clone().into_owned(),
            });
        }
        _ => {}
    }
    match holding(zones, name) {
        Some(zone) if !zone.enabled() => Err(Dns01Unanswered::TurnedOff {
            zone: zone.id().clone(),
        }),
        _ => Err(Dns01Unanswered::Nowhere),
    }
}

/// Whether `zone` can take the record of dns-01 at `owner`: the target where the owner is a CNAME,
/// `None` where the record goes at the owner, or why the zone cannot take it.
///
/// An owner that holds TXT records takes one more, because the record is added to the set. A
/// wildcard that answers the owner passes too: the record makes the owner a name of its own, and
/// the wildcard no longer answers it. The same holds for a wildcard CNAME, so that is no alias.
fn takes<'z>(
    server: &Server,
    zones: &Zones,
    zone: &'z zone::Zone,
    owner: &dns_proto::Name<'_>,
    routes: Routes,
) -> Result<Option<&'z dns_proto::Name<'static>>, String> {
    use dns_proto::RecordType;
    if zone.split() {
        return Err(String::from(
            "is split by $INCLUDE, and the server cannot write a record into a zone of several \
             files",
        ));
    }
    let list = zone
        .overrides()
        .query_from()
        .unwrap_or(server.zone_defaults().query_from());
    if !answers_everybody(list) {
        return Err(String::from(
            "answers only the networks of its query_from, and the authority asks from the \
             internet. Write query_from = [\"0.0.0.0/0\", \"::/0\"] in its zone.toml",
        ));
    }
    let alias = match zone.look_up(owner, RecordType::TXT) {
        zone::Found::Referral(cut) => {
            return Err(format!(
                "hands {} to other servers, so it holds nothing at {owner}",
                cut.name()
            ));
        }
        zone::Found::Rewritten { dname, .. } | zone::Found::TooLong(dname) => {
            return Err(format!(
                "maps every name below {} with a DNAME, so it holds nothing at {owner}",
                dname.name
            ));
        }
        zone::Found::Alias(record) => match &record.rdata {
            dns_proto::RData::Cname(target) => Some(target),
            _ => None,
        },
        _ => None,
    };
    if alias.is_none() {
        let held = match zone.look_up(owner, RecordType::ANY) {
            zone::Found::Data(records) => records,
            // A wildcard ANAME passes, as a wildcard CNAME does: the record makes the owner a name
            // of its own. Found by review.
            zone::Found::Flattened {
                owner: flattened, ..
            } if flattened == owner => {
                return Err(format!(
                    "holds an ANAME at {owner}. The name of the challenge holds TXT records \
                     alone, so move the ANAME or point the challenge elsewhere with a CNAME"
                ));
            }
            _ => &[],
        };
        // The apex of a zone of its own for the challenge holds the SOA and the NS set as well.
        let at_apex = owner == zone.apex();
        let other = held
            .iter()
            .chain(
                zone.turned_off()
                    .iter()
                    .filter(|record| record.name == *owner),
            )
            .find(|record| match record.record_type() {
                RecordType::TXT => false,
                RecordType::SOA | RecordType::NS => !at_apex,
                _ => true,
            });
        if let Some(record) = other {
            let off = if held.contains(record) {
                ""
            } else {
                " turned off"
            };
            return Err(format!(
                "holds a record of type {}{off} at {owner}. The name of the challenge holds TXT \
                 records alone, so move that record or point the challenge elsewhere with a \
                 CNAME",
                record.record_type()
            ));
        }
    }
    if routes == Routes::Asked
        && let Some(why) = unreachable_server(server, zones, zone)
    {
        return Err(why);
    }
    Ok(alias)
}

/// Why the server cannot reach a name server of `zone`, or `None` where it can. The wait asks each
/// name server for the record, and finds its address the ordinary way. A server that recurses or
/// forwards finds any address. One that does neither follows the query path for the A and the AAAA
/// question of the name of the server: a zone of an operator first, then a `[[forward]]`, then a
/// built-in zone. An A or AAAA record of that zone, or one that a wildcard makes, is an address. Any
/// other answer of a zone of an operator is none, apart from a referral, which goes on to a
/// `[[forward]]` at or below the cut. A built-in zone that answers first, such as the one of
/// `resolver.arpa`, holds no address of a server. Review found a forward counted where a local zone
/// answers the name first.
fn unreachable_server(server: &Server, zones: &Zones, zone: &zone::Zone) -> Option<String> {
    use dns_proto::RecordType;
    let routed = match server.resolving() {
        crate::Resolving::Recurse => true,
        crate::Resolving::Forward(list) => !list.is_empty(),
    };
    if routed {
        return None;
    }
    let zone::Found::Data(servers) = zone.look_up(zone.apex(), RecordType::NS) else {
        return None;
    };
    // A forward that covers `name`, and where `floor` is a cut, one at or below it. A forward above
    // the cut sends no query past it, because the zone answers the referral first. Found by review.
    let forwarded = |name: &dns_proto::Name<'_>, floor: Option<&dns_proto::Name<'_>>| {
        server.forwards().iter().any(|forward| {
            name.is_subdomain_of(forward.suffix())
                && floor.is_none_or(|cut| forward.suffix().is_subdomain_of(cut))
        })
    };
    let addressed = |name: &dns_proto::Name<'_>, rtype: RecordType| match zones.covering_query(name)
    {
        Some(holder) if holder.origin() == zone::Origin::Operator => {
            match holder.look_up(name, rtype) {
                zone::Found::Data(_) | zone::Found::Made(_) => true,
                zone::Found::Referral(cut) => forwarded(name, Some(cut.name())),
                _ => false,
            }
        }
        Some(_) if zone::under_resolver_arpa(name) => false,
        _ => forwarded(name, None),
    };
    servers.iter().find_map(|record| {
        let dns_proto::RData::Ns(name) = &record.rdata else {
            return None;
        };
        let found = [RecordType::A, RecordType::AAAA]
            .into_iter()
            .any(|rtype| addressed(name, rtype));
        (!found).then(|| {
            format!(
                "names the name server {name}, and with no forwarders and no recursion the \
                 server finds no address for it. Give it an address in a zone of yours, add a \
                 [[forward]] for it, or set forwarders"
            )
        })
    })
}

/// The zone of an operator with the longest apex at or above `name`, turned off or not. The lookups
/// of a set pass over a zone turned off, and a refusal has to name it. Only a refusal reads this.
fn holding<'z>(zones: &'z Zones, name: &dns_proto::Name<'_>) -> Option<&'z zone::Zone> {
    zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator && name.is_subdomain_of(zone.apex()))
        .max_by_key(|zone| zone.apex().labels().count())
}

/// Whether `list` holds every IPv4 address and every IPv6 address.
fn answers_everybody(list: &[dns_proto::IpNet]) -> bool {
    [true, false].into_iter().all(|v4| {
        list.iter()
            .any(|net| net.prefix() == 0 && net.address().is_ipv4() == v4)
    })
}

/// One endpoint as what decides which socket it names: the address, the port, and the scope where
/// the scope is part of the address.
///
/// `SocketAddr` equality reads more than that, so two spellings of one endpoint compare unequal.
/// A `SocketAddrV6` carries a scope id and a flow label, so `[::1%7]:5300` and `[::1]:5300` are two
/// values for one socket. And `[::ffff:127.0.0.1]:5300` reaches the socket `127.0.0.1:5300` holds.
/// Review found a forward written either way walking past the check above.
///
/// A link-local address is the exception, and review found that too. `fe80::1%7` and `fe80::1%8`
/// are one address on two links, which are two machines (RFC 4007 section 6). Dropping the scope
/// there would refuse a forwarder on one link because this node listens on the other. So the scope
/// is read for a link-local address and ignored everywhere else, where it names nothing.
fn endpoint(address: std::net::SocketAddr) -> (std::net::IpAddr, u16, u32) {
    let (ip, scope) = match address {
        std::net::SocketAddr::V6(six) => {
            let ip = six.ip();
            let scope = match ip.is_unicast_link_local() {
                true => six.scope_id(),
                false => 0,
            };
            let ip = ip
                .to_ipv4_mapped()
                .map_or(std::net::IpAddr::V6(*ip), std::net::IpAddr::V4);
            (ip, scope)
        }
        std::net::SocketAddr::V4(four) => (std::net::IpAddr::V4(*four.ip()), 0),
    };
    (ip, address.port(), scope)
}

/// A `[[forward]]` that a zone of this server's own already answers is a refused revision.
///
/// Two shapes of the same mistake. A forward for a zone's own name is two answers for one name. A
/// forward for a name inside a zone is two answers too, because a zone holds every name below its
/// own name. The exception is a name at or below a cut of the zone: the zone delegates it, and the
/// forward answers a client that has recursion.
///
/// Only a zone an operator wrote counts. A forward that beats a zone this build serves itself is
/// the point of the feature: the reverse zones of RFC 6303 are exactly what an operator sends to
/// the router that knows those names.
///
/// A stopped zone is held to its name alone. A forward at its name is refused, and one inside it is
/// not, because its files can lack a cut that its journal holds. With `cuts` at
/// [`Cuts::OrInTheJournal`], every zone is held so for this check alone.
///
/// The refusal names `server.toml`, because the forward is the newer half of the pair and the
/// suffix is the line to edit. The zone is named in the text, so both sides are in the message.
fn no_forward_lands_in_a_zone(
    root: &Path,
    server: &Server,
    zones: &Zones,
    cuts: Cuts,
) -> Result<(), ConfigError> {
    for (at, forward) in server.forwards().iter().enumerate() {
        // The operator's own class alone. `Zones::covering` answers with a served zone where no
        // zone of the operator's covers the name, and a forward for a served zone is the point of
        // the feature rather than a mistake.
        let Some(zone) = zones.covering_in(forward.suffix(), zone::Origin::Operator) else {
            continue;
        };
        let at_apex = forward.suffix() == zone.apex();
        let cut_unknown = zone.stopped().is_some() || cuts == Cuts::OrInTheJournal;
        if zone.cut_at_or_above(forward.suffix()).is_some() || (cut_unknown && !at_apex) {
            continue;
        }
        let problem = match at_apex {
            true => format!(
                "is the name of the zone {}, which this server holds records for. A forward and a \
                 zone cannot both answer one name",
                zone.id()
            ),
            false => format!(
                "is inside the zone {}, whose name is {}. The zone answers that name itself, so a \
                 forward for it is a second answer",
                zone.id(),
                zone.apex()
            ),
        };
        return Err(ConfigError::invalid(
            &root.join(crate::server::FILE),
            &format!("forward[{at}].suffix"),
            problem,
        ));
    }
    Ok(())
}

/// A `[[negative_trust_anchor]]` whose names are answered without validation is a refused revision.
///
/// Such an entry never acts. An operator who wrote it believes a broken name is handled, and it is
/// not. The walk follows the order the query path answers in, because the first answer decides.
///
/// 1. A zone of the operator's own covers the suffix. The zone answers before any resolution.
/// 2. A forward covers it with `dnssec = "insecure"`. That forward already validates nothing.
/// 3. A forward covers it and validates. The entry acts, whatever the built-in zones hold.
/// 4. A zone this build serves itself covers it. The set passed here already follows
///    `local_zones`, so a reverse zone of RFC 6303 counts only where this server answers it.
///
/// The walk reads the names of the zones alone, so a stopped zone counts as one that answers.
fn no_negative_anchor_lands_where_nothing_validates(
    root: &Path,
    server: &Server,
    zones: &Zones,
) -> Result<(), ConfigError> {
    for (at, anchor) in server.negative_anchors().iter().enumerate() {
        let suffix = anchor.suffix();
        let place = if let Some(zone) = zones.covering_in(suffix, zone::Origin::Operator) {
            match suffix == zone.apex() {
                true => format!("is the name of the zone {}", zone.id()),
                false => format!(
                    "is inside the zone {}, whose name is {}",
                    zone.id(),
                    zone.apex()
                ),
            }
        } else if let Some((number, forward)) = server.forwards().for_name(suffix) {
            match forward.dnssec() {
                tadoru_core::Dnssec::Validate => continue,
                tadoru_core::Dnssec::Insecure { .. } => format!(
                    "goes to forward[{number}], whose suffix is {} and which sets \
                     dnssec = \"insecure\"",
                    forward.suffix()
                ),
            }
        } else if let Some(zone) = zones.covering_in(suffix, zone::Origin::BuiltIn) {
            format!("is inside {}, a name answered here", zone.apex())
        } else {
            continue;
        };
        return Err(ConfigError::invalid(
            &root.join(crate::server::FILE),
            &format!("negative_trust_anchor[{at}].suffix"),
            format!(
                "{place}, and this server validates none of those answers. So the entry never acts"
            ),
        ));
    }
    Ok(())
}

/// An ANAME whose target has no route is a refused revision.
///
/// The flattening task asks for a target the way a client with recursion asks. A target that the
/// zones of this server answer needs nothing more. A target whose chain leaves them, at a name of no
/// zone or at or below a cut, needs a route: a `[[forward]]` that covers that name, the forwarders,
/// or recursion. With none of them, the owner answers SERVFAIL forever.
///
/// A stopped zone flattens nothing, so its ANAMEs need no route. A chain that enters a stopped zone
/// ends there ([`Zones::exit`]), as the query path answers it.
///
/// The refusal names the master file of the owner, because the ANAME is the line that asks for a
/// route. The text names what gives one, so both sides are in the message.
fn every_aname_target_has_a_route(
    root: &Path,
    server: &Server,
    zones: &Zones,
) -> Result<(), ConfigError> {
    if !server.forwarders().is_empty() || *server.resolving() == crate::server::Resolving::Recurse {
        return Ok(());
    }
    // A zone turned off answers no name, so its ANAMEs flatten nothing and need no route.
    for zone in zones
        .iter()
        .filter(|zone| zone.stopped().is_none() && zone.enabled())
    {
        for owner in zone.anames() {
            // A deeper zone that answers for the owner answers its address questions too, so this
            // zone never flattens it. The check reads the owner as the query path does, so an
            // owner under `resolver.arpa` in an operator's zone at `arpa` needs no route.
            if zones
                .covering_query(owner.name())
                .is_some_and(|answering| answering.apex() != zone.apex())
            {
                continue;
            }
            for target in owner.targets() {
                let Some(exit) = zones.exit(target) else {
                    continue;
                };
                if server.forwards().for_name(&exit).is_some() {
                    continue;
                }
                // The name the route must reach, and where it lies.
                let reached = match exit == *target {
                    true => format!("whose target {target}"),
                    false => format!("whose target {target} leads to {exit}, which"),
                };
                let place = match zones.covering_query(&exit) {
                    Some(holder) => format!("is at or below a cut of the zone {}", holder.id()),
                    None => String::from("is in no zone of this server"),
                };
                return Err(ConfigError::invalid(
                    &root
                        .join(crate::zones::DIR)
                        .join(zone.id().as_str())
                        .join(crate::zones::RECORDS),
                    "zones",
                    format!(
                        "zone {} holds an ANAME at {} {reached} {place}. No route reaches {exit}: \
                         no [[forward]] covers it, there are no forwarders, and resolution is not \
                         recurse",
                        zone.id(),
                        owner.name()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// An ANAME whose target sits in a zone narrower than the owner's zone is a refused revision.
///
/// The flattening task asks for the target as the server itself, so `query_from` does not stop it,
/// and the flattened set goes to every client that may ask the owner's zone. So every zone of an
/// operator that the chain from the target reads, through a CNAME or a DNAME, must answer at least
/// those clients: its `query_from` must cover the `query_from` of the owner's zone. The list of a
/// zone is its own, from `zone.toml`, or else the one of `[zones]`. A network covers another where
/// it holds the other whole, so a list split into smaller networks that together cover a network is
/// still refused, which errs on the side of the narrowed zone. The zones that this build serves
/// itself answer everybody and are not read. A stopped zone, a zone turned off, and an owner that a
/// deeper zone answers for flatten nothing.
///
/// The refusal names the master file of the owner, because the ANAME is the line that hands the
/// addresses on, and it names both zones and both keys.
fn no_aname_target_is_narrower_than_its_owner(
    root: &Path,
    server: &Server,
    zones: &Zones,
) -> Result<(), ConfigError> {
    let list_of = |zone: &zone::Zone| {
        zone.overrides()
            .query_from()
            .unwrap_or(server.zone_defaults().query_from())
            .to_vec()
    };
    let covers = |outer: &[dns_proto::IpNet], inner: &[dns_proto::IpNet]| {
        inner.iter().all(|net| {
            outer
                .iter()
                .any(|wide| wide.prefix() <= net.prefix() && wide.contains(net.address()))
        })
    };
    for zone in zones.iter().filter(|zone| {
        zone.stopped().is_none() && zone.enabled() && zone.origin() == zone::Origin::Operator
    }) {
        let open = list_of(zone);
        for owner in zone.anames() {
            if zones
                .covering_query(owner.name())
                .is_some_and(|answering| answering.apex() != zone.apex())
            {
                continue;
            }
            for target in owner.targets() {
                let narrower = zones.zones_on_chain(target).into_iter().find(|reached| {
                    reached.origin() == zone::Origin::Operator && !covers(&list_of(reached), &open)
                });
                let Some(narrower) = narrower else {
                    continue;
                };
                return Err(ConfigError::invalid(
                    &root
                        .join(crate::zones::DIR)
                        .join(zone.id().as_str())
                        .join(crate::zones::RECORDS),
                    "zones",
                    format!(
                        "zone {} holds an ANAME at {} whose target {target} reaches the zone {}, \
                         and the query_from of zone {} does not cover the query_from of zone {}. \
                         The flattened addresses would go to clients that zone {} refuses. Widen \
                         query_from of zone {}, or narrow that of zone {}",
                        zone.id(),
                        owner.name(),
                        narrower.id(),
                        narrower.id(),
                        zone.id(),
                        narrower.id(),
                        narrower.id(),
                        zone.id()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// An ANAME whose target leaves the zones of this server by a `[[forward]]` or a stub, for an owner
/// zone that answers clients who may not resolve through that route, is a refused revision.
///
/// A forward or a stub answers only the clients on a recursion list, and its answers can be
/// private. The flattening task asks as the server, so the flattened set would hand those answers
/// to every client of the owner's zone. So the `query_from` of the owner's zone, its own from
/// `zone.toml` or else that of `[zones]`, must lie inside `allow_recursion`, and inside
/// `encrypted_allow_recursion` where a listener reads that list ([`Node::encrypted_listener`]).
/// The name that the route must answer is where the chain from the target leaves the zones of the
/// set, read in the route order of the query path ([`Zones::exit_by_route`]): the built-in zone of
/// `resolver.arpa`, a zone of an operator, then a forward or a stub, and only then another
/// built-in zone. So a name of no zone, one at or below a cut, which takes the route past the cut,
/// and a name of a built-in zone such as `home.arpa` that a forward or a stub covers each leave.
/// Review found the built-in zone read ahead of the forward. A forward and a stub are found as for
/// a name of no zone: the longest suffix of each. The ordinary route answers everybody, so it needs
/// no list. A stopped zone, a zone turned off, and an owner that a deeper zone answers for flatten
/// nothing, as the two checks above read them.
///
/// A list holds the owner's `query_from` where the clients that it allows hold every address of it,
/// deny entries applied ([`tadoru_core::Recursion::covers`]): two halves of a network hold the
/// network, and a denied subnet inside it is a hole. Review found a network that only one entry may
/// hold.
///
/// The refusal names the master file of the owner, the target, the route and the list. It names
/// the narrower `query_from` and a target of the ordinary route first, because a recursion list of
/// every address makes an open resolver.
fn no_private_aname_route_serves_a_wider_owner(
    root: &Path,
    node: &Node,
    server: &Server,
    zones: &Zones,
    stubs: &zone::Stubs,
) -> Result<(), ConfigError> {
    let mut lists = vec![("allow_recursion", node.recursion())];
    if node.encrypted_listener() {
        lists.push(("encrypted_allow_recursion", node.encrypted_recursion()));
    }
    for zone in zones.iter().filter(|zone| {
        zone.stopped().is_none() && zone.enabled() && zone.origin() == zone::Origin::Operator
    }) {
        let open = zone
            .overrides()
            .query_from()
            .unwrap_or(server.zone_defaults().query_from());
        let Some((list, _)) = lists.iter().find(|(_, list)| !list.covers(open)) else {
            continue;
        };
        for owner in zone.anames() {
            if zones
                .covering_query(owner.name())
                .is_some_and(|answering| answering.apex() != zone.apex())
            {
                continue;
            }
            for target in owner.targets() {
                let routed = |at: &dns_proto::Name<'_>| {
                    server.forwards().for_name(at).is_some() || stubs.covering(at).is_some()
                };
                let Some(exit) = zones.exit_by_route(target, routed) else {
                    continue;
                };
                let forward = server
                    .forwards()
                    .for_name(&exit)
                    .map(|(_, forward)| forward);
                let stub = stubs.covering(&exit);
                // The longer apex of the two answers, as the query path picks a route.
                let route = match (forward, stub) {
                    (Some(forward), Some(stub))
                        if stub.apex().is_subdomain_of(forward.suffix()) =>
                    {
                        format!("the stub zone {}", stub.id())
                    }
                    (Some(forward), _) => format!("the [[forward]] for {}", forward.suffix()),
                    (None, Some(stub)) => format!("the stub zone {}", stub.id()),
                    (None, None) => continue,
                };
                let reached = match exit == *target {
                    true => format!("whose target {target}"),
                    false => format!("whose target {target} leads to {exit}, which"),
                };
                return Err(ConfigError::invalid(
                    &root
                        .join(crate::zones::DIR)
                        .join(zone.id().as_str())
                        .join(crate::zones::RECORDS),
                    "zones",
                    format!(
                        "zone {} holds an ANAME at {} {reached} goes to {route}, and {list} does \
                         not cover the query_from of zone {}. The flattened addresses would go to \
                         clients that the route does not resolve for. Narrow query_from of zone {} \
                         to the clients that {list} holds, or point the ANAME at a name that the \
                         ordinary route answers. Widening {list} to every address instead \
                         would make this server an open resolver",
                        zone.id(),
                        owner.name(),
                        zone.id(),
                        zone.id()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// A group naming a source `blocking.toml` does not define is a refused revision.
///
/// The message names the group, the id and the ids there are. A typo in a source name would
/// otherwise reach the query path, where the group silently tests against one list fewer
/// than the operator wrote down.
///
/// A disabled source is a different thing and is not refused. This build has no switch for
/// disabling one, so there is nothing to allow for yet.
fn every_source_a_group_names_exists(
    root: &Path,
    blocking: &Blocking,
    clients: &Checked,
) -> Result<(), ConfigError> {
    // The set once, rather than a walk of the source list per id. Sixty-four groups naming
    // sixty-four sources is four thousand lookups, and every revision runs this.
    let defined: BTreeSet<&SourceId> = blocking.sources().iter().map(|held| held.id()).collect();
    for group in clients.groups() {
        let Selection::Only(ids) = &group.sources else {
            continue;
        };
        for id in ids {
            if defined.contains(id) {
                continue;
            }
            return Err(ConfigError::invalid(
                &root.join(crate::clients::FILE),
                &format!("group.{}.sources", group.name),
                format!(
                    "names the source {id}, and no [[source]] in {} defines it. {}",
                    crate::blocking::FILE,
                    ids_there_are(&defined)
                ),
            ));
        }
    }
    Ok(())
}

/// A `[[regex]]` rule naming a group `clients.toml` does not declare is a refused revision.
///
/// The other direction of the check above. A rule with a typo in `groups` belongs to no group,
/// so it matches nothing, and the operator who wrote a block rule reads a server that does not
/// block. Nothing else would ever say so, because a rule that applies nowhere is not an error
/// the pipeline can report.
///
/// The refusal names `blocking.toml`, because that is the file to edit. The rule has no id, so
/// its position in the file names it, the same as every other refusal about a rule.
fn every_group_a_pattern_names_exists(
    root: &Path,
    blocking: &Blocking,
    clients: &Checked,
) -> Result<(), ConfigError> {
    // The set once, for the reason the source check gives. Two hundred rules naming sixty-four
    // groups is the worst case, and every revision runs this.
    let declared: BTreeSet<&GroupName> = clients.groups().iter().map(|group| &group.name).collect();
    for (at, rule) in blocking.patterns().iter().enumerate() {
        let Some(named) = &rule.groups else {
            continue;
        };
        for name in named {
            if declared.contains(name) {
                continue;
            }
            return Err(ConfigError::invalid(
                &root.join(crate::blocking::FILE),
                &format!("regex[{at}].groups"),
                format!(
                    "names the group {name}, and {} has no such group. {}",
                    crate::clients::FILE,
                    groups_there_are(&declared)
                ),
            ));
        }
    }
    Ok(())
}

/// The group names a message offers instead of the one it refused.
///
/// The same shape as [`ids_there_are`], and cut the same way. Never empty: every revision has the
/// `default` group, which a file that declares nothing still gets. So the wording says what the
/// revision has rather than what the file declares, because `default` is one nobody wrote down.
/// Review found the message claiming the file declared it.
fn groups_there_are(declared: &BTreeSet<&GroupName>) -> String {
    let named: Vec<String> = declared
        .iter()
        .take(IDS_IN_A_MESSAGE)
        .map(ToString::to_string)
        .collect();
    let rest = declared.len().saturating_sub(named.len());
    if rest == 0 {
        return format!("The groups this revision has are {}", named.join(", "));
    }
    format!("It has {}, and {rest} more", named.join(", "))
}

/// The ids a message offers instead of the one it refused.
fn ids_there_are(defined: &BTreeSet<&SourceId>) -> String {
    if defined.is_empty() {
        return String::from("That file defines no sources at all");
    }
    let named: Vec<String> = defined
        .iter()
        .take(IDS_IN_A_MESSAGE)
        .map(ToString::to_string)
        .collect();
    let rest = defined.len().saturating_sub(named.len());
    if rest == 0 {
        return format!("The sources it defines are {}", named.join(", "));
    }
    format!("It defines {}, and {rest} more", named.join(", "))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod memory_tests;
