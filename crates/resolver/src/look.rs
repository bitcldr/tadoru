//! The look at the parent of a zone: which zone it is, and each of its servers at each address.
//!
//! Every question goes on the wire, to one address, with no cache, no forwarder and no zone of this
//! server, from the root hints down. A guard of a signed zone waits on what each server of the
//! parent shows, so a server or an address that the look cannot ask keeps the list incomplete.
//! The question that decides the parent goes to each address of the zone above it, of the referral
//! to that zone and of its own NS set, and their answers are joined, so one of them that lags does
//! not hide a server.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use dns_proto::{Class, Message, Name, Question, RData, Rcode, Record, RecordType};
use rand::seq::SliceRandom;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::allowance::{Allowance, Ceiling, Used};
use crate::client::{Ask, OnMismatch, Sends};
use crate::delegation::{address_of, sendable};
use crate::error::UpstreamError;
use crate::iterate::Iteration;
use crate::request::{Recursion, Request};
use crate::selection::Family;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

mod addresses;
mod parent;
mod server;

pub use addresses::{NamedServer, ZoneAddresses};
pub use parent::{Delegated, Delivery, DsAnswer, DsTtl, NoValidator, ParentReply};
pub use server::{
    ApexDenial, Heard, KeysReply, ServerQuestion, ServerReply, ServersToAsk, SignedBy,
};

/// The most sends of one look, each datagram and each connection counted.
pub const LOOK_SENDS: u32 = 640;
/// The most server names of one parent.
const MOST_NAMES: usize = 32;
/// The most addresses of one look, and of one name.
const MOST_ADDRESSES: usize = 64;
const MOST_OF_ONE_NAME: usize = 8;
/// How many addresses of one zone one question tries.
const MOST_TRIED: usize = 16;
/// How many addresses are asked at once.
const AT_ONCE: usize = 8;
/// How often a question goes to an address that says nothing.
const TRIES: u32 = 3;
/// How deep the lookups of server names go, where one needs the next.
const DEEPEST_LOOKUP: usize = 8;

/// Why a server or an address of the parent was not asked, or did not say what the list needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unasked {
    /// The host has no route to the address.
    NoRoute,
    /// The family setting leaves the address out.
    Family,
    /// No query goes to such an address, such as loopback or link-local.
    Unsendable,
    /// The list is at its bound.
    OverBound,
    /// The addresses of the name could not be looked up.
    Lookup,
    /// Another route of the server knows the name, or no public parent does, so a rule of the caller
    /// kept it from the lookup.
    Elsewhere,
    /// The look has no send left, or its time ended, so the address was not asked in full.
    Spent,
    /// The address did not give the NS set at the apex of its zone: the parent, or the zone above
    /// it.
    NoApexSet,
    /// The name has no address at all.
    NoAddress,
    /// The address of the zone above did not say who serves the parent.
    Unclear,
    /// The address of the zone above denies the cut that another one shows.
    Differs,
    /// The address was asked in full, and nothing came back.
    NoReply,
}

impl Unasked {
    /// Whether no question goes to the address from this host, whatever the server does.
    pub fn is_of_this_host(self) -> bool {
        matches!(self, Self::NoRoute | Self::Family | Self::Unsendable)
    }
}

/// One server or address that keeps a list of the servers of a zone incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    pub server: Name<'static>,
    /// `None` where no address of the name is known.
    pub address: Option<IpAddr>,
    pub why: Unasked,
}

/// One server or address that keeps the list of the servers of a parent incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentMissing {
    /// The root where the address is a hint, because a hint has no name.
    pub server: Name<'static>,
    /// `None` where no address of the name is known.
    pub address: Option<IpAddr>,
    pub why: Unasked,
    /// The address is of the zone above, which says who serves the parent.
    pub is_above: bool,
    /// The same server of the zone above said who serves the parent at another address. It is one
    /// server, so it says the same here. Always false for an address of the parent.
    pub has_answered: bool,
}

/// One server of the parent, and who names it. An address that answers for the parent and that no lookup
/// and no glue gave for its name has an entry of its own, which nobody names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedServer {
    pub name: Name<'static>,
    /// The zone above the parent names it in the delegation.
    pub delegated: bool,
    /// The parent names it in the NS set at its apex.
    pub at_apex: bool,
    /// The addresses that are asked, in order.
    pub addresses: Vec<IpAddr>,
}

/// The parent of a zone and its servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentServers {
    pub zone: Name<'static>,
    pub servers: Vec<ListedServer>,
    pub missing: Vec<ParentMissing>,
}

impl ParentServers {
    /// The addresses that are asked of the server that lacks `gap`, a gap of the parent. An address of an
    /// entry that nobody names, such as a hint, is of each named server that has it, and never of one
    /// that has only its name. A name of an NS set alone says that two addresses are of one server.
    pub fn beside(&self, gap: &ParentMissing) -> BTreeSet<IpAddr> {
        let is_real = |one: &&ListedServer| one.delegated || one.at_apex;
        let named = || self.servers.iter().filter(is_real);
        let is_stray = |one: &ListedServer| {
            let has_it = |address| one.addresses.contains(&address);
            !is_real(&one) && one.name == gap.server && gap.address.is_some_and(has_it)
        };
        let is_named =
            named().any(|one| one.name == gap.server) && !self.servers.iter().any(is_stray);
        let lacks = |server: &Name<'static>| {
            let mut lacks = self.missing.iter();
            lacks.any(|one| !one.is_above && one.server == *server && one.address == gap.address)
        };
        let has = |one: &&ListedServer| {
            let is_it = one.name == gap.server;
            let is_asked = |address| one.addresses.contains(&address);
            match is_named {
                true => is_it,
                false => !is_it && (gap.address.is_some_and(is_asked) || lacks(&one.name)),
            }
        };
        let addresses = |one: &ListedServer| one.addresses.clone();
        named().filter(has).flat_map(addresses).collect()
    }

    /// Each address once, in order.
    pub fn addresses(&self) -> BTreeSet<IpAddr> {
        let of = |server: &ListedServer| server.addresses.clone();
        self.servers.iter().flat_map(of).collect()
    }

    /// Whether these are all servers of the parent, each at each address.
    pub fn is_whole(&self) -> bool {
        self.missing.is_empty() && !self.servers.is_empty()
    }
}

/// Why the look found no parent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoParent {
    #[error("the root has no parent")]
    Root,
    /// No server of `zone` said whether `name` below it starts a zone of its own.
    #[error("no server of {zone} says whether {name} starts a zone")]
    Unclear {
        zone: Name<'static>,
        name: Name<'static>,
    },
    #[error("the look has no send left, or its time ended")]
    Spent,
}

/// The sends that one look has left. A send is taken before it goes out.
#[derive(Debug, Clone)]
pub struct LookBudget(Arc<AtomicU32>);

impl LookBudget {
    pub fn new(sends: u32) -> Self {
        Self(Arc::new(AtomicU32::new(sends)))
    }

    pub fn left(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    /// Take up to `most` sends, and say how many.
    fn take(&self, most: u32) -> u32 {
        let mut took = 0;
        let taken = |left: u32| {
            took = left.min(most);
            Some(left - took)
        };
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, taken);
        took
    }

    fn give_back(&self, sends: u32) {
        self.0.fetch_add(sends, Ordering::Relaxed);
    }
}

/// Why one question to one address gave no reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoReply {
    NoRoute,
    Spent,
    /// Something came back that is of no use.
    Useless,
    /// Each of the [`TRIES`] went out, had its full time, and nothing came back.
    Silent,
    /// Each of the [`TRIES`] went out and nothing came back, as for [`Self::Silent`], but the host of
    /// the address refused at least one of them: nothing listens at the port. That takes no time, so a
    /// server that starts again can look so.
    Closed,
    /// Nothing came back, and at least one try was not sent, or was not given its full time. The cause
    /// is at this host.
    Untried,
}

impl NoReply {
    /// Why the address is missing from a list. `asked` is the reason of one that gave a reply of no use.
    fn lacks(self, asked: Unasked) -> Unasked {
        match self {
            Self::NoRoute => Unasked::NoRoute,
            Self::Spent | Self::Untried => Unasked::Spent,
            Self::Silent | Self::Closed => Unasked::NoReply,
            Self::Useless => asked,
        }
    }
}

/// What a question to one address needs.
#[derive(Debug, Clone)]
struct Wire {
    walk: Iteration,
    budget: LookBudget,
    deadline: Instant,
}

impl Wire {
    /// Whether the time of the look ended.
    fn late(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// [`Self::ask_at`] the port that the walk reaches `address` on.
    async fn ask(
        &self,
        name: &Name<'static>,
        qtype: RecordType,
        address: IpAddr,
    ) -> Result<Message<'static>, NoReply> {
        self.ask_at(name, qtype, self.walk.socket(address)).await
    }

    /// Ask `server` for `qtype` of `name`, with no recursion, and again only where it said
    /// nothing.
    async fn ask_at(
        &self,
        name: &Name<'static>,
        qtype: RecordType,
        server: SocketAddr,
    ) -> Result<Message<'static>, NoReply> {
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..Request::new(Question {
                name: name.clone(),
                qtype,
                qclass: Class::IN,
            })
        };
        let target = UpstreamAddress::plain(server);
        let client = self.walk.client.clone().with_dnssec(true);
        let mut in_full = true;
        let mut closed = false;
        let mut dropped = false;
        for _ in 0..TRIES {
            let now = Instant::now();
            if now >= self.deadline {
                return Err(NoReply::Spent);
            }
            // A datagram, and the stream that follows one that is cut.
            let taken = self.budget.take(2);
            if taken == 0 {
                return Err(NoReply::Spent);
            }
            let full = now + client.timeout();
            let ask = Ask {
                request: &request,
                protocol: UpstreamProtocol::Udp,
                address: &target,
                deadline: self.deadline.min(full),
                recursion: Recursion::Clear,
                on_mismatch: OnMismatch::MoveOn,
            };
            let sends = Sends::within(Allowance::FULL.at_most(taken));
            let exchange = client.exchange_counted(ask, &sends).await;
            self.budget
                .give_back(taken.saturating_sub(exchange.queries));
            dropped |= sends.dropped();
            match exchange.reply {
                Ok(reply) => return Ok(reply),
                Err(UpstreamError::Socket { source, .. }) if is_no_route(&source) => {
                    return Err(no_route(exchange.replied || dropped));
                }
                Err(UpstreamError::Bounded {
                    ceiling: Ceiling::Resolution,
                    ..
                }) => return Err(NoReply::Spent),
                Err(_) if exchange.replied => return Err(NoReply::Useless),
                Err(error) => {
                    let sent = exchange.used != Used::default();
                    let timed_out = matches!(error, UpstreamError::TimedOut { .. });
                    let is_refused = matches!(&error, UpstreamError::Socket { source, .. }
                        if source.kind() == ErrorKind::ConnectionRefused);
                    closed |= is_refused;
                    in_full &= sent && (is_refused || timed_out && full <= self.deadline);
                }
            }
        }
        Err(match (dropped, in_full, closed) {
            (true, _, _) => NoReply::Useless,
            (false, true, true) => NoReply::Closed,
            (false, true, false) => NoReply::Silent,
            (false, false, _) => NoReply::Untried,
        })
    }
}

fn is_no_route(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable
    )
}

/// Why a question ended where this host has no route. `has_heard` is that a datagram came back first,
/// such as a reply that is cut, whose stream then had no route. That address said something.
fn no_route(has_heard: bool) -> NoReply {
    match has_heard {
        true => NoReply::Useless,
        false => NoReply::NoRoute,
    }
}

/// A zone on the way down: who serves it.
#[derive(Debug, Clone)]
struct Cut {
    zone: Name<'static>,
    servers: Vec<Name<'static>>,
    /// The addresses that came with the referral.
    glue: HashMap<Name<'static>, Vec<IpAddr>>,
    /// The addresses that answered for the zone itself, where one server holds it and the zone
    /// above.
    held_by: Vec<IpAddr>,
}

/// What a reply to the NS question for a name says about a zone there.
enum Below {
    /// A zone of its own starts at the name.
    Cut(Cut),
    /// The name is in the zone that was asked.
    Same,
    /// Neither, such as a failure code or a reply of another zone.
    Unclear,
}

/// The names of the NS records of `name` among `records`, each once, as they come. It stops one
/// past [`MOST_NAMES`], so that the bound shows and a large reply costs no more.
fn targets(records: &[Record<'_>], name: &Name<'_>) -> Vec<Name<'static>> {
    let mut targets = Vec::new();
    let held = records
        .iter()
        .filter(|record| record.class == Class::IN && record.name == *name);
    for record in held {
        if let RData::Ns(target) = &record.rdata {
            if targets.len() > MOST_NAMES {
                break;
            }
            let target = target.clone().into_owned();
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    targets
}

/// Whether `reply` is a denial with AA that the SOA of `zone` signs for.
fn denies(reply: &Message<'_>, zone: &Name<'_>) -> bool {
    reply.flags.authoritative()
        && reply.answers.is_empty()
        && reply.authorities.iter().any(|record| {
            record.class == Class::IN
                && record.record_type() == RecordType::SOA
                && record.name == *zone
        })
}

/// The addresses that the additional section of `reply` gives for `servers` below `zone`, each
/// once, and no more of one name than shows that it is above [`MOST_OF_ONE_NAME`].
fn glue_of(
    reply: &Message<'_>,
    zone: &Name<'_>,
    servers: &[Name<'static>],
) -> HashMap<Name<'static>, Vec<IpAddr>> {
    let mut glue: HashMap<Name<'static>, Vec<IpAddr>> = HashMap::new();
    for record in &reply.additionals {
        if record.class != Class::IN || !record.name.is_subdomain_of(zone) {
            continue;
        }
        let Some(address) = address_of(&record.rdata) else {
            continue;
        };
        let Some(server) = servers.iter().find(|server| **server == record.name) else {
            continue;
        };
        let of = glue.entry(server.clone()).or_default();
        if of.len() <= MOST_OF_ONE_NAME && !of.contains(&address) {
            of.push(address);
        }
    }
    glue
}

fn below(reply: &Message<'_>, from: IpAddr, name: &Name<'static>, zone: &Name<'static>) -> Below {
    if !matches!(reply.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN) {
        return Below::Unclear;
    }
    let authoritative = reply.flags.authoritative();
    let answered = targets(&reply.answers, name);
    let referred = targets(&reply.authorities, name);
    let cut = |servers: Vec<Name<'static>>, held_by: Vec<IpAddr>| {
        let addresses = glue_of(reply, zone, &servers);
        Below::Cut(Cut {
            zone: name.clone(),
            servers,
            glue: addresses,
            held_by,
        })
    };
    let success = reply.rcode() == Rcode::NOERROR;
    if success && authoritative && !answered.is_empty() {
        // One server holds both zones, so it answers for the child and sends no referral.
        cut(answered, vec![from])
    } else if success && !authoritative && reply.answers.is_empty() && !referred.is_empty() {
        cut(referred, Vec::new())
    } else if denies(reply, zone) {
        Below::Same
    } else {
        Below::Unclear
    }
}

/// The addresses that a name has, and why the list of them can be short.
#[derive(Debug, Clone, Default)]
struct Found {
    addresses: BTreeSet<IpAddr>,
    lacking: Option<Unasked>,
    /// Whether an answer had more addresses than one name can have, so the reader left some out.
    over: bool,
}

/// One descent from the root, which keeps the zones it met for the lookups of server names.
struct Descent {
    wire: Wire,
    cuts: HashMap<Name<'static>, Option<Cut>>,
    found: HashMap<Name<'static>, Found>,
    /// The addresses that said nothing, which are asked last.
    silent: HashSet<IpAddr>,
}

/// Who serves the parent of the zone, as the zone above says.
struct Parent {
    zone: Name<'static>,
    /// The names of the referrals to the parent, each with the glue of all of them.
    delegated: Vec<(Name<'static>, Vec<IpAddr>)>,
    /// The addresses of servers of the zone above that answer for the parent themselves.
    holders: Vec<(IpAddr, Name<'static>)>,
    /// The NS set of the parent as those addresses give it.
    held: Vec<Name<'static>>,
}

/// Whether a question goes to `address`, and why not where none goes.
fn askable(address: IpAddr, family: Family) -> Result<(), Unasked> {
    if !sendable(address) {
        Err(Unasked::Unsendable)
    } else if family == Family::Disabled && address.is_ipv6() {
        Err(Unasked::Family)
    } else {
        Ok(())
    }
}

type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl Descent {
    fn root(&self) -> Cut {
        Cut {
            zone: Name::root(),
            servers: Vec::new(),
            glue: HashMap::new(),
            held_by: Vec::new(),
        }
    }

    /// What `read` takes from the first reply to `qtype` of `name` that a server of `cut` gives:
    /// the glue and the addresses that answered for the zone first, then those of each server name.
    async fn of_zone<T>(
        &mut self,
        cut: &Cut,
        name: &Name<'static>,
        qtype: RecordType,
        depth: usize,
        read: impl Fn(&Message<'_>, IpAddr) -> Option<T>,
    ) -> Result<Option<T>, NoParent> {
        let mut batch: Vec<IpAddr> = if cut.zone.is_root() {
            self.wire.walk.priming.hints.to_vec()
        } else {
            let glue = cut.glue.values().flatten().copied();
            glue.chain(cut.held_by.iter().copied()).collect()
        };
        let mut names = cut.servers.iter();
        let mut tried = HashSet::new();
        // Those that said nothing earlier, which wait until no other one is left.
        let mut waiting = Vec::new();
        let mut last = false;
        // Whether a lookup of a server name ended with no send or no time left.
        let mut spent = false;
        loop {
            // A random order, so that two looks can ask two replicas.
            batch.shuffle(&mut rand::rng());
            for address in batch {
                if !last && self.silent.contains(&address) {
                    waiting.push(address);
                    continue;
                }
                if askable(address, self.wire.walk.family).is_err() || !tried.insert(address) {
                    continue;
                }
                if tried.len() > MOST_TRIED {
                    return self.none_read(spent);
                }
                match self.wire.ask(name, qtype, address).await {
                    Ok(reply) => {
                        if let Some(read) = read(&reply, address) {
                            return Ok(Some(read));
                        }
                    }
                    Err(NoReply::Spent) => return Err(NoParent::Spent),
                    Err(
                        NoReply::Useless
                        | NoReply::Silent
                        | NoReply::Closed
                        | NoReply::Untried
                        | NoReply::NoRoute,
                    ) => {
                        self.silent.insert(address);
                    }
                }
            }
            let Some(server) = names.next() else {
                if last || waiting.is_empty() {
                    return self.none_read(spent);
                }
                last = true;
                batch = std::mem::take(&mut waiting);
                continue;
            };
            if self.wire.late() {
                return Err(NoParent::Spent);
            }
            let found = self.lookup(server, depth + 1).await;
            spent |= found.lacking == Some(Unasked::Spent);
            batch = found.addresses.into_iter().collect();
        }
    }

    /// The end of [`Descent::of_zone`] with nothing read. The end of the look is not a fault of
    /// the servers that it asked.
    fn none_read<T>(&self, spent: bool) -> Result<Option<T>, NoParent> {
        match spent || self.wire.late() {
            true => Err(NoParent::Spent),
            false => Ok(None),
        }
    }

    /// The deepest zone at or above `name`, asked label by label from the root.
    fn zone_of<'a>(
        &'a mut self,
        name: &'a Name<'static>,
        depth: usize,
    ) -> Boxed<'a, Result<Cut, NoParent>> {
        Box::pin(async move {
            let mut at = self.root();
            for labels in 1..=name.label_count() {
                if self.wire.late() {
                    return Err(NoParent::Spent);
                }
                let next = name.rightmost(labels).into_owned();
                if let Some(known) = self.cuts.get(&next) {
                    if let Some(cut) = known {
                        at = cut.clone();
                    }
                    continue;
                }
                let zone = at.zone.clone();
                let read = |reply: &Message<'_>, from| match below(reply, from, &next, &zone) {
                    Below::Cut(cut) => Some(Some(cut)),
                    Below::Same => Some(None),
                    Below::Unclear => None,
                };
                let found = self
                    .of_zone(&at, &next, RecordType::NS, depth, read)
                    .await?;
                let Some(found) = found else {
                    return Err(NoParent::Unclear { zone, name: next });
                };
                self.cuts.insert(next, found.clone());
                if let Some(cut) = found {
                    at = cut;
                }
            }
            Ok(at)
        })
    }

    /// Every address of `server`, from the zone that holds the name.
    fn lookup<'a>(&'a mut self, server: &'a Name<'static>, depth: usize) -> Boxed<'a, Found> {
        Box::pin(async move {
            if let Some(found) = self.found.get(server) {
                return found.clone();
            }
            let failed = Found {
                addresses: BTreeSet::new(),
                lacking: Some(Unasked::Lookup),
                over: false,
            };
            if depth > DEEPEST_LOOKUP {
                return failed;
            }
            // Held as failed while it runs, so a name whose lookup needs itself ends.
            self.found.insert(server.clone(), failed);
            let mut found = Found::default();
            let why = |error: NoParent| match error {
                NoParent::Spent => Unasked::Spent,
                _ => Unasked::Lookup,
            };
            match self.zone_of(server, depth).await {
                Ok(cut) => {
                    let zone = cut.zone.clone();
                    for qtype in [RecordType::A, RecordType::AAAA] {
                        let read =
                            |reply: &Message<'_>, _| addresses_in(reply, server, qtype, &zone);
                        match self.of_zone(&cut, server, qtype, depth, read).await {
                            Ok(Some(of_type)) => {
                                found.over |= of_type.len() > MOST_OF_ONE_NAME;
                                found.addresses.extend(of_type);
                            }
                            Ok(None) => found.lacking = found.lacking.or(Some(Unasked::Lookup)),
                            Err(error) => found.lacking = Some(why(error)),
                        }
                    }
                }
                Err(error) => found.lacking = Some(why(error)),
            }
            self.found.insert(server.clone(), found.clone());
            found
        })
    }

    /// Put the addresses of `name`, with its `glue`, into `servers`, and give those that are new.
    /// What has no address, and what cannot be asked, goes into `list` as lacking.
    async fn admit(
        &mut self,
        name: &Name<'static>,
        glue: &[IpAddr],
        servers: &mut BTreeMap<IpAddr, Name<'static>>,
        list: &mut List,
    ) -> Vec<IpAddr> {
        let found = self.lookup(name, 0).await;
        let mut of_name = found.addresses;
        of_name.extend(glue);
        list.named.push((name.clone(), of_name.clone()));
        if let Some(why) = found.lacking {
            list.lacks(name, None, why);
        }
        if of_name.is_empty() {
            list.lacks(name, None, Unasked::NoAddress);
        }
        let mut new = Vec::new();
        for (at, address) in of_name.into_iter().enumerate() {
            let known = servers.contains_key(&address);
            if at >= MOST_OF_ONE_NAME || (!known && servers.len() >= MOST_ADDRESSES) {
                list.lacks(name, None, Unasked::OverBound);
                break;
            }
            match askable(address, self.wire.walk.family) {
                Ok(()) if !known => {
                    servers.insert(address, name.clone());
                    new.push(address);
                }
                Ok(()) => {}
                Err(why) => list.lacks(name, Some(address), why),
            }
        }
        new
    }

    /// Each address of each server of `zone`, with a server name of it: the servers of the referral
    /// to it, and those of the NS set that each of them gives for the zone, until nothing new
    /// comes. The hints start the root. An address that gives no such set lacks.
    async fn members(&mut self, zone: &Cut, list: &mut List) -> BTreeMap<IpAddr, Name<'static>> {
        let mut servers: BTreeMap<IpAddr, Name<'static>> = BTreeMap::new();
        let mut known: Vec<Name<'static>> = Vec::new();
        if zone.zone.is_root() {
            for address in self.wire.walk.priming.hints.iter().copied() {
                match askable(address, self.wire.walk.family) {
                    Ok(()) => {
                        servers.insert(address, Name::root());
                    }
                    Err(why) => list.lacks(&Name::root(), Some(address), why),
                }
            }
        }
        for name in &zone.servers {
            if known.len() >= MOST_NAMES {
                list.lacks(&zone.zone, None, Unasked::OverBound);
                break;
            }
            if self.wire.late() {
                list.lacks(name, None, Unasked::Spent);
                break;
            }
            known.push(name.clone());
            let glue = zone.glue.get(name).map_or(&[][..], Vec::as_slice);
            self.admit(name, glue, &mut servers, list).await;
        }
        // A server that holds both zones can be named by no NS set of the zone above.
        for address in zone.held_by.iter().copied() {
            if askable(address, self.wire.walk.family).is_ok() {
                servers.entry(address).or_insert_with(|| zone.zone.clone());
            }
        }
        let mut new: Vec<IpAddr> = servers.keys().copied().collect();
        while !new.is_empty() {
            let asked = std::mem::take(&mut new);
            let mut named = Vec::new();
            for (address, reply) in ask_each(&self.wire, &zone.zone, RecordType::NS, asked).await {
                match apex_set(reply, &zone.zone) {
                    Ok(names) => join_names(&mut named, names),
                    Err(why) => {
                        let server = servers.get(&address).cloned().unwrap_or_else(Name::root);
                        list.lacks_at(&server, address, why);
                    }
                }
            }
            for name in named {
                if known.contains(&name) {
                    continue;
                }
                if known.len() >= MOST_NAMES {
                    list.lacks(&zone.zone, None, Unasked::OverBound);
                    break;
                }
                if self.wire.late() {
                    list.lacks(&name, None, Unasked::Spent);
                    break;
                }
                known.push(name.clone());
                new.extend(self.admit(&name, &[], &mut servers, list).await);
            }
        }
        servers
    }

    /// What each address of the zone `over` says about a zone at `name`: the referrals joined, the
    /// addresses that answer for it, and each address that denies it or says neither.
    async fn joined(&mut self, over: &Cut, name: &Name<'static>, list: &mut List) -> Joined {
        let before = std::mem::take(&mut list.missing);
        list.is_above = true;
        let mut showing = BTreeSet::new();
        let servers = self.members(over, list).await;
        let asked: Vec<IpAddr> = servers.keys().copied().collect();
        let replies = ask_each(&self.wire, name, RecordType::NS, asked).await;
        let mut joined = Joined::default();
        for (address, reply) in replies {
            let server = servers.get(&address).cloned().unwrap_or_else(Name::root);
            let why = match reply {
                Ok(reply) => match below(&reply, address, name, &over.zone) {
                    Below::Cut(cut) => {
                        joined.add(cut, address, server);
                        showing.insert(address);
                        continue;
                    }
                    Below::Same => {
                        joined.denying.push((address, server));
                        continue;
                    }
                    Below::Unclear => Unasked::Unclear,
                },
                Err(failed) => failed.lacks(Unasked::Unclear),
            };
            list.lacks_at(&server, address, why);
        }
        // Where no address shows a zone, a denial says that the parent is the zone above.
        let said = match joined.shows() {
            true => showing,
            false => joined.denying.iter().map(|denying| denying.0).collect(),
        };
        list.end_above(before, &said);
        joined
    }

    /// The parent of the zone at the last label `above`, and who serves it.
    async fn parent(&mut self, above: &Name<'static>, list: &mut List) -> Result<Parent, NoParent> {
        let root = || Parent {
            zone: Name::root(),
            delegated: Vec::new(),
            holders: Vec::new(),
            held: Vec::new(),
        };
        if above.is_root() {
            return Ok(root());
        }
        let before = above.parent().map_or_else(Name::root, Name::into_owned);
        let over = self.zone_of(&before, 0).await?;
        let joined = self.joined(&over, above, list).await;
        if joined.shows() {
            self.cuts.insert(above.clone(), Some(joined.cut(above)));
            return Ok(joined.into_parent(above.clone(), list));
        }
        if joined.denying.is_empty() {
            return Err(list.unclear(over.zone, above.clone()));
        }
        // No zone starts at the last label, so the parent is the zone above it, and the zone above
        // that one says who serves it.
        if over.zone.is_root() {
            return Ok(root());
        }
        let higher = over.zone.parent().map_or_else(Name::root, Name::into_owned);
        let higher = self.zone_of(&higher, 0).await?;
        let joined = self.joined(&higher, &over.zone, list).await;
        if !joined.shows() {
            return Err(list.unclear(higher.zone, over.zone));
        }
        Ok(joined.into_parent(over.zone, list))
    }
}

/// The answers of the zone above about one name, joined.
#[derive(Default)]
struct Joined {
    delegated: Vec<(Name<'static>, Vec<IpAddr>)>,
    holders: Vec<(IpAddr, Name<'static>)>,
    /// The server names of the answers of the addresses that hold the zone.
    held: Vec<Name<'static>>,
    denying: Vec<(IpAddr, Name<'static>)>,
}

impl Joined {
    fn add(&mut self, cut: Cut, address: IpAddr, server: Name<'static>) {
        if !cut.held_by.is_empty() {
            self.holders.push((address, server));
            for name in cut.servers {
                if self.held.len() <= MOST_NAMES && !self.held.contains(&name) {
                    self.held.push(name);
                }
            }
            return;
        }
        for name in cut.servers {
            // One past the bound, so that it shows.
            if self.delegated.len() > MOST_NAMES && !self.delegated.iter().any(|d| d.0 == name) {
                continue;
            }
            let glue = cut.glue.get(&name).cloned().unwrap_or_default();
            match self.delegated.iter_mut().find(|(known, _)| *known == name) {
                Some((_, of)) => {
                    for address in glue {
                        if of.len() <= MOST_OF_ONE_NAME && !of.contains(&address) {
                            of.push(address);
                        }
                    }
                }
                None => self.delegated.push((name, glue)),
            }
        }
    }

    /// Whether any address shows a zone at the name.
    fn shows(&self) -> bool {
        !self.delegated.is_empty() || !self.holders.is_empty()
    }

    /// The zone at `name` as a cut that further lookups ask.
    fn cut(&self, name: &Name<'static>) -> Cut {
        let mut servers: Vec<Name<'static>> = self.delegated.iter().map(|d| d.0.clone()).collect();
        for held in &self.held {
            if !servers.contains(held) {
                servers.push(held.clone());
            }
        }
        Cut {
            zone: name.clone(),
            servers,
            glue: self.delegated.iter().cloned().collect(),
            held_by: self.holders.iter().map(|holder| holder.0).collect(),
        }
    }

    fn into_parent(self, zone: Name<'static>, list: &mut List) -> Parent {
        for (address, server) in &self.denying {
            list.lacks(server, Some(*address), Unasked::Differs);
        }
        Parent {
            zone,
            delegated: self.delegated,
            holders: self.holders,
            held: self.held,
        }
    }
}

/// The addresses of type `qtype` that `reply` gives for `server`: empty where `zone` proves none,
/// and `None` where it says neither.
fn addresses_in(
    reply: &Message<'_>,
    server: &Name<'_>,
    qtype: RecordType,
    zone: &Name<'_>,
) -> Option<Vec<IpAddr>> {
    if !reply.flags.authoritative() || !matches!(reply.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN) {
        return None;
    }
    let mut addresses: Vec<IpAddr> = Vec::new();
    let of_type = reply
        .answers
        .iter()
        .filter(|record| record.name == *server && record.record_type() == qtype);
    for address in of_type.filter_map(|record| address_of(&record.rdata)) {
        if addresses.len() > MOST_OF_ONE_NAME {
            break;
        }
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return denies(reply, zone).then_some(addresses);
    }
    (reply.rcode() == Rcode::NOERROR).then_some(addresses)
}

/// The list of the servers of the parent as it grows.
#[derive(Default)]
struct List {
    servers: Vec<ListedServer>,
    /// Each address that is asked or in the list, the hints too.
    addresses: BTreeSet<IpAddr>,
    /// The addresses that gave no apex set, which [`List::settle`] gives to their servers.
    silent: Vec<(IpAddr, Unasked)>,
    missing: Vec<ParentMissing>,
    /// Whether the servers of the zone above are asked now, and not those of the parent.
    is_above: bool,
    /// Each server name of the zone that is asked now, with each address of it, asked or not.
    named: Vec<(Name<'static>, BTreeSet<IpAddr>)>,
}

impl List {
    fn lacks(&mut self, server: &Name<'static>, address: Option<IpAddr>, why: Unasked) {
        let missing = ParentMissing {
            server: server.clone(),
            address,
            why,
            is_above: self.is_above,
            has_answered: false,
        };
        if !self.missing.contains(&missing) {
            self.missing.push(missing);
        }
    }

    /// [`Self::lacks`] for `address`, which was asked, under each name that has it. One that no name has
    /// is a hint, or it answers for both zones, and it lacks under `server`.
    fn lacks_at(&mut self, server: &Name<'static>, address: IpAddr, why: Unasked) {
        let named = self.named.iter().filter(|(_, of)| of.contains(&address));
        let names: Vec<Name<'static>> = named.map(|(name, _)| name.clone()).collect();
        if names.is_empty() {
            self.lacks(server, Some(address), why);
        }
        for name in names {
            self.lacks(&name, Some(address), why);
        }
    }

    /// The end of the questions to one zone above, where the addresses `said` said who serves the
    /// parent. `before` is what the list lacked before them.
    fn end_above(&mut self, before: Vec<ParentMissing>, said: &BTreeSet<IpAddr>) {
        self.drop_old_hints();
        let named = std::mem::take(&mut self.named);
        // A name has the answers of its own addresses alone. An address that no lookup and no glue gave
        // for the name of its gap, such as a hint, has those of each name that has it.
        let answered = |one: &ParentMissing| {
            let is_of = |(name, of): &(Name<'static>, BTreeSet<IpAddr>)| {
                *name == one.server && one.address.is_some_and(|address| of.contains(&address))
            };
            let is_named = named.iter().any(is_of);
            let has = |(name, of): &&(Name<'static>, BTreeSet<IpAddr>)| match is_named {
                true => *name == one.server,
                false => one.address.is_some_and(|address| of.contains(&address)),
            };
            (named.iter().filter(has)).any(|(_, of)| !of.is_disjoint(said))
        };
        let missing = std::mem::replace(&mut self.missing, before);
        for mut one in missing {
            one.has_answered = one.address.is_some() && answered(&one);
            // A server of two zones above says who serves the parent only where it says both parts.
            match (self.missing.iter_mut()).find(|had| {
                (&had.server, had.address, had.why) == (&one.server, one.address, one.why)
            }) {
                Some(had) => had.has_answered &= one.has_answered,
                None => self.missing.push(one),
            }
        }
        self.is_above = false;
    }

    /// Take away each hint that this host cannot ask and that no server of the root has now. That is
    /// known only where each name of the NS set of the root has its addresses.
    fn drop_old_hints(&mut self) {
        let lacks_none = self.missing.iter().all(|one| one.address.is_some());
        if self.named.is_empty() || !lacks_none {
            return;
        }
        let named = &self.named;
        let mut gone = BTreeSet::new();
        self.missing.retain(|one| {
            let is_named = |address| named.iter().any(|(_, of)| of.contains(&address));
            let is_old = |address: &IpAddr| !is_named(*address);
            let is_hint = one.server.is_root() && one.why.is_of_this_host();
            let old = one.address.filter(|address| is_hint && is_old(address));
            gone.extend(old);
            old.is_none()
        });
        // No question goes to it at the next look either.
        if let Some(hints) = self.server(&Name::root()) {
            hints.addresses.retain(|address| !gone.contains(address));
        }
    }

    fn server(&mut self, name: &Name<'_>) -> Option<&mut ListedServer> {
        self.servers.iter_mut().find(|server| server.name == *name)
    }

    /// Why the zone above gave no parent: the end of the sends, where that stopped it.
    fn unclear(&self, zone: Name<'static>, name: Name<'static>) -> NoParent {
        match self
            .missing
            .iter()
            .any(|missing| missing.why == Unasked::Spent)
        {
            true => NoParent::Spent,
            false => NoParent::Unclear { zone, name },
        }
    }

    /// Put `address`, which answers for the parent, in the list under `name`, and say whether it
    /// is new to the look. A server that answers for the parent has only the bound of all
    /// addresses: hints and servers of the zone above can share one name.
    fn holder(&mut self, parent: &Name<'static>, name: &Name<'static>, address: IpAddr) -> bool {
        let full = !self.addresses.contains(&address) && self.addresses.len() >= MOST_ADDRESSES;
        if full {
            self.lacks(parent, None, Unasked::OverBound);
            return false;
        }
        let Some(server) = self.entry(parent, name) else {
            return false;
        };
        if !server.addresses.contains(&address) {
            server.addresses.push(address);
        }
        self.addresses.insert(address)
    }

    /// The entry of `name`, where there is room for it.
    fn entry(&mut self, parent: &Name<'static>, name: &Name<'static>) -> Option<&mut ListedServer> {
        if self.server(name).is_none() {
            if self.servers.len() >= MOST_NAMES {
                self.lacks(parent, None, Unasked::OverBound);
                return None;
            }
            self.servers.push(ListedServer {
                name: name.clone(),
                delegated: false,
                at_apex: false,
                addresses: Vec::new(),
            });
        }
        self.server(name)
    }

    /// Put `address` of `name` in the list, and say whether it is new to the look.
    fn address(&mut self, parent: &Name<'static>, name: &Name<'static>, address: IpAddr) -> bool {
        let known = self.addresses.contains(&address);
        let full = !known && self.addresses.len() >= MOST_ADDRESSES;
        let Some(server) = self.entry(parent, name) else {
            return false;
        };
        if server.addresses.contains(&address) {
            return false;
        }
        if full || server.addresses.len() >= MOST_OF_ONE_NAME {
            self.lacks(name, None, Unasked::OverBound);
            return false;
        }
        server.addresses.push(address);
        self.addresses.insert(address)
    }

    /// Put `name` in the list with its addresses, and give those that are new to the look.
    async fn add(
        &mut self,
        descent: &mut Descent,
        parent: &Name<'static>,
        name: &Name<'static>,
        glue: &[IpAddr],
    ) -> Vec<IpAddr> {
        if self.entry(parent, name).is_none() {
            return Vec::new();
        }
        if descent.wire.late() {
            self.lacks(name, None, Unasked::Spent);
            return Vec::new();
        }
        let mut found = descent.lookup(name, 0).await;
        if let Some(why) = found.lacking {
            self.lacks(name, None, why);
        }
        // A resolver can use the glue, so the look asks it too.
        found.addresses.extend(glue);
        self.named.push((name.clone(), found.addresses.clone()));
        // Counted before the rules of this host, which can leave out each address that shows a bound.
        if found.over || found.addresses.len() > MOST_OF_ONE_NAME {
            self.lacks(name, None, Unasked::OverBound);
        }
        if found.addresses.is_empty() {
            self.lacks(name, None, Unasked::NoAddress);
        }
        let mut new = Vec::new();
        for address in found.addresses {
            if let Err(why) = askable(address, descent.wire.walk.family) {
                self.lacks(name, Some(address), why);
                continue;
            }
            if self.address(parent, name, address) {
                new.push(address);
            }
        }
        new
    }

    /// Put each address of a named server that no lookup and no glue gave for the name into an entry of
    /// its own. It answers for the parent, and the name of its zone stands in for its own, so it can be
    /// another machine than the server with that name.
    fn part_strays(&mut self) {
        let mut strays = Vec::new();
        let named = &self.named;
        for server in &mut self.servers {
            if !server.delegated && !server.at_apex {
                continue;
            }
            let of_name = |address: &IpAddr| {
                let mut named = named.iter().filter(|(name, _)| *name == server.name);
                named.any(|(_, of)| of.contains(address))
            };
            let (own, stray) = server.addresses.iter().partition(|one| of_name(one));
            server.addresses = own;
            if !Vec::is_empty(&stray) {
                strays.push(ListedServer {
                    name: server.name.clone(),
                    delegated: false,
                    at_apex: false,
                    addresses: stray,
                });
            }
        }
        self.servers.extend(strays);
    }

    /// Give what each silent address lacks to the servers that have it: each address that was
    /// asked is in one of them.
    fn settle(&mut self) {
        for (address, why) in std::mem::take(&mut self.silent) {
            let named: Vec<Name<'static>> = self
                .servers
                .iter()
                .filter(|server| server.addresses.contains(&address))
                .map(|server| server.name.clone())
                .collect();
            for name in named {
                self.lacks(&name, Some(address), why);
            }
        }
    }
}

impl Iteration {
    /// The families that the walk sends to.
    pub fn family(&self) -> Family {
        self.family
    }

    /// The parent zone of `apex` and each of its servers, asked on the wire from the root hints.
    ///
    /// The servers are those that the delegations of the parent name, those that answer for it at
    /// the zone above, and those of the NS set at its apex, which each address of the parent is
    /// asked for. Every send counts in `budget`.
    pub async fn parent_servers(
        &self,
        apex: &Name<'static>,
        budget: &LookBudget,
        deadline: std::time::Instant,
    ) -> Result<ParentServers, NoParent> {
        let Some(above) = apex.parent() else {
            return Err(NoParent::Root);
        };
        let above = above.into_owned();
        let wire = Wire {
            walk: self.clone(),
            budget: budget.clone(),
            deadline: deadline.into(),
        };
        let mut descent = Descent {
            wire,
            cuts: HashMap::new(),
            found: HashMap::new(),
            silent: HashSet::new(),
        };
        let mut list = List::default();
        let parent = descent.parent(&above, &mut list).await?;
        let zone = parent.zone;
        let mut new = Vec::new();
        // The root has no delegation, so the hints start its list, and its apex set names it.
        if zone.is_root() {
            for address in descent.wire.walk.priming.hints.iter().copied() {
                match askable(address, descent.wire.walk.family) {
                    Ok(()) if list.holder(&zone, &zone, address) => new.push(address),
                    Ok(()) => {}
                    Err(why) => list.lacks(&zone, Some(address), why),
                }
            }
        }
        for (address, server) in &parent.holders {
            if list.holder(&zone, server, *address) {
                new.push(*address);
            }
        }
        for (name, glue) in &parent.delegated {
            new.extend(list.add(&mut descent, &zone, name, glue).await);
            if let Some(server) = list.server(name) {
                server.delegated = true;
            }
        }
        let mut at_apex: Vec<Name<'static>> = Vec::new();
        // The NS set that a server of the zone above gave is a set at the apex of the parent.
        for name in &parent.held {
            new.extend(list.add(&mut descent, &zone, name, &[]).await);
            at_apex.push(name.clone());
        }
        while !new.is_empty() {
            let asked = std::mem::take(&mut new);
            let mut named = Vec::new();
            for (address, reply) in ask_each(&descent.wire, &zone, RecordType::NS, asked).await {
                match apex_set(reply, &zone) {
                    Ok(names) => join_names(&mut named, names),
                    Err(why) => list.silent.push((address, why)),
                }
            }
            for name in named {
                if at_apex.contains(&name) || at_apex.len() > MOST_NAMES {
                    continue;
                }
                new.extend(list.add(&mut descent, &zone, &name, &[]).await);
                at_apex.push(name);
            }
        }
        for name in &at_apex {
            if let Some(server) = list.server(name) {
                server.at_apex = true;
            }
        }
        list.settle();
        if zone.is_root() {
            list.drop_old_hints();
        }
        list.part_strays();
        Ok(ParentServers {
            zone,
            servers: list.servers,
            missing: list.missing,
        })
    }
}

/// Put `more` into `names`, each once, and no more than shows that they are above [`MOST_NAMES`].
fn join_names(names: &mut Vec<Name<'static>>, more: Vec<Name<'static>>) {
    for name in more {
        if names.len() <= MOST_NAMES && !names.contains(&name) {
            names.push(name);
        }
    }
}

/// The NS set at the apex of `zone` as `reply` gives it.
fn apex_set(
    reply: Result<Message<'static>, NoReply>,
    zone: &Name<'_>,
) -> Result<Vec<Name<'static>>, Unasked> {
    match reply {
        Ok(reply) => {
            let named = targets(&reply.answers, zone);
            let taken =
                reply.flags.authoritative() && reply.rcode() == Rcode::NOERROR && !named.is_empty();
            taken.then_some(named).ok_or(Unasked::NoApexSet)
        }
        Err(failed) => Err(failed.lacks(Unasked::NoApexSet)),
    }
}

/// The reply of each of `addresses` to `qtype` of `name`, [`AT_ONCE`] at a time.
async fn ask_each(
    wire: &Wire,
    name: &Name<'static>,
    qtype: RecordType,
    addresses: Vec<IpAddr>,
) -> Vec<(IpAddr, Result<Message<'static>, NoReply>)> {
    let mut asking = JoinSet::new();
    let mut replies = BTreeMap::new();
    let asked = addresses.clone();
    let mut left = addresses.into_iter();
    loop {
        while asking.len() < AT_ONCE
            && let Some(address) = left.next()
        {
            let (wire, name) = (wire.clone(), name.clone());
            asking.spawn(async move { (address, wire.ask(&name, qtype, address).await) });
        }
        match asking.join_next().await {
            Some(reply) => replies.extend(reply.ok()),
            None => break,
        }
    }
    // An address whose task panicked was not asked in full.
    let reply = |address: IpAddr| {
        let reply = replies.remove(&address);
        (address, reply.unwrap_or(Err(NoReply::Untried)))
    };
    asked.into_iter().map(reply).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
