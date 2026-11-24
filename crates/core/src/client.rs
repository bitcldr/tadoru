//! What a client is called, the number the query path carries instead, and the table
//! that turns one into the other.
//!
//! Five types, and the split is what each one is for. A [`ClientName`] is what an
//! operator wrote and what a log row shows. A [`ClientId`] is where that name sits
//! in one revision's table, so a request carries a number and the writer turns it
//! back into a name. A [`Clients`] is that table, and it holds which group each
//! client is in. A [`GroupName`] and a [`GroupId`] are the same pair for a group.
//!
//! The group names are here and what a group blocks is in `config`. A group carries
//! compiled rules and a list of source ids, and `core` cannot name those types.
//!
//! In `core` because `config` builds the table and `pipeline` reads it, and neither
//! crate can name a type inside the other. The
//! table is here and the file is in `config`, which is the same split `blocking.toml`
//! already has with `blocklist`: the reader must not need to know the shape of a TOML
//! file.
//!
//! What this file holds is the lookup and its invariants. What `config` holds is the
//! refusals, because a message names the file, the setting and the clients.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use dns_proto::IpNet;

use crate::Observed;

/// Why some text is not a client name or a group name.
///
/// One enum for the two, because the two names have one alphabet and one length. A
/// caller says which kind it was reading, and this says what was wrong with it.
///
/// A detail enum rather than a crate error, the same as `blocklist::IdProblem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameProblem {
    Empty,
    TooLong { bytes: usize, limit: usize },
    Character { byte: u8 },
}

impl core::fmt::Display for NameProblem {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => write!(out, "it is empty"),
            Self::TooLong { bytes, limit } => {
                write!(out, "it is {bytes} bytes, and a name holds {limit}")
            }
            Self::Character { byte } => write!(
                out,
                "it holds the byte {byte:#04x}, and a name holds lower case letters, \
                 digits and -"
            ),
        }
    }
}

/// What a client is called.
///
/// One word an operator reads: it names the client in `clients.toml`, the group it
/// joins, and the column a query log row carries. So it is
/// checked like a name rather than kept as a string.
///
/// The same alphabet as a blocklist source id, for one reason: a reader of a log
/// row meets both, and two spellings of "a name in this server" is one thing
/// written twice.
///
/// The text is shared, so a clone is a count and no copy: a row of the query log takes one for
/// each query.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientName(Arc<str>);

impl ClientName {
    /// The longest name, in bytes.
    pub const MAX: usize = 40;

    /// The client every query that matches no selector gets.
    ///
    /// Reserved. A `[[client]]` that takes this name is refused, because the
    /// fallback is not a client to declare: it has no selectors, and a second thing
    /// with this name makes a log row ambiguous.
    pub const FALLBACK: &'static str = "default";

    /// Read one name.
    ///
    /// Uniqueness is not checked here. One file holds the clients, and the file is
    /// what knows whether a name is in it twice.
    pub fn new(text: &str) -> Result<Self, NameProblem> {
        if text.is_empty() {
            return Err(NameProblem::Empty);
        }
        if text.len() > Self::MAX {
            return Err(NameProblem::TooLong {
                bytes: text.len(),
                limit: Self::MAX,
            });
        }
        for byte in text.bytes() {
            let allowed = byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
            if !allowed {
                return Err(NameProblem::Character { byte });
            }
        }
        Ok(Self(Arc::from(text)))
    }

    /// The name of the fallback client, which every table holds at index zero.
    pub fn fallback() -> Self {
        Self(Arc::from(Self::FALLBACK))
    }

    /// Whether this is the name of the fallback client.
    pub fn is_fallback(&self) -> bool {
        &*self.0 == Self::FALLBACK
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for ClientName {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(&self.0)
    }
}

/// Which client, as a place in one revision's table.
///
/// A number rather than a name, because the query path answers "who asked" for
/// every query and a name is an allocation. The log writer asks the table what the
/// number means, so the row still carries the word an operator wrote.
///
/// An id belongs to the table it came from. Two revisions can number their clients differently, so
/// an id is never stored and never sent anywhere: a snapshot holds the table and the ids together,
/// as a policy is published already.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(u16);

impl ClientId {
    /// The fallback client, which every table holds at index zero.
    ///
    /// A table with no clients in it still has this one, so "who asked" always has
    /// an answer and the caller never handles an absent client.
    pub const FALLBACK: Self = Self(0);

    /// The last place an id can name.
    ///
    /// A table holds one more client than this number, because the first place is
    /// zero.
    pub const MAX: usize = u16::MAX as usize;

    /// The client at one place in the table, or `None` past what an id can count.
    ///
    /// The bound is the width of the number rather than a policy. `clients.toml`
    /// carries its own, much smaller, limit on how many clients a file names.
    ///
    /// Inside this crate only, so the ids another crate holds are [`Self::FALLBACK`]
    /// and what [`Clients::add`] gave it. That is what makes a claimed selector belong
    /// to a client the table names, without a third arm on every `claim` method for a
    /// number no caller can build. Found by review.
    pub(crate) fn at(index: usize) -> Option<Self> {
        u16::try_from(index).ok().map(Self)
    }

    /// Where in the table this is.
    pub fn index(self) -> usize {
        usize::from(self.0)
    }
}

impl Default for ClientId {
    /// The fallback client. A query nothing matched is that client, not an absent
    /// one.
    fn default() -> Self {
        Self::FALLBACK
    }
}

/// What a group of clients is called.
///
/// A group is a policy with a name, and a client belongs to one.
/// The name reaches an operator in three places: the
/// `[[group]]` block that declares it, the `group` key of a client that joins it, and
/// the column a blocked query's log row carries.
///
/// Its own type rather than a [`ClientName`], for one difference that matters.
/// `default` is a group an operator can declare and change, because every client with
/// no `group` key is in it. `default` as a client name is refused, because the
/// fallback client has no selectors to declare. One type with two rules about one
/// word is a type whose `is_fallback` means two things.
///
/// The alphabet and the length are the client name's, and [`NameProblem`] is shared.
/// A reader of a log row meets both names, so two spellings of "a name in this
/// server" would be one thing written twice.
///
/// The text is shared, for the reason [`ClientName`] gives.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupName(Arc<str>);

impl GroupName {
    /// The longest name, in bytes.
    pub const MAX: usize = ClientName::MAX;

    /// The group every client with no `group` key is in.
    pub const DEFAULT: &'static str = "default";

    /// Read one name.
    ///
    /// Uniqueness is not checked here, and neither is whether a group by this name is
    /// declared. One file holds the groups and the clients, and the file is what
    /// knows both.
    pub fn new(text: &str) -> Result<Self, NameProblem> {
        // The same check, once. A second copy of the alphabet is a second place to
        // change it.
        ClientName::new(text).map(|name| Self(name.0))
    }

    /// The name of the default group, which every revision has.
    pub fn default_group() -> Self {
        Self(Arc::from(Self::DEFAULT))
    }

    /// Whether this is the name of the default group.
    pub fn is_default(&self) -> bool {
        &*self.0 == Self::DEFAULT
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for GroupName {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(&self.0)
    }
}

/// Which group, as a place in one revision's group list.
///
/// A number for the same reason [`ClientId`] is one: a request reads it per query,
/// and the list it indexes belongs to the revision that built it. So an id never
/// reaches the disk and never leaves its revision.
///
/// [`Self::at`] is public, unlike [`ClientId::at`]. There is no group table in this
/// crate to hand ids out, because a group carries its blocklist selection and its
/// compiled rules, and those are types this crate cannot name. So the crate that
/// builds the list is the crate that numbers it, and the invariant this type carries
/// is the width of the number and nothing more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupId(u16);

impl GroupId {
    /// The default group, which every revision holds at index zero.
    ///
    /// A client with no `group` key is in this group, so "which policy" always has an
    /// answer and no caller handles an absent group.
    pub const DEFAULT: Self = Self(0);

    /// The last place an id can name.
    ///
    /// A list holds one more group than this number, because the first place is zero.
    pub const MAX: usize = u16::MAX as usize;

    /// The group at one place in the list, or `None` past what an id can count.
    pub fn at(index: usize) -> Option<Self> {
        u16::try_from(index).ok().map(Self)
    }

    /// Where in the list this is.
    pub fn index(self) -> usize {
        usize::from(self.0)
    }
}

impl Default for GroupId {
    /// The default group. A client that joins nothing is in it, not in an absent one.
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a name did not join a table.
///
/// Two reasons rather than one, because the caller writes a different refusal for
/// each: one names the client that already has the name, and the other names the
/// count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAdded {
    /// The table already names that client, and this is the id it has.
    Already(ClientId),
    /// The table holds as many clients as an id can count.
    Full,
}

/// One address that two selectors name, at two ranks.
///
/// A `/32` or a `/128` subnet is one address, and an `addresses` entry for that same
/// address is the same rule at a different rank. Which rank wins is then an accident
/// of which key the operator wrote, so [`Clients::written_twice`] reports it and the
/// caller refuses it.
///
/// The two ids are equal where one client wrote both, which is one block to fix
/// rather than two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrittenTwice {
    /// The subnet, which holds the one address.
    pub net: IpNet,
    /// The client that named it under `addresses`.
    pub by_address: ClientId,
    /// The client that named it under `subnets`.
    pub by_subnet: ClientId,
}

/// The selectors that pick one client, as one revision's table holds them.
///
/// In a stable order, so two reads of one revision answer the same lists: the exact
/// addresses sorted, the subnets longest first and then by address, and the listening
/// addresses sorted. The fields are private, so a value always holds that order.
///
/// Each list is empty for the `default` client, which is every query that no selector
/// picks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selectors {
    addresses: Vec<IpAddr>,
    subnets: Vec<IpNet>,
    arrived_on: Vec<IpAddr>,
}

impl Selectors {
    /// The exact addresses, sorted.
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// The subnets, longest prefix first, and by address where two are as long.
    pub fn subnets(&self) -> &[IpNet] {
        &self.subnets
    }

    /// The listening addresses of this server that pick the client, sorted.
    pub fn arrived_on(&self) -> &[IpAddr] {
        &self.arrived_on
    }
}

/// The clients of one revision, ready to answer "who is this".
///
/// The fields are private, and the three `claim` methods refuse a key that is taken.
/// So a value of this type holds one client per key in each table and a name for
/// every id, however it was built.
///
/// A name for every id holds because [`ClientId::at`] is private to this crate. The
/// ids another crate has are [`ClientId::FALLBACK`], which [`Default`] names, and what
/// [`add`](Self::add) gave it. A `claim` method therefore takes an id this table
/// already names, and needs no arm for one it does not. Found by review.
///
/// One case is left: an id from one table, claimed in a second table that is shorter. The
/// type does not stop it, and a builder that tied each id to its own table would fight the
/// borrow checker, because a refusal reads the table's names while the borrow is alive. So
/// one revision builds one table, in one function, which `config` does. Review asked, and
/// this is the honest answer rather than a check that cannot be written.
///
/// One rule this type cannot hold on its own is [`written_twice`](Self::written_twice),
/// because either selector can arrive first. The caller asks after it has added
/// everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clients {
    /// Exact addresses, which is the common case on a home network.
    exact: HashMap<IpAddr, ClientId>,
    /// Prefixes, longest first, so the first match is the most specific.
    subnets: Vec<(IpNet, ClientId)>,
    /// The listening addresses a client claims.
    arrived_on: HashMap<IpAddr, ClientId>,
    /// What each id means. `names[0]` is `default`, which is why an unmatched query
    /// has an answer.
    names: Vec<ClientName>,
    /// Which group each client is in, at the same index as its name.
    ///
    /// Here rather than in a table of its own, because the two vectors have to be the
    /// same length and one owner is what makes that true. [`add`](Self::add) grows
    /// both, so every id this table names has a group, and a client that joins
    /// nothing is in [`GroupId::DEFAULT`].
    groups: Vec<GroupId>,
}

impl Default for Clients {
    /// The `default` client alone.
    ///
    /// Not derived: a derived default has an empty `names`, and then the id every
    /// unmatched query gets means nothing.
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            subnets: Vec::new(),
            arrived_on: HashMap::new(),
            names: vec![ClientName::fallback()],
            groups: vec![GroupId::DEFAULT],
        }
    }
}

impl Clients {
    /// Who asked, or the `default` client.
    ///
    /// The order is fixed rather than by the order of the file: an exact address, the
    /// longest matching subnet, an `arrived_on` address, then `default`. Most
    /// specific first, and a file where moving two blocks changes the policy is a
    /// file nobody can review.
    ///
    /// The scan over subnets is a scan because they are sorted longest prefix first,
    /// so the first one that contains the address is the most specific one that
    /// does. A home network names tens of prefixes, which is a handful of
    /// comparisons and needs no tree.
    pub fn of(&self, observed: &Observed) -> ClientId {
        if let Some(id) = self.of_address(observed.client.ip()) {
            return id;
        }
        if let Some(id) = self.arrived_on.get(&observed.arrived_on.ip()) {
            return *id;
        }
        ClientId::FALLBACK
    }

    /// The client that `address` selects by itself: an exact address, then the longest matching
    /// subnet. `None` where neither holds it.
    ///
    /// Public for the blocking search, which has an address and no listener, so it reads no
    /// `arrived_on` selector.
    pub fn of_address(&self, address: IpAddr) -> Option<ClientId> {
        if let Some(id) = self.exact.get(&address) {
            return Some(*id);
        }
        self.subnets
            .iter()
            .find(|(net, _)| net.contains(address))
            .map(|(_, id)| *id)
    }

    /// Who asked, reading what a trusted sender claimed before what the socket says.
    ///
    /// A resolver in front of this one sends every query from its own address, so every query
    /// from it looks like one client. A subnet it claimed, and this server trusts it to claim, is
    /// the client behind it. The claim selects an exact address where it covers one
    /// address, and otherwise a subnet at least as wide as the claim: a claimed `/24` falls in a
    /// written `/16` or `/24`, and not in a `/28`, because the claim does not say which `/28` it
    /// is. Then the client address that a trusted proxy or a load balancer named, by an exact
    /// address and then by a subnet. Where no claim selects a client, the socket decides as
    /// [`Clients::of`] does: the peer, then `arrived_on`, then `default`.
    pub fn of_identity(&self, identity: &crate::Identity) -> ClientId {
        if let Some(claimed) = identity.delegated.client_subnet() {
            let address = claimed.address();
            let whole = match address {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if claimed.prefix() == whole
                && let Some(id) = self.exact.get(&address)
            {
                return *id;
            }
            if let Some((_, id)) = self
                .subnets
                .iter()
                .find(|(net, _)| net.prefix() <= claimed.prefix() && net.contains(address))
            {
                return *id;
            }
        }
        // The client behind a trusted proxy or a load balancer, after the subnet and before the
        // socket, as the claim of a sender the operator trusts. A claimed address the table does
        // not hold leaves the choice to the peer, which sits closer to the client than the listener
        // does. Then `arrived_on` and `default`, as `of` reads them.
        if let Some(address) = identity.delegated.client_address()
            && let Some(id) = self.of_address(address)
        {
            return id;
        }
        self.of(&identity.observed)
    }

    /// What one id means, or `None` for an id past the end of this table.
    ///
    /// `Option` rather than the `default` client, because an id this table cannot
    /// name is a caller holding a number from somewhere else. Answering `default`
    /// writes a log row naming a client nobody asked about.
    ///
    /// An id from another revision is caught only where it is past the end. In range
    /// it names whatever client sits at that position here, which is why an id never
    /// reaches the disk and never leaves the revision that made it. Found by review.
    pub fn name(&self, id: ClientId) -> Option<&ClientName> {
        self.names.get(id.index())
    }

    /// Every client, `default` first, in the order the ids number them.
    pub fn names(&self) -> &[ClientName] {
        &self.names
    }

    /// Every client with the group it is in, `default` first.
    ///
    /// One iterator rather than a second slice beside [`names`](Self::names). A caller
    /// outside this crate cannot build the id of the third name, because
    /// [`ClientId::at`] is private to it, so a slice would make every caller zip two of
    /// them. A zip of two lists that drifted apart answers the shorter one and says
    /// nothing, and the two lists here grow in one place.
    pub fn pairs(&self) -> impl Iterator<Item = (&ClientName, GroupId)> {
        self.names.iter().zip(self.groups.iter().copied())
    }

    /// Every client with its id and the group it is in, `default` first, in the order of
    /// [`pairs`](Self::pairs).
    ///
    /// For a caller that asks the table about each client, such as
    /// [`selectors`](Self::selectors). The id comes from the table, so it names the client
    /// beside it, and [`ClientId::at`] stays private to this crate. A place past what an id
    /// can count is never there, because [`add`](Self::add) refuses the client that would
    /// take it.
    pub fn rows(&self) -> impl Iterator<Item = (ClientId, &ClientName, GroupId)> {
        self.pairs()
            .enumerate()
            .filter_map(|(index, (name, group))| Some((ClientId::at(index)?, name, group)))
    }

    /// How many clients were added, which is every name but `default`.
    pub fn declared(&self) -> usize {
        self.names.len().saturating_sub(1)
    }

    /// Add a client in a group, and get the id that answers for it.
    ///
    /// The name is added before its selectors are claimed, so a refusal about one of
    /// them can say which client it is about. A version of this added the name after
    /// the selectors, and then a client that named one address twice was refused with
    /// `default` as the other client. Found by review.
    ///
    /// The group is an argument rather than a second call. An earlier version had a
    /// `join(id, group)` beside this, and it ignored an id past the end of the table,
    /// so a caller that passed the wrong id got a client in the default group and no
    /// error. One call cannot leave a client in a group nobody asked for. Found by
    /// review.
    pub fn add(&mut self, name: ClientName, group: GroupId) -> Result<ClientId, NotAdded> {
        if let Some(at) = self.names.iter().position(|held| *held == name) {
            // Every position in `names` came from `at`, so this cannot be `None`.
            return Err(match ClientId::at(at) {
                Some(id) => NotAdded::Already(id),
                None => NotAdded::Full,
            });
        }
        let id = ClientId::at(self.names.len()).ok_or(NotAdded::Full)?;
        self.names.push(name);
        self.groups.push(group);
        Ok(id)
    }

    /// Which group one client is in, or `None` for an id past the end of this table.
    ///
    /// `Option` for the reason [`name`](Self::name) gives: an id this table cannot
    /// name is a caller holding a number from another revision, and answering with the
    /// default group applies a policy nobody wrote.
    pub fn group_of(&self, id: ClientId) -> Option<GroupId> {
        self.groups.get(id.index()).copied()
    }

    /// The selectors that pick one client, in the order [`Selectors`] gives.
    ///
    /// Empty for [`ClientId::FALLBACK`], and for an id that no selector of this table
    /// names. Not `Option` as [`name`](Self::name) is: an id from another table has no
    /// selectors here, and an empty answer says that without a second case. A caller
    /// that needs to know whether the id is in the table asks `name`.
    ///
    /// One walk of the two maps and the vector. A table holds a few hundred clients, so a
    /// read of every client walks them a few hundred times, which is cheap beside the
    /// answer it builds.
    pub fn selectors(&self, id: ClientId) -> Selectors {
        let mut addresses: Vec<IpAddr> = self
            .exact
            .iter()
            .filter(|(_, held)| **held == id)
            .map(|(address, _)| *address)
            .collect();
        addresses.sort_unstable();
        // The vector is longest first already. The sort is stable, so it only orders two
        // subnets of one length, by address rather than by the order of the file.
        let mut subnets: Vec<IpNet> = self
            .subnets
            .iter()
            .filter(|(_, held)| *held == id)
            .map(|(net, _)| *net)
            .collect();
        subnets.sort_by(|left, right| {
            right
                .prefix()
                .cmp(&left.prefix())
                .then_with(|| left.address().cmp(&right.address()))
        });
        let mut arrived_on: Vec<IpAddr> = self
            .arrived_on
            .iter()
            .filter(|(_, held)| **held == id)
            .map(|(address, _)| *address)
            .collect();
        arrived_on.sort_unstable();
        Selectors {
            addresses,
            subnets,
            arrived_on,
        }
    }

    /// Give one exact address to a client, or name the client that has it.
    pub fn claim_address(&mut self, address: IpAddr, id: ClientId) -> Result<(), ClientId> {
        match self.exact.get(&address) {
            Some(held) => Err(*held),
            None => {
                self.exact.insert(address, id);
                Ok(())
            }
        }
    }

    /// Give one subnet to a client, or name the client that has it.
    ///
    /// Canonically equal rather than equal as text, because [`IpNet`] refuses an
    /// address with a bit outside its prefix. So two readable spellings of one range
    /// are already one value.
    ///
    /// Inserted in place rather than sorted afterward, so the table answers correctly
    /// at every moment and there is no step a caller can forget. The position is
    /// after every prefix at least as long, which keeps two ranges of one width in
    /// the order they were added.
    pub fn claim_subnet(&mut self, net: IpNet, id: ClientId) -> Result<(), ClientId> {
        if let Some((_, held)) = self.subnets.iter().find(|(seen, _)| *seen == net) {
            return Err(*held);
        }
        let at = self
            .subnets
            .partition_point(|(seen, _)| seen.prefix() >= net.prefix());
        self.subnets.insert(at, (net, id));
        Ok(())
    }

    /// Give one listening address to a client, or name the client that has it.
    pub fn claim_arrived_on(&mut self, address: IpAddr, id: ClientId) -> Result<(), ClientId> {
        match self.arrived_on.get(&address) {
            Some(held) => Err(*held),
            None => {
                self.arrived_on.insert(address, id);
                Ok(())
            }
        }
    }

    /// The first address this table holds under two selectors, if there is one.
    ///
    /// Asked after everything is added, because either selector can be written first
    /// and a check while the table is being filled catches one order and not the
    /// other.
    pub fn written_twice(&self) -> Option<WrittenTwice> {
        self.subnets
            .iter()
            .filter(|(net, _)| net.is_one_address())
            .find_map(|(net, by_subnet)| {
                self.exact
                    .get(&net.address())
                    .map(|by_address| WrittenTwice {
                        net: *net,
                        by_address: *by_address,
                        by_subnet: *by_subnet,
                    })
            })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::Transport;

    /// A query from one address, sent to one of this server's own addresses.
    fn asked(client: &str, arrived_on: &str) -> Observed {
        let address =
            |text: &str, port| std::net::SocketAddr::new(text.parse().expect("an address"), port);
        Observed {
            client: crate::PeerAddress::new(address(client, 53535)).expect("not mapped"),
            arrived_on: address(arrived_on, 53),
            transport: Transport::Udp,
        }
    }

    /// One client, with a name that is not `default`, in the default group.
    fn add(table: &mut Clients, name: &str) -> ClientId {
        table
            .add(ClientName::new(name).expect("a name"), GroupId::DEFAULT)
            .expect("a client this table can hold")
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"))
    }

    /// What the table answers, as the name rather than the number, because the
    /// number is a place in a table a reader of this test does not hold.
    fn who(table: &Clients, observed: &Observed) -> String {
        table
            .name(table.of(observed))
            .expect("an id from this table has a name")
            .to_string()
    }

    /// A claim from a trusted sender selects the client behind it: a subnet at least as wide as
    /// the claim, and the socket's own answer where the claim selects nothing.
    #[test]
    fn a_claimed_subnet_selects_the_client_behind_the_sender() {
        let mut table = Clients::default();
        let wide = add(&mut table, "wide");
        let narrow = add(&mut table, "narrow");
        let forwarder = add(&mut table, "forwarder");
        table.claim_subnet(net("198.51.100.0/24"), wide).unwrap();
        table.claim_subnet(net("198.51.100.0/28"), narrow).unwrap();
        table.claim_address(address("10.0.0.5"), forwarder).unwrap();
        let observed = asked("10.0.0.5", "10.0.0.53");
        let claimed = |text: &str| {
            crate::Identity::from_observed(observed)
                .with_delegated(crate::Delegated::default().with_client_subnet(net(text)))
        };
        assert_eq!(table.of_identity(&claimed("198.51.100.0/24")), wide);
        assert_eq!(
            table.of_identity(&claimed("198.51.100.0/26")),
            wide,
            "a /26 claim does not say which /28 it is"
        );
        assert_eq!(table.of_identity(&claimed("198.51.100.0/28")), narrow);
        assert_eq!(table.of_identity(&claimed("203.0.113.0/24")), forwarder);
        assert_eq!(
            table.of_identity(&crate::Identity::from_observed(observed)),
            forwarder
        );
    }

    /// The address a trusted proxy claims selects the client behind the proxy, after a claimed
    /// subnet and before the socket. The listener stays the observed one.
    #[test]
    fn a_claimed_address_selects_the_client_behind_the_proxy() {
        let mut table = Clients::default();
        let laptop = add(&mut table, "laptop");
        let branch = add(&mut table, "branch");
        let proxy = add(&mut table, "proxy");
        let door = add(&mut table, "door");
        table
            .claim_address(address("198.51.100.7"), laptop)
            .unwrap();
        table.claim_subnet(net("203.0.113.0/24"), branch).unwrap();
        table.claim_address(address("10.0.0.5"), proxy).unwrap();
        table.claim_arrived_on(address("10.0.0.80"), door).unwrap();
        let observed = asked("10.0.0.5", "10.0.0.53");
        let behind = crate::Delegated::default().with_client_address(address("198.51.100.7"));
        assert_eq!(
            table.of_identity(&crate::Identity::from_observed(observed).with_delegated(behind)),
            laptop
        );
        let mapped =
            crate::Delegated::default().with_client_address(address("::ffff:198.51.100.7"));
        assert_eq!(
            table.of_identity(&crate::Identity::from_observed(observed).with_delegated(mapped)),
            laptop,
            "a mapped address is the IPv4 one"
        );
        assert_eq!(
            table.of_identity(
                &crate::Identity::from_observed(observed)
                    .with_delegated(behind.with_client_subnet(net("203.0.113.0/24")))
            ),
            branch,
            "a claimed subnet comes first"
        );
        assert_eq!(
            table.of_identity(&crate::Identity::from_observed(observed)),
            proxy,
            "with no claim the socket answers"
        );
        // A claimed address the table does not hold leaves the choice to the peer, and then to the
        // listener the query arrived on.
        let at_the_door = asked("10.0.0.5", "10.0.0.80");
        let stranger = crate::Delegated::default().with_client_address(address("192.0.2.99"));
        assert_eq!(
            table
                .of_identity(&crate::Identity::from_observed(at_the_door).with_delegated(stranger)),
            proxy
        );
        let unknown_peer = asked("10.0.0.6", "10.0.0.80");
        assert_eq!(
            table.of_identity(
                &crate::Identity::from_observed(unknown_peer).with_delegated(stranger)
            ),
            door
        );
    }

    /// `of_identity` reads each claim in the order that `of_identity` reads them: a trusted subnet
    /// claim, the claimed client address by an exact address and then by a subnet, the peer by the
    /// same two, `arrived_on`, and `default`. Each step removes the entry that answered the step
    /// before it.
    #[test]
    fn of_identity_reads_the_claims_in_order() {
        let mut table = Clients::default();
        let by_subnet_claim = add(&mut table, "by-subnet-claim");
        let claimed_exact = add(&mut table, "claimed-exact");
        let claimed_subnet = add(&mut table, "claimed-subnet");
        let peer_exact = add(&mut table, "peer-exact");
        let peer_subnet = add(&mut table, "peer-subnet");
        let door = add(&mut table, "door");
        table
            .claim_subnet(net("203.0.113.0/24"), by_subnet_claim)
            .unwrap();
        table
            .claim_address(address("198.51.100.7"), claimed_exact)
            .unwrap();
        table
            .claim_subnet(net("198.51.100.0/24"), claimed_subnet)
            .unwrap();
        table
            .claim_address(address("10.0.0.5"), peer_exact)
            .unwrap();
        table.claim_subnet(net("10.0.0.0/24"), peer_subnet).unwrap();
        table.claim_arrived_on(address("10.9.9.53"), door).unwrap();
        let of = |peer: &str, claimed: Option<&str>, subnet: Option<&str>| {
            let mut delegated = crate::Delegated::default();
            if let Some(claimed) = claimed {
                delegated = delegated.with_client_address(address(claimed));
            }
            if let Some(subnet) = subnet {
                delegated = delegated.with_client_subnet(net(subnet));
            }
            table.of_identity(
                &crate::Identity::from_observed(asked(peer, "10.9.9.53")).with_delegated(delegated),
            )
        };
        assert_eq!(
            of("10.0.0.5", Some("198.51.100.7"), Some("203.0.113.0/24")),
            by_subnet_claim,
            "1: the trusted subnet claim"
        );
        assert_eq!(
            of("10.0.0.5", Some("198.51.100.7"), None),
            claimed_exact,
            "2: the claimed address, exact"
        );
        assert_eq!(
            of("10.0.0.5", Some("198.51.100.8"), None),
            claimed_subnet,
            "2: the claimed address, by subnet"
        );
        assert_eq!(
            of("10.0.0.5", Some("192.0.2.99"), None),
            peer_exact,
            "3: the peer, exact"
        );
        assert_eq!(
            of("10.0.0.6", Some("192.0.2.99"), None),
            peer_subnet,
            "3: the peer, by subnet"
        );
        assert_eq!(
            of("172.16.0.1", Some("192.0.2.99"), None),
            door,
            "4: arrived_on"
        );
        let mut bare = Clients::default();
        add(&mut bare, "unused");
        assert_eq!(
            bare.of_identity(
                &crate::Identity::from_observed(asked("172.16.0.1", "10.9.9.53")).with_delegated(
                    crate::Delegated::default().with_client_address(address("192.0.2.99"))
                )
            ),
            ClientId::FALLBACK,
            "5: default"
        );
    }

    #[test]
    fn a_name_is_lower_case_letters_digits_and_hyphens() {
        assert_eq!(
            ClientName::new("kids-tablet").map(|name| name.to_string()),
            Ok(String::from("kids-tablet"))
        );
        assert_eq!(ClientName::new(""), Err(NameProblem::Empty));
        assert_eq!(
            ClientName::new("Kids"),
            Err(NameProblem::Character { byte: b'K' })
        );
        assert_eq!(
            ClientName::new("kids tablet"),
            Err(NameProblem::Character { byte: b' ' })
        );
        assert_eq!(
            ClientName::new(&"a".repeat(ClientName::MAX + 1)),
            Err(NameProblem::TooLong {
                bytes: ClientName::MAX + 1,
                limit: ClientName::MAX
            })
        );
    }

    /// `default` is a name this type reads. The file is what refuses it, because
    /// the refusal names the file and the client.
    #[test]
    fn the_fallback_name_is_a_name_this_type_reads() {
        let name = ClientName::new(ClientName::FALLBACK).expect("a name");
        assert!(name.is_fallback());
        assert_eq!(name, ClientName::fallback());
        assert!(!ClientName::new("kids").expect("a name").is_fallback());
    }

    /// A clone of a client name or a group name shares its text and copies none of it, so the row
    /// of a query takes the name for a count. Breaks: hold a `String` again, and the two texts sit
    /// at two places.
    #[test]
    fn a_clone_of_a_name_shares_its_text() {
        let client = ClientName::new("kids-tablet").expect("a name");
        assert_eq!(client.clone().as_str().as_ptr(), client.as_str().as_ptr());
        let group = GroupName::new("kids").expect("a name");
        assert_eq!(group.clone().as_str().as_ptr(), group.as_str().as_ptr());
    }

    #[test]
    fn an_id_is_a_place_in_the_table() {
        assert_eq!(ClientId::FALLBACK.index(), 0);
        assert_eq!(ClientId::default(), ClientId::FALLBACK);
        assert_eq!(ClientId::at(7).expect("in range").index(), 7);
        assert_eq!(ClientId::at(ClientId::MAX + 1), None);
    }

    /// An empty table is the `default` client, and every query is it.
    #[test]
    fn a_table_with_no_client_answers_default() {
        let table = Clients::default();
        assert_eq!(table.declared(), 0);
        assert_eq!(table.names(), [ClientName::fallback()]);
        assert_eq!(
            table.of(&asked("192.168.1.42", "10.0.5.53")),
            ClientId::FALLBACK
        );
        assert_eq!(who(&table, &asked("192.168.1.42", "10.0.5.53")), "default");
    }

    /// An exact address wins over a subnet that holds it, and a subnet wins over the
    /// listening address. This is the property the fixed order is for.
    #[test]
    fn the_order_is_exact_then_subnet_then_arrived_on() {
        let mut table = Clients::default();
        let machine = add(&mut table, "the-machine");
        table
            .claim_address(address("192.168.1.42"), machine)
            .expect("free");
        let link = add(&mut table, "the-link");
        table
            .claim_subnet(net("192.168.1.0/24"), link)
            .expect("free");
        let listener = add(&mut table, "the-listener");
        table
            .claim_arrived_on(address("10.0.5.53"), listener)
            .expect("free");

        assert_eq!(
            who(&table, &asked("192.168.1.42", "10.0.5.53")),
            "the-machine"
        );
        assert_eq!(who(&table, &asked("192.168.1.43", "10.0.5.53")), "the-link");
        assert_eq!(who(&table, &asked("10.1.1.1", "10.0.5.53")), "the-listener");
        assert_eq!(who(&table, &asked("10.1.1.1", "10.0.0.53")), "default");
        assert_eq!(table.declared(), 3);
    }

    /// The longest prefix wins, whichever order the subnets were added in. The table
    /// sorts as it inserts, so there is no step between the last claim and the first
    /// lookup.
    #[test]
    fn the_longest_prefix_wins_whichever_order_it_arrived_in() {
        let mut wide_first = Clients::default();
        let wide = add(&mut wide_first, "wide");
        wide_first
            .claim_subnet(net("10.0.0.0/24"), wide)
            .expect("free");
        let narrow = add(&mut wide_first, "narrow");
        wide_first
            .claim_subnet(net("10.0.0.16/28"), narrow)
            .expect("free");

        let mut narrow_first = Clients::default();
        let narrow = add(&mut narrow_first, "narrow");
        narrow_first
            .claim_subnet(net("10.0.0.16/28"), narrow)
            .expect("free");
        let wide = add(&mut narrow_first, "wide");
        narrow_first
            .claim_subnet(net("10.0.0.0/24"), wide)
            .expect("free");

        for table in [&wide_first, &narrow_first] {
            assert_eq!(who(table, &asked("10.0.0.17", "10.0.5.53")), "narrow");
            assert_eq!(who(table, &asked("10.0.0.99", "10.0.5.53")), "wide");
        }
    }

    /// A claimed key names the client that holds it, so the caller can write a refusal
    /// with both clients in it. One client claiming its own key twice gets its own id
    /// back, which is one block to fix rather than two.
    #[test]
    fn a_claimed_key_names_the_client_that_holds_it() {
        let mut table = Clients::default();
        let first = add(&mut table, "kids-tablet");
        let second = add(&mut table, "the-television");
        table
            .claim_address(address("192.168.1.42"), first)
            .expect("free");
        table
            .claim_subnet(net("192.168.20.0/24"), first)
            .expect("free");
        table
            .claim_arrived_on(address("10.0.5.53"), first)
            .expect("free");

        assert_eq!(
            table.claim_address(address("192.168.1.42"), second),
            Err(first)
        );
        // The same range spelled two ways is one value, so this collides as well.
        assert_eq!(
            table.claim_subnet(net("192.168.20.0/24"), second),
            Err(first)
        );
        assert_eq!(
            table.claim_arrived_on(address("10.0.5.53"), second),
            Err(first)
        );
        assert_eq!(
            table.claim_address(address("192.168.1.42"), first),
            Err(first),
            "one client naming one address twice is refused with itself"
        );
    }

    /// A name points at one client, and `default` is a name the table already holds.
    #[test]
    fn one_name_is_one_client() {
        let mut table = Clients::default();
        let first = add(&mut table, "kids-tablet");
        assert_eq!(
            table.add(
                ClientName::new("kids-tablet").expect("a name"),
                GroupId::DEFAULT
            ),
            Err(NotAdded::Already(first))
        );
        assert_eq!(
            table.add(ClientName::fallback(), GroupId::DEFAULT),
            Err(NotAdded::Already(ClientId::FALLBACK)),
            "the fallback is in every table, so its name is taken"
        );
        assert_eq!(table.declared(), 1);
    }

    /// `10.0.0.1` under `addresses` and `10.0.0.1/32` under `subnets` are one address
    /// at two ranks. Both orders, because a check while the table fills catches one
    /// order and not the other.
    #[test]
    fn one_address_written_twice_is_reported_after_everything_is_added() {
        for subnet_first in [true, false] {
            let mut table = Clients::default();
            let range = add(&mut table, "the-range");
            let machine = add(&mut table, "the-machine");
            let claim_subnet = |table: &mut Clients| {
                table.claim_subnet(net("10.0.0.1/32"), range).expect("free");
            };
            let claim_address = |table: &mut Clients| {
                table
                    .claim_address(address("10.0.0.1"), machine)
                    .expect("free");
            };
            match subnet_first {
                true => {
                    claim_subnet(&mut table);
                    claim_address(&mut table);
                }
                false => {
                    claim_address(&mut table);
                    claim_subnet(&mut table);
                }
            }
            assert_eq!(
                table.written_twice(),
                Some(WrittenTwice {
                    net: net("10.0.0.1/32"),
                    by_address: machine,
                    by_subnet: range,
                }),
                "subnet first: {subnet_first}"
            );
        }

        // A subnet that is a range, and an address inside it, are two ranks on purpose.
        // That is the ordinary case and not a collision.
        let mut fine = Clients::default();
        let link = add(&mut fine, "the-link");
        fine.claim_subnet(net("10.0.0.0/24"), link).expect("free");
        let machine = add(&mut fine, "the-machine");
        fine.claim_address(address("10.0.0.1"), machine)
            .expect("free");
        assert_eq!(fine.written_twice(), None);
    }

    /// An id from another revision's table names nothing, rather than reading as the
    /// `default` client.
    #[test]
    fn an_id_this_table_cannot_name_is_none() {
        let mut table = Clients::default();
        let only = add(&mut table, "iot");
        assert_eq!(table.name(only).map(ClientName::as_str), Some("iot"));
        assert_eq!(table.name(ClientId::at(2).expect("in range")), None);
    }

    /// Each row carries the id that the table gave its client, so a caller outside this crate
    /// can ask about the client. The names and the groups are those of `pairs`.
    #[test]
    fn the_rows_carry_the_id_of_each_client() {
        let mut table = Clients::default();
        let laptop = add(&mut table, "laptop");
        let kids = table
            .add(
                ClientName::new("tablet").expect("a name"),
                GroupId::at(1).expect("in range"),
            )
            .expect("a client this table can hold");
        table.claim_address(address("192.168.1.20"), kids).unwrap();

        let rows: Vec<(ClientId, String, GroupId)> = table
            .rows()
            .map(|(id, name, group)| (id, name.to_string(), group))
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    ClientId::FALLBACK,
                    String::from("default"),
                    GroupId::DEFAULT
                ),
                (laptop, String::from("laptop"), GroupId::DEFAULT),
                (
                    kids,
                    String::from("tablet"),
                    GroupId::at(1).expect("in range")
                ),
            ]
        );
        for (id, name, group) in table.rows() {
            assert_eq!(table.name(id), Some(name));
            assert_eq!(table.group_of(id), Some(group));
        }
        assert_eq!(table.rows().count(), table.pairs().count());
        assert_eq!(
            table.selectors(rows[2].0).addresses(),
            &[address("192.168.1.20")]
        );
    }

    /// One client's selectors, in a fixed order, and none of another client's. The
    /// `default` client and an id past the end have none.
    #[test]
    fn the_selectors_of_a_client_are_its_own_in_a_fixed_order() {
        let mut table = Clients::default();
        let laptop = add(&mut table, "laptop");
        let other = add(&mut table, "other");
        for text in ["fd00::5", "192.168.1.30", "192.168.1.20"] {
            table.claim_address(address(text), laptop).unwrap();
        }
        table.claim_address(address("192.168.1.25"), other).unwrap();
        for text in ["10.0.2.0/24", "10.0.0.0/16", "10.0.1.0/24", "fd00::/64"] {
            table.claim_subnet(net(text), laptop).unwrap();
        }
        table.claim_subnet(net("10.0.1.128/25"), other).unwrap();
        for text in ["10.9.9.53", "10.9.9.1"] {
            table.claim_arrived_on(address(text), laptop).unwrap();
        }
        table.claim_arrived_on(address("10.9.9.2"), other).unwrap();

        let selectors = table.selectors(laptop);
        let shown = |list: Vec<String>| list.join(" ");
        assert_eq!(
            shown(
                selectors
                    .addresses()
                    .iter()
                    .map(|a| a.to_string())
                    .collect()
            ),
            "192.168.1.20 192.168.1.30 fd00::5"
        );
        assert_eq!(
            shown(selectors.subnets().iter().map(|n| n.to_string()).collect()),
            "fd00::/64 10.0.1.0/24 10.0.2.0/24 10.0.0.0/16"
        );
        assert_eq!(
            shown(
                selectors
                    .arrived_on()
                    .iter()
                    .map(|a| a.to_string())
                    .collect()
            ),
            "10.9.9.1 10.9.9.53"
        );
        assert_eq!(table.selectors(ClientId::FALLBACK), Selectors::default());
        assert_eq!(
            table.selectors(ClientId::at(3).expect("in range")),
            Selectors::default()
        );
    }

    /// One client of a drawn table, with the addresses, the subnets and the listening
    /// addresses that its claims took.
    type Given = (ClientId, Vec<IpAddr>, Vec<IpNet>, Vec<IpAddr>);

    /// A generator of the property test, xorshift, so each seed gives one run.
    struct Draws(u64);

    impl Draws {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % bound
        }
    }

    /// An address of a small space, so the subnets and the addresses of a table overlap.
    /// One in four is IPv6.
    fn drawn_address(draws: &mut Draws) -> IpAddr {
        let (high, low) = (draws.below(4), draws.below(256));
        match draws.below(4) {
            0 => IpAddr::from(std::net::Ipv6Addr::from(
                (0xfd00_u128 << 112) | (u128::from(high) << 8) | u128::from(low),
            )),
            _ => IpAddr::from([10, 0, high as u8, low as u8]),
        }
    }

    /// A subnet of that space, from a `/22` or a `/118` to one address, as `clients.toml`
    /// takes them. Never a whole family, which the file refuses.
    fn drawn_subnet(draws: &mut Draws) -> IpNet {
        match drawn_address(draws) {
            IpAddr::V4(four) => {
                let prefix = 22 + draws.below(11) as u8;
                let start = u32::from(four) & !u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
                IpNet::new(IpAddr::from(start.to_be_bytes()), prefix).expect("a masked v4 range")
            }
            IpAddr::V6(six) => {
                let prefix = 118 + draws.below(11) as u8;
                let start =
                    u128::from(six) & !u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
                IpNet::new(IpAddr::from(std::net::Ipv6Addr::from(start)), prefix)
                    .expect("a masked v6 range")
            }
        }
    }

    /// The first, the last and two drawn addresses of a subnet. For one address, that
    /// address four times.
    fn inside(draws: &mut Draws, subnet: IpNet) -> Vec<IpAddr> {
        // The bits past the prefix. None for one address, where a shift by 128 overflows.
        let host = |width: u32| {
            let bits = width - u32::from(subnet.prefix());
            u128::MAX.checked_shr(128 - bits).unwrap_or(0)
        };
        match subnet.address() {
            IpAddr::V4(four) => {
                let (start, host) = (u32::from(four), host(32) as u32);
                [
                    0,
                    host,
                    draws.below(1 << 32) as u32,
                    draws.below(1 << 32) as u32,
                ]
                .map(|bits| IpAddr::from((start | (bits & host)).to_be_bytes()))
                .to_vec()
            }
            IpAddr::V6(six) => {
                let (start, host) = (u128::from(six), host(128));
                [0, host, u128::from(draws.below(u64::MAX)), 7]
                    .map(|bits| IpAddr::from(std::net::Ipv6Addr::from(start | (bits & host))))
                    .to_vec()
            }
        }
    }

    /// For any table, `selectors` answers the selectors each client was given, and each one picks
    /// its client the way `of` resolves a query. Each kind of shadowing comes up, and the more
    /// specific client wins it, which is the control of the filters below.
    #[test]
    fn the_selectors_are_the_ones_that_pick_the_client() {
        // Exact over a subnet, exact over arrived_on, a longer subnet over a shorter one,
        // a subnet over arrived_on.
        let mut shadowed = [0usize; 4];
        let mut subnets_tested = 0usize;
        let mut one_address_tested = 0usize;
        for seed in 1..=64u64 {
            let mut draws = Draws(0x9e37_79b9_7f4a_7c15 ^ seed);
            let mut table = Clients::default();
            let mut given: Vec<Given> = Vec::new();
            for client in 0..1 + draws.below(10) {
                let id = add(&mut table, &format!("client-{client}"));
                let (mut addresses, mut subnets, mut listeners) = (vec![], vec![], vec![]);
                for _ in 0..draws.below(4) {
                    let drawn = drawn_address(&mut draws);
                    if table.claim_address(drawn, id).is_ok() {
                        addresses.push(drawn);
                    }
                }
                for _ in 0..draws.below(4) {
                    let drawn = drawn_subnet(&mut draws);
                    if table.claim_subnet(drawn, id).is_ok() {
                        subnets.push(drawn);
                    }
                }
                for _ in 0..draws.below(3) {
                    let drawn = IpAddr::from([10, 9, 9, draws.below(6) as u8]);
                    if table.claim_arrived_on(drawn, id).is_ok() {
                        listeners.push(drawn);
                    }
                }
                given.push((id, addresses, subnets, listeners));
            }
            // `clients.toml` refuses one address written as an address and as a subnet.
            if table.written_twice().is_some() {
                continue;
            }
            let at = |what: &str| format!("seed {seed}: {what}");

            // The round trip, as sets. The order is the hand-written test above.
            for (id, addresses, subnets, listeners) in &given {
                let selectors = table.selectors(*id);
                let mut addresses = addresses.clone();
                addresses.sort_unstable();
                let mut answered = selectors.subnets().to_vec();
                for subnet in subnets {
                    let found = answered.iter().position(|held| held == subnet);
                    answered.swap_remove(found.unwrap_or_else(|| panic!("{}", at("a subnet"))));
                }
                let mut listeners = listeners.clone();
                listeners.sort_unstable();
                assert_eq!(selectors.addresses(), addresses, "{}", at("addresses"));
                assert!(answered.is_empty(), "{}", at("a subnet nobody gave"));
                assert_eq!(selectors.arrived_on(), listeners, "{}", at("arrived_on"));
            }
            assert_eq!(table.selectors(ClientId::FALLBACK), Selectors::default());

            let owners: Vec<(ClientId, Selectors)> = given
                .iter()
                .map(|(id, ..)| (*id, table.selectors(*id)))
                .collect();
            let listeners: Vec<(IpAddr, ClientId)> = owners
                .iter()
                .flat_map(|(id, held)| held.arrived_on().iter().map(|on| (*on, *id)))
                .collect();
            let exact = |address: IpAddr| {
                owners
                    .iter()
                    .any(|(_, held)| held.addresses().contains(&address))
            };
            let ask = |source: IpAddr, on: IpAddr| Observed {
                client: crate::PeerAddress::new(std::net::SocketAddr::new(source, 53535))
                    .expect("not mapped"),
                arrived_on: std::net::SocketAddr::new(on, 53),
                transport: Transport::Udp,
            };
            let listener = |draws: &mut Draws| match listeners.len() {
                0 => (IpAddr::from([10, 9, 9, 200]), None),
                len => {
                    let (on, by) = listeners[draws.below(len as u64) as usize];
                    (on, Some(by))
                }
            };

            for (id, held) in &owners {
                for address in held.addresses() {
                    let (on, by) = listener(&mut draws);
                    assert_eq!(
                        table.of(&ask(*address, on)),
                        *id,
                        "{}",
                        at("an exact address")
                    );
                    let in_subnet = owners.iter().any(|(other, theirs)| {
                        other != id && theirs.subnets().iter().any(|n| n.contains(*address))
                    });
                    shadowed[0] += usize::from(in_subnet);
                    shadowed[1] += usize::from(by.is_some_and(|by| by != *id));
                }
                for subnet in held.subnets() {
                    let longer = |address: IpAddr| {
                        owners.iter().any(|(_, theirs)| {
                            theirs
                                .subnets()
                                .iter()
                                .any(|n| n.prefix() > subnet.prefix() && n.contains(address))
                        })
                    };
                    let Some(address) = inside(&mut draws, *subnet)
                        .into_iter()
                        .find(|address| !exact(*address) && !longer(*address))
                    else {
                        continue;
                    };
                    let (on, by) = listener(&mut draws);
                    assert_eq!(table.of(&ask(address, on)), *id, "{}", at("a subnet"));
                    subnets_tested += 1;
                    one_address_tested += usize::from(subnet.is_one_address());
                    let in_shorter = owners.iter().any(|(other, theirs)| {
                        other != id
                            && theirs
                                .subnets()
                                .iter()
                                .any(|n| n.prefix() < subnet.prefix() && n.contains(address))
                    });
                    shadowed[2] += usize::from(in_shorter);
                    shadowed[3] += usize::from(by.is_some_and(|by| by != *id));
                }
                for on in held.arrived_on() {
                    // No selector covers a documentation address.
                    let source = IpAddr::from([192, 0, 2, 1]);
                    assert_eq!(table.of(&ask(source, *on)), *id, "{}", at("arrived_on"));
                }
            }
        }
        assert!(
            one_address_tested > 0,
            "no subnet of one address was tested"
        );
        assert!(
            subnets_tested > 64,
            "the subnets were tested {subnets_tested} times"
        );
        assert!(
            shadowed.iter().all(|count| *count > 0),
            "each kind of shadowing came up: {shadowed:?}"
        );
    }
}
