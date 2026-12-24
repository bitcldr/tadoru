//! `clients.toml`: who is asking, by name.
//!
//! Shared. In a cluster every node runs the same copy, because a client is policy rather than a
//! fact about one machine. One selector is about a machine anyway, which is `arrived_on`: it names
//! an address this server listens on, and a rule about that address applies on whichever node holds
//! it.
//!
//! Entries rather than settings. Each `[[client]]` is a name and the selectors that
//! pick it out, and there is nothing else in the file.
//!
//! The file is optional. A state root written before this build has a generation
//! without it, and that generation still starts: no clients means every query is the
//! `default` client.
//!
//! What the checking is for: the table this builds answers "who asked" with one
//! client per query, and it can only do that where no two clients can match one
//! query at the same rank. So the refusals here are not taste. Each one names a
//! file where the lookup has two answers and no rule to pick one, and the message
//! names both clients.
//!
//! The table itself is `tadoru_core::Clients`, because `pipeline` reads it and
//! cannot name a type inside this crate. This module is the file: the keys, the
//! bounds and the refusals. `core` holds the lookup and refuses a key that is
//! taken, and this module turns that refusal into a message with the file and both
//! clients in it.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use blocklist::{Compiler, Line, Reading, Rules, SourceId};
use dns_proto::IpNet;
use tadoru_core::{
    Blocked, ClientId, ClientName, Clients, GroupId, GroupName, NotAdded, WrittenTwice,
};

use crate::blocking::{ID_PATTERN, MODES, RELAY};
use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Limit, Rule};

/// The name of this file inside the config root.
pub const FILE: &str = "clients.toml";

/// How many clients one file may name.
///
/// A homelab names the machines it has an opinion about, which is tens of them. The
/// bound is what stops a file from asking every query to walk a table nobody meant
/// to write.
pub const MAX_CLIENTS: usize = 256;

/// How many selectors one client may name, across the three kinds.
///
/// A client is a machine or a link, and both are a handful of addresses. A file that
/// wants more per client wants more clients.
pub const MAX_SELECTORS: usize = 64;

/// How many groups one revision has, `default` counted.
///
/// A group is a policy somebody wrote and has to keep reading, which is a handful in a
/// house. The same number as `blocking::MAX_SOURCES`, because a group naming every
/// source one at a time is the widest thing anybody writes here.
///
/// `default` counts, whether the file declares it or not. Counting the declared tables
/// instead makes the limit 64 groups in a file that leaves `default` alone and 65 in a
/// file that writes it, which is a limit an operator cannot predict. Found by review.
pub const MAX_GROUPS: usize = 64;

/// Every group this file can declare has a [`GroupId`].
///
/// Checked here rather than at each use, so the lookup in `validate` cannot be reading a
/// `None` that says "no group by that name" when it means "too many groups".
const _: () = assert!(MAX_GROUPS <= GroupId::MAX);

/// How many names one group may allow or block of its own.
///
/// These are the names an operator typed for these machines, and they are compiled
/// while the revision is checked. A list this long belongs in a source with a `path`.
pub const MAX_GROUP_ENTRIES: usize = 1_000;

/// The rule of each setting of this file: its two arrays of tables. The keys of one entry have
/// theirs in `raw::Client::RULES` and `raw::Group::RULES`.
///
/// `group` is the 64 tables a file can write, with `default` among them. The count holds
/// `default` whether the file writes it, so a file of groups that leaves it out carries 63, and
/// the description says so.
pub const RULES: &[Rule] = &[
    Rule::of("client", &[Limit::Tables(MAX_CLIENTS)]),
    Rule::of("group", &[Limit::Tables(MAX_GROUPS)]),
];

/// The length of a client name and of a group name.
const NAME: Limit = Limit::Length {
    least: 1,
    most: ClientName::MAX,
};

impl raw::Client {
    /// The rule of each key of one `[[client]]`, in the order that a `PATCH` writes them. `name`
    /// is required, and so is one selector, which any of the three lists gives, so no list is
    /// required alone. None has a default.
    ///
    /// The bound of the selectors is across the three lists, so each list has it alone, and the
    /// description says the rest. `group` names a `[[group]]` of the file, which its name
    /// holds to the alphabet, so the rule of `group` has no limit of its own.
    pub const RULES: &'static [Rule] = &[
        Rule::of("name", &[NAME, Limit::Pattern(ID_PATTERN)]).required(),
        Rule::of("addresses", &[Limit::MostItems(MAX_SELECTORS)]),
        Rule::of("subnets", &[Limit::MostItems(MAX_SELECTORS)]),
        Rule::of("arrived_on", &[Limit::MostItems(MAX_SELECTORS)]),
        Rule::of("group", &[]),
    ];
}

impl raw::Group {
    /// The rule of each key of one `[[group]]`, with the default that the check gives a key the
    /// entry leaves out. `name` and `sources` are required. `sources` is the word `all` or a list
    /// of 64 ids at most, a value of two shapes that no limit says. A key of the answer left out
    /// takes the one of `blocking.toml`, so it has no default here.
    pub const RULES: &'static [Rule] = &[
        Rule::of("name", &[NAME, Limit::Pattern(ID_PATTERN)]).required(),
        Rule::of("sources", &[]).required(),
        Rule::of("blocking", &[]).with_default("true"),
        Rule::of("allow", &[Limit::MostItems(MAX_GROUP_ENTRIES)]),
        Rule::of("block", &[Limit::MostItems(MAX_GROUP_ENTRIES)]),
        Rule::of("mode", &[Limit::Choices(MODES)]),
        Rule::of("block_v4", &[]),
        Rule::of("block_v6", &[]),
        Rule::of("cname_blocking", &[]),
        Rule::of("canary", &[]),
        Rule::of("private_relay", &[Limit::Choices(RELAY)]),
    ];
}

/// Which sources of `blocking.toml` a group uses.
///
/// A value with two variants rather than an absent key, so "every source that is enabled, including
/// one added tomorrow" is a thing the file says. A first draft made an absent key mean every source
/// and an empty list mean none, and review was right that two lines differing by two characters
/// must not mean opposite things.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Every source that is enabled, whichever ones those are in this revision.
    AllEnabled,
    /// These sources, in the order the group names them. Empty means no source lists,
    /// and the group still blocks the names an operator typed.
    Only(Vec<SourceId>),
}

/// One group, as a revision was checked.
///
/// What the file said, with the names compiled and the mode read. It is not what a
/// request holds: a request needs a key per source to find the content the refresh task
/// owns, and that key is built where a snapshot is published.
///
/// `blocked` is an `Option` because the default is a setting of another file. A group
/// that names no `mode` answers the way `blocking.toml` says, and this crate checks one
/// file at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupConfig {
    /// What the group is called, which is what a log row will carry.
    pub name: GroupName,
    /// Which sources apply.
    pub sources: Selection,
    /// Whether anything is tested for this group at all.
    pub blocking: bool,
    /// The names this group allows and blocks of its own, above the baseline entries.
    ///
    /// One value rather than two, because [`Rules`] is already four sets: the blocks and
    /// the allows, each exact and subtree. The baseline entries of `blocking.toml` are
    /// one `Rules` for the same reason.
    pub entries: Arc<Rules>,
    /// What a blocked answer is for this group, or `None` for the answer the global
    /// setting gives.
    pub blocked: Option<Blocked>,
    /// Whether the names inside an answer are tested for this group, or `None` for the answer
    /// the `blocking.toml` setting gives.
    ///
    /// Per group because it changes what the server protects and what it refuses. A group can
    /// keep every list and still tolerate one vendor's alias behavior, and turning the group's
    /// `blocking` off instead would take every rule away from it. Found by review, which was
    /// right that the cost of a setting does not decide where the setting belongs.
    pub cname_blocking: Option<bool>,
    /// Whether the canary domain is answered NXDOMAIN for this group, or `None` for the answer
    /// the `blocking.toml` setting gives.
    ///
    /// Per group because one group can need Firefox to keep its own encrypted resolver while the
    /// rest of the house does not.
    pub canary: Option<bool>,
    /// Whether the Private Relay names are refused for this group, or `None` for the answer the
    /// `blocking.toml` setting gives.
    pub private_relay_blocked: Option<bool>,
}

/// What `clients.toml` was checked as: the clients, and the groups they are in.
///
/// Two things in one value because they are one file, and because the link between them
/// is checked here: a client's `group` key has to name a group this file declares.
///
/// The client table is `tadoru_core::Clients`, which carries which group each client
/// joined. The groups are this crate's, because a group holds compiled rules and a
/// selection of sources, and `core` cannot name those types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    clients: Clients,
    groups: Vec<GroupConfig>,
}

impl Default for Checked {
    /// The `default` client, in the `default` group, with every enabled source.
    ///
    /// Not derived: a derived default has an empty group list, and then
    /// [`GroupId::DEFAULT`] names nothing.
    fn default() -> Self {
        Self {
            clients: Clients::default(),
            groups: vec![default_group()],
        }
    }
}

impl Checked {
    /// The clients, ready to answer "who is this".
    pub fn clients(&self) -> &Clients {
        &self.clients
    }

    /// Every group, `default` first, in the order the ids number them.
    pub fn groups(&self) -> &[GroupConfig] {
        &self.groups
    }

    /// One group, or `None` for an id past the end of this list.
    ///
    /// `Option` for the reason `Clients::name` gives: an id this revision cannot resolve
    /// is a caller holding a number from another one, and answering with the default
    /// group applies a policy nobody wrote.
    pub fn group(&self, id: GroupId) -> Option<&GroupConfig> {
        self.groups.get(id.index())
    }
}

/// The `default` group as nothing declares it: every enabled source, and no entries.
///
/// Every revision holds this group at index zero, so a client that joins nothing has a
/// policy. A file that declares `[[group]] name = "default"` replaces this value rather
/// than adding a second one.
fn default_group() -> GroupConfig {
    GroupConfig {
        name: GroupName::default_group(),
        sources: Selection::AllEnabled,
        blocking: true,
        entries: Arc::new(Rules::empty()),
        blocked: None,
        cname_blocking: None,
        canary: None,
        private_relay_blocked: None,
    }
}

/// Read, parse and check the file.
///
/// A file that is not there is the `default` client alone. The file is optional,
/// and a generation from a build before it existed has to start.
pub fn read(path: &Path) -> Result<Checked, ConfigError> {
    // The size before the read, from the same bound the write path applies.
    match std::fs::metadata(path) {
        Ok(found) if found.len() > crate::MAX_FILE_BYTES => {
            return Err(ConfigError::invalid(
                path,
                "configuration",
                format!(
                    "is {} bytes, and one configuration file holds {}",
                    found.len(),
                    crate::MAX_FILE_BYTES
                ),
            ));
        }
        _ => {}
    }
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Checked::default());
        }
        Err(error) => return Err(ConfigError::unreadable(path, &error)),
    };
    from_text(&text, path)
}

/// Parse and check text that is this file, without reading a file.
pub fn from_text(text: &str, path: &Path) -> Result<Checked, ConfigError> {
    let raw: raw::Clients =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(path, &error, text))?;
    validate(raw, path)
}

/// Check every client, and build the table the query path reads.
///
/// Nine refusals. The first six keep one client per key, which is what makes the
/// order total: two clients naming one address, two naming subnets that are
/// canonically equal, two naming one `arrived_on` address, one naming an address
/// another names as a whole subnet, two with one name, and a client called
/// `default`. The last two of those six are about the name rather than a selector,
/// so no rank comes into them (found by review of the prose). The next two are a
/// selector that cannot mean what it says: a `/0` subnet, which defeats every
/// `arrived_on` selector and is what `default` already means, and a link-local
/// IPv6 address, which names a different machine on every link. That covers a
/// subnet which holds the whole of `fe80::/10` as well as one written inside it.
/// The ninth is a client with no selector at all, which no query can ever be.
///
/// Six of the nine are a key two clients want, and `tadoru_core::Clients` is what
/// notices: each `claim` answers with the client that holds the key. This function
/// is where that answer becomes a message an operator reads.
///
/// The groups are read before the clients, because a client's `group` key names one and
/// a `[[group]]` block can sit anywhere in the file. So the group list is complete
/// before anything resolves a name against it, and the refusal for a group nobody
/// declared does not depend on the order somebody wrote the blocks in.
pub fn validate(raw: raw::Clients, file: &Path) -> Result<Checked, ConfigError> {
    let groups = groups_of(raw.group.unwrap_or_default(), file)?;
    let named = raw.client.unwrap_or_default();
    if named.len() > MAX_CLIENTS {
        return Err(ConfigError::invalid(
            file,
            "client",
            format!(
                "names {} clients, and this server carries {MAX_CLIENTS}",
                named.len()
            ),
        ));
    }

    let mut table = Clients::default();

    // The id of each client in the order of the file, so that a refusal that knows an id alone
    // finds the place of its client.
    let mut placed: Vec<ClientId> = Vec::with_capacity(named.len());
    for (at, client) in named.into_iter().enumerate() {
        let id =
            client_of(client, file, &groups, &mut table).map_err(|error| in_client(error, at))?;
        placed.push(id);
    }

    // A subnet that is one address, and an exact address that is the same one. Those
    // are two rules about one machine at two ranks, and the rank that wins is an
    // accident of which key the operator wrote. Asked after the loop because either
    // can be written first.
    if let Some(WrittenTwice {
        net,
        by_address,
        by_subnet,
    }) = table.written_twice()
    {
        // The place is the client of the subnet, whichever of the two comes first.
        let place = |id: ClientId| {
            let at = placed
                .iter()
                .position(|held| *held == id)
                .unwrap_or_default();
            format!("client[{at}].subnets")
        };
        if by_address == by_subnet {
            return Err(ConfigError::invalid(
                file,
                &place(by_subnet),
                format!(
                    "gives the client {} both the address {} and the subnet {net}, which are \
                     one address written twice",
                    name_of(&table, by_subnet),
                    net.address()
                ),
            ));
        }
        return Err(names_it_twice(
            file,
            &place(by_subnet),
            &table,
            by_address,
            by_subnet,
            format!("the address {}, once as a whole subnet", net.address()),
        ));
    }

    Ok(Checked {
        clients: table,
        groups,
    })
}

/// One raw `[[client]]`, checked and added to `table`, with the id it got.
///
/// A refusal names the member alone. [`validate`] puts the place of the client before it, as
/// `client[2].subnets`, with [`in_client`].
fn client_of(
    client: raw::Client,
    file: &Path,
    groups: &[GroupConfig],
    table: &mut Clients,
) -> Result<ClientId, ConfigError> {
    let text = client.name.unwrap_or_default();
    let name = ClientName::new(&text).map_err(|problem| {
        ConfigError::invalid(
            file,
            "name",
            format!("{text} is not a client name: {problem}"),
        )
    })?;
    if name.is_fallback() {
        return Err(ConfigError::invalid(
            file,
            "name",
            format!(
                "names a client {name}, which is the name every query that matches no \
                 selector already has. Give this one a name of its own"
            ),
        ));
    }
    // The group before the client is added, because `Clients::add` takes it: one call
    // puts a client in a table and in a group, so no client is ever momentarily in a
    // group the file did not ask for. A client with no `group` key is in the default
    // group, which is index zero whether the file declares it or not.
    let mut group = GroupId::DEFAULT;
    if let Some(text) = &client.group {
        let wanted = GroupName::new(text).map_err(|problem| {
            ConfigError::invalid(
                file,
                "group",
                format!(
                    "gives the client {name} the group {text}, which is not a group name: {problem}"
                ),
            )
        })?;
        let at = groups.iter().position(|held| held.name == wanted);
        let Some(found) = at.and_then(GroupId::at) else {
            return Err(ConfigError::invalid(
                file,
                "group",
                format!(
                    "puts the client {name} in the group {wanted}, and no [[group]] in this \
                     file declares it"
                ),
            ));
        };
        group = found;
    }

    // Added before its selectors are read, so a refusal about one of them can say
    // which client it is about. A version of this added the name after the
    // selectors, and then a client that named one address twice was refused with
    // `default` as the other client. Found by review.
    let id = match table.add(name.clone(), group) {
        Ok(id) => id,
        Err(NotAdded::Already(_)) => {
            return Err(ConfigError::invalid(
                file,
                "name",
                format!("names the client {name} twice, and one name is one client"),
            ));
        }
        Err(NotAdded::Full) => {
            return Err(ConfigError::invalid(
                file,
                "client",
                format!("names more clients than one revision can number, at {name}"),
            ));
        }
    };

    let addresses = client.addresses.unwrap_or_default();
    let subnets = client.subnets.unwrap_or_default();
    let arrived_on = client.arrived_on.unwrap_or_default();
    let selectors = addresses.len() + subnets.len() + arrived_on.len();
    if selectors == 0 {
        return Err(ConfigError::invalid(
            file,
            "client",
            format!(
                "gives the client {name} no selector, so no query can ever be it. Name an \
                 address, a subnet or an arrived_on address"
            ),
        ));
    }
    if selectors > MAX_SELECTORS {
        return Err(ConfigError::invalid(
            file,
            "client",
            format!(
                "gives the client {name} {selectors} selectors, and one client carries \
                 {MAX_SELECTORS}"
            ),
        ));
    }

    for written in &addresses {
        let address = one_address(written, file, "addresses")?;
        if let Err(before) = table.claim_address(address, id) {
            return Err(names_it_twice(
                file,
                "addresses",
                table,
                before,
                id,
                format!("the address {written}"),
            ));
        }
    }

    for written in &subnets {
        let net = IpNet::parse(written).ok_or_else(|| {
            ConfigError::invalid(
                file,
                "subnets",
                format!("{written} is not an address or a subnet"),
            )
        })?;
        crate::check::refuse_a_link_local(net.address(), written, file, "subnets")?;
        crate::check::not_a_mapped_range(file, "subnets", written, net)?;
        if net.prefix() == 0 {
            return Err(ConfigError::invalid(
                file,
                "subnets",
                format!(
                    "gives the client {name} the subnet {written}, which every address of \
                     its family is inside. That is what the default client already means, \
                     and it hides every arrived_on selector"
                ),
            ));
        }
        // A prefix wider than `fe80::/10` holds every link-local address without
        // being one, so checking the network address alone let `fe00::/8` in.
        // Found by review.
        if net.contains(IpAddr::V6(crate::check::LINK_LOCAL)) {
            return Err(ConfigError::invalid(
                file,
                "subnets",
                format!(
                    "gives the client {name} the subnet {written}, which holds the whole \
                     of fe80::/10. A link-local address names a different machine on \
                     every link, so no rule is about one"
                ),
            ));
        }
        if let Err(before) = table.claim_subnet(net, id) {
            return Err(names_it_twice(
                file,
                "subnets",
                table,
                before,
                id,
                format!("the subnet {net}"),
            ));
        }
    }

    for written in &arrived_on {
        let address = one_address(written, file, "arrived_on")?;
        if let Err(before) = table.claim_arrived_on(address, id) {
            return Err(names_it_twice(
                file,
                "arrived_on",
                table,
                before,
                id,
                format!("the listening address {written}"),
            ));
        }
    }

    Ok(id)
}

/// `error`, a refusal of the client at `at` in the file, with its setting put in the place of that
/// client: `client[2].subnets` for the member `subnets`, and `client[2]` for the client as a whole.
/// A `[[source]]` does the same in `blocking.toml`. The words stay as they were.
fn in_client(mut error: ConfigError, at: usize) -> ConfigError {
    error.setting = Some(match error.setting.as_deref() {
        None | Some("client") => format!("client[{at}]"),
        Some(member) => format!("client[{at}].{member}"),
    });
    error
}

/// Check every `[[group]]`, with `default` at index zero whatever the file says.
///
/// The list starts with the default group, because a client that joins nothing is in it
/// and `GroupId::DEFAULT` has to resolve. A file that declares `default` replaces that
/// first entry rather than adding a second one, so an operator can put the whole house
/// on one list without naming a group on every client.
///
/// Five refusals. A group named twice, because a name is one policy and a log row that
/// carries it has to mean one thing. A group with no `sources` key, because "every
/// enabled source" is a value the file states. A `sources` word that is not `all`. A
/// source id one group names twice, which is one entry more than the group needs. More
/// groups than [`MAX_GROUPS`].
///
/// A source id this file names and `blocking.toml` does not is accepted here. This function
/// has one file in front of it, and the comparison needs both, so it lives in `cross_file`
/// and the write path runs it over the whole set.
fn groups_of(raw: Vec<raw::Group>, file: &Path) -> Result<Vec<GroupConfig>, ConfigError> {
    let mut groups = vec![default_group()];
    // Whether the file declared `default` itself. Index zero holds that group before the
    // file is read, so position alone cannot tell "replaces the one nobody wrote" from
    // "declares it a second time". A version without this flag took `default` twice and
    // kept the last one. Found by the test for it.
    let mut wrote_default = false;
    for group in raw {
        let text = group.name.unwrap_or_default();
        let name = GroupName::new(&text).map_err(|problem| {
            ConfigError::invalid(
                file,
                "name",
                format!("{text} is not a group name: {problem}"),
            )
        })?;
        let twice = || {
            ConfigError::invalid(
                file,
                "name",
                format!("declares the group {name} twice, and one name is one policy"),
            )
        };
        let at = if name.is_default() {
            if wrote_default {
                return Err(twice());
            }
            wrote_default = true;
            0
        } else {
            match groups.iter().position(|held| held.name == name) {
                Some(_) => return Err(twice()),
                None => {
                    // Bounded before the entries of this group are compiled, so a file with
                    // a thousand groups is refused rather than read.
                    if groups.len() == MAX_GROUPS {
                        return Err(ConfigError::invalid(
                            file,
                            "group",
                            format!(
                                "declares more groups than this server carries, at {name}. The \
                                 limit is {MAX_GROUPS}, and `default` is one of them"
                            ),
                        ));
                    }
                    groups.push(default_group());
                    groups.len() - 1
                }
            }
        };

        let sources = selection_of(group.sources, &name, file)?;
        let entries = entries_of(group.allow, group.block, &name, file)?;
        let blocked = blocked_of(group.mode, group.block_v4, group.block_v6, &name, file)?;
        // The same two words `blocking.toml` reads, refused the same way, with the group named in
        // the message: one group's `private_relay` is a different setting from another's.
        let private_relay_blocked =
            crate::blocking::private_relay_of(group.private_relay.as_deref(), file).map_err(
                |mut error| {
                    let setting = error.setting.unwrap_or_default();
                    error.setting = Some(format!("group.{name}.{setting}"));
                    error
                },
            )?;
        groups[at] = GroupConfig {
            name,
            sources,
            blocking: group.blocking.unwrap_or(true),
            entries: Arc::new(entries),
            blocked,
            cname_blocking: group.cname_blocking,
            canary: group.canary,
            private_relay_blocked,
        };
    }
    Ok(groups)
}

/// Which sources one group uses, checked.
///
/// The key is required. An absent key is a group whose author did not say, and the two
/// answers a server can guess are "everything" and "nothing".
///
/// Every refusal names the setting `group.<name>.sources`, the same as the blocked answer
/// keys beside it. One group's `sources` is a different setting from another's, and the
/// cross-file check names it the same way (`cross_file`).
fn selection_of(
    raw: Option<raw::SourceChoice>,
    group: &GroupName,
    file: &Path,
) -> Result<Selection, ConfigError> {
    let Some(choice) = raw else {
        return Err(ConfigError::invalid(
            file,
            &format!("group.{group}.sources"),
            format!(
                "is missing from the group {group}. Write `sources = \"all\"` for every enabled \
                 source, or name the ids this group uses"
            ),
        ));
    };
    match choice {
        raw::SourceChoice::Word(word) if word == "all" => Ok(Selection::AllEnabled),
        raw::SourceChoice::Word(word) => Err(ConfigError::invalid(
            file,
            &format!("group.{group}.sources"),
            format!(
                "gives the group {group} the word {word}, and the only word here is `all`. A list \
                 of source ids is the other form"
            ),
        )),
        raw::SourceChoice::Ids(written) => {
            if written.len() > crate::blocking::MAX_SOURCES {
                return Err(ConfigError::invalid(
                    file,
                    &format!("group.{group}.sources"),
                    format!(
                        "gives the group {group} {} sources, and this server carries {}",
                        written.len(),
                        crate::blocking::MAX_SOURCES
                    ),
                ));
            }
            let mut ids: Vec<SourceId> = Vec::with_capacity(written.len());
            for text in &written {
                let id = SourceId::new(text).map_err(|problem| {
                    ConfigError::invalid(
                        file,
                        &format!("group.{group}.sources"),
                        format!(
                            "gives the group {group} the source {text}, which is not a source \
                             id: {problem}"
                        ),
                    )
                })?;
                if ids.contains(&id) {
                    return Err(ConfigError::invalid(
                        file,
                        &format!("group.{group}.sources"),
                        format!(
                            "gives the group {group} the source {id} twice, and one entry is \
                             enough"
                        ),
                    ));
                }
                ids.push(id);
            }
            Ok(Selection::Only(ids))
        }
    }
}

/// A group's own allowed and blocked names, compiled.
///
/// Compiled here, so a name nobody can look up fails the revision rather than sitting in
/// a file that serves. Subtree, the same as a baseline entry: an operator who blocks
/// `ads.example.net` means the names under it as well.
fn entries_of(
    allow: Option<Vec<String>>,
    block: Option<Vec<String>>,
    group: &GroupName,
    file: &Path,
) -> Result<Rules, ConfigError> {
    let mut compiler = Compiler::new(Reading::default());
    for (setting, written) in [
        ("block", block.unwrap_or_default()),
        ("allow", allow.unwrap_or_default()),
    ] {
        if written.len() > MAX_GROUP_ENTRIES {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!(
                    "gives the group {group} {} names, and one group carries {MAX_GROUP_ENTRIES}",
                    written.len()
                ),
            ));
        }
        for text in written {
            let name = blocklist::Name::new(text.as_bytes()).map_err(|problem| {
                ConfigError::invalid(
                    file,
                    setting,
                    format!(
                        "gives the group {group} the name {text}, which is not a name: {problem}"
                    ),
                )
            })?;
            let line = match setting {
                "block" => Line::Block {
                    name,
                    subtree: true,
                },
                _ => Line::Allow {
                    name,
                    subtree: true,
                },
            };
            compiler.add(line).map_err(|error| {
                ConfigError::invalid(file, setting, format!("in the group {group}: {error}"))
            })?;
        }
    }
    Ok(compiler.finish().0)
}

/// What a blocked answer is for one group, or `None` for the global answer.
///
/// The three keys are the three `blocking.toml` carries, and the check is the same
/// function. A group that names none of them answers the way that file says, which is
/// why this is an `Option`: the default lives in another file, and this crate checks one
/// file at a time.
///
/// A group states its whole answer or none of it. There is no key by key default, so a group that
/// writes `mode = "address"` and one address answers nothing for the other family, exactly as
/// `blocking.toml` does with the same two keys. Per key inheritance reads better in a table and
/// cannot be checked here at all: `block_v4` alone would have to wait for the other file to say
/// whether the mode it inherits is `address`, and then a mode nobody can see decides whether an
/// address is a refusal or a value.
///
/// A failure comes back naming the group, by way of the setting path. `mode` in a file
/// with four groups says which key and not which group, and the operator has to find the
/// block to fix it. The messages written here name the group in the text instead, because
/// they are written here and can.
fn blocked_of(
    mode: Option<String>,
    v4: Option<String>,
    v6: Option<String>,
    group: &GroupName,
    file: &Path,
) -> Result<Option<Blocked>, ConfigError> {
    match (&mode, &v4, &v6) {
        (None, None, None) => return Ok(None),
        // Refused here rather than by the shared function, which reads an absent `mode` as
        // `zero` and then reports that `zero` answers no address. That message names a word
        // this group does not contain. Found by review.
        (None, _, _) => {
            return Err(ConfigError::invalid(
                file,
                &format!("group.{group}.mode"),
                String::from(
                    "is missing, and the group names an address. Write `mode = \"address\"` \
                     here, or take both address keys out and let `blocking.toml` answer",
                ),
            ));
        }
        _ => {}
    }
    crate::blocking::blocked_of(mode.as_deref(), v4.as_deref(), v6.as_deref(), file)
        .map(Some)
        .map_err(|mut error| {
            let setting = error.setting.unwrap_or_default();
            error.setting = Some(format!("group.{group}.{setting}"));
            error
        })
}

/// One address, of either family, and nothing else.
///
/// A subnet is refused here rather than read as a range: `addresses` and `subnets`
/// are two keys, and an operator who wrote a prefix under the wrong one gets told so
/// rather than getting what they meant.
fn one_address(written: &str, file: &Path, setting: &str) -> Result<IpAddr, ConfigError> {
    let address = written.parse::<IpAddr>().map_err(|_| {
        ConfigError::invalid(
            file,
            setting,
            format!("{written} is not an address. A subnet goes in `subnets`"),
        )
    })?;
    crate::check::refuse_a_link_local(address, written, file, setting)?;
    crate::check::not_a_mapped_client(file, setting, written, address)?;
    Ok(address)
}

/// The refusal for two clients naming one thing, with both of them in it.
///
/// Both names, because the operator has to find two blocks to fix one of them. A
/// message naming the second alone sends them looking for the first.
/// One client that names one selector twice is the same mistake with one block to
/// fix, so it reads as that rather than as a client colliding with itself.
fn names_it_twice(
    file: &Path,
    setting: &str,
    table: &Clients,
    before: ClientId,
    now: ClientId,
    what: String,
) -> ConfigError {
    if before == now {
        return ConfigError::invalid(
            file,
            setting,
            format!(
                "gives the client {} {what} twice, and one entry is enough",
                name_of(table, now)
            ),
        );
    }
    ConfigError::invalid(
        file,
        setting,
        format!(
            "gives {what} to the client {} and to the client {}, and one query is one client",
            name_of(table, before),
            name_of(table, now)
        ),
    )
}

/// What an id built in this file means, for a message.
///
/// Every id here came from `add`, so an absent one cannot happen. It reads as
/// `default` rather than panicking, because a refusal is not the place to lose a
/// message.
fn name_of(table: &Clients, id: ClientId) -> &str {
    table
        .name(id)
        .map_or(ClientName::FALLBACK, ClientName::as_str)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod place_tests;

#[cfg(test)]
mod tests;
