//! The stand-ins of one run: a name or an address gives a label and a number, such as `host-1`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use dns_proto::Name;
use dns_proto::ip_net::IpNet;

/// What a name is the name of, which is the label of its stand-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    Host,
    /// A host of a URL whose text is no name of the DNS as it stands, by that text.
    UrlHost,
    /// The suffix of a zone or of a part of the DNS tree.
    Zone,
    /// A TSIG key, by its name.
    Key,
    /// A network device, by its name.
    Device,
    /// The number of a network device, as the scope of an IPv6 address holds it.
    Scope,
    /// A client of `clients.toml`.
    Client,
    /// A group of `clients.toml`.
    Group,
    /// A block list or an allow list, by its id.
    List,
    /// A zone by its id, the name of its folder. [`StandIns::link_zone`] joins it to the name of
    /// its zone.
    ZoneId,
    /// A group of the members of a catalog zone.
    MemberGroup,
}

impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Self::Host | Self::UrlHost => "host",
            Self::Zone | Self::ZoneId => "zone",
            Self::Key => "key",
            Self::Device | Self::Scope => "device",
            Self::Client => "client",
            Self::Group => "group",
            Self::List => "list",
            Self::MemberGroup => "member-group",
        }
    }
}

/// What stands for one name or one address, such as `zone-1` or `private4-2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StandIn {
    label: &'static str,
    number: u32,
}

impl std::fmt::Display for StandIn {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}-{}", self.label, self.number)
    }
}

impl serde::Serialize for StandIn {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// The names and the addresses that a run met, each with its stand-in. One value serves every file
/// of a run, so a name has one stand-in in all of them.
///
/// The number is the order in which the run met the value. It is no hash, because names and private
/// addresses are few enough to hash each one and compare.
#[derive(Default)]
pub struct StandIns {
    names: HashMap<(Kind, String), StandIn>,
    /// An address is the range of itself alone.
    ranges: HashMap<(IpAddr, u8), StandIn>,
    /// The stand-ins that a name of a zone has, and those that an id of a zone has. One stand-in
    /// never has two of either, so two zones never look like one.
    zone_names: HashSet<StandIn>,
    zone_ids: HashSet<StandIn>,
    /// The last number of each label.
    last: HashMap<&'static str, u32>,
}

/// The counts alone, because the keys are the values that the stand-ins hide.
impl std::fmt::Debug for StandIns {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StandIns")
            .field("names", &self.names.len())
            .field("ranges", &self.ranges.len())
            .finish()
    }
}

impl StandIns {
    /// The stand-in of `name`. A name of the DNS is the same in each spelling, and every other name
    /// is the text as it is, as the server compares it.
    pub(super) fn name(&mut self, kind: Kind, name: &str) -> StandIn {
        let key = (kind, spelled(kind, name));
        if let Some(known) = self.names.get(&key) {
            return *known;
        }
        let stand_in = next(&mut self.last, kind.label());
        self.give(key, stand_in);
        stand_in
    }

    /// The stand-in of `host`, the host of a URL. The reader of a URL keeps a backslash as a part of the
    /// host, where a name of the DNS has an escape. So a host with one is compared by its text, and it
    /// joins no name. Any other host has the stand-in of the same name in every setting.
    pub(super) fn url_host(&mut self, host: &str) -> StandIn {
        let kind = if host.contains('\\') {
            Kind::UrlHost
        } else {
            Kind::Host
        };
        self.name(kind, host)
    }

    fn give(&mut self, key: (Kind, String), stand_in: StandIn) {
        match key.0 {
            Kind::Zone => self.zone_names.insert(stand_in),
            Kind::ZoneId => self.zone_ids.insert(stand_in),
            _ => false,
        };
        self.names.insert(key, stand_in);
    }

    /// Give the zone of the folder `id` one stand-in for its id and for `name`, where the file of
    /// the zone holds one. A zone at the root has the name `.`, which needs none.
    ///
    /// One stand-in has at most one id and at most one name for the whole life of this value, and
    /// each keeps the one that it has. So a second folder with the same name has a number of its
    /// own, and so has a new name in a folder that had another name.
    ///
    /// A run links each zone before it reads any file, because a file can name a zone by its id
    /// before the file of that zone comes.
    pub(super) fn link_zone(&mut self, id: &str, name: Option<&str>) {
        let id_key = (Kind::ZoneId, spelled(Kind::ZoneId, id));
        let name_key = name
            .map(|name| (Kind::Zone, spelled(Kind::Zone, name)))
            .filter(|(_, name)| !name.is_empty());
        let of_name = name_key
            .as_ref()
            .and_then(|key| self.names.get(key))
            .copied();
        let of_id = match (self.names.get(&id_key).copied(), of_name) {
            (Some(known), _) => known,
            (None, Some(named)) if !self.zone_ids.contains(&named) => {
                self.give(id_key, named);
                named
            }
            (None, _) => {
                let new = next(&mut self.last, Kind::Zone.label());
                self.give(id_key, new);
                new
            }
        };
        if let Some(key) = name_key
            && of_name.is_none()
        {
            let stand_in = match self.zone_names.contains(&of_id) {
                true => next(&mut self.last, Kind::Zone.label()),
                false => of_id,
            };
            self.give(key, stand_in);
        }
    }

    /// The stand-in of `range`. Two ranges with the same start have two, and so do a range and the
    /// address that it starts with, because the length of the range could give the address away.
    pub(super) fn range(&mut self, range: IpNet) -> StandIn {
        let last = &mut self.last;
        *self
            .ranges
            .entry((range.address(), range.prefix()))
            .or_insert_with(|| next(last, class_of(range)))
    }
}

/// `name` as the server compares names of `kind`. A name of the DNS that does not read is its text in
/// one case and with no last dot.
fn spelled(kind: Kind, name: &str) -> String {
    match kind {
        Kind::Host | Kind::Zone | Kind::Key => {
            let read = Name::from_text(name).map(|name| name.to_string());
            let name = read.as_deref().unwrap_or(name);
            name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
        }
        Kind::UrlHost => name.to_ascii_lowercase(),
        Kind::Device
        | Kind::Scope
        | Kind::Client
        | Kind::Group
        | Kind::List
        | Kind::ZoneId
        | Kind::MemberGroup => name.to_owned(),
    }
}

fn next(last: &mut HashMap<&'static str, u32>, label: &'static str) -> StandIn {
    let number = last.entry(label).or_default();
    *number = number.saturating_add(1);
    StandIn {
        label,
        number: *number,
    }
}

/// The ranges that say what an address is for, with the label of an address inside each.
const CLASSES: [(&str, &str); 8] = [
    ("127.0.0.0/8", "loopback4"),
    ("10.0.0.0/8", "private4"),
    ("172.16.0.0/12", "private4"),
    ("192.168.0.0/16", "private4"),
    ("100.64.0.0/10", "shared4"),
    ("169.254.0.0/16", "linklocal4"),
    ("fe80::/10", "linklocal6"),
    ("fc00::/7", "private6"),
];

/// The label of `range`. A range that reaches outside the class of its first address is public.
fn class_of(range: IpNet) -> &'static str {
    let inside = |class: &str| {
        IpNet::parse(class).is_some_and(|class| {
            class.contains(range.address()) && range.prefix() >= class.prefix()
        })
    };
    CLASSES.iter().find(|(range, _)| inside(range)).map_or(
        match range.address() {
            IpAddr::V4(_) => "public4",
            IpAddr::V6(_) => "public6",
        },
        |(_, label)| label,
    )
}
