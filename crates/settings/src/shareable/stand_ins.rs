//! The stand-ins of one run: a name or an address gives a label and a number, such as `host-1`.

use std::collections::HashMap;
use std::net::IpAddr;

use dns_proto::ip_net::IpNet;

/// What a name is the name of, which is the label of its stand-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    Host,
    /// The suffix of a zone or of a part of the DNS tree.
    Zone,
    /// A TSIG key, by its name.
    Key,
    /// A network device, by its name as it is, because Linux tells the case and the last dot apart.
    Device,
    /// The number of a network device, as the scope of an IPv6 address holds it.
    Scope,
    /// A client of `clients.toml`.
    Client,
    /// A group of `clients.toml`.
    Group,
    /// A block list or an allow list, by its id.
    List,
    /// A zone by its id, the name of its folder. [`StandIns::link_zone`] gives it the stand-in of
    /// the name of its zone.
    ZoneId,
    /// A group of the members of a catalog zone.
    MemberGroup,
}

impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Self::Host => "host",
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// The stand-in of `name`. A name of the DNS is the same in any case, and with or without its
    /// last dot.
    pub(super) fn name(&mut self, kind: Kind, name: &str) -> StandIn {
        let name = match kind {
            Kind::Device | Kind::Scope => name.to_owned(),
            _ => folded(name),
        };
        let last = &mut self.last;
        *self
            .names
            .entry((kind, name))
            .or_insert_with(|| next(last, kind.label()))
    }

    /// Give the zone of the folder `id` one stand-in for its id and for `name`, where the file of
    /// the zone holds one. The name that already has a stand-in gives it to the id. A zone at the
    /// root has the name `.`, which needs none.
    ///
    /// A run links each zone before it reads any file, because a file can name a zone by its id
    /// before the file of that zone comes.
    pub(super) fn link_zone(&mut self, id: &str, name: Option<&str>) {
        let id = (Kind::ZoneId, folded(id));
        let name = name
            .map(|name| (Kind::Zone, folded(name)))
            .filter(|(_, name)| !name.is_empty());
        let stand_in = name
            .as_ref()
            .and_then(|name| self.names.get(name))
            .or_else(|| self.names.get(&id))
            .copied()
            .unwrap_or_else(|| next(&mut self.last, Kind::Zone.label()));
        for key in name.into_iter().chain([id]) {
            self.names.entry(key).or_insert(stand_in);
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

/// `name` in the one case and with no last dot, as the DNS compares names.
fn folded(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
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
