//! The texts that a running server gives: the names and the addresses in its health and its
//! counters, and the places in its history of the configuration. The caller has a row for each
//! text, and the row says what the text names.

use super::files::{FileKind, SharedSetting, placed, zone_of};
use super::rows::{NODE, Row, SERVER};
use super::stand_ins::Kind;
use super::{SharedAddress, StandIn, StandIns};

/// What a text of a running server names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Named {
    /// An address or a range, with its port and its device where it has them.
    Address,
    /// Where a forwarder is: an address, or a host with a port.
    Destination,
    Host,
    /// A part of the DNS tree by its name, such as the suffix of a route.
    Suffix,
    /// A zone by its id.
    Zone,
    /// A block list or an allow list by its id.
    List,
    Group,
    Device,
    /// A device by its number, as the scope of an address holds it.
    Scope,
}

impl StandIns {
    /// What goes out for `text`, which names a thing of the kind `named`. A text that is no address
    /// where one belongs is `other`.
    pub fn shown(&mut self, named: Named, text: &str) -> String {
        let kind = match named {
            Named::Address => {
                return SharedAddress::of(text, self)
                    .map_or_else(|| String::from("other"), |address| address.to_string());
            }
            Named::Destination => {
                if let Some(address) = SharedAddress::of(text, self) {
                    return address.to_string();
                }
                let port = text
                    .rsplit_once(':')
                    .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)));
                return match port {
                    Some((host, port)) => format!("{}:{port}", self.name(Kind::Host, host)),
                    None => self.name(Kind::Host, text).to_string(),
                };
            }
            Named::Host => Kind::Host,
            Named::Suffix if text == "." => return String::from("."),
            Named::Suffix => Kind::Zone,
            Named::Zone => Kind::ZoneId,
            Named::List => Kind::List,
            // Every server has this group.
            Named::Group if text == "default" => return String::from("default"),
            Named::Group => Kind::Group,
            Named::Device => Kind::Device,
            Named::Scope => Kind::Scope,
        };
        self.name(kind, text).to_string()
    }
}

/// A file that a revision changed: what it is, its zone, and its settings by the keys of the rows.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SharedChange {
    pub file: FileKind,
    /// The zone of the file, where it is of one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<StandIn>,
    /// Absent where the server names none, for example for a file that did not read. An empty list
    /// is a change of comments alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<Vec<SharedSetting>>,
}

/// The change of the file at `path` in the config root, whose `settings` differ, each by its dotted
/// name. A name that no row spells is `other`.
pub fn shared_change<'a>(
    path: &str,
    settings: Option<impl IntoIterator<Item = &'a str>>,
    stand_ins: &mut StandIns,
) -> SharedChange {
    let file = placed(path).0;
    SharedChange {
        file,
        zone: zone_of(path, stand_ins),
        settings: settings.map(|settings| {
            let settings = settings.into_iter();
            settings.map(|name| named(file.rows(), name)).collect()
        }),
    }
}

/// The setting `name` of a running server, which never names an entry of a list by its number.
fn named(rows: &'static [Row], name: &str) -> SharedSetting {
    SharedSetting::of(rows, if name.contains('[') { "" } else { name })
}

/// The setting `name` of `node.toml` or `server.toml`, for a setting that waits for a restart.
pub fn shared_setting(name: &str) -> SharedSetting {
    let of_node = named(NODE, name);
    if of_node.is_other() {
        return named(SERVER, name);
    }
    of_node
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
