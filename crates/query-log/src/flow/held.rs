//! A row as it waits for its frame: owned, with its id, and with its texts in the form that the
//! frame holds them. The intake makes it from a [`QueryRow`], off the query path, and the writer
//! encodes a frame of rows from views of it.

use std::net::IpAddr;

use dns_proto::RecordType;
use tadoru_core::{ClientName, GroupName, Transport};

use crate::frame::{Client, Dnssec, Row};
use crate::row::{self, QueryRow};
use crate::{BlockOrigin, Kind, OneIn, PolicyState, Privacy, Source, Switched};

/// An upper bound of the bytes that a row adds to the unpacked body of a frame of rows, past its
/// texts: its 27 streams, at 10 bytes a varint, and the length of each text in a dictionary.
const ROW_BYTES: usize = 27 * 10 + 10 * 10;

/// What `store_names` covers, as the frame holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Names {
    name: Option<Box<str>>,
    upstream: Option<Box<str>>,
    block_rule: Option<String>,
    block_name: Option<String>,
    chain: Option<String>,
    path: Option<String>,
}

/// What `store_clients` covers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Clients {
    address: Option<IpAddr>,
    name: Option<ClientName>,
    group: Option<GroupName>,
    via: Option<IpAddr>,
    block_group: Option<GroupName>,
    transport: Option<Transport>,
}

/// The counts of the offs of `store_clients` and of `store_names` at which the intake checked
/// the client and the names of a row. A later off of a switch finds its count older, and a frame
/// or a page then leaves that group out. Each count stays under [`crate::OFFS_LIMIT`], so it fits
/// a `u32`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Checked {
    offs: u32,
    names_offs: u32,
}

impl Checked {
    /// The counts of `reading`. A count past a `u32` cannot come. Where it did, the row holds
    /// `u32::MAX`, which no reading holds, so it fails closed.
    fn of(reading: Switched) -> Self {
        let narrow = |offs: u64| u32::try_from(offs).unwrap_or(u32::MAX);
        Self {
            offs: narrow(reading.offs),
            names_offs: narrow(reading.names_offs),
        }
    }
}

/// A row that waits: its id, its columns, and its bytes in memory.
#[derive(Clone, PartialEq, Eq)]
pub struct Held {
    pub(crate) id: u64,
    at: i64,
    elapsed_us: u32,
    qtype: u16,
    rcode: u16,
    answers: u32,
    source: Source,
    dnssec: Option<Dnssec>,
    policy: PolicyState,
    block_origin: Option<BlockOrigin>,
    block_list: Option<String>,
    extended_errors: Option<Vec<u16>>,
    kind: Kind,
    authoritative: Option<bool>,
    names: Option<Names>,
    clients: Option<Clients>,
    /// The counts of the offs at which the intake checked the client and the names.
    checked: Checked,
    /// The N of the sample that kept the row, for the lists of its hour.
    one_in: Option<OneIn>,
}

/// The `Debug` of a row that waits holds no name and no client: only its id, its time, its kind
/// and whether it holds each column.
impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held")
            .field("id", &self.id)
            .field("at", &self.at)
            .field("kind", &self.kind)
            .field("names", &self.names.is_some())
            .field("clients", &self.clients.is_some())
            .finish_non_exhaustive()
    }
}

impl Held {
    /// The row of `row` under `privacy`, read at this moment, with no id yet. The name of the
    /// question is formatted and folded here, as the column of today holds it.
    pub(crate) fn of(row: &QueryRow, privacy: Privacy) -> Self {
        let (names, clients) = row.covered(privacy);
        let mut text = String::new();
        Self {
            id: 0,
            at: row.at(),
            elapsed_us: u32::try_from(row.elapsed.as_micros()).unwrap_or(u32::MAX),
            qtype: row.qtype.map_or(0, RecordType::value),
            rcode: row.rcode.value(),
            answers: row.answers,
            source: row.source,
            dnssec: row.dnssec.map(Dnssec::of),
            policy: row.policy,
            block_origin: row.block_origin,
            block_list: row.block_list.clone(),
            extended_errors: row
                .extended_errors
                .as_ref()
                .map(|codes| codes.iter().map(|code| code.value()).collect()),
            kind: row.kind,
            authoritative: row.authoritative,
            names: names.map(|names| Names {
                name: names
                    .name
                    .as_ref()
                    .map(|name| row::name_text(name, &mut text).into()),
                upstream: names
                    .upstream
                    .as_ref()
                    .map(|upstream| upstream.to_string().into()),
                block_rule: names.block_rule.clone(),
                block_name: names.block_name.clone(),
                chain: names.chain.clone(),
                path: names.path.clone(),
            }),
            clients: clients.map(|clients| Clients {
                address: clients.address,
                name: clients.name.clone(),
                group: clients.group.clone(),
                via: clients.via,
                block_group: clients.block_group.clone(),
                transport: clients.transport,
            }),
            checked: Checked::default(),
            one_in: row.one_in,
        }
    }

    /// The id of the row.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// When the query arrived, in milliseconds since the Unix epoch.
    #[must_use]
    pub const fn at(&self) -> i64 {
        self.at
    }

    /// The N of the sample that kept the row, where a sample kept it.
    #[must_use]
    pub const fn one_in(&self) -> Option<OneIn> {
        self.one_in
    }

    /// The lengths of its texts.
    fn text_bytes(&self) -> usize {
        let names = self.names.as_ref().map_or(0, |names| {
            [
                names.name.as_deref(),
                names.upstream.as_deref(),
                names.block_rule.as_deref(),
                names.block_name.as_deref(),
                names.chain.as_deref(),
                names.path.as_deref(),
            ]
            .iter()
            .flatten()
            .map(|text| text.len())
            .sum()
        });
        let clients = self.clients.as_ref().map_or(0, |clients| {
            clients.name.as_ref().map_or(0, |name| name.as_str().len())
                + [clients.group.as_ref(), clients.block_group.as_ref()]
                    .iter()
                    .flatten()
                    .map(|group| group.as_str().len())
                    .sum::<usize>()
        });
        names + clients + self.block_list.as_ref().map_or(0, String::len)
    }

    /// The bytes that the row holds in memory, for the bound of what waits.
    pub(crate) fn bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.text_bytes()
            + self
                .extended_errors
                .as_ref()
                .map_or(0, |codes| codes.len() * 2)
    }

    /// An upper bound of the bytes that the row adds to the unpacked body of its frame, for the
    /// bound of 4 MiB of a frame of rows.
    pub(crate) fn encoded_bytes(&self) -> usize {
        ROW_BYTES
            + self.text_bytes()
            + self
                .extended_errors
                .as_ref()
                .map_or(0, |codes| codes.len() * 3)
    }

    /// The row with its client and its names checked at the counts of the offs of `reading`, as
    /// the intake read them.
    #[must_use]
    pub(crate) fn checked_at(mut self, reading: Switched) -> Self {
        self.checked = Checked::of(reading);
        self
    }

    /// The row as a frame or a page holds it under `reading`: each of the client and the names
    /// only where its switch is on and no off of it came since the intake checked it. So a row
    /// that waited through an off loses that group, also where the switch is on again.
    pub(crate) fn view_at(&self, reading: Switched) -> Row<'_> {
        self.view(Privacy {
            store_names: reading.keeps_names_of(u64::from(self.checked.names_offs)),
            store_clients: reading.keeps_transport_of(u64::from(self.checked.offs)),
        })
    }

    /// The row as a frame holds it, under `privacy` read at this moment: a switch that went off
    /// since the intake took the row still drops its group before the disk.
    #[must_use]
    pub fn view(&self, privacy: Privacy) -> Row<'_> {
        let names = self.names.as_ref().filter(|_| privacy.store_names);
        let clients = self.clients.as_ref().filter(|_| privacy.store_clients);
        let named = |field: fn(&Names) -> Option<&str>| names.and_then(field);
        Row {
            id: self.id,
            at: self.at,
            elapsed_us: self.elapsed_us,
            qtype: self.qtype,
            rcode: self.rcode,
            answers: self.answers,
            source: self.source,
            dnssec: self.dnssec,
            policy: self.policy,
            block_origin: self.block_origin,
            kind: self.kind,
            authoritative: self.authoritative,
            extended_errors: self.extended_errors.clone(),
            transport: clients.and_then(|clients| clients.transport),
            name: named(|names| names.name.as_deref()),
            client: clients.map(|clients| Client {
                address: clients.address,
                name: clients.name.as_ref().map(ClientName::as_str),
                group: clients.group.as_ref().map(GroupName::as_str),
            }),
            via: clients.and_then(|clients| clients.via),
            upstream: named(|names| names.upstream.as_deref()),
            block_list: self.block_list.as_deref(),
            block_rule: named(|names| names.block_rule.as_deref()),
            block_name: named(|names| names.block_name.as_deref()),
            chain: named(|names| names.chain.as_deref()),
            path: named(|names| names.path.as_deref()),
            block_group: clients
                .and_then(|clients| clients.block_group.as_ref())
                .map(GroupName::as_str),
        }
    }
}
