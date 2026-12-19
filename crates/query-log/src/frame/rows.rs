//! The body of a frame of rows: one stream for each column of the row, and three dictionaries.
//!
//! The question names, the clients and every other text are indexes into a dictionary of the
//! frame, so a frame of many repeats of one long text holds it once, and a decoded row borrows it
//! from the unpacked body. A client of the dictionary is its address, its name and its group, so a
//! filter of a client name or of a group reads that one stream first.

use std::collections::HashMap;
use std::net::IpAddr;

use tadoru_core::{ClientName, GroupName, Transport};

use super::codes::{self, Dnssec};
use super::wire::{In, Out};
use super::{BLOOM_BYTES, Fault, Header, Kind as FrameKind, Refusal};
use crate::{
    BlockOrigin, Kind, MAX_CHAIN_TEXT, MAX_NAME_TEXT, MAX_PATH_TEXT, MAX_ROW_CODES, MAX_ROW_TEXT,
    MAX_RULE_TEXT, PolicyState, Source,
};

/// The ids of the rows are below this: 2^53.
pub const MAX_ID: u64 = 1 << 53;

/// The streams of a body of rows in version 1.
pub(super) const STREAMS: u16 = 27;

/// The columns of texts, each an index into the dictionary of texts, with the bound of its column.
const TEXTS: [usize; 7] = [
    MAX_ROW_TEXT,   // upstream
    MAX_ROW_TEXT,   // block_list
    MAX_RULE_TEXT,  // block_rule
    MAX_NAME_TEXT,  // block_name
    MAX_CHAIN_TEXT, // chain
    MAX_PATH_TEXT,  // path
    GroupName::MAX, // block_group
];

/// One row of a frame, with each text borrowed from the unpacked body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row<'u> {
    pub id: u64,
    /// When the query arrived, in milliseconds since the Unix epoch.
    pub at: i64,
    pub elapsed_us: u32,
    /// The type of the question, 0 for a query with no question.
    pub qtype: u16,
    pub rcode: u16,
    pub answers: u32,
    pub source: Source,
    pub dnssec: Option<Dnssec>,
    pub policy: PolicyState,
    pub block_origin: Option<BlockOrigin>,
    pub kind: Kind,
    pub authoritative: Option<bool>,
    pub extended_errors: Option<Vec<u16>>,
    pub transport: Option<Transport>,
    pub name: Option<&'u str>,
    pub client: Option<Client<'u>>,
    pub via: Option<IpAddr>,
    pub upstream: Option<&'u str>,
    pub block_list: Option<&'u str>,
    pub block_rule: Option<&'u str>,
    pub block_name: Option<&'u str>,
    pub chain: Option<&'u str>,
    pub path: Option<&'u str>,
    pub block_group: Option<&'u str>,
}

/// Who asked: an entry of the dictionary of clients of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Client<'u> {
    pub address: Option<IpAddr>,
    pub name: Option<&'u str>,
    pub group: Option<&'u str>,
}

impl Row<'_> {
    /// Whether the row holds a fact that `store_clients` covers, in any of its six columns: the
    /// client with its address, its name and its group, `via`, the group of a blocked row, and the
    /// transport.
    pub(crate) const fn holds_client(&self) -> bool {
        self.client.is_some()
            || self.via.is_some()
            || self.block_group.is_some()
            || self.transport.is_some()
    }

    /// Whether the row holds a value that `store_names` covers, in any of its six columns: the
    /// name, the upstream, the rule and the name of a block, the chain and the path. The list of
    /// a block is not one of them.
    pub(crate) const fn holds_name(&self) -> bool {
        // Every field by name, so a new column does not build until it says whether it is a name.
        let Self {
            id: _,
            at: _,
            elapsed_us: _,
            qtype: _,
            rcode: _,
            answers: _,
            source: _,
            dnssec: _,
            policy: _,
            block_origin: _,
            kind: _,
            authoritative: _,
            extended_errors: _,
            transport: _,
            name,
            client: _,
            via: _,
            upstream,
            block_list: _,
            block_rule,
            block_name,
            chain,
            path,
            block_group: _,
        } = self;
        name.is_some()
            || upstream.is_some()
            || block_rule.is_some()
            || block_name.is_some()
            || chain.is_some()
            || path.is_some()
    }

    const fn texts(&self) -> [Option<&str>; 7] {
        [
            self.upstream,
            self.block_list,
            self.block_rule,
            self.block_name,
            self.chain,
            self.path,
            self.block_group,
        ]
    }
}

/// A dictionary that gives each distinct value its index, in the order the rows first name it.
struct Dictionary<T> {
    places: HashMap<T, u64>,
    values: Vec<T>,
}

impl<T: Copy + Eq + std::hash::Hash> Dictionary<T> {
    fn new() -> Self {
        Self {
            places: HashMap::new(),
            values: Vec::new(),
        }
    }

    fn place(&mut self, value: Option<T>) -> Option<u64> {
        let value = value?;
        Some(*self.places.entry(value).or_insert_with(|| {
            self.values.push(value);
            self.values.len() as u64 - 1
        }))
    }
}

/// The streams of `rows`, and the header that they give: the ids, the ranges and the bloom.
pub(super) fn encode(rows: &[Row<'_>]) -> (Vec<Out>, Header) {
    let mut out: Vec<Out> = (0..STREAMS).map(|_| Out::default()).collect();
    let mut names = Dictionary::new();
    let mut clients = Dictionary::new();
    let mut texts = Dictionary::new();
    let mut header = Header::empty(FrameKind::Rows);
    header.rows = rows.len() as u32;
    if let (Some(first), Some(last)) = (rows.first(), rows.last()) {
        header.first_id = first.id;
        header.last_id = last.id;
        header.min_at = rows.iter().map(|row| row.at).min().unwrap_or(first.at);
        header.max_at = rows.iter().map(|row| row.at).max().unwrap_or(first.at);
        header.min_elapsed_us = rows.iter().map(|row| row.elapsed_us).min().unwrap_or(0);
        header.max_elapsed_us = rows.iter().map(|row| row.elapsed_us).max().unwrap_or(0);
    }
    let (mut id, mut at) = (header.first_id, header.min_at);
    for row in rows {
        out[0].varint(row.id.wrapping_sub(id));
        out[1].signed(row.at.wrapping_sub(at));
        (id, at) = (row.id, row.at);
        out[2].varint(row.elapsed_us.into());
        out[3].varint(row.qtype.into());
        out[4].varint(row.rcode.into());
        out[5].varint(row.answers.into());
        codes::write(&mut out[6], row.source);
        codes::write_some(&mut out[7], row.dnssec);
        codes::write(&mut out[8], row.policy);
        codes::write_some(&mut out[9], row.block_origin);
        codes::write(&mut out[10], row.kind);
        codes::write_some(&mut out[11], row.authoritative);
        match &row.extended_errors {
            None => out[12].varint(0),
            Some(errors) => {
                out[12].varint(errors.len() as u64 + 1);
                errors
                    .iter()
                    .for_each(|code| out[12].varint((*code).into()));
            }
        }
        codes::write_some(&mut out[13], row.transport);
        out[14].some(names.place(row.name));
        out[15].some(clients.place(row.client));
        if let Some(address) = row.client.and_then(|client| client.address) {
            add_to_bloom(&mut header.client_bloom, address);
        }
        out[16].address(row.via);
        for (column, text) in row.texts().into_iter().enumerate() {
            out[17 + column].some(texts.place(text));
        }
    }
    out[24].varint(names.values.len() as u64);
    names.values.iter().for_each(|name| out[24].text(name));
    out[25].varint(clients.values.len() as u64);
    for client in &clients.values {
        out[25].address(client.address);
        out[25].some_text(client.name);
        out[25].some_text(client.group);
    }
    out[26].varint(texts.values.len() as u64);
    texts.values.iter().for_each(|text| out[26].text(text));
    (out, header)
}

/// The rows of a body, by every rule of the rows and of the rows against `header`.
pub(super) fn decode<'u>(header: &Header, streams: Vec<In<'u>>) -> Result<Vec<Row<'u>>, Refusal> {
    let streams: [In<'u>; STREAMS as usize] = streams.try_into().map_err(|_| Refusal::Table)?;
    let [
        mut ids,
        mut ats,
        mut elapsed,
        mut qtype,
        mut rcode,
        mut answers,
        mut source,
        mut dnssec,
        mut policy,
        mut origin,
        mut kind,
        mut authoritative,
        mut errors,
        mut transport,
        mut name,
        mut client,
        mut via,
        upstream,
        block_list,
        block_rule,
        block_name,
        chain,
        path,
        block_group,
        mut names_dictionary,
        mut clients_dictionary,
        mut texts_dictionary,
    ] = streams;
    let rows = header.rows as usize;
    // An id is 1 or more, and below 2^53, so the `id` of an answer stays exact in JavaScript.
    if header.first_id == 0 || header.last_id >= MAX_ID {
        return Err(Refusal::Ids);
    }
    let names = dictionary(&mut names_dictionary, rows, |stream| {
        stream.text(MAX_NAME_TEXT)
    })?;
    let clients = dictionary(&mut clients_dictionary, rows, client_of)?;
    let texts = dictionary(&mut texts_dictionary, rows * TEXTS.len(), |stream| {
        stream.text(MAX_PATH_TEXT)
    })?;
    let mut columns = [
        upstream,
        block_list,
        block_rule,
        block_name,
        chain,
        path,
        block_group,
    ];
    let mut decoded = Vec::with_capacity(rows);
    let mut id = header.first_id;
    let mut at = header.min_at;
    for place in 0..rows {
        let step = ids.varint()?;
        if step != u64::from(place > 0) {
            return Err(Refusal::Ids);
        }
        id = id.checked_add(step).ok_or(Refusal::Ids)?;
        at = at.checked_add(ats.signed()?).ok_or(Refusal::At)?;
        if at < header.min_at || at > header.max_at {
            return Err(Refusal::At);
        }
        let elapsed_us = elapsed.bounded(u32::MAX.into())? as u32;
        if elapsed_us < header.min_elapsed_us || elapsed_us > header.max_elapsed_us {
            return Err(Refusal::Elapsed);
        }
        let mut text = [None; 7];
        for (column, stream) in columns.iter_mut().enumerate() {
            text[column] = resolve(stream, &texts)?;
            if text[column].is_some_and(|text: &str| text.len() > TEXTS[column]) {
                return Err(stream.fault(Fault::Bound));
            }
        }
        let [
            upstream,
            block_list,
            block_rule,
            block_name,
            chain,
            path,
            block_group,
        ] = text;
        let client = resolve(&mut client, &clients)?;
        if let Some(address) = client.and_then(|client| client.address)
            && !bloom_holds(&header.client_bloom, address)
        {
            return Err(Refusal::Bloom);
        }
        decoded.push(Row {
            id,
            at,
            elapsed_us,
            qtype: qtype.bounded(u16::MAX.into())? as u16,
            rcode: rcode.bounded(u16::MAX.into())? as u16,
            answers: answers.bounded(u32::MAX.into())? as u32,
            source: codes::read(&mut source)?,
            dnssec: codes::read_some(&mut dnssec)?,
            policy: codes::read(&mut policy)?,
            block_origin: codes::read_some(&mut origin)?,
            kind: codes::read(&mut kind)?,
            authoritative: codes::read_some(&mut authoritative)?,
            extended_errors: match errors.some(MAX_ROW_CODES as u64)? {
                None => None,
                Some(count) => Some(
                    (0..count)
                        .map(|_| errors.bounded(u16::MAX.into()).map(|code| code as u16))
                        .collect::<Result<_, _>>()?,
                ),
            },
            transport: codes::read_some(&mut transport)?,
            name: resolve(&mut name, &names)?,
            client,
            via: via.address()?,
            upstream,
            block_list,
            block_rule,
            block_name,
            chain,
            path,
            block_group,
        });
    }
    if id != header.last_id {
        return Err(Refusal::Ids);
    }
    for stream in [
        ids,
        ats,
        elapsed,
        qtype,
        rcode,
        answers,
        source,
        dnssec,
        policy,
        origin,
        kind,
        authoritative,
        errors,
        transport,
        name,
        client,
        via,
    ]
    .into_iter()
    .chain(columns)
    {
        stream.end()?;
    }
    Ok(decoded)
}

/// The dictionary of clients of a body of rows of `header`, from its streams, by the checks of
/// [`decode`] for that stream alone: so a read that asks for a client reads it before the rows.
pub(super) fn decode_clients<'u>(
    header: &Header,
    streams: Vec<In<'u>>,
) -> Result<Vec<Client<'u>>, Refusal> {
    let mut stream = streams
        .into_iter()
        .nth(CLIENTS_STREAM)
        .ok_or(Refusal::Table)?;
    dictionary(&mut stream, header.rows as usize, client_of)
}

/// The place of the dictionary of clients in the streams of a body of rows.
const CLIENTS_STREAM: usize = 25;

/// One entry of the dictionary of clients.
fn client_of<'u>(stream: &mut In<'u>) -> Result<Client<'u>, Refusal> {
    Ok(Client {
        address: stream.address()?,
        name: stream.some_text(ClientName::MAX)?,
        group: stream.some_text(GroupName::MAX)?,
    })
}

/// A dictionary of at most `most` values, each read by `value`, to the end of its stream.
fn dictionary<'u, T>(
    stream: &mut In<'u>,
    most: usize,
    mut value: impl FnMut(&mut In<'u>) -> Result<T, Refusal>,
) -> Result<Vec<T>, Refusal> {
    let count = stream.count(most)?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(value(stream)?);
    }
    let rest = std::mem::replace(stream, In::new(&[], 0));
    rest.end()?;
    Ok(values)
}

/// The value that the next index of `stream` names in `dictionary`, or none for 0.
fn resolve<T: Copy>(stream: &mut In<'_>, dictionary: &[T]) -> Result<Option<T>, Refusal> {
    match stream.varint()? {
        0 => Ok(None),
        index => dictionary
            .get(index as usize - 1)
            .copied()
            .map(Some)
            .ok_or_else(|| stream.fault(Fault::Index)),
    }
}

/// The two bits of the client bloom that `address` sets: from FNV-1a of 64 bits over its octets,
/// the low byte and the byte above bit 32.
fn bloom_bits(address: IpAddr) -> [usize; 2] {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut add = |octets: &[u8]| {
        for byte in octets {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    match address {
        IpAddr::V4(v4) => add(&v4.octets()),
        IpAddr::V6(v6) => add(&v6.octets()),
    }
    [(hash & 0xff) as usize, ((hash >> 32) & 0xff) as usize]
}

/// [`add_to_bloom`], for the builders of frames of the tests.
#[cfg(test)]
pub(super) fn add_to_bloom_for_tests(bloom: &mut [u8; BLOOM_BYTES], address: IpAddr) {
    add_to_bloom(bloom, address);
}

fn add_to_bloom(bloom: &mut [u8; BLOOM_BYTES], address: IpAddr) {
    for bit in bloom_bits(address) {
        bloom[bit / 8] |= 1 << (bit % 8);
    }
}

/// Whether `bloom` can hold a row of the client `address`. A false answer is certain.
pub fn bloom_holds(bloom: &[u8; BLOOM_BYTES], address: IpAddr) -> bool {
    bloom_bits(address)
        .iter()
        .all(|bit| bloom[bit / 8] & (1 << (bit % 8)) != 0)
}
