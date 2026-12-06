//! A row of a decoded frame or of a chunk, owned by the read, and its form in a page.
//!
//! A frame holds each text of its rows once, in a dictionary. So the rows that a read holds share
//! each text of their frame through one `Arc`, and a frame of many repeats of one long text holds
//! it once here too. A row becomes a [`StoredRow`] of its own only when a page gives it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use tadoru_core::Transport;

use crate::frame::{Dnssec, Row};
use crate::{BlockOrigin, Kind, PolicyState, Source, StoredRow};

/// The texts of one frame, each held once.
#[derive(Debug, Default)]
pub(super) struct Texts<'u>(HashMap<&'u str, Arc<str>>);

impl<'u> Texts<'u> {
    fn of(&mut self, text: Option<&'u str>) -> Option<Arc<str>> {
        let text = text?;
        Some(Arc::clone(
            self.0.entry(text).or_insert_with(|| Arc::from(text)),
        ))
    }
}

/// A row that a read holds.
#[derive(Debug, Clone)]
pub(super) struct Owned {
    pub(super) id: u64,
    pub(super) at: i64,
    pub(super) elapsed_us: u32,
    qtype: u16,
    rcode: u16,
    answers: u32,
    source: Source,
    dnssec: Option<Dnssec>,
    policy: PolicyState,
    block_origin: Option<BlockOrigin>,
    kind: Kind,
    authoritative: Option<bool>,
    extended_errors: Option<Box<[u16]>>,
    transport: Option<Transport>,
    name: Option<Arc<str>>,
    address: Option<IpAddr>,
    client_name: Option<Arc<str>>,
    client_group: Option<Arc<str>>,
    via: Option<IpAddr>,
    upstream: Option<Arc<str>>,
    block_list: Option<Arc<str>>,
    block_rule: Option<Arc<str>>,
    block_name: Option<Arc<str>>,
    chain: Option<Arc<str>>,
    path: Option<Arc<str>>,
    block_group: Option<Arc<str>>,
}

impl Owned {
    /// The row `row`, with its texts held once in `texts`.
    pub(super) fn of<'u>(row: &Row<'u>, texts: &mut Texts<'u>) -> Self {
        let client = row.client;
        Self {
            id: row.id,
            at: row.at,
            elapsed_us: row.elapsed_us,
            qtype: row.qtype,
            rcode: row.rcode,
            answers: row.answers,
            source: row.source,
            dnssec: row.dnssec,
            policy: row.policy,
            block_origin: row.block_origin,
            kind: row.kind,
            authoritative: row.authoritative,
            extended_errors: row.extended_errors.as_deref().map(Box::from),
            transport: row.transport,
            name: texts.of(row.name),
            address: client.and_then(|client| client.address),
            client_name: texts.of(client.and_then(|client| client.name)),
            client_group: texts.of(client.and_then(|client| client.group)),
            via: row.via,
            upstream: texts.of(row.upstream),
            block_list: texts.of(row.block_list),
            block_rule: texts.of(row.block_rule),
            block_name: texts.of(row.block_name),
            chain: texts.of(row.chain),
            path: texts.of(row.path),
            block_group: texts.of(row.block_group),
        }
    }

    /// The row as a page gives it.
    pub(super) fn stored(&self) -> StoredRow {
        let text = |text: &Option<Arc<str>>| text.as_deref().map(String::from);
        StoredRow {
            at: self.at,
            client: self.address,
            client_name: text(&self.client_name),
            client_group: text(&self.client_group),
            via: self.via,
            name: text(&self.name),
            qtype: self.qtype,
            rcode: self.rcode,
            answers: self.answers,
            elapsed_us: u64::from(self.elapsed_us),
            source: self.source,
            upstream: text(&self.upstream),
            dnssec: self.dnssec.map(|state| String::from(state.word())),
            policy: self.policy,
            block_group: text(&self.block_group),
            block_origin: self.block_origin,
            block_list: text(&self.block_list),
            block_rule: text(&self.block_rule),
            block_name: text(&self.block_name),
            chain: text(&self.chain),
            extended_errors: self.extended_errors.as_deref().map(<[u16]>::to_vec),
            kind: self.kind,
            path: text(&self.path),
            transport: self.transport,
            authoritative: self.authoritative,
        }
    }
}
