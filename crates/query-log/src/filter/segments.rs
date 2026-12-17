//! The filters of a page of the segment log: the check of a decoded row, and what the blooms and
//! the dictionaries of a segment and of its frames let a read pass over.
//!
//! Each check that passes something over is certain where it says no: a segment or a frame that it
//! passes over holds no row that [`Filter::matches`] takes. A bloom can say yes for a frame that
//! holds no such row, and the read then decodes the frame and finds none.

use std::borrow::Borrow;

use dns_proto::Name;

use super::Filter;
use crate::frame::{Client, IndexEntry, NAME_BLOOM_BYTES, Row};
use crate::index::{Dictionary, SegmentEntry};
use crate::segment::name_bits;
use crate::{Kind, Source};

/// The most names of the dictionary of one segment that a name filter matches and whose bits a
/// read checks against the name bloom of each frame. Past it, no frame of the segment is passed
/// over by its names.
pub(crate) const MATCHED_NAMES: usize = 1024;

/// The names of a dictionary that a scan reads between two checks of the time of the page.
const SCAN_STEP: usize = 1024;

/// The bits of one name in a name bloom.
type Bits = [usize; 4];

/// What the name filters of a page ask of the frames of one segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Names {
    /// No name filter: every frame can hold a row of the page.
    Every,
    /// The dictionary of the segment holds no name that the filters match: no frame can.
    NoName,
    /// The bits of each name that the filters can match, at most [`MATCHED_NAMES`].
    Some(Vec<Bits>),
    /// No dictionary to search, or more names than [`MATCHED_NAMES`]: no frame is passed over by
    /// its names.
    Unknown,
}

/// The scan of a dictionary stopped at the time of the page. It says nothing of the names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stopped;

impl Filter {
    /// Whether the decoded `row` matches every filter: the conditions that the database checks
    /// today, on the row of a frame. A row with no value in a column, as under a privacy switch,
    /// matches no filter on it.
    pub(crate) fn matches(&self, row: &Row<'_>) -> bool {
        let client = row.client;
        let failed =
            row.kind == Kind::Query && row.source != Source::Blocked && !matches!(row.rcode, 0 | 3);
        (!self.names_asked() || row.name.is_some_and(|name| self.name_matches(name)))
            && self
                .client
                .is_none_or(|asked| client.and_then(|client| client.address) == Some(asked))
            && self
                .qtype
                .as_ref()
                .is_none_or(|codes| codes.0.contains(&row.qtype))
            && self
                .rcode
                .as_ref()
                .is_none_or(|codes| codes.0.contains(&row.rcode))
            && self.failure.is_none_or(|failure| failure == failed)
            && self
                .source
                .as_ref()
                .is_none_or(|sources| sources.0.contains(&row.source))
            && self
                .policy
                .as_ref()
                .is_none_or(|policies| policies.0.contains(&row.policy))
            && (!self.clients_asked() || client.is_some_and(|client| self.client_matches(&client)))
    }

    /// Whether a filter of the name, whole or in part, is asked.
    const fn names_asked(&self) -> bool {
        self.name.is_some() || self.name_contains.is_some()
    }

    /// Whether `name`, as the log holds it, matches the filters of the name, whole and in part.
    pub(crate) fn name_matches(&self, name: &str) -> bool {
        let whole = self.name.as_ref().is_none_or(|asked| match &asked.zone {
            None => name == asked.name,
            // The text first, as the database compares it, then the labels: an escaped dot ends
            // no label.
            Some(zone) => {
                (name == asked.name
                    || name
                        .strip_suffix(asked.name.as_str())
                        .is_some_and(|front| front.ends_with('.')))
                    && Name::from_text(name).is_some_and(|name| name.is_subdomain_of(zone))
            }
        });
        whole
            && self
                .name_contains
                .as_ref()
                .is_none_or(|part| name.contains(part.0.as_str()))
    }

    /// Whether a filter of the client by its address, its name or its group is asked.
    const fn clients_asked(&self) -> bool {
        self.client.is_some() || self.client_name.is_some() || self.group.is_some()
    }

    /// Whether one entry of the dictionary of clients matches every filter of the client.
    fn client_matches(&self, client: &Client<'_>) -> bool {
        self.client
            .is_none_or(|asked| client.address == Some(asked))
            && self
                .client_name
                .as_deref()
                .is_none_or(|asked| client.name == Some(asked))
            && self
                .group
                .as_deref()
                .is_none_or(|asked| client.group == Some(asked))
    }

    /// Whether the segment of `entry` can hold a row of the client filter, by the union of the
    /// client blooms of its frames.
    pub(crate) fn segment_holds(&self, entry: &SegmentEntry) -> bool {
        self.client
            .is_none_or(|client| crate::frame::client_bloom_holds(&entry.client_bloom, client))
    }

    /// The names that the filters can match in a segment whose sorted dictionary is `names`, or
    /// that holds no dictionary. `out_of_time` is asked between the steps of a scan, and its yes
    /// stops the scan.
    pub(crate) fn names_of(
        &self,
        names: Option<&Dictionary>,
        out_of_time: &mut dyn FnMut() -> bool,
    ) -> Result<Names, Stopped> {
        self.names_of_parts(names.map(std::slice::from_ref), out_of_time)
    }

    /// [`Filter::names_of`] for a dictionary in parts, each sorted on its own, with no name in two
    /// parts, as the dictionary of the open segment. The time is asked each [`SCAN_STEP`] names
    /// across the parts, and [`MATCHED_NAMES`] holds for the names of all of them.
    pub(crate) fn names_of_parts<D: Borrow<Dictionary>>(
        &self,
        parts: Option<&[D]>,
        out_of_time: &mut dyn FnMut() -> bool,
    ) -> Result<Names, Stopped> {
        if !self.names_asked() {
            return Ok(Names::Every);
        }
        // One name alone is its own one candidate, with no dictionary.
        if let Some(asked) = self.name.as_ref().filter(|asked| asked.zone.is_none()) {
            let held = parts
                .is_none_or(|parts| parts.iter().any(|part| part.borrow().contains(&asked.name)));
            return Ok(match held && self.name_matches(&asked.name) {
                true => Names::Some(vec![name_bits(&asked.name)]),
                false => Names::NoName,
            });
        }
        let Some(parts) = parts else {
            return Ok(Names::Unknown);
        };
        let mut matched = Vec::new();
        let mut scanned = 0usize;
        for part in parts {
            let part = part.borrow();
            for at in 0..part.len() {
                if scanned.is_multiple_of(SCAN_STEP) && scanned > 0 && out_of_time() {
                    return Err(Stopped);
                }
                scanned += 1;
                let name = part.get(at);
                if self.name_matches(name) {
                    if matched.len() == MATCHED_NAMES {
                        return Ok(Names::Unknown);
                    }
                    matched.push(name_bits(name));
                }
            }
        }
        Ok(match matched.is_empty() {
            true => Names::NoName,
            false => Names::Some(matched),
        })
    }

    /// Whether the frame of `entry` can hold a row of the filters, by its client bloom and by its
    /// name bloom against `names`.
    pub(crate) fn frame_holds(&self, entry: &IndexEntry, names: &Names) -> bool {
        let client = self
            .client
            .is_none_or(|client| crate::frame::client_bloom_holds(&entry.client_bloom, client));
        client
            && match names {
                Names::Every | Names::Unknown => true,
                Names::NoName => false,
                Names::Some(candidates) => candidates
                    .iter()
                    .any(|bits| bloom_holds(&entry.name_bloom, bits)),
            }
    }

    /// Whether the filters ask the dictionary of clients of a frame before its rows decode.
    pub(crate) const fn reads_clients(&self) -> bool {
        self.clients_asked()
    }

    /// Whether the dictionary of clients of a frame holds a client of the filters: each filter of
    /// the client on the same entry.
    pub(crate) fn clients_hold(&self, clients: &[Client<'_>]) -> bool {
        clients.iter().any(|client| self.client_matches(client))
    }
}

/// Whether a name bloom holds every bit of `bits`.
fn bloom_holds(bloom: &[u8; NAME_BLOOM_BYTES], bits: &Bits) -> bool {
    bits.iter()
        .all(|bit| bloom[bit / 8] & (1 << (bit % 8)) != 0)
}
