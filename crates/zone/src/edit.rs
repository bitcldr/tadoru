//! A change of records through the API, read as the records that the operator wants (ADR-095,
//! ADR-158, `09-authoritative-zones/07-zone-types.md`).
//!
//! Pure: [`Edit::new`] checks a request alone, before any lock and with no zone, and gives the
//! request with each line beside its text as sent, so a refusal under the lock quotes the line it
//! names and no other. The octets of each line, which the fingerprint of a request hashes, and the
//! rank that orders the lines of one step, come from the same value.

use std::borrow::Cow;

use dns_proto::{Class, Name, RData, RecordType, Ttl};

use crate::canonical_data;
use crate::update::MAX_UPDATE_RECORDS;

/// One of the five lists of a request, in the order of the fingerprint (ADR-095 Decision 4) and of
/// the outcomes that a row keeps (Decision 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EditList {
    Add,
    Remove,
    TurnOff,
    TurnOn,
    SetTtl,
}

impl EditList {
    /// The lists in the order of the fingerprint.
    pub const ALL: [Self; 5] = [
        Self::Add,
        Self::Remove,
        Self::TurnOff,
        Self::TurnOn,
        Self::SetTtl,
    ];

    /// The name of the list in a request and in an answer.
    pub fn label(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::TurnOff => "turn_off",
            Self::TurnOn => "turn_on",
            Self::SetTtl => "set_ttl",
        }
    }

    fn at(self) -> usize {
        match self {
            Self::Add => 0,
            Self::Remove => 1,
            Self::TurnOff => 2,
            Self::TurnOn => 3,
            Self::SetTtl => 4,
        }
    }
}

/// One line of a request: its list, and its index in the order sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EditLine {
    list: EditList,
    index: usize,
}

impl EditLine {
    pub fn new(list: EditList, index: usize) -> Self {
        Self { list, index }
    }

    pub fn list(self) -> EditList {
        self.list
    }

    pub fn index(self) -> usize {
        self.index
    }
}

/// One record of a line, without a class or a lifetime: a removal, a turn off or a turn on reads
/// no lifetime (ADR-095 Decision 2). The class is IN, the class of every zone of this server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    owner: Name<'static>,
    rdata: RData<'static>,
}

impl Item {
    pub fn new(owner: Name<'static>, rdata: RData<'static>) -> Self {
        Self { owner, rdata }
    }

    pub fn owner(&self) -> &Name<'static> {
        &self.owner
    }

    pub fn rdata(&self) -> &RData<'static> {
        &self.rdata
    }

    pub fn record_type(&self) -> RecordType {
        self.rdata.record_type()
    }
}

/// An add: the record, and its lifetime where the line states one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Add {
    pub item: Item,
    pub lifetime: Option<Ttl>,
}

/// The lifetime of a whole set, named by its owner and its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetTtl {
    pub owner: Name<'static>,
    pub rtype: RecordType,
    pub ttl: Ttl,
}

/// One record line as sent: the parsed item, and the line as the request holds it. The reader of
/// the API makes both from one value, so they cannot part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent<T> {
    pub item: T,
    pub text: String,
}

/// The five lists of a request, as the API reads them, unchecked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    pub add: Vec<Sent<Add>>,
    pub remove: Vec<Sent<Item>>,
    pub turn_off: Vec<Sent<Item>>,
    pub turn_on: Vec<Sent<Item>>,
    pub set_ttl: Vec<SetTtl>,
}

impl Lists {
    fn len(&self, list: EditList) -> usize {
        match list {
            EditList::Add => self.add.len(),
            EditList::Remove => self.remove.len(),
            EditList::TurnOff => self.turn_off.len(),
            EditList::TurnOn => self.turn_on.len(),
            EditList::SetTtl => self.set_ttl.len(),
        }
    }

    fn sent_text(&self, line: EditLine) -> Option<&str> {
        let at = line.index;
        match line.list {
            EditList::Add => self.add.get(at).map(|sent| sent.text.as_str()),
            EditList::Remove => self.remove.get(at).map(|sent| sent.text.as_str()),
            EditList::TurnOff => self.turn_off.get(at).map(|sent| sent.text.as_str()),
            EditList::TurnOn => self.turn_on.get(at).map(|sent| sent.text.as_str()),
            EditList::SetTtl => None,
        }
    }
}

/// Why a request is refused alone, with no zone. None of them is stored under the key: the
/// request gives the same answer each time (ADR-095 Decision 3, "The request alone").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("the request names no line")]
    Empty,
    #[error(
        "the request holds {lines} lines and set_ttl items, and a request holds {limit} at most"
    )]
    TooManyLines { lines: usize, limit: usize },
}

impl RequestError {
    /// The rule token of the problem, or `None` for a request of another form, which is a `400`
    /// or a `413` with no rule.
    pub fn rule(&self) -> Option<&'static str> {
        match self {
            Self::Empty | Self::TooManyLines { .. } => None,
        }
    }

    /// The line that caused the refusal, where one did.
    pub fn line(&self) -> Option<EditLine> {
        match self {
            Self::Empty | Self::TooManyLines { .. } => None,
        }
    }
}

/// A request of the record route that passed every check of the request alone.
///
/// It holds 1 to [`MAX_UPDATE_RECORDS`] lines and set_ttl items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    lists: Lists,
    /// The octets of Decision 4 of each line, list by list, in the order sent.
    octets: [Vec<Vec<u8>>; 5],
}

impl Edit {
    /// Check `lists` alone.
    pub fn new(lists: Lists) -> Result<Self, RequestError> {
        let lines: usize = EditList::ALL.iter().map(|list| lists.len(*list)).sum();
        if lines == 0 {
            return Err(RequestError::Empty);
        }
        if lines > MAX_UPDATE_RECORDS {
            return Err(RequestError::TooManyLines {
                lines,
                limit: MAX_UPDATE_RECORDS,
            });
        }
        let octets = EditList::ALL.map(|list| octets_of(&lists, list));
        Ok(Self { lists, octets })
    }

    pub fn lists(&self) -> &Lists {
        &self.lists
    }

    /// How many lines and set_ttl items the request holds.
    pub fn len(&self) -> usize {
        self.octets.iter().map(Vec::len).sum()
    }

    /// Never true: a request holds one line at least.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The octets of Decision 4 of each line of `list`, in the order sent. A record is its wire
    /// form with no compression: the owner in lowercase, the type, the class and the lifetime
    /// (`0xFFFFFFFF` where the line gives none), RDLENGTH and the data in canonical form, each
    /// number big-endian. A set_ttl item is its owner in lowercase wire form, its type as a `u16`
    /// little-endian and its lifetime as a `u32` little-endian.
    pub fn octets(&self, list: EditList) -> &[Vec<u8>] {
        &self.octets[list.at()]
    }

    /// Every line, in the order of the fingerprint: each list in turn, in the order sent.
    pub fn each(&self) -> impl Iterator<Item = EditLine> + '_ {
        EditList::ALL.into_iter().flat_map(move |list| {
            (0..self.octets[list.at()].len()).map(move |index| EditLine::new(list, index))
        })
    }

    /// The text of a line, which a refusal quotes: a record line as sent, and a set_ttl item as
    /// `<owner> <TYPE> <ttl>`, such as `www.example.com. A 600`. `None` past its list.
    pub fn text(&self, line: EditLine) -> Option<Cow<'_, str>> {
        match line.list {
            EditList::SetTtl => self.lists.set_ttl.get(line.index).map(|item| {
                Cow::Owned(format!(
                    "{} {} {}",
                    item.owner,
                    item.rtype,
                    item.ttl.seconds()
                ))
            }),
            _ => self.lists.sent_text(line).map(Cow::Borrowed),
        }
    }
}

/// The octets of Decision 4 of each line of `list`, in the order sent.
fn octets_of(lists: &Lists, list: EditList) -> Vec<Vec<u8>> {
    match list {
        EditList::Add => lists
            .add
            .iter()
            .map(|sent| record_octets(&sent.item.item, sent.item.lifetime))
            .collect(),
        EditList::Remove => lists
            .remove
            .iter()
            .map(|sent| record_octets(&sent.item, None))
            .collect(),
        EditList::TurnOff => lists
            .turn_off
            .iter()
            .map(|sent| record_octets(&sent.item, None))
            .collect(),
        EditList::TurnOn => lists
            .turn_on
            .iter()
            .map(|sent| record_octets(&sent.item, None))
            .collect(),
        EditList::SetTtl => lists
            .set_ttl
            .iter()
            .map(|item| {
                let mut out = Vec::new();
                item.owner.write_canonical(&mut out);
                out.extend_from_slice(&item.rtype.value().to_le_bytes());
                out.extend_from_slice(&item.ttl.seconds().to_le_bytes());
                out
            })
            .collect(),
    }
}

/// A record in the octets of Decision 4. Data past 65,535 octets has no wire form, which
/// [`Edit::new`] refuses; its RDLENGTH here stops at the top, so the octets still tell it apart.
fn record_octets(item: &Item, lifetime: Option<Ttl>) -> Vec<u8> {
    let mut out = Vec::new();
    item.owner.write_canonical(&mut out);
    out.extend_from_slice(&item.record_type().value().to_be_bytes());
    out.extend_from_slice(&Class::IN.value().to_be_bytes());
    out.extend_from_slice(&lifetime.map_or(u32::MAX, Ttl::seconds).to_be_bytes());
    let data = canonical_data(&item.rdata);
    out.extend_from_slice(&u16::try_from(data.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&data);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
