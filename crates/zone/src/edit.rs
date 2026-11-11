//! A change of records through the API, read as the records that the operator wants (ADR-095,
//! ADR-158, `09-authoritative-zones/07-zone-types.md`).
//!
//! Pure: [`Edit::new`] checks a request alone, before any lock and with no zone, and gives the
//! request with each line beside its text as sent, so a refusal under the lock quotes the line it
//! names and no other. The octets of each line, which the fingerprint of a request hashes, and the
//! rank that orders the lines of one step, come from the same value.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};

use crate::master::not_record_data;
use crate::update::{MAX_UPDATE_RECORDS, wks_head};
use crate::{RecordKey, canonical_data, key_of, made_by_a_signer, record_key};

/// One of the lists of a request, in the order of the fingerprint (ADR-095 Decision 4, ADR-334
/// point 8) and of the outcomes that a row keeps (Decision 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EditList {
    Add,
    Remove,
    TurnOff,
    TurnOn,
    SetTtl,
    Replace,
}

impl EditList {
    /// Every list, in the order of the fingerprint `v4`.
    pub const ALL: [Self; 6] = [
        Self::Add,
        Self::Remove,
        Self::TurnOff,
        Self::TurnOn,
        Self::SetTtl,
        Self::Replace,
    ];

    /// The five lists of the fingerprint `v3`, which a request with no `replace` and no `notes`
    /// keeps across the upgrade (ADR-334 point 8).
    pub const V3: [Self; 5] = [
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
            Self::Replace => "replace",
        }
    }

    fn at(self) -> usize {
        match self {
            Self::Add => 0,
            Self::Remove => 1,
            Self::TurnOff => 2,
            Self::TurnOn => 3,
            Self::SetTtl => 4,
            Self::Replace => 5,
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

    /// The record of the item with `ttl` as its lifetime.
    pub(crate) fn record(&self, ttl: Ttl) -> Record<'static> {
        Record::new(self.owner.clone(), Class::IN, ttl, self.rdata.clone())
    }

    /// What tells the record of the item from another: its owner in any case, its type and its
    /// canonical data, as a set holds a record once.
    pub(crate) fn key(&self) -> RecordKey {
        record_key(&self.record(Ttl::ZERO))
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

/// A set that a replace names, by its owner and its type: its served records that no record line of
/// the request names leave the zone (ADR-334 point 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replace {
    pub owner: Name<'static>,
    pub rtype: RecordType,
}

/// The lifetime of a set that the zone does not serve and that no line gives one: rule 4 of the
/// lifetimes of ADR-095 Decision 3. An NS set takes `ns`, and a set of any other type takes the
/// default (ADR-334 point 9). `config` finds each value in `zone.toml`, else in `[zones]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddLifetimes {
    default: Ttl,
    ns: Ttl,
}

impl AddLifetimes {
    /// `default` for a new set of every type, the type NS included.
    #[must_use]
    pub const fn new(default: Ttl) -> Self {
        Self {
            default,
            ns: default,
        }
    }

    /// These lifetimes, with `ns` for a new NS set.
    #[must_use]
    pub const fn with_ns(self, ns: Ttl) -> Self {
        Self { ns, ..self }
    }

    /// The lifetime of a new set of `rtype`.
    pub fn of(self, rtype: RecordType) -> Ttl {
        if rtype == RecordType::NS {
            self.ns
        } else {
            self.default
        }
    }
}

/// One record line as sent: the parsed item, and the line as the request holds it. The reader of
/// the API makes both from one value, so they cannot part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent<T> {
    pub item: T,
    pub text: String,
}

/// The lists of a request, as the API reads them, unchecked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    pub add: Vec<Sent<Add>>,
    pub remove: Vec<Sent<Item>>,
    pub turn_off: Vec<Sent<Item>>,
    pub turn_on: Vec<Sent<Item>>,
    pub set_ttl: Vec<SetTtl>,
    pub replace: Vec<Replace>,
}

impl Lists {
    fn len(&self, list: EditList) -> usize {
        match list {
            EditList::Add => self.add.len(),
            EditList::Remove => self.remove.len(),
            EditList::TurnOff => self.turn_off.len(),
            EditList::TurnOn => self.turn_on.len(),
            EditList::SetTtl => self.set_ttl.len(),
            EditList::Replace => self.replace.len(),
        }
    }

    /// The item of a record line, or `None` for an item of `set_ttl` or `replace`, or past its
    /// list.
    fn item(&self, line: EditLine) -> Option<&Item> {
        let at = line.index;
        match line.list {
            EditList::Add => self.add.get(at).map(|sent| &sent.item.item),
            EditList::Remove => self.remove.get(at).map(|sent| &sent.item),
            EditList::TurnOff => self.turn_off.get(at).map(|sent| &sent.item),
            EditList::TurnOn => self.turn_on.get(at).map(|sent| &sent.item),
            EditList::SetTtl | EditList::Replace => None,
        }
    }

    fn sent_text(&self, line: EditLine) -> Option<&str> {
        let at = line.index;
        match line.list {
            EditList::Add => self.add.get(at).map(|sent| sent.text.as_str()),
            EditList::Remove => self.remove.get(at).map(|sent| sent.text.as_str()),
            EditList::TurnOff => self.turn_off.get(at).map(|sent| sent.text.as_str()),
            EditList::TurnOn => self.turn_on.get(at).map(|sent| sent.text.as_str()),
            EditList::SetTtl | EditList::Replace => None,
        }
    }

    /// The owner and the type of the line, or `None` past its list.
    fn named(&self, line: EditLine) -> Option<(&Name<'static>, RecordType)> {
        match line.list {
            EditList::SetTtl => self
                .set_ttl
                .get(line.index)
                .map(|item| (&item.owner, item.rtype)),
            EditList::Replace => self
                .replace
                .get(line.index)
                .map(|item| (&item.owner, item.rtype)),
            _ => self
                .item(line)
                .map(|item| (&item.owner, item.record_type())),
        }
    }

    /// The lifetime that the line states for its set: an add with one, and a set_ttl item.
    fn stated(&self, line: EditLine) -> Option<Ttl> {
        match line.list {
            EditList::Add => self.add.get(line.index).and_then(|sent| sent.item.lifetime),
            EditList::SetTtl => self.set_ttl.get(line.index).map(|item| item.ttl),
            _ => None,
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
        "the request holds {lines} lines and items of all its lists, and a request holds {limit} \
         at most"
    )]
    TooManyLines { lines: usize, limit: usize },
    /// A type that no zone holds: OPT, a meta type, or a reserved one. The reader of the API
    /// refuses them first, so this is a guard.
    #[error("the line names a type that no zone holds")]
    NotZoneData { line: EditLine },
    /// A record with no wire form, such as data past 65,535 octets. The journal could not hold it.
    #[error("the record of the line has no wire form")]
    NoWire { line: EditLine },
    /// A line whose text holds a NUL, which no stored answer quotes.
    #[error("the line holds a NUL")]
    Nul { line: EditLine },
    #[error("the serial moves by the scheme of the zone, and a SOA changes through a freeze")]
    Soa { line: EditLine },
    #[error("the line names a type that a signer makes")]
    SignerType { line: EditLine },
    #[error("the request names one record or one set in two lines")]
    NamedTwice { line: EditLine },
    #[error("the request states two lifetimes for one set")]
    TwoLifetimes { line: EditLine },
    #[error("two lines of the request replace each other")]
    ReplacesItself { line: EditLine },
}

impl RequestError {
    /// The rule token of the problem, or `None` for a request of another form, which is a `400`
    /// or a `413` with no rule.
    pub fn rule(&self) -> Option<&'static str> {
        match self {
            Self::Empty
            | Self::TooManyLines { .. }
            | Self::NotZoneData { .. }
            | Self::NoWire { .. }
            | Self::Nul { .. } => None,
            Self::Soa { .. } => Some("soa"),
            Self::SignerType { .. } => Some("signer-type"),
            Self::NamedTwice { .. } => Some("named-twice"),
            Self::TwoLifetimes { .. } => Some("two-lifetimes"),
            Self::ReplacesItself { .. } => Some("replaces-itself"),
        }
    }

    /// The line that caused the refusal, where one did.
    pub fn line(&self) -> Option<EditLine> {
        match self {
            Self::Empty | Self::TooManyLines { .. } => None,
            Self::NotZoneData { line }
            | Self::NoWire { line }
            | Self::Nul { line }
            | Self::Soa { line }
            | Self::SignerType { line }
            | Self::NamedTwice { line }
            | Self::TwoLifetimes { line }
            | Self::ReplacesItself { line } => Some(*line),
        }
    }
}

/// Why a record change does not apply to a zone, under the lock. A refusal is stored under the key
/// of the request (ADR-095 Decision 5), and so is a change that does not replay. A zone that takes
/// no edit is a guard of config, which refuses such a zone first, and nothing stores it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    #[error("{0}")]
    Refused(EditRefusal),
    /// The change of the request does not replay onto the zone before it, which is a defect of
    /// this build: a stored `500` (ADR-095 Decision 3).
    #[error(
        "the change does not replay onto the zone at the {rtype} record of {name}, which is a \
         defect of this server"
    )]
    Unreplayable {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("{0}")]
    NotEditable(NotEditable),
}

/// A refusal of a record change by the zone, a stored `422` with its rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditRefusal {
    /// A zone that `$INCLUDE` splits, which takes hand edits alone.
    #[error("the zone is split over more than one file, and takes hand edits alone")]
    Kind,
    #[error("the line names a record outside the zone")]
    OutsideZone { line: EditLine },
    /// An add of a record that the zone holds turned off, which only a turn on brings back.
    #[error("the zone holds the record turned off, and only a turn on brings it back")]
    TurnedOff { line: EditLine },
    /// A turn off or a turn on of a record that the zone neither serves nor holds off, or a
    /// set_ttl item whose set ends empty.
    #[error("the zone holds no such record or set")]
    Absent { line: EditLine },
    /// Two lifetimes for a set that the zone does not serve: its adds and its turns on disagree.
    #[error("the adds and the turns on of a new set state two lifetimes")]
    TwoLifetimes { line: EditLine },
    /// An add whose lifetime is not that of its set as the request leaves it.
    #[error("the lifetime of the add is not the lifetime of its set")]
    LifetimeDiffers { line: EditLine },
    /// An add or a turn on of a CNAME, a DNAME or a WKS record that replaces a record that the
    /// zone serves, where the request does not remove or turn off that record.
    #[error("the line replaces a record that the zone serves, and the request keeps it")]
    ReplacesRecord { line: EditLine },
    /// The apex serves no NS record in the zone that the change leaves.
    #[error("the apex keeps one NS record at least")]
    LastApexNs,
    /// Every NS record that the apex serves in the zone that the change leaves has an expiry time
    /// (ADR-334 point 5).
    #[error("the apex keeps one NS record with no expiry time")]
    ApexNsExpiry,
    /// A CNAME added or turned on at a name that holds other data.
    #[error("a CNAME and other data never share a name")]
    CnameBesideData { line: EditLine },
    /// Data added or turned on at a name that holds a CNAME.
    #[error("a name that holds a CNAME holds no other data")]
    DataAtCname { line: EditLine },
    /// The zone after the change breaks a rule of a zone.
    #[error("the change leaves a zone that breaks a rule: {0}")]
    Broken(crate::ZoneError),
    /// A change past [`MAX_CHANGE_RECORDS`] records, or past [`MAX_CHANGE_OCTETS`] octets in
    /// the journal, where `octets` holds the octets of its frame. The text names the cap passed
    /// and the two ways on (ADR-095 Decision 3).
    #[error("{}", too_large(*records, *octets))]
    ChangeTooLarge {
        records: usize,
        octets: Option<usize>,
    },
}

/// The text of a change past its cap: the cap that it passed, and the two ways on. A set has one
/// lifetime (RFC 2181 section 5.2), so a `set_ttl` of a set of more than about 5,000 records cannot
/// be split into requests.
fn too_large(records: usize, octets: Option<usize>) -> String {
    let passed = match octets {
        Some(octets) => format!(
            "the change takes {octets} octets in the journal, and one change takes \
             {MAX_CHANGE_OCTETS} at most"
        ),
        None => format!(
            "the change holds {records} records, and one change holds {MAX_CHANGE_RECORDS} at most"
        ),
    };
    format!(
        "{passed}. Send the changes of many sets in more requests. A set_ttl of a set of more \
         than about 5,000 records cannot be split: freeze the zone, edit its file, and thaw it"
    )
}

/// The most records that the change of one record change holds, in its four lists together, the
/// SOA records of its serial included (ADR-095 Decision 3).
pub const MAX_CHANGE_RECORDS: usize = 10_000;

/// The most octets of the frame of one record change in the journal, the cap of a body
/// (ADR-095 Decision 3).
pub const MAX_CHANGE_OCTETS: usize = 1 << 20;

impl EditRefusal {
    /// The rule token of the problem, which a stored answer keeps (ADR-095 Decision 2 and 3).
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Kind => "kind",
            Self::OutsideZone { .. } => "outside-zone",
            Self::TurnedOff { .. } => "turned-off",
            Self::Absent { .. } => "absent",
            Self::TwoLifetimes { .. } => "two-lifetimes",
            Self::LifetimeDiffers { .. } => "lifetime-differs",
            Self::ReplacesRecord { .. } => "replaces-record",
            Self::LastApexNs => "last-apex-ns",
            Self::ApexNsExpiry => "apex-ns-expiry",
            Self::CnameBesideData { .. } => "cname-beside-data",
            Self::DataAtCname { .. } => "data-at-cname",
            Self::Broken(_) => "broken",
            Self::ChangeTooLarge { .. } => "change-too-large",
        }
    }

    /// The line that caused the refusal, where one did. A refusal of the whole request names none.
    pub fn line(&self) -> Option<EditLine> {
        match self {
            Self::OutsideZone { line }
            | Self::TurnedOff { line }
            | Self::Absent { line }
            | Self::TwoLifetimes { line }
            | Self::LifetimeDiffers { line }
            | Self::ReplacesRecord { line }
            | Self::CnameBesideData { line }
            | Self::DataAtCname { line } => Some(*line),
            Self::Kind
            | Self::LastApexNs
            | Self::ApexNsExpiry
            | Self::Broken(_)
            | Self::ChangeTooLarge { .. } => None,
        }
    }
}

impl EditError {
    /// The rule token that a stored answer keeps: that of a refusal, and `unreplayable` for the
    /// stored `500` of a change that does not replay. `None` for a zone that takes no edit, which
    /// config answers first and nothing stores.
    pub fn rule(&self) -> Option<&'static str> {
        match self {
            Self::Refused(refusal) => Some(refusal.rule()),
            Self::Unreplayable { .. } => Some("unreplayable"),
            Self::NotEditable(_) => None,
        }
    }

    /// The line that caused the refusal, where one did.
    pub fn line(&self) -> Option<EditLine> {
        match self {
            Self::Refused(refusal) => refusal.line(),
            Self::Unreplayable { .. } | Self::NotEditable(_) => None,
        }
    }
}

/// A zone that no record change edits, which config refuses before it reads one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotEditable {
    #[error("the zone is one this server serves itself")]
    BuiltIn,
    #[error("the zone is stopped")]
    Stopped,
}

/// A request of the record route that passed every check of the request alone.
///
/// It holds 1 to [`MAX_UPDATE_RECORDS`] lines and items. No identity is in two record lines, no
/// set in two set_ttl items and no set in two replace items, no set gets two stated lifetimes, no
/// line is a SOA, a type that a signer makes or a type that no zone holds, each record writes in
/// wire form, no text holds a NUL, and no two adds or turns on replace each other (ADR-158).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    lists: Lists,
    /// The octets of Decision 4 of each line, list by list, in the order sent.
    octets: [Vec<Vec<u8>>; EditList::ALL.len()],
}

impl Edit {
    /// Check `lists` alone. Where several lines break a rule, the one of the lowest rank answers,
    /// and of a pair the one met second in rank order, so two orders of one request name the same
    /// line. The rules run in the order of [`RequestError`].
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
        let edit = Self { lists, octets };
        let ranked = edit.ranked();
        edit.check_each(&ranked)?;
        edit.check_pairs(&ranked)?;
        Ok(edit)
    }

    pub fn lists(&self) -> &Lists {
        &self.lists
    }

    /// How many lines and items the request holds, in all its lists.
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
    /// little-endian and its lifetime as a `u32` little-endian. A replace item is its owner in
    /// lowercase wire form and its type as a `u16` little-endian (ADR-334 point 8).
    pub fn octets(&self, list: EditList) -> &[Vec<u8>] {
        &self.octets[list.at()]
    }

    /// Every line, in the order of the fingerprint: each list in turn, in the order sent.
    pub fn each(&self) -> impl Iterator<Item = EditLine> + '_ {
        EditList::ALL.into_iter().flat_map(move |list| {
            (0..self.octets[list.at()].len()).map(move |index| EditLine::new(list, index))
        })
    }

    /// The text of a line, which a refusal quotes: a record line as sent, a set_ttl item as
    /// `<owner> <TYPE> <ttl>`, such as `www.example.com. A 600`, and a replace item as
    /// `<owner> <TYPE>`, such as `www.example.com. A`. `None` past its list.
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
            EditList::Replace => self
                .lists
                .replace
                .get(line.index)
                .map(|item| Cow::Owned(format!("{} {}", item.owner, item.rtype))),
            _ => self.lists.sent_text(line).map(Cow::Borrowed),
        }
    }

    /// The rank of a line: its list, then its octets, then its place in the order sent. Of two
    /// lines with equal octets, which the checks then refuse, the later one sent ranks second, so
    /// the line that a refusal names follows a rule (RZ1-003). The lines of an `Edit` that passed
    /// the checks hold no two equal octets in one list, so for them the order is strict.
    pub(crate) fn rank(&self, line: EditLine) -> (EditList, &[u8], usize) {
        let octets = self.octets[line.list.at()]
            .get(line.index)
            .map_or(&[][..], Vec::as_slice);
        (line.list, octets, line.index)
    }

    /// Every line, in rank order.
    pub(crate) fn ranked(&self) -> Vec<EditLine> {
        let mut lines: Vec<EditLine> = self.each().collect();
        lines.sort_by(|left, right| self.rank(*left).cmp(&self.rank(*right)));
        lines
    }

    pub(crate) fn item(&self, line: EditLine) -> Option<&Item> {
        self.lists.item(line)
    }

    /// The rules of one line, in rank order, rule by rule.
    fn check_each(&self, ranked: &[EditLine]) -> Result<(), RequestError> {
        let first =
            |broken: &dyn Fn(EditLine) -> bool| ranked.iter().copied().find(|line| broken(*line));
        let rtype = |line: EditLine| self.lists.named(line).map(|(_, rtype)| rtype);
        if let Some(line) = first(&|line| rtype(line).is_some_and(not_record_data)) {
            return Err(RequestError::NotZoneData { line });
        }
        let no_wire = |line: EditLine| {
            self.item(line).is_some_and(|item| {
                let mut scratch = Vec::new();
                item.record(Ttl::ZERO).write(&mut scratch).is_err()
            })
        };
        if let Some(line) = first(&no_wire) {
            return Err(RequestError::NoWire { line });
        }
        let nul = |line: EditLine| {
            self.lists
                .sent_text(line)
                .is_some_and(|text| text.contains('\0'))
        };
        if let Some(line) = first(&nul) {
            return Err(RequestError::Nul { line });
        }
        if let Some(line) = first(&|line| rtype(line) == Some(RecordType::SOA)) {
            return Err(RequestError::Soa { line });
        }
        if let Some(line) = first(&|line| rtype(line).is_some_and(made_by_a_signer)) {
            return Err(RequestError::SignerType { line });
        }
        Ok(())
    }

    /// The rules of two lines, in rank order: the second line of the first pair answers.
    fn check_pairs(&self, ranked: &[EditLine]) -> Result<(), RequestError> {
        // One identity in two record lines, one set in two set_ttl items, and one set in two
        // replace items. A replace and a set_ttl item of one set are two lists, so both stand.
        let mut records: HashSet<RecordKey> = HashSet::new();
        let mut sets: HashSet<(EditList, Vec<u8>, RecordType)> = HashSet::new();
        for line in ranked {
            let fresh = match self.item(*line) {
                Some(item) => records.insert(item.key()),
                None => self
                    .lists
                    .named(*line)
                    .is_some_and(|(owner, rtype)| sets.insert((line.list, key_of(owner), rtype))),
            };
            if !fresh {
                return Err(RequestError::NamedTwice { line: *line });
            }
        }
        // Two stated lifetimes for one set: two adds, or an add and a set_ttl item.
        let mut stated: HashMap<(Vec<u8>, RecordType), Ttl> = HashMap::new();
        for line in ranked {
            let (Some((owner, rtype)), Some(ttl)) =
                (self.lists.named(*line), self.lists.stated(*line))
            else {
                continue;
            };
            let held = *stated.entry((key_of(owner), rtype)).or_insert(ttl);
            if held != ttl {
                return Err(RequestError::TwoLifetimes { line: *line });
            }
        }
        // Two adds or turns on that replace each other (ADR-158): two CNAME or two DNAME at one
        // name, and two WKS of one name, address and protocol.
        let mut replacing: HashSet<(Vec<u8>, Replaces)> = HashSet::new();
        for line in ranked
            .iter()
            .filter(|line| matches!(line.list, EditList::Add | EditList::TurnOn))
        {
            let Some(item) = self.item(*line) else {
                continue;
            };
            let Some(kind) = Replaces::of(item) else {
                continue;
            };
            if !replacing.insert((key_of(item.owner()), kind)) {
                return Err(RequestError::ReplacesItself { line: *line });
            }
        }
        Ok(())
    }
}

/// What one record replaces under RFC 2136 at its name: the CNAME, the DNAME, or the WKS record of
/// its address and protocol.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Replaces {
    Cname,
    Dname,
    Wks(Vec<u8>),
}

impl Replaces {
    fn of(item: &Item) -> Option<Self> {
        match item.record_type() {
            RecordType::CNAME => Some(Self::Cname),
            RecordType::DNAME => Some(Self::Dname),
            _ => wks_head(&item.record(Ttl::ZERO)).map(Self::Wks),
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
        EditList::Replace => lists
            .replace
            .iter()
            .map(|item| {
                let mut out = Vec::new();
                item.owner.write_canonical(&mut out);
                out.extend_from_slice(&item.rtype.value().to_le_bytes());
                out
            })
            .collect(),
    }
}

/// A record in the octets of Decision 4. Data past 65,535 octets has no wire form, which
/// [`Edit::new`] refuses; its RDLENGTH here stops at the top, so the octets still tell it apart.
pub(crate) fn record_octets(item: &Item, lifetime: Option<Ttl>) -> Vec<u8> {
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
mod plan;

pub use plan::{Edited, Outcome, Outcomes};

mod engine;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
