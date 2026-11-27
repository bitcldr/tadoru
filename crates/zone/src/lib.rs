//! Answers the names this server holds itself.
//!
//! One zone is a compiled master file: the records by owner, the names that exist only
//! because something below them does, and the start-of-authority record a negative answer
//! carries. [`Zone::look_up`] gives the four answers RFC 1034 section 4.3.2 asks for, and
//! [`Zones::covering`] picks the zone that holds a name.
//!
//! This crate is pure. Text in, compiled data out, and it never opens a file: `config` reads
//! the two files of a zone and compiles them while it checks a generation.
//!
//! It never panics on input, which is the rule `dns-proto` and `blocklist` follow. A master
//! file is text somebody wrote by hand, and a refusal names the line.
//!
//! ```
//! use zone::{Found, Zone, ZoneId};
//! use dns_proto::{Name, RecordType};
//!
//! let apex = Name::from_text("home.arpa").unwrap();
//! let text = "\
//! $TTL 300
//! @   IN SOA ns admin ( 1 3600 600 604800 300 )
//! @   IN NS  ns
//! ns  IN A   192.168.1.2
//! nas IN A   192.168.1.10
//! ";
//! let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), apex, text).unwrap();
//!
//! let nas = Name::from_text("nas.home.arpa").unwrap();
//! assert!(matches!(zone.look_up(&nas, RecordType::A), Found::Data(_)));
//! // The name is here and holds no AAAA, which is not the same as not being here.
//! assert!(matches!(zone.look_up(&nas, RecordType::AAAA), Found::NoData));
//! let absent = Name::from_text("nothing.home.arpa").unwrap();
//! assert!(matches!(zone.look_up(&absent, RecordType::A), Found::Missing));
//! ```

mod civil;
mod difference;
mod differences;
mod digest;
mod document;
mod edit;
mod expire;
mod export;
mod footprint;
pub mod journal;
mod learned_stub;
mod master;
mod notes;
mod notify;
mod policy;
mod publish;
mod record_expiry;
mod record_import;
mod record_line;
mod record_times;
mod refreshed;
mod replay;
mod serial;
mod served;
mod stub;
mod stub_learn;
mod stub_set;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub mod testing;
mod transfer;
mod update;
mod witness;

pub use difference::{DifferenceError, Owners};
pub use differences::{DIFFERENCES_BUDGET, Differences, MAX_DIFFERENCES};
pub use digest::ContentDigest;
pub use document::{Document, Rewrite};
#[cfg(fuzzing)]
pub use document::{MarksSeen, entries_for_fuzzing, marks_for_fuzzing};
pub use edit::{
    Add, AddLifetimes, Edit, EditError, EditLine, EditList, EditRefusal, Edited, Item, Lists,
    MAX_CHANGE_OCTETS, MAX_CHANGE_RECORDS, NotEditable, Note, NoteField, Outcome, Outcomes,
    Replace, RequestError, Sent, SetTtl,
};
pub use expire::{Kept, NotSwept, Sweep, SweepOutcome};
pub use learned_stub::{
    LearnedStub, LearnedStubError, MAX_STUB_EXPIRE, MAX_STUB_REFRESH, MAX_STUB_RETRY,
    MIN_STUB_REFRESH, MIN_STUB_RETRY, RefreshField, StubState, StubTimers,
};
#[cfg(fuzzing)]
pub use master::crlf_escapes_for_fuzzing;
pub use master::{Files, Line, LineError, Problem, made_by_a_signer, read_line, read_owner};
pub use notes::{Expiry, Notes, RecordComment};
pub use notify::NotifyTargets;
pub use policy::{Aging, AgingNow, NamePattern, Transport, UpdatePolicy, UpdateRule, UpdateTypes};
pub use publish::{Emptied, Fresh, Publish, PublishError, Published, Publishing};
pub use record_expiry::ExpirySweep;
pub use record_import::{ImportLines, ImportRefusal, Imported, MAX_IMPORT_RECORDS, RecordImport};
pub use record_line::{NotAddable, addable, record_line};
pub use record_times::{
    RECORD_IDENTITY_TAG, RecordIdentity, RecordTimesChange, RecordTimesError, RecordTimesSet,
};
pub use refreshed::Refreshed;
pub use replay::ReplayError;
pub use serial::SerialScheme;
pub use stub::{
    MAX_STUB_ADDRESSES, MAX_STUB_SERVERS, StubError, StubServer, StubServers, StubWarning,
};
pub use stub_learn::{LearnError, Learned, Learning};
pub use stub_set::{
    LastTry, MAX_STUBS, MAX_TRY_DETAIL, REFRESH_FLOOR, RefreshAsk, RefreshAsked, StubInForce,
    StubSetError, StubSource, StubTries, StubTry, StubZone, Stubs, StubsInForce, TryOutcome,
};
pub use transfer::{Requester, TransferRule, TransferRules};
pub use update::{
    Applied, Change, Ignored, MAX_UPDATE_RECORDS, NotesError, TimeChangeError, Times, TimesError,
    UpdateError,
};
pub use witness::{
    Judgment, MovePlan, MoveReason, MoveStep, RowState, ThawStop, WitnessError, WitnessStop,
    Witnessed, is_inside_bound, thaw_reaches, thaws_past,
};

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use dns_proto::{LowercaseName, LowercaseSuffix, Name, RData, Record, RecordType, Soa, Ttl};

/// How many zones an operator writes.
///
/// A homelab has one or two, and a small hosting setup has a few dozen. Two hundred is still one
/// screen of `zone list`. This is the limit on the files, and the zones this build serves itself
/// are added after it, so [`MAX_SET`] is how many one set holds.
pub const MAX_ZONES: usize = 200;

/// How many zones one set holds.
///
/// An operator's own, and the zones of `served`. It bounds the index a lookup probes rather than the
/// work a lookup does: [`Zones::covering`] walks the suffixes of the query name, so its cost follows
/// the name and not this number.
pub const MAX_SET: usize = MAX_ZONES + served::SERVED_ZONES;

/// How many records one zone holds.
///
/// A large domain written by hand, or a reverse zone of a /16. An early build held ten thousand,
/// which was a house.
pub const MAX_RECORDS: usize = 100_000;

/// How many records the zones of an operator hold together.
///
/// One budget for memory, whatever the number of zones. The limits of one zone alone allow twenty
/// million records. A record in memory costs about 150 bytes with its share of the maps, so one
/// million cost about 150 MB, which fits a Raspberry Pi 4 beside the cache. [`Budget`] holds it.
pub const MAX_SET_RECORDS: usize = 1_000_000;

/// How many names the zones of an operator hold together, as [`Zone::names`] counts them.
///
/// Three per record, the ratio of [`MAX_NAMES`] to [`MAX_RECORDS`] in one zone. Without it, two
/// hundred zones of a few thousand deep records each name sixty million names inside the record
/// budget. A name above an owner comes from no line, so the bound of the text does not hold it.
/// It costs its key and a slot of a set: under 100 bytes at a typical length, and about 300 bytes
/// near 255. So three million cost under 300 MB in a typical set and about 900 MB at worst. The
/// budget is a count rather than bytes, because a count is what an operator reads in a refusal.
/// [`Budget`] holds it.
pub const MAX_SET_NAMES: usize = 3 * MAX_SET_RECORDS;

/// How many aliases one chain inside the zones follows.
///
/// A chain longer than this is a mistake, and it is found while the zone is compiled rather
/// than while a query waits.
pub const MAX_CHAIN: usize = 8;

/// How many names one zone holds: every owner, plus every name that exists because something
/// below it does.
///
/// The second half is what needs a limit. A hundred thousand records of 125 labels each name
/// twelve million names above them, and a file that does it is legal. Three names per record is
/// room for deep names, and a bound on what compiling one zone costs (review found the gap).
pub const MAX_NAMES: usize = 300_000;

/// The longest key a name makes: the 255 bytes a name holds, less the root byte a key leaves
/// out.
const KEY: usize = 254;

/// How many ANAME records one name holds.
pub const MAX_ANAMES: usize = 8;

/// How deep the `$INCLUDE` lines of one zone nest. `records.zone` is level 0, and a file it
/// includes is level 1. Deeper nesting is a layout nobody edits by hand.
pub const MAX_INCLUDE_DEPTH: usize = 4;

/// How many files one zone reads, `records.zone` and each `$INCLUDE` counted. A zone split by
/// subdomain, with room.
pub const MAX_FILES: usize = 64;

/// How many bytes of text one zone reads, `records.zone` and each `$INCLUDE` counted. Twice the
/// 16 MiB that one file holds, so an include cannot multiply the bound of one file.
pub const MAX_TEXT_BYTES: usize = 32 * 1024 * 1024;

/// How many names hold an ANAME, in all the zones of a set together. Each one costs the
/// flattening task a lookup on a timer of its own.
pub const MAX_ANAME_OWNERS: usize = 1_000;

/// One ANAME record of a master file: the owner, its lifetime, and the target whose addresses the
/// owner answers with. It has no type number, so it is no [`Record`], and no answer
/// carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aname {
    pub owner: Name<'static>,
    pub ttl: Ttl,
    pub target: Name<'static>,
}

/// The ANAME records of one name, as one set: the owner, the smallest lifetime of them, and the
/// targets in the order of the file, each once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnameOwner {
    name: Name<'static>,
    ttl: Ttl,
    targets: Vec<Name<'static>>,
}

impl AnameOwner {
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    /// The smallest lifetime of the records, which bounds the lifetime of the set.
    pub fn ttl(&self) -> Ttl {
        self.ttl
    }

    pub fn targets(&self) -> &[Name<'static>] {
        &self.targets
    }
}

/// What the zones of an operator spend of [`MAX_SET_RECORDS`] and [`MAX_SET_NAMES`] together.
///
/// A caller that compiles zones one at a time adds each one as it goes. A set past the budget then
/// stops at the zone that passes it, rather than after every zone is in memory. [`Zones::new`]
/// adds every zone again, so a set whose caller skipped this is still refused.
#[derive(Debug, Default, Clone, Copy)]
pub struct Budget {
    records: usize,
    names: usize,
}

impl Budget {
    /// Spend what `zone` holds, or refuse the set where that passes the budget. Each target of an
    /// ANAME counts as a record, as each ANAME line counts toward [`MAX_RECORDS`] in the reader.
    pub fn add(&mut self, zone: &Zone) -> Result<(), ZoneError> {
        let targets: usize = zone.anames.values().map(|owner| owner.targets.len()).sum();
        // The records turned off count too: they are read and held.
        self.spend(zone.records() + targets + zone.off.len(), zone.names())
    }

    /// The counts alone, so a test holds the boundary without reading a million records.
    fn spend(&mut self, records: usize, names: usize) -> Result<(), ZoneError> {
        self.records = self.records.saturating_add(records);
        self.names = self.names.saturating_add(names);
        if self.records > MAX_SET_RECORDS {
            return Err(ZoneError::TooManySetRecords {
                records: self.records,
                limit: MAX_SET_RECORDS,
            });
        }
        if self.names > MAX_SET_NAMES {
            return Err(ZoneError::TooManySetNames {
                names: self.names,
                limit: MAX_SET_NAMES,
            });
        }
        Ok(())
    }
}

/// Why some text is not a zone id.
///
/// A detail enum, not the crate error, which is [`ZoneError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdProblem {
    Empty,
    TooLong { bytes: usize, limit: usize },
    Character { byte: u8 },
}

impl core::fmt::Display for IdProblem {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => write!(out, "it is empty"),
            Self::TooLong { bytes, limit } => {
                write!(out, "it is {bytes} bytes, and an id holds {limit}")
            }
            Self::Character { byte } => write!(
                out,
                "it holds the byte {byte:#04x}, and an id holds lower case letters, digits and -"
            ),
        }
    }
}

/// What a zone is called, which is the name of its directory.
///
/// The zone's own name is a field inside the directory, so `zones/home-arpa/` can hold a zone
/// called `home.arpa`. The two are not the same string, and the reason is that an identity stays
/// while the content changes, so a zone renamed from `home.arpa` to `house.arpa` keeps its history
/// and its rollbacks.
///
/// It is checked like a name rather than kept as a string, because it decides a path. Without
/// the check a zone called `../../etc` decides where a file is read.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ZoneId(String);

impl ZoneId {
    /// The longest id, in bytes.
    pub const MAX: usize = 40;

    /// Read one id.
    ///
    /// Uniqueness is not checked here. The directory holds the zones, and a directory cannot
    /// hold one name twice.
    pub fn new(text: &str) -> Result<Self, IdProblem> {
        if text.is_empty() {
            return Err(IdProblem::Empty);
        }
        if text.len() > Self::MAX {
            return Err(IdProblem::TooLong {
                bytes: text.len(),
                limit: Self::MAX,
            });
        }
        for byte in text.bytes() {
            let allowed = byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
            if !allowed {
                return Err(IdProblem::Character { byte });
            }
        }
        Ok(Self(String::from(text)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for ZoneId {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(&self.0)
    }
}

/// What can go wrong turning a master file into a zone.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZoneError {
    /// One line of a master file does not read. `file` is the name of that file in the zone's
    /// directory, such as `records.zone`.
    #[error("zone {id} {file} line {line}: {problem}")]
    Line {
        id: ZoneId,
        file: String,
        line: usize,
        problem: Problem,
    },

    /// A zone is what its SOA record says it is, so a file without one is not a zone.
    #[error("zone {id} holds no SOA record for {apex}")]
    NoSoa { id: ZoneId, apex: Name<'static> },

    /// A SOA record anywhere but the apex claims authority this server does not have.
    #[error("zone {id} holds a SOA record at {name}, and a zone holds one at {apex} only")]
    SoaPlace {
        id: ZoneId,
        apex: Name<'static>,
        name: Name<'static>,
    },

    /// Two SOA records, so two answers to what the zone is.
    #[error("zone {id} holds {found} SOA records, and a zone holds one")]
    TwoSoa { id: ZoneId, found: usize },

    /// A zone apex holds a SOA record and an NS record (RFC 1034 section 4.2.1). Without the
    /// NS, this server answers NODATA to the question every resolver asks of an authoritative
    /// server.
    #[error("zone {id} holds no NS record for {apex}, and a zone apex holds one")]
    NoApexNs { id: ZoneId, apex: Name<'static> },

    /// Every NS record that the apex serves has an expiry time, so the expiry sweep would take the
    /// last name server of the zone. The apex keeps one NS record with no expiry time. A record
    /// turned off serves nothing, so it does not count.
    #[error(
        "zone {id} serves no NS record at {apex} without an expiry time, and the apex keeps one, \
         so that no expiry time takes the last name server of the zone"
    )]
    ApexNsExpiry { id: ZoneId, apex: Name<'static> },

    /// Two CNAME records at one name, so two answers to what the name is an alias for. RFC
    /// 2181 section 10.1 allows one.
    #[error("zone {id} holds two CNAME records at {name}, and one name is one alias")]
    TwoAliases { id: ZoneId, name: Name<'static> },

    /// Records of one name and one type with different lifetimes. They go in one answer, and
    /// one answer carries one lifetime (RFC 2181 section 5.2).
    #[error("zone {id} holds {rtype} records at {name} with different lifetimes")]
    MixedTtl {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },

    /// One record twice in one set. A set holds each record once (RFC 2181 section 5), and a
    /// second copy in a file makes the line of the record ambiguous for a rewrite of the file.
    #[error(
        "zone {id} holds the {rtype} record {data} at {name} twice, and a set holds each record once"
    )]
    Duplicate {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        data: String,
    },

    /// A record for a name the zone is not authoritative for.
    #[error("zone {id} holds {name}, which is not at or under {apex}")]
    Outside {
        id: ZoneId,
        apex: Name<'static>,
        name: Name<'static>,
    },

    /// A record at a cut other than its NS set, its DS set, and the address of a server that a
    /// cut of the zone names. The cut hands the name to another zone, so other data there is data
    /// this zone does not own (RFC 1034 section 4.2.1).
    #[error(
        "zone {id} holds a {rtype} record at {name}, which is a cut, and a cut holds NS, DS and \
         glue only"
    )]
    DataAtCut {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },

    /// A record below a cut that is not the address of a server that a cut of the zone names.
    /// The names below a cut belong to the zone the cut hands them to.
    #[error(
        "zone {id} holds a {rtype} record at {name}, which is below the cut at {cut}, and only \
         the glue of a cut goes there"
    )]
    BelowCut {
        id: ZoneId,
        name: Name<'static>,
        cut: Name<'static>,
        rtype: RecordType,
    },

    /// A cut that no resolver can follow. Each server it names sits below a cut of the zone with
    /// no address, so a resolver needs the address of a server to ask it for that address. A chain
    /// of cuts whose servers sit below each other, with no glue, is the same loop (RFC 9471
    /// section 2.3).
    #[error(
        "zone {id} delegates {cut} to servers below its cuts, and none has an address. A \
         resolver cannot reach them"
    )]
    NoGlue { id: ZoneId, cut: Name<'static> },

    /// An NS, MX, SRV or PTR record whose target is an alias in a zone of the set: a CNAME owner,
    /// or a name that a wildcard CNAME covers. RFC 2181 sections 10.2 and 10.3 forbid it: the
    /// record has to name the host itself.
    #[error(
        "zone {id} holds a {rtype} record at {name} whose target {target} is an alias. Name the \
         host that the alias points to"
    )]
    TargetIsAlias {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        target: Name<'static>,
    },

    /// An NS, MX, SRV or PTR record whose target is below a DNAME owner in a zone of the set. The
    /// DNAME makes the target an alias (RFC 6672 section 5.1), and no record exists there.
    #[error(
        "zone {id} holds a {rtype} record at {name} whose target {target} is below the DNAME at \
         {dname}"
    )]
    TargetBelowDname {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        target: Name<'static>,
        dname: Name<'static>,
    },

    /// An SVCB or HTTPS set that holds a record in AliasMode beside another record. A client
    /// follows the alias and ignores the rest (RFC 9460 section 2.4.2), as it does beside a CNAME.
    #[error(
        "zone {id} holds a {rtype} record in AliasMode at {name} beside another {rtype} record. \
         A client follows the alias and ignores the rest"
    )]
    AliasModeBeside {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },

    /// An ANAME record where the zone cannot hold one: beside an address or an alias, at or below
    /// a cut, below a DNAME owner, or past [`MAX_ANAMES`] at one name.
    #[error("zone {id} holds an ANAME at {name}, and {rule}")]
    AnamePlace {
        id: ZoneId,
        name: Name<'static>,
        rule: &'static str,
    },

    /// An ANAME whose target leads to an ANAME owner of a zone of the set: the owner itself, one
    /// that a wildcard ANAME covers, or one that a local CNAME or DNAME reaches. Two owners that
    /// point at each other would feed each other the last good set forever.
    #[error(
        "zone {id} holds an ANAME at {name} whose target {target} leads to an ANAME, and the target \
         of an ANAME never does"
    )]
    AnameToAname {
        id: ZoneId,
        name: Name<'static>,
        target: Name<'static>,
    },

    /// More names with an ANAME, in all the zones of a set, than [`MAX_ANAME_OWNERS`].
    #[error("the zones hold {owners} names with an ANAME, and this build holds at most {limit}")]
    TooManyAnameOwners { owners: usize, limit: usize },

    /// A record below a DNAME owner, or a zone of the set whose apex is below one. A DNAME maps
    /// every name below its owner (RFC 6672 section 2.4), so no data exists there.
    #[error("zone {id} holds a DNAME at {dname}, and {name} is below it")]
    BelowDname {
        id: ZoneId,
        name: Name<'static>,
        dname: Name<'static>,
    },

    /// A chain of DNAME mappings that comes back to an owner it already passed. Each mapping
    /// sends the names below one owner to the names below the next, so the rewrites never end
    /// until the name is too long (RFC 6672 section 2.2).
    #[error("zone {id} holds a loop of DNAME mappings through {name}")]
    DnameLoops { id: ZoneId, name: Name<'static> },

    /// A null MX beside another MX at one name. The null MX says that the domain takes no mail,
    /// and RFC 7505 section 3 says that it stands alone.
    #[error(
        "zone {id} holds a null MX at {name} beside another MX, and a null MX says that the name \
         takes no mail"
    )]
    NullMxBeside { id: ZoneId, name: Name<'static> },

    /// Two DNAME records at one name, so two answers to where the names below it go (RFC 6672
    /// section 2.4).
    #[error("zone {id} holds two DNAME records at {name}, and one name maps one way")]
    TwoDnames { id: ZoneId, name: Name<'static> },

    /// A DNAME and a CNAME at one name (RFC 6672 section 2.4).
    #[error("zone {id} holds a DNAME and a CNAME at {name}, and a name holds one of them")]
    DnameAtAlias { id: ZoneId, name: Name<'static> },

    /// A DNAME at a cut. The names below a cut belong to the zone below, so this zone cannot map
    /// them (RFC 6672 section 2.3).
    #[error("zone {id} holds a DNAME at {name}, which is a cut")]
    DnameAtCut { id: ZoneId, name: Name<'static> },

    /// A DNAME at a wildcard owner, which RFC 4592 section 4.4 leaves unspecified.
    #[error("zone {id} holds a DNAME at the wildcard {name}")]
    WildcardDname { id: ZoneId, name: Name<'static> },

    /// An NS or a DS record at a wildcard owner. A wildcard cannot be a cut (RFC 4592 section 4.2).
    #[error("zone {id} holds a {rtype} record at the wildcard {name}, which cannot be a cut")]
    WildcardCut {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },

    /// A DS record anywhere but at a cut. The DS set of the apex belongs to the parent zone.
    #[error("zone {id} holds a DS record at {name}, and a DS record belongs at a cut")]
    DsPlace { id: ZoneId, name: Name<'static> },

    /// A DS record whose digest has another length than its digest type makes. A resolver that
    /// validates finds no key that matches it, and the zone below fails for it.
    #[error(
        "zone {id} holds a DS record at {name} with a {digest_type} digest of {bytes} bytes, and \
         that digest is {expected} bytes"
    )]
    DsDigestLength {
        id: ZoneId,
        name: Name<'static>,
        digest_type: dns_proto::DigestType,
        bytes: usize,
        expected: usize,
    },

    /// Other data at the owner of a CNAME, which RFC 1034 section 3.6.2 forbids.
    #[error("zone {id} holds a {rtype} record at {name}, which is the owner of a CNAME")]
    DataAtAlias {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },

    /// A record that the zone serves and holds turned off at once. The two lines say
    /// opposite things about one record, owner, type and data.
    #[error(
        "zone {id} holds the {rtype} record of {name} both served and turned off. Delete one of \
         the two lines"
    )]
    OffAndServed {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },

    /// More records than one zone of this build holds.
    #[error("zone {id} holds {records} records, and one zone holds {limit}")]
    TooManyRecords {
        id: ZoneId,
        records: usize,
        limit: usize,
    },

    /// More names than one zone of this build holds.
    #[error("zone {id} names {names} names, and one zone holds {limit}")]
    TooManyNames {
        id: ZoneId,
        names: usize,
        limit: usize,
    },

    /// A chain of aliases inside the zone longer than the budget.
    #[error("zone {id} follows more than {limit} aliases from {name}")]
    ChainTooLong {
        id: ZoneId,
        name: Name<'static>,
        limit: usize,
    },

    /// A chain of aliases that arrives back where it started.
    #[error("zone {id} holds a loop of aliases at {name}")]
    ChainLoops { id: ZoneId, name: Name<'static> },

    /// One name answered by two zones is a question with two answers.
    ///
    /// Both ids, because the name is in both files and the directories are what an operator
    /// renames or deletes. A message with the name alone leaves them looking for the other one.
    #[error("zones {id} and {twin} are both called {name}, and one name has one answer")]
    TwoZones {
        id: ZoneId,
        twin: ZoneId,
        name: Name<'static>,
    },

    /// A zone given to [`Zones::with_zone`] that the set does not hold as an operator's zone: a
    /// zone this build serves itself, or an id of no zone of the set. An update changes a zone that
    /// a generation made, and a zone comes or goes with a generation alone, in its order.
    #[error("zone {id} is not a zone of an operator that the set holds, and an update changes one")]
    NotHeld { id: ZoneId },

    /// More zones than this build holds.
    #[error("{zones} zones, and this build holds {limit}")]
    TooManyZones { zones: usize, limit: usize },

    /// More records in the zones of an operator together than this build holds.
    #[error("the zones hold {records} records together, and this build holds {limit} in all")]
    TooManySetRecords { records: usize, limit: usize },

    /// More names in the zones of an operator together than this build holds.
    #[error("the zones name {names} names together, and this build holds {limit} in all")]
    TooManySetNames { names: usize, limit: usize },

    /// An address under `localhost` that is not a loopback address.
    ///
    /// Every program on the machine reads `localhost` as itself, so a zone that answers it with
    /// another address sends a program that trusts the name to a stranger. The refusal stops the
    /// revision that holds the zone.
    #[error("zone {id} answers {name} with {address}, and every name under localhost is loopback")]
    NotLoopback {
        id: ZoneId,
        name: Name<'static>,
        address: std::net::IpAddr,
    },

    /// An alias under `localhost`, which sends the client to a name somewhere else.
    #[error("zone {id} makes {name} an alias, and every name under localhost is loopback")]
    LoopbackAlias { id: ZoneId, name: Name<'static> },

    /// A zone of an operator's own at a reserved name, or under one.
    ///
    /// `localhost`, `onion` and `resolver.arpa`, which [`reserved_apex`] names and explains. A zone that replaced
    /// `localhost` would have to answer every name under it in both address families, and a file
    /// cannot promise that: a zone with one A record answers NODATA for AAAA, and a zone with one
    /// name answers NXDOMAIN for the next one. A zone at `onion` is a thing RFC 7686 says an
    /// operator must not configure. So the apex is refused rather than read.
    #[error("zone {id} is {apex}, and this server answers {reserved} itself. Use another name")]
    ReservedZone {
        id: ZoneId,
        apex: Name<'static>,
        reserved: &'static str,
    },

    /// A zone of an operator's own at the root.
    ///
    /// A zone at the root holds every name, so nothing is forwarded and nothing outside resolves.
    /// It also takes `localhost`, `test`, `invalid` and `home.arpa` from this server, because a
    /// zone of an operator's own
    /// beats a zone this build serves ([`Zones::covering`]).
    ///
    /// `config` refuses the root as a zone name while it reads `zone.toml`, so an operator never
    /// meets this. It is the guard on the other callers, which are this crate's own tests and the
    /// fuzz target. Review found that class-first lookup made a root zone worse than it was.
    #[error(
        "zone {id} is the root, which is every name. A server with that zone forwards nothing and \
         answers nothing from outside"
    )]
    RootZone { id: ZoneId },

    /// A name in this build's own list of served zones that did not read.
    ///
    /// A defect in this build rather than in anything an operator wrote. It refuses the revision,
    /// because the alternative is a private reverse query walking to the root servers in silence.
    #[error("the built-in zone name {apex} did not read, which is a defect in this build")]
    BuiltIn { apex: String },
}

/// Something in a zone that compiles but that an operator wants to know about.
///
/// The zone is served. The caller that reads the zone for an operator logs each warning, because
/// this crate does no IO.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZoneWarning {
    /// A server of a cut that sits inside the cut and has no address in the zone. A resolver
    /// reaches the cut through its other servers, and never through this one.
    #[error(
        "zone {id} delegates {cut} to {server}, which is inside it and has no address. A resolver \
         cannot reach that server"
    )]
    Unreachable {
        id: ZoneId,
        cut: Name<'static>,
        server: Name<'static>,
    },
    /// An SVCB or HTTPS record in AliasMode, priority 0, that holds keys. A client ignores them
    /// (RFC 9460 section 2.4.2), and the section lets a reader of a zone file warn about them.
    #[error(
        "zone {id} holds a {rtype} record at {owner} in AliasMode with keys. A client ignores the \
         keys of a record with priority 0"
    )]
    AliasKeys {
        id: ZoneId,
        owner: Name<'static>,
        rtype: RecordType,
    },
    /// A master file of the zone's directory that no `$INCLUDE` reads. Its records are not served,
    /// and a file that looks like part of the zone and is not misleads whoever reads the directory.
    #[error("zone {id} holds the file {file}, and no $INCLUDE line reads it")]
    Unread { id: ZoneId, file: String },
    /// A master file of the zone that ends in a backslash that escapes nothing, on line `line`.
    /// The reader drops it, as every build did, so the file keeps loading. A new text of
    /// the file that keeps it is refused ([`Zone::check_new_text`]).
    #[error(
        "zone {id}: the file {file} ends on line {line} in a backslash that escapes nothing, so \
         the server drops it. Remove it if it was not meant, or write \"\" for an empty word or \
         \\\\ for a backslash. A new text of the file that keeps it is refused"
    )]
    DanglingEscape {
        id: ZoneId,
        file: String,
        line: usize,
    },
    /// A master file of the zone with a backslash right before a CRLF line end on `lines` lines, the
    /// first of them `line`. The backslash escapes the CR, and the word keeps it, as in
    /// every build, so the file keeps loading. A new text of the file that keeps it is refused
    /// ([`Zone::check_new_text`]).
    #[error(
        "zone {id}: the file {file} has a backslash right before a CRLF line end on line {line}{}, \
         so the server keeps the CR in the word. Remove the backslash if it was not meant, or write \
         \\013 for a CR. A new text of the file that keeps it is refused",
        more_lines(.lines)
    )]
    EscapedCrlf {
        id: ZoneId,
        file: String,
        line: usize,
        lines: usize,
    },
}

/// The words of a warning about the lines after the first one of `lines` lines, as ", and on 2
/// more lines". None for one line.
pub(crate) fn more_lines(lines: &usize) -> String {
    match lines.saturating_sub(1) {
        0 => String::new(),
        1 => String::from(", and on 1 more line"),
        more => format!(", and on {more} more lines"),
    }
}

/// What the lookup found.
///
/// Four answers rather than an `Option`, because NODATA and NXDOMAIN are different answers
/// and an `Option` has one way to say no. That difference is the reason this is a zone rather
/// than a table of rewrites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found<'a> {
    /// Records of the type asked for.
    Data(&'a [Record<'static>]),
    /// Records this zone made for the name that was asked for, rather than records its file holds.
    /// A [`Shape::Addresses`] zone answers this way for a name below its apex, and a wildcard owner
    /// answers this way for a name it covers ([RFC
    /// 4592](https://datatracker.ietf.org/doc/html/rfc4592) section 3.3.1).
    Made(Vec<Record<'static>>),
    /// A CNAME to follow, and its record.
    Alias(&'a Record<'static>),
    /// A CNAME a wildcard owner made, its owner rewritten to the name that was asked for.
    ///
    /// Owned rather than borrowed, because the record the zone holds is named `*.<something>`,
    /// and the one a wildcard answers with is not. [`Found::Alias`] cannot carry that name
    /// without a copy, so this variant exists instead of widening it.
    MadeAlias(Record<'static>),
    /// The name is here, with records of another type or with none at all.
    NoData,
    /// The name is not in this zone.
    Missing,
    /// A cut at or above the name, which the pipeline answers with a referral. A question for the
    /// DS type at the cut itself is answered from the cut instead, because the DS set is data of
    /// this zone (RFC 4034 section 5).
    Referral(&'a Cut),
    /// A DNAME above the name, and the CNAME it makes for the name (RFC 6672 section 3.1). The
    /// target of the CNAME is the name to look up next.
    Rewritten {
        dname: &'a Record<'static>,
        alias: Record<'static>,
    },
    /// A DNAME above the name whose mapping is longer than a name can be, which the pipeline
    /// answers with YXDOMAIN (RFC 6672 section 2.2).
    TooLong(&'a Record<'static>),
    /// An A, AAAA or ANY question at the owner of an ANAME, or at a name that a wildcard owner of
    /// one covers. The query path answers the addresses from the set that the flattening task
    /// keeps for `owner`.
    ///
    /// `data` holds the other records of the owner for an ANY question, and nothing for A and
    /// AAAA. The records of a wildcard owner are copies named for the name that was asked for, as
    /// [`Found::Made`] holds them. The records of an owner itself are borrowed.
    Flattened {
        owner: &'a Name<'static>,
        data: Cow<'a, [Record<'static>]>,
    },
}

/// What [`Zone::wildcard_source`] found standing in for a name no more specific name covers.
#[derive(Debug, Clone, Copy)]
enum WildcardSource<'z> {
    /// A wildcard owner with records of its own.
    Data(&'z Held),
    /// A wildcard owner that holds an ANAME, and its records where it holds any beside it.
    Aname(&'z AnameOwner, Option<&'z Held>),
    /// A wildcard owner that exists only because a name below it does.
    Empty,
    /// No wildcard covers this name.
    None,
}

/// What a zone answers for a name below its apex that its file does not hold.
///
/// Two shapes rather than a flag on the lookup, because the shape is a property of the zone and
/// the query path asks the same question of every zone it reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Shape {
    /// The names the file holds, and nothing else. Every zone an operator writes is this shape.
    #[default]
    Written,
    /// The apex's addresses, under the name that was asked for.
    ///
    /// `localhost` is this shape: `db.localhost` is a loopback name too, and a resolver answers it
    /// the same way (RFC 6761 section 6.3). A question for another type answers NODATA, because
    /// the name exists and the file holds the other records for the apex alone.
    Addresses,
    /// No name here exists, the apex included.
    ///
    /// `test`, `invalid`, `local` and `onion` are this shape: the four names that resolve to nothing
    /// anywhere. RFC 6761 asks for an immediate negative answer for `test` and for `invalid`. RFC 6762
    /// section 22.1 item 4 asks a unicast server for NXDOMAIN under `local`, because multicast DNS
    /// resolves those names and this server does not speak it. RFC 7686 section 2 item 4 requires it
    /// for `onion`, because Tor resolves those and a server that is not adapted to Tor must say the
    /// name is not there.
    ///
    /// Every question answers NXDOMAIN, the SOA included. The zone holds a SOA for the authority
    /// section of that answer rather than as something a question reaches. A zone here is the device
    /// that makes a name answer locally, and not a claim that the name exists.
    ///
    /// `home.arpa` is [`Shape::Written`] instead, because an operator is expected to write a zone
    /// there and the built-in one is a placeholder. The reverse zones of RFC 6303 keep that shape too,
    /// because section 3 of that document makes the apex its own exception: "with the obvious exception
    /// of queries for the zone name itself".
    Nothing,
    /// Every name under the apex exists and holds no record.
    ///
    /// `resolver.arpa` is this shape. [RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462)
    /// section 6.4 asks for NODATA for every type at every name under it. An NXDOMAIN at
    /// `_dns.resolver.arpa` tells a client that the name does not exist, and its later SVCB query
    /// then has a negative answer in the cache of the client. The apex answers its own SOA and NS
    /// records, as the reverse zones of RFC 6303 do.
    Empty,
}

/// The reserved name this apex sits inside, where a zone of an operator's own cannot take it.
///
/// Three names. `localhost`, because every program on every client reads it as the machine it runs
/// on. `onion`, because RFC 7686 section 2 item 6 says an operator must not configure a server as
/// authoritative for it, and item 5 says such a server must answer NXDOMAIN. And `resolver.arpa`,
/// because its answer describes the listeners of this server, and RFC 9462 section 6.4 asks for
/// NODATA under it. A zone there could only answer something else.
///
/// `local` is not here. RFC 6762 section 22.1 item 5 says a server should not answer for it by
/// default and may offer an override, so a zone an operator writes is that override.
///
/// A `[[forward]]` for `onion` is a different thing and is allowed. RFC 7686 item 4 requires
/// NXDOMAIN of a caching server "where not explicitly adapted to interoperate with Tor", and
/// pointing that suffix at a resolver that speaks Tor is the adaptation.
pub fn reserved_apex(name: &Name<'_>) -> Option<&'static str> {
    ["localhost", "onion", "resolver.arpa"]
        .into_iter()
        .find(|reserved| Name::from_text(reserved).is_some_and(|held| name.is_subdomain_of(&held)))
}

/// Whether a DS query for this name goes to the resolver rather than to a zone this build serves.
///
/// `home.arpa` alone, and only for that name rather than the names under it. RFC 8375 section 4
/// item B says a query for its DS record with the DNSSEC OK bit set must return the real answer,
/// with the authority records that prove no DS record exists. That proof lives in the `arpa` zone,
/// so a zone this build wrote cannot carry it, and the question has to leave the machine.
///
/// RFC 6303 section 3 asks for no such exception, so the reverse zones answer their own apex whatever
/// the question is. `test`, `invalid`, `local` and `onion` answer nothing at their own apex, which
/// [`Shape::Nothing`] is for, and that is a different rule from this one: it is about what a name
/// means rather than about where a proof lives.
///
/// Here rather than in `pipeline` for the reason [`under_localhost`] is here: it is knowledge about
/// a name, and this crate is where the served names live. The caller adds the question type and the
/// bit, which are the parts a zone cannot see.
///
/// The labels are compared in place with the text of each name of the list, so a DS question with
/// DO set costs no allocation. A test of the list holds each text to plain labels between dots.
pub fn ds_goes_upstream(name: &Name<'_>) -> bool {
    served::DELEGATED_GLOBALLY.iter().any(|text| {
        let mut wanted = text.split('.');
        name.labels().all(|label| {
            wanted
                .next()
                .is_some_and(|word| label.eq_ignore_ascii_case(word.as_bytes()))
        }) && wanted.next().is_none()
    })
}

/// Who put a zone in the set.
///
/// A suffix forward sits between the two: it beats a zone this build serves itself, and it loses
/// to a zone an operator wrote. So the set has to tell the two apart, and a lookup that answers
/// with a zone is not enough on its own.
///
/// [`Shape`] is a different question and cannot stand in for this. The reverse zones and `home.arpa`
/// are [`Shape::Written`], which is what an operator's zone is as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Origin {
    /// A zone an operator wrote, from `zones/` in the config root.
    #[default]
    Operator,
    /// A zone this build serves itself, from [`served`].
    BuiltIn,
}

/// A name as a map key: the wire bytes of its labels, folded to lower case.
///
/// The map is not keyed by `Name`. `HashMap<Name<'static>, _>::get` wants a `&Name<'static>`,
/// and a query name borrows the request it arrived in, so keying by name made the answer's
/// lifetime meet the question's. Bytes keep them apart, and the answer borrows the zone alone
/// (review found the coupling).
///
/// Case is folded because a name means the same in any case (RFC 1035 section 2.3.3), which is
/// what `Name`'s own equality does. The buffer is the caller's, so a lookup allocates nothing.
fn key_in<'b>(name: &Name<'_>, buffer: &'b mut [u8; KEY]) -> &'b [u8] {
    let mut at = 0;
    for label in name.labels() {
        let Some(slot) = buffer.get_mut(at..at + 1 + label.len()) else {
            // A name holds 255 wire bytes and this buffer is 254, which is the same size less
            // the root byte a key leaves out. So the slot is always there.
            break;
        };
        if let Some((length, rest)) = slot.split_first_mut() {
            *length = u8::try_from(label.len()).unwrap_or(0);
            for (to, from) in rest.iter_mut().zip(label) {
                *to = from.to_ascii_lowercase();
            }
        }
        at += 1 + label.len();
    }
    buffer.get(..at).unwrap_or_default()
}

/// Whether this name is `localhost` or a name under it.
///
/// The last label, rather than a parsed name to compare against, because a name built here has
/// nowhere to report a failure. `localhost` is the last label of `localhost` and of every name
/// under it, and of no other name.
///
/// Public because a zone at such a name is refused, and the config crate refuses it while it reads
/// `zone.toml`. Review found `tadoru config validate` passing a zone that the write path then
/// refused, because [`Zones::new`] was the only place that asked this.
pub fn under_localhost(name: &Name<'_>) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"localhost"))
}

/// Whether this name is `resolver.arpa` or a name under it.
///
/// The last two labels, for the reason [`under_localhost`] reads the last one. The query path asks
/// this for every question, ahead of the forwards, because RFC 9462 section 6.1 keeps these names
/// on this server even where a `[[forward]]` for `arpa` covers them.
pub fn under_resolver_arpa(name: &Name<'_>) -> bool {
    let count = name.label_count();
    let mut last = name.labels().skip(count.saturating_sub(2));
    count >= 2
        && last
            .next()
            .is_some_and(|label| label.eq_ignore_ascii_case(b"resolver"))
        && last
            .next()
            .is_some_and(|label| label.eq_ignore_ascii_case(b"arpa"))
}

/// The canonical DNS order of two records: the owner by [`Name::canonical_cmp`] (RFC 4034 section
/// 6.1), then the type number, then the canonical data. The order of [`Zone::times`] and of
/// [`Times`].
pub(crate) fn canonical_order(one: &Record<'_>, other: &Record<'_>) -> std::cmp::Ordering {
    one.name
        .canonical_cmp(&other.name)
        .then_with(|| one.record_type().value().cmp(&other.record_type().value()))
        .then_with(|| canonical_data(&one.rdata).cmp(&canonical_data(&other.rdata)))
}

/// The same key, owned, for the map to hold.
fn key_of(name: &Name<'_>) -> Vec<u8> {
    let mut buffer = [0u8; KEY];
    key_in(name, &mut buffer).to_vec()
}

/// The data of a record in the canonical form of RFC 4034 section 6.2, or its bytes where a payload
/// does not read by its layout. Two records of one owner and one type with the same such data are
/// one record of the set (RFC 2181 section 5), so a name in the data that differs in case alone
/// does not make another record, where the type folds its names.
pub(crate) fn canonical_data(rdata: &RData<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    if rdata.write_canonical(&mut bytes).is_err() {
        rdata.write(&mut bytes);
    }
    bytes
}

/// What tells one record from another: its owner in any case, its type, and its
/// [`canonical_data`]. The lifetime is no part of it. A set holds each record once by it, and a
/// record is served or turned off by it, never both.
pub(crate) type RecordKey = (Vec<u8>, RecordType, Vec<u8>);

#[cfg(test)]
thread_local! {
    /// How many times this thread computed a [`RecordKey`], so a test counts the work of a check
    /// rather than timing it.
    static RECORD_KEYS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The [`RecordKey`] of `record`.
pub(crate) fn record_key(record: &Record<'_>) -> RecordKey {
    #[cfg(test)]
    RECORD_KEYS.with(|count| count.set(count.get() + 1));
    (
        key_of(&record.name),
        record.record_type(),
        canonical_data(&record.rdata),
    )
}

/// The key one label up, or `None` for the root's own key, the empty slice.
///
/// [`key_in`] writes a key the same way [`Name::labels`] reads one: each label as its length
/// byte and then its bytes, outermost first. So the parent's key is what is left after the
/// first length byte and the bytes it counts, the same walk [`Name::parent`] does on a `Name`,
/// done here on the bytes a lookup already holds instead. [`wildcard_look_up`](Zone::wildcard_look_up)
/// is why: walking parents through `Name` there would borrow from a local on every step, which
/// borrows a slice out of a buffer that outlives the walk instead.
fn strip_label(key: &[u8]) -> Option<&[u8]> {
    let (&length, rest) = key.split_first()?;
    rest.get(usize::from(length)..)
}

/// The longest a name is on the wire (RFC 1035 section 2.3.4).
const MAX_NAME_WIRE: usize = 255;

/// Where in `owners` the first owner sits, in their order, that a loop of DNAME mappings passes
/// through.
///
/// `next` answers the DNAME at or above a name. Each owner leads to at most one other: the one at
/// or above its target, which rewrites every name the owner maps to. So the owners and their
/// mappings are a graph where each node has one way out, and a walk from each owner finds its loop
/// or its end. A walk stops at an owner an earlier walk finished, so each owner is walked once.
fn dname_loop<'r>(
    owners: &[&'r Record<'static>],
    next: impl Fn(&Name<'_>) -> Option<&'r Record<'static>>,
) -> Option<usize> {
    let mut finished: HashSet<Vec<u8>> = HashSet::new();
    for (index, start) in owners.iter().copied().enumerate() {
        // A set rather than a list, so a long chain of owners costs its length and not its square.
        let mut path: HashSet<Vec<u8>> = HashSet::new();
        let mut at = start;
        loop {
            let key = key_of(&at.name);
            if finished.contains(&key) {
                break;
            }
            if !path.insert(key) {
                return Some(index);
            }
            let RData::Dname(target) = &at.rdata else {
                break;
            };
            // The shortest name below the owner is one label of one byte. Where even that name maps
            // past the 255 octets of a name, every rewrite is YXDOMAIN (RFC 6672 section 2.2), and
            // the owner leads nowhere.
            if target.wire_len() + 2 > MAX_NAME_WIRE {
                break;
            }
            match next(target) {
                Some(following) => at = following,
                None => break,
            }
        }
        finished.extend(path);
    }
    None
}

/// The topmost of `owners` at `key` or above it, below the apex. A cut below another cut is data
/// of the zone below, so the topmost one owns the name.
fn topmost_cut<'k, V>(
    key: &'k [u8],
    owners: &HashMap<Vec<u8>, V>,
    apex: &[u8],
) -> Option<&'k [u8]> {
    let mut top = None;
    let mut at = Some(key);
    while let Some(candidate) = at.filter(|candidate| candidate.len() > apex.len()) {
        if owners.contains_key(candidate) {
            top = Some(candidate);
        }
        at = strip_label(candidate);
    }
    top
}

/// One name's records, sorted by type, and the name itself.
///
/// Sorted so that the records of one type are one run of the slice, which is what lets the
/// lookup hand out a slice rather than build a vector per query. A stable sort, so the order
/// inside a type is the order of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    /// The owner. The map is keyed by bytes, so a refusal that names the owner, and a caller
    /// walking the zone, both read it from here.
    name: Name<'static>,
    records: Vec<Record<'static>>,
}

impl Held {
    /// The records of one type, or an empty slice.
    fn of(&self, rtype: RecordType) -> &[Record<'static>] {
        let from = self
            .records
            .partition_point(|record| record.record_type().value() < rtype.value());
        let to = self
            .records
            .partition_point(|record| record.record_type().value() <= rtype.value());
        self.records.get(from..to).unwrap_or_default()
    }

    /// The CNAME at this name, if there is one. A name holds one CNAME and nothing else.
    fn alias(&self) -> Option<&Record<'static>> {
        self.of(RecordType::CNAME).first()
    }
}

/// Refuse an ANAME of `zone` whose target leads to an ANAME owner in the zones that `holding`
/// finds: at the target itself, under a wildcard owner, or at the end of a chain of local CNAME and
/// DNAME records. Two owners that point at each other would feed each other the
/// last good set, and the old addresses would never leave. The owners go in the order of their
/// keys, so a file names the same refusal every time.
///
/// Every set runs it ([`Zones::new`], [`Zones::with_zone`]), and [`Zone::check_targets`] runs it
/// with the zone alone.
fn check_aname_targets<'a>(
    zone: &'a Zone,
    holding: impl Fn(&Name<'_>) -> Option<&'a Zone>,
) -> Result<(), ZoneError> {
    for owner in zone.anames() {
        // A deeper zone that answers for the owner answers for its address questions too, so this
        // zone never serves the ANAME. The apex names a zone of the set, which `Zones::new` holds
        // unique.
        if holding(&owner.name).is_some_and(|answering| answering.apex != zone.apex) {
            continue;
        }
        for target in &owner.targets {
            if follow(target, &holding) == Followed::Aname {
                return Err(ZoneError::AnameToAname {
                    id: zone.id.clone(),
                    name: owner.name.clone(),
                    target: target.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Where the chain from a name goes in the zones that `holding` finds.
#[derive(Debug, PartialEq, Eq)]
enum Followed {
    /// The data of a zone ends the chain: an answer, NODATA or NXDOMAIN.
    Ends,
    /// The chain meets a name that holds an ANAME, or that a wildcard ANAME owner covers.
    Aname,
    /// The chain leaves the data of the zones at this name: none holds it, or it is at or below a
    /// cut.
    Leaves(Name<'static>),
}

/// Follow the chain from `name` one CNAME or DNAME step at a time, in the zone that `holding` finds
/// for each name on it.
fn follow<'a>(name: &Name<'_>, holding: impl Fn(&Name<'_>) -> Option<&'a Zone>) -> Followed {
    let mut at = name.clone().into_owned();
    // One step past the bound of a chain. A longer chain fails at the bound when the task looks it
    // up, so it needs no route and meets no ANAME that the task reads.
    for _ in 0..=MAX_CHAIN {
        let Some(holder) = holding(&at) else {
            return Followed::Leaves(at);
        };
        if holder.cut_at_or_above(&at).is_some() {
            return Followed::Leaves(at);
        }
        if holder.holds_aname(&at) {
            return Followed::Aname;
        }
        match holder.chain_step(&at) {
            Some(next) => at = next,
            None => return Followed::Ends,
        }
    }
    Followed::Ends
}

/// Refuse a target of `zone` that is an alias in the zone that `holding` finds for it: an NS, MX,
/// SRV or PTR target that owns a CNAME or that a wildcard CNAME covers (RFC 2181 sections 10.2 and
/// 10.3), and one below a DNAME owner (RFC 6672 section 5.1). A target that `holding` finds no zone
/// for is not checked, because the server cannot know it while it reads, and neither is a target
/// below a cut, which holds no data of the zone. The owners go in the order of their keys, then the
/// NS sets of the cuts in the order of theirs, so a file names the same refusal every time.
///
/// Every set runs it ([`Zones::new`], [`Zones::with_zone`]), and [`Zone::check_targets`] runs it
/// with the zone alone.
///
/// Only the owners that hold an NS, PTR, SRV or MX record are sorted, and a record takes the zone
/// that answers its owner only once it is of one of those types. In a zone of hosts, few records
/// are, and the sort and the lookup of every owner took 96 percent of [`Zones::with_zone`] on a set
/// of one million records.
fn check_alias_targets<'a>(
    zone: &'a Zone,
    holding: impl Fn(&Name<'_>) -> Option<&'a Zone>,
) -> Result<(), ZoneError> {
    let mut owners: Vec<(&Vec<u8>, &Held)> = zone
        .names
        .iter()
        .filter(|(_, held)| {
            held.records
                .iter()
                .any(|record| alias_rule_target(record).is_some())
        })
        .collect();
    owners.sort_by(|left, right| left.0.cmp(right.0));
    let mut cuts: Vec<(&Vec<u8>, &Cut)> = zone.cuts.iter().collect();
    cuts.sort_by(|left, right| left.0.cmp(right.0));
    let records = owners
        .into_iter()
        .flat_map(|(_, held)| held.records.iter())
        .chain(cuts.into_iter().flat_map(|(_, cut)| cut.ns.iter()));
    for record in records {
        let Some(target) = alias_rule_target(record) else {
            continue;
        };
        // A deeper zone that answers for the owner answers for this record too, so this zone never
        // serves it.
        // The apex names a zone of the set, which `Zones::new` holds unique.
        if holding(&record.name).is_some_and(|answering| answering.apex != zone.apex) {
            continue;
        }
        // A null MX and an SRV target of `.` name no host.
        if target.is_root() {
            continue;
        }
        let Some(holder) = holding(target) else {
            continue;
        };
        if holder.cut_at_or_above(target).is_some() {
            continue;
        }
        // An alias the zone holds at the target, or one that a wildcard makes for it.
        let key = key_of(target);
        if holder.chain_alias(target).is_some() {
            return Err(ZoneError::TargetIsAlias {
                id: zone.id.clone(),
                name: record.name.clone(),
                rtype: record.record_type(),
                target: target.clone(),
            });
        }
        // The owner of a DNAME is no alias itself, only the names below it.
        let dname = holder
            .dname_at_or_above(target)
            .filter(|dname| key_of(&dname.name) != key);
        if let Some(dname) = dname {
            return Err(ZoneError::TargetBelowDname {
                id: zone.id.clone(),
                name: record.name.clone(),
                rtype: record.record_type(),
                target: target.clone(),
                dname: dname.name.clone(),
            });
        }
    }
    Ok(())
}

/// The target of `record` that the alias rule of [`check_alias_targets`] checks: the host of an NS,
/// a PTR or an SRV record, and the exchange of an MX record. Other types that name a host, such as
/// SVCB, HTTPS and NAPTR, are outside the rule, and give `None`.
fn alias_rule_target<'r>(record: &'r Record<'static>) -> Option<&'r Name<'static>> {
    match &record.rdata {
        RData::Ns(target) | RData::Ptr(target) | RData::Srv { target, .. } => Some(target),
        RData::Mx { exchange, .. } => Some(exchange),
        _ => None,
    }
}

/// One delegation of this zone: the NS set at the cut, the DS set beside it, and the glue below it.
///
/// The glue is the address records of the servers that the NS set names, where those servers sit
/// below a cut of this zone. No other answer of the zone holds them, so a referral carries them.
///
/// Equality compares the glue by the owners it names, not record by record. Each set of glue is
/// the glue of one owner, and [`Zone`] compares the sets themselves once, through its own map.
/// Many cuts can share one large set, and comparing it once per cut grows with the product.
#[derive(Debug, Clone)]
pub struct Cut {
    name: Name<'static>,
    ns: Vec<Record<'static>>,
    ds: Vec<Record<'static>>,
    /// The address records of servers named by `ns` whose names are at or below the cut.
    ///
    /// Shared with [`Zone::glue`] rather than copied. Many cuts can name one server with many
    /// addresses, and a copy per cut grows with the product of the two.
    in_domain: Vec<Arc<[Record<'static>]>>,
    /// The address records of servers named by `ns` that sit below another cut of the zone.
    /// `compile` fills it from the glue of that cut, so a referral reads one list.
    sibling: Vec<Arc<[Record<'static>]>>,
}

impl PartialEq for Cut {
    fn eq(&self, other: &Self) -> bool {
        fn owners<'c>(
            sets: &'c [Arc<[Record<'static>]>],
        ) -> impl Iterator<Item = Option<&'c Name<'static>>> {
            sets.iter()
                .map(|set| set.first().map(|record| &record.name))
        }
        self.name == other.name
            && self.ns == other.ns
            && self.ds == other.ds
            && owners(&self.in_domain).eq(owners(&other.in_domain))
            && owners(&self.sibling).eq(owners(&other.sibling))
    }
}

impl Eq for Cut {}

impl Cut {
    /// The owner of the NS set, which is the apex of the zone below.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    pub fn ns(&self) -> &[Record<'static>] {
        &self.ns
    }

    pub fn ds(&self) -> &[Record<'static>] {
        &self.ds
    }

    /// The addresses of the servers at or below this cut. A referral needs them, because a
    /// resolver cannot ask the zone below for the address of its own server.
    pub fn glue(&self) -> impl Iterator<Item = &Record<'static>> {
        self.in_domain.iter().flat_map(|set| set.iter())
    }

    /// The addresses of the servers that sit below another cut of this zone.
    pub fn sibling_glue(&self) -> impl Iterator<Item = &Record<'static>> {
        self.sibling.iter().flat_map(|set| set.iter())
    }
}

/// What [`Zone::compile`] takes out of `names` for the cuts of a zone.
#[derive(Debug, Default)]
struct Delegations {
    cuts: HashMap<Vec<u8>, Cut>,
    glue: HashMap<Vec<u8>, Arc<[Record<'static>]>>,
    warnings: Vec<ZoneWarning>,
}

/// One zone, compiled from its master file, ready to answer.
///
/// Equality is every record of it and every state it holds, frozen and stopped included, because a
/// caller holding two revisions asks whether the zones changed. `config` is that caller: a snapshot
/// compares equal to another one or it does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    id: ZoneId,
    apex: Name<'static>,
    soa: Soa<'static>,
    /// The lifetime on the SOA record itself, which a negative answer needs beside the SOA's
    /// own minimum field.
    soa_ttl: Ttl,
    /// Every name that holds records, with its records, by [`key_of`].
    names: HashMap<Vec<u8>, Held>,
    /// Every name that exists and holds no record, by [`key_of`]: a name that exists because
    /// something below it does, and a name that holds an ANAME alone.
    ///
    /// Such a name answers NODATA rather than NXDOMAIN, and a map of names with records cannot
    /// tell the two apart. Built once, from the names above every record's owner and the owners
    /// of ANAME records.
    empty: HashSet<Vec<u8>>,
    /// Every cut of the zone, by [`key_of`] its owner. The records at a cut and the glue below it
    /// are not in `names`, because a name at or below a cut is not data of this zone.
    cuts: HashMap<Vec<u8>, Cut>,
    /// Every DNAME owner of the zone, by [`key_of`], with its record. The record is in `names`
    /// too, which answers a question for the DNAME type at the owner.
    dnames: HashMap<Vec<u8>, Record<'static>>,
    /// Every glue record of the zone, by [`key_of`] its owner. Each cut shares the glue its NS
    /// set names, and this keeps each record once for [`Zone::holds`].
    glue: HashMap<Vec<u8>, Arc<[Record<'static>]>>,
    /// What the zone compiled with but an operator wants to know about.
    warnings: Vec<ZoneWarning>,
    /// What the zone answers below its apex for a name its file does not hold. [`Shape::Written`]
    /// for every zone an operator wrote, and [`served`] sets the other one.
    shape: Shape,
    /// Who put this zone in the set. [`Origin::Operator`] for anything read from a file, and
    /// [`served`] sets the other one.
    origin: Origin,
    /// The ANAME records, one set per owner, by [`key_of`] the owner. Apart from `names`, so a
    /// lookup never answers one.
    anames: HashMap<Vec<u8>, AnameOwner>,
    /// Who can change the zone with an update. `None` takes no update. `config` sets it
    /// from `zone.toml`, and an update keeps it.
    policy: Option<UpdatePolicy>,
    /// Why the zone answers SERVFAIL for every name in it, or `None` where it answers. `config`
    /// stops a zone whose files are known to be behind its journal at the start.
    stopped: Option<Arc<str>>,
    /// The freeze that stands, or `None` where the zone is thawed. `config` reads it from the
    /// journal at the start, and keeps it for each generation.
    /// A frozen zone answers as before.
    frozen: Option<journal::Frozen>,
    /// Whether the zone answers. `false` for a zone that `zone.toml` turns off: it stays in its
    /// set with its journal, and what answers passes over it.
    enabled: bool,
    /// The records turned off, each an `;off` line of the file. Apart from `names`, so
    /// they do not exist for the lookup and satisfy no rule of the zone or of a set. They count
    /// toward [`MAX_RECORDS`] and the budget of a set.
    off: Vec<Record<'static>>,
    /// The values of `zone.toml` that win over `[zones]` of `server.toml`. `config` sets them, and
    /// an update, a replay and a stop keep them.
    overrides: Overrides,
    /// Whether an `$INCLUDE` line split the records over more than one file. An update, a replay
    /// and a stop keep it, because they change no file.
    split: bool,
    /// Whether the zone was read with `record_expiry`, so its files hold the mark `;expires=`.
    /// The export writes the words of a comment by it. An update, a replay and a
    /// stop keep it.
    record_expiry: bool,
    /// The time of each served record that has one, in whole seconds since 1970, by its
    /// [`RecordKey`]. A record with no time is static and never ages. The marks of the
    /// files give the times, and the journal changes them ([`Zone::replay`]). Every key is a record
    /// that [`Zone::holds`] gives: never a record turned off, an ANAME or the SOA. A map for lookup
    /// alone: [`Zone::times`] gives them in canonical DNS order.
    times: HashMap<RecordKey, Refreshed>,
    /// The notes of each record that has one, served or turned off, by its [`RecordKey`]. Never the
    /// SOA, and never a record that the zone does not hold ([`Zone::keep_notes`]). No lookup,
    /// answer, serial or digest reads them.
    notes: HashMap<RecordKey, Notes>,
    /// The comment of the SOA, apart from `notes`, because each move of the serial gives the SOA
    /// another identity. Each change of records carries it to the new SOA.
    soa_comment: Option<RecordComment>,
}

/// The values that a zone's `zone.toml` sets in place of `[zones]` of `server.toml`.
/// `None` where the file names none, so the table
/// decides. `config` checks each value before it builds one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    default_ttl: Option<u32>,
    ns_ttl: Option<u32>,
    serial: Option<SerialScheme>,
    query_from: Option<Vec<dns_proto::IpNet>>,
    transfer: Option<TransferRules>,
    notify: Option<NotifyTargets>,
}

impl Overrides {
    /// The values a zone sets, each `None` where it sets none.
    #[must_use]
    pub fn new(
        default_ttl: Option<u32>,
        serial: Option<SerialScheme>,
        query_from: Option<Vec<dns_proto::IpNet>>,
    ) -> Self {
        Self {
            default_ttl,
            ns_ttl: None,
            serial,
            query_from,
            transfer: None,
            notify: None,
        }
    }

    /// These values with `ns_ttl` of the zone's `zone.toml`, or with `None` where it names none,
    /// so `ns_ttl` of `[zones]` decides, and else a `default_ttl`.
    #[must_use]
    pub fn with_ns_ttl(self, ns_ttl: Option<u32>) -> Self {
        Self { ns_ttl, ..self }
    }

    /// These values with the `[[transfer.allow]]` rules of the zone's `zone.toml`, or with `None`
    /// where it names none, so the rules of `[zones]` decide.
    #[must_use]
    pub fn with_transfer(self, transfer: Option<TransferRules>) -> Self {
        Self { transfer, ..self }
    }

    /// These values with the notify list of the zone's `zone.toml`, or with `None` where it names
    /// none, so the list of `[zones]` decides. `Some` of an empty list notifies nobody.
    #[must_use]
    pub fn with_notify(self, notify: Option<NotifyTargets>) -> Self {
        Self { notify, ..self }
    }

    /// The lifetime of a record that the API adds to the zone without one.
    pub fn default_ttl(&self) -> Option<u32> {
        self.default_ttl
    }

    /// The lifetime of an NS set that the API adds to the zone without one.
    pub fn ns_ttl(&self) -> Option<u32> {
        self.ns_ttl
    }

    /// How the server moves the serial of the zone.
    pub fn serial(&self) -> Option<SerialScheme> {
        self.serial
    }

    /// The networks whose clients get answers from the zone.
    pub fn query_from(&self) -> Option<&[dns_proto::IpNet]> {
        self.query_from.as_deref()
    }

    /// Who can transfer the zone. `Some` with no rule closes it.
    pub fn transfer(&self) -> Option<&TransferRules> {
        self.transfer.as_ref()
    }

    /// Whom the zone notifies when its serial changes. `Some` with no target notifies nobody.
    pub fn notify(&self) -> Option<&NotifyTargets> {
        self.notify.as_ref()
    }
}

impl Zone {
    /// Compile a zone from its identity, its name, and its master file, `records.zone`.
    ///
    /// The apex is the `name` field of `zone.toml`, and it is the origin every relative name
    /// in the file is read against. The zone is one file, so an `$INCLUDE` in it names a file the
    /// zone does not hold. [`Zone::read_files`] reads a zone of several files.
    pub fn read(id: ZoneId, apex: Name<'static>, text: &str) -> Result<Self, ZoneError> {
        Self::read_files(id, apex, &Files::one(text))
    }

    /// Compile a zone from its identity, its name, and the master files of its directory. The
    /// reader starts from [`Files::START`] and reads each other file where an `$INCLUDE` names it.
    pub fn read_files(
        id: ZoneId,
        apex: Name<'static>,
        files: &Files<'_>,
    ) -> Result<Self, ZoneError> {
        let file =
            master::read_files(files, &apex).map_err(|in_file| Self::refused(&id, in_file))?;
        Self::from_file(id, apex, file)
    }

    /// [`Zone::read_files`], with the [`Document`] of [`Files::START`] beside the zone: the text as
    /// it was written, which [`Document::apply`] writes a change back into. A
    /// caller that only serves the zone reads it with `read_files`, because the document holds the
    /// text and a second copy of every record.
    pub fn read_document(
        id: ZoneId,
        apex: Name<'static>,
        files: &Files<'_>,
    ) -> Result<(Self, Document), ZoneError> {
        let (file, document) =
            master::read_document(files, &apex).map_err(|in_file| Self::refused(&id, in_file))?;
        Ok((Self::from_file(id, apex, file)?, document))
    }

    /// The refusal of a line of a file of the zone `id`.
    fn refused(id: &ZoneId, in_file: master::InFile) -> ZoneError {
        ZoneError::Line {
            id: id.clone(),
            file: in_file.file,
            line: in_file.refused.line,
            problem: in_file.refused.problem,
        }
    }

    /// The zone of what its files hold, with a warning for each file that no `$INCLUDE` read.
    fn from_file(id: ZoneId, apex: Name<'static>, file: master::File) -> Result<Self, ZoneError> {
        // The marks name places in the records of the file, and the compile moves the records into
        // names, cuts and glue, so each place becomes the identity of its record first. The reader
        // gives no mark on a record turned off, the SOA or an ANAME, and a mark in the range of
        // `Refreshed` alone. The zone keeps the times through `keep_times` all the same.
        let times: HashMap<RecordKey, Refreshed> = file
            .refreshed
            .iter()
            .filter_map(|(at, time)| {
                Some((
                    record_key(file.records.get(*at)?),
                    Refreshed::new(time.get())?,
                ))
            })
            .collect();
        // The comments and the expiry times name places too. The comment of the SOA goes apart
        // from the notes, and the reader gives each record one comment and one expiry time at
        // most, of the line where it ends, and none on the SOA.
        let mut soa = None;
        let mut found: HashMap<RecordKey, (Option<RecordComment>, Option<Expiry>)> =
            HashMap::with_capacity(file.comments.len() + file.off_comments.len());
        for (at, comment) in file.comments {
            let Some(record) = file.records.get(at) else {
                continue;
            };
            match record.record_type() == RecordType::SOA {
                true => soa = Some(comment),
                false => found.entry(record_key(record)).or_default().0 = Some(comment),
            }
        }
        for (at, comment) in file.off_comments {
            if let Some(record) = file.off.get(at) {
                found.entry(record_key(record)).or_default().0 = Some(comment);
            }
        }
        let expiries = file
            .expiries
            .iter()
            .filter_map(|(at, expiry)| Some((file.records.get(*at)?, expiry)))
            .chain(
                file.off_expiries
                    .iter()
                    .filter_map(|(at, expiry)| Some((file.off.get(*at)?, expiry))),
            );
        for (record, expiry) in expiries {
            found.entry(record_key(record)).or_default().1 = Some(*expiry);
        }
        let notes: HashMap<RecordKey, Notes> = found
            .into_iter()
            .filter_map(|(key, (comment, expiry))| Some((key, Notes::new(comment, expiry)?)))
            .collect();
        let mut zone = Self::compile(id, apex, file.records, file.anames)?.with_off(file.off)?;
        zone.keep_times(times);
        zone.keep_notes(notes, soa);
        zone.check_apex_ns_expiry()?;
        zone.split = file.split;
        zone.record_expiry = file.record_expiry;
        let unread = file.unread.into_iter().map(|file| ZoneWarning::Unread {
            id: zone.id.clone(),
            file,
        });
        zone.warnings.extend(unread);
        // The lines of a file that end in an escaped CR come before its end, so their warning goes
        // first.
        let crlf = file
            .crlf_escapes
            .into_iter()
            .map(|escapes| ZoneWarning::EscapedCrlf {
                id: zone.id.clone(),
                file: escapes.file,
                line: escapes.line,
                lines: escapes.lines,
            });
        zone.warnings.extend(crlf);
        let dangling = file
            .dangling
            .into_iter()
            .map(|(file, line)| ZoneWarning::DanglingEscape {
                id: zone.id.clone(),
                file,
                line,
            });
        zone.warnings.extend(dangling);
        Ok(zone)
    }

    /// Refuse `text`, a new text of the master file `file` of zone `id`, where a backslash stands
    /// right before a line end, a CRLF or an LF, or where the text ends in a backslash
    /// that escapes nothing. The reader of a zone takes such a file with [`ZoneWarning::EscapedCrlf`]
    /// or [`ZoneWarning::DanglingEscape`], so a file that runs keeps loading. A caller that takes a
    /// new text of the file holds it to this check instead.
    ///
    /// It reads the text by the rules of a bare word, in lexical passes of its own: every line for
    /// a line end, and the last line for the end. A comment or a quoted string passes. An error of
    /// the text elsewhere hides nothing, so a file that the zone does not read yet, and a file with
    /// a mistake, are held to it too. Where the reader reads the whole text, the check agrees with
    /// its warnings. The refusal is [`ZoneError::Line`], at the line of the first such backslash:
    /// [`Problem::EscapedLineEnd`], the refusal of the reader for a backslash before an LF, for the
    /// first line that ends in one before its CRLF or its LF, in the order of the lines, and
    /// [`Problem::DanglingEscape`] for the end. Each line end comes before the last line, so a line
    /// end comes first.
    pub fn check_new_text(id: &ZoneId, file: &str, text: &str) -> Result<(), ZoneError> {
        match master::new_text_refusal(text) {
            None => Ok(()),
            Some((line, problem)) => Err(ZoneError::Line {
                id: id.clone(),
                file: file.to_owned(),
                line,
                problem,
            }),
        }
    }

    /// Build the zone from records that already parsed. An NS set below the apex makes a [`Cut`].
    fn compile(
        id: ZoneId,
        apex: Name<'static>,
        records: Vec<Record<'static>>,
        anames: Vec<Aname>,
    ) -> Result<Self, ZoneError> {
        // An ANAME line counts as a record, as it does in the reader.
        if records.len() + anames.len() > MAX_RECORDS {
            return Err(ZoneError::TooManyRecords {
                id,
                records: records.len() + anames.len(),
                limit: MAX_RECORDS,
            });
        }

        let mut soa: Option<(Soa<'static>, Ttl)> = None;
        let mut found_soa = 0usize;
        let mut names: HashMap<Vec<u8>, Held> = HashMap::new();
        for record in records {
            // Whether this record answers `localhost` or a name under it, where the only answer a
            // program on the machine can take is a loopback address.
            //
            // The owner rather than the apex. Review found the apex test missing a zone higher up
            // that holds a `localhost` name: the root zone is the clear case, and `Zones::new`
            // refuses a zone at `localhost` itself but not one above it.
            let loopback_only = under_localhost(&record.name);
            if !record.name.is_subdomain_of(&apex) {
                return Err(ZoneError::Outside {
                    id,
                    apex,
                    name: record.name.clone(),
                });
            }
            let at_apex = record.name == apex;
            match &record.rdata {
                RData::Soa(fields) => {
                    if !at_apex {
                        return Err(ZoneError::SoaPlace {
                            id,
                            apex,
                            name: record.name.clone(),
                        });
                    }
                    found_soa += 1;
                    if found_soa > 1 {
                        return Err(ZoneError::TwoSoa {
                            id,
                            found: found_soa,
                        });
                    }
                    soa = Some((fields.clone(), record.ttl));
                }
                // `localhost` is the one name an operator's own zone cannot answer its own way.
                // A program that connects to `localhost` connects to this machine, and a zone
                // that says otherwise breaks that for every program at once.
                RData::A(address) if loopback_only && !address.is_loopback() => {
                    return Err(ZoneError::NotLoopback {
                        id,
                        name: record.name.clone(),
                        address: (*address).into(),
                    });
                }
                RData::Aaaa(address) if loopback_only && !address.is_loopback() => {
                    return Err(ZoneError::NotLoopback {
                        id,
                        name: record.name.clone(),
                        address: (*address).into(),
                    });
                }
                // An alias is an address by another route, and the route ends somewhere this
                // zone does not hold.
                RData::Cname(_) if loopback_only => {
                    return Err(ZoneError::LoopbackAlias {
                        id,
                        name: record.name.clone(),
                    });
                }
                _ => {}
            }
            names
                .entry(key_of(&record.name))
                .or_insert_with(|| Held {
                    name: record.name.clone().into_owned(),
                    records: Vec::new(),
                })
                .records
                .push(record);
        }

        let Some((soa, soa_ttl)) = soa else {
            return Err(ZoneError::NoSoa { id, apex });
        };
        for held in names.values_mut() {
            held.records
                .sort_by_key(|record| record.record_type().value());
        }

        // A zone apex holds a SOA and an NS (RFC 1034 section 4.2.1). Review found that a file
        // with only the SOA compiled, and answered NODATA for the apex NS every resolver asks
        // an authoritative server for.
        //
        // This runs after the sort, because `Held::of` looks for the run of one type by binary
        // search. Review found it before the sort, where a file that wrote the NS above the SOA
        // was refused as a file with no name server at all.
        let apex_ns = names
            .get(key_in(&apex, &mut [0; KEY]))
            .map_or(0, |held| held.of(RecordType::NS).len());
        if apex_ns == 0 {
            return Err(ZoneError::NoApexNs { id, apex });
        }

        // In the order of the keys, so that a file with two mistakes is refused for the same one on
        // every run.
        let apex_key = key_of(&apex);
        let mut order: Vec<(&Vec<u8>, &Held)> = names.iter().collect();
        order.sort_unstable_by(|left, right| left.0.cmp(right.0));
        for (key, held) in order {
            let wildcard = key.starts_with(&[1, b'*']);
            let dnames = held.of(RecordType::DNAME).len();
            if dnames > 1 {
                return Err(ZoneError::TwoDnames {
                    id,
                    name: held.name.clone(),
                });
            }
            // Before the check of other data at an alias, which a DNAME also is, so that the
            // message names the rule that RFC 6672 states.
            if dnames > 0 && held.alias().is_some() {
                return Err(ZoneError::DnameAtAlias {
                    id,
                    name: held.name.clone(),
                });
            }
            if dnames > 0 && wildcard {
                return Err(ZoneError::WildcardDname {
                    id,
                    name: held.name.clone(),
                });
            }
            // Before the check below DNAME owners, which the glue below the cut also fails.
            if dnames > 0 && *key != apex_key && !held.of(RecordType::NS).is_empty() {
                return Err(ZoneError::DnameAtCut {
                    id,
                    name: held.name.clone(),
                });
            }
            if wildcard
                && let Some(record) = held
                    .records
                    .iter()
                    .find(|record| matches!(record.record_type(), RecordType::NS | RecordType::DS))
            {
                return Err(ZoneError::WildcardCut {
                    id,
                    name: held.name.clone(),
                    rtype: record.record_type(),
                });
            }
            for record in held.of(RecordType::DS) {
                let RData::Ds(ds) = &record.rdata else {
                    continue;
                };
                if let Some(expected) = ds.digest_type().digest_len()
                    && ds.digest().len() != expected
                {
                    return Err(ZoneError::DsDigestLength {
                        id,
                        name: held.name.clone(),
                        digest_type: ds.digest_type(),
                        bytes: ds.digest().len(),
                        expected,
                    });
                }
            }
            // A null MX is the MX with preference 0 and the host `.`, and it stands alone at its
            // name (RFC 7505 section 3).
            let mx = held.of(RecordType::MX);
            if mx.len() > 1
                && mx.iter().any(|record| {
                    matches!(&record.rdata, RData::Mx { preference: 0, exchange } if exchange.is_root())
                })
            {
                return Err(ZoneError::NullMxBeside {
                    id,
                    name: held.name.clone(),
                });
            }
            // One name is one alias (RFC 2181 section 10.1). Two CNAME records at it answer a
            // CNAME question with two targets and hand a query one of them, which review
            // found. The records are sorted, so the CNAME run is one slice.
            if held.of(RecordType::CNAME).len() > 1 {
                return Err(ZoneError::TwoAliases {
                    id,
                    name: held.name.clone(),
                });
            }
            // A CNAME owner holds that CNAME and nothing else (RFC 1034 section 3.6.2). The
            // alias has to be there first, or every name with one record would look like one.
            let other = held.alias().and_then(|_| {
                held.records
                    .iter()
                    .find(|record| record.record_type() != RecordType::CNAME)
            });
            if let Some(other) = other {
                return Err(ZoneError::DataAtAlias {
                    id,
                    name: held.name.clone(),
                    rtype: other.record_type(),
                });
            }
            // A record in AliasMode is the one record of its SVCB or HTTPS set, as a CNAME is the
            // one record of its name: a client follows it and ignores the rest (RFC 9460 section
            // 2.4.2).
            for rtype in [RecordType::SVCB, RecordType::HTTPS] {
                let set = held.of(rtype);
                let alias = set.iter().any(|record| {
                    matches!(&record.rdata, RData::Svcb(binding) | RData::Https(binding)
                        if binding.priority() == 0)
                });
                if alias && set.len() > 1 {
                    return Err(ZoneError::AliasModeBeside {
                        id,
                        name: held.name.clone(),
                        rtype,
                    });
                }
            }
            // One answer carries one lifetime (RFC 2181 section 5.2), and the records of one
            // type at one name are one answer. Two lifetimes in it make an answer a resolver
            // caches inconsistently, so the file is refused instead (review found it).
            if let Some(mixed) =
                held.records
                    .iter()
                    .zip(held.records.iter().skip(1))
                    .find(|(left, right)| {
                        left.record_type() == right.record_type() && left.ttl != right.ttl
                    })
            {
                return Err(ZoneError::MixedTtl {
                    id,
                    name: held.name.clone(),
                    rtype: mixed.0.record_type(),
                });
            }
            // A set holds each record once (RFC 2181 section 5). Two copies in a file are a
            // mistake, and they make the line of a record ambiguous for the checkpoint that
            // rewrites the file. The canonical form of
            // RFC 4034 section 6.2 decides, so a name in the data that differs in case alone is the
            // same record. A payload that does not read by its layout compares by its bytes.
            let mut seen = HashSet::new();
            for record in &held.records {
                if !seen.insert((record.record_type(), canonical_data(&record.rdata))) {
                    return Err(ZoneError::Duplicate {
                        id,
                        name: held.name.clone(),
                        rtype: record.record_type(),
                        data: record.rdata.to_string(),
                    });
                }
            }
        }

        Self::check_below_dnames(&id, &apex, &names)?;
        let Delegations {
            cuts,
            glue,
            warnings,
        } = Self::cuts(&id, &apex, &mut names)?;
        // A DS set left in `names` is at no cut, and the apex is none either.
        let misplaced = names
            .iter()
            .filter(|(_, held)| !held.of(RecordType::DS).is_empty())
            .min_by(|left, right| left.0.cmp(right.0));
        if let Some((_, held)) = misplaced {
            return Err(ZoneError::DsPlace {
                id,
                name: held.name.clone(),
            });
        }
        let dnames = names
            .iter()
            .filter_map(|(key, held)| {
                let dname = held.of(RecordType::DNAME).first()?;
                Some((key.clone(), dname.clone()))
            })
            .collect();
        let mut warnings = warnings;
        warnings.extend(Self::alias_keys(&id, &names));
        let anames = Self::aname_owners(&id, &apex, anames)?;
        let empty = Self::empty_names(&id, &names, &cuts, &anames, &apex)?;
        let mut zone = Self {
            id,
            apex,
            soa,
            soa_ttl,
            names,
            empty,
            cuts,
            dnames,
            glue,
            warnings,
            shape: Shape::Written,
            origin: Origin::Operator,
            anames,
            policy: None,
            stopped: None,
            frozen: None,
            enabled: true,
            off: Vec::new(),
            overrides: Overrides::default(),
            split: false,
            record_expiry: false,
            times: HashMap::new(),
            notes: HashMap::new(),
            soa_comment: None,
        };
        // `cuts` took names out of `names`, which leaves room and tombstones that the capacity of a
        // map does not report. The charge of the memory of a version reads the capacity, so each
        // map is settled before the zone is stored (`footprint`).
        zone.settle_maps();
        zone.check_chains()?;
        zone.check_aname_places()?;
        Ok(zone)
    }

    /// The ANAME records of a file, one set per owner, by [`key_of`] the owner. An owner outside the
    /// apex is refused, and so is a ninth ANAME record at one name. The limit counts
    /// records, so a target written twice counts twice, and the set holds it once.
    fn aname_owners(
        id: &ZoneId,
        apex: &Name<'static>,
        anames: Vec<Aname>,
    ) -> Result<HashMap<Vec<u8>, AnameOwner>, ZoneError> {
        let mut owners: HashMap<Vec<u8>, AnameOwner> = HashMap::new();
        let mut written: HashMap<Vec<u8>, usize> = HashMap::new();
        for aname in anames {
            if !aname.owner.is_subdomain_of(apex) {
                return Err(ZoneError::Outside {
                    id: id.clone(),
                    apex: apex.clone(),
                    name: aname.owner,
                });
            }
            let key = key_of(&aname.owner);
            let count = written.entry(key.clone()).or_default();
            *count += 1;
            let count = *count;
            let owner = owners.entry(key).or_insert_with(|| AnameOwner {
                name: aname.owner.clone(),
                ttl: aname.ttl,
                targets: Vec::new(),
            });
            owner.ttl = owner.ttl.min(aname.ttl);
            if !owner.targets.contains(&aname.target) {
                owner.targets.push(aname.target);
            }
            if count > MAX_ANAMES {
                return Err(ZoneError::AnamePlace {
                    id: id.clone(),
                    name: owner.name.clone(),
                    rule: "one name holds at most 8 ANAME records",
                });
            }
        }
        Ok(owners)
    }

    /// Refuse an ANAME where the zone cannot hold one: beside an address or an alias, at or below a
    /// cut, or below a DNAME owner. The owners go in the order of their keys, so a
    /// file names the same refusal every time.
    fn check_aname_places(&self) -> Result<(), ZoneError> {
        let refuse = |name: &Name<'static>, rule| ZoneError::AnamePlace {
            id: self.id.clone(),
            name: name.clone(),
            rule,
        };
        for owner in self.anames() {
            let key = key_of(&owner.name);
            if let Some(held) = self.names.get(&key) {
                if !held.of(RecordType::A).is_empty() || !held.of(RecordType::AAAA).is_empty() {
                    return Err(refuse(
                        &owner.name,
                        "an ANAME owner holds no A or AAAA record, because the ANAME is the source \
                         of both",
                    ));
                }
                if held.alias().is_some() {
                    return Err(refuse(
                        &owner.name,
                        "a CNAME owner holds nothing else (RFC 1034 section 3.6.2)",
                    ));
                }
            }
            match self.cut_at_or_above(&owner.name) {
                Some(cut) if key_of(cut.name()) == key => {
                    return Err(refuse(&owner.name, "a cut holds NS, DS and glue only"));
                }
                Some(_) => {
                    return Err(refuse(
                        &owner.name,
                        "the names below a cut belong to the zone below it",
                    ));
                }
                None => {}
            }
            let above = self
                .dname_at_or_above(&owner.name)
                .filter(|dname| key_of(&dname.name) != key);
            if above.is_some() {
                return Err(refuse(
                    &owner.name,
                    "a DNAME maps every name below its owner (RFC 6672 section 2.4)",
                ));
            }
        }
        Ok(())
    }

    /// The names with an ANAME, each with its targets, in the order of their keys. The same order
    /// every time, so a check names the same owner first.
    pub fn anames(&self) -> Vec<&AnameOwner> {
        let mut sorted: Vec<(&Vec<u8>, &AnameOwner)> = self.anames.iter().collect();
        sorted.sort_by(|left, right| left.0.cmp(right.0));
        sorted.into_iter().map(|(_, owner)| owner).collect()
    }

    /// The ANAME records of `owner`, the name that [`Found::Flattened`] names, or `None` for a name
    /// that holds none.
    pub fn aname(&self, owner: &Name<'_>) -> Option<&AnameOwner> {
        self.anames.get(key_in(owner, &mut [0; KEY]))
    }

    /// Whether a name of this zone holds an ANAME, or is covered by a wildcard owner of one.
    ///
    /// A name covered by a wildcard is a name that does not exist, under a closest encloser whose
    /// `*` child holds an ANAME (RFC 4592 section 3.3.1). A name below a cut is not data of this
    /// zone.
    fn holds_aname(&self, name: &Name<'_>) -> bool {
        if self.anames.is_empty() || self.cut_at_or_above(name).is_some() {
            return false;
        }
        let mut buffer = [0u8; KEY];
        let full = key_in(name, &mut buffer);
        if self.anames.contains_key(full) {
            return true;
        }
        // An owner of an ANAME is in `names` or in `empty`, so the two hold every name.
        let exists = |key: &[u8]| self.names.contains_key(key) || self.empty.contains(key);
        if exists(full) {
            return false;
        }
        let mut ancestor = strip_label(full);
        while let Some(candidate) = ancestor {
            if exists(candidate) {
                let mut wildcard = Vec::with_capacity(2 + candidate.len());
                wildcard.extend_from_slice(&[1, b'*']);
                wildcard.extend_from_slice(candidate);
                return self.anames.contains_key(wildcard.as_slice());
            }
            ancestor = strip_label(candidate);
        }
        false
    }

    /// A warning for each SVCB or HTTPS record in AliasMode that holds keys, in the order of the
    /// owners. The record is served with its keys, as it reads.
    fn alias_keys(id: &ZoneId, names: &HashMap<Vec<u8>, Held>) -> Vec<ZoneWarning> {
        let mut owners: Vec<(&Vec<u8>, &Held)> = names.iter().collect();
        owners.sort_by(|left, right| left.0.cmp(right.0));
        owners
            .into_iter()
            .flat_map(|(_, held)| &held.records)
            .filter(|record| match &record.rdata {
                RData::Svcb(binding) | RData::Https(binding) => {
                    binding.priority() == 0 && !binding.params().is_empty()
                }
                _ => false,
            })
            .map(|record| ZoneWarning::AliasKeys {
                id: id.clone(),
                owner: record.name.clone(),
                rtype: record.record_type(),
            })
            .collect()
    }

    /// Take the cuts of the zone, and the glue below them, out of `names`.
    ///
    /// A cut is a name below the apex that holds an NS set. A cut below another cut is data of the
    /// zone below, so the topmost cut above a name is the one that owns it. At a cut, the NS set
    /// and the DS set go to the [`Cut`]. At or below it, the address records of a server that a
    /// cut of the zone names go to the glue, and anything else is refused.
    ///
    /// A cut that no resolver can reach a server of is refused. A server inside a cut with no
    /// address, beside a server a resolver can reach, is a warning.
    fn cuts(
        id: &ZoneId,
        apex: &Name<'static>,
        names: &mut HashMap<Vec<u8>, Held>,
    ) -> Result<Delegations, ZoneError> {
        let apex_key = key_of(apex);
        let owners: HashMap<Vec<u8>, Name<'static>> = names
            .iter()
            .filter(|(key, held)| **key != apex_key && !held.of(RecordType::NS).is_empty())
            .map(|(key, held)| (key.clone(), held.name.clone()))
            .collect();
        if owners.is_empty() {
            return Ok(Delegations::default());
        }
        let servers: HashSet<Vec<u8>> = owners
            .keys()
            .filter_map(|key| names.get(key))
            .flat_map(|held| held.of(RecordType::NS))
            .filter_map(|record| match &record.rdata {
                RData::Ns(server) => Some(key_of(server)),
                _ => None,
            })
            .collect();
        // Sorted, so that a file with two wrong names is refused for the same one on every run.
        let mut owned: Vec<(Vec<u8>, Vec<u8>)> = names
            .keys()
            .filter_map(|key| Some((key.clone(), topmost_cut(key, &owners, &apex_key)?.to_vec())))
            .collect();
        owned.sort();

        let mut cuts: HashMap<Vec<u8>, Cut> = HashMap::new();
        let mut glue: HashMap<Vec<u8>, Vec<Record<'static>>> = HashMap::new();
        for (key, cut_key) in owned {
            let Some(held) = names.remove(&key) else {
                continue;
            };
            let Some(cut_name) = owners.get(&cut_key) else {
                continue;
            };
            let cut = cuts.entry(cut_key.clone()).or_insert_with(|| Cut {
                name: cut_name.clone(),
                ns: Vec::new(),
                ds: Vec::new(),
                in_domain: Vec::new(),
                sibling: Vec::new(),
            });
            let at_cut = key == cut_key;
            for record in held.records {
                let rtype = record.record_type();
                let address = matches!(rtype, RecordType::A | RecordType::AAAA);
                if at_cut && rtype == RecordType::NS {
                    cut.ns.push(record);
                } else if at_cut && rtype == RecordType::DS {
                    cut.ds.push(record);
                } else if address && servers.contains(&key) {
                    glue.entry(key.clone()).or_default().push(record);
                } else if at_cut {
                    return Err(ZoneError::DataAtCut {
                        id: id.clone(),
                        name: held.name,
                        rtype,
                    });
                } else {
                    return Err(ZoneError::BelowCut {
                        id: id.clone(),
                        name: held.name,
                        cut: cut_name.clone(),
                        rtype,
                    });
                }
            }
        }

        let glue: HashMap<Vec<u8>, Arc<[Record<'static>]>> = glue
            .into_iter()
            .map(|(key, records)| (key, Arc::from(records)))
            .collect();
        // Each cut shares the glue of the servers its NS set names: the servers at or below it,
        // then the servers below another cut. A server the zone holds as data is no glue.
        //
        // A server is reachable where it has glue, and where no cut of this zone holds it: the
        // zone holds its address as data, or another zone does. A server below another cut with
        // no glue is reachable where that cut is, because the zone below holds its address. A
        // server below its own cut with no glue is reachable through nothing, and so is a chain of
        // cuts that only leads back to itself (RFC 9471 section 2.3).
        let mut reachable: HashSet<Vec<u8>> = HashSet::new();
        // For each cut, the cuts that reach a server through it.
        let mut waiting: HashMap<Vec<u8>, Vec<Vec<u8>>> = HashMap::new();
        let mut unreached: Vec<(Name<'static>, Name<'static>)> = Vec::new();
        let mut order: Vec<(&Vec<u8>, &mut Cut)> = cuts.iter_mut().collect();
        order.sort_unstable_by(|left, right| left.0.cmp(right.0));
        for (cut_key, cut) in order {
            let mut seen: HashSet<Vec<u8>> = HashSet::new();
            for record in &cut.ns {
                let RData::Ns(server) = &record.rdata else {
                    continue;
                };
                let server_key = key_of(server);
                if !seen.insert(server_key.clone()) {
                    continue;
                }
                let below = topmost_cut(&server_key, &owners, &apex_key);
                match (glue.get(&server_key), below) {
                    (Some(addresses), _) => {
                        reachable.insert(cut_key.clone());
                        match below == Some(cut_key.as_slice()) {
                            true => cut.in_domain.push(Arc::clone(addresses)),
                            false => cut.sibling.push(Arc::clone(addresses)),
                        }
                    }
                    (None, None) => {
                        reachable.insert(cut_key.clone());
                    }
                    (None, Some(own)) if own == cut_key.as_slice() => {
                        unreached.push((cut.name.clone(), server.clone().into_owned()));
                    }
                    (None, Some(other)) => {
                        waiting
                            .entry(other.to_vec())
                            .or_default()
                            .push(cut_key.clone());
                    }
                }
            }
        }
        let mut queue: Vec<Vec<u8>> = reachable.iter().cloned().collect();
        while let Some(through) = queue.pop() {
            for cut in waiting.remove(&through).unwrap_or_default() {
                if reachable.insert(cut.clone()) {
                    queue.push(cut);
                }
            }
        }
        if let Some((_, cut)) = cuts
            .iter()
            .filter(|(key, _)| !reachable.contains(*key))
            .min_by(|left, right| left.0.cmp(right.0))
        {
            return Err(ZoneError::NoGlue {
                id: id.clone(),
                cut: cut.name.clone(),
            });
        }
        let warnings = unreached
            .into_iter()
            .map(|(cut, server)| ZoneWarning::Unreachable {
                id: id.clone(),
                cut,
                server,
            })
            .collect();
        Ok(Delegations {
            cuts,
            glue,
            warnings,
        })
    }

    /// Refuse a record below a DNAME owner (RFC 6672 section 2.4). The names below the owner map
    /// to the target, so no data of this zone exists there. A cut and its glue count as well.
    fn check_below_dnames(
        id: &ZoneId,
        apex: &Name<'static>,
        names: &HashMap<Vec<u8>, Held>,
    ) -> Result<(), ZoneError> {
        let owners: HashMap<&[u8], &Name<'static>> = names
            .iter()
            .filter(|(_, held)| !held.of(RecordType::DNAME).is_empty())
            .map(|(key, held)| (key.as_slice(), &held.name))
            .collect();
        if owners.is_empty() {
            return Ok(());
        }
        let apex = key_of(apex).len();
        // The first in the order of the keys, so the refusal names the same record on every run.
        let below = names
            .iter()
            .filter_map(|(key, held)| {
                let mut at = strip_label(key);
                while let Some(candidate) = at.filter(|candidate| candidate.len() >= apex) {
                    if let Some(dname) = owners.get(candidate) {
                        return Some((key, &held.name, *dname));
                    }
                    at = strip_label(candidate);
                }
                None
            })
            .min_by(|left, right| left.0.cmp(right.0));
        match below {
            Some((_, name, dname)) => Err(ZoneError::BelowDname {
                id: id.clone(),
                name: (*name).clone(),
                dname: (*dname).clone(),
            }),
            None => Ok(()),
        }
    }

    /// The names that exist and hold no record: those that exist only because something below
    /// them does, and those that hold an ANAME alone.
    ///
    /// Refuses a zone that names more than [`MAX_NAMES`] of them. A legal file of a hundred
    /// thousand deep records names twelve million names above them, and every one of them is a copy of a name
    /// and a hash of it. The limit is what keeps compiling one zone bounded (review found it).
    ///
    /// The owner of a cut exists, and so do the names above it. So the walk starts at the owners
    /// of cuts as well, and they count against the limit. The glue below a cut is not a name of
    /// this zone, and nothing walks up from it.
    fn empty_names(
        id: &ZoneId,
        names: &HashMap<Vec<u8>, Held>,
        cuts: &HashMap<Vec<u8>, Cut>,
        anames: &HashMap<Vec<u8>, AnameOwner>,
        apex: &Name<'static>,
    ) -> Result<HashSet<Vec<u8>>, ZoneError> {
        let mut empty = HashSet::new();
        let owners = names
            .values()
            .map(|held| &held.name)
            .chain(cuts.values().map(|cut| &cut.name))
            .chain(anames.values().map(|owner| &owner.name));
        let written = names.len() + cuts.len();
        if written > MAX_NAMES {
            return Err(ZoneError::TooManyNames {
                id: id.clone(),
                names: written,
                limit: MAX_NAMES,
            });
        }
        for owner in owners {
            let mut at = owner.clone();
            while let Some(above) = at.parent().map(Name::into_owned) {
                // The apex holds the SOA, so it is never empty, and nothing above the apex
                // belongs to this zone. The apex is an owner too, so its own walk starts above
                // it. A test of `Zone::names` found the names above the apex counted, such as
                // `arpa` for `home.arpa`.
                if above == *apex || !above.is_subdomain_of(apex) {
                    break;
                }
                let key = key_of(&above);
                if names.contains_key(&key) || cuts.contains_key(&key) {
                    // A name a line wrote, so it is not empty. The walk goes on, because a name
                    // above it can still be empty. Review found this key counted as well, which
                    // refused a zone of 49,999 names as a zone of 50,001.
                    at = above;
                    continue;
                }
                if !empty.insert(key) {
                    // This branch was walked for an earlier owner, so the rest of it is
                    // already in the set.
                    break;
                }
                if written + empty.len() > MAX_NAMES {
                    return Err(ZoneError::TooManyNames {
                        id: id.clone(),
                        names: written + empty.len(),
                        limit: MAX_NAMES,
                    });
                }
                at = above;
            }
        }
        // A name that holds an ANAME alone holds no record either. An ANAME at a cut is refused
        // later, so a cut never counts twice.
        for key in anames.keys() {
            if names.contains_key(key) || cuts.contains_key(key) || !empty.insert(key.clone()) {
                continue;
            }
            if written + empty.len() > MAX_NAMES {
                return Err(ZoneError::TooManyNames {
                    id: id.clone(),
                    names: written + empty.len(),
                    limit: MAX_NAMES,
                });
            }
        }
        Ok(empty)
    }

    /// Refuse a chain of aliases that is too long or that loops.
    ///
    /// Checked here rather than on the query path, because a zone with a mistake in it belongs
    /// to whoever wrote the zone. A chain that leaves the zones ends here: the rest of it is
    /// the resolver's walk, with its own budget.
    ///
    /// A DNAME above a name is a link of the chain as well, because the answer carries the CNAME
    /// it makes (RFC 6672 section 3.1). The bound of [`MAX_CHAIN`] links counts both.
    fn check_chains(&self) -> Result<(), ZoneError> {
        self.check_dname_loops()?;
        // Each name that starts a chain, with its first step, in the order of the keys, so a zone
        // with two names at fault is refused for the same one on every run. The first step is
        // taken once, here, and the walk goes on from it.
        let mut starts: Vec<(&Vec<u8>, &Held, Name<'static>)> = self
            .names
            .iter()
            .filter_map(|(key, held)| Some((key, held, self.chain_step(&held.name)?)))
            .collect();
        starts.sort_unstable_by(|left, right| left.0.cmp(right.0));
        for (_, start, first) in starts {
            let mut seen: Vec<Name<'static>> = vec![start.name.clone()];
            let mut target = first;
            loop {
                if seen.len() > MAX_CHAIN {
                    return Err(ZoneError::ChainTooLong {
                        id: self.id.clone(),
                        name: start.name.clone(),
                        limit: MAX_CHAIN,
                    });
                }
                if seen.contains(&target) {
                    return Err(ZoneError::ChainLoops {
                        id: self.id.clone(),
                        name: start.name.clone(),
                    });
                }
                let next = self.chain_step(&target);
                seen.push(target);
                match next {
                    Some(step) => target = step,
                    None => break,
                }
            }
        }
        Ok(())
    }

    /// The names of this zone that `keep` takes, by their key and what they hold, in the order of
    /// their keys. A check that refuses at the first name it meets walks them in this order, so a
    /// zone with two names at fault is refused for the same one on every run. A walk of the map
    /// takes another order in each map. The fuzz target `zone_update` found the zone after an
    /// update refused for either name of one loop of aliases.
    fn names_in_key_order(&self, keep: impl Fn(&[u8], &Held) -> bool) -> Vec<&Held> {
        let mut names: Vec<(&Vec<u8>, &Held)> = self
            .names
            .iter()
            .filter(|(key, held)| keep(key, held))
            .collect();
        names.sort_unstable_by(|left, right| left.0.cmp(right.0));
        names.into_iter().map(|(_, held)| held).collect()
    }

    /// Refuse a loop of DNAME mappings inside this zone. [`Zones`] checks the loops that cross
    /// zones.
    fn check_dname_loops(&self) -> Result<(), ZoneError> {
        let mut owners: Vec<&Record<'static>> = self.dnames.values().collect();
        owners.sort_unstable_by_key(|dname| key_of(&dname.name));
        match dname_loop(&owners, |name| self.dname_at_or_above(name)) {
            Some(index) => Err(ZoneError::DnameLoops {
                id: self.id.clone(),
                name: owners
                    .get(index)
                    .map_or_else(|| self.apex.clone(), |dname| dname.name.clone()),
            }),
            None => Ok(()),
        }
    }

    /// Refuse a target of this zone that is an alias in this zone alone, and an ANAME target that
    /// leads to an ANAME owner of it. See [`check_alias_targets`] and [`check_aname_targets`].
    ///
    /// A zone that a set holds is checked with the set, in [`Zones::new`], where a deeper zone of
    /// the set holds the names below its apex. This one is for a zone read alone, as `tadoru config
    /// validate` reads one, so a mistake inside the zone shows before the set reads it.
    pub fn check_targets(&self) -> Result<(), ZoneError> {
        let holding = |target: &Name<'_>| target.is_subdomain_of(&self.apex).then_some(self);
        check_alias_targets(self, holding)?;
        check_aname_targets(self, holding)
    }

    /// The DNAME of this zone at `name` or above it, up to the apex. A name below a cut is not
    /// data of this zone, and a DNAME below another is refused, so at most one is on the way.
    fn dname_at_or_above(&self, name: &Name<'_>) -> Option<&Record<'static>> {
        if self.dnames.is_empty() || !name.is_subdomain_of(&self.apex) {
            return None;
        }
        if self.cut_at_or_above(name).is_some() {
            return None;
        }
        let mut buffer = [0u8; KEY];
        let key = key_in(name, &mut buffer);
        let apex = key_in(&self.apex, &mut [0; KEY]).len();
        let mut at = Some(key);
        while let Some(candidate) = at.filter(|candidate| candidate.len() >= apex) {
            if let Some(dname) = self.dnames.get(candidate) {
                return Some(dname);
            }
            at = strip_label(candidate);
        }
        None
    }

    /// The next name of a chain from `name`: the target of its alias, or the name a DNAME above
    /// it maps it to. `None` ends the chain, and so does a mapping too long to be a name.
    fn chain_step(&self, name: &Name<'_>) -> Option<Name<'static>> {
        if let Some(alias) = self.chain_alias(name) {
            return match &alias.rdata {
                RData::Cname(target) => Some(target.clone().into_owned()),
                _ => None,
            };
        }
        // `chain_alias` answers `None` for a name that holds no alias, and for a name at or below
        // a cut, which `dname_at_or_above` also leaves alone.
        let dname = self.dname_at_or_above(name)?;
        let RData::Dname(target) = &dname.rdata else {
            return None;
        };
        match name.rewritten(&dname.name, target) {
            dns_proto::Rewrite::Into(mapped) => Some(mapped),
            dns_proto::Rewrite::NotBelow | dns_proto::Rewrite::TooLong => None,
        }
    }

    /// What one name holds, or `None` for a name this zone does not hold records for.
    fn held(&self, name: &Name<'_>) -> Option<&Held> {
        self.names.get(key_in(name, &mut [0; KEY]))
    }

    /// The alias at `name`, from its own file line or from a wildcard that covers it.
    ///
    /// A chain check needs this rather than plain `held`, because a wildcard-owned CNAME is a
    /// real edge in the chain graph. Its target is the same whatever name matched the wildcard,
    /// so the graph this walks is exactly as static as one built from ordinary CNAMEs alone.
    /// Skipping it let `*.a IN CNAME x.b` beside `*.b IN CNAME x.a`
    /// pass validation and loop at query time instead, found by review.
    ///
    /// An empty non-terminal is checked before the wildcard, the same order `look_up` already
    /// keeps. `name` existing as one, on its own, is reason enough to stop there with no alias:
    /// it is a real name in the zone, and a wildcard only ever covers a name with no existence
    /// of its own. A second pass of review found this order missing here, where a CNAME target that
    /// only an empty non-terminal explains read as a wildcard match and a false loop.
    ///
    /// A name at or below a cut is not data of this zone, so the chain leaves the zone there. A
    /// wildcard above the cut never covers it.
    fn chain_alias(&self, name: &Name<'_>) -> Option<&Record<'static>> {
        if self.cut_at_or_above(name).is_some() {
            return None;
        }
        if let Some(held) = self.held(name) {
            return held.alias();
        }
        if self.empty.contains(key_in(name, &mut [0; KEY])) {
            return None;
        }
        match self.wildcard_source(name) {
            WildcardSource::Data(held) => held.alias(),
            // An ANAME owner holds no CNAME, because the zone refuses one beside it.
            WildcardSource::Aname(..) | WildcardSource::Empty | WildcardSource::None => None,
        }
    }

    /// The cut at `name` or the closest one above it, up to the apex. A name at or below a cut is
    /// not data of this zone.
    pub fn cut_at_or_above(&self, name: &Name<'_>) -> Option<&Cut> {
        if self.cuts.is_empty() {
            return None;
        }
        let apex = key_in(&self.apex, &mut [0; KEY]).len();
        let mut buffer = [0u8; KEY];
        let mut at = Some(key_in(name, &mut buffer));
        while let Some(candidate) = at.filter(|candidate| candidate.len() > apex) {
            if let Some(cut) = self.cuts.get(candidate) {
                return Some(cut);
            }
            at = strip_label(candidate);
        }
        None
    }

    /// The cut at `name` exactly, where this zone delegates `name` to a zone below.
    pub fn cut_at(&self, name: &Name<'_>) -> Option<&Cut> {
        if self.cuts.is_empty() {
            return None;
        }
        self.cuts.get(key_in(name, &mut [0; KEY]))
    }

    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    pub fn soa(&self) -> &Soa<'static> {
        &self.soa
    }

    /// What the zone compiled with but an operator wants to know about. The caller that reads the
    /// zone for an operator logs them.
    pub fn warnings(&self) -> &[ZoneWarning] {
        &self.warnings
    }

    /// The zone with the update policy of its `zone.toml`, or none.
    pub fn with_policy(mut self, policy: Option<UpdatePolicy>) -> Self {
        self.policy = policy;
        self
    }

    /// Who can change the zone with an update, or `None` where nobody can.
    pub fn policy(&self) -> Option<&UpdatePolicy> {
        self.policy.as_ref()
    }

    /// The zone stopped with `reason`: the query path answers SERVFAIL for every name in it.
    ///
    /// A stopped zone keeps its name alone: its id, apex, SOA, shape, origin and policy. Its
    /// records, its names, its ANAMEs and its warnings go, so [`Zone::records`] and [`Zone::names`]
    /// give 0. It never holds records again: [`Zone::update`] and [`Zone::replay`] refuse it. A
    /// stopped zone at its files could otherwise double the memory of a set.
    pub fn with_stopped(self, reason: Arc<str>) -> Self {
        self.stopped_with(reason)
    }

    /// [`Zone::with_stopped`] from a shared zone, which copies none of its records.
    fn stopped_with(&self, reason: Arc<str>) -> Self {
        Self {
            id: self.id.clone(),
            apex: self.apex.clone(),
            soa: self.soa.clone(),
            soa_ttl: self.soa_ttl,
            names: HashMap::new(),
            empty: HashSet::new(),
            cuts: HashMap::new(),
            dnames: HashMap::new(),
            glue: HashMap::new(),
            warnings: Vec::new(),
            shape: self.shape,
            origin: self.origin,
            anames: HashMap::new(),
            policy: self.policy.clone(),
            stopped: Some(reason),
            frozen: None,
            enabled: self.enabled,
            off: Vec::new(),
            overrides: self.overrides.clone(),
            split: self.split,
            record_expiry: self.record_expiry,
            // A stopped zone holds no record, so it holds no time and no note.
            times: HashMap::new(),
            notes: HashMap::new(),
            soa_comment: None,
        }
    }

    /// Whether every time of this zone is the time of a record that it serves and that is no SOA,
    /// the invariant of [`Zone::times`]. The fuzz targets of the zone hold it.
    pub fn times_are_held(&self) -> bool {
        if self.times.is_empty() {
            return true;
        }
        let held: HashSet<RecordKey> = self.holds().map(record_key).collect();
        self.times
            .keys()
            .all(|key| key.1 != RecordType::SOA && held.contains(key))
    }

    /// Take `times` as the times of this zone, each one of a record that the zone serves and that
    /// is no SOA, which never ages. The other keys go: every constructor of a zone with times comes
    /// here, so no zone holds a time that no record of it can carry. Review found the SOA let
    /// through. The range needs no check, because [`Refreshed`] holds it.
    ///
    /// The map is settled as it is stored: a caller that removed times from it leaves tombstones,
    /// and [`Zone::footprint`] reads its capacity.
    pub(crate) fn keep_times(&mut self, times: HashMap<RecordKey, Refreshed>) {
        self.times = match times.is_empty() {
            true => times,
            false => {
                let held: HashSet<RecordKey> = self.holds().map(record_key).collect();
                times
                    .into_iter()
                    .filter(|(key, _)| key.1 != RecordType::SOA && held.contains(key))
                    .collect()
            }
        };
        self.times.shrink_to_fit();
    }

    /// Whether this zone serves `record` as written: its owner in its case, its type, its data and
    /// its lifetime. An add of such a record is a change of its time.
    pub(crate) fn serves_as_written(&self, record: &Record<'_>) -> bool {
        let written = update::identity(record);
        self.held_at(&record.name)
            .any(|held| update::identity(held) == written)
    }

    /// The identities of `records` that this zone serves as written, as [`Zone::serves_as_written`]
    /// reads each, with each name read once: a change that holds every record of a name of 50,000
    /// costs the name once, not once per record. Review found a refresh of a whole group of RFC
    /// 4703 that read its name for each member.
    pub(crate) fn served_as_written<'r>(
        &self,
        records: impl Iterator<Item = &'r Record<'static>>,
    ) -> HashSet<update::Identity> {
        let mut asked: HashMap<Vec<u8>, (&'r Name<'static>, HashSet<update::Identity>)> =
            HashMap::new();
        for record in records {
            asked
                .entry(key_of(&record.name))
                .or_insert_with(|| (&record.name, HashSet::new()))
                .1
                .insert(update::identity(record));
        }
        let mut served = HashSet::new();
        for (name, wanted) in asked.into_values() {
            for held in self.held_at(name) {
                let identity = update::identity(held);
                if wanted.contains(&identity) {
                    served.insert(identity);
                }
            }
        }
        served
    }

    /// The time of `record` in this zone, by its [`RecordKey`]: its owner in any case,
    /// its type and its canonical data, whatever its lifetime. `None` for a static record and for a
    /// record that the zone does not serve.
    pub fn time_of(&self, record: &Record<'_>) -> Option<Refreshed> {
        self.times.get(&record_key(record)).copied()
    }

    /// Each served record that has a time, with its time, in canonical DNS order: the owner by
    /// [`Name::canonical_cmp`] (RFC 4034 section 6.1), then the type number, then the canonical
    /// data. The order follows the records, never the history of the zone. It is not the order of
    /// the export, which puts the SOA and the NS set of an owner first and keeps each set as the
    /// zone holds it. Review found the two called one.
    pub fn times(&self) -> Vec<(&Record<'static>, Refreshed)> {
        if self.times.is_empty() {
            return Vec::new();
        }
        let mut timed: Vec<(&Record<'static>, Refreshed)> = self
            .holds()
            .filter_map(|record| Some((record, self.time_of(record)?)))
            .collect();
        timed.sort_by(|(one, _), (other, _)| canonical_order(one, other));
        timed
    }

    /// The zone with `off` as its records turned off. Refused: a record turned off outside
    /// the zone, one record turned off twice, a record that the zone also serves, each by its
    /// [`RecordKey`], and a zone past [`MAX_RECORDS`] with them. Each record is read once, so the
    /// check costs the records and not their pairs.
    pub(crate) fn with_off(mut self, off: Vec<Record<'static>>) -> Result<Self, ZoneError> {
        if off.is_empty() {
            self.off = off;
            return Ok(self);
        }
        if let Some(record) = off
            .iter()
            .find(|record| !record.name.is_subdomain_of(&self.apex))
        {
            return Err(ZoneError::Outside {
                id: self.id.clone(),
                apex: self.apex.clone(),
                name: record.name.clone(),
            });
        }
        let targets: usize = self.anames.values().map(|owner| owner.targets.len()).sum();
        let records = self.records() + targets + off.len();
        if records > MAX_RECORDS {
            return Err(ZoneError::TooManyRecords {
                id: self.id.clone(),
                records,
                limit: MAX_RECORDS,
            });
        }
        let mut keys: HashMap<RecordKey, &Record<'static>> = HashMap::with_capacity(off.len());
        for record in &off {
            if keys.insert(record_key(record), record).is_some() {
                return Err(ZoneError::Duplicate {
                    id: self.id.clone(),
                    name: record.name.clone(),
                    rtype: record.record_type(),
                    data: record.rdata.to_string(),
                });
            }
        }
        // Only a served record of a type that the list holds can be one of it.
        let types: HashSet<RecordType> = off.iter().map(Record::record_type).collect();
        // The error names the `;off` line, in the case it is written in.
        let twice = self
            .holds()
            .filter(|record| types.contains(&record.record_type()))
            .find_map(|record| keys.get(&record_key(record)).copied());
        if let Some(record) = twice {
            return Err(ZoneError::OffAndServed {
                id: self.id.clone(),
                name: record.name.clone(),
                rtype: record.record_type(),
            });
        }
        self.off = off;
        Ok(self)
    }

    /// The [`RecordKey`] of each record turned off whose type is one of `types`, so a check of
    /// records of those types against the list reads each record of it once.
    pub(crate) fn turned_off_keys(&self, types: &HashSet<RecordType>) -> HashSet<RecordKey> {
        self.off
            .iter()
            .filter(|record| types.contains(&record.record_type()))
            .map(record_key)
            .collect()
    }

    /// The records turned off, each an `;off` line of the file, in the order of the files.
    /// No lookup reads them.
    pub fn turned_off(&self) -> &[Record<'static>] {
        &self.off
    }

    /// Why the zone answers SERVFAIL for every name in it, or `None` where it answers.
    pub fn stopped(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    /// The zone with `frozen` as the freeze that stands, or thawed with `None`. A stopped zone is
    /// never frozen, so it stays thawed. An update and a replay keep it.
    pub fn with_frozen(mut self, frozen: Option<journal::Frozen>) -> Self {
        self.frozen = frozen.filter(|_| self.stopped.is_none());
        self
    }

    /// The freeze that stands, or `None` where the zone is thawed.
    pub fn frozen(&self) -> Option<journal::Frozen> {
        self.frozen
    }

    /// The zone turned on or off ([`Zone::enabled`]). An update and a replay keep it.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// This zone with the values of its `zone.toml` that win over `[zones]`.
    pub fn with_overrides(mut self, overrides: Overrides) -> Self {
        self.overrides = overrides;
        self
    }

    /// The values of its `zone.toml` that win over `[zones]`.
    pub fn overrides(&self) -> &Overrides {
        &self.overrides
    }

    /// Whether an `$INCLUDE` line split the records of the zone over more than one file. A change
    /// of records cannot be written back into such a zone.
    pub fn split(&self) -> bool {
        self.split
    }

    /// Whether the zone was read with `record_expiry`, so the mark `;expires=` of its files gives
    /// the expiry time of a record ([`Files::with_record_expiry`]).
    pub fn record_expiry(&self) -> bool {
        self.record_expiry
    }

    /// Whether the zone answers. A zone turned off stays in its set, with its records and its
    /// journal. [`Zones::covering`] and the lookups after it pass over it, so its names go to the
    /// next class of the route, and the rules of a set read it as no zone. Its own rules still ran
    /// when it was read.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Who put this zone in the set.
    pub fn origin(&self) -> Origin {
        self.origin
    }

    /// How many names the zone holds: every owner, the owner of every cut, every name that holds
    /// an ANAME alone, and every name that exists because something below it does. [`MAX_NAMES`]
    /// bounds this count.
    pub fn names(&self) -> usize {
        self.names.len() + self.cuts.len() + self.empty.len()
    }

    /// How many records the zone holds.
    pub fn records(&self) -> usize {
        self.holds().count()
    }

    /// Every record the zone holds, in no particular order.
    ///
    /// A caller that has to hold the zone to what its file said needs the records back. The
    /// fuzz target is that caller: an oracle built from the lookup alone agrees with itself,
    /// and one built from the records catches a lookup that answers nothing (review found
    /// that).
    pub fn holds(&self) -> impl Iterator<Item = &Record<'static>> {
        let cuts = self
            .cuts
            .values()
            .flat_map(|cut| cut.ns.iter().chain(cut.ds.iter()));
        self.names
            .values()
            .flat_map(|held| held.records.iter())
            .chain(cuts)
            .chain(self.glue.values().flat_map(|set| set.iter()))
    }

    /// The types of the records at `name`, with the NS and DS sets of a cut and the glue, as
    /// [`Zone::holds`] holds them. A type held twice is named twice.
    pub(crate) fn types_at(&self, name: &Name<'_>) -> impl Iterator<Item = RecordType> {
        self.held_at(name).map(Record::record_type)
    }

    /// The records at `name`, with the NS and DS sets of a cut and the glue, as [`Zone::holds`]
    /// holds them: every record that the zone serves there, a glue record and a record below a cut
    /// included.
    pub(crate) fn held_at(&self, name: &Name<'_>) -> impl Iterator<Item = &Record<'static>> {
        self.parts_at(&key_of(name), true).iter()
    }

    /// The SOA record a negative answer carries in its authority section.
    ///
    /// Its lifetime is the smaller of the SOA record's own TTL and the SOA's minimum field
    /// (RFC 2308 section 5), which is the same rule the resolver uses for the negative answers
    /// it caches.
    pub fn negative_soa(&self) -> Record<'static> {
        let seconds = self.soa_ttl.seconds().min(self.soa.minimum);
        Record::new(
            self.apex.clone(),
            dns_proto::Class::IN,
            // The smaller of two lifetimes, one of which is already a lifetime, so this cannot
            // be out of range. The fallback keeps the promise without an `expect`.
            Ttl::new(seconds).unwrap_or(self.soa_ttl),
            RData::Soa(self.soa.clone()),
        )
    }

    /// What this zone holds for one name and one type.
    ///
    /// The name is assumed to belong to this zone, which is what [`Zones::covering`] decides.
    /// A name from elsewhere is [`Found::Missing`], the same as a name the zone does not hold.
    ///
    /// The answer borrows the zone and nothing else. The question's own lifetime is free, so a
    /// caller can hold the answer after the request the question came in is gone. The map is
    /// keyed by bytes rather than by name for that reason ([`key_in`]), and a lookup allocates
    /// nothing: the key goes on the stack.
    pub fn look_up<'z>(&'z self, name: &Name<'_>, rtype: RecordType) -> Found<'z> {
        let mut buffer = [0u8; KEY];
        let key = key_in(name, &mut buffer);
        // A zone with no cut and no DNAME skips the walk.
        if !(self.cuts.is_empty() && self.dnames.is_empty())
            && let Some(found) = self.walk(name, key, rtype)
        {
            return found;
        }
        let Some(held) = self.names.get(key) else {
            // A zone whose names run all the way down answers below the apex for a name no file
            // holds. The apex itself is in the map, so a name under it reaches here.
            //
            // The name has to be under the apex. `Zones::covering` only asks a zone about its own
            // names, but this method is public, and review found a direct call answering
            // `example.com` with the loopback addresses of `localhost`.
            if self.shape == Shape::Addresses && name.is_subdomain_of(&self.apex) {
                return self.addresses_under(name, rtype);
            }
            if self.shape == Shape::Empty && name.is_subdomain_of(&self.apex) {
                return Found::NoData;
            }
            if self.empty.contains(key) {
                // A name that holds an ANAME alone is one of these names.
                if Self::flattens(rtype)
                    && let Some(owner) = self.anames.get(key)
                {
                    return Found::Flattened {
                        owner: &owner.name,
                        data: Cow::Borrowed(&[]),
                    };
                }
                return Found::NoData;
            }
            return self.wildcard_look_up(name, rtype);
        };

        // A zone whose names do not exist answers so for its own apex as well. The record it holds
        // there is the SOA a negative answer carries, and not something a question reaches.
        if self.shape == Shape::Nothing {
            return Found::Missing;
        }

        // An owner of an ANAME answers its addresses from the set, and holds no A or AAAA record of
        // its own. ANY carries the set and the other records of the name.
        if Self::flattens(rtype)
            && let Some(owner) = self.anames.get(key)
        {
            let data: &[Record<'static>] = match rtype {
                RecordType::ANY => &held.records,
                _ => &[],
            };
            return Found::Flattened {
                owner: &owner.name,
                data: Cow::Borrowed(data),
            };
        }

        // ANY answers with everything the name holds, including a CNAME. A client that sends it
        // wants what is there, and answering NODATA for a name with records reads as a defect. The
        // records are already one slice. Over plain UDP the pipeline keeps the smallest set of
        // them.
        if rtype == RecordType::ANY {
            return Found::Data(&held.records);
        }

        // A question for the CNAME type is answered with the CNAME itself. Chasing it answers
        // a different question, and a client asking what the alias is wants the alias.
        let records = held.of(rtype);
        if !records.is_empty() {
            return Found::Data(records);
        }
        match held.alias() {
            Some(alias) => Found::Alias(alias),
            None => Found::NoData,
        }
    }

    /// The first cut or DNAME owner on the way from the apex down to `name`, and what it answers.
    ///
    /// `key` is the key of `name`, whose suffixes are its ancestors, so the walk reads them from
    /// the shortest. The apex is the first step, for a DNAME alone: the apex is never a cut, and it
    /// can hold a DNAME (RFC 6672 section 2.3). A cut answers a name at it or below it, except the
    /// DS question at the cut. A DNAME answers a name below its owner, and the owner answers as any
    /// other name. `None` leaves the name to the plain lookup.
    fn walk<'z>(&'z self, name: &Name<'_>, key: &[u8], rtype: RecordType) -> Option<Found<'z>> {
        let apex = key_in(&self.apex, &mut [0; KEY]).len();
        if key.len() < apex {
            return None;
        }
        // Where each suffix of the key starts, from the whole key to the apex. A name is 127
        // labels at most, so the starts fit on the stack.
        let mut starts = [0usize; KEY / 2 + 1];
        let mut count = 0;
        let mut at = 0;
        while key.len() - at >= apex && count < starts.len() {
            starts[count] = at;
            count += 1;
            let Some(&length) = key.get(at) else {
                break;
            };
            if key.len() - at == apex {
                break;
            }
            at += 1 + usize::from(length);
        }
        for &start in starts[..count].iter().rev() {
            let suffix = key.get(start..)?;
            let whole = start == 0;
            if let Some(cut) = self.cuts.get(suffix) {
                if whole && rtype == RecordType::DS {
                    return Some(match cut.ds.is_empty() {
                        true => Found::NoData,
                        false => Found::Data(&cut.ds),
                    });
                }
                return Some(Found::Referral(cut));
            }
            if let Some(dname) = self.dnames.get(suffix).filter(|_| !whole) {
                let RData::Dname(target) = &dname.rdata else {
                    return None;
                };
                return Some(match name.rewritten(&dname.name, target) {
                    dns_proto::Rewrite::Into(mapped) => Found::Rewritten {
                        dname,
                        alias: Record::new(
                            name.clone().into_owned(),
                            dname.class,
                            dname.ttl,
                            RData::Cname(mapped),
                        ),
                    },
                    dns_proto::Rewrite::TooLong => Found::TooLong(dname),
                    // The owner is a proper ancestor of the name, so this is unreachable. The plain
                    // lookup answers rather than a panic on the query path.
                    dns_proto::Rewrite::NotBelow => return None,
                });
            }
        }
        None
    }

    /// The wildcard that is `name`'s source of synthesis, if this zone holds one
    /// ([RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592) sections 2.2 and 4.9).
    ///
    /// Meant for a `name` no more specific name already covers: `look_up` calls it once `name`
    /// itself is missing from `names`, and `check_chains` calls it once a chain's next hop is.
    /// The rule is the closest encloser: walk up from `name` until a name is found that exists in
    /// this zone, whether it holds records or is an empty non-terminal. A wildcard matches only
    /// where that closest encloser is the wildcard's own immediate parent, which is why
    /// `*.example.com` answers `a.example.com` and `a.b.example.com` alike, but not
    /// `a.b.example.com` where `b.example.com` itself exists and holds no wildcard of its own.
    /// `name` always has an encloser at or above the apex, because the apex always holds the SOA.
    ///
    /// [`WildcardSource::Empty`] is the wildcard itself existing only because a name below it
    /// does, such as `x.*.example.com` with nothing owned by `*.example.com`. It is still the
    /// source of synthesis, so a caller answers NODATA there rather than treating it as no
    /// wildcard at all.
    fn wildcard_source(&self, name: &Name<'_>) -> WildcardSource<'_> {
        let mut buffer = [0u8; KEY];
        let full = key_in(name, &mut buffer);
        // One label up from `name`. A caller reaches here only once `name` itself is missing
        // from `names`, and the apex is always there, so `name` holds strictly more labels than
        // the apex and this is never the root.
        let mut ancestor = strip_label(full);
        let closest = loop {
            let Some(candidate) = ancestor else {
                // Unreachable: a descendant's key ends in the apex's own key, byte for byte, and
                // the apex is always in `names`. `None` rather than a panic, because a query path
                // that can panic is a query path a bug can stop.
                return WildcardSource::None;
            };
            // The owner of a cut exists, though the zone holds no data there.
            if self.names.contains_key(candidate)
                || self.empty.contains(candidate)
                || (!self.cuts.is_empty() && self.cuts.contains_key(candidate))
            {
                break candidate;
            }
            ancestor = strip_label(candidate);
        };

        let mut wildcard_key = Vec::with_capacity(2 + closest.len());
        wildcard_key.push(1u8);
        wildcard_key.push(b'*');
        wildcard_key.extend_from_slice(closest);
        if let Some(owner) = self.anames.get(wildcard_key.as_slice()) {
            return WildcardSource::Aname(owner, self.names.get(wildcard_key.as_slice()));
        }
        match self.names.get(wildcard_key.as_slice()) {
            Some(held) => WildcardSource::Data(held),
            None if self.empty.contains(wildcard_key.as_slice()) => WildcardSource::Empty,
            None => WildcardSource::None,
        }
    }

    /// Whether a question of `rtype` at an ANAME owner reads the flattened set: A, AAAA and ANY.
    fn flattens(rtype: RecordType) -> bool {
        matches!(rtype, RecordType::A | RecordType::AAAA | RecordType::ANY)
    }

    /// What a wildcard owner in this zone answers for a name no more specific name covers.
    ///
    /// Called once `look_up` has already found that `name` itself holds nothing, so
    /// [`Zone::wildcard_source`] can only answer here, never a name that exists.
    fn wildcard_look_up<'z>(&'z self, name: &Name<'_>, rtype: RecordType) -> Found<'z> {
        let held = match self.wildcard_source(name) {
            WildcardSource::Data(held) => held,
            // The addresses come from the set of the wildcard owner, and every other type from its
            // records, as for any wildcard owner.
            WildcardSource::Aname(owner, held) => {
                if Self::flattens(rtype) {
                    let data: Vec<Record<'static>> = match (rtype, held) {
                        (RecordType::ANY, Some(held)) => held
                            .records
                            .iter()
                            .map(|record| {
                                let mut copy = record.clone();
                                copy.name = name.clone().into_owned();
                                copy
                            })
                            .collect(),
                        _ => Vec::new(),
                    };
                    return Found::Flattened {
                        owner: &owner.name,
                        data: Cow::Owned(data),
                    };
                }
                match held {
                    Some(held) => held,
                    None => return Found::NoData,
                }
            }
            // The wildcard exists only because a name below it does, such as `x.*.example.com`
            // with nothing owned by `*.example.com` itself (RFC 4592 section 4.9). It is still
            // the source of synthesis for `name`, so this answers NODATA rather than NXDOMAIN.
            WildcardSource::Empty => return Found::NoData,
            WildcardSource::None => return Found::Missing,
        };

        let owner = name.clone().into_owned();
        if rtype == RecordType::ANY {
            let made: Vec<Record<'static>> = held
                .records
                .iter()
                .map(|record| {
                    let mut copy = record.clone();
                    copy.name = owner.clone();
                    copy
                })
                .collect();
            return match made.is_empty() {
                true => Found::NoData,
                false => Found::Made(made),
            };
        }

        let records = held.of(rtype);
        if !records.is_empty() {
            let made: Vec<Record<'static>> = records
                .iter()
                .map(|record| {
                    let mut copy = record.clone();
                    copy.name = owner.clone();
                    copy
                })
                .collect();
            return Found::Made(made);
        }
        match held.alias() {
            Some(alias) => {
                let mut copy = alias.clone();
                copy.name = owner;
                Found::MadeAlias(copy)
            }
            None => Found::NoData,
        }
    }

    /// What a [`Shape::Addresses`] zone answers for a name below its apex.
    ///
    /// The apex's own addresses, with the name that was asked for as the owner. A client asking
    /// for `db.localhost` needs a record for `db.localhost`, and a record owned by `localhost`
    /// answers a question it did not ask.
    ///
    /// Every other type answers NODATA. The name exists, and the SOA and the NS of the zone
    /// belong to the apex alone.
    fn addresses_under<'z>(&'z self, name: &Name<'_>, rtype: RecordType) -> Found<'z> {
        let Some(apex) = self.held(&self.apex) else {
            // A zone with nothing at its apex does not compile, so this is unreachable. NODATA
            // rather than a panic, because the query path runs here.
            return Found::NoData;
        };
        let owner = name.clone().into_owned();
        let mut made: Vec<Record<'static>> = Vec::new();
        for family in [RecordType::A, RecordType::AAAA] {
            if rtype != RecordType::ANY && rtype != family {
                continue;
            }
            for record in apex.of(family) {
                let mut copy = record.clone();
                copy.name = owner.clone();
                made.push(copy);
            }
        }
        match made.is_empty() {
            true => Found::NoData,
            false => Found::Made(made),
        }
    }
}

/// Whether this server answers the reverse zones of RFC 6303 itself.
///
/// `local_zones` in `server.toml` chooses it. [`Served::Upstream`] sends a query for a private
/// reverse name to the forwarder, which is a choice an operator makes with a reason: a router
/// that knows the names of the addresses it handed out holds a better answer than an empty zone.
///
/// The seven special names are not in this choice. `localhost`, `test`, `invalid`, `home.arpa`,
/// `local`, `onion` and `resolver.arpa` are answered here whichever value this is, because no upstream holds a true answer for them.
/// Review found the first draft sending `localhost` to the forwarder, which lets whatever answers
/// decide what the name of the machine itself means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Served {
    /// This server answers the reverse zones.
    #[default]
    Locally,
    /// They go the way every other name goes.
    Upstream,
}

/// The zones of one revision, matched longest suffix first.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Zones {
    /// Each zone behind an `Arc`, so a set built for one changed zone shares every unchanged zone of
    /// an operator with the set it came from rather than copying it. The zones this build serves
    /// itself are made again for each set.
    zones: Vec<Arc<Zone>>,
    /// What the set serves itself, which [`Zones::with_zone`] builds the next set with. An empty
    /// set (`Zones::default`) serves nothing whatever this says, because no build made it.
    served: Served,
    /// Every apex of a zone that answers, as lowercased wire bytes, to its place in `zones`. A zone
    /// turned off is in `zones` and not here.
    ///
    /// The lookup walks the suffixes of the query name and probes this, rather than filtering the
    /// whole set. The set has a floor of 103 zones with `local_zones` on, and a name has four or
    /// five labels, so one is bounded by the build and the other by the question. A benchmark chose
    /// this: 616 ns a query became 83 ns.
    ///
    /// Lowercased at build time, because two names that differ only in case are the same name (RFC
    /// 1035 section 2.3.3) and the walk it replaces compared that way.
    ///
    /// One zone per apex, which every set has refused two of by the time this is built.
    by_apex: HashMap<Vec<u8>, usize>,
    /// The differences that each zone of an operator can send in an IXFR answer, beside it.
    /// A set that a generation, a start or a check builds
    /// has none. Each setter below that replaces or stops a zone drops its list and keeps the
    /// others, and `Zones::with_published` alone sets one.
    lists: differences::Lists,
}

impl Zones {
    /// Take the zones of one generation, and the zones this server answers itself.
    ///
    /// Refuses two zones with one name, more zones than this build holds, and more records or
    /// names in all of them than the [`Budget`]. Each is a refusal about the set rather than about
    /// one zone, so it belongs here.
    ///
    /// The served zones are added after both refusals, so they do not count against
    /// [`MAX_ZONES`]: the limit is what an operator wrote, and this build chose the rest. A served
    /// zone whose apex an operator's own zone that answers already holds is left out, which is how an
    /// operator's file wins.
    ///
    /// `localhost` is the exception, and a zone of an operator's own at it or under it is refused.
    /// A zone that takes the name has to keep the whole promise: both address families, and every
    /// name in the subtree. Review found that an all-loopback zone with no AAAA record, or one
    /// with a single name in it, passed and then answered NODATA for `db.localhost`. Refusing the
    /// apex is the rule that cannot be half kept.
    ///
    /// It runs the rules of the names of [`Zones::unchecked`] and the rules of the records of
    /// [`UncheckedZones::check`], and gives the same set or the same refusal as the two in turn.
    /// The one exception is a set past the [`Budget`] that breaks a rule of the names too: this
    /// spends the budget first, as it always did, so it names the budget.
    pub fn new(zones: Vec<Zone>, served: Served) -> Result<Self, ZoneError> {
        Self::from_shared(zones.into_iter().map(Arc::new).collect(), served)
    }

    /// This set with `zone` in place of the operator's zone of the same id. The other zones of an
    /// operator are shared rather than copied, in their order, and the set serves what this one
    /// serves. A zone this build serves itself, or one whose id the set does not hold, is refused
    /// (`ZoneError::NotHeld`): a zone comes or goes with a generation, in the order of its files. Every refusal of a set runs on the
    /// new one, so a zone that did not change is refused where the new zone breaks it, such as an
    /// MX target that became an alias. An update builds its set this way.
    pub fn with_zone(&self, zone: Zone) -> Result<Self, ZoneError> {
        let mut zones: Vec<Arc<Zone>> = self
            .zones
            .iter()
            .filter(|held| held.origin == Origin::Operator)
            .cloned()
            .collect();
        let held = zones.iter_mut().find(|held| held.id == zone.id);
        let id = zone.id.clone();
        match (zone.origin, held) {
            (Origin::Operator, Some(held)) => *held = Arc::new(zone),
            _ => return Err(ZoneError::NotHeld { id: zone.id }),
        }
        let mut set = Self::from_shared(zones, self.served)?;
        set.lists = self.lists.without(|held| *held == id);
        Ok(set)
    }

    /// This set with each operator's zone that `stops` names stopped with its reason
    /// ([`Zone::with_stopped`]). Each such zone keeps its name alone, and its records go. No rule
    /// of a set runs again, which is safe: a zone with no record lifts refusals and adds none. An
    /// id that the set does not hold is passed over.
    pub fn with_stopped(&self, stops: &[(ZoneId, Arc<str>)]) -> Self {
        let mut set = self.clone();
        for held in &mut set.zones {
            if held.origin != Origin::Operator {
                continue;
            }
            if let Some((_, reason)) = stops.iter().find(|(id, _)| *id == held.id) {
                *held = Arc::new(held.stopped_with(Arc::clone(reason)));
            }
        }
        set.lists = self
            .lists
            .without(|held| stops.iter().any(|(id, _)| id == held));
        set
    }

    /// This set with each operator's zone that `frozen` names frozen with its freeze
    /// ([`Zone::with_frozen`]). A frozen zone keeps its records and answers as before, so no rule of
    /// a set runs again. A stopped zone stays thawed, and an id that the set does not hold is
    /// passed over.
    pub fn with_frozen(&self, frozen: &[(ZoneId, journal::Frozen)]) -> Self {
        let mut set = self.clone();
        for held in &mut set.zones {
            if held.origin != Origin::Operator {
                continue;
            }
            if let Some((_, freeze)) = frozen.iter().find(|(id, _)| *id == held.id) {
                *held = Arc::new(held.as_ref().clone().with_frozen(Some(*freeze)));
            }
        }
        set
    }

    /// This set with each of `zones` in place of the operator's zone of the same id, as
    /// [`Zones::with_zone`] does for one, and every refusal of a set run once, on the set with all
    /// of them. A set checked after each zone can refuse a mixture of new and old zones that the
    /// whole set does not break, such as an MX target that one zone adds and another stops being an
    /// alias of. The start puts back the zones of every journal it replays this way.
    pub fn with_zones(&self, zones: Vec<Zone>) -> Result<Self, ZoneError> {
        let ids: Vec<ZoneId> = zones.iter().map(|zone| zone.id.clone()).collect();
        let mut set = Self::from_shared(self.replaced(zones)?, self.served)?;
        set.lists = self.lists.without(|held| ids.contains(held));
        Ok(set)
    }

    /// The zones of an operator of this set, in their order, with each of `zones` in place of the
    /// zone of the same id. A zone this build serves itself, or one whose id the set does not
    /// hold, is refused (`ZoneError::NotHeld`). [`Zones::with_zones`] and
    /// [`UncheckedZones::with_zones`] both build on this.
    fn replaced(&self, zones: Vec<Zone>) -> Result<Vec<Arc<Zone>>, ZoneError> {
        let mut held: Vec<Arc<Zone>> = self
            .zones
            .iter()
            .filter(|held| held.origin == Origin::Operator)
            .cloned()
            .collect();
        for zone in zones {
            match (zone.origin, held.iter_mut().find(|held| held.id == zone.id)) {
                (Origin::Operator, Some(held)) => *held = Arc::new(zone),
                _ => return Err(ZoneError::NotHeld { id: zone.id }),
            }
        }
        Ok(held)
    }

    /// This set with the operator's zone of each of `ids` taken from `from`, as
    /// [`Zones::with_zones`] puts each zone in place, and every refusal of a set run once, on the
    /// set with all of them. Each zone is the `Arc` that `from` holds, so nothing is copied. The
    /// check of an update puts the zones that it replayed back to the zones served this way, while
    /// it holds the lock of the applier.
    ///
    /// An id that either set does not hold as an operator's zone is refused (`ZoneError::NotHeld`),
    /// as [`Zones::with_zones`] refuses it. Passing over it would publish the zone that `self`
    /// holds, such as a replay that the caller meant to put back, and nothing would say so.
    pub fn with_zones_from(&self, from: &Zones, ids: &[ZoneId]) -> Result<Self, ZoneError> {
        let operator = |zone: &&Arc<Zone>| zone.origin == Origin::Operator;
        let mut held: Vec<Arc<Zone>> = self.zones.iter().filter(operator).cloned().collect();
        for id in ids {
            let taken = from
                .zones
                .iter()
                .filter(operator)
                .find(|zone| zone.id == *id);
            match (taken, held.iter_mut().find(|held| held.id == *id)) {
                (Some(taken), Some(held)) => *held = Arc::clone(taken),
                _ => return Err(ZoneError::NotHeld { id: id.clone() }),
            }
        }
        let mut set = Self::from_shared(held, self.served)?;
        set.lists = self.lists.without(|held| ids.contains(held));
        Ok(set)
    }

    /// The set of these zones of an operator, with the zones this build serves itself, after the
    /// rules of its names alone: no more zones than [`MAX_ZONES`], no zone at the root, none at a
    /// reserved name, and no two zones at one apex. [`UncheckedZones::check`] runs the rules of the
    /// records on it and gives the set to serve.
    ///
    /// "Unchecked" means that no rule that reads the records of a zone has run: the [`Budget`],
    /// the DNAMEs, the chains, the targets and the ANAMEs. It has nothing to do with `unsafe`. The
    /// type it gives reads and serves nothing, so a set that no check ran on cannot reach the
    /// query path.
    pub fn unchecked(zones: Vec<Zone>, served: Served) -> Result<UncheckedZones, ZoneError> {
        let zones: Vec<Arc<Zone>> = zones.into_iter().map(Arc::new).collect();
        Self::check_count(&zones)?;
        Self::named(zones, served).map(UncheckedZones)
    }

    /// The rules of the records of [`UncheckedZones::check`], with `budget` already spent, so a
    /// test holds the budget of the set without a million records.
    fn check_from(&self, mut budget: Budget) -> Result<(), ZoneError> {
        Self::spend(&mut budget, &self.zones)?;
        self.check_records()
    }

    /// The set of these zones of an operator, each perhaps shared with another set, with the zones
    /// this build serves itself. Every refusal of a set is here: the count, the budget, the rules
    /// of the names ([`Zones::unchecked`]) and the rules of the records
    /// ([`UncheckedZones::check`]), in that order.
    fn from_shared(zones: Vec<Arc<Zone>>, served: Served) -> Result<Self, ZoneError> {
        Self::from_shared_after(zones, served, Budget::default())
    }

    /// [`Zones::from_shared`] with `budget` already spent, as [`Zones::check_from`] has it.
    fn from_shared_after(
        zones: Vec<Arc<Zone>>,
        served: Served,
        mut budget: Budget,
    ) -> Result<Self, ZoneError> {
        Self::check_count(&zones)?;
        Self::spend(&mut budget, &zones)?;
        let zones = Self::named(zones, served)?;
        zones.check_records()?;
        Ok(zones)
    }

    /// Refuse more zones of an operator than [`MAX_ZONES`].
    fn check_count(zones: &[Arc<Zone>]) -> Result<(), ZoneError> {
        if zones.len() > MAX_ZONES {
            return Err(ZoneError::TooManyZones {
                zones: zones.len(),
                limit: MAX_ZONES,
            });
        }
        Ok(())
    }

    /// Spend what each zone of an operator among `zones` holds of `budget`. A zone this build
    /// serves spends nothing, whether a caller passed a copy of it in or the set added it. So a
    /// set built at once and a set checked after the rules of its names spend the same.
    fn spend(budget: &mut Budget, zones: &[Arc<Zone>]) -> Result<(), ZoneError> {
        zones
            .iter()
            .filter(|zone| zone.origin == Origin::Operator)
            .try_for_each(|zone| budget.add(zone))
    }

    /// The set of these zones of an operator after the rules of their names, with the zones this
    /// build serves itself and the index.
    fn named(zones: Vec<Arc<Zone>>, served: Served) -> Result<Self, ZoneError> {
        // The root first. A zone there holds every name, `localhost` included, and an operator's
        // zone beats a served one, so this one refusal covers the widest mistake.
        if let Some(zone) = zones.iter().find(|zone| zone.apex.is_root()) {
            return Err(ZoneError::RootZone {
                id: zone.id.clone(),
            });
        }
        // A reserved name next, as its own pass. Two zones at `db.localhost` are both refusals, and
        // the one that names the reason an operator can act on is the better message. Review found
        // these two checks interleaved, where the file order decided which came out.
        if let Some((zone, reserved)) = zones
            .iter()
            .find_map(|zone| reserved_apex(&zone.apex).map(|reserved| (zone, reserved)))
        {
            return Err(ZoneError::ReservedZone {
                id: zone.id.clone(),
                apex: zone.apex.clone(),
                reserved,
            });
        }
        for (at, zone) in zones.iter().enumerate() {
            if let Some(twin) = zones
                .get(at + 1..)
                .unwrap_or_default()
                .iter()
                .find(|other| other.apex == zone.apex)
            {
                return Err(ZoneError::TwoZones {
                    id: zone.id.clone(),
                    twin: twin.id.clone(),
                    name: twin.apex.clone(),
                });
            }
        }
        let mut zones = zones;
        // A zone turned off holds its apex for no query, so the zone this build serves there
        // answers again.
        let held: Vec<Name<'static>> = zones
            .iter()
            .filter(|zone| zone.enabled)
            .map(|zone| zone.apex.clone())
            .collect();
        let mut adding = served::special()?;
        if served == Served::Locally {
            adding.extend(served::reverse_zones()?);
        }
        zones.extend(
            adding
                .into_iter()
                .filter(|zone| !held.contains(&zone.apex))
                .map(Arc::new),
        );
        Ok(Self::indexed(zones, served))
    }

    /// The rules of the records of [`UncheckedZones::check`], apart from the budget.
    fn check_records(&self) -> Result<(), ZoneError> {
        self.check_below_dnames()?;
        self.check_dname_loops()?;
        self.check_chains()?;
        // The zones of an operator alone. A built-in zone is this build's own, and one that an
        // operator's zone above it shadows serves none of its names.
        let written = self
            .answering()
            .filter(|zone| zone.origin == Origin::Operator);
        for zone in written {
            check_alias_targets(zone, |target| self.covering_query(target))?;
        }
        self.check_anames()
    }

    /// Refuse more names with an ANAME than [`MAX_ANAME_OWNERS`], and an ANAME whose target leads
    /// to an ANAME owner of a zone of the set ([`check_aname_targets`]).
    fn check_anames(&self) -> Result<(), ZoneError> {
        // Every zone, one turned off included, as the budget counts it: a limit that moved when a
        // zone turned on would refuse that change for no reason of its own.
        let owners: usize = self.zones.iter().map(|zone| zone.anames.len()).sum();
        if owners > MAX_ANAME_OWNERS {
            return Err(ZoneError::TooManyAnameOwners {
                owners,
                limit: MAX_ANAME_OWNERS,
            });
        }
        for zone in self.answering() {
            check_aname_targets(zone, |target| self.covering_query(target))?;
        }
        Ok(())
    }

    /// The name where the chain from `name` leaves the data of this set: a name that no zone holds,
    /// or one at or below a cut. The flattening task asks for that name through the route of a name
    /// of no zone, so a server with no such route cannot flatten a target that leaves.
    ///
    /// `None` where the data of a zone ends the chain, with an answer, NODATA or NXDOMAIN, and where
    /// the chain meets an ANAME owner, which every set refuses for a target. `None` too where the
    /// chain enters a stopped zone, which answers SERVFAIL for every name in it and holds nothing
    /// that is known. The query path reads such a name as inside the zones.
    pub fn exit(&self, name: &Name<'_>) -> Option<Name<'static>> {
        // A stopped zone is no holder here, so the chain leaves at the first name in it. The name
        // is then told from a name of no zone by the zone that covers it.
        let served = |at: &Name<'_>| {
            self.covering_query(at)
                .filter(|zone| zone.stopped.is_none())
        };
        match follow(name, served) {
            Followed::Leaves(at)
                if self
                    .covering_query(&at)
                    .is_some_and(|zone| zone.stopped.is_some()) =>
            {
                None
            }
            Followed::Leaves(at) => Some(at),
            Followed::Ends | Followed::Aname => None,
        }
    }

    /// [`Zones::exit`] in the route order of the query path, where `routed` says whether a
    /// `[[forward]]` or a stub covers a name: the built-in zone of `resolver.arpa` first, then a
    /// zone of an operator, then a forward or a stub, and only then another built-in zone. So a
    /// chain leaves at a name of a built-in zone, such as `home.arpa`, that a forward or a stub
    /// covers, as the query path sends it there. A cut of a zone of an operator
    /// still ends its data, and the name below it leaves. Review found a forward over a built-in
    /// zone read as the zone.
    pub fn exit_by_route(
        &self,
        name: &Name<'_>,
        routed: impl Fn(&Name<'_>) -> bool,
    ) -> Option<Name<'static>> {
        let answering = |at: &Name<'_>| {
            if under_resolver_arpa(at)
                && let Some(zone) = self.covering_in(at, Origin::BuiltIn)
            {
                return Some(zone);
            }
            if let Some(zone) = self.covering_in(at, Origin::Operator) {
                return Some(zone);
            }
            if routed(at) {
                return None;
            }
            self.covering_in(at, Origin::BuiltIn)
        };
        let served = |at: &Name<'_>| answering(at).filter(|zone| zone.stopped.is_none());
        match follow(name, served) {
            Followed::Leaves(at) if answering(&at).is_some_and(|zone| zone.stopped.is_some()) => {
                None
            }
            Followed::Leaves(at) => Some(at),
            Followed::Ends | Followed::Aname => None,
        }
    }

    /// Every zone that the chain from `name` reads, in the order the chain reaches them and each
    /// once: the zone that holds `name`, and the zone of each CNAME or DNAME target after it, as
    /// [`Zones::exit`] follows the chain. A stopped zone ends the chain and is not in the list.
    /// The check of `query_from` reads it for the target of an ANAME, because the
    /// flattened set carries what each of these zones answered.
    pub fn zones_on_chain(&self, name: &Name<'_>) -> Vec<&Zone> {
        let reached: std::cell::RefCell<Vec<&Zone>> = std::cell::RefCell::new(Vec::new());
        let served = |at: &Name<'_>| {
            let zone = self
                .covering_query(at)
                .filter(|zone| zone.stopped.is_none());
            if let Some(zone) = zone {
                let mut reached = reached.borrow_mut();
                if !reached.iter().any(|seen| std::ptr::eq(*seen, zone)) {
                    reached.push(zone);
                }
            }
            zone
        };
        let _ = follow(name, served);
        reached.into_inner()
    }

    /// The DNAME owners that the query path reads, with the id of each zone, sorted by both.
    ///
    /// A zone whose owner another zone answers for holds none here ([`Zones::covering_query`]): a
    /// deeper zone, or the built-in zone of `resolver.arpa`. The query path never reads such an
    /// owner. Review found a hidden owner refusing a chain that no query follows. So each owner
    /// name is here once.
    fn dname_owners(&self) -> Vec<(&ZoneId, &Record<'static>)> {
        let mut owners: Vec<(&ZoneId, &Record<'static>)> = self
            .answering()
            .flat_map(|zone| {
                let own = move |dname: &&Record<'static>| {
                    self.covering_query(&dname.name)
                        .is_some_and(|holder| holder.apex == zone.apex)
                };
                zone.dnames
                    .values()
                    .filter(own)
                    .map(move |dname| (&zone.id, dname))
            })
            .collect();
        owners.sort_unstable_by(|left, right| {
            (left.0.as_str(), key_of(&left.1.name)).cmp(&(right.0.as_str(), key_of(&right.1.name)))
        });
        owners
    }

    /// Refuse a loop of DNAME mappings that crosses zones. Each zone checked its own loops, and
    /// the owner after a target here is the one of the zone that holds the target.
    fn check_dname_loops(&self) -> Result<(), ZoneError> {
        let owners = self.dname_owners();
        if owners.is_empty() {
            return Ok(());
        }
        let records: Vec<&Record<'static>> = owners.iter().map(|(_, dname)| *dname).collect();
        let next = |name: &Name<'_>| {
            self.covering_query(name)
                .and_then(|zone| zone.dname_at_or_above(name))
        };
        match dname_loop(&records, next).and_then(|index| owners.get(index)) {
            Some((id, dname)) => Err(ZoneError::DnameLoops {
                id: (*id).clone(),
                name: dname.name.clone(),
            }),
            None => Ok(()),
        }
    }

    /// Refuse a zone whose apex is below a DNAME owner of another zone of the set. The DNAME maps
    /// every name below its owner (RFC 6672 section 2.4), so the zone below holds names that do not
    /// exist. [`Zone::compile`] checks the names of one zone, and this checks the apexes of the rest.
    ///
    /// A DNAME that another zone hides maps nothing. A built-in zone that the query path never
    /// answers from is not checked.
    fn check_below_dnames(&self) -> Result<(), ZoneError> {
        // Every DNAME owner that the set reads, by key. Each apex walks its own ancestors against
        // it. So the work grows with the zones and the depth of a name, not with the zones times
        // the owners.
        let owners: HashMap<Vec<u8>, (&ZoneId, &Name<'static>)> = self
            .dname_owners()
            .into_iter()
            .map(|(id, dname)| (key_of(&dname.name), (id, &dname.name)))
            .collect();
        if owners.is_empty() {
            return Ok(());
        }
        // A built-in zone that the query path never answers from holds no name of its own, such as
        // one below a zone of an operator.
        let answers = |zone: &&Arc<Zone>| {
            zone.origin == Origin::Operator
                || self
                    .covering_query(&zone.apex)
                    .is_some_and(|holder| holder.apex == zone.apex)
        };
        for zone in self.answering().filter(answers) {
            let mut buffer = [0u8; KEY];
            let mut at = strip_label(key_in(&zone.apex, &mut buffer));
            while let Some(above) = at {
                if let Some((id, dname)) = owners.get(above) {
                    return Err(ZoneError::BelowDname {
                        id: (*id).clone(),
                        name: zone.apex.clone(),
                        dname: (*dname).clone(),
                    });
                }
                at = strip_label(above);
            }
        }
        Ok(())
    }

    /// Refuse a chain of aliases that crosses zones and is too long or loops.
    ///
    /// [`Zone::check_chains`] sees one zone. Two zones whose aliases point into each other each
    /// pass on their own, and the chain between them never ends: review found that a pair like
    /// that reached the query path with only the runtime hop budget to stop it. The budget is
    /// the same [`MAX_CHAIN`], counted across the set, because a chain is a chain wherever its
    /// links sit.
    fn check_chains(&self) -> Result<(), ZoneError> {
        // How many links the chain from a name still has, for a name the walk already finished.
        // Every alias that points into one chain otherwise walks that whole chain again, and
        // review measured fifty zones of ten thousand aliases at about two hundred million
        // suffix tests. With this, each name resolves once.
        let mut rest: HashMap<Vec<u8>, usize> = HashMap::new();

        // The zones in their order and the names of each in the order of their keys, so a loop
        // is refused for the same name on every run ([`Zone::names_in_key_order`]).
        for zone in self.answering() {
            for start in zone.names_in_key_order(|_, held| held.alias().is_some()) {
                self.walk_chain(&mut rest, &zone.id, &start.name)?;
            }
        }

        // A query below a DNAME owner starts a chain at a name no file holds. One made-up name
        // below each owner stands for them: one label of one byte, the shortest there is. Its
        // walk counts the DNAME links and any wildcard alias on the way. Review found a chain of
        // nine DNAME links that passed.
        let owners = self.dname_owners();
        if owners.is_empty() {
            return Ok(());
        }
        for (id, dname) in &owners {
            let mut wire = vec![1, 0];
            wire.extend_from_slice(dname.name.wire());
            let Ok((below, _)) = Name::parse(&wire, 0) else {
                // The owner is as long as a name can be, so no name is below it.
                continue;
            };
            self.walk_chain(&mut rest, id, &below.into_owned())?;
        }

        // A query below a DNAME owner can also map onto a name that starts a chain of aliases.
        // The links before that name are the DNAME links into the owner, and the owner's own.
        // `into` counts them for each target, so each name that starts a chain looks up its
        // ancestors once.
        //
        // The count ignores the length of the names on the way. A path whose names pass 255
        // octets ends with YXDOMAIN before it reaches the aliases, and it counts all the same. So
        // a zone with names close to the longest a name can be, and a chain within one link of
        // the bound, can be refused although no query follows the whole chain. An exact count
        // weighs each path by the length it adds, and this build leaves that corner as it is.
        let next = |dname: &Record<'static>| -> Option<Vec<u8>> {
            let RData::Dname(target) = &dname.rdata else {
                return None;
            };
            // As in the loop check: where every rewrite is too long, the owner leads nowhere.
            if target.wire_len() + 2 > MAX_NAME_WIRE {
                return None;
            }
            let following = self.covering_query(target)?.dname_at_or_above(target)?;
            Some(key_of(&following.name))
        };
        let mut depth: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut waiting: HashMap<Vec<u8>, usize> = HashMap::new();
        for (_, dname) in &owners {
            if let Some(following) = next(dname) {
                *waiting.entry(following).or_default() += 1;
            }
        }
        // The owners in order, leaves first, which the loop check left without a cycle.
        let by_key: HashMap<Vec<u8>, &Record<'static>> = owners
            .iter()
            .map(|(_, dname)| (key_of(&dname.name), *dname))
            .collect();
        let mut ready: Vec<Vec<u8>> = by_key
            .keys()
            .filter(|key| !waiting.contains_key(*key))
            .cloned()
            .collect();
        let mut into: HashMap<Vec<u8>, usize> = HashMap::new();
        while let Some(key) = ready.pop() {
            let Some(dname) = by_key.get(&key) else {
                continue;
            };
            let links = depth.get(&key).copied().unwrap_or(0) + 1;
            if let RData::Dname(target) = &dname.rdata {
                let slot = into.entry(key_of(target)).or_default();
                *slot = (*slot).max(links);
            }
            if let Some(following) = next(dname) {
                let slot = depth.entry(following.clone()).or_default();
                *slot = (*slot).max(links);
                if let Some(count) = waiting.get_mut(&following) {
                    *count -= 1;
                    if *count == 0 {
                        ready.push(following);
                    }
                }
            }
        }
        // The refusal names the name past the bound whose key comes first in the first zone that
        // holds one, as a walk in the order of the keys would. One pass over the names of each zone
        // finds it, with no second sort of the aliases: review found the sort of the first pass
        // done again here.
        for zone in self.answering() {
            let mut first: Option<&Held> = None;
            let mut first_key: &[u8] = &[];
            for (key, start) in &zone.names {
                let Some(links) = rest.get(key) else {
                    continue;
                };
                if first.is_some() && first_key <= key.as_slice() {
                    continue;
                }
                let mut at = strip_label(key);
                while let Some(above) = at {
                    if into
                        .get(above)
                        .is_some_and(|before| before + links > MAX_CHAIN)
                    {
                        first = Some(start);
                        first_key = key;
                        break;
                    }
                    at = strip_label(above);
                }
            }
            if let Some(start) = first {
                return Err(ZoneError::ChainTooLong {
                    id: zone.id.clone(),
                    name: start.name.clone(),
                    limit: MAX_CHAIN,
                });
            }
        }
        Ok(())
    }

    /// Walk the chain from `start` and refuse it where it loops or passes [`MAX_CHAIN`] links.
    /// `rest` holds the links left from each name a walk finished, and gains the names of this one.
    fn walk_chain(
        &self,
        rest: &mut HashMap<Vec<u8>, usize>,
        id: &ZoneId,
        start: &Name<'static>,
    ) -> Result<(), ZoneError> {
        // The names walked from this start, in order, so the loop check is a look at a list of at
        // most MAX_CHAIN names and the lengths fill in afterwards.
        let mut path: Vec<Name<'static>> = Vec::new();
        let mut at = start.clone();
        let tail = loop {
            if let Some(known) = rest.get(&key_of(&at)) {
                // A name whose chain the walk already followed to its end. It cannot lead back
                // into this path, because a memory here means it terminates.
                break *known;
            }
            let target = self
                .covering_query(&at)
                .and_then(|zone| zone.chain_step(&at));
            // A name that is not an alias ends the chain.
            let Some(target) = target else { break 0 };
            if path.contains(&at) {
                return Err(ZoneError::ChainLoops {
                    id: id.clone(),
                    name: start.clone(),
                });
            }
            path.push(at);
            if path.len() > MAX_CHAIN {
                return Err(ZoneError::ChainTooLong {
                    id: id.clone(),
                    name: start.clone(),
                    limit: MAX_CHAIN,
                });
            }
            at = target;
        };
        if path.len() + tail > MAX_CHAIN {
            return Err(ZoneError::ChainTooLong {
                id: id.clone(),
                name: start.clone(),
                limit: MAX_CHAIN,
            });
        }
        for (step, name) in path.iter().enumerate() {
            rest.insert(key_of(name), path.len() - step + tail);
        }
        Ok(())
    }

    /// The zone that holds this name, or `None`.
    ///
    /// An operator's own zone first, and the longest apex inside each class. So a zone for
    /// `home.arpa` and one for `iot.home.arpa` both work and the more specific one answers, and a
    /// zone an operator wrote beats a zone this build serves however deep the served one is.
    ///
    /// The class comes first for a reason review found. An operator's zone for `in-addr.arpa` is
    /// shorter than the served zone for `10.in-addr.arpa`, so the longest apex alone gave every
    /// name under `10.in-addr.arpa` to a zone with nothing in it. An operator's file has to win
    /// wherever it covers a name.
    ///
    /// One walk of the query name's suffixes, longest first.
    ///
    /// The first zone of an operator's own is the answer whatever its length, because a zone an
    /// operator wrote wins wherever it covers a name. A served zone is kept in case no operator zone
    /// turns up further along the walk, and the first one of those is the longest of its class.
    pub fn covering(&self, name: &Name<'_>) -> Option<&Zone> {
        let mut served = None;
        self.at_suffixes(name, |zone| match zone.origin {
            Origin::Operator => true,
            Origin::BuiltIn => {
                if served.is_none() {
                    served = Some(zone);
                }
                false
            }
        })
        .or(served)
    }

    /// The zone of one class that holds this name, or `None`.
    ///
    /// [`Zones::covering`] answers with the classes in order, which is what a name with no forward
    /// between them needs. A suffix forward sits between the two classes, so the query path asks
    /// each class on its own. The cross-file check asks the same way.
    ///
    /// One class, so the first hit of the walk is the longest match and the answer. That is what makes
    /// this the simpler of the two.
    pub fn covering_in(&self, name: &Name<'_>, origin: Origin) -> Option<&Zone> {
        self.at_suffixes(name, |zone| zone.origin == origin)
    }

    /// The zone that the query path answers this name from: [`Zones::covering`], apart from a name
    /// under `resolver.arpa`. The built-in zone answers that ahead of any zone of an operator, as
    /// RFC 9462 section 6.4 asks ([`under_resolver_arpa`]). The rules of a set read the zones this
    /// way, so they read no data that the server never serves. Public because the checks across
    /// the files read the owners of ANAMEs the same way.
    ///
    /// It reads the zones alone, not the forwards. The query path asks the zones of an operator,
    /// then the suffix forwards, then the built-in zones. Only under
    /// `resolver.arpa` does the built-in zone answer ahead of the forwards. So where a
    /// `[[forward]]` covers another name that a built-in zone holds, this gives the built-in zone,
    /// and the query path takes the forward.
    pub fn covering_query(&self, name: &Name<'_>) -> Option<&Zone> {
        if under_resolver_arpa(name)
            && let Some(zone) = self.covering_in(name, Origin::BuiltIn)
        {
            return Some(zone);
        }
        self.covering(name)
    }

    /// The first zone at a suffix of `name` that `wanted` accepts, walking the longest suffix first.
    ///
    /// The whole point of the index. It probes at most one map entry per label of the query name,
    /// where the walk it replaces read every zone in the set.
    ///
    /// No allocation. The name is folded to lower case once, on the stack, and every probe after
    /// the first is a shorter slice of it ([`LowercaseName`]).
    ///
    /// `wanted` decides rather than a class, so both readers above share this one walk. A second copy
    /// of the order is how a server refuses a client for a name it would have answered.
    fn at_suffixes<'z>(
        &'z self,
        name: &Name<'_>,
        mut wanted: impl FnMut(&'z Zone) -> bool,
    ) -> Option<&'z Zone> {
        LowercaseName::of(name)
            .suffixes()
            .filter_map(|suffix| self.at_suffix(suffix))
            .find(|zone| wanted(zone))
    }

    /// The zone that answers at exactly the apex `suffix`, of either class: one probe of the index,
    /// which holds one zone for each apex and no zone that is off.
    pub fn at_suffix(&self, suffix: LowercaseSuffix<'_>) -> Option<&Zone> {
        self.by_apex
            .get(suffix.bytes())
            .and_then(|at| self.zones.get(*at))
            .map(|zone| &**zone)
    }

    /// The set, with its index built from it.
    fn indexed(zones: Vec<Arc<Zone>>, served: Served) -> Self {
        let mut by_apex = HashMap::with_capacity(zones.len());
        // A zone turned off is in the set and out of the index, so no lookup reaches it.
        for (at, zone) in zones.iter().enumerate().filter(|(_, zone)| zone.enabled) {
            let mut key = Vec::with_capacity(zone.apex.wire_len());
            key.extend_from_slice(zone.apex.wire());
            key.make_ascii_lowercase();
            // The insert is its own statement, and the assertion reads its result. Writing it
            // inside `debug_assert!` put the whole insert behind the assertion: a release build
            // evaluates nothing there, so the index came out empty and every lookup answered
            // `None`. Every test passed, because a test build does evaluate it. The benchmark's
            // equivalence assertion is what caught it, on the first release run.
            let taken = by_apex.insert(key, at);
            // One zone per apex, which `from_shared` refuses two of before this runs. A duplicate here would
            // hide the second zone rather than answer with it.
            debug_assert!(
                taken.is_none(),
                "two zones at one apex reached the index: {}",
                zone.apex
            );
        }
        Self {
            zones,
            served,
            by_apex,
            lists: differences::Lists::default(),
        }
    }

    /// The differences that `zone` can send in an IXFR answer: the list beside it, where `zone` is
    /// the operator's zone that this set holds at its id, the same zone and not a copy. `None`
    /// where the set holds no list beside it, for a zone that this build serves itself, which never
    /// has one even where an operator's zone carries the same id, and for a zone of another set. So
    /// a caller reads a zone and its list from one set, and no id names a list for another zone.
    pub fn differences(&self, zone: &Zone) -> Option<&Differences> {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        testing::DIFFERENCES_READ.with(|read| read.set(read.get() + 1));
        self.list_of(zone)
    }

    /// Whether the apex of `zone` is inside its whole-zone time, after a new history: its list
    /// started empty for it ([`Emptied::WholeZoneTime`]) and holds no difference yet. Every IXFR
    /// then gets the whole zone, a client at the serial of the zone too. It reads one reason of the
    /// list and hands out no difference, so it is not a read of a list for [`Zones::differences`].
    pub fn in_whole_zone_time(&self, zone: &Zone) -> bool {
        self.list_of(zone)
            .is_some_and(|list| list.is_empty() && list.started() == Emptied::WholeZoneTime)
    }

    /// The list beside `zone`, where `zone` is the operator's zone that this set holds at its id.
    fn list_of(&self, zone: &Zone) -> Option<&Differences> {
        let held = self
            .zones
            .iter()
            .find(|held| held.origin == Origin::Operator && held.id == zone.id)?;
        if !std::ptr::eq(held.as_ref(), zone) {
            return None;
        }
        self.lists.get(&zone.id).map(AsRef::as_ref)
    }

    /// How many differences the lists of the set hold, for the gauge `dns_zone_differences`.
    pub fn differences_count(&self) -> usize {
        self.lists.count()
    }

    /// The memory that the lists of the set hold, with the tables that index them, against
    /// [`DIFFERENCES_BUDGET`], for the gauge `dns_zone_differences_bytes`.
    pub fn differences_heap_size(&self) -> usize {
        self.lists.heap_size()
    }

    /// The zones of the set that answer: every zone but one turned off. The rules of the records
    /// of a set read these alone, so a zone turned off neither breaks a rule nor stands for a
    /// target of one. The limits of the set count every zone, as the budget does.
    fn answering(&self) -> impl Iterator<Item = &Arc<Zone>> {
        self.zones.iter().filter(|zone| zone.enabled)
    }

    /// The zone of an operator turned off whose apex is `name`, or `None`. An update of its zone
    /// is the update of a name outside every zone, whatever zone of an operator is above it.
    pub fn turned_off_at(&self, name: &Name<'_>) -> Option<&Zone> {
        self.zones
            .iter()
            .map(AsRef::as_ref)
            .find(|zone| zone.origin == Origin::Operator && !zone.enabled && zone.apex == *name)
    }

    pub fn len(&self) -> usize {
        self.zones.len()
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Zone> + ExactSizeIterator {
        self.zones.iter().map(|zone| zone.as_ref())
    }
}

/// A set of zones that the rules of its names alone have passed ([`Zones::unchecked`]).
///
/// It serves nothing, and no lookup of the set reads it. [`UncheckedZones::check`] runs the rules
/// of the records and gives the [`Zones`] that a lookup reads. So a set that no check ran on cannot
/// reach the query path, which makes the state unrepresentable. [`UncheckedZones::iter`] gives its
/// zones one by one, which a caller reads at their files but cannot serve as a set. `Debug` shows
/// its zones, for a test or a log. It does not stand in for a set:
///
/// ```compile_fail
/// let unchecked = zone::Zones::unchecked(Vec::new(), zone::Served::Upstream).unwrap();
/// let served: &zone::Zones = &unchecked;
/// ```
#[derive(Debug, Clone)]
pub struct UncheckedZones(Zones);

impl UncheckedZones {
    /// The zones of the set, as [`Zones::iter`] gives them: the zones of an operator in their
    /// order, then the zones this build serves. A replay reads each zone at its files here,
    /// without a second compile. Each is a single zone. No lookup of the set runs through this.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Zone> + ExactSizeIterator {
        self.0.iter()
    }

    /// This set with each operator's zone that `stops` names stopped with its reason, as
    /// [`Zones::with_stopped`] does, and still unchecked. A stop keeps the name of a zone, so no
    /// rule of the names runs again, and it drops its records, which [`UncheckedZones::check`]
    /// reads. An id that the set does not hold is passed over, as there.
    pub fn with_stopped(&self, stops: &[(ZoneId, Arc<str>)]) -> Self {
        Self(self.0.with_stopped(stops))
    }

    /// This set with each of `zones` in place of the operator's zone of the same id, as
    /// [`Zones::with_zones`] does, and still unchecked. The rules of the names run again on the
    /// result, because a zone in place can have another apex. No rule of the records runs:
    /// [`UncheckedZones::check`] runs them once, on the set that the caller serves. A zone this
    /// build serves itself, or one whose id the set does not hold, is refused
    /// (`ZoneError::NotHeld`).
    pub fn with_zones(&self, zones: Vec<Zone>) -> Result<Self, ZoneError> {
        let held = self.0.replaced(zones)?;
        Zones::check_count(&held)?;
        Zones::named(held, self.0.served).map(Self)
    }

    /// Run the rules of the records on this set as it is, and give the set to serve: the
    /// [`Budget`] of the zones of an operator, a zone below a DNAME, the loops of DNAMEs, the
    /// chains, the NS, MX, SRV and PTR targets, and the ANAME owners and their targets. After
    /// [`Zones::unchecked`], it gives the set or the refusal that [`Zones::new`] gives.
    ///
    /// The budget is a rule of the records, not of the names. It counts what the zones hold, which
    /// a replay or a stop changes while every name of a zone stays. So it runs here, on the set as
    /// it is served. `config` also spends it on the files as they compile, so that a set past it
    /// stops before it is all in memory. [`Zones::new`] spends it before the rules of the names, as
    /// it always did, so a set that breaks both is refused for the budget there.
    pub fn check(self) -> Result<Zones, ZoneError> {
        self.check_from(Budget::default())
    }

    /// [`UncheckedZones::check`] with `budget` already spent. `check` is this with an empty
    /// budget and nothing more, so a test of the budget here holds `check` too.
    fn check_from(self, budget: Budget) -> Result<Zones, ZoneError> {
        self.0.check_from(budget).map(|()| self.0)
    }
}

/// The manual page this crate's lists appear on, for the tests that hold it to them.
///
/// `manual/server/zones.md` publishes the record types, the directives and the limits, and the code
/// here owns all three. A page that says one of them wrong is a page the reader acts on, so two
/// tests read it: one in this file for the limits, one in [`master`] for the types and the
/// directives.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod manual {
    /// The whole page.
    pub(crate) fn page() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("the workspace root is two directories up")
            .join("manual/server/zones.md");
        std::fs::read_to_string(&path).expect("manual/server/zones.md is there")
    }

    /// The page's lines, without the ones inside a fenced example.
    ///
    /// Every scan below reads this rather than the page. A heading or a backtick inside an
    /// example is not a claim about the server, and an example holds both. These tests match
    /// text instead of parsing Markdown, so this also refuses the page shapes they would read
    /// wrong: a tilde fence, an HTML comment, and an indented heading or fence. Each one hides a
    /// line from a scan, or feeds it one that is not a claim. Found by review.
    fn unfenced() -> Vec<String> {
        let page = page();
        for shape in ["~~~", "<!--"] {
            assert!(
                !page.contains(shape),
                "manual/server/zones.md holds {shape:?}, which these tests cannot read"
            );
        }
        let mut out = Vec::new();
        let mut fenced = false;
        for line in page.lines() {
            if line.starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if fenced {
                continue;
            }
            let bare = line.trim_start();
            let indented = bare.len() != line.len();
            assert!(
                !(indented && (bare.starts_with('#') || bare.starts_with("```"))),
                "manual/server/zones.md indents {line:?}, which these tests cannot read"
            );
            // A link reference definition renders as nothing. A claim written as one is a claim no
            // reader sees, so the scans below must not count it. Found by review.
            assert!(
                !(line.starts_with('[') && line.contains("]: ")),
                "manual/server/zones.md hides {line:?} from the reader, so these tests refuse to read it"
            );
            out.push(line.to_string());
        }
        assert!(!fenced, "manual/server/zones.md leaves a fence open");
        out
    }

    /// One section of the page, from its heading to the next heading of that depth.
    ///
    /// A scan for a table has to stop at the end of the section that owns it. Without this, a
    /// section with its table deleted reads the next section's table and passes. Found by review.
    pub(crate) fn section(heading: &str) -> String {
        let depth = heading.len() - heading.trim_start_matches('#').len();
        let next = "#".repeat(depth) + " ";
        let mut lines = unfenced()
            .into_iter()
            .skip_while(|line| line != heading)
            .collect::<Vec<String>>();
        assert!(
            !lines.is_empty(),
            "manual/server/zones.md has no {heading:?}"
        );
        let end = lines
            .iter()
            .skip(1)
            .position(|line| line.starts_with(&next))
            .map(|at| at + 1)
            .unwrap_or(lines.len());
        lines.truncate(end);
        lines.join("\n")
    }

    /// The page without its fenced examples.
    ///
    /// An example holds `$TTL`, so a test that counts directives reads the prose alone.
    pub(crate) fn prose() -> String {
        unfenced().join("\n")
    }

    /// The prose as one line, with every run of spaces and line breaks as one space.
    ///
    /// A sentence of the page wraps where the line ends, so a phrase read from the page as it is
    /// written breaks on that wrap.
    pub(crate) fn flowed() -> String {
        prose().split_whitespace().collect::<Vec<&str>>().join(" ")
    }

    /// A number as the page writes it, with a comma every three digits.
    pub(crate) fn number(value: usize) -> String {
        let digits = value.to_string();
        let mut out = String::new();
        for (index, digit) in digits.char_indices() {
            if index > 0 && (digits.len() - index).is_multiple_of(3) {
                out.push(',');
            }
            out.push(digit);
        }
        out
    }
}

#[cfg(test)]
mod tests;
