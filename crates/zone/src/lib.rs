//! Answers the names this server holds itself.
//!
//! One zone is a compiled master file: the records by owner, the names that exist only
//! because something below them does, and the start-of-authority record a negative answer
//! carries. [`Zone::look_up`] gives the four answers RFC 1034 section 4.3.2 asks for, and
//! [`Zones::covering`] picks the zone that holds a name.
//!
//! This crate is pure. Text in, compiled data out, and it never opens a file: `config` reads
//! the two files of a zone and compiles them while it checks a generation
//! (`00-project/01-architecture.md`).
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
//!
//! See `docs/04-blocking-and-first-deploy/10-local-zone-lite.md`.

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
pub use policy::{Aging, AgingNow, NamePattern, UpdatePolicy, UpdateRule, UpdateTypes};
pub use publish::{Emptied, Fresh, Publish, PublishError, Published, Publishing};
pub use record_expiry::ExpirySweep;
pub use record_line::{NotAddable, addable, record_line};
pub use record_times::{
    RECORD_IDENTITY_TAG, RecordIdentity, RecordTimesChange, RecordTimesError, RecordTimesSet,
};
pub use refreshed::Refreshed;
pub use replay::ReplayError;
pub use serial::{SerialScheme, is_ahead};
pub use stub::{
    MAX_STUB_ADDRESSES, MAX_STUB_SERVERS, StubError, StubServer, StubServers, StubWarning,
};
pub use stub_learn::{LearnError, Learned, Learning};
pub use stub_set::{
    MAX_STUBS, StubInForce, StubSetError, StubSource, StubZone, Stubs, StubsInForce,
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

use dns_proto::{Name, RData, Record, RecordType, Soa, Ttl};

/// How many zones an operator writes.
///
/// A homelab has one or two, and a small hosting setup has a few dozen. Two hundred is still one
/// screen of `zone list`. This is the limit on the files, and the zones this build serves itself
/// are added after it, so [`MAX_SET`] is how many one set holds
/// (`09-authoritative-zones/01-zone-lookup.md`).
pub const MAX_ZONES: usize = 200;

/// How many zones one set holds.
///
/// An operator's own, and the zones of `served`. It bounds the index a lookup probes rather than the
/// work a lookup does: [`Zones::covering`] walks the suffixes of the query name, so its cost follows
/// the name and not this number.
pub const MAX_SET: usize = MAX_ZONES + served::SERVED_ZONES;

/// How many records one zone holds.
///
/// A large domain written by hand, or a reverse zone of a /16. Phase 04 held ten thousand, which
/// was a house.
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

/// How many ANAME records one name holds (`03-aname.md`).
pub const MAX_ANAMES: usize = 8;

/// How deep the `$INCLUDE` lines of one zone nest. `records.zone` is level 0, and a file it
/// includes is level 1. Deeper nesting is a layout nobody edits by hand (`04-zone-files.md`).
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
/// owner answers with (ADR-068). It has no type number, so it is no [`Record`], and no answer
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
        // The records turned off count too: they are read and held (ADR-069).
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
/// A detail enum, not the crate error, which is [`ZoneError`] (`06-rust-style.md`).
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
/// called `home.arpa`. The two are not the same string, and ADR-022 is the reason: an identity
/// stays while the content changes, so a zone renamed from `home.arpa` to `house.arpa` keeps
/// its history and its rollbacks.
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
    /// last name server of the zone. The apex keeps one NS record with no expiry time (ADR-334
    /// point 5). A record turned off serves nothing, so it does not count.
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
    /// a cut, below a DNAME owner, or past [`MAX_ANAMES`] at one name (`03-aname.md`).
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

    /// A record that the zone serves and holds turned off at once (ADR-069). The two lines say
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
    /// revision that holds the zone (`11-first-deploy-safety.md`).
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
    /// operator must not configure. So the apex is refused rather than read
    /// (`11-first-deploy-safety.md`).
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
    /// A master file of the zone that ends in a backslash that escapes nothing, on line `line`
    /// (ADR-173). The reader drops it, as every build did, so the file keeps loading. A new text of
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
    /// first of them `line` (ADR-174). The backslash escapes the CR, and the word keeps it, as in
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
    /// Records this zone made for the name that was asked for, rather than records its file
    /// holds. A [`Shape::Addresses`] zone answers this way for a name below its apex, and a
    /// wildcard owner answers this way for a name it covers (`10-local-zone-lite.md`,
    /// [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592) section 3.3.1).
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
    /// keeps for `owner` (`09-authoritative-zones/03-aname.md`).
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
    /// records, as the reverse zones of RFC 6303 do
    /// (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
    Empty,
}

/// The reserved name this apex sits inside, where a zone of an operator's own cannot take it.
///
/// Three names. `localhost`, because every program on every client reads it as the machine it runs
/// on. `onion`, because RFC 7686 section 2 item 6 says an operator must not configure a server as
/// authoritative for it, and item 5 says such a server must answer NXDOMAIN. And `resolver.arpa`,
/// because its answer describes the listeners of this server, and RFC 9462 section 6.4 asks for
/// NODATA under it. A zone there could only answer something else
/// (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
///
/// `local` is not here. RFC 6762 section 22.1 item 5 says a server should not answer for it by
/// default and may offer an override, so a zone an operator writes is that override.
///
/// A `[[forward]]` for `onion` is a different thing and is allowed. RFC 7686 item 4 requires
/// NXDOMAIN of a caching server "where not explicitly adapted to interoperate with Tor", and
/// pointing that suffix at a resolver that speaks Tor is the adaptation
/// (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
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
pub fn ds_goes_upstream(name: &Name<'_>) -> bool {
    served::DELEGATED_GLOBALLY
        .iter()
        .filter_map(|text| Name::from_text(text))
        .any(|special| name == &special)
}

/// Who put a zone in the set.
///
/// A suffix forward sits between the two: it beats a zone this build serves itself, and it loses
/// to a zone an operator wrote. So the set has to tell the two apart, and a lookup that answers
/// with a zone is not enough on its own (`12-reverse-forwarding.md`).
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
/// on this server even where a `[[forward]]` for `arpa` covers them
/// (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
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
/// record is served or turned off by it, never both (ADR-069).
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
/// DNAME records (`03-aname.md`). Two owners that point at each other would feed each other the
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
/// of one million records (`docs/99-reference/benchmarks.md`).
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
    /// lookup never answers one (ADR-068).
    anames: HashMap<Vec<u8>, AnameOwner>,
    /// Who can change the zone with an update. `None` takes no update (ADR-071). `config` sets it
    /// from `zone.toml`, and an update keeps it.
    policy: Option<UpdatePolicy>,
    /// Why the zone answers SERVFAIL for every name in it, or `None` where it answers. `config`
    /// stops a zone whose files are known to be behind its journal at the start
    /// (`09-authoritative-zones/05-dynamic-updates.md`).
    stopped: Option<Arc<str>>,
    /// The freeze that stands, or `None` where the zone is thawed. `config` reads it from the
    /// journal at the start, and keeps it for each generation (`09-authoritative-zones/06-freeze-thaw.md`).
    /// A frozen zone answers as before.
    frozen: Option<journal::Frozen>,
    /// Whether the zone answers. `false` for a zone that `zone.toml` turns off: it stays in its
    /// set with its journal, and what answers passes over it (`09-authoritative-zones/07-zone-types.md`).
    enabled: bool,
    /// The records turned off, each an `;off` line of the file (ADR-069). Apart from `names`, so
    /// they do not exist for the lookup and satisfy no rule of the zone or of a set. They count
    /// toward [`MAX_RECORDS`] and the budget of a set.
    off: Vec<Record<'static>>,
    /// The values of `zone.toml` that win over `[zones]` of `server.toml`. `config` sets them, and
    /// an update, a replay and a stop keep them.
    overrides: Overrides,
    /// Whether an `$INCLUDE` line split the records over more than one file. An update, a replay
    /// and a stop keep it, because they change no file.
    split: bool,
    /// Whether the zone was read with `record_expiry`, so its files hold the mark `;expires=`
    /// (ADR-334 point 2). The export writes the words of a comment by it. An update, a replay and a
    /// stop keep it.
    record_expiry: bool,
    /// The time of each served record that has one, in whole seconds since 1970, by its
    /// [`RecordKey`] (ADR-156). A record with no time is static and never ages. The marks of the
    /// files give the times, and the journal changes them ([`Zone::replay`]). Every key is a record
    /// that [`Zone::holds`] gives: never a record turned off, an ANAME or the SOA. A map for lookup
    /// alone: [`Zone::times`] gives them in canonical DNS order.
    times: HashMap<RecordKey, Refreshed>,
    /// The notes of each record that has one, served or turned off, by its [`RecordKey`] (ADR-334
    /// point 1). Never the SOA, and never a record that the zone does not hold
    /// ([`Zone::keep_notes`]). No lookup, answer, serial or digest reads them.
    notes: HashMap<RecordKey, Notes>,
    /// The comment of the SOA, apart from `notes`, because each move of the serial gives the SOA
    /// another identity. Each change of records carries it to the new SOA.
    soa_comment: Option<RecordComment>,
}

/// The values that a zone's `zone.toml` sets in place of `[zones]` of `server.toml`
/// (`09-authoritative-zones/08-zone-defaults.md`). `None` where the file names none, so the table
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
    /// so `ns_ttl` of `[zones]` decides, and else a `default_ttl` (ADR-334 point 12).
    #[must_use]
    pub fn with_ns_ttl(self, ns_ttl: Option<u32>) -> Self {
        Self { ns_ttl, ..self }
    }

    /// These values with the `[[transfer.allow]]` rules of the zone's `zone.toml`, or with `None`
    /// where it names none, so the rules of `[zones]` decide (ADR-190 point 2).
    #[must_use]
    pub fn with_transfer(self, transfer: Option<TransferRules>) -> Self {
        Self { transfer, ..self }
    }

    /// These values with the notify list of the zone's `zone.toml`, or with `None` where it names
    /// none, so the list of `[zones]` decides (ADR-313). `Some` of an empty list notifies nobody.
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
    /// it was written, which [`Document::apply`] writes a change back into (`04-zone-files.md`). A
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
        // most, of the line where it ends, and none on the SOA (ADR-334).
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
    /// right before a line end, a CRLF (ADR-174) or an LF, or where the text ends in a backslash
    /// that escapes nothing (ADR-173). The reader of a zone takes such a file with [`ZoneWarning::EscapedCrlf`]
    /// or [`ZoneWarning::DanglingEscape`], so a file that runs keeps loading. A caller that takes a
    /// new text of the file holds it to this check instead.
    ///
    /// It reads the text by the rules of a bare word, in lexical passes of its own: every line for
    /// a line end, and the last line for the end. A comment or a quoted string passes. An error of
    /// the text elsewhere hides nothing, so a file that the zone does not read yet, and a file with
    /// a mistake, are held to it too (review RBS-001). Where the reader reads the whole text, the
    /// check agrees with its warnings. The refusal is [`ZoneError::Line`], at the line of the first
    /// such backslash: [`Problem::EscapedLineEnd`], the refusal of the reader for a backslash
    /// before an LF, for the first line that ends in one before its CRLF or its LF, in the order of
    /// the lines (reviews REC-001 and RECA-002), and [`Problem::DanglingEscape`] for the end. Each
    /// line end comes before the last line, so a line end comes first.
    pub fn check_new_text(id: &ZoneId, file: &str, text: &str) -> Result<(), ZoneError> {
        let refused = match master::line_end_escapes(text).next() {
            Some(escape) => Some((escape.line, master::Problem::EscapedLineEnd)),
            None => master::dangling_line(text).map(|line| (line, master::Problem::DanglingEscape)),
        };
        match refused {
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
            // program on the machine can take is a loopback address (`11-first-deploy-safety.md`).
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
            // rewrites the file (`09-authoritative-zones/04-zone-files.md`). The canonical form of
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
    /// apex is refused, and so is a ninth ANAME record at one name (`03-aname.md`). The limit counts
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
    /// cut, or below a DNAME owner (`03-aname.md`). The owners go in the order of their keys, so a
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
    /// so the graph this walks is exactly as static as one built from ordinary CNAMEs alone
    /// (`02-decisions.md` ADR-056). Skipping it let `*.a IN CNAME x.b` beside `*.b IN CNAME x.a`
    /// pass validation and loop at query time instead, found by Codex review.
    ///
    /// An empty non-terminal is checked before the wildcard, the same order `look_up` already
    /// keeps. `name` existing as one, on its own, is reason enough to stop there with no alias:
    /// it is a real name in the zone, and a wildcard only ever covers a name with no existence
    /// of its own. A second Codex pass found this order missing here, where a CNAME target that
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
    /// is no SOA, which never ages (ADR-156 point 1). The other keys go: every constructor of a
    /// zone with times comes here, so no zone holds a time that no record of it can carry. Review
    /// found the SOA let through (A1BP-003). The range needs no check, because [`Refreshed`] holds
    /// it.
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
    /// its lifetime. An add of such a record is a change of its time (ADR-156 point 2).
    pub(crate) fn serves_as_written(&self, record: &Record<'_>) -> bool {
        let written = update::identity(record);
        self.held_at(&record.name)
            .any(|held| update::identity(held) == written)
    }

    /// The identities of `records` that this zone serves as written, as
    /// [`Zone::serves_as_written`] reads each, with each name read once: a change that holds every
    /// record of a name of 50,000 costs the name once, not once per record. Review found a refresh
    /// of a whole group of RFC 4703 that read its name for each member (A3a3).
    pub(crate) fn served_as_written<'r>(
        &self,
        records: impl Iterator<Item = &'r Record<'static>>,
    ) -> std::collections::HashSet<update::Identity> {
        let mut asked: HashMap<
            Vec<u8>,
            (
                &'r Name<'static>,
                std::collections::HashSet<update::Identity>,
            ),
        > = HashMap::new();
        for record in records {
            asked
                .entry(key_of(&record.name))
                .or_insert_with(|| (&record.name, std::collections::HashSet::new()))
                .1
                .insert(update::identity(record));
        }
        let mut served = std::collections::HashSet::new();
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

    /// The time of `record` in this zone (ADR-156), by its [`RecordKey`]: its owner in any case,
    /// its type and its canonical data, whatever its lifetime. `None` for a static record and for a
    /// record that the zone does not serve.
    pub fn time_of(&self, record: &Record<'_>) -> Option<Refreshed> {
        self.times.get(&record_key(record)).copied()
    }

    /// Each served record that has a time, with its time, in canonical DNS order: the owner by
    /// [`Name::canonical_cmp`] (RFC 4034 section 6.1), then the type number, then the canonical data.
    /// The order follows the records, never the history of the zone. It is not the order of the
    /// export, which puts the SOA and the NS set of an owner first and keeps each set as the zone
    /// holds it. Review found the two called one (A1C-002).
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

    /// The zone with `off` as its records turned off (ADR-069). Refused: a record turned off outside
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

    /// The records turned off, each an `;off` line of the file, in the order of the files
    /// (ADR-069). No lookup reads them.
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
    /// of records cannot be written back into such a zone (`04-zone-files.md`).
    pub fn split(&self) -> bool {
        self.split
    }

    /// Whether the zone was read with `record_expiry`, so the mark `;expires=` of its files gives
    /// the expiry time of a record ([`Files::with_record_expiry`], ADR-334 point 2).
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
    /// included (ADR-095 Decision 3, "serves").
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
        // A zone with no cut and no DNAME skips the walk, which is every zone of phase 04.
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
        // there is the SOA a negative answer carries, and not something a question reaches
        // (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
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

        // ANY answers with everything the name holds, including a CNAME. A client that sends
        // it wants what is there, and answering NODATA for a name with records reads as a
        // defect. The records are already one slice.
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
    /// the shortest. The apex is the first step, for a DNAME alone: the apex is never a cut, and
    /// it can hold a DNAME (RFC 6672 section 2.3). A cut answers a name at it or below it, except
    /// the DS question at the cut. A DNAME answers a name below its owner, and the owner answers
    /// as any other name. `None` leaves the name to the lookup of phase 04.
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
                    // The owner is a proper ancestor of the name, so this is unreachable. The
                    // lookup of phase 04 answers rather than a panic on the query path.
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
    /// itself are made again for each set (`09-authoritative-zones/05-dynamic-updates.md`).
    zones: Vec<Arc<Zone>>,
    /// What the set serves itself, which [`Zones::with_zone`] builds the next set with. An empty
    /// set (`Zones::default`) serves nothing whatever this says, because no build made it.
    served: Served,
    /// Every apex of a zone that answers, as lowercased wire bytes, to its place in `zones`. A zone
    /// turned off is in `zones` and not here.
    ///
    /// The lookup walks the suffixes of the query name and probes this, rather than filtering the
    /// whole set. The set has a floor of 103 zones with `local_zones` on, and a name has four or five
    /// labels, so one is bounded by the build and the other by the question. `docs/99-reference/
    /// benchmarks.md` has the measurement that chose this: 616 ns a query became 83 ns.
    ///
    /// Lowercased at build time, because two names that differ only in case are the same name (RFC
    /// 1035 section 2.3.3) and the walk it replaces compared that way.
    ///
    /// One zone per apex, which every set has refused two of by the time this is built.
    by_apex: HashMap<Vec<u8>, usize>,
    /// The differences that each zone of an operator can send in an IXFR answer, beside it
    /// (`docs/12-zone-replication/03-ixfr.md`). A set that a generation, a start or a check builds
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
    /// operator's file wins (`11-first-deploy-safety.md`).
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
    /// MX target that became an alias. An update builds its set this way
    /// (`09-authoritative-zones/05-dynamic-updates.md`).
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
    /// alias of. The start puts back the zones of every journal it replays this way
    /// (`09-authoritative-zones/05-dynamic-updates.md`).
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
    /// it holds the lock of the applier (`09-authoritative-zones/05-dynamic-updates.md`).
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
    /// of no zone, so a server with no such route cannot flatten a target that leaves
    /// (`03-aname.md`).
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
    /// covers, as the query path sends it there (`03-aname.md`). A cut of a zone of an operator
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
    /// The check of `query_from` reads it for the target of an ANAME (`03-aname.md`), because the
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
        // done again here (CL-002).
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
    /// wherever it covers a name (`11-first-deploy-safety.md`).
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
    /// each class on its own (`12-reverse-forwarding.md`). The cross-file check asks the same way.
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
    /// the files read the owners of ANAMEs the same way (`03-aname.md`).
    ///
    /// It reads the zones alone, not the forwards. The query path asks the zones of an operator,
    /// then the suffix forwards, then the built-in zones (`12-reverse-forwarding.md`). Only under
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
    /// where the walk it replaces read every zone in the set. `docs/99-reference/benchmarks.md` holds
    /// the numbers and the reasoning.
    ///
    /// No allocation and no buffer of its own. A name is already stored as decompressed wire bytes, so
    /// a suffix of it is a subslice, and lowercasing needs 255 bytes of stack at most. The whole name
    /// goes into that once, and every probe after the first is an offset.
    ///
    /// `wanted` decides rather than a class, so both readers above share this one walk. A second copy
    /// of the order is how a server refuses a client for a name it would have answered.
    fn at_suffixes<'z>(
        &'z self,
        name: &Name<'_>,
        mut wanted: impl FnMut(&'z Zone) -> bool,
    ) -> Option<&'z Zone> {
        let wire = name.wire();
        let mut lowered = [0u8; Name::MAX_WIRE];
        let lowered = lowered.get_mut(..wire.len())?;
        lowered.copy_from_slice(wire);
        lowered.make_ascii_lowercase();

        let mut at = 0usize;
        while let Some(suffix) = lowered.get(at..) {
            if let Some(zone) = self.by_apex.get(suffix).and_then(|at| self.zones.get(*at))
                && wanted(zone)
            {
                return Some(zone);
            }
            // Past the length byte and its label, which is the next suffix up. A zero byte is the
            // root, and the root was the last probe.
            match lowered.get(at) {
                Some(0) | None => break,
                Some(label) => at += 1 + usize::from(*label),
            }
        }
        None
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
    /// the operator's zone that this set holds at its id, the same zone and not a copy. `None` where
    /// the set holds no list beside it, for a zone that this build serves itself, which never has
    /// one even where an operator's zone carries the same id, and for a zone of another set. So a
    /// caller reads a zone and its list from one set, and no id names a list for another zone
    /// (C-001 of the review).
    pub fn differences(&self, zone: &Zone) -> Option<&Differences> {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        testing::DIFFERENCES_READ.with(|read| read.set(read.get() + 1));
        self.list_of(zone)
    }

    /// Whether the apex of `zone` is inside its whole-zone time, after a new history: its list
    /// started empty for it ([`Emptied::WholeZoneTime`]) and holds no difference yet. Every IXFR
    /// then gets the whole zone, a client at the serial of the zone too (`03-ixfr.md`, "The
    /// whole-zone time"). It reads one reason of the list and hands out no difference, so it is not
    /// a read of a list for [`Zones::differences`].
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
/// of the records and gives the [`Zones`] that a lookup reads. So a set that no check ran on
/// cannot reach the query path, which is how ADR-011 makes the state unrepresentable.
/// [`UncheckedZones::iter`] gives its zones one by one, which a caller reads at their files but
/// cannot serve as a set. `Debug` shows its zones, for a test or a log. It does not stand in for
/// a set:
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
/// `manual/zones.md` publishes the record types, the directives and the limits, and the code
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
            .join("manual/zones.md");
        std::fs::read_to_string(&path).expect("manual/zones.md is there")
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
                "manual/zones.md holds {shape:?}, which these tests cannot read"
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
                "manual/zones.md indents {line:?}, which these tests cannot read"
            );
            // A link reference definition renders as nothing. A claim written as one is a claim no
            // reader sees, so the scans below must not count it. Found by review.
            assert!(
                !(line.starts_with('[') && line.contains("]: ")),
                "manual/zones.md hides {line:?} from the reader, so these tests refuse to read it"
            );
            out.push(line.to_string());
        }
        assert!(!fenced, "manual/zones.md leaves a fence open");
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
        assert!(!lines.is_empty(), "manual/zones.md has no {heading:?}");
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The zone of the feature file, which every test here reads against.
    const HOME: &str = "\
$TTL 300
@       IN SOA  ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )
@       IN NS   ns.home.arpa.
ns      IN A    192.168.1.2
nas     IN A    192.168.1.10
nas     IN AAAA 2001:db8::10
printer IN A    192.168.1.11
files   IN CNAME nas
";

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap_or_else(|| panic!("a name this test wrote: {text}"))
    }

    fn id(text: &str) -> ZoneId {
        ZoneId::new(text).expect("an id this test wrote")
    }

    fn home() -> Zone {
        Zone::read(id("home-arpa"), name("home.arpa"), HOME).expect("the zone of the feature file")
    }

    fn read(text: &str) -> Result<Zone, ZoneError> {
        Zone::read(id("home-arpa"), name("home.arpa"), text)
    }

    /// The same zone with one line added, so a test says what it changed and nothing else.
    fn with_line(line: &str) -> Result<Zone, ZoneError> {
        read(&format!("{HOME}{line}\n"))
    }

    #[test]
    fn reads_the_zone_of_the_feature_file() {
        let zone = home();
        assert_eq!(zone.id().as_str(), "home-arpa");
        assert_eq!(zone.apex(), &name("home.arpa"));
        assert_eq!(zone.records(), 7);
        assert_eq!(zone.soa().serial, 1);
        assert_eq!(zone.soa().mname, name("ns.home.arpa"));
        assert_eq!(zone.soa().rname, name("admin.home.arpa"));
        assert_eq!(zone.soa().refresh, 3600);
        assert_eq!(zone.soa().retry, 600);
        assert_eq!(zone.soa().expire, 604_800);
        assert_eq!(zone.soa().minimum, 300);
    }

    #[test]
    fn answers_with_the_records_of_the_type_asked_for() {
        let zone = home();
        let Found::Data(records) = zone.look_up(&name("nas.home.arpa"), RecordType::A) else {
            panic!("nas holds an A record");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].rdata,
            RData::A("192.168.1.10".parse().unwrap()),
            "the address of the file, not another record's"
        );
        assert_eq!(records[0].ttl.seconds(), 300, "from $TTL");

        let Found::Data(records) = zone.look_up(&name("nas.home.arpa"), RecordType::AAAA) else {
            panic!("nas holds an AAAA record too");
        };
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn tells_no_data_from_no_name() {
        let zone = home();
        assert_eq!(
            zone.look_up(&name("printer.home.arpa"), RecordType::AAAA),
            Found::NoData,
            "the name is here and holds no AAAA"
        );
        assert_eq!(
            zone.look_up(&name("nothing.home.arpa"), RecordType::A),
            Found::Missing,
            "the name is not here at all"
        );
        assert_eq!(
            zone.look_up(&name("elsewhere.example"), RecordType::A),
            Found::Missing,
            "a name this zone was never authoritative for"
        );
    }

    #[test]
    fn an_empty_non_terminal_holds_nothing_and_is_still_a_name() {
        let zone = with_line("light.kitchen.iot IN A 192.168.1.30").expect("one name three deep");
        assert_eq!(
            zone.look_up(&name("kitchen.iot.home.arpa"), RecordType::A),
            Found::NoData,
            "something below it exists, so the name exists"
        );
        assert_eq!(
            zone.look_up(&name("iot.home.arpa"), RecordType::A),
            Found::NoData,
            "and so does the name above that"
        );
        assert_eq!(
            zone.look_up(&name("other.iot.home.arpa"), RecordType::A),
            Found::Missing,
            "a name with nothing below it is still missing"
        );
    }

    #[test]
    fn a_wildcard_answers_a_name_below_it_at_any_depth() {
        let zone = with_line("*.iot IN A 192.168.1.99").expect("a wildcard owner compiles");
        let Found::Made(records) = zone.look_up(&name("bulb.iot.home.arpa"), RecordType::A) else {
            panic!("the wildcard covers the name directly below it");
        };
        assert_eq!(
            records[0].name,
            name("bulb.iot.home.arpa"),
            "not *.iot.home.arpa"
        );
        assert_eq!(records[0].rdata, RData::A("192.168.1.99".parse().unwrap()));

        let Found::Made(records) = zone.look_up(&name("a.b.iot.home.arpa"), RecordType::A) else {
            panic!("nothing between the wildcard and this name blocks it");
        };
        assert_eq!(records[0].name, name("a.b.iot.home.arpa"));
    }

    #[test]
    fn a_wildcard_does_not_match_a_name_that_exists() {
        let zone = with_line("* IN A 192.168.1.200").expect("a wildcard at the apex");
        let Found::Data(records) = zone.look_up(&name("nas.home.arpa"), RecordType::A) else {
            panic!("an exact name answers its own data, never the wildcard's");
        };
        assert_eq!(records[0].rdata, RData::A("192.168.1.10".parse().unwrap()));
    }

    #[test]
    fn a_wildcard_answers_nodata_for_a_type_it_does_not_hold() {
        let zone = with_line("*.iot IN A 192.168.1.99").expect("a wildcard owner compiles");
        assert_eq!(
            zone.look_up(&name("bulb.iot.home.arpa"), RecordType::AAAA),
            Found::NoData,
            "the wildcard exists as a name, and NODATA says so rather than NXDOMAIN"
        );
    }

    /// RFC 4592 section 4.9: a wildcard owner can itself be an empty non-terminal, holding no
    /// record of its own because a name below it does. Codex review found this returning
    /// NXDOMAIN, the same defect the phase 04 file's "half a wildcard" argument warned against.
    #[test]
    fn a_wildcard_that_is_only_an_empty_non_terminal_still_answers_nodata() {
        let zone = with_line("x.* IN A 192.168.1.1").expect("a name below an unowned wildcard");
        assert_eq!(
            zone.look_up(&name("foo.home.arpa"), RecordType::A),
            Found::NoData,
            "*.home.arpa exists because x.*.home.arpa does, so it is a source of synthesis"
        );
        // The name actually below the wildcard is unaffected: an exact match, not a synthesis.
        let Found::Data(records) = zone.look_up(&name("x.*.home.arpa"), RecordType::A) else {
            panic!("x.*.home.arpa is a literal name with its own record");
        };
        assert_eq!(records[0].rdata, RData::A("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn a_closer_empty_non_terminal_blocks_a_wildcard_above_it() {
        let zone = read(&format!(
            "{HOME}* IN A 192.168.1.200\nlight.kitchen.iot IN A 192.168.1.30\n"
        ))
        .expect("a wildcard beside a name three labels deep");
        // The closest encloser of `other.kitchen.iot.home.arpa` is `kitchen.iot.home.arpa`, an
        // empty non-terminal, not the apex. `*.home.arpa` is not that encloser's own wildcard,
        // so RFC 4592 says the name does not exist, even though a wildcard exists higher up.
        assert_eq!(
            zone.look_up(&name("other.kitchen.iot.home.arpa"), RecordType::A),
            Found::Missing,
            "the wildcard at the apex does not reach past a closer name"
        );
        // A name whose closest encloser really is the apex still gets the wildcard.
        let Found::Made(records) = zone.look_up(&name("elsewhere.home.arpa"), RecordType::A) else {
            panic!("the apex is the closest encloser here, and it holds the wildcard");
        };
        assert_eq!(records[0].rdata, RData::A("192.168.1.200".parse().unwrap()));
    }

    #[test]
    fn a_wildcard_can_hold_a_cname() {
        let zone = with_line("*.iot IN CNAME nas").expect("a wildcard alias compiles");
        let Found::MadeAlias(record) = zone.look_up(&name("bulb.iot.home.arpa"), RecordType::A)
        else {
            panic!("the wildcard's CNAME is the alias to follow");
        };
        assert_eq!(
            record.name,
            name("bulb.iot.home.arpa"),
            "not *.iot.home.arpa"
        );
        assert_eq!(record.rdata, RData::Cname(name("nas.home.arpa")));
    }

    #[test]
    fn the_wildcard_name_itself_is_an_ordinary_name() {
        let zone = with_line("*.iot IN A 192.168.1.99").expect("a wildcard owner compiles");
        let Found::Data(records) = zone.look_up(&name("*.iot.home.arpa"), RecordType::A) else {
            panic!("a literal query for the wildcard name is an exact match, not a synthesis");
        };
        assert_eq!(records[0].name, name("*.iot.home.arpa"));
    }

    #[test]
    fn a_cname_question_is_answered_with_the_cname() {
        let zone = home();
        let Found::Data(records) = zone.look_up(&name("files.home.arpa"), RecordType::CNAME) else {
            panic!("the alias itself is what was asked for");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].rdata, RData::Cname(name("nas.home.arpa")));
    }

    #[test]
    fn another_type_at_an_alias_is_the_alias_to_follow() {
        let zone = home();
        let Found::Alias(record) = zone.look_up(&name("files.home.arpa"), RecordType::A) else {
            panic!("an A question at an alias gives the alias");
        };
        assert_eq!(record.rdata, RData::Cname(name("nas.home.arpa")));
    }

    #[test]
    fn any_answers_with_everything_the_name_holds() {
        let zone = home();
        let Found::Data(records) = zone.look_up(&name("nas.home.arpa"), RecordType::ANY) else {
            panic!("ANY answers with what is there");
        };
        assert_eq!(records.len(), 2, "the A record and the AAAA record");

        let Found::Data(records) = zone.look_up(&name("files.home.arpa"), RecordType::ANY) else {
            panic!("ANY at an alias answers with the alias");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record_type(), RecordType::CNAME);
    }

    #[test]
    fn the_negative_lifetime_is_the_smaller_of_the_two_numbers() {
        // The SOA's own TTL is 60 and its minimum is 300.
        let zone = read("$TTL 300\n@ 60 IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n")
            .expect("a SOA with a lifetime of its own");
        assert_eq!(zone.negative_soa().ttl.seconds(), 60);

        // And the other way round: a minimum of 30 under a TTL of 300.
        let zone = read("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 30 )\n@ IN NS ns\n")
            .expect("a SOA with a small minimum");
        assert_eq!(zone.negative_soa().ttl.seconds(), 30);
        assert_eq!(zone.negative_soa().name, name("home.arpa"));
        assert!(matches!(zone.negative_soa().rdata, RData::Soa(_)));
    }

    #[test]
    fn a_zone_without_a_soa_is_not_a_zone() {
        let refused = read("$TTL 300\nnas IN A 192.168.1.10\n").expect_err("no SOA");
        assert!(matches!(refused, ZoneError::NoSoa { .. }), "{refused}");
        assert!(refused.to_string().contains("home.arpa"), "{refused}");
    }

    #[test]
    fn a_soa_below_the_apex_is_refused() {
        let refused = with_line("iot IN SOA ns admin ( 1 3600 600 604800 300 )")
            .expect_err("a second zone inside the first");
        assert!(matches!(refused, ZoneError::SoaPlace { .. }), "{refused}");
    }

    #[test]
    fn two_soa_records_are_refused() {
        let refused = with_line("@ IN SOA ns admin ( 2 3600 600 604800 300 )")
            .expect_err("two answers to what the zone is");
        assert!(
            matches!(refused, ZoneError::TwoSoa { found: 2, .. }),
            "{refused}"
        );
    }

    /// The zone of the feature file with `lines` added, built through `compile`. `extra` holds
    /// records that a test builds in code rather than writes as a line.
    fn compiled(lines: &str, extra: Vec<Record<'static>>) -> Result<Zone, ZoneError> {
        let apex = name("home.arpa");
        let file = master::read(&format!("{HOME}{lines}"), &apex).expect("lines that read");
        let mut records = file.records;
        records.extend(extra);
        Zone::compile(id("home-arpa"), apex, records, file.anames)
    }

    /// One record from the text of its data, built in code beside the master file.
    fn record(owner: &str, rtype: RecordType, data: &str) -> Record<'static> {
        let words: Vec<dns_proto::text::Word> = data
            .split(' ')
            .map(|word| dns_proto::text::Word::new(word, false))
            .collect();
        let rdata = RData::from_text(rtype, &words, &name("home.arpa")).expect("data that reads");
        Record::new(
            name(owner),
            dns_proto::Class::IN,
            Ttl::new(300).unwrap(),
            rdata,
        )
    }

    /// Two cuts, one with its own server below it and one that names the server of the other.
    const CUTS: &str = "\
lab        IN NS ns.lab
lab        IN NS ns.iot
lab        IN NS ns
ns.lab     IN A  192.168.5.2
ns.lab     IN AAAA 2001:db8::5:2
iot        IN NS ns.iot
ns.iot     IN A  192.168.6.2
";

    fn addresses<'r>(records: impl Iterator<Item = &'r Record<'static>>) -> Vec<String> {
        records
            .map(|record| format!("{} {}", record.name, record.rdata))
            .collect()
    }

    #[test]
    fn a_cut_holds_its_ns_set_its_ds_set_and_its_glue() {
        let ds = record(
            "lab.home.arpa",
            RecordType::DS,
            "60485 8 2 3E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566",
        );
        let zone = compiled(CUTS, vec![ds.clone()]).expect("a zone with two cuts");
        let lab = &zone.cuts[&key_of(&name("lab.home.arpa"))];
        assert_eq!(lab.name(), &name("lab.home.arpa"));
        assert_eq!(lab.ns().len(), 3);
        assert_eq!(lab.ds(), [ds]);
        assert_eq!(
            addresses(lab.glue()),
            [
                "ns.lab.home.arpa. 192.168.5.2",
                "ns.lab.home.arpa. 2001:db8::5:2"
            ]
        );
        // `ns.home.arpa` is data of this zone, so it is no glue. `ns.iot` sits below the other cut.
        assert_eq!(
            addresses(lab.sibling_glue()),
            ["ns.iot.home.arpa. 192.168.6.2"]
        );
        let iot = &zone.cuts[&key_of(&name("iot.home.arpa"))];
        assert_eq!(addresses(iot.glue()), ["ns.iot.home.arpa. 192.168.6.2"]);
        assert_eq!(iot.sibling_glue().count(), 0);
        // One set of glue for `ns.iot`, which both cuts share rather than copy.
        assert!(Arc::ptr_eq(&lab.sibling[0], &iot.in_domain[0]));
        assert!(iot.ds().is_empty());
    }

    /// Two zones compiled from one file are equal, and a change to one glue address makes them
    /// differ. The cuts compare the glue by owner, and the zone compares the glue itself.
    #[test]
    fn a_zone_with_cuts_compares_its_glue_once() {
        let zone = compiled(CUTS, Vec::new()).expect("a zone with two cuts");
        assert_eq!(zone, compiled(CUTS, Vec::new()).expect("the same zone"));
        let moved = CUTS.replace("192.168.6.2", "192.168.6.3");
        let other = compiled(&moved, Vec::new()).expect("one glue address moved");
        assert_eq!(
            zone.cuts[&key_of(&name("lab.home.arpa"))],
            other.cuts[&key_of(&name("lab.home.arpa"))],
            "the cuts name the same owners"
        );
        assert_ne!(zone, other);
    }

    /// A name at or below a cut is not data of this zone, and each record is held once.
    #[test]
    fn the_records_of_a_cut_are_not_data_of_the_zone() {
        let zone = compiled(CUTS, Vec::new()).expect("a zone with two cuts");
        for owner in ["lab.home.arpa", "ns.lab.home.arpa", "ns.iot.home.arpa"] {
            assert!(zone.held(&name(owner)).is_none(), "{owner}");
            assert!(
                !zone.empty.contains(&key_of(&name(owner))),
                "{owner} is no empty non-terminal"
            );
        }
        let lines = master::read(&format!("{HOME}{CUTS}"), &name("home.arpa"))
            .unwrap()
            .records;
        assert_eq!(zone.records(), lines.len());
        let mut held: Vec<String> = zone.holds().map(ToString::to_string).collect();
        let mut written: Vec<String> = lines.iter().map(ToString::to_string).collect();
        held.sort();
        written.sort();
        assert_eq!(held, written);
    }

    /// The names above a cut exist, so a question for one is NODATA rather than NXDOMAIN, as RFC
    /// 4592 and BIND have it. NXDOMAIN tells a resolver that follows RFC 8020 that the cut is gone.
    #[test]
    fn the_names_above_a_cut_exist() {
        let zone =
            compiled("a.b IN NS ns.a.b\nns.a.b IN A 192.168.7.2\n", Vec::new()).expect("a cut");
        assert_eq!(
            zone.look_up(&name("b.home.arpa"), RecordType::A),
            Found::NoData
        );
    }

    /// The owner of a cut is an existing name, so a wildcard above it does not cover a name below
    /// it.
    #[test]
    fn the_owner_of_a_cut_is_the_closest_encloser() {
        let zone = compiled(&format!("{CUTS}* IN TXT \"any\"\n"), Vec::new()).expect("a cut");
        assert!(matches!(
            zone.wildcard_source(&name("www.lab.home.arpa")),
            WildcardSource::None
        ));
        assert!(matches!(
            zone.wildcard_source(&name("other.home.arpa")),
            WildcardSource::Data(_)
        ));
        let lab = &zone.cuts[&key_of(&name("lab.home.arpa"))];
        assert_eq!(
            zone.look_up(&name("lab.home.arpa"), RecordType::TXT),
            Found::Referral(lab)
        );
        assert_eq!(
            zone.look_up(&name("www.lab.home.arpa"), RecordType::TXT),
            Found::Referral(lab)
        );
    }

    /// A SHA-256 digest of the right length, for a DS record that passes.
    const SHA256: &str = "3E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566";

    fn refusal(lines: &str, extra: Vec<Record<'static>>) -> ZoneError {
        compiled(lines, extra).expect_err("a zone this test expects refused")
    }

    #[test]
    fn a_cut_that_no_resolver_can_follow_is_refused() {
        let refused = refusal("sub IN NS ns1.sub\nsub IN NS ns2.sub\n", Vec::new());
        let ZoneError::NoGlue { cut, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(cut, &name("sub.home.arpa"));
    }

    /// Two cuts whose servers sit below each other, with no glue, are a loop that no resolver
    /// leaves (RFC 9471 section 2.3). Glue at one end, or a server outside the zone at the end of
    /// the chain, opens it.
    #[test]
    fn a_loop_of_sibling_cuts_without_glue_is_refused() {
        let loop_of_two = "a IN NS ns.b\nb IN NS ns.a\n";
        let refused = refusal(loop_of_two, Vec::new());
        let ZoneError::NoGlue { cut, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(
            cut,
            &name("a.home.arpa"),
            "the first cut in the order of the keys"
        );
        // A server inside its own cut does not open the loop either.
        assert!(matches!(
            refusal("a IN NS ns.b\na IN NS ns.a\nb IN NS ns.a\n", Vec::new()),
            ZoneError::NoGlue { .. }
        ));
        let zone = compiled(&format!("{loop_of_two}ns.a IN A 192.168.9.1\n"), Vec::new())
            .expect("glue at one end");
        assert!(zone.warnings().is_empty());
        let zone = compiled("a IN NS ns.b\nb IN NS ns.example.org.\n", Vec::new())
            .expect("a chain that ends outside the zone");
        assert!(zone.warnings().is_empty());
    }

    #[test]
    fn a_cut_is_found_at_its_owner_alone() {
        let zone = compiled(CUTS, Vec::new()).expect("cuts");
        assert!(zone.cut_at(&name("lab.home.arpa")).is_some());
        assert!(zone.cut_at(&name("www.lab.home.arpa")).is_none());
        assert!(zone.cut_at(&name("home.arpa")).is_none());
        assert!(home().cut_at(&name("lab.home.arpa")).is_none());
    }

    /// A name at a cut or below it gets the referral, the glue owner too, and a wildcard above the
    /// cut does not cross it (RFC 4592 section 2.2). The DS question at the cut is data of this
    /// zone.
    #[test]
    fn a_name_at_or_below_a_cut_gets_the_referral() {
        let ds = record(
            "lab.home.arpa",
            RecordType::DS,
            &format!("60485 8 2 {SHA256}"),
        );
        let zone = compiled(&format!("{CUTS}* IN A 192.0.2.1\n"), vec![ds.clone()]).expect("cuts");
        let lab = &zone.cuts[&key_of(&name("lab.home.arpa"))];
        for (owner, rtype) in [
            ("lab.home.arpa", RecordType::NS),
            ("lab.home.arpa", RecordType::A),
            ("lab.home.arpa", RecordType::ANY),
            ("ns.lab.home.arpa", RecordType::A),
            ("deep.www.lab.home.arpa", RecordType::A),
        ] {
            assert_eq!(
                zone.look_up(&name(owner), rtype),
                Found::Referral(lab),
                "{owner}"
            );
        }
        assert_eq!(
            zone.look_up(&name("lab.home.arpa"), RecordType::DS),
            Found::Data(&[ds][..])
        );
        // No DS set at the other cut, so the DS question there is NODATA.
        assert_eq!(
            zone.look_up(&name("iot.home.arpa"), RecordType::DS),
            Found::NoData
        );
        // Below a cut, the DS question is the zone below's.
        assert!(matches!(
            zone.look_up(&name("x.lab.home.arpa"), RecordType::DS),
            Found::Referral(_)
        ));
        // The wildcard still answers outside the cuts.
        assert!(matches!(
            zone.look_up(&name("other.home.arpa"), RecordType::A),
            Found::Made(_)
        ));
    }

    /// A DNAME maps a name below its owner into a CNAME with the DNAME's lifetime (RFC 6672
    /// section 3.1), and the owner answers as any other name.
    #[test]
    fn a_name_below_a_dname_owner_is_rewritten() {
        let mapping = dname("old.home.arpa", "home.example.");
        let zone = compiled("", vec![mapping.clone()]).expect("a DNAME");
        let Found::Rewritten {
            dname: found,
            alias,
        } = zone.look_up(&name("Nas.old.home.arpa"), RecordType::A)
        else {
            panic!("a rewrite");
        };
        assert_eq!(found, &mapping);
        // Exact, because `Name` compares without case, and the answer keeps the case of the
        // question.
        assert!(
            alias.name.eq_exact(&name("Nas.old.home.arpa")),
            "{}",
            alias.name
        );
        assert_eq!(alias.ttl, mapping.ttl);
        assert_eq!(alias.class, mapping.class);
        let RData::Cname(target) = &alias.rdata else {
            panic!("a CNAME");
        };
        assert!(target.eq_exact(&name("Nas.home.example")), "{target}");
        assert_eq!(
            zone.look_up(&name("old.home.arpa"), RecordType::DNAME),
            Found::Data(&[mapping][..])
        );
        assert_eq!(
            zone.look_up(&name("old.home.arpa"), RecordType::A),
            Found::NoData
        );
    }

    /// A DNAME at the apex maps every name below it, and the apex answers its own records.
    #[test]
    fn a_dname_at_the_apex_maps_every_name_below_it() {
        let zone = zone_at("home.arpa", vec![dname("home.arpa", "home.example.")]);
        assert!(matches!(
            zone.look_up(&name("nas.home.arpa"), RecordType::A),
            Found::Rewritten { .. }
        ));
        assert!(matches!(
            zone.look_up(&name("home.arpa"), RecordType::SOA),
            Found::Data(_)
        ));
    }

    /// A mapping longer than a name can be is YXDOMAIN (RFC 6672 section 2.2).
    #[test]
    fn a_mapping_past_255_octets_is_too_long() {
        let target = format!(
            "{}.{}.{}.{}.example.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(40)
        );
        let mapping = dname("old.home.arpa", &target);
        let zone = compiled("", vec![mapping.clone()]).expect("a long target");
        let query = format!("{}.old.home.arpa", "x".repeat(20));
        assert_eq!(
            zone.look_up(&name(&query), RecordType::A),
            Found::TooLong(&mapping)
        );
        assert!(matches!(
            zone.look_up(&name("x.old.home.arpa"), RecordType::A),
            Found::Rewritten { .. }
        ));
    }

    /// A server inside the cut with no address, beside a server outside it, is a warning.
    #[test]
    fn a_server_without_glue_beside_a_reachable_one_is_a_warning() {
        let zone = compiled("sub IN NS ns1.sub\nsub IN NS ns.example.org.\n", Vec::new())
            .expect("a cut a resolver can follow");
        assert_eq!(
            zone.warnings(),
            [ZoneWarning::Unreachable {
                id: id("home-arpa"),
                cut: name("sub.home.arpa"),
                server: name("ns1.sub.home.arpa"),
            }]
        );
        assert!(home().warnings().is_empty());
    }

    /// An SVCB or HTTPS record in AliasMode with keys is served with them, and is a warning (RFC
    /// 9460 section 2.4.2). One in ServiceMode, or in AliasMode with no keys, is none.
    #[test]
    fn an_alias_mode_record_with_keys_is_a_warning() {
        let zone = compiled(
            "www IN HTTPS 0 cdn.example.net. alpn=h2\n\
             @ IN HTTPS 1 . alpn=h2\n\
             svc IN SVCB 0 svc.example.net.\n\
             _8443._foo IN SVCB 0 svc.example.net. port=8443\n",
            Vec::new(),
        )
        .expect("records that a client reads");
        let mut warned: Vec<String> = zone.warnings().iter().map(ToString::to_string).collect();
        warned.sort();
        assert_eq!(
            warned,
            [
                "zone home-arpa holds a HTTPS record at www.home.arpa. in AliasMode with keys. A \
                 client ignores the keys of a record with priority 0",
                "zone home-arpa holds a SVCB record at _8443._foo.home.arpa. in AliasMode with \
                 keys. A client ignores the keys of a record with priority 0",
            ]
        );
        let Found::Data(records) = zone.look_up(&name("www.home.arpa"), RecordType::HTTPS) else {
            panic!("the record is served");
        };
        assert!(matches!(&records[0].rdata, RData::Https(binding) if binding.params().len() == 1));
    }

    /// A server named by its own cut gets its glue, at the owner of the cut itself.
    #[test]
    fn a_server_at_its_own_cut_gets_its_glue() {
        let zone = compiled("sub IN NS sub\nsub IN A 192.168.8.2\n", Vec::new())
            .expect("a cut that is its own server");
        let cut = &zone.cuts[&key_of(&name("sub.home.arpa"))];
        assert_eq!(addresses(cut.glue()), ["sub.home.arpa. 192.168.8.2"]);
        assert!(zone.warnings().is_empty());
    }

    #[test]
    fn data_below_a_dname_owner_is_refused() {
        let dname = || record("old.home.arpa", RecordType::DNAME, "home.example.");
        for lines in [
            "x.old IN A 192.168.9.1\n",
            "x.old IN NS ns.example.org.\n",
            "a.b.old IN TXT \"x\"\n",
        ] {
            let refused = refusal(lines, vec![dname()]);
            let ZoneError::BelowDname { dname: owner, .. } = &refused else {
                panic!("{lines}: {refused}");
            };
            assert_eq!(owner, &name("old.home.arpa"));
        }
        // At the apex, a DNAME maps every name below it, so the names of the zone go.
        let apex = record("home.arpa", RecordType::DNAME, "home.example.");
        assert!(matches!(
            refusal("", vec![apex]),
            ZoneError::BelowDname { .. }
        ));
    }

    #[test]
    fn a_name_holds_one_dname_and_no_alias_beside_it() {
        let one = record("old.home.arpa", RecordType::DNAME, "home.example.");
        let two = record("old.home.arpa", RecordType::DNAME, "home.test.");
        assert!(matches!(
            refusal("", vec![one.clone(), two]),
            ZoneError::TwoDnames { .. }
        ));
        assert!(matches!(
            refusal("old IN CNAME nas\n", vec![one]),
            ZoneError::DnameAtAlias { .. }
        ));
    }

    #[test]
    fn a_dname_at_a_cut_or_a_wildcard_is_refused() {
        let at_cut = record("lab.home.arpa", RecordType::DNAME, "home.example.");
        assert!(matches!(
            refusal(CUTS, vec![at_cut]),
            ZoneError::DnameAtCut { .. }
        ));
        let wildcard = record("*.w.home.arpa", RecordType::DNAME, "home.example.");
        assert!(matches!(
            refusal("", vec![wildcard]),
            ZoneError::WildcardDname { .. }
        ));
    }

    #[test]
    fn a_wildcard_cannot_be_a_cut() {
        assert!(matches!(
            refusal("*.w IN NS ns.example.org.\n", Vec::new()),
            ZoneError::WildcardCut {
                rtype: RecordType::NS,
                ..
            }
        ));
        let ds = record("*.w.home.arpa", RecordType::DS, &format!("1 8 2 {SHA256}"));
        assert!(matches!(
            refusal("", vec![ds]),
            ZoneError::WildcardCut {
                rtype: RecordType::DS,
                ..
            }
        ));
    }

    /// A DS set belongs at a cut. At the apex, it belongs to the parent zone.
    #[test]
    fn a_ds_record_away_from_a_cut_is_refused() {
        for owner in ["home.arpa", "nas.home.arpa"] {
            let ds = record(owner, RecordType::DS, &format!("1 8 2 {SHA256}"));
            let refused = refusal("", vec![ds]);
            let ZoneError::DsPlace { name: at, .. } = &refused else {
                panic!("{owner}: {refused}");
            };
            assert_eq!(at, &name(owner));
        }
    }

    /// A digest of the wrong length for its type, and an empty one. A type that fixes no length
    /// takes any digest.
    #[test]
    fn a_ds_digest_of_the_wrong_length_is_refused() {
        for digest in [&SHA256[2..], ""] {
            let ds = record(
                "lab.home.arpa",
                RecordType::DS,
                format!("1 8 2 {digest}").trim_end(),
            );
            let refused = refusal(CUTS, vec![ds]);
            let ZoneError::DsDigestLength {
                bytes, expected, ..
            } = &refused
            else {
                panic!("{digest}: {refused}");
            };
            assert_eq!((*bytes, *expected), (digest.len() / 2, 32));
        }
        let other = record("lab.home.arpa", RecordType::DS, "1 8 200 0A0B");
        assert!(compiled(CUTS, vec![other]).is_ok());
    }

    /// The zone alone, as `tadoru config validate` reads one, and the set of that one zone refuse
    /// the same target with the same refusal.
    fn refused_alone_and_in_the_set(lines: &str, extra: Vec<Record<'static>>) -> ZoneError {
        let zone = compiled(lines, extra).expect("a zone that compiles");
        let alone = zone.check_targets().expect_err(lines);
        let set = Zones::new(vec![zone], Served::Upstream).expect_err(lines);
        assert_eq!(alone, set, "{lines}");
        alone
    }

    /// An NS, MX, SRV or PTR target that is an alias is refused (RFC 2181 sections 10.2 and 10.3),
    /// whether a CNAME owns it or a wildcard CNAME covers it, in the zone of the record and in
    /// another zone of the set. A target outside the set is not checked.
    #[test]
    fn a_target_that_is_an_alias_is_refused() {
        for (lines, owner, rtype, target) in [
            (
                "@ IN MX 10 files\n",
                "home.arpa",
                RecordType::MX,
                "files.home.arpa",
            ),
            (
                "_sip._udp IN SRV 0 5 5060 files\n",
                "_sip._udp.home.arpa",
                RecordType::SRV,
                "files.home.arpa",
            ),
            (
                "sub IN NS files\n",
                "sub.home.arpa",
                RecordType::NS,
                "files.home.arpa",
            ),
            (
                "p IN PTR files\n",
                "p.home.arpa",
                RecordType::PTR,
                "files.home.arpa",
            ),
            (
                "*.w IN CNAME nas\n@ IN MX 10 mail.w\n",
                "home.arpa",
                RecordType::MX,
                "mail.w.home.arpa",
            ),
        ] {
            assert_eq!(
                refused_alone_and_in_the_set(lines, Vec::new()),
                ZoneError::TargetIsAlias {
                    id: id("home-arpa"),
                    name: name(owner),
                    rtype,
                    target: name(target),
                },
                "{lines}"
            );
        }
        for lines in [
            "@ IN MX 10 nas\n",
            "@ IN MX 10 mx.example.org.\n",
            "@ IN MX 0 .\n",
            // A real name beats the wildcard above it.
            "*.w IN CNAME nas\nmail.w IN A 192.168.1.9\n@ IN MX 10 mail.w\n",
        ] {
            let zone = compiled(lines, Vec::new()).expect(lines);
            assert!(zone.check_targets().is_ok(), "{lines}");
            assert!(Zones::new(vec![zone], Served::Upstream).is_ok(), "{lines}");
        }

        // The alias in another zone of the set.
        let home = compiled("@ IN MX 10 mail.example.test.\n", Vec::new()).expect("home");
        assert!(
            home.check_targets().is_ok(),
            "a target outside the zone alone"
        );
        let other = Zone::read(
            id("example-test"),
            name("example.test"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             mail IN CNAME mx.example.org.\n",
        )
        .expect("a zone with an alias");
        let refused = Zones::new(vec![home, other], Served::Upstream).expect_err("an alias");
        assert!(
            matches!(&refused, ZoneError::TargetIsAlias { target, .. } if *target == name("mail.example.test")),
            "{refused}"
        );

        // A deeper zone of the set holds the target, so the set reads, and the zone alone does
        // not.
        let home = compiled(
            "@ IN MX 10 host.iot.home.arpa.\nhost.iot IN CNAME nas\n",
            Vec::new(),
        )
        .expect("home");
        assert!(home.check_targets().is_err());
        let iot = Zone::read(
            id("iot"),
            name("iot.home.arpa"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             host IN A 192.168.1.20\n",
        )
        .expect("a deeper zone");
        assert!(Zones::new(vec![home, iot], Served::Upstream).is_ok());

        // A record whose owner a deeper zone of the set answers for is never served, so its target
        // is not checked.
        let home = compiled("x.iot IN MX 10 files\n", Vec::new()).expect("home");
        assert!(home.check_targets().is_err());
        let iot = Zone::read(
            id("iot"),
            name("iot.home.arpa"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             x IN MX 10 mx.example.org.\n",
        )
        .expect("a deeper zone");
        assert!(Zones::new(vec![home, iot], Served::Upstream).is_ok());

        // A built-in zone that an operator's zone above it shadows is not checked: its own NS
        // target would read the operator's alias.
        let reverse = Zone::read(
            id("in-addr"),
            name("in-addr.arpa"),
            "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.home.arpa.\n10 IN CNAME ns.home.arpa.\n",
        )
        .expect("an operator's zone above a built-in one");
        assert!(Zones::new(vec![reverse], Served::Locally).is_ok());
    }

    /// The owners of a zone with ANAME records, each as its name, its lifetime and its targets.
    fn aname_owners(zone: &Zone) -> Vec<(String, u32, Vec<String>)> {
        zone.anames()
            .into_iter()
            .map(|owner| {
                (
                    owner.name().to_string(),
                    owner.ttl().seconds(),
                    owner.targets().iter().map(ToString::to_string).collect(),
                )
            })
            .collect()
    }

    /// The ANAME records of one name read as one set, apart from the records: the smallest lifetime,
    /// and each target once in the order of the file. A name that holds an ANAME alone is a name of
    /// the zone, and so is each empty name above it.
    #[test]
    fn an_aname_reads_apart_from_the_records() {
        let zone = compiled(
            "@ IN ANAME lb.example.net.\n@ 60 IN ANAME lb2.example.net.\n\
             @ IN ANAME LB.example.net.\n*.w IN ANAME lb.example.net.\n",
            Vec::new(),
        )
        .expect("a zone with ANAME records");
        assert_eq!(zone.records(), home().records());
        assert_eq!(
            aname_owners(&zone),
            vec![
                (
                    String::from("*.w.home.arpa."),
                    300,
                    vec![String::from("lb.example.net.")]
                ),
                (
                    String::from("home.arpa."),
                    60,
                    vec![
                        String::from("lb.example.net."),
                        String::from("lb2.example.net.")
                    ]
                ),
            ]
        );
        // `*.w` and the empty name `w` above it.
        assert_eq!(zone.names(), home().names() + 2);
        assert_eq!(
            zone.look_up(&name("w.home.arpa"), RecordType::A),
            Found::NoData
        );
        assert_eq!(
            zone.look_up(&name("*.w.home.arpa"), RecordType::MX),
            Found::NoData
        );
        assert!(zone.check_targets().is_ok());
        assert!(Zones::new(vec![zone], Served::Upstream).is_ok());
    }

    /// An A, AAAA or ANY question at an ANAME owner reads the set of the owner, and every other
    /// type reads the zone. ANY carries the other records of the owner, and an owner of an ANAME
    /// alone carries none. A DNAME at the owner maps the names below it, not the owner.
    #[test]
    fn an_address_question_at_an_aname_owner_reads_its_set() {
        let dname = record("old.home.arpa", RecordType::DNAME, "home.example.");
        let zone = compiled(
            "@ IN ANAME lb.example.net.\nalone IN ANAME lb.example.net.\n\
             old IN ANAME lb.example.net.\n",
            vec![dname],
        )
        .expect("a zone with ANAME owners");
        let apex = name("home.arpa");
        let held = zone.held(&apex).expect("the apex").records.clone();
        for (asked, rtype, data) in [
            ("home.arpa", RecordType::A, Vec::new()),
            ("home.arpa", RecordType::AAAA, Vec::new()),
            ("home.arpa", RecordType::ANY, held),
            ("alone.home.arpa", RecordType::A, Vec::new()),
            ("alone.home.arpa", RecordType::ANY, Vec::new()),
            ("old.home.arpa", RecordType::AAAA, Vec::new()),
        ] {
            let owner = name(asked);
            assert_eq!(
                zone.look_up(&owner, rtype),
                Found::Flattened {
                    owner: &owner,
                    data: Cow::Owned(data),
                },
                "{rtype} at {asked}"
            );
        }
        assert!(matches!(
            zone.look_up(&apex, RecordType::SOA),
            Found::Data(_)
        ));
        assert_eq!(
            zone.look_up(&name("alone.home.arpa"), RecordType::MX),
            Found::NoData
        );
        assert!(matches!(
            zone.look_up(&name("x.old.home.arpa"), RecordType::A),
            Found::Rewritten { .. }
        ));
    }

    /// A name that a wildcard owner of an ANAME covers reads the set of the wildcard owner. ANY
    /// carries the other records of the wildcard, named for the name that was asked for, and every
    /// other type answers as a wildcard does. A name that exists answers for itself.
    #[test]
    fn a_name_under_a_wildcard_aname_reads_the_set_of_the_wildcard() {
        let zone = compiled(
            "*.w IN ANAME lb.example.net.\n*.w IN MX 10 nas\nb.w IN A 192.168.1.9\n\
             *.v IN ANAME lb.example.net.\n",
            Vec::new(),
        )
        .expect("a zone with wildcard ANAME owners");
        let asked = name("a.w.home.arpa");
        let wildcard = name("*.w.home.arpa");
        let mx = Record::new(
            asked.clone(),
            dns_proto::Class::IN,
            Ttl::new(300).expect("a lifetime"),
            RData::Mx {
                preference: 10,
                exchange: name("nas.home.arpa"),
            },
        );
        assert_eq!(
            zone.look_up(&asked, RecordType::A),
            Found::Flattened {
                owner: &wildcard,
                data: Cow::Owned(Vec::new()),
            }
        );
        assert_eq!(
            zone.look_up(&asked, RecordType::ANY),
            Found::Flattened {
                owner: &wildcard,
                data: Cow::Owned(vec![mx.clone()]),
            }
        );
        assert_eq!(zone.look_up(&asked, RecordType::MX), Found::Made(vec![mx]));
        assert_eq!(zone.look_up(&asked, RecordType::TXT), Found::NoData);
        assert!(matches!(
            zone.look_up(&name("b.w.home.arpa"), RecordType::A),
            Found::Data(_)
        ));
        let under = name("x.y.v.home.arpa");
        assert_eq!(
            zone.look_up(&under, RecordType::AAAA),
            Found::Flattened {
                owner: &name("*.v.home.arpa"),
                data: Cow::Owned(Vec::new()),
            }
        );
        assert_eq!(zone.look_up(&under, RecordType::MX), Found::NoData);
    }

    /// An ANAME where the zone cannot hold one is refused: beside an address or an alias, at or
    /// below a cut, below a DNAME owner, and past eight records at one name. An ANAME at a DNAME
    /// owner and one beside other data reads.
    #[test]
    fn an_aname_where_the_zone_cannot_hold_one_is_refused() {
        let dname = || record("old.home.arpa", RecordType::DNAME, "home.example.");
        let nine: String = (1..=9)
            .map(|at| format!("many IN ANAME lb{at}.example.net.\n"))
            .collect();
        let doubled: String = (1..=8)
            .map(|at| format!("many IN ANAME lb{at}.example.net.\n"))
            .chain([String::from("many IN ANAME lb1.example.net.\n")])
            .collect();
        for (lines, extra, owner) in [
            ("nas IN ANAME lb.example.net.\n", Vec::new(), "nas"),
            (
                "v6 IN AAAA 2001:db8::1\nv6 IN ANAME lb.example.net.\n",
                Vec::new(),
                "v6",
            ),
            ("files IN ANAME lb.example.net.\n", Vec::new(), "files"),
            (
                "*.w IN A 192.168.1.9\n*.w IN ANAME lb.example.net.\n",
                Vec::new(),
                "*.w",
            ),
            (
                &format!("{CUTS}lab IN ANAME lb.example.net.\n"),
                Vec::new(),
                "lab",
            ),
            (
                &format!("{CUTS}www.lab IN ANAME lb.example.net.\n"),
                Vec::new(),
                "www.lab",
            ),
            ("x.old IN ANAME lb.example.net.\n", vec![dname()], "x.old"),
            (&nine, Vec::new(), "many"),
            (&doubled, Vec::new(), "many"),
        ] {
            let refused = refusal(lines, extra);
            assert!(
                matches!(&refused, ZoneError::AnamePlace { name: found, .. }
                    if *found == name(&format!("{owner}.home.arpa"))),
                "{lines}: {refused}"
            );
        }
        let eight: String = (1..=8)
            .map(|at| format!("many IN ANAME lb{at}.example.net.\n"))
            .collect();
        for (lines, extra) in [
            ("old IN ANAME lb.example.net.\n", vec![dname()]),
            ("@ IN ANAME lb.example.net.\n@ IN MX 10 nas\n", Vec::new()),
            (eight.as_str(), Vec::new()),
        ] {
            assert!(compiled(lines, extra).is_ok(), "{lines}");
        }
        // Eight records with one target twice: the limit counts the records, and the set holds
        // the target once.
        let twice: String = (1..=7)
            .map(|at| format!("many IN ANAME lb{at}.example.net.\n"))
            .chain([String::from("many IN ANAME lb1.example.net.\n")])
            .collect();
        let zone = compiled(&twice, Vec::new()).expect("eight records");
        assert_eq!(zone.anames()[0].targets().len(), 7);
        assert!(matches!(
            refusal("lb.example.net. IN ANAME lb2.example.net.\n", Vec::new()),
            ZoneError::Outside { .. }
        ));
    }

    /// A target that leads to an ANAME owner is refused: another owner, a name that a wildcard
    /// owner covers, and an owner at the end of a CNAME or a DNAME. The zone alone and the set refuse
    /// it the same way.
    #[test]
    fn a_target_that_leads_to_an_aname_is_refused() {
        let dname = || record("old.home.arpa", RecordType::DNAME, "home.arpa.");
        for (lines, extra, owner, target) in [
            (
                "@ IN ANAME www\nwww IN ANAME lb.example.net.\n",
                Vec::new(),
                "home.arpa",
                "www.home.arpa",
            ),
            (
                "*.w IN ANAME foo.w\n",
                Vec::new(),
                "*.w.home.arpa",
                "foo.w.home.arpa",
            ),
            (
                "*.home.arpa. IN ANAME foo\n",
                Vec::new(),
                "*.home.arpa",
                "foo.home.arpa",
            ),
            (
                "@ IN ANAME web\nweb IN CNAME www\nwww IN ANAME lb.example.net.\n",
                Vec::new(),
                "home.arpa",
                "web.home.arpa",
            ),
            (
                "@ IN ANAME www.old\nwww IN ANAME lb.example.net.\n",
                vec![dname()],
                "home.arpa",
                "www.old.home.arpa",
            ),
        ] {
            assert_eq!(
                refused_alone_and_in_the_set(lines, extra),
                ZoneError::AnameToAname {
                    id: id("home-arpa"),
                    name: name(owner),
                    target: name(target),
                },
                "{lines}"
            );
        }
        for lines in [
            "@ IN ANAME nas\n",
            "@ IN ANAME files\n",
            "@ IN ANAME lb.example.net.\n",
            // A real name beats the wildcard above it, and so does an empty one.
            "*.w IN ANAME lb.example.net.\nfoo.w IN A 192.168.1.9\n@ IN ANAME foo.w\n",
            "*.w IN ANAME lb.example.net.\nx.foo.w IN A 192.168.1.9\n@ IN ANAME foo.w\n",
            // An empty name above an owner of an ANAME alone, under a wildcard owner.
            "*.home.arpa. IN ANAME lb.example.net.\nx.foo IN ANAME lb.example.net.\n@ IN ANAME foo\n",
        ] {
            let zone = compiled(lines, Vec::new()).expect(lines);
            assert!(zone.check_targets().is_ok(), "{lines}");
            assert!(Zones::new(vec![zone], Served::Upstream).is_ok(), "{lines}");
        }

        // An owner reached through a CNAME in another zone of the set.
        let home = compiled("@ IN ANAME web.example.test.\n", Vec::new()).expect("home");
        assert!(
            home.check_targets().is_ok(),
            "a target outside the zone alone"
        );
        let other = Zone::read(
            id("example-test"),
            name("example.test"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             web IN CNAME www.home.arpa.\n",
        )
        .expect("a zone with an alias");
        let www = compiled(
            "@ IN ANAME web.example.test.\nwww IN ANAME lb.example.net.\n",
            Vec::new(),
        )
        .expect("home with a second owner");
        assert_eq!(
            Zones::new(vec![www, other.clone()], Served::Upstream),
            Err(ZoneError::AnameToAname {
                id: id("home-arpa"),
                name: name("home.arpa"),
                target: name("web.example.test"),
            })
        );
        assert!(Zones::new(vec![home, other], Served::Upstream).is_ok());

        // An owner that a deeper zone of the set answers for is never flattened, so its target is
        // not checked.
        let home = compiled(
            "x.iot IN ANAME www\nwww IN ANAME lb.example.net.\n",
            Vec::new(),
        )
        .expect("home");
        assert!(home.check_targets().is_err());
        let iot = Zone::read(
            id("iot"),
            name("iot.home.arpa"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             x IN A 192.168.1.20\n",
        )
        .expect("a deeper zone");
        assert!(Zones::new(vec![home, iot], Served::Upstream).is_ok());
    }

    /// The zones of a set hold at most [`MAX_ANAME_OWNERS`] names with an ANAME together.
    #[test]
    fn the_names_with_an_aname_are_bounded_across_the_set() {
        let lines = |from: usize, to: usize| -> String {
            (from..to)
                .map(|at| format!("host{at} IN ANAME lb.example.net.\n"))
                .collect()
        };
        let half = MAX_ANAME_OWNERS / 2;
        let first = compiled(&lines(0, half), Vec::new()).expect("half the owners");
        let second = Zone::read(
            id("example-test"),
            name("example.test"),
            &format!(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n{}",
                lines(half, MAX_ANAME_OWNERS + 1)
            ),
        )
        .expect("the other half and one more");
        assert_eq!(
            Zones::new(vec![first.clone(), second.clone()], Served::Upstream),
            Err(ZoneError::TooManyAnameOwners {
                owners: MAX_ANAME_OWNERS + 1,
                limit: MAX_ANAME_OWNERS,
            })
        );
        // The owners of a stopped zone do not count, because it flattens nothing.
        let stopped = second.with_stopped(Arc::from("damaged"));
        assert!(Zones::new(vec![first.clone(), stopped], Served::Upstream).is_ok());
        let fits = Zone::read(
            id("example-test"),
            name("example.test"),
            &format!(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n{}",
                lines(half, MAX_ANAME_OWNERS)
            ),
        )
        .expect("the other half");
        assert!(Zones::new(vec![first, fits], Served::Upstream).is_ok());
    }

    /// Where the chain from an ANAME target leaves the zones of a set: at a name of no zone, at or
    /// below a cut, and nowhere where a zone ends it.
    #[test]
    fn the_exit_of_a_chain_is_where_it_leaves_the_zones() {
        let zones = Zones::new(
            vec![
                compiled(
                    &format!(
                        "{CUTS}out IN CNAME lb.example.net.\ndown IN CNAME www.lab\n\
                         gone IN CNAME none\n"
                    ),
                    Vec::new(),
                )
                .expect("home"),
            ],
            Served::Upstream,
        )
        .expect("a set");
        for (asked, exit) in [
            ("lb.example.net", Some("lb.example.net")),
            ("out.home.arpa", Some("lb.example.net")),
            ("lab.home.arpa", Some("lab.home.arpa")),
            ("down.home.arpa", Some("www.lab.home.arpa")),
            ("nas.home.arpa", None),
            ("gone.home.arpa", None),
            ("none.home.arpa", None),
        ] {
            assert_eq!(zones.exit(&name(asked)), exit.map(name), "{asked}");
        }
    }

    /// A chain that enters a stopped zone ends there, whether its files end it, delegate the name,
    /// map it with a DNAME or lead out of the zones. The same names leave where the zone is served.
    /// A served child under a stopped parent still answers, and a stopped child ends the chain.
    #[test]
    fn the_exit_ends_in_a_stopped_zone() {
        let home = compiled(
            &format!("{CUTS}out IN CNAME www.example.test.\nold IN DNAME lab.example.test.\n"),
            Vec::new(),
        )
        .expect("home");
        let zone = |zone: &str, apex: &str, lines: &str| {
            Zone::read(
                id(zone),
                name(apex),
                &format!(
                    "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                     @ IN NS ns.example.org.\n{lines}"
                ),
            )
            .expect("a zone this test wrote")
        };
        let test = zone(
            "example-test",
            "example.test",
            "www IN CNAME lb.example.net.\nlab IN NS ns.example.org.\n",
        );
        let kids = zone("kids", "kids.home.arpa", "www IN CNAME lb.example.net.\n");
        let zones = Zones::new(vec![home, test, kids], Served::Upstream).expect("a set");
        let stopped = |zone: &str| zones.with_stopped(&[(id(zone), Arc::from("damaged"))]);
        let asked = [
            "out.home.arpa",
            "www.example.test",
            "lab.example.test",
            "lab.home.arpa",
            "lb.example.net",
            "x.old.home.arpa",
            "www.kids.home.arpa",
        ];
        // The exit of each name asked, in order, with "-" for none.
        let lb = "lb.example.net";
        for (zones, exits) in [
            (
                zones.clone(),
                [
                    lb,
                    lb,
                    "lab.example.test",
                    "lab.home.arpa",
                    lb,
                    "x.lab.example.test",
                    lb,
                ],
            ),
            (
                stopped("example-test"),
                ["-", "-", "-", "lab.home.arpa", lb, "-", lb],
            ),
            (
                stopped("home-arpa"),
                ["-", lb, "lab.example.test", "-", lb, "-", lb],
            ),
            (
                stopped("kids"),
                [
                    lb,
                    lb,
                    "lab.example.test",
                    "lab.home.arpa",
                    lb,
                    "x.lab.example.test",
                    "-",
                ],
            ),
        ] {
            for (asked, exit) in asked.iter().zip(exits) {
                let exit = (exit != "-").then(|| name(exit));
                assert_eq!(zones.exit(&name(asked)), exit, "{asked}");
            }
        }
    }

    /// The zones of a test set. The first line of each file names the id and the apex of its zone.
    /// The rest are the lines after a SOA and an NS set.
    fn set_of(files: &[&str]) -> Vec<Zone> {
        let read = |file: &&str| {
            let (head, lines) = file.split_once('\n').unwrap_or((file, ""));
            let (zone, apex) = head.split_once(' ').expect("an id and an apex");
            let text = format!(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.example.org.\n{lines}"
            );
            Zone::read(id(zone), name(apex), &text).expect("a zone this test wrote")
        };
        files.iter().map(read).collect()
    }

    /// A chain of [`MAX_CHAIN`] aliases from a name below `t.example.test`.
    const CHAIN_BELOW_T: &str = "example-test example.test\nx.t IN CNAME c1\nc1 IN CNAME c2\n\
        c2 IN CNAME c3\nc3 IN CNAME c4\nc4 IN CNAME c5\nc5 IN CNAME c6\nc6 IN CNAME c7\n\
        c7 IN CNAME c8\n";
    /// A DNAME of `home.arpa` that `iot.home.arpa` hides, which leads to that chain.
    const HIDDEN_OWNER: &str = "home-arpa home.arpa\nx.iot IN DNAME t.example.test.\n";

    /// The set of `zones`, with each zone whose id `stops` names stopped, and every rule of a set
    /// run on it, as the check of an update, of a generation and the start run them.
    fn stopping(zones: &[Zone], stops: &[&str]) -> Result<Zones, ZoneError> {
        for stop in stops {
            assert!(
                zones.iter().any(|zone| zone.id().as_str() == *stop),
                "no zone {stop}"
            );
        }
        let stop = |zone: &Zone| match stops.contains(&zone.id().as_str()) {
            true => zone.clone().with_stopped(Arc::from("damaged")),
            false => zone.clone(),
        };
        Zones::new(zones.iter().map(stop).collect(), Served::Upstream)
    }

    /// The set of `zones`, with each zone whose id `offs` names turned off, and every rule of a set
    /// run on it.
    fn turning_off(zones: &[Zone], offs: &[&str]) -> Result<Zones, ZoneError> {
        let off = |zone: &Zone| match offs.contains(&zone.id().as_str()) {
            true => zone.clone().with_enabled(false),
            false => zone.clone(),
        };
        Zones::new(zones.iter().map(off).collect(), Served::Upstream)
    }

    /// Hold that the set of `files` is refused where every zone is served, with a refusal whose
    /// `Debug` starts with `kind`, and that it passes once the zones of `stops` stop.
    fn lifted(files: &[&str], stops: &[&str], kind: &str) {
        let zones = set_of(files);
        let refused = stopping(&zones, &[]).expect_err(kind);
        assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
        let stopped = stopping(&zones, stops);
        assert!(
            stopped.is_ok(),
            "{files:?} with {stops:?} stopped: {stopped:?}"
        );
    }

    const HOME_FILES: &str = "home-arpa home.arpa\nfiles IN CNAME nas\nnas IN A 192.0.2.1\n";
    const CHAIN_LOOP: &[&str] = &[
        "home-arpa home.arpa\na IN CNAME b.example.test.\n",
        "example-test example.test\nb IN CNAME c.iot.home.arpa.\n",
        "iot iot.home.arpa\nc IN CNAME a.home.arpa.\n",
    ];
    const DNAME_LOOP: &[&str] = &[
        "home-arpa home.arpa\na IN DNAME b.example.test.\n",
        "example-test example.test\nb IN DNAME a.home.arpa.\n",
    ];
    const BELOW_DNAME: &[&str] = &[
        "home-arpa home.arpa\nold IN DNAME example.org.\n",
        "inner x.old.home.arpa",
    ];

    /// A DNAME at or below the apex of a deeper zone is not read. The query path answers every name
    /// there from the deeper zone. Before, such a DNAME refused a chain that no query follows, and
    /// a zone below its owner.
    #[test]
    fn a_dname_that_a_deeper_zone_hides_is_not_read() {
        for (last, kind) in [
            (CHAIN_BELOW_T, "ChainTooLong"),
            ("deep y.x.iot.home.arpa", "BelowDname"),
        ] {
            let zones = set_of(&[HIDDEN_OWNER, "iot iot.home.arpa", last]);
            assert_eq!(Zones::new(zones, Served::Upstream).err(), None, "{last}");
            // Without the deeper zone, the DNAME answers, and the set is refused.
            let zones = set_of(&[HIDDEN_OWNER, last]);
            let refused = Zones::new(zones, Served::Upstream).expect_err(kind);
            assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
        }
    }

    /// A loop through a hidden owner is no loop. The deeper zone holds a DNAME at the same owner,
    /// and the walk of the hidden owner met it as its own. The ids put the hidden owner first.
    #[test]
    fn a_dname_loop_through_a_hidden_owner_is_not_refused() {
        let files = [
            "a-home home.arpa\nx.iot IN DNAME a.example.test.\n",
            "example-test example.test\na IN DNAME x.iot.home.arpa.\n",
            "iot iot.home.arpa\nx IN DNAME example.org.\n",
        ];
        assert_eq!(Zones::new(set_of(&files), Served::Upstream).err(), None);
    }

    /// The query path answers every name under `resolver.arpa` from the built-in zone, ahead of an
    /// operator's zone at `arpa`. So the set reads no DNAME and no alias of that zone there. The
    /// same records under another name of `arpa` are read, and refused.
    #[test]
    fn the_rules_read_resolver_arpa_from_the_built_in_zone() {
        for (label, refused) in [("resolver", false), ("other", true)] {
            let dname = format!("arpa arpa\nx.{label} IN DNAME t.example.test.\n");
            let alias = format!("arpa arpa\na.{label} IN CNAME b.example.test.\n");
            let back = format!("example-test example.test\nb IN CNAME a.{label}.arpa.\n");
            let sets = [
                (vec![dname.as_str(), CHAIN_BELOW_T], "ChainTooLong"),
                (vec![alias.as_str(), back.as_str()], "ChainLoops"),
            ];
            for (files, kind) in sets {
                let result = Zones::new(set_of(&files), Served::Upstream);
                match (result, refused) {
                    (Ok(_), false) => {}
                    (Err(error), true) => {
                        assert!(format!("{error:?}").starts_with(kind), "{error:?}")
                    }
                    (result, _) => panic!("{files:?}: {:?}", result.err()),
                }
            }
        }
    }

    /// A built-in zone below a zone of an operator answers nothing, so a DNAME above it refuses
    /// nothing. The built-in zone of `resolver.arpa` answers below an operator's `arpa`, and a
    /// DNAME above it is refused.
    #[test]
    fn a_built_in_zone_that_answers_nothing_is_not_below_a_dname() {
        let reverse = set_of(&["in-addr-arpa in-addr.arpa\n192 IN DNAME example.org.\n"]);
        assert_eq!(Zones::new(reverse, Served::Locally).err(), None);
        let arpa = set_of(&["arpa arpa\n@ IN DNAME example.org.\n"]);
        let refused = Zones::new(arpa, Served::Locally).expect_err("resolver.arpa below a DNAME");
        let ZoneError::BelowDname { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("resolver.arpa"));
    }

    /// An NS, MX, SRV and PTR record, each at `owner` and naming `target`.
    fn target_forms(owner: &str, target: &str) -> [String; 4] {
        [
            format!("{owner} IN MX 10 {target}\n"),
            format!("_http._tcp.{owner} IN SRV 0 0 80 {target}\n"),
            format!("{owner} IN PTR {target}\n"),
            format!("{owner} IN NS {target}\n"),
        ]
    }

    /// The targets read `resolver.arpa` and every name under it from the built-in zone, ahead of
    /// an operator's zone at `arpa`. An NS, MX, SRV or PTR target there is no alias, an ANAME
    /// target there leads to no owner, and the owners there are not read. The same records under
    /// another name of `arpa` are read, and refused.
    #[test]
    fn the_targets_read_resolver_arpa_from_the_built_in_zone() {
        for (at, refused) in [
            ("resolver", false),
            ("x.resolver", false),
            ("x.other", true),
        ] {
            let mut sets = Vec::new();
            let alias = format!("arpa arpa\n{at} IN CNAME lb.example.net.\n");
            for form in target_forms("www", &format!("{at}.arpa.")) {
                let test = format!("example-test example.test\n{form}");
                sets.push((alias.clone(), test, "TargetIsAlias"));
            }
            for form in target_forms(at, "files") {
                let arpa = format!("arpa arpa\nfiles IN CNAME lb.example.net.\n{form}");
                let test = String::from("example-test example.test");
                sets.push((arpa, test, "TargetIsAlias"));
            }
            sets.push((
                format!("arpa arpa\n{at} IN ANAME lb.example.net.\n"),
                format!("example-test example.test\n@ IN ANAME {at}.arpa.\n"),
                "AnameToAname",
            ));
            sets.push((
                format!("arpa arpa\nweb IN ANAME lb.example.net.\n{at} IN ANAME web\n"),
                String::from("example-test example.test"),
                "AnameToAname",
            ));
            for (arpa, test, kind) in sets {
                let result = Zones::new(set_of(&[&arpa, &test]), Served::Upstream);
                match (result, refused) {
                    (Ok(_), false) => {}
                    (Err(error), true) => {
                        assert!(format!("{error:?}").starts_with(kind), "{error:?}")
                    }
                    (result, _) => panic!("{arpa:?}, {test:?}: {:?}", result.err()),
                }
            }
        }
    }

    /// A chain into `resolver.arpa` ends in the built-in zone, which answers every name there.
    /// The alias of an operator's zone at `arpa` there is not read, and needs no route. Under
    /// another name of `arpa`, it is read, and the chain leaves at its target.
    #[test]
    fn the_exit_reads_resolver_arpa_from_the_built_in_zone() {
        let files = [
            "arpa arpa\nresolver IN CNAME lb.example.net.\nx.resolver IN CNAME lb.example.net.\n\
             x.other IN CNAME lb.example.net.\n",
            "example-test example.test\na IN CNAME x.resolver.arpa.\nb IN CNAME x.other.arpa.\n",
        ];
        let zones = Zones::new(set_of(&files), Served::Upstream).expect("a set");
        for (asked, exit) in [
            ("resolver.arpa", None),
            ("x.resolver.arpa", None),
            ("a.example.test", None),
            ("x.other.arpa", Some("lb.example.net")),
            ("b.example.test", Some("lb.example.net")),
        ] {
            assert_eq!(zones.exit(&name(asked)), exit.map(name), "{asked}");
        }
    }

    /// An NS, MX, SRV or PTR target that lands in a stopped zone is not checked, for an alias at
    /// it or a DNAME above it. The zone answers SERVFAIL for the target, whatever its files hold.
    #[test]
    fn a_target_in_a_stopped_zone_is_not_checked() {
        for (target, test, kind) in [
            ("mail", "mail IN CNAME lb.example.net.\n", "TargetIsAlias"),
            ("x.old", "old IN DNAME example.org.\n", "TargetBelowDname"),
        ] {
            let test = format!("example-test example.test\n{test}");
            for form in target_forms("www", &format!("{target}.example.test.")) {
                let home = format!("home-arpa home.arpa\n{form}");
                lifted(&[&home, &test], &["example-test"], kind);
            }
        }
    }

    /// Among the owners of a zone, where owners with no NS, PTR, SRV or MX record sort between the
    /// owners whose target is an alias, the refusal names the first of them by its key. Each zone is
    /// read again, so each holds its owners in a map of its own order, and a check that took them in
    /// that order would name another. The cuts come after the owners, in the next test.
    #[test]
    fn the_first_refused_owner_is_the_first_by_its_key() {
        let mut lines = String::from("example-test example.test\nalias IN CNAME lb.example.net.\n");
        for n in 0..40 {
            match n % 2 {
                0 => lines.push_str(&format!("r{n:02} IN MX 10 alias\n")),
                _ => lines.push_str(&format!("r{n:02} IN A 192.0.2.{n}\n")),
            }
        }
        for _ in 0..8 {
            let zone = set_of(&[&lines]).remove(0);
            let Err(ZoneError::TargetIsAlias { name: owner, .. }) = zone.check_targets() else {
                panic!("an MX to an alias");
            };
            assert_eq!(owner, name("r00.example.test"));
        }
    }

    /// The alias rule reads the records of the owners before the NS sets of the cuts, whatever their
    /// keys: an MX at `z` is refused before the NS of the cut at `a`. The NS set of the apex is a
    /// record of an owner, and is refused as one, before `zzzzz`: a key is the name in its wire
    /// form, so the label of four octets, `home`, sorts before one of five. A null MX and an SRV
    /// target of `.` name no host.
    #[test]
    fn the_alias_rule_reads_the_owners_before_the_cuts() {
        for (lines, owner, rtype) in [
            (
                "a IN NS files\nz IN MX 10 files\n",
                "z.home.arpa",
                RecordType::MX,
            ),
            ("a IN NS files\n", "a.home.arpa", RecordType::NS),
            (
                "@ IN NS files\nzzzzz IN MX 10 files\n",
                "home.arpa",
                RecordType::NS,
            ),
        ] {
            assert_eq!(
                refused_alone_and_in_the_set(lines, Vec::new()),
                ZoneError::TargetIsAlias {
                    id: id("home-arpa"),
                    name: name(owner),
                    rtype,
                    target: name("files.home.arpa"),
                },
                "{lines}"
            );
        }
        let zone = compiled("_x._tcp IN SRV 0 0 0 .\n@ IN MX 0 .\n", Vec::new()).expect("a zone");
        assert_eq!(zone.check_targets(), Ok(()));
    }

    /// Owners that hold no NS, PTR, SRV or MX record, and that no target names or sits under,
    /// never change what the alias rule refuses: not where they are added, and not where they are
    /// taken away. The zones are random, with and without targets past the NS set of the apex,
    /// with aliases, a DNAME, a wildcard, a cut, a null MX, and a deeper zone. The owners added
    /// hold an A, a TXT or a CNAME record, and sort among the other owners.
    #[test]
    fn owners_with_no_checked_target_change_no_refusal() {
        let mut seed: u64 = 0xa11a_5ca7_7a26_e7a1;
        let mut draw = |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed >> 33).unwrap() % bound
        };
        let owners = ["@", "a", "b", "x.a", "w", "d", "sub", "x.in", "m"];
        let targets = [
            "a",
            "b",
            "x.a",
            "q.w",
            "z.d",
            "x.sub",
            "c",
            "x.in",
            "y.in",
            "host.example.org.",
            ".",
        ];
        // No target is one of these names, or sits above or below one.
        let padding = ["aa", "n", "zz", "e.pad"];
        let soa = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.example.org.\n";
        let (mut alias, mut below, mut passed, mut bare_passed, mut compared) = (0, 0, 0, 0, 0);
        for _ in 0..4_000 {
            // A bare zone names no target past the NS set of its apex.
            let bare = draw(4) == 0;
            let mut lines: Vec<String> = Vec::new();
            for owner in owners {
                let (first, second) = (targets[draw(targets.len())], targets[draw(targets.len())]);
                // The cut, the DNAME and the aliases each take their own owner, so most zones
                // read: data at a cut or beside an alias, and a name below a cut or a DNAME, are
                // refused before this check.
                let alone = match (owner, draw(4)) {
                    ("sub", 0..=1) if !bare => vec![
                        format!("sub IN NS {first}\n"),
                        format!("sub IN NS {second}\n"),
                    ],
                    ("d", 0) => vec![format!("d IN DNAME {first}\n")],
                    ("@", _) | ("sub", _) | ("d", _) => Vec::new(),
                    (_, 0) if draw(2) == 0 => vec![format!("{owner} IN CNAME {first}\n")],
                    _ => Vec::new(),
                };
                if !alone.is_empty() {
                    lines.extend(alone);
                    continue;
                }
                for n in 0..=draw(3) {
                    let target = targets[draw(targets.len())];
                    let line = match draw(if bare { 2 } else { 6 }) {
                        0 => format!("{owner} IN A 192.0.2.{n}\n"),
                        1 => format!("{owner} IN TXT \"t{n}\"\n"),
                        2 => format!("{owner} IN MX {n} {target}\n"),
                        3 => format!("{owner} IN SRV 0 0 {n} {target}\n"),
                        4 => format!("{owner} IN PTR {target}\n"),
                        _ if owner == "@" => format!("@ IN NS {target}\n"),
                        _ => format!("{owner} IN MX 9{n} {target}\n"),
                    };
                    lines.push(line);
                }
            }
            if draw(2) == 0 {
                let target = targets[draw(targets.len())];
                lines.push(format!("*.w IN CNAME {target}\n"));
            }
            // A record twice in a file is refused, and is no case of this check.
            let mut seen = std::collections::BTreeSet::new();
            lines.retain(|line| seen.insert(line.clone()));
            let mut pads = Vec::new();
            for n in 0..draw(12) {
                let owner = format!("{n}{}", padding[draw(padding.len())]);
                pads.push(match draw(3) {
                    0 => format!("{owner} IN A 192.0.2.{n}\n"),
                    1 => format!("{owner} IN TXT \"p{n}\"\n"),
                    _ => format!("{owner} IN CNAME lb.example.net.\n"),
                });
            }
            let inner = match draw(4) {
                0 => None,
                1 => Some("x IN CNAME lb.example.net.\n"),
                2 => Some("y IN DNAME example.net.\n"),
                _ => Some("y IN A 192.0.2.9\nx IN MX 10 y.in.example.test.\n"),
            };
            let inner = inner.and_then(|inner| {
                Zone::read(
                    id("inner"),
                    name("in.example.test"),
                    &format!("{soa}{inner}"),
                )
                .ok()
            });
            // The refusal of the zone of `lines`, in the set with the deeper zone.
            let refusal = |lines: &[String]| {
                let outer = Zone::read(
                    id("example-test"),
                    name("example.test"),
                    &format!("{soa}{}", lines.concat()),
                )
                .ok()?;
                let zones: Vec<&Zone> = std::iter::once(&outer).chain(inner.as_ref()).collect();
                let holding = |target: &Name<'_>| {
                    zones
                        .iter()
                        .copied()
                        .filter(|zone| target.is_subdomain_of(&zone.apex))
                        .max_by_key(|zone| zone.apex.label_count())
                };
                Some(check_alias_targets(&outer, holding))
            };
            let Some(alone) = refusal(&lines) else {
                continue;
            };
            let half = pads.len() / 2;
            for added in [&pads[..half], &pads[..]] {
                let padded: Vec<String> = lines.iter().chain(added).cloned().collect();
                let with = refusal(&padded).expect("a zone that read, with owners added");
                assert_eq!(with, alone, "{}", padded.concat());
                compared += 1;
            }
            match (alone, bare) {
                (Err(ZoneError::TargetIsAlias { .. }), _) => alias += 1,
                (Err(ZoneError::TargetBelowDname { .. }), _) => below += 1,
                (Err(other), _) => panic!("{other:?}"),
                (Ok(()), false) => passed += 1,
                (Ok(()), true) => bare_passed += 1,
            }
        }
        assert!(compared > 6_000, "{compared} pairs compared");
        assert!(
            alias > 300 && below > 100 && passed > 300 && bare_passed > 300,
            "{alias} {below} {passed} {bare_passed}"
        );
    }

    /// A stopped zone keeps the values of its `zone.toml` that win over `[zones]`, as it keeps its
    /// policy, so the zone answers the same clients when it is served again.
    #[test]
    fn a_stopped_zone_keeps_its_overrides() {
        let zone = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
        )
        .unwrap();
        let overrides = Overrides::new(
            Some(60),
            Some(SerialScheme::Date),
            Some(vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()]),
        );
        let stopped = zone
            .with_overrides(overrides.clone())
            .with_stopped(Arc::from("behind its journal"));
        assert!(stopped.stopped().is_some());
        assert_eq!(stopped.overrides(), &overrides);
    }

    /// The NS, MX, SRV and PTR targets of a stopped zone are not checked, because it serves none.
    #[test]
    fn the_targets_of_a_stopped_zone_are_not_checked() {
        for line in [
            "@ IN MX 10 files.home.arpa.",
            "_http._tcp IN SRV 0 0 80 files.home.arpa.",
            "1 IN PTR files.home.arpa.",
            "lab IN NS files.home.arpa.",
        ] {
            let test = format!("example-test example.test\n{line}\n");
            let kind = r#"TargetIsAlias { id: ZoneId("example-test")"#;
            lifted(&[HOME_FILES, &test], &["example-test"], kind);
        }
    }

    /// No chain starts in a stopped zone, and a chain that enters one ends there. So a loop across
    /// three zones is gone when any of them stops.
    #[test]
    fn a_chain_ends_in_a_stopped_zone() {
        for stop in ["home-arpa", "example-test", "iot"] {
            lifted(CHAIN_LOOP, &[stop], "ChainLoops");
        }
    }

    /// The DNAMEs of a stopped zone are not read. A loop of mappings across zones, a link before a
    /// chain in another zone, and a DNAME above the apex of another zone each go.
    #[test]
    fn the_dnames_of_a_stopped_zone_are_not_read() {
        lifted(DNAME_LOOP, &["home-arpa"], "DnameLoops");
        lifted(DNAME_LOOP, &["example-test"], "DnameLoops");
        let before_chain = [
            "home-arpa home.arpa\na IN DNAME t.example.test.\n",
            CHAIN_BELOW_T,
        ];
        lifted(&before_chain, &["home-arpa"], "ChainTooLong");
        lifted(BELOW_DNAME, &["home-arpa"], "BelowDname");
    }

    /// A DNAME that a deeper zone hides stays hidden where that zone stops: the stopped zone
    /// answers SERVFAIL for every name at and below its apex. That holds where the deeper zone
    /// held a DNAME at the same owner too. Without the deeper zone, the DNAME answers, and the set
    /// is refused. With it served, its own DNAME answers, and a zone below that is refused.
    #[test]
    fn a_dname_that_a_stopped_zone_hides_is_not_read() {
        let bare = "iot iot.home.arpa";
        let mapped = "iot iot.home.arpa\nx IN DNAME example.org.\n";
        let deep = "deep y.x.iot.home.arpa";
        // The refusal of the set with the deeper zone served, by hand: only the DNAME of the
        // deeper zone itself answers.
        for (deeper, last, served) in [
            (bare, CHAIN_BELOW_T, None),
            (bare, deep, None),
            (mapped, CHAIN_BELOW_T, None),
            (mapped, deep, Some("iot")),
        ] {
            let zones = set_of(&[HIDDEN_OWNER, deeper, last]);
            let refused = stopping(&zones, &[]).err();
            let refused_by = match &refused {
                Some(ZoneError::BelowDname { id, .. }) => Some(id.as_str()),
                Some(other) => panic!("{deeper:?}, {last:?}: {other:?}"),
                None => None,
            };
            assert_eq!(refused_by, served, "{deeper:?}, {last:?}");
            let stopped = stopping(&zones, &["iot"]).err();
            assert_eq!(stopped, None, "{deeper:?}, {last:?}");
        }
        for (last, kind) in [(CHAIN_BELOW_T, "ChainTooLong"), (deep, "BelowDname")] {
            let refused = stopping(&set_of(&[HIDDEN_OWNER, last]), &[]).expect_err(kind);
            assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
        }
    }

    /// A stop does not change the apex of a zone. So a stopped zone below a DNAME of a zone that
    /// answers is refused as if it answered.
    #[test]
    fn a_stopped_zone_below_a_dname_is_still_refused() {
        let zones = set_of(BELOW_DNAME);
        let refused = stopping(&zones, &[]).expect_err("an apex below a DNAME");
        assert!(
            matches!(refused, ZoneError::BelowDname { .. }),
            "{refused:?}"
        );
        assert_eq!(stopping(&zones, &["inner"]), Err(refused));
    }

    /// A chain from an ANAME target that enters a stopped zone ends there, and meets no ANAME:
    /// neither one it reaches through the stopped zone nor an owner of the stopped zone. A stop of
    /// the zone that holds the ANAME lifts the refusal too. The chain needs no route either: one
    /// that leaves through a cut of the zone needs one while it is served, and none once it stops.
    #[test]
    fn an_aname_that_enters_a_stopped_zone_ends_there() {
        let through_cut = set_of(&[
            "home-arpa home.arpa\n@ IN ANAME www.lab.example.test.\n",
            "example-test example.test\nlab IN NS ns.example.org.\n",
        ]);
        let target = name("www.lab.example.test");
        let served = stopping(&through_cut, &[]).expect("a cut ends no rule");
        assert_eq!(served.exit(&target), Some(target.clone()));
        let stopped = stopping(&through_cut, &["example-test"]).expect("a stop adds no refusal");
        assert_eq!(stopped.exit(&target), None);
        let through_alias = [
            "home-arpa home.arpa\n@ IN ANAME web.example.test.\nwww IN ANAME lb.example.net.\n",
            "example-test example.test\nweb IN CNAME www.home.arpa.\n",
        ];
        let to_owner = [
            "home-arpa home.arpa\n@ IN ANAME www.example.test.\n",
            "example-test example.test\nwww IN ANAME lb.example.net.\n",
        ];
        for (files, target) in [
            (through_alias, "web.example.test"),
            (to_owner, "www.example.test"),
        ] {
            lifted(&files, &["example-test"], "AnameToAname");
            lifted(&files, &["home-arpa"], "AnameToAname");
            let stopped = stopping(&set_of(&files), &["example-test"]).expect(target);
            assert_eq!(stopped.exit(&name(target)), None, "{target}");
        }
    }

    /// An owner that a stopped deeper zone covers is that zone's, which answers SERVFAIL for it.
    /// The outer zone never serves the records there, so their targets are not checked, as where
    /// the deeper zone is served. Without the deeper zone, they are read, and refused.
    #[test]
    fn an_owner_under_a_stopped_deeper_zone_is_not_checked() {
        for (lines, kind) in [
            (
                "files IN CNAME nas\nnas IN A 192.0.2.1\nx.iot IN MX 10 files\n",
                "TargetIsAlias",
            ),
            (
                "www IN ANAME lb.example.net.\ny.iot IN ANAME www\n",
                "AnameToAname",
            ),
        ] {
            let home = format!("home-arpa home.arpa\n{lines}");
            let refused = stopping(&set_of(&[&home]), &[]).expect_err(kind);
            assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
            let zones = set_of(&[&home, "iot iot.home.arpa"]);
            for stops in [&[][..], &["iot"]] {
                assert_eq!(stopping(&zones, stops).err(), None, "{kind} with {stops:?}");
            }
        }
    }

    /// A stopped zone spends nothing of the budget of a set, because the set reads it by its name
    /// alone. A set one record past the budget fits once a zone stops. The target of an ANAME
    /// counts as a record, and it is the record past.
    #[test]
    fn a_stopped_zone_spends_nothing_of_the_budget() {
        let home = home();
        let test = set_of(&["example-test example.test\n@ IN ANAME lb.example.net.\n"])
            .pop()
            .expect("one zone");
        let stopped = test.clone().with_stopped(Arc::from("damaged"));
        // Room for the records of both zones, and none for the target of the ANAME.
        let spend = |zones: [&Zone; 2]| {
            let mut budget = Budget::default();
            budget.spend(MAX_SET_RECORDS - home.records() - test.records(), 0)?;
            for zone in zones {
                budget.add(zone)?;
            }
            Ok::<_, ZoneError>(budget.names)
        };
        let past = ZoneError::TooManySetRecords {
            records: MAX_SET_RECORDS + 1,
            limit: MAX_SET_RECORDS,
        };
        assert_eq!(spend([&home, &test]), Err(past));
        assert_eq!(spend([&home, &stopped]), Ok(home.names()));
    }

    /// Stopping a zone never adds a refusal of a set: each rule loses what the zone holds, and a
    /// stop leaves its apex as it is. Each set here is built with every subset of its zones
    /// stopped. A set that passes with some zones stopped passes with more of them stopped, and
    /// with all of them. The second column says by hand whether the set as served is refused, so
    /// a stop lifts some refusal, and the loop proves something. One set holds exactly
    /// [`MAX_ANAME_OWNERS`] owners beside a zone with none, so a stop that counted toward the
    /// limit would refuse it.
    #[test]
    fn stopping_a_zone_never_adds_a_refusal_of_a_set() {
        let hidden_dname = [
            HIDDEN_OWNER,
            "iot iot.home.arpa\nx IN DNAME example.org.\n",
            CHAIN_BELOW_T,
        ];
        let owners: String = (0..MAX_ANAME_OWNERS)
            .map(|at| format!("host{at} IN ANAME lb.example.net.\n"))
            .collect();
        let at_limit = format!("home-arpa home.arpa\n{owners}");
        let at_limit = [at_limit.as_str(), "example-test example.test"];
        let sets: [(&[&str], bool); 14] = [
            (
                &[
                    "home-arpa home.arpa\n@ IN MX 10 mail.example.test.\n",
                    "example-test example.test\nmail IN CNAME lb.example.net.\n",
                ],
                true,
            ),
            (
                &[
                    "home-arpa home.arpa\n@ IN MX 10 x.old.example.test.\n",
                    "example-test example.test\nold IN DNAME example.org.\n",
                ],
                true,
            ),
            (
                &[
                    HOME_FILES,
                    "example-test example.test\n@ IN MX 10 files.home.arpa.\n",
                ],
                true,
            ),
            (CHAIN_LOOP, true),
            (DNAME_LOOP, true),
            (
                &[
                    "home-arpa home.arpa\na IN DNAME t.example.test.\n",
                    CHAIN_BELOW_T,
                ],
                true,
            ),
            (BELOW_DNAME, true),
            (
                &[
                    "home-arpa home.arpa\n@ IN ANAME web.example.test.\nwww IN ANAME lb.example.net.\n",
                    "example-test example.test\nweb IN CNAME www.home.arpa.\n",
                ],
                true,
            ),
            (
                &[
                    "home-arpa home.arpa\n@ IN ANAME www.example.test.\n",
                    "example-test example.test\nwww IN ANAME lb.example.net.\n",
                ],
                true,
            ),
            (
                &[
                    "home-arpa home.arpa\nfiles IN CNAME nas\nnas IN A 192.0.2.1\n\
                x.iot IN MX 10 files\nwww IN ANAME lb.example.net.\ny.iot IN ANAME www\n",
                    "iot iot.home.arpa",
                ],
                false,
            ),
            (&hidden_dname, false),
            (
                &[
                    "arpa arpa\nx.resolver IN CNAME lb.example.net.\n",
                    "example-test example.test\n@ IN MX 10 x.resolver.arpa.\n",
                ],
                false,
            ),
            (
                &[
                    "arpa arpa\nx.other IN CNAME lb.example.net.\n",
                    "example-test example.test\n@ IN MX 10 x.other.arpa.\n",
                ],
                true,
            ),
            (&at_limit, false),
        ];
        for (files, refused) in sets {
            let zones = set_of(files);
            // The ids of the zones that bit `at` of `mask` names.
            let stops = |mask: usize| -> Vec<&str> {
                let ids = zones.iter().enumerate();
                ids.filter(|(at, _)| mask & (1 << at) != 0)
                    .map(|(_, zone)| zone.id().as_str())
                    .collect()
            };
            let masks = 1usize << files.len();
            let passed: Vec<bool> = (0..masks)
                .map(|mask| {
                    let Ok(set) = stopping(&zones, &stops(mask)) else {
                        return false;
                    };
                    // Each stop took, and no other zone stopped.
                    let stopped = set.iter().filter(|zone| zone.stopped().is_some());
                    assert!(stopped.map(|zone| zone.id().as_str()).eq(stops(mask)));
                    true
                })
                .collect();
            assert_eq!(passed.first(), Some(&!refused), "{files:?} as served");
            assert_eq!(passed.last(), Some(&true), "{files:?} all stopped");
            for fewer in (0..masks).filter(|fewer| passed.get(*fewer) == Some(&true)) {
                for more in (0..masks).filter(|more| fewer & !more == 0) {
                    let pair = (stops(fewer), stops(more));
                    assert_eq!(passed.get(more), Some(&true), "{files:?}: {pair:?}");
                }
            }
        }
    }

    /// The rules of a set read a zone turned off as no zone, both ways. Its records break no rule,
    /// and its names are no target of one. A zone of an operator above it covers its names again,
    /// so the records that the zone turned off hid are read, and the rules hold them. That is the
    /// one case where turning a zone off refuses a set that passed.
    #[test]
    fn the_rules_of_a_set_read_a_zone_turned_off_as_no_zone() {
        // Each case: the files, the zones turned off, and whether the set is refused then.
        let alias_target = [
            "home-arpa home.arpa\n@ IN MX 10 mail.example.test.\n",
            "example-test example.test\nmail IN CNAME lb.example.net.\n",
        ];
        let hidden = [
            "home-arpa home.arpa\nfiles IN CNAME nas\nnas IN A 192.0.2.1\nx.iot IN MX 10 files\n",
            "iot iot.home.arpa",
        ];
        let cases: [(&[&str], &[&str], bool); 6] = [
            (&alias_target, &[], true),
            (&alias_target, &["home-arpa"], false),
            (&alias_target, &["example-test"], false),
            (CHAIN_LOOP, &["home-arpa"], false),
            (&hidden, &[], false),
            (&hidden, &["iot"], true),
        ];
        for (files, offs, refused) in cases {
            let set = turning_off(&set_of(files), offs);
            assert_eq!(
                set.is_err(),
                refused,
                "{files:?} with {offs:?} off: {set:?}"
            );
        }
    }

    /// A zone turned off stays in its set and answers for no name. The lookup passes over it to
    /// the next class: a zone this build serves at the same apex answers again, and a name of no
    /// other zone has no zone. Turned on, it answers again.
    #[test]
    fn a_zone_turned_off_answers_for_no_name() {
        let off = Zones::new(
            vec![
                home().with_enabled(false),
                set_of(&["corp corp.example"]).remove(0).with_enabled(false),
            ],
            Served::Upstream,
        )
        .expect("a set with two zones turned off");
        assert_eq!(
            off.iter()
                .filter(|zone| zone.origin() == Origin::Operator && !zone.enabled())
                .count(),
            2,
            "both stay in the set"
        );
        let nas = name("nas.home.arpa");
        let built_in = off.covering(&nas).expect("the built-in home.arpa");
        assert_eq!(built_in.origin(), Origin::BuiltIn);
        assert_eq!(off.covering_in(&nas, Origin::Operator), None);
        assert_eq!(
            off.covering_query(&nas).map(Zone::origin),
            Some(Origin::BuiltIn)
        );
        assert_eq!(off.covering(&name("www.corp.example")), None);

        let on = Zones::new(vec![home()], Served::Upstream).expect("the zone turned on");
        assert_eq!(on.covering(&nas).map(Zone::origin), Some(Origin::Operator));
        let shadowed = on
            .iter()
            .filter(|zone| zone.apex() == home().apex())
            .count();
        assert_eq!(
            shadowed, 1,
            "the built-in home.arpa leaves the set of a zone turned on"
        );
    }

    /// The lookup of a set with zones turned off is the lookup of the set without them, for every
    /// set of four nested and apart zones turned on or off, at every name of them and below. The
    /// built-in `home.arpa` stands in where the zone of an operator there is off.
    #[test]
    fn a_set_with_zones_turned_off_looks_up_as_the_set_without_them() {
        let files = [
            "example-test example.test",
            "a-example-test a.example.test",
            "b-a-example-test b.a.example.test",
            "home-arpa home.arpa",
        ];
        let zones = set_of(&files);
        let names: Vec<Name<'static>> = [
            "example.test",
            "x.example.test",
            "a.example.test",
            "x.a.example.test",
            "b.a.example.test",
            "x.b.a.example.test",
            "home.arpa",
            "nas.home.arpa",
            "other.test",
        ]
        .into_iter()
        .map(name)
        .collect();
        // Which zone answers a name, by its id and its class.
        let seen = |set: &Zones, at: &Name<'_>| {
            set.covering_query(at)
                .map(|zone| (zone.id().as_str().to_string(), zone.origin()))
        };
        for mask in 0..1usize << zones.len() {
            let off = |at: usize| mask & (1 << at) != 0;
            let with_off: Vec<Zone> = zones
                .iter()
                .enumerate()
                .map(|(at, zone)| zone.clone().with_enabled(!off(at)))
                .collect();
            let without: Vec<Zone> = zones
                .iter()
                .enumerate()
                .filter(|(at, _)| !off(*at))
                .map(|(_, zone)| zone.clone())
                .collect();
            let with_off = Zones::new(with_off, Served::Upstream).expect("the set with zones off");
            let without = Zones::new(without, Served::Upstream).expect("the set without them");
            for at in &names {
                assert_eq!(
                    seen(&with_off, at),
                    seen(&without, at),
                    "{at} with mask {mask:b}"
                );
            }
        }
    }

    /// `turned_off_at` finds the zone of an operator turned off at a name, and no other.
    #[test]
    fn a_zone_turned_off_is_found_at_its_apex() {
        let set =
            Zones::new(vec![home(), iot("").with_enabled(false)], Served::Upstream).expect("a set");
        let found = set
            .turned_off_at(&name("iot.home.arpa"))
            .map(|zone| zone.id().as_str());
        assert_eq!(found, Some("iot-home-arpa"));
        assert!(
            set.turned_off_at(&name("home.arpa")).is_none(),
            "home.arpa answers"
        );
        assert!(
            set.turned_off_at(&name("x.iot.home.arpa")).is_none(),
            "not an apex"
        );
    }

    /// The ANAME owners of a zone turned off count toward [`MAX_ANAME_OWNERS`], as its records count
    /// toward the budget. A set at the limit with them is refused whether the zone is on or off,
    /// and passes without the zone.
    #[test]
    fn the_aname_owners_of_a_zone_turned_off_count_toward_the_limit() {
        let owners: String = (0..MAX_ANAME_OWNERS)
            .map(|at| format!("host{at} IN ANAME lb.example.net.\n"))
            .collect();
        let full = format!("example-test example.test\n{owners}");
        let more = "home-arpa home.arpa\nwww IN ANAME lb.example.net.\n";
        let zones = set_of(&[&full, more]);
        for enabled in [true, false] {
            let set: Vec<Zone> = zones
                .iter()
                .map(|zone| match zone.id().as_str() {
                    "example-test" => zone.clone().with_enabled(enabled),
                    _ => zone.clone(),
                })
                .collect();
            let refused = Zones::new(set, Served::Upstream).expect_err("one owner past the limit");
            assert!(
                matches!(refused, ZoneError::TooManyAnameOwners { .. }),
                "enabled {enabled}: {refused}"
            );
        }
        let alone = zones
            .iter()
            .filter(|zone| zone.id().as_str() == "home-arpa")
            .cloned();
        assert!(Zones::new(alone.collect(), Served::Upstream).is_ok());
    }

    /// A record turned off does not exist for the lookup (ADR-069): it answers no question, makes
    /// no empty non-terminal, satisfies no apex NS rule, and is no cut, no wildcard and no alias.
    #[test]
    fn a_record_turned_off_does_not_exist_for_the_lookup() {
        let zone = with_line(
            ";off www IN A 192.168.1.80\n\
             ;off a.deep IN A 192.168.1.81\n\
             ;off sub IN NS ns.example.org.\n\
             ;off * IN A 192.168.1.82\n\
             ;off old IN CNAME nas\n\
             ;off @ IN NS ns2.example.org.",
        )
        .expect("a zone with records turned off");
        assert_eq!(zone.turned_off().len(), 6);
        assert_eq!(
            zone.look_up(&name("www.home.arpa"), RecordType::A),
            Found::Missing
        );
        assert_eq!(
            zone.look_up(&name("deep.home.arpa"), RecordType::A),
            Found::Missing
        );
        assert_eq!(
            zone.look_up(&name("x.sub.home.arpa"), RecordType::A),
            Found::Missing
        );
        assert_eq!(
            zone.look_up(&name("any.home.arpa"), RecordType::A),
            Found::Missing
        );
        assert_eq!(
            zone.look_up(&name("old.home.arpa"), RecordType::A),
            Found::Missing
        );
        let Found::Data(ns) = zone.look_up(&name("home.arpa"), RecordType::NS) else {
            panic!("the NS set of the apex");
        };
        assert_eq!(ns.len(), 1, "the NS turned off is not in the set");

        // A target that only a record turned off holds is no alias, so the rule of targets holds.
        let set = |line: &str| Zones::new(vec![with_line(line).expect("a zone")], Served::Upstream);
        assert!(matches!(
            set("@ IN MX 10 old\nold IN CNAME nas"),
            Err(ZoneError::TargetIsAlias { .. })
        ));
        assert!(set("@ IN MX 10 old\n;off old IN CNAME nas").is_ok());
        // The NS of the apex turned off satisfies nothing: a zone with no other NS is refused.
        let text = "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
                    ;off @ IN NS ns.home.arpa.\nns IN A 192.168.1.2\n";
        assert!(
            read(text).is_err(),
            "the NS of the apex turned off is no NS"
        );
    }

    /// One record served and turned off at once is refused, whatever the case of its owner and its
    /// lifetime. Another record at the owner turned off is no such pair.
    #[test]
    fn a_record_served_and_turned_off_is_refused() {
        let refused = with_line(";off NAS 60 IN A 192.168.1.10").expect_err("one record twice");
        let ZoneError::OffAndServed {
            name: owner, rtype, ..
        } = &refused
        else {
            panic!("{refused}");
        };
        assert_eq!(
            (owner.to_string().as_str(), *rtype),
            ("NAS.home.arpa.", RecordType::A)
        );
        assert!(with_line(";off nas IN A 192.168.1.99").is_ok());
    }

    /// A record is served or turned off by one identity, the one that tells two records of a set
    /// apart: the owner in any case, the type, and the canonical data. A legacy type such as
    /// TYPE18 folds the case of its name, so a pair that differs in that case alone is one record,
    /// both ways round. The target of HTTPS keeps its case, so such a pair is two records, as two
    /// served ones are. Review found the data compared as values instead.
    #[test]
    fn one_identity_tells_a_record_served_from_one_turned_off() {
        let afsdb = |name: &str| format!("host IN TYPE18 \\# 6 0001 02{name} 00");
        let (upper, lower) = (afsdb("4E53"), afsdb("6E73"));
        for (served, off) in [(&upper, &lower), (&lower, &upper)] {
            let refused = with_line(&format!("{served}\n;off {off}")).expect_err("one record");
            assert!(
                matches!(refused, ZoneError::OffAndServed { .. }),
                "{refused}"
            );
            let twice = with_line(&format!("{served}\n{off}")).expect_err("one record twice");
            assert!(matches!(twice, ZoneError::Duplicate { .. }), "{twice}");
        }
        let https = |target: &str| format!("www IN HTTPS 1 {target}.example.com.");
        let (upper, lower) = (https("Svc"), https("svc"));
        for (served, off) in [(&upper, &lower), (&lower, &upper)] {
            let zone = with_line(&format!("{served}\n;off {off}")).expect("two records");
            assert_eq!(zone.turned_off().len(), 1);
            with_line(&format!("{served}\n{off}")).expect("two served records");
        }
    }

    /// A record turned off outside the zone is refused, as a served one is, and so is one record
    /// turned off twice, by the same identity as two served copies.
    #[test]
    fn a_record_turned_off_keeps_the_rules_of_its_own_line() {
        let refused = with_line(";off www.example.org. IN A 192.0.2.1").expect_err("outside");
        assert!(matches!(refused, ZoneError::Outside { .. }), "{refused}");
        for second in [";off www IN A 192.0.2.1", ";off WWW 60 IN A 192.0.2.1"] {
            let refused = with_line(&format!(";off www IN A 192.0.2.1\n{second}"))
                .expect_err("one record turned off twice");
            assert!(matches!(refused, ZoneError::Duplicate { .. }), "{refused}");
        }
        assert!(with_line(";off www IN A 192.0.2.1\n;off www IN A 192.0.2.2").is_ok());
    }

    /// One owner at the limit, half its records served and half turned off, of one type: the check
    /// that no record is both computes the key of each record once, and of no pair. On the machine
    /// of review, the read took about twice what its served half alone takes, where a check of
    /// each pair ran for more than 15 minutes. The count holds the bound and a clock does not, so
    /// a loaded machine cannot fail it. Review found the check quadratic.
    #[test]
    fn the_check_of_records_turned_off_costs_the_records_and_not_their_pairs() {
        let half = (MAX_RECORDS - home().records()) / 2;
        let address = |first: usize, at: usize| {
            format!("{first}.{}.{}.{}", at >> 16, (at >> 8) & 255, at & 255)
        };
        let mut served = String::from(HOME);
        for at in 0..half {
            served.push_str(&format!("big IN A {}\n", address(10, at)));
        }
        let mut both = served.clone();
        for at in 0..half {
            both.push_str(&format!(";off big IN A {}\n", address(11, at)));
        }
        let served_a = read(&served)
            .expect("the served half")
            .holds()
            .filter(|record| record.record_type() == RecordType::A)
            .count();
        RECORD_KEYS.with(|count| count.set(0));
        let zone = read(&both).expect("the zone at the limit");
        assert_eq!(zone.turned_off().len(), half);
        assert_eq!(
            RECORD_KEYS.with(core::cell::Cell::get),
            half + served_a,
            "one key for each record turned off and each served A record"
        );
    }

    /// The records turned off count toward [`MAX_RECORDS`] after an update too, so an add past the
    /// limit with them is refused.
    #[test]
    fn an_update_past_the_limit_with_the_records_turned_off_is_refused() {
        assert!(home().anames.is_empty(), "the count below holds no ANAME");
        let mut text = String::from(HOME);
        for step in 0..MAX_RECORDS - home().records() - 1 {
            text.push_str(&format!("h{step} IN A 192.0.2.1\n"));
        }
        text.push_str(";off www IN A 192.168.1.80\n");
        let zone = read(&text).expect("a zone at the limit");
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        name("home.arpa").write(&mut bytes);
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        Record::new(
            name("new.home.arpa"),
            dns_proto::Class::IN,
            Ttl::new(300).expect("a lifetime"),
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
        )
        .write(&mut bytes)
        .expect("a record");
        let update = dns_proto::Update::parse(&bytes).expect("an update");
        let refused = zone
            .update(
                &update,
                SerialScheme::default(),
                std::time::SystemTime::UNIX_EPOCH,
            )
            .expect_err("one record past the limit");
        assert!(
            matches!(
                refused,
                crate::update::UpdateError::Broken(ZoneError::TooManyRecords { .. })
            ),
            "{refused}"
        );
    }

    /// An update keeps the records turned off as they are, and so do the budget of a set and the
    /// equality of two zones, which count them.
    #[test]
    fn an_update_keeps_the_records_turned_off() {
        let zone = with_line(";off www IN A 192.168.1.80").expect("a zone");
        assert_ne!(zone, home(), "the record turned off is part of the zone");
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        name("home.arpa").write(&mut bytes);
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        Record::new(
            name("new.home.arpa"),
            dns_proto::Class::IN,
            Ttl::new(300).expect("a lifetime"),
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
        )
        .write(&mut bytes)
        .expect("a record");
        let update = dns_proto::Update::parse(&bytes).expect("an update");
        let applied = zone
            .update(
                &update,
                SerialScheme::default(),
                std::time::SystemTime::UNIX_EPOCH,
            )
            .expect("the update applies");
        assert_eq!(applied.zone.turned_off(), zone.turned_off());

        let mut budget = Budget::default();
        budget
            .spend(MAX_SET_RECORDS - home().records(), 0)
            .expect("inside the budget");
        assert!(
            matches!(budget.add(&zone), Err(ZoneError::TooManySetRecords { .. })),
            "the record turned off counts"
        );
    }

    /// One apex holds one zone, turned off or not: a zone turned off and one turned on at one
    /// name are two zones at one name.
    #[test]
    fn a_zone_turned_off_still_holds_its_apex() {
        let copy = Zone::read(id("home-arpa-copy"), name("home.arpa"), HOME).expect("a copy");
        let refused = Zones::new(vec![home().with_enabled(false), copy], Served::Upstream)
            .expect_err("one name, two zones");
        assert!(matches!(refused, ZoneError::TwoZones { .. }), "{refused}");
    }

    /// A zone turned off spends the budget of its set as any zone does: its records are read and
    /// held, and a budget that moved when it turned on would refuse that change for no reason of
    /// its own.
    #[test]
    fn a_zone_turned_off_spends_the_budget() {
        let home = home();
        let test = set_of(&["example-test example.test"]).remove(0);
        let mut budget = Budget::default();
        budget
            .spend(MAX_SET_RECORDS - home.records() - test.records() + 1, 0)
            .expect("inside the budget");
        let unchecked = Zones::unchecked(vec![home.with_enabled(false), test], Served::Upstream)
            .expect("the rules of the names");
        let refused = unchecked
            .0
            .check_from(budget)
            .expect_err("one record past the budget");
        assert!(
            matches!(refused, ZoneError::TooManySetRecords { .. }),
            "{refused}"
        );
    }

    /// An update and a stop keep a zone turned off as it is. A replay builds its zone the way an
    /// update does.
    #[test]
    fn an_update_keeps_a_zone_turned_off() {
        let off = home().with_enabled(false);
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        name("home.arpa").write(&mut bytes);
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        Record::new(
            name("new.home.arpa"),
            dns_proto::Class::IN,
            Ttl::new(300).expect("a lifetime"),
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
        )
        .write(&mut bytes)
        .expect("a record");
        let update = dns_proto::Update::parse(&bytes).expect("an update");
        let applied = off
            .update(
                &update,
                SerialScheme::default(),
                std::time::SystemTime::UNIX_EPOCH,
            )
            .expect("the update applies");
        assert!(!applied.zone.enabled(), "the update kept the zone off");
        let stopped = home()
            .with_enabled(false)
            .with_stopped(Arc::from("damaged"));
        assert!(!stopped.enabled(), "the stop kept the zone off");
    }

    /// An NS, MX, SRV or PTR target below a DNAME owner is refused (RFC 6672 section 5.1). The
    /// owner itself is no alias, so a target at the owner reads.
    #[test]
    fn a_target_below_a_dname_owner_is_refused() {
        let dname = || record("old.home.arpa", RecordType::DNAME, "home.example.");
        for (lines, rtype) in [
            ("@ IN MX 10 mail.old\n", RecordType::MX),
            ("_sip._udp IN SRV 0 5 5060 sip.old\n", RecordType::SRV),
            ("sub IN NS ns.old\n", RecordType::NS),
            ("p IN PTR host.old\n", RecordType::PTR),
        ] {
            let refused = refused_alone_and_in_the_set(lines, vec![dname()]);
            assert!(
                matches!(&refused, ZoneError::TargetBelowDname { rtype: found, dname, .. }
                    if *found == rtype && *dname == name("old.home.arpa")),
                "{lines}: {refused}"
            );
        }
        let zone = compiled("@ IN MX 10 old\n", vec![dname()]).expect("a target at the owner");
        assert!(zone.check_targets().is_ok());
        assert!(Zones::new(vec![zone], Served::Upstream).is_ok());

        // Below a DNAME of another zone of the set.
        let home = compiled("@ IN MX 10 mail.old.example.test.\n", Vec::new()).expect("home");
        let other = Zone::read(
            id("example-test"),
            name("example.test"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             old IN DNAME example.org.\n",
        )
        .expect("a zone with a DNAME");
        assert!(matches!(
            Zones::new(vec![home, other], Served::Upstream),
            Err(ZoneError::TargetBelowDname { .. })
        ));
    }

    /// A record in AliasMode is the one record of its SVCB or HTTPS set, and a CNAME is the one
    /// record of its name, so neither stands beside another (RFC 9460 section 2.4.2).
    #[test]
    fn a_record_in_alias_mode_stands_alone_in_its_set() {
        for lines in [
            "www IN HTTPS 0 cdn.example.net.\nwww IN HTTPS 1 . alpn=h2\n",
            "www IN HTTPS 0 cdn.example.net.\nwww IN HTTPS 0 cdn.example.org.\n",
            "_x IN SVCB 0 a.example.net.\n_x IN SVCB 1 b.example.net.\n",
        ] {
            assert!(
                matches!(
                    compiled(lines, Vec::new()),
                    Err(ZoneError::AliasModeBeside { .. })
                ),
                "{lines}"
            );
        }
        assert!(matches!(
            compiled(
                "www IN CNAME nas\nwww IN HTTPS 0 cdn.example.net.\n",
                Vec::new()
            ),
            Err(ZoneError::DataAtAlias { .. })
        ));
        // AliasMode beside other types, and ServiceMode records together, are fine.
        assert!(
            compiled(
                "@ IN HTTPS 0 cdn.example.net.\nsvc IN HTTPS 1 . alpn=h2\nsvc IN HTTPS 2 . alpn=h3\n",
                Vec::new()
            )
            .is_ok()
        );
    }

    /// One zone cannot see that another has a DNAME above its apex, so the set checks it.
    #[test]
    fn a_zone_below_a_dname_of_another_zone_is_refused() {
        let dname = record("old.home.arpa", RecordType::DNAME, "home.example.");
        let outer = compiled("", vec![dname]).expect("a zone with a DNAME");
        let inner = Zone::read(
            id("inner"),
            name("x.old.home.arpa"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n",
        )
        .expect("a zone below the owner");
        let refused = Zones::new(vec![outer, inner], Served::Upstream).expect_err("below a DNAME");
        let ZoneError::BelowDname {
            name: at, dname, ..
        } = &refused
        else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("x.old.home.arpa"));
        assert_eq!(dname, &name("old.home.arpa"));
    }

    fn dname(owner: &str, target: &str) -> Record<'static> {
        record(owner, RecordType::DNAME, target)
    }

    /// A zone at `apex` with a SOA and an NS set alone, and `extra`.
    fn zone_at(apex: &str, extra: Vec<Record<'static>>) -> Zone {
        let apex = name(apex);
        let text = "$TTL 300\n@ IN SOA ns.example.org. admin.example.org. ( 1 3600 600 604800 300 )\n\
                    @ IN NS ns.example.org.\n";
        let file = master::read(text, &apex).expect("lines that read");
        let mut records = file.records;
        records.extend(extra);
        let id = id(&apex.to_string().trim_end_matches('.').replace('.', "-"));
        Zone::compile(id, apex, records, file.anames).expect("a zone that compiles")
    }

    /// Two owners that map into each other, and one that maps into its own subtree. Each rewrite
    /// leads to the next until the name is too long.
    #[test]
    fn a_loop_of_dname_mappings_is_refused() {
        let refused = refusal(
            "",
            vec![
                dname("a.home.arpa", "b.home.arpa."),
                dname("b.home.arpa", "a.home.arpa."),
            ],
        );
        let ZoneError::DnameLoops { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("a.home.arpa"));
        assert!(matches!(
            refusal("", vec![dname("a.home.arpa", "x.a.home.arpa.")]),
            ZoneError::DnameLoops { .. }
        ));
        compiled(
            "",
            vec![
                dname("a.home.arpa", "b.home.arpa."),
                dname("b.home.arpa", "home.example."),
            ],
        )
        .expect("a chain of mappings that ends");
    }

    /// A DNAME above a name is a link of a chain, so a loop through an alias and a mapping is
    /// refused, and a chain through a mapping ends where the mapped name does.
    #[test]
    fn a_dname_is_a_link_of_a_chain() {
        let zone = compiled(
            "c IN CNAME x.a\n",
            vec![dname("a.home.arpa", "home.example.")],
        )
        .expect("a chain out of the zone");
        assert_eq!(
            zone.chain_step(&name("x.a.home.arpa")),
            Some(name("x.home.example"))
        );
        assert_eq!(
            zone.chain_step(&name("a.home.arpa")),
            None,
            "not its own owner"
        );
        let refused = refusal(
            "c IN CNAME x.a\nx IN CNAME c\n",
            vec![dname("a.home.arpa", "home.arpa.")],
        );
        assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");
    }

    /// A chain of DNAME links counts against the bound like a chain of aliases. A query below the
    /// first owner meets each owner in turn.
    #[test]
    fn a_chain_of_dname_links_past_the_bound_is_refused() {
        let chain = |links: usize| -> Vec<Record<'static>> {
            (0..links)
                .map(|n| {
                    let target = match n + 1 == links {
                        true => "elsewhere.example.".to_string(),
                        false => format!("a{}.home.arpa.", n + 1),
                    };
                    dname(&format!("a{n}.home.arpa"), &target)
                })
                .collect()
        };
        let eight = zone_at("home.arpa", chain(MAX_CHAIN));
        Zones::new(vec![eight], Served::Upstream).expect("eight links");
        let nine = zone_at("home.arpa", chain(MAX_CHAIN + 1));
        let refused = Zones::new(vec![nine], Served::Upstream).expect_err("nine links");
        assert!(
            matches!(refused, ZoneError::ChainTooLong { .. }),
            "{refused}"
        );
    }

    /// Eight DNAME links into a subtree that holds two aliases, `a` and `b`, of one link each. Only
    /// the count of the links into a name, the third pass of `Zones::check_chains`, sees the nine
    /// links, and it names `a`, whose key comes first, on every build. Breaks: take the first name
    /// past the bound in the order of the map, and either name comes back.
    #[test]
    fn a_dname_chain_into_two_aliases_is_refused_for_the_same_name_on_every_build() {
        let mut records: Vec<Record<'static>> = (0..MAX_CHAIN)
            .map(|n| {
                let target = match n + 1 == MAX_CHAIN {
                    true => "s.home.arpa.".to_string(),
                    false => format!("d{}.home.arpa.", n + 1),
                };
                dname(&format!("d{n}.home.arpa"), &target)
            })
            .collect();
        for owner in ["b.s.home.arpa", "a.s.home.arpa"] {
            records.push(record(owner, RecordType::CNAME, "elsewhere.example."));
        }
        let one = zone_at("home.arpa", records[..MAX_CHAIN].to_vec());
        Zones::new(vec![one], Served::Upstream).expect("eight links and no alias");
        for _ in 0..32 {
            let zone = zone_at("home.arpa", records.clone());
            let refused = Zones::new(vec![zone], Served::Upstream).expect_err("nine links");
            let ZoneError::ChainTooLong { name: at, .. } = &refused else {
                panic!("{refused}");
            };
            assert_eq!(at, &name("a.s.home.arpa"));
        }
    }

    /// A query below a DNAME owner can map onto a name that starts a chain of aliases, and the
    /// DNAME link counts with the aliases.
    #[test]
    fn a_dname_link_before_a_chain_of_aliases_counts() {
        let aliases = |count: usize| -> String {
            (0..count)
                .map(|n| match n == 0 {
                    true => "x.t IN CNAME c1\n".to_string(),
                    false => format!("c{n} IN CNAME c{}\n", n + 1),
                })
                .collect()
        };
        let mapping = || vec![dname("a.home.arpa", "t.home.arpa.")];
        let fits = compiled(&aliases(MAX_CHAIN - 1), mapping()).expect("seven aliases");
        Zones::new(vec![fits], Served::Upstream).expect("one DNAME link and seven aliases");
        let past = compiled(&aliases(MAX_CHAIN), mapping()).expect("eight aliases");
        let refused =
            Zones::new(vec![past], Served::Upstream).expect_err("one DNAME link and eight aliases");
        let ZoneError::ChainTooLong { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("x.t.home.arpa"));
    }

    /// An owner of 253 octets whose target is one label below it. The shortest name below the
    /// owner maps past 255 octets, so every rewrite is YXDOMAIN and nothing loops.
    #[test]
    fn a_dname_whose_every_rewrite_is_too_long_is_no_loop() {
        let owner = format!(
            "{}.{}.{}.{}.home.arpa",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(49)
        );
        assert_eq!(name(&owner).wire_len(), 253);
        let zone = compiled("", vec![dname(&owner, &format!("x.{owner}."))])
            .expect("no rewrite fits, so no loop");
        Zones::new(vec![zone], Served::Upstream).expect("no chain either");
    }

    /// Each zone sees one half of the loop, so the set refuses it.
    #[test]
    fn a_loop_of_dname_mappings_across_zones_is_refused() {
        let home = zone_at("home.arpa", vec![dname("a.home.arpa", "b.example.test.")]);
        let test = zone_at(
            "example.test",
            vec![dname("b.example.test", "a.home.arpa.")],
        );
        let refused = Zones::new(vec![home, test], Served::Upstream).expect_err("a loop");
        let ZoneError::DnameLoops { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(
            at,
            &name("b.example.test"),
            "the first owner in the order of the ids"
        );
    }

    /// `read` takes a cut with its DS set, and a DNAME, from the lines of a file.
    ///
    /// Each answers as it does when a test compiles the records: the cut with a referral below it
    /// and its DS set at it, and the DNAME with the mapping of a name below its owner.
    #[test]
    fn read_takes_a_cut_a_ds_set_and_a_dname_from_the_file() {
        let zone = with_line(&format!(
            "lab IN NS ns.lab\nns.lab IN A 192.168.5.2\nlab IN DS 12345 13 2 {SHA256}\n\
             old IN DNAME nas.home.arpa."
        ))
        .expect("a cut, its DS set and a DNAME");
        assert!(matches!(
            zone.look_up(&name("www.lab.home.arpa"), RecordType::A),
            Found::Referral(_)
        ));
        let Found::Data(ds) = zone.look_up(&name("lab.home.arpa"), RecordType::DS) else {
            panic!("the DS set of the cut");
        };
        assert_eq!(ds.len(), 1);
        let Found::Rewritten { alias, .. } = zone.look_up(&name("x.old.home.arpa"), RecordType::A)
        else {
            panic!("the mapping of the DNAME");
        };
        assert_eq!(alias.rdata, RData::Cname(name("x.nas.home.arpa")));
    }

    /// Two wrong names below one cut: the refusal names the same one on every run.
    #[test]
    fn a_refusal_below_a_cut_names_one_name_every_time() {
        let lines = format!("{CUTS}b.lab IN TXT \"x\"\na.lab IN TXT \"x\"\n");
        for _ in 0..20 {
            let refused = compiled(&lines, Vec::new()).expect_err("data below a cut");
            let ZoneError::BelowCut { name: at, .. } = &refused else {
                panic!("{refused}");
            };
            assert_eq!(at, &name("a.lab.home.arpa"));
        }
    }

    /// A chain that reaches a cut leaves the zone there. Without the stop, the wildcard covers the
    /// owner of the cut, and the chain reads as a loop through it.
    #[test]
    fn a_chain_stops_at_a_cut() {
        let lines = format!("{CUTS}* IN CNAME alias\nalias IN CNAME lab\nlate IN CNAME www.lab\n");
        let zone = compiled(&lines, Vec::new()).expect("a chain into a cut is no loop");
        assert!(zone.chain_alias(&name("lab.home.arpa")).is_none());
        assert!(zone.chain_alias(&name("www.lab.home.arpa")).is_none());
        assert!(zone.chain_alias(&name("alias.home.arpa")).is_some());
    }

    #[test]
    fn data_at_a_cut_is_refused() {
        // An address at the cut that its NS set does not name, and data of another type.
        for line in ["lab IN A 192.168.5.9", "lab IN TXT \"x\""] {
            let refused = compiled(&format!("{CUTS}{line}\n"), Vec::new()).expect_err(line);
            let ZoneError::DataAtCut { name: at, .. } = &refused else {
                panic!("{line}: {refused}");
            };
            assert_eq!(at, &name("lab.home.arpa"));
        }
    }

    #[test]
    fn data_below_a_cut_is_refused() {
        // An address no cut names, and a cut below a cut, which is data of the zone below.
        for (line, rtype) in [
            ("www.lab IN A 192.168.5.9", RecordType::A),
            ("deep.lab IN NS ns.lab", RecordType::NS),
        ] {
            let refused = compiled(&format!("{CUTS}{line}\n"), Vec::new()).expect_err(line);
            let ZoneError::BelowCut {
                cut, rtype: found, ..
            } = &refused
            else {
                panic!("{line}: {refused}");
            };
            assert_eq!(cut, &name("lab.home.arpa"));
            assert_eq!(*found, rtype);
        }
    }

    #[test]
    fn a_dname_owner_is_held_beside_its_data() {
        let dname = record("old.home.arpa", RecordType::DNAME, "home.example.");
        let zone = compiled("", vec![dname.clone()]).expect("a DNAME");
        assert_eq!(zone.dnames[&key_of(&name("old.home.arpa"))], dname);
        assert_eq!(
            zone.look_up(&name("old.home.arpa"), RecordType::DNAME),
            Found::Data(&[dname][..])
        );
    }

    /// The owner of a cut counts against the limit of names, beside the names above it.
    #[test]
    fn the_owners_of_cuts_count_against_the_names_of_a_zone() {
        let zone = compiled(CUTS, Vec::new()).expect("a zone with two cuts");
        let mut names = zone.names.clone();
        let refused = Zone::empty_names(&zone.id, &names, &zone.cuts, &zone.anames, &zone.apex);
        assert!(refused.is_ok());
        // Fill `names` to the limit less the two cuts, which then pass it.
        let base = names.len();
        for n in 0..(MAX_NAMES - base - 1) {
            let owner = name(&format!("h{n}.home.arpa"));
            names.insert(
                key_of(&owner),
                Held {
                    name: owner,
                    records: Vec::new(),
                },
            );
        }
        let refused = Zone::empty_names(&zone.id, &names, &zone.cuts, &zone.anames, &zone.apex)
            .expect_err("two cuts past the limit");
        assert!(
            matches!(refused, ZoneError::TooManyNames { .. }),
            "{refused}"
        );
    }

    #[test]
    fn a_zone_without_an_apex_ns_is_refused() {
        let refused = read("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n")
            .expect_err("an apex with no name server");
        let ZoneError::NoApexNs { apex, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(apex, &name("home.arpa"));

        // An NS at another name is not the apex's, so it does not satisfy the rule.
        let refused =
            read("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\nns IN A 192.168.1.2\n")
                .expect_err("still no name server for the zone itself");
        assert!(matches!(refused, ZoneError::NoApexNs { .. }), "{refused}");
    }

    #[test]
    fn the_apex_records_can_come_in_any_order() {
        // The apex NS check looks for one type among the records of one name by binary search, so
        // it needs them sorted. Review found the check running before the sort, which refused this
        // zone for having no name server. Every other test writes the SOA first and missed it.
        let zone = Zone::read(
            id("home-arpa"),
            name("home.arpa"),
            "$TTL 300\n\
             @ IN NS ns\n\
             @ IN A 192.168.1.1\n\
             @ IN SOA ns admin ( 1 3600 600 604800 300 )\n",
        )
        .expect("a zone whose apex records are not in type order");
        assert!(matches!(
            zone.look_up(&name("home.arpa"), RecordType::NS),
            Found::Data(_)
        ));
    }

    #[test]
    fn two_aliases_at_one_name_are_refused() {
        let refused = read(&format!("{HOME}two IN CNAME nas\ntwo IN CNAME printer\n"))
            .expect_err("one name pointing two ways");
        let ZoneError::TwoAliases { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at.to_string(), "two.home.arpa.");
    }

    #[test]
    fn one_set_of_records_with_two_lifetimes_is_refused() {
        let refused = read(&format!(
            "{HOME}host 60 IN A 192.168.1.90\nhost 300 IN A 192.168.1.91\n"
        ))
        .expect_err("one set of records, two lifetimes");
        let ZoneError::MixedTtl {
            name: at, rtype, ..
        } = &refused
        else {
            panic!("{refused}");
        };
        assert_eq!(at.to_string(), "host.home.arpa.");
        assert_eq!(*rtype, RecordType::A);

        // Two types at one name keep their own lifetimes, because they are two answers.
        read(&format!(
            "{HOME}host 60 IN A 192.168.1.90\nhost 300 IN AAAA 2001:db8::90\n"
        ))
        .expect("two types, two lifetimes");
    }

    /// A record written twice at one name is refused, also where a name in its data differs in
    /// case alone. The same data in two types, or at two names, is two records.
    #[test]
    fn a_record_twice_in_one_set_is_refused() {
        for twice in [
            "host IN A 192.168.1.90\nhost IN A 192.168.1.90\n",
            "host IN A 192.168.1.90\nhost IN A 192.168.1.91\nhost IN A 192.168.1.90\n",
            "@ IN MX 10 mail.home.arpa.\n@ IN MX 10 MAIL.home.arpa.\nmail IN A 192.168.1.2\n",
            "note IN TXT \"a\" \"b\"\nnote IN TXT \"a\" \"b\"\n",
        ] {
            let refused = read(&format!("{HOME}{twice}")).expect_err(twice);
            assert!(
                matches!(refused, ZoneError::Duplicate { .. }),
                "{twice}: {refused}"
            );
            assert!(refused.to_string().contains("twice"), "{refused}");
        }
        read(&format!(
            "{HOME}host IN A 192.168.1.90\nother IN A 192.168.1.90\n\
             note IN TXT \"a\"\nnote IN TXT \"A\"\n"
        ))
        .expect("one address at two names, and two strings that differ in case");
    }

    #[test]
    fn a_zone_that_names_more_names_than_the_limit_is_refused() {
        // Every label of an owner names a name above it, so a file well inside the record
        // limit can still name far more names than the zone holds. Each step below names ten.
        // Review found the gap.
        let steps = MAX_NAMES / 10 + 1;
        assert!(steps < MAX_RECORDS, "a file inside the record limit");
        let mut text = String::from(HOME);
        for step in 0..steps {
            text.push_str(&format!("a.b.c.d.e.f.g.h.i.host{step} IN A 192.168.1.10\n"));
        }
        let refused = read(&text).expect_err("more names than the limit");
        let ZoneError::TooManyNames { names, limit, .. } = refused else {
            panic!("{refused}");
        };
        assert!(names > limit, "{names} names past {limit}");
        assert_eq!(limit, MAX_NAMES);
    }

    #[test]
    fn a_name_a_line_wrote_is_counted_once() {
        // A name under the limit stays under it. Review found the count adding a name twice when
        // a line wrote a name that is also above another owner, which refused a zone of about
        // 48,000 names as a zone of about 53,000, under a limit of 50,000. Each step below names
        // eleven of them, and the steps fill nine tenths of the limit.
        let mut text = String::from(HOME);
        for step in 0..MAX_NAMES * 9 / 10 / 11 {
            text.push_str(&format!(
                "a.b.c.d.e.f.g.h.i.j.host{step} IN A 192.168.1.10\nhost{step} IN A 192.168.1.11\n"
            ));
        }
        let zone = read(&text).expect("a zone inside the name limit");
        assert!(matches!(
            zone.look_up(&name("j.host0.home.arpa"), RecordType::A),
            Found::NoData
        ));
    }

    #[test]
    fn a_record_outside_the_apex_is_refused() {
        let refused = with_line("other.example. IN A 192.168.1.50").expect_err("another zone");
        assert!(matches!(refused, ZoneError::Outside { .. }), "{refused}");
        assert!(refused.to_string().contains("other.example."), "{refused}");
    }

    #[test]
    fn an_ns_below_the_apex_makes_a_cut_and_one_at_it_does_not() {
        let zone = with_line("iot IN NS ns").expect("a delegation");
        assert!(zone.cut_at(&name("iot.home.arpa")).is_some());
        assert!(zone.cut_at(&name("home.arpa")).is_none());

        let zone = with_line("@ IN NS ns2").expect("a second name server for the zone itself");
        let Found::Data(records) = zone.look_up(&name("home.arpa"), RecordType::NS) else {
            panic!("the apex holds NS records");
        };
        assert_eq!(records.len(), 2);
    }

    /// A CNAME written in the generic form is a CNAME, and the zone holds it to the rules of one:
    /// `nas` holds an address, so an alias there is refused (ADR-066).
    #[test]
    fn a_cname_in_the_generic_form_is_held_to_the_rules_of_a_cname() {
        let refused = with_line(r"nas IN TYPE5 \# 15 036E617304686F6D65046172706100")
            .expect_err("an alias beside an address");
        assert!(
            matches!(refused, ZoneError::DataAtAlias { .. }),
            "{refused}"
        );
    }

    /// A null MX stands alone at its name (RFC 7505 section 3), and alone it reads.
    #[test]
    fn a_null_mx_beside_another_mx_is_refused() {
        with_line("nas IN MX 0 .").expect("a null MX alone");
        let refused = with_line("nas IN MX 0 .\nnas IN MX 10 mail.example.")
            .expect_err("a null MX and another");
        let ZoneError::NullMxBeside { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("nas.home.arpa"));
        // The host `.` with another preference is no null MX, so the rule does not reach it.
        with_line("nas IN MX 10 .\nnas IN MX 20 mail.example.").expect("two ordinary MX");
    }

    #[test]
    fn other_data_at_an_alias_is_refused() {
        let refused = with_line("files IN A 192.168.1.60").expect_err("data beside a CNAME");
        let ZoneError::DataAtAlias { name, rtype, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(name.to_string(), "files.home.arpa.");
        assert_eq!(*rtype, RecordType::A);
    }

    #[test]
    fn a_loop_of_aliases_is_refused() {
        let refused = read(&format!("{HOME}here IN CNAME there\nthere IN CNAME here\n"))
            .expect_err("two names pointing at each other");
        assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");

        let refused = read(&format!("{HOME}self IN CNAME self\n")).expect_err("a name at itself");
        assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");
    }

    /// A loop of two aliases is refused for the name whose key comes first, on every read. The
    /// check walked the map of names, whose order changes from one map to the next, so a read named
    /// either name. Break: walk `self.names.values()` in `Zone::check_chains`.
    #[test]
    fn a_loop_of_aliases_is_refused_for_the_same_name_on_every_read() {
        for _ in 0..32 {
            let refused = read(&format!(
                "{HOME}loop-b IN CNAME loop-a\nloop-a IN CNAME loop-b\n"
            ))
            .expect_err("two names pointing at each other");
            let ZoneError::ChainLoops { name, .. } = &refused else {
                panic!("{refused}");
            };
            assert_eq!(name.to_string(), "loop-a.home.arpa.");
        }
    }

    /// Two wildcards whose CNAMEs point into each other loop the same as two ordinary names do.
    ///
    /// Codex review found this passing validation and looping at query time instead, because
    /// `check_chains` only ever followed a literal owner's alias. `q.a.home.arpa` never has one
    /// of its own: it synthesizes from `*.a.home.arpa`, to `x.b.home.arpa`, which synthesizes
    /// from `*.b.home.arpa`, back to `x.a.home.arpa`, which synthesizes from `*.a.home.arpa`
    /// again (`02-decisions.md` ADR-056).
    #[test]
    fn a_loop_of_wildcard_aliases_is_refused() {
        let refused = read(&format!("{HOME}*.a IN CNAME x.b\n*.b IN CNAME x.a\n"))
            .expect_err("two wildcards pointing into each other");
        assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");
    }

    /// A wildcard's CNAME target can be an empty non-terminal without that being a loop.
    ///
    /// A second Codex pass found `chain_alias` skipping the `empty` check `look_up` already
    /// keeps: `q.a.home.arpa` is a real name here, because `z.q.a.home.arpa` holds a record, and
    /// a real name with no alias of its own ends a chain. Reading it as covered by `*.a`'s own
    /// wildcard instead made this valid zone refuse itself as a false loop.
    #[test]
    fn a_wildcard_cname_to_an_empty_non_terminal_is_not_a_loop() {
        read(&format!(
            "{HOME}*.a IN CNAME q.a\nz.q.a IN A 192.168.1.40\n"
        ))
        .expect("a wildcard alias to a real, if empty, name");
    }

    #[test]
    fn a_chain_longer_than_the_budget_is_refused() {
        // Eight links is the budget, so a ninth is one too many.
        let chain = |links: usize| {
            let mut text = String::from(HOME);
            for step in 0..links {
                text.push_str(&format!("hop{step} IN CNAME hop{}\n", step + 1));
            }
            text.push_str(&format!("hop{links} IN A 192.168.1.70\n"));
            read(&text)
        };

        let refused = chain(MAX_CHAIN + 1).expect_err("nine links");
        assert!(
            matches!(refused, ZoneError::ChainTooLong { .. }),
            "{refused}"
        );
        chain(MAX_CHAIN).expect("eight links, which is the budget");
    }

    #[test]
    fn a_zone_past_the_record_limit_is_refused() {
        let mut text = String::from("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n");
        for step in 0..MAX_RECORDS {
            text.push_str(&format!("host{step} IN A 192.168.1.10\n"));
        }
        let refused = read(&text).expect_err("one record past the limit");
        // The reader stops at the line that passes the limit, so the records never grow past
        // it in memory. `compile` keeps its own check for anything else that builds records.
        let ZoneError::Line { line, problem, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(*line, MAX_RECORDS + 2, "the line that passes the limit");
        assert_eq!(*problem, Problem::TooManyRecords { limit: MAX_RECORDS });
        assert!(
            refused.to_string().contains(&MAX_RECORDS.to_string()),
            "{refused}"
        );
    }

    #[test]
    fn the_longest_apex_answers() {
        let inner = Zone::read(
            id("iot-home-arpa"),
            name("iot.home.arpa"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nlight IN A 192.168.1.80\n",
        )
        .expect("a zone below the other one");
        let zones =
            Zones::new(vec![home(), inner], Served::Upstream).expect("two zones with two names");

        let found = zones
            .covering(&name("light.iot.home.arpa"))
            .expect("a zone holds it");
        assert_eq!(found.apex(), &name("iot.home.arpa"));

        let found = zones
            .covering(&name("nas.home.arpa"))
            .expect("the other one");
        assert_eq!(found.apex(), &name("home.arpa"));

        assert!(zones.covering(&name("example.com")).is_none());
        // The special names are in every set, so the count is those plus these two, less the
        // built-in `home.arpa` that this operator's own zone replaces.
        let bare = Zones::new(Vec::new(), Served::Upstream).expect("the special names alone");
        assert_eq!(zones.len(), bare.len() + 1);
        assert_eq!(
            zones.covering(&name("nas.home.arpa")).map(Zone::origin),
            Some(Origin::Operator),
            "the operator's zone took the name from the built-in one"
        );
    }

    /// A zone below `home.arpa`, with the lines this test needs added to it.
    fn iot(lines: &str) -> Zone {
        let text = format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.home.arpa.\n{lines}"
        );
        Zone::read(id("iot-home-arpa"), name("iot.home.arpa"), &text)
            .expect("a zone this test wrote")
    }

    #[test]
    fn a_loop_of_aliases_across_two_zones_is_refused() {
        // Each zone passes on its own, because each sees one link of the loop. Review found
        // that the pair reached the query path with only the runtime hop budget to stop it.
        let outer = read(&format!("{HOME}here IN CNAME there.iot.home.arpa.\n"))
            .expect("one link, which this zone cannot see the end of");
        let inner = iot("there IN CNAME here.home.arpa.\n");
        let refused =
            Zones::new(vec![outer, inner], Served::Upstream).expect_err("a loop between the two");
        assert!(matches!(refused, ZoneError::ChainLoops { .. }), "{refused}");
    }

    /// A loop across two zones, with two aliases of it in the first zone, is refused for the alias
    /// whose key comes first, on every build of the set. Break: walk `zone.names.values()` in
    /// `Zones::check_chains`.
    #[test]
    fn a_loop_across_two_zones_is_refused_for_the_same_name_on_every_build() {
        for _ in 0..32 {
            let outer = read(&format!(
                "{HOME}loop-c IN CNAME loop-d.iot.home.arpa.\n\
                 loop-a IN CNAME loop-b.iot.home.arpa.\n"
            ))
            .expect("two links, whose ends this zone cannot see");
            let inner =
                iot("loop-b IN CNAME loop-c.home.arpa.\nloop-d IN CNAME loop-a.home.arpa.\n");
            let refused = Zones::new(vec![outer, inner], Served::Upstream)
                .expect_err("a loop between the two");
            let ZoneError::ChainLoops { id, name } = &refused else {
                panic!("{refused}");
            };
            assert_eq!(id.as_str(), "home-arpa");
            assert_eq!(name.to_string(), "loop-a.home.arpa.");
        }
    }

    #[test]
    fn a_chain_across_two_zones_longer_than_the_budget_is_refused() {
        let mut outer = String::from(HOME);
        for step in 0..4 {
            outer.push_str(&format!("hop{step} IN CNAME hop{}\n", step + 1));
        }
        outer.push_str("hop4 IN CNAME x0.iot.home.arpa.\n");

        let mut inner = String::new();
        for step in 0..4 {
            inner.push_str(&format!("x{step} IN CNAME x{}\n", step + 1));
        }
        inner.push_str("x4 IN A 192.168.1.90\n");

        // Five links in one zone and four in the other, which is nine across the set.
        let refused = Zones::new(
            vec![
                read(&outer).expect("five links, under the budget on its own"),
                iot(&inner),
            ],
            Served::Upstream,
        )
        .expect_err("nine links across two zones");
        let ZoneError::ChainTooLong {
            name: at, limit, ..
        } = &refused
        else {
            panic!("{refused}");
        };
        assert_eq!(at.to_string(), "hop0.home.arpa.");
        assert_eq!(*limit, MAX_CHAIN);
    }

    #[test]
    fn a_chain_many_aliases_share_is_counted_from_each_of_them() {
        // The walk remembers how many links are left from a name, because otherwise every alias
        // pointing into one chain walks the whole chain again. The memory has to carry the
        // length, or a start far from the end passes a budget it is over.
        let build = |links: usize| {
            let mut outer = String::from(HOME);
            outer.push_str("hop0 IN CNAME hop1\nhop1 IN CNAME hop2\n");
            outer.push_str("hop2 IN CNAME x0.iot.home.arpa.\n");
            // Aliases into the middle of the chain, which is what the memory is for.
            for step in 0..50 {
                outer.push_str(&format!("spur{step} IN CNAME hop2\n"));
            }

            // Three links in the outer zone, so the rest of the budget sits in this one.
            let mut inner = String::new();
            for step in 0..links - 3 {
                inner.push_str(&format!("x{step} IN CNAME x{}\n", step + 1));
            }
            inner.push_str(&format!("x{} IN A 192.168.1.90\n", links - 3));
            // The inner zone comes first, because the walk takes the zones in order. Every name
            // of the chain below the crossing is in the memory by the time `hop0` is walked, so
            // the sum of the three links and the memory is the only thing that can refuse this.
            Zones::new(
                vec![iot(&inner), read(&outer).expect("a zone under the budget")],
                Served::Upstream,
            )
        };

        build(MAX_CHAIN).expect("eight links across the two zones, which is the budget");
        let refused = build(MAX_CHAIN + 1).expect_err("nine links across the two zones");
        let ZoneError::ChainTooLong { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at.to_string(), "hop0.home.arpa.");
    }

    #[test]
    fn two_zones_with_one_name_are_refused() {
        // Two directories, because that is the shape the operator has: one name in two files.
        // The message names both, or they read it and go looking for the other one.
        let second =
            Zone::read(id("home-arpa-copy"), name("home.arpa"), HOME).expect("a second copy");
        let refused =
            Zones::new(vec![home(), second], Served::Upstream).expect_err("one name, two answers");
        let ZoneError::TwoZones {
            id: first, twin, ..
        } = &refused
        else {
            panic!("{refused}");
        };
        assert_eq!(first.as_str(), "home-arpa");
        assert_eq!(twin.as_str(), "home-arpa-copy");
    }

    /// The zones of an operator hold one budget of records and one of names together, and one
    /// past either is refused. The boundary is held on the counts, because reading a million
    /// records costs a test far more than the sum it holds to.
    #[test]
    fn more_records_or_names_in_all_zones_than_the_budget_are_refused() {
        let mut budget = Budget::default();
        budget
            .spend(MAX_SET_RECORDS - 1, 0)
            .expect("inside the budget");
        budget.spend(1, MAX_SET_NAMES).expect("the budget itself");
        let refused = budget.spend(1, 0).expect_err("one record past the budget");
        let ZoneError::TooManySetRecords { records, limit } = refused else {
            panic!("{refused}");
        };
        assert_eq!((records, limit), (MAX_SET_RECORDS + 1, MAX_SET_RECORDS));
        assert!(refused.to_string().contains("1000000"), "{refused}");

        let refused = Budget::default()
            .spend(1, MAX_SET_NAMES + 1)
            .expect_err("one name past the budget");
        let ZoneError::TooManySetNames { names, limit } = refused else {
            panic!("{refused}");
        };
        assert_eq!((names, limit), (MAX_SET_NAMES + 1, MAX_SET_NAMES));
    }

    /// `Zone::names` is the count that `MAX_NAMES` bounds: owners, cut owners and the names above
    /// them. The budget of a set spends that count.
    #[test]
    fn a_zone_counts_its_owners_its_cuts_and_the_names_above_them() {
        // The feature file holds the apex, `ns`, `nas`, `printer` and `files`. `a.b` adds `a.b`
        // and `b`, and the cut at `lab` adds itself.
        let zone = with_line("a.b IN A 192.168.1.70\nlab IN NS ns.example.org.")
            .expect("a zone with a deep owner and a cut");
        assert_eq!(zone.names(), 8);
        let mut budget = Budget::default();
        budget.add(&zone).expect("one zone inside the budget");
    }

    /// The budget of a set counts each target of an ANAME as a record.
    #[test]
    fn the_budget_counts_the_targets_of_an_aname() {
        let zone = compiled(
            "@ IN ANAME lb1.example.net.\n@ IN ANAME lb2.example.net.\n",
            Vec::new(),
        )
        .expect("a zone with two ANAME records");
        let mut budget = Budget::default();
        budget
            .spend(MAX_SET_RECORDS - zone.records() - 2, 0)
            .expect("inside the budget");
        budget.add(&zone).expect("the budget itself");
        let mut budget = Budget::default();
        budget
            .spend(MAX_SET_RECORDS - zone.records() - 1, 0)
            .expect("inside the budget");
        assert!(matches!(
            budget.add(&zone),
            Err(ZoneError::TooManySetRecords { .. })
        ));
    }

    #[test]
    fn more_zones_than_the_limit_are_refused() {
        let zones = (0..=MAX_ZONES)
            .map(|step| {
                Zone::read(
                    id(&format!("z{step}")),
                    name(&format!("z{step}.home.arpa")),
                    "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n",
                )
                .expect("a zone with its SOA and its NS")
            })
            .collect();
        let refused = Zones::new(zones, Served::Upstream).expect_err("one zone past the limit");
        let ZoneError::TooManyZones { zones, limit } = refused else {
            panic!("{refused}");
        };
        assert_eq!(zones, MAX_ZONES + 1);
        assert_eq!(limit, MAX_ZONES);
    }

    #[test]
    fn an_id_is_checked_like_a_name() {
        assert_eq!(ZoneId::new("home-arpa").unwrap().as_str(), "home-arpa");
        assert_eq!(ZoneId::new(""), Err(IdProblem::Empty));
        assert!(matches!(
            ZoneId::new("../../etc"),
            Err(IdProblem::Character { .. })
        ));
        assert!(matches!(
            ZoneId::new("Home"),
            Err(IdProblem::Character { byte: b'H' })
        ));
        let long = "a".repeat(ZoneId::MAX + 1);
        assert!(matches!(ZoneId::new(&long), Err(IdProblem::TooLong { .. })));
    }

    #[test]
    fn an_empty_set_of_zones_covers_nothing() {
        let zones = Zones::default();
        assert!(zones.is_empty());
        assert!(zones.covering(&name("home.arpa")).is_none());
    }

    /// Each zone of a set says who put it there.
    ///
    /// A suffix forward reads this to decide whether it wins: it beats a zone this build serves
    /// and loses to a zone an operator wrote. A served zone that claimed to be an operator's would
    /// make a forward for a private reverse name unreachable, which is the main use of one.
    #[test]
    fn every_zone_of_a_set_says_who_put_it_there() {
        let zones = Zones::new(vec![home()], Served::Locally).expect("one zone and the built-in");
        assert_eq!(
            zones.covering(&name("home.arpa")).map(Zone::origin),
            Some(Origin::Operator)
        );
        for built_in in ["5.0.0.10.in-addr.arpa", "localhost", "test", "invalid"] {
            assert_eq!(
                zones.covering(&name(built_in)).map(Zone::origin),
                Some(Origin::BuiltIn),
                "{built_in} is this build's own"
            );
        }
    }

    /// An operator's zone above a served one still answers the names inside the served one.
    ///
    /// `in-addr.arpa` is two labels and the served `10.in-addr.arpa` is three, so the longest apex
    /// alone gave `5.0.0.10.in-addr.arpa` to a zone with nothing in it. Review found that, and the
    /// class now comes before the length.
    #[test]
    fn an_operator_zone_above_a_served_one_wins_inside_it() {
        let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                    5.0.0.10 IN PTR tablet.home.arpa.\n";
        let mine = Zone::read(id("reverse"), name("in-addr.arpa"), text).expect("a reverse zone");
        let zones =
            Zones::new(vec![mine], Served::Locally).expect("one zone and the built-in ones");

        let holder = zones
            .covering(&name("5.0.0.10.in-addr.arpa"))
            .expect("some zone holds it");
        assert_eq!(
            holder.id(),
            &id("reverse"),
            "the operator's own zone answers"
        );
        assert!(matches!(
            holder.look_up(&name("5.0.0.10.in-addr.arpa"), RecordType::PTR),
            Found::Data(_)
        ));
        // The served zone is still in the set, and asking for that class alone finds it.
        assert_eq!(
            zones
                .covering_in(&name("5.0.0.10.in-addr.arpa"), Origin::BuiltIn)
                .map(Zone::id),
            Some(&id("served-10-in-addr-arpa"))
        );
        assert_eq!(
            zones
                .covering_in(&name("5.0.0.10.in-addr.arpa"), Origin::Operator)
                .map(Zone::id),
            Some(&id("reverse"))
        );
    }

    /// A server with no zone of its own still answers the private reverse names and `localhost`.
    #[test]
    fn a_set_with_no_zone_in_it_serves_the_built_in_ones() {
        let zones = Zones::new(Vec::new(), Served::Locally).expect("the built-in zones alone");
        assert_eq!(
            zones.covering(&name("5.0.0.10.in-addr.arpa")).map(Zone::id),
            Some(&id("served-10-in-addr-arpa"))
        );
        assert!(zones.covering(&name("localhost")).is_some());
        assert!(zones.covering(&name("db.localhost")).is_some());
        // A name nothing serves is still nobody's, which is what sends it to the resolver.
        assert!(zones.covering(&name("example.com")).is_none());
    }

    /// [`Served::Upstream`] drops the reverse zones and keeps the special names.
    ///
    /// A router holds a true answer for a private reverse name, so that setting sends it there.
    /// No server holds a true answer for `localhost`, `test`, `invalid` or `home.arpa`, so those
    /// four stay here.
    #[test]
    fn a_set_that_sends_them_upstream_keeps_the_special_names() {
        let zones = Zones::new(Vec::new(), Served::Upstream).expect("the special names alone");
        assert!(zones.covering(&name("5.0.0.10.in-addr.arpa")).is_none());
        for apex in [
            "localhost",
            "db.localhost",
            "test",
            "invalid",
            "home.arpa",
            "nas.home.arpa",
            "local",
            "printer.local",
            "onion",
            "duskgytldkxiuqc6.onion",
            "resolver.arpa",
            "_dns.resolver.arpa",
        ] {
            assert!(zones.covering(&name(apex)).is_some(), "{apex} is served");
        }
        assert_eq!(zones.len(), 7, "the seven special names");
    }

    /// The `localhost` zone answers loopback for its own names and for no others.
    ///
    /// [`Zones::covering`] only asks a zone about the names it holds, but [`Zone::look_up`] is
    /// public. Review found a direct call answering `example.com` with the loopback addresses,
    /// because the fold ran on every name the map missed.
    #[test]
    fn loopback_addresses_stop_at_the_edge_of_the_zone() {
        let zones = Zones::new(Vec::new(), Served::Upstream).expect("the special names alone");
        let zone = zones
            .covering(&name("localhost"))
            .expect("localhost is served");
        assert!(matches!(
            zone.look_up(&name("db.localhost"), RecordType::A),
            Found::Made(_)
        ));
        for outside in ["example.com", "localhost.example.com", "test", "."] {
            assert_eq!(
                zone.look_up(&name(outside), RecordType::A),
                Found::Missing,
                "{outside} is not under localhost"
            );
        }
    }

    /// `resolver.arpa` and every name under it, in any case, and no other name.
    #[test]
    fn under_resolver_arpa_reads_the_last_two_labels() {
        for text in ["resolver.arpa", "_dns.resolver.arpa", "a.b.RESOLVER.Arpa"] {
            assert!(under_resolver_arpa(&name(text)), "{text}");
        }
        for text in [
            ".",
            "arpa",
            "resolver",
            "xresolver.arpa",
            "resolver.arpa.example",
            "home.arpa",
        ] {
            assert!(!under_resolver_arpa(&name(text)), "{text}");
        }
    }

    /// A zone of [`Shape::Empty`] answers NODATA for every type at every name under its apex, and
    /// its own records at the apex. A name outside the apex is not its name.
    #[test]
    fn an_empty_zone_answers_nodata_under_its_apex() {
        let mut zone = Zone::read(
            id("served-resolver-arpa"),
            name("resolver.arpa"),
            "$TTL 3600\n@ IN SOA @ nobody.invalid. 1 3600 600 604800 3600\n@ IN NS @\n",
        )
        .expect("an empty zone");
        zone.shape = Shape::Empty;
        for under in [
            "_dns.resolver.arpa",
            "foo.resolver.arpa",
            "a.b.resolver.arpa",
        ] {
            for rtype in [
                RecordType::SVCB,
                RecordType::A,
                RecordType::AAAA,
                RecordType::SOA,
                RecordType::TXT,
                RecordType::ANY,
            ] {
                assert_eq!(
                    zone.look_up(&name(under), rtype),
                    Found::NoData,
                    "{under} {rtype}"
                );
            }
        }
        assert!(matches!(
            zone.look_up(&name("resolver.arpa"), RecordType::SOA),
            Found::Data([record]) if record.record_type() == RecordType::SOA
        ));
        assert!(matches!(
            zone.look_up(&name("resolver.arpa"), RecordType::NS),
            Found::Data([_])
        ));
        assert_eq!(
            zone.look_up(&name("resolver.arpa"), RecordType::A),
            Found::NoData
        );
        for outside in ["example.com", "resolver.arpa.example.com"] {
            assert_eq!(
                zone.look_up(&name(outside), RecordType::A),
                Found::Missing,
                "{outside} is not under resolver.arpa"
            );
        }
    }

    /// An operator's own zone answers a name the built-in list also names.
    #[test]
    fn an_operator_zone_takes_over_a_served_one() {
        let mine = Zone::read(
            id("ten-in-addr-arpa"),
            name("10.in-addr.arpa"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n5.0.0 IN PTR nas.home.arpa.\n",
        )
        .expect("a reverse zone of my own");
        let zones = Zones::new(vec![mine], Served::Locally).expect("mine and the built-in ones");
        let found = zones
            .covering(&name("5.0.0.10.in-addr.arpa"))
            .expect("a zone holds it");
        assert_eq!(
            found.id(),
            &id("ten-in-addr-arpa"),
            "mine, not the built-in"
        );
        assert!(matches!(
            found.look_up(&name("5.0.0.10.in-addr.arpa"), RecordType::PTR),
            Found::Data(_)
        ));
        // The built-in zone is left out rather than refused, so the set is one zone shorter than
        // the list plus mine.
        let twins = zones
            .iter()
            .filter(|zone| *zone.apex() == name("10.in-addr.arpa"))
            .count();
        assert_eq!(twins, 1);
    }

    /// The built-in zones are added after the limit is checked, so they do not use up an
    /// operator's room.
    #[test]
    fn the_served_zones_do_not_count_against_the_limit() {
        let mine: Vec<Zone> = (0..MAX_ZONES)
            .map(|step| {
                Zone::read(
                    id(&format!("z{step}")),
                    name(&format!("z{step}.home.arpa")),
                    "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n",
                )
                .expect("a zone with its SOA and its NS")
            })
            .collect();
        let zones = Zones::new(mine, Served::Locally).expect("the limit is what an operator wrote");
        assert!(zones.len() > MAX_ZONES);
        assert!(zones.covering(&name("localhost")).is_some());
    }

    /// `localhost` is the one name an operator's own zone cannot answer its own way.
    #[test]
    fn a_zone_that_answers_localhost_with_another_address_is_refused() {
        let refused = Zone::read(
            id("localhost"),
            name("localhost"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN A 192.168.1.5\n",
        )
        .expect_err("an address that is not loopback");
        let ZoneError::NotLoopback {
            name: at, address, ..
        } = &refused
        else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("localhost"));
        assert_eq!(address.to_string(), "192.168.1.5");

        // The same for IPv6, and for a name under the apex.
        let refused = Zone::read(
            id("localhost"),
            name("localhost"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\ndb IN AAAA 2001:db8::5\n",
        )
        .expect_err("an IPv6 address that is not loopback");
        assert!(
            matches!(refused, ZoneError::NotLoopback { .. }),
            "{refused}"
        );

        // A zone under `localhost` is the same rule. The apex is what the last label decides.
        let refused = Zone::read(
            id("db-localhost"),
            name("db.localhost"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN A 10.0.0.1\n",
        )
        .expect_err("a zone under localhost");
        assert!(
            matches!(refused, ZoneError::NotLoopback { .. }),
            "{refused}"
        );

        // An alias is an address by another route.
        let refused = Zone::read(
            id("localhost"),
            name("localhost"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\ndb IN CNAME nas.home.arpa.\n",
        )
        .expect_err("an alias out of localhost");
        let ZoneError::LoopbackAlias { name: at, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(at, &name("db.localhost"));
    }

    /// An operator's own zone at or under `localhost` is refused, loopback addresses and all.
    ///
    /// An earlier version took the zone over and left the built-in one out. Review found that
    /// this breaks the promise RFC 6761 section 6.3 makes: every name under `localhost` resolves
    /// to loopback. A file with one address family, or with the apex alone, keeps the promise for
    /// some names and drops it for the rest, and no program on a client expects that.
    #[test]
    fn a_zone_of_an_operators_own_at_localhost_is_refused() {
        for (which, apex) in [
            ("the name itself", "localhost"),
            ("under it", "db.localhost"),
        ] {
            let mine = Zone::read(
                id("my-localhost"),
                name(apex),
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN A 127.0.0.2\n",
            )
            .expect("every address in it is loopback");
            for served in [Served::Locally, Served::Upstream] {
                let refused = Zones::new(vec![mine.clone()], served)
                    .expect_err("localhost is not an operator's");
                let ZoneError::ReservedZone {
                    apex: at, reserved, ..
                } = &refused
                else {
                    panic!("{which}: {refused}");
                };
                assert_eq!(at, &name(apex));
                assert_eq!(*reserved, "localhost");
            }
        }
    }

    /// Several zones put back at once are checked as one set: an MX target that one zone adds and
    /// another stops being an alias of passes, where a check after each zone refuses the first.
    #[test]
    fn several_zones_put_back_are_checked_as_one_set() {
        let zone = |id_text: &str, apex: &str, extra: &str| {
            let text = format!(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{extra}"
            );
            Zone::read(id(id_text), name(apex), &text).expect("a zone this test wrote")
        };
        let live = Zones::new(
            vec![
                zone("lab", "lab.test", ""),
                zone("home", "home.arpa", "mail IN CNAME ns\n"),
            ],
            Served::Locally,
        )
        .unwrap();
        let lab = zone("lab", "lab.test", "@ IN MX 10 mail.home.arpa.\n");
        let home = zone("home", "home.arpa", "mail IN A 192.0.2.25\n");
        assert!(matches!(
            live.with_zone(lab.clone()),
            Err(ZoneError::TargetIsAlias { .. })
        ));
        let next = live.with_zones(vec![lab, home]).unwrap();
        assert_eq!(next.len(), live.len());
        assert!(matches!(
            live.with_zones(vec![zone("other", "other.test", "")]),
            Err(ZoneError::NotHeld { .. })
        ));
    }

    /// A stopped zone keeps its name alone, whatever it held. Its ANAME, DNAME, cut, glue, wildcard
    /// and warning go. Its id, apex, SOA, shape, origin and policy stay.
    #[test]
    fn a_stopped_zone_keeps_its_name_alone() {
        let lines = format!(
            "{CUTS}sub IN NS ns1.sub\nsub IN NS ns.example.org.\n*.w IN TXT \"x\"\n\
             @ IN ANAME lb.example.net.\n"
        );
        let rule = UpdateRule::new(
            vec![dns_proto::IpNet::parse("192.168.1.2").expect("a network")],
            vec![NamePattern::parse("*.home.arpa").expect("a pattern")],
            UpdateTypes::Every,
            false,
        );
        let policy = UpdatePolicy::new(rule.into_iter().collect());
        let full = compiled(&lines, vec![dname("old.home.arpa", "home.example.")])
            .expect("a zone")
            .with_policy(policy);
        let (cut, glue) = (name("lab.home.arpa"), name("ns.lab.home.arpa"));
        let (below, wild) = (name("x.old.home.arpa"), name("a.w.home.arpa"));
        // Each structure is there before the stop.
        assert!(!full.warnings().is_empty() && !full.anames().is_empty());
        assert!(full.policy().is_some());
        assert!(full.cut_at(&cut).is_some_and(|cut| cut.glue().count() > 0));
        assert!(full.types_at(&glue).count() > 0);
        assert!(full.dname_at_or_above(&below).is_some());
        assert!(full.chain_step(&below).is_some());
        let answer = full.look_up(&wild, RecordType::TXT);
        assert!(
            matches!(answer, Found::Data(_) | Found::Made(_)),
            "{answer:?}"
        );
        let stopped = full.clone().with_stopped(Arc::from("damaged"));
        let counts = (stopped.records(), stopped.names(), stopped.holds().count());
        assert_eq!(counts, (0, 0, 0));
        assert!(stopped.warnings().is_empty() && stopped.anames().is_empty());
        assert!(stopped.cut_at(&cut).is_none());
        assert_eq!(stopped.types_at(&glue).count(), 0);
        for asked in [&glue, &below, &wild] {
            assert!(stopped.cut_at_or_above(asked).is_none(), "{asked}");
            assert!(stopped.dname_at_or_above(asked).is_none(), "{asked}");
            assert!(stopped.chain_step(asked).is_none(), "{asked}");
            assert_eq!(
                stopped.look_up(asked, RecordType::TXT),
                Found::Missing,
                "{asked}"
            );
        }
        assert_eq!((stopped.id(), stopped.apex()), (full.id(), full.apex()));
        assert_eq!(
            (stopped.soa(), stopped.origin()),
            (full.soa(), full.origin())
        );
        assert_eq!(
            (stopped.policy(), stopped.shape),
            (full.policy(), full.shape)
        );
        assert_eq!(stopped.negative_soa(), full.negative_soa());
    }

    /// A set stops the operator's zones it is given, with their reasons, and no other: not a zone
    /// this build serves, and not an id it does not hold. A stopped zone keeps its name alone. It
    /// holds no record and no name, and a zone made again from records stays stopped and empty.
    #[test]
    fn a_set_stops_the_zones_it_is_given() {
        let zone = |id_text: &str, apex: &str| {
            let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\n";
            Zone::read(id(id_text), name(apex), text).expect("a zone this test wrote")
        };
        let live = Zones::new(
            vec![zone("lab", "lab.test"), zone("home", "home.arpa")],
            Served::Locally,
        )
        .unwrap();
        let built_in = live
            .iter()
            .find(|zone| zone.origin() == Origin::BuiltIn)
            .expect("a zone this build serves")
            .id()
            .clone();
        let stopped = live.with_stopped(&[
            (id("home"), Arc::from("damaged")),
            (built_in.clone(), Arc::from("never")),
            (id("other"), Arc::from("never")),
        ]);
        assert_eq!(stopped.len(), live.len());
        for zone in stopped.iter() {
            let expected = (zone.id() == &id("home")).then_some("damaged");
            assert_eq!(zone.stopped(), expected, "{}", zone.id());
        }
        let home = stopped
            .iter()
            .find(|zone| zone.id() == &id("home"))
            .expect("the zone stopped above");
        assert_eq!((home.records(), home.names()), (0, 0));
        assert_eq!((home.apex(), home.soa().serial), (&name("home.arpa"), 1));
        let served = live.covering(&name("home.arpa")).expect("the zone served");
        assert!(served.records() > 0);
        let again = home
            .with_records(served.holds().cloned().collect(), served.times.clone())
            .expect("the stopped zone");
        assert_eq!((again.stopped(), again.records()), (Some("damaged"), 0));
        assert_eq!(live.with_stopped(&[]), live);
    }

    /// A set freezes the operator's zones it is given, and no other: not a zone this build serves,
    /// and not an id it does not hold. A frozen zone keeps its records and answers as before, and
    /// a zone made again from records, or after the replay of its freeze, stays frozen. A stopped
    /// zone is never frozen, and a frozen zone that is stopped is thawed.
    #[test]
    fn a_set_freezes_the_zones_it_is_given() {
        let zone = |id_text: &str, apex: &str| {
            let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\n";
            Zone::read(id(id_text), name(apex), text).expect("a zone this test wrote")
        };
        let live = Zones::new(
            vec![zone("lab", "lab.test"), zone("home", "home.arpa")],
            Served::Locally,
        )
        .unwrap();
        let built_in = live
            .iter()
            .find(|zone| zone.origin() == Origin::BuiltIn)
            .expect("a zone this build serves")
            .id()
            .clone();
        let freeze = journal::Frozen {
            sequence: 7,
            serial: 1,
            since: 1_791_374_400,
        };
        let frozen = live.with_frozen(&[
            (id("home"), freeze),
            (built_in, freeze),
            (id("other"), freeze),
        ]);
        assert_eq!(frozen.len(), live.len());
        for zone in frozen.iter() {
            let expected = (zone.id() == &id("home")).then_some(freeze);
            assert_eq!(zone.frozen(), expected, "{}", zone.id());
        }
        let home = frozen
            .covering(&name("home.arpa"))
            .expect("the zone frozen above");
        let served = live.covering(&name("home.arpa")).expect("the zone served");
        assert_eq!(home.holds().count(), served.holds().count());
        assert!(home.records() > 0, "a frozen zone keeps its records");
        let again = home
            .with_records(served.holds().cloned().collect(), served.times.clone())
            .expect("the frozen zone made again");
        assert_eq!(again.frozen(), Some(freeze));
        let replayed = home
            .replay(&journal::Transaction::freeze(8, 1, 1, [1; 16]))
            .expect("the freeze replays");
        assert_eq!(replayed.frozen(), Some(freeze));
        assert_eq!(
            served
                .clone()
                .with_stopped(Arc::from("damaged"))
                .with_frozen(Some(freeze))
                .frozen(),
            None,
            "a stopped zone is never frozen"
        );
        let stopped = frozen.with_stopped(&[(id("home"), Arc::from("damaged"))]);
        assert!(
            stopped.iter().all(|zone| zone.frozen().is_none()),
            "a frozen zone that is stopped is thawed"
        );
        assert_eq!(live.with_frozen(&[]), live);
    }

    /// A set with one zone changed shares each other zone of an operator, keeps their order and
    /// the zones this build serves, and runs every refusal of a set again: an unchanged zone whose
    /// MX target the new zone makes an alias is refused. A zone the set lacks, and a zone this build
    /// serves, are refused.
    #[test]
    fn a_new_set_shares_the_zones_that_did_not_change() {
        let zone = |id_text: &str, apex: &str, extra: &str| {
            let text = format!(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{extra}"
            );
            Zone::read(id(id_text), name(apex), &text).expect("a zone this test wrote")
        };
        let home = || zone("home", "home.arpa", "mail IN A 192.0.2.25\n");
        let lab = || zone("lab", "lab.test", "@ IN MX 10 mail.home.arpa.\n");
        for served in [Served::Locally, Served::Upstream] {
            let live = Zones::new(vec![home(), lab()], served).unwrap();
            assert_eq!(
                live.with_zone(home()).unwrap(),
                live,
                "the same zone, the same set"
            );

            let next = live
                .with_zone(zone("home", "home.arpa", "mail IN A 192.0.2.26\n"))
                .unwrap();
            assert_eq!(next.len(), live.len(), "the served zones come back");
            let held = |set: &Zones, which: &str| {
                set.zones
                    .iter()
                    .position(|zone| zone.id().as_str() == which)
                    .map(|at| Arc::clone(&set.zones[at]))
                    .unwrap()
            };
            assert!(
                Arc::ptr_eq(&held(&live, "lab"), &held(&next, "lab")),
                "shared"
            );
            let order = |set: &Zones| set.iter().map(|zone| zone.id().clone()).collect::<Vec<_>>();
            assert_eq!(order(&live), order(&next), "in their order");
            let mail = next.covering(&name("mail.home.arpa")).unwrap();
            assert!(
                mail.holds()
                    .any(|record| record.rdata.to_string() == "192.0.2.26")
            );

            let alias = zone("home", "home.arpa", "mail IN CNAME ns\n");
            let refused = live.with_zone(alias).unwrap_err();
            let ZoneError::TargetIsAlias { id: blamed, .. } = &refused else {
                panic!("{refused}");
            };
            assert_eq!(
                blamed.as_str(),
                "lab",
                "the zone that did not change is refused"
            );

            let refused = live.with_zone(zone("other", "other.test", "")).unwrap_err();
            assert!(
                matches!(refused, ZoneError::NotHeld { .. }),
                "a zone the set lacks"
            );
            let built_in = live
                .iter()
                .find(|zone| zone.origin() == Origin::BuiltIn)
                .cloned()
                .unwrap();
            let refused = live.with_zone(built_in).unwrap_err();
            assert!(
                matches!(refused, ZoneError::NotHeld { .. }),
                "a zone this build serves"
            );
        }
    }

    /// The served zones of the tests of `Zones::with_zones_from`.
    const SERVED_PAIR: &[&str] = &[
        "home-arpa home.arpa\nmail IN A 192.0.2.25\n",
        "example-test example.test\n@ IN MX 10 mail.home.arpa.\n",
    ];

    /// The `Arc` that `set` holds for the zone `which`.
    fn arc_of(set: &Zones, which: &str) -> Arc<Zone> {
        let found = set.zones.iter().find(|zone| zone.id().as_str() == which);
        Arc::clone(found.expect("a zone of the set"))
    }

    /// A zone taken from another set is the `Arc` that set holds, not a copy, and the zone that
    /// was not taken stays the one of this set. The records are the served ones again. The two
    /// sets are built apart, in another order and with another `Served`, and the result keeps the
    /// order of this set and the zones that it serves itself.
    #[test]
    fn a_set_takes_zones_from_another_by_their_arc() {
        let served = Zones::new(set_of(SERVED_PAIR), Served::Upstream).unwrap();
        let own = set_of(&[
            "example-test example.test\nwww IN A 192.0.2.80\n",
            "home-arpa home.arpa\nmail IN A 192.0.2.26\n",
        ]);
        let replayed = Zones::new(own.clone(), Served::Locally).unwrap();
        let back = replayed
            .with_zones_from(&served, &[id("home-arpa")])
            .unwrap();
        let home = arc_of(&back, "home-arpa");
        assert!(Arc::ptr_eq(&home, &arc_of(&served, "home-arpa")));
        let test = arc_of(&back, "example-test");
        assert!(Arc::ptr_eq(&test, &arc_of(&replayed, "example-test")));
        let mail = name("mail.home.arpa");
        let held = |set: &Zones| -> Vec<String> {
            let zone = set.covering(&mail).expect("home.arpa");
            let at_mail = zone.holds().filter(|record| record.name == mail);
            at_mail.map(|record| record.rdata.to_string()).collect()
        };
        assert_eq!(held(&replayed), ["192.0.2.26"]);
        assert_eq!(held(&back), ["192.0.2.25"]);
        let order = |set: &Zones| set.iter().map(|zone| zone.id().clone()).collect::<Vec<_>>();
        assert_eq!(
            order(&back),
            order(&replayed),
            "the order and the built-in zones"
        );
        assert!(
            order(&back).len() > order(&served).len(),
            "the reverse zones stay"
        );
        let [test, _] = <[Zone; 2]>::try_from(own).unwrap();
        let home = set_of(&[SERVED_PAIR[0]]).pop().unwrap();
        let expected = Zones::new(vec![test, home], Served::Locally).unwrap();
        assert_eq!(back, expected);
        assert_eq!(replayed.with_zones_from(&served, &[]).unwrap(), replayed);
    }

    /// The rules of a set run once, on the set with every zone taken. A zone taken alone whose MX
    /// names an alias of this set is refused. Taken with the zone that holds the name, it passes,
    /// and it comes first: the set with it alone is refused, and no rule runs on that set.
    #[test]
    fn a_set_with_zones_from_another_runs_the_rules() {
        let served = Zones::new(set_of(SERVED_PAIR), Served::Upstream).unwrap();
        let other = Zones::new(
            set_of(&[
                "home-arpa home.arpa\nmail IN CNAME ns\n",
                "example-test example.test",
            ]),
            Served::Upstream,
        )
        .unwrap();
        let refused = other
            .with_zones_from(&served, &[id("example-test")])
            .unwrap_err();
        let ZoneError::TargetIsAlias { id: blamed, .. } = &refused else {
            panic!("{refused}");
        };
        assert_eq!(blamed.as_str(), "example-test");
        let both = [id("example-test"), id("home-arpa")];
        assert_eq!(other.with_zones_from(&served, &both).unwrap(), served);
    }

    /// An id that either set does not hold as a zone of an operator is refused with that id: one
    /// that neither holds, one that the other set lacks, one that this set lacks, and a zone this
    /// build serves.
    #[test]
    fn a_set_refuses_an_id_that_either_set_lacks() {
        let served = Zones::new(set_of(SERVED_PAIR), Served::Upstream).unwrap();
        let home = Zones::new(set_of(&[SERVED_PAIR[0]]), Served::Upstream).unwrap();
        let built_in = served
            .iter()
            .find(|zone| zone.origin() == Origin::BuiltIn)
            .map(|zone| zone.id().clone())
            .unwrap();
        for (from, missing) in [
            (&served, id("other")),
            (&home, id("example-test")),
            (&served, built_in),
        ] {
            let ids = [id("home-arpa"), missing.clone()];
            let refused = served.with_zones_from(from, &ids);
            assert_eq!(refused, Err(ZoneError::NotHeld { id: missing }));
        }
        let refused = home.with_zones_from(&served, &[id("example-test")]);
        assert_eq!(
            refused,
            Err(ZoneError::NotHeld {
                id: id("example-test")
            })
        );
    }

    /// A budget with `records` and `names` already spent.
    fn spent(records: usize, names: usize) -> Budget {
        let mut budget = Budget::default();
        budget.spend(records, names).map(|()| budget).unwrap()
    }

    /// The zones, each behind its own `Arc`, as a set built at once takes them.
    fn shared(zones: &[Zone]) -> Vec<Arc<Zone>> {
        zones.iter().cloned().map(Arc::new).collect()
    }

    /// `Zones::unchecked` and then `UncheckedZones::check` give what a set built at once gives:
    /// the same set, or the same refusal. The kind of each refusal is written by hand, and so is
    /// whether it is a rule of the names, which `unchecked` gives, or a rule of the records, which
    /// it passes. The budget comes in already spent, so a set past it needs no million records.
    /// So the cases of the budget run through the private `check_from`, which the public `check`
    /// calls with an empty budget and nothing else. A public case would need about three million
    /// names: some 27,000 records with the longest names, in eleven zones. The one exception, a set
    /// past the budget that breaks a rule of the names too, comes last.
    #[test]
    fn check_gives_each_refusal_that_new_gives() {
        let many: Vec<String> = (0..=MAX_ZONES)
            .map(|at| format!("z{at} z{at}.home.arpa"))
            .collect();
        let owners: String = (0..=MAX_ANAME_OWNERS)
            .map(|at| format!("host{at} IN ANAME lb.example.net.\n"))
            .collect();
        let owners = format!("home-arpa home.arpa\n{owners}");
        let before_chain = [
            "home-arpa home.arpa\na IN DNAME t.example.test.\n",
            CHAIN_BELOW_T,
        ];
        let to_alias = [
            "home-arpa home.arpa\n@ IN MX 10 mail.example.test.\n",
            "example-test example.test\nmail IN CNAME lb.example.net.\n",
        ];
        let to_dname = [
            "home-arpa home.arpa\n@ IN MX 10 x.old.example.test.\n",
            "example-test example.test\nold IN DNAME example.org.\n",
        ];
        let to_owner = [
            "home-arpa home.arpa\n@ IN ANAME www.example.test.\n",
            "example-test example.test\nwww IN ANAME lb.example.net.\n",
        ];
        // `SERVED_PAIR` holds 6 records and 3 names: a SOA and an NS in each zone, the address of
        // mail.home.arpa and the MX of example.test, and the two apexes and mail.home.arpa.
        let full = (MAX_SET_RECORDS - 6, MAX_SET_NAMES - 3);
        let none = (0, 0);
        let pair = SERVED_PAIR.to_vec();
        // The files, what is spent of the budget first, the kind of the refusal, and whether it
        // is a rule of the names.
        let cases = [
            (pair.clone(), none, None, false),
            (pair.clone(), full, None, false),
            (
                pair.clone(),
                (full.0 + 1, 0),
                Some("TooManySetRecords"),
                false,
            ),
            (pair, (0, full.1 + 1), Some("TooManySetNames"), false),
            (
                many.iter().map(String::as_str).collect(),
                none,
                Some("TooManyZones"),
                true,
            ),
            (vec!["root ."], none, Some("RootZone"), true),
            (vec!["db db.localhost"], none, Some("ReservedZone"), true),
            (
                vec!["a home.arpa", "b home.arpa"],
                none,
                Some("TwoZones"),
                true,
            ),
            (BELOW_DNAME.to_vec(), none, Some("BelowDname"), false),
            (DNAME_LOOP.to_vec(), none, Some("DnameLoops"), false),
            (CHAIN_LOOP.to_vec(), none, Some("ChainLoops"), false),
            (before_chain.to_vec(), none, Some("ChainTooLong"), false),
            (to_alias.to_vec(), none, Some("TargetIsAlias"), false),
            (to_dname.to_vec(), none, Some("TargetBelowDname"), false),
            (to_owner.to_vec(), none, Some("AnameToAname"), false),
            (
                vec![owners.as_str()],
                none,
                Some("TooManyAnameOwners"),
                false,
            ),
        ];
        for (files, (records, names), kind, of_names) in cases {
            for served in [Served::Upstream, Served::Locally] {
                let zones = set_of(&files);
                let budget = spent(records, names);
                let whole = Zones::from_shared_after(shared(&zones), served, budget);
                let unchecked = Zones::unchecked(zones.clone(), served);
                let split = unchecked.clone().and_then(|set| set.check_from(budget));
                let refused = whole.as_ref().err().map(|error| format!("{error:?}"));
                let named = refused.as_deref().zip(kind);
                assert!(
                    named.is_none_or(|(error, kind)| error.starts_with(kind)),
                    "{refused:?}"
                );
                assert_eq!(refused.is_some(), kind.is_some(), "{kind:?}: {refused:?}");
                let by_names = whole.as_ref().err().filter(|_| of_names);
                assert_eq!(unchecked.as_ref().err(), by_names, "{kind:?}");
                assert_eq!(split, whole, "{kind:?}");
                if (records, names) == none {
                    assert_eq!(Zones::new(zones.clone(), served), whole, "{kind:?}");
                    let checked = Zones::unchecked(zones, served).and_then(UncheckedZones::check);
                    assert_eq!(checked, whole, "{kind:?}");
                }
            }
        }
        // A zone at the root holds a SOA and an NS. Past the budget, a set built at once names
        // the budget, which it spends first, and `unchecked` names the root.
        let root = set_of(&["root ."]);
        let budget = spent(MAX_SET_RECORDS - 1, 0);
        let whole = Zones::from_shared_after(shared(&root), Served::Upstream, budget);
        assert!(
            matches!(whole, Err(ZoneError::TooManySetRecords { .. })),
            "{whole:?}"
        );
        let unchecked = Zones::unchecked(root, Served::Upstream);
        assert!(
            matches!(unchecked, Err(ZoneError::RootZone { .. })),
            "{unchecked:?}"
        );
    }

    /// The budget counts the zones of an operator alone, in a set built at once and in a set
    /// checked after the rules of its names. A zone this build serves spends nothing, whether the
    /// set adds it or a caller passes a copy of it in. A stop leaves less to spend.
    #[test]
    fn the_budget_counts_the_zones_of_an_operator_alone() {
        let reverse = Zones::new(Vec::new(), Served::Locally)
            .unwrap()
            .iter()
            .find(|zone| zone.apex() == &name("168.192.in-addr.arpa"))
            .cloned()
            .unwrap();
        assert!(reverse.records() > 0);
        let mut zones = set_of(SERVED_PAIR);
        zones.push(reverse);
        // The 6 records of `SERVED_PAIR` fit, and one more does not.
        let full = spent(MAX_SET_RECORDS - 6, 0);
        let whole = Zones::from_shared_after(shared(&zones), Served::Locally, full);
        let unchecked = Zones::unchecked(zones, Served::Locally);
        let split = unchecked.and_then(|set| set.check_from(full));
        assert_eq!(whole.as_ref().err(), None);
        assert_eq!(split, whole);
        let set = whole.unwrap();
        let past = spent(MAX_SET_RECORDS - 5, 0);
        let refused = ZoneError::TooManySetRecords {
            records: MAX_SET_RECORDS + 1,
            limit: MAX_SET_RECORDS,
        };
        assert_eq!(set.check_from(past), Err(refused));
        let stopped = set.with_stopped(&[(id("home-arpa"), Arc::from("damaged"))]);
        assert_eq!(stopped.check_from(past), Ok(()));
    }

    /// `home.arpa` at its files, where `mail` is an alias that the MX of `example.test` names.
    const HOME_ALIAS: &str = "home-arpa home.arpa\nmail IN CNAME ns\n";

    /// The files of a set can break a rule of the records that the set as served keeps: an MX
    /// that names an alias, which a replay turns into an address. The unchecked set takes the
    /// replay in place, and the check passes on the set as served. The set at its files is
    /// refused. The other way round, a replay that adds the alias goes in unchecked, and the
    /// check refuses it.
    #[test]
    fn an_unchecked_set_takes_its_replays_before_the_check() {
        let files = set_of(&[HOME_ALIAS, SERVED_PAIR[1]]);
        let unchecked = Zones::unchecked(files, Served::Locally).unwrap();
        let at_files = unchecked.clone().check();
        let Err(ZoneError::TargetIsAlias { id: blamed, .. }) = &at_files else {
            panic!("{at_files:?}");
        };
        assert_eq!(blamed.as_str(), "example-test");
        let served = unchecked
            .with_zones(set_of(&[SERVED_PAIR[0]]))
            .unwrap()
            .check();
        let expected = Zones::new(set_of(SERVED_PAIR), Served::Locally).unwrap();
        assert_eq!(served, Ok(expected));

        let unchecked = Zones::unchecked(set_of(SERVED_PAIR), Served::Locally).unwrap();
        let replaced = unchecked.with_zones(set_of(&[HOME_ALIAS])).unwrap();
        let refused = replaced.check();
        let Err(ZoneError::TargetIsAlias { id: blamed, .. }) = &refused else {
            panic!("{refused:?}");
        };
        assert_eq!(blamed.as_str(), "example-test");
    }

    /// An unchecked set lists each zone of an operator and each zone this build serves, in the
    /// order that the set gives after its check. The zones of an operator come first, in the
    /// order of the input, and they are the zones that went in.
    #[test]
    fn an_unchecked_set_lists_its_zones_as_the_checked_set_does() {
        let files = set_of(&[SERVED_PAIR[1], SERVED_PAIR[0]]);
        let unchecked = Zones::unchecked(files.clone(), Served::Locally).unwrap();
        let listed: Vec<Zone> = unchecked.iter().cloned().collect();
        assert_eq!(listed.get(..2), Some(&files[..]));
        let built_in = listed.iter().skip(2);
        assert!(
            built_in
                .clone()
                .all(|zone| zone.origin() == Origin::BuiltIn)
        );
        assert!(
            built_in.count() > 2,
            "the zones this build serves, the reverse ones included"
        );
        let checked = unchecked.clone().check().unwrap();
        assert!(listed.iter().eq(checked.iter()));
        assert_eq!(unchecked.iter().len(), checked.len());
    }

    /// An unchecked set stops its zones before the check, as the start stops a zone for its
    /// journal. The set at its files is refused, and with the zone stopped, it is the set of the
    /// same zones with that zone stopped. An id that the set does not hold is passed over, so
    /// the set stays refused.
    #[test]
    fn an_unchecked_set_stops_its_zones_before_the_check() {
        let files = set_of(&[HOME_ALIAS, SERVED_PAIR[1]]);
        let unchecked = Zones::unchecked(files.clone(), Served::Locally).unwrap();
        let reason: Arc<str> = Arc::from("damaged");
        let stops = [(id("home-arpa"), Arc::clone(&reason))];
        let served = unchecked.with_stopped(&stops).check();
        let mut expected = files;
        expected[0] = expected[0].clone().with_stopped(reason);
        assert_eq!(served, Ok(Zones::new(expected, Served::Locally).unwrap()));
        let other = [(id("other"), Arc::from("damaged"))];
        let refused = unchecked.with_stopped(&other).check();
        assert!(
            matches!(refused, Err(ZoneError::TargetIsAlias { .. })),
            "{refused:?}"
        );
    }

    /// The rules of the names run again on each zone in place, with the refusal that
    /// `Zones::with_zones` gives: a zone at the apex of another, at the root, or at a reserved
    /// name. The same id at its own apex passes. A zone that the set does not hold, and a zone
    /// this build serves, are refused.
    #[test]
    fn an_unchecked_set_runs_the_rules_of_the_names_on_each_zone_in_place() {
        let unchecked = Zones::unchecked(set_of(SERVED_PAIR), Served::Upstream).unwrap();
        let served = Zones::new(set_of(SERVED_PAIR), Served::Upstream).unwrap();
        for (file, kind) in [
            ("example-test home.arpa", "TwoZones"),
            ("example-test .", "RootZone"),
            ("example-test db.localhost", "ReservedZone"),
        ] {
            let refused = unchecked.with_zones(set_of(&[file])).unwrap_err();
            assert!(format!("{refused:?}").starts_with(kind), "{refused:?}");
            assert_eq!(served.with_zones(set_of(&[file])), Err(refused), "{file}");
        }
        let own = set_of(&["example-test example.test\nwww IN A 192.0.2.80\n"]);
        let checked = unchecked.with_zones(own.clone()).unwrap().check();
        assert_eq!(checked, served.with_zones(own));
        assert!(checked.is_ok(), "{checked:?}");
        let built_in = served
            .iter()
            .find(|zone| zone.origin() == Origin::BuiltIn)
            .cloned()
            .unwrap();
        let missing = set_of(&["other other.test"]);
        for (zones, which) in [
            (missing, id("other")),
            (vec![built_in.clone()], built_in.id),
        ] {
            let refused = unchecked.with_zones(zones);
            assert_eq!(refused.err(), Some(ZoneError::NotHeld { id: which }));
        }
    }

    /// Two zones at `db.localhost` break two rules, and `localhost` is the one reported.
    ///
    /// A zone at `localhost` is a mistake an operator can act on. Two zones with one name is the
    /// same mistake said less usefully here, because the name is the reason both are refused.
    /// Review found the two checks in one loop, where the file order decided which came out.
    #[test]
    fn a_pair_of_localhost_zones_is_refused_for_the_name_first() {
        let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                    @ IN A 127.0.0.1\n";
        let zones: Vec<Zone> = ["first", "second"]
            .into_iter()
            .map(|which| {
                Zone::read(id(which), name("db.localhost"), text)
                    .expect("every address is loopback")
            })
            .collect();
        let refused =
            Zones::new(zones, Served::Locally).expect_err("localhost is not an operator's");
        assert!(
            matches!(refused, ZoneError::ReservedZone { .. }),
            "{refused}"
        );
    }

    /// A zone of several files names the file of a refused line, and warns about a file that no
    /// `$INCLUDE` reads.
    #[test]
    fn a_zone_of_several_files_names_its_files() {
        let start = format!("{HOME}$INCLUDE iot.zone iot\n");
        let mut files = Files::one(&start);
        files.insert(
            "iot.zone",
            "plug IN A 192.168.2.1\nlamp IN A not-an-address\n",
        );
        let refused = Zone::read_files(id("home-arpa"), name("home.arpa"), &files)
            .expect_err("an address that is not one");
        assert!(
            matches!(&refused, ZoneError::Line { file, line: 2, .. } if file == "iot.zone"),
            "{refused:?}"
        );
        assert!(refused.to_string().contains("iot.zone line 2"), "{refused}");

        files.insert("iot.zone", "plug IN A 192.168.2.1\n");
        files.insert("old.zone", "nas IN A 192.168.1.99\n");
        let zone = Zone::read_files(id("home-arpa"), name("home.arpa"), &files)
            .expect("an unread file is no refusal");
        assert_eq!(
            zone.warnings(),
            [ZoneWarning::Unread {
                id: id("home-arpa"),
                file: String::from("old.zone")
            }]
        );
    }

    /// A backslash right before a CRLF line end reads as every build read it, with the CR in the
    /// word, and the zone warns once for the file, with the first line and the count of such lines
    /// (ADR-174). Its warning comes before the one of a backslash at the end of the same file.
    #[test]
    fn a_backslash_before_a_crlf_line_end_warns_with_its_first_line_and_count() {
        let read = |extra: &str| {
            let text = format!("{HOME}{extra}");
            Zone::read(id("home-arpa"), name("home.arpa"), &text).expect("it loads")
        };
        let zone = read("note IN TXT a\\\r\n");
        assert_eq!(
            zone.warnings(),
            [ZoneWarning::EscapedCrlf {
                id: id("home-arpa"),
                file: String::from("records.zone"),
                line: 9,
                lines: 1,
            }]
        );
        assert_eq!(
            zone.warnings()[0].to_string(),
            "zone home-arpa: the file records.zone has a backslash right before a CRLF line end on \
             line 9, so the server keeps the CR in the word. Remove the backslash if it was not \
             meant, or write \\013 for a CR. A new text of the file that keeps it is refused"
        );
        let Found::Data([record]) = zone.look_up(&name("note.home.arpa"), RecordType::TXT) else {
            panic!("the TXT record");
        };
        let RData::Txt(text) = &record.rdata else {
            panic!("a TXT record: {record:?}");
        };
        assert_eq!(text.strings().collect::<Vec<_>>(), [&b"a\r"[..]]);

        let said = |zone: &Zone| -> Vec<String> {
            zone.warnings().iter().map(ToString::to_string).collect()
        };
        let two = read("note IN TXT a\\\r\nmore IN TXT b\\\r\n");
        assert_eq!(
            said(&two),
            [
                "zone home-arpa: the file records.zone has a backslash right before a CRLF line \
                 end on line 9, and on 1 more line, so the server keeps the CR in the word. Remove \
                 the backslash if it was not meant, or write \\013 for a CR. A new text of the file \
                 that keeps it is refused"
            ]
        );
        let three = read("note IN TXT a\\\r\nmore IN TXT b\\\r\nlast IN TXT c\\\r\n");
        assert_eq!(
            said(&three),
            [
                "zone home-arpa: the file records.zone has a backslash right before a CRLF line \
                 end on line 9, and on 2 more lines, so the server keeps the CR in the word. Remove \
                 the backslash if it was not meant, or write \\013 for a CR. A new text of the file \
                 that keeps it is refused"
            ]
        );
        let both = read("note IN TXT a\\\r\nend IN TXT b\\");
        assert_eq!(
            both.warnings(),
            [
                ZoneWarning::EscapedCrlf {
                    id: id("home-arpa"),
                    file: String::from("records.zone"),
                    line: 9,
                    lines: 1,
                },
                ZoneWarning::DanglingEscape {
                    id: id("home-arpa"),
                    file: String::from("records.zone"),
                    line: 10,
                },
            ]
        );
        // The control: a CRLF line end with no backslash before it.
        assert!(read("note IN TXT a\r\n").warnings().is_empty());
    }

    /// The check of a new text refuses the first backslash right before a CRLF line end, with the
    /// refusal of a backslash before an LF line end, before a backslash at the end of the text and
    /// whatever error comes before it (ADR-174). The controls pass: an escaped backslash, a CR
    /// before a second CR, a comment and a quoted string.
    #[test]
    fn a_new_text_with_a_backslash_before_a_crlf_line_end_is_refused() {
        let check = |text: &str| Zone::check_new_text(&id("home-arpa"), "records.zone", text);
        let refused = check(&format!("{HOME}note IN TXT a\\\r\n")).expect_err("such a text");
        assert_eq!(
            refused,
            ZoneError::Line {
                id: id("home-arpa"),
                file: String::from("records.zone"),
                line: 9,
                problem: Problem::EscapedLineEnd,
            }
        );
        assert_eq!(
            refused.to_string(),
            "zone home-arpa records.zone line 9: a backslash escapes the end of the line"
        );
        let both = check(&format!("{HOME}note IN TXT a\\\r\nend IN TXT b\\"));
        assert!(
            matches!(
                both,
                Err(ZoneError::Line {
                    line: 9,
                    problem: Problem::EscapedLineEnd,
                    ..
                })
            ),
            "{both:?}"
        );
        // The line ends come in order: a backslash before an LF on line 9 comes before one before a
        // CRLF on line 10, and the other way round (review REC-001).
        for (text, line) in [
            ("a IN TXT b\\\nc IN TXT d\\\r\n", 9),
            ("a IN TXT b\\\r\nc IN TXT d\\\n", 9),
            ("a IN TXT b\nc IN TXT d\\\n", 10),
        ] {
            let refused = check(&format!("{HOME}{text}"));
            assert_eq!(
                refused,
                Err(ZoneError::Line {
                    id: id("home-arpa"),
                    file: String::from("records.zone"),
                    line,
                    problem: Problem::EscapedLineEnd,
                }),
                "{text:?}"
            );
        }
        let earlier = check("bad IN TXT \"open\r\nnote IN TXT ( a\r\n b\\\r\n");
        assert!(
            matches!(
                earlier,
                Err(ZoneError::Line {
                    line: 3,
                    problem: Problem::EscapedLineEnd,
                    ..
                })
            ),
            "{earlier:?}"
        );
        for text in [
            "note IN TXT a\\\\\r\n",
            "note IN TXT a\\\r\r\n",
            "note IN TXT a ; c\\\r\n",
            "note IN TXT \"a\\\r\"\r\n",
            "note IN TXT a\r\n",
            "note IN TXT a\\\\\n",
        ] {
            assert_eq!(check(&format!("{HOME}{text}")), Ok(()), "{text:?}");
        }
    }

    /// A backslash at the very end of a file reads as every build read it, and the zone warns
    /// with the file and the line, in an included file too (ADR-173). The check of a new text
    /// refuses the same text at the same line, and passes a text that does not end so.
    #[test]
    fn a_backslash_at_the_end_of_a_file_warns_and_a_new_text_is_refused() {
        let text = format!("{HOME}note IN TXT a\\");
        let zone = Zone::read(id("home-arpa"), name("home.arpa"), &text).expect("it loads");
        assert_eq!(
            zone.warnings(),
            [ZoneWarning::DanglingEscape {
                id: id("home-arpa"),
                file: String::from("records.zone"),
                line: 9,
            }]
        );
        assert_eq!(
            zone.warnings()[0].to_string(),
            "zone home-arpa: the file records.zone ends on line 9 in a backslash that escapes \
             nothing, so the server drops it. Remove it if it was not meant, or write \"\" for an \
             empty word or \\\\ for a backslash. A new text of the file that keeps it is refused"
        );
        let refused = Zone::check_new_text(&id("home-arpa"), "records.zone", &text)
            .expect_err("a new text that ends so");
        assert_eq!(
            refused,
            ZoneError::Line {
                id: id("home-arpa"),
                file: String::from("records.zone"),
                line: 9,
                problem: Problem::DanglingEscape,
            }
        );
        assert_eq!(
            refused.to_string(),
            "zone home-arpa records.zone line 9: the file ends in a backslash that escapes \
             nothing. Remove it if it was not meant, or write \"\" for an empty word or \\\\ \
             for a backslash"
        );

        let start = format!("{HOME}$INCLUDE iot.zone iot\n");
        let mut files = Files::one(&start);
        files.insert("iot.zone", "plug IN A 192.168.2.1\nnote IN TXT a\\");
        let zone = Zone::read_files(id("home-arpa"), name("home.arpa"), &files).expect("it loads");
        assert_eq!(
            zone.warnings(),
            [ZoneWarning::DanglingEscape {
                id: id("home-arpa"),
                file: String::from("iot.zone"),
                line: 2,
            }]
        );

        // The controls: no warning and no refusal without it.
        let clean = format!("{HOME}note IN TXT a\n");
        let zone = Zone::read(id("home-arpa"), name("home.arpa"), &clean).expect("it loads");
        assert!(zone.warnings().is_empty(), "{:?}", zone.warnings());
        assert_eq!(
            Zone::check_new_text(&id("home-arpa"), "records.zone", &clean),
            Ok(())
        );
    }

    /// The manual page names every limit this file sets, with the number this file sets it to.
    ///
    /// The phrase around each number is part of the test. A page that holds the bare digits
    /// passes a test that reads digits alone, even where the sentence says something else.
    #[test]
    fn the_manual_names_every_limit() {
        let page = manual::flowed();
        let said = [
            format!("{} zones", manual::number(MAX_ZONES)),
            format!("{} records in one zone", manual::number(MAX_RECORDS)),
            format!("{} names in one zone", manual::number(MAX_NAMES)),
            format!(
                "{} records in all zones together",
                manual::number(MAX_SET_RECORDS)
            ),
            format!(
                "{} names in all zones together",
                manual::number(MAX_SET_NAMES)
            ),
            format!("a chain of {} aliases", manual::number(MAX_CHAIN)),
            format!("follows {} links", manual::number(MAX_CHAIN)),
            format!("nest {} deep", manual::number(MAX_INCLUDE_DEPTH)),
            format!(
                "reads {} files and {} MiB of text",
                manual::number(MAX_FILES),
                MAX_TEXT_BYTES / (1024 * 1024)
            ),
        ];
        let missing: Vec<&String> = said.iter().filter(|text| !page.contains(*text)).collect();
        assert!(
            missing.is_empty(),
            "manual/zones.md does not say {missing:?}"
        );
    }
}
