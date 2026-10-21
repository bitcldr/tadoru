//! The types of a row of `record_changes` (ADR-095, Decision 6). Each holds its bounds, so a row
//! that a type holds is a row that the table takes, and a reader that gets one holds a row that
//! the table keeps.

use tadoru_core::CommandId;

use super::super::{JournalPlace, truncated};

/// How long the key of a record change lasts after its row settles, in seconds (ADR-095 Decision
/// 10).
///
/// A settled row answers at a time `now` while `now` is before its settlement plus this window, by
/// the wall clock, as the decision has it. A row whose settlement is past `now`, as after the
/// clock steps back, answers too. That fails safe: it brings back the first answer of the same
/// key, and never applies a change twice. A settlement so late that the end of its window passes
/// the range of the time answers at every time. A pending row has no end.
pub const RECORD_CHANGE_WINDOW: i64 = 24 * 60 * 60;

/// The most octets of the excerpt of a refused line (ADR-095 Decision 2).
pub const MAX_EXCERPT: usize = 200;
/// The most lines of a request, `set_ttl` items included, and so the most outcomes of a row.
pub const MAX_RECORD_LINES: usize = 1000;
/// The most octets of a stored answer (ADR-095 Decision 6).
pub const MAX_ANSWER: usize = 16 * 1024;

/// The key id of a record change: the first 16 octets of the hash of a caller and a key (ADR-095
/// Decision 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordKey([u8; 16]);

impl RecordKey {
    pub fn new(octets: [u8; 16]) -> Self {
        Self(octets)
    }

    pub fn octets(&self) -> [u8; 16] {
        self.0
    }

    /// The command id of this key with the random octets `drawn`: `records:`, the hex of the key
    /// id, `:` and the hex of `drawn`, 73 characters. `None` where an id cannot hold it, which
    /// `CommandId::MAX_LEN` rules out.
    pub fn command(&self, drawn: [u8; 16]) -> Option<CommandId> {
        CommandId::new(format!("records:{}:{}", hex(&self.0), hex(&drawn)))
    }
}

/// The place of a record change in a journal: the journal id and a sequence that the ledger
/// holds, at most `i64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordPlace(JournalPlace);

impl RecordPlace {
    /// `None` for a sequence past `i64::MAX`, which no row holds.
    pub fn new(place: JournalPlace) -> Option<Self> {
        i64::try_from(place.sequence).is_ok().then_some(Self(place))
    }

    pub fn place(self) -> JournalPlace {
        self.0
    }
}

/// The version of the inputs of the records of a zone, which the `ETag` of an answer names
/// (ADR-095 Decision 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordsVersion([u8; 16]);

impl RecordsVersion {
    pub fn new(octets: [u8; 16]) -> Self {
        Self(octets)
    }

    pub fn octets(&self) -> [u8; 16] {
        self.0
    }
}

/// One of the five lists of a request (ADR-095 Decision 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordList {
    Add,
    Remove,
    TurnOff,
    TurnOn,
    SetTtl,
}

impl RecordList {
    const ALL: [Self; 5] = [
        Self::Add,
        Self::Remove,
        Self::TurnOff,
        Self::TurnOn,
        Self::SetTtl,
    ];

    /// The name of the list in a request and in a row.
    pub fn label(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::TurnOff => "turn_off",
            Self::TurnOn => "turn_on",
            Self::SetTtl => "set_ttl",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|list| list.label() == label)
    }
}

/// The outcome of one line: its list, and whether it acted or was in effect already.
///
/// A row keeps it as one octet: the index of its list (`add` 0, `remove` 1, `turn_off` 2,
/// `turn_on` 3, `set_ttl` 4) times two, plus one where the line acted. So the recovery builds the
/// body of an answer, list by list, from the row alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordOutcome {
    pub list: RecordList,
    pub acted: bool,
}

/// The outcome of each line of a change, 1 to [`MAX_RECORD_LINES`], in the order sent, and the
/// serial of the zone after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordOutcomes {
    lines: Vec<RecordOutcome>,
    serial: u32,
}

impl RecordOutcomes {
    /// `None` for no line, or for more than [`MAX_RECORD_LINES`].
    pub fn new(lines: Vec<RecordOutcome>, serial: u32) -> Option<Self> {
        (1..=MAX_RECORD_LINES)
            .contains(&lines.len())
            .then_some(Self { lines, serial })
    }

    pub fn lines(&self) -> &[RecordOutcome] {
        &self.lines
    }

    pub fn serial(&self) -> u32 {
        self.serial
    }
}

/// An excerpt of a refused line: the line cut at the last character boundary at or before
/// [`MAX_EXCERPT`] octets, as ADR-095 Decision 2 cuts it, with no NUL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt(String);

impl Excerpt {
    /// The excerpt of `line`, cut. `None` for a line that holds a NUL.
    pub fn new(line: &str) -> Option<Self> {
        (!line.contains('\0')).then(|| Self(truncated(line, MAX_EXCERPT)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The line that caused a refusal: its list, its index in the order sent, 0 to 999, and its
/// excerpt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedLine {
    list: RecordList,
    index: u16,
    excerpt: Excerpt,
}

impl RefusedLine {
    /// `None` for an index past the last line that a request can hold.
    pub fn new(list: RecordList, index: u16, excerpt: Excerpt) -> Option<Self> {
        (usize::from(index) < MAX_RECORD_LINES).then_some(Self {
            list,
            index,
            excerpt,
        })
    }

    pub fn list(&self) -> RecordList {
        self.list
    }

    pub fn index(&self) -> u16 {
        self.index
    }

    pub fn excerpt(&self) -> &Excerpt {
        &self.excerpt
    }
}

/// Why a record change was refused: a stable rule token of 1 to 64 octets of `a` to `z`, `0` to
/// `9` and `-`, and the line where one line caused it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRefusal {
    rule: String,
    line: Option<RefusedLine>,
}

impl RecordRefusal {
    /// `None` for a rule that is not a token.
    pub fn new(rule: &str, line: Option<RefusedLine>) -> Option<Self> {
        let token = (1..=64).contains(&rule.len())
            && rule
                .bytes()
                .all(|octet| matches!(octet, b'a'..=b'z' | b'0'..=b'9' | b'-'));
        token.then(|| Self {
            rule: rule.to_string(),
            line,
        })
    }

    pub fn rule(&self) -> &str {
        &self.rule
    }

    pub fn line(&self) -> Option<&RefusedLine> {
        self.line.as_ref()
    }
}

/// The status of a refusal or a failure that the row keeps: 400 to 599, and never `429` or `503`,
/// which say "send it again" and record no row (ADR-095 Decision 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProblemStatus(u16);

impl ProblemStatus {
    pub fn new(status: u16) -> Option<Self> {
        ((400..=599).contains(&status) && status != 429 && status != 503).then_some(Self(status))
    }

    pub fn get(self) -> u16 {
        self.0
    }
}

/// The body of the answer that the route sent, at most [`MAX_ANSWER`] octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerBody(Vec<u8>);

impl AnswerBody {
    pub fn new(body: Vec<u8>) -> Option<Self> {
        (body.len() <= MAX_ANSWER).then_some(Self(body))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Where a record change stands (ADR-095 Decision 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordResult {
    /// Before its append settles, at the place that the append means. A pending row keeps no
    /// answer. The settlement writes it.
    Pending {
        place: RecordPlace,
        outcomes: RecordOutcomes,
    },
    /// Settled at `at`, seconds since the Unix epoch, with the body of the answer that the route
    /// sent.
    Settled {
        at: i64,
        body: AnswerBody,
        settled: RecordSettled,
    },
}

/// A result past pending, with what it holds. The status of the answer follows the variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordSettled {
    /// The version is `None` where the recovery could not read the record of the revision.
    Applied {
        place: RecordPlace,
        outcomes: RecordOutcomes,
        version: Option<RecordsVersion>,
    },
    Unchanged {
        outcomes: RecordOutcomes,
        version: RecordsVersion,
    },
    NotHeld,
    Refused {
        refusal: RecordRefusal,
        status: ProblemStatus,
    },
    /// The append did not land at the place that it meant, which is audit and no witness.
    Failed {
        place: RecordPlace,
        status: ProblemStatus,
    },
    Unknown {
        place: RecordPlace,
    },
}

impl RecordSettled {
    /// The status of the answer: 200 for a change that landed or was in effect, 404 for a zone not
    /// held, 500 for an outcome not known, and the status that a refusal or a failure keeps.
    pub fn status(&self) -> u16 {
        match self {
            Self::Applied { .. } | Self::Unchanged { .. } => 200,
            Self::NotHeld => 404,
            Self::Unknown { .. } => 500,
            Self::Refused { status, .. } | Self::Failed { status, .. } => status.get(),
        }
    }
}

/// One row of `record_changes`, as the ledger holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordChange {
    pub(super) key: RecordKey,
    pub(super) command: CommandId,
    pub(super) caller: String,
    pub(super) fingerprint: [u8; 32],
    pub(super) precondition: Option<String>,
    pub(super) revision: u64,
    pub(super) result: RecordResult,
}

impl RecordChange {
    pub fn key(&self) -> RecordKey {
        self.key
    }

    pub fn command(&self) -> &CommandId {
        &self.command
    }

    /// The caller id, which never changes (ADR-095 Decision 4).
    pub fn caller(&self) -> &str {
        &self.caller
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The field lines of `If-Match` joined with `, `, where the request sent one.
    pub fn precondition(&self) -> Option<&str> {
        self.precondition.as_deref()
    }

    /// The revision of the live snapshot that the change read.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn result(&self) -> &RecordResult {
        &self.result
    }
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// An excerpt is cut at the last character boundary at or before 200 octets: a character of
    /// two octets across the bound goes whole, and a NUL is refused.
    #[test]
    fn an_excerpt_is_cut_at_a_character_boundary() {
        let across = format!("{}é", "a".repeat(MAX_EXCERPT - 1));
        assert_eq!(across.len(), MAX_EXCERPT + 1);
        let excerpt = Excerpt::new(&across).unwrap();
        assert_eq!(excerpt.as_str(), "a".repeat(MAX_EXCERPT - 1));
        let inside = format!("{}é", "a".repeat(MAX_EXCERPT - 2));
        assert_eq!(Excerpt::new(&inside).unwrap().as_str(), inside);
        assert_eq!(Excerpt::new("a\0b"), None);
    }

    /// Each type holds its bounds at its constructor.
    #[test]
    fn each_type_holds_its_bounds() {
        let line = RecordOutcome {
            list: RecordList::Add,
            acted: true,
        };
        assert!(RecordOutcomes::new(Vec::new(), 1).is_none());
        assert!(RecordOutcomes::new(vec![line; MAX_RECORD_LINES], 1).is_some());
        assert!(RecordOutcomes::new(vec![line; MAX_RECORD_LINES + 1], 1).is_none());
        let excerpt = || Excerpt::new("a").unwrap();
        assert!(RefusedLine::new(RecordList::Add, 999, excerpt()).is_some());
        assert!(RefusedLine::new(RecordList::Add, 1000, excerpt()).is_none());
        for rule in ["", "Lifetime", "a b", &"a".repeat(65)] {
            assert!(RecordRefusal::new(rule, None).is_none(), "{rule}");
        }
        assert!(RecordRefusal::new(&"a".repeat(64), None).is_some());
        for status in [399, 429, 503, 600, 200] {
            assert_eq!(ProblemStatus::new(status), None, "{status}");
        }
        for status in [400, 409, 422, 500, 599] {
            assert_eq!(
                ProblemStatus::new(status).map(ProblemStatus::get),
                Some(status)
            );
        }
        assert!(AnswerBody::new(vec![0; MAX_ANSWER]).is_some());
        assert!(AnswerBody::new(vec![0; MAX_ANSWER + 1]).is_none());
        for list in RecordList::ALL {
            assert_eq!(RecordList::from_label(list.label()), Some(list));
        }
        assert_eq!(RecordList::from_label("other"), None);
        let at = |sequence| {
            RecordPlace::new(JournalPlace {
                journal: [7; 16],
                sequence,
            })
        };
        assert!(at(i64::MAX.unsigned_abs()).is_some());
        assert!(at(i64::MAX.unsigned_abs() + 1).is_none());
    }
}
