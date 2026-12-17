//! `blocking.toml`: the lists this server blocks from, and the operator's own entries.
//!
//! Shared. In a cluster every node runs the same copy, because a blocklist is policy rather
//! than a fact about one machine.
//!
//! This file holds mostly entries. A `[[source]]` names a published list, and
//! `[[block]]` and `[[allow]]` are the names an operator decided about themselves. The
//! entries are compiled into the four sets of `blocklist` here, while the generation is
//! checked, for two reasons. A revision that is current has to be one the server can serve,
//! so a set that will not build fails the revision rather than arriving later. And entries
//! that arrive by a separate path can be from one revision while the rest of the policy is
//! from another.
//!
//! The file is optional. A state root written before this build has a generation without it,
//! and that generation still starts: no sources and no entries block nothing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use blocklist::{
    Action, Checksum, Compiler, Exceptions, Line, Reading, RecordType, RegexRule, Rules, SourceId,
};

use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Limit, Rule, between, between_u64};

/// The name of this file inside the config root.
pub const FILE: &str = "blocking.toml";

/// How many sources one file may name.
///
/// A homelab runs a dozen lists. Every source is a fetch on a timer and a set in memory, so
/// the bound is what stops a file from asking this machine to hold more than it can.
pub const MAX_SOURCES: usize = 64;

/// How long a source path may be, in bytes.
///
/// The check below is one filesystem call per component, and it runs while the write path
/// holds its lock. A path is a name inside the config root, and every real one is short.
pub const MAX_PATH_BYTES: usize = 512;

/// How many components a source path may hold, for the same reason.
///
/// `blocklists/somebody/list.txt` is three. The configuration tree itself is bounded at four
/// directories deep (`crates/config/src/command.rs`).
pub const MAX_PATH_PARTS: usize = 8;

/// How many entries one of the operator's own lists may hold.
///
/// An import of a blocker allow list is what reaches this, and the refusal names the count and the
/// limit. This bound is for the first file with thousands of entries in it.
pub const MAX_ENTRIES: usize = 10_000;

/// How many addresses and subnets `bypass` may hold.
///
/// Every query checks the whole list, so it stays small on purpose: `bypass` is the smallest form
/// of the client model, meant for one machine at a time, and an operator who wants more than a few
/// wants client groups in `clients.toml` instead.
pub const MAX_BYPASS: usize = 64;

/// Where a source's body comes from.
///
/// One or the other, never both and never neither. This is where the content comes from,
/// which is a different question from who asked for a change (`ChangeOrigin`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Fetched over HTTPS.
    Url(String),
    /// Read from a file, relative to the config root.
    Path(PathBuf),
}

/// One list to block from, checked.
///
/// The fields are private and `validate` is the only way to make one, so a value of this
/// type has an id that can name a file, an origin that is one of the two, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    id: SourceId,
    origin: Origin,
    subtree: bool,
    format: blocklist::Format,
    exceptions: Exceptions,
    action: Action,
    refresh: Option<Duration>,
    thresholds: Thresholds,
    /// Whether the fetch of its `url` may reach an address inside this network on the host and the
    /// port that the `url` names. Always false for a `path` source.
    private: bool,
    /// The SHA-256 of the list file of a `path` source, as the set of the revision holds it, or
    /// `None` where the set holds no file at [`Source::list_path`]. The check of a generation
    /// records it ([`Blocking::record_list_digests`]), so a text read alone has none.
    list_digest: Option<[u8; 32]>,
}

impl Source {
    /// What this source is called.
    pub fn id(&self) -> &SourceId {
        &self.id
    }

    /// Where its body comes from, with the path as the file writes it.
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// The path of the list file inside the config root, with each `./` step taken out, or `None`
    /// for a source with a `url`. `./blocklists/x.txt` and `blocklists/x.txt` give one path, the
    /// one the set of a revision names the file by.
    pub fn list_path(&self) -> Option<PathBuf> {
        match &self.origin {
            Origin::Url(_) => None,
            Origin::Path(path) => Some(plain_parts(path)),
        }
    }

    /// The SHA-256 of the list file at [`Source::list_path`] in the set of the revision, or `None`
    /// for a source with a `url`, a set that holds no file there, and a text checked alone.
    ///
    /// Not in [`Source::inputs`]: the set of the old file serves until the new one is compiled.
    pub fn list_digest(&self) -> Option<[u8; 32]> {
        self.list_digest
    }

    /// Whether the fetch of its `url` may reach an address inside this network, as the key
    /// `private` says: on the host and the port that the `url` names, and never on a redirect to
    /// another (`blocklist-sources`). Not in [`Source::inputs`]: the compiled bytes do
    /// not depend on where the body came from.
    pub fn private(&self) -> bool {
        self.private
    }

    /// Whether a plain name in it covers the names under it.
    pub fn subtree(&self) -> bool {
        self.subtree
    }

    /// Whose blocks its own allow rules cancel, as the key `exceptions` says.
    ///
    /// The value of the key, for the writer of the file and the report. A set compiled from this
    /// source takes `scope` instead.
    pub fn exceptions(&self) -> Exceptions {
        self.exceptions
    }

    /// What its rules do: block their names, or allow them, as the key `action` says.
    ///
    /// Each count of the rules of a source counts the rules of this action.
    pub fn action(&self) -> Action {
        self.action
    }

    /// Whose blocks the allow rules of a set compiled from this source cancel.
    ///
    /// `exceptions` for a block source. An allow source cancels every block of the groups that use
    /// it, in the first allow tier, so its scope is global whatever the key says. Every place that
    /// builds a `Compiled` from a source takes its scope from here.
    pub fn scope(&self) -> Exceptions {
        match self.action {
            Action::Block => self.exceptions,
            Action::Allow => Exceptions::Global,
        }
    }

    /// How long between reads of this one source, where it names a number of its own.
    ///
    /// An operator naming a number for one list wins over the file's own number and over the
    /// expiry the publisher declares.
    pub fn refresh(&self) -> Option<Duration> {
        self.refresh
    }

    /// Which dialect its body is read as.
    pub fn format(&self) -> blocklist::Format {
        self.format
    }

    /// How to read its body, which is what the compiler needs.
    pub fn reading(&self) -> Reading {
        Reading {
            format: self.format,
            subtree: self.subtree,
            action: self.action,
        }
    }

    /// A fingerprint of what the compiled bytes depend on.
    ///
    /// The format, the `subtree` rule, the `exceptions` scope, the action of an allow source, and
    /// the version of the reader that made them. Where any of those changes, a set compiled under
    /// the old ones is a set nobody is running, and a request finds no set rather than the wrong
    /// one.
    ///
    /// What is **not** in it, and the reason for each. The URL: the compiled bytes do not depend on
    /// where the body came from, and a URL edit has to leave the old content serving while the new
    /// URL is fetched. Putting it in emptied a source the moment somebody fixed a typo in its
    /// address, which review found. The id: the key a set answers to carries it (`SourceKey`), so
    /// hashing it as well says the same thing twice. The body's own checksum: the body is what the
    /// set is made of rather than a setting it was made under, and the compiled artifact records
    /// that number beside this one.
    pub fn inputs(&self) -> Checksum {
        // blake3, which is what the artifact's own checksum uses. One hash rather than two.
        let mut hasher = blake3::Hasher::new();
        // Each part with its length in front, so two settings cannot run together into one
        // string that another pair also spells.
        let mut part = |bytes: &[u8]| {
            hasher.update(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
            hasher.update(bytes);
        };
        part(match self.subtree {
            true => b"subtree",
            false => b"exact",
        });
        part(match self.exceptions {
            Exceptions::Source => b"exceptions-source",
            Exceptions::Global => b"exceptions-global",
        });
        // The reader's own dialect, so a source read as Adblock is not the set read as names.
        part(match self.reading().format {
            blocklist::Format::Auto => b"auto",
            blocklist::Format::Abp => b"abp",
        });
        // And the reader itself, so a set compiled by an older build of it is not read as one
        // this build would have made.
        part(&blocklist::READER_VERSION.to_be_bytes());
        // The action, for an allow source alone. A block source hashes the parts of the build
        // before the key, so its stored set still loads after the upgrade and nothing is compiled
        // again. A set compiled as block never serves as allow, or the other way.
        match self.action {
            Action::Block => {}
            Action::Allow => part(b"action-allow"),
        }

        Checksum::new(*hasher.finalize().as_bytes())
    }
}

/// One name an operator decided about, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    name: blocklist::Name,
    note: Option<String>,
}

impl Entry {
    /// The name.
    pub fn name(&self) -> &blocklist::Name {
        &self.name
    }

    /// Why, where somebody wrote a reason. Nothing reads it.
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }
}

/// What this server blocks, with every value checked.
///
/// The operator's own entries arrive compiled, because a set that will not build has to fail
/// the revision rather than the request. The entries are kept as well as compiled: a set
/// answers a question about one name and cannot give the list back with its notes, and
/// `tadoru blocklist export` needs the list. Found by review of a conversion that dropped
/// every entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocking {
    enabled: bool,
    sources: Vec<Source>,
    blocks: Vec<Entry>,
    allows: Vec<Entry>,
    entries: Rules,
    patterns: Vec<Arc<RegexRule>>,
    refresh: Duration,
    floor: Duration,
    thresholds: Thresholds,
    blocked: tadoru_core::Blocked,
    answer_ttl: u32,
    block_report: bool,
    cname_blocking: bool,
    canary: bool,
    private_relay_blocked: bool,
    bypass: Vec<dns_proto::IpNet>,
}

impl Default for Blocking {
    /// Nothing blocked, and the intervals a file that names none gets.
    ///
    /// Derived, this gave zero for both, and a default that says "read every source constantly" is
    /// not the same thing as "this file named no number".
    fn default() -> Self {
        Self {
            enabled: true,
            sources: Vec::new(),
            blocks: Vec::new(),
            allows: Vec::new(),
            entries: Rules::empty(),
            patterns: Vec::new(),
            refresh: Duration::from_secs(u64::from(REFRESH_HOURS) * 60 * 60),
            floor: Duration::from_secs(u64::from(MIN_REFRESH_MINUTES) * 60),
            thresholds: Thresholds::default(),
            blocked: tadoru_core::Blocked::default(),
            answer_ttl: ANSWER_TTL_SECONDS,
            block_report: true,
            cname_blocking: true,
            canary: true,
            private_relay_blocked: false,
            bypass: Vec::new(),
        }
    }
}

/// How often a source is read where nothing names another number.
///
/// Both publishers declare an expiry in hours and their lists change daily, so a day is the number
/// that costs a publisher the least while keeping a list fresh enough to be worth having.
pub const REFRESH_HOURS: u32 = 24;

/// The shortest interval this server uses, whatever a publisher declares.
///
/// A list declaring five minutes is read hourly instead. The publisher decides their cadence, and
/// this machine decides what it can afford.
pub const MIN_REFRESH_MINUTES: u32 = 60;

/// The most bytes a compiled set may be allowed to take, as the file's own unit.
///
/// `usize` where the gates hold it, because a length is what it is, and `u64` here because that is
/// what a number in a file is read as.
const COMPILED_CEILING: u64 = blocklist::gate::Limits::COMPILED_BYTES_CEILING as u64;

/// How long a blocked answer lives, in seconds, where the file names no number.
///
/// Two, which is what a common blocker uses and for the same reason: an operator adds an allow entry, and a
/// client holding a five minute answer keeps failing for five minutes. The cost is one query per
/// client per two seconds for a name that stays blocked, and a blocked answer is built from memory.
pub const ANSWER_TTL_SECONDS: u32 = 2;

/// The longest a blocked answer may live, in seconds.
///
/// A day. Past that an answer outlives most reasons somebody had for it, and unblocking a name stops
/// meaning anything for the clients that hold one.
/// The most a source url holds.
///
/// Every browser and server in the world stops somewhere near this, and a published blocklist url
/// is about a hundred bytes. The number that matters is the one above it: the compiled artifact
/// reads a text field of 4096 bytes at most, so a url this file accepts is a url that file can
/// hold. Review found the two bounds able to disagree, which turns a long url into a cache
/// nothing can load.
const MAX_URL: usize = 2048;

const MAX_ANSWER_TTL_SECONDS: u32 = 86_400;

/// The longest interval a file can ask for, in hours.
///
/// A year. Past that a number is a mistake rather than a cadence, and a source nobody reads for a
/// decade is a source nobody notices is gone.
const MAX_REFRESH_HOURS: u32 = 365 * 24;

/// What a percentage of a gate can be.
const PERCENT: (u32, u32) = (0, 100);

/// The words of `mode`, of the file, of a `[[regex]]` and of a `[[group]]`.
pub(crate) const MODES: &[&str] = &["zero", "nodata", "nxdomain", "address"];

/// The words of `private_relay`, of the file and of a `[[group]]`.
pub(crate) const RELAY: &[&str] = &["allow", "block"];

/// The words of `exceptions` of a `[[source]]`. The first is the default.
const EXCEPTIONS: &[&str] = &["source", "global"];

/// The words of `format` of a `[[source]]`. The first is the default.
const FORMATS: &[&str] = &["auto", "abp"];

/// The words of `action` of a `[[regex]]` and of a `[[source]]`. The first is the default.
const ACTIONS: &[&str] = &["block", "allow"];

/// The alphabet of a source id, of a client name and of a group name, as a pattern of JSON
/// Schema. `SourceId::new` and `ClientName::new` read the same bytes, and the test of the rules
/// holds each check to strings written by hand for it.
pub const ID_PATTERN: &str = "^[a-z0-9-]+$";

/// The numbers a body is held to, as far as one file or one source names them.
///
/// Every field is optional because there are three answers to "what is the floor for this source":
/// the source's own number, the file's number, and the default for the kind of source it is. A
/// missing number here means "the next answer down" rather than a value.
///
/// The defaults themselves live with the gates, in `blocklist::gate::Limits`, because the gates are
/// what they are for. This type carries only what somebody wrote in a file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Thresholds {
    bytes: Option<u64>,
    invalid_percent: Option<u32>,
    rules: Option<u32>,
    share_percent: Option<u32>,
    compiled_bytes: Option<u64>,
    drift_percent: Option<u32>,
}

impl Thresholds {
    /// The numbers to hold this source to, with this file's numbers behind them.
    ///
    /// The order is the source, then the file, then the default for the kind of source, for all six.
    /// A number an operator wrote for one list is the most specific thing they said, so it wins, and
    /// a number they wrote for the file is what they said about every list.
    ///
    /// The kind of source decides the defaults and nothing else. The first version also let a `path`
    /// source ignore the file's `min_rules`, because the floor is there for a published list
    /// answering with a maintenance page. Review pointed out that a number written at the top of a
    /// file and quietly ignored for one source is worse than a refusal an operator can read: the
    /// refusal names the source and both numbers, and `min_rules` on that source is the answer to it.
    fn over(self, file: Self, kind: blocklist::gate::Limits) -> blocklist::gate::Limits {
        blocklist::gate::Limits {
            bytes: self.bytes.or(file.bytes).unwrap_or(kind.bytes),
            invalid_percent: self
                .invalid_percent
                .or(file.invalid_percent)
                .unwrap_or(kind.invalid_percent),
            rules: self.rules.or(file.rules).unwrap_or(kind.rules),
            share_percent: self
                .share_percent
                .or(file.share_percent)
                .unwrap_or(kind.share_percent),
            compiled_bytes: usize::try_from(
                self.compiled_bytes
                    .or(file.compiled_bytes)
                    .unwrap_or_else(|| u64::try_from(kind.compiled_bytes).unwrap_or(u64::MAX)),
            )
            .unwrap_or(kind.compiled_bytes),
            drift_percent: self
                .drift_percent
                .or(file.drift_percent)
                .unwrap_or(kind.drift_percent),
        }
    }
}

impl Blocking {
    /// The lists to block from, in the order the file names them.
    pub fn sources(&self) -> &[Source] {
        &self.sources
    }

    /// Record the SHA-256 of the list file of each `path` source, from `files`, the set of the
    /// revision being checked, whose `blocking.toml` is `file`. Each path is hashed once, however
    /// many sources read it. A source whose file the set does not hold keeps none.
    ///
    /// # Errors
    ///
    /// A path that the set holds in another case alone, such as `blocklists/Home.txt` for the file
    /// `blocklists/home.txt`. A volume that ignores case reads that file, and the set has no digest
    /// at the path, so the refusal names the spelling that the set holds.
    pub(crate) fn record_list_digests(
        &mut self,
        files: &crate::file_set::FileSet,
        file: &Path,
    ) -> Result<(), ConfigError> {
        let mut digests: std::collections::BTreeMap<PathBuf, Option<[u8; 32]>> =
            std::collections::BTreeMap::new();
        for (at, source) in self.sources.iter_mut().enumerate() {
            let Some(path) = source.list_path() else {
                continue;
            };
            if let Some(digest) = digests.get(&path) {
                source.list_digest = *digest;
                continue;
            }
            let digest = match files.get(&path) {
                Some((contents, _)) => Some(crate::file_set::digest_of(contents)),
                None => {
                    if let Some(held) = case_alias_in(files, &path) {
                        return Err(ConfigError::invalid(
                            file,
                            &format!("source[{at}].path"),
                            format!(
                                "source {} names {}, and the configuration holds the file as {}, \
                                 a name in another case. Change path to {}",
                                source.id,
                                path.display(),
                                held.display(),
                                held.display()
                            ),
                        ));
                    }
                    None
                }
            };
            digests.insert(path, digest);
            source.list_digest = digest;
        }
        Ok(())
    }

    /// How long between reads of a source that names no number of its own.
    pub fn refresh(&self) -> Duration {
        self.refresh
    }

    /// The shortest interval this server uses, whatever a publisher declares.
    pub fn refresh_floor(&self) -> Duration {
        self.floor
    }

    /// What to answer for a name a rule blocks.
    pub fn blocked(&self) -> tadoru_core::Blocked {
        self.blocked
    }

    /// How long a blocked answer lives, in seconds.
    pub fn answer_ttl(&self) -> u32 {
        self.answer_ttl
    }

    /// The setting `enabled`: false turns blocking off for every client, as a revision, beside the
    /// switch in memory of `tadoru blocking disable`. Blocking is in force where this is true and
    /// the switch is on.
    ///
    /// `true` where the file leaves the key out.
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether a TXT question about a blocked name answers with the list and the rule.
    pub fn block_report(&self) -> bool {
        self.block_report
    }

    /// Whether the names inside an answer are tested as well as the name asked for.
    ///
    /// The answer for every group. A group of `clients.toml` that writes its own
    /// `cname_blocking` gets another one, the same way `blocked` works.
    pub fn cname_blocking(&self) -> bool {
        self.cname_blocking
    }

    /// Whether `use-application-dns.net` is answered NXDOMAIN.
    ///
    /// The answer for every group, the same as `cname_blocking`. A group of `clients.toml` that
    /// writes its own `canary` gets another one.
    pub fn canary(&self) -> bool {
        self.canary
    }

    /// Whether the two Private Relay start-up names are answered NXDOMAIN.
    ///
    /// Off, until an operator writes `private_relay = "block"`. Private Relay is a feature people
    /// pay for, and a server that quietly breaks it is a server somebody debugs for an afternoon.
    pub fn private_relay_blocked(&self) -> bool {
        self.private_relay_blocked
    }

    /// A client address or subnet no rule blocks.
    pub fn bypass(&self) -> &[dns_proto::IpNet] {
        &self.bypass
    }

    /// The numbers this file holds a published source to, before any source names its own.
    ///
    /// What the file itself asks for, which is what a report of the settings says. A source with a
    /// number of its own is `limits_for`.
    pub fn limits(&self) -> blocklist::gate::Limits {
        self.thresholds
            .over(Thresholds::default(), blocklist::gate::Limits::published())
    }

    /// The numbers to hold one of this file's sources to.
    ///
    /// The source's own number, then this file's, then the default for the kind of source. A
    /// published list and a file in the config root have different defaults for the floor on rules,
    /// so the kind is what decides where nothing is written.
    pub fn limits_for(&self, source: &Source) -> blocklist::gate::Limits {
        let kind = match source.origin {
            Origin::Url(_) => blocklist::gate::Limits::published(),
            Origin::Path(_) => blocklist::gate::Limits::from_a_file(),
        };
        source.thresholds.over(self.thresholds, kind)
    }

    /// The operator's own entries, compiled.
    ///
    /// They are global: an allow entry here cancels every block, from every source, because
    /// somebody looked at the name and decided.
    pub fn entries(&self) -> &Rules {
        &self.entries
    }

    /// The names this operator blocks, as the file wrote them.
    pub fn blocks(&self) -> &[Entry] {
        &self.blocks
    }

    /// The names this operator allows.
    pub fn allows(&self) -> &[Entry] {
        &self.allows
    }

    /// The pattern rules of the whole revision, in the order the file wrote them.
    ///
    /// Not compiled here, because a set belongs to one group and one action, and this file does
    /// not know the groups. [`crate::patterns`] has both files in front of it, so it compiles
    /// these into the sets of each group of `clients.toml` while a revision is validated. Not at
    /// commit time: building a set can fail, and the commit hook cannot refuse.
    /// Every rule is checked here, so what a group compiles is a rule the
    /// engine already accepted.
    ///
    /// `Arc` because a rule for every group is one rule in every group's sets, and a group holds
    /// its rules by pointer rather than by copy.
    pub fn patterns(&self) -> &[Arc<RegexRule>] {
        &self.patterns
    }

    /// Read, parse and validate the file.
    ///
    /// A file that is not there is no sources and no entries. The file is optional, and a
    /// generation from a build before it existed has to start.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        // The size before the read, from the same bound the write path applies. This file is
        // the one that can hold thousands of entries, so reading it whole and refusing it
        // afterwards is the wrong order.
        match std::fs::metadata(path) {
            Ok(found) if found.len() > crate::MAX_FILE_BYTES => {
                return Err(ConfigError::invalid(
                    path,
                    "configuration",
                    format!(
                        "is {} bytes, and one configuration file holds {}",
                        found.len(),
                        crate::MAX_FILE_BYTES
                    ),
                ));
            }
            _ => {}
        }
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(ConfigError::unreadable(path, &error)),
        };
        Self::from_text(&text, path)
    }

    /// The rule of each setting of this file. The four arrays of tables have the rules of one
    /// entry in `raw::Source::RULES`, `raw::Entry::RULES` and `raw::Regex::RULES`.
    ///
    /// The ceiling of `min_refresh_minutes` is whatever `refresh_hours` says, so its limit is the
    /// fixed floor alone, and its description says the rest.
    pub const RULES: &'static [Rule] = &[
        Rule::of("enabled", &[]),
        Rule::of("refresh_hours", &[between((1, MAX_REFRESH_HOURS))]),
        Rule::of("min_refresh_minutes", &[Limit::AtLeast(1)]),
        Rule::of("mode", &[Limit::Choices(MODES)]),
        Rule::of("block_v4", &[]),
        Rule::of("block_v6", &[]),
        Rule::of("block_report", &[]),
        Rule::of("cname_blocking", &[]),
        Rule::of("canary", &[]),
        Rule::of("private_relay", &[Limit::Choices(RELAY)]),
        Rule::of("bypass", &[Limit::MostItems(MAX_BYPASS)]),
        Rule::of(
            "max_source_bytes",
            &[between_u64((
                blocklist::gate::Limits::BYTES_FLOOR,
                blocklist::gate::Limits::BYTES_CEILING,
            ))],
        ),
        Rule::of("max_invalid_percent", &[between(PERCENT)]),
        Rule::of(
            "min_rules",
            &[between((1, blocklist::gate::Limits::RULES_CEILING))],
        ),
        Rule::of("min_share_percent", &[between(PERCENT)]),
        Rule::of(
            "max_compiled_bytes",
            &[between_u64((
                blocklist::gate::Limits::BYTES_FLOOR,
                COMPILED_CEILING,
            ))],
        ),
        Rule::of("max_count_drift_percent", &[between(PERCENT)]),
        Rule::of(
            "answer_ttl_seconds",
            &[between((0, MAX_ANSWER_TTL_SECONDS))],
        ),
        Rule::of("source", &[Limit::Tables(MAX_SOURCES)]),
        Rule::of("block", &[Limit::Tables(MAX_ENTRIES)]),
        Rule::of("allow", &[Limit::Tables(MAX_ENTRIES)]),
        Rule::of("regex", &[Limit::Tables(blocklist::pattern::MAX_PATTERNS)]),
    ];

    /// Parse and validate text that is this file, without reading a file.
    ///
    /// `tadoru blocklist export` has the text already: it reads what is running out of the
    /// generation rather than off disk. The TOML stays in this crate, which owns the file's
    /// shape, rather than being parsed again by whoever holds the text.
    ///
    /// `path` is the file this text is, because every refusal names a file and a `path` source
    /// is checked against the config root, which is that file's parent.
    pub fn from_text(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let raw: raw::Blocking =
            toml::from_str(text).map_err(|error| ConfigError::unparsable(path, &error, text))?;
        Self::validate(raw, path)
    }

    /// Check every entry, and compile the operator's own.
    ///
    /// `file` is the full path of `blocking.toml`, so its parent is the config root. A
    /// `path` source is resolved and checked against that root.
    pub fn validate(raw: raw::Blocking, file: &Path) -> Result<Self, ConfigError> {
        Self::validate_held(raw, file, crate::Held::Active)
    }

    /// [`Blocking::validate`] for the file of a generation that `held` says. A generation of the
    /// history takes a `path` whose name the walk skips, which the build before took: a restore
    /// keeps such an archive, and a rollback to that generation refuses it. The history of a list
    /// of proxies is taken the same way.
    pub(crate) fn validate_held(
        raw: raw::Blocking,
        file: &Path,
        held: crate::Held,
    ) -> Result<Self, ConfigError> {
        let root = file.parent().unwrap_or(Path::new("."));

        let named = raw.source.unwrap_or_default();
        if named.len() > MAX_SOURCES {
            return Err(ConfigError::invalid(
                file,
                "source",
                format!(
                    "names {} sources, and this server carries {MAX_SOURCES}",
                    named.len()
                ),
            ));
        }
        let refresh = hours_of(
            raw.refresh_hours.unwrap_or(REFRESH_HOURS),
            file,
            "refresh_hours",
            None,
        )?;
        let floor_minutes = raw.min_refresh_minutes.unwrap_or(MIN_REFRESH_MINUTES);
        if floor_minutes == 0 || u64::from(floor_minutes) * 60 > refresh.as_secs() {
            return Err(ConfigError::invalid(
                file,
                "min_refresh_minutes",
                format!(
                    "is {floor_minutes}, and the shortest interval has to be between one minute \
                     and the {} hours of `refresh_hours`",
                    refresh.as_secs() / 3600
                ),
            ));
        }
        let floor = Duration::from_secs(u64::from(floor_minutes) * 60);

        // What a blocked answer is, and how long it lives.
        let blocked = blocked_of(
            raw.mode.as_deref(),
            raw.block_v4.as_deref(),
            raw.block_v6.as_deref(),
            file,
        )?;
        let answer_ttl = raw.answer_ttl_seconds.unwrap_or(ANSWER_TTL_SECONDS);
        if answer_ttl > MAX_ANSWER_TTL_SECONDS {
            return Err(ConfigError::invalid(
                file,
                "answer_ttl_seconds",
                format!(
                    "is {answer_ttl}, and a blocked answer lives 0 to {MAX_ANSWER_TTL_SECONDS} \
                     seconds"
                ),
            ));
        }
        let enabled = raw.enabled.unwrap_or(true);
        let block_report = raw.block_report.unwrap_or(true);
        let cname_blocking = raw.cname_blocking.unwrap_or(true);
        let canary = raw.canary.unwrap_or(true);
        let private_relay_blocked =
            private_relay_of(raw.private_relay.as_deref(), file)?.unwrap_or(false);
        let bypass_text = raw.bypass.unwrap_or_default();
        if bypass_text.len() > MAX_BYPASS {
            return Err(ConfigError::invalid(
                file,
                "bypass",
                format!(
                    "holds {} entries, and this file carries {MAX_BYPASS}",
                    bypass_text.len()
                ),
            ));
        }
        let bypass = bypass_text
            .iter()
            .map(|text| {
                let net = dns_proto::IpNet::parse(text).ok_or_else(|| {
                    ConfigError::invalid(
                        file,
                        "bypass",
                        format!("{text} is not an address or a subnet"),
                    )
                })?;
                crate::check::not_a_mapped_range(file, "bypass", text, net)?;
                // A prefix of zero is allowed here, and `clients.toml` refuses the same prefix. The
                // difference is deliberate: `bypass = ["0.0.0.0/0", "::/0"]` is the durable way to
                // stop blocking for everybody, and that is half of why the disable switch may be
                // called over the socket without an account. A review read it as a typo that turns
                // blocking off by accident. It is that too, and the manual says so, but refusing it
                // would take away a tool a decision is built on.
                Ok(net)
            })
            .collect::<Result<Vec<_>, _>>()?;

        // The numbers the gates are held to, where this file names any. Each one is checked here so
        // that a revision carrying a number no gate could use is refused rather than serving.
        let thresholds = thresholds_of(
            raw.max_source_bytes,
            raw.max_invalid_percent,
            raw.min_rules,
            raw.min_share_percent,
            raw.max_compiled_bytes,
            raw.max_count_drift_percent,
            file,
            None,
        )?;

        let mut sources: Vec<Source> = Vec::with_capacity(named.len());
        for (at, source) in named.into_iter().enumerate() {
            let checked =
                source_of(source, file, root, held).map_err(|error| in_source(error, at))?;
            // Two sources with one id write over each other's content and make every log
            // row that names it ambiguous. The file is what knows, so the check is here. It names
            // the second source, the one that repeats the id.
            if sources.iter().any(|before| before.id == checked.id) {
                return Err(ConfigError::invalid(
                    file,
                    &format!("source[{at}].id"),
                    format!(
                        "names the source {} twice, and an id names one list",
                        checked.id
                    ),
                ));
            }
            sources.push(checked);
        }

        let blocks = raw.block.unwrap_or_default();
        let allows = raw.allow.unwrap_or_default();
        for (setting, entries) in [("block", &blocks), ("allow", &allows)] {
            if entries.len() > MAX_ENTRIES {
                return Err(ConfigError::invalid(
                    file,
                    setting,
                    format!(
                        "holds {} entries, and this file carries {MAX_ENTRIES}",
                        entries.len()
                    ),
                ));
            }
        }

        // Compiled here, so a name nobody can look up fails the revision. Subtree, the same
        // as a plain name in a source: an operator blocking `ads.example.net` means the
        // machine behind it as well.
        let mut compiler = Compiler::new(Reading::default());
        let mut kept: [Vec<Entry>; 2] = [Vec::new(), Vec::new()];
        for (at, (setting, entries)) in [("block", blocks), ("allow", allows)]
            .into_iter()
            .enumerate()
        {
            for entry in entries {
                let text = entry.name.unwrap_or_default();
                let name = blocklist::Name::new(text.as_bytes()).map_err(|problem| {
                    ConfigError::invalid(file, setting, format!("{text} is not a name: {problem}"))
                })?;
                let line = match at {
                    0 => Line::Block {
                        name: name.clone(),
                        subtree: true,
                    },
                    _ => Line::Allow {
                        name: name.clone(),
                        subtree: true,
                    },
                };
                compiler
                    .add(line)
                    .map_err(|error| ConfigError::invalid(file, setting, error.to_string()))?;
                kept[at].push(Entry {
                    name,
                    note: entry.note,
                });
            }
        }
        let [blocks, allows] = kept;

        // The pattern rules, checked one at a time. Compiling them into sets needs the groups of
        // `clients.toml`, so that happens later, and what happens here is every check one rule can
        // answer on its own.
        let written = raw.regex.unwrap_or_default();
        if written.len() > blocklist::pattern::MAX_PATTERNS {
            return Err(ConfigError::invalid(
                file,
                "regex",
                format!(
                    "holds {} rules, and this server carries {}",
                    written.len(),
                    blocklist::pattern::MAX_PATTERNS
                ),
            ));
        }
        let mut patterns = Vec::with_capacity(written.len());
        for (at, rule) in written.into_iter().enumerate() {
            patterns.push(Arc::new(regex_of(rule, at, file)?));
        }

        Ok(Self {
            enabled,
            sources,
            blocks,
            allows,
            entries: compiler.finish().0,
            patterns,
            refresh,
            floor,
            thresholds,
            blocked,
            answer_ttl,
            block_report,
            cname_blocking,
            canary,
            private_relay_blocked,
            bypass,
        })
    }
}

/// What `private_relay` says, as a yes or a no, or `None` where nothing wrote it.
///
/// Two words rather than a boolean, because the file says what to do about a thing rather than
/// whether a thing is on: `private_relay = true` reads as "Private Relay is on", which is the
/// opposite of what it does.
///
/// `pub(crate)` because a `[[group]]` carries the same key and has to answer the same way. That
/// caller rewrites the setting path of the error to name the group, the same as `blocked_of`.
pub(crate) fn private_relay_of(
    word: Option<&str>,
    file: &Path,
) -> Result<Option<bool>, ConfigError> {
    // Each word of `RELAY` has its arm here, so a word added there needs one.
    match word {
        None => Ok(None),
        Some(other) if !RELAY.contains(&other) => Err(ConfigError::invalid(
            file,
            "private_relay",
            format!("is {other}, and the two answers are `allow` and `block`"),
        )),
        Some(word) => Ok(Some(word == "block")),
    }
}

/// What to answer for a blocked name, checked.
///
/// The mode and the two addresses are three keys and one answer. An address written where the mode is
/// not `address` is a refusal rather than a value nothing reads: an operator who wrote it meant it,
/// and a setting the server ignores is a setting that lies.
///
/// `pub(crate)` because a `[[group]]` in `clients.toml` carries the same three keys and has to
/// answer the same way. That caller names the group by rewriting the setting path of the error,
/// so these messages serve both files.
pub(crate) fn blocked_of(
    mode: Option<&str>,
    v4: Option<&str>,
    v6: Option<&str>,
    file: &Path,
) -> Result<tadoru_core::Blocked, ConfigError> {
    // The word is checked before either address is parsed, so a wrong mode is never hidden
    // behind an address error: one typo does not cost a second round trip to find the other.
    let mode = match mode {
        None => "zero",
        Some(word) if MODES.contains(&word) => word,
        Some(other) => {
            return Err(ConfigError::invalid(
                file,
                "mode",
                format!("{other} is not `zero`, `nodata`, `nxdomain` or `address`"),
            ));
        }
    };

    let address = |text: Option<&str>,
                   key: &'static str|
     -> Result<Option<std::net::IpAddr>, ConfigError> {
        text.map(|text| {
            text.parse::<std::net::IpAddr>()
                .map_err(|_| ConfigError::invalid(file, key, format!("{text} is not an address")))
        })
        .transpose()
    };
    let four = match address(v4, "block_v4")? {
        Some(std::net::IpAddr::V4(four)) => Some(four),
        Some(std::net::IpAddr::V6(_)) => {
            return Err(ConfigError::invalid(
                file,
                "block_v4",
                String::from("holds an IPv6 address, and `block_v6` is where that goes"),
            ));
        }
        None => None,
    };
    let six = match address(v6, "block_v6")? {
        Some(std::net::IpAddr::V6(six)) => Some(six),
        Some(std::net::IpAddr::V4(_)) => {
            return Err(ConfigError::invalid(
                file,
                "block_v6",
                String::from("holds an IPv4 address, and `block_v4` is where that goes"),
            ));
        }
        None => None,
    };

    match mode {
        "zero" | "nodata" | "nxdomain" if four.is_some() || six.is_some() => {
            Err(ConfigError::invalid(
                file,
                "mode",
                format!("is `{mode}`, and an address is only answered where it is `address`"),
            ))
        }
        "zero" => Ok(tadoru_core::Blocked::Zero),
        "nodata" => Ok(tadoru_core::Blocked::NoData),
        "nxdomain" => Ok(tadoru_core::Blocked::NxDomain),
        // The one word left, checked above against the same four: `address`.
        _ => match (four, six) {
            (Some(four), Some(six)) => Ok(tadoru_core::Blocked::Both(four, six)),
            (Some(four), None) => Ok(tadoru_core::Blocked::V4(four)),
            (None, Some(six)) => Ok(tadoru_core::Blocked::V6(six)),
            // An address mode with no address answers nothing at all, which is `nodata` written the
            // long way round. A refusal says which key is missing instead.
            (None, None) => Err(ConfigError::invalid(
                file,
                "mode",
                String::from(
                    "is `address`, so `block_v4` or `block_v6` has to name the address to answer",
                ),
            )),
        },
    }
}

/// One raw `[[regex]]` entry, checked.
///
/// `at` is where the file wrote it, counting from zero. It becomes the rule's `order`, which
/// decides which of two matching rules is reported, and it names the rule in a refusal. A rule has
/// no id of its own, so the position is what an operator counts to find it.
///
/// The pattern itself is checked by [`RegexRule::check`], which compiles it. The refusal that
/// comes back names the key it is about rather than the pattern for all of them, because an
/// operator who wrote sixteen query types needs to be sent to `qtype`.
fn regex_of(raw: raw::Regex, at: usize, file: &Path) -> Result<RegexRule, ConfigError> {
    let key = |setting: &str| format!("regex[{at}].{setting}");
    let refuse =
        |setting: &str, problem: String| ConfigError::invalid(file, &key(setting), problem);

    let pattern = raw.pattern.unwrap_or_default();
    if pattern.is_empty() {
        return Err(refuse(
            "pattern",
            String::from("is missing or empty, and an empty pattern matches every name"),
        ));
    }
    // `block` by default, because every published regex list is a list of things to block. An
    // allow rule is the exception somebody writes on purpose.
    // Each word of `ACTIONS` has its arm here, so a word added there needs one.
    let action = match raw.action.as_deref() {
        Some(other) if !ACTIONS.contains(&other) => {
            return Err(refuse(
                "action",
                format!("is {other}, and a rule is `block` or `allow`"),
            ));
        }
        Some("allow") => Action::Allow,
        None | Some(_) => Action::Block,
    };
    let qtype = raw
        .qtype
        .map(|types| {
            types
                .iter()
                .map(|text| {
                    RecordType::parse(text).ok_or_else(|| {
                        refuse("qtype", format!("names {text}, which is not a query type"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let groups = raw
        .groups
        .map(|names| {
            names
                .iter()
                .map(|text| {
                    tadoru_core::GroupName::new(text).map_err(|problem| {
                        refuse("groups", format!("{text} is not a group name: {problem}"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    // An allow rule has no answer to give, so an answer on one is a rule that does not mean what
    // it says. Refused rather than ignored, because a file that carries a setting nothing reads is
    // a file an operator trusts wrongly. Before the three keys are read, so an allow rule with a
    // bad address is told what is actually wrong with it rather than sent to the address. Review
    // found both halves of this.
    if action == Action::Allow
        && (raw.mode.is_some() || raw.block_v4.is_some() || raw.block_v6.is_some())
    {
        return Err(refuse(
            "mode",
            String::from(
                "is set on an allow rule, and an allow rule answers nothing. Take `mode` and both \
                 address keys out, or write `action = \"block\"`",
            ),
        ));
    }
    // The same three keys as the file itself and as a `[[group]]`, read by the same function, with
    // the setting path rewritten so a refusal names the rule.
    let mode = match (&raw.mode, &raw.block_v4, &raw.block_v6) {
        (None, None, None) => None,
        (None, _, _) => {
            return Err(refuse(
                "mode",
                String::from(
                    "is missing, and the rule names an address. Write `mode = \"address\"` here, \
                     or take both address keys out and let the group answer",
                ),
            ));
        }
        _ => Some(
            blocked_of(
                raw.mode.as_deref(),
                raw.block_v4.as_deref(),
                raw.block_v6.as_deref(),
                file,
            )
            .map_err(|mut error| {
                let setting = error.setting.unwrap_or_default();
                error.setting = Some(key(&setting));
                error
            })?,
        ),
    };

    let rule = RegexRule {
        // `at` is under `MAX_PATTERNS`, which the caller checked, so this cannot saturate. The
        // conversion is here rather than an `as` cast because the workspace denies one.
        order: u32::try_from(at).unwrap_or(u32::MAX),
        pattern,
        action,
        qtype,
        invert: raw.invert.unwrap_or(false),
        mode,
        groups,
        note: raw.note,
    };
    rule.check().map_err(|error| {
        let setting = match &error {
            blocklist::BlocklistError::Pattern {
                problem: blocklist::PatternProblem::NoGroups,
                ..
            } => "groups",
            blocklist::BlocklistError::Pattern {
                problem:
                    blocklist::PatternProblem::NoTypes
                    | blocklist::PatternProblem::TooManyTypes { .. },
                ..
            } => "qtype",
            // The two this function refuses first, with a message that names the key. They are
            // here so that a refusal the type grows later still names something true.
            blocklist::BlocklistError::Pattern {
                problem: blocklist::PatternProblem::AnswerOnAllow,
                ..
            } => "mode",
            _ => "pattern",
        };
        refuse(setting, error.to_string())
    })?;
    Ok(rule)
}

/// `error`, a refusal of the source at `at` in the file, with its setting put in the place of that
/// source: `source[2].url` for the member `url`, and `source[2]` for the source as a whole. A
/// `[[regex]]` rule does the same in `regex_of`. The words stay as they were.
fn in_source(mut error: ConfigError, at: usize) -> ConfigError {
    error.setting = Some(match error.setting.as_deref() {
        None | Some("source") => format!("source[{at}]"),
        Some(member) => format!("source[{at}].{member}"),
    });
    error
}

/// One raw source, checked.
fn source_of(
    raw: raw::Source,
    file: &Path,
    root: &Path,
    held: crate::Held,
) -> Result<Source, ConfigError> {
    let id = raw.id.unwrap_or_default();
    let id = SourceId::new(&id).map_err(|problem| {
        ConfigError::invalid(file, "id", format!("{id} is not an id: {problem}"))
    })?;

    let origin = match (raw.url, raw.path) {
        (Some(_), Some(_)) => {
            return Err(ConfigError::invalid(
                file,
                "source",
                format!("{id} names both a url and a path, and a source has one body"),
            ));
        }
        (None, None) => {
            return Err(ConfigError::invalid(
                file,
                "source",
                format!("{id} names neither a url nor a path, so there is nothing to read"),
            ));
        }
        (Some(url), None) => Origin::Url(url_of(&url, file, &id)?),
        (None, Some(path)) => Origin::Path(path_of(&path, file, &id, root, held)?),
    };

    // A file of the config root is what somebody wrote on this machine, and no fetch reads it, so
    // the key has nothing to allow there. Refused rather than ignored, as `exceptions` on an allow
    // source, so the file says what it does.
    let private = raw.private.unwrap_or(false);
    if private && matches!(origin, Origin::Path(_)) {
        return Err(ConfigError::invalid(
            file,
            "private",
            format!(
                "{id} reads a file, and `private` is for a source with a `url`: it lets the fetch \
                 reach an address inside this network. Take the key out"
            ),
        ));
    }

    // Each word of `FORMATS`, `ACTIONS` and `EXCEPTIONS` has its arm here, so a word added there
    // needs one.
    let format = match raw.format.as_deref() {
        Some(other) if !FORMATS.contains(&other) => {
            return Err(ConfigError::invalid(
                file,
                "format",
                format!("{id}: {other} is not `auto` or `abp`"),
            ));
        }
        Some("abp") => blocklist::Format::Abp,
        None | Some(_) => blocklist::Format::Auto,
    };

    let action = match raw.action.as_deref() {
        Some(other) if !ACTIONS.contains(&other) => {
            return Err(ConfigError::invalid(
                file,
                "action",
                format!("{id}: {other} is not `block` or `allow`"),
            ));
        }
        Some("allow") => Action::Allow,
        None | Some(_) => Action::Block,
    };

    // An allow source cancels every block of the groups that use it, so a scope of its own allow
    // rules is a setting nothing reads. Refused rather than ignored, as for an answer on an allow
    // rule, and before the word is read, so the refusal says what is wrong with the entry.
    if action == Action::Allow && raw.exceptions.is_some() {
        return Err(ConfigError::invalid(
            file,
            "exceptions",
            format!(
                "{id} is an allow source, which cancels every block of the groups that use it, so \
                 it takes no `exceptions`. Take the key out, or write `action = \"block\"`"
            ),
        ));
    }

    let exceptions = match raw.exceptions.as_deref() {
        Some(other) if !EXCEPTIONS.contains(&other) => {
            return Err(ConfigError::invalid(
                file,
                "exceptions",
                format!("{other} is not `source` or `global`"),
            ));
        }
        Some("global") => Exceptions::Global,
        None | Some(_) => Exceptions::Source,
    };

    let refresh = raw
        .refresh_hours
        .map(|hours| hours_of(hours, file, "refresh_hours", Some(&id)))
        .transpose()?;

    let thresholds = thresholds_of(
        raw.max_source_bytes,
        raw.max_invalid_percent,
        raw.min_rules,
        raw.min_share_percent,
        raw.max_compiled_bytes,
        raw.max_count_drift_percent,
        file,
        Some(&id),
    )?;

    Ok(Source {
        id,
        origin,
        subtree: raw.subtree.unwrap_or(true),
        format,
        exceptions,
        action,
        refresh,
        thresholds,
        private,
        list_digest: None,
    })
}

/// The list file that each `path` source of the `blocking.toml` in `bytes` names, as
/// [`Source::list_path`] gives it: the text trimmed and each `.` step taken out, in its own case.
/// The file is read as raw TOML and not checked, so a file that its check refuses still names its
/// sources. A path with a step that is not a plain name or `.` names nothing, and a file that does
/// not read names none.
pub(crate) fn list_paths_in(bytes: &[u8]) -> std::collections::BTreeSet<PathBuf> {
    let raw: Option<raw::Blocking> = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| toml::from_str(text).ok());
    raw.and_then(|raw| raw.source)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|source| source.path)
        .map(|path| PathBuf::from(path.trim()))
        .filter(|path| {
            path.components().all(|part| {
                matches!(
                    part,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            })
        })
        .map(|path| plain_parts(&path))
        .filter(|path| !path.as_os_str().is_empty())
        .collect()
}

/// `path` with each `.` step taken out. A checked source path holds no other kind of step.
fn plain_parts(path: &Path) -> PathBuf {
    path.components()
        .filter(|part| matches!(part, std::path::Component::Normal(_)))
        .collect()
}

/// The refusal of the source `id` of `file` whose `path`, `named`, the walk of the config root
/// skips, or `None` where the walk reads it. A name that only a volume that ignores case takes for
/// a skipped one, such as `HOME.TMP` or `BOOTSTRAP.toml`, is refused too: there it is the skipped
/// file. The check is on a copy in lower case, and the path keeps its spelling.
fn skipped_path_refusal(file: &Path, id: &SourceId, named: &Path) -> Option<ConfigError> {
    let plain = plain_parts(named);
    let (skipped, alias) = match crate::skipped::skipped(&plain) {
        Some(skipped) => (skipped, false),
        None => {
            let lower = PathBuf::from(plain.to_string_lossy().to_ascii_lowercase());
            (crate::skipped::skipped(&lower)?, true)
        }
    };
    let why = match skipped {
        crate::skipped::Skipped::Bootstrap => "as the file that says where the roots are",
        crate::skipped::Skipped::Starts(_) | crate::skipped::Skipped::Ends(_) => {
            "as an editor's file"
        }
    };
    let name = match alias {
        false => "a name",
        true => "a name that a volume that ignores case takes for one",
    };
    Some(ConfigError::invalid(
        file,
        "path",
        format!(
            "source {id} names {}, {name} that the server skips {why}, so no revision can hold \
             it. Rename the file, and change path to the new name",
            named.display()
        ),
    ))
}

/// The file of `files` whose name is `path` in another ASCII case, where `files` holds no file at
/// `path` itself, or `None`. An exact name wins. A volume that ignores case reads that file at
/// `path`, and the set has no digest there. Always `None` inside
/// [`without_list_path_refusals`].
fn case_alias_in<'f>(files: &'f crate::file_set::FileSet, path: &Path) -> Option<&'f PathBuf> {
    if skipped_paths_taken() || files.contains_key(path) {
        return None;
    }
    let spelled = path.to_string_lossy();
    files
        .keys()
        .find(|key| key.to_string_lossy().eq_ignore_ascii_case(&spelled))
}

/// The refusal of a rollback to revision `revision`, whose `blocking.toml` in `files` has a source
/// whose `path` the walk skips, or names a file of `files` in another case, or `None`. A build
/// before this one took such a path, so a generation of the history can hold one. The revision
/// cannot change, so the words say to choose another revision, or to write the path again in a new
/// one, rather than to rename a file.
pub(crate) fn rollback_refusal(
    files: &crate::file_set::FileSet,
    revision: u64,
) -> Option<ConfigError> {
    if skipped_paths_taken() {
        return None;
    }
    let (bytes, _) = files.get(Path::new(FILE))?;
    let raw: raw::Blocking = toml::from_str(std::str::from_utf8(bytes).ok()?).ok()?;
    let file = Path::new("generations")
        .join(revision.to_string())
        .join(FILE);
    raw.source
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .find_map(|(at, source)| {
            let place = format!("source[{at}].path");
            let id = SourceId::new(source.id.as_deref()?).ok()?;
            let named = PathBuf::from(source.path?.trim());
            if let Some(refused) = skipped_path_refusal(&file, &id, &named) {
                let problem = refused.problem.replace(
                    "Rename the file, and change path to the new name",
                    &format!("Revision {revision} cannot run again. Choose another revision"),
                );
                return Some(ConfigError::invalid(&file, &place, problem));
            }
            let plain = plain_parts(&named);
            let held = case_alias_in(files, &plain)?;
            Some(ConfigError::invalid(
                &file,
                &place,
                format!(
                    "source {id} names {}, and revision {revision} holds the file as {}, a name in \
                     another case. Revision {revision} cannot run again. Choose another revision, \
                     or change path to {} in a new revision",
                    plain.display(),
                    held.display(),
                    held.display()
                ),
            ))
        })
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Whether this thread takes the `path` of a source that the path refusals reject, as a build
    /// before them did ([`without_list_path_refusals`]).
    static SKIPPED_PATHS_TAKEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether this thread runs inside [`without_list_path_refusals`].
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
fn skipped_paths_taken() -> bool {
    SKIPPED_PATHS_TAKEN.with(std::cell::Cell::get)
}

/// Always no in a build without the hook of [`without_list_path_refusals`].
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
fn skipped_paths_taken() -> bool {
    false
}

/// Run `run` with none of the newer refusals of a source `path` on this thread: a name that the
/// walk skips, `.` alone, a path that the zones directory does not take, and a file of the set in
/// another case. Refuse again when `run` returns or panics. For a test that needs the revision that
/// a build before the refusal wrote, such as a config root of today at an upgrade. Every other
/// check still runs, and another thread still refuses. The feature `test-support` turns it on in a
/// build with debug assertions.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn without_list_path_refusals<T>(run: impl FnOnce() -> T) -> T {
    /// Gives the state before it back on its drop, a panic included.
    struct Held(bool);
    impl Drop for Held {
        fn drop(&mut self) {
            SKIPPED_PATHS_TAKEN.with(|held| held.set(self.0));
        }
    }
    let _held = Held(SKIPPED_PATHS_TAKEN.with(|held| held.replace(true)));
    run()
}

/// The six numbers a body is held to, checked.
///
/// One function for the file's own numbers and for a source's, because they are the same six
/// settings with the same bounds. `who` is the source, where these are a source's numbers, so a
/// refusal names it: a file holds up to 64 sources and a message naming only the key leaves an
/// operator reading all of them.
///
/// Every bound has a low end as well as a high one. Zero bytes and zero rules are not settings an
/// operator means: they are a source that can never pass, and a gate nothing passes blocks nothing.
#[allow(clippy::too_many_arguments)]
fn thresholds_of(
    bytes: Option<u64>,
    invalid_percent: Option<u32>,
    rules: Option<u32>,
    share_percent: Option<u32>,
    compiled_bytes: Option<u64>,
    drift_percent: Option<u32>,
    file: &Path,
    who: Option<&SourceId>,
) -> Result<Thresholds, ConfigError> {
    Ok(Thresholds {
        bytes: bytes
            .map(|value| {
                bounded(
                    value,
                    blocklist::gate::Limits::BYTES_FLOOR,
                    blocklist::gate::Limits::BYTES_CEILING,
                    "bytes of body",
                    file,
                    "max_source_bytes",
                    who,
                )
            })
            .transpose()?,
        invalid_percent: percent(invalid_percent, file, "max_invalid_percent", who)?,
        rules: rules
            .map(|value| {
                bounded(
                    u64::from(value),
                    1,
                    u64::from(blocklist::gate::Limits::RULES_CEILING),
                    "rules",
                    file,
                    "min_rules",
                    who,
                )
                .map(|value| u32::try_from(value).unwrap_or(blocklist::gate::Limits::RULES_CEILING))
            })
            .transpose()?,
        share_percent: percent(share_percent, file, "min_share_percent", who)?,
        compiled_bytes: compiled_bytes
            .map(|value| {
                bounded(
                    value,
                    blocklist::gate::Limits::BYTES_FLOOR,
                    COMPILED_CEILING,
                    "bytes of compiled set",
                    file,
                    "max_compiled_bytes",
                    who,
                )
            })
            .transpose()?,
        drift_percent: percent(drift_percent, file, "max_count_drift_percent", who)?,
    })
}

/// One number inside its bounds, or the refusal that says which bound it passed.
fn bounded(
    value: u64,
    low: u64,
    high: u64,
    what: &str,
    file: &Path,
    setting: &str,
    who: Option<&SourceId>,
) -> Result<u64, ConfigError> {
    if value < low || value > high {
        let whose = match who {
            Some(id) => format!("{id}: "),
            None => String::new(),
        };
        return Err(ConfigError::invalid(
            file,
            setting,
            format!("{whose}is {value}, and this server holds a source to {low} to {high} {what}"),
        ));
    }
    Ok(value)
}

/// One percentage, which is nothing above a hundred.
///
/// Zero is allowed. `min_share_percent = 0` is how an operator turns the continuity gate off for a
/// publisher who rewrites their list, and `max_invalid_percent = 0` is a list that has to be perfect.
fn percent(
    value: Option<u32>,
    file: &Path,
    setting: &str,
    who: Option<&SourceId>,
) -> Result<Option<u32>, ConfigError> {
    value
        .map(|value| {
            let (low, high) = PERCENT;
            bounded(
                u64::from(value),
                low.into(),
                high.into(),
                "percent",
                file,
                setting,
                who,
            )
            .map(|value| u32::try_from(value).unwrap_or(high))
        })
        .transpose()
}

/// A number of hours as a duration, bounded.
///
/// Zero is refused rather than read as "always": an interval of no time is a fetch in a loop, which
/// is a publisher's bill somebody else pays. The ceiling is a year, because past that the number is
/// a mistake rather than a cadence.
fn hours_of(
    hours: u32,
    file: &Path,
    setting: &str,
    who: Option<&SourceId>,
) -> Result<Duration, ConfigError> {
    if hours == 0 || hours > MAX_REFRESH_HOURS {
        // Which source, where the number is a source's own. The file holds up to 64 of them, and a
        // refusal that says only the key leaves an operator reading all of them. Found by review.
        let whose = match who {
            Some(id) => format!("{id}: "),
            None => String::new(),
        };
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "{whose}is {hours}, and this server reads a source every 1 to {MAX_REFRESH_HOURS} hours"
            ),
        ));
    }
    Ok(Duration::from_secs(u64::from(hours) * 60 * 60))
}

/// One source URL, checked.
///
/// `https` only. A blocklist over plain HTTP is a list anybody on the path can edit, and
/// what they can do with it is decide what this server refuses to answer.
fn url_of(url: &str, file: &Path, id: &SourceId) -> Result<String, ConfigError> {
    let text = url.trim();
    // A scheme is case-insensitive (RFC 3986 section 3.1), so this splits it off and
    // compares it in lower case. Matching the two literals instead refused `HTTPS://` with a
    // message telling the reader to write what they had written.
    let (scheme, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => (String::new(), ""),
    };
    // The authority, which is everything up to the path. A userinfo is refused first, before
    // any refusal that shows the URL, so a password never reaches the text of a refusal.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!(
                "{id} names a url with a user or a password in it. A credential in a \
                 configuration file replicates and goes into every backup, and \
                 configuration holds no secrets"
            ),
        ));
    }
    if scheme == "http" {
        let _ = rest;
        return Err(ConfigError::invalid(
            file,
            "url",
            format!(
                "{id} names a plain http url, and this reads https only: a list anybody on \
                 the path can edit decides what this server refuses to answer"
            ),
        ));
    }
    if scheme != "https" {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!(
                "{id} names {}, and a source url starts with https://",
                tadoru_core::redact::shown(text)
            ),
        ));
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!("{id} names a url holding a space or a control character"),
        ));
    }
    // Printable ASCII, and bounded. A URI is ASCII (RFC 3986 section 2), so a name in another
    // script is written percent-encoded and a raw one is a URL the request builder refuses
    // later. The bound is what keeps a URL this file accepts inside what the compiled artifact
    // holds, so a long one cannot become a cache that nothing can load. Review found both.
    if !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!(
                "{id} names a url holding a byte that is not printable ASCII. A name in another \
                 script goes in percent-encoded"
            ),
        ));
    }
    if text.len() > MAX_URL {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!(
                "{id} names a url of {} bytes, and one holds {MAX_URL}",
                text.len()
            ),
        ));
    }

    // The fetch itself belongs to the compilation of a list, and the authority is the part a file
    // can be wrong about. A password in a URL is a secret in configuration, which replicates and
    // goes into every backup, and secrets are never in configuration, so the userinfo was refused
    // above. A private list behind a credential waits for a setting that keeps it somewhere else.
    // Found by review.

    // A host, and a port that is a number if it has one. An IPv6 literal is in brackets
    // (RFC 3986 section 3.2.2), so inside them a colon is part of the address and the port is
    // what follows the bracket. Splitting at the last colon read `[2001:db8::1]` as the port
    // `1]`. Found by review.
    let (host, port) = match authority.strip_prefix('[') {
        Some(inside) => match inside.split_once(']') {
            Some((address, after)) => match after.strip_prefix(':') {
                Some(port) => (address, Some(port)),
                None if after.is_empty() => (address, None),
                None => return Err(bad_authority(file, id)),
            },
            None => return Err(bad_authority(file, id)),
        },
        None => match authority.split_once(':') {
            // One colon is a port. Two means a bare IPv6 address, which needs its brackets.
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            Some(_) => return Err(bad_authority(file, id)),
            None => (authority, None),
        },
    };
    if host.is_empty() {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!("{id} names a url with no host in it"),
        ));
    }
    if let Some(port) = port
        && port.parse::<u16>().is_err()
    {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!("{id} names a port that does not read, and a port is a number up to 65535"),
        ));
    }
    // A host is a name or an address, so a dot on its own is neither.
    if host.trim_matches('.').is_empty() {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!("{id} names {host} as a host, and that is not a name or an address"),
        ));
    }

    Ok(String::from(text))
}

/// What to say about an authority this cannot read.
fn bad_authority(file: &Path, id: &SourceId) -> ConfigError {
    ConfigError::invalid(
        file,
        "url",
        format!(
            "{id} names a host and port that do not read. Write a name or an address, with an \
             IPv6 address in square brackets"
        ),
    )
}

/// One source path, checked against the config root.
///
/// This is the first setting that names a path. Two checks, and they answer different questions.
/// The lexical one refuses a path that leaves the root, and it needs no filesystem. The other
/// refuses a symbolic link along the path, which does need one: a link inside the root can point
/// anywhere, so the shape of the path proves nothing by itself.
///
/// What this cannot answer, and the reader has to:
///
/// - A link made after the revision commits. This runs when a generation is checked, and the
///   body is read later on the timer. The reader opens the
///   file and checks it again there, and this check is what stops a bad path from becoming a
///   revision in the first place.
/// - A hard link inside the root to a file outside it. Nothing cheap tells one from an
///   ordinary file. Making one needs write access to the config root, and whoever has that
///   can write the list itself.
fn path_of(
    path: &str,
    file: &Path,
    id: &SourceId,
    root: &Path,
    held: crate::Held,
) -> Result<PathBuf, ConfigError> {
    let named = PathBuf::from(path.trim());
    let refuse = |why: &str| {
        Err(ConfigError::invalid(
            file,
            "path",
            format!("{id} names {}, which {why}", named.display()),
        ))
    };
    if named.as_os_str().is_empty() {
        return refuse("is empty");
    }
    // A control byte in a path is a path no filesystem call can use, and it prints as
    // something else in a message. TOML can write one, so it is refused here rather than
    // becoming an unreadable file later.
    if path.chars().any(char::is_control) {
        return refuse("holds a control character");
    }
    // Bounded before the walk below, because the walk is one filesystem call per component
    // and it runs while the write path holds its lock. A path of a megabyte of `a/a/a/` is
    // otherwise a million calls somebody can ask for in a file. Found by review.
    if path.len() > MAX_PATH_BYTES {
        return refuse(&format!(
            "is {} bytes, and a source path holds {MAX_PATH_BYTES}",
            path.len()
        ));
    }
    let mut parts = 0;
    for part in named.components() {
        use std::path::Component;
        match part {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir => return refuse("leaves the config root with `..`"),
            Component::RootDir | Component::Prefix(_) => {
                return refuse("is an absolute path, and a source path is inside the config root");
            }
        }
        parts += 1;
        if parts > MAX_PATH_PARTS {
            return refuse(&format!(
                "is more than {MAX_PATH_PARTS} directories deep inside the config root"
            ));
        }
    }

    // The refusals of a source `path` that follow, for the generation that runs alone, because the
    // build before them took each of them: a generation of the history keeps them, and a rollback
    // to it refuses it.
    if held == crate::Held::Active && !skipped_paths_taken() {
        // The plain steps, as the set of a revision names the file. A path of `.` steps alone names
        // the config root, and a path that the zones directory refuses is no file a revision holds.
        let plain = plain_parts(&named);
        if plain.as_os_str().is_empty() {
            return refuse("names no file, only the config root");
        }
        if let Err(placed) = crate::zones::placement_of(&plain) {
            return refuse(&format!(
                "the zones directory does not take: {}",
                placed.problem
            ));
        }
        // A name that the walk of the config root skips, such as an editor's file. No revision can
        // hold such a file, so the pass would find none to read.
        if let Some(refused) = skipped_path_refusal(file, id, &named) {
            return Err(refused);
        }
    }

    // Every step from the root down to the file itself. A link at any of them is a way out
    // of the root, so all of them are checked rather than the last one.
    let mut walked = root.to_path_buf();
    for part in named.components() {
        walked.push(part);
        match std::fs::symlink_metadata(&walked) {
            Ok(found) if found.file_type().is_symlink() => {
                return refuse("goes through a symbolic link");
            }
            Ok(_) => {}
            // Not there yet is not a refusal. A source file that arrives later is a fetch
            // that fails until it does, rather than a
            // revision nobody can commit.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            // Anything else is an answer this cannot read: a permission the server does not
            // have, a loop of links, a name the filesystem refuses. Treating those as "not
            // there yet" passed a path nothing had looked at. Found by review.
            Err(error) => {
                return refuse(&format!("cannot be looked at: {error}"));
            }
        }
    }

    Ok(named)
}

impl raw::Source {
    /// The rule of each key of one `[[source]]`, in the order that a `PATCH` writes them, with the
    /// default that the check gives a key the entry leaves out. `id` is required, and exactly one of
    /// `url` and `path`, which a rule cannot say: their descriptions do. A number left out takes the number of the file, so it has no default here.
    pub const RULES: &'static [Rule] = &[
        Rule::of(
            "id",
            &[
                Limit::Length {
                    least: 1,
                    most: SourceId::MAX,
                },
                Limit::Pattern(ID_PATTERN),
            ],
        )
        .required(),
        Rule::of(
            "url",
            &[
                Limit::Length {
                    least: 1,
                    most: MAX_URL,
                },
                Limit::Bytes(MAX_URL),
            ],
        ),
        Rule::of(
            "path",
            &[
                Limit::Length {
                    least: 1,
                    most: MAX_PATH_BYTES,
                },
                Limit::Bytes(MAX_PATH_BYTES),
            ],
        ),
        // Left out at `false`, as `action` at `block`, so a file that a route writes back keeps no
        // key that an older build refuses.
        Rule::of("private", &[])
            .with_default("false")
            .left_out_at_default(),
        // Left out at `block` even where the file wrote it, so a file that a route writes back
        // keeps no key that an older build refuses.
        Rule::of("action", &[Limit::Choices(ACTIONS)])
            .with_default("\"block\"")
            .left_out_at_default(),
        Rule::of("subtree", &[]).with_default("true"),
        Rule::of("exceptions", &[Limit::Choices(EXCEPTIONS)]).with_default("\"source\""),
        Rule::of("format", &[Limit::Choices(FORMATS)]).with_default("\"auto\""),
        Rule::of("refresh_hours", &[between((1, MAX_REFRESH_HOURS))]),
        Rule::of(
            "max_source_bytes",
            &[between_u64((
                blocklist::gate::Limits::BYTES_FLOOR,
                blocklist::gate::Limits::BYTES_CEILING,
            ))],
        ),
        Rule::of("max_invalid_percent", &[between(PERCENT)]),
        Rule::of(
            "min_rules",
            &[between((1, blocklist::gate::Limits::RULES_CEILING))],
        ),
        Rule::of("min_share_percent", &[between(PERCENT)]),
        Rule::of(
            "max_compiled_bytes",
            &[between_u64((
                blocklist::gate::Limits::BYTES_FLOOR,
                COMPILED_CEILING,
            ))],
        ),
        Rule::of("max_count_drift_percent", &[between(PERCENT)]),
    ];
}

impl raw::Entry {
    /// The rule of each key of one `[[block]]` or `[[allow]]`. `name` is required, and a name is
    /// checked as a name, not by a pattern.
    pub const RULES: &'static [Rule] = &[
        Rule::of(
            "name",
            &[Limit::Length {
                least: 1,
                most: blocklist::Name::MAX_TEXT,
            }],
        )
        .required(),
        Rule::of("note", &[]),
    ];
}

impl raw::Regex {
    /// The rule of each key of one `[[regex]]`, with the default that the check gives a key the
    /// entry leaves out. `pattern` is required. `mode` left out takes the answer of the group.
    pub const RULES: &'static [Rule] = &[
        Rule::of(
            "pattern",
            &[
                Limit::Length {
                    least: 1,
                    most: blocklist::pattern::MAX_PATTERN_BYTES,
                },
                Limit::Bytes(blocklist::pattern::MAX_PATTERN_BYTES),
            ],
        )
        .required(),
        Rule::of("action", &[Limit::Choices(ACTIONS)]).with_default("\"block\""),
        // The check counts distinct types, so a list longer than `MAX_TYPES` with a type twice
        // passes. A count of entries would refuse it, so the description says the bound.
        Rule::of("qtype", &[Limit::LeastItems(1)]),
        Rule::of("invert", &[]).with_default("false"),
        Rule::of("mode", &[Limit::Choices(MODES)]),
        Rule::of("block_v4", &[]),
        Rule::of("block_v6", &[]),
        Rule::of("groups", &[Limit::LeastItems(1)]),
        Rule::of("note", &[]),
    ];
}

impl From<&Blocking> for raw::Blocking {
    /// The shape of the file, for the test that holds the manual to this type and for the
    /// write path.
    ///
    /// Everything the file said, including the notes. A conversion that dropped the entries
    /// would erase an operator's own rules the first time a write path used it. Found by
    /// review.
    fn from(checked: &Blocking) -> Self {
        let source = checked
            .sources
            .iter()
            .map(|source| raw::Source {
                id: Some(source.id.as_str().to_string()),
                url: match &source.origin {
                    Origin::Url(url) => Some(url.clone()),
                    Origin::Path(_) => None,
                },
                path: match &source.origin {
                    Origin::Path(path) => Some(path.display().to_string()),
                    Origin::Url(_) => None,
                },
                // `true` alone, as `action` writes `allow` alone: a source written back keeps no
                // key that an older build refuses.
                private: source.private.then_some(true),
                // `allow` alone. A block source writes no key, as before the key came, so a file
                // that a route writes back stays one that an older build reads.
                action: match source.action {
                    Action::Block => None,
                    Action::Allow => Some(String::from(Action::Allow.word())),
                },
                subtree: Some(source.subtree),
                // An allow source refuses the key, so it writes none, and the text reads back.
                exceptions: match source.action {
                    Action::Block => Some(String::from(match source.exceptions {
                        Exceptions::Source => "source",
                        Exceptions::Global => "global",
                    })),
                    Action::Allow => None,
                },
                format: Some(String::from(match source.format {
                    blocklist::Format::Auto => "auto",
                    blocklist::Format::Abp => "abp",
                })),
                // Hours, the unit the file writes. A source that named none names none here.
                refresh_hours: source
                    .refresh
                    .map(|every| u32::try_from(every.as_secs() / 3600).unwrap_or(u32::MAX)),
                // A number this source named, and nothing where it named none. Writing the
                // default back would turn "the file decides" into "this source decides", which
                // an export then makes permanent.
                max_source_bytes: source.thresholds.bytes,
                max_invalid_percent: source.thresholds.invalid_percent,
                min_rules: source.thresholds.rules,
                min_share_percent: source.thresholds.share_percent,
                max_compiled_bytes: source.thresholds.compiled_bytes,
                max_count_drift_percent: source.thresholds.drift_percent,
            })
            .collect();
        let entries = |kept: &[Entry]| {
            kept.iter()
                .map(|entry| raw::Entry {
                    name: Some(entry.name.to_string()),
                    note: entry.note.clone(),
                })
                .collect()
        };
        Self {
            // A bool, true or false, as `block_report`. A read sent back writes
            // `enabled = true`, which an older build refuses: the downgrade of
            // `manual/server/configuration.md` takes the key out.
            enabled: Some(checked.enabled),
            refresh_hours: Some(
                u32::try_from(checked.refresh.as_secs() / 3600).unwrap_or(REFRESH_HOURS),
            ),
            min_refresh_minutes: Some(
                u32::try_from(checked.floor.as_secs() / 60).unwrap_or(MIN_REFRESH_MINUTES),
            ),
            // The word and the addresses from the value itself, so this file and the API
            // answer one spelling of one setting (`tadoru_core::Blocked::mode`).
            mode: Some(String::from(checked.blocked.mode())),
            block_v4: checked.blocked.v4().map(|four| four.to_string()),
            block_v6: checked.blocked.v6().map(|six| six.to_string()),
            answer_ttl_seconds: Some(checked.answer_ttl),
            block_report: Some(checked.block_report),
            cname_blocking: Some(checked.cname_blocking),
            canary: Some(checked.canary),
            private_relay: Some(String::from(match checked.private_relay_blocked {
                true => "block",
                false => "allow",
            })),
            bypass: Some(checked.bypass.iter().map(ToString::to_string).collect()),
            max_source_bytes: checked.thresholds.bytes,
            max_invalid_percent: checked.thresholds.invalid_percent,
            min_rules: checked.thresholds.rules,
            min_share_percent: checked.thresholds.share_percent,
            max_compiled_bytes: checked.thresholds.compiled_bytes,
            max_count_drift_percent: checked.thresholds.drift_percent,
            source: Some(source),
            block: Some(entries(&checked.blocks)),
            allow: Some(entries(&checked.allows)),
            regex: Some(
                checked
                    .patterns
                    .iter()
                    .map(|rule| raw::Regex {
                        pattern: Some(rule.pattern.clone()),
                        // The word from the value, so the file and the API spell one action one
                        // way (`blocklist::Action::word`).
                        action: Some(String::from(rule.action.word())),
                        qtype: rule
                            .qtype
                            .as_ref()
                            .map(|types| types.iter().map(ToString::to_string).collect()),
                        // `false` where the file wrote nothing, because that is what it means and
                        // an export that leaves it out is a rule an operator reads as unset.
                        invert: Some(rule.invert),
                        mode: rule.mode.map(|blocked| String::from(blocked.mode())),
                        block_v4: rule
                            .mode
                            .and_then(|blocked| blocked.v4())
                            .map(|four| four.to_string()),
                        block_v6: rule
                            .mode
                            .and_then(|blocked| blocked.v6())
                            .map(|six| six.to_string()),
                        groups: rule
                            .groups
                            .as_ref()
                            .map(|names| names.iter().map(ToString::to_string).collect()),
                        note: rule.note.clone(),
                    })
                    .collect(),
            ),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod place_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use blocklist::{Decision, Key, Name};

    fn checked(text: &str) -> Result<Blocking, ConfigError> {
        let raw: raw::Blocking = toml::from_str(text).expect("valid TOML");
        Blocking::validate(raw, Path::new("/etc/tadoru/blocking.toml"))
    }

    fn key(text: &str) -> Key {
        Key::from(&Name::new(text.as_bytes()).expect("a name"))
    }

    /// A refused source URL never shows a user, a password, a path or a query, plain or
    /// percent-encoded, and names the source. A URL with a userinfo is refused for it before any
    /// refusal that shows the URL. Breaks: the scheme checked before the userinfo, and the refusal
    /// of `ftp://user:...` shows the whole URL; the URL of a refusal shown whole.
    #[test]
    fn a_refused_source_url_shows_its_scheme_and_host_alone() {
        let cases = [
            (
                "ftp://user:hunter2@example.test/list",
                "a user or a password",
            ),
            (
                "ftp://example.test/hunter2/list?token=hunter2",
                "names ftp://example.test,",
            ),
            (
                "gopher://exa%6Dple.test/%68unter2",
                "names a URL that does not read,",
            ),
            (
                "https://us%65r:hunter2@example.test/",
                "a user or a password",
            ),
            (
                "http://user:hunter2@example.test/list",
                "a user or a password",
            ),
            (
                "https://example.test:hunter2/list",
                "a port that does not read",
            ),
        ];
        for (url, said) in cases {
            let text = format!("[[source]]\nid = \"home\"\nurl = \"{url}\"\n");
            let refused = checked(&text).unwrap_err().to_string();
            assert!(
                refused.contains(said) && refused.contains("home"),
                "{url}: {refused}"
            );
            assert!(!refused.contains("hunter2"), "{url}: {refused}");
        }
    }

    /// The bound of a url counts its bytes after the blanks at its ends are trimmed, so a file
    /// that loads keeps loading. A url of `MAX_URL` bytes passes with a blank after it, and one
    /// byte more is refused.
    #[test]
    fn the_bound_of_a_url_counts_the_bytes_after_the_trim() {
        let start = "https://lists.example/";
        let url = format!("{start}{}", "a".repeat(MAX_URL - start.len()));
        let source = |url: &str| format!("[[source]]\nid = \"a\"\nurl = \"{url}\"\n");
        checked(&source(&url)).expect("a url of MAX_URL bytes");
        checked(&source(&format!("{url} "))).expect("the same url with a blank after it");
        let error = checked(&source(&format!("{url}a "))).unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("source[0].url"), "{error}");
        assert!(error.to_string().contains(&MAX_URL.to_string()), "{error}");
    }

    /// The numbers a body is held to: the source's, then the file's, then the kind's default.
    #[test]
    fn a_threshold_comes_from_the_source_then_the_file_then_the_kind() {
        let file = checked(
            r#"
min_rules = 40
max_invalid_percent = 30

[[source]]
id = "theirs"
url = "https://lists.example.com/l.txt"

[[source]]
id = "strict"
url = "https://lists.example.com/s.txt"
min_rules = 5000
max_invalid_percent = 1

[[source]]
id = "ours"
path = "blocklists/ours.txt"
"#,
        )
        .expect("a checked file");

        let of = |id: &str| {
            let source = file
                .sources()
                .iter()
                .find(|source| source.id().as_str() == id)
                .expect("the source");
            file.limits_for(source)
        };

        // The file's numbers, where the source names none.
        assert_eq!(of("theirs").rules, 40);
        assert_eq!(of("theirs").invalid_percent, 30);
        // And the defaults for everything the file names none of.
        assert_eq!(of("theirs").bytes, blocklist::gate::Limits::BYTES);
        assert_eq!(
            of("theirs").share_percent,
            blocklist::gate::Limits::SHARE_PERCENT
        );

        // The source's own numbers win.
        assert_eq!(of("strict").rules, 5000);
        assert_eq!(of("strict").invalid_percent, 1);

        // A file in the config root is held to the file's numbers the same as anybody else. Its
        // default floor is the one rule of a file somebody typed, and that is a default rather than
        // an exception: a number at the top of the file wins over it. Found by review.
        assert_eq!(of("ours").rules, 40);
        assert_eq!(of("ours").invalid_percent, 30);
        let bare_file = checked(
            r#"
[[source]]
id = "ours"
path = "blocklists/ours.txt"
"#,
        )
        .expect("a checked file");
        assert_eq!(
            bare_file.limits_for(&bare_file.sources()[0]).rules,
            blocklist::gate::Limits::RULES_FROM_A_FILE,
            "a file in the config root is what somebody typed"
        );

        // Nothing named at all is the published defaults.
        let bare = checked(
            r#"
[[source]]
id = "theirs"
url = "https://lists.example.com/l.txt"
"#,
        )
        .expect("a checked file");
        assert_eq!(
            bare.limits_for(&bare.sources()[0]),
            blocklist::gate::Limits::published()
        );
    }

    /// A threshold outside its bounds is refused, and the message names the source.
    #[test]
    fn a_threshold_outside_its_bounds_is_refused() {
        let of = |line: &str| {
            checked(&format!(
                "[[source]]\nid = \"theirs\"\nurl = \"https://lists.example.com/l.txt\"\n{line}\n"
            ))
            .expect_err("a number no gate could use")
            .to_string()
        };

        // A percentage above a hundred is a gate nothing passes.
        let said = of("max_invalid_percent = 101");
        assert!(said.contains("theirs"), "{said}");
        assert!(said.contains("101"), "{said}");
        assert!(said.contains("max_invalid_percent"), "{said}");

        // A floor of no rules is a body that can never fail, which is not a floor.
        assert!(of("min_rules = 0").contains("min_rules"));
        // And a floor past every published list is one nothing passes.
        assert!(of("min_rules = 20000000").contains("min_rules"));
        // A body of no bytes, and a body bigger than this machine holds.
        assert!(of("max_source_bytes = 0").contains("max_source_bytes"));
        assert!(of("max_source_bytes = 1099511627776").contains("max_source_bytes"));
        assert!(of("max_compiled_bytes = 0").contains("max_compiled_bytes"));
        assert!(of("min_share_percent = 200").contains("min_share_percent"));
        assert!(of("max_count_drift_percent = 101").contains("max_count_drift_percent"));

        // The file's own numbers are held to the same bounds, and that refusal names no source.
        let said = checked("max_invalid_percent = 101\n").expect_err("the same bound");
        assert!(said.to_string().contains("101"), "{said}");

        // Zero is a number an operator can mean for the two shares. It turns the continuity gate
        // off for a publisher who rewrites their list.
        let file = checked(
            "min_share_percent = 0\n\n[[source]]\nid = \"theirs\"\nurl = \"https://l.example.com/l\"\n",
        )
        .expect("zero is a share somebody means");
        assert_eq!(file.limits_for(&file.sources()[0]).share_percent, 0);
    }

    /// Each mode word answers a name the way its own name says.
    #[test]
    fn each_mode_word_answers_the_way_its_name_says() {
        assert_eq!(checked("").unwrap().blocked(), tadoru_core::Blocked::Zero);
        assert_eq!(
            checked("mode = \"zero\"").unwrap().blocked(),
            tadoru_core::Blocked::Zero
        );
        assert_eq!(
            checked("mode = \"nodata\"").unwrap().blocked(),
            tadoru_core::Blocked::NoData
        );
        assert_eq!(
            checked("mode = \"nxdomain\"").unwrap().blocked(),
            tadoru_core::Blocked::NxDomain
        );
        assert_eq!(
            checked("mode = \"address\"\nblock_v4 = \"10.0.0.1\"\n")
                .unwrap()
                .blocked(),
            tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            checked("mode = \"address\"\nblock_v6 = \"fd00::1\"\n")
                .unwrap()
                .blocked(),
            tadoru_core::Blocked::V6(std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
        );
        assert_eq!(
            checked("mode = \"address\"\nblock_v4 = \"10.0.0.1\"\nblock_v6 = \"fd00::1\"\n")
                .unwrap()
                .blocked(),
            tadoru_core::Blocked::Both(
                std::net::Ipv4Addr::new(10, 0, 0, 1),
                std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)
            )
        );
    }

    /// An address is refused unless the mode is `address`, in both directions: with the mode
    /// unset, and with it named as one of the other three.
    #[test]
    fn an_address_where_the_mode_does_not_call_for_one_is_refused() {
        for mode in [
            "",
            "mode = \"zero\"",
            "mode = \"nodata\"",
            "mode = \"nxdomain\"",
        ] {
            let said = checked(&format!("{mode}\nblock_v4 = \"10.0.0.1\"\n"))
                .expect_err("an address nothing answers with")
                .to_string();
            assert!(said.contains("mode"), "{said}");
            assert!(said.contains("address"), "{said}");
        }
    }

    /// `address` with neither address set answers nothing, which is `nodata` written the long
    /// way round, so the file says which key is missing instead.
    #[test]
    fn an_address_mode_with_no_address_is_refused() {
        let said = checked("mode = \"address\"\n")
            .expect_err("no address to answer with")
            .to_string();
        assert!(said.contains("mode"), "{said}");
        assert!(said.contains("block_v4"), "{said}");
    }

    /// An address of the wrong family is refused, and the refusal names the other key.
    #[test]
    fn an_address_in_the_wrong_family_is_refused() {
        let said = checked("mode = \"address\"\nblock_v4 = \"fd00::1\"\n")
            .expect_err("an IPv6 address in the v4 key")
            .to_string();
        assert!(said.contains("block_v4"), "{said}");
        assert!(said.contains("block_v6"), "{said}");

        let said = checked("mode = \"address\"\nblock_v6 = \"10.0.0.1\"\n")
            .expect_err("an IPv4 address in the v6 key")
            .to_string();
        assert!(said.contains("block_v6"), "{said}");
        assert!(said.contains("block_v4"), "{said}");
    }

    /// A mode word this build does not know is refused, whatever address settings ride with it.
    #[test]
    fn an_unrecognized_mode_word_is_refused() {
        let said = checked("mode = \"quiet\"")
            .expect_err("not one of the four words")
            .to_string();
        assert!(said.contains("mode"), "{said}");
        assert!(said.contains("quiet"), "{said}");

        // An invalid mode is reported even when an address error would also apply: the mode is
        // checked first, so one typo does not hide the other.
        let said = checked("mode = \"quiet\"\nblock_v4 = \"not an address\"\n")
            .expect_err("the mode is wrong first")
            .to_string();
        assert!(said.contains("mode"), "{said}");
    }

    /// `answer_ttl_seconds` takes any second from none to a day, and refuses past it.
    #[test]
    fn answer_ttl_seconds_is_bounded_to_a_day() {
        assert_eq!(checked("answer_ttl_seconds = 0").unwrap().answer_ttl(), 0);
        assert_eq!(
            checked("answer_ttl_seconds = 86400").unwrap().answer_ttl(),
            86400
        );
        let said = checked("answer_ttl_seconds = 86401")
            .expect_err("a day and a second")
            .to_string();
        assert!(said.contains("answer_ttl_seconds"), "{said}");
        assert!(said.contains("86401"), "{said}");
    }

    /// Blocking is on unless the file turns it off. The setting reads back as the bool it is, on
    /// included. A value that is not a bool is refused with the key.
    ///
    /// Breaks it: read the key with another default, or leave it out of `From`.
    #[test]
    fn enabled_is_on_by_default() {
        assert!(checked("").unwrap().enabled());
        assert!(checked("enabled = true").unwrap().enabled());
        let off = checked("enabled = false").unwrap();
        assert!(!off.enabled());
        assert_eq!(
            raw::Blocking::from(&off).enabled,
            Some(false),
            "off does not read back as the default"
        );
        assert_eq!(
            raw::Blocking::from(&Blocking::default()).enabled,
            Some(true),
            "on reads back as true"
        );
        let refused = toml::from_str::<raw::Blocking>("enabled = \"no\"")
            .expect_err("a word is not a bool")
            .to_string();
        assert!(refused.contains("enabled"), "{refused}");
    }

    /// The TXT report is on unless the file turns it off.
    #[test]
    fn block_report_is_on_by_default() {
        assert!(checked("").unwrap().block_report());
        assert!(checked("block_report = true").unwrap().block_report());
        let off = checked("block_report = false").unwrap();
        assert!(!off.block_report());
        assert_eq!(
            raw::Blocking::from(&off).block_report,
            Some(false),
            "off does not read back as the default"
        );
    }

    /// The second test is on unless the file turns it off.
    #[test]
    fn cname_blocking_is_on_by_default() {
        assert!(checked("").unwrap().cname_blocking());
        assert!(checked("cname_blocking = true").unwrap().cname_blocking());
        let off = checked("cname_blocking = false").unwrap();
        assert!(!off.cname_blocking());
        assert_eq!(
            raw::Blocking::from(&off).cname_blocking,
            Some(false),
            "off does not read back as the default"
        );
    }

    /// The canary is answered unless the file turns it off.
    #[test]
    fn the_canary_is_on_by_default() {
        assert!(checked("").unwrap().canary());
        assert!(checked("canary = true").unwrap().canary());
        let off = checked("canary = false").unwrap();
        assert!(!off.canary());
        assert_eq!(
            raw::Blocking::from(&off).canary,
            Some(false),
            "off does not read back as the default"
        );
    }

    /// Private Relay is allowed unless the file asks for it to be refused.
    ///
    /// The file writes a word and the code holds a bool. `private_relay = true` would read as
    /// "Private Relay is on", which is the opposite of what the setting does, so the word stays in
    /// the file and the field says what it means.
    #[test]
    fn private_relay_is_allowed_by_default() {
        assert!(!checked("").unwrap().private_relay_blocked());
        assert!(
            !checked("private_relay = \"allow\"")
                .unwrap()
                .private_relay_blocked()
        );
        let blocked = checked("private_relay = \"block\"").unwrap();
        assert!(blocked.private_relay_blocked());
        assert_eq!(
            raw::Blocking::from(&blocked).private_relay.as_deref(),
            Some("block"),
            "the word reads back the way it was written"
        );
        assert_eq!(
            raw::Blocking::from(&checked("").unwrap())
                .private_relay
                .as_deref(),
            Some("allow"),
            "the default reads back as its own word"
        );
    }

    /// A `private_relay` word this build does not know is refused, and the refusal names both
    /// answers rather than only the word that was wrong.
    #[test]
    fn an_unrecognized_private_relay_word_is_refused() {
        let said = checked("private_relay = \"off\"")
            .expect_err("not one of the two words")
            .to_string();
        assert!(said.contains("private_relay"), "{said}");
        assert!(said.contains("off"), "{said}");
        assert!(said.contains("allow") && said.contains("block"), "{said}");
    }

    /// `bypass` is empty by default, and it reads an address or a subnet, of either family.
    #[test]
    fn bypass_reads_an_address_or_a_subnet() {
        assert!(checked("").unwrap().bypass().is_empty());

        let file =
            checked("bypass = [\"192.168.1.10\", \"192.168.10.0/24\", \"2001:db8:20::/64\"]\n")
                .expect("addresses and subnets");
        assert_eq!(file.bypass().len(), 3);
        assert!(file.bypass()[0].contains("192.168.1.10".parse().unwrap()));
        assert!(!file.bypass()[0].contains("192.168.1.11".parse().unwrap()));
        assert!(file.bypass()[1].contains("192.168.10.200".parse().unwrap()));
        assert!(file.bypass()[2].contains("2001:db8:20::1".parse().unwrap()));

        assert_eq!(
            raw::Blocking::from(&file).bypass,
            Some(vec![
                String::from("192.168.1.10"),
                String::from("192.168.10.0/24"),
                String::from("2001:db8:20::/64"),
            ]),
            "the addresses read back the way they were written"
        );
    }

    /// An entry that is not an address or a subnet is refused, and the refusal names it.
    #[test]
    fn a_bypass_entry_that_is_not_an_address_is_refused() {
        let said = checked("bypass = [\"not an address\"]\n")
            .expect_err("not an address or a subnet")
            .to_string();
        assert!(said.contains("bypass"), "{said}");
        assert!(said.contains("not an address"), "{said}");
    }

    /// A file with every field set reads into the value the server runs on.
    #[test]
    fn a_file_with_everything_set_validates() {
        let blocking = checked(
            r#"
[[source]]
id = "hagezi-pro"
url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt"

[[source]]
id = "ours"
path = "blocklists/ours.txt"
subtree = false
exceptions = "global"

[[block]]
name = "ads.example.net"
note = "the smart television"

[[allow]]
name = "clicks.example.com"
"#,
        )
        .expect("a good file");

        assert_eq!(blocking.sources().len(), 2);
        let first = &blocking.sources()[0];
        assert_eq!(first.id().as_str(), "hagezi-pro");
        assert!(matches!(first.origin(), Origin::Url(url) if url.ends_with("pro-onlydomains.txt")));
        assert!(
            first.subtree(),
            "subtree is on unless the file says otherwise"
        );
        assert_eq!(first.exceptions(), Exceptions::Source);

        let second = &blocking.sources()[1];
        assert_eq!(
            second.origin(),
            &Origin::Path(PathBuf::from("blocklists/ours.txt"))
        );
        assert!(!second.subtree());
        assert_eq!(second.exceptions(), Exceptions::Global);

        // The entries are compiled, and they cover the names under them.
        let entries = blocking.entries();
        assert!(matches!(
            entries.decide(blocklist::Origin::Baseline, &key("img.ads.example.net")),
            Decision::Blocked(_)
        ));
        assert!(matches!(
            entries.decide(blocklist::Origin::Baseline, &key("clicks.example.com")),
            Decision::Allowed(_)
        ));
        assert_eq!(
            entries.decide(blocklist::Origin::Baseline, &key("example.org")),
            Decision::Unlisted
        );
    }

    /// The key `action` reads into the source: `block` where it is absent or says so, and `allow`
    /// where it says so. The scope of a block source is the key `exceptions`, and an allow source
    /// has the global scope and reads its body as allow. Break: a check that leaves every source
    /// `block`, a `scope` that gives `exceptions` for an allow source or `Global` for every source,
    /// or a `reading` that keeps `block`.
    #[test]
    fn the_scope_and_the_reading_of_a_source_follow_its_action() {
        let blocking = checked(
            "[[source]]\nid = \"own\"\nurl = \"https://lists.example.com/a.txt\"\n\n\
             [[source]]\nid = \"every\"\nurl = \"https://lists.example.com/b.txt\"\n\
             exceptions = \"global\"\n\n\
             [[source]]\nid = \"said\"\nurl = \"https://lists.example.com/c.txt\"\n\
             action = \"block\"\n\n\
             [[source]]\nid = \"fixes\"\nurl = \"https://lists.example.com/d.txt\"\n\
             action = \"allow\"\n",
        )
        .expect("a good file");
        let got: Vec<(&str, Action, Exceptions, Exceptions, Action)> = blocking
            .sources()
            .iter()
            .map(|source| {
                (
                    source.id().as_str(),
                    source.action(),
                    source.exceptions(),
                    source.scope(),
                    source.reading().action,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "own",
                    Action::Block,
                    Exceptions::Source,
                    Exceptions::Source,
                    Action::Block
                ),
                (
                    "every",
                    Action::Block,
                    Exceptions::Global,
                    Exceptions::Global,
                    Action::Block
                ),
                (
                    "said",
                    Action::Block,
                    Exceptions::Source,
                    Exceptions::Source,
                    Action::Block
                ),
                (
                    "fixes",
                    Action::Allow,
                    Exceptions::Source,
                    Exceptions::Global,
                    Action::Allow
                ),
            ]
        );
    }

    /// An `action` that is neither word is refused, and the refusal names the setting and the
    /// source. Break: read any other word as `block`.
    #[test]
    fn the_action_of_a_source_is_one_of_two_words() {
        let error = checked(
            "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\naction = \"drop\"\n",
        )
        .expect_err("not an action");
        assert_eq!(error.setting.as_deref(), Some("source[0].action"));
        let said = error.to_string();
        assert!(
            said.contains("one: drop is not `block` or `allow`"),
            "{said}"
        );
    }

    /// `exceptions` on an allow source is refused, whichever word it holds, and the refusal names
    /// the setting `exceptions` and the source. The control: a block source takes both words.
    /// Break: drop the refusal, or refuse only `global`.
    #[test]
    fn an_allow_source_takes_no_exceptions() {
        for word in ["source", "global"] {
            let error = checked(&format!(
                "[[source]]\nid = \"fixes\"\nurl = \"https://example.com/a\"\n\
                 action = \"allow\"\nexceptions = \"{word}\"\n"
            ))
            .expect_err("an allow source with exceptions");
            assert_eq!(error.setting.as_deref(), Some("source[0].exceptions"));
            let said = error.to_string();
            assert!(said.contains("fixes is an allow source"), "{said}");
            assert!(said.contains("takes no `exceptions`"), "{said}");

            checked(&format!(
                "[[source]]\nid = \"ads\"\nurl = \"https://example.com/a\"\n\
                 action = \"block\"\nexceptions = \"{word}\"\n"
            ))
            .expect("a block source takes the key");
        }
    }

    /// The fingerprint of a block source is the one of the build before the key `action`, for each
    /// setting that it hashes, whether the file writes `action = "block"` or nothing. So a stored
    /// set of today loads after the upgrade, and nothing is compiled again. The literals are those
    /// of the build before the key. An allow source has a fingerprint of its own for each setting.
    /// Break: hash the action of a block source too, or leave it out of an allow source.
    #[test]
    fn the_fingerprint_of_a_block_source_is_the_one_of_the_build_before() {
        let of = |text: &str| {
            checked(text)
                .expect("a good file")
                .sources()
                .first()
                .expect("one source")
                .inputs()
                .to_string()
        };
        let before = [
            (
                "true",
                "source",
                "auto",
                "ab1bd3845f76b4618ec9f6954415095917c2cb0c65040a76b78073360121be26",
            ),
            (
                "true",
                "source",
                "abp",
                "757970969218ffcaaa6b4273a6e3ffcfc147510a73951587d9a259420f5b4819",
            ),
            (
                "true",
                "global",
                "auto",
                "51db86a3fe95e552a97e58628f35ff66374565845b99f1298a31582edc38f1ec",
            ),
            (
                "true",
                "global",
                "abp",
                "63726cf70e400a02f512376234a020d5aa0daca1a98286a8173ebb739c720f46",
            ),
            (
                "false",
                "source",
                "auto",
                "9ae9198ff65eb5beabb62b010bc34ff9424a8b89644ab46b2d3fa624d050cf54",
            ),
            (
                "false",
                "source",
                "abp",
                "53a048ce43f6e695c2754f3c688ef4ba8a2ed5eb7863de1d67ad5f3d448d066c",
            ),
            (
                "false",
                "global",
                "auto",
                "762d4a0708636fbe70e12ff1655a6e916936468628e34e6a3b0b95a5cff4c404",
            ),
            (
                "false",
                "global",
                "abp",
                "133137bfd70273363963ee06d8489c035cdab5fe98f591f02f92410506eef3a6",
            ),
        ];
        let mut allows = std::collections::BTreeSet::new();
        for (subtree, exceptions, format, literal) in before {
            let text = format!(
                "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n\
                 subtree = {subtree}\nformat = \"{format}\"\n"
            );
            let scoped = format!("{text}exceptions = \"{exceptions}\"\n");
            assert_eq!(of(&scoped), literal, "{subtree} {exceptions} {format}");
            assert_eq!(
                of(&format!("{scoped}action = \"block\"\n")),
                literal,
                "{subtree} {exceptions} {format}, with the key written"
            );
            if exceptions == "source" {
                // The default scope is the one that writes nothing, which is what an allow source
                // holds.
                assert_eq!(of(&text), literal, "{subtree} {format}");
                let allow = of(&format!("{text}action = \"allow\"\n"));
                assert!(
                    before.iter().all(|(.., block)| *block != allow),
                    "an allow source shares a fingerprint with a block source: {subtree} {format}"
                );
                allows.insert(allow);
            }
        }
        assert_eq!(allows.len(), 4, "two allow sources share a fingerprint");
    }

    /// What `From<&Blocking>` writes for each action reads back to the same file. An allow source
    /// writes `action = "allow"` and no `exceptions`, which it refuses, and a block source writes
    /// no `action`, as before the key came. Break: write `exceptions` for an allow source (the text
    /// is refused), drop the action of an allow source (it reads back as block), or write
    /// `action = "block"`.
    #[test]
    fn the_written_file_reads_back_with_each_action() {
        let file = checked(
            "[[source]]\nid = \"ads\"\nurl = \"https://example.com/a\"\nexceptions = \"global\"\n\n\
             [[source]]\nid = \"fixes\"\nurl = \"https://example.com/b\"\naction = \"allow\"\n",
        )
        .expect("a good file");
        let written = raw::Blocking::from(&file);
        let sources = written.source.as_deref().expect("the sources");
        assert_eq!(sources[0].action, None);
        assert_eq!(sources[0].exceptions.as_deref(), Some("global"));
        assert_eq!(sources[1].action.as_deref(), Some("allow"));
        assert_eq!(sources[1].exceptions, None);

        let text = toml::to_string(&written).expect("TOML");
        assert_eq!(checked(&text).expect("the written file"), file, "{text}");
    }

    /// An empty file, and a file that is not there, are the same thing: nothing blocked.
    #[test]
    fn an_empty_file_blocks_nothing() {
        let blocking = checked("").expect("an empty file is valid");
        assert_eq!(blocking, Blocking::default());
        assert!(blocking.sources().is_empty());
        assert!(blocking.entries().is_empty());
    }

    #[test]
    fn a_file_that_is_not_there_blocks_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let read = Blocking::read(&dir.path().join(FILE)).expect("absent is not an error");
        assert_eq!(read, Blocking::default());
    }

    /// An id names files and a log column, so it is checked like a name.
    #[test]
    fn an_id_that_is_a_path_is_refused() {
        let said = checked("[[source]]\nid = \"../../etc\"\nurl = \"https://example.com/l\"\n")
            .expect_err("not an id")
            .to_string();
        assert!(said.contains("../../etc"), "{said}");
        assert!(said.contains("is not an id"), "{said}");
    }

    #[test]
    fn two_sources_cannot_share_an_id() {
        let said = checked(
            "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n\
             [[source]]\nid = \"one\"\nurl = \"https://example.com/b\"\n",
        )
        .expect_err("one id names one list")
        .to_string();
        assert!(said.contains("twice"), "{said}");
    }

    /// A source has one body: a url or a path.
    #[test]
    fn a_source_names_one_body() {
        let both = checked(
            "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\npath = \"a.txt\"\n",
        )
        .expect_err("both is not one");
        assert!(both.to_string().contains("both"), "{both}");

        let neither = checked("[[source]]\nid = \"one\"\n").expect_err("neither is not one");
        assert!(neither.to_string().contains("neither"), "{neither}");
    }

    /// A list over plain HTTP is a list anybody on the path can edit, and the message says
    /// so rather than saying "invalid".
    #[test]
    fn a_plain_http_url_is_refused_and_says_why() {
        let said = checked("[[source]]\nid = \"one\"\nurl = \"http://example.com/list\"\n")
            .expect_err("http is refused")
            .to_string();
        assert!(said.contains("https only"), "{said}");
        assert!(said.contains("anybody on the path"), "{said}");
    }

    #[test]
    fn a_url_that_is_not_one_is_refused() {
        for url in ["example.com/list", "https://", "ftp://example.com/l"] {
            let text = format!("[[source]]\nid = \"one\"\nurl = \"{url}\"\n");
            assert!(checked(&text).is_err(), "{url} was accepted");
        }
    }

    /// The path checks, for the first setting that names a path.
    #[test]
    fn a_path_stays_inside_the_config_root() {
        for path in ["../outside.txt", "/etc/passwd", "a/../../b.txt", ""] {
            let text = format!("[[source]]\nid = \"one\"\npath = \"{path}\"\n");
            let said = checked(&text)
                .expect_err(&format!("{path} was accepted"))
                .to_string();
            assert!(
                said.contains("config root") || said.contains("is empty"),
                "{path}: {said}"
            );
        }

        // A plain relative path is what this is for.
        let good = checked("[[source]]\nid = \"one\"\npath = \"blocklists/ours.txt\"\n")
            .expect("a relative path inside the root");
        assert_eq!(
            good.sources()[0].origin(),
            &Origin::Path(PathBuf::from("blocklists/ours.txt"))
        );
    }

    /// A symbolic link inside the root can point anywhere, so the shape of a path proves
    /// nothing by itself.
    #[cfg(unix)]
    #[test]
    fn a_path_through_a_symbolic_link_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("real.txt"), "ads.example.com\n").unwrap();
        std::os::unix::fs::symlink(root.join("real.txt"), root.join("link.txt")).unwrap();
        std::fs::create_dir(root.join("lists")).unwrap();
        std::os::unix::fs::symlink(root, root.join("lists/up")).unwrap();

        let file = root.join(FILE);
        let read = |path: &str| {
            let text = format!("[[source]]\nid = \"one\"\npath = \"{path}\"\n");
            let raw: raw::Blocking = toml::from_str(&text).expect("valid TOML");
            Blocking::validate(raw, &file)
        };

        let said = read("link.txt").expect_err("a link is refused").to_string();
        assert!(said.contains("symbolic link"), "{said}");

        // A link at a directory step, not the last one.
        let said = read("lists/up/real.txt")
            .expect_err("a link on the way is refused")
            .to_string();
        assert!(said.contains("symbolic link"), "{said}");

        // The real file, through no link at all.
        read("real.txt").expect("a real file inside the root");
        // And a file that is not there yet, which a fetch reports later rather than here.
        read("later.txt").expect("a path that does not exist yet is not a refusal");
    }

    /// A scheme is case-insensitive, so the message never tells somebody to write what they
    /// already wrote.
    #[test]
    fn the_scheme_is_read_whatever_case_it_is_in() {
        let upper = checked("[[source]]\nid = \"one\"\nurl = \"HTTPS://example.com/l\"\n")
            .expect("a scheme in upper case is the same scheme");
        assert!(matches!(upper.sources()[0].origin(), Origin::Url(_)));

        for plain in [
            "http://example.com/l",
            "HTTP://example.com/l",
            "hTtP://example.com/l",
        ] {
            let text = format!("[[source]]\nid = \"one\"\nurl = \"{plain}\"\n");
            let said = checked(&text)
                .expect_err(&format!("{plain} was accepted"))
                .to_string();
            assert!(said.contains("https only"), "{plain}: {said}");
        }
    }

    /// A control byte in a path is a path nothing can open, and it prints as something else
    /// in a message.
    #[test]
    fn a_path_with_a_control_character_is_refused() {
        let raw: raw::Blocking =
            toml::from_str("[[source]]\nid = \"one\"\npath = \"lists/\\u0000ours.txt\"\n")
                .expect("valid TOML");
        let said = Blocking::validate(raw, Path::new("/etc/tadoru/blocking.toml"))
            .expect_err("a control byte is refused")
            .to_string();
        assert!(said.contains("control character"), "{said}");
    }

    /// One file has a size, and this file is the one that can reach it.
    #[test]
    fn a_file_past_the_size_bound_is_refused_before_it_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let entry = "[[block]]\nname = \"a.example.com\"\n";
        let times = (crate::MAX_FILE_BYTES as usize / entry.len()) + 1;
        std::fs::write(&path, entry.repeat(times)).unwrap();

        let said = Blocking::read(&path)
            .expect_err("past the bound")
            .to_string();
        assert!(said.contains("one configuration file holds"), "{said}");
    }

    /// The fingerprint moves when a setting that decides the compiled bytes moves, and stays
    /// where one that does not moves.
    #[test]
    fn the_fingerprint_follows_the_settings_that_decide_the_bytes() {
        let of = |text: &str| {
            checked(text)
                .expect("a good file")
                .sources()
                .first()
                .expect("one source")
                .inputs()
        };

        let plain = of("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n");
        assert_eq!(
            plain,
            of("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nsubtree = true\n"),
            "writing out the default is the same source"
        );
        assert_ne!(
            plain,
            of("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nsubtree = false\n")
        );
        assert_ne!(
            plain,
            of(
                "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nexceptions = \"global\"\n"
            )
        );
        // The URL is not in it. A URL edit has to leave the old content serving while the new
        // address is fetched, and a fingerprint that moved would empty the source at once.
        // Review found this.
        assert_eq!(
            plain,
            of("[[source]]\nid = \"one\"\nurl = \"https://example.com/b\"\n"),
            "a fixed typo in an address emptied the source"
        );
        assert_eq!(
            plain,
            of("[[source]]\nid = \"one\"\npath = \"lists/a.txt\"\n"),
            "where the body comes from is not what the compiled bytes depend on"
        );

        // The id is not in it either: the key a set answers to carries the id beside this
        // (`SourceKey`), so hashing it here says the same thing twice.
        assert_eq!(
            plain,
            of("[[source]]\nid = \"two\"\nurl = \"https://example.com/a\"\n")
        );
    }

    #[test]
    fn an_exceptions_scope_is_one_of_two_words() {
        let said = checked(
            "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nexceptions = \"all\"\n",
        )
        .expect_err("not a scope")
        .to_string();
        assert!(said.contains("`source` or `global`"), "{said}");
    }

    /// A name in an entry that nothing can look up fails the revision here, rather than
    /// arriving at the query path as a rule about nothing.
    #[test]
    fn an_entry_that_is_not_a_name_is_refused() {
        let said = checked("[[block]]\nname = \"ads..example.net\"\n")
            .expect_err("not a name")
            .to_string();
        assert!(said.contains("ads..example.net"), "{said}");
        assert!(said.contains("empty label"), "{said}");
    }

    /// The bounds of a list, with the count and the limit in the message.
    #[test]
    fn the_counts_are_bounded_and_the_refusal_names_both_numbers() {
        let mut text = String::new();
        for at in 0..=MAX_SOURCES {
            text.push_str(&format!(
                "[[source]]\nid = \"s{at}\"\nurl = \"https://example.com/{at}\"\n"
            ));
        }
        let said = checked(&text).expect_err("too many sources").to_string();
        assert!(said.contains(&(MAX_SOURCES + 1).to_string()), "{said}");
        assert!(said.contains(&MAX_SOURCES.to_string()), "{said}");

        let mut text = String::new();
        for at in 0..=MAX_ENTRIES {
            text.push_str(&format!("[[block]]\nname = \"n{at}.example.com\"\n"));
        }
        let said = checked(&text).expect_err("too many entries").to_string();
        assert!(said.contains(&(MAX_ENTRIES + 1).to_string()), "{said}");
        assert!(said.contains(&MAX_ENTRIES.to_string()), "{said}");
    }

    /// A key the server does not know is a typo in one it does, so it is refused rather than
    /// ignored.
    #[test]
    fn an_unknown_key_is_refused() {
        let raw: Result<raw::Blocking, _> = toml::from_str(
            "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nsubtre = true\n",
        );
        assert!(raw.is_err(), "a misspelled key was accepted");
    }

    /// The shape of the file comes back out of a checked value, entries and notes included.
    ///
    /// A conversion that dropped the entries would erase an operator's own rules the first
    /// time a write path used it.
    #[test]
    fn a_checked_value_turns_back_into_the_shape_of_the_file() {
        let text = "max_invalid_percent = 9\nmin_rules = 7\n\
                    [[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n\
                    exceptions = \"global\"\nmin_share_percent = 3\n\
                    max_source_bytes = 2048\nmax_compiled_bytes = 4096\n\
                    max_count_drift_percent = 11\nmax_invalid_percent = 12\nmin_rules = 13\n\
                    [[block]]\nname = \"ads.example.net\"\nnote = \"the television\"\n\
                    [[allow]]\nname = \"clicks.example.com\"\n";
        let blocking = checked(text).expect("a good file");
        let raw = raw::Blocking::from(&blocking);

        {
            let source = raw.source.as_ref().expect("one source");
            assert_eq!(source.len(), 1);
            assert_eq!(source[0].id.as_deref(), Some("one"));
            assert_eq!(source[0].exceptions.as_deref(), Some("global"));
            assert_eq!(source[0].path, None);
            // Every number the source named, and nothing it did not. A conversion that wrote a
            // default back would turn "the file decides this" into "this source decides this", and
            // an export of the file would make that permanent. Found by review.
            assert_eq!(source[0].min_share_percent, Some(3));
            assert_eq!(source[0].max_source_bytes, Some(2048));
            assert_eq!(source[0].max_compiled_bytes, Some(4096));
            assert_eq!(source[0].max_count_drift_percent, Some(11));
            assert_eq!(source[0].max_invalid_percent, Some(12));
            assert_eq!(source[0].min_rules, Some(13));

            // And the file's own two, with the four it did not name still absent.
            assert_eq!(raw.max_invalid_percent, Some(9));
            assert_eq!(raw.min_rules, Some(7));
            assert_eq!(raw.max_source_bytes, None);
            assert_eq!(raw.min_share_percent, None);
            assert_eq!(raw.max_compiled_bytes, None);
            assert_eq!(raw.max_count_drift_percent, None);

            let block = raw.block.as_ref().expect("the block entries");
            assert_eq!(block.len(), 1);
            assert_eq!(block[0].name.as_deref(), Some("ads.example.net"));
            assert_eq!(block[0].note.as_deref(), Some("the television"));

            let allow = raw.allow.as_ref().expect("the allow entries");
            assert_eq!(allow.len(), 1);
            assert_eq!(allow[0].name.as_deref(), Some("clicks.example.com"));
            assert_eq!(allow[0].note, None);
        }

        // And it reads back as the same value, so nothing was lost on the way out.
        let again = Blocking::validate(raw, Path::new("/etc/tadoru/blocking.toml"))
            .expect("the shape it wrote is a shape it reads");
        assert_eq!(again, blocking);
    }

    /// A `blocking.toml` that is not text is refused rather than read as an absent file.
    ///
    /// Absent means nothing is blocked, so treating a damaged file as absent is a server that
    /// quietly stops blocking. Found by review.
    #[test]
    fn a_file_that_is_not_text_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        std::fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        assert!(
            Blocking::read(&path).is_err(),
            "bytes that are not text were read as an empty file"
        );
    }

    /// A path is bounded before the walk, because the walk is one filesystem call per step.
    #[test]
    fn a_path_is_bounded_in_length_and_in_depth() {
        let long = "a".repeat(MAX_PATH_BYTES + 1);
        let text = format!("[[source]]\nid = \"one\"\npath = \"{long}\"\n");
        let said = checked(&text).expect_err("too long").to_string();
        assert!(said.contains(&MAX_PATH_BYTES.to_string()), "{said}");

        let deep = "a/".repeat(MAX_PATH_PARTS + 1);
        let text = format!("[[source]]\nid = \"one\"\npath = \"{deep}list.txt\"\n");
        let said = checked(&text).expect_err("too deep").to_string();
        assert!(said.contains(&MAX_PATH_PARTS.to_string()), "{said}");
    }

    /// A credential in a URL is a secret in configuration, and configuration replicates and
    /// goes into every backup.
    #[test]
    fn a_url_with_a_credential_in_it_is_refused() {
        for url in [
            "https://user:pass@example.com/l",
            "https://token@example.com/l",
        ] {
            let text = format!("[[source]]\nid = \"one\"\nurl = \"{url}\"\n");
            let said = checked(&text)
                .expect_err(&format!("{url} was accepted"))
                .to_string();
            assert!(said.contains("no secrets"), "{url}: {said}");
        }
    }

    /// A host and a port that are not one are refused, and the ones that are pass.
    #[test]
    fn a_url_authority_is_read() {
        for url in [
            "https://example.com/l",
            "https://example.com:8443/l",
            "https://[2001:db8::1]/l",
            "https://[2001:db8::1]:8443/l",
        ] {
            let text = format!("[[source]]\nid = \"one\"\nurl = \"{url}\"\n");
            checked(&text).unwrap_or_else(|error| panic!("{url}: {error}"));
        }
        for url in [
            "https://:8443/l",
            "https://example.com:99999/l",
            "https://example.com:port/l",
            "https://./l",
        ] {
            let text = format!("[[source]]\nid = \"one\"\nurl = \"{url}\"\n");
            assert!(checked(&text).is_err(), "{url} was accepted");
        }
    }

    /// Every field of a `[[regex]]` rule is read into the checked rule.
    #[test]
    fn a_pattern_rule_is_read_with_every_field() {
        let file = checked(
            r#"
[[regex]]
pattern = "^ad[sx]?[0-9]*\\."

[[regex]]
pattern = "\\.metrics\\.example\\.com$"
action = "allow"
qtype = ["A", "aaaa", "TYPE18"]
invert = true
groups = ["kids", "work"]
note = "the telemetry host"

[[regex]]
pattern = "^ads\\."
mode = "address"
block_v4 = "192.0.2.1"
block_v6 = "2001:db8::1"
"#,
        )
        .expect("a checked file");

        let rules = file.patterns();
        assert_eq!(rules.len(), 3);

        // The first rule names nothing but a pattern, so it blocks, for every type and every
        // group, and it answers what the group answers.
        let first = &rules[0];
        assert_eq!(first.order, 0);
        assert_eq!(first.pattern, r"^ad[sx]?[0-9]*\.");
        assert_eq!(first.action, Action::Block);
        assert_eq!(first.qtype, None);
        assert!(!first.invert);
        assert_eq!(first.mode, None);
        assert_eq!(first.groups, None);
        assert_eq!(first.note, None);

        let second = &rules[1];
        assert_eq!(second.order, 1);
        assert_eq!(second.action, Action::Allow);
        // Any case, and the RFC 3597 form for a type with no name of its own.
        assert_eq!(
            second.qtype,
            Some(vec![RecordType::A, RecordType::AAAA, RecordType::new(18)])
        );
        assert!(second.invert);
        // No answer on an allow rule, which is refused. The rule below carries the answer.
        assert_eq!(second.mode, None);
        let groups = second.groups.as_ref().expect("two groups");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].as_str(), "kids");
        assert_eq!(second.note.as_deref(), Some("the telemetry host"));

        // The answer of one rule, instead of the group's. One field carries the mode and the
        // addresses together, so `address` with both of them is one value.
        let third = &rules[2];
        assert_eq!(third.order, 2);
        assert_eq!(third.action, Action::Block);
        assert_eq!(
            third.mode,
            Some(tadoru_core::Blocked::Both(
                "192.0.2.1".parse().expect("an address"),
                "2001:db8::1".parse().expect("an address")
            ))
        );
    }

    /// Each way of writing a rule this server cannot use, and the key the refusal names.
    ///
    /// One test over a table, because every one of these is the same call with one key changed.
    /// The key matters as much as the refusal: an operator who wrote sixteen query types has to be
    /// sent to `qtype` rather than to the pattern.
    #[test]
    fn a_rule_this_server_cannot_use_names_the_key() {
        let types = (0..blocklist::pattern::MAX_TYPES + 1)
            .map(|at| format!("\"TYPE{}\"", at + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let long = "a".repeat(blocklist::pattern::MAX_PATTERN_BYTES + 1);
        let cases: [(String, &str, &str); 16] = [
            (
                String::from("[[regex]]\naction = \"block\"\n"),
                "regex[0].pattern",
                "is missing or empty",
            ),
            (
                String::from("[[regex]]\npattern = \"\"\n"),
                "regex[0].pattern",
                "is missing or empty",
            ),
            (
                String::from("[[regex]]\npattern = \"^ads\\\\.\"\naction = \"drop\"\n"),
                "regex[0].action",
                "is drop",
            ),
            (
                String::from("[[regex]]\npattern = \"^ad[s\"\n"),
                "regex[0].pattern",
                "the engine refused it",
            ),
            (
                format!("[[regex]]\npattern = \"{long}\"\n"),
                "regex[0].pattern",
                "bytes long",
            ),
            (
                String::from("[[regex]]\npattern = \"^ads\\\\.\"\nqtype = [\"NOTATYPE\"]\n"),
                "regex[0].qtype",
                "which is not a query type",
            ),
            (
                String::from("[[regex]]\npattern = \"^ads\\\\.\"\nqtype = []\n"),
                "regex[0].qtype",
                "is empty",
            ),
            (
                format!("[[regex]]\npattern = \"^ads\\\\.\"\nqtype = [{types}]\n"),
                "regex[0].qtype",
                "query types, and the limit is",
            ),
            (
                String::from("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = []\n"),
                "regex[0].groups",
                "is empty",
            ),
            (
                String::from("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"Not A Group\"]\n"),
                "regex[0].groups",
                "is not a group name",
            ),
            (
                String::from("[[regex]]\npattern = \"^ads\\\\.\"\nblock_v4 = \"192.0.2.1\"\n"),
                "regex[0].mode",
                "is missing",
            ),
            // The three that `blocked_of` refuses, one per branch of it, so the rewrite of the
            // setting path is held to each rather than to the branch above, which is this
            // function's own. Review found that the rewrite was untested.
            (
                String::from(
                    "[[regex]]\npattern = \"^ads\\\\.\"\nmode = \"address\"\nblock_v4 = \"nope\"\n",
                ),
                "regex[0].block_v4",
                "is not an address",
            ),
            (
                String::from(
                    "[[regex]]\npattern = \"^ads\\\\.\"\nmode = \"zero\"\nblock_v4 = \"192.0.2.1\"\n",
                ),
                "regex[0].mode",
                "an address is only answered where it is",
            ),
            (
                String::from(
                    "[[regex]]\npattern = \"^ads\\\\.\"\nmode = \"drop\"\nblock_v4 = \"192.0.2.1\"\n",
                ),
                "regex[0].mode",
                "is not `zero`",
            ),
            // An allow rule answers nothing, so an answer on one is refused rather than ignored.
            (
                String::from(
                    "[[regex]]\npattern = \"^ads\\\\.\"\naction = \"allow\"\nmode = \"nxdomain\"\n",
                ),
                "regex[0].mode",
                "is set on an allow rule",
            ),
            // The address key alone on an allow rule, and a bad one, so the refusal is about the
            // rule being an allow rule rather than about the address. Review found that the order
            // of the two checks decided this.
            (
                String::from(
                    "[[regex]]\npattern = \"^ads\\\\.\"\naction = \"allow\"\nblock_v4 = \"nope\"\n",
                ),
                "regex[0].mode",
                "is set on an allow rule",
            ),
        ];

        for (text, key, says) in cases {
            let said = checked(&text)
                .map(|_| ())
                .expect_err(&format!("{text} was accepted"))
                .to_string();
            assert!(said.contains(key), "{text}: {said}");
            assert!(said.contains(says), "{text}: {said}");
        }
    }

    /// The rule that a refusal names is the rule that is wrong, by its position in the file.
    #[test]
    fn a_refusal_names_the_rule_by_its_position() {
        let said = checked(
            "[[regex]]\npattern = \"^ads\\\\.\"\n\n[[regex]]\npattern = \"^one\\\\.\"\n\n\
             [[regex]]\npattern = \"^ad[s\"\n",
        )
        .map(|_| ())
        .expect_err("the third rule does not compile")
        .to_string();
        assert!(said.contains("regex[2].pattern"), "{said}");
    }

    /// A revision past the limit on rules is refused with both numbers.
    #[test]
    fn too_many_pattern_rules_is_refused() {
        let mut text = String::new();
        for at in 0..blocklist::pattern::MAX_PATTERNS + 1 {
            text.push_str(&format!("[[regex]]\npattern = \"^ads{at}\\\\.\"\n\n"));
        }
        let error = checked(&text).map(|_| ()).expect_err("one rule too many");
        // The setting rather than only the numbers, because a count refusal is about the whole
        // list rather than about a rule, so it names `regex` and no position. Review asked for it.
        assert_eq!(error.setting.as_deref(), Some("regex"));
        let said = error.to_string();
        assert!(
            said.contains(&(blocklist::pattern::MAX_PATTERNS + 1).to_string()),
            "{said}"
        );
        assert!(
            said.contains(&blocklist::pattern::MAX_PATTERNS.to_string()),
            "{said}"
        );

        let mut text = String::new();
        for at in 0..blocklist::pattern::MAX_PATTERNS {
            text.push_str(&format!("[[regex]]\npattern = \"^ads{at}\\\\.\"\n\n"));
        }
        assert_eq!(
            checked(&text).expect("the limit itself").patterns().len(),
            blocklist::pattern::MAX_PATTERNS
        );
    }

    /// Each limit accepts the number itself, so the refusal is off by nothing.
    ///
    /// The test above writes one past each limit. A check written with the wrong comparison passes
    /// that one and refuses the limit itself, which only this can see. Review asked for it.
    #[test]
    fn a_rule_at_each_limit_is_accepted() {
        let long = "a".repeat(blocklist::pattern::MAX_PATTERN_BYTES);
        let file =
            checked(&format!("[[regex]]\npattern = \"{long}\"\n")).expect("the limit itself");
        assert_eq!(
            file.patterns()[0].pattern.len(),
            blocklist::pattern::MAX_PATTERN_BYTES
        );

        let types = (1..=blocklist::pattern::MAX_TYPES)
            .map(|at| format!("\"TYPE{at}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let file = checked(&format!(
            "[[regex]]\npattern = \"^ads\\\\.\"\nqtype = [{types}]\n"
        ))
        .expect("the limit itself");
        assert_eq!(
            file.patterns()[0].qtype.as_ref().map(Vec::len),
            Some(blocklist::pattern::MAX_TYPES)
        );
    }

    /// A key this server does not read is refused rather than dropped.
    ///
    /// `deny_unknown_fields` on the raw shape does it, so this holds that attribute rather than
    /// code of this module. A typo would otherwise be a rule that quietly does something else.
    #[test]
    fn a_rule_with_a_key_this_server_does_not_read_is_refused() {
        let said = Blocking::from_text(
            "[[regex]]\npattern = \"^ads\\\\.\"\nqtypes = [\"A\"]\n",
            Path::new("/etc/tadoru/blocking.toml"),
        )
        .map(|_| ())
        .expect_err("`qtypes` is not a key")
        .to_string();
        assert!(said.contains("qtypes"), "{said}");
    }

    /// The rules survive the trip out to TOML text and back, so an export keeps them.
    ///
    /// Through the text rather than through `raw::Blocking` alone. Handing the raw value straight
    /// back cannot see a pattern this server writes in a way TOML reads differently, and the
    /// backslashes of a pattern are exactly where that happens. Review found that.
    ///
    /// Every field that converts in both directions is in here: a type with no name of its own, an
    /// address mode, `invert` where the file wrote nothing, and two rules so the order is visible.
    #[test]
    fn a_pattern_rule_survives_the_write_back() {
        let text = r#"
[[regex]]
pattern = "^ad[sx]?[0-9]*\\."
qtype = ["A", "TYPE18"]
mode = "address"
block_v4 = "192.0.2.1"
block_v6 = "2001:db8::1"

[[regex]]
pattern = "\\.metrics\\.example\\.com$"
action = "allow"
invert = true
groups = ["kids"]
note = "why"
"#;
        let file = checked(text).expect("a checked file");
        let written =
            toml::to_string(&raw::Blocking::from(&file)).expect("the file's shape writes as TOML");
        let again = Blocking::from_text(&written, Path::new("/etc/tadoru/blocking.toml"))
            .unwrap_or_else(|error| panic!("{written}: {error}"));
        assert_eq!(again.patterns(), file.patterns());

        // A file with no rule at all goes out and comes back with no rule. The key itself is
        // written as an empty list, the same as every other list of this file, so what this holds
        // is the trip rather than the absence of the key. Review found the weaker assertion.
        let none = checked("").expect("a file with nothing in it");
        let written = toml::to_string(&raw::Blocking::from(&none)).expect("it writes as TOML");
        assert!(
            Blocking::from_text(&written, Path::new("/etc/tadoru/blocking.toml"))
                .unwrap_or_else(|error| panic!("{written}: {error}"))
                .patterns()
                .is_empty(),
            "{written}"
        );
    }
}
