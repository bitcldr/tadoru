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
//!
//! See `docs/04-blocking-and-first-deploy/01-blocklist-engine.md`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use blocklist::{Checksum, Compiler, Exceptions, Line, Reading, Rules, SourceId};

use crate::error::ConfigError;
use crate::raw;

/// The name of this file inside the config root.
pub const FILE: &str = "blocking.toml";

/// How many sources one file may name.
///
/// A homelab runs a dozen lists. Every source is a fetch on a timer and a set in memory, so
/// the bound is what stops a file from asking this machine to hold more than it can
/// (`02-atomic-list-compilation.md`).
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
/// An import of a blocker allow list is what reaches this, and the refusal names the count
/// and the limit. Phase 03 left the bound for the first file with thousands of entries in
/// it, and this is that file (`03-config-store-and-api/02-config-files.md`).
pub const MAX_ENTRIES: usize = 10_000;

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
/// type has an id that can name a file, an origin that is one of the two, and nothing else
/// (`06-rust-style.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    id: SourceId,
    origin: Origin,
    subtree: bool,
    exceptions: Exceptions,
    refresh: Option<Duration>,
}

impl Source {
    /// What this source is called.
    pub fn id(&self) -> &SourceId {
        &self.id
    }

    /// Where its body comes from.
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// Whether a plain name in it covers the names under it.
    pub fn subtree(&self) -> bool {
        self.subtree
    }

    /// Whose blocks its own allow rules cancel.
    pub fn exceptions(&self) -> Exceptions {
        self.exceptions
    }

    /// How long between reads of this one source, where it names a number of its own.
    ///
    /// An operator naming a number for one list wins over the file's own number and over the
    /// expiry the publisher declares (`02-atomic-list-compilation.md`).
    pub fn refresh(&self) -> Option<Duration> {
        self.refresh
    }

    /// How to read its body, which is what the compiler needs.
    pub fn reading(&self) -> Reading {
        Reading {
            format: blocklist::Format::Auto,
            subtree: self.subtree,
        }
    }

    /// A fingerprint of what the compiled bytes depend on.
    ///
    /// The format, the `subtree` rule, the `exceptions` scope, and the version of the reader
    /// that made them. Where any of those changes, a set compiled under the old ones is a set
    /// nobody is running, and a request finds no set rather than the wrong one
    /// (`02-atomic-list-compilation.md`).
    ///
    /// What is **not** in it, and the reason for each. The URL: the compiled bytes do not
    /// depend on where the body came from, and a URL edit has to leave the old content serving
    /// while the new URL is fetched. Putting it in emptied a source the moment somebody fixed
    /// a typo in its address, which review found. The id: the key a set answers to carries it
    /// (`SourceKey`), so hashing it as well says the same thing twice. The body's own checksum:
    /// the body is what the set is made of rather than a setting it was made under, and
    /// feature 02 records that number beside this one.
    pub fn inputs(&self) -> Checksum {
        // blake3, which is what the artifact's own checksum uses
        // (`02-atomic-list-compilation.md`). One hash in one feature rather than two.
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
        // The reader's own dialect, so a source read as Adblock is not the set read as names
        // (`03-abp-syntax.md`).
        part(match self.reading().format {
            blocklist::Format::Auto => b"auto",
        });
        // And the reader itself, so a set compiled by an older build of it is not read as one
        // this build would have made.
        part(&blocklist::READER_VERSION.to_be_bytes());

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
/// `ariadne blocklist export` needs the list. Found by review of a conversion that dropped
/// every entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocking {
    sources: Vec<Source>,
    blocks: Vec<Entry>,
    allows: Vec<Entry>,
    entries: Rules,
    refresh: Duration,
    floor: Duration,
}

impl Default for Blocking {
    /// Nothing blocked, and the intervals a file that names none gets.
    ///
    /// Derived, this gave zero for both, and a default that says "read every source constantly" is
    /// not the same thing as "this file named no number".
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            blocks: Vec::new(),
            allows: Vec::new(),
            entries: Rules::empty(),
            refresh: Duration::from_secs(u64::from(REFRESH_HOURS) * 60 * 60),
            floor: Duration::from_secs(u64::from(MIN_REFRESH_MINUTES) * 60),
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
/// this machine decides what it can afford (`02-atomic-list-compilation.md`).
pub const MIN_REFRESH_MINUTES: u32 = 60;

/// The longest interval a file can ask for, in hours.
///
/// A year. Past that a number is a mistake rather than a cadence, and a source nobody reads for a
/// decade is a source nobody notices is gone.
const MAX_REFRESH_HOURS: u32 = 365 * 24;

impl Blocking {
    /// The lists to block from, in the order the file names them.
    pub fn sources(&self) -> &[Source] {
        &self.sources
    }

    /// How long between reads of a source that names no number of its own.
    pub fn refresh(&self) -> Duration {
        self.refresh
    }

    /// The shortest interval this server uses, whatever a publisher declares.
    pub fn refresh_floor(&self) -> Duration {
        self.floor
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

    /// Every setting whose prose in the default file must state a range, and the range it must
    /// state. Read by the test that checks the words against the numbers.
    ///
    /// `min_refresh_minutes` is not here: its ceiling is whatever `refresh_hours` says, so the
    /// prose names a setting rather than a number and there is nothing for that test to match.
    #[cfg(test)]
    pub(crate) const DOCUMENTED_RANGES: &'static [(&'static str, u64, u64)] =
        &[("refresh_hours", 1, MAX_REFRESH_HOURS as u64)];

    /// Parse and validate text that is this file, without reading a file.
    ///
    /// `ariadne blocklist export` has the text already: it reads what is running out of the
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

        let mut sources: Vec<Source> = Vec::with_capacity(named.len());
        for source in named {
            let checked = source_of(source, file, root)?;
            // Two sources with one id write over each other's content and make every log
            // row that names it ambiguous. The file is what knows, so the check is here.
            if sources.iter().any(|before| before.id == checked.id) {
                return Err(ConfigError::invalid(
                    file,
                    "source",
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

        Ok(Self {
            sources,
            blocks,
            allows,
            entries: compiler.finish().0,
            refresh,
            floor,
        })
    }
}

/// One raw source, checked.
fn source_of(raw: raw::Source, file: &Path, root: &Path) -> Result<Source, ConfigError> {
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
        (None, Some(path)) => Origin::Path(path_of(&path, file, &id, root)?),
    };

    let exceptions = match raw.exceptions.as_deref() {
        None | Some("source") => Exceptions::Source,
        Some("global") => Exceptions::Global,
        Some(other) => {
            return Err(ConfigError::invalid(
                file,
                "exceptions",
                format!("{other} is not `source` or `global`"),
            ));
        }
    };

    let refresh = raw
        .refresh_hours
        .map(|hours| hours_of(hours, file, "refresh_hours", Some(&id)))
        .transpose()?;

    Ok(Source {
        id,
        origin,
        subtree: raw.subtree.unwrap_or(true),
        exceptions,
        refresh,
    })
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
            format!("{id} names {text}, and a source url starts with https://"),
        ));
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::invalid(
            file,
            "url",
            format!("{id} names a url holding a space or a control character"),
        ));
    }

    // The authority, which is everything up to the path. The fetch itself is
    // `02-atomic-list-compilation.md`, and this is the part a file can be wrong about.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();

    // A password in a URL is a secret in configuration, and configuration replicates and
    // goes into every backup. Secrets are never in configuration (ADR-012), so this is
    // refused rather than carried. A private list behind a credential waits for a setting
    // that keeps it somewhere else. Found by review.
    if let Some((userinfo, _)) = authority.rsplit_once('@') {
        let _ = userinfo;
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

    // A host, and a port that is a number if it has one. An IPv6 literal is in brackets
    // (RFC 3986 section 3.2.2), so inside them a colon is part of the address and the port is
    // what follows the bracket. Splitting at the last colon read `[2001:db8::1]` as the port
    // `1]`. Found by review.
    let (host, port) = match authority.strip_prefix('[') {
        Some(inside) => match inside.split_once(']') {
            Some((address, after)) => match after.strip_prefix(':') {
                Some(port) => (address, Some(port)),
                None if after.is_empty() => (address, None),
                None => return Err(bad_authority(file, id, authority)),
            },
            None => return Err(bad_authority(file, id, authority)),
        },
        None => match authority.split_once(':') {
            // One colon is a port. Two means a bare IPv6 address, which needs its brackets.
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            Some(_) => return Err(bad_authority(file, id, authority)),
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
            format!("{id} names the port {port}, and a port is a number up to 65535"),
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
fn bad_authority(file: &Path, id: &SourceId, authority: &str) -> ConfigError {
    ConfigError::invalid(
        file,
        "url",
        format!(
            "{id} names {authority} as the host and port, and this reads a name or an \
             address, with an IPv6 address in square brackets"
        ),
    )
}

/// One source path, checked against the config root.
///
/// Phase 03 left this for the first setting that names a path, and this is that setting
/// (`03-config-store-and-api/02-config-files.md`). Two checks, and they answer different
/// questions. The lexical one refuses a path that leaves the root, and it needs no
/// filesystem. The other refuses a symbolic link along the path, which does need one: a link
/// inside the root can point anywhere, so the shape of the path proves nothing by itself.
///
/// What this cannot answer, and the reader has to:
///
/// - A link made after the revision commits. This runs when a generation is checked, and the
///   body is read later on the timer (`02-atomic-list-compilation.md`). The reader opens the
///   file and checks it again there, and this check is what stops a bad path from becoming a
///   revision in the first place.
/// - A hard link inside the root to a file outside it. Nothing cheap tells one from an
///   ordinary file. Making one needs write access to the config root, and whoever has that
///   can write the list itself.
fn path_of(path: &str, file: &Path, id: &SourceId, root: &Path) -> Result<PathBuf, ConfigError> {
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
            // that fails until it does (`02-atomic-list-compilation.md`), rather than a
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
                subtree: Some(source.subtree),
                exceptions: Some(String::from(match source.exceptions {
                    Exceptions::Source => "source",
                    Exceptions::Global => "global",
                })),
                // Hours, the unit the file writes. A source that named none names none here.
                refresh_hours: source
                    .refresh
                    .map(|every| u32::try_from(every.as_secs() / 3600).unwrap_or(u32::MAX)),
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
            refresh_hours: Some(
                u32::try_from(checked.refresh.as_secs() / 3600).unwrap_or(REFRESH_HOURS),
            ),
            min_refresh_minutes: Some(
                u32::try_from(checked.floor.as_secs() / 60).unwrap_or(MIN_REFRESH_MINUTES),
            ),
            source: Some(source),
            block: Some(entries(&checked.blocks)),
            allow: Some(entries(&checked.allows)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use blocklist::{Decision, Key, Name};

    fn checked(text: &str) -> Result<Blocking, ConfigError> {
        let raw: raw::Blocking = toml::from_str(text).expect("valid TOML");
        Blocking::validate(raw, Path::new("/etc/ariadne/blocking.toml"))
    }

    fn key(text: &str) -> Key {
        Key::from(&Name::new(text.as_bytes()).expect("a name"))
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
            entries.decide(&key("img.ads.example.net")),
            Decision::Blocked(_)
        ));
        assert!(matches!(
            entries.decide(&key("clicks.example.com")),
            Decision::Allowed(_)
        ));
        assert_eq!(entries.decide(&key("example.org")), Decision::Unlisted);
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

    /// The path checks phase 03 deferred to the first setting that names a path.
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
        let said = Blocking::validate(raw, Path::new("/etc/ariadne/blocking.toml"))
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
        // address is fetched, and a fingerprint that moved would empty the source at once
        // (`02-atomic-list-compilation.md`). Review found this.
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

    /// The bounds phase 03 deferred, with the count and the limit in the message.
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
        let text = "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n\
                    exceptions = \"global\"\n\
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
        let again = Blocking::validate(raw, Path::new("/etc/ariadne/blocking.toml"))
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
    /// goes into every backup (ADR-012).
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
}
