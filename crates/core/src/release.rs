//! The version of a release of Tadoru, its order, and the choice of the newest release that the
//! update check found.
//!
//! The grammar is the one of Semantic Versioning 2.0.0, with bounds on the length and the digits,
//! and the order is its section 11. In `core`, with no IO, so the task of the check and its tests
//! read one rule.
//!
//! A release tag is one of four forms of that grammar: `vX.Y.Z-alpha.N`, `vX.Y.Z-beta.N`,
//! `vX.Y.Z-rc.N` or `vX.Y.Z`. The release workflow holds a new tag to them, and the update check
//! counts no release of another form. So both read one rule.

use std::cmp::Ordering;
use std::fmt;

/// A version of Semantic Versioning 2.0.0, with no build metadata.
///
/// The fields are private and [`Version::parse`] and [`Version::parse_tag`] are the ways to make
/// one, so each number has at most 19 digits and the pre-release part keeps the bounds of the
/// grammar. A numeric identifier holds its number, so two versions that are equal by section 11
/// are equal values, and [`Ord`] agrees with [`Eq`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<Identifier>,
}

/// One identifier of a pre-release part.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Identifier {
    /// Digits alone, with no leading zero.
    Numeric(u64),
    /// At least one letter or `-`.
    Alphanumeric(String),
}

/// The four forms of a release tag, where N is a decimal number from 1 with no leading zero.
pub const RELEASE_TAG_FORMS: &str = "vX.Y.Z-alpha.N, vX.Y.Z-beta.N, vX.Y.Z-rc.N or vX.Y.Z";

/// The words of a pre-release part that a release tag may hold, before `.N`.
const RELEASE_STAGES: [&str; 3] = ["alpha", "beta", "rc"];

/// Why a tag is not a release tag.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseTagProblem {
    /// The tag is outside the grammar of a version tag.
    #[error("{0}")]
    Grammar(VersionProblem),
    /// The version has a pre-release part of another form.
    #[error("its pre-release part is {pre:?}")]
    Form {
        /// The pre-release part, without its `-`.
        pre: String,
    },
}

/// The part of a version that a refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionPart {
    Major,
    Minor,
    Patch,
    /// The identifier of the pre-release part at this index, from 0.
    Pre(usize),
    /// The identifier of the build metadata at this index, from 0.
    Build(usize),
}

impl fmt::Display for VersionPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Major => f.write_str("the major number"),
            Self::Minor => f.write_str("the minor number"),
            Self::Patch => f.write_str("the patch number"),
            Self::Pre(at) => write!(f, "pre-release identifier {}", at + 1),
            Self::Build(at) => write!(f, "build identifier {}", at + 1),
        }
    }
}

/// Why a text is not a version, or a tag is not the tag of a release.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VersionProblem {
    #[error("the tag is {length} bytes, and a tag has at most 64")]
    TooLong { length: usize },
    #[error("byte {at} is not ASCII")]
    NotAscii { at: usize },
    #[error("the tag does not start with v")]
    NoPrefix,
    #[error("the tag holds build metadata after +, and a tag of a release has none")]
    BuildMetadata,
    #[error("{0} is missing")]
    Missing(VersionPart),
    #[error("{0} is empty")]
    Empty(VersionPart),
    #[error("{part} holds {found:?}, which the grammar does not allow there")]
    Unexpected { part: VersionPart, found: char },
    #[error("{0} has a leading zero")]
    LeadingZero(VersionPart),
    #[error("{0} has more than 19 digits")]
    TooManyDigits(VersionPart),
    #[error("the pre-release part is {length} bytes, and it has at most 48")]
    PreTooLong { length: usize },
}

impl Version {
    /// The most bytes of a tag, with its `v`.
    pub const TAG_MAX: usize = 64;
    /// The most digits of a number: of `MAJOR`, `MINOR`, `PATCH`, or a numeric identifier.
    pub const DIGITS_MAX: usize = 19;
    /// The most bytes of a pre-release part, without its `-`.
    pub const PRE_MAX: usize = 48;

    /// Reads a version as Cargo writes it, such as the running one, `CARGO_PKG_VERSION`.
    ///
    /// Build metadata, after `+`, must follow the grammar, and takes no part in the value, as
    /// section 10 says.
    ///
    /// # Errors
    ///
    /// The first [`VersionProblem`] of the text.
    pub fn parse(text: &str) -> Result<Self, VersionProblem> {
        ascii(text)?;
        let (version, build) = match text.split_once('+') {
            Some((version, build)) => (version, Some(build)),
            None => (text, None),
        };
        let parsed = Self::parse_ascii(version)?;
        if let Some(build) = build {
            for (at, identifier) in build.split('.').enumerate() {
                identifier_bytes(identifier, VersionPart::Build(at))?;
            }
        }
        Ok(parsed)
    }

    /// Reads the tag of a release: `v`, then a version, with nothing else.
    ///
    /// The tag is ASCII and at most [`Version::TAG_MAX`] bytes, and holds no build metadata, so two
    /// tags never name one version.
    ///
    /// # Errors
    ///
    /// The first [`VersionProblem`] of the tag.
    pub fn parse_tag(tag: &str) -> Result<Self, VersionProblem> {
        if tag.len() > Self::TAG_MAX {
            return Err(VersionProblem::TooLong { length: tag.len() });
        }
        ascii(tag)?;
        let version = tag.strip_prefix('v').ok_or(VersionProblem::NoPrefix)?;
        if version.contains('+') {
            return Err(VersionProblem::BuildMetadata);
        }
        Self::parse_ascii(version)
    }

    /// Whether the version has a pre-release part.
    #[must_use]
    pub fn prerelease(&self) -> bool {
        !self.pre.is_empty()
    }

    /// Whether the version is of a release tag: no pre-release part, or `alpha`, `beta` or `rc`
    /// and a number from 1. A number has no leading zero by the grammar.
    #[must_use]
    pub fn release_form(&self) -> bool {
        match self.pre.as_slice() {
            [] => true,
            [Identifier::Alphanumeric(stage), Identifier::Numeric(number)] => {
                RELEASE_STAGES.contains(&stage.as_str()) && *number >= 1
            }
            _ => false,
        }
    }

    /// Reads a release tag: a tag of [`Version::parse_tag`] in one of [`RELEASE_TAG_FORMS`].
    ///
    /// # Errors
    ///
    /// [`ReleaseTagProblem::Grammar`] for a tag outside the grammar, build metadata included,
    /// and [`ReleaseTagProblem::Form`] for a version of another form, such as `v0.1.0-dev.5`.
    pub fn parse_release_tag(tag: &str) -> Result<Self, ReleaseTagProblem> {
        let version = Self::parse_tag(tag).map_err(ReleaseTagProblem::Grammar)?;
        if version.release_form() {
            Ok(version)
        } else {
            let pre = tag.split_once('-').map_or("", |(_, pre)| pre);
            Err(ReleaseTagProblem::Form {
                pre: pre.to_owned(),
            })
        }
    }

    /// Reads `MAJOR.MINOR.PATCH`, then a pre-release part after `-`, of ASCII text with no `+`.
    fn parse_ascii(text: &str) -> Result<Self, VersionProblem> {
        // No number holds a `-`, so the first one starts the pre-release part.
        let (numbers, pre) = match text.split_once('-') {
            Some((numbers, pre)) => (numbers, Some(pre)),
            None => (text, None),
        };
        let mut numbers = numbers.splitn(3, '.');
        let mut number = |part| numbers.next().ok_or(VersionProblem::Missing(part));
        let major = digits(number(VersionPart::Major)?, VersionPart::Major)?;
        let minor = digits(number(VersionPart::Minor)?, VersionPart::Minor)?;
        let patch = digits(number(VersionPart::Patch)?, VersionPart::Patch)?;
        let pre = match pre {
            None => Vec::new(),
            Some(pre) if pre.len() > Self::PRE_MAX => {
                return Err(VersionProblem::PreTooLong { length: pre.len() });
            }
            Some(pre) => pre
                .split('.')
                .enumerate()
                .map(|(at, identifier)| Identifier::parse(identifier, VersionPart::Pre(at)))
                .collect::<Result<_, _>>()?,
        };
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Identifier {
    fn parse(text: &str, part: VersionPart) -> Result<Self, VersionProblem> {
        identifier_bytes(text, part)?;
        if text.bytes().all(|byte| byte.is_ascii_digit()) {
            digits(text, part).map(Self::Numeric)
        } else {
            Ok(Self::Alphanumeric(text.to_owned()))
        }
    }
}

/// Refuses the first byte that is not ASCII.
fn ascii(text: &str) -> Result<(), VersionProblem> {
    match text.bytes().position(|byte| !byte.is_ascii()) {
        Some(at) => Err(VersionProblem::NotAscii { at }),
        None => Ok(()),
    }
}

/// Checks an identifier of the pre-release part or of the build metadata: one or more of
/// `[0-9A-Za-z-]`.
fn identifier_bytes(text: &str, part: VersionPart) -> Result<(), VersionProblem> {
    if text.is_empty() {
        return Err(VersionProblem::Empty(part));
    }
    match text
        .chars()
        .find(|found| !found.is_ascii_alphanumeric() && *found != '-')
    {
        Some(found) => Err(VersionProblem::Unexpected { part, found }),
        None => Ok(()),
    }
}

/// Reads a number: `0`, or a digit 1 to 9 followed by digits, at most 19 in all, with a checked
/// conversion.
fn digits(text: &str, part: VersionPart) -> Result<u64, VersionProblem> {
    if text.is_empty() {
        return Err(VersionProblem::Empty(part));
    }
    if let Some(found) = text.chars().find(|found| !found.is_ascii_digit()) {
        return Err(VersionProblem::Unexpected { part, found });
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(VersionProblem::LeadingZero(part));
    }
    if text.len() > Version::DIGITS_MAX {
        return Err(VersionProblem::TooManyDigits(part));
    }
    // 19 digits always fit in a u64, so this refusal is a guard and not a bound.
    text.parse()
        .map_err(|_| VersionProblem::TooManyDigits(part))
}

/// The order of section 11 of Semantic Versioning 2.0.0.
impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // A version without a pre-release part comes after the same one with it.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                // Identifier by identifier, and a longer set after a shorter one that it starts
                // with: the order of a slice.
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Identifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(one), Self::Numeric(two)) => one.cmp(two),
            // A numeric identifier comes before an alphanumeric one.
            (Self::Numeric(_), Self::Alphanumeric(_)) => Ordering::Less,
            (Self::Alphanumeric(_), Self::Numeric(_)) => Ordering::Greater,
            // In the order of ASCII, which is the order of the bytes.
            (Self::Alphanumeric(one), Self::Alphanumeric(two)) => one.cmp(two),
        }
    }
}

impl PartialOrd for Identifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Writes the version without its `v`, such as `1.3.0-rc.1`: the text of a tag after its `v`.
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        for (at, identifier) in self.pre.iter().enumerate() {
            f.write_str(if at == 0 { "-" } else { "." })?;
            match identifier {
                Identifier::Numeric(number) => write!(f, "{number}")?,
                Identifier::Alphanumeric(text) => f.write_str(text)?,
            }
        }
        Ok(())
    }
}

/// The two flags of a release of the feed, `draft` and `prerelease`, as the feed gives them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReleaseFlags {
    /// The feed marks it a draft.
    pub draft: bool,
    /// The feed says `prerelease: true`.
    pub prerelease: bool,
}

/// A release of the feed whose tag passed the grammar, with its two flags.
///
/// The update check keeps the set of the last good check, drafts included, so a change of
/// `update_prereleases` picks the newest again with no request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    version: Version,
    draft: bool,
    prerelease: bool,
}

impl Release {
    /// A release of the feed, from its `tag_name` and its two flags.
    ///
    /// # Errors
    ///
    /// The [`VersionProblem`] of a tag that is not `v` and a version of the grammar.
    pub fn new(tag: &str, flags: ReleaseFlags) -> Result<Self, VersionProblem> {
        let version = Version::parse_tag(tag)?;
        Ok(Self {
            // Either one makes it a pre-release: the tag or the flag of the feed.
            prerelease: flags.prerelease || version.prerelease(),
            version,
            draft: flags.draft,
        })
    }

    /// The version of its tag.
    #[must_use]
    pub fn version(&self) -> &Version {
        &self.version
    }

    /// Whether the feed marks it a draft. A draft never counts.
    #[must_use]
    pub fn draft(&self) -> bool {
        self.draft
    }

    /// Whether it is a pre-release: its tag has a pre-release part, or the feed says
    /// `prerelease: true`.
    #[must_use]
    pub fn prerelease(&self) -> bool {
        self.prerelease
    }
}

/// Whether a pre-release counts, as `update_prereleases` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prereleases {
    /// A pre-release counts only where the running version is one.
    Skip,
    /// A pre-release counts.
    Count,
}

impl Prereleases {
    /// The choice of the setting `update_prereleases`.
    #[must_use]
    pub const fn from_setting(update_prereleases: bool) -> Self {
        if update_prereleases {
            Self::Count
        } else {
            Self::Skip
        }
    }
}

/// The newest release that counts, and whether it is newer than the running version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Newest {
    version: Version,
    newer: bool,
    prerelease: bool,
}

impl Newest {
    /// The counted release with the highest version, among `releases`.
    ///
    /// A draft never counts, and neither does a release whose tag is not of the release forms,
    /// such as a build of main of before, `v0.1.0-dev.50`, which would sort above an alpha. A
    /// pre-release counts where `prereleases` is [`Prereleases::Count`], or where `running` is a
    /// pre-release itself. `None` where nothing counts.
    #[must_use]
    pub fn of(releases: &[Release], running: &Version, prereleases: Prereleases) -> Option<Self> {
        let counts_prereleases = prereleases == Prereleases::Count || running.prerelease();
        let release = releases
            .iter()
            .filter(|release| release.version.release_form())
            .filter(|release| !release.draft && (counts_prereleases || !release.prerelease))
            .max_by(|a, b| a.version.cmp(&b.version))?;
        Some(Self {
            newer: release.version > *running,
            version: release.version.clone(),
            prerelease: release.prerelease,
        })
    }

    /// Its version.
    #[must_use]
    pub fn version(&self) -> &Version {
        &self.version
    }

    /// Whether it is higher than the running version.
    #[must_use]
    pub fn newer(&self) -> bool {
        self.newer
    }

    /// Whether it is a pre-release, by its tag or by the flag of the feed.
    #[must_use]
    pub fn prerelease(&self) -> bool {
        self.prerelease
    }
}

#[cfg(test)]
mod tests;
