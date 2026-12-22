//! What a pass did to one source, as a record somebody reads later.
//!
//! Two halves, because they change at different times.
//! The content-bound half is
//! `artifact::Record` and it travels with the compiled set: the URL, the validators, the checksum
//! of the body and the counts. This is the other half. A source checked every hour and refused
//! every hour writes 24 of these a day, and rewriting 50 megabytes of compiled set for each of
//! them is work nobody asked for.
//!
//! Nothing here touches a file. `blocklist-sources` writes these into `attempts.toml`, and this
//! crate holds the shape so that whoever reports it does not have to depend on the crate that
//! fetches.
//!
//! Every field a record gained after the first one has a default, and a field added later must have
//! one too. A record is written by one build and read by the next, and a build that refuses the file
//! an earlier one wrote loses the history of what was refused for no reason.

use serde::{Deserialize, Serialize};

use crate::compile::{Checksum, SourceId};
use crate::gate::Refusal;

/// What the last pass over one source ended as.
///
/// The four answers a pass can give. Two of them are ordinary and two are not, and an operator
/// reads all four: "current for a week" and "refused for a week" are different questions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// A body arrived, passed every gate, and became the content this source serves.
    Read,
    /// The origin said the body this server has is current, so nothing was read.
    Unchanged,
    /// The body already on disk was compiled again, and nothing was asked of the source.
    ///
    /// What happens after a change to this build's reader or to a setting the compiled bytes
    /// depend on. It is not a check of the source: a host that has been down for a week still
    /// gets one of these when the reader changes, and counting it as success would report that
    /// dead source as fresh. Found by review.
    Recompiled,
    /// A body arrived and a gate refused it. The source serves what it had.
    Refused,
    /// The source could not be reached at all. The source serves what it had.
    Unreachable,
    /// A body arrived and this build could not read it at all.
    ///
    /// Not the same as unreachable: the host answered. This is a defect here rather than a problem
    /// there, and an operator reading a report needs to know which. Found by review.
    Failed,
}

impl State {
    /// Every state, for the test of the API that holds each word of its schema to this type.
    pub const ALL: [Self; 6] = [
        Self::Read,
        Self::Unchanged,
        Self::Recompiled,
        Self::Refused,
        Self::Unreachable,
        Self::Failed,
    ];

    /// This state as a metric label, which is the word the record writes.
    ///
    /// One name for one thing: the label an operator groups a graph by is the word they read in
    /// `attempts.toml` (`crate::telemetry`).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Unchanged => "unchanged",
            Self::Recompiled => "recompiled",
            Self::Refused => "refused",
            Self::Unreachable => "unreachable",
            Self::Failed => "failed",
        }
    }

    /// Whether this state is a check of the source that worked.
    ///
    /// Staleness measures the last **successful** check rather than the age of the content. A
    /// source that answers 304 for a year is current and its content is a year old, so
    /// `Unchanged` counts and `Refused` does not. `Recompiled` does not either: nothing was asked
    /// of the source, so it says nothing about whether the source is still there.
    #[must_use]
    pub fn succeeded(self) -> bool {
        matches!(self, Self::Read | Self::Unchanged)
    }
}

/// Why a pass reached no body, by kind: what a role below admin reads in place of the text.
///
/// The text of a failure names addresses, hosts, ports and the reasons of the operating system, and
/// a role that can name the URL of a source could read those as a map of the network of the house.
/// So the record keeps the kind beside the text, and the API gives the text to an admin and the
/// words of the kind to every other role. The kinds fold together what tells an open port from a
/// closed or a silent one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unreached {
    /// The first host answered only addresses inside this network, and the source is not
    /// `private`.
    Inside,
    /// A redirect led to an address inside this network.
    RedirectedInside,
    /// The host answered only addresses that no source reaches, `private` or not: the unspecified
    /// address, link-local, multicast or broadcast.
    Forbidden,
    /// The host did not resolve.
    Unresolved,
    /// No connection worked: refused, no TLS handshake, or no answer in time, direct or through the
    /// proxy.
    Unconnected,
    /// The outbound proxy itself failed: its socket, its login or its protocol.
    Proxy,
    /// The host answered with a status that is not a list.
    Status,
    /// A redirect this server does not follow: too many, to `http`, or to a URL that does not read.
    Redirects,
    /// The answer of the host could not be read.
    Answer,
    /// The list file of a `path` source did not read from the revision.
    File,
    /// A body arrived and this build could not read it.
    Defect,
}

impl Unreached {
    /// The words a role below admin reads, with no address, host or port.
    #[must_use]
    pub fn coarse(self) -> &'static str {
        match self {
            Self::Inside => {
                "the list is at an address inside this network, and a source reaches one only with \
                 private = true, which an admin sets"
            }
            Self::RedirectedInside => {
                "the list redirected to an address inside this network, and a redirect cannot go there"
            }
            Self::Forbidden => "the list is at an address that no source reaches, private or not",
            Self::Unresolved => "the host of the list did not resolve",
            Self::Unconnected => {
                "the list could not be reached. No connection worked, no TLS handshake worked, or no answer came in time"
            }
            Self::Proxy => "the outbound proxy failed. An admin reads the reason",
            Self::Status => "the host of the list did not answer with a list",
            Self::Redirects => "the list redirected in a way this server does not follow",
            Self::Answer => "the answer of the host could not be read",
            Self::File => "the list file of the revision did not read",
            Self::Defect => "this build could not read the body of the list",
        }
    }

    /// The words of a record that names no kind: one written before the kinds, or by a build with a
    /// kind this one does not know.
    pub const FALLBACK: &'static str =
        "the last read of the list failed. An admin reads the reason";
}

/// A kind of a record as this build reads it: a word this build does not know reads as none, so a
/// record of a later build does not fail the whole file.
fn lenient<'de, D>(deserializer: D) -> Result<Option<Unreached>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Read {
        Known(Unreached),
        Other(serde::de::IgnoredAny),
    }
    Ok(match Read::deserialize(deserializer)? {
        Read::Known(kind) => Some(kind),
        Read::Other(_) => None,
    })
}

/// What every source last did, by id.
///
/// What `attempts.toml` holds, and what the running server keeps in memory for the health line and
/// the metrics. A type alias rather than a wrapper: it is a map, and everything that reads it wants
/// map operations.
pub type Records = std::collections::BTreeMap<SourceId, Attempt>;

/// The attempt half of one source's record.
///
/// Every field is what an operator asks for when a list stops working: when this server last
/// asked, what happened, and what it refused. A refusal keeps its own numbers, so a report says
/// "3 rules, and the floor is 100" rather than "refused".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    /// Which source this is about.
    pub id: SourceId,
    /// When the last pass over it ran, in seconds since the epoch.
    pub checked_at: i64,
    /// What that pass ended as.
    pub state: State,
    /// When a pass over it last worked, in seconds since the epoch.
    ///
    /// What staleness is measured from. `None` where no pass has ever worked, which is a source
    /// that has never arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub succeeded_at: Option<i64>,
    /// Why the last pass refused the body it read.
    ///
    /// The gate's own value rather than a sentence, so a report and the API carry the numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<Refusal>,
    /// What could not be reached, where that is what happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreachable: Option<String>,
    /// The kind of `unreachable`, which a role below admin reads in its place. `None` in a record of
    /// a build before the kinds, and for a kind this build does not know.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient"
    )]
    pub unreached: Option<Unreached>,
    /// The body this server refused, so the same one is recognized next time.
    ///
    /// A source publishing the same refused body every hour is then one line in a report rather
    /// than a mystery. It is also what `tadoru blocklist accept` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<Checksum>,
    /// The source that already held this body, where two of them hold one list.
    ///
    /// The record of the second source names the first, and a log line alone does not keep that.
    /// Found by review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<SourceId>,
    /// The expiry the publisher declared, in minutes, where they declared one.
    ///
    /// It sits beside the interval in use, so the number an operator reads is both what the
    /// publisher asked for and what this server does about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_expiry: Option<u32>,
    /// How long until this source is read again, in minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_minutes: Option<u32>,
    /// When the body this source serves arrived, in seconds since the epoch.
    ///
    /// Not the same as `succeeded_at`, which is when a pass over the source last worked. An origin
    /// that answers "your copy is current" for a year is checked every hour and its body is a year
    /// old, and an operator reading a report needs both numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_at: Option<i64>,
    /// Where this pass read from: the URL, or the path inside the config root.
    ///
    /// Beside the fingerprint because the fingerprint does not carry it. A URL an operator corrects
    /// leaves the old content serving, so the compiled bytes do not depend on the address, and a
    /// record about the address before the correction is not a record about this source any more.
    /// Found by review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The fingerprint of the settings this pass was under.
    ///
    /// A record is keyed by id, and a compiled set is keyed by id **and** these settings. Without
    /// this field, a source whose `subtree` an operator changed reads as "the last pass worked"
    /// beside a set that is not serving, because that pass was about the settings before the change.
    /// A reader compares this with what the source names now, and says nothing rather than something
    /// from another configuration. Found by review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<Checksum>,
    /// Whether the content this pass made current also reached the disk.
    ///
    /// A write that fails does not stop a body that passed every gate becoming current in memory,
    /// so a record saying only "read" would be a record that promises a restart keeps it. Found by
    /// review.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub stored: bool,
}

/// The default for a field a record written before it existed does not carry.
fn yes() -> bool {
    true
}

/// Whether to leave the ordinary case out of the file.
fn is_yes(value: &bool) -> bool {
    *value
}

impl Attempt {
    /// A pass that worked, at this time.
    #[must_use]
    pub fn worked(id: SourceId, state: State, at: i64) -> Self {
        Self {
            id,
            checked_at: at,
            // A state that is not a check of the source leaves this to `after`, which carries
            // forward what an earlier pass knew.
            succeeded_at: state.succeeded().then_some(at),
            state,
            problem: None,
            unreachable: None,
            unreached: None,
            refused: None,
            duplicate_of: None,
            declared_expiry: None,
            interval_minutes: None,
            content_at: None,
            origin: None,
            inputs: None,
            stored: true,
        }
    }

    /// A pass whose body a gate refused, with the body it refused.
    #[must_use]
    pub fn refused(id: SourceId, at: i64, problem: Refusal, body: Option<Checksum>) -> Self {
        Self {
            id,
            checked_at: at,
            state: State::Refused,
            succeeded_at: None,
            problem: Some(problem),
            unreachable: None,
            unreached: None,
            refused: body,
            duplicate_of: None,
            declared_expiry: None,
            interval_minutes: None,
            content_at: None,
            origin: None,
            inputs: None,
            stored: true,
        }
    }

    /// A pass that could not reach the source.
    #[must_use]
    pub fn unreachable(id: SourceId, at: i64, why: String) -> Self {
        Self::gave_up(id, at, State::Unreachable, why)
    }

    /// A pass that ended in a message rather than a body: a host that was down, or a body this
    /// build could not read.
    #[must_use]
    pub fn gave_up(id: SourceId, at: i64, state: State, why: String) -> Self {
        Self {
            id,
            checked_at: at,
            state,
            succeeded_at: None,
            problem: None,
            unreachable: Some(why),
            unreached: None,
            refused: None,
            duplicate_of: None,
            declared_expiry: None,
            interval_minutes: None,
            content_at: None,
            origin: None,
            inputs: None,
            stored: true,
        }
    }

    /// This attempt, keeping what an earlier one knew.
    ///
    /// A pass that failed says nothing about when a pass last worked, so the time of the last
    /// success is carried forward from the record before it. Without that, one failed pass makes
    /// every source look as though it has never worked, and staleness is what an alert reads.
    #[must_use]
    pub fn after(mut self, before: Option<&Self>) -> Self {
        if self.succeeded_at.is_none() {
            self.succeeded_at = before.and_then(|before| before.succeeded_at);
        }
        // The body this source serves is the one it had, whatever this pass did, so its age is
        // carried the same way. A pass that read a body sets this itself and this leaves it alone.
        if self.content_at.is_none() {
            self.content_at = before.and_then(|before| before.content_at);
        }
        // A refusal names one body, and the latest refusal is the one recorded. A pass that could
        // not reach the source refused nothing, so the body an earlier pass refused is still the
        // one to recognize. A refusal with no checksum, which is the size gate stopping the read
        // before a whole body arrived, therefore takes the place of an earlier one: what this
        // server refused last is what it says, and the earlier body is not a thing it still holds.
        //
        // Only for a host that was down. A body this build could not read is a body that arrived,
        // so the checksum an earlier pass refused no longer names the latest one. Found by review
        // of a state that covered both.
        if self.refused.is_none() && self.state == State::Unreachable {
            self.refused = before.and_then(|before| before.refused);
        }
        self
    }

    /// How long ago the last successful pass was, in seconds, at this time.
    ///
    /// `None` where none has ever worked. A caller reporting staleness says how old the last
    /// success is, and "never" is a different answer from "a day".
    #[must_use]
    pub fn stale_for(&self, now: i64) -> Option<i64> {
        // A success in the future is a clock that moved, not a source that is fresh. Reporting
        // zero seconds would read as "checked just now" and would hold an alert off until the
        // wall clock caught up. Found by review.
        self.succeeded_at
            .filter(|at| *at <= now)
            .map(|at| now.saturating_sub(at))
    }

    /// Whether the fields of this record agree with its state.
    ///
    /// A record is TOML that anything can write, and a `read` state beside a refusal is a record
    /// that says two things. A reader that took it would report both. Found by review.
    #[must_use]
    pub fn consistent(&self) -> bool {
        match self.state {
            // The kind of a failure goes with its text alone, so a record that worked, or that a gate
            // refused, names none.
            State::Read | State::Unchanged | State::Recompiled => {
                self.problem.is_none() && self.unreachable.is_none() && self.unreached.is_none()
            }
            State::Refused => {
                self.problem.is_some() && self.unreachable.is_none() && self.unreached.is_none()
            }
            State::Unreachable | State::Failed => {
                self.problem.is_none() && self.unreachable.is_some()
            }
        }
    }

    /// Whether this record was written by a clock ahead of the one reading it.
    ///
    /// A caller reporting staleness says "unknown" for one of these rather than a number, and the
    /// number it would otherwise print is zero.
    #[must_use]
    pub fn from_the_future(&self, now: i64) -> bool {
        self.succeeded_at.is_some_and(|at| at > now) || self.checked_at > now
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn id() -> SourceId {
        SourceId::new("ours").expect("an id")
    }

    /// A pass that worked is its own last success.
    #[test]
    fn a_pass_that_worked_is_the_last_success() {
        let worked = Attempt::worked(id(), State::Read, 1000);
        assert_eq!(worked.succeeded_at, Some(1000));
        assert_eq!(worked.stale_for(1600), Some(600));
        assert!(worked.state.succeeded());

        // A 304 is a check that worked. The content is old and the check is not.
        let same = Attempt::worked(id(), State::Unchanged, 2000);
        assert!(same.state.succeeded());
        assert_eq!(same.stale_for(2000), Some(0));
    }

    /// A pass that failed keeps the time an earlier pass worked.
    ///
    /// Without that, one refusal makes a source look as though it has never worked, and an alert
    /// on staleness reads exactly that number.
    #[test]
    fn a_pass_that_failed_keeps_the_last_success() {
        let worked = Attempt::worked(id(), State::Read, 1000);
        let refused = Attempt::refused(
            id(),
            5000,
            Refusal::TooFew {
                rules: 3,
                floor: 100,
                action: crate::Action::Block,
            },
            Some(Checksum::new([7u8; 32])),
        )
        .after(Some(&worked));

        assert_eq!(refused.checked_at, 5000);
        assert_eq!(refused.succeeded_at, Some(1000), "the last success stands");
        assert_eq!(refused.stale_for(5000), Some(4000));
        assert!(!refused.state.succeeded());
        assert!(refused.problem.is_some());
        assert_eq!(refused.refused, Some(Checksum::new([7u8; 32])));
    }

    /// A source that has never arrived is stale for no measurable time.
    ///
    /// "Never" is a different answer from "a day", and a report that says zero seconds would read
    /// as a source that just worked.
    #[test]
    fn a_source_that_never_worked_says_so() {
        let never = Attempt::unreachable(id(), 1000, String::from("nothing answered")).after(None);
        assert_eq!(never.succeeded_at, None);
        assert_eq!(never.stale_for(9999), None);
        assert_eq!(never.unreachable.as_deref(), Some("nothing answered"));
    }

    /// A pass that could not reach the source keeps the body an earlier pass refused.
    ///
    /// That body is what `tadoru blocklist accept` names, and a host being down for an hour is
    /// not a reason to forget it.
    #[test]
    fn an_unreachable_pass_keeps_the_body_that_was_refused() {
        let refused = Attempt::refused(
            id(),
            1000,
            Refusal::TooFew {
                rules: 1,
                floor: 100,
                action: crate::Action::Block,
            },
            Some(Checksum::new([9u8; 32])),
        );
        let down =
            Attempt::unreachable(id(), 2000, String::from("no answer")).after(Some(&refused));
        assert_eq!(down.refused, Some(Checksum::new([9u8; 32])));
        assert_eq!(down.problem, None, "the refusal was not this pass's");

        // A pass that read a body has nothing refused, whatever came before.
        let read = Attempt::worked(id(), State::Read, 3000).after(Some(&down));
        assert_eq!(read.refused, None);
    }

    /// A record whose fields disagree with its state is not one to read.
    #[test]
    fn a_record_that_disagrees_with_itself_is_not_consistent() {
        let good = Attempt::worked(id(), State::Read, 1000);
        assert!(good.consistent());
        assert!(
            Attempt::refused(
                id(),
                1000,
                Refusal::TooFew {
                    rules: 1,
                    floor: 100,
                    action: crate::Action::Block,
                },
                None
            )
            .consistent()
        );
        assert!(Attempt::unreachable(id(), 1000, String::from("down")).consistent());
        assert!(
            Attempt::gave_up(id(), 1000, State::Failed, String::from("a bug here")).consistent()
        );

        // A state that read a body, beside a refusal.
        let mut wrong = good.clone();
        wrong.problem = Some(Refusal::TooFew {
            rules: 1,
            floor: 100,
            action: crate::Action::Block,
        });
        assert!(!wrong.consistent());

        // A refusal with nothing refused.
        let mut wrong = Attempt::refused(
            id(),
            1000,
            Refusal::TooFew {
                rules: 1,
                floor: 100,
                action: crate::Action::Block,
            },
            None,
        );
        wrong.problem = None;
        assert!(!wrong.consistent());

        // A host that was down, with no message about it.
        let mut wrong = Attempt::unreachable(id(), 1000, String::from("down"));
        wrong.unreachable = None;
        assert!(!wrong.consistent());
    }

    /// A record dated ahead of this clock is a record whose times mean nothing here.
    #[test]
    fn a_record_from_the_future_says_so() {
        let ahead = Attempt::worked(id(), State::Read, 9000);
        assert!(ahead.from_the_future(1000));
        assert_eq!(
            ahead.stale_for(1000),
            None,
            "a success in the future is unknown rather than zero seconds old"
        );
        assert!(!ahead.from_the_future(9000));
    }

    /// A body compiled again out of the one on disk is not a check of the source.
    ///
    /// Nothing was asked of it, so a host that has been down for a week must not read as fresh
    /// after a change to this build's reader. Found by review.
    #[test]
    fn a_recompile_is_not_a_check_of_the_source() {
        let worked = Attempt::worked(id(), State::Read, 1000);
        let again = Attempt::worked(id(), State::Recompiled, 9000).after(Some(&worked));
        assert!(!State::Recompiled.succeeded());
        assert_eq!(
            again.succeeded_at,
            Some(1000),
            "the last time the source itself answered"
        );
        assert_eq!(again.checked_at, 9000);
    }

    /// The floor refusal of a block source writes the bytes it wrote before a source could allow,
    /// and a record of before reads back as a block. One of an allow source names its action and
    /// reads back as itself. Break: an action that is always written, or not at all.
    #[test]
    fn a_floor_refusal_names_the_action_of_an_allow_source_alone() {
        let refusal = |action| {
            Attempt::refused(
                id(),
                5000,
                Refusal::TooFew {
                    rules: 3,
                    floor: 100,
                    action,
                },
                None,
            )
        };
        let block = toml::to_string(&refusal(crate::Action::Block)).expect("it writes");
        let before = "id = \"ours\"\nchecked_at = 5000\nstate = \"refused\"\n\n\
                      [problem]\ngate = \"too-few\"\nrules = 3\nfloor = 100\n";
        assert_eq!(block, before);
        let back: Attempt = toml::from_str(before).expect("a record of before reads");
        assert_eq!(back, refusal(crate::Action::Block));

        let allow = toml::to_string(&refusal(crate::Action::Allow)).expect("it writes");
        assert!(
            allow.ends_with("floor = 100\naction = \"allow\"\n"),
            "{allow}"
        );
        let back: Attempt = toml::from_str(&allow).expect("and reads back");
        assert_eq!(back, refusal(crate::Action::Allow));
    }

    /// A record reads back as itself through TOML.
    ///
    /// It is a file an operator can read, and the numbers a refusal carries have to survive it.
    #[test]
    fn a_record_reads_back_through_toml() {
        let refused = Attempt::refused(
            id(),
            5000,
            Refusal::Shrank {
                rules: 40,
                before: 100,
                retained: 40,
                kept: 40,
                share: 50,
            },
            Some(Checksum::new([3u8; 32])),
        )
        .after(Some(&Attempt::worked(id(), State::Read, 1000)));

        let text = toml::to_string(&refused).expect("a record writes as TOML");
        let back: Attempt = toml::from_str(&text).expect("and reads back");
        assert_eq!(back, refused);
        assert!(text.contains("refused"), "{text}");
        assert!(text.contains("kept = 40"), "{text}");
        // A file a person reads, so the gate is a phrase rather than a run of letters.
        assert!(text.contains("gate = \"shrank\""), "{text}");
    }

    /// The kind of a failure round-trips; a record without it reads as none, and a word this build
    /// does not know reads as none rather than failing the record. Break: drop `lenient`, or the
    /// default of the field.
    #[test]
    fn the_kind_of_a_failure_reads_leniently() {
        let mut attempt = Attempt::unreachable(id(), 10, String::from("10.0.0.1 refused"));
        attempt.unreached = Some(Unreached::Inside);
        let text = toml::to_string(&attempt).unwrap();
        assert!(text.contains("unreached = \"inside\""), "{text}");
        assert_eq!(toml::from_str::<Attempt>(&text).unwrap(), attempt);

        let older = text.replace("unreached = \"inside\"\n", "");
        assert!(!older.contains("unreached"), "{older}");
        assert_eq!(toml::from_str::<Attempt>(&older).unwrap().unreached, None);

        let later = text.replace("\"inside\"", "\"a-kind-of-later\"");
        let read: Attempt = toml::from_str(&later).unwrap();
        assert_eq!(read.unreached, None);
        assert_eq!(read.unreachable.as_deref(), Some("10.0.0.1 refused"));
        let table = text.replace("\"inside\"", "{ status = 404 }");
        assert_eq!(toml::from_str::<Attempt>(&table).unwrap().unreached, None);
    }

    /// The shape of `Attempt` before the kinds, as `main` had it, reads a record of this build: an
    /// older build after a downgrade keeps the history. Break: refuse a field it does not know.
    #[test]
    fn a_record_with_a_kind_reads_in_the_shape_before_the_kinds() {
        #[derive(Debug, PartialEq, Eq, Deserialize)]
        struct Before {
            id: SourceId,
            checked_at: i64,
            state: State,
            #[serde(default)]
            succeeded_at: Option<i64>,
            #[serde(default)]
            problem: Option<Refusal>,
            #[serde(default)]
            unreachable: Option<String>,
            #[serde(default)]
            refused: Option<Checksum>,
            #[serde(default)]
            duplicate_of: Option<SourceId>,
            #[serde(default)]
            declared_expiry: Option<u32>,
            #[serde(default)]
            interval_minutes: Option<u32>,
            #[serde(default)]
            content_at: Option<i64>,
            #[serde(default)]
            origin: Option<String>,
            #[serde(default)]
            inputs: Option<Checksum>,
            #[serde(default = "yes")]
            stored: bool,
        }
        let mut attempt = Attempt::unreachable(id(), 10, String::from("why"));
        attempt.unreached = Some(Unreached::Unconnected);
        let read: Before = toml::from_str(&toml::to_string(&attempt).unwrap()).unwrap();
        // The kind is a field that the older shape does not know, so it reads past it, and every
        // field that it does know holds what the attempt wrote.
        let expected = Before {
            id: id(),
            checked_at: 10,
            state: State::Unreachable,
            succeeded_at: None,
            problem: None,
            unreachable: Some(String::from("why")),
            refused: None,
            duplicate_of: None,
            declared_expiry: None,
            interval_minutes: None,
            content_at: None,
            origin: None,
            inputs: None,
            stored: true,
        };
        assert_eq!(read, expected);
    }

    /// No coarse text names an address, a port or a host. Break: put a number or a host in one.
    #[test]
    fn the_coarse_words_name_no_address() {
        let kinds = [
            Unreached::Inside,
            Unreached::RedirectedInside,
            Unreached::Forbidden,
            Unreached::Unresolved,
            Unreached::Unconnected,
            Unreached::Proxy,
            Unreached::Status,
            Unreached::Redirects,
            Unreached::Answer,
            Unreached::File,
            Unreached::Defect,
        ];
        for words in kinds
            .iter()
            .map(|kind| kind.coarse())
            .chain([Unreached::FALLBACK])
        {
            assert!(!words.bytes().any(|byte| byte.is_ascii_digit()), "{words}");
            assert!(!words.contains(':') && !words.contains('/'), "{words}");
        }
    }

    /// A record that worked, or that a gate refused, with a kind of a failure is not consistent; a
    /// record that could not reach the source keeps its kind. Break: leave `unreached` out of
    /// `consistent`.
    #[test]
    fn the_kind_of_a_failure_goes_with_a_failure_alone() {
        let mut read = Attempt::worked(id(), State::Read, 1000);
        read.unreached = Some(Unreached::Inside);
        assert!(!read.consistent());
        let mut unchanged = Attempt::worked(id(), State::Unchanged, 1000);
        unchanged.unreached = Some(Unreached::Unconnected);
        assert!(!unchanged.consistent());
        let mut recompiled = Attempt::worked(id(), State::Recompiled, 1000);
        recompiled.unreached = Some(Unreached::File);
        assert!(!recompiled.consistent());
        let mut refused = Attempt::refused(
            id(),
            1000,
            Refusal::TooFew {
                rules: 3,
                floor: 100,
                action: crate::Action::Block,
            },
            None,
        );
        assert!(refused.consistent());
        refused.unreached = Some(Unreached::Status);
        assert!(!refused.consistent());
        let mut down = Attempt::unreachable(id(), 1000, String::from("down"));
        down.unreached = Some(Unreached::Unconnected);
        assert!(down.consistent());
    }
}
