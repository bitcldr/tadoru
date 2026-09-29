//! The RFC 5011 state of the root in `STATE_ROOT/trust-anchors.toml`: the read at a start, the
//! merge with the keys of this build, and the write.
//!
//! See "The state file" in `docs/07-dnssec-validation/04-trust-anchors.md`.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_proto::{Dnskey, Ttl};
use resolver::{AnchorKey, KeyState, Tracker};
use serde::{Deserialize, Serialize};
use toml::value::Datetime;

/// The file under the state root.
pub(crate) const FILE: &str = "trust-anchors.toml";
/// Where a start puts a file that does not read, so an operator can see what it held.
const DAMAGED: &str = "trust-anchors.toml.damaged";
/// The most the file can be. One key is under 600 bytes of text, and the bounds of the tracker
/// allow 28 keys, so a file past this is one this build did not write.
const LIMIT: u64 = 64 * 1024;
/// Readable by the service account and its group, as the configuration is. Nothing in it is
/// secret, and it is nobody else's business.
const MODE: u32 = 0o640;
/// The two lines above the first key, for the operator who opens the file.
const HEADER: &str = "# Written by Ariadne. It says which root keys this server trusts, and which \
                      it waits on (RFC 5011).\n# Delete it to start again from the keys built into \
                      the server.\n";

/// The times of the anchor task, which the file carries and the tracker does not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Attempts {
    last: Option<SystemTime>,
    next: Option<SystemTime>,
}

/// The file as TOML. A field this build does not know is ignored, so a newer build can add one.
#[derive(Debug, Serialize, Deserialize)]
struct Text {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_attempt: Option<Datetime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_success: Option<Datetime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_attempt: Option<Datetime>,
    /// In seconds.
    original_ttl: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature_expiration: Option<Datetime>,
    #[serde(default, rename = "key")]
    keys: Vec<Entry>,
}

/// One `[[key]]`.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    /// For a reader. A read computes it again, and a tag that differs is damage.
    tag: u16,
    /// The DNSKEY record data in the text form of RFC 4034 section 2.2, with the flags 257.
    dnskey: String,
    state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_seen: Option<Datetime>,
    /// In seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hold_down: Option<u64>,
    /// In seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credit: Option<u64>,
    /// The tags of the anchors that validated the sets that held the key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    introduced_by: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    absent_since: Option<Datetime>,
}

/// The word for each state of RFC 5011 section 4 that the tracker holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Pending,
    Valid,
    Missing,
    Revoked,
    Removed,
}

/// The tracker this start runs with.
///
/// With no file, the keys built into the server. With a file, what it holds, merged with the build.
/// A file that does not read is renamed to `trust-anchors.toml.damaged`, and the start goes on
/// from the build. The start writes the file where there was none, where it was damaged, or where
/// the merge changed a key. `now` is the floored wall clock.
pub(crate) fn open(state_root: &Path, now: SystemTime) -> Tracker {
    let path = state_root.join(FILE);
    let (mut tracker, attempts, fresh) = match read(&path) {
        Ok(Some((tracker, attempts))) => (tracker, attempts, false),
        Ok(None) => (Tracker::seeded(now), Attempts::default(), true),
        Err(damage) => {
            let aside = state_root.join(DAMAGED);
            match std::fs::rename(&path, &aside) {
                Ok(()) => tracing::warn!(
                    %damage,
                    file = %aside.display(),
                    "the trust anchor file is damaged, so the server starts from its built-in keys"
                ),
                // The write below replaces the file all the same, so only the copy is lost.
                Err(error) => tracing::warn!(
                    %damage,
                    %error,
                    "the trust anchor file is damaged and cannot be set aside, so the server \
                     starts from its built-in keys"
                ),
            }
            (Tracker::seeded(now), Attempts::default(), true)
        }
    };
    let merged = tracker.merge_built_in(now);
    if (fresh || merged)
        && let Err(error) = config::atomic::write(&path, &write(&tracker, attempts), MODE)
    {
        // The tracker in memory is the same either way. The next write of the anchor task tries
        // again, and a start before that reads what this one read.
        tracing::warn!(%error, "the trust anchor file cannot be written");
    }
    // Every built-in key past its `valid_until`, or a file where each key is revoked and the
    // trust point is not marked deleted. Validation then fails closed, and this says why.
    if !tracker.is_deleted() && tracker.trusted_keys().is_empty() {
        tracing::warn!(
            file = %path.display(),
            "no root key is trusted, so every answer that validation checks fails until a new build or file"
        );
    }
    tracker
}

/// The tracker and the times the file holds, or `None` where there is no file.
fn read(path: &Path) -> Result<Option<(Tracker, Attempts)>, String> {
    let bytes = match crate::snapshots::read_within(path, LIMIT) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(crate::snapshots::Unread::TooLarge) => {
            return Err(format!("it is larger than {LIMIT} bytes"));
        }
        Err(crate::snapshots::Unread::Io(error)) => return Err(error.to_string()),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| "it is not UTF-8".to_owned())?;
    let file: Text = toml::from_str(text).map_err(|error| error.message().to_owned())?;
    parse(file).map(Some)
}

/// The tracker the TOML names, where each key and each time reads, and the tracker takes them.
fn parse(file: Text) -> Result<(Tracker, Attempts), String> {
    let mut keys = Vec::with_capacity(file.keys.len());
    for entry in &file.keys {
        let dnskey = Dnskey::from_text(&entry.dnskey)
            .ok_or_else(|| format!("key {} is not DNSKEY text", entry.tag))?;
        let key = AnchorKey::of(&dnskey);
        // A key with other flags or another protocol is not what this build writes. The flags
        // change the tag, so the tag test below cannot pass for such a key either.
        if dnskey != key.dnskey() {
            return Err(format!("key {} does not have the flags 257", entry.tag));
        }
        if key.tag() != entry.tag {
            return Err(format!(
                "key {} has the tag {}, not the tag the file gives it",
                entry.tag,
                key.tag()
            ));
        }
        keys.push(key);
    }
    let trusted: Vec<&AnchorKey> = keys
        .iter()
        .zip(&file.keys)
        .filter(|(_, entry)| matches!(entry.state, State::Valid | State::Missing))
        .map(|(key, _)| key)
        .collect();
    let mut tracked = Vec::with_capacity(keys.len());
    for (key, entry) in keys.iter().zip(&file.keys) {
        let state = match entry.state {
            State::Valid => KeyState::Valid,
            State::Missing => KeyState::Missing,
            State::Removed => KeyState::Removed,
            State::Revoked => KeyState::Revoked {
                absent_since: optional(entry.absent_since.as_ref())?,
            },
            State::Pending => {
                let pending = |field: &str| format!("pending key {} has no {field}", entry.tag);
                let first_seen = entry
                    .first_seen
                    .as_ref()
                    .ok_or_else(|| pending("first_seen"))?;
                let hold_down = entry.hold_down.ok_or_else(|| pending("hold_down"))?;
                let credit = entry.credit.ok_or_else(|| pending("credit"))?;
                // A tag names every trusted key that has it. Two anchors can share a tag, and the
                // tracker then asks for both, which is what it wrote.
                let mut introduced_by: Vec<AnchorKey> = Vec::new();
                for tag in &entry.introduced_by {
                    let named: Vec<&&AnchorKey> = trusted
                        .iter()
                        .filter(|anchor| anchor.tag() == *tag)
                        .collect();
                    if named.is_empty() {
                        return Err(format!(
                            "pending key {} names {tag}, which is not a trusted key of the file",
                            entry.tag
                        ));
                    }
                    for anchor in named {
                        if !introduced_by.contains(anchor) {
                            introduced_by.push((*anchor).clone());
                        }
                    }
                }
                KeyState::AddPend {
                    first_seen: moment(first_seen)?,
                    hold_down: Duration::from_secs(hold_down),
                    credit: Duration::from_secs(credit),
                    introduced_by,
                }
            }
        };
        tracked.push((key.clone(), state));
    }
    let original_ttl = Ttl::new(file.original_ttl)
        .ok_or_else(|| format!("original_ttl {} is not a TTL", file.original_ttl))?;
    let tracker = Tracker::restore(
        tracked,
        file.deleted,
        optional(file.last_success.as_ref())?,
        original_ttl,
        optional(file.signature_expiration.as_ref())?,
    )
    .ok_or_else(|| "its keys are in states that RFC 5011 does not reach".to_owned())?;
    let attempts = Attempts {
        last: optional(file.last_attempt.as_ref())?,
        next: optional(file.next_attempt.as_ref())?,
    };
    Ok((tracker, attempts))
}

/// The moment a TOML date and time names, or the reason it names none.
fn moment(datetime: &Datetime) -> Result<SystemTime, String> {
    config::moment::from_datetime(datetime).map_err(|why| format!("{datetime}: {}", why.reason()))
}

fn optional(datetime: Option<&Datetime>) -> Result<Option<SystemTime>, String> {
    datetime.map(moment).transpose()
}

/// The file for this tracker, with its header.
fn write(tracker: &Tracker, attempts: Attempts) -> String {
    let keys = tracker
        .keys()
        .iter()
        .map(|(key, state)| {
            let mut entry = Entry {
                tag: key.tag(),
                dnskey: key.dnskey().to_string(),
                state: State::Valid,
                first_seen: None,
                hold_down: None,
                credit: None,
                introduced_by: Vec::new(),
                absent_since: None,
            };
            match state {
                KeyState::Valid => {}
                KeyState::Missing => entry.state = State::Missing,
                KeyState::Removed => entry.state = State::Removed,
                KeyState::Revoked { absent_since } => {
                    entry.state = State::Revoked;
                    entry.absent_since = absent_since.map(stamp);
                }
                KeyState::AddPend {
                    first_seen,
                    hold_down,
                    credit,
                    introduced_by,
                } => {
                    entry.state = State::Pending;
                    entry.first_seen = Some(stamp(*first_seen));
                    // Whole seconds. A credit rounded down waits one second more at the most.
                    entry.hold_down = Some(hold_down.as_secs());
                    entry.credit = Some(credit.as_secs());
                    entry.introduced_by = introduced_by.iter().map(AnchorKey::tag).collect();
                }
            }
            entry
        })
        .collect();
    let file = Text {
        deleted: tracker.is_deleted(),
        last_attempt: attempts.last.map(stamp),
        last_success: tracker.last_success().map(stamp),
        next_attempt: attempts.next.map(stamp),
        original_ttl: tracker.original_ttl().seconds(),
        signature_expiration: tracker.signature_expiration().map(stamp),
        keys,
    };
    // Every field is a number, a string, a date or a list of them, so this does not fail. An empty
    // body still leaves the header, and the read after it refuses the file rather than trusting it.
    let body = toml::to_string(&file).unwrap_or_default();
    format!("{HEADER}{body}")
}

/// A moment in whole seconds, as the file writes it.
fn stamp(at: SystemTime) -> Datetime {
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    config::moment::to_datetime(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    /// 2026-09-29, in whole seconds, so a time reads back as it was written.
    fn today() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_790_640_000)
    }

    fn built_in() -> Vec<AnchorKey> {
        resolver::ROOT_ANCHORS
            .iter()
            .filter_map(resolver::BuiltIn::key)
            .collect()
    }

    /// A key of no build, with the flags 257.
    fn stranger(seed: u8) -> AnchorKey {
        AnchorKey::new(
            dns_proto::Algorithm::RSASHA256,
            vec![3, 1, 0, 1, seed, seed],
        )
    }

    fn file(root: &Path) -> String {
        std::fs::read_to_string(root.join(FILE)).unwrap()
    }

    /// A first start writes the built-in keys, each Valid, and a second start reads them back.
    #[test]
    fn a_first_start_writes_the_built_in_keys() {
        let root = tempfile::tempdir().unwrap();
        let tracker = open(root.path(), today());
        assert_eq!(tracker, Tracker::seeded(today()));
        let text = file(root.path());
        assert!(text.starts_with(HEADER), "{text}");
        assert_eq!(text.matches("state = \"valid\"").count(), 2, "{text}");
        assert!(text.contains("tag = 20326"), "{text}");
        assert!(text.contains("tag = 38696"), "{text}");
        assert!(text.contains("original_ttl = 172800"), "{text}");
        assert_eq!(open(root.path(), today()), tracker);
    }

    /// Every state writes and reads back as it was, with the times of the task.
    #[test]
    fn a_tracker_reads_back_as_it_was_written() {
        let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let tracker = Tracker::restore(
            vec![
                (first.clone(), KeyState::Valid),
                (second.clone(), KeyState::Missing),
                (
                    stranger(1),
                    KeyState::AddPend {
                        first_seen: today() - Duration::from_secs(3 * DAY),
                        hold_down: Duration::from_secs(30 * DAY),
                        credit: Duration::from_secs(3 * DAY),
                        introduced_by: vec![first, second],
                    },
                ),
                (
                    stranger(2),
                    KeyState::Revoked {
                        absent_since: Some(today() - Duration::from_secs(DAY)),
                    },
                ),
                (stranger(3), KeyState::Revoked { absent_since: None }),
                (stranger(4), KeyState::Removed),
            ],
            false,
            Some(today()),
            Ttl::new(172_800).unwrap(),
            Some(today() + Duration::from_secs(15 * DAY)),
        )
        .unwrap();
        let attempts = Attempts {
            last: Some(today()),
            next: Some(today() + Duration::from_secs(DAY)),
        };
        let text = write(&tracker, attempts);
        let file: Text = toml::from_str(&text).unwrap();
        assert_eq!(parse(file).unwrap(), (tracker, attempts), "{text}");
    }

    /// The file wins over the build: a built-in key the file holds as Revoked stays Revoked, and
    /// the start writes nothing, because nothing changed.
    #[test]
    fn a_revocation_in_the_file_holds_against_the_build() {
        let root = tempfile::tempdir().unwrap();
        let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let tracker = Tracker::restore(
            vec![
                (first, KeyState::Revoked { absent_since: None }),
                (second, KeyState::Valid),
            ],
            false,
            None,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap();
        let text = write(&tracker, Attempts::default());
        std::fs::write(root.path().join(FILE), &text).unwrap();
        assert_eq!(open(root.path(), today()), tracker);
        assert_eq!(file(root.path()), text);
        assert!(!root.path().join(DAMAGED).exists());
    }

    /// A file where each built-in key is revoked, with the trust point not deleted, trusts no key.
    /// It is not damage: the start keeps it, and validation fails closed.
    #[test]
    fn a_file_that_trusts_no_key_is_kept() {
        let root = tempfile::tempdir().unwrap();
        let keys = built_in()
            .into_iter()
            .map(|key| (key, KeyState::Revoked { absent_since: None }))
            .collect();
        let tracker =
            Tracker::restore(keys, false, None, Ttl::new(172_800).unwrap(), None).unwrap();
        let text = write(&tracker, Attempts::default());
        std::fs::write(root.path().join(FILE), &text).unwrap();
        let opened = open(root.path(), today());
        assert!(opened.trusted_keys().is_empty());
        assert!(!opened.is_deleted());
        assert_eq!(file(root.path()), text);
        assert!(!root.path().join(DAMAGED).exists());
    }

    /// An upgrade brings a key: a file written before the build knew a key gains it as Valid, and
    /// the start writes the file again. The times the task wrote stay.
    #[test]
    fn a_start_adds_a_built_in_key_the_file_does_not_hold() {
        let root = tempfile::tempdir().unwrap();
        let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let older = Tracker::restore(
            vec![(first.clone(), KeyState::Valid)],
            false,
            None,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap();
        let attempts = Attempts {
            last: Some(today()),
            next: None,
        };
        std::fs::write(root.path().join(FILE), write(&older, attempts)).unwrap();
        let tracker = open(root.path(), today());
        assert_eq!(
            tracker.keys(),
            &[(first, KeyState::Valid), (second, KeyState::Valid)]
        );
        let file: Text = toml::from_str(&file(root.path())).unwrap();
        assert_eq!(parse(file).unwrap(), (tracker, attempts));
    }

    /// Each kind of damage sets the file aside, and the start goes on from the build and writes
    /// a file that reads.
    #[test]
    fn a_damaged_file_is_set_aside() {
        let valid = write(&Tracker::seeded(today()), Attempts::default());
        let damaged = [
            "this is not toml [".to_owned(),
            valid.replace("tag = 20326", "tag = 20327"),
            valid.replace("\"257 3 8", "\"256 3 8"),
            valid.replace("\"257 3 8 AwEAAaz", "\"257 3 8 !!!"),
            valid.replace("original_ttl = 172800", "original_ttl = 4294967295"),
            valid.replace("state = \"valid\"", "state = \"trusted\""),
            format!("last_success = 2026-09-29T00:00:00\n{valid}"),
            // A deleted trust point that still has anchors is a state the tracker cannot reach.
            format!("deleted = true\n{valid}"),
        ];
        for text in damaged {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join(FILE), &text).unwrap();
            assert_eq!(
                open(root.path(), today()),
                Tracker::seeded(today()),
                "{text}"
            );
            assert_eq!(
                std::fs::read_to_string(root.path().join(DAMAGED)).unwrap(),
                text
            );
            assert_eq!(file(root.path()), valid, "{text}");
        }
    }

    /// A pending key that names an introducer that is not a trusted key of the file is damage, and
    /// so is one with no hold-down.
    #[test]
    fn a_pending_key_with_a_wrong_introducer_is_damage() {
        let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let pending = Tracker::restore(
            vec![
                (first.clone(), KeyState::Valid),
                (second, KeyState::Revoked { absent_since: None }),
                (
                    stranger(1),
                    KeyState::AddPend {
                        first_seen: today(),
                        hold_down: Duration::from_secs(30 * DAY),
                        credit: Duration::ZERO,
                        introduced_by: vec![first],
                    },
                ),
            ],
            false,
            None,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap();
        let text = write(&pending, Attempts::default());
        let read = |text: &str| parse(toml::from_str(text).unwrap());
        assert_eq!(read(&text).unwrap().0, pending);
        // Beside a good tag, so the list is not empty, which `Tracker::restore` refuses by itself.
        let revoked_introducer =
            text.replace("introduced_by = [20326]", "introduced_by = [20326, 38696]");
        assert!(read(&revoked_introducer).is_err(), "{revoked_introducer}");
        let unknown = text.replace("introduced_by = [20326]", "introduced_by = [20326, 1]");
        assert!(read(&unknown).is_err(), "{unknown}");
        let no_hold_down = text.replace("hold_down = 2592000\n", "");
        assert!(read(&no_hold_down).is_err(), "{no_hold_down}");
    }

    /// A link where the file is refused like any other damage, and the write replaces the link
    /// rather than writing through it.
    #[cfg(unix)]
    #[test]
    fn a_link_is_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = root.path().join("elsewhere.toml");
        let valid = write(&Tracker::seeded(today()), Attempts::default());
        std::fs::write(&elsewhere, &valid).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.path().join(FILE)).unwrap();
        assert_eq!(open(root.path(), today()), Tracker::seeded(today()));
        assert!(
            std::fs::symlink_metadata(root.path().join(DAMAGED))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::symlink_metadata(root.path().join(FILE))
                .unwrap()
                .is_file()
        );
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), valid);
    }

    /// A file past the size bound is damage, and the start does not read all of it.
    #[test]
    fn a_file_past_the_bound_is_damage() {
        let root = tempfile::tempdir().unwrap();
        let text = format!(
            "{}# {}\n",
            write(&Tracker::seeded(today()), Attempts::default()),
            "x".repeat(usize::try_from(LIMIT).unwrap())
        );
        std::fs::write(root.path().join(FILE), &text).unwrap();
        assert_eq!(open(root.path(), today()), Tracker::seeded(today()));
        assert!(root.path().join(DAMAGED).exists());
    }

    /// The file is private to the service account and its group, as the configuration is.
    #[cfg(unix)]
    #[test]
    fn the_file_is_written_with_its_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        open(root.path(), today());
        let mode = std::fs::metadata(root.path().join(FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, MODE, "{mode:o}");
    }
}
