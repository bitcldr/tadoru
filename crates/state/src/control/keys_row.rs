//! What the row of a change of the keys of a zone says: what was asked for, and which key came. It
//! names no octet of a key.

use rusqlite::params;
use serde::{Deserialize, Serialize};
use tadoru_core::{Acting, ChangeOrigin, CommandId, CommandState, UnixSeconds};

use super::{
    Beside, ControlStore, Length, Outcome, Recorded, changes_fit, makes_no_revision,
    not_a_record_change,
};
use crate::error::StoreError;
use crate::witness::apex_text;

/// Migration 32 of the ledger. It changes no table. It says that a row can have the kind
/// [`KeysKind::ZskRollover`], which an older build takes for the row of another change, so that build
/// refuses the ledger.
pub(super) const MIGRATION_32: &str = "
    -- A change of the keys can be a step of a rollover of the zone signing key.
";

/// Why a change brought a key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeysKind {
    /// The key of another server.
    Import,
    /// A key that this server made.
    NewKey,
    /// One step of a rollover of the zone signing key, which the server takes on its own.
    ZskRollover,
    /// The start or the last step of a rollover of a key that the parent names. A person asks for the
    /// start, and the server takes the last step on its own. Its first ledger is the one of version 33.
    KeyRollover,
}

impl KeysKind {
    /// The word of the column `signing_act`, which is also the one of the text. `None` for a step of
    /// a rollover: that column finds the keys that a person brought.
    pub(super) const fn act(self) -> Option<&'static str> {
        match self {
            Self::Import => Some("import"),
            Self::NewKey => Some("new-key"),
            Self::ZskRollover | Self::KeyRollover => None,
        }
    }
}

/// The text of an apex, in the one form of this ledger: with its root dot, and with no capital letter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApexText(String);

impl ApexText {
    /// The text of `apex`, a name in lowercased wire form, or `None` for other octets.
    pub fn of(apex: &[u8]) -> Option<Self> {
        apex_text(apex).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A change of the keys of one zone, as the row of its command keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysRow {
    pub kind: KeysKind,
    pub zone: String,
    /// The request in words, so a repeat of the id that asks for something else is told apart.
    pub what: String,
    /// The apex of the zone at the time of the change.
    pub apex: ApexText,
    /// The identity of the whole new key file. It is for the recovery, and no answer shows it.
    pub key: [u8; 32],
    /// The serial of the first version of the new key, or `None` where the change makes none.
    pub serial: Option<u32>,
    /// The tag of the new key of a rollover, and else of the key that a DS record can name.
    pub tag: u16,
    /// The DNSSEC algorithm of that key.
    pub algorithm: u8,
    /// The name of the key file that leaves, or `None` where none leaves.
    pub retired: Option<String>,
}

/// The text of the row, as TOML with this one table. A row of another change has another table.
#[derive(Serialize, Deserialize)]
struct Text {
    signing_keys: Table,
}

#[derive(Serialize, Deserialize)]
struct Table {
    kind: KeysKind,
    zone: String,
    what: String,
    apex: ApexText,
    key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    serial: Option<u32>,
    tag: u16,
    algorithm: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    retired: Option<String>,
}

impl KeysRow {
    /// What `row` says, or `None` where it is the row of another change or does not read.
    pub fn of(row: &Recorded) -> Option<Self> {
        let Text { signing_keys: read } = toml::from_str(row.changes.as_deref()?).ok()?;
        Some(Self {
            kind: read.kind,
            zone: read.zone,
            what: read.what,
            apex: read.apex,
            key: octets_of(&read.key)?,
            serial: read.serial,
            tag: read.tag,
            algorithm: read.algorithm,
            retired: read.retired,
        })
    }

    /// The octets that a row has for another text beside this one.
    ///
    /// # Errors
    ///
    /// Where the row has no text.
    pub fn room_beside(&self) -> Result<usize, StoreError> {
        Ok(crate::MAX_CHANGES_BYTES.saturating_sub(self.text()?.len() + 1))
    }

    fn text(&self) -> Result<String, StoreError> {
        let text = Text {
            signing_keys: Table {
                kind: self.kind,
                zone: self.zone.clone(),
                what: self.what.clone(),
                apex: self.apex.clone(),
                key: self
                    .key
                    .iter()
                    .map(|octet| format!("{octet:02x}"))
                    .collect(),
                serial: self.serial,
                tag: self.tag,
                algorithm: self.algorithm,
                retired: self.retired.clone(),
            },
        };
        toml::to_string(&text)
            .map_err(|error| StoreError::failed("writing down a change of keys", &error))
    }
}

impl ControlStore {
    /// Record a change of the keys of the zone of `row`, as
    /// [`ControlStore::record_without_revision`] does. `row` lands in the same transaction, so a cut
    /// leaves no row that does not say what its command asked for, and a list can name the key also
    /// once the zone is gone.
    ///
    /// # Errors
    ///
    /// Those of a row with no revision, and a text over the limit of one row. Each writes nothing.
    pub fn record_keys(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        by: &Acting,
        summary: &str,
        row: &KeysRow,
        now: UnixSeconds,
    ) -> Result<Outcome<()>, StoreError> {
        makes_no_revision(origin)?;
        let text = row.text()?;
        changes_fit(&text)?;
        let zones = [row.zone.as_str()];
        self.record_change(
            id,
            origin,
            by,
            summary,
            &zones,
            Beside::Keys(row, &text),
            now,
        )
    }

    /// Record a command that found its zone as it asks for and changed nothing, as
    /// [`ControlStore::record_without_revision`] does. The row is at its end from the first moment, so
    /// no start has it to end. The prune deletes such a row by its age, as each one of its origin, and a
    /// repeat after that is a new command.
    ///
    /// # Errors
    ///
    /// Those of a row with no revision. Each writes nothing.
    pub fn record_unchanged(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        by: &Acting,
        summary: &str,
        zone: &str,
        now: UnixSeconds,
    ) -> Result<Outcome<()>, StoreError> {
        makes_no_revision(origin)?;
        self.record_change(id, origin, by, summary, &[zone], Beside::Done, now)
    }

    /// [`ControlStore::set_changes`], with the act and the apex of a change of the signing.
    pub(super) fn set_changes_and(
        &self,
        id: &CommandId,
        text: &str,
        act: Option<(&str, &str)>,
    ) -> Result<(), StoreError> {
        not_a_record_change(id)?;
        changes_fit(text)?;
        let changed = self.queued(Length::Short, |transaction| {
            transaction
                .execute(
                    "UPDATE commands SET changes = ?2, signing_act = ?4, signing_apex = ?5 \
                     WHERE id = ?1 AND state = ?3 AND changes IS NULL",
                    params![
                        id.as_str(),
                        text,
                        CommandState::Received.label(),
                        act.map(|(act, _)| act),
                        act.map(|(_, apex)| apex),
                    ],
                )
                .map_err(|error| StoreError::failed("writing down what a command changed", &error))
        })?;
        match changed {
            1 => Ok(()),
            _ => Err(StoreError::unreadable(
                "commands",
                id.as_str(),
                "no such command at received, or what it changed is written already, and that is \
                 written once, from received",
            )),
        }
    }

    /// [`ControlStore::set_changes`] with `text` for a command that also changes the keys of the zone
    /// of `row`. Both land in one write, with the act and the apex by which a list finds the command.
    /// `text` can have [`KeysRow::room_beside`] octets.
    ///
    /// # Errors
    ///
    /// Those of [`ControlStore::set_changes`].
    pub fn set_changes_with_keys(
        &self,
        id: &CommandId,
        text: &str,
        row: &KeysRow,
    ) -> Result<(), StoreError> {
        let own = row.text()?;
        let act = row.kind.act().map(|act| (act, row.apex.as_str()));
        self.set_changes_and(id, &format!("{text}\n{own}"), act)
    }
}

/// The octets of 64 hexadecimal digits.
fn octets_of(digits: &str) -> Option<[u8; 32]> {
    let mut octets = [0; 32];
    if digits.len() != 64 || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    for (at, octet) in octets.iter_mut().enumerate() {
        *octet = u8::from_str_radix(digits.get(2 * at..2 * at + 2)?, 16).ok()?;
    }
    Some(octets)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use tadoru_core::CommandState;

    use super::*;

    fn row() -> KeysRow {
        KeysRow {
            kind: KeysKind::Import,
            zone: String::from("a-test"),
            what: String::from("import \"one\"\nand more"),
            apex: ApexText::of(b"\x01a\x04test\x00").unwrap(),
            key: [0xa5; 32],
            serial: Some(7),
            tag: 65_535,
            algorithm: 13,
            retired: Some(String::from("keys.retired-1.toml")),
        }
    }

    /// A command that changed nothing is at its end with its row, so no start has it to end. A repeat
    /// gives that row.
    /// Break: the row waits for its end.
    #[test]
    fn a_command_that_changed_nothing_is_at_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let id = CommandId::new("same").unwrap();
        let api = ChangeOrigin::Api {
            user: String::from("a"),
        };
        let record = |summary: &str, zone: &str, now: i64| {
            let by = crate::control::tests::tester();
            store.record_unchanged(&id, &api, by, summary, zone, UnixSeconds::new(now))
        };
        assert!(record("nothing", "", 5).is_err());
        assert!(store.get(&id).unwrap().is_none());
        assert!(matches!(
            record("nothing", "a-test", 5),
            Ok(Outcome::Recorded(()))
        ));
        let row = store.get(&id).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Activated);
        assert_eq!((row.revision, row.changes.as_deref()), (None, None));
        assert_eq!(row.finished_at, Some(UnixSeconds::new(5)));
        assert_eq!(store.zones_of(&id).unwrap(), ["a-test"]);
        assert!(store.unfinished().unwrap().is_empty());
        let Ok(Outcome::AlreadyRecorded(again)) = record("other", "b-test", 9) else {
            panic!("a repeat has its row");
        };
        assert_eq!(again, row);
    }

    /// The row of a change of keys has its zone and each fact from the first moment. A repeat of the
    /// id gives that row and writes nothing, and nothing is written later. A text over the limit and
    /// a change with no zone write no row.
    /// The act of a person and its apex have columns of their own, by which a list finds it. A step
    /// of a rollover has none, so that list does not show it.
    /// Breaks: the text comes in a second write; the repeat takes the new text; a fact is left out;
    /// a column has no value; a step of a rollover has an act.
    #[test]
    fn a_change_of_keys_lands_with_what_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let id = |name: &str| CommandId::new(name).unwrap();
        let api = ChangeOrigin::Api {
            user: String::from("a"),
        };
        let record = |name: &str, row: &KeysRow| {
            store.record_keys(
                &id(name),
                &api,
                crate::control::tests::tester(),
                "keys",
                row,
                UnixSeconds::new(5),
            )
        };
        let long = KeysRow {
            what: "x".repeat(super::super::MAX_CHANGES_BYTES),
            ..row()
        };
        let nowhere = KeysRow {
            zone: String::new(),
            ..row()
        };
        for (case, bad) in [("long", &long), ("nowhere", &nowhere)] {
            assert!(record(case, bad).is_err(), "{case}");
            assert!(store.get(&id(case)).unwrap().is_none(), "{case}");
        }

        let other = KeysRow {
            zone: String::from("b-test"),
            what: String::from("import \"two\""),
            apex: ApexText::of(b"\x01b\x04test\x00").unwrap(),
            ..row()
        };
        let made = KeysRow {
            kind: KeysKind::NewKey,
            serial: None,
            retired: None,
            ..row()
        };
        let rolled = KeysRow {
            kind: KeysKind::ZskRollover,
            what: String::from("step 2"),
            ..row()
        };
        let parent = KeysRow {
            kind: KeysKind::KeyRollover,
            what: String::from("start ksk"),
            ..row()
        };
        let (a_person, a_step) = (Some("a.test."), None);
        for (name, first, apex) in [
            ("import", row(), a_person),
            ("new-key", made, a_person),
            ("zsk-rollover", rolled, a_step),
            ("key-rollover", parent, a_step),
        ] {
            let recorded = record(name, &first).unwrap();
            assert!(matches!(recorded, Outcome::Recorded(())), "{name}");
            let kept = store.get(&id(name)).unwrap().unwrap();
            assert_eq!(KeysRow::of(&kept), Some(first), "{name}");
            assert_eq!((kept.state, kept.revision), (CommandState::Received, None));
            assert_eq!(store.zones_of(&id(name)).unwrap(), ["a-test"]);
            let text = kept.changes.clone().unwrap();
            assert!(text.contains(&format!("kind = \"{name}\"")), "{text}");
            let columns = || -> (Option<String>, Option<String>) {
                let sql = "SELECT signing_act, signing_apex FROM commands WHERE id = ?1";
                let read = |row: &rusqlite::Row<'_>| Ok((row.get(0)?, row.get(1)?));
                store.lock().query_row(sql, [name], read).unwrap()
            };
            let expected = (apex.map(|_| String::from(name)), apex.map(String::from));
            assert_eq!(columns(), expected);
            let Outcome::AlreadyRecorded(again) = record(name, &other).unwrap() else {
                panic!("a repeat");
            };
            assert_eq!(again, kept);
            assert_eq!(columns(), expected);
            assert_eq!(store.get(&id(name)).unwrap(), Some(kept));
            assert_eq!(store.zones_of(&id(name)).unwrap(), ["a-test"]);
            assert!(store.set_changes(&id(name), "third").is_err());
        }
    }

    /// A fault leaves no row that does not say what its command asked for: the row and its text are
    /// one write, and a fault at its zone takes both back.
    /// Break: the text comes in a second transaction.
    #[test]
    fn a_fault_leaves_no_row_without_its_text() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let faults = [
            ("text", "UPDATE OF changes ON commands", true),
            ("zone", "INSERT ON command_zones", false),
        ];
        for (name, write, lands) in faults {
            // The connection of the store takes no trigger.
            rusqlite::Connection::open(dir.path().join(crate::STATE_FILE))
                .unwrap()
                .execute_batch(&format!(
                    "CREATE TRIGGER fault_{name} BEFORE {write}
                     BEGIN SELECT RAISE(ABORT, 'a fault, for a test'); END"
                ))
                .unwrap();
            let id = CommandId::new(name).unwrap();
            let done = store.record_keys(
                &id,
                &ChangeOrigin::Filesystem,
                crate::control::tests::tester(),
                "keys",
                &row(),
                UnixSeconds::new(5),
            );
            assert_eq!(done.is_ok(), lands, "{name}");
            let kept = store.get(&id).unwrap();
            assert_eq!(kept.is_some(), lands, "{name}");
            assert_eq!(
                kept.map(|kept| KeysRow::of(&kept)),
                lands.then(|| Some(row()))
            );
        }
    }

    /// The new keys of a save are in the text of its changes, with the act and the apex, in one write
    /// and once. A text that fills its room fits, and one octet more writes nothing.
    /// Breaks: the columns have no value; the room counts no line between the two texts; a second write
    /// is taken.
    #[test]
    fn a_save_has_its_new_keys_beside_its_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let api = ChangeOrigin::Filesystem;
        let room = row().room_beside().unwrap();
        for (name, length) in [("some", 40), ("full", room), ("more", room + 1)] {
            let id = CommandId::new(name).unwrap();
            store
                .record(
                    &id,
                    &api,
                    crate::control::tests::tester(),
                    "a save",
                    UnixSeconds::new(5),
                )
                .unwrap();
            let text = format!("files = [] #{}", "x".repeat(length - 12));
            assert_eq!(text.len(), length);
            let done = store.set_changes_with_keys(&id, &text, &row());
            assert_eq!(done.is_ok(), length <= room, "{name}");
            let columns: (Option<String>, Option<String>) = store
                .lock()
                .query_row(
                    "SELECT signing_act, signing_apex FROM commands WHERE id = ?1",
                    [name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            let kept = store.get(&id).unwrap().unwrap();
            if done.is_err() {
                assert_eq!((kept.changes, columns), (None, (None, None)));
                continue;
            }
            assert_eq!(KeysRow::of(&kept), Some(row()), "{name}");
            assert!(kept.changes.unwrap().starts_with(&text), "{name}");
            let own = (Some("import".into()), Some("a.test.".into()));
            assert_eq!(columns, own, "{name}");
            assert!(store.set_changes_with_keys(&id, "", &row()).is_err());
        }
    }

    /// Only a row with this table and each of its facts reads.
    /// Break: an identity of another length is taken.
    #[test]
    fn a_row_of_another_change_is_no_change_of_keys() {
        let text = row().text().unwrap();
        let with = |text: String| Recorded {
            id: CommandId::new("k").unwrap(),
            revision: None,
            origin: ChangeOrigin::Filesystem,
            summary: String::new(),
            state: CommandState::Received,
            problem: None,
            generation: None,
            received_at: UnixSeconds::new(1),
            finished_at: None,
            changes: Some(text),
        };
        assert_eq!(KeysRow::of(&with(text.clone())), Some(row()));
        for other in [
            String::from("not toml ["),
            text.replace("signing_keys", "signing_leave"),
            text.replace("\"import\"", "\"leave\""),
            text.replace("a5a5a5", "a5a5"),
            text.replace("a5a5a5", "a5a5zz"),
            text.replace("key = \"", "key = \"00"),
            text.replace("a5\"", "a500\""),
            text.replace("tag = 65535", "tag = 65536"),
        ] {
            assert_ne!(other, text);
            assert_eq!(KeysRow::of(&with(other.clone())), None, "{other}");
        }
        assert_eq!(ApexText::of(b"\x01A\x04test\x00"), None);
        assert_eq!(row().apex.as_str(), "a.test.");
    }
}
