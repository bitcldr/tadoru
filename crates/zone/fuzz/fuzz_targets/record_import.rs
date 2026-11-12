//! Fuzz the merge of a zone file into a zone that exists: any text in, a refusal of the parse, a
//! refusal of the planner, or a zone after, and never a panic (`11-console-parity/01-zone-editing.md`,
//! "The import into a zone that exists").
//!
//! The first byte chooses: bit 0 is `replace`, and bit 1 reads the zone with `record_expiry`. With
//! bit 2 clear, the rest is the text of the file, read at `home.arpa`. With bit 2 set, the rest
//! builds a file that is known to merge: records at new names, of A and TXT, with comments, with
//! expiry times where the zone takes them, and records added to a set that the zone serves at its
//! lifetime. Such a file must merge, so a merge that refuses a file that it takes fails here
//! (review ZI-001).
//!
//! The zone holds two apex NS records, one with an expiry time where the zone reads them, a record
//! with a comment and an expiry time, a set at 600 with a timed record, and records turned off,
//! one in that set. What this target holds the merge to:
//!
//! - A refusal of the parse names a line of the text where it names one, and has a rule.
//! - A file that the parse takes always makes an edit (`Edit::of_import`): a failure there is a
//!   defect. The planner refuses with a rule that an import can reach in this zone, and never with
//!   `unreplayable` or a guard. In a zone without `record_expiry`, a file with an expiry time on a
//!   record that it adds is always refused (review ZI-P-002).
//! - Where it applies or is unchanged, the whole zone after is the zone before and the file: each
//!   record that the zone serves, its lifetime, its notes and its time of aging. Without `replace`
//!   the zone after serves every record that it served and every record of the file. With
//!   `replace`, each named set serves the records of the file alone, at the lifetime of the file.
//!   The notes follow the table of `Edit::of_import`, a record new to the zone has no time, and
//!   every other record keeps its own. The records turned off stay as they were, with their
//!   lifetimes and notes. The count of the records taken is the count that leave a named set
//!   (review ZI-002).
//! - A change replays onto the zone before to the zone after, and the same file again is unchanged.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, UNIX_EPOCH};

use dns_proto::{Name, Record, RecordType, Ttl};
use libfuzzer_sys::fuzz_target;
use zone::journal::Transaction;
use zone::{
    AddLifetimes, Edit, EditError, Edited, Files, Imported, Outcomes, RecordImport, SerialScheme,
    Zone, ZoneId,
};

/// The zone of every run.
const ZONE: &str = "$TTL 300
@ IN SOA ns admin ( 7 3600 600 604800 300 )
@ IN NS ns
@ IN NS ns2 ;expires=2099-01-01T00:00:00Z
ns IN A 192.0.2.1 ;refreshed=2001-01-01T00:00:00Z
ns2 IN A 192.0.2.2
held IN TXT \"h\" ;expires=2098-01-01T00:00:00Z own
www 600 IN A 192.0.2.10 ;refreshed=2001-01-01T00:00:00Z
www 600 IN A 192.0.2.13
;off gone IN A 192.0.2.9
;off www 600 IN A 192.0.2.14
";

/// The rules that a merge into this zone can reach. Not `kind`, because the zone is one file; not
/// `absent` and `two-lifetimes`, because every note names an add and the parse makes the lifetimes
/// of a set agree; and not `last-apex-ns`, because a merge takes away only the records of a set
/// that it names, which keeps the records of the file (review ZI-A-002).
const REFUSALS: [&str; 11] = [
    "outside-zone",
    "turned-off",
    "lifetime-differs",
    "replaces-record",
    "apex-ns-expiry",
    "cname-beside-data",
    "data-at-cname",
    "broken",
    "change-too-large",
    "expiry-off",
    "expiry-time",
];

/// The identity of a record, as a set holds it once: its owner and its data in canonical form
/// (RFC 4034 section 6.2), so a name in any case is the same name, and its type.
type Key = (Vec<u8>, u16, Vec<u8>);

fn identity(record: &Record<'_>) -> Key {
    let mut owner = Vec::new();
    record.name.write_canonical(&mut owner);
    let mut data = Vec::new();
    // A record of the zone or of the file writes in canonical form, which the checks hold.
    let _ = record.rdata.write_canonical(&mut data);
    (owner, record.record_type().value(), data)
}

type Set = (Vec<u8>, u16);

fn set_of(key: &Key) -> Set {
    (key.0.clone(), key.1)
}

fn record_of(imported: &Imported) -> Record<'static> {
    let add = imported.add();
    Record::new(
        add.item.owner().clone(),
        dns_proto::Class::IN,
        add.lifetime.unwrap_or(Ttl::ZERO),
        add.item.rdata().clone(),
    )
}

type Notes = (Option<String>, Option<u64>);

fn notes_of(zone: &Zone, record: &Record<'_>) -> Notes {
    (
        zone.comment_of(record)
            .map(|comment| comment.as_str().to_owned()),
        zone.expiry_of(record).map(|expiry| expiry.get()),
    )
}

/// What a zone serves, the SOA aside: each record by identity, with its lifetime, its notes and
/// its time of aging.
type Served = BTreeMap<Key, (u32, Notes, Option<u64>)>;

fn served(zone: &Zone) -> Served {
    zone.holds()
        .filter(|record| record.record_type() != RecordType::SOA)
        .map(|record| {
            let time = zone.time_of(record).map(|time| time.get());
            (
                identity(record),
                (record.ttl.seconds(), notes_of(zone, record), time),
            )
        })
        .collect()
}

/// The records that a zone holds turned off, with their lifetimes and notes.
fn off(zone: &Zone) -> BTreeMap<Key, (u32, Notes)> {
    zone.turned_off()
        .iter()
        .map(|record| {
            (
                identity(record),
                (record.ttl.seconds(), notes_of(zone, record)),
            )
        })
        .collect()
}

/// The zone after a merge of `import` into `before` that applies or is unchanged, from the zone
/// before and the file alone, and how many records the replace takes.
fn expected(before: &Zone, import: &RecordImport, replace: bool) -> (Served, usize) {
    let mut after = served(before);
    let file: BTreeSet<Key> = import
        .adds()
        .iter()
        .map(|imported| identity(&record_of(imported)))
        .collect();
    let mut taken = 0;
    if replace {
        let named: BTreeSet<Set> = file.iter().map(set_of).collect();
        let leaving: Vec<Key> = after
            .keys()
            .filter(|key| named.contains(&set_of(key)) && !file.contains(*key))
            .cloned()
            .collect();
        taken = leaving.len();
        for key in leaving {
            after.remove(&key);
        }
    }
    for imported in import.adds() {
        let record = record_of(imported);
        let key = identity(&record);
        let file_notes = (
            imported
                .comment()
                .map(|comment| comment.as_str().to_owned()),
            imported.expiry().map(|expiry| expiry.get()),
        );
        let entry = match after.get(&key) {
            // A record that the zone serves keeps its time, and its notes without replace.
            Some((_, notes, time)) => match replace {
                false => (record.ttl.seconds(), notes.clone(), *time),
                true => (record.ttl.seconds(), file_notes, *time),
            },
            None => (record.ttl.seconds(), file_notes, None),
        };
        after.insert(key, entry);
    }
    (after, taken)
}

fn merge(zone: &Zone, import: &RecordImport) -> Result<Edited, EditError> {
    let (edit, _) =
        Edit::of_import(import, zone).expect("a file that the parse took makes an edit");
    let now = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    zone.edit(
        &edit,
        SerialScheme::Increment,
        AddLifetimes::new(Ttl::new(300).expect("a lifetime")),
        now,
    )
}

/// The lines of `text` that a refusal can name: each line, and after a last line end the empty
/// line where the text ends, which a refusal at the end of the text names, such as a parenthesis
/// that no line closes (review ZI-A-008).
fn lines(text: &str) -> usize {
    text.split('\n').count()
}

/// A file that is known to merge into the zone of the target, from `bytes`: up to 40 records at
/// new names, an A or a TXT record each, with a comment of letters and digits where a byte says
/// so and an expiry time where the zone takes them, and records added to the set `www` at its
/// lifetime of 600.
fn valid_file(bytes: &[u8], record_expiry: bool) -> String {
    let mut text = String::new();
    for (at, chunk) in bytes.chunks_exact(3).take(40).enumerate() {
        let [a, b, c] = [chunk[0], chunk[1], chunk[2]];
        let mark = match (record_expiry && c % 4 == 0, b % 3 == 0) {
            (true, true) => format!(" ;expires=2099-01-01T00:00:00Z c{a}"),
            (true, false) => String::from(" ;expires=2099-01-01T00:00:00Z"),
            (false, true) => format!(" ; c{a}"),
            (false, false) => String::new(),
        };
        let line = match a % 3 {
            0 => format!("g{at} 300 IN A 10.{a}.{b}.{c}{mark}\n"),
            1 => format!("g{at} 300 IN TXT \"t{b}x{c}\"{mark}\n"),
            // A record added to `www` at its lifetime, at an address the zone does not hold.
            _ => format!("www 600 IN A 192.0.2.{}{mark}\n", 100 + at),
        };
        text.push_str(&line);
    }
    text
}

fuzz_target!(|bytes: &[u8]| {
    let Some((choice, rest)) = bytes.split_first() else {
        return;
    };
    let replace = choice & 1 == 1;
    let record_expiry = choice & 2 == 2;
    let valid = choice & 4 == 4;
    let built;
    let text = match valid {
        true => {
            built = valid_file(rest, record_expiry);
            if built.is_empty() {
                return;
            }
            built.as_str()
        }
        false => match std::str::from_utf8(rest) {
            Ok(text) => text,
            Err(_) => return,
        },
    };
    let apex = Name::from_text("home.arpa.").expect("the apex");
    let files = Files::one(ZONE).with_record_expiry(record_expiry);
    let before = Zone::read_files(
        ZoneId::new("home-arpa").expect("an id"),
        apex.clone(),
        &files,
    )
    .expect("the zone of the target");
    let import = match RecordImport::read(text, &apex, replace) {
        Ok(import) => import,
        Err(refusal) => {
            assert!(!valid, "a file known to merge refused: {refusal}\n{text}");
            assert!(
                refusal.rule().is_some(),
                "a refusal with no rule: {refusal}"
            );
            if let Some(line) = refusal.line() {
                let lines = lines(text);
                assert!(
                    (1..=lines).contains(&line),
                    "line {line} of {lines}: {refusal}"
                );
            }
            return;
        }
    };
    let timed = import
        .adds()
        .iter()
        .any(|imported| imported.expiry().is_some());
    let outcome = merge(&before, &import);
    let check = |zone: &Zone, outcomes: &Outcomes| {
        let (want, taken) = expected(&before, &import, replace);
        assert_eq!(served(zone), want, "the records served after the merge");
        assert_eq!(off(zone), off(&before), "the records turned off");
        assert_eq!(
            outcomes.taken(),
            taken,
            "the records that the replace takes"
        );
    };
    match outcome {
        Err(EditError::Refused(refusal)) => {
            assert!(!valid, "a file known to merge refused: {refusal}\n{text}");
            assert!(
                REFUSALS.contains(&refusal.rule()),
                "a refusal that a merge into this zone cannot reach: {refusal:?}"
            );
        }
        Err(error) => panic!("a defect or a guard: {error:?}"),
        Ok(_) if timed && !record_expiry => {
            panic!("an expiry time in a zone without record_expiry merged")
        }
        Ok(Edited::Unchanged { serial, outcomes }) => {
            assert!(!valid, "a file of new records is unchanged");
            assert_eq!(serial, before.soa().serial, "the serial of no change");
            check(&before, &outcomes);
        }
        Ok(Edited::Applied { applied, outcomes }) => {
            let after = &applied.zone;
            check(after, &outcomes);
            let serials = (before.soa().serial, after.soa().serial);
            let transaction = Transaction::change(1, serials, 0, [0; 16], &applied.change)
                .expect("a frame of the change");
            let replayed = before.replay(&transaction).expect("the change replays");
            assert_eq!(&replayed, after, "the replay");
            let again = merge(after, &import);
            assert!(
                matches!(again, Ok(Edited::Unchanged { .. })),
                "the same file again: {again:?}"
            );
        }
    }
});
