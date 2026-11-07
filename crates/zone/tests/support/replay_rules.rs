//! The rule that each frame of a journal carries the bound of the text (ADR-094, ADR-156 point 5),
//! as the fuzz target `replay_fold` and the replay of the regressions in `tests/regressions.rs`
//! hold it, so both check the same thing. Each includes this file by its path, and no crate
//! exports it. It reads the frame back into a `Change` by its own rules, and shares no code with
//! the replay.

use std::collections::{HashMap, HashSet};

use dns_proto::Record;
use zone::journal::{Addition, Removal, Transaction};
use zone::{Change, Notes, Refreshed, Times, Zone};

/// The identity of a record, as the replay keys it: its owner in any case, its type and its data
/// in the canonical form of RFC 4034 section 6.2, whatever its lifetime.
pub fn key_of(record: &Record<'_>) -> (String, u16, Vec<u8>) {
    let mut data = Vec::new();
    if record.rdata.write_canonical(&mut data).is_err() {
        data.clear();
        record.rdata.write(&mut data);
    }
    (
        record.name.to_string().to_ascii_lowercase(),
        record.record_type().value(),
        data,
    )
}

/// The change that `transaction` makes of `zone`, as the replay reads the frame, and the octets of
/// text of the adds that no change holds. The change is the inverse of `Transaction::change`, in
/// the order of the frame. The keys turned off start from the lines of the zone, lose each line
/// that the frame deletes while off or turns on, and gain each record that it turns off or adds
/// off, by identity. A removal of a line turned off and a turn on name the line as the zone holds
/// it, which can differ in its lifetime or its case. An add of a record whose key is off at that
/// point changes nothing in the replay, so it leaves the change alone, and the rest of the frame
/// still counts.
///
/// A frame can delete a line while off and add its record again as new with a time. The replay
/// serves that record with its time (ADR-156 point 2). A change reads that line and that add as a
/// turn on, which has no time, so no change writes that add. It stays out of the change, and its
/// line with its mark and its comment is in the octets. Without a time the turn on gives the same
/// zone and the same bound, so that add stays in the change.
///
/// `None` where the frame names a line that the zone does not hold off, or gives one record two
/// times.
fn change_of(zone: &Zone, transaction: &Transaction) -> Option<(Change, u64)> {
    let mut off: HashMap<(String, u16, Vec<u8>), Record<'static>> = zone
        .turned_off()
        .iter()
        .map(|line| (key_of(line), line.clone()))
        .collect();
    let mut change = Change::default();
    let mut times = Vec::new();
    let mut outside = 0u64;
    // The keys that the frame deleted while off. A timed new add of one of them has no change
    // that writes it.
    let mut deleted_off = HashSet::new();
    for removed in &transaction.removed {
        match removed.how {
            Removal::Deleted => change.removed.push(removed.record.clone()),
            Removal::TurnedOff => {
                change.removed.push(removed.record.clone());
                change.off_added.push(removed.record.clone());
                off.insert(key_of(&removed.record), removed.record.clone());
            }
            Removal::DeletedWhileOff => {
                let key = key_of(&removed.record);
                let line = off.remove(&key)?;
                change.off_removed.push(line);
                deleted_off.insert(key);
            }
        }
    }
    for added in &transaction.added {
        let key = key_of(&added.record);
        let time = added.refreshed.and_then(|time| Refreshed::new(time.get()));
        match added.how {
            // An add of a record that is off changes nothing, and the replay goes on.
            Addition::New if off.contains_key(&key) => {}
            // A timed new add of a line that the frame deleted while off: its line, its mark and
            // the notes of the line, which the record keeps because it stays in the zone
            // (ADR-334 point 1).
            Addition::New if time.is_some() && deleted_off.contains(&key) => {
                outside = outside
                    .saturating_add(Zone::record_text_bound(&added.record, time))
                    .saturating_add(notes_bound(zone.notes_of(&added.record)));
            }
            Addition::New => {
                change.added.push(added.record.clone());
                if let Some(time) = time {
                    times.push((added.record.clone(), time));
                }
            }
            Addition::TurnedOn => {
                let line = off.remove(&key)?;
                change.off_removed.push(line);
                change.added.push(added.record.clone());
            }
            Addition::AddedOff => {
                change.off_added.push(added.record.clone());
                off.insert(key, added.record.clone());
            }
        }
    }
    // A frame that gives one record two times has no change that writes it.
    let change = change.with_times(Times::new(times).ok()?).ok()?;
    Some((change, outside))
}

/// What `notes` add to the line of their record in the export at most (ADR-334 point 5): the
/// octets of the comment and 3 more for ` ; `, one more for each word of it that starts
/// `;refreshed=` or `;expires=`, which the export can write with a space after its `;`, and 32
/// for the mark of an expiry time, as for a time of aging.
fn notes_bound(notes: Option<&Notes>) -> u64 {
    let Some(notes) = notes else {
        return 0;
    };
    let comment = notes.comment().map_or(0, |comment| {
        let words = comment
            .as_str()
            .split([' ', '\t', '\r'])
            .filter(|word| word.starts_with(";refreshed=") || word.starts_with(";expires="))
            .count();
        comment.len() + 3 + words
    });
    let expiry = match notes.expiry() {
        Some(_) => 32,
        None => 0,
    };
    u64::try_from(comment).unwrap_or(u64::MAX) + expiry
}

/// Each frame of a run that replays carries the bound of the text: the bound before it, less what
/// leaves and plus what joins, with the mark of each timed record, is the bound of the zone after
/// it (ADR-094, ADR-156 point 5). A frame of times alone moves the bound by its marks alone. Each
/// note of the frame then puts the notes that it states in place of those that its record carried
/// from the zone before, and a record new to the zone carried none (ADR-334 point 4).
pub fn bounds_carry(zone: &Zone, transactions: &[Transaction]) {
    let mut at = zone.clone();
    for transaction in transactions {
        let Ok(after) = at.replay(transaction) else {
            return;
        };
        if let Some((change, outside)) = change_of(&at, transaction) {
            let stated: u64 = transaction
                .noted
                .iter()
                .map(|noted| notes_bound(noted.notes.as_ref()))
                .sum();
            let carried: u64 = transaction
                .noted
                .iter()
                .map(|noted| notes_bound(at.notes_of(&noted.record)))
                .sum();
            assert_eq!(
                change
                    .text_bound_after(&at, at.text_bound())
                    .map(|bound| bound.saturating_add(outside) + stated)
                    .and_then(|bound| bound.checked_sub(carried)),
                Some(after.text_bound()),
                "the frame at {} carries another bound of the text",
                transaction.sequence
            );
        }
        at = after;
    }
}
