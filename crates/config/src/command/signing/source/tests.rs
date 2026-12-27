//! The comparison of a journal with the transactions of a change, over each cut and each damaged
//! octet of the file.

use dns_proto::Serial;
use zone::journal::{Header, JournalId, Kind, Transaction, outline};

use super::*;

const NOTHING: ZoneRecord<'static> = ZoneRecord {
    marks: None,
    listed: false,
    thaw: None,
};

fn change(sequence: u64, serial: u32) -> Transaction {
    Transaction {
        kind: Kind::Change,
        serial_after: Serial::new(serial + 1),
        ..Transaction::freeze(sequence, Serial::new(serial), 1, [7; 16])
    }
}

/// A journal is taken where it holds a first part of the transactions of the change and nothing else
/// after the one before them. The journal as it will be then is the same each time, and no octets make
/// the comparison panic. On the disk, the whole group has to be there.
/// Breaks: a longer file is compared only up to the last transaction. A damaged frame counts as a torn
/// one. A part of the group counts as the whole.
#[test]
fn each_cut_of_the_transactions_gives_the_same_journal() {
    let header = Header {
        zone: ZoneId::new("example-test").unwrap(),
        id: JournalId::new([5; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut held = Vec::new();
    header.write(&mut held);
    change(1, 1).write(&mut held).unwrap();
    let mut group = Vec::new();
    change(2, 2).write(&mut group).unwrap();
    let first = group.len();
    let checksum = change(3, 3).write(&mut group).unwrap();
    let mut foreign = Vec::new();
    change(4, 9).write(&mut foreign).unwrap();
    let bound = Bound {
        journal: [5; 16],
        end: (3, checksum),
        adds: Adds::Serials(2, &group),
    };
    let whole = [&held[..], &group].concat();
    let judge = |octets: &[u8], how| {
        let reading = outline(octets).ok()?;
        let made = bound.whole(NOTHING, (octets, reading), how).ok()?;
        assert!(made.octets == whole);
        Some(made.history)
    };
    let history = judge(&whole, How::OnDisk).unwrap();
    for to in 0..=whole.len() {
        let taken = judge(&whole[..to], How::Prove);
        assert_eq!(taken, (to >= held.len()).then_some(history), "{to}");
        let is_there = judge(&whole[..to], How::OnDisk).is_some();
        assert_eq!(is_there, to == whole.len(), "{to}");
    }
    for ours in [0, first, group.len()] {
        let other = [&whole[..held.len() + ours], &foreign].concat();
        assert_eq!(judge(&other, How::Prove), None, "{ours}");
    }
    for at in 0..whole.len() {
        let mut damaged = whole.clone();
        damaged[at] ^= 0x40;
        assert_eq!(judge(&damaged, How::OnDisk), None, "{at}");
        // A length that asks for more octets than the file has reads as a torn append.
        if let Some(taken) = judge(&damaged, How::Prove) {
            assert_eq!(taken, history, "{at}");
            assert!(at >= held.len(), "{at}");
        }
    }
}
