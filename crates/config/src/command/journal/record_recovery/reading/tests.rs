use dns_proto::Serial;
use zone::journal::Kind;

use super::super::fixture::{ZONE, command};
use super::{End, FileOf, Frame};
use crate::command::journal::updates::command_digest;

/// The file reads into its frames by sequence, with the digest, the kind and the checksum of each,
/// and its end, from the octets of a journal.
#[test]
fn a_file_reads_into_its_frames_and_its_end() {
    let header = zone::journal::Header {
        zone: zone::ZoneId::new(ZONE).unwrap(),
        id: zone::journal::JournalId::new([4; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    let transaction = |sequence, digest| zone::journal::Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: Serial::new(1),
        serial_after: Serial::new(2),
        time: 100,
        command: digest,
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    };
    let mut sums = Vec::new();
    for (sequence, digest) in [(1, [5; 16]), (2, command_digest(&command()))] {
        sums.push(transaction(sequence, digest).write(&mut bytes).unwrap());
    }
    let whole = FileOf::of(&zone::journal::outline(&bytes).unwrap());
    // The first half of a third frame, as a torn append leaves it.
    let mut third = Vec::new();
    transaction(3, [6; 16]).write(&mut third).unwrap();
    let mut short = bytes.clone();
    short.extend_from_slice(&third[..third.len() / 2]);
    let short = FileOf::of(&zone::journal::outline(&short).unwrap());
    for (read, end) in [(whole, End::Whole), (short, End::Short)] {
        assert_eq!((read.journal(), read.base(), read.end), ([4; 16], 0, end));
        assert_eq!(read.frame(1).unwrap().checksum, sums[0]);
        assert_eq!(
            read.frame(2).copied(),
            Some(Frame {
                digest: command_digest(&command()),
                kind: Kind::Change,
                checksum: sums[1],
            })
        );
        assert_eq!(read.of_digest(&command_digest(&command())), [2]);
        assert_eq!(read.last(), 2);
    }
}
