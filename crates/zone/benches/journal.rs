//! The cost of the readers of a journal: `zone::journal::read`, which keeps every record of every
//! frame, `zone::journal::Frames`, which keeps none, and `zone::journal::outline`, which keeps a
//! summary of each frame and no record (ADR-171, review JFFP-007,
//! `docs/09-authoritative-zones/05-dynamic-updates.md`).
//!
//! Each checks the form of each record of a frame: the record is read from its octets, written
//! again and compared. `read` also takes each record owned. Three journals, each built once before
//! anything is timed:
//!
//! - `short`: one change that removes 100,000 addresses, `zone::MAX_RECORDS`, as a rollback of a
//!   full zone writes, about 3 MB.
//! - `large`: one change that removes 64 records of 65,535 octets of data each, about 4 MiB.
//! - `updates`: 1,000 changes that each move one host to a new address, as a server of DHCP sends.
//!
//! The cases are `read/<journal>`, `frames/<journal>` and `outline/<journal>`. `read` and `outline`
//! return their reading, which is dropped outside the time (`iter_with_large_drop`). A build before
//! the outline times the first two with this file less its `outline` cases.
//!
//! ```bash
//! cargo bench -p zone --bench journal
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::Ipv4Addr;

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl, UnknownRdata};
use zone::ZoneId;
use zone::journal::{Added, Addition, Frames, Header, JournalId, Kind, Removal, Removed};
use zone::journal::{Transaction, outline, read};

/// The octets of the header of a journal.
const HEADER: usize = 162;

/// The address of host `host` in `home.arpa`, at `address`.
fn host(host: usize, address: u32) -> Record<'static> {
    Record::new(
        Name::from_text(&format!("h{host}.home.arpa"))
            .expect("a name")
            .into_owned(),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::A(Ipv4Addr::from(address)),
    )
}

/// A change of sequence `sequence` that removes `removed` and adds `added`.
fn change(
    sequence: u64,
    removed: Vec<Record<'static>>,
    added: Vec<Record<'static>>,
) -> Transaction {
    Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: 7,
        serial_after: 8,
        time: 1_791_374_400,
        command: [5; 16],
        removed: removed
            .into_iter()
            .map(|record| Removed {
                record,
                how: Removal::Deleted,
            })
            .collect(),
        added: added
            .into_iter()
            .map(|record| Added {
                record,
                refreshed: None,
                how: Addition::New,
            })
            .collect(),
        noted: Vec::new(),
    }
}

/// The journal of `transactions` after a header of base 0.
fn journal(transactions: &[Transaction]) -> Vec<u8> {
    let mut bytes = Vec::new();
    Header {
        zone: ZoneId::new("home-arpa").expect("a zone id"),
        id: JournalId::new([7; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    }
    .write(&mut bytes);
    for transaction in transactions {
        transaction.write(&mut bytes).expect("a transaction");
    }
    bytes
}

/// The three journals of the cases, each with the frames it holds.
fn journals() -> [(&'static str, Vec<u8>, usize); 3] {
    let short = (0..100_000)
        .map(|at| host(at, 0x0a00_0000 + at as u32))
        .collect();
    let data: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
    let large = (0..64)
        .map(|_| {
            Record::new(
                Name::from_text("a.home.arpa").expect("a name"),
                Class::IN,
                Ttl::new(300).expect("a lifetime"),
                RData::Unknown(UnknownRdata::new(RecordType::new(65_280), data).expect("data")),
            )
        })
        .collect();
    let updates: Vec<Transaction> = (0..1_000)
        .map(|at| {
            let address = 0x0a00_0000 + at as u32;
            change(
                at as u64 + 1,
                vec![host(at, address)],
                vec![host(at, address + 0x0001_0000)],
            )
        })
        .collect();
    [
        ("short", journal(&[change(1, short, Vec::new())]), 1),
        ("large", journal(&[change(1, large, Vec::new())]), 1),
        ("updates", journal(&updates), 1_000),
    ]
}

/// The frames that `Frames` reads of `journal`, each checked.
fn frames(journal: &[u8]) -> usize {
    let mut frames = Frames::new(&journal[HEADER..], HEADER as u64, 0);
    let mut count = 0;
    while frames.next_frame().expect("a slice reads").is_some() {
        count += 1;
    }
    count
}

fn readers(c: &mut Criterion) {
    let journals = journals();
    for (name, journal, count) in &journals {
        let reading = read(journal).expect("a journal");
        assert_eq!(reading.transactions.len(), *count, "{name}");
        assert_eq!(frames(journal), *count, "{name}");
        let outlined = outline(journal).expect("a journal");
        assert_eq!(outlined.frames.len(), *count, "{name}");
    }
    let mut group = c.benchmark_group("journal");
    group.sample_size(20);
    for (name, journal, _) in &journals {
        group.bench_function(format!("read/{name}"), |b| {
            b.iter_with_large_drop(|| read(black_box(journal)).expect("a journal"));
        });
        group.bench_function(format!("frames/{name}"), |b| {
            b.iter(|| frames(black_box(journal)));
        });
        group.bench_function(format!("outline/{name}"), |b| {
            b.iter_with_large_drop(|| outline(black_box(journal)).expect("a journal"));
        });
    }
    group.finish();
}

criterion_group!(benches, readers);
criterion_main!(benches);
