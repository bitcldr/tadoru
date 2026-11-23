//! The cost of a replay of a journal in the zone crate: `Zone::replay` one transaction at a time
//! against `Zone::replay_all`, which folds the journal and builds the zone once.
//!
//! A start, a generation, a checkpoint and a cut replay the journal of each zone. `Zone::replay`
//! builds the whole zone again for each transaction, so a journal of `n` transactions on a zone of
//! `r` records costs about `n` times `r`. The fold costs about `r` plus the records of the
//! transactions. This is where the numbers come from.
//!
//! The zone holds 100,000 records, `zone::MAX_RECORDS`: the SOA, the NS of the apex and its
//! address, and the hosts. Each transaction is a `replace`: a host gets a new address, and the
//! serial moves on by one, so the zone keeps its size. The cases:
//!
//! - `one_by_one/1` and `one_by_one/10`: `Zone::replay` of each transaction in turn. A journal of
//!   100 one by one takes about 70 seconds, and ten samples of it more than ten minutes, so it is
//!   left out: the cost grows with each transaction, as the two cases show.
//! - `fold/1`, `fold/10` and `fold/100`: `Zone::replay_all` of the same journals.
//! - `fold_off/100`: the fold of 100 transactions on a zone that holds every host from the
//!   40,000th on turned off, about 60,000 records, which each transaction reads through the index
//!   of the list rather than again.
//!
//! The journals are built once, before anything is timed. `they_agree` asserts that the fold of
//! each gives the zone that the transactions make: the zone of the replay one by one for 1 and
//! 10, and for 100 the zone with each host moved, built from its text, so no case is fast because
//! it does something else. The zone that an iteration builds is dropped outside the time
//! (`iter_with_large_drop`).
//!
//! ```bash
//! cargo bench -p zone --bench replay
//! ```
//!
//! Record the numbers with the commit.

// A benchmark panics where a program would answer, the same as a test: a fixture it cannot build is
// a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::Ipv4Addr;

use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Name, RData, Record, RecordType, Serial};
use zone::journal::Transaction;
use zone::{Change, Zone, ZoneId};

/// The records of the zone.
const RECORDS: usize = 100_000;

/// The records of the zone besides its hosts: the SOA, the NS of the apex and its address.
const BESIDES_HOSTS: usize = 3;

/// The address of host `host`, one of its own in 10.0.0.0/8, or the one it moves to.
fn address(host: usize, moved: bool) -> Ipv4Addr {
    let base = if moved { 0x0b00_0000 } else { 0x0a00_0000 };
    Ipv4Addr::from(base + u32::try_from(host).expect("a host number"))
}

fn owner(host: usize) -> String {
    format!("host{host}.group{}.zone.test", host % 100)
}

/// The first host that `fold_off` holds turned off, past the ones that its journal moves.
const OFF: usize = 40_000;

/// The zone of `RECORDS` records at serial `serial`, with the first `moved` hosts at their new
/// address, and the hosts from `off` on turned off.
fn zone_of(serial: usize, moved: usize, off: usize) -> Zone {
    let mut text = format!(
        "$TTL 300\n\
         @ IN SOA ns.zone.test. admin.zone.test. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS  ns.zone.test.\n\
         ns IN A 192.0.2.1\n"
    );
    for host in 0..RECORDS - BESIDES_HOSTS {
        let off = if host >= off { ";off " } else { "" };
        let address = address(host, host < moved);
        text.push_str(&format!("{off}{}. IN A {address}\n", owner(host)));
    }
    let zone = Zone::read(
        ZoneId::new("zone").expect("an id"),
        Name::from_text("zone.test").expect("an apex"),
        &text,
    )
    .expect("the zone");
    let records = zone.holds().count() + zone.turned_off().len();
    assert_eq!(records, RECORDS, "the records of the zone");
    zone
}

/// The zone of `RECORDS` records.
fn zone() -> Zone {
    zone_of(1, 0, RECORDS)
}

/// A journal of `length` transactions onto `zone`: transaction `n` moves host `n` to a new address
/// and the serial from `n` to `n + 1`.
fn journal(zone: &Zone, length: usize) -> Vec<Transaction> {
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a SOA")
        .clone();
    let soa_at = |serial: u32| {
        let mut soa = soa.clone();
        if let RData::Soa(fields) = &mut soa.rdata {
            fields.serial = Serial::new(serial);
        }
        soa
    };
    let host = |host: usize, moved: bool| -> Record<'static> {
        let record = zone
            .holds()
            .find(|record| record.name == Name::from_text(&owner(host)).expect("a name"))
            .expect("the host")
            .clone();
        Record {
            rdata: RData::A(address(host, moved)),
            ..record
        }
    };
    (0..length)
        .map(|at| {
            let serial = u32::try_from(at).expect("a serial") + 1;
            let mut change = Change::default();
            change.removed = vec![soa_at(serial), host(at, false)];
            change.added = vec![soa_at(serial + 1), host(at, true)];
            let sequence = u64::try_from(at).expect("a sequence") + 1;
            Transaction::change(
                sequence,
                (Serial::new(serial), Serial::new(serial + 1)),
                1,
                [0; 16],
                &change,
            )
            .expect("a frame that writes")
        })
        .collect()
}

fn one_by_one(zone: &Zone, journal: &[Transaction]) -> Zone {
    journal
        .iter()
        .try_fold(zone.clone(), |zone, transaction| zone.replay(transaction))
        .expect("the journal replays")
}

/// The fold of `journal` onto `zone` gives `head`, and so does the replay one by one where it is
/// short enough to run.
fn they_agree(zone: &Zone, journal: &[Transaction], head: &Zone) {
    let folded = zone.replay_all(journal).expect("the journal folds");
    assert_eq!(&folded, head, "the fold of {} transactions", journal.len());
    if journal.len() <= 10 {
        assert_eq!(folded, one_by_one(zone, journal), "the fold and the replay");
    }
}

fn replay(c: &mut Criterion) {
    let zone = zone();
    let journals: Vec<(usize, Vec<Transaction>)> = [1, 10, 100]
        .into_iter()
        .map(|length| (length, journal(&zone, length)))
        .collect();
    for (length, journal) in &journals {
        they_agree(&zone, journal, &zone_of(length + 1, *length, RECORDS));
    }
    let off = zone_of(1, 0, OFF);
    let off_journal = journal(&off, 100);
    they_agree(&off, &off_journal, &zone_of(101, 100, OFF));
    let mut group = c.benchmark_group("replay");
    group.sample_size(10);
    for (length, journal) in &journals {
        if *length <= 10 {
            group.bench_function(format!("one_by_one/{length}"), |b| {
                b.iter_with_large_drop(|| one_by_one(black_box(&zone), black_box(journal)));
            });
        }
        group.bench_function(format!("fold/{length}"), |b| {
            b.iter_with_large_drop(|| {
                black_box(&zone)
                    .replay_all(black_box(journal))
                    .expect("the journal folds")
            });
        });
    }
    group.bench_function("fold_off/100", |b| {
        b.iter_with_large_drop(|| {
            black_box(&off)
                .replay_all(black_box(&off_journal))
                .expect("the journal folds")
        });
    });
    group.finish();
}

criterion_group!(benches, replay);
criterion_main!(benches);
