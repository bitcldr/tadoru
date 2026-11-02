//! The place of a transfer, and what it holds against the retained budget: a version of a zone,
//! or the footprint of a run of differences (`docs/12-zone-replication/03-ixfr.md`, "The decision
//! in the pipeline", ADR-306).

use super::super::{Limit, TransferLimits, Transfers};
use super::*;

/// The client of every test.
fn client() -> IpAddr {
    "192.0.2.1".parse().expect("an address")
}

/// The counts of a transfer under `limits`, where [`client`] has started one.
fn counts(limits: TransferLimits) -> Arc<Transfers> {
    let counts = Arc::new(Transfers::new(limits));
    counts.start(client(), Instant::now());
    counts
}

/// A run of this footprint, in octets.
const RUN: usize = 4096;

/// A run shares one budget with the versions held: with a whole transfer of the zone held, a run
/// is admitted at a budget of the footprint of the zone and of the run exactly, and refused with
/// `budget` at one octet less. The refusal gives the place back, for the whole zone. The control
/// is the exact boundary itself. Break: a budget that counts the run alone, or the versions alone,
/// admits it at one octet less.
#[test]
fn the_runs_share_one_budget_with_the_versions() {
    let zone = Arc::new(zone_of("example.test.", EXAMPLE, None, None));
    for (less, admitted) in [(0, true), (1, false)] {
        let budget = zone.footprint() + RUN - less;
        let counts = counts(TransferLimits { budget, ..roomy() });
        let whole = counts
            .admit(client(), &zone, Instant::now())
            .expect("room for the zone");
        let place = counts.place(client(), Instant::now()).expect("a place");
        match place.with_run(RUN) {
            Ok(run) => {
                assert!(admitted, "{less}");
                assert_eq!(counts.reserved(), (budget, RUN));
                drop(run);
            }
            Err((place, limit)) => {
                assert!(!admitted, "{less}");
                assert_eq!(limit, Limit::Budget);
                assert_eq!(counts.holding(), (1, 2));
                drop(place);
            }
        }
        drop(whole);
        assert_eq!(counts.reserved(), (0, 0));
        assert_eq!(counts.holding(), (0, 0));
    }
}

/// A place alone counts as a transfer that runs, and holds no version and nothing of the budget.
/// A version that the place cannot hold drops the place with it. The control: the same place holds
/// the version under room for it. Break: a place that the refusal keeps leaves a transfer running.
#[test]
fn a_place_holds_nothing_until_it_turns_into_a_transfer() {
    let zone = Arc::new(zone_of("example.test.", EXAMPLE, None, None));
    for (budget, held) in [(zone.footprint(), true), (zone.footprint() - 1, false)] {
        let counts = counts(TransferLimits { budget, ..roomy() });
        let place = counts.place(client(), Instant::now()).expect("a place");
        assert_eq!((counts.holding(), counts.reserved()), ((0, 1), (0, 0)));
        let got = place.with_version(&zone);
        assert_eq!(got.is_ok(), held, "{budget}");
        let after = match held {
            true => ((1, 1), (budget, 0)),
            false => ((0, 0), (0, 0)),
        };
        assert_eq!((counts.holding(), counts.reserved()), after);
        drop(got);
        assert_eq!(counts.holding(), (0, 0));
    }
}
