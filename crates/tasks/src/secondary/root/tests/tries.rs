//! The try of a local root against sources on loopback, called directly, through the applier of a
//! started server that holds a local root, under a paused clock. No task follows the root, so each
//! test seeds the incarnation that the lock asks before each try.
//!
//! The checks of a refusal hold for each copy that step 2 refuses: the book, `secondary.zone`,
//! `secondary.checked` and the row of the witness stay as before the try, no file was staged
//! ([`Hooks::loads`] did not move), and no temporary file stays. Each malformed copy has a control:
//! the same root with no fault, which loads.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use config::{ConfigManager, Payload, RootLoaded};
use dns_proto::RecordType;
use metrics_exporter_prometheus::PrometheusBuilder;
use settings::Live;
use tadoru_core::ClockGate;
use zone::copy::{CopyOutcome, CopyTransferKind, VerificationOutcome};

use super::super::*;
use super::source::{Fault, Scratch, Source, ixfr};
use crate::secondary::{Hooks, Places, Shared, Stop as Gate, Wall};

mod checks;

/// The time of the commands that make the local root.
const NOW: i64 = 1_791_374_400;

/// The incarnation of the local root that each try carries.
const INCARNATION: u64 = 7;

/// The paused wall at the start of each test: an hour after the local root was made.
fn wall_start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(NOW).unwrap() + 3600)
}

fn id() -> ZoneId {
    ZoneId::new("root").unwrap()
}

fn command(name: &str, payload: Payload) -> config::Command {
    config::Command {
        id: config::CommandId::new(name).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

/// A clock gate that trusts the paused wall: its floor is a day before it, and a witness came.
fn trusted() -> Arc<ClockGate> {
    let gate = ClockGate::new(
        wall_start() - Duration::from_secs(86_400),
        std::time::Instant::now(),
        Duration::ZERO,
    );
    gate.witness();
    Arc::new(gate)
}

/// A clock gate whose floor is a day past the paused wall, so the wall reads as wrong.
fn wrong() -> Arc<ClockGate> {
    Arc::new(ClockGate::new(
        wall_start() + Duration::from_secs(86_400),
        std::time::Instant::now(),
        Duration::ZERO,
    ))
}

/// A started server whose revision holds the local root `root` from `sources`, and walks from the
/// root and validates, with what a try shares and the scratch root of the tests.
struct Rooted {
    _dir: tempfile::TempDir,
    manager: Arc<ConfigManager>,
    live: Arc<Live>,
    shared: Arc<Shared>,
    scratch: Scratch,
}

fn rooted(sources: &[&Source]) -> Rooted {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let list: Vec<String> = sources
        .iter()
        .map(|source| format!("\"{}\"", source.address))
        .collect();
    let writer = ConfigManager::open(&roots).unwrap();
    let files = vec![
        Payload::CreateFile {
            path: PathBuf::from("zones/root/zone.toml"),
            // No source writes no `primaries`, so the root takes the built-in list.
            content: if list.is_empty() {
                String::from("name = \".\"\nkind = \"local_root\"\n")
            } else {
                format!(
                    "name = \".\"\nkind = \"local_root\"\nprimaries = [{}]\n",
                    list.join(", ")
                )
            },
        },
        Payload::ReplaceFile {
            path: PathBuf::from("server.toml"),
            content: String::from("resolution = \"recurse\"\n"),
        },
    ];
    writer
        .submit(
            command("local-root", Payload::Batch(files)),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    drop(writer);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW + 10))
        .unwrap();
    manager.recover(UnixSeconds::new(NOW + 10)).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    assert_eq!(
        live.local_root().usage(),
        settings::local_root_state::RootUse::Usable
    );
    let manager = Arc::new(manager);
    let shared = Shared {
        parents: None,
        manager: Arc::downgrade(&manager),
        state_root: dir.path().join("state"),
        places: Places::default(),
        wall: Wall {
            paused: Some((wall_start(), tokio::time::Instant::now())),
        },
        incarnations: std::sync::Mutex::default(),
        stop: Gate::default(),
        hooks: Hooks::default(),
    };
    Rooted {
        _dir: dir,
        manager,
        live,
        shared: Arc::new(shared),
        scratch: Scratch::new(wall_start()),
    }
}

/// What a refusal leaves as it was: the serial of the book, the two files of the copy, the serials
/// of the row of the witness, and the count of the files staged.
#[derive(Debug, PartialEq, Eq)]
struct Kept {
    book: Option<u32>,
    files: (Option<Vec<u8>>, Option<Vec<u8>>),
    witness: Option<(u32, u32)>,
    staged: usize,
}

impl Rooted {
    /// A try in `way`, under the clock `gate`, with the trust anchors of the scratch root, of the
    /// local root as the revision in force holds it, with the copy of the book. It seeds the
    /// incarnation of the local root first, as the task does when it follows one.
    async fn tried_with(
        &self,
        way: Way,
        gate: Arc<ClockGate>,
        anchors: Arc<resolver::Anchors>,
        outbound: &[std::net::IpAddr],
    ) -> RootTried {
        self.shared
            .incarnations
            .lock()
            .unwrap()
            .insert(id(), INCARNATION);
        let state = self.live.local_root();
        let zone = state.zone().expect("the revision holds the local root");
        let ask = RootAsk {
            id: zone.id().clone(),
            incarnation: INCARNATION,
            since: state.since().value(),
            definition: RootDefinition::of(zone, outbound, &mut || Some(0)),
            way,
            held: state.copy().cloned(),
            trust: Trust {
                anchors,
                clock: gate,
                support: resolver::Support::new(resolver::Sha1::Validate),
            },
        };
        attempt(
            Arc::clone(&self.shared),
            resolver::UpstreamClient::new(),
            ask,
        )
        .await
    }

    /// A checked try under a clock that the gate trusts.
    async fn tried(&self) -> RootTried {
        self.tried_with(Way::Checked, trusted(), self.scratch.anchors(), &[])
            .await
    }

    /// A checked try, which must load a new copy at `serial`.
    async fn loads(&self, serial: u32) {
        let tried = self.tried().await;
        assert_eq!(
            (
                tried.tried.outcome,
                tried.tried.serial.map(dns_proto::Serial::value)
            ),
            (CopyOutcome::Loaded, Some(serial)),
            "{}",
            tried.tried.detail()
        );
    }

    fn copy_file(&self) -> PathBuf {
        zone_store::secondary_copies::path(&self.shared.state_root, &id())
    }

    /// The names in the directory of the copy other than its two files.
    fn temporaries(&self) -> Vec<String> {
        let directory = self.copy_file().parent().unwrap().to_path_buf();
        let Ok(entries) = std::fs::read_dir(directory) else {
            return Vec::new();
        };
        entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != "secondary.zone" && name != "secondary.checked")
            .collect()
    }

    fn kept(&self) -> Kept {
        let read = |path: PathBuf| std::fs::read(path).ok();
        Kept {
            book: self
                .live
                .local_root()
                .copy()
                .map(|held| held.serial().value()),
            files: (
                read(self.copy_file()),
                read(zone_store::secondary_copies::checked_path(
                    &self.shared.state_root,
                    &id(),
                )),
            ),
            witness: self
                .manager
                .witness()
                .witness_serials(&dns_proto::Name::root())
                .map(|(first, last)| (first.value(), last.value())),
            staged: self
                .shared
                .hooks
                .loads
                .load(std::sync::atomic::Ordering::SeqCst),
        }
    }

    /// The checks of a refusal against `before`, what the try kept before it.
    fn refused(&self, before: &Kept) {
        assert_eq!(&self.kept(), before);
        assert_eq!(self.temporaries(), Vec::<String>::new());
    }
}

/// The queries of a check and one transfer of `kind`.
fn checked_then(kind: RecordType) -> Vec<(&'static str, RecordType)> {
    vec![("udp", RecordType::SOA), ("tcp", kind)]
}

/// Two sources that serve the root at 10, and a server whose local root asks them in that order,
/// whose book holds the copy at 10 from the first. The queries of that load are forgotten.
async fn loaded_from_two() -> (Rooted, Source, Source) {
    let (first, second) = (Source::new().await, Source::new().await);
    let rooted = rooted(&[&first, &second]);
    let zone = rooted.scratch.zone(10, Fault::None);
    first.serve(zone.clone(), None);
    second.serve(zone, None);
    rooted.loads(10).await;
    first.forget();
    second.forget();
    (rooted, first, second)
}

/// A copy of the root loads: the try gives the index of the copy, the copy of the book and a new
/// copy, the files and the row of the witness are written, and the proof of the apex shows in the
/// verification. Break: the index or the copy not carried in what the try gives.
#[tokio::test(start_paused = true)]
async fn a_root_loads_with_its_index_and_its_copy() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    source.serve(rooted.scratch.zone(10, Fault::None), None);
    let tried = rooted.tried().await;
    assert_eq!(
        tried.tried.outcome,
        CopyOutcome::Loaded,
        "{}",
        tried.tried.detail()
    );
    assert_eq!(tried.tried.transfer, CopyTransferKind::Axfr);
    assert_eq!(tried.tried.primary, Some(source.address));
    assert_eq!(source.asked(), checked_then(RecordType::AXFR));
    let loaded = tried.loaded.expect("a load gives the slot what it needs");
    assert_eq!(loaded.index.serial().value(), 10);
    assert_eq!(loaded.held.serial().value(), 10);
    assert_eq!(
        loaded.loaded,
        RootLoaded::Served {
            serial: dns_proto::Serial::new(10)
        }
    );
    let kept = rooted.kept();
    assert_eq!(kept.book, Some(10));
    assert!(kept.files.0.is_some() && kept.files.1.is_some());
    assert_eq!(kept.witness, Some((10, 10)));
    assert_eq!(kept.staged, 1);
    let verification = tried.tried.verification.expect("a verification ran");
    assert_eq!(verification.outcome, VerificationOutcome::Verified);
    assert!(verification.dnssec, "the apex was proved");

    // A second try finds the serial equal: a check that worked, and no load.
    let checked = rooted.tried().await;
    assert_eq!(checked.tried.outcome, CopyOutcome::Current);
    assert!(checked.loaded.is_none());
    assert_eq!(rooted.kept().staged, 1);
}

/// A local root with no `primaries` takes the built-in list, in the order of the draw that `of`
/// is given, and an IPv6 address alone in `outbound_addresses` keeps the IPv6 sources alone.
/// Break: the order call dropped from `RootDefinition::of`.
#[tokio::test(start_paused = true)]
async fn a_built_in_list_takes_the_draw_and_the_family_rule() {
    let rooted = rooted(&[]);
    let state = rooted.live.local_root();
    let local = state.zone().unwrap();
    assert_eq!(local.sources(), &RootSources::BuiltIn);
    let drawn = RootDefinition::of(local, &[], &mut || Some(0));
    assert_eq!(drawn.sources.len(), zone::copy::ROOT_SOURCES.len());
    assert_eq!(drawn.sources[15], zone::copy::ROOT_SOURCES[0]);
    let six: std::net::IpAddr = "2001:db8::7".parse().unwrap();
    let only_six = RootDefinition::of(local, &[six], &mut || Some(0));
    assert_eq!(only_six.sources.len(), 8);
    assert!(
        only_six.sources.iter().all(std::net::SocketAddr::is_ipv6),
        "{:?}",
        only_six.sources
    );
}

/// A try whose `outbound_addresses` holds no address of the family of a source fails with the
/// words of the rule, asks no source and keeps the state. Break: the failure not pushed.
#[tokio::test(start_paused = true)]
async fn a_try_with_no_source_of_a_reachable_family_fails_and_asks_none() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    source.serve(rooted.scratch.zone(10, Fault::None), None);
    let before = rooted.kept();
    let six: std::net::IpAddr = "2001:db8::7".parse().unwrap();
    let tried = rooted
        .tried_with(Way::Checked, trusted(), rooted.scratch.anchors(), &[six])
        .await;
    let detail = tried.tried.detail();
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed, "{detail}");
    assert!(detail.contains("outbound_addresses"), "{detail}");
    assert!(tried.loaded.is_none());
    assert!(source.asked().is_empty(), "{:?}", source.asked());
    rooted.refused(&before);
}

/// A listed order of `zone.toml` stays, whatever the numbers of the draw. Break: the listed list
/// shuffled.
#[tokio::test(start_paused = true)]
async fn a_listed_order_stays() {
    let sources = [
        Source::new().await,
        Source::new().await,
        Source::new().await,
    ];
    let rooted = rooted(&[&sources[0], &sources[1], &sources[2]]);
    let state = rooted.live.local_root();
    let definition = RootDefinition::of(state.zone().unwrap(), &[], &mut || Some(0));
    let addresses: Vec<_> = sources.iter().map(|source| source.address).collect();
    assert_eq!(definition.sources, addresses);
}

/// A refusal of step 2 after a whole transfer, `fault` at serial 11, fails each source with
/// `words`, keeps what stood, and the root with no fault loads after it.
async fn each_source_refuses(fault: Fault, words: &str) {
    let (rooted, first, second) = loaded_from_two().await;
    let before = rooted.kept();
    let broken = rooted.scratch.zone(11, fault);
    first.serve(broken.clone(), None);
    second.serve(broken, None);
    let tried = rooted.tried().await;
    let detail = tried.tried.detail();
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed, "{detail}");
    assert!(tried.loaded.is_none());
    for source in [&first, &second] {
        let refused = format!("{}: {words}", source.address);
        assert!(detail.contains(&refused), "{detail}");
        // The whole zone came for IXFR, so it is a whole transfer, which fails the source.
        assert_eq!(source.asked(), checked_then(RecordType::IXFR));
    }
    rooted.refused(&before);

    first.serve(rooted.scratch.zone(11, Fault::None), None);
    rooted.loads(11).await;
}

/// A glue address changed after the digest: `zonemd: digest`. Break: step 5 skipped.
#[tokio::test(start_paused = true)]
async fn a_wrong_digest_is_refused_and_the_next_source_is_asked() {
    each_source_refuses(Fault::Glue, "zonemd: digest, ").await;
}

/// No ZONEMD where the signed NSEC of the apex names one: `apex: missing`. Break: the digest
/// checked before the apex, which gives `zonemd: absent`.
#[tokio::test(start_paused = true)]
async fn a_stripped_zonemd_is_missing_by_the_proof_of_the_apex() {
    each_source_refuses(Fault::NoZonemd, "apex: missing, ").await;
}

/// A CNAME at a cut: `shape:`. Break: the build of the index skipped.
#[tokio::test(start_paused = true)]
async fn a_root_of_a_wrong_shape_is_refused() {
    each_source_refuses(Fault::Alias, "shape: ").await;
}

/// An NSEC3PARAM record: `root_nsec3:`. Break: the word of the refusal lost.
#[tokio::test(start_paused = true)]
async fn a_root_with_nsec3_is_refused() {
    each_source_refuses(Fault::Nsec3, "root_nsec3: ").await;
}

/// A root signed by a key that no trust anchor holds: `apex: keys`, counted as a refused
/// verification for `keys`, with no seconds, since no digest ran, and a report with no proof of the
/// apex. Break: the key of the copy taken as the anchor, or the refusal not counted.
#[tokio::test(start_paused = true)]
async fn a_root_of_another_key_is_refused_and_counted() {
    let (rooted, first, second) = loaded_from_two().await;
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    rooted.shared.hooks.recorder.set(recorder).unwrap();
    let before = rooted.kept();
    let other = Scratch::new(wall_start()).zone(11, Fault::None);
    first.serve(other.clone(), None);
    second.serve(other, None);
    let tried = rooted.tried().await;
    let detail = tried.tried.detail();
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed, "{detail}");
    for source in [&first, &second] {
        assert!(
            detail.contains(&format!("{}: apex: keys, ", source.address)),
            "{detail}"
        );
    }
    rooted.refused(&before);
    let verification = tried.tried.verification.unwrap();
    assert_eq!(
        verification.outcome,
        VerificationOutcome::Refused { reason: "keys" }
    );
    assert!(!verification.dnssec);
    let text = handle.render();
    let value = |series: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .map_or(0, |value| value.trim().parse::<f64>().unwrap() as u64)
    };
    assert_eq!(
        value("dns_zonemd_verifications_total{outcome=\"refused\"}"),
        2,
        "{text}"
    );
    assert_eq!(
        value("dns_zonemd_refusals_total{reason=\"keys\"}"),
        2,
        "{text}"
    );
    assert!(!text.contains("dns_zonemd_verification_seconds"), "{text}");
}

/// A clock that the gate does not trust ends the try after IXFR: the first source gets its check
/// and the IXFR, with no AXFR after it, and the second source gets nothing. The control under a
/// trusted clock loads the same IXFR. Break: the wall taken as checked in place of the verdict of
/// the gate, AXFR after the refusal, or the next source asked.
#[tokio::test(start_paused = true)]
async fn a_clock_that_is_not_trusted_ends_the_try_after_ixfr() {
    let (rooted, first, second) = loaded_from_two().await;
    let before = rooted.kept();
    let (old, new) = (
        rooted.scratch.zone(10, Fault::None),
        rooted.scratch.zone(11, Fault::None),
    );
    first.serve(new.clone(), Some(ixfr(&old, &new)));
    second.serve(new.clone(), Some(ixfr(&old, &new)));
    let tried = rooted
        .tried_with(Way::Checked, wrong(), rooted.scratch.anchors(), &[])
        .await;
    let detail = tried.tried.detail();
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed, "{detail}");
    assert!(
        detail.contains(&format!("{}: apex: clock, ", first.address)),
        "{detail}"
    );
    assert_eq!(first.asked(), checked_then(RecordType::IXFR));
    assert_eq!(second.asked(), Vec::new());
    rooted.refused(&before);

    first.forget();
    let tried = rooted.tried().await;
    assert_eq!(
        tried.tried.outcome,
        CopyOutcome::Loaded,
        "{}",
        tried.tried.detail()
    );
    assert_eq!(tried.tried.transfer, CopyTransferKind::Ixfr);
    assert_eq!(first.asked(), checked_then(RecordType::IXFR));
}

/// A clock that the gate does not trust ends the try after AXFR, where the book holds no copy: the
/// first source gets its check and the AXFR, and the second source nothing. Break: the next source
/// asked.
#[tokio::test(start_paused = true)]
async fn a_clock_that_is_not_trusted_ends_the_try_after_axfr() {
    let (first, second) = (Source::new().await, Source::new().await);
    let rooted = rooted(&[&first, &second]);
    let zone = rooted.scratch.zone(10, Fault::None);
    first.serve(zone.clone(), None);
    second.serve(zone, None);
    let before = rooted.kept();
    let tried = rooted
        .tried_with(Way::Checked, wrong(), rooted.scratch.anchors(), &[])
        .await;
    let detail = tried.tried.detail();
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed, "{detail}");
    assert!(detail.contains("apex: clock, "), "{detail}");
    assert_eq!(first.asked(), checked_then(RecordType::AXFR));
    assert_eq!(second.asked(), Vec::new());
    rooted.refused(&before);
    assert_eq!(before.book, None);
}

/// The third load of three goes 2^31 from the first serial, and the serial witness refuses it with
/// the words `witness:`. The copy was staged, but the files in place, the book and the row of the
/// witness stay, and no temporary file is left. Break: the refusal of the witness spoken as another
/// reason, or the refusal passed over.
#[tokio::test(start_paused = true)]
async fn the_serial_witness_refuses_a_root_past_its_bound() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    for serial in [1, (1 << 30) + 1] {
        source.serve(rooted.scratch.zone(serial, Fault::None), None);
        rooted.loads(serial).await;
    }
    let before = rooted.kept();
    source.serve(rooted.scratch.zone((1 << 31) + 1, Fault::None), None);
    let tried = rooted.tried().await;
    let detail = tried.tried.detail();
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed, "{detail}");
    assert!(
        detail.contains(&format!("{}: witness: ", source.address)),
        "{detail}"
    );
    let after = rooted.kept();
    assert_eq!(after.staged, before.staged + 1, "the copy was staged");
    assert_eq!(
        Kept {
            staged: before.staged,
            ..after
        },
        before
    );
    assert_eq!(rooted.temporaries(), Vec::<String>::new());
}

/// An IXFR whose differences do not apply asks the same source for AXFR once, and that loads.
/// Break: the fault of the apply fails the source.
#[tokio::test(start_paused = true)]
async fn an_ixfr_that_does_not_apply_asks_axfr_once() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    let old = rooted.scratch.zone(10, Fault::None);
    source.serve(old.clone(), None);
    rooted.loads(10).await;
    source.forget();
    // The differences delete a record that the copy does not hold.
    let mut wrong_base = old;
    wrong_base.push(super::source::record(
        "x.com.",
        300,
        dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 99)),
    ));
    let new = rooted.scratch.zone(11, Fault::None);
    source.serve(new.clone(), Some(ixfr(&wrong_base, &new)));
    let tried = rooted.tried().await;
    assert_eq!(
        tried.tried.outcome,
        CopyOutcome::Loaded,
        "{}",
        tried.tried.detail()
    );
    assert_eq!(tried.tried.transfer, CopyTransferKind::Axfr);
    assert_eq!(
        source.asked(),
        [
            ("udp", RecordType::SOA),
            ("tcp", RecordType::IXFR),
            ("tcp", RecordType::AXFR)
        ]
    );
}

/// An IXFR that applies and leaves the ZONEMD of the serial before is refused as `zonemd: serial`,
/// and the try asks the same source for AXFR once, which loads. Break: a refusal of step 2 after
/// IXFR fails the source.
#[tokio::test(start_paused = true)]
async fn an_ixfr_with_a_stale_zonemd_asks_axfr_once() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    let old = rooted.scratch.zone(10, Fault::None);
    source.serve(old.clone(), None);
    rooted.loads(10).await;
    source.forget();
    let stale = rooted.scratch.zone(11, Fault::StaleZonemd);
    source.serve(
        rooted.scratch.zone(11, Fault::None),
        Some(ixfr(&old, &stale)),
    );
    let tried = rooted.tried().await;
    assert_eq!(
        tried.tried.outcome,
        CopyOutcome::Loaded,
        "{}",
        tried.tried.detail()
    );
    assert_eq!(tried.tried.transfer, CopyTransferKind::Axfr);
    let reasons: Vec<_> = tried
        .tried
        .refusals
        .iter()
        .map(|(_, refusal)| (refusal.reason, refusal.transfer))
        .collect();
    assert_eq!(reasons, [("serial", CopyTransferKind::Ixfr)]);
    assert_eq!(
        source.asked(),
        [
            ("udp", RecordType::SOA),
            ("tcp", RecordType::IXFR),
            ("tcp", RecordType::AXFR)
        ]
    );
}
