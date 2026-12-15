//! A started server with secondary catalog zones and the refresh task, for the tests of the
//! catalog zones. The catalog zones copy from a primary on loopback, whose content a test gives.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use dns_proto::{Class, Name, RData, Record, Ttl, TxtData};

use super::super::primary::{self, Content};
use super::super::{
    Asks, CopyTries, Hooks, NOW, Places, Running, Shared, Stop, Wall, command, roots, run,
    wall_start,
};
use config::{ConfigManager, Live, Payload};

/// The `zone.toml` of the secondary catalog zone `apex` from `primary`, which takes the names
/// below `partner.example`, with `more` after it.
pub(super) fn catalog_meta(apex: &str, primary: SocketAddr, more: &str) -> String {
    format!(
        "name = \"{apex}\"\nkind = \"secondary_catalog\"\nprimaries = [\"{primary}\"]\n\
         member_names = [\"partner.example\"]\n{more}"
    )
}

/// A server over a new directory whose first revision holds `zones`, each its apex and its
/// `zone.toml`, started with its witness and the refresh task, with the switch of the secondary
/// catalog zones on.
pub(super) fn started(zones: &[(&str, String)]) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots(&dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let writer = config::secondary_catalogs_for_tests(ConfigManager::open(&roots).unwrap());
    let files = zones
        .iter()
        .map(|(apex, text)| Payload::CreateFile {
            path: super::super::meta_path(apex),
            content: text.clone(),
        })
        .collect();
    writer
        .submit(command("zones", Payload::Batch(files)), NOW)
        .unwrap();
    drop(writer);
    boot(dir, NOW + 10)
}

/// A start over `dir` at `now`, as [`super::super::boot`] starts, with the switch of the
/// secondary catalog zones on.
fn boot(dir: tempfile::TempDir, now: i64) -> Running {
    let roots = roots(&dir);
    let live = Arc::new(Live::starting());
    let manager = config::secondary_catalogs_for_tests(
        ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live)),
    );
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let manager = Arc::new(manager);
    let shared = Arc::new(Shared {
        manager: Arc::downgrade(&manager),
        state_root: dir.path().join("state"),
        places: Places::default(),
        wall: Wall {
            paused: Some((wall_start(), tokio::time::Instant::now())),
        },
        incarnations: std::sync::Mutex::default(),
        stop: Stop::default(),
        hooks: Hooks::default(),
    });
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    let (asks, asking) = tokio::sync::mpsc::channel(crate::learned::ASKS);
    let (notifies, wake) = pipeline::Notifies::new();
    let ended = run(
        &live,
        Arc::clone(&shared),
        Asks::new(asking, Arc::clone(&tries)).with_notifies(wake),
        |_| resolver::UpstreamClient::new(),
    );
    Running {
        _dir: dir,
        manager,
        live,
        tries,
        ended,
        shared,
        asks,
        notifies: std::sync::Mutex::new(Some(notifies)),
        clock: AtomicUsize::new(usize::try_from(now - NOW + 90).unwrap()),
    }
}

/// A record of `owner` in the zone `apex` with `data`.
fn record(owner: &str, apex: &str, data: RData<'static>) -> Record<'static> {
    let owner = match owner {
        "@" => primary::name(apex),
        owner => primary::name(&format!("{owner}.{apex}")),
    };
    Record::new(owner, Class::IN, Ttl::new(0).unwrap(), data)
}

/// The records of the catalog zone `apex` after its SOA: the NS of `invalid.`, the version, a
/// member node at each label of `members` for each name, and `filler` TXT records below `ext`,
/// each of `strings` strings of 255 octets.
pub(super) fn catalog_records(
    apex: &str,
    members: &[(&str, &str)],
    (filler, strings): (usize, usize),
) -> Vec<Record<'static>> {
    let mut records = vec![
        record("@", apex, RData::Ns(primary::name("invalid"))),
        record("version", apex, txt(&[b"2"])),
    ];
    for (label, name) in members {
        let target: Name<'static> = primary::name(name);
        records.push(record(&format!("{label}.zones"), apex, RData::Ptr(target)));
    }
    let long = [b'x'; 255];
    let parts: Vec<&[u8]> = (0..strings).map(|_| &long[..]).collect();
    for at in 0..filler {
        records.push(record(&format!("e{at}.ext"), apex, txt(&parts)));
    }
    records
}

/// The TXT data of `strings`.
fn txt(strings: &[&[u8]]) -> RData<'static> {
    let mut bytes = Vec::new();
    for string in strings {
        bytes.push(u8::try_from(string.len()).unwrap());
        bytes.extend_from_slice(string);
    }
    RData::Txt(TxtData::new(&bytes).unwrap().into_owned())
}

/// The content of a zone of `records`, `per_message` records in each message.
pub(super) fn content(records: Vec<Record<'static>>, per_message: usize) -> Arc<Content> {
    Arc::new(Content {
        records,
        per_message,
        ixfr: None,
    })
}
