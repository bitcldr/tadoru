//! How much memory a run that signs a large zone holds.
//!
//! How a case is measured is in `tests/support/peak.rs`. The key here gives a signature of 512
//! octets, as an RSA key of 4,096 bits does, and computes nothing. Linux with glibc only, because
//! `/proc` and the threshold of `malloc` are.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/peak.rs"]
mod peak;
use peak::{
    can_measure, child_step, control_reaches, in_a_child, note, peak_of, report, status_field,
};

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dns_proto::{Algorithm, Dnskey, DnskeyFlags, Name, Serial};
use zone::sign::{
    Base, Covered, Draft, Judged, Limit, NoSignature, Reuse, SignatureDays, SigningRules, Version,
    ZoneKey,
};
use zone::signed_file::Denial;
use zone::{ContentDigest, RowState, Witnessed, Zone, ZoneId};

const SIGNATURE: usize = 512;

const FREE: Limit<'static> = Limit {
    signatures: usize::MAX,
    octets: usize::MAX,
    stop: &|| false,
};

struct Key(Dnskey<'static>);

impl ZoneKey for Key {
    fn dnskey(&self) -> &Dnskey<'static> {
        &self.0
    }

    fn signs(&self, _: Covered) -> bool {
        true
    }

    fn sign(&self, octets: &[u8]) -> Result<Vec<u8>, NoSignature> {
        let last = octets.last().copied().unwrap_or_default();
        Ok(vec![last; SIGNATURE])
    }

    fn made(&self, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

fn keys(count: u8) -> Vec<Key> {
    (0..count)
        .map(|number| {
            let algorithm = Algorithm::RSASHA256;
            let public = vec![number; SIGNATURE + 4];
            let flags = DnskeyFlags::new(257);
            Key(Dnskey::new(flags, Dnskey::PROTOCOL, algorithm, public))
        })
        .collect()
}

/// What a case signs with, and the names of its zone.
struct Case {
    keys: Vec<Key>,
    denial: Denial,
    /// Whether each name has two empty names of its own above it.
    deep: bool,
}

impl Case {
    /// The case of `kind`: `nsec`, `nsec3`, or `deep`, which has NSEC3 too.
    fn new(count: u8, kind: &str) -> Self {
        let denial = match kind {
            "nsec" => Denial::Nsec,
            _ => Denial::Nsec3,
        };
        Self {
            keys: keys(count),
            denial,
            deep: kind == "deep",
        }
    }
}

/// A zone with `names` names of about 150 octets with one address each, and `apex` TXT records at
/// its apex.
fn source(names: usize, apex: usize, deep: bool) -> Arc<Zone> {
    let (one, other) = ("a".repeat(60), "b".repeat(60));
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    );
    for number in 0..apex {
        text += &format!("@ IN TXT \"{number}\"\n");
    }
    for number in 0..names {
        text += &match deep {
            false => format!("h{number}.{one}.{other} IN A 192.0.2.1\n"),
            true => format!("{one}.{other}.h{number} IN A 192.0.2.1\n"),
        };
    }
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, Name::from_text("example.test").unwrap(), &text).unwrap())
}

fn draft(source: &Arc<Zone>, reuse: Reuse<'_>, case: &Case) -> Draft {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let rules = SigningRules {
        days: SignatureDays::new(30).unwrap(),
        denial: case.denial,
    };
    Draft::of(source.clone(), reuse, rules, &case.keys, now, &FREE).unwrap()
}

fn finish(draft: Draft, base: Base, n: u32, case: &Case) -> Version {
    match draft.judge(base, &case.keys, &FREE).unwrap() {
        Judged::Changed(changed) => changed.finish(Serial::new(n), &case.keys, &FREE).unwrap(),
        Judged::Same(_) => panic!("the version is the same"),
    }
}

/// One step in this child, `<names>:<apex>:<keys>:<kind>:<step>`.
fn ran_as_child() -> bool {
    let Some((step, _)) = child_step() else {
        return false;
    };
    let parts: Vec<&str> = step.split(':').collect();
    let read = |at: usize| parts[at].parse::<usize>().unwrap();
    let (names, apex) = (read(0), read(1));
    let case = Case::new(u8::try_from(read(2)).unwrap(), parts[3]);
    let source = source(names, apex, case.deep);
    match parts[4] {
        "one draft" => report(peak_of(|| {
            let draft = draft(&source, Reuse::Nothing, &case);
            assert!(draft.work().signatures >= names * case.keys.len());
        })),
        "two drafts" => report(peak_of(|| {
            let drafts = [(); 2].map(|()| draft(&source, Reuse::Nothing, &case));
            assert_eq!(drafts[0].work(), drafts[1].work());
        })),
        stage => report(stages(stage, &source, names, apex, &case)),
    }
    true
}

/// The whole resident memory at the peak of `stage`, with a live version and the draft of a first
/// round there. The new source has one name more, so the run is a second round.
fn stages(
    stage: &str,
    source: &Arc<Zone>,
    names: usize,
    apex: usize,
    case: &Case,
) -> Result<u64, String> {
    let whole = |step: &mut dyn FnMut()| {
        peak_of(step)?;
        status_field("VmHWM:")
    };
    if stage == "source" {
        return whole(&mut || {});
    }
    let first = draft(source, Reuse::Nothing, case);
    let served = Arc::new(finish(first, Base::default(), 1, case).into_zone());
    if stage == "live" {
        return whole(&mut || {});
    }
    let before = draft(source, Reuse::Signed(&served), case);
    let next = self::source(names + 1, apex, case.deep);
    let one = Serial::new(1);
    let row = Witnessed::new(one, one, None, ContentDigest::VERSION, RowState::Served).unwrap();
    let base = Base {
        served: Some(served.clone()),
        row: Some(row),
    };
    let mut second = None;
    let of = whole(&mut || second = Some(draft(&next, Reuse::Draft(&before), case)))?;
    let mut version = None;
    let signed = whole(&mut || {
        version = second
            .take()
            .map(|second| finish(second, base.clone(), 2, case));
    })?;
    let version = version.unwrap();
    // The record of the chain before each new name is another one, and two of three new names can
    // stand one after the other.
    let gone = (before.work().kept - version.work().kept) / case.keys.len();
    assert!(
        (1..=if case.deep { 3 } else { 1 }).contains(&gone),
        "{gone}"
    );
    let digest = whole(&mut || assert_ne!(version.zone().digest(), served.digest()))?;
    match stage {
        "of" => Ok(of),
        "finish" => Ok(signed),
        "digest" => Ok(digest),
        _ => panic!("no stage {stage}"),
    }
}

/// A draft of 5,000 sets with their chain, by two keys, holds each record once: less than one and a
/// half times the octets of its records. The control, two drafts, reaches twice the octets.
#[test]
fn a_draft_holds_each_signature_once() {
    const TEST: &str = "a_draft_holds_each_signature_once";
    if ran_as_child() || !can_measure() {
        return;
    }
    let directory = std::env::temp_dir();
    // The record, its owner, the name of the signer and the signature. Then an NSEC record, its
    // owner, the next name and the types, and the key of each owner in the map and its place there.
    let overlay = 20_000 * (136 + 150 + 14 + SIGNATURE as u64)
        + 5_000 * (136 + 150 + 150 + 8)
        + 5_000 * (150 + 48);
    let Some(control) = in_a_child(TEST, "5000:0:2:nsec:two drafts", &directory) else {
        return;
    };
    let Some(reaches) = control_reaches(control, 2 * overlay) else {
        return;
    };
    assert!(
        reaches,
        "two drafts of {overlay} octets raised the peak by {control}, so the measure does not \
         see them{}",
        note()
    );
    let Some(peak) = in_a_child(TEST, "5000:0:2:nsec:one draft", &directory) else {
        return;
    };
    assert!(
        peak < overlay * 3 / 2,
        "a draft of {overlay} octets held {peak}{}",
        note()
    );
}

/// The whole memory of a process at each stage of a second round, for the largest zone. Its
/// children run as the case above, because the harness starts a child without `--ignored`. Run by
/// hand: `cargo test -p zone --release --test sign_memory -- --ignored --nocapture`.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_stages_of_a_second_round() {
    const TEST: &str = "a_draft_holds_each_signature_once";
    if ran_as_child() || !can_measure() {
        return;
    }
    for (keys, kind) in [
        (1, "nsec"),
        (2, "nsec"),
        (1, "nsec3"),
        (2, "nsec3"),
        (1, "deep"),
    ] {
        for stage in ["source", "live", "of", "finish", "digest"] {
            let step = format!("89990:10000:{keys}:{kind}:{stage}");
            if let Some(peak) = in_a_child(TEST, &step, &std::env::temp_dir()) {
                println!("MEASURE {step} {} MB", peak / 1_000_000);
            }
        }
    }
}
