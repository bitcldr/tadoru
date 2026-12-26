//! The ZONEMD verification of the copy of a secondary at a start: a copy marked `verified` that the
//! disk changed goes aside and the zone starts with no copy; a copy that no build verified and that
//! fails serves, doubted, with its warning; the three values of `zonemd`; the metrics of the start;
//! each step of the move aside that fails, a start after a crash in it, and a read that panics.

use zone::copy::{Copy, CopyMark, VerificationOutcome};
use zone::zonemd::{HashAlgorithm, Scheme};
use zone_store::secondary_copies::{checked_path, damaged_path, path};

use super::copies::*;
use super::*;

/// The copy of `copy.test` at serial 5 that holds `lines`, and a ZONEMD record at its apex by
/// SIMPLE and `algorithm`, whose digest matches the records where `good`, and else has one octet
/// changed.
pub(super) fn digested(lines: &str, algorithm: HashAlgorithm, good: bool) -> Copy {
    let plain = copy_of(5, lines);
    let mut digest = zone::zonemd::simple_digest(&copy_apex(), plain.received(), algorithm);
    if !good {
        digest[0] ^= 1;
    }
    let hex: String = digest.iter().map(|octet| format!("{octet:02x}")).collect();
    copy_of(
        5,
        &format!(
            "{lines}copy.test. 300 IN ZONEMD 5 1 {} {hex}\n",
            algorithm.value()
        ),
    )
}

const WWW: &str = "www.copy.test. 300 IN A 192.0.2.9\n";

pub(super) fn verified(algorithm: HashAlgorithm) -> CopyMark {
    CopyMark::Verified {
        scheme: Scheme::Simple,
        algorithm,
    }
}

/// Put `copy` in place for `copy.test` in the state root of `dir` with the mark `mark`, loaded at
/// `NOW + 200` with the deadline of a week, and where `checked`, the check of its serial at
/// `NOW + 250` in the text that a load writes.
fn put(dir: &tempfile::TempDir, copy: &Copy, mark: CopyMark, checked: bool) {
    let state_root = state_root(dir);
    copy_left_marked(&state_root, &copy_id(), copy, NOW + 200, mark);
    if checked {
        let time = file_io::moment::to_datetime;
        let check = format!(
            "form = 1\nserial = 5\nchecked = {}\nexpires = {}\nfrom = \"{}\"\n",
            time(at(NOW + 250)),
            time(at(NOW + 250 + i64::from(WEEK))),
            primary(),
        );
        std::fs::write(checked_path(&state_root, &copy_id()), check).unwrap();
    }
}

/// The secondary `copy.test` with no copy, its `zone.toml` with `lines` after its primary, and no
/// server running.
fn secondary_with(lines: &str) -> tempfile::TempDir {
    let (dir, manager, _live) = secondary();
    drop(manager);
    if !lines.is_empty() {
        let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
        writer.recover(UnixSeconds::new(NOW + 150)).unwrap();
        generation(
            &writer,
            "zonemd",
            meta_with(&format!(
                "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\n{lines}"
            )),
            NOW + 150,
        );
    }
    dir
}

/// A start over `dir` at `now`, and the lines of warning and above that it logged, with the colours
/// of the terminal taken out.
fn logged_start(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>, String) {
    let mut started = None;
    let logs = crate::testing::logged(|| started = Some(start(dir, now)));
    let (manager, live) = started.unwrap();
    (manager, live, plain(&logs))
}

/// `text` with each escape of the colours of a terminal taken out.
fn plain(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(char) = chars.next() {
        match char {
            '\u{1b}' => {
                for end in chars.by_ref() {
                    if end == 'm' {
                        break;
                    }
                }
            }
            char => out.push(char),
        }
    }
    out
}

const DAMAGED_LINE: &str = "the saved copy of a zone fails its ZONEMD verification";
const DOUBTED_LINE: &str = "a saved copy of a zone that no build verified fails its ZONEMD";

/// Whether `live` holds `copy.test` with no copy, and `manager` holds no copy of it.
fn starts_unloaded(manager: &ConfigManager, live: &Live) {
    assert_eq!(
        stop_in(live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    assert!(manager.zones().held_copy(&copy_id()).is_none());
}

/// A copy marked `verified 1 1` serves at a start where it verifies. With one record changed on
/// the disk, the next start moves it to `secondary.zone.damaged` with its check deleted, the zone
/// starts with no copy, the book holds none, and the warning names the file, both pairs and the
/// reason. Break: no verification at a start, or a verified copy that fails taken as unmarked,
/// which serves it.
#[test]
fn a_verified_copy_with_one_record_changed_goes_aside_and_starts_unloaded() {
    let dir = secondary_with("");
    put(
        &dir,
        &digested(WWW, HashAlgorithm::Sha384, true),
        verified(HashAlgorithm::Sha384),
        true,
    );
    let (manager, live, logs) = logged_start(&dir, NOW + 300);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    let start = held.start().unwrap();
    assert!(!start.doubted());
    assert_eq!(start.marked(), Some(settings::zones::ZonemdPolicy::Verify));
    assert_eq!(
        start.reported().unwrap().outcome,
        VerificationOutcome::Verified
    );
    assert!(!logs.contains("ZONEMD"), "{logs}");
    drop(manager);

    let state_root = state_root(&dir);
    let file = path(&state_root, &copy_id());
    let changed = std::fs::read_to_string(&file)
        .unwrap()
        .replace("192.0.2.9", "192.0.2.10");
    std::fs::write(&file, &changed).unwrap();
    let (manager, live, logs) = logged_start(&dir, NOW + 400);
    starts_unloaded(&manager, &live);
    assert!(!file.exists());
    assert!(!checked_path(&state_root, &copy_id()).exists());
    assert_eq!(
        std::fs::read_to_string(damaged_path(&state_root, &copy_id())).unwrap(),
        changed
    );
    let line = logs
        .lines()
        .find(|line| line.contains(DAMAGED_LINE))
        .unwrap_or_else(|| panic!("{logs}"));
    for field in [
        "zone=copy-test",
        "expected=1/1",
        "observed=1/1",
        "reason=digest",
        "moved_aside=true",
    ] {
        assert!(line.contains(field), "{field}: {line}");
    }
    assert!(line.contains(&file.display().to_string()), "{line}");
    assert!(!logs.contains(DOUBTED_LINE), "{logs}");
}

/// A copy marked `verified` whose ZONEMD record was taken out, and one that verifies by another
/// pair than its mark, go aside too. Break: only a failed digest taken as damage.
#[test]
fn a_verified_copy_with_no_zonemd_or_another_pair_goes_aside() {
    for (copy, observed, reason) in [
        (copy_of(5, WWW), "observed=none", "reason=absent"),
        (
            digested(WWW, HashAlgorithm::Sha512, true),
            "observed=1/2",
            "reason=verified",
        ),
    ] {
        let dir = secondary_with("");
        put(&dir, &copy, verified(HashAlgorithm::Sha384), false);
        let (manager, live, logs) = logged_start(&dir, NOW + 300);
        starts_unloaded(&manager, &live);
        assert!(damaged_path(&state_root(&dir), &copy_id()).exists());
        let line = logs
            .lines()
            .find(|line| line.contains(DAMAGED_LINE))
            .unwrap_or_else(|| panic!("{logs}"));
        for field in ["expected=1/1", observed, reason] {
            assert!(line.contains(field), "{field}: {line}");
        }
    }
}

/// A copy with a wrong digest that no build verified, with no mark (form 1) or the mark `off`,
/// serves at a start: the start doubts it, so the refresh task tries the zone at once, the file is
/// as it was to the octet, nothing goes aside, and the warning names the mark and the reason.
/// Break: a doubt that stops the zone, moves the copy aside or writes it again.
#[test]
fn a_copy_that_no_build_verified_and_fails_serves_and_is_doubted() {
    for (mark, word) in [(None, "mark=none"), (Some(CopyMark::Off), "mark=off")] {
        let dir = secondary_with("");
        put(
            &dir,
            &digested(WWW, HashAlgorithm::Sha384, false),
            CopyMark::Off,
            false,
        );
        let file = path(&state_root(&dir), &copy_id());
        if mark.is_none() {
            let text = std::fs::read_to_string(&file).unwrap();
            let form_1 = text
                .replacen("form 2\n", "form 1\n", 1)
                .replacen(";zonemd=off\n", "", 1);
            assert_ne!(form_1, text);
            std::fs::write(&file, form_1).unwrap();
        }
        let before = std::fs::read(&file).unwrap();
        let (manager, live, logs) = logged_start(&dir, NOW + 300);
        assert_eq!(standing(&manager, &live).0, Some((5, None)), "{word}");
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        let start = held.start().unwrap();
        assert!(start.doubted(), "{word}");
        assert_eq!(start.marked(), None);
        assert_eq!(
            start.reported().unwrap().outcome,
            VerificationOutcome::Refused { reason: "digest" }
        );
        assert_eq!(std::fs::read(&file).unwrap(), before);
        assert!(!damaged_path(&state_root(&dir), &copy_id()).exists());
        let line = logs
            .lines()
            .find(|line| line.contains(DOUBTED_LINE))
            .unwrap_or_else(|| panic!("{logs}"));
        for field in ["zone=copy-test", word, "reason=digest"] {
            assert!(line.contains(field), "{field}: {line}");
        }
        assert!(!logs.contains(DAMAGED_LINE), "{logs}");
    }
}

/// Under `require`, a copy marked `absent` serves and is doubted, with the reason `absent`. The
/// control: under `verify` the same copy serves, is not doubted, holds its mark under `verify`,
/// and logs no warning. Break: `require` judged as `verify` at a start.
#[test]
fn under_require_a_copy_marked_absent_serves_and_is_doubted() {
    for (lines, doubted) in [("zonemd = \"require\"\n", true), ("", false)] {
        let dir = secondary_with(lines);
        put(&dir, &copy_of(5, WWW), CopyMark::Absent, false);
        let (manager, live, logs) = logged_start(&dir, NOW + 300);
        assert_eq!(standing(&manager, &live).0, Some((5, None)), "{lines}");
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        let start = held.start().unwrap();
        assert_eq!(start.doubted(), doubted, "{lines}");
        match doubted {
            true => {
                assert_eq!(start.policy(), settings::zones::ZonemdPolicy::Require);
                assert_eq!(start.marked(), None);
                let line = logs
                    .lines()
                    .find(|line| line.contains(DOUBTED_LINE))
                    .unwrap_or_else(|| panic!("{logs}"));
                assert!(line.contains("mark=absent"), "{line}");
                assert!(line.contains("reason=absent"), "{line}");
            }
            false => {
                assert_eq!(start.marked(), Some(settings::zones::ZonemdPolicy::Verify));
                assert!(!logs.contains("ZONEMD"), "{logs}");
            }
        }
    }
}

/// A copy with no ZONEMD, marked `off` by a load under `off`, loads under `verify` with no warning
/// and the report `absent`. Its mark is not the one that `verify` gives, so it holds no value of
/// its mark, and its first try is full, which marks it again. The copy marked `absent` is the
/// control of the test of `require`. Break: `Absent` taken as a failure at a start, or a stale mark
/// taken as the mark of the value in force.
#[test]
fn a_copy_with_no_zonemd_loads_with_no_warning() {
    let dir = secondary_with("");
    put(&dir, &copy_of(5, WWW), CopyMark::Off, false);
    let (manager, live, logs) = logged_start(&dir, NOW + 300);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    let start = held.start().unwrap();
    assert!(!start.doubted());
    assert_eq!(
        start.marked(),
        None,
        "the mark off is not what verify gives"
    );
    assert_eq!(
        start.reported().unwrap().outcome,
        VerificationOutcome::Absent
    );
    assert!(!logs.contains("ZONEMD"), "{logs}");
}

/// Under `off`, the start verifies nothing: a copy marked `verified` with a wrong digest serves,
/// with no report, no warning and no metric, and nothing goes aside. Break: a verification under
/// `off`.
#[test]
fn under_off_a_changed_verified_copy_serves_with_no_verification() {
    let dir = secondary_with("zonemd = \"off\"\n");
    put(
        &dir,
        &digested(WWW, HashAlgorithm::Sha384, false),
        verified(HashAlgorithm::Sha384),
        false,
    );
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let (manager, live, logs) =
        metrics::with_local_recorder(&recorder, || logged_start(&dir, NOW + 300));
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    let start = held.start().unwrap();
    assert_eq!(start.policy(), settings::zones::ZonemdPolicy::Off);
    assert!(start.reported().is_none());
    assert!(!start.doubted());
    assert_eq!(start.marked(), None);
    assert!(!logs.contains("ZONEMD"), "{logs}");
    assert!(
        !handle.render().contains("dns_zonemd"),
        "{}",
        handle.render()
    );
    assert!(!damaged_path(&state_root(&dir), &copy_id()).exists());
}

/// The copy of the secondary `zm{n}-test` at `zm{n}.test`, at serial 5, with a ZONEMD record by
/// SIMPLE and SHA-384 whose digest matches its records where `good`.
fn digested_zm(n: usize, good: bool) -> Copy {
    let apex_text = format!("zm{n}.test.");
    let id = zone::ZoneId::new(&format!("zm{n}-test")).unwrap();
    let apex = dns_proto::Name::from_text(&apex_text).unwrap();
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial=5\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         {apex_text} 300 IN SOA ns.{apex_text} admin.{apex_text} 5 3600 600 604800 300\n\
         {apex_text} 300 IN NS ns.{apex_text}\nns.{apex_text} 300 IN A 192.0.2.6\n"
    );
    let plain = Copy::read(id.clone(), apex.clone(), &text).unwrap().1;
    let mut digest = zone::zonemd::simple_digest(&apex, plain.received(), HashAlgorithm::Sha384);
    if !good {
        digest[0] ^= 1;
    }
    let hex: String = digest.iter().map(|octet| format!("{octet:02x}")).collect();
    let text = format!("{text}{apex_text} 300 IN ZONEMD 5 1 1 {hex}\n");
    Copy::read(id, apex, &text).unwrap().1
}

/// The secondaries of the test of the counts, beside `copy.test`, which holds no copy.
const ZM: usize = 6;

/// One start over six saved copies with three workers, the thread of the start among them, counts
/// each verification once by its outcome, a refusal by its reason, and its time, and logs the
/// warning of each doubted copy in the order of the ids. The calling thread holds its first read
/// until a spawned thread verified a saved copy, so a verification runs on a spawned thread for
/// certain, also where a spawned thread takes `copy.test`, which holds no copy. The copies are
/// unmarked: the even ones verify, the odd ones fail their digest and are doubted. Break: a
/// verification counted or logged on a thread of the start, which the recorder and the log of the
/// thread of the test never see, or counted twice.
#[test]
fn the_start_counts_each_verification() {
    use crate::command::copies::hooks::{hold_the_caller_until_a_spawn_verifies, set_workers};
    let dir = secondary_with("");
    let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
    writer.recover(UnixSeconds::new(NOW + 150)).unwrap();
    let files = (1..=ZM)
        .map(|n| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/zm{n}-test/zone.toml")),
            content: format!(
                "name = \"zm{n}.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n"
            ),
        })
        .collect();
    generation(&writer, "counts", Payload::Batch(files), NOW + 150);
    drop(writer);
    let state_root = state_root(&dir);
    let good = |n: usize| n.is_multiple_of(2);
    for n in 1..=ZM {
        let id = zone::ZoneId::new(&format!("zm{n}-test")).unwrap();
        copy_left_marked(
            &state_root,
            &id,
            &digested_zm(n, good(n)),
            NOW + 200,
            CopyMark::Off,
        );
    }
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    set_workers(Some(3));
    hold_the_caller_until_a_spawn_verifies(&state_root);
    let (manager, live, logs) =
        metrics::with_local_recorder(&recorder, || logged_start(&dir, NOW + 300));
    set_workers(None);
    let (verified, refused) = (ZM / 2, ZM - ZM / 2);
    let text = handle.render();
    for (line, value) in [
        (
            r#"dns_zonemd_verifications_total{outcome="verified"}"#,
            verified,
        ),
        (
            r#"dns_zonemd_verifications_total{outcome="refused"}"#,
            refused,
        ),
        (r#"dns_zonemd_refusals_total{reason="digest"}"#, refused),
        ("dns_zonemd_verification_seconds_count", ZM),
    ] {
        assert!(
            text.contains(&format!("{line} {value}\n")),
            "{line}: {text}"
        );
    }
    let mut at = 0;
    for n in 1..=ZM {
        let zone = format!("zone=zm{n}-test ");
        let place = logs
            .lines()
            .position(|line| line.contains(DOUBTED_LINE) && line.contains(&zone));
        match good(n) {
            true => assert_eq!(place, None, "{zone}: {logs}"),
            false => {
                let place = place.unwrap_or_else(|| panic!("{zone}: {logs}"));
                assert!(place >= at, "{zone} out of the order of the ids: {logs}");
                at = place;
            }
        }
        let id = zone::ZoneId::new(&format!("zm{n}-test")).unwrap();
        assert!(manager.zones().held_copy(&id).is_some(), "{id}");
        assert_eq!(stop_in(&live, id.as_str()), Some(None), "{id}");
    }
    assert_eq!(
        logs.lines()
            .filter(|line| line.contains(DOUBTED_LINE))
            .count(),
        refused,
        "{logs}"
    );
}

/// An older `secondary.zone.damaged` gives way to the copy that a start moves aside now. Break: a
/// move that keeps the older file, or that fails over it.
#[test]
fn a_damaged_copy_replaces_an_older_damaged_file() {
    let dir = secondary_with("");
    put(
        &dir,
        &digested(WWW, HashAlgorithm::Sha384, false),
        verified(HashAlgorithm::Sha384),
        false,
    );
    let state_root = state_root(&dir);
    let damaged = damaged_path(&state_root, &copy_id());
    std::fs::write(&damaged, "an older damaged copy\n").unwrap();
    let text = std::fs::read_to_string(path(&state_root, &copy_id())).unwrap();
    let (manager, live) = start(&dir, NOW + 300);
    starts_unloaded(&manager, &live);
    assert_eq!(std::fs::read_to_string(&damaged).unwrap(), text);
}

/// Each step of the move aside that fails, on its own: the deletion of the check, the rename and
/// the sync after it. Each leaves the zone with no copy and the book with none, so the damaged
/// copy never serves; the copy stands where the step left it. After the failed rename, which comes
/// after the deletion of the check, as a crash there leaves it, the next start verifies the copy
/// again, finds it damaged again, and moves it. Break: a copy that serves once its move aside
/// failed, or a start that takes `moved_aside = false` as a copy left in place.
#[cfg(debug_assertions)]
#[test]
fn a_move_aside_that_fails_at_any_step_keeps_the_zone_unloaded() {
    use zone_store::secondary_copies::{AsideStep, fail_next_set_aside_at};
    for step in [AsideStep::Check, AsideStep::Rename, AsideStep::Sync] {
        let dir = secondary_with("");
        put(
            &dir,
            &digested(WWW, HashAlgorithm::Sha384, false),
            verified(HashAlgorithm::Sha384),
            true,
        );
        let state_root = state_root(&dir);
        let (file, check, damaged) = (
            path(&state_root, &copy_id()),
            checked_path(&state_root, &copy_id()),
            damaged_path(&state_root, &copy_id()),
        );
        fail_next_set_aside_at(step);
        let (manager, live, logs) = logged_start(&dir, NOW + 300);
        starts_unloaded(&manager, &live);
        let line = logs
            .lines()
            .find(|line| line.contains(DAMAGED_LINE))
            .unwrap_or_else(|| panic!("{logs}"));
        assert!(line.contains("moved_aside=false"), "{step:?}: {line}");
        assert!(logs.contains("could not be moved aside"), "{logs}");
        let stands = (file.exists(), check.exists(), damaged.exists());
        let expected = match step {
            AsideStep::Check => (true, true, false),
            AsideStep::Rename => (true, false, false),
            AsideStep::Sync => (false, false, true),
        };
        assert_eq!(stands, expected, "{step:?}");
        if step == AsideStep::Rename {
            drop(manager);
            let (manager, live, logs) = logged_start(&dir, NOW + 400);
            starts_unloaded(&manager, &live);
            assert!(logs.contains("moved_aside=true"), "{logs}");
            assert_eq!((file.exists(), damaged.exists()), (false, true));
        }
    }
}

/// A read of a copy that panics stops the start before its publish, so nothing serves. Break: a
/// panic of a job taken as a zone with no copy, which publishes the set without it.
#[test]
fn a_read_that_panics_stops_the_start_before_its_publish() {
    let dir = secondary_with("");
    put(
        &dir,
        &digested(WWW, HashAlgorithm::Sha384, true),
        verified(HashAlgorithm::Sha384),
        false,
    );
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW + 300))
        .unwrap();
    manager.recover(UnixSeconds::new(NOW + 300)).unwrap();
    crate::command::copies::hooks::panic_next_read(&state_root(&dir));
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        replay(&manager, &live, true)
    }));
    assert!(ended.is_err());
    assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
}

/// A start says of a saved copy that nothing checked it where its header has the mark `off`, and
/// with no other mark, though its digest matches now. No start says that DNSSEC proved it. Break:
/// the mark of the header not read, or another mark compared.
#[test]
fn a_start_reads_from_the_mark_that_nothing_checked_the_copy() {
    let algorithm = HashAlgorithm::Sha384;
    let verified = CopyMark::Verified {
        scheme: Scheme::Simple,
        algorithm,
    };
    let good = || digested(WWW, algorithm, true);
    for (copy, mark, unverified) in [
        (good(), CopyMark::Off, true),
        (good(), verified, false),
        (copy_of(5, WWW), CopyMark::Absent, false),
    ] {
        let dir = secondary_with("");
        put(&dir, &copy, mark, false);
        let (manager, live) = start(&dir, NOW + 300);
        assert_eq!(standing(&manager, &live).0, Some((5, None)), "{mark:?}");
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        assert_eq!(held.stamp().unverified(), unverified, "{mark:?}");
        assert!(!held.stamp().authenticated(), "{mark:?}");
    }
}
