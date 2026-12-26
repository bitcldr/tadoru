use std::path::PathBuf;

use settings::revision_warnings::{WarningCode, unkeyed_revision_warnings};
use tadoru_core::UnixSeconds;

use crate::command::journal::updates::tests::note;
use crate::command::signing::guard::hooks::ZONES_COMPARED;
use crate::command::signing::guard::tests::{META, RECORDS, adopted, at, hold, signed_meta, start};
use crate::command::tests::{command, replace};
use crate::command::witness::tests::{NOW, offline};
use crate::command::{CommandError, ConfigManager, Payload};

const PLAIN: &str = "name = \"example.test\"\nkind = \"primary\"\n";
const LOW: &str = "low.example.test";
const LOW_META: &str = "zones/low/zone.toml";
const LOW_RECORDS: &str = "zones/low/records.zone";
const WORDS: &str = "does not fit a zone below it: zone low at low.example.test.";

const CUTS: [&str; 3] = [
    "",
    "low IN NS ns.example.\n",
    "low IN NS ns.example.\n\
     low IN DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000\n",
];

fn records(serial: u32, more: &str) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.example. admin.example. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS ns.example.\n{more}"
    )
}

/// The zone below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Low {
    Plain,
    /// Its name is held, so it was a signed zone.
    Held,
    /// A secondary.
    Copy,
}

impl Low {
    fn files(self) -> Vec<(&'static str, String)> {
        let kind = match self {
            Self::Copy => "kind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
            Self::Plain | Self::Held => "kind = \"primary\"\n",
        };
        let mut files = vec![(LOW_META, format!("name = \"{LOW}\"\n{kind}"))];
        if self != Self::Copy {
            files.push((LOW_RECORDS, records(1, "www IN A 192.0.2.8\n")));
        }
        files
    }

    /// Whether a signed zone with each of [`CUTS`] does not fit it.
    fn misfits(self) -> [bool; 3] {
        [true, false, self == Self::Plain]
    }
}

/// A server whose `example.test` has `cut`, with the zones of `low`.
fn server(meta: &str, cut: &str, low: Option<Low>) -> tempfile::TempDir {
    let mut files = vec![(RECORDS, records(1, cut))];
    files.extend(low.into_iter().flat_map(Low::files));
    let files: Vec<(&str, &str)> = files.iter().map(|(path, text)| (*path, &**text)).collect();
    adopted(meta, &files)
}

fn submit(manager: &ConfigManager, name: &str, payload: Payload) -> Result<(), CommandError> {
    let made = manager.submit(command(name, payload), UnixSeconds::new(NOW + 11));
    made.map(drop)
}

/// A change that brings a zone below a signed one which does not fit it is refused, whichever of the
/// two it changes. A held zone counts as a signed one. Each other change passes.
/// Breaks: only a touched signed zone is asked. An edit of the zone above asks nothing. A DS record
/// above a held zone counts as one for no signature. A copy is refused for a DS record.
#[test]
fn a_change_that_brings_a_misfit_is_refused_at_both_zones() {
    for low in [Low::Plain, Low::Held, Low::Copy] {
        for (cut, misfit) in CUTS.into_iter().zip(low.misfits()) {
            for change in ["the zone below comes", "the zone above changes"] {
                let what = format!("{low:?}, {cut:?}, {change}");
                let comes = change == "the zone below comes";
                let dir = match comes {
                    true => server(PLAIN, cut, None),
                    // Its NS records, as each kind of zone takes them.
                    false => server(PLAIN, CUTS[1], Some(low)),
                };
                hold(&dir, "example.test");
                if low == Low::Held {
                    hold(&dir, LOW);
                }
                let payload = match comes {
                    true => {
                        let files = low.files().into_iter();
                        let create = files.map(|(path, content)| Payload::CreateFile {
                            path: PathBuf::from(path),
                            content,
                        });
                        Payload::Batch(create.collect())
                    }
                    false => replace(RECORDS, &records(2, cut)),
                };
                let (manager, _live) = start(&dir);
                let before = manager.generations.current().unwrap();
                match submit(&manager, "change", payload) {
                    Ok(()) => assert!(!misfit, "{what}"),
                    Err(error) => {
                        let error = error.to_string();
                        assert!(misfit && error.contains(WORDS), "{what}: {error}");
                        assert!(error.contains(META), "{what}: {error}");
                        assert_eq!(manager.generations.current().unwrap(), before, "{what}");
                    }
                }
            }
        }
    }
}

/// The first table of a zone is refused where the zone does not fit one below it.
/// Break: the set of before is asked with the policies of the new one.
#[test]
fn a_zone_with_a_misfit_below_it_is_not_signed() {
    let _open = settings::open_signing_for_tests();
    for (cut, misfit) in CUTS.into_iter().zip(Low::Plain.misfits()) {
        let dir = server(PLAIN, cut, Some(Low::Plain));
        let (manager, _live) = start(&dir);
        let refused = submit(&manager, "sign", replace(META, &signed_meta())).unwrap_err();
        // This server has no keys, so no version comes in the other case.
        assert_eq!(refused.to_string().contains(WORDS), misfit, "{refused}");
    }
}

/// A misfit that is there already stops no start and no other change. The start serves the zone below
/// and says it in a warning. With the server stopped, a change of one of the two zones is refused,
/// because nothing says whether the misfit was there.
/// Breaks: each misfit is refused, so no change of the server passes. With no set that is served, no
/// misfit is refused.
#[test]
fn an_old_misfit_stops_no_other_change() {
    let _open = settings::open_signing_for_tests();
    let dir = server(&signed_meta(), "", Some(Low::Plain));
    let edit = |serial| replace(LOW_RECORDS, &records(serial, "www IN A 192.0.2.9\n"));
    let (manager, live) = start(&dir);
    assert_eq!(at(&live, "www.low.example.test"), "serves");
    let snapshot = live.snapshot();
    let warnings = unkeyed_revision_warnings(None, &snapshot);
    let below = |code: WarningCode| code == WarningCode::BelowSigned;
    assert_eq!(warnings.iter().filter(|one| below(one.code)).count(), 1);
    submit(&manager, "note", note()).unwrap();
    submit(&manager, "low", edit(2)).unwrap();
    drop((manager, live, snapshot));
    offline(&dir, NOW + 20, |manager| {
        let refused = submit(manager, "stopped", edit(3)).unwrap_err().to_string();
        assert!(refused.contains(WORDS), "{refused}");
        let lab = Payload::CreateFile {
            path: PathBuf::from("zones/lab/zone.toml"),
            content: String::from(
                "name = \"lab.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.1\"]\n",
            ),
        };
        submit(manager, "beside", lab).unwrap();
    });
}

const THIRD: &str = "zones/third/zone.toml";

/// `example.test` signed by a table, with `cut`, a third zone that has nothing to do with it, and `more`.
fn with_a_third(meta: &str, cut: &str, more: Vec<(&str, String)>) -> tempfile::TempDir {
    let mut files = vec![
        (RECORDS, records(1, cut)),
        (
            THIRD,
            String::from("name = \"third.test\"\nkind = \"primary\"\n"),
        ),
        ("zones/third/records.zone", records(1, "")),
    ];
    files.extend(more);
    let files: Vec<(&str, &str)> = files.iter().map(|(path, text)| (*path, &**text)).collect();
    adopted(meta, &files)
}

fn edit_of_the_third() -> Payload {
    replace(
        "zones/third/records.zone",
        &records(2, "www IN A 192.0.2.9\n"),
    )
}

/// A primary at `apex` with the id `id`, in `files`.
fn primary(id: &'static str, apex: &str) -> Vec<(&'static str, String)> {
    let [meta, zone]: [&'static str; 2] = match id {
        "low" => [LOW_META, LOW_RECORDS],
        _ => ["zones/mid/zone.toml", "zones/mid/records.zone"],
    };
    vec![
        (meta, format!("name = \"{apex}\"\nkind = \"primary\"\n")),
        (zone, records(1, "www IN A 192.0.2.8\n")),
    ]
}

/// A zone above that has no records in the set, or a withheld name between the two zones, brings no new
/// misfit, so a change of a third zone passes.
/// Breaks: the live set says that no such pair was there, for a zone above that is stopped, or for a
/// name that it only withholds. A zone above that the new set stops counts as one with no NS records.
#[test]
fn a_zone_that_is_stopped_brings_no_misfit() {
    let _open = settings::open_signing_for_tests();
    for case in ["held", "damaged", "withheld"] {
        let dir = match case {
            "held" => with_a_third(PLAIN, CUTS[2], Low::Plain.files()),
            "damaged" => with_a_third(&signed_meta(), CUTS[1], Low::Plain.files()),
            _ => with_a_third(&signed_meta(), "", primary("low", "low.mid.example.test")),
        };
        match case {
            "held" => hold(&dir, "example.test"),
            "withheld" => hold(&dir, "mid.example.test"),
            _ => {}
        }
        let (manager, _live) = start(&dir);
        if case == "damaged" {
            let place = dir.path().join("state/zones/example-test");
            std::fs::create_dir_all(&place).unwrap();
            std::fs::write(place.join("updates.jnl"), "no journal").unwrap();
        }
        submit(&manager, "note", note()).expect(case);
        submit(&manager, "third", edit_of_the_third()).expect(case);
    }
}

/// A zone between a signed zone and a zone below it answers for the zone below. Where it goes, the zone
/// below is a new one for the signed zone, also where only the files say what was there. A zone
/// between them that was turned off already answered for nothing.
/// Breaks: the files of the two zones alone are compared. A zone that is off counts as one between.
#[test]
fn a_zone_that_goes_from_between_brings_a_misfit() {
    let _open = settings::open_signing_for_tests();
    for (was_on, server_runs) in [(true, false), (true, true), (false, false)] {
        let what = format!("{was_on}, {server_runs}");
        let low = primary("low", "low.mid.example.test");
        let mut mid = primary("mid", "mid.example.test");
        let off = format!("enabled = false\n{}", mid[0].1);
        if !was_on {
            mid[0].1.clone_from(&off);
        }
        let meta = match server_runs {
            true => String::from(PLAIN),
            false => signed_meta(),
        };
        let dir = with_a_third(&meta, "", low.into_iter().chain(mid).collect());
        let change = match was_on {
            true => replace("zones/mid/zone.toml", &off),
            false => replace("zones/mid/zone.toml", &format!("# a note\n{off}")),
        };
        let made = match server_runs {
            true => {
                hold(&dir, "example.test");
                let (manager, _live) = start(&dir);
                submit(&manager, "mid", change)
            }
            false => {
                let mut made = Ok(());
                offline(&dir, NOW + 20, |manager| {
                    made = submit(manager, "mid", change)
                });
                made
            }
        };
        match was_on {
            true => {
                let refused = made.unwrap_err().to_string();
                assert!(
                    refused.contains("zone low at low.mid.example.test."),
                    "{what}: {refused}"
                );
            }
            false => made.expect(&what),
        }
    }
}

/// With the server stopped, an old misfit of a secondary stops no change of a third zone.
/// Break: the records of a secondary, which no generation holds, count as changed.
#[test]
fn an_old_misfit_of_a_secondary_stops_no_change_of_another_zone() {
    let _open = settings::open_signing_for_tests();
    let dir = with_a_third(&signed_meta(), "", Low::Copy.files());
    offline(&dir, NOW + 20, |manager| {
        submit(manager, "third", edit_of_the_third()).unwrap();
    });
}

/// Two old misfits below one zone ask the files of the zones one time, as one does.
/// Break: each old pair reads the files of all zones.
#[test]
fn two_old_misfits_compare_the_files_once() {
    let _open = settings::open_signing_for_tests();
    let compared = |more: Vec<(&'static str, String)>| {
        let dir = with_a_third(&signed_meta(), "", more);
        offline(&dir, NOW + 20, |manager| {
            ZONES_COMPARED.set(0);
            submit(manager, "third", edit_of_the_third()).unwrap();
        });
        ZONES_COMPARED.get()
    };
    let one = primary("low", LOW);
    let two = one
        .iter()
        .cloned()
        .chain(primary("mid", "mid.example.test"));
    let (one, two) = (compared(one.clone()), compared(two.collect()));
    assert!(one > 0);
    assert_eq!(one, two);
}

/// A held zone answers nothing and has no records in the set that is served, so it gives no warning,
/// though its NS records are there.
/// Break: the NS records of a stopped zone count as missing.
#[test]
fn a_held_zone_gives_no_warning_for_the_zone_below() {
    let _open = settings::open_signing_for_tests();
    for is_held in [true, false] {
        let dir = server(&signed_meta(), CUTS[usize::from(is_held)], Some(Low::Plain));
        if is_held {
            hold(&dir, "example.test");
        }
        let (_manager, live) = start(&dir);
        let warnings = unkeyed_revision_warnings(None, &live.snapshot());
        let below = warnings
            .iter()
            .filter(|one| one.code == WarningCode::BelowSigned);
        assert_eq!(below.count(), usize::from(!is_held), "{is_held}");
    }
}
