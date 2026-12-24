//! The tests of the parts of the archive that need no server.

use config::known_files::{KnownFile, KnownFiles, Unread};
use serde_json::{Value, json};
use settings::shareable::StandIns;

use super::*;

/// The build of a kernel can name the machine or hold an address, so only the three numbers of the
/// version go out. Breaks: the whole text kept, every digit and dot kept.
#[test]
fn a_kernel_shows_its_version_alone() {
    let kernel = versions::kernel_of;
    assert_eq!(
        kernel("6.12.120-marker-host.x86_64\n").as_deref(),
        Some("6.12.120")
    );
    for suffixed in [
        "6.12.120.192.0.2.12",
        "6.12.120+192.0.2.12",
        "6.12.120-192.0.2.12",
        "6.12.120",
    ] {
        assert_eq!(kernel(suffixed).as_deref(), Some("6.12.120"), "{suffixed}");
    }
    assert_eq!(kernel("6.12-192.0.2").as_deref(), Some("6.12"));
    assert_eq!(kernel("6.12.").as_deref(), Some("6.12"));
    assert_eq!(kernel("6.12").as_deref(), Some("6.12"));
    assert_eq!(kernel("marker-6.12"), None);
    assert_eq!(kernel(""), None);
}

/// Break: the figure given in the unit of the file.
#[test]
fn the_memory_is_in_bytes() {
    let memory = versions::memory_of;
    assert_eq!(
        memory("MemFree: 1 kB\nMemTotal:       2048 kB\n"),
        Some(2_097_152)
    );
    assert_eq!(memory("MemTotal: 2048\n"), None);
    assert_eq!(memory("MemTotal: 99999999999999999999 kB\n"), None);
    assert_eq!(memory(""), None);
}

/// A list of the file stays under its bound, as the bytes that the file holds, and the manifest says
/// how many entries did not fit, with those that somebody left out before. Breaks: no bound, the count left out, the indent not counted.
#[test]
fn a_long_list_is_cut_and_counted() {
    let entries: Vec<Value> = (0..200).map(|n| json!({"file": "zone", "n": n})).collect();
    let room = 2_000;
    let mut missing = Vec::new();
    let (kept, left_out) =
        configuration::fitted("settings", entries.clone(), room, 3, &mut missing);
    assert!(!kept.is_empty() && kept.len() < 200, "{}", kept.len());
    assert_eq!(kept, entries[..kept.len()]);
    assert_eq!(left_out, 203 - kept.len());
    let written = |list: &[Value]| {
        let whole = json(&json!({"settings": {"files": list}})).unwrap();
        let empty = json(&json!({"settings": {"files": []}})).unwrap();
        whole.len() - empty.len()
    };
    assert!(written(&kept) <= room + 8, "{}", written(&kept));
    assert_eq!(
        missing,
        [Missing {
            part: "settings",
            why: "too_large",
            left_out: Some(left_out),
        }]
    );

    let mut missing = Vec::new();
    let (all, _) = configuration::fitted("settings", entries.clone(), 1 << 20, 0, &mut missing);
    assert_eq!(all, entries);
    assert_eq!(missing, []);
}

/// The person reads this text before the archive goes out, so it stays short, and it says what the
/// check cannot see.
#[test]
fn the_readme_says_what_to_know() {
    assert!(README.len() <= 4096, "{}", README.len());
    let one_line = README.split_whitespace().collect::<Vec<_>>().join(" ");
    for text in [
        "READ IT BEFORE YOU SHARE IT",
        "The check reads one file at a time, so it misses a conflict between two files",
        "the saved revision: the one that a pointer on the disk names",
        "whether a connect to the socket of the server worked",
        "Where there is no saved revision, or where it does not read",
        "null says that the two were not compared",
        "Where manifest.json names bootstrap.toml as unreadable",
        "log-lines.txt is raw text with no stand-ins",
        "It is here only where the command had --include-log-text",
        "The end of a certificate shows as its day alone",
        "\"same_revision\" says whether the server ran that revision",
        "revisions.json The newest changes of the configuration: which settings, and no value",
    ] {
        assert!(one_line.contains(text), "{text}");
    }
    assert!(README.is_ascii());
    for name in [
        "manifest.json",
        "versions.json",
        "config.json",
        "health.json",
        "counters.txt",
        "log-places.json",
        "log-lines.txt",
        "revisions.json",
    ] {
        assert!(README.contains(name), "{name}");
    }
}

/// No file of the command names a socket of the network. This looks for words in these files alone,
/// so it does not see a socket that a function of another module opens. The probe of the socket of
/// the server is such a function. Break: a `TcpStream` named in one of the files.
#[test]
fn no_file_of_the_command_names_the_network() {
    let parts = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli/debug_bundle");
    let mut files = vec![parts.with_extension("rs")];
    let mut folders = vec![parts];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => folders.push(path),
                false if path.ends_with("tests.rs") => {}
                false => files.push(path),
            }
        }
    }
    assert!(files.len() >= 8, "{files:?}");
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for word in [
            "TcpStream",
            "TcpListener",
            "TcpSocket",
            "UdpSocket",
            "outbound",
            "reqwest",
            "hyper",
        ] {
            assert!(!text.contains(word), "{word} is in {}", file.display());
        }
    }
}

/// Roots with the revisions 1 to 3 saved, each with one file that names its number, and with the
/// file of revision 2 in the config root.
fn revisions() -> (tempfile::TempDir, Roots) {
    let dir = tempfile::tempdir().unwrap();
    let args = RootArgs {
        data_dir: Some(dir.path().to_path_buf()),
        ..RootArgs::default()
    };
    let roots = Roots::resolve(&args, &Bootstrap::default());
    let text = |number: u64| format!("# {number}\n");
    for number in 1..=3 {
        let revision = tadoru_core::Revision::new(number);
        let folder = config::Generations::new(&roots.state.path).directory(revision);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("server.toml"), text(number)).unwrap();
    }
    std::fs::create_dir_all(&roots.config.path).unwrap();
    std::fs::write(roots.config.path.join("server.toml"), text(2)).unwrap();
    (dir, roots)
}

/// `config.json` of `roots` with `pointers` as what each read of the pointer gives, and what is
/// missing.
fn read_at(roots: &Roots, pointers: &[u64]) -> (Value, Vec<Missing>) {
    let mut pointers = pointers
        .iter()
        .map(|number| tadoru_core::Revision::new(*number));
    let mut missing = Vec::new();
    let current = || Ok(pointers.next().unwrap());
    let mut stand_ins = StandIns::default();
    let read = configuration::read_with(roots, current, &mut stand_ins, &mut missing);
    assert_eq!(pointers.next(), None, "a read of the pointer left out");
    (serde_json::to_value(read).unwrap(), missing)
}

/// A pointer that moves during the read has both sources read once more, and one that moves again is
/// named in the manifest. Breaks: the second look left out, the second read left out, the second
/// move not said.
#[test]
fn a_change_during_the_read_is_read_again_or_said() {
    let (_dir, roots) = revisions();
    for (pointers, revision, same, missing) in [
        (&[2, 2][..], 2, true, vec![]),
        (&[1, 2, 2], 2, true, vec![]),
        (
            &[2, 1, 3],
            1,
            false,
            vec![Missing::new("saved revision", "changed")],
        ),
    ] {
        let (read, said) = read_at(&roots, pointers);
        assert_eq!(
            read["settings"]["revision"],
            json!(revision),
            "{pointers:?}"
        );
        let file = &read["config_root"]["files"][0];
        assert_eq!(file["same_as_saved"], json!(same), "{pointers:?}");
        assert_eq!(said, missing, "{pointers:?}");
    }
}

/// A part of the saved revision that does not read is counted, and no comparison with it is given.
/// Breaks: the count left out, `false` where one side did not read, `false` below a folder that did
/// not open.
#[test]
fn a_saved_file_that_does_not_read_is_counted_and_not_compared() {
    use std::os::unix::fs::PermissionsExt;

    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, roots) = revisions();
    let saved = roots.state.path.join("generations/2");
    let zone = |root: &std::path::Path, id: &str| {
        let folder = root.join("zones").join(id);
        std::fs::create_dir_all(&folder).unwrap();
        let text = format!("name = \"{id}.test\"\nkind = \"primary\"\n");
        std::fs::write(folder.join("zone.toml"), text).unwrap();
        std::fs::write(folder.join("records.zone"), "; no records\n").unwrap();
        folder
    };
    for root in [&saved, &roots.config.path] {
        zone(root, "closed");
        zone(root, "partial");
    }
    zone(&roots.config.path, "new");
    let shut = |path: &str, mode| {
        std::fs::set_permissions(saved.join(path), PermissionsExt::from_mode(mode)).unwrap();
    };
    let compared = |read: &Value| {
        let files = read["config_root"]["files"].as_array().unwrap();
        let same: Vec<_> = files
            .iter()
            .map(|file| file["same_as_saved"].clone())
            .collect();
        same
    };

    // `server.toml`, then the records and the settings of each zone, by the paths.
    let (read, missing) = read_at(&roots, &[2, 2]);
    assert_eq!(missing, []);
    let (yes, no) = (json!(true), json!(false));
    assert_eq!(
        compared(&read),
        [&yes, &yes, &yes, &no, &no, &yes, &yes].map(Clone::clone)
    );
    assert_eq!(read["config_root"]["only_in_saved"], json!(0));

    shut("zones/closed", 0o000);
    shut("zones/partial/records.zone", 0o000);
    let (read, missing) = read_at(&roots, &[2, 2]);
    shut("zones/closed", 0o755);
    assert_eq!(
        missing,
        [Missing {
            left_out: Some(2),
            ..Missing::new("saved revision", "unreadable")
        }]
    );
    let null = json!(null);
    assert_eq!(
        compared(&read),
        [&yes, &null, &null, &no, &no, &null, &yes].map(Clone::clone)
    );
    assert_eq!(read["config_root"]["only_in_saved"], null);
}

/// Each measurement that the system does not give is named. Break: one left out.
#[test]
fn what_was_not_measured_is_named() {
    let (dir, roots) = revisions();
    let of = |roots: &Roots| {
        versions::Versions::read(roots)
            .unmeasured()
            .collect::<Vec<_>>()
    };
    let before = of(&roots);
    assert!(
        !before.iter().any(|part| part.starts_with("free")),
        "{before:?}"
    );
    drop(dir);
    let after = of(&roots);
    assert_eq!(
        after[before.len()..],
        [
            "free room of the config root",
            "free room of the state root"
        ]
    );
}

/// A source with more names than the walk looks at is named, and a file that the walk did not reach
/// is not called absent. Breaks: the cut not said, `false` for a file past the cut.
#[test]
fn a_source_with_too_many_names_is_named() {
    let (_dir, roots) = revisions();
    std::fs::write(roots.config.path.join("node.toml"), "").unwrap();
    let saved = roots.state.path.join("generations/2");
    for number in 0..20_001 {
        std::fs::write(saved.join(format!("note-{number}")), "").unwrap();
    }
    let (read, missing) = read_at(&roots, &[2, 2]);
    assert_eq!(missing, [Missing::new("saved revision", "too_many_names")]);
    let node = &read["config_root"]["files"][0];
    assert_eq!(node["file"], json!("node.toml"));
    assert_eq!(node["same_as_saved"], json!(null));
    assert_eq!(read["config_root"]["only_in_saved"], json!(null));
}

/// A set of `files`, each by its path and how it read.
fn a_set(files: &[(&str, Result<&str, Unread>)], cut: bool) -> KnownFiles {
    let files = files.iter().map(|(path, bytes)| KnownFile {
        path: (*path).to_owned(),
        bytes: bytes.map(|text| text.as_bytes().to_vec()),
    });
    KnownFiles {
        files: files.collect(),
        others: 0,
        cut,
    }
}

/// A file that a cut walk did not reach is not called absent, and shows no defaults. Break: `absent`
/// for each file that is not in the set.
#[test]
fn a_file_past_the_cut_shows_no_defaults() {
    let (_dir, roots) = revisions();
    for (cut, word) in [(true, "not_seen"), (false, "absent")] {
        let files = a_set(&[], cut);
        let judged = settings::shareable::Judged::Running;
        let shown = configuration::settings_of(&roots, &files, judged, &mut StandIns::default());
        assert_eq!(shown.len(), 4, "{shown:?}");
        for file in shown {
            assert_eq!(file["read"], json!(word), "{file}");
            assert_eq!(file["settings"].is_null(), cut, "{file}");
        }
    }
}

/// The count of the files that the config root lacks is given only where each file of both is known
/// to be there or not. Breaks: a cut config root counted, a file that went counted, in either set.
#[test]
fn only_what_is_known_is_counted_as_lacking() {
    let (node, server) = (("node.toml", Ok("")), ("server.toml", Ok("")));
    let gone = ("server.toml", Err(Unread::Gone));
    for (saved, on_disk, count) in [
        (
            a_set(&[node, server], false),
            a_set(&[node], false),
            Some(1),
        ),
        (
            a_set(&[node, server], false),
            a_set(&[node, server], true),
            None,
        ),
        (
            a_set(&[node, server], true),
            a_set(&[node, server], false),
            None,
        ),
        (a_set(&[node, gone], false), a_set(&[node], false), None),
        (
            a_set(&[node, server], false),
            a_set(&[node, gone], false),
            None,
        ),
    ] {
        let counted = configuration::only_in(&saved, &on_disk);
        assert_eq!(counted, count, "{saved:?} {on_disk:?}");
    }
}
