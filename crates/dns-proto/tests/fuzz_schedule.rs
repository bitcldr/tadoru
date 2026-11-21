//! Every fuzz target of the workspace runs in CI, in the smoke fuzz of the night, in the long fuzz of
//! the rotation and in the nightly fuzz job.
//!
//! A target that no workflow names is never fuzzed after its first local run, and nothing says so.
//! The matrices of `.github/workflows/ci.yml`, `.github/workflows/scheduled.yml` and
//! `.github/workflows/nightly-fuzz.yml`, and the list `ROTATION` of `scheduled.yml`, name each
//! target by hand, so this test holds them to the binaries of each `crates/*/fuzz/Cargo.toml`.
//! It lives in `dns-proto` because that crate has the most targets, but it reads every crate.
//!
//! `ci.yml` and the smoke fuzz of `scheduled.yml` have one row per crate, with its targets in a
//! folded `targets: >-` value, because one job builds a crate once and runs all its targets.
//! `nightly-fuzz.yml` has one row per target, `- { crate: <crate>, target: <target> }`. `ROTATION`
//! holds one word per target, `<directory>:<target>`. The binary has its own workspace,
//! `tadoru/fuzz/`, which the files name as the crate `tadoru`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The rows of a workflow matrix, by crate: the `dir` of the row, if it has one, and its targets.
type Rows = BTreeMap<String, (Option<String>, BTreeSet<String>)>;

/// The rows with the directory each workflow job runs in: the `dir` of the row, or else
/// `crates/<crate>`. It must be the parent of the `fuzz/Cargo.toml` that the test found.
type Resolved = BTreeMap<String, (String, BTreeSet<String>)>;

fn resolve(rows: Rows) -> Resolved {
    rows.into_iter()
        .map(|(name, (dir, targets))| {
            let dir = dir.unwrap_or_else(|| format!("crates/{name}"));
            (name, (dir, targets))
        })
        .collect()
}

/// The names of the `[[bin]]` sections of a fuzz manifest.
fn fuzz_targets(manifest: &str) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
            continue;
        }
        if let (true, Some(rest)) = (in_bin, line.strip_prefix("name = ")) {
            targets.insert(rest.trim_matches('"').to_owned());
        }
    }
    targets
}

/// The rows of the smoke fuzz matrix of `ci.yml`: each `- crate: <crate>` line and the words of
/// the `targets: >-` value under it, which goes on while its lines are indented deeper than the
/// key. A line that is commented out starts with `#` and is no part of a row.
fn ci_rows(text: &str) -> Rows {
    let mut rows = BTreeMap::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(name) = line.trim().strip_prefix("- crate: ") else {
            continue;
        };
        let mut targets = BTreeSet::new();
        let mut dir = None;
        while let Some(next) = lines.peek() {
            let trimmed = next.trim();
            if trimmed.starts_with("- ") || trimmed.is_empty() {
                break;
            }
            let lead = next.len() - next.trim_start().len();
            let next = lines.next().unwrap_or_default();
            if trimmed.starts_with('#') {
                continue;
            }
            if let Some(value) = trimmed.strip_prefix("dir: ") {
                dir = Some(value.trim().to_owned());
            } else if trimmed == "targets: >-" {
                while let Some(word_line) = lines.peek() {
                    let deeper = word_line.len() - word_line.trim_start().len() > lead;
                    if !deeper || word_line.trim().is_empty() {
                        break;
                    }
                    targets.extend(word_line.split_whitespace().map(str::to_owned));
                    lines.next();
                }
            } else {
                assert!(
                    !trimmed.starts_with("targets:"),
                    "ci.yml gives the targets of {name} as `{}`: use a folded `targets: >-` value",
                    next.trim()
                );
            }
        }
        assert!(
            rows.insert(name.to_owned(), (dir, targets)).is_none(),
            "ci.yml has two rows for {name}"
        );
    }
    rows
}

/// The rows of the matrix of `nightly-fuzz.yml`, by crate: each whole line
/// `- { crate: <crate>, target: <target> }`, with any spacing that YAML allows inside the braces.
/// A flow entry that names a crate but no target is an error, so a row the scan cannot read
/// fails the test rather than going unseen.
fn nightly_rows(text: &str) -> Rows {
    let mut rows: Rows = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        let Some(entry) = line
            .strip_prefix('-')
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('{'))
            .and_then(|rest| rest.strip_suffix('}'))
        else {
            continue;
        };
        let field = |key: &str| {
            entry.split(',').find_map(|pair| {
                let (name, value) = pair.split_once(':')?;
                (name.trim() == key).then(|| value.trim().to_owned())
            })
        };
        let Some(name) = field("crate") else {
            continue;
        };
        let target = field("target").unwrap_or_else(|| {
            panic!("nightly-fuzz.yml has a row of {name} with no target: {line}")
        });
        let dir = field("dir");
        let row = rows.entry(name.clone()).or_default();
        assert!(
            row.0.is_none() || dir.is_none() || row.0 == dir,
            "nightly-fuzz.yml gives {name} two dirs"
        );
        row.0 = row.0.take().or(dir);
        row.1.insert(target);
    }
    rows
}

/// The root of the repository.
fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()))
}

/// One file of `.github/workflows/`, as text.
fn workflow(name: &str) -> String {
    read(&root().join(".github/workflows").join(name))
}

/// Each fuzz workspace with its directory and its targets, from the manifests.
fn expected() -> Resolved {
    let root = root();
    let mut expected: Resolved = BTreeMap::new();
    let crates = root.join("crates");
    let entries = std::fs::read_dir(&crates)
        .unwrap_or_else(|error| panic!("reading {}: {error}", crates.display()));
    for entry in entries {
        let dir = entry
            .unwrap_or_else(|error| panic!("reading {}: {error}", crates.display()))
            .path();
        let manifest = dir.join("fuzz/Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let name = dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_else(|| panic!("a crate directory without a name: {}", dir.display()))
            .to_owned();
        let targets = fuzz_targets(&read(&manifest));
        assert!(
            !targets.is_empty(),
            "{} names no [[bin]]",
            manifest.display()
        );
        expected.insert(name.clone(), (format!("crates/{name}"), targets));
    }
    // The binary has its own fuzz workspace, `tadoru/fuzz/`, which the workflows name as the
    // crate `tadoru`, with a `dir` of `tadoru`.
    let binary = root.join("tadoru/fuzz/Cargo.toml");
    let targets = fuzz_targets(&read(&binary));
    assert!(!targets.is_empty(), "{} names no [[bin]]", binary.display());
    assert!(
        expected
            .insert("tadoru".to_owned(), ("tadoru".to_owned(), targets))
            .is_none(),
        "a crate named tadoru has a fuzz workspace too"
    );
    assert!(
        expected
            .get("dns-proto")
            .is_some_and(|(_, targets)| targets.len() > 10),
        "found only {expected:?} under crates/*/fuzz"
    );
    expected
}

/// The words of the folded value `ROTATION: >-` of `scheduled.yml`, each `<directory>:<target>`,
/// in order.
fn rotation(text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.trim() == "ROTATION: >-")
        .unwrap_or_else(|| panic!("scheduled.yml has a list ROTATION"));
    let lead = lines[at].len() - lines[at].trim_start().len();
    lines[at + 1..]
        .iter()
        .take_while(|line| !line.trim().is_empty() && line.len() - line.trim_start().len() > lead)
        .flat_map(|line| line.split_whitespace())
        .map(|word| {
            let (dir, target) = word
                .split_once(':')
                .unwrap_or_else(|| panic!("`{word}` of ROTATION is not <directory>:<target>"));
            (dir.to_owned(), target.to_owned())
        })
        .collect()
}

#[test]
fn every_fuzz_target_is_in_each_workflow_list() {
    let expected = expected();

    let ci = ci_rows(&workflow("ci.yml"));
    assert_eq!(
        resolve(ci),
        expected,
        "the fuzz rows of ci.yml must name each crate with a fuzz workspace, and each of its \
         targets in `targets: >-`"
    );
    let smoke = ci_rows(&workflow("scheduled.yml"));
    assert_eq!(
        resolve(smoke),
        expected,
        "the smoke fuzz rows of scheduled.yml must name each crate with a fuzz workspace, and each \
         of its targets in `targets: >-`"
    );
    let nightly = nightly_rows(&workflow("nightly-fuzz.yml"));
    assert_eq!(
        resolve(nightly),
        expected,
        "nightly-fuzz.yml must have `- {{ crate: <crate>, target: <target> }}` for each fuzz target"
    );

    // The rotation names each target once, in the directory of its workspace. A target name is
    // the name of its corpus on the runner, so no two workspaces share one.
    let words = rotation(&workflow("scheduled.yml"));
    let mut found: Resolved = BTreeMap::new();
    let mut names = BTreeSet::new();
    for (dir, target) in &words {
        assert!(
            names.insert(target.clone()),
            "ROTATION names {target} twice"
        );
        let name = dir.rsplit('/').next().unwrap_or(dir).to_owned();
        let row = found
            .entry(name)
            .or_insert_with(|| (dir.clone(), BTreeSet::new()));
        assert_eq!(&row.0, dir, "ROTATION gives {target} another directory");
        row.1.insert(target.clone());
    }
    assert_eq!(
        found, expected,
        "ROTATION of scheduled.yml must name each fuzz target once, as <directory>:<target>"
    );
}

/// The script of the step that chooses the targets of a part of the rotation, as bash runs it.
fn plan_script(text: &str) -> String {
    step_script(text, "Choose the targets of this part")
}

/// The script of the step `name` of scheduled.yml, as bash runs it.
fn step_script(text: &str, name: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let step = lines
        .iter()
        .position(|line| line.trim() == format!("- name: {name}"))
        .unwrap_or_else(|| panic!("scheduled.yml has a step {name}"));
    let run = step
        + lines[step..]
            .iter()
            .position(|line| line.trim() == "run: |")
            .unwrap_or_else(|| panic!("the step runs a script"));
    let lead = lines[run].len() - lines[run].trim_start().len();
    let body: Vec<&str> = lines[run + 1..]
        .iter()
        .take_while(|line| line.is_empty() || line.len() - line.trim_start().len() > lead)
        .copied()
        .collect();
    let cut = body
        .iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start().len())
        .min()
        .unwrap_or(0);
    body.iter()
        .map(|line| line.get(cut..).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Runs the plan of the rotation for one night and one part, and gives the targets it chose, or
/// its error. `day` is the day of the run, which the plan reads for the night `today`.
#[cfg(unix)]
fn plan(
    script: &str,
    rotation: &str,
    slot: &str,
    day: &str,
    part: u8,
) -> Result<Vec<String>, String> {
    let out = std::env::temp_dir().join(format!(
        "tadoru-rotation-{}-{slot}-{part}",
        std::process::id()
    ));
    std::fs::write(&out, "").unwrap_or_else(|error| panic!("the output file: {error}"));
    let ran = std::process::Command::new("bash")
        .args(["--noprofile", "--norc", "-c", script])
        .env("ROTATION", rotation)
        .env("FUZZ_SLOT", slot)
        .env("RUN_DAY", day)
        .env("PART", part.to_string())
        .env("GITHUB_OUTPUT", &out)
        .output()
        .unwrap_or_else(|error| panic!("bash starts: {error}"));
    let written =
        std::fs::read_to_string(&out).unwrap_or_else(|error| panic!("the output file: {error}"));
    let _ = std::fs::remove_file(&out);
    if !ran.status.success() {
        return Err(String::from_utf8_lossy(&ran.stdout).into_owned());
    }
    let line = written
        .lines()
        .find_map(|line| line.strip_prefix("targets="))
        .unwrap_or_else(|| panic!("night {slot}, part {part} wrote no targets: {written}"));
    Ok(line.split_whitespace().map(str::to_owned).collect())
}

/// The plan of the rotation, run for each night of the week and each of the three parts, gives
/// each target of `ROTATION` exactly one turn a week. Each night has a turn for some target, and a
/// part runs at most three targets side by side. `today` is the night of the day of the run. A
/// night outside 0 to 6 is refused.
#[cfg(unix)]
#[test]
fn the_rotation_gives_each_target_one_turn_a_week() {
    let text = workflow("scheduled.yml");
    let script = plan_script(&text);
    let words: Vec<String> = rotation(&text)
        .into_iter()
        .map(|(dir, target)| format!("{dir}:{target}"))
        .collect();
    let list = words.join(" ");
    let mut turns: BTreeMap<String, usize> = BTreeMap::new();
    for slot in 0..7 {
        let mut night = 0;
        for part in 1..=3 {
            let chosen = plan(&script, &list, &slot.to_string(), "", part)
                .unwrap_or_else(|error| panic!("night {slot}, part {part}: {error}"));
            assert!(chosen.len() <= 3, "night {slot}, part {part}: {chosen:?}");
            night += chosen.len();
            for word in chosen {
                *turns.entry(word).or_default() += 1;
            }
        }
        assert!(night > 0, "night {slot} fuzzes nothing");
        assert!(
            night <= words.len().div_ceil(7),
            "night {slot} takes {night} targets"
        );
    }
    for word in &words {
        assert_eq!(
            turns.get(word),
            Some(&1),
            "{word} has no single turn a week"
        );
    }
    assert_eq!(
        turns.len(),
        words.len(),
        "the plan chose a word outside ROTATION"
    );
    // `today` is the day of the run, the same night for each part, whatever the clock says.
    for part in 1..=3 {
        assert_eq!(
            plan(&script, &list, "today", "3", part),
            plan(&script, &list, "3", "", part),
            "today on a run of night 3, part {part}"
        );
    }
    assert!(
        plan(&script, &list, "today", "", 1).is_err(),
        "the plan of today runs without the day of the run"
    );
    assert!(
        plan(&script, &list, "today", "7", 1).is_err(),
        "the plan of today takes a day 7"
    );
    assert!(
        plan(&script, &list, "7", "", 1).is_err(),
        "the plan takes a night 7"
    );
}

/// A directory of a test of the corpus, new for each call, with the fakes in `bin`.
#[cfg(unix)]
fn corpus_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tadoru-corpus-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap_or_else(|error| panic!("{name}: {error}"));
    // `mv` fails where its first argument ends with FAKE_MV_FAIL.
    let mv = dir.join("bin/mv");
    std::fs::write(
        &mv,
        "#!/bin/sh\ncase \"$1\" in *\"${FAKE_MV_FAIL:-//}\") exit 1 ;; esac\nexec /bin/mv \"$@\"\n",
    )
    .unwrap_or_else(|error| panic!("{name}: {error}"));
    // `cargo +nightly fuzz run TARGET DIR...`: a merge writes the input `merged` into its first
    // directory, and a search does nothing.
    let cargo = dir.join("bin/cargo");
    std::fs::write(
        &cargo,
        "#!/bin/sh\ncase \" $* \" in *\" -merge=1 \"*) touch \"$5/merged\" ;; esac\n",
    )
    .unwrap_or_else(|error| panic!("{name}: {error}"));
    for fake in [&mv, &cargo] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fake, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
    dir
}

/// A corpus directory with one input `input`.
#[cfg(unix)]
fn corpus_with(path: &Path, input: &str) {
    std::fs::create_dir_all(path).unwrap_or_else(|error| panic!("{error}"));
    std::fs::write(path.join(input), "").unwrap_or_else(|error| panic!("{error}"));
}

/// The inputs of a corpus directory, or none where it is not there.
#[cfg(unix)]
fn inputs(path: &Path) -> Option<Vec<String>> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .ok()?
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{error}"))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    Some(names)
}

/// Runs `script` with bash, the fakes first on the path, and gives whether it passed.
#[cfg(unix)]
fn run_with_fakes(dir: &Path, script: &str, vars: &[(&str, &str)]) -> bool {
    let path = format!(
        "{}:{}",
        dir.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut command = std::process::Command::new("bash");
    command
        .args(["--noprofile", "--norc", "-c", script])
        .current_dir(dir)
        .env("PATH", path)
        .env("HOME", dir);
    for (name, value) in vars {
        command.env(name, value);
    }
    let out = command
        .output()
        .unwrap_or_else(|error| panic!("bash starts: {error}"));
    eprintln!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out.status.success()
}

/// CX-4, CX-6: the step that puts back a corpus runs before the size check. It puts back the
/// merged copy of a swap that a cancel cut, or the old copy where no merged one is there, and then
/// removes the copies beside a corpus. Where a move fails, it fails and removes nothing.
#[cfg(unix)]
#[test]
fn a_swap_that_a_cancel_cut_puts_back_a_whole_corpus() {
    let text = workflow("scheduled.yml");
    let script = step_script(&text, "Put back a corpus that a swap left");
    let dir = corpus_dir("restore");
    let corpora = dir.join(".cache/tadoru-fuzz-corpus");
    corpus_with(&corpora.join("both.old"), "old");
    corpus_with(&corpora.join("both.new"), "new");
    corpus_with(&corpora.join("old.old"), "old");
    corpus_with(&corpora.join("merging"), "kept");
    corpus_with(&corpora.join("merging.new"), "half");
    assert!(run_with_fakes(&dir, &script, &[]));
    let first = dir;
    assert_eq!(inputs(&corpora.join("both")), Some(vec!["new".to_owned()]));
    assert_eq!(inputs(&corpora.join("old")), Some(vec!["old".to_owned()]));
    assert_eq!(
        inputs(&corpora.join("merging")),
        Some(vec!["kept".to_owned()])
    );
    for left in ["both.old", "both.new", "old.old", "merging.new"] {
        assert_eq!(inputs(&corpora.join(left)), None, "{left} stays");
    }

    // A move that fails keeps both copies for the next turn.
    let dir = corpus_dir("restore-fails");
    let corpora = dir.join(".cache/tadoru-fuzz-corpus");
    corpus_with(&corpora.join("both.old"), "old");
    corpus_with(&corpora.join("both.new"), "new");
    assert!(!run_with_fakes(
        &dir,
        &script,
        &[("FAKE_MV_FAIL", "both.new")]
    ));
    assert_eq!(
        inputs(&corpora.join("both.old")),
        Some(vec!["old".to_owned()])
    );
    assert_eq!(
        inputs(&corpora.join("both.new")),
        Some(vec!["new".to_owned()])
    );
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(first);
}

/// CX-4: after a merge, the merged corpus takes the place of the old one. Where a move of the
/// swap fails, the target records a failure, and both copies stay for the next turn.
#[cfg(unix)]
#[test]
fn a_swap_that_fails_keeps_both_copies_and_fails_the_target() {
    let text = workflow("scheduled.yml");
    let fuzz = step_script(&text, "Fuzz the targets of this part");
    let start = fuzz
        .find("run_one() {\n")
        .unwrap_or_else(|| panic!("the step defines run_one"));
    let end = start
        + fuzz[start..]
            .find("\n}\n")
            .unwrap_or_else(|| panic!("run_one ends"));
    let script = format!("{}\n}}\nrun_one ws:target\n", &fuzz[start..end]);
    for (fail, code, corpus, old, new) in [
        ("", "0", Some("merged"), None, None),
        ("target.new", "1", None, Some("old"), Some("merged")),
        (
            "tadoru-fuzz-corpus/target",
            "1",
            Some("old"),
            None,
            Some("merged"),
        ),
    ] {
        let dir = corpus_dir("swap");
        std::fs::create_dir_all(dir.join("ws")).unwrap_or_else(|error| panic!("{error}"));
        std::fs::create_dir_all(dir.join("logs")).unwrap_or_else(|error| panic!("{error}"));
        let corpora = dir.join(".cache/tadoru-fuzz-corpus");
        corpus_with(&corpora.join("target"), "old");
        let vars = [
            ("FAKE_MV_FAIL", fail),
            ("CORPORA", &*corpora.to_string_lossy()),
            ("LOGS", &*dir.join("logs").to_string_lossy()),
            ("SECONDS_EACH", "1"),
        ]
        .map(|(name, value)| (name, value.to_owned()));
        let vars: Vec<(&str, &str)> = vars.iter().map(|(n, v)| (*n, v.as_str())).collect();
        assert!(run_with_fakes(&dir, &script, &vars), "fail {fail}");
        let exit = std::fs::read_to_string(dir.join("logs/target.exit"))
            .unwrap_or_else(|error| panic!("the exit code: {error}"));
        assert_eq!(exit.trim(), code, "fail {fail}");
        let one = |input: Option<&str>| input.map(|name| vec![name.to_owned()]);
        assert_eq!(inputs(&corpora.join("target")), one(corpus), "fail {fail}");
        assert_eq!(inputs(&corpora.join("target.old")), one(old), "fail {fail}");
        assert_eq!(inputs(&corpora.join("target.new")), one(new), "fail {fail}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn the_rows_of_ci_read_a_folded_list_and_stop_at_the_next_row() {
    let text = "\
        include:
          - crate: one
            targets: >-
              a b
              c
          # - crate: gone
          - crate: two
            # targets: >- z
            targets: >-
              d
          - crate: three
            dir: elsewhere
            targets: >-
              e
    steps:
      - uses: x
";
    let rows = ci_rows(text);
    let set = |words: &[&str]| {
        words
            .iter()
            .map(|w| (*w).to_owned())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows["one"], (None, set(&["a", "b", "c"])));
    assert_eq!(rows["two"], (None, set(&["d"])));
    assert_eq!(rows["three"], (Some("elsewhere".to_owned()), set(&["e"])));
}

#[test]
fn the_rows_of_nightly_read_any_spacing_inside_the_braces() {
    let text = "\
          - { crate: api, target: settings_body }
          -   {crate: api,target:   extra}
          # - { crate: api, target: gone }
          - { crate: other, dir: elsewhere, target: one }
          - { os: linux }
";
    let rows = nightly_rows(text);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        rows["api"],
        (
            None,
            ["settings_body", "extra"]
                .iter()
                .map(|w| (*w).to_owned())
                .collect::<BTreeSet<_>>()
        )
    );
    assert_eq!(rows["other"].0.as_deref(), Some("elsewhere"));
}
