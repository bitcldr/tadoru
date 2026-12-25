//! The page of the metrics against the code: every name, its type and its use.
//!
//! The names live in many crates, and none of them depends on all the others, so the sources are
//! read as text. The scan leaves out each comment line, each file or folder of tests, each file of a
//! module under `#[cfg(test)]`, and each inline module under it at column 0.
//!
//! The scan is no parser, so it has limits. It still reads a function under `#[cfg(test)]` that is in
//! no module of tests. An inline module of tests ends at the first line that is `}` alone, so such a
//! line inside a raw string ends it early. And the file that a `#[path]` of a module of tests names is
//! read, unless its own name says that it is of tests. In these cases, a name in the code of a test
//! counts as code that runs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::{manual, server};

/// The page that lists the metrics.
const PAGE: &str = "docs/server/observability.md";

/// The file that describes each metric to the exporter, by its kind.
const DESCRIPTIONS: &str = "tadoru/src/metric_descriptions.rs";

/// One source file: the crate it belongs to, as a path in Rust names it, and its code.
struct Source {
    path: String,
    krate: String,
    code: String,
}

/// One constant that holds the name of a metric.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Declared {
    krate: String,
    constant: String,
    metric: String,
    path: String,
}

/// The metrics whose name reaches the macro through a variable: the file, the argument of the macro,
/// its kind, and each constant that the variable can hold. The scan cannot follow a variable, so
/// each of these constants must stand in the file, and the macro must be of its kind.
const THROUGH_A_VARIABLE: [(&str, &str, &str, &[&str]); 4] = [
    (
        "crates/api/src/quic.rs",
        "gauge",
        "gauge",
        &["QUIC_HANDSHAKES", "QUIC_HELD"],
    ),
    (
        "crates/resolver/src/health.rs",
        "metric",
        "counter",
        &["UPSTREAM_RESTS", "UPSTREAM_SUSPECTS"],
    ),
    (
        "crates/server/src/quic.rs",
        "gauge",
        "gauge",
        &["QUIC_CONNECTIONS_HELD"],
    ),
    (
        "crates/tasks/src/secondary/root.rs",
        "refusals",
        "counter",
        &["ZONEMD_REFUSALS"],
    ),
];

/// Whether the item at `at` is only in a build of tests, and the line where it starts after its
/// attributes.
fn item_at(lines: &[&str], at: usize) -> (bool, usize) {
    let start = (at..lines.len())
        .find(|line| !lines[*line].starts_with("#["))
        .unwrap_or(lines.len());
    let tests = lines[at..start]
        .iter()
        .any(|line| *line == "#[cfg(test)]" || line.starts_with("#[cfg(all(test,"));
    (tests, start)
}

/// The code of `text`: no comment line, and no inline module of tests at column 0.
fn code_of(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut code = String::new();
    let mut at = 0;
    while at < lines.len() {
        let (tests, end) = item_at(&lines, at);
        let opens = lines
            .get(end)
            .is_some_and(|line| line.contains("mod ") && line.ends_with('{'));
        if tests && opens {
            at = (end..lines.len())
                .find(|line| lines[*line] == "}")
                .map_or(lines.len(), |close| close + 1);
            continue;
        }
        if !lines[at].trim_start().starts_with("//") {
            code.push_str(lines[at]);
            code.push('\n');
        }
        at += 1;
    }
    code
}

/// Whether only a test builds the file at `path`, by its name or a folder above it.
fn of_tests(path: &str) -> bool {
    path.split('/').any(|part| {
        let part = part.strip_suffix(".rs").unwrap_or(part);
        matches!(part, "tests" | "testing") || part.ends_with("_tests")
    })
}

/// The path, without `.rs`, of each module that the file at `path` declares under `#[cfg(test)]` and
/// keeps in a file of its own.
fn test_modules(path: &str, text: &str) -> Vec<String> {
    let stem = path.strip_suffix(".rs").unwrap_or(path);
    let folder = match stem.rsplit_once('/') {
        Some((folder, "lib" | "main" | "mod")) => folder,
        _ => stem,
    };
    let lines: Vec<&str> = text.lines().collect();
    (0..lines.len())
        .filter_map(|at| {
            let (tests, item) = item_at(&lines, at);
            let (before, name) = lines.get(item)?.strip_suffix(';')?.split_once("mod ")?;
            (tests && (before.is_empty() || before.starts_with("pub")))
                .then(|| format!("{folder}/{name}"))
        })
        .collect()
}

/// Whether the file at `path` is one of `modules` or a part of one.
fn part_of(path: &str, modules: &BTreeSet<String>) -> bool {
    let path = path.strip_suffix(".rs").unwrap_or(path);
    modules
        .iter()
        .any(|module| path == module || path.starts_with(&format!("{module}/")))
}

/// Every source file under `folder` that is no test, in the order of its path. `tests` takes the
/// modules that only a test builds.
fn read_under(
    folder: &Path,
    root: &Path,
    krate: &str,
    sources: &mut Vec<Source>,
    tests: &mut BTreeSet<String>,
) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(folder)
        .expect("a source folder is there")
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for entry in entries {
        let path = entry
            .strip_prefix(root)
            .expect("a source is under the root")
            .to_string_lossy()
            .into_owned();
        if of_tests(&path) {
            continue;
        }
        if entry.is_dir() {
            read_under(&entry, root, krate, sources, tests);
        } else if path.ends_with(".rs") {
            let text = std::fs::read_to_string(&entry).expect("a source reads");
            tests.extend(test_modules(&path, &text));
            sources.push(Source {
                code: code_of(&text),
                krate: krate.to_string(),
                path,
            });
        }
    }
}

/// The sources of each crate and of the binary.
fn sources() -> Vec<Source> {
    let root = manual()
        .parent()
        .expect("the workspace root is one directory up")
        .to_path_buf();
    let mut sources = Vec::new();
    let mut tests = BTreeSet::new();
    for entry in std::fs::read_dir(root.join("crates")).expect("crates/ is there") {
        let folder = entry.expect("a directory entry").path();
        let source = folder.join("src");
        if source.is_dir() {
            let name = folder.file_name().expect("a crate has a name");
            // The crate in the folder `core` is `tadoru_core`. It holds no metric.
            let krate = name.to_string_lossy().replace('-', "_");
            read_under(&source, &root, &krate, &mut sources, &mut tests);
        }
    }
    let binary = root.join("tadoru/src");
    read_under(&binary, &root, "tadoru", &mut sources, &mut tests);
    sources.retain(|source| !part_of(&source.path, &tests));
    assert!(sources.len() > 100, "the scan found almost no source file");
    sources
}

/// The words of `code`, each identifier or keyword.
fn words(code: &str) -> impl Iterator<Item = &str> {
    code.split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|word| !word.is_empty())
}

/// Put each name that the tree `tree` of a `use` brings in, under `prefix`, into `names`, with its
/// full path.
fn bring_in(prefix: &str, tree: &str, names: &mut BTreeMap<String, String>) {
    let tree = tree.trim();
    if let Some((head, group)) = tree.split_once('{') {
        let group = group.strip_suffix('}').unwrap_or(group);
        let mut depth = 0_usize;
        let parts = group.split(|character: char| {
            match character {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            character == ',' && depth == 0
        });
        let prefix = format!("{prefix}{}", head.trim());
        for part in parts.filter(|part| !part.trim().is_empty()) {
            bring_in(&prefix, part, names);
        }
        return;
    }
    let (path, name) = match tree.split_once(" as ") {
        Some((path, name)) => (path.trim(), Some(name.trim())),
        None => (tree, None),
    };
    let full = format!("{prefix}{path}");
    let full = full.strip_suffix("::self").unwrap_or(&full);
    let name = name.unwrap_or_else(|| last(full));
    names.insert(name.to_string(), full.to_string());
}

/// The names that the `use` lines of `code` bring in, each with its full path.
fn imports(code: &str) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    let mut at = 0;
    for line in code.split_inclusive('\n') {
        let item = line.trim_start();
        let item = match item.strip_prefix("pub") {
            Some(rest) => rest
                .trim_start_matches(|character| character != ' ')
                .trim_start(),
            None => item,
        };
        if item.starts_with("use ") {
            let start = at + line.len() - item.len() + "use ".len();
            let tree = code[start..].split(';').next().unwrap_or_default();
            bring_in("", tree, &mut names);
        }
        at += line.len();
    }
    names
}

/// The last part of a path in Rust.
fn last(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

/// `path`, as a file of the crate `krate` writes it, from its crate on where the file shows that.
fn full_path(path: &str, krate: &str, imports: &BTreeMap<String, String>) -> String {
    let (first, rest) = match path.split_once("::") {
        Some((first, rest)) => (first, format!("::{rest}")),
        None => (path, String::new()),
    };
    let path = match imports.get(first) {
        Some(full) => format!("{full}{rest}"),
        None => path.to_string(),
    };
    match path.split_once("::") {
        Some(("crate" | "self" | "super", rest)) => {
            format!("{krate}::{}", rest.trim_start_matches("super::"))
        }
        _ => path,
    }
}

/// Whether the full path `path` in `source` names `one`, and no other constant of the same name.
fn names_it(path: &str, source: &Source, one: &Declared) -> bool {
    let parts: Vec<&str> = path.split("::").collect();
    let module = last(&one.path.replace('/', "::"))
        .trim_end_matches(".rs")
        .to_string();
    match parts.as_slice() {
        [constant] => *constant == one.constant && source.path == one.path,
        // A path of two parts starts at a module of the same crate.
        [within, constant] => {
            *constant == one.constant && *within == module && source.krate == one.krate
        }
        [krate, .., within, constant] => {
            *constant == one.constant && *within == module && *krate == one.krate
        }
        [] => false,
    }
}

/// Whether `text` is the whole name of a metric: `dns_`, or `process_` as Prometheus clients write
/// it, and then lower case, digits and underscores. `dns_proto` is a crate and a target of the log,
/// and `dns_client` is a section of the rights.
fn is_metric(text: &str) -> bool {
    !matches!(text, "dns_proto" | "dns_client")
        && (text.starts_with("dns_") || text.starts_with("process_"))
        && text.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        })
}

/// The constants of `source` that hold the name of a metric. The value can stand on the line after
/// the name.
fn declared_in(source: &Source) -> Vec<Declared> {
    source
        .code
        .split("const ")
        .skip(1)
        .filter_map(|rest| {
            let (constant, rest) = rest.split_once(':')?;
            let (kind, rest) = rest.split_once('=')?;
            let value = rest.trim_start().strip_prefix('"')?.split_once('"')?.0;
            (kind.trim().starts_with('&') && kind.trim().ends_with("str") && is_metric(value)).then(
                || Declared {
                    krate: source.krate.clone(),
                    constant: constant.trim().to_string(),
                    metric: value.to_string(),
                    path: source.path.clone(),
                },
            )
        })
        .collect()
}

/// Every metric that the code declares, each once.
fn declared(sources: &[Source]) -> Vec<Declared> {
    let all: Vec<Declared> = sources.iter().flat_map(declared_in).collect();
    let mut names = BTreeSet::new();
    let mut constants = BTreeSet::new();
    for one in &all {
        assert!(
            names.insert(&one.metric),
            "{}: a second constant holds {}",
            one.path,
            one.metric
        );
        assert!(
            constants.insert((&one.krate, &one.constant)),
            "{}: a second metric of {} has the constant {}, so its uses cannot be told apart",
            one.path,
            one.krate,
            one.constant
        );
    }
    // One name of each kind of file, so a scan that misses a file fails rather than checks less.
    for sentinel in [
        "dns_queries_total",
        "dns_auth_log_cut_pending",
        "dns_zone_witness_rows",
        "process_resident_memory_bytes",
    ] {
        assert!(
            all.iter().any(|one| one.metric == sentinel),
            "the scan found no {sentinel}"
        );
    }
    all
}

/// The path of each constant that the entries `entries` of a group describe. The text of an entry can
/// stand on the line after `=>`.
fn described(entries: &str) -> Vec<&str> {
    let pieces: Vec<&str> = entries.split("=>").collect();
    pieces[..pieces.len() - 1]
        .iter()
        .map(|piece| {
            let piece = piece.trim_end();
            piece
                .rsplit(|character: char| {
                    !character.is_ascii_alphanumeric() && !"_:".contains(character)
                })
                .next()
                .unwrap_or(piece)
        })
        .collect()
}

/// The type that the exporter gives each metric: the group of its description, and for a time,
/// whether it has bucket edges. A time with none is a summary.
fn types(sources: &[Source], metrics: &[Declared]) -> BTreeMap<String, &'static str> {
    let code = &sources
        .iter()
        .find(|source| source.path == DESCRIPTIONS)
        .expect("the descriptions are there")
        .code;
    let imports = imports(code);
    let metric_at = |path: &str| -> String {
        let full = full_path(path, "tadoru", &imports);
        let krate = full.split("::").next().unwrap_or_default();
        let constant = last(&full);
        metrics
            .iter()
            .find(|one| one.krate == krate && one.constant == constant)
            .unwrap_or_else(|| panic!("{DESCRIPTIONS} describes {path}, which no scan found"))
            .metric
            .clone()
    };
    let (edges, groups) = code
        .split_once("macro_rules!")
        .expect("the bucket edges come before the macro");
    let with_edges: BTreeSet<String> = edges
        .split("Matcher::Full(")
        .skip(1)
        .map(|rest| metric_at(rest.split('.').next().unwrap_or_default()))
        .collect();
    let mut types = BTreeMap::new();
    for group in groups.split("descriptions!(describe_").skip(1) {
        let (kind, entries) = group.split_once(',').expect("a group has entries");
        for path in described(entries) {
            let metric = metric_at(path);
            let shown = match kind {
                "counter" => "counter",
                "gauge" => "gauge",
                "histogram" if with_edges.contains(&metric) => "histogram",
                "histogram" => "summary",
                other => panic!("{DESCRIPTIONS} has the group {other}"),
            };
            assert!(
                types.insert(metric, shown).is_none(),
                "{DESCRIPTIONS} describes {path} twice"
            );
        }
    }
    types
}

/// The rows of the page: the name in the first cell and the type in the second. A row of another
/// table, such as an alert, holds an expression in the first cell and is not read.
fn rows(page: &str) -> BTreeMap<String, String> {
    let mut rows = BTreeMap::new();
    for line in page.lines() {
        let mut cells = line.split('|').skip(1).map(str::trim);
        let (Some(name), Some(kind)) = (cells.next(), cells.next()) else {
            continue;
        };
        let Some(name) = name
            .strip_prefix('`')
            .and_then(|name| name.strip_suffix('`'))
            .filter(|name| is_metric(name))
        else {
            continue;
        };
        assert!(
            rows.insert(name.to_string(), kind.to_string()).is_none(),
            "{PAGE} has two rows for {name}"
        );
    }
    rows
}

fn page() -> String {
    std::fs::read_to_string(server().join("observability.md")).expect("the page reads")
}

/// The page lists every metric with its type, and no metric that is not there.
///
/// A metric is any constant of the code whose value starts with `dns_` or `process_`, in whatever
/// file it stands. Its type is the one that the exporter shows. Breaks: declare a metric in a file
/// that is no `telemetry.rs`; drop a row; add a row for no metric; write `counter` for a gauge;
/// write `histogram` for a time with no bucket edges.
#[test]
fn the_page_of_metrics_names_every_metric_with_its_type() {
    let sources = sources();
    let metrics = declared(&sources);
    let types = types(&sources, &metrics);
    let rows = rows(&page());
    for one in &metrics {
        let kind = types.get(&one.metric).unwrap_or_else(|| {
            panic!(
                "{DESCRIPTIONS} does not describe {} of {}",
                one.metric, one.path
            )
        });
        let row = rows
            .get(&one.metric)
            .unwrap_or_else(|| panic!("{PAGE} has no row for the metric {}", one.metric));
        assert_eq!(
            row, kind,
            "{PAGE} gives {} another type than the exporter",
            one.metric
        );
    }
    for row in rows.keys() {
        assert!(
            metrics.iter().any(|one| one.metric == *row),
            "{PAGE} has a row for {row}, which no source file declares"
        );
    }
}

/// The text above the first table names each histogram and each summary. Break: drop one histogram
/// from the text.
#[test]
fn the_page_of_metrics_names_each_histogram_before_the_tables() {
    let sources = sources();
    let types = types(&sources, &declared(&sources));
    let page = page();
    let intro = page
        .split_once("\n## Every metric\n")
        .and_then(|(_, rest)| rest.split_once("\n### "))
        .map(|(intro, _)| intro)
        .expect("the page has the section of every metric");
    for (metric, kind) in &types {
        if matches!(*kind, "histogram" | "summary") {
            assert!(
                intro.contains(&format!("`{metric}`")),
                "{PAGE} does not name the {kind} {metric} above its tables"
            );
        }
    }
}

/// How many constants of the sources have each name, a constant that holds no metric included.
fn constants(sources: &[Source]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for source in sources {
        for item in ["const ", "static "] {
            for rest in source.code.split(item).skip(1) {
                if let Some((name, _)) = rest.split_once(':') {
                    *counts.entry(name.trim()).or_default() += 1;
                }
            }
        }
    }
    counts
}

/// The metrics that a macro of `source` records: each with the kind of the macro.
///
/// Where one constant alone has the name, the name says which metric it is. Where another constant
/// has the same name, the path in front of it must say so.
fn recorded_in<'a>(
    source: &Source,
    metrics: &'a [Declared],
    constants: &BTreeMap<&str, usize>,
) -> Vec<(&'a Declared, &'static str)> {
    let imports = imports(&source.code);
    let mut recorded = Vec::new();
    for (kind, call) in [
        ("counter", "counter!("),
        ("gauge", "gauge!("),
        ("histogram", "histogram!("),
    ] {
        for rest in source.code.split(call).skip(1) {
            let argument = rest.split([',', ')']).next().unwrap_or_default().trim();
            assert!(
                !argument.starts_with('"'),
                "{}: {kind}! writes its name in place: {argument}",
                source.path
            );
            let path = full_path(argument, &source.krate, &imports);
            let shared = constants.get(last(&path)).is_some_and(|count| *count > 1);
            let found = metrics.iter().find(|one| {
                one.constant == last(&path) && (!shared || names_it(&path, source, one))
            });
            if let Some(one) = found {
                recorded.push((one, kind));
                continue;
            }
            let (.., held) = THROUGH_A_VARIABLE
                .iter()
                .find(|(file, variable, macro_kind, _)| {
                    *file == source.path && *variable == argument && *macro_kind == kind
                })
                .unwrap_or_else(|| {
                    panic!(
                        "{}: {kind}!({argument}) names no constant that the scan knows, and \
                         THROUGH_A_VARIABLE has no such entry",
                        source.path
                    )
                });
            for constant in *held {
                let one = metrics
                    .iter()
                    .find(|one| one.constant == *constant)
                    .unwrap_or_else(|| panic!("no metric has the constant {constant}"));
                assert!(
                    constants[constant] == 1 && words(&source.code).any(|word| word == *constant),
                    "{}: {constant} is not there, or another constant has its name",
                    source.path
                );
                recorded.push((one, kind));
            }
        }
    }
    recorded
}

/// Each metric is recorded through its constant, and with the macro of its kind.
///
/// A name written in a macro, or held by a variable, is seen by no list, so none is allowed: each
/// string of the code that looks like the name of a metric is the value of a constant that the scan
/// found. A constant that no macro takes is on the page and never on the endpoint. Breaks: record a
/// metric by a name in place, or through a variable that holds the name; declare, describe and list
/// a metric that nothing records; stop recording a metric whose constant has the name of another;
/// describe a gauge as a counter, one with an alias or in a variable included.
#[test]
fn each_metric_is_recorded_through_its_constant() {
    let sources = sources();
    let metrics = declared(&sources);
    let types = types(&sources, &metrics);
    let constants = constants(&sources);
    let mut used = BTreeSet::new();
    for source in &sources {
        for (one, kind) in recorded_in(source, &metrics, &constants) {
            let shown = types.get(&one.metric).copied().unwrap_or("nothing");
            assert!(
                shown == kind || (kind == "histogram" && shown == "summary"),
                "{}: {kind}! records {}, which {DESCRIPTIONS} describes as {shown}",
                source.path,
                one.metric
            );
            used.insert(&one.metric);
        }
        for text in source.code.split('"') {
            assert!(
                !is_metric(text) || metrics.iter().any(|one| one.metric == text),
                "{}: {text:?} is the name of a metric, and no constant that the scan knows holds it",
                source.path
            );
        }
    }
    for one in &metrics {
        assert!(
            used.contains(&one.metric),
            "{}: nothing records {}, so {PAGE} names a metric that never shows",
            one.path,
            one.metric
        );
    }
    for (file, variable, kind, _) in THROUGH_A_VARIABLE {
        assert!(
            sources.iter().any(|source| {
                source.path == file
                    && source
                        .code
                        .split(&format!("{kind}!("))
                        .skip(1)
                        .any(|rest| rest.trim_start().split([',', ')']).next() == Some(variable))
            }),
            "THROUGH_A_VARIABLE has an entry for {kind}!({variable}) of {file}, which is not there"
        );
    }
}

/// A source of the crate `krate` with the code `code`.
fn source(path: &str, krate: &str, code: &str) -> Source {
    Source {
        path: path.to_string(),
        krate: krate.to_string(),
        code: code_of(code),
    }
}

/// The metrics that `code`, a file of the binary, records where two crates have a `BYTES`.
fn recorded_by(code: &str) -> Vec<String> {
    let sources = [
        source(
            "crates/cache/src/telemetry.rs",
            "cache",
            "pub const BYTES: &str = \"dns_cache_bytes\";\npub const HITS: &str = \"dns_hits\";\n",
        ),
        source(
            "crates/blocklist/src/telemetry.rs",
            "blocklist",
            "pub const BYTES: &str = \"dns_list_bytes\";\n",
        ),
        source("tadoru/src/main.rs", "tadoru", code),
    ];
    let metrics: Vec<Declared> = sources.iter().flat_map(declared_in).collect();
    recorded_in(&sources[2], &metrics, &constants(&sources))
        .into_iter()
        .map(|(one, kind)| format!("{kind} {}", one.metric))
        .collect()
}

/// A constant that two crates have counts for the one that its path names. Break: take the first
/// metric with the name, and `cache::BYTES` counts for the use of the other.
#[test]
fn a_shared_name_counts_for_the_crate_that_its_path_names() {
    // The file names the crate `cache` and records its other metric, but not its `BYTES`.
    assert_eq!(
        recorded_by(
            "use blocklist::telemetry as blocklist_telemetry;\n\
             use cache::telemetry as cache_telemetry;\n\
             fn show() {\n    gauge!(blocklist_telemetry::BYTES).set(1.0);\n    \
             gauge!(cache_telemetry::HITS).set(1.0);\n}\n",
        ),
        ["gauge dns_list_bytes", "gauge dns_hits"]
    );
    for code in [
        "fn show() { gauge!(cache::telemetry::BYTES); }",
        "use cache::telemetry;\nfn show() { gauge!(telemetry::BYTES); }",
        "use cache::{Cache, telemetry::{self, HITS}};\nfn show() { gauge!(telemetry::BYTES); }",
        "use cache::telemetry::{\n    BYTES as HELD, HITS,\n};\nfn show() { gauge!(\n    HELD, \"a\" => 1); }",
        "    pub(crate) use cache::telemetry::BYTES;\nfn show() { metrics::gauge!(BYTES); }",
    ] {
        assert_eq!(recorded_by(code), ["gauge dns_cache_bytes"], "{code}");
    }
}

/// A shared name with no path that says whose it is fails. Break: count it for any of them.
#[test]
#[should_panic(expected = "gauge!(BYTES) names no constant")]
fn a_shared_name_with_no_path_is_refused() {
    recorded_by("const BYTES: &str = \"other\";\nfn show() { gauge!(BYTES); }");
}

/// A name in a variable is refused where the list does not name the variable. Break: pass over an
/// argument that no constant explains.
#[test]
#[should_panic(expected = "counter!(name) names no constant")]
fn a_name_in_a_variable_is_refused() {
    recorded_by("fn show() { let name = \"dns_new_total\"; counter!(name).increment(1); }");
}

/// A description can put its text on the next line. Break: look for `=> ` on one line.
#[test]
fn a_description_can_have_its_text_on_the_next_line() {
    assert_eq!(
        described(
            "\n    cache::HITS => \"Hits.\",\n    crate::memory::LONG_NAME =>\n        \"Text, long.\",\n);\n"
        ),
        ["cache::HITS", "crate::memory::LONG_NAME"]
    );
}

/// The target of the log of a crate is no metric, and neither is a section of the rights. Break: take
/// each text that starts with `dns_`.
#[test]
fn a_target_of_the_log_is_no_metric() {
    let file = source(
        "crates/dns-proto/src/lib.rs",
        "dns_proto",
        "const TARGET: &str = \"dns_proto\";\n",
    );
    assert_eq!(declared_in(&file), []);
    assert!(is_metric("dns_proto_total"));
    assert!(!is_metric("dns_client") && is_metric("dns_client_total"));
}

/// The file of a module under `#[cfg(test)]` is no code that runs. Break: read each file whose name
/// says nothing of tests.
#[test]
fn the_scan_passes_over_the_file_of_a_module_of_tests() {
    let text = "mod task;\n#[cfg(test)]\nmod proxied;\n#[cfg(test)]\n#[allow(dead_code)]\npub(crate) mod held;\n\
                #[cfg(feature = \"x\")]\nmod shown;\n";
    let of_client = test_modules("crates/acme/src/client.rs", text);
    let expected = [
        "crates/acme/src/client/proxied",
        "crates/acme/src/client/held",
    ];
    assert_eq!(of_client, expected);
    assert_eq!(
        test_modules("crates/acme/src/lib.rs", text),
        ["crates/acme/src/proxied", "crates/acme/src/held"]
    );
    let modules = BTreeSet::from_iter(of_client);
    assert!(part_of("crates/acme/src/client/proxied.rs", &modules));
    assert!(part_of("crates/acme/src/client/proxied/deep.rs", &modules));
    assert!(!part_of("crates/acme/src/client/proxied_more.rs", &modules));
    assert!(!part_of("crates/acme/src/client.rs", &modules));
}

/// The scan reads the code alone, and a value on the line after its constant.
#[test]
fn the_scan_reads_a_long_constant_and_passes_over_tests_and_comments() {
    let source = Source {
        path: String::from("crates/cache/src/lib.rs"),
        krate: String::from("cache"),
        code: code_of(
            "pub const LONG: &str =\n    \"dns_long_total\";\n\
             // const TOLD: &str = \"dns_told_total\";\n\
             const OTHER: &str = \"not a metric\";\n\
             #[cfg(test)]\nmod tests {\n    const HELD: &str = \"dns_held_total\";\n}\n\
             pub(crate) const LAST: &'static str = \"process_last_bytes\";\n",
        ),
    };
    let found: Vec<(String, String)> = declared_in(&source)
        .into_iter()
        .map(|one| (one.constant, one.metric))
        .collect();
    assert_eq!(
        found,
        [
            (String::from("LONG"), String::from("dns_long_total")),
            (String::from("LAST"), String::from("process_last_bytes")),
        ]
    );
    assert!(of_tests("crates/cache/src/tests/browse.rs"));
    assert!(of_tests("crates/api/src/routes/stats_tests.rs"));
    assert!(!of_tests("crates/api/src/routes/stats.rs"));
}
