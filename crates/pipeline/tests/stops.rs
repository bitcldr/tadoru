//! The guard of the stop of a zone: production code of the pipeline reads the stop of a zone only
//! through the module `stop`, which judges a copy of a secondary by its deadline at the clock of the
//! query. A read of the published stop alone, `Zone::stopped`, answers from a copy past its deadline
//! until the refresh task publishes the stop, so this test refuses one anywhere else. It refuses the
//! reads of `zone::Zones` that read the published stop alone too: `exit`, `exit_by_route` and
//! `zones_on_chain`.
//!
//! The read of the published stop alone that the module `stop` gives, `stop::published_alone`, is
//! for a build that keeps the deadline of a copy beside what it builds and judges it later, at the
//! clock of each use. The guard refuses it outside the functions of such builds, which it names.
//!
//! The read of a published stop that marks the clock of the work, `stop::published`, is for the
//! read of a route past a cut alone, `past_a_cut`, which the guard names too. It matches the path
//! and an import of the name in a group after `stop::`, so a local value of the same name passes.
//!
//! The scan reads each production file of `src`, with comments, string literals and char literals
//! blanked first. It leaves out the files that only a test builds and the inline test modules, as
//! the test of the file sizes of the workspace tells them. It finds both in the blanked source, so a
//! module declared in a comment or a string hides nothing:
//!
//! - An inline test module is a block at column 0 that starts with a run of attribute lines, one of
//!   which is `#[cfg(test)]` or `#[cfg(all(test, ...))]`, then `mod name {`, and ends at the first
//!   line that is `}` at column 0.
//! - A file that only a test builds is a module declared as `mod name;` behind such an attribute,
//!   every file under the folder of such a module, and every file under the folder of an inline
//!   test module.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The one file that reads the stop of a zone itself.
const READER: &str = "stop.rs";

/// The reads of `zone::Zones` that read the published stop alone, which the pipeline does not call.
const ZONES_READS: [&str; 3] = ["exit", "exit_by_route", "zones_on_chain"];

/// The read of the published stop alone, for a build that judges the deadline of a copy later.
const ALONE: &str = "published_alone";

/// The functions that may take [`ALONE`], each by its file and its name: the addresses of the
/// server of a stub in a zone, whose route holds the cell beside it, and the local answer of the
/// designation, which the answer of `_dns.resolver.arpa` judges at the clock of the query.
const ALONE_IN: [(&str, &str); 2] = [
    ("route.rs", "addresses_in"),
    ("designation.rs", "local_answer"),
];

/// The read of a published stop that marks the clock, by its path in the module `stop`.
const MARKS: &str = "published";

/// The one function that may take [`MARKS`]: the read of a route past a cut, where a zone under a
/// published stop holds no cut.
const MARKS_IN: [(&str, &str); 1] = [("route.rs", "past_a_cut")];

#[test]
fn the_pipeline_reads_the_stop_of_a_zone_through_stop_alone() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let found = scan(&src);
    assert!(
        found.is_empty(),
        "a read of the stop of a zone outside `stop.rs`. Read it through `stop::served` or \
         `stop::stopped`, at the clock of the query, so a copy past its deadline reads as \
         stopped. `stop::published_alone` is for the builds that the guard names, and \
         `stop::published` is for `past_a_cut` alone:\n{}",
        found.join("\n")
    );
}

/// Each form of a read that the guard refuses, alone in a file of a scratch tree.
#[test]
fn each_form_of_a_read_of_the_stop_is_refused() {
    let forms = [
        "zone.stopped()",
        "zone . stopped ( )",
        "zone\n        .stopped()",
        "zone::Zone::stopped(zone)",
        "Zone :: stopped",
        "zones.first().and_then(zone::Zone::stopped)",
        "<zone::Zone>::stopped(z)",
        "zones.exit(&name)",
        "zone::Zones::exit_by_route",
        "zones.zones_on_chain(&name)",
        "zones\n        .zones_on_chain(&name)",
    ];
    for form in forms {
        let tree = Scratch::new(&[
            ("lib.rs", "mod route;\n"),
            (
                "route.rs",
                &format!("fn read() {{\n    let _ = {form};\n}}\n"),
            ),
        ]);
        let found = scan(&tree.src);
        assert_eq!(found.len(), 1, "{form:?}: {found:?}");
        assert!(found[0].starts_with("route.rs:"), "{form:?}: {found:?}");
    }
    // A read of the published stop alone outside the functions that may take it, and an import of
    // it, which no function holds.
    let alone = [
        "fn read() {\n    let _ = stop::published_alone(zone);\n}\n",
        "fn addresses_in() {}\n\nfn read() {\n    crate::stop::published_alone(zone);\n}\n",
        "use crate::stop::{self, published_alone};\n",
        "fn local_answer() {\n    stop::published_alone(zone);\n}\n",
        "fn route_kind() {\n    let _ = stop::published(zone, &clock);\n}\n",
        "fn past_a_cut() {}\n\nfn read() {\n    crate::stop :: published(zone, clock);\n}\n",
        "use crate::stop::{self, published};\n\nfn past_a_cut() {\n    published(zone, clock);\n}\n",
        "use crate::stop::{\n    self,\n    published,\n};\n",
    ];
    for text in alone {
        let tree = Scratch::new(&[("lib.rs", "mod route;\n"), ("route.rs", text)]);
        let found = scan(&tree.src);
        assert_eq!(found.len(), 1, "{text:?}: {found:?}");
        assert!(found[0].starts_with("route.rs:"), "{text:?}: {found:?}");
    }
    // A test module declared in a comment or a string is no test module: the file stays
    // production, and its read is refused.
    let refused = "fn read() {\n    zone.stopped();\n}\n";
    let hidden = [
        "/*\n#[cfg(test)]\nmod route;\n*/\nmod route;\n",
        "/* #[cfg(test)] mod route; */ mod route;\n",
        "const NOTE: &str = r#\"\n#[cfg(test)]\nmod route;\n\"#;\nmod route;\n",
        "const NOTE: &str = \"\n#[cfg(test)]\nmod route {\n}\n\";\nmod route;\n",
    ];
    for lib in hidden {
        let tree = Scratch::new(&[("lib.rs", lib), ("route.rs", refused)]);
        assert_eq!(scan(&tree.src), ["route.rs:2"], "{lib:?}");
    }
    // The guard names the line.
    let tree = Scratch::new(&[
        ("lib.rs", "mod route;\n"),
        (
            "route.rs",
            "fn one() {}\n\nfn read() {\n    zone::Zone::stopped(zone);\n}\n",
        ),
    ]);
    assert_eq!(scan(&tree.src), ["route.rs:4"]);
}

/// Each control passes: a read through `stop`, the read of `stop.rs` itself, the words in a comment
/// or a string, a longer name, and each refused form in a file or a module that only a test builds.
#[test]
fn a_read_through_stop_and_the_reads_of_tests_pass() {
    let refused = "fn read() {\n    zone.stopped();\n    zones.exit(&name);\n}\n";
    let controls: [&[(&str, &str)]; 13] = [
        &[
            ("lib.rs", "mod route;\nmod designation;\n"),
            (
                "route.rs",
                "fn addresses_in(zone: &Zone) -> Vec<IpAddr> {\n    if stop::published_alone(zone) \
                 {\n        return Vec::new();\n    }\n    Vec::new()\n}\n",
            ),
            (
                "designation.rs",
                "pub fn local_answer(zones: &Zones) -> Vec<IpAddr> {\n    let read = |zone| \
                 crate::stop::published_alone(zone);\n    Vec::new()\n}\n",
            ),
        ],
        &[
            ("lib.rs", "mod stop;\n"),
            ("stop.rs", "pub(crate) fn published_alone() {}\n"),
        ],
        &[
            ("lib.rs", "mod route;\n"),
            (
                "route.rs",
                "fn past_a_cut(zone: &Zone, clock: &Clock) -> bool {\n    \
                 !stop::published(zone, clock)\n}\n",
            ),
        ],
        &[
            ("lib.rs", "mod rate;\n"),
            (
                "rate.rs",
                "use crate::stop::{self, Clock};\n\nfn read() {\n    let published = later();\n    \
                 let _ = published;\n    stops::published_by(x);\n}\n",
            ),
        ],
        &[
            ("lib.rs", "mod route;\n"),
            (
                "route.rs",
                "fn read() {\n    stop::served(zone, clock);\n    stop::stopped(zone, clock);\n    \
                 crate::stop::stopped(zone, &clock);\n}\n",
            ),
        ],
        &[("lib.rs", "mod stop;\n"), ("stop.rs", refused)],
        &[
            ("lib.rs", "mod route;\n"),
            (
                "route.rs",
                "/// Unlike `Zone::stopped`, and `zones.exit(name)`.\n// zone.stopped()\n\
                 /* zone\n.stopped() */\nfn read() {\n    let _ = \"stopped()\";\n    \
                 let _ = r#\"zone.stopped()\"#;\n    let _ = '.';\n}\n",
            ),
        ],
        &[
            ("lib.rs", "mod route;\n"),
            (
                "route.rs",
                "fn read() {\n    zone.with_stopped(x);\n    zone.stopped_from(r);\n    \
                 zone.stopped_at(t);\n    policy.leads_into_stopped(q);\n    \
                 answer.exit.is_none();\n    exit_code();\n}\n",
            ),
        ],
        &[
            ("lib.rs", "#[cfg(test)]\nmod tests;\n"),
            ("tests.rs", refused),
        ],
        &[
            (
                "lib.rs",
                "#[cfg(test)]\n#[allow(clippy::unwrap_used)]\nmod tests;\n",
            ),
            ("tests/deep.rs", refused),
            ("tests.rs", "mod deep;\n"),
        ],
        &[
            ("lib.rs", "mod route;\n"),
            (
                "route.rs",
                &format!("fn plain() {{}}\n\n#[cfg(test)]\nmod tests {{\n{refused}}}\n"),
            ),
        ],
        &[
            ("lib.rs", "mod route;\n"),
            (
                "route.rs",
                &format!("#[cfg(all(test, unix))]\nmod tests {{\n    mod inner;\n{refused}}}\n"),
            ),
            ("route/tests/inner.rs", refused),
        ],
        &[
            ("lib.rs", "#[cfg(test)]\nmod tests {\n    mod helper;\n}\n"),
            ("tests/helper.rs", refused),
        ],
    ];
    for (at, files) in controls.iter().enumerate() {
        let tree = Scratch::new(files);
        assert_eq!(scan(&tree.src), Vec::<String>::new(), "control {at}");
    }
    // The control of the controls: the same read in a production module is refused.
    let tree = Scratch::new(&[("lib.rs", "mod tests;\n"), ("tests.rs", refused)]);
    assert_eq!(scan(&tree.src).len(), 2);
}

/// A tree of source files under a folder of its own, gone when the value goes.
struct Scratch {
    root: PathBuf,
    src: PathBuf,
}

impl Scratch {
    fn new(files: &[(&str, &str)]) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "stops-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let src = root.join("src");
        for (path, text) in files {
            let path = src.join(path);
            fs::create_dir_all(path.parent().expect("a file has a folder")).expect("a folder");
            fs::write(&path, text).expect("a scratch file");
        }
        Self { root, src }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Each refused read of the production files under `src`, as `path:line`, the path relative to
/// `src`, in path order.
fn scan(src: &Path) -> Vec<String> {
    let mut files = Vec::new();
    walk(src, src, &mut files);
    files.sort();
    let files: Vec<(String, String)> = files
        .into_iter()
        .map(|(path, text)| (path, blanked(&text)))
        .collect();
    let skipped = test_only(&files);
    let mut found = Vec::new();
    for (path, text) in &files {
        if skipped.contains(path) || path == READER {
            continue;
        }
        let production = without_test_modules(text);
        let mut lines = reads(&production);
        lines.extend(
            alone_reads(&production)
                .into_iter()
                .filter(|(_, function)| {
                    !ALONE_IN
                        .iter()
                        .any(|(file, name)| file == path && Some(*name) == function.as_deref())
                })
                .map(|(line, _)| line),
        );
        lines.extend(
            mark_reads(&production)
                .into_iter()
                .filter(|(_, function)| {
                    !MARKS_IN
                        .iter()
                        .any(|(file, name)| file == path && Some(*name) == function.as_deref())
                })
                .map(|(line, _)| line),
        );
        lines.sort_unstable();
        lines.dedup();
        for line in lines {
            found.push(format!("{path}:{line}"));
        }
    }
    found
}

/// Each read of [`ALONE`] in `text`, which is blanked: its line, and the name of the function that
/// holds it, if one does.
fn alone_reads(text: &str) -> Vec<(usize, Option<String>)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let chars: Vec<char> = line.chars().collect();
        let word: Vec<char> = ALONE.chars().collect();
        let held = (0..chars.len()).any(|start| {
            chars[start..].starts_with(&word)
                && (start == 0 || !is_ident(chars[start - 1]))
                && chars.get(start + word.len()).is_none_or(|&c| !is_ident(c))
        });
        if held {
            found.push((at + 1, function_of(&lines, at)));
        }
    }
    found
}

/// Each read of the path `stop::published` ([`MARKS`]) in `text`, which is blanked, with spaces
/// allowed around the `::`, and each import of it in a group after `stop::`, such as
/// `use crate::stop::{self, published};`, which lets a bare call read it: its line, and the name
/// of the function that holds it, if one does. A bare `published` elsewhere, such as a local value,
/// is no read.
fn mark_reads(text: &str) -> Vec<(usize, Option<String>)> {
    let lines: Vec<&str> = text.lines().collect();
    let module: Vec<char> = "stop".chars().collect();
    let word: Vec<char> = MARKS.chars().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let chars: Vec<char> = line.chars().collect();
        let held = (0..chars.len()).any(|start| {
            if !chars[start..].starts_with(&module) || (start > 0 && is_ident(chars[start - 1])) {
                return false;
            }
            let mut i = start + module.len();
            while chars.get(i) == Some(&' ') {
                i += 1;
            }
            if chars.get(i) != Some(&':') || chars.get(i + 1) != Some(&':') {
                return false;
            }
            i += 2;
            while chars.get(i) == Some(&' ') {
                i += 1;
            }
            match chars.get(i) {
                Some('{') => group_names(&lines, at, i, &word),
                _ => {
                    chars[i.min(chars.len())..].starts_with(&word)
                        && chars.get(i + word.len()).is_none_or(|&c| !is_ident(c))
                }
            }
        });
        if held {
            found.push((at + 1, function_of(&lines, at)));
        }
    }
    found
}

/// Whether the group that opens at column `open` of line `at`, `{` up to its matching `}` and over
/// as many lines as it takes, holds `word` as a whole name.
fn group_names(lines: &[&str], at: usize, open: usize, word: &[char]) -> bool {
    let mut depth = 0usize;
    let mut name = String::new();
    let target: String = word.iter().collect();
    for (k, line) in lines.iter().enumerate().skip(at) {
        let skip = if k == at { open } else { 0 };
        for c in line.chars().skip(skip).chain(['\n']) {
            if is_ident(c) {
                name.push(c);
                continue;
            }
            if name == target {
                return true;
            }
            name.clear();
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// The name of the function whose body holds line `at`: the nearest `fn` above it whose body has
/// not closed, a body closing at the `}` of the indent of its `fn`.
fn function_of(lines: &[&str], at: usize) -> Option<String> {
    let mut deeper_than = usize::MAX;
    for k in (0..at).rev() {
        let line = lines[k];
        let indent = line.len() - line.trim_start().len();
        if indent >= deeper_than {
            continue;
        }
        let mut item = strip_visibility(line.trim_start());
        for word in ["const ", "async ", "unsafe "] {
            item = item.strip_prefix(word).unwrap_or(item);
        }
        let Some(rest) = item.strip_prefix("fn ") else {
            continue;
        };
        let close = format!("{}}}", " ".repeat(indent));
        if lines[k + 1..at].iter().any(|line| line.trim_end() == close) {
            deeper_than = indent;
            continue;
        }
        return Some(rest.chars().take_while(|&c| is_ident(c)).collect());
    }
    None
}

/// Adds each `.rs` file under `folder` to `found`, with its path relative to `top`.
fn walk(top: &Path, folder: &Path, found: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("a source folder is readable").path();
        if path.is_dir() {
            walk(top, &path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let relative = path
                .strip_prefix(top)
                .expect("a file lies under the root")
                .to_string_lossy()
                .replace('\\', "/");
            found.push((relative, fs::read_to_string(&path).expect("a UTF-8 file")));
        }
    }
}

/// `text` with each comment, string literal and char literal blanked to spaces, the line breaks
/// kept, so a line number of the result is the line of the source.
fn blanked(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let blank = |out: &mut String, c: char| out.push(if c == '\n' { '\n' } else { ' ' });
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                blank(&mut out, chars[i]);
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    blank(&mut out, chars[i]);
                    i += 1;
                }
            }
        } else if c == 'r' && matches!(next, Some('#' | '"')) && !ident_before(&chars, i) {
            // A raw string: `r`, its hashes, a quote, and the same hashes after the closing quote.
            let mut hashes = 0;
            let mut j = i + 1;
            while chars.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if chars.get(j) != Some(&'"') {
                out.push(c);
                i += 1;
                continue;
            }
            let mut end = j + 1;
            while end < chars.len()
                && !(chars[end] == '"' && (1..=hashes).all(|k| chars.get(end + k) == Some(&'#')))
            {
                end += 1;
            }
            let stop = (end + 1 + hashes).min(chars.len());
            for &c in &chars[i..stop] {
                blank(&mut out, c);
            }
            i = stop;
        } else if c == '"' {
            blank(&mut out, c);
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    blank(&mut out, chars[i]);
                    i += 1;
                }
                if i < chars.len() {
                    blank(&mut out, chars[i]);
                    i += 1;
                }
            }
            if i < chars.len() {
                blank(&mut out, chars[i]);
                i += 1;
            }
        } else if c == '\'' && (next == Some('\\') || chars.get(i + 2) == Some(&'\'')) {
            // A char literal, and not a lifetime: an escape, or one char and a closing quote.
            let mut end = i + 1;
            if chars.get(end) == Some(&'\\') {
                end += 2;
            } else {
                end += 1;
            }
            while end < chars.len() && chars[end] != '\'' {
                end += 1;
            }
            let stop = (end + 1).min(chars.len());
            for &c in &chars[i..stop] {
                blank(&mut out, c);
            }
            i = stop;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn ident_before(chars: &[char], at: usize) -> bool {
    at > 0 && is_ident(chars[at - 1])
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `text` with the lines of each inline test module blanked, the line breaks kept.
fn without_test_modules(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut kept: Vec<&str> = lines.clone();
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].starts_with("#[") {
            i += 1;
            continue;
        }
        let mut end = i;
        while end < lines.len() && lines[end].starts_with("#[") {
            end += 1;
        }
        let test = lines[i..end].iter().any(|line| is_test_cfg(line));
        if test && end < lines.len() && opened_name(lines[end]).is_some() {
            let close = (end + 1..lines.len())
                .find(|&k| lines[k] == "}")
                .unwrap_or(lines.len() - 1);
            for line in &mut kept[i..=close] {
                *line = "";
            }
            i = close + 1;
        } else {
            i = end;
        }
    }
    kept.join("\n")
}

/// Whether an attribute line puts its item behind a test build alone: `#[cfg(test)]` or
/// `#[cfg(all(test, ...))]`, never `any(test, ...)`.
fn is_test_cfg(line: &str) -> bool {
    let line = line.trim_start();
    line == "#[cfg(test)]" || line.starts_with("#[cfg(all(test,")
}

/// `line` without a leading `pub` or `pub(...)`.
fn strip_visibility(line: &str) -> &str {
    let Some(rest) = line.strip_prefix("pub") else {
        return line;
    };
    if let Some(inner) = rest.strip_prefix('(') {
        return inner.split_once(") ").map_or(line, |(_, after)| after);
    }
    rest.strip_prefix(' ').unwrap_or(line)
}

fn is_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The name of the module that `line` opens with a body, if it does.
fn opened_name(line: &str) -> Option<&str> {
    let name = strip_visibility(line)
        .strip_prefix("mod ")?
        .strip_suffix(" {")?;
    is_name(name).then_some(name)
}

/// The name of the module that `line` declares with no body, if it does.
fn declared_name(line: &str) -> Option<&str> {
    let name = strip_visibility(line)
        .strip_prefix("mod ")?
        .strip_suffix(';')?;
    is_name(name).then_some(name)
}

/// The attribute lines right above line `at`.
fn attributes_above<'a>(lines: &[&'a str], at: usize) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut i = at;
    while i > 0 && lines[i - 1].trim_start().starts_with("#[") {
        i -= 1;
        found.push(lines[i]);
    }
    found
}

/// The files that only a test builds, by their paths relative to `src`.
fn test_only(files: &[(String, String)]) -> BTreeSet<String> {
    let known: BTreeSet<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    let mut found = BTreeSet::new();
    for (path, text) in files {
        let lines: Vec<&str> = text.lines().collect();
        let (folder, file) = path.rsplit_once('/').unwrap_or(("", path));
        let stem = file.strip_suffix(".rs").unwrap_or(file);
        let base = match (file, folder) {
            ("lib.rs" | "main.rs" | "mod.rs", folder) => folder.to_owned(),
            (_, "") => stem.to_owned(),
            (_, folder) => format!("{folder}/{stem}"),
        };
        let join = |dir: &str, name: &str| match dir {
            "" => name.to_owned(),
            dir => format!("{dir}/{name}"),
        };
        // The folder of the column-0 test module that the scan is inside, if any.
        let mut inside: Option<String> = None;
        for (at, line) in lines.iter().enumerate() {
            if let Some(dir) = &inside {
                if *line == "}" {
                    inside = None;
                } else if let Some(name) = declared_name(line.trim_start()) {
                    found.insert(join(dir, &format!("{name}.rs")));
                    found.insert(join(dir, &format!("{name}/mod.rs")));
                }
                continue;
            }
            if line.starts_with(' ') || line.starts_with('#') {
                continue;
            }
            if !attributes_above(&lines, at)
                .iter()
                .any(|line| is_test_cfg(line))
            {
                continue;
            }
            if let Some(name) = declared_name(line) {
                found.insert(join(&base, &format!("{name}.rs")));
                found.insert(join(&base, &format!("{name}/mod.rs")));
            } else if let Some(name) = opened_name(line) {
                let dir = join(&base, name);
                found.insert(format!("{dir}/"));
                inside = Some(dir);
            }
        }
    }
    // Everything under the folder of a test-only module is test-only too.
    let folders: Vec<String> = found
        .iter()
        .map(|path| match path.strip_suffix("/mod.rs") {
            Some(folder) => format!("{folder}/"),
            None => match path.strip_suffix(".rs") {
                Some(stem) => format!("{stem}/"),
                None => path.clone(),
            },
        })
        .collect();
    known
        .iter()
        .filter(|path| {
            found.contains(**path) || folders.iter().any(|folder| path.starts_with(folder))
        })
        .map(|path| (*path).to_owned())
        .collect()
}

/// The line of each refused read in `text`, which is blanked: a method call of `stopped`, or of a
/// read of `zone::Zones` alone, and a path that ends at one of those names, but `stop::stopped`.
fn reads(text: &str) -> Vec<usize> {
    let chars: Vec<char> = text.chars().collect();
    let line_of = |at: usize| chars[..at].iter().filter(|&&c| c == '\n').count() + 1;
    let skip_space = |mut at: usize| {
        while at < chars.len() && chars[at].is_whitespace() {
            at += 1;
        }
        at
    };
    let names: Vec<&str> = std::iter::once("stopped").chain(ZONES_READS).collect();
    let mut lines = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let (method, after) = match (chars[i], chars.get(i + 1)) {
            ('.', _) if chars.get(i + 1) != Some(&'.') && (i == 0 || chars[i - 1] != '.') => {
                (true, i + 1)
            }
            (':', Some(':')) => (false, i + 2),
            _ => {
                i += 1;
                continue;
            }
        };
        let start = skip_space(after);
        let mut end = start;
        while end < chars.len() && is_ident(chars[end]) {
            end += 1;
        }
        let word: String = chars[start..end].iter().collect();
        if names.contains(&word.as_str()) {
            let refused = match method {
                true => chars.get(skip_space(end)) == Some(&'('),
                false => !path_through_stop(&chars, i),
            };
            if refused {
                lines.push(line_of(start));
            }
        }
        i = end.max(i + 1);
    }
    lines.dedup();
    lines
}

/// Whether the path whose `::` is at `at` goes through the module `stop`: the segment before it is
/// the word `stop`.
fn path_through_stop(chars: &[char], at: usize) -> bool {
    let mut end = at;
    while end > 0 && chars[end - 1].is_whitespace() {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && is_ident(chars[start - 1]) {
        start -= 1;
    }
    chars[start..end].iter().collect::<String>() == "stop"
}
