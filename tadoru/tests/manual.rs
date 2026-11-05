//! What every page in `manual/` must be true of.
//!
//! The manual is for whoever runs the server, and the design tree is for whoever changes
//! the code. A page here that points into `docs/` sends a reader to a file about a
//! decision rather than about their server, so no page does (`AGENTS.md`). This is the
//! test that keeps it that way, over every page at once rather than per page.
//!
//! The pages held to a list the code owns have their own tests beside that code:
//! `manual/configuration.md` in `crates/config/src/raw.rs`, `manual/cli.md` in
//! `tadoru/src/main.rs`, and the generated `manual/api.md` in
//! `crates/api/src/reference.rs`. `manual/observability.md` names every metric, and the
//! names live in six crates, so its test is here and reads their `telemetry.rs` files.

// A test panics where a program would answer, and that is the point of `expect` here: the
// message says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

/// The `manual/` directory, from this crate.
fn manual() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .join("manual")
}

/// Every page, by name and content.
fn pages() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(manual()).expect("manual/ is there") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_some_and(|kind| kind == "md") {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.push((name, std::fs::read_to_string(&path).expect("a page reads")));
        }
    }
    out.sort();
    assert!(out.len() > 5, "manual/ has almost nothing in it");
    out
}

/// The line a needle is on, for a failure somebody has to find.
fn line_of(page: &str, needle: &str) -> String {
    page.lines()
        .find(|line| line.contains(needle))
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// No page points into the design tree, or names it.
///
/// A `manual/` page links to another `manual/` page, and to a standard or a project
/// outside this repository. It does not link into `docs/`, because the reader of one tree
/// is not the reader of the other. The word itself is refused as well: `../docs` with no
/// slash after it was a link this test used to pass, and "the design tree" is what the
/// manual calls that tree in prose. Found by review.
#[test]
fn no_page_points_into_the_design_tree() {
    for (name, page) in pages() {
        assert!(
            !page.contains("docs"),
            "manual/{name} names the design tree, and the words for it here are \
             \"the design tree\": {}",
            line_of(&page, "docs")
        );
    }
}

/// No page names a design file.
///
/// `06-config-cli.md` is a pointer into the design tree with the path left off, so a page
/// that names one sends a reader looking for a file the manual does not hold. The manual's
/// own pages have no number in front of them, so the rule is the numbering. Found by
/// review, which was right that the two tests above let this through.
#[test]
fn no_page_names_a_design_file() {
    for (name, page) in pages() {
        let found = page.split_whitespace().find(|word| design_file(word));
        assert!(
            found.is_none(),
            "manual/{name} names a design file: {}",
            found.unwrap_or_default()
        );
    }
}

/// True for a word that is a numbered design file, however it is punctuated.
///
/// The word arrives with whatever is around it: a backtick, a bracket, a comma. So this
/// takes the characters a file name is made of and asks about those.
fn design_file(word: &str) -> bool {
    let trimmed: String = word
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || *character == '-' || *character == '.'
        })
        .collect();
    // The trailing stop of the sentence the citation ends, before the suffix is looked for. A
    // version of this that did not trim it let `(`02-atomic-list-compilation.md`).` through, and
    // the generated page carried a design file name for a while. Found by review of that page.
    let Some(stem) = trimmed.trim_end_matches('.').strip_suffix(".md") else {
        return false;
    };
    let mut pieces = stem.split('-');
    let numbered = pieces.next().is_some_and(|number| {
        number.len() == 2 && number.chars().all(|digit| digit.is_ascii_digit())
    });
    numbered && pieces.next().is_some()
}

/// No page says where a rule came from.
///
/// "Found by review" is the design tree's own note about how a decision was reached.
/// Whoever runs the server needs the rule and the reason for it, and not the history of
/// the argument. The generated page is what let one through: a doc comment on a type ends
/// up in `manual/api.md` word for word, so the note travelled with it.
#[test]
fn no_page_says_where_a_rule_came_from() {
    for (name, page) in pages() {
        assert!(
            !page.contains("ound by review"),
            "manual/{name} carries a review note: {}",
            line_of(&page, "ound by review")
        );
    }
}

/// No page cites a decision.
///
/// An `ADR-000` marker means nothing without the log it is in, and the log is in `docs/`.
/// The page states what the server does, and the reason where the reason changes what
/// somebody does.
#[test]
fn no_page_cites_a_decision() {
    for (name, page) in pages() {
        assert!(
            !page.contains("ADR-"),
            "manual/{name} cites a decision: {}",
            line_of(&page, "ADR-")
        );
    }
}

/// Every metric name that a `telemetry.rs` of the workspace declares, sorted.
///
/// A metric is a `pub const` whose value starts with `dns_`, which is how each crate names the
/// metrics it records, in its `telemetry.rs`, and the store of the accounts in `auth.rs`. The file
/// is read as text, because six crates hold the names and none of
/// them depends on the others.
fn metric_names() -> Vec<String> {
    let crates = manual()
        .parent()
        .expect("the workspace root is one directory up")
        .join("crates");
    let mut names = Vec::new();
    // The telemetry module of each crate, and the store of the accounts, whose names live beside
    // it (ADR-328).
    let files = std::fs::read_dir(&crates)
        .expect("crates/ is there")
        .map(|entry| {
            entry
                .expect("a directory entry")
                .path()
                .join("src/telemetry.rs")
        })
        .chain([crates.join("state/src/auth.rs")]);
    for telemetry in files {
        let Ok(text) = std::fs::read_to_string(&telemetry) else {
            continue;
        };
        for line in text.lines() {
            let Some(rest) = line.trim().strip_prefix("pub const ") else {
                continue;
            };
            let Some((_, value)) = rest.split_once(": &str = \"") else {
                continue;
            };
            if let Some(name) = value.strip_suffix("\";")
                && name.starts_with("dns_")
            {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    names.dedup();
    assert!(
        names.len() > 50,
        "the telemetry files name almost no metric"
    );
    names
}

/// `manual/observability.md` lists every metric, and no metric that is not there.
///
/// The page has one table row per metric, with the name alone in the first cell. A row of
/// another table, such as an alert, holds an expression there and is not read. A metric that
/// arrives without its row fails here, and so does a row for a metric that went away.
#[test]
fn the_page_of_metrics_names_every_metric() {
    let page = std::fs::read_to_string(manual().join("observability.md"))
        .expect("manual/observability.md reads");
    let rows: Vec<String> = page
        .lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|rest| rest.split_once('`'))
        .map(|(name, _)| name.to_string())
        .filter(|name| {
            name.starts_with("dns_")
                && name.chars().all(|character| {
                    character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
                })
        })
        .collect();
    let names = metric_names();
    for name in &names {
        assert!(
            rows.contains(name),
            "manual/observability.md has no row for the metric {name}"
        );
    }
    for row in &rows {
        assert!(
            names.contains(row),
            "manual/observability.md has a row for {row}, which no telemetry.rs declares"
        );
    }
}

/// `manual/backup.md` on a frozen journal at a restore (task 18b, decision 91 BP-002). A restore
/// refuses a frozen journal that the serial witness after it leaves out of reach of a thaw, so the
/// page no longer says that every frozen journal that no thaw takes gives a warning and the restore
/// goes on, and it names the refusal and its way out. The words are read with the line breaks
/// folded, so a break inside the old sentence does not hide it. Break: put the old sentence back.
#[test]
fn the_backup_page_names_the_refusal_of_a_frozen_journal() {
    let page = std::fs::read_to_string(manual().join("backup.md")).expect("backup.md reads");
    let folded = page.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !folded.contains(
            "a frozen journal that no thaw can take gives a warning, and the restore goes on"
        ),
        "manual/backup.md still says that the restore goes on over every such journal"
    );
    for words in [
        "too far past the freeze for a thaw to pass it in one step, the restore is refused",
        "the cut, the statement of the freeze, a start and the thaw",
        "`tadoru zone journal settle-freeze`",
        "A frozen journal inside the reach of a thaw gives a warning, and the restore goes on",
    ] {
        assert!(
            folded.contains(words),
            "manual/backup.md does not say {words:?}"
        );
    }
}

/// `manual/zones.md` on a hand edit of a zone with no update rule (R-B8-003 of r-b8). Once the
/// serial witness is open, a crash after the row of a change and before the change leaves the
/// zone a journal entry at the next start, so a hand edit waits for its checkpoint: the page names
/// that exception beside the rule that such a zone takes a hand edit at once. Break: drop it.
#[test]
fn the_zones_page_names_the_hand_edit_that_a_crash_holds_back() {
    let page = std::fs::read_to_string(manual().join("zones.md")).expect("zones.md reads");
    let folded = page.split_whitespace().collect::<Vec<_>>().join(" ");
    for words in [
        "A zone without an update rule takes a hand edit at once.",
        "where the server stopped after it wrote the serial witness of a change and before the \
         change itself",
        "a hand edit is then refused until its checkpoint, five minutes after it",
    ] {
        assert!(
            folded.contains(words),
            "manual/zones.md does not say {words:?}"
        );
    }
}

/// The count of `README.md` is the count of `manual/rfcs.md`: "Tadoru implements N RFCs ... and M
/// drafts" names as many RFCs and drafts as the page has rows, one row for each (review R-NTB-005).
/// Break: add a row to the page and leave the count.
#[test]
fn the_readme_counts_the_rows_of_the_page_of_rfcs() {
    let page = std::fs::read_to_string(manual().join("rfcs.md")).expect("rfcs.md reads");
    let readme = std::fs::read_to_string(manual().parent().expect("the root").join("README.md"))
        .expect("README.md reads");
    let rows = |prefix: &str| page.lines().filter(|line| line.starts_with(prefix)).count();
    let claim = format!(
        "Tadoru implements {} RFCs (Requests for Comments) and {} drafts",
        rows("| [RFC "),
        rows("| [draft-")
    );
    assert!(readme.contains(&claim), "README.md does not say {claim:?}");
}
