//! What every page in `docs/` must be true of.
//!
//! The manual is for whoever runs the server, and the design tree is for whoever changes the code.
//! A page here that points into the design tree sends a reader to a file about a decision rather
//! than about their server, so no page does. This is the test that keeps it that way, over every
//! page at once rather than per page.
//!
//! The pages held to a list the code owns have their own tests beside that code:
//! `docs/server/configuration.md` in `crates/settings/src/raw.rs`, `docs/server/cli.md` in
//! `tadoru/src/main.rs`, and the generated `docs/server/api.md` in
//! `crates/api/src/reference.rs`. `docs/server/observability.md` names every metric, and the
//! names live in many crates, so its tests are here, in `manual/metrics.rs`, and read the sources.
//! `docs/server/crates.md` names every crate of `crates/`, and its test is here too, because the
//! list is the directory and no one crate owns it.

// A test panics where a program would answer, and that is the point of `expect` here: the
// message says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

#[path = "manual/metrics.rs"]
mod metrics;

/// The `docs/` directory, from this crate. It holds the index of the manual, `README.md`.
fn manual() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .join("docs")
}

/// The `docs/server/` directory: the pages of the server.
fn server() -> PathBuf {
    manual().join("server")
}

/// The index and every page of the server, by name under `docs/` and content.
fn pages() -> Vec<(String, String)> {
    let mut out = vec![(
        String::from("README.md"),
        std::fs::read_to_string(manual().join("README.md")).expect("the index reads"),
    )];
    for entry in std::fs::read_dir(server()).expect("docs/server/ is there") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_some_and(|kind| kind == "md") {
            let name = path
                .file_name()
                .map(|name| format!("server/{}", name.to_string_lossy()))
                .unwrap_or_default();
            out.push((name, std::fs::read_to_string(&path).expect("a page reads")));
        }
    }
    out.sort();
    assert!(out.len() > 5, "docs/server/ has almost nothing in it");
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

/// The name of the repository of the design tree, written in two parts: no file of the code holds
/// it whole.
const DESIGN_REPOSITORY: &str = concat!("tadoru-", "docs");

/// The first pointer into the design tree on `page`: the name of the repository that holds it, or a
/// path into one of its folders, which are numbered. A path of the manual holds no number, so it
/// passes.
fn design_path(page: &str) -> Option<&str> {
    let numbered = page.match_indices("docs/").find(|(at, word)| {
        let folder = &page.as_bytes()[at + word.len()..];
        matches!(folder, [a, b, b'-', ..] if a.is_ascii_digit() && b.is_ascii_digit())
    });
    page.contains(DESIGN_REPOSITORY)
        .then_some(DESIGN_REPOSITORY)
        .or(numbered.map(|(_, word)| word))
}

/// No page points into the design tree.
///
/// A `docs/` page links to another `docs/` page, and to a standard or a project outside this
/// repository. It does not point into the repository of the design tree, because the reader of one
/// is not the reader of the other. Found by review.
#[test]
fn no_page_points_into_the_design_tree() {
    for (name, page) in pages() {
        if let Some(found) = design_path(&page) {
            panic!(
                "docs/{name} points into the design tree: {}",
                line_of(&page, found)
            );
        }
    }
}

/// The check of the pages itself, both ways. Break: refuse every `docs/`, or drop either rule.
#[test]
fn the_design_tree_check_tells_a_design_path_from_a_page() {
    for text in [
        format!("[a](https://github.com/bitcldr/{DESIGN_REPOSITORY})"),
        format!("see {DESIGN_REPOSITORY}/server/README.md"),
        format!("[a](../../docs/{}-a-phase/a-page.md)", "07"),
        format!("see `docs/{}-a-folder/`", "00"),
    ] {
        assert!(design_path(&text).is_some(), "{text}");
    }
    for text in [
        "the manual page `docs/server/dns-client.md` says",
        "[a](docs/README.md) and [b](../console/zones.md)",
        "git clone https://github.com/bitcldr/tadoru.git && cd docs/",
        "docs/2 pages, and docs/10 more",
    ] {
        assert_eq!(design_path(text), None, "{text}");
    }
}

/// No page names a design file.
///
/// A numbered file name of the design tree is a pointer with the path left off, so a page that
/// names one sends a reader looking for a file the manual does not hold. The manual's own pages
/// have no number in front of them, so the rule is the numbering. Found by review, which was right
/// that the two tests above let this through.
#[test]
fn no_page_names_a_design_file() {
    for (name, page) in pages() {
        let found = page.split_whitespace().find(|word| design_file(word));
        assert!(
            found.is_none(),
            "docs/{name} names a design file: {}",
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
    // version of this that did not trim it let `.` through, and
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
/// up in `docs/server/api.md` word for word, so the note travelled with it.
#[test]
fn no_page_says_where_a_rule_came_from() {
    for (name, page) in pages() {
        assert!(
            !page.contains("ound by review"),
            "docs/{name} carries a review note: {}",
            line_of(&page, "ound by review")
        );
    }
}

/// The marker of a decision record, written in two parts: the maintainer wants no file of the
/// code to hold it, this one included.
const RECORD: &str = concat!("A", "DR-");

/// No page cites a decision.
///
/// A numbered decision marker means nothing without the log it is in, and the log is not in this
/// repository. The page states what the server does, and the reason where the reason changes what
/// somebody does.
#[test]
fn no_page_cites_a_decision() {
    for (name, page) in pages() {
        assert!(
            !page.contains(RECORD),
            "docs/{name} cites a decision: {}",
            line_of(&page, RECORD)
        );
    }
}

/// No page says that the server refuses a secondary catalog zone or makes no member of one. The
/// kind is served, and its sync makes and deletes the members. The text of each page is read with
/// its lines joined, so a claim that a line break splits is still found.
#[test]
fn no_page_says_that_the_server_makes_no_member() {
    const CLAIMS: [&str; 6] = [
        "serves no secondary catalog zone",
        "refuses a secondary catalog zone",
        "a change that writes a secondary catalog zone is refused",
        "makes no member",
        "runs no sync yet",
        "does not make members",
    ];
    for (name, page) in pages() {
        let text = page.split_whitespace().collect::<Vec<_>>().join(" ");
        for claim in CLAIMS {
            assert!(
                !text.contains(claim),
                "docs/{name} still says that the server {claim:?}"
            );
        }
    }
}

/// `docs/server/backup.md` on a frozen journal at a restore. A restore refuses a frozen journal
/// that the serial witness after it leaves out of reach of a thaw, so the page no longer says that
/// every frozen journal that no thaw takes gives a warning and the restore goes on, and it names
/// the refusal and its way out. The words are read with the line breaks folded, so a break inside
/// the old sentence does not hide it. Break: put the old sentence back.
#[test]
fn the_backup_page_names_the_refusal_of_a_frozen_journal() {
    let page = std::fs::read_to_string(server().join("backup.md")).expect("backup.md reads");
    let folded = page.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !folded.contains(
            "a frozen journal that no thaw can take gives a warning, and the restore goes on"
        ),
        "docs/server/backup.md still says that the restore goes on over every such journal"
    );
    for words in [
        "too far past the freeze for a thaw to pass it in one step, the restore is refused",
        "the cut, the statement of the freeze, a start and the thaw",
        "`tadoru zone journal settle-freeze`",
        "A frozen journal inside the reach of a thaw gives a warning, and the restore goes on",
    ] {
        assert!(
            folded.contains(words),
            "docs/server/backup.md does not say {words:?}"
        );
    }
}

/// The pages name the flag that replaces a restore that cannot finish: `backup.md` in its section,
/// with the preview and the run each, the mark that decides the next run, the build to stay on and
/// a Raspberry Pi, and the separate empty state root; `cli.md` with the flag in the table of the
/// restore; `troubleshooting.md` with each row of its words. No page says that a restore has no
/// way to finish, or takes no other archive. Breaks: drop the preview line; drop the Pi; drop a
/// row.
#[test]
fn the_pages_name_the_replace_of_a_restore_that_cannot_finish() {
    let folded = |name: &str| {
        let page = std::fs::read_to_string(server().join(name)).expect("the page reads");
        page.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let page = std::fs::read_to_string(server().join("backup.md")).expect("backup.md reads");
    let section = part_of(
        &page,
        "### Replace a restore that cannot finish",
        "### Where to keep the archive",
    )
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ");
    for words in [
        "tadoru restore other.tar.gz --replace-unfinished # Do it.",
        "tadoru restore other.tar.gz --replace-unfinished --yes",
        "the mark that stands decides the next run",
        "Stay on a build that has the flag until the restore finishes, on a node like a Raspberry Pi",
        "--state-dir <that directory>`, without `--replace-unfinished`",
    ] {
        assert!(
            section.contains(words),
            "the section of backup.md does not say {words:?}"
        );
    }
    let cli = folded("cli.md");
    assert!(
        cli.contains("`--restore-needs-pkcs12-password`, `--replace-unfinished` |")
            && cli.contains("`--replace-unfinished` replaces a restore of another archive"),
        "docs/server/cli.md does not name --replace-unfinished"
    );
    let troubleshooting = folded("troubleshooting.md");
    for row in [
        "| `zone Z: revision N, which this restore puts back, thaws the zone, and the journal here does not hold that thaw` |",
        "| `no restore stands unfinished here, so there is none for this run to replace` |",
        "| `the unfinished restore here is of this archive` |",
        "| `is the archive of the restore that this run replaces` |",
    ] {
        assert!(
            troubleshooting.contains(row),
            "docs/server/troubleshooting.md has no row {row:?}"
        );
    }
    for (name, page) in pages() {
        let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
        for words in ["no way to finish", "takes no other archive"] {
            assert!(!page.contains(words), "{name} says {words:?}");
        }
    }
}

/// `docs/server/zones.md` on a hand edit of a zone with no update rule. Once the serial witness
/// is open, a crash after the row of a change and before the change leaves the zone a journal entry
/// at the next start, so a hand edit waits for its checkpoint: the page names that exception beside
/// the rule that such a zone takes a hand edit at once. Break: drop it.
#[test]
fn the_zones_page_names_the_hand_edit_that_a_crash_holds_back() {
    let page = std::fs::read_to_string(server().join("zones.md")).expect("zones.md reads");
    let folded = page.split_whitespace().collect::<Vec<_>>().join(" ");
    for words in [
        "A zone without an update rule takes a hand edit at once.",
        "where the server stopped after it wrote the serial witness of a change and before the \
         change itself",
        "a hand edit is then refused until its checkpoint, five minutes after it",
    ] {
        assert!(
            folded.contains(words),
            "docs/server/zones.md does not say {words:?}"
        );
    }
}

/// The count of `README.md` is the count of `docs/server/rfcs.md`: "Tadoru implements N RFCs ...
/// and M drafts" names as many RFCs and drafts as the page has rows, one row for each. Break: add a
/// row to the page and leave the count.
#[test]
fn the_readme_counts_the_rows_of_the_page_of_rfcs() {
    let page = std::fs::read_to_string(server().join("rfcs.md")).expect("rfcs.md reads");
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

/// The crates of `crates/` that `docs/server/crates.md` must name: each directory there with a
/// `Cargo.toml`, sorted.
fn workspace_crates() -> Vec<String> {
    let crates = repository().join("crates");
    let mut names: Vec<String> = std::fs::read_dir(&crates)
        .expect("crates/ reads")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .map(|path| {
            path.file_name()
                .expect("a crate directory has a name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The crates that the table of `crates.md` names, as `| \`crates/<name>\`` in the first cell.
fn crates_in_table(page: &str) -> Vec<String> {
    let mut names: Vec<String> = page
        .lines()
        .filter_map(|line| line.strip_prefix("| `crates/"))
        .filter_map(|rest| rest.split_once('`'))
        .map(|(name, _)| name.to_string())
        .collect();
    names.sort();
    names
}

/// `docs/server/crates.md` has a row for each crate of `crates/` and no other, and it says how many there
/// are in the words "The Tadoru workspace has N crates and one binary". A new crate that arrives without its row fails here, and so does a row of a crate
/// that went away. Break: drop the row of `crates/http3-quic`, or set the count to 15.
#[test]
fn the_page_of_crates_names_every_crate() {
    let page = std::fs::read_to_string(server().join("crates.md")).expect("crates.md reads");
    let crates = workspace_crates();
    assert!(
        crates.len() > 10,
        "found {} crates, so the scan is wrong",
        crates.len()
    );
    assert_eq!(
        crates_in_table(&page),
        crates,
        "the rows of docs/server/crates.md"
    );
    let claim = format!(
        "The Tadoru workspace has {} crates and one binary",
        crates.len()
    );
    assert!(
        page.contains(&claim),
        "docs/server/crates.md does not say {claim:?}"
    );
}

/// The reader of the table takes the name of each row, and no other line.
#[test]
fn the_table_of_crates_reads_each_row_by_its_first_cell() {
    let page = "| Crate | Holds |\n| `crates/zone` | The engine |\n| `crates/api` | Routes |\n\
                | `tadoru` | The binary |\nSee `crates/state` for more.\n";
    assert_eq!(crates_in_table(page), vec!["api", "zone"]);
}

// ---- Links and anchors -------------------------------------------------------------------

use std::collections::{HashMap, HashSet};

/// The repository root, from this crate.
fn repository() -> PathBuf {
    manual()
        .parent()
        .expect("the repository root is above docs/")
        .to_path_buf()
}

/// The index and the pages of both parts of the manual live in these directories of the
/// repository.
fn manual_roots() -> Vec<PathBuf> {
    vec![manual(), server(), manual().join("console")]
}

/// The lines of a page that are prose: not inside a code fence.
fn prose_lines(page: &str) -> Vec<(usize, &str)> {
    let mut fenced = false;
    let mut out = Vec::new();
    for (index, line) in page.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
        } else if !fenced {
            out.push((index + 1, line));
        }
    }
    out
}

/// The anchor that a heading gets on GitHub: the text in lower case, the marks of the
/// Markdown and the punctuation dropped, each space a hyphen.
fn slug(heading: &str) -> String {
    let mut text = String::new();
    let mut rest = heading;
    // A link in a heading counts as its text.
    while let Some(open) = rest.find("](") {
        let close = rest[open..]
            .find(')')
            .map_or(rest.len(), |at| open + at + 1);
        text.push_str(&rest[..open]);
        rest = &rest[close..];
    }
    text.push_str(rest);
    text.chars()
        .filter(|c| !matches!(c, '`' | '*' | '['))
        .flat_map(char::to_lowercase)
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
            _ => None,
        })
        .collect()
}

/// Every anchor of a page. A heading that repeats gets `-1`, `-2` and so on, as it does on
/// GitHub. An `<a id="...">` that the page writes itself counts too, as in the generated
/// API page.
fn anchors(page: &str) -> HashSet<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut out = HashSet::new();
    for (_, line) in prose_lines(page) {
        let mut rest = line;
        while let Some(at) = rest.find("<a id=\"") {
            rest = &rest[at + 7..];
            let end = rest.find('"').unwrap_or(rest.len());
            out.insert(rest[..end].to_string());
        }
        let hashes = line.chars().take_while(|c| *c == '#').count();
        if (1..=6).contains(&hashes) && line[hashes..].starts_with(' ') {
            let base = slug(line[hashes..].trim().trim_end_matches('#').trim());
            let count = seen.entry(base.clone()).or_insert(0);
            out.insert(if *count == 0 {
                base
            } else {
                format!("{base}-{count}")
            });
            *count += 1;
        }
    }
    out
}

/// Every link target of a page with its line: the `](target)` of a link or an image, and a
/// reference definition `[name]: target`. The text of inline code is left out, and a span
/// of code can run over the lines of one paragraph, so its state lasts until a blank line
/// or a fence.
fn link_targets(page: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut fenced = false;
    // The length of the run of backticks that opened a span of code, while one is open.
    let mut open: Option<usize> = None;
    for (index, line) in page.lines().enumerate() {
        let number = index + 1;
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
            open = None;
            continue;
        }
        if fenced {
            continue;
        }
        if line.trim().is_empty() {
            open = None;
            continue;
        }
        let mut plain = String::new();
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '`' {
                let mut run = 1;
                while chars.peek() == Some(&'`') {
                    chars.next();
                    run += 1;
                }
                match open {
                    Some(length) if length == run => open = None,
                    Some(_) => {}
                    None => open = Some(run),
                }
            } else if open.is_none() {
                plain.push(c);
            }
        }
        let mut rest = plain.as_str();
        while let Some(at) = rest.find("](") {
            rest = &rest[at + 2..];
            let end = rest.find(')').unwrap_or(rest.len());
            let target = rest[..end].split_whitespace().next().unwrap_or("");
            out.push((number, target.to_string()));
            rest = &rest[end..];
        }
        let start = plain.trim_start();
        if start.starts_with('[')
            && let Some((_, target)) = start.split_once("]: ")
        {
            out.push((
                number,
                target.split_whitespace().next().unwrap_or("").to_string(),
            ));
        }
    }
    out
}

/// The file that a link names, if it is a file of this repository under `root` and every
/// name of its path has the case that the directory holds. A file system that ignores case
/// finds `Install.md`, and GitHub does not. The `..` of the link is resolved on the names,
/// so `../docs/server/install.md` is compared with what the directory holds under `docs`.
fn linked_file(dir: &Path, root: &Path, file: &str) -> Option<PathBuf> {
    let found = std::fs::canonicalize(dir.join(file)).ok()?;
    if !found.is_file() || !found.starts_with(root) {
        return None;
    }
    let mut named = std::fs::canonicalize(dir).ok()?;
    for part in file.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                named.pop();
            }
            name => named.push(name),
        }
    }
    (named == found).then_some(found)
}

/// The kinds of fault that a link can have.
#[derive(Debug, PartialEq, Eq)]
enum Fault {
    NoFile,
    NoHeading,
}

/// Every broken relative link and anchor of the pages in `dir`, whose links may reach any
/// file under `root`.
fn broken_links(dir: &Path, root: &Path) -> Vec<(String, usize, Fault, String)> {
    let root = std::fs::canonicalize(root).expect("the root is there");
    let mut pages = Vec::new();
    for entry in std::fs::read_dir(dir).expect("the manual directory is there") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_some_and(|kind| kind == "md") {
            pages.push(path);
        }
    }
    pages.sort();
    let mut problems = Vec::new();
    for path in &pages {
        let page = std::fs::read_to_string(path).expect("a page reads");
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        for (number, target) in link_targets(&page) {
            let external = target.contains("://") || target.starts_with("mailto:");
            if target.is_empty() || external {
                continue;
            }
            let (file, anchor) = target.split_once('#').unwrap_or((&target, ""));
            let destination = if file.is_empty() {
                Some(path.clone())
            } else {
                linked_file(dir, &root, file)
            };
            let fault = match destination {
                None => Some(Fault::NoFile),
                Some(there)
                    if !anchor.is_empty() && there.extension().is_some_and(|k| k == "md") =>
                {
                    let text = std::fs::read_to_string(&there).expect("a page reads");
                    (!anchors(&text).contains(anchor)).then_some(Fault::NoHeading)
                }
                Some(_) => None,
            };
            if let Some(fault) = fault {
                problems.push((name.clone(), number, fault, target));
            }
        }
    }
    problems
}

/// Every relative link and anchor of the index and of both parts of the manual leads somewhere.
#[test]
fn every_link_and_anchor_of_the_manuals_leads_somewhere() {
    for dir in manual_roots() {
        assert!(
            !page_names(&dir).is_empty(),
            "{} holds no page, so its links are not checked",
            dir.display()
        );
        let problems = broken_links(&dir, &repository());
        assert!(problems.is_empty(), "{}: {problems:#?}", dir.display());
    }
}

/// The names of the pages directly in `dir`, sorted.
fn page_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("the manual directory is there")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "md"))
        .filter_map(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
        .collect();
    names.sort();
    names
}

/// The names of the directories in `dir`, sorted.
fn folder_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("the directory is there")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.is_dir())
        .filter_map(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
        .collect();
    names.sort();
    names
}

/// The index is the one page at the top of `docs/`, the two parts are the only folders there,
/// neither part holds a folder, and the old folder of the console pages is gone. A page of the
/// server outside `docs/server/` would miss the checks of the design tree above, and a page in
/// any other folder, or left in `console/manual/`, would miss the check of its links. Break: put a
/// page beside the index, or a folder beside the parts or inside one.
#[test]
fn every_page_is_in_its_part() {
    assert_eq!(page_names(&manual()), ["README.md"]);
    assert_eq!(
        folder_names(&manual()),
        ["console", "server"],
        "the folders of docs/"
    );
    for part in ["console", "server"] {
        assert_eq!(
            folder_names(&manual().join(part)),
            Vec::<String>::new(),
            "docs/{part}/ holds a folder, whose pages no check reads"
        );
    }
    assert!(
        !repository().join("console").join("manual").exists(),
        "console/manual/ is back: the pages of the console are in docs/console/"
    );
}

/// The check itself: a good page passes, and each kind of fault is found, by kind.
#[test]
fn the_link_check_fails_on_each_kind_of_broken_link() {
    let root = tempfile::tempdir().expect("a root");
    let repo = root.path().join("repo");
    let dir = repo.join("docs");
    std::fs::create_dir_all(&dir).expect("a manual directory");
    std::fs::write(root.path().join("outside.md"), "# Outside\n").expect("a page outside");
    std::fs::write(
        dir.join("a.md"),
        "# Top\n\n## A `Heading`: here\n\n## Twice\n\n## Twice\n\n<a id=\"by-hand\"></a>\n\n\
         [ok](b.md#the-b-heading) [self](#a-heading-here) [dup](#twice-1) [hand](#by-hand) \
         [web](https://example.org/x#y) `[code](nope.md)` ![image](b.md) [round](../docs/../docs/b.md)\n\n\
         A span that\nruns `over [two](nope.md)\nlines` and then [fine](b.md).\n\n\
         ```\n[fenced](nope.md)\n```\n\n[name]: b.md#the-b-heading\n",
    )
    .expect("page a");
    std::fs::write(dir.join("b.md"), "## The B heading\n").expect("page b");
    assert_eq!(broken_links(&dir, &repo), []);

    std::fs::write(
        dir.join("c.md"),
        "[gone](missing.md)\n\n[no anchor](b.md#nope)\n\n[no self](#nope)\n\n\
         ![image](missing.png)\n\n[name]: missing.md\n\n[case](B.md)\n\n\
         [out](../outside.md)\n\n[beyond](../../etc/hosts)\n\n\
         A span that\nruns `over\n\n[after the blank line](gone.md) `x`\n\n\
         <a id=\"x\"></a> [wrapped `a\nb` link](gone2.md)\n",
    )
    .expect("page c");
    let found: Vec<(usize, Fault, String)> = broken_links(&dir, &repo)
        .into_iter()
        .map(|(_, number, fault, target)| (number, fault, target))
        .collect();
    let file = |number: usize, target: &str| (number, Fault::NoFile, target.to_string());
    assert_eq!(
        found,
        [
            file(1, "missing.md"),
            (3, Fault::NoHeading, "b.md#nope".to_string()),
            (5, Fault::NoHeading, "#nope".to_string()),
            file(7, "missing.png"),
            file(9, "missing.md"),
            file(11, "B.md"),
            file(13, "../outside.md"),
            file(15, "../../etc/hosts"),
            file(20, "gone.md"),
            file(23, "gone2.md"),
        ]
    );
}

/// The command of the upgrade steps finds the names that the server takes for `sign-in.toml`, and no other
/// one, in the locale that knows bytes alone. Each name has a directory of its own, because a volume that folds
/// case holds one of them. Breaks: a `.` for any character; a pattern with the letters of ASCII alone.
#[test]
fn the_upgrade_command_finds_the_names_that_the_server_takes() {
    let page = std::fs::read_to_string(server().join("install.md")).expect("the page reads");
    let line = line_of(&page, "sudo ls /etc/tadoru | ");
    let command = line.trim().replace("sudo ls /etc/tadoru", "ls \"$ROOT\"");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let names = [
        "sign-in.toml",
        "Sign-In.toml",
        "SIGN-IN.TOML",
        "\u{17f}ign-in.toml",
        "s\u{131}gn-in.toml",
        "\u{17f}\u{131}GN-\u{131}N.Toml",
        "sign-inXtoml",
        "sign-in.toml.old",
        "my-sign-in.toml",
        "sign\u{2010}in.toml",
        "s\u{130}gn-in.toml",
        "server.toml",
    ];
    for (at, name) in names.iter().enumerate() {
        let root = dir.path().join(at.to_string());
        std::fs::create_dir(&root).expect("a config root");
        std::fs::write(root.join(name), "").expect("a file");
        let output = std::process::Command::new("sh")
            .args(["-c", &command])
            .env("ROOT", &root)
            .env("LC_ALL", "C")
            .output()
            .expect("the command runs");
        let printed = String::from_utf8(output.stdout).expect("text");
        let taken = settings::sign_in::is_its_name(Path::new(name));
        assert_eq!(!printed.is_empty(), taken, "{name}: {printed}");
        assert_eq!(taken, at < 6, "{name}");
    }
}

/// `docs/server/install.md` holds the upgrade note of the default of `query_from` under its
/// Upgrade section: the eight default ranges, the step to write the networks that the default
/// leaves out, and the line for a zone that the internet asks. The words are read with the line
/// breaks folded. Break: drop the note.
#[test]
fn the_install_page_names_the_default_of_query_from_under_its_upgrade() {
    let page = std::fs::read_to_string(server().join("install.md")).expect("install.md reads");
    let upgrade = page
        .split("\n## ")
        .find(|part| part.starts_with("Upgrade"))
        .expect("an Upgrade section");
    let folded = upgrade.split_whitespace().collect::<Vec<_>>().join(" ");
    for words in [
        "### Zones answer the private ranges",
        "the default ranges of `allow_recursion` alone, not the list you wrote there",
        "`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fe80::/10` and `fc00::/7`",
        "Write into `query_from` of `[zones]`",
        "query_from = [\"0.0.0.0/0\", \"::/0\"]",
        "`acme_challenge = \"dns-01\"`",
    ] {
        assert!(
            folded.contains(words),
            "the Upgrade section of docs/server/install.md does not say {words:?}"
        );
    }
}

/// The page of TSIG keys holds the table of the algorithms of `TsigAlgorithm::ALL`: one row for
/// each, with the octets of its MAC, and no other row of an algorithm. Its table of refusals says
/// which answers carry a signature: none of FORMERR, BADKEY and BADSIG, and each of BADTIME,
/// BADTRUNC and SERVFAIL. It links to the words of a key file that does not read. The index of the
/// manual and `README.md` name the page, and each reference `[name]: target` of `README.md` names a
/// file of the repository, which the link check of the manual does not read. Breaks: a row out, a
/// wrong length, a stray `hmac-md5` row, a Signed cell turned over, the link to the words out, a
/// typo in the reference of `README.md`.
#[test]
fn the_tsig_page_names_each_algorithm_and_the_words_of_the_key_file() {
    use tadoru_core::TsigAlgorithm;
    let page = std::fs::read_to_string(server().join("tsig.md")).expect("tsig.md reads");
    let cells = |line: &str| {
        line.split('|')
            .map(str::trim)
            .filter(|cell| !cell.is_empty())
            .map(String::from)
            .collect::<Vec<_>>()
    };
    let rows: Vec<Vec<String>> = page
        .lines()
        .filter(|line| line.starts_with("| `hmac-"))
        .map(cells)
        .collect();
    assert_eq!(
        rows.len(),
        TsigAlgorithm::ALL.len(),
        "tsig.md has {} rows of an algorithm",
        rows.len()
    );
    for algorithm in TsigAlgorithm::ALL {
        let name = format!("`{}`", algorithm.name());
        let row = rows.iter().find(|row| row.first() == Some(&name));
        let octets = row.and_then(|row| row.get(1)).map(String::as_str);
        assert_eq!(
            octets,
            Some(algorithm.mac_len().to_string().as_str()),
            "tsig.md gives {name} another MAC, or no row"
        );
    }
    let signed = ["BADTIME", "BADTRUNC", "SERVFAIL"];
    let mut refusals = 0;
    for row in page.lines().filter(|line| line.starts_with('|')).map(cells) {
        let [_, answer, cell] = row.as_slice() else {
            continue;
        };
        // A row of a refusal gives its code first, so a row of the log that names one is no row of
        // the table.
        if !["FORMERR", "NOTAUTH", "SERVFAIL"]
            .iter()
            .any(|code| answer.starts_with(code))
        {
            continue;
        }
        let wanted = match signed.iter().any(|word| answer.contains(word)) {
            true => "Yes",
            false => "No",
        };
        assert_eq!(cell, wanted, "tsig.md: the Signed cell of {answer}");
        refusals += 1;
    }
    assert_eq!(refusals, 8, "tsig.md has {refusals} rows of a refusal");
    assert!(page.contains("](api.md#schema-tsigkeysreason)"));
    let index = std::fs::read_to_string(manual().join("README.md")).expect("the index reads");
    assert!(
        index.contains("](server/tsig.md)"),
        "docs/README.md lists no tsig.md"
    );
    let readme = std::fs::read_to_string(repository().join("README.md")).expect("README.md reads");
    assert!(
        readme.contains("][tsig]")
            && readme
                .lines()
                .any(|line| line == "[tsig]: docs/server/tsig.md")
    );
    for line in readme.lines() {
        let Some((name, target)) = line
            .strip_prefix('[')
            .and_then(|rest| rest.split_once("]: "))
        else {
            continue;
        };
        if ["http://", "https://", "mailto:", "#"]
            .iter()
            .any(|scheme| target.starts_with(scheme))
        {
            continue;
        }
        let file = target.split('#').next().unwrap_or_default();
        assert!(
            linked_file(&repository(), &repository(), file).is_some(),
            "README.md: [{name}] names {target}, which is no file of the repository"
        );
    }
}

/// No page of the manual and no line of `README.md` says that the server has no TSIG, or that a
/// transfer needs a rule by address beside its key. The words are read with the line breaks
/// folded, so a break inside an old sentence does not hide it. Break: put one sentence back.
#[test]
fn no_page_says_that_there_is_no_tsig() {
    const CLAIMS: [&str; 6] = [
        "Not built yet: TSIG",
        "This build has no TSIG",
        "No TSIG.",
        "TSIG comes in a later version",
        "This build has no transfer rule by key",
        "still needs a rule that allows its address",
    ];
    let mut texts = vec![(
        String::from("README.md"),
        std::fs::read_to_string(repository().join("README.md")).expect("README.md reads"),
    )];
    for dir in manual_roots() {
        for entry in std::fs::read_dir(&dir).expect("a part of the manual is there") {
            let path = entry.expect("a directory entry").path();
            if path.extension().is_some_and(|kind| kind == "md") {
                let text = std::fs::read_to_string(&path).expect("a page reads");
                texts.push((path.display().to_string(), text));
            }
        }
    }
    assert!(texts.len() > 5, "docs/ has almost nothing in it");
    for (name, text) in texts {
        let folded = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for claim in CLAIMS {
            assert!(!folded.contains(claim), "{name} still says {claim:?}");
        }
    }
}

/// The text of every `.rs` file under `dir`, with the build output left out.
fn sources(dir: &Path, out: &mut String) {
    for entry in std::fs::read_dir(dir).expect("a folder of the sources reads") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                sources(&path, out);
            }
        } else if path.extension().is_some_and(|kind| kind == "rs") {
            out.push_str(&std::fs::read_to_string(&path).expect("a source file reads"));
        }
    }
}

/// Each line of the log about TSIG that `tsig.md` and `observability.md` quote stands in a source
/// file of `crates/`, so a line that the code renames fails here. The lines are the first cell of
/// each row of the table of the log in `tsig.md`, and each row of "Lines to look for" in
/// `observability.md` that names TSIG, a signed request or a signature. A cell can quote two lines. Break: rename
/// `could not sign an answer` in the code.
#[test]
fn the_log_lines_of_tsig_that_the_pages_quote_stand_in_the_code() {
    let tsig = std::fs::read_to_string(server().join("tsig.md")).expect("tsig.md reads");
    let observability =
        std::fs::read_to_string(server().join("observability.md")).expect("observability.md reads");
    let section = |page: &str, heading: &str| {
        let start = page.find(heading).expect("the section is there");
        let rest = &page[start + heading.len()..];
        rest[..rest.find("\n## ").unwrap_or(rest.len())].to_string()
    };
    let first_cells = |text: &str| {
        text.lines()
            .filter(|line| line.starts_with("| `"))
            .filter_map(|line| line.split('|').nth(1).map(str::to_string))
            .collect::<Vec<_>>()
    };
    let mut cells = first_cells(&section(&tsig, "## Logs and metrics"));
    cells.extend(
        first_cells(&section(&observability, "## Lines to look for"))
            .into_iter()
            .filter(|cell| {
                [
                    "TSIG",
                    "signed request",
                    "could not sign",
                    "valid signature",
                ]
                .iter()
                .any(|words| cell.contains(words))
            }),
    );
    let quoted: Vec<&str> = cells
        .iter()
        .flat_map(|cell| cell.split('`').skip(1).step_by(2))
        .collect();
    assert!(
        quoted.len() >= 14,
        "the pages quote {} lines of TSIG",
        quoted.len()
    );
    let mut code = String::new();
    sources(&repository().join("crates"), &mut code);
    for line in quoted {
        assert!(
            code.contains(line),
            "no source of crates/ holds the line {line:?}"
        );
    }
}

/// The cells of a row of a table of `configuration.md`, between its bars. A bar that a backslash
/// escapes is part of a cell.
fn row_cells(row: &str) -> Vec<String> {
    let mut cells = vec![String::new()];
    let mut escaped = false;
    for ch in row.trim().chars() {
        match (ch, escaped) {
            ('|', false) => cells.push(String::new()),
            (other, _) => {
                if let Some(last) = cells.last_mut() {
                    last.push(other);
                }
            }
        }
        escaped = ch == '\\' && !escaped;
    }
    // The text before the first bar and after the last is empty in a row that starts and ends with one.
    cells.remove(0);
    cells.pop();
    cells
        .into_iter()
        .map(|cell| cell.trim().to_string())
        .collect()
}

/// The lines of `page` from the heading that starts with `from` to the next heading that starts
/// with `to`. A line inside a fence is never a heading.
fn part_of(page: &str, from: &str, to: &str) -> String {
    let mut fenced = false;
    let mut inside = false;
    let mut lines = Vec::new();
    for line in page.lines() {
        let fence = line.starts_with("```");
        if !fenced && !fence && inside && line.starts_with(to) {
            break;
        }
        if !fenced && !fence && line.starts_with(from) {
            inside = true;
        }
        if inside {
            lines.push(line);
        }
        if fence {
            fenced = !fenced;
        }
    }
    assert!(
        !lines.is_empty(),
        "configuration.md has no heading {from:?}"
    );
    lines.join("\n")
}

/// What one setting of the schema says that its row of the page must also say.
#[derive(Debug, Default)]
struct Schema {
    /// Whether the schema gives a default.
    has_default: bool,
    /// The bounds of a number, as the schema writes them.
    bounds: Vec<i64>,
    /// The closed words of a setting, such as `"disk"`.
    words: Vec<String>,
    /// Whether a change of the setting can wait for a restart.
    restart: bool,
}

/// The node of a property that holds the type of its value: the non-null branch of a `oneOf`.
fn value_node(property: &serde_json::Value) -> &serde_json::Value {
    property
        .get("oneOf")
        .and_then(serde_json::Value::as_array)
        .and_then(|branches| branches.iter().find(|branch| branch["type"] != "null"))
        .unwrap_or(property)
}

/// What the schema of `component` says about each of its properties that the file spells as a
/// setting, in the order of the schema.
fn schema_of(document: &serde_json::Value, component: &str) -> Vec<(String, Schema)> {
    let properties = document["components"]["schemas"][component]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("the document has no properties of {component}"));
    properties
        .iter()
        .map(|(name, property)| {
            let node = value_node(property);
            let mut schema = Schema {
                has_default: node.get("default").is_some(),
                restart: node["x-restart"] == true,
                ..Schema::default()
            };
            for keyword in ["minimum", "maximum"] {
                schema
                    .bounds
                    .extend(node.get(keyword).and_then(serde_json::Value::as_i64));
            }
            let words = node
                .get("enum")
                .or_else(|| node["items"].get("enum"))
                .and_then(serde_json::Value::as_array);
            schema.words.extend(
                words
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .map(String::from),
            );
            (name.clone(), schema)
        })
        .collect()
}

/// What is wrong with the row of `setting` in `part`, against what the schema says of it.
fn faults_of_row(part: &str, setting: &str, schema: &Schema) -> Vec<String> {
    let Some(row) = part
        .lines()
        .find(|line| line.starts_with(&format!("| `{setting}`")))
    else {
        return vec![format!("`{setting}` has no row")];
    };
    let cells = row_cells(row);
    if cells.len() != 4 || cells.iter().any(String::is_empty) {
        return vec![format!(
            "`{setting}` has no full row: {} cells, and an empty one is a fault",
            cells.len()
        )];
    }
    let (default, range, says) = (cells[1].trim_matches('`'), &cells[2], &cells[3]);
    let mut faults = Vec::new();
    // A setting that the schema gives a default never says `none`. A setting with no default in
    // the schema may say in words where its value comes from, such as `The kernel default`.
    if schema.has_default && default.eq_ignore_ascii_case("none") {
        faults.push(format!(
            "`{setting}` says it has no default, and the schema gives one"
        ));
    }
    // A bound that is another setting, such as `min_refresh` to 2147483647, is named in code.
    let bound_is_a_setting = range.contains('`');
    let numbers = range.replace(',', "");
    for bound in &schema.bounds {
        let named = numbers
            .split(|ch: char| !ch.is_ascii_digit())
            .any(|word| word == bound.to_string());
        if !named && !bound_is_a_setting {
            faults.push(format!(
                "`{setting}` leaves the bound {bound} out of its range"
            ));
        }
    }
    for word in &schema.words {
        if !range.contains(word.as_str()) {
            faults.push(format!(
                "`{setting}` leaves the choice \"{word}\" out of its range"
            ));
        }
    }
    if schema.restart && !format!("{range} {says}").to_lowercase().contains("restart") {
        faults.push(format!(
            "`{setting}` waits for a restart, and its row does not say so"
        ));
    }
    faults
}

#[test]
fn each_setting_has_a_full_row_that_the_schema_agrees_with() {
    let document = {
        use utoipa::OpenApi as _;
        serde_json::to_value(api::routes::ApiDoc::openapi()).expect("the document is JSON")
    };
    let page = std::fs::read_to_string(server().join("configuration.md"))
        .expect("the configuration page reads");
    // The keys that hold a table of their own, or a nested list of them, under their own headings.
    let own_table = [
        "zones",
        "forward",
        "negative_trust_anchor",
        "transfer",
        "audit",
    ];
    let parts = [
        ("Node", part_of(&page, "## `node.toml`", "## `server.toml`")),
        (
            "Server",
            part_of(&page, "## `server.toml`", "## `blocking.toml`"),
        ),
        (
            "ZoneDefaults",
            part_of(&page, "### Defaults of a zone", "## `blocking.toml`"),
        ),
    ];
    let mut faults = Vec::new();
    let mut checked = 0;
    for (component, part) in &parts {
        for (setting, schema) in schema_of(&document, component) {
            if own_table.contains(&setting.as_str()) {
                continue;
            }
            checked += 1;
            faults.extend(faults_of_row(part, &setting, &schema));
        }
    }
    // Each setting that the code checks is in the schema of its file, so the loop above reads it.
    for (component, rules) in [
        ("Node", settings::Node::RULES),
        ("Server", settings::Server::RULES),
    ] {
        let named: Vec<String> = schema_of(&document, component)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        for rule in rules.iter().filter(|rule| !rule.setting.contains('.')) {
            assert!(
                named.iter().any(|name| name == rule.setting),
                "the schema of {component} has no property {}",
                rule.setting
            );
        }
    }
    assert!(checked >= 140, "the test read only {checked} settings");
    assert!(faults.is_empty(), "configuration.md: {faults:#?}");
}

/// The page of the secrets names each kind that `tadoru secret list` prints, so a new kind of secret
/// does not come without its row.
#[test]
fn the_secrets_page_names_every_kind_of_the_list() {
    let page = std::fs::read_to_string(server().join("secrets.md")).expect("secrets.md reads");
    let first_cells: Vec<&str> = page
        .lines()
        .filter_map(|line| line.strip_prefix('|'))
        .filter_map(|row| row.split('|').next())
        .map(str::trim)
        .collect();
    let mut missing = Vec::new();
    for kind in api::secrets::ListedSecret::ALL {
        let cell = format!("`{}`", kind.name());
        // One row says where it is and one says how to change it.
        if first_cells.iter().filter(|found| **found == cell).count() != 2 {
            missing.push(cell);
        }
    }
    assert!(
        missing.is_empty(),
        "secrets.md has not two rows of: {missing:?}"
    );
}
