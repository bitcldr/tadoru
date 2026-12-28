//! One file of the product turns a second factor on. A statement that makes a row of a factor or of a recovery
//! code, or that says that a factor is confirmed, stands there and in one hook of the tests. One other file of the
//! product calls these writes: the two routes with which a person turns on the own factor.
//!
//! The copy of a whole part, in a backup, a restore and a rewrite, names its tables by a variable, so it is no
//! statement that this finds. It copies the rows that are there.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};

/// Each file with such a statement, once for each one.
const PLACES: [&str; 5] = [
    "crates/state/src/auth/hooks.rs",
    "crates/state/src/auth/hooks.rs",
    // A new seed, its confirmation, and the recovery codes.
    "crates/state/src/auth/second_factor/enroll.rs",
    "crates/state/src/auth/second_factor/enroll.rs",
    "crates/state/src/auth/second_factor/enroll.rs",
];

/// The writes of the store that begin a second factor and turn it on.
const STEPS: [&str; 2] = ["begin_factor", "confirm_factor"];

/// The one file that calls them.
const ROUTES: &str = "crates/api/src/routes/enrollment.rs";

/// The file that gives the two routes their handlers. The handlers have the names of the writes, so there a name after
/// the module of [`ROUTES`] is no call of the store.
const ROUTER: &str = "crates/api/src/routes.rs";

const TABLES: [&str; 2] = ["second_factors", "recovery_codes"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn is_test(shown: &str) -> bool {
    shown.contains("/tests/") || shown.ends_with("/tests.rs") || shown.ends_with("_tests.rs")
}

/// The sources of the product, by the path from the root.
fn sources() -> Vec<(String, String)> {
    let root = root();
    let mut left = vec![root.join("crates"), root.join("tadoru/src")];
    let mut found = Vec::new();
    while let Some(directory) = left.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                left.push(path);
                continue;
            }
            let shown = path.strip_prefix(&root).unwrap().display().to_string();
            if shown.ends_with(".rs") && !is_test(&shown) {
                found.push((shown, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    found
}

/// The words of `source` in lower case, with no quotes, no marks and no breaks of a line.
fn words(source: &str) -> Vec<String> {
    source
        .to_lowercase()
        .split(|sign: char| !(sign.is_alphanumeric() || sign == '_' || sign == '='))
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

/// How many statements of `source` make a row of the two tables, or set `confirmed_at` of a factor.
fn statements(source: &str) -> usize {
    let words = words(source);
    let is_table = |word: &String| TABLES.contains(&word.as_str());
    let made = words
        .windows(2)
        .filter(|pair| pair[0] == "into" && is_table(&pair[1]))
        .count();
    let confirmed = (0..words.len())
        .filter(|at| words[*at] == "update")
        .filter(|at| {
            // `UPDATE t SET` and `UPDATE OR IGNORE t SET`, to the end of what it sets.
            let after = &words[at + 1..];
            let Some(set) = after.iter().take(8).position(|word| word == "set") else {
                return false;
            };
            after[..set].iter().any(|word| word == "second_factors")
                && after[set..]
                    .iter()
                    .take_while(|word| *word != "where")
                    .take(40)
                    .any(|word| word.trim_end_matches('=') == "confirmed_at")
        })
        .count();
    made + confirmed
}

fn found(sources: &[(String, String)]) -> Vec<&str> {
    let mut found: Vec<_> = sources
        .iter()
        .flat_map(|(shown, source)| std::iter::repeat_n(shown.as_str(), statements(source)))
        .collect();
    found.sort_unstable();
    found
}

/// The files that name one of [`STEPS`], but for the one that has them.
fn callers(sources: &[(String, String)]) -> Vec<&str> {
    sources
        .iter()
        .filter(|(shown, _)| *shown != PLACES[2])
        .filter(|(shown, source)| {
            let words = words(source);
            words.iter().enumerate().any(|(at, word)| {
                let is_handler = shown == ROUTER && at > 0 && words[at - 1] == "enrollment";
                STEPS.contains(&word.as_str()) && !is_handler
            })
        })
        .map(|(shown, _)| shown.as_str())
        .collect()
}

/// Break: a call of one of the two in another file.
#[test]
fn one_file_of_routes_turns_a_second_factor_on() {
    let mut sources = sources();
    assert_eq!(callers(&sources), [ROUTES]);
    for step in STEPS {
        assert!(
            sources.iter().any(|(shown, source)| *shown == PLACES[2]
                && source.contains(&format!("pub fn {step}("))),
            "{step}"
        );
    }
    assert_ne!(sources[0].0, ROUTES);
    let router = sources.iter().position(|(shown, _)| shown == ROUTER);
    for at in [0, router.unwrap()] {
        let kept = sources[at].1.clone();
        for call in ["store.begin_factor(new)", "AuthStore::confirm_factor"] {
            sources[at].1 = format!("{kept}\nfn more() {{ {call}; }}");
            assert_eq!(callers(&sources).len(), 2, "{call} in {}", sources[at].0);
        }
        sources[at].1 = kept;
    }
}

/// Break: a statement of one of the forms below in a file of the product.
#[test]
fn one_file_of_the_product_turns_a_second_factor_on() {
    let mut sources = sources();
    assert_eq!(found(&sources), PLACES);
    let route = "crates/api/src/routes/session.rs";
    let at = sources.iter().position(|(shown, _)| shown == route);
    let at = at.expect("the file of a route");
    let kept = sources[at].1.clone();
    for statement in [
        "INSERT INTO second_factors (account) VALUES (?1)",
        "insert or replace\n    into \\\"second_factors\\\" (account) values (?1)",
        "REPLACE INTO recovery_codes VALUES (?1, ?2, NULL)",
        "UPDATE second_factors SET confirmed_at = ?1 WHERE account = ?2",
        "UPDATE OR FAIL second_factors\n SET last_step = ?1, confirmed_at=?2 WHERE account = ?3",
    ] {
        sources[at].1 = format!("{kept}\nconst MORE: &str = \"{statement}\";");
        assert_eq!(found(&sources).len(), PLACES.len() + 1, "{statement}");
    }
    // The use of a code only asks whether the factor is confirmed.
    let using =
        "UPDATE second_factors SET last_step = ?1 WHERE account = ?2 AND confirmed_at IS NOT NULL";
    assert_eq!(statements(using), 0);
}
