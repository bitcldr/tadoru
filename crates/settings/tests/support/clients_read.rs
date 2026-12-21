//! The input of the fuzz target `clients_read`, and what it holds the read of `clients.toml` to.
//! The target and `tests/regressions.rs` share this file, so a replay under `cargo test` checks
//! what the fuzzer checks.
//!
//! An input is the whole text of `clients.toml`, as `PUT /api/clients` takes it from the network.
//! Bytes that are not UTF-8 are no input, because the route refuses them before any read. The
//! seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds`.
//!
//! What the read must hold:
//!
//! - It never panics: the parse, the check of the file, the checks across the files, or the
//!   program of the pattern rules.
//! - `settings::check_file`, the check of one file that the command line runs, and
//!   `settings::check_set`, the check of a set with this text as `clients.toml` and every other file
//!   at its default, agree. A text that the set passes, the file passes. A text that the file
//!   passes, the set passes, unless a `[[group]]` names a source by its id: the default
//!   `blocking.toml` defines no source, and only the check across files can refuse that. Then the
//!   set refuses it, at `group.<name>.sources` of such a group.
//! - A refusal of either names `clients.toml`.

use std::path::Path;

/// The config root. No step of it exists, the same way on every run.
pub const ROOT: &str = "/nonexistent/tadoru-fuzz/config";

/// The text that `data` holds, or `None` where it is not UTF-8.
pub fn decode(data: &[u8]) -> Option<&str> {
    std::str::from_utf8(data).ok()
}

/// The names of the `[[group]]` blocks of `text` that name a source by its id. The default
/// `blocking.toml` defines none, so the check across files refuses each of them. A text that does
/// not parse names none.
fn naming_sources(text: &str) -> Vec<String> {
    let Ok(raw) = toml::from_str::<settings::raw::Clients>(text) else {
        return Vec::new();
    };
    raw.group
        .unwrap_or_default()
        .into_iter()
        .filter(|group| {
            matches!(&group.sources, Some(settings::raw::SourceChoice::Ids(ids)) if !ids.is_empty())
        })
        .filter_map(|group| group.name)
        .collect()
}

/// Whether `text` passes the check of the file, after holding the rules above. A broken rule
/// panics.
pub fn check(text: &str) -> bool {
    let root = Path::new(ROOT);
    let file = root.join("clients.toml");
    let alone = settings::check_file(&file, text);
    let set = settings::check_set(root, &[("clients.toml", text)]);
    for refused in [alone.as_ref().err(), set.as_ref().err()]
        .into_iter()
        .flatten()
    {
        assert_eq!(
            refused.file, file,
            "a refusal names another file: {refused:?}"
        );
    }
    if set.is_ok() {
        assert!(
            alone.is_ok(),
            "the set passed a file that its check refuses: {alone:?}"
        );
    }
    if alone.is_ok() {
        let naming = naming_sources(text);
        if naming.is_empty() {
            assert!(
                set.is_ok(),
                "the file passed, and the set refused it: {set:?}"
            );
        } else {
            let settings: Vec<String> = naming
                .iter()
                .map(|name| format!("group.{name}.sources"))
                .collect();
            let refused = set
                .as_ref()
                .expect_err("the set passed a group that names a source nothing defines");
            assert!(
                refused
                    .setting
                    .as_ref()
                    .is_some_and(|setting| settings.contains(setting)),
                "the set refused another setting than {settings:?}: {refused:?}"
            );
        }
    }
    alone.is_ok()
}
