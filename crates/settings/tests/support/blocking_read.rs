//! The input of the fuzz target `blocking_read`, and what it holds the read of `blocking.toml`
//! to. The target and `tests/regressions.rs` share this file, so a replay under `cargo test`
//! checks what the fuzzer checks.
//!
//! An input is the whole text of `blocking.toml`, as `PUT /api/blocking` takes it from the
//! network. Bytes that are not UTF-8 are no input, because the route refuses them before any read.
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds`.
//!
//! What the read must hold:
//!
//! - It never panics: the parse, the check of the file, the program of its patterns, or the check
//!   of the whole set.
//! - `settings::check_file`, the check of one file that the command line runs, and
//!   `settings::check_set`, the check of a set with this text as `blocking.toml` and every other file
//!   at its default, agree. A text that the set passes, the file passes. A text that the file
//!   passes, the set passes, unless a `[[regex]]` names a group that the default `clients.toml`
//!   lacks: only the check across files can refuse that. The default holds one group, `default`.
//! - A refusal of either names `blocking.toml`.

use std::path::Path;

/// The config root. No step of it exists, so the walk of a relative `path` source finds nothing
/// to refuse, the same way on every run.
pub const ROOT: &str = "/nonexistent/tadoru-fuzz/config";

/// The text that `data` holds, or `None` where it is not UTF-8.
pub fn decode(data: &[u8]) -> Option<&str> {
    std::str::from_utf8(data).ok()
}

/// Whether every group that a `[[regex]]` of `text` names is a group of the default
/// `clients.toml`. A text that does not parse names none.
fn groups_known(text: &str) -> bool {
    let Ok(raw) = toml::from_str::<settings::raw::Blocking>(text) else {
        return true;
    };
    raw.regex.unwrap_or_default().iter().all(|rule| {
        rule.groups
            .as_deref()
            .unwrap_or_default()
            .iter()
            .all(|group| group == "default")
    })
}

/// Whether `text` passes the check of the file, after holding the rules above. A broken rule
/// panics.
pub fn check(text: &str) -> bool {
    let root = Path::new(ROOT);
    let file = root.join("blocking.toml");
    let alone = settings::check_file(&file, text);
    let set = settings::check_set(root, &[("blocking.toml", text)]);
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
    if alone.is_ok() && groups_known(text) {
        assert!(
            set.is_ok(),
            "the file passed, and the set refused it: {set:?}"
        );
    }
    alone.is_ok()
}
