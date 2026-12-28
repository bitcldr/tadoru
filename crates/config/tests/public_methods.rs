//! `ConfigManager` has at most 50 public methods.
//!
//! The methods of the manager are filed by aggregate. The order of the commands and the generations
//! stay on `ConfigManager`, and the zones, the serial witness and the server stopped each have a
//! handle (`zones()`, `witness()`, `early()`, `stopped()`). This test holds the count, so a new public method
//! is filed with its aggregate, not added to the manager.
//!
//! The test reads every Rust file of `src`, under every `cfg`, and each file outside `src` that a
//! listed `#[path]` names. It counts each item line `pub fn`, `pub const fn`, `pub async fn`,
//! `pub unsafe fn` or `pub extern "..." fn` of each block `impl ConfigManager {`, from that line to
//! the line `}` at its indent, where rustfmt puts it. A method behind a `cfg` counts, and so does a
//! function with no `self`. `pub(crate)` and the like do not, since another crate cannot call them.
//!
//! The scan fails closed. Apart from that one form of block, and the empty `impl ConfigManager {}`,
//! it refuses every impl header that names `ConfigManager` (an impl of a trait for it, behind `&`,
//! `&mut`, `Box` or `Arc`, a blanket impl over a `Deref` to it, a generic or a `where`, a block on
//! one line, an `unsafe impl`) unless `ALLOWED_HEADERS` lists it with a reason. It also refuses a
//! type alias of the manager, a `use` that renames it, a `macro_rules!` that opens an impl of it or
//! an impl of a macro argument (`impl $`), a macro call among the items of its impl, a macro call
//! outside a function body whose text names it (`ALLOWED_MACROS` lists the harmless ones), and a
//! `#[path]` that leaves `src` unless `ALLOWED_PATHS` lists it.
//!
//! The scan reads text and claims no more. It cannot see a macro of another crate that a function
//! body calls with a type that it does not name.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Component, Path, PathBuf};

/// The most public methods that `ConfigManager` holds.
const MOST: usize = 50;

/// Methods that every reading of the crate finds, so a scan that reads nothing cannot pass.
const KNOWN: [&str; 6] = ["open", "submit", "zones", "witness", "early", "stopped"];

/// Impl headers that name `ConfigManager` and add no method that a caller of the manager reaches,
/// each as the scan reads it (one line, single spaces, to its `{`) with why. None stands today.
const ALLOWED_HEADERS: [(&str, &str); 0] = [];

/// Macros that a file calls outside a function body with a text that names `ConfigManager`, each
/// with why it opens no impl.
const ALLOWED_MACROS: [(&str, &str); 1] = [(
    "thread_local",
    "the macro of `std` that declares thread-local statics, such as a hook that takes the manager; \
     it expands to statics alone",
)];

/// Each `#[path]` of `src` that leaves `src`: the file that declares it, the path, and why. The
/// file that it names is scanned with the rest.
const ALLOWED_PATHS: [(&str, &str, &str); 1] = [(
    "src/lib.rs",
    "../../zone/tests/support/peak.rs",
    "the harness of the peak memory of a test, which lives with the memory tests of `zone`",
)];

/// What a scan finds: each public method with its file and line, and each form that it refuses.
#[derive(Debug, Default)]
struct Found {
    methods: Vec<(String, usize, String)>,
    refused: Vec<String>,
}

/// The text of a line without its comment, for the rules that read code. A `//` inside a string is
/// rare in an item line, and where it cuts one the rule sees less, never more.
fn code(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

/// Whether `text` names `ConfigManager` as a whole word.
fn names_manager(text: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices("ConfigManager").any(|(at, found)| {
        !text[..at].chars().next_back().is_some_and(word)
            && !text[at + found.len()..].chars().next().is_some_and(word)
    })
}

/// The name of the function of an item line at `indent`, where the line is a public function.
fn public_fn(line: &str, indent: &str) -> Option<String> {
    let mut rest = line.strip_prefix(indent)?.strip_prefix("pub ")?;
    loop {
        if let Some(after) = rest.strip_prefix("fn ") {
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            return (!name.is_empty()).then_some(name);
        }
        if let Some(after) = ["const ", "async ", "unsafe "]
            .iter()
            .find_map(|word| rest.strip_prefix(word))
        {
            rest = after;
            continue;
        }
        let after = rest.strip_prefix("extern \"")?;
        let close = after.find('"')?;
        rest = after[close + 1..].strip_prefix(' ')?;
    }
}

/// Whether a trimmed line of code opens an impl: `impl`, `impl<..>` or `unsafe impl`.
fn opens_impl(trimmed: &str) -> bool {
    let rest = trimmed.strip_prefix("unsafe ").unwrap_or(trimmed);
    rest.strip_prefix("impl")
        .is_some_and(|after| after.starts_with([' ', '<']))
}

/// Whether a trimmed line of code opens a function: with its visibility and qualifiers, `fn name`.
fn opens_fn(trimmed: &str) -> bool {
    let mut rest = trimmed;
    if let Some(after) = rest.strip_prefix("pub") {
        rest = match after.strip_prefix('(') {
            Some(inner) => inner.split_once(") ").map_or("", |(_, rest)| rest),
            None => after.trim_start(),
        };
    }
    loop {
        if rest.starts_with("fn ") {
            return true;
        }
        match ["const ", "async ", "unsafe ", "default "]
            .iter()
            .find_map(|word| rest.strip_prefix(word))
        {
            Some(after) => rest = after,
            None => {
                let Some(after) = rest.strip_prefix("extern \"") else {
                    return false;
                };
                let Some(close) = after.find('"') else {
                    return false;
                };
                rest = after[close + 1..].trim_start();
            }
        }
    }
}

/// The line that closes the item that opens at `at`, at the indent of that line, or the last line.
fn close_of(lines: &[&str], at: usize) -> usize {
    let line = lines[at];
    let close = format!("{}}}", &line[..line.len() - line.trim_start().len()]);
    (at + 1..lines.len())
        .find(|&end| lines[end] == close)
        .unwrap_or(lines.len() - 1)
}

/// Which lines sit inside an impl body (where a `type` is an associated type, not an alias), and
/// which inside a function body.
fn bodies(lines: &[&str]) -> (Vec<bool>, Vec<bool>) {
    let mut in_impl = vec![false; lines.len()];
    let mut in_fn = vec![false; lines.len()];
    for (at, line) in lines.iter().enumerate() {
        let trimmed = code(line).trim();
        let one_line = trimmed.ends_with('}') || trimmed.ends_with(';');
        let mark: &mut Vec<bool> = if opens_impl(trimmed) {
            &mut in_impl
        } else if opens_fn(trimmed) {
            &mut in_fn
        } else {
            continue;
        };
        if one_line {
            continue;
        }
        for inside in &mut mark[at + 1..close_of(lines, at)] {
            *inside = true;
        }
    }
    (in_impl, in_fn)
}

/// The header of the impl that starts at line `at`, to its `{` or `;`, as one line with single
/// spaces.
fn header(lines: &[&str], at: usize) -> String {
    let mut text = String::new();
    for line in &lines[at..] {
        let bare = code(line);
        text.push(' ');
        text.push_str(bare);
        if bare.contains('{') || bare.contains(';') {
            break;
        }
    }
    let head = text.split(['{', ';']).next().unwrap_or("");
    head.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The text of the macro call or the `macro_rules!` that starts at line `at`, to the bracket that
/// closes it.
fn macro_text(lines: &[&str], at: usize) -> String {
    let mut text = String::new();
    let mut depth = 0usize;
    let mut opened = false;
    for line in &lines[at..] {
        let bare = code(line);
        text.push_str(bare);
        text.push('\n');
        for c in bare.chars() {
            match c {
                '{' | '(' | '[' => {
                    depth += 1;
                    opened = true;
                }
                '}' | ')' | ']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        if opened && depth == 0 {
            break;
        }
    }
    text
}

/// The name of the macro that an item line calls (the last segment of its path), where it is a
/// macro call: a name or a path, then `!`, then a bracket.
fn macro_call(item: &str) -> Option<&str> {
    let (name, rest) = item.split_once('!')?;
    (!name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
        && rest.trim_start().starts_with(['(', '{', '[']))
    .then(|| name.rsplit("::").next().unwrap_or(name))
}

/// Whether a line is a type alias of the manager: `type X = ConfigManager;`, with a path, and
/// behind `&`, `&mut`, a lifetime, `Box`, `Arc` or `Rc`, public or not.
fn is_alias(line: &str) -> bool {
    let line = line.trim();
    let line = line
        .strip_prefix("pub ")
        .or_else(|| {
            line.strip_prefix("pub(")
                .and_then(|rest| rest.split_once(") ").map(|(_, rest)| rest))
        })
        .unwrap_or(line);
    let Some(rest) = line.strip_prefix("type ") else {
        return false;
    };
    let Some((_, value)) = rest.split_once('=') else {
        return false;
    };
    let mut value = value.trim().trim_end_matches(';').trim().to_string();
    loop {
        let before = value.clone();
        value = value.trim_start_matches('&').trim().to_string();
        if let Some(after) = value.strip_prefix("mut ") {
            value = after.trim().to_string();
        }
        if let Some(after) = value.strip_prefix('\'') {
            value = after
                .trim_start_matches(|c: char| c.is_alphanumeric() || c == '_')
                .trim()
                .to_string();
        }
        let last = value
            .rsplit_once("::")
            .map_or(value.as_str(), |(_, last)| last);
        let unwrapped = ["Box<", "Arc<", "Rc<"].iter().find_map(|wrapper| {
            last.strip_prefix(wrapper)
                .and_then(|inner| inner.strip_suffix('>'))
                .map(|inner| inner.trim().to_string())
        });
        if let Some(inner) = unwrapped {
            value = inner;
        }
        if value == before {
            break;
        }
    }
    value.rsplit("::").next() == Some("ConfigManager")
        && value
            .split("::")
            .all(|part| part.chars().all(|c| c.is_alphanumeric() || c == '_'))
}

/// Where a `#[path]` of the file `file` (a path from the root of the crate) points, as a path from
/// the root of the crate, or `None` where it leaves the crate.
fn path_target(file: &str, value: &str) -> Option<PathBuf> {
    if value.starts_with('/') {
        return None;
    }
    let mut resolved = PathBuf::new();
    let base = Path::new(file).parent().unwrap_or(Path::new(""));
    for part in base.join(value).components() {
        match part {
            Component::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            other => resolved.push(other),
        }
    }
    Some(resolved)
}

/// The value of a `#[path = "..."]` line.
fn path_value(line: &str) -> Option<&str> {
    let rest = line
        .trim()
        .strip_prefix("#[path")?
        .trim_start()
        .strip_prefix('=')?;
    let rest = rest.trim_start().strip_prefix('"')?;
    rest.split_once('"').map(|(value, _)| value)
}

/// Scan `files`, each a path from the root of the crate and its text. The scan reads each line once.
fn scan(files: &[(String, String)]) -> Found {
    let mut found = Found::default();
    for (path, text) in files {
        let lines: Vec<&str> = text.lines().collect();
        let (in_impl, in_fn) = bodies(&lines);
        let mut at = 0;
        while at < lines.len() {
            let line = lines[at];
            let trimmed = line.trim_start();
            let indent = &line[..line.len() - trimmed.len()];
            let place = format!("{path}:{}", at + 1);
            let bare = code(line);
            let bare_trimmed = bare.trim();
            if trimmed == "impl ConfigManager {" {
                let inner = format!("{indent}    ");
                let close = format!("{indent}}}");
                let mut end = at + 1;
                while end < lines.len() && lines[end] != close {
                    let item = lines[end];
                    if let Some(name) = public_fn(item, &inner) {
                        found.methods.push((path.clone(), end + 1, name));
                    }
                    if let Some(rest) = item.strip_prefix(&inner)
                        && !rest.starts_with(' ')
                        && macro_call(code(rest)).is_some()
                    {
                        found.refused.push(format!(
                            "{path}:{}: a macro call among the items of an impl of ConfigManager",
                            end + 1
                        ));
                    }
                    end += 1;
                }
                at = end + 1;
                continue;
            }
            if opens_impl(bare_trimmed) {
                let head = header(&lines, at);
                if names_manager(&head) {
                    let empty =
                        head == "impl ConfigManager" && bare_trimmed == "impl ConfigManager {}";
                    let allowed = ALLOWED_HEADERS.iter().any(|(allowed, _)| *allowed == head);
                    if !empty && !allowed {
                        found.refused.push(format!(
                            "{place}: an impl header that names ConfigManager in a form the count \
                             does not read: {head}"
                        ));
                    }
                }
            }
            if bare_trimmed.starts_with("macro_rules!") {
                let text = macro_text(&lines, at);
                let opens =
                    text.contains("impl $") || (text.contains("impl") && names_manager(&text));
                if opens {
                    found.refused.push(format!(
                        "{place}: a macro_rules! that opens an impl of ConfigManager or of an \
                         argument"
                    ));
                }
            } else if let Some(name) = macro_call(bare_trimmed)
                && !in_fn[at]
                && names_manager(&macro_text(&lines, at))
                && !ALLOWED_MACROS.iter().any(|(allowed, _)| *allowed == name)
            {
                found.refused.push(format!(
                    "{place}: a macro call outside a function body that names ConfigManager"
                ));
            }
            if !in_impl[at] && is_alias(bare) {
                found
                    .refused
                    .push(format!("{place}: a type alias of ConfigManager"));
            }
            if bare.contains("ConfigManager as ") {
                found
                    .refused
                    .push(format!("{place}: a use that renames ConfigManager"));
            }
            if let Some(value) = path_value(bare) {
                let inside =
                    path_target(path, value).is_some_and(|target| target.starts_with("src"));
                let allowed = ALLOWED_PATHS
                    .iter()
                    .any(|(file, allowed, _)| file == path && *allowed == value);
                if !inside && !allowed {
                    found
                        .refused
                        .push(format!("{place}: a #[path] that leaves src: {value}"));
                }
            }
            at += 1;
        }
    }
    found
}

/// Every Rust file below `root`, as a path from the root of the crate and its text.
fn files_below(root: &Path, crate_root: &Path, into: &mut Vec<(String, String)>) {
    let mut entries: Vec<_> = fs::read_dir(root)
        .expect("the source directory reads")
        .map(|entry| entry.expect("an entry of the source reads").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            files_below(&path, crate_root, into);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let name = path
                .strip_prefix(crate_root)
                .expect("below the crate")
                .to_string_lossy()
                .replace('\\', "/");
            into.push((
                name,
                fs::read_to_string(&path).expect("a source file reads"),
            ));
        }
    }
}

/// The scan of the source of this crate, with each file outside `src` that a listed `#[path]`
/// names.
fn scan_crate() -> Found {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    files_below(&crate_root.join("src"), crate_root, &mut files);
    for (file, value, _) in ALLOWED_PATHS {
        let named = crate_root
            .join(file)
            .parent()
            .expect("a file has a folder")
            .join(value);
        let text = fs::read_to_string(&named).expect("a listed #[path] names a file that reads");
        files.push((format!("{file} -> {value}"), text));
    }
    scan(&files)
}

/// The count of the crate. Break: a 51st `pub fn` in an `impl ConfigManager` block.
#[test]
fn config_manager_has_at_most_fifty_public_methods() {
    let found = scan_crate();
    for known in KNOWN {
        assert!(
            found.methods.iter().any(|(_, _, name)| name == known),
            "the scan did not find ConfigManager::{known}, so it read the crate wrong"
        );
    }
    let listed: Vec<String> = found
        .methods
        .iter()
        .map(|(path, line, name)| format!("{path}:{line}: {name}"))
        .collect();
    assert!(
        found.methods.len() <= MOST,
        "ConfigManager has {} public methods, more than {MOST}. File the new one behind its handle \
         (zones(), witness(), early() or stopped()), or make it private to the crate:\n{}",
        found.methods.len(),
        listed.join("\n")
    );
}

/// No form that the scan cannot read is in the crate, and each `#[path]` of `ALLOWED_PATHS` is
/// still in its file. Break: `impl crate::command::ConfigManager {`.
#[test]
fn every_impl_of_config_manager_is_one_that_the_count_reads() {
    let found = scan_crate();
    assert!(found.refused.is_empty(), "{}", found.refused.join("\n"));
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (file, value, _) in ALLOWED_PATHS {
        let text = fs::read_to_string(crate_root.join(file)).expect("the file of a #[path] reads");
        assert!(
            text.lines().any(|line| path_value(line) == Some(value)),
            "{file} no longer has #[path = \"{value}\"]: its entry goes"
        );
    }
}

/// The scan of a file of one text.
fn scan_one(text: &str) -> Found {
    scan(&[("src/case.rs".to_string(), text.to_string())])
}

/// Each public function of a block counts, with every qualifier and under a `cfg`, and nothing
/// else does: a `pub(crate)` method, a private one, a function inside a body, a `pub fn` of an impl
/// of another type.
#[test]
fn the_scan_counts_each_public_method_and_no_other() {
    let text = r#"
impl ConfigManager {
    pub fn plain(&self) {}
    pub const fn constant(&self) {}
    pub async fn waited(&self) {}
    pub unsafe fn raw(&self) {}
    pub extern "C" fn foreign() {}
    pub const unsafe fn both(&self) {}
    #[cfg(test)]
    pub fn hook_for_tests(&self) {}
    pub(crate) fn inside(&self) {}
    fn private(&self) {
        pub fn nested() {}
    }
}

impl Other {
    pub fn elsewhere(&self) {}
}

mod inner {
    impl ConfigManager {
        pub fn indented(&self) {}
    }
}
"#;
    let found = scan_one(text);
    let names: Vec<&str> = found
        .methods
        .iter()
        .map(|(_, _, name)| name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "plain",
            "constant",
            "waited",
            "raw",
            "foreign",
            "both",
            "hook_for_tests",
            "indented"
        ]
    );
    assert!(found.refused.is_empty(), "{:?}", found.refused);
}

/// Each form that could hide a method is refused, and a form that names `ConfigManager` without
/// adding a method is not.
#[test]
fn the_scan_refuses_each_form_that_hides_a_method() {
    let header = "an impl header";
    let cases = [
        ("impl crate::command::ConfigManager {\n}\n", header),
        ("impl<'a> ConfigManager {\n}\n", header),
        ("impl ConfigManager\nwhere\n    u8: Copy,\n{\n}\n", header),
        ("impl ConfigManager\nwhere\n    F: Fn(u8),\n{\n}\n", header),
        ("impl ConfigManager { pub fn hidden(&self) {} }\n", header),
        ("impl Default for ConfigManager {\n}\n", header),
        ("impl From<u8> for &ConfigManager {\n}\n", header),
        ("impl Tr for &mut ConfigManager {\n}\n", header),
        ("impl<'a> Tr for &'a ConfigManager {\n}\n", header),
        ("impl Tr for Box<ConfigManager> {\n}\n", header),
        ("impl Tr for std::sync::Arc<ConfigManager> {\n}\n", header),
        (
            "impl Tr for std::sync::Arc<crate::ConfigManager> {\n}\n",
            header,
        ),
        ("impl Tr for crate::ConfigManager {\n}\n", header),
        ("impl Tr\n    for ConfigManager\n{\n}\n", header),
        (
            "impl<T: std::ops::Deref<Target = ConfigManager>> Tr for T {\n}\n",
            header,
        ),
        ("unsafe impl Send for ConfigManager {}\n", header),
        ("type Manager = ConfigManager;\n", "alias"),
        (
            "pub(crate) type Manager = crate::command::ConfigManager;\n",
            "alias",
        ),
        ("type Shared = std::sync::Arc<ConfigManager>;\n", "alias"),
        ("type Ref<'a> = &'a ConfigManager;\n", "alias"),
        ("use super::ConfigManager as Manager;\n", "renames"),
        ("use super::{Other, ConfigManager as Manager};\n", "renames"),
        (
            "macro_rules! more {\n    ($name:ident) => {\n        impl ConfigManager {\n            pub fn $name(&self) {}\n        }\n    };\n}\n",
            "macro_rules",
        ),
        (
            "macro_rules! more {\n    ($t:ty) => {\n        impl $t {\n            pub fn hidden(&self) {}\n        }\n    };\n}\n",
            "macro_rules",
        ),
        (
            "impl ConfigManager {\n    more!(a_method);\n}\n",
            "a macro call among",
        ),
        ("more!(ConfigManager);\n", "outside a function body"),
        (
            "mod inner {\n    other::more! { ConfigManager }\n}\n",
            "outside a function body",
        ),
        (
            "#[path = \"../../elsewhere.rs\"]\nmod elsewhere;\n",
            "leaves src",
        ),
        (
            "#[path = \"/tmp/elsewhere.rs\"]\nmod elsewhere;\n",
            "leaves src",
        ),
    ];
    for (text, refusal) in cases {
        let found = scan_one(text);
        assert!(
            found.refused.iter().any(|said| said.contains(refusal)),
            "not refused with {refusal:?}: {text}\n{:?}",
            found.refused
        );
    }
    let allowed = [
        "impl ConfigManager {}\n",
        "type BetweenLocks = Box<dyn FnOnce(&ConfigManager)>;\n",
        "type Hook = fn(&ConfigManager, u8);\n",
        "fn f(before: impl FnOnce(&ConfigManager)) {}\n",
        "impl Holder {\n    fn f(&self, m: &ConfigManager) {}\n}\n",
        "impl<'a> Locked<'a> {\n}\n",
        "impl std::ops::Deref for Locked<'_> {\n    type Target = ConfigManager;\n}\n",
        "/// impl Default for ConfigManager\nfn f() {}\n",
        "use super::ConfigManager;\n",
        "thread_local! {\n    static HOOK: Cell<Option<fn(&ConfigManager)>> = const { Cell::new(None) };\n}\n",
        "fn f(manager: &ConfigManager) {\n    assert!(seen(manager), \"{}\", stringify!(ConfigManager));\n}\n",
        "macro_rules! twice {\n    ($e:expr) => {\n        $e;\n        $e\n    };\n}\n",
        "#[path = \"inner/tests.rs\"]\nmod tests;\n",
    ];
    for text in allowed {
        let found = scan_one(text);
        assert!(
            found.refused.is_empty(),
            "refused: {text}\n{:?}",
            found.refused
        );
    }
}
