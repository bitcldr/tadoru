//! The rules of the hooks, over the structure of [`super::structure`].
//!
//! - (a) No silence of dead code: no `allow` or `expect` of `dead_code` or of an `unused` lint
//!   under a `cfg_attr` that names `test` or `debug_assertions`, none plain on an item, a field or
//!   a statement of `src` under a gate that names one of them, and none inner in a file that only
//!   a test builds. The private twin of a setter is the one exception.
//! - (b) No statement, field or variant of production code under a gate that names `test` or
//!   `debug_assertions`, and no such `cfg!`, outside a module `hooks`, unless [`ALLOWED_SITES`]
//!   names its gate in its file or [`ALLOWED_VARIANTS`] names the variant.
//! - (c) No `thread_local!` of production code outside a module `hooks`.
//! - (d) Each item of a module `hooks` that a build with neither `test` nor `debug_assertions` can
//!   hold is a fallback, under the exact negation of the gate of an item of its name, or the
//!   private twin of a setter, with no argument and no body to call.
//! - (e) The baseline: the gate of each item of a module `hooks`, of each gated item outside one,
//!   and of the hooks that each call reaches.
//! - (f) Each argument of a call into a module `hooks` is a closure, a literal, a place, a
//!   reference to a place, or a variant of such arguments, so a release build does no work for it,
//!   and no function of a module `hooks` is taken as a value.
//! - (g) No item of production code of the crates of the hooks sits outside a module `hooks` under
//!   a gate that names `test` or `debug_assertions`, unless [`ALLOWED`] names it with its reason.
//!   And no `use` outside a module `hooks` goes through one for production code, so production
//!   code calls each hook as `hooks::name(..)`: a `pub use` that a release build leaves out keeps
//!   the path of a hook, and `use super::hooks;` binds the module under its own name. A glob is
//!   refused even then.

use std::collections::{BTreeMap, BTreeSet};

use super::structure::{
    File, Frame, Item, Predicate, all_of, in_release, place, silences, test_only, use_bindings,
    use_paths,
};

/// The crates whose hooks the rules (e) and (g) read. Each sits in modules `hooks`.
pub const HOOK_CRATES: [&str; 4] = [
    "crates/config",
    "crates/settings",
    "crates/state",
    "crates/zone-store",
];

/// Items outside a module `hooks` under a gate that names `test` or `debug_assertions`, which are
/// no hook: the file as its path ends, the name of the item, and why.
pub const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "crates/config/src/gate.rs",
        "HELD",
        "the count of the gates that this thread holds, for the check of debug builds that a \
         thread never takes the gate twice. It changes no path of production",
    ),
    (
        "crates/state/src/backup/safe_path.rs",
        "CHANGE_RIGHTS",
        "the code of macOS, which a test builds on Linux too",
    ),
    (
        "crates/state/src/backup/safe_path.rs",
        "kept_owner_and_mode",
        "the code of macOS, which a test builds on Linux too",
    ),
    (
        "crates/state/src/backup/safe_path.rs",
        "grants_a_change",
        "the code of macOS, which a test builds on Linux too",
    ),
    (
        "crates/state/src/backup/safe_path.rs",
        "sticky_refuses",
        "the code of macOS, which a test builds on Linux too",
    ),
    (
        "crates/state/src/owner.rs",
        "testing",
        "a fixture of `ADDITIVE`: the take of the state root for a test",
    ),
    (
        "crates/state/src/state_file.rs",
        "testing",
        "a fixture of `ADDITIVE`: the state file of a test",
    ),
    (
        "crates/state/src/lib.rs",
        "state_file",
        "the re-export of the fixture `state_file::testing`, an entry of `ADDITIVE`",
    ),
    (
        "crates/state/src/auth.rs",
        "older",
        "a fixture of `ADDITIVE`: the accounts file of an older build",
    ),
    (
        "crates/state/src/control.rs",
        "reopen",
        "a fixture of `ADDITIVE`: the ledger closed over a step of the state file",
    ),
    (
        "crates/state/src/part_copy.rs",
        "fuzzing",
        "the entry of the fuzz target `part_copy`, which a fuzz build turns on",
    ),
];

/// One finding of a rule, with its file, the named modules and functions around it, and its line.
#[derive(Debug)]
pub struct Finding {
    pub rule: char,
    pub file: String,
    /// The named modules and functions around the finding, as [`place`] gives them.
    pub place: String,
    pub line: usize,
    pub what: String,
}

impl Finding {
    /// The line of the finding in the baseline: its rule, file, place and text, with no line
    /// number, so a move of code in the file keeps it and a new finding beside an old one shows.
    pub fn key(&self) -> String {
        let what: Vec<&str> = self.what.split_whitespace().collect();
        format!(
            "finding\t{}\t{}\t{}\t{}",
            self.rule,
            self.file,
            self.place,
            what.join(" ")
        )
    }
}

/// Whether a gate is the twin gate: off in a test and in a debug build, on with a feature.
fn twin(gate: &Predicate) -> bool {
    let Predicate::All(parts) = gate else {
        return false;
    };
    let not = |name: &str| {
        parts
            .iter()
            .any(|part| *part == Predicate::Not(Box::new(Predicate::Name(name.to_owned()))))
    };
    not("test")
        && not("debug_assertions")
        && parts
            .iter()
            .any(|part| matches!(part, Predicate::Value(name, _) if name == "feature"))
}

/// Whether code at this place is production code: outside a test tree, and on where `test` is off.
fn production(file: &File, gates: &[Predicate]) -> bool {
    !file.test_tree && !test_only(gates)
}

/// The findings of the rules (a), (b), (c), (d), (f) and (g) in `files`.
pub fn findings(files: &[File]) -> Vec<Finding> {
    let mut out = Vec::new();
    for file in files {
        let finding = |rule: char, place: String, line: usize, what: String| Finding {
            rule,
            file: file.shown.clone(),
            place,
            line,
            what,
        };
        // (a)
        for (attribute, gates) in &file.source.attributes {
            let mut all = file.gates.clone();
            all.extend(gates.iter().cloned());
            if let Some((gate, rest)) = attribute.cfg_attr()
                && gate.names_a_gate()
                && silences(&rest)
            {
                out.push(finding(
                    'a',
                    attribute.place.clone(),
                    attribute.line,
                    format!("#[{}]", attribute.text),
                ));
                continue;
            }
            let text = attribute.text.trim();
            let plain = text.starts_with("allow") || text.starts_with("expect");
            if !plain || !silences(text) || file.test_tree {
                continue;
            }
            let gated = all.iter().any(Predicate::names_a_gate) && !all.iter().any(twin);
            if attribute.inner && gated {
                out.push(finding(
                    'a',
                    attribute.place.clone(),
                    attribute.line,
                    format!("#![{text}] under {}", all_of(&all)),
                ));
            } else if !attribute.inner && gated {
                // An item, a field or a statement under a gate that names `test` or
                // `debug_assertions`: the private twin of a setter is the one exception.
                out.push(finding(
                    'a',
                    attribute.place.clone(),
                    attribute.line,
                    format!("#[{text}] under {}", all_of(&all)),
                ));
            }
        }
        // (b)
        for site in &file.source.sites {
            let outer = file.gates_of(&site.around, &[]);
            if production(file, &outer) && !file.in_hooks(&site.around) && !allowed_site(file, site)
            {
                out.push(finding(
                    'b',
                    place(&site.around),
                    site.line,
                    format!("a {} under cfg({}): {}", site.kind, site.gate, site.head),
                ));
            }
        }
        // (c)
        for (line, around) in &file.source.cells {
            if production(file, &file.gates_of(around, &[])) && !file.in_hooks(around) {
                out.push(finding(
                    'c',
                    place(around),
                    *line,
                    String::from("thread_local!"),
                ));
            }
        }
        // (d) and (g)
        for item in &file.source.items {
            let gates = file.gates_of(&item.around, &item.own);
            let outer = file.gates_of(&item.around, &[]);
            if !production(file, &outer) {
                continue;
            }
            let hooked = file.in_hooks(&item.around);
            if hooked
                && production(file, &gates)
                && in_release(&gates)
                && !fallback(file, item)
                && !private_twin(item)
            {
                out.push(finding(
                    'd',
                    place(&item.around),
                    item.line,
                    format!(
                        "{} {} in a module hooks can be in a release build: {}",
                        item.kind,
                        item.name,
                        all_of(&gates)
                    ),
                ));
            }
            if !hooked && gated_outside(file, item) && !allowed(file, item) {
                out.push(finding(
                    'g',
                    place(&item.around),
                    item.line,
                    format!(
                        "{} {} under {} outside a module hooks",
                        item.kind,
                        item.name,
                        all_of(&item.own)
                    ),
                ));
            }
            // (g), a `use` through a module `hooks`: a call through the name that it binds would
            // hide from the rules (e) and (f), so production calls `hooks::name(..)`. A `pub use`
            // that a release build does not hold keeps the path of a hook for other crates, a
            // `use` that only a test builds reaches no production code, and `use super::hooks;`
            // binds the module under its own name. A glob through `hooks` binds names that the
            // scan cannot see, so it is refused even where it is `pub`.
            if !hooked && item.kind == "use" && !test_only(&gates) {
                let kept = item.public && !in_release(&gates);
                let refused =
                    use_paths(&item.header)
                        .iter()
                        .any(|path| match through_hooks(path) {
                            None => false,
                            Some((name, true, false)) if name == "hooks" => false,
                            Some((_, _, glob)) => glob || !kept,
                        });
                if refused {
                    out.push(finding(
                        'g',
                        place(&item.around),
                        item.line,
                        format!(
                            "use {} goes through a module hooks outside it, as no pub use that a \
                             release build leaves out",
                            item.header.split_whitespace().collect::<Vec<_>>().join(" ")
                        ),
                    ));
                }
            }
        }
        // (f)
        for call in &file.source.calls {
            let gates = file.gates_of(&call.around, &[]);
            if !production(file, &gates) || file.in_hooks(&call.around) {
                continue;
            }
            if call.taken {
                out.push(finding(
                    'f',
                    place(&call.around),
                    call.line,
                    format!("hooks::{} taken as a value", call.name),
                ));
            }
            for argument in &call.arguments {
                if !lazy(argument) {
                    out.push(finding(
                        'f',
                        place(&call.around),
                        call.line,
                        format!("hooks::{}(.. {argument} ..)", call.name),
                    ));
                }
            }
        }
    }
    out
}

/// Whether an item outside a module `hooks` is a gated item of rule (g): an item of a crate of
/// [`HOOK_CRATES`] whose own gates name `test` or `debug_assertions`, but no test module and no
/// line `mod hooks`.
fn gated_outside(file: &File, item: &Item) -> bool {
    HOOK_CRATES.contains(&file.krate().as_str())
        && item.own.iter().any(Predicate::names_a_gate)
        && !(item.kind == "mod" && item.name == "hooks")
        && !(item.kind == "mod" && test_only(&item.own))
        && !reexport_of_hooks(item)
}

/// Whether the item is a `use` that re-exports a part of a module `hooks`, so a hook keeps the
/// public path that it had before it moved: `pub use hooks::stops;`.
fn reexport_of_hooks(item: &Item) -> bool {
    item.kind == "use"
        && use_paths(&item.header)
            .iter()
            .any(|path| through_hooks(path).is_some())
}

/// How one flat path of a `use` goes through a local module `hooks`, where it does: the name that
/// it binds, whether that name is of the module itself, and whether the path is a glob, which
/// binds names that no scan sees.
fn through_hooks(path: &str) -> Option<(String, bool, bool)> {
    let glob = path.ends_with('*');
    let probe = match glob {
        true => format!("{}x", path.trim_end_matches('*')),
        false => path.to_owned(),
    };
    use_bindings(&probe)
        .into_iter()
        .next()
        .map(|(name, module)| (name, module, glob))
}

/// Sites under a gate that names `test` or `debug_assertions` outside a module `hooks`, which are
/// no hook: the file as its path ends, the gate, and why.
pub const ALLOWED_SITES: &[(&str, &str, &str)] = &[
    (
        "crates/config/src/gate.rs",
        "debug_assertions",
        "the count of the gates that this thread holds, for the check that a thread never takes \
         the gate twice",
    ),
    (
        "crates/state/src/backup/safe_path.rs",
        "any(target_os = \"macos\", test)",
        "the refusals of macOS and their words, which a test builds on Linux too",
    ),
];

/// Variants of production code under a gate that names `test` or `debug_assertions`, which are no
/// hook: the file as its path ends, the gate, the name of the variant, and why. The variant and
/// each arm that names it pass under that gate alone, so an arm under another gate is found, and so
/// is every other site of the file.
pub const ALLOWED_VARIANTS: &[(&str, &str, &str, &str)] = &[
    (
        "crates/state/src/rewrite.rs",
        "test",
        "Store",
        "`Versions::Store`, the plain store of the tests of the rewrite, which keeps its version in \
         a table `schema_version` of its own, and the arm of its `Debug`",
    ),
    (
        "crates/state/src/rewrite/check.rs",
        "test",
        "Store",
        "the arm of `Versions::Store` in the check of the version of a store",
    ),
];

fn allowed_site(file: &File, site: &super::structure::Site) -> bool {
    let gate = site.gate.to_string();
    ALLOWED_SITES
        .iter()
        .any(|(path, held, _)| file.shown.ends_with(path) && *held == gate)
        || ALLOWED_VARIANTS.iter().any(|(path, held, variant, _)| {
            file.shown.ends_with(path)
                && *held == gate
                && (site.head == *variant || site.head.ends_with(&format!("::{variant}")))
        })
}

fn allowed(file: &File, item: &Item) -> bool {
    ALLOWED
        .iter()
        .any(|(path, name, _)| file.shown.ends_with(path) && *name == item.name)
}

/// Whether the item, or a module around it, is under the exact negation of the gate of another
/// item of the same name in its file: the fallback of a hook.
fn fallback(file: &File, item: &Item) -> bool {
    let mut candidates: Vec<(&str, &[Predicate])> = vec![(item.name.as_str(), &item.own)];
    for open in item.around.iter().rev() {
        if let Frame::Module(name) = &open.frame {
            candidates.push((name.as_str(), &open.gates));
        }
    }
    candidates.iter().any(|(name, gates)| {
        gates.iter().any(|gate| {
            let Predicate::Not(negated) = gate else {
                return false;
            };
            file.source
                .items
                .iter()
                .any(|other| other.name == *name && other.own.iter().any(|own| own == &**negated))
        })
    })
}

/// Whether the item is the private twin of a setter: a private function with no argument, or a
/// module, under the twin gate, with `allow(dead_code)`.
fn private_twin(item: &Item) -> bool {
    item.own.iter().any(twin)
        && !item.public
        && ((item.kind == "fn" && item.no_arguments) || item.kind == "mod")
        && item
            .attributes
            .iter()
            .any(|attribute| attribute.text.trim() == "allow(dead_code)")
}

/// Whether an argument of a call into a module `hooks` does no work: a closure, a literal, a place,
/// a reference to a place, or a variant of such arguments.
pub fn lazy(argument: &str) -> bool {
    let text = argument.trim();
    if text.starts_with('|') || text.starts_with("move |") || text.starts_with("move||") {
        return true;
    }
    if text == "true" || text == "false" || text.starts_with('"') || text.starts_with("b\"") {
        return true;
    }
    if text.starts_with('\'') && text.len() <= 4 {
        return true;
    }
    if text.starts_with(|c: char| c.is_ascii_digit()) {
        return text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    }
    let place = text
        .strip_prefix("&mut ")
        .or_else(|| text.strip_prefix('&'))
        .or_else(|| text.strip_prefix('*'))
        .unwrap_or(text)
        .trim();
    if place
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == ':')
        && !place.is_empty()
    {
        return true;
    }
    // A variant with arguments: `Path::Variant(..)` or `Variant(..)`, whose name starts upper case.
    if let Some(open) = place.find('(')
        && place.ends_with(')')
    {
        let path = &place[..open];
        let last = path.rsplit("::").next().unwrap_or(path);
        if last.starts_with(|c: char| c.is_ascii_uppercase())
            && path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
        {
            let inner = &place[open + 1..place.len() - 1];
            return inner
                .split(',')
                .all(|part| part.trim().is_empty() || lazy(part));
        }
    }
    false
}

/// The lines of the baseline: one line for each finding, then the gates of rule (e). A line can
/// stand more than once, so [`differences`] reads them as a multiset.
pub fn baseline(files: &[File]) -> Vec<String> {
    let mut lines: Vec<String> = findings(files).iter().map(Finding::key).collect();
    lines.sort();
    let mut gates: Vec<String> = Vec::new();
    let mut hooks_of: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for file in files {
        if !HOOK_CRATES.contains(&file.krate().as_str()) {
            continue;
        }
        for item in &file.source.items {
            let all = file.gates_of(&item.around, &item.own);
            if !production(file, &file.gates_of(&item.around, &[])) {
                continue;
            }
            let mut path = file.modules.clone();
            path.extend(item.modules().iter().map(|name| (*name).to_owned()));
            path.push(item.name.clone());
            let shown = all_of(&all).to_string();
            let shown = if all.is_empty() {
                "-".to_owned()
            } else {
                shown
            };
            if file.in_hooks(&item.around) && production(file, &all) {
                gates.push(format!(
                    "item\t{}\t{}\t{}\t{shown}",
                    file.shown,
                    path.join("::"),
                    item.kind
                ));
                hooks_of
                    .entry((file.krate(), item.name.clone()))
                    .or_default()
                    .insert(shown);
            } else if gated_outside(file, item) {
                gates.push(format!(
                    "gated\t{}\t{}\t{}\t{shown}",
                    file.shown,
                    path.join("::"),
                    item.kind
                ));
            }
        }
    }
    for file in files {
        if !HOOK_CRATES.contains(&file.krate().as_str()) {
            continue;
        }
        for call in &file.source.calls {
            let all = file.gates_of(&call.around, &[]);
            if !production(file, &all) || file.in_hooks(&call.around) {
                continue;
            }
            let reached = hooks_of
                .get(&(file.krate(), call.name.clone()))
                .map_or_else(
                    || String::from("unknown"),
                    |set| set.iter().cloned().collect::<Vec<_>>().join(" | "),
                );
            gates.push(format!(
                "call\t{}\t{}\t{}\t{reached}",
                file.shown,
                place(&call.around),
                call.name
            ));
        }
    }
    gates.sort();
    lines.extend(gates);
    lines
}

/// The lines of `found` that `held` does not hold, and the lines of `held` that `found` does not,
/// each as often as it is missing: two equal findings where the baseline holds one give one new
/// line, and a finding that goes while another comes in its file gives one of each.
pub fn differences(found: &[String], held: &[String]) -> (Vec<String>, Vec<String>) {
    let mut balance: BTreeMap<&str, i64> = BTreeMap::new();
    for line in found {
        *balance.entry(line.as_str()).or_default() += 1;
    }
    for line in held {
        *balance.entry(line.as_str()).or_default() -= 1;
    }
    let mut new = Vec::new();
    let mut gone = Vec::new();
    for (line, count) in balance {
        for _ in 0..count.unsigned_abs() {
            match count > 0 {
                true => new.push(line.to_owned()),
                false => gone.push(line.to_owned()),
            }
        }
    }
    (new, gone)
}
