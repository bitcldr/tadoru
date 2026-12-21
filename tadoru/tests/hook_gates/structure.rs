//! The structure of the sources that the rules of the hooks read: each attribute with its gate,
//! each item and the modules around it, each statement under a gate, each `cfg!` and each
//! `thread_local!`, with the predicate that turns each one on.
//!
//! A source goes through [`super::lex`] first, so a comment is gone and a string is one token. The
//! scan then reads the code by its braces. It knows an item by its keyword, after its attributes
//! and its visibility, and it knows a statement as a line of code inside the body of a function.
//! It is not a parser of Rust: it reads the shapes that the sources of this repository hold, and
//! each rule has a fixture that shows it sees its form.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use super::{Kind, lex};

/// A predicate of a `cfg`, as a tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predicate {
    All(Vec<Predicate>),
    Any(Vec<Predicate>),
    Not(Box<Predicate>),
    /// A name, such as `test`, `debug_assertions` or `unix`.
    Name(String),
    /// A name with a value, such as `feature = "test-support"`.
    Value(String, String),
}

impl Predicate {
    /// The predicate of the text inside `cfg(..)`, or `None` where the text is not one.
    pub fn parse(text: &str) -> Option<Predicate> {
        let (predicate, rest) = Self::parse_one(text.trim())?;
        rest.trim().is_empty().then_some(predicate)
    }

    fn parse_one(text: &str) -> Option<(Predicate, &str)> {
        let text = text.trim_start();
        let name_end = text
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(text.len());
        let (name, rest) = text.split_at(name_end);
        if name.is_empty() {
            return None;
        }
        let rest = rest.trim_start();
        if let Some(inner) = rest.strip_prefix('(') {
            let mut parts = Vec::new();
            let mut rest = inner;
            loop {
                rest = rest.trim_start();
                if let Some(after) = rest.strip_prefix(')') {
                    rest = after;
                    break;
                }
                let (part, after) = Self::parse_one(rest)?;
                parts.push(part);
                rest = after.trim_start();
                rest = rest.strip_prefix(',').unwrap_or(rest);
            }
            let predicate = match name {
                "all" => Predicate::All(parts),
                "any" => Predicate::Any(parts),
                "not" if parts.len() == 1 => Predicate::Not(Box::new(parts.remove(0))),
                _ => return None,
            };
            return Some((predicate, rest));
        }
        if let Some(after) = rest.strip_prefix('=') {
            let after = after.trim_start().strip_prefix('"')?;
            let end = after.find('"')?;
            return Some((
                Predicate::Value(name.to_owned(), after[..end].to_owned()),
                &after[end + 1..],
            ));
        }
        Some((Predicate::Name(name.to_owned()), rest))
    }

    /// The value of the predicate where `test` is `test` and `debug_assertions` is `debug`, and
    /// each other name is unknown (`None`).
    pub fn value(&self, test: Option<bool>, debug: Option<bool>) -> Option<bool> {
        match self {
            Predicate::Name(name) if name == "test" => test,
            Predicate::Name(name) if name == "debug_assertions" => debug,
            Predicate::Name(_) | Predicate::Value(..) => None,
            Predicate::Not(inner) => inner.value(test, debug).map(|value| !value),
            Predicate::All(parts) => {
                let values: Vec<Option<bool>> =
                    parts.iter().map(|part| part.value(test, debug)).collect();
                if values.contains(&Some(false)) {
                    Some(false)
                } else if values.iter().all(|value| *value == Some(true)) {
                    Some(true)
                } else {
                    None
                }
            }
            Predicate::Any(parts) => {
                let values: Vec<Option<bool>> =
                    parts.iter().map(|part| part.value(test, debug)).collect();
                if values.contains(&Some(true)) {
                    Some(true)
                } else if values.iter().all(|value| *value == Some(false)) {
                    Some(false)
                } else {
                    None
                }
            }
        }
    }

    /// Whether the predicate names `test` or `debug_assertions`.
    pub fn names_a_gate(&self) -> bool {
        match self {
            Predicate::Name(name) => name == "test" || name == "debug_assertions",
            Predicate::Value(..) => false,
            Predicate::Not(inner) => inner.names_a_gate(),
            Predicate::All(parts) | Predicate::Any(parts) => {
                parts.iter().any(Predicate::names_a_gate)
            }
        }
    }
}

impl fmt::Display for Predicate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let list = |formatter: &mut fmt::Formatter<'_>, name: &str, parts: &[Predicate]| {
            write!(formatter, "{name}(")?;
            for (index, part) in parts.iter().enumerate() {
                if index > 0 {
                    write!(formatter, ", ")?;
                }
                write!(formatter, "{part}")?;
            }
            write!(formatter, ")")
        };
        match self {
            Predicate::All(parts) => list(formatter, "all", parts),
            Predicate::Any(parts) => list(formatter, "any", parts),
            Predicate::Not(inner) => write!(formatter, "not({inner})"),
            Predicate::Name(name) => write!(formatter, "{name}"),
            Predicate::Value(name, value) => write!(formatter, "{name} = \"{value}\""),
        }
    }
}

/// The predicate of a whole chain of gates: each must hold.
pub fn all_of(gates: &[Predicate]) -> Predicate {
    match gates {
        [one] => one.clone(),
        many => Predicate::All(many.to_vec()),
    }
}

/// Whether code under `gates` builds only in a test of its own crate: it is off wherever `test`
/// is off.
pub fn test_only(gates: &[Predicate]) -> bool {
    !gates.is_empty() && all_of(gates).value(Some(false), None) == Some(false)
}

/// Whether code under `gates` can be on in a build with neither `test` nor `debug_assertions`.
pub fn in_release(gates: &[Predicate]) -> bool {
    all_of(gates).value(Some(false), Some(false)) != Some(false)
}

/// One attribute: its text between the brackets, its line, and whether it is an inner one, which
/// stands for the module or the file around it.
#[derive(Clone, Debug)]
pub struct Attribute {
    pub text: String,
    pub line: usize,
    pub inner: bool,
    /// The named modules and functions around it, as [`place`] gives them.
    pub place: String,
}

impl Attribute {
    /// The predicate of a `cfg(..)` attribute.
    pub fn cfg(&self) -> Option<Predicate> {
        let inner = self.text.trim().strip_prefix("cfg")?.trim_start();
        let inner = inner.strip_prefix('(')?.strip_suffix(')')?;
        Predicate::parse(inner)
    }

    /// The predicate and the attributes of a `cfg_attr(..)`.
    pub fn cfg_attr(&self) -> Option<(Predicate, String)> {
        let inner = self.text.trim().strip_prefix("cfg_attr")?.trim_start();
        let inner = inner.strip_prefix('(')?.strip_suffix(')')?;
        let split = top_level_comma(inner)?;
        Some((
            Predicate::parse(&inner[..split])?,
            inner[split + 1..].to_owned(),
        ))
    }
}

/// The index of the first comma of `text` at depth 0 of its parentheses.
fn top_level_comma(text: &str) -> Option<usize> {
    let mut depth = 0_i32;
    let mut quoted = false;
    for (index, c) in text.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth -= 1,
            ',' if !quoted && depth == 0 => return Some(index),
            _ => {}
        }
    }
    None
}

/// Whether attribute text allows or expects dead code or an unused lint.
pub fn silences(text: &str) -> bool {
    let lints = ["allow", "expect"];
    lints.iter().any(|lint| {
        let mut rest = text;
        while let Some(at) = find_word(rest, lint) {
            let after = rest[at + lint.len()..].trim_start();
            if let Some(inner) = after.strip_prefix('(') {
                let end = inner.find(')').unwrap_or(inner.len());
                if inner[..end].split(',').any(|lint| {
                    let lint = lint.trim();
                    lint == "dead_code" || lint.starts_with("unused")
                }) {
                    return true;
                }
            }
            rest = &rest[at + lint.len()..];
        }
        false
    })
}

/// The byte index of `word` in `text` where it stands as a whole word.
fn find_word(text: &str, word: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = text[from..].find(word) {
        let at = from + at;
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        let part = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        if !part(before) && !part(after) {
            return Some(at);
        }
        from = at + word.len();
    }
    None
}

/// What a frame of braces is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// An inline module, with its name.
    Module(String),
    /// The body of a function.
    Function(String),
    /// The body of a struct, an enum, a union or a trait, or an impl block.
    Type,
    /// A block of code, or the braces of a macro.
    Block,
}

/// A frame with the gates that its item carried.
#[derive(Clone, Debug)]
pub struct Open {
    pub frame: Frame,
    pub gates: Vec<Predicate>,
    /// The line of its `{`, which tells two functions of one name in a module apart.
    pub line: usize,
}

/// An item of a source: a function, a type, a module, a use, a constant and so on.
#[derive(Clone, Debug)]
pub struct Item {
    pub kind: String,
    pub name: String,
    pub line: usize,
    pub public: bool,
    /// The attributes of the item.
    pub attributes: Vec<Attribute>,
    /// The gates of the item alone.
    pub own: Vec<Predicate>,
    /// The frames around it, innermost last.
    pub around: Vec<Open>,
    /// Whether a function takes no argument.
    pub no_arguments: bool,
    /// Whether the header ends with a body in braces, rather than with `;`.
    pub body: bool,
    /// The text of the header after the keyword, up to its body or its `;`.
    pub header: String,
}

impl Item {
    /// The names of the modules around the item, outermost first.
    pub fn modules(&self) -> Vec<&str> {
        self.around
            .iter()
            .filter_map(|open| match &open.frame {
                Frame::Module(name) => Some(name.as_str()),
                _ => None,
            })
            .collect()
    }
}

/// A statement, a field or a variant under a gate, or a `cfg!`.
#[derive(Clone, Debug)]
pub struct Site {
    pub line: usize,
    pub gate: Predicate,
    pub around: Vec<Open>,
    /// `statement`, `field` or `macro`.
    pub kind: &'static str,
    /// The head of the statement or the field, up to its first bracket, `;`, `=` or `,`: the
    /// call or the binding that the gate holds back, so two sites of one function differ.
    pub head: String,
}

/// A call into a module of hooks: `hooks::name(..)`, with its arguments as text.
#[derive(Clone, Debug)]
pub struct Call {
    pub line: usize,
    pub name: String,
    /// The path that the call writes, its name last: `crate::state_file::testing::hooks::reached`,
    /// `super::hooks::stops::reached`, `stops::reached` after `use hooks::stops;`, or `room` after
    /// `use hooks::free_of as room;`.
    pub path: Vec<String>,
    pub arguments: Vec<String>,
    pub around: Vec<Open>,
    /// Whether the hook is taken as a value, `spawn(hooks::max_files)`, and not called here.
    pub taken: bool,
}

/// What a scan of one source found.
#[derive(Debug, Default)]
pub struct Source {
    pub items: Vec<Item>,
    pub sites: Vec<Site>,
    pub cells: Vec<(usize, Vec<Open>)>,
    pub calls: Vec<Call>,
    /// Every attribute, with the gates of the item that it is on and around it.
    pub attributes: Vec<(Attribute, Vec<Predicate>)>,
    /// The gates of the inner attributes of the file, `#![cfg(..)]`.
    pub inner: Vec<Predicate>,
}

/// The item keywords that the scan knows.
const ITEMS: [&str; 12] = [
    "fn",
    "struct",
    "enum",
    "union",
    "trait",
    "impl",
    "mod",
    "use",
    "type",
    "static",
    "const",
    "macro_rules",
];

/// The names that the `use` lines of a source bind to a module `hooks` or to a part of one: the
/// names of a part, which a call takes as `name(..)` or `name::..::f(..)`, and the names of a
/// module, which a call takes as `name::..::f(..)`.
#[derive(Debug, Default)]
pub struct Bindings {
    pub parts: BTreeSet<String>,
    pub modules: BTreeSet<String>,
}

/// Scan one source. A first pass reads its `use` lines, and the names that a `use` binds to a part
/// of a module `hooks` outside the tests make the calls through them calls into the hooks.
pub fn scan(source: &str) -> Source {
    let first = scan_with(source, &Bindings::default());
    let mut bindings = Bindings::default();
    for item in first.items.iter().filter(|item| item.kind == "use") {
        let mut gates: Vec<Predicate> = item
            .around
            .iter()
            .flat_map(|open| open.gates.clone())
            .collect();
        gates.extend(item.own.iter().cloned());
        if test_only(&gates) {
            continue;
        }
        for (name, module) in use_bindings(&item.header) {
            match module {
                true => bindings.modules.insert(name),
                false => bindings.parts.insert(name),
            };
        }
    }
    scan_with(source, &bindings)
}

fn scan_with(source: &str, bindings: &Bindings) -> Source {
    let (flat, kinds) = lex(source);
    let bytes = flat.as_bytes();
    let mut line_of = Vec::with_capacity(bytes.len() + 1);
    let mut line = 1;
    for byte in bytes {
        line_of.push(line);
        if *byte == b'\n' {
            line += 1;
        }
    }
    line_of.push(line);

    let mut out = Source::default();
    let mut stack: Vec<Open> = Vec::new();
    let mut pending: Vec<Attribute> = Vec::new();
    // An item whose body opens at the next `{` at depth 0 of its parentheses.
    let mut body: Option<(Frame, Vec<Predicate>, i32)> = None;
    let mut parens = 0_i32;
    let mut at = 0;
    // The end of the `use` that the scan reads, whose paths are no calls.
    let mut in_use = 0;
    let code = |index: usize| kinds.get(index) == Some(&Kind::Code);
    let gates_of = |attributes: &[Attribute]| -> Vec<Predicate> {
        attributes.iter().filter_map(Attribute::cfg).collect()
    };
    while at < bytes.len() {
        if !code(at) {
            at += 1;
            continue;
        }
        let byte = bytes[at];
        // An attribute: `#[..]` or `#![..]`.
        if byte == b'#' {
            let mut start = at + 1;
            let inner = bytes.get(start) == Some(&b'!');
            if inner {
                start += 1;
            }
            if bytes.get(start) == Some(&b'[') {
                let end = closing(bytes, &kinds, start, b'[', b']');
                let attribute = Attribute {
                    text: flat[start + 1..end].to_owned(),
                    line: line_of[at],
                    inner,
                    place: place(&stack),
                };
                if inner {
                    let around: Vec<Predicate> =
                        stack.iter().flat_map(|open| open.gates.clone()).collect();
                    if let Some(gate) = attribute.cfg() {
                        match stack.last_mut() {
                            Some(open) => open.gates.push(gate),
                            None => out.inner.push(gate),
                        }
                    }
                    let mut gates = out.inner.clone();
                    gates.extend(around);
                    out.attributes.push((attribute, gates));
                } else {
                    pending.push(attribute);
                }
                at = end + 1;
                continue;
            }
        }
        if byte == b'{' {
            if !pending.is_empty()
                && matches!(
                    stack.last().map(|open| &open.frame),
                    Some(Frame::Function(_)) | Some(Frame::Block)
                )
            {
                site(
                    &mut out,
                    &mut pending,
                    &stack,
                    line_of[at],
                    head_at(&flat, at),
                );
            }
            let opened = match body.take() {
                Some((frame, gates, depth)) if depth == parens => Open {
                    frame,
                    gates,
                    line: line_of[at],
                },
                other => {
                    body = other;
                    Open {
                        frame: Frame::Block,
                        gates: Vec::new(),
                        line: line_of[at],
                    }
                }
            };
            stack.push(opened);
            at += 1;
            continue;
        }
        if byte == b'}' {
            stack.pop();
            body = None;
            at += 1;
            continue;
        }
        if byte == b'(' || byte == b'[' {
            parens += 1;
        }
        if byte == b')' || byte == b']' {
            parens -= 1;
        }
        if byte == b';' {
            if body.as_ref().is_some_and(|(_, _, depth)| *depth == parens) {
                body = None;
            }
            at += 1;
            continue;
        }
        let word_start = byte.is_ascii_alphabetic() || byte == b'_';
        let joined = at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
        if !word_start || joined {
            if !pending.is_empty() && !byte.is_ascii_whitespace() {
                site(
                    &mut out,
                    &mut pending,
                    &stack,
                    line_of[at],
                    head_at(&flat, at),
                );
            }
            at += 1;
            continue;
        }
        let end = word_end(bytes, at);
        let word = &flat[at..end];
        // `cfg!(..)` in any scope.
        if word == "cfg" && bytes.get(end) == Some(&b'!') {
            let open = skip_space(bytes, end + 1);
            if bytes.get(open) == Some(&b'(') {
                let close = closing(bytes, &kinds, open, b'(', b')');
                if let Some(gate) = Predicate::parse(&flat[open + 1..close])
                    && gate.names_a_gate()
                {
                    out.sites.push(Site {
                        line: line_of[at],
                        gate,
                        around: stack.clone(),
                        kind: "macro",
                        head: String::from("cfg!"),
                    });
                }
                at = close + 1;
                continue;
            }
        }
        if word == "thread_local" && bytes.get(end) == Some(&b'!') {
            out.cells.push((line_of[at], stack.clone()));
            pending.clear();
            // The statics of the cell are no items of their own: past its braces.
            let open = skip_space(bytes, end + 1);
            at = if bytes.get(open) == Some(&b'{') {
                closing(bytes, &kinds, open, b'{', b'}') + 1
            } else {
                end + 1
            };
            continue;
        }
        // A call `hooks::name(..)`, or a call through a name that a `use` binds to a part of a
        // module `hooks` or to the module: `stops::reached(..)` after `use hooks::stops;`,
        // `free_of(..)` after `use hooks::free_of;`, `h::stops::reached(..)` after
        // `use super::hooks as h;`. A path before the name, a `.` or the `fn` of a definition
        // makes it no such call.
        let path_before =
            at >= 1 && (bytes[at - 1] == b'.' || (at >= 2 && bytes[at - 2..at] == *b"::"));
        let defined = previous_word(&flat, bytes, at) == "fn";
        let through = flat[end..].starts_with("::");
        let module = (word == "hooks" || (!path_before && bindings.modules.contains(word)))
            && through
            && at >= in_use;
        let part = !path_before && !defined && bindings.parts.contains(word) && at >= in_use;
        if module || part {
            // The path after the name, through nested modules: `hooks::stops::stop_at(..)`.
            let (mut name_start, mut name_end) = match module {
                true => (end + 2, word_end(bytes, end + 2)),
                false => (at, end),
            };
            // The path as the call writes it, with the segments before `hooks` too:
            // `crate::state_file::testing::hooks::..`, `super::super::hooks::..`.
            let mut path = match module {
                true => {
                    let mut path = written_before(&flat, bytes, at);
                    path.push(word.to_owned());
                    path
                }
                false => Vec::new(),
            };
            while flat[name_end..].starts_with("::") && !flat[name_end..].starts_with("::<") {
                path.push(flat[name_start..name_end].to_owned());
                name_start = name_end + 2;
                name_end = word_end(bytes, name_start);
            }
            path.push(flat[name_start..name_end].to_owned());
            // The arguments of a type of a turbofish: `free_of::<P>(..)`.
            let mut open = skip_space(bytes, name_end);
            if flat[open..].starts_with("::<") {
                open = skip_space(bytes, closing(bytes, &kinds, open + 2, b'<', b'>') + 1);
            }
            let name = &flat[name_start..name_end];
            if name_end > name_start && bytes.get(open) == Some(&b'(') {
                let close = closing(bytes, &kinds, open, b'(', b')');
                out.calls.push(Call {
                    line: line_of[at],
                    name: name.to_owned(),
                    path,
                    arguments: split_arguments(&flat[open + 1..close]),
                    around: stack.clone(),
                    taken: false,
                });
            } else if module
                && name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                && bytes.get(open) != Some(&b'!')
            {
                // A function of the hooks taken as a value. A type, a constant or a static,
                // whose name starts upper case, is no such value.
                out.calls.push(Call {
                    line: line_of[at],
                    name: name.to_owned(),
                    path,
                    arguments: Vec::new(),
                    around: stack.clone(),
                    taken: true,
                });
            }
        }
        // An item, after its visibility and its qualifiers.
        let (kind_at, public) = item_start(&flat, bytes, at);
        let kind_end = word_end(bytes, kind_at);
        let kind = &flat[kind_at..kind_end];
        let in_body = matches!(
            stack.last().map(|open| &open.frame),
            Some(Frame::Function(_)) | Some(Frame::Block)
        );
        if ITEMS.contains(&kind)
            && !(kind == "const" && next_word(&flat, bytes, kind_end) == "fn")
            && item_position(bytes, &kinds, at)
        {
            let after = skip_space(bytes, kind_end);
            let mut name_start = after;
            if kind == "macro_rules" {
                name_start = skip_space(bytes, after + 1);
            }
            let name = flat[name_start..word_end(bytes, name_start)].to_owned();
            let own = gates_of(&pending);
            let header_end = header_end(bytes, &kinds, kind_end);
            if kind == "use" {
                in_use = flat[kind_end..]
                    .char_indices()
                    .find(|(index, c)| *c == ';' && code(kind_end + index))
                    .map_or(flat.len(), |(index, _)| kind_end + index);
            }
            let no_arguments = kind == "fn" && {
                let text = &flat[kind_end..header_end];
                text.find('(')
                    .is_some_and(|open| text[open + 1..].trim_start().starts_with(')'))
            };
            let item = Item {
                kind: kind.to_owned(),
                name: name.clone(),
                line: line_of[at],
                public,
                attributes: pending.clone(),
                own: own.clone(),
                around: stack.clone(),
                no_arguments,
                body: bytes.get(header_end) == Some(&b'{'),
                header: match kind {
                    // A `use` keeps its whole tree, up to its `;`.
                    "use" => use_text(&flat, &kinds, kind_end),
                    _ => flat[kind_end..header_end.min(flat.len())].trim().to_owned(),
                },
            };
            let mut gates: Vec<Predicate> =
                stack.iter().flat_map(|open| open.gates.clone()).collect();
            gates.extend(own.clone());
            for attribute in pending.drain(..) {
                out.attributes.push((attribute, gates.clone()));
            }
            out.items.push(item);
            let frame = match kind {
                "mod" => Some(Frame::Module(name)),
                "fn" => Some(Frame::Function(name)),
                "struct" | "enum" | "union" | "trait" | "impl" => Some(Frame::Type),
                _ => None,
            };
            if let Some(frame) = frame {
                body = Some((frame, own, parens));
            }
            at = kind_end;
            continue;
        }
        if !pending.is_empty() {
            if in_body || matches!(stack.last().map(|open| &open.frame), Some(Frame::Type)) {
                site(
                    &mut out,
                    &mut pending,
                    &stack,
                    line_of[at],
                    head_at(&flat, at),
                );
            } else {
                let gates: Vec<Predicate> =
                    stack.iter().flat_map(|open| open.gates.clone()).collect();
                for attribute in pending.drain(..) {
                    out.attributes.push((attribute, gates.clone()));
                }
            }
        }
        at = end;
    }
    out
}

/// The crates outside the repository whose module `hooks` a `use` can name, such as the update
/// hooks of SQLite: none of them is a test hook.
const FOREIGN: [&str; 3] = ["rusqlite", "std", "core"];

/// The flat paths of the tree of a `use`: `super::{Message, hooks::stops}` gives `super::Message`
/// and `super::hooks::stops`, and `a::{self, b as c}` gives `a` and `a::b as c`.
pub fn use_paths(text: &str) -> Vec<String> {
    let text: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let Some(open) = text.find('{') else {
        return vec![text];
    };
    let (prefix, rest) = text.split_at(open);
    let mut depth = 0_i32;
    let mut close = rest.len();
    for (index, c) in rest.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    close = index;
                    break;
                }
            }
            _ => {}
        }
    }
    let list = &rest[1..close.max(1)];
    let mut parts = Vec::new();
    let mut depth = 0_i32;
    let mut from = 0;
    for (index, c) in list.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&list[from..index]);
                from = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&list[from..]);
    let mut out = Vec::new();
    for part in parts
        .into_iter()
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let joined = match part {
            "self" => prefix.trim_end_matches("::").to_owned(),
            _ => format!("{prefix}{part}"),
        };
        out.extend(use_paths(&joined));
    }
    out
}

/// What the path text of a `use` binds of a local module `hooks`: each name, and whether it names
/// the module (`use super::hooks as h;` binds `h`) or a part of it (`use hooks::stops;` binds
/// `stops`). A path through the module `hooks` of a crate of [`FOREIGN`], and a glob, bind
/// nothing.
pub fn use_bindings(text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for path in use_paths(text) {
        let (path, alias) = match path.split_once(" as ") {
            Some((path, alias)) => (path.trim().to_owned(), Some(alias.trim().to_owned())),
            None => (path.trim().to_owned(), None),
        };
        let segments: Vec<&str> = path.split("::").map(str::trim).collect();
        if segments
            .first()
            .is_some_and(|first| FOREIGN.contains(first))
        {
            continue;
        }
        let Some(at) = segments.iter().position(|segment| *segment == "hooks") else {
            continue;
        };
        let module = at + 1 == segments.len();
        let name = alias.unwrap_or_else(|| segments.last().copied().unwrap_or("").to_owned());
        if !name.is_empty() && name != "*" && name != "_" && !name.contains('*') {
            out.push((name, module));
        }
    }
    out
}

/// The text of a `use` after its keyword, up to its `;`, with its white space as single spaces.
fn use_text(flat: &str, kinds: &[Kind], from: usize) -> String {
    let end = flat[from..]
        .char_indices()
        .find(|(index, c)| *c == ';' && kinds.get(from + index) == Some(&Kind::Code))
        .map_or(flat.len(), |(index, _)| from + index);
    flat[from..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The word that ends right before `at`, past white space: `fn` before the name of a function.
fn previous_word<'a>(flat: &'a str, bytes: &[u8], at: usize) -> &'a str {
    let mut end = at;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    &flat[start..end]
}

/// The segments of the path that ends with `::` right before `at`, outermost first: `crate`,
/// `state_file` and `testing` before the `hooks` of `crate::state_file::testing::hooks::reached`.
fn written_before(flat: &str, bytes: &[u8], at: usize) -> Vec<String> {
    let mut segments = Vec::new();
    let mut end = at;
    while end >= 2 && bytes[end - 2..end] == *b"::" {
        let mut start = end - 2;
        while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
            start -= 1;
        }
        if start == end - 2 {
            break;
        }
        segments.push(flat[start..end - 2].to_owned());
        end = start;
    }
    segments.reverse();
    segments
}

/// The names of the inline modules of `stack`, outermost first.
pub fn modules_of(stack: &[Open]) -> Vec<String> {
    stack
        .iter()
        .filter_map(|open| match &open.frame {
            Frame::Module(name) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// The head of a statement or a field at `at`: its text up to the first bracket, `;`, `=`, `,` or
/// end of line, at most 60 characters, with its white space as single spaces.
fn head_at(flat: &str, at: usize) -> String {
    let text: String = flat[at..]
        .chars()
        .take_while(|c| !matches!(c, '(' | '{' | '[' | ';' | '=' | ',' | '\n'))
        .take(60)
        .collect();
    let head = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match head.is_empty() {
        true => String::from("-"),
        false => head,
    }
}

/// Record the pending attributes as a site where one of them is a gate that names `test` or
/// `debug_assertions`, and keep each as an attribute.
fn site(out: &mut Source, pending: &mut Vec<Attribute>, stack: &[Open], line: usize, head: String) {
    let around: Vec<Predicate> = stack.iter().flat_map(|open| open.gates.clone()).collect();
    let kind = if matches!(stack.last().map(|open| &open.frame), Some(Frame::Type)) {
        "field"
    } else {
        "statement"
    };
    // Each attribute of the statement or the field stands under every gate of the set, so a
    // `#[cfg(test)]` reaches the `#[expect(dead_code)]` beside it.
    let mut gates = around;
    gates.extend(pending.iter().filter_map(Attribute::cfg));
    for attribute in pending.drain(..) {
        if let Some(gate) = attribute.cfg()
            && gate.names_a_gate()
        {
            out.sites.push(Site {
                line,
                gate: gate.clone(),
                around: stack.to_vec(),
                kind,
                head: head.clone(),
            });
        }
        out.attributes.push((attribute, gates.clone()));
    }
}

/// The named modules and functions of `stack`, outermost first, joined by `::`, or `-` where
/// none is open: the place of a finding in its file, which a move inside the file keeps.
pub fn place(stack: &[Open]) -> String {
    let names: Vec<&str> = stack
        .iter()
        .filter_map(|open| match &open.frame {
            Frame::Module(name) | Frame::Function(name) => Some(name.as_str()),
            Frame::Type | Frame::Block => None,
        })
        .collect();
    match names.is_empty() {
        true => String::from("-"),
        false => names.join("::"),
    }
}

/// Whether a word at `at` stands where an item can start: at the start of the source, or after
/// `;`, a brace, or the `]` of an attribute. So `impl Trait` in a signature and the type
/// `fn() -> u64` are no items.
fn item_position(bytes: &[u8], kinds: &[Kind], at: usize) -> bool {
    let mut back = at;
    while back > 0 {
        back -= 1;
        if kinds.get(back) != Some(&Kind::Code) {
            return false;
        }
        let byte = bytes[back];
        if !byte.is_ascii_whitespace() {
            return matches!(byte, b';' | b'{' | b'}' | b']');
        }
    }
    true
}

/// The index of the byte that closes the bracket that opens at `open`.
fn closing(bytes: &[u8], kinds: &[Kind], open: usize, left: u8, right: u8) -> usize {
    let mut depth = 0_usize;
    let mut at = open;
    while at < bytes.len() {
        if kinds.get(at) == Some(&Kind::Code) {
            if bytes[at] == left {
                depth += 1;
            } else if bytes[at] == right {
                depth -= 1;
                if depth == 0 {
                    return at;
                }
            }
        }
        at += 1;
    }
    bytes.len().saturating_sub(1)
}

/// The end of the header of an item: its first `{` or `;` at depth 0 of its brackets.
fn header_end(bytes: &[u8], kinds: &[Kind], from: usize) -> usize {
    let mut depth = 0_i32;
    let mut at = from;
    while at < bytes.len() {
        if kinds.get(at) == Some(&Kind::Code) {
            match bytes[at] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b'{' | b';' if depth == 0 => return at,
                _ => {}
            }
        }
        at += 1;
    }
    bytes.len()
}

fn word_end(bytes: &[u8], from: usize) -> usize {
    let mut at = from;
    while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
        at += 1;
    }
    at
}

fn skip_space(bytes: &[u8], from: usize) -> usize {
    let mut at = from;
    while at < bytes.len() && bytes[at].is_ascii_whitespace() {
        at += 1;
    }
    at
}

fn next_word<'a>(flat: &'a str, bytes: &[u8], from: usize) -> &'a str {
    let start = skip_space(bytes, from);
    &flat[start..word_end(bytes, start)]
}

/// Past `pub`, `pub(..)`, `unsafe`, `async`, `extern "C"` and `const` before `fn`: the index of
/// the keyword of the item, and whether the item is `pub` with no restriction.
fn item_start(flat: &str, bytes: &[u8], from: usize) -> (usize, bool) {
    let mut at = from;
    let mut public = false;
    loop {
        let end = word_end(bytes, at);
        match &flat[at..end] {
            "pub" => {
                let next = skip_space(bytes, end);
                if bytes.get(next) == Some(&b'(') {
                    let close = flat[next..].find(')').map_or(next, |close| next + close);
                    at = skip_space(bytes, close + 1);
                } else {
                    public = true;
                    at = next;
                }
            }
            "unsafe" | "async" | "default" => at = skip_space(bytes, end),
            "const" if next_word(flat, bytes, end) == "fn" => at = skip_space(bytes, end),
            "extern" => {
                let next = skip_space(bytes, end);
                if bytes.get(next) == Some(&b'"') {
                    let close = flat[next + 1..]
                        .find('"')
                        .map_or(next, |close| next + 1 + close);
                    at = skip_space(bytes, close + 1);
                } else {
                    at = next;
                }
            }
            _ => return (at, public),
        }
    }
}

/// The arguments of a call, split at the commas at depth 0 of their brackets.
fn split_arguments(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0_i32;
    let mut start = 0;
    let mut quoted = false;
    for (index, c) in text.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '(' | '[' | '{' if !quoted => depth += 1,
            ')' | ']' | '}' if !quoted => depth -= 1,
            ',' if !quoted && depth == 0 => {
                parts.push(text[start..index].trim().to_owned());
                start = index + 1;
            }
            _ => {}
        }
    }
    let last = text[start..].trim();
    if !last.is_empty() {
        parts.push(last.to_owned());
    }
    parts
}

/// One source of the tree, with the gates of the `mod` lines above it, outermost first.
#[derive(Debug)]
pub struct File {
    /// The path from the root of the repository, with `/`.
    pub shown: String,
    pub source: Source,
    pub gates: Vec<Predicate>,
    /// The names of the file modules above it and of itself, from the root of its crate.
    pub modules: Vec<String>,
    /// Whether the file is a test source by its place: under `tests/`, `benches/` or `examples/`.
    pub test_tree: bool,
}

impl File {
    /// The gates of an item of this file: those of the file, of the frames around it, and its own.
    pub fn gates_of(&self, around: &[Open], own: &[Predicate]) -> Vec<Predicate> {
        let mut gates = self.gates.clone();
        gates.extend(self.source.inner.iter().cloned());
        gates.extend(around.iter().flat_map(|open| open.gates.clone()));
        gates.extend(own.iter().cloned());
        gates
    }

    /// Whether code with these frames around it is in a module named `hooks`.
    pub fn in_hooks(&self, around: &[Open]) -> bool {
        self.modules.iter().any(|name| name == "hooks")
            || around
                .iter()
                .any(|open| open.frame == Frame::Module("hooks".to_owned()))
    }

    /// The crate of the file: `crates/<name>` or `tadoru`.
    pub fn krate(&self) -> String {
        let mut parts = self.shown.split('/');
        match parts.next() {
            Some("crates") => format!("crates/{}", parts.next().unwrap_or_default()),
            Some(top) => top.to_owned(),
            None => String::new(),
        }
    }
}

/// Every Rust source under `crates/` and `tadoru/` of `root`, but not the build output or the
/// fuzz workspaces, with the gates that the `mod` lines of its parents put on it.
pub fn tree(root: &Path) -> Vec<File> {
    let mut paths = Vec::new();
    for top in ["crates", "tadoru"] {
        super::collect(&root.join(top), &mut paths);
    }
    let mut files: BTreeMap<PathBuf, File> = BTreeMap::new();
    for path in paths {
        let text = fs::read_to_string(&path).expect("a Rust file");
        let shown = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string()
            .replace('\\', "/");
        let test_tree = test_source(&shown);
        files.insert(
            path.clone(),
            File {
                shown,
                source: scan(&text),
                gates: Vec::new(),
                modules: Vec::new(),
                test_tree,
            },
        );
    }
    // Walk down from each root of a crate: the gates of each `mod name;` go to its file.
    let roots: Vec<PathBuf> = files
        .keys()
        .filter(|path| {
            let shown = path.to_string_lossy().replace('\\', "/");
            shown.ends_with("/src/lib.rs") || shown.ends_with("/src/main.rs")
        })
        .cloned()
        .collect();
    let mut work: Vec<(PathBuf, Vec<Predicate>, Vec<String>)> = roots
        .into_iter()
        .map(|path| (path, Vec::new(), Vec::new()))
        .collect();
    while let Some((path, gates, modules)) = work.pop() {
        let Some(file) = files.get_mut(&path) else {
            continue;
        };
        file.gates.clone_from(&gates);
        file.modules.clone_from(&modules);
        let mut inner = gates.clone();
        inner.extend(file.source.inner.iter().cloned());
        let directory = module_directory(&path);
        let children: Vec<(PathBuf, Vec<Predicate>, Vec<String>)> = file
            .source
            .items
            .iter()
            .filter(|item| item.kind == "mod" && !item.body)
            .filter_map(|item| {
                let mut nested = directory.clone();
                for name in item.modules() {
                    nested.push(name);
                }
                let explicit = item.attributes.iter().find_map(|attribute| {
                    let text = attribute.text.trim();
                    let value = text.strip_prefix("path")?.trim_start().strip_prefix('=')?;
                    Some(value.trim().trim_matches('"').to_owned())
                });
                let child = match explicit {
                    Some(relative) => path.parent()?.join(relative),
                    None => {
                        let flat = nested.join(format!("{}.rs", item.name));
                        if flat.exists() {
                            flat
                        } else {
                            nested.join(&item.name).join("mod.rs")
                        }
                    }
                };
                let mut child_gates = inner.clone();
                child_gates.extend(item.around.iter().flat_map(|open| open.gates.clone()));
                child_gates.extend(item.own.iter().cloned());
                let mut child_modules = modules.clone();
                child_modules.extend(item.modules().iter().map(|name| (*name).to_owned()));
                child_modules.push(item.name.clone());
                Some((child, child_gates, child_modules))
            })
            .collect();
        work.extend(children);
    }
    files.into_values().collect()
}

/// Whether the file at `shown`, from the root of the repository, is a test source by its place:
/// under `tests/`, `benches/` or `examples/` right under the root of its crate. A folder `tests`
/// inside `src` is no such place: the gate of its `mod` line says whether a test alone builds it.
pub fn test_source(shown: &str) -> bool {
    let mut parts = shown.split('/');
    let below = match parts.next() {
        Some("crates") => parts.nth(1),
        Some(_) => parts.next(),
        None => None,
    };
    matches!(below, Some("tests" | "benches" | "examples"))
}

/// The directory where the file modules of the file at `path` sit.
fn module_directory(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    if matches!(name, "lib.rs" | "main.rs" | "mod.rs") {
        parent
    } else {
        parent.join(path.file_stem().unwrap_or_default())
    }
}
