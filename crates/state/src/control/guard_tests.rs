//! A scan of the sources of the ledger: each function that writes runs its statements in the
//! write queue of the process.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

/// The words that only a write of the ledger, a step of its upkeep, or a transaction of its own
/// holds.
const WRITES: [&str; 12] = [
    "INSERT ",
    "UPDATE ",
    "DELETE ",
    "REPLACE ",
    "incremental_vacuum",
    "wal_checkpoint",
    "BEGIN IMMEDIATE",
    "transaction_with_behavior",
    "TransactionBehavior",
    ".transaction(",
    "unchecked_transaction",
    "Transaction::new",
];

/// The functions that write with no call of `queued` and no transaction of the queue, each by the
/// end of the path of its file and its name, with why. Each entry names a function that the scan
/// finds.
const ALLOWED: [(&str, &str, &str); 3] = [
    (
        "src/control.rs",
        "opened",
        "runs the migrations of the open of the part, before any store holds the connection, \
         each in a transaction of its own that waits for another opener. The give-back after it \
         runs in the queue",
    ),
    (
        "src/control.rs",
        "open_read_only",
        "names the migrations only to read the newest version, on a connection that is \
         query_only",
    ),
    (
        "src/control/record_changes/audit.rs",
        "audit_room",
        "runs on the connection of its caller, inside the transaction that `queued` gives to the \
         start of a record change",
    ),
];

/// Two views of one source with the same length: `code`, with every comment and the content of
/// every literal blanked, and `text`, with every comment blanked and the literals kept.
struct Views {
    code: Vec<u8>,
    text: Vec<u8>,
}

/// Blank `range` of `views`: every octet but a new line becomes a space, in `code` alone or in
/// both.
fn blank(views: &mut Views, range: std::ops::Range<usize>, both: bool) {
    for at in range {
        if views.code[at] != b'\n' {
            views.code[at] = b' ';
            if both {
                views.text[at] = b' ';
            }
        }
    }
}

/// The views of `source`. It knows line and block comments, strings, raw strings with their
/// hashes, byte strings, and char literals beside lifetimes.
fn views(source: &str) -> Views {
    let octets = source.as_bytes();
    let mut views = Views {
        code: octets.to_vec(),
        text: octets.to_vec(),
    };
    let mut at = 0;
    while at < octets.len() {
        let rest = &octets[at..];
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|&octet| octet == b'\n')
                .unwrap_or(rest.len());
            blank(&mut views, at..at + end, true);
            at += end;
        } else if rest.starts_with(b"/*") {
            let end = source[at + 2..]
                .find("*/")
                .map_or(rest.len(), |end| end + 4);
            blank(&mut views, at..at + end, true);
            at += end;
        } else if rest[0] == b'r'
            && (rest.get(1) == Some(&b'"') || rest.get(1) == Some(&b'#'))
            && (at == 0 || !octets[at - 1].is_ascii_alphanumeric() && octets[at - 1] != b'_')
        {
            let hashes = rest[1..].iter().take_while(|&&octet| octet == b'#').count();
            if rest.get(1 + hashes) != Some(&b'"') {
                at += 1;
                continue;
            }
            let close = format!("\"{}", "#".repeat(hashes));
            let start = at + 2 + hashes;
            let end = source[start..]
                .find(&close)
                .map_or(octets.len(), |end| start + end);
            blank(&mut views, start..end, false);
            at = end + close.len();
        } else if rest[0] == b'"' {
            let mut end = at + 1;
            while end < octets.len() && octets[end] != b'"' {
                end += if octets[end] == b'\\' { 2 } else { 1 };
            }
            blank(&mut views, at + 1..end.min(octets.len()), false);
            at = end + 1;
        } else if rest[0] == b'\'' {
            // A char literal is a quote, one char or one escape, and a quote. Else a lifetime.
            let length = match rest.get(1) {
                Some(b'\\') => rest[2..]
                    .iter()
                    .position(|&octet| octet == b'\'')
                    .map(|end| end + 3),
                Some(_) => {
                    let width = source[at + 1..].chars().next().map_or(1, char::len_utf8);
                    (rest.get(1 + width) == Some(&b'\'')).then_some(width + 2)
                }
                None => None,
            };
            match length {
                Some(length) => {
                    blank(&mut views, at + 1..at + length - 1, false);
                    at += length;
                }
                None => at += 1,
            }
        } else {
            at += 1;
        }
    }
    views
}

/// The index past the brace that closes the brace at `open` in `code`.
fn closing(code: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (at, &octet) in code.iter().enumerate().skip(open) {
        match octet {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// Whether the item that starts at `start` of `text`, the view that keeps literals, has an
/// attribute of a test build among the attribute lines right above it ([`test_gate`]).
fn for_tests(text: &[u8], start: usize) -> bool {
    let line_start = text[..start]
        .iter()
        .rposition(|&octet| octet == b'\n')
        .map_or(0, |end| end + 1);
    let before = String::from_utf8_lossy(&text[..line_start]);
    before
        .lines()
        .rev()
        .take_while(|line| line.trim_start().starts_with("#["))
        .any(test_gate)
}

/// Whether `line` is the attribute of a test build: a `#[cfg(..)]` whose predicate holds only in
/// a test build. `test` and the feature `test-support`, named exactly, are such predicates. So is
/// an `all(..)` with one such arm, and an `any(..)` whose every arm is one. A `not(..)` is none, nor
/// is a feature of another name, and a line that does not parse is none.
fn test_gate(line: &str) -> bool {
    let Some(predicate) = line
        .trim()
        .strip_prefix("#[cfg(")
        .and_then(|rest| rest.strip_suffix(")]"))
    else {
        return false;
    };
    let mut rest = predicate.trim();
    let gate = test_predicate(&mut rest);
    gate == Some(true) && rest.trim().is_empty()
}

/// Read one predicate of a `cfg` from the front of `rest`, and whether it holds only in a test
/// build. `None` where it does not parse.
fn test_predicate(rest: &mut &str) -> Option<bool> {
    *rest = rest.trim_start();
    let name_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let name = &rest[..name_end];
    if name.is_empty() {
        return None;
    }
    *rest = rest[name_end..].trim_start();
    if let Some(value) = rest.strip_prefix('=') {
        let value = value.trim_start().strip_prefix('"')?;
        let end = value.find('"')?;
        let holds = name == "feature" && &value[..end] == "test-support";
        *rest = &value[end + 1..];
        return Some(holds);
    }
    let Some(inner) = rest.strip_prefix('(') else {
        return Some(name == "test");
    };
    *rest = inner;
    let mut arms = Vec::new();
    loop {
        *rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix(')') {
            *rest = after;
            break;
        }
        arms.push(test_predicate(rest)?);
        *rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix(',') {
            *rest = after;
        } else if !rest.starts_with(')') {
            return None;
        }
    }
    match name {
        "all" => Some(arms.iter().any(|arm| *arm)),
        "any" => Some(!arms.is_empty() && arms.iter().all(|arm| *arm)),
        _ => Some(false),
    }
}

/// Blank, in both views, every module of a test build: an item `mod name {` whose attributes name
/// `test`.
fn without_test_modules(views: &mut Views) {
    let code = String::from_utf8(views.code.clone()).unwrap();
    let mut from = 0;
    while let Some(found) = code[from..].find("mod ") {
        let start = from + found;
        from = start + 4;
        let line_start = code[..start].rfind('\n').map_or(0, |end| end + 1);
        let head = &code[line_start..];
        let Some(brace) = head.find(['{', ';']) else {
            continue;
        };
        if head.as_bytes()[brace] != b'{' || !for_tests(views.text.as_slice(), line_start) {
            continue;
        }
        let open = line_start + brace;
        let end = closing(&views.code, open);
        blank(views, line_start..end, true);
        from = end;
    }
}

/// Each function of `source` that holds a word of [`WRITES`], or names a constant whose text holds
/// one, and does not run in the queue: its name. A function runs in the queue where it has a
/// parameter of the type `&Transaction`, or where it calls `queued` or a function of the same
/// source that runs in the queue, such as a helper that takes the statement as data, and holds no
/// such word or constant outside the closures passed to those calls.
fn unqueued(source: &str) -> Vec<String> {
    let mut views = views(source);
    without_test_modules(&mut views);
    let code = String::from_utf8(views.code.clone()).unwrap();
    let text = String::from_utf8(views.text.clone()).unwrap();
    // The constants whose text writes, by name.
    let mut constants = Vec::new();
    for (found, _) in code.match_indices("const ") {
        let name: String = code[found + 6..]
            .chars()
            .take_while(|char| char.is_ascii_alphanumeric() || *char == '_')
            .collect();
        let end = code[found..]
            .find(';')
            .map_or(code.len(), |end| found + end);
        if !name.is_empty()
            && name != "fn"
            && WRITES.iter().any(|word| text[found..end].contains(word))
        {
            constants.push(name);
        }
    }
    // Whether the `text` and the `code` of a body hold a write.
    let writes = |text: &str, code: &str| {
        WRITES.iter().any(|word| text.contains(word))
            || constants
                .iter()
                .any(|constant| !at_whole_name(code, constant).is_empty())
    };
    // Each function: its name, the range of its body, and whether it takes a transaction.
    let mut functions = Vec::new();
    for (start, _) in code.match_indices("fn ") {
        if start > 0
            && (code.as_bytes()[start - 1].is_ascii_alphanumeric()
                || code.as_bytes()[start - 1] == b'_')
        {
            continue;
        }
        let name: String = code[start + 3..]
            .chars()
            .take_while(|char| char.is_ascii_alphanumeric() || *char == '_')
            .collect();
        let Some(brace) = code[start..].find(['{', ';']).map(|end| start + end) else {
            continue;
        };
        if code.as_bytes()[brace] != b'{' || for_tests(views.text.as_slice(), start) {
            continue;
        }
        let end = closing(&views.code, brace);
        functions.push((name, brace..end, takes_transaction(&code[start..brace])));
    }
    let mut in_queue: Vec<bool> = functions.iter().map(|function| function.2).collect();
    loop {
        let mut more = false;
        for at in 0..functions.len() {
            if in_queue[at] {
                continue;
            }
            let (name, body, _) = &functions[at];
            let callees: Vec<&str> = std::iter::once("queued")
                .chain(
                    functions
                        .iter()
                        .zip(&in_queue)
                        .filter(|((callee, ..), queued)| **queued && callee != name)
                        .map(|((callee, ..), _)| callee.as_str()),
                )
                .collect();
            let (code, text, called) = outside(&code[body.clone()], &text[body.clone()], &callees);
            if called && !writes(&text, &code) {
                in_queue[at] = true;
                more = true;
            }
        }
        if !more {
            break;
        }
    }
    functions
        .into_iter()
        .zip(in_queue)
        .filter(|((_, body, _), queued)| {
            !queued && writes(&text[body.clone()], &code[body.clone()])
        })
        .map(|((name, ..), _)| name)
        .collect()
}

/// The places in `code` of `name` as a whole name, with no letter, digit or `_` on either side.
fn at_whole_name(code: &str, name: &str) -> Vec<usize> {
    let word = |octet: Option<&u8>| {
        octet.is_some_and(|octet| octet.is_ascii_alphanumeric() || *octet == b'_')
    };
    code.match_indices(name)
        .map(|(at, _)| at)
        .filter(|&at| {
            !word(code.as_bytes().get(at.wrapping_sub(1)))
                && !word(code.as_bytes().get(at + name.len()))
        })
        .collect()
}

/// The `code` and the `text` of a body with the deferred arguments of each call of one of `callees`
/// blanked, and whether the body makes such a call. A call is the whole name and an open
/// parenthesis right after it, and its arguments run to the parenthesis that closes it. A closure
/// runs later, in the queue, and a literal or a name alone, such as a statement, is data that the
/// callee runs there ([`deferred`]). Every other argument is scanned as a part of the body.
fn outside(code: &str, text: &str, callees: &[&str]) -> (String, String, bool) {
    let mut views = Views {
        code: code.as_bytes().to_vec(),
        text: text.as_bytes().to_vec(),
    };
    let mut called = false;
    for callee in callees {
        for at in at_whole_name(code, callee) {
            let open = at + callee.len();
            if code.as_bytes().get(open) != Some(&b'(') {
                continue;
            }
            let mut depth = 0usize;
            let mut close = code.len();
            for (place, &octet) in code.as_bytes().iter().enumerate().skip(open) {
                match octet {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            close = place;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            for argument in deferred(code, open, close) {
                blank(&mut views, argument, true);
            }
            called = true;
        }
    }
    (
        String::from_utf8(views.code).unwrap(),
        String::from_utf8(views.text).unwrap(),
        called,
    )
}

/// The arguments between the parenthesis at `open` and the one at `close` of `code` that run in the
/// queue or are data to it: a closure, which begins with `|` or `move |`, and an argument that is a
/// literal alone or a name alone, such as a statement or its constant. The arguments part at each
/// comma outside a bracket and outside the parameters of a closure.
fn deferred(code: &str, open: usize, close: usize) -> Vec<std::ops::Range<usize>> {
    let octets = code.as_bytes();
    let mut found = Vec::new();
    let mut start = open + 1;
    while start < close {
        let mut at = start;
        while at < close && octets[at].is_ascii_whitespace() {
            at += 1;
        }
        let head = &code[at..close];
        let closure = head.starts_with('|')
            || head
                .strip_prefix("move")
                .is_some_and(|rest| rest.trim_start().starts_with('|'));
        let mut place = at;
        if closure {
            let first = at + head.find('|').unwrap_or(0);
            place = code[first + 1..close]
                .find('|')
                .map_or(close, |end| first + 1 + end + 1);
        }
        let mut depth = 0usize;
        while place < close {
            match octets[place] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => break,
                _ => {}
            }
            place += 1;
        }
        // The code view keeps the quotes and the hashes of a literal, and blanks what it holds.
        let argument = code[at..place].trim();
        let data = argument.trim_start_matches('&').chars().all(|char| {
            char.is_ascii_alphanumeric()
                || char.is_ascii_whitespace()
                || matches!(char, '_' | ':' | '"' | '#' | '\'')
        });
        if closure || data {
            found.push(start..place);
        }
        start = place + 1;
    }
    found
}

/// Whether `signature` has a parameter of the type `&Transaction`, as a function that a write of
/// the queue calls with its transaction. A parameter of a closure that takes a `Transaction` does
/// not count: such a function makes the transaction that it passes on.
fn takes_transaction(signature: &str) -> bool {
    signature.match_indices(": &").any(|(at, found)| {
        let mut rest = &signature[at + found.len()..];
        if let Some(lifetime) = rest.strip_prefix('\'') {
            let name = lifetime.find(' ').map_or(lifetime.len(), |end| end + 1);
            rest = &lifetime[name..];
        }
        rest = rest.strip_prefix("mut ").unwrap_or(rest);
        rest = rest.strip_prefix("rusqlite::").unwrap_or(rest);
        rest.starts_with("Transaction")
    })
}

/// The files of the modules that `path` declares as `mod name;` under an attribute of a test
/// build, each with the folder of the modules below it.
fn test_modules(path: &Path) -> Vec<PathBuf> {
    let source = std::fs::read_to_string(path).unwrap();
    let views = views(&source);
    let code = String::from_utf8(views.code.clone()).unwrap();
    // The folder of the modules of `path`: its own folder for `mod.rs`, else a folder of its name.
    let below = match path.file_stem().and_then(|stem| stem.to_str()) {
        Some("mod") => path.parent().unwrap().to_path_buf(),
        _ => path.with_extension(""),
    };
    let mut found = Vec::new();
    for (start, _) in code.match_indices("mod ") {
        if start > 0
            && (code.as_bytes()[start - 1].is_ascii_alphanumeric()
                || code.as_bytes()[start - 1] == b'_')
        {
            continue;
        }
        let name: String = code[start + 4..]
            .chars()
            .take_while(|char| char.is_ascii_alphanumeric() || *char == '_')
            .collect();
        let declared = code[start + 4 + name.len()..].trim_start().starts_with(';');
        if !name.is_empty() && declared && for_tests(views.text.as_slice(), start) {
            found.push(below.join(format!("{name}.rs")));
            found.push(below.join(&name));
        }
    }
    found
}

/// The sources of the ledger that are not tests: `src/control.rs` and each file below
/// `src/control`, less the files whose path below `src` names a test, and less each module that a
/// file declares for a test build, with the modules below it.
fn sources() -> Vec<PathBuf> {
    fn walk(dir: &Path, into: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, into);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                into.push(path);
            }
        }
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = vec![src.join("control.rs")];
    walk(&src.join("control"), &mut found);
    let tests: Vec<PathBuf> = found.iter().flat_map(|path| test_modules(path)).collect();
    found.retain(|path| {
        !path
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .contains("test")
            && !tests.iter().any(|test| path.starts_with(test))
    });
    found.sort();
    found
}

/// Each function of the ledger that writes runs in the queue: it calls `queued`, or it takes the
/// transaction that `queued` gives. A function of a test build is not read. Breaks: a write of
/// `record_highest` back on the connection with no queue, and the same write as a constant.
#[test]
fn every_write_of_the_ledger_runs_in_the_queue_by_its_sources() {
    let mut found = Vec::new();
    let mut used = [false; ALLOWED.len()];
    for path in sources() {
        let source = std::fs::read_to_string(&path).unwrap();
        for name in unqueued(&source) {
            let allowed = ALLOWED
                .iter()
                .position(|(file, allowed, _)| path.ends_with(file) && *allowed == name);
            match allowed {
                Some(at) => used[at] = true,
                None => found.push(format!("{}: {name}", path.display())),
            }
        }
    }
    assert!(found.is_empty(), "writes outside the queue: {found:#?}");
    let stale: Vec<&str> = ALLOWED
        .iter()
        .zip(used)
        .filter(|(_, used)| !used)
        .map(|((_, name, _), _)| *name)
        .collect();
    assert!(stale.is_empty(), "allowed and not found: {stale:?}");
    let sources = sources();
    assert!(
        sources.len() > 15,
        "the scan reads the sources of the ledger"
    );
    let reads = |end: &str| sources.iter().any(|path| path.ends_with(end));
    assert!(reads("control/ledger_prune.rs"), "the scan reads the prune");
    assert!(
        !reads("control/ledger_prune/batch.rs"),
        "the scan leaves out a module of a test build"
    );
}

/// The scan finds a write outside the queue, in each of its forms, and passes each form of a
/// write in the queue, a write through a helper that runs in the queue, a comment, a test and a
/// module of test support. A write through a helper that writes alone is found at the caller,
/// which holds the statement. So is a write through a function that makes its own transaction and
/// passes it to a closure, and that function too. A write beside a call of `queued`, outside its
/// arguments, is found, and so is a write in an argument of `queued` or of a helper in the queue
/// that is no closure and no statement passed as data. A function behind `not(test)`, a feature of another name, or an `any(..)`
/// with an arm that is no test build is found too. Breaks: a write word of a transaction left out
/// of the words; a call of `queued` that passes the whole function; a call of `queued` that blanks
/// every argument; a gate of any `cfg` that names `test`; an `any(..)` that holds where one arm
/// does.
#[test]
fn the_scan_finds_a_write_outside_the_queue() {
    let source = r##"
        const MOVE: &str = "UPDATE journals SET zone = ?1";
        impl Store {
            fn direct(&self) { self.lock().execute("INSERT INTO t VALUES (1)", []); }
            fn by_constant(&self) { self.lock().execute(MOVE, []); }
            fn raw(&self) { self.lock().execute_batch(r#"DELETE FROM t"#); }
            fn queued_write(&self) { self.queued(Length::Short, |t| t.execute(MOVE, [])); }
            fn helper(transaction: &Transaction<'_>) { transaction.execute(MOVE, []); }
            fn update(&self, sql: &str) { self.queued(Length::Short, |t| t.execute(sql, [])); }
            fn by_helper(&self) { self.update("UPDATE t SET a = 2"); }
            fn by_a_constant_to_a_helper(&self) { self.update(MOVE); }
            fn by_a_helper_that_writes_alone(&self) { self.raw_update("UPDATE t SET a = 3"); }
            fn raw_update(&self, sql: &str) { self.lock().execute(sql, []); }
            fn by_unqueued(&self) { self.unqueued(|t| t.execute(MOVE, [])); }
            fn by_own(&self) { self.own(|t| t.execute(MOVE, [])); }
            fn own(&self, body: impl FnOnce(&rusqlite::Transaction<'_>)) {
                body(&self.lock().transaction().unwrap());
            }
            fn tied<'a>(transaction: &'a mut rusqlite::Transaction<'a>) { transaction.execute(MOVE, []); }
            fn read(&self) { let _ = '{'; self.lock().query_row("SELECT 1", [], |r| r.get(0)); }
            fn outside_too(&self) {
                self.queued(Length::Short, |t| t.execute(MOVE, []));
                self.lock().execute("DELETE FROM t", []);
            }
            fn eager(&self) {
                self.queued({ self.lock().execute("DELETE FROM t", []); Length::Short }, |t| t.read());
            }
            fn queued_two(&self) { self.queued(Length::Short, move |t, u| t.execute(MOVE, [u])); }
            fn by_a_queued_helper(&self) { self.update(self.lock().execute(MOVE, [])); }
            fn unchecked(&self) { let t = self.lock().unchecked_transaction(); }
            fn made(&self, c: &mut Connection) { let t = Transaction::new(c, Behavior::Deferred); }
            #[cfg(not(test))]
            fn not_a_test(&self) { self.lock().execute("UPDATE t SET a = 4", []); }
            #[cfg(feature = "testing")]
            fn another_feature(&self) { self.lock().execute("UPDATE t SET a = 5", []); }
            #[cfg(all(debug_assertions, feature = "test-support"))]
            fn support_hook(&self) { self.lock().execute("UPDATE t SET a = 6", []); }
            #[cfg(any(test, unix))]
            fn any_with_unix(&self) { self.lock().execute("UPDATE t SET a = 7", []); }
            #[cfg(any(debug_assertions, feature = "test-support"))]
            fn any_with_the_feature(&self) { self.lock().execute("UPDATE t SET a = 8", []); }
            #[cfg(all(unix, any(test, all(debug_assertions, feature = "test-support"))))]
            fn nested_test(&self) { self.lock().execute("UPDATE t SET a = 9", []); }
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            fn any_of_tests(&self) { self.lock().execute("UPDATE t SET a = 10", []); }
            // fn commented(&self) { self.lock().execute("INSERT INTO t VALUES (1)", []); }
            #[cfg(test)]
            fn hook(&self) { self.lock().execute("UPDATE t SET a = 1", []); }
        }
        #[cfg(test)]
        mod tests {
            fn test_write(store: &Store) { store.lock().execute("DELETE FROM t", []); }
        }
        #[cfg(all(debug_assertions, feature = "test-support"))]
        pub mod testing {
            pub fn support_write(store: &Store) { store.lock().execute("DELETE FROM t", []); }
        }
    "##;
    assert_eq!(
        unqueued(source),
        [
            "direct",
            "by_constant",
            "raw",
            "by_a_helper_that_writes_alone",
            "by_unqueued",
            "by_own",
            "own",
            "outside_too",
            "eager",
            "by_a_queued_helper",
            "unchecked",
            "made",
            "not_a_test",
            "another_feature",
            "any_with_unix",
            "any_with_the_feature"
        ]
    );
}
