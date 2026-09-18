//! The sorted buffer against a hash table over the same buffer, and a whole `decide`.
//!
//! `01-blocklist-engine.md` chose the sorted buffer and called the choice a plan rather than
//! a conclusion. This is the measurement that settles it. Both structures hold the same
//! encoded names in one buffer, so the comparison is the lookup and not the storage.
//!
//! Each case cycles through many keys rather than repeating one, so the number is not one
//! branch and one cache line kept hot. A miss is the common case: a name nobody listed is
//! most of the traffic.
//!
//! `decide/three-sources` is the honest per-query number: a real `blocklist::decide` over
//! three sources, which checks the exact and subtree sets of each. The percentages in
//! `docs/99-reference/benchmarks.md` come from it rather than from one set's search time
//! multiplied by three.
//!
//! The list is a real one where `ARIADNE_BENCH_LIST` names a file of names, one per line,
//! and a generated one of the same size otherwise:
//!
//! ```bash
//! curl -sL -o /tmp/pro.txt \
//!   https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt
//! ARIADNE_BENCH_LIST=/tmp/pro.txt cargo bench -p blocklist
//! ```
//!
//! The record goes in `docs/99-reference/benchmarks.md` with the commit and the list.

// A benchmark panics where a program would answer, the same as a test: a list it cannot read
// is a run that measures nothing, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::collections::HashSet;
use std::hint::black_box;

use blocklist::{
    Checksum, Compiled, Compiler, Exceptions, Key, Line, Name, Names, Origin, Reading, SourceId,
};
use criterion::{Criterion, criterion_group, criterion_main};

/// How many names the generated list holds, which is about what Hagezi's pro list holds.
const GENERATED: usize = 223_220;

/// How many keys a case cycles through, so one path does not stay hot.
const KEYS: usize = 4096;

/// A hash set of the encoded names, borrowing the bytes from the same buffer a sorted set
/// holds.
///
/// This is the alternative `01-blocklist-engine.md` names: no allocation per name, because
/// each entry borrows the buffer, and no collision problem, because the key is the bytes and
/// the table compares them. It is the honest efficient rival, rather than a table keyed by a
/// hash of the name, which double-hashes and can miss when two hashes collide.
struct Table<'a> {
    names: &'a Names,
    at: HashSet<&'a [u8]>,
}

impl<'a> Table<'a> {
    fn new(names: &'a Names) -> Self {
        let mut at = HashSet::with_capacity(names.len());
        for position in 0..names.len() {
            if let Some(entry) = names.get(position) {
                at.insert(entry);
            }
        }
        Self { names, at }
    }

    /// Whether the table holds this encoded name.
    fn holds(&self, encoded: &[u8]) -> bool {
        self.at.contains(encoded)
    }

    /// How many bytes the table costs, the shared buffer plus its own slots.
    ///
    /// A slot is a `&[u8]` (a pointer and a length) and one control byte, which is how
    /// hashbrown lays a table out. The count is close rather than exact, because a `HashMap`
    /// hides its representation, but it does not flatter the structure being rejected.
    fn bytes(&self) -> usize {
        let slot = size_of::<&[u8]>() + 1;
        self.names.bytes() + self.at.capacity() * slot
    }
}

/// The names to build both structures from.
fn list() -> Vec<Name> {
    match std::env::var("ARIADNE_BENCH_LIST") {
        Ok(path) => real(&path),
        Err(_) => generated(),
    }
}

/// A real published list, read with the crate's own reader.
fn real(path: &str) -> Vec<Name> {
    let body = std::fs::read(path).unwrap_or_else(|error| {
        panic!("ARIADNE_BENCH_LIST names {path}, which does not read: {error}")
    });
    let mut compiler = Compiler::new(Reading::default());
    compiler.read_body(&body).expect("room for the list");
    let (rules, counts) = compiler.finish();
    println!(
        "list {path}: {} lines, {} rules, {} ignored, {} unsupported, {} invalid, {} bytes",
        counts.lines,
        counts.rules,
        counts.ignored,
        counts.unsupported,
        counts.invalid,
        rules.bytes()
    );

    // The names back out of the body, so both structures are built the same way.
    let mut names = Vec::with_capacity(counts.rules as usize);
    let mut at = 0;
    while let Some(text) = read_name(&body, &mut at) {
        if let Ok(name) = Name::new(text) {
            names.push(name);
        }
    }
    names
}

/// One name from a body of one name per line, or `None` at the end.
fn read_name<'a>(body: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    while *at < body.len() {
        let from = *at;
        let end = body[from..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(body.len(), |offset| from + offset);
        *at = end + 1;
        let line = body[from..end]
            .strip_suffix(b"\r")
            .unwrap_or(&body[from..end]);
        if line.is_empty() || line.starts_with(b"#") || line.starts_with(b"!") {
            continue;
        }
        return Some(line);
    }
    None
}

/// A list of the same size, with the label shapes real lists have.
fn generated() -> Vec<Name> {
    let mut names = Vec::with_capacity(GENERATED);
    for at in 0..GENERATED {
        let text = match at % 3 {
            0 => format!("ads{at}.example{}.com", at % 977),
            1 => format!("t{at}.tracker{}.example.net", at % 313),
            _ => format!("c{at:07}.cdn{}.example.org", at % 89),
        };
        if let Ok(name) = Name::new(text.as_bytes()) {
            names.push(name);
        }
    }
    names
}

fn sorted(names: &[Name]) -> Names {
    Names::sorted(names.iter().map(Name::encoded)).expect("room for it")
}

/// A spread of keys that hit the set: names at a stride, so the searches land all over the
/// buffer rather than on one hot path.
fn hits(names: &[Name]) -> Vec<Key> {
    let stride = (names.len() / KEYS).max(1);
    names
        .iter()
        .step_by(stride)
        .take(KEYS)
        .map(Key::from)
        .collect()
}

/// A spread of keys that miss, no two the same.
fn misses() -> Vec<Key> {
    (0..KEYS)
        .filter_map(|at| Name::new(format!("nobody-{at:06}.example").as_bytes()).ok())
        .map(|name| Key::from(&name))
        .collect()
}

/// Keys under names in the set, so a subtree walk hits at the second ancestor for a subtree
/// rule and walks to the top for the rest.
fn under(names: &[Name]) -> Vec<Key> {
    let stride = (names.len() / KEYS).max(1);
    names
        .iter()
        .step_by(stride)
        .take(KEYS)
        .filter_map(|name| Name::new(format!("img.{name}").as_bytes()).ok())
        .map(|name| Key::from(&name))
        .collect()
}

fn matcher(criterion: &mut Criterion) {
    let names = list();
    let set = sorted(&names);
    let table = Table::new(&set);
    println!(
        "{} names: sorted buffer {} bytes, hash table {} bytes",
        set.len(),
        set.bytes(),
        table.bytes()
    );

    let hit = hits(&names);
    let miss = misses();
    let deep = under(&names);

    let mut group = criterion.benchmark_group("matcher");
    let mut index = 0usize;

    // Each closure walks its own key ring, so no two iterations repeat a key until the ring
    // wraps. `black_box` on the key and the answer keeps the compiler from lifting the work
    // out of the loop.
    group.bench_function("sorted/miss", |bencher| {
        bencher.iter(|| {
            let key = &miss[index % miss.len()];
            index = index.wrapping_add(1);
            black_box(set.holds(black_box(key.encoded())))
        });
    });
    group.bench_function("table/miss", |bencher| {
        bencher.iter(|| {
            let key = &miss[index % miss.len()];
            index = index.wrapping_add(1);
            black_box(table.holds(black_box(key.encoded())))
        });
    });
    group.bench_function("sorted/hit", |bencher| {
        bencher.iter(|| {
            let key = &hit[index % hit.len()];
            index = index.wrapping_add(1);
            black_box(set.holds(black_box(key.encoded())))
        });
    });
    group.bench_function("table/hit", |bencher| {
        bencher.iter(|| {
            let key = &hit[index % hit.len()];
            index = index.wrapping_add(1);
            black_box(table.holds(black_box(key.encoded())))
        });
    });

    // The subtree walk, stopping at the first ancestor found, the way the matcher does.
    group.bench_function("sorted/subtree", |bencher| {
        bencher.iter(|| {
            let key = &deep[index % deep.len()];
            index = index.wrapping_add(1);
            let found = black_box(key)
                .ancestors()
                .any(|ancestor| set.holds(ancestor));
            black_box(found)
        });
    });
    group.bench_function("table/subtree", |bencher| {
        bencher.iter(|| {
            let key = &deep[index % deep.len()];
            index = index.wrapping_add(1);
            let found = black_box(key)
                .ancestors()
                .any(|ancestor| table.holds(ancestor));
            black_box(found)
        });
    });
    group.finish();
}

/// A whole `decide` over three sources, which is the number the record's percentages use.
fn decide(criterion: &mut Criterion) {
    let names = list();
    let third = names.len() / 3;
    let sources = [
        source("first", &names[..third]),
        source("second", &names[third..2 * third]),
        source("third", &names[2 * third..]),
    ];
    let manual = Compiler::new(Reading::default()).finish().0;

    // A mix a real server sees: mostly misses, some hits deep in a source, so the walk pays
    // for the exact and subtree sets of three sources per query.
    let mut keys = misses();
    keys.extend(under(&names));
    let mut index = 0usize;

    criterion.bench_function("decide/three-sources", |bencher| {
        bencher.iter(|| {
            let key = &keys[index % keys.len()];
            index = index.wrapping_add(1);
            black_box(blocklist::decide(
                &[(Origin::Baseline, &manual)],
                sources.iter(),
                black_box(key),
            ))
        });
    });
}

/// One compiled source from a slice of the list, every name a subtree block.
fn source(id: &str, names: &[Name]) -> Compiled {
    let mut compiler = Compiler::new(Reading::default());
    for name in names {
        compiler
            .add(Line::Block {
                name: name.clone(),
                subtree: true,
            })
            .expect("room for it");
    }
    let (rules, counts) = compiler.finish();
    Compiled {
        id: SourceId::new(id).expect("an id"),
        rules,
        scope: Exceptions::Source,
        counts,
        inputs: Checksum::default(),
    }
}

criterion_group!(benches, matcher, decide);
criterion_main!(benches);
