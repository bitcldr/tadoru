//! Fuzz the compile of a body with each action: any bytes in, four sets out, and never a panic.
//!
//! A list file is any text an operator uploads or a host serves, and a source can now allow its
//! names as well as block them (`11-console-parity/02-allow-and-block-lists.md`). So this target
//! reads the whole input as one body, with each reading and each action, and holds the two compiles
//! of the same body to each other (review AB-A-012):
//!
//! - An allow compile has empty block sets.
//! - Its allow sets, by shape, are exactly the union of the four sets of the block compile of the
//!   same body, by shape, without the names that a `$badfilter` line of either side cancels in that
//!   shape. The action moves a rule to the allow side, and a cancellation of either side takes it
//!   out there. Where the body holds no `$badfilter` line and no name on both sides, the two
//!   compiles count the same rules.
//! - The action changes what a rule does, not how a line reads, so the counts of the lines are the
//!   same in both compiles.
//! - The gates answer without a panic, for each action, each kind of limits, with no set serving
//!   and with the other compile serving. A floor refusal names the action and its rules.

#![no_main]

use blocklist::gate::{self, Limits, Refusal};
use std::collections::BTreeSet;

use blocklist::{
    Action, Checksum, Compiled, Compiler, Counts, Exceptions, Format, Line, Names, Reading, Rules,
    SourceId, read_each,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|body: &[u8]| {
    for format in [Format::Auto, Format::Abp] {
        for subtree in [false, true] {
            let reading = |action| Reading {
                format,
                subtree,
                action,
            };
            let Some(block) = compiled(body, reading(Action::Block)) else {
                return;
            };
            let Some(allow) = compiled(body, reading(Action::Allow)) else {
                return;
            };
            hold(&block, &allow, &cancelled(body, reading(Action::Block)));
            for (compiled, action, other) in [
                (&block, Action::Block, &allow),
                (&allow, Action::Allow, &block),
            ] {
                gates(compiled, action, &other.rules);
            }
        }
    }
});

/// The body compiled with this reading, or nothing where a set outgrew its offsets, which a body of
/// this size cannot do.
fn compiled(body: &[u8], reading: Reading) -> Option<Compiled> {
    let mut compiler = Compiler::new(reading);
    compiler.read_body(body).ok()?;
    let (rules, counts) = compiler.finish();
    Some(Compiled {
        id: SourceId::new("fuzz").ok()?,
        rules,
        scope: match reading.action {
            Action::Block => Exceptions::Source,
            Action::Allow => Exceptions::Global,
        },
        counts,
        inputs: Checksum::default(),
    })
}

/// The names that the `$badfilter` lines of the body cancel, of either side: the exact ones, then
/// the subtree ones.
///
/// Read with `read_each` over the lines of the body, split as `Compiler::read_body` splits them, so
/// the oracle does not ask the compiler which names it cancelled.
fn cancelled(body: &[u8], reading: Reading) -> [BTreeSet<Vec<u8>>; 2] {
    let mut found = [BTreeSet::new(), BTreeSet::new()];
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    if body.is_empty() {
        return found;
    }
    for line in body.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        read_each(line, reading, |read| {
            if let Line::Cancel { name, subtree, .. } = read {
                found[usize::from(subtree)].insert(name.encoded().to_vec());
            }
        });
    }
    found
}

/// The oracle of the two compiles of one body.
fn hold(block: &Compiled, allow: &Compiled, cancels: &[BTreeSet<Vec<u8>>; 2]) {
    let [_, _, allow_exact, allow_subtree] = sets(&allow.rules);
    let [block_exact, block_subtree, kept_exact, kept_subtree] = sets(&block.rules);
    assert!(
        allow.rules.blocks_exact().is_empty() && allow.rules.blocks_subtree().is_empty(),
        "an allow compile kept a block rule"
    );
    assert_eq!(allow.rules.block_rules(), 0);
    assert_eq!(allow.rules.rules_of(Action::Allow), allow.rules.len());

    // By shape: an exact rule is the exact sets, and a subtree rule the subtree sets. A block
    // compile kept a rule whose cancellation names the other side, and an allow compile does not.
    let [cancel_exact, cancel_subtree] = cancels;
    let exact = &union(block_exact, kept_exact) - cancel_exact;
    let subtree = &union(block_subtree, kept_subtree) - cancel_subtree;
    assert_eq!(listed(allow_exact), exact, "the exact rules differ");
    assert_eq!(listed(allow_subtree), subtree, "the subtree rules differ");

    let both = block_exact.overlap(kept_exact) + block_subtree.overlap(kept_subtree);
    if cancel_exact.is_empty() && cancel_subtree.is_empty() && both == 0 {
        assert_eq!(allow.counts.rules, block.counts.rules);
    }

    // The action is not a reading of the lines.
    assert_eq!(lines(&allow.counts), lines(&block.counts));
}

/// The gates, which answer and never panic.
fn gates(compiled: &Compiled, action: Action, other: &Rules) {
    let size = u64::from(compiled.counts.lines);
    for limits in [
        Limits::published(),
        Limits::from_a_file(),
        Limits::published().accepted(),
    ] {
        let _ = gate::readable(&compiled.counts, size, &limits);
        for current in [None, Some(other), Some(&compiled.rules)] {
            let judged = gate::admissible(
                &compiled.counts,
                compiled,
                action,
                current,
                Some(compiled.counts.candidates),
                size,
                &limits,
            );
            if let Err(Refusal::TooFew {
                rules,
                floor,
                action: named,
            }) = judged
            {
                assert_eq!(named, action, "the floor named another action");
                assert_eq!(
                    usize::try_from(rules).ok(),
                    Some(compiled.rules.rules_of(action))
                );
                assert!(rules < floor);
            }
        }
        let _ = gate::admissible_stored(&compiled.counts, compiled, action, None, &limits);
    }
}

/// The four sets, in the order block exact, block subtree, allow exact, allow subtree.
fn sets(rules: &Rules) -> [&Names; 4] {
    [
        rules.blocks_exact(),
        rules.blocks_subtree(),
        rules.allows_exact(),
        rules.allows_subtree(),
    ]
}

fn listed(names: &Names) -> BTreeSet<Vec<u8>> {
    names.iter().map(<[u8]>::to_vec).collect()
}

fn union(one: &Names, two: &Names) -> BTreeSet<Vec<u8>> {
    let mut all = listed(one);
    all.extend(listed(two));
    all
}

/// The counts of how the lines read, which no action changes.
fn lines(counts: &Counts) -> [u32; 5] {
    [
        counts.lines,
        counts.candidates,
        counts.ignored,
        counts.unsupported,
        counts.invalid,
    ]
}
