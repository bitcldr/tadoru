//! The `name_offsets` fuzz target: the table of offsets against the scan it
//! replaced, on any sequence of names.
//!
//! The input is an origin and a list of steps. A step writes a name with or
//! without pointers, adds octets that are not a name, takes a checkpoint,
//! rewinds to the last one, or cuts the buffer anywhere, as a caller that
//! breaks the rules would. Until a cut, the table and the scan must write the
//! same bytes and record the same count after every step: the two agree for
//! every sequence of names, checkpoints and rewinds. A cut without a rewind is
//! outside that claim, because the scan can then find a copy that the index has
//! forgotten. After a cut they must only stay correct: every name written reads
//! back as itself, case included.
//!
//! An input writes at most [`MAX_LONG_NAMES`] names of more than
//! [`SHORT_LABELS`] labels, because the scan costs milliseconds for each in a
//! full table, and a slow target finds less.

use super::scan::{ScanCheckpoint, ScanOffsets};
use super::{Checkpoint, NameOffsets};
use crate::Name;

/// Labels that repeat, differ in case, share 62 octets, and fill 63.
const PALETTE: [&[u8]; 8] = [
    b"a",
    b"b",
    b"A",
    b"ab",
    b"c",
    b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxy",
    b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxz",
    b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
];

/// The most steps one input runs, so that one input stays fast. The seed that
/// fills the table takes 258.
const MAX_STEPS: usize = 300;

/// The most names of more than [`SHORT_LABELS`] labels one input writes. Each
/// costs the scan up to a few milliseconds in a full table, so a few keep the
/// target fast; a later name is cut to [`SHORT_LABELS`].
const MAX_LONG_NAMES: usize = 4;

/// The labels of a name that does not count as long.
const SHORT_LABELS: usize = 16;

/// The most octets a buffer grows to.
const MAX_BUFFER: usize = 1 << 17;

/// The step tags, the low three bits of a step's first byte.
mod step {
    pub const UNCOMPRESSED: u8 = 3;
    pub const FILLER: u8 = 4;
    pub const CHECKPOINT: u8 = 5;
    pub const REWIND: u8 = 6;
    pub const CUT: u8 = 7;
}

/// The bytes of the input, read from the front.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn short(&mut self) -> Option<usize> {
        Some(usize::from(u16::from_be_bytes([
            self.byte()?,
            self.byte()?,
        ])))
    }

    fn take(&mut self, len: usize) -> Option<&[u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }
}

/// A name from the input: a head byte, whose low seven bits count labels and
/// whose high bit asks for the suffix of an earlier name, then the labels. A
/// label byte below 0xC0 picks from [`PALETTE`]; one above starts a label of its
/// low six bits in length, taken from the input. Labels that would pass 255
/// octets are left out.
fn read_name(
    input: &mut Input<'_>,
    earlier: &[Name<'static>],
    long_left: &mut usize,
) -> Option<Name<'static>> {
    let head = input.byte()?;
    let mut suffix = vec![0];
    if head & 0x80 != 0 && !earlier.is_empty() {
        let base = &earlier[usize::from(input.byte()?) % earlier.len()];
        let skip = usize::from(input.byte()?) % (base.label_count() + 1);
        let mut at = 0;
        let wire = base.wire();
        for _ in 0..skip {
            at += 1 + usize::from(wire[at]);
        }
        suffix = wire[at..].to_vec();
    }
    let mut front = Vec::new();
    let mut count = usize::from(head & 0x7F);
    if count > SHORT_LABELS {
        match long_left.checked_sub(1) {
            Some(left) => *long_left = left,
            None => count = SHORT_LABELS,
        }
    }
    for _ in 0..count {
        let pick = input.byte()?;
        let label = if pick < 0xC0 {
            PALETTE[usize::from(pick) % PALETTE.len()]
        } else {
            input.take(usize::from(pick & 0x3F).max(1))?
        };
        if front.len() + 1 + label.len() + suffix.len() > Name::MAX_WIRE {
            break;
        }
        front.push(label.len() as u8);
        front.extend_from_slice(label);
    }
    front.extend_from_slice(&suffix);
    let (name, _) = Name::parse(&front, 0).ok()?;
    (!name.is_root()).then(|| name.into_owned())
}

/// The table and the scan, each with a buffer of its own.
struct Pair {
    table: NameOffsets,
    table_out: Vec<u8>,
    scan: ScanOffsets,
    scan_out: Vec<u8>,
    origin: usize,
    checkpoints: Vec<(Checkpoint, ScanCheckpoint)>,
    /// Every name written to the buffer of the table, where it starts and where
    /// it ends, and the same for the scan. After a cut the two buffers can
    /// differ in length, so each keeps its own.
    written: [Vec<(usize, usize, Name<'static>)>; 2],
    /// False once a cut broke the rules: the two may then differ.
    same: bool,
    /// How many octets of the two buffers are known to agree.
    checked: usize,
}

impl Pair {
    fn new(origin: usize) -> Self {
        Self {
            table: NameOffsets::new(origin),
            table_out: vec![0xAB; origin],
            scan: ScanOffsets::new(origin),
            scan_out: vec![0xAB; origin],
            origin,
            checkpoints: Vec::new(),
            written: [Vec::new(), Vec::new()],
            same: true,
            checked: 0,
        }
    }

    fn write(&mut self, name: &Name<'static>, compress: bool) {
        let at = [self.table_out.len(), self.scan_out.len()];
        if compress {
            self.table.write_compressed(&mut self.table_out, name);
            self.scan.write_compressed(&mut self.scan_out, name);
        } else {
            self.table.write_uncompressed(&mut self.table_out, name);
            self.scan.write_uncompressed(&mut self.scan_out, name);
        }
        let stop = [self.table_out.len(), self.scan_out.len()];
        for side in 0..2 {
            self.written[side].push((at[side], stop[side], name.clone()));
        }
    }

    /// Keep only the names that end at or before the end of each buffer.
    fn keep_written(&mut self) {
        let ends = [self.table_out.len(), self.scan_out.len()];
        for (written, end) in self.written.iter_mut().zip(ends) {
            written.retain(|(_, stop, _)| *stop <= end);
        }
    }

    /// The two buffers and counts agree. The octets below `checked` were compared
    /// at an earlier step and have not moved since, so only the rest is read.
    fn check(&mut self, after: &str) -> Result<(), String> {
        let from = self.checked.min(self.table_out.len());
        if self.same
            && (self.table_out.len() != self.scan_out.len()
                || self.table_out[from..] != self.scan_out[from..]
                || self.table.suffix_count() != self.scan.suffix_count())
        {
            return Err(format!(
                "after {after}, the table wrote {} octets and {} suffixes, the scan {} and {}",
                self.table_out.len(),
                self.table.suffix_count(),
                self.scan_out.len(),
                self.scan.suffix_count()
            ));
        }
        self.checked = self.table_out.len();
        Ok(())
    }

    /// Every name written reads back as itself, from both buffers.
    fn reads_back(&self) -> Result<(), String> {
        for (out, written) in [&self.table_out, &self.scan_out]
            .into_iter()
            .zip(&self.written)
        {
            let message = &out[self.origin..];
            for (at, _, name) in written {
                let read = Name::parse(message, at - self.origin).map(|(read, _)| read);
                if !read.as_ref().is_ok_and(|read| read.eq_exact(name)) {
                    return Err(format!("{name} at {at} reads back as {read:?}"));
                }
            }
        }
        Ok(())
    }
}

/// Run `input` through the table and the scan. `Err` names the first rule that
/// failed.
pub fn name_offsets_for_fuzzing(input: &[u8]) -> Result<(), String> {
    let mut input = Input(input);
    let Some(origin) = input.byte() else {
        return Ok(());
    };
    let mut pair = Pair::new(usize::from(origin % 3));
    let mut names: Vec<Name<'static>> = Vec::new();
    let mut long_left = MAX_LONG_NAMES;
    for _ in 0..MAX_STEPS {
        let Some(tag) = input.byte() else {
            break;
        };
        if pair.table_out.len() > MAX_BUFFER {
            break;
        }
        match tag & 0x07 {
            step::FILLER => {
                let Some(len) = input.short() else { break };
                let len = len & 0x7FFF;
                pair.table_out.resize(pair.table_out.len() + len, 0xEE);
                pair.scan_out.resize(pair.scan_out.len() + len, 0xEE);
            }
            step::CHECKPOINT => {
                let table = pair.table.checkpoint(&pair.table_out);
                let scan = pair.scan.checkpoint(&pair.scan_out);
                pair.checkpoints.push((table, scan));
            }
            step::REWIND => {
                if let Some((table, scan)) = pair.checkpoints.pop() {
                    pair.table.rewind(&mut pair.table_out, table);
                    pair.scan.rewind(&mut pair.scan_out, scan);
                    pair.keep_written();
                }
            }
            step::CUT => {
                // A cut outside the rules: no checkpoint taken before it holds.
                let Some(cut) = input.short() else { break };
                let cut = pair.origin + cut % (pair.table_out.len() - pair.origin + 1);
                pair.table_out.truncate(cut);
                pair.scan_out.truncate(cut);
                pair.keep_written();
                pair.checkpoints.clear();
                pair.same = false;
            }
            tag => {
                let Some(name) = read_name(&mut input, &names, &mut long_left) else {
                    break;
                };
                pair.write(&name, tag != step::UNCOMPRESSED);
                names.push(name);
            }
        }
        pair.check(&format!("step {}", tag & 0x07))?;
    }
    pair.reads_back()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// An input for the target, built step by step.
    struct Seed(Vec<u8>);

    impl Seed {
        fn new(origin: u8) -> Self {
            Self(vec![origin])
        }

        /// A name of `labels` in front of the root, each label raw.
        fn name(mut self, tag: u8, labels: &[&[u8]]) -> Self {
            self.0.extend([tag, labels.len() as u8]);
            for label in labels {
                self.0.push(0xC0 | label.len() as u8);
                self.0.extend_from_slice(label);
            }
            self
        }

        fn compressed(self, labels: &[&[u8]]) -> Self {
            self.name(0, labels)
        }

        fn uncompressed(self, labels: &[&[u8]]) -> Self {
            self.name(step::UNCOMPRESSED, labels)
        }

        fn filler(mut self, len: u16) -> Self {
            self.0.push(step::FILLER);
            self.0.extend(len.to_be_bytes());
            self
        }

        fn checkpoint(mut self) -> Self {
            self.0.push(step::CHECKPOINT);
            self
        }

        fn rewind(mut self) -> Self {
            self.0.push(step::REWIND);
            self
        }

        fn cut(mut self, at: u16) -> Self {
            self.0.push(step::CUT);
            self.0.extend(at.to_be_bytes());
            self
        }
    }

    /// `count` labels `a`.
    fn a_run(count: usize) -> Vec<&'static [u8]> {
        vec![b"a"; count]
    }

    /// One seed for each limit of the table, named after it.
    fn seeds() -> Vec<(&'static str, Vec<u8>)> {
        let x062 = [b'x'; 62];
        let hosts: Vec<Vec<u8>> = (0..254u16)
            .map(|n| format!("h{n:03}").into_bytes())
            .collect();

        // 254 names of one label fill all but two entries; p.q.r.s.t. records two labels.
        let mut cap = Seed::new(0);
        for host in &hosts {
            cap = cap.compressed(&[host]);
        }
        let five: [&[u8]; 5] = [b"p", b"q", b"r", b"s", b"t"];
        let cap = cap
            .compressed(&five)
            .compressed(&five)
            .compressed(&five[2..]);

        let crossing = Seed::new(1)
            .filler(0x3FFF - 4)
            .compressed(&five)
            .compressed(&five)
            .compressed(&five[1..])
            .compressed(&five[2..]);

        let mut chain = Seed::new(0);
        for count in 1..=10 {
            chain = chain.compressed(&a_run(count));
        }
        let x_a9 = [&[&b"x"[..]][..], &a_run(9)].concat();
        let chain = chain.uncompressed(&a_run(9)).compressed(&x_a9);

        let mut rewind = Seed::new(0);
        for count in 1..=9 {
            rewind = rewind.compressed(&a_run(count));
        }
        // The rewind takes back a target on an old node and a new child of `a^3`.
        let z_a3 = [&[&b"z"[..]][..], &a_run(3)].concat();
        let rewind = rewind
            .checkpoint()
            .uncompressed(&a_run(9))
            .compressed(&z_a3)
            .rewind()
            .compressed(&[b"b"])
            .compressed(&x_a9)
            .compressed(&a_run(4));

        let origin = Seed::new(2)
            .compressed(&[b"www", b"example", b"com"])
            .compressed(&[b"example", b"com"])
            .compressed(&[b"Example", b"com"])
            .compressed(&[b"www", b"example", b"com"]);

        let mut siblings = Seed::new(0);
        for last in 1..=40u8 {
            siblings = siblings.compressed(&[&[&x062[..], &[last]].concat(), b"p"]);
        }
        let siblings = siblings.compressed(&[&[&x062[..], &[1]].concat(), b"p"]);

        let mut long_b = a_run(126);
        long_b.push(b"b");
        let mut late = a_run(126);
        late.push(b"p");
        let long = Seed::new(0)
            .compressed(&a_run(127))
            .compressed(&long_b)
            .compressed(&[b"c"])
            .compressed(&[b"d"])
            .compressed(&late)
            .compressed(&a_run(126));

        let interior = Seed::new(0)
            .compressed(&[b"example", b"com"])
            .cut(5)
            .filler(8)
            .compressed(&[b"example", b"com"]);

        vec![
            ("cap-crossing-in-a-name", cap.0),
            ("offset-3fff-crossing", crossing.0),
            ("chain-limit-a9-then-uncompressed", chain.0),
            ("rewind-then-overwrite", rewind.0),
            ("nonzero-origin", origin.0),
            ("siblings-63-octets", siblings.0),
            ("long-names-full-table", long.0),
            ("interior-truncation", interior.0),
        ]
    }

    /// The seeds of the `name_offsets` target, which each pass through it:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
    #[test]
    fn seeds_for_the_name_offsets_target() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/name_offsets");
        let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
        if write {
            std::fs::create_dir_all(&dir).unwrap();
        }
        for (name, bytes) in seeds() {
            assert_eq!(name_offsets_for_fuzzing(&bytes), Ok(()), "{name}");
            let path = dir.join(name);
            if write {
                std::fs::write(&path, &bytes).unwrap();
            }
            assert!(
                std::fs::read(&path).unwrap() == bytes,
                "the seed {name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
            );
        }
    }

    /// Every input that ever failed the target, from `fuzz/regressions/name_offsets/`. The
    /// replay is here and not in `tests/regressions.rs`, because the driver is private to the
    /// crate outside fuzz builds.
    #[test]
    fn every_name_offsets_regression_passes() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/regressions/name_offsets");
        let mut count = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(
                name_offsets_for_fuzzing(&bytes),
                Ok(()),
                "{}",
                path.display()
            );
            count += 1;
        }
        assert!(count > 0, "nothing in {}", dir.display());
    }

    /// The first input the target failed on was a fault of the driver and not of the table:
    /// after a cut, the table and the scan wrote buffers of two lengths, and the driver read the
    /// names of the scan at the offsets of the table. Here the cut takes the root of
    /// `example.com.` and `x.` takes its place, so the bytes at 0 spell `example.com.x.`. The
    /// scan points a copy of that name at 0; the index never had the name and writes it in full.
    /// Each buffer keeps its own offsets, and every name reads back from both.
    #[test]
    fn after_a_cut_each_buffer_keeps_its_own_offsets() {
        let mut pair = Pair::new(0);
        let name = |text: &str| Name::from_text(text).unwrap();
        pair.write(&name("example.com."), true);
        pair.table_out.truncate(12);
        pair.scan_out.truncate(12);
        pair.keep_written();
        pair.same = false;
        for text in ["x.", "example.com.x.", "y.", "example.com.x."] {
            pair.write(&name(text), true);
        }
        assert_eq!(pair.scan_out[15..17], *b"\xC0\x00");
        assert_ne!(pair.table_out.len(), pair.scan_out.len());
        assert_eq!(pair.reads_back(), Ok(()));
    }

    /// A step that the table and the scan write differently is reported. Here the
    /// rewind of the scan is skipped, so its count stays high.
    #[test]
    fn a_difference_is_reported() {
        let mut pair = Pair::new(0);
        let name = Name::from_text("example.com.").unwrap();
        let checkpoint = pair.scan.checkpoint(&pair.scan_out);
        pair.write(&name, true);
        pair.scan.rewind(&mut pair.scan_out, checkpoint);
        assert!(pair.check("the test").is_err());
    }
}
