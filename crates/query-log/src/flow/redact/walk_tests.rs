//! The walk of every value of a store after a redaction, and its controls. The walk reads each
//! file under the tree and the part beside it with its side files. It decodes each frame of each
//! file of frames, and unpacks with no check of its CRC each frame that does not read but whose
//! envelope fits, or as far as a streaming decoder goes where the frame is cut short. It names
//! each span that it does not decode. In each body it checks each
//! field of each cleared column of the rows up to the line, the names of the trailers, the keys of
//! the lists, the bloom of the clients of each header and the entries of each trailer, and it
//! searches the values in the unpacked bytes and in the raw bytes of every file.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::Column;
use crate::frame::{
    self, After, Before, Body, Budget, Envelope, FOOTER_BYTES, Footer, Header, IndexEntry, Kind,
    Row, State,
};

/// The values that a job clears, which no file may hold after it: the names, and the addresses
/// and the texts of the clients.
#[derive(Debug, Default, Clone)]
pub(super) struct Needles {
    pub(super) names: Vec<String>,
    pub(super) addresses: Vec<IpAddr>,
    pub(super) client_texts: Vec<String>,
}

/// What a job clears: the columns of the rows up to `line`, and the columns of the lists, which a
/// clear with no purge keeps. `through` is the number of the segment of the boundary.
#[derive(Debug, Clone)]
pub(super) struct Cleared {
    pub(super) line: u64,
    pub(super) rows: Vec<Column>,
    pub(super) lists: Vec<Column>,
    pub(super) through: Option<u64>,
}

/// A span of a file that the walk did not decode: its file below the root, its place, its length
/// and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Span {
    pub(super) file: String,
    pub(super) at: usize,
    pub(super) len: usize,
    pub(super) why: String,
}

/// What a walk found: each value that a file holds, where and in what, and each span that it did
/// not decode.
#[derive(Debug, Default)]
pub(super) struct Walked {
    pub(super) found: Vec<String>,
    pub(super) spans: Vec<Span>,
}

impl Walked {
    /// Fail where the walk found a value, or a span that `allowed` does not name by its whole path
    /// below the root and its place.
    pub(super) fn assert_clean(&self, allowed: &[(&str, usize)], said: &str) {
        assert!(self.found.is_empty(), "{said}: {:#?}", self.found);
        let unknown: Vec<&Span> = self
            .spans
            .iter()
            .filter(|span| {
                !allowed
                    .iter()
                    .any(|(file, at)| span.file == *file && span.at == *at)
            })
            .collect();
        assert!(
            unknown.is_empty(),
            "{said}: spans not decoded: {unknown:#?}"
        );
    }
}

impl Walked {
    /// Fail where a span is anything but a torn tail at the end of the newest segment of the log
    /// under `telemetry`: the one span that a cut of the power can leave.
    pub(super) fn assert_torn_tail_at_most(&self, telemetry: &Path, said: &str) {
        let newest = files(telemetry.parent().unwrap())
            .into_iter()
            .filter(|path| path.starts_with(telemetry.join("log")))
            .filter(|path| path.extension().is_some_and(|extension| extension == "seg"))
            .max();
        for span in &self.spans {
            let path = telemetry.parent().unwrap().join(&span.file);
            let len = std::fs::metadata(&path).map_or(0, |meta| meta.len() as usize);
            assert!(
                Some(&path) == newest.as_ref()
                    && span.why.starts_with("TornTail")
                    && span.at + span.len == len,
                "{said}: a span that is not a torn tail of the newest segment: {span:?}"
            );
        }
    }
}

/// The fields of the name of a row, written here and not taken from the code that clears them.
fn name_fields(row: &Row<'_>) -> [(&'static str, bool); 6] {
    [
        ("name", row.name.is_some()),
        ("upstream", row.upstream.is_some()),
        ("block_rule", row.block_rule.is_some()),
        ("block_name", row.block_name.is_some()),
        ("chain", row.chain.is_some()),
        ("path", row.path.is_some()),
    ]
}

/// The fields of the client of a row, written here.
fn client_fields(row: &Row<'_>) -> [(&'static str, bool); 4] {
    [
        ("client", row.client.is_some()),
        ("via", row.via.is_some()),
        ("block_group", row.block_group.is_some()),
        ("transport", row.transport.is_some()),
    ]
}

/// The bytes of `address` as the frames write it.
fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// Whether `bytes` holds `needle`.
fn holds(bytes: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

/// The state of a walk of one file of frames.
struct File<'w> {
    path: String,
    needles: &'w Needles,
    cleared: &'w Cleared,
    walked: &'w mut Walked,
    head: Option<u64>,
    row_names: BTreeSet<String>,
    trailer_names: Vec<String>,
    built: Vec<IndexEntry>,
    listed: Vec<IndexEntry>,
}

impl File<'_> {
    fn found(&mut self, what: String) {
        self.walked.found.push(format!("{}: {what}", self.path));
    }

    /// Search the text and the wire form of each needle that `kind` can hold in `unpacked`.
    fn search_unpacked(&mut self, at: usize, kind: Kind, unpacked: &[u8]) {
        let lists = matches!(kind, Kind::HourlyLists | Kind::DailyLists);
        let names = !lists || self.cleared.lists.contains(&Column::Name);
        let clients = !lists || self.cleared.lists.contains(&Column::Client);
        let mut hits = Vec::new();
        if names {
            for name in &self.needles.names {
                if holds(unpacked, name.as_bytes()) {
                    hits.push(name.clone());
                }
            }
        }
        if clients {
            for address in &self.needles.addresses {
                if holds(unpacked, &octets(*address))
                    || holds(unpacked, address.to_string().as_bytes())
                {
                    hits.push(address.to_string());
                }
            }
            for text in &self.needles.client_texts {
                if holds(unpacked, text.as_bytes()) {
                    hits.push(text.clone());
                }
            }
        }
        for hit in hits {
            self.found(format!(
                "{hit} in the unpacked bytes of the {kind:?} frame at {at}"
            ));
        }
    }

    /// Check a decoded `body` at `at`.
    fn visit(&mut self, at: usize, header: &Header, body: &Body<'_>) {
        match body {
            Body::Head(head) => self.head = Some(head.segment),
            Body::Rows(rows) => {
                for row in rows {
                    if let Some(name) = row.name {
                        self.row_names.insert(name.to_owned());
                    }
                    if row.id > self.cleared.line {
                        continue;
                    }
                    let mut held: Vec<&str> = Vec::new();
                    if self.cleared.rows.contains(&Column::Name) {
                        held.extend(
                            name_fields(row)
                                .iter()
                                .filter(|(_, is)| *is)
                                .map(|(of, _)| *of),
                        );
                    }
                    if self.cleared.rows.contains(&Column::Client) {
                        held.extend(
                            client_fields(row)
                                .iter()
                                .filter(|(_, is)| *is)
                                .map(|(of, _)| *of),
                        );
                    }
                    if !held.is_empty() {
                        self.found(format!("the row {} at {at} holds {held:?}", row.id));
                    }
                }
                // The bloom of the clients of the header is the one that the rows give.
                match frame::write(header.number, body).map(|bytes| Header::parse(&bytes)) {
                    Ok(Ok(again)) if again.client_bloom == header.client_bloom => {}
                    _ => self.found(format!("the bloom of the clients of the rows at {at}")),
                }
            }
            Body::TrailerPart(part) => {
                self.listed.extend(part.entries.iter().cloned());
                for name in &part.names {
                    self.trailer_names.push((*name).to_owned());
                    if self
                        .needles
                        .names
                        .iter()
                        .any(|needle| name.contains(needle.as_str()))
                    {
                        self.found(format!("{name} in the trailer at {at}"));
                    }
                }
            }
            Body::HourlyLists(lists) => self.keys(at, &lists.lists),
            Body::DailyLists(lists) => self.keys(at, &lists.lists),
            _ => {}
        }
        if !matches!(body, Body::TrailerPart(_)) {
            self.built
                .push(crate::segment::entry(at as u64, header, body));
        }
    }

    /// No key of a list of a cleared column of the lists equals a needle.
    fn keys(&mut self, at: usize, lists: &frame::TopLists<'_>) {
        let mut keys: Vec<&str> = Vec::new();
        if self.cleared.lists.contains(&Column::Name) {
            keys.extend(lists.names.entries.iter().map(|entry| entry.key));
            keys.extend(lists.blocked.entries.iter().map(|entry| entry.key));
        }
        let clients: Vec<&str> = if self.cleared.lists.contains(&Column::Client) {
            lists
                .clients
                .entries
                .iter()
                .map(|entry| entry.key)
                .collect()
        } else {
            Vec::new()
        };
        let mut hits = Vec::new();
        for key in keys {
            if self
                .needles
                .names
                .iter()
                .any(|needle| key.contains(needle.as_str()))
            {
                hits.push(key.to_owned());
            }
        }
        for key in clients {
            if self
                .needles
                .addresses
                .iter()
                .any(|address| address.to_string() == key)
                || self
                    .needles
                    .client_texts
                    .iter()
                    .any(|text| key.contains(text.as_str()))
            {
                hits.push(key.to_owned());
            }
        }
        for hit in hits {
            self.found(format!("{hit} as a key of the lists at {at}"));
        }
    }

    /// Unpack the frame at `at` with no check of its CRC, where its envelope fits the file, then
    /// search and check what it holds.
    fn unpack_raw(&mut self, bytes: &[u8], at: usize) {
        let Some(rest) = bytes.get(at..) else {
            return;
        };
        let Ok(envelope) = Envelope::parse(rest) else {
            return;
        };
        let Some(unpacked) = unpacked_of(bytes, at) else {
            // A frame cut short: what a streaming decoder gives of the bytes that are there.
            let kind = Kind::of_code(envelope.kind).unwrap_or(Kind::Rows);
            let part = partly_unpacked(rest, &envelope);
            self.search_unpacked(at, kind, &part);
            return;
        };
        let kind = Kind::of_code(envelope.kind).unwrap_or(Kind::Rows);
        self.search_unpacked(at, kind, &unpacked);
        if let Ok(header) = Header::parse(rest)
            && let Ok(body) = frame::decode_body(&header, &unpacked)
        {
            self.visit(at, &header, &body);
        }
    }

    fn span(&mut self, at: usize, len: usize, why: &str) {
        self.walked.spans.push(Span {
            file: self.path.clone(),
            at,
            len,
            why: why.to_owned(),
        });
    }

    /// Walk the frames of `bytes`, then check the trailer against the frames.
    fn frames(&mut self, bytes: &[u8]) {
        let footer = bytes
            .len()
            .checked_sub(FOOTER_BYTES)
            .filter(|_| Footer::read(bytes).is_ok());
        let mut at = 0;
        while at < bytes.len() {
            if Some(at) == footer {
                break;
            }
            let mut unpacked = Vec::new();
            let mut budget = Budget::of_file(bytes);
            match frame::state(bytes, at, Before::default(), &mut unpacked, &mut budget) {
                State::Valid { header, body } => {
                    self.visit(at, &header, &body);
                    if let Some(again) = unpacked_of(bytes, at) {
                        self.search_unpacked(at, header.kind, &again);
                    }
                    at += header.frame_len();
                }
                State::Unsupported(envelope) => {
                    self.span(at, envelope.frame_len(), "a frame of a later version");
                    at += envelope.frame_len().max(1);
                }
                State::Corrupt {
                    after: After::Frame(next),
                    ..
                } => {
                    self.unpack_raw(bytes, at);
                    self.span(at, next - at, "a frame that does not read");
                    at = next;
                }
                other => {
                    self.unpack_raw(bytes, at);
                    let end = footer.unwrap_or(bytes.len());
                    self.span(at, end.saturating_sub(at), &format!("{other:?}"));
                    break;
                }
            }
        }
        if self.path.contains(".seg") && !self.listed.is_empty() {
            let built = std::mem::take(&mut self.built);
            let listed = std::mem::take(&mut self.listed);
            if built != listed {
                self.found("the entries of the trailer are not those of the frames".to_owned());
            }
        }
        if let (Some(segment), Some(through)) = (self.head, self.cleared.through)
            && segment <= through
        {
            let stray: Vec<String> = self
                .trailer_names
                .iter()
                .filter(|name| !self.row_names.contains(*name))
                .cloned()
                .collect();
            if !stray.is_empty() {
                self.found(format!("names of the trailer that no row holds: {stray:?}"));
            }
        }
    }
}

/// The unpacked body of the frame at `at` of `bytes`, by its envelope and with no check of its
/// CRC, where the envelope fits the file and the body unpacks.
fn unpacked_of(bytes: &[u8], at: usize) -> Option<Vec<u8>> {
    let rest = bytes.get(at..)?;
    let envelope = Envelope::parse(rest).ok()?;
    let packed = rest.get(envelope.header_len as usize..envelope.frame_len())?;
    zstd::bulk::decompress(packed, envelope.unpacked_len as usize).ok()
}

/// The bytes that a streaming decoder of zstd gives of the body of a frame cut short, as far as
/// the bytes of `rest` that are there go.
fn partly_unpacked(rest: &[u8], envelope: &Envelope) -> Vec<u8> {
    use std::io::Read;
    let packed = rest.get(envelope.header_len as usize..).unwrap_or_default();
    let mut out = Vec::new();
    if let Ok(mut decoder) = zstd::stream::read::Decoder::new(packed) {
        let mut chunk = [0u8; 4096];
        while let Ok(read) = decoder.read(&mut chunk) {
            if read == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..read]);
        }
    }
    out
}

/// The files under `root`: each file of the tree, and the part with its side files by name.
fn files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut walk = vec![root.join("telemetry")];
    while let Some(folder) = walk.pop() {
        // A folder that the writer removed since its parent was listed holds nothing. Any
        // other error of the list fails the walk.
        let entries = match std::fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => panic!("the list of {}: {error}", folder.display()),
        };
        for entry in entries {
            let path = entry
                .unwrap_or_else(|error| panic!("an entry of {}: {error}", folder.display()))
                .path();
            if path.is_dir() {
                walk.push(path);
            } else {
                found.push(path);
            }
        }
    }
    for side in ["", "-wal", "-shm"] {
        let path = root.join(format!("{}{side}", sqlite_base::part::FILE));
        if path.exists() {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// Walk every file under the state root `root` for the `needles` that `cleared` says are gone.
pub(super) fn walk(root: &Path, needles: &Needles, cleared: &Cleared) -> Walked {
    let mut walked = Walked::default();
    for path in files(root) {
        let below = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            // A file that the writer renamed or removed since the list, as a `.new`, is gone.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                walked
                    .found
                    .push(format!("{below}: the read failed: {error}"));
                continue;
            }
        };
        let rollups = below.starts_with("telemetry/rollups/");
        let mut raw: Vec<String> = Vec::new();
        if !rollups || cleared.lists.contains(&Column::Name) {
            raw.extend(needles.names.iter().cloned());
        }
        if !rollups || cleared.lists.contains(&Column::Client) {
            raw.extend(needles.addresses.iter().map(ToString::to_string));
            raw.extend(needles.client_texts.iter().cloned());
        }
        let leaf = path
            .file_name()
            .map(|leaf| leaf.to_string_lossy().into_owned())
            .unwrap_or_default();
        // A file of frames is read frame by frame, and its spans that do not decode by their raw
        // bytes. Every other file is read by its raw bytes.
        let mut spans: Vec<(usize, usize)> = vec![(0, bytes.len())];
        if leaf.contains(".seg") || leaf.contains(".rollup") {
            let first = walked.spans.len();
            let mut file = File {
                path: below.clone(),
                needles,
                cleared,
                walked: &mut walked,
                head: None,
                row_names: BTreeSet::new(),
                trailer_names: Vec::new(),
                built: Vec::new(),
                listed: Vec::new(),
            };
            file.frames(&bytes);
            spans = walked.spans[first..]
                .iter()
                .map(|span| (span.at, span.len))
                .collect();
        }
        for (at, len) in spans {
            let part = bytes.get(at..at.saturating_add(len)).unwrap_or_default();
            for needle in &raw {
                if holds(part, needle.as_bytes()) {
                    walked
                        .found
                        .push(format!("{below}: {needle} in the raw bytes at {at}"));
                }
            }
        }
    }
    walked
}

/// The controls of the walk: each puts a value where one kind of check alone can find it, in a
/// store made by hand, and the walk must find it there.
mod controls {
    use super::*;
    use crate::flow::testing::NOW;
    use crate::frame::{
        DailyLists, Entry, Head, HeadBound, HourlyLists, List, TopLists, TrailerPart,
    };

    /// A name that a job cleared.
    const SECRET: &str = "secret.example.";

    /// An address of a client that a job cleared.
    fn secret_client() -> IpAddr {
        IpAddr::from([198, 51, 100, 9])
    }

    /// The row of the clear tests with every field of the name and of the client emptied.
    fn bare_row() -> Row<'static> {
        let mut row = super::super::clear_tests::full_row();
        crate::segment::clear_column(&mut row, Column::Name);
        crate::segment::clear_column(&mut row, Column::Client);
        row
    }

    /// A clear of both columns of every row and of the lists, with every segment up to the
    /// boundary.
    fn everything() -> Cleared {
        Cleared {
            line: u64::MAX,
            rows: vec![Column::Name, Column::Client],
            lists: vec![Column::Name, Column::Client],
            through: Some(u64::MAX),
        }
    }

    /// The needles of [`SECRET`] and of [`secret_client`].
    fn needles() -> Needles {
        Needles {
            names: vec![SECRET.to_owned()],
            addresses: vec![secret_client()],
            client_texts: Vec::new(),
        }
    }

    /// The head of segment 1 as the frame at 0.
    fn head() -> Vec<u8> {
        frame::write(
            0,
            &Body::Head(Head {
                store: [7; 16],
                segment: 1,
                opened_at: NOW,
                bound: HeadBound::Unknown,
            }),
        )
        .unwrap()
    }

    /// `frames` and then a trailer part whose names are `names` and whose entries are those of
    /// the frames of `listed`, at the places of `frames`.
    fn with_trailer(frames: &[Vec<u8>], listed: &[Vec<u8>], names: Vec<&str>) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut entries = Vec::new();
        for (frame, as_listed) in frames.iter().zip(listed) {
            let mut unpacked = Vec::new();
            let Ok(frame::Read::Valid { header, body }) =
                frame::read(as_listed, 0, Before::default(), &mut unpacked)
            else {
                panic!("a frame of the control does not read");
            };
            entries.push(crate::segment::entry(bytes.len() as u64, &header, &body));
            bytes.extend_from_slice(frame);
        }
        let part = Body::TrailerPart(TrailerPart {
            first_name: 0,
            names,
            entries,
        });
        let number = u32::try_from(frames.len()).unwrap();
        bytes.extend(frame::write(number, &part).unwrap());
        bytes
    }

    /// A state root with `files`, each at its path below the root.
    fn root_with(files: &[(&str, Vec<u8>)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        for (path, bytes) in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        root
    }

    /// The path of segment 1.
    const SEGMENT: &str = "telemetry/log/2026/12/03/001.seg";

    /// Whether the walk of `root` finds a value with each of `words`.
    fn finds(root: &tempfile::TempDir, words: &[&str]) -> bool {
        walk(root.path(), &needles(), &everything())
            .found
            .iter()
            .any(|found| words.iter().all(|word| found.contains(word)))
    }

    /// W-1. A cleared name in the names of a trailer alone. Break: the walk takes the rows alone.
    #[test]
    fn a_name_in_a_trailer_alone_is_found() {
        let rows = frame::write(1, &Body::Rows(vec![bare_row()])).unwrap();
        let frames = [head(), rows];
        let file = with_trailer(&frames, &frames, vec![SECRET]);
        let root = root_with(&[(SEGMENT, file)]);
        assert!(finds(&root, &[SECRET, "in the trailer"]));
        assert!(finds(&root, &["names of the trailer that no row holds"]));
    }

    /// W-2. Cleared values as keys of the lists alone: a name of the names and another of the
    /// blocked names of the hourly lists of a segment, a client of those lists, and a name of the
    /// daily lists of a month file. Breaks: the walk takes the rows alone; it takes no key of the
    /// names; it decodes no daily lists.
    #[test]
    fn keys_of_the_lists_alone_are_found() {
        const NAMED: &str = "named.example.";
        const DAILY: &str = "daily.example.";
        let entry = |key| Entry {
            key,
            count: 1,
            blocked: 1,
        };
        let one = |key| List {
            entries: vec![entry(key)],
            other: 0,
            whole: true,
        };
        let address = secret_client().to_string();
        let hourly = Body::HourlyLists(Box::new(HourlyLists {
            hour: NOW,
            lists: TopLists {
                names: one(NAMED),
                clients: one(&address),
                blocked: one(SECRET),
            },
        }));
        let daily = Body::DailyLists(Box::new(DailyLists {
            day: NOW - NOW.rem_euclid(24 * 3_600_000),
            missing: 0,
            named: [1, 0, 0],
            origin: None,
            lists: TopLists {
                names: one(DAILY),
                clients: List::default(),
                blocked: List::default(),
            },
        }));
        let segment = [head(), frame::write(1, &hourly).unwrap()].concat();
        let month = frame::write(0, &daily).unwrap();
        let root = root_with(&[
            (SEGMENT, segment),
            ("telemetry/rollups/2026-12.rollup", month),
        ]);
        let mut needles = needles();
        needles.names.extend([NAMED, DAILY].map(str::to_owned));
        let found = walk(root.path(), &needles, &everything()).found;
        let has = |words: &[&str]| {
            found
                .iter()
                .any(|seen| words.iter().all(|word| seen.contains(word)))
        };
        assert!(has(&[SECRET, "as a key of the lists"]), "{found:#?}");
        assert!(has(&[NAMED, "as a key of the lists"]), "{found:#?}");
        assert!(has(&[&address, "as a key of the lists"]), "{found:#?}");
        assert!(
            has(&[
                "telemetry/rollups/2026-12.rollup",
                DAILY,
                "as a key of the lists"
            ]),
            "{found:#?}"
        );
    }

    /// W-11. A cleared name in a frame of rows cut short at the end of the file, as a cut of the
    /// power leaves it. The texts of its rows do not pack, so its body takes more than one block of
    /// zstd, and the first block, which holds the names, is whole. Break: the walk unpacks no frame
    /// that is cut short.
    #[test]
    fn a_name_in_a_frame_cut_short_is_found() {
        let paths: Vec<String> = (0..100)
            .map(|_| {
                (0..2_000)
                    .map(|_| char::from(b'a' + rand::random::<u8>() % 26))
                    .collect()
            })
            .collect();
        let rows: Vec<Row<'_>> = paths
            .iter()
            .enumerate()
            .map(|(n, path)| {
                let mut row = bare_row();
                row.id = 7 + n as u64;
                row.path = Some(path.as_str());
                if n == 0 {
                    row.name = Some(SECRET);
                }
                row
            })
            .collect();
        let mut frame = frame::write(1, &Body::Rows(rows)).unwrap();
        frame.truncate(frame.len() - 1_000);
        let root = root_with(&[(SEGMENT, [head(), frame].concat())]);
        let walked = walk(root.path(), &needles(), &everything());
        assert!(
            walked
                .spans
                .iter()
                .any(|span| span.why.starts_with("TornTail")),
            "{:?}",
            walked.spans
        );
        assert!(finds(&root, &[SECRET, "unpacked bytes"]));
    }

    /// W-10. A name in a trailer that no row of its segment holds, and that is no needle. Break:
    /// the walk does not check the names of the trailers of the segments up to the boundary.
    #[test]
    fn a_name_of_a_trailer_that_no_row_holds_is_found() {
        let rows = frame::write(1, &Body::Rows(vec![bare_row()])).unwrap();
        let frames = [head(), rows];
        let file = with_trailer(&frames, &frames, vec!["stray.example."]);
        let root = root_with(&[(SEGMENT, file)]);
        assert!(finds(
            &root,
            &["names of the trailer that no row holds", "stray.example."]
        ));
    }

    /// W-3. A cleared name in a frame of rows whose CRC alone is damaged, and another in the frame
    /// after it. Breaks: the walk passes over a frame that does not read with no unpack; it stops
    /// at that frame, and does not go on at the next one.
    #[test]
    fn a_name_in_a_frame_with_a_bad_crc_is_found() {
        let mut row = bare_row();
        row.name = Some(SECRET);
        let mut rows = frame::write(1, &Body::Rows(vec![row])).unwrap();
        rows[24] ^= 0xff;
        let mut later = bare_row();
        later.id = 8;
        later.name = Some(SECRET);
        let after = frame::write(2, &Body::Rows(vec![later])).unwrap();
        let after_at = head().len() + rows.len();
        let root = root_with(&[(SEGMENT, [head(), rows, after].concat())]);
        assert!(finds(&root, &["the row 7 ", "holds [\"name\""]));
        // The walk goes on past the damage, to the row of the frame after it.
        assert!(finds(
            &root,
            &[&format!("the row 8 at {after_at} "), "holds [\"name\""]
        ));
        let walked = walk(root.path(), &needles(), &everything());
        assert_eq!(walked.spans.len(), 1, "{:?}", walked.spans);
    }

    /// W-4. A cleared name in the part alone, another in its `-wal` alone, and a third in its
    /// `-shm` alone. Break: the walk reads the tree alone.
    #[test]
    fn a_name_in_each_file_of_the_part_is_found() {
        let part = sqlite_base::part::FILE;
        let root = root_with(&[
            (part, b"..secret-main..".to_vec()),
            (&format!("{part}-wal"), b"..secret-wal..".to_vec()),
            (&format!("{part}-shm"), b"..secret-shm..".to_vec()),
        ]);
        std::fs::create_dir_all(root.path().join("telemetry")).unwrap();
        let needles = Needles {
            names: ["secret-main", "secret-wal", "secret-shm"]
                .map(str::to_owned)
                .to_vec(),
            ..Needles::default()
        };
        let found = walk(root.path(), &needles, &everything()).found;
        for (file, name) in [
            (format!("{part}:"), "secret-main"),
            (format!("{part}-wal:"), "secret-wal"),
            (format!("{part}-shm:"), "secret-shm"),
        ] {
            assert!(
                found
                    .iter()
                    .any(|seen| seen.starts_with(&file) && seen.contains(name)),
                "{name}: {found:?}"
            );
        }
    }

    /// W-5. A row at the line whose transport alone is left of the fields of the client. Break:
    /// the list of the fields of the client leaves out the transport.
    #[test]
    fn a_transport_left_alone_is_found() {
        let mut row = bare_row();
        row.transport = Some(tadoru_core::Transport::Udp);
        let rows = frame::write(1, &Body::Rows(vec![row])).unwrap();
        let root = root_with(&[(SEGMENT, [head(), rows].concat())]);
        assert!(finds(&root, &["holds [\"transport\"]"]));
    }

    /// W-6. A frame of rows with no client whose bloom of the clients names a cleared address.
    /// Break: the walk does not compare the blooms.
    #[test]
    fn a_stale_bloom_of_a_header_is_found() {
        let rows = frame::rows_frame_with_bloom_of(1, &[bare_row()], secret_client());
        let root = root_with(&[(SEGMENT, [head(), rows].concat())]);
        assert!(finds(&root, &["the bloom of the clients"]));
    }

    /// W-7. A torn tail that the test does not allow fails the walk, the same span allowed by its
    /// whole path and its place passes, and allowed by the end of its path alone fails. Breaks:
    /// the walk allows every span; it matches a span by the end of its path.
    #[test]
    fn a_span_that_is_not_allowed_fails_the_walk() {
        let head = head();
        let at = head.len();
        let root = root_with(&[(SEGMENT, [head, vec![0; 40]].concat())]);
        let walked = walk(root.path(), &needles(), &everything());
        assert_eq!(walked.spans.len(), 1, "{:?}", walked.spans);
        assert_eq!(walked.spans[0].at, at);
        walked.assert_clean(&[(SEGMENT, at)], "allowed");
        let elsewhere = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            walked.assert_clean(&[("001.seg", at)], "")
        }));
        assert!(
            elsewhere.is_err(),
            "a span allowed by the end of its path alone"
        );
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            walked.assert_clean(&[], "")
        }));
        assert!(refused.is_err(), "a span that is not allowed passed");
    }

    /// W-8. A cleared name in the dictionary of names of a frame of rows that no row uses.
    /// Break: the walk does not search the unpacked bytes.
    #[test]
    fn a_name_that_no_row_uses_is_found() {
        let rows = frame::rows_frame_with_spare_name(1, &[bare_row()], SECRET);
        let root = root_with(&[(SEGMENT, [head(), rows].concat())]);
        assert!(finds(&root, &[SECRET, "unpacked bytes"]));
    }

    /// W-9. A trailer whose entry of a frame of rows was built from that frame before its clear:
    /// its bloom of names still holds the cleared name. Break: the walk does not compare the
    /// entries of a trailer with its frames.
    #[test]
    fn a_stale_entry_of_a_trailer_is_found() {
        let mut row = bare_row();
        row.name = Some(SECRET);
        let named = frame::write(1, &Body::Rows(vec![row])).unwrap();
        let rows = frame::write(1, &Body::Rows(vec![bare_row()])).unwrap();
        let file = with_trailer(&[head(), rows], &[head(), named], Vec::new());
        let root = root_with(&[(SEGMENT, file)]);
        assert!(finds(
            &root,
            &["the entries of the trailer are not those of the frames"]
        ));
    }
}
