//! The layers of a release image, read as a container runtime reads them. A runtime reads a layer
//! with Go's `archive/tar` and cleans each name the way `filepath.Clean` does, so this reader parses
//! each header block itself and refuses whatever the two readers can take otherwise: a repeated PAX
//! key, a PAX `size`, a global header, a sparse file, an extension header past 64 KiB, a header
//! with a bad checksum.
//!
//! Each layer is read to its end. Its inflated bytes are hashed for its diff ID and capped at
//! 2 GiB, and a gzip layer must end with its own trailer: no second member, no byte after it. A
//! lower layer may hold any file, but no entry that replaces the root, `usr` or `usr/bin` with
//! anything else than a directory.

use std::io::{self, Read};

use sha2::{Digest, Sha256};

use crate::build::Arch;
use crate::error::Error;

/// The most bytes that one layer may inflate to.
const MAX_LAYER: u64 = 2 << 30;

/// The most bytes of one extension header: the PAX records or the GNU long name of an entry.
const MAX_EXTENSION: u64 = 64 << 10;

const BLOCK: usize = 512;

/// A reader of the inflated bytes of a layer that hashes them and fails past `limit` bytes.
struct Counted<R> {
    inner: R,
    hash: Sha256,
    read: u64,
    limit: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        let read = buf.get(..count).unwrap_or_default();
        self.read = self.read.saturating_add(read.len() as u64);
        if self.read > self.limit {
            return Err(io::Error::other(format!(
                "it inflates to more than {} bytes",
                self.limit
            )));
        }
        self.hash.update(read);
        Ok(count)
    }
}

impl<R: Read> Counted<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
            read: 0,
            limit,
        }
    }

    /// Reads to the end, and gives the reader under it and the diff ID of all the bytes.
    fn finish(mut self) -> io::Result<(R, String)> {
        io::copy(&mut self, &mut io::sink())?;
        Ok((self.inner, format!("sha256:{:x}", self.hash.finalize())))
    }
}

/// Where a layer sits in its image.
pub enum Role {
    /// Below the last layer.
    Lower,
}

/// Reads the layer `bytes`, gzip or plain, number `index` of the `arch` image, to its end under the
/// rules of its role, and gives its diff ID: the SHA-256 of its inflated bytes.
pub fn read(
    arch: Arch,
    index: usize,
    gzip: bool,
    bytes: &[u8],
    role: Role,
) -> Result<String, Error> {
    let mut layer = Layer { arch, index };
    if !gzip {
        let mut stream = Counted::new(bytes, MAX_LAYER);
        layer.entries(&mut stream, role)?;
        return stream.finish().map(|(_, id)| id).map_err(|e| layer.io(e));
    }
    let mut stream = Counted::new(flate2::bufread::GzDecoder::new(bytes), MAX_LAYER);
    layer.entries(&mut stream, role)?;
    // The end of the gzip member checks its CRC and its length.
    let (decoder, id) = stream.finish().map_err(|e| layer.io(e))?;
    if !decoder.into_inner().is_empty() {
        return Err(layer.tar("bytes follow the gzip member".to_owned()));
    }
    Ok(id)
}

/// One entry of a layer, as Go's `archive/tar` reads it: its name after a PAX `path` record or a
/// GNU long name, its header, and the extension headers in front of it.
struct Item {
    name: Vec<u8>,
    header: Header,
    #[expect(
        dead_code,
        reason = "the check of the last layer reads it, in a later commit of task 12"
    )]
    records: Vec<(String, Vec<u8>)>,
    /// A GNU long name or long link name was in front of it.
    #[expect(
        dead_code,
        reason = "the check of the last layer reads it, in a later commit of task 12"
    )]
    gnu: bool,
    /// Every header of the entry has the ustar magic and version.
    #[expect(
        dead_code,
        reason = "the check of the last layer reads it, in a later commit of task 12"
    )]
    ustar: bool,
}

impl Item {
    fn kind(&self) -> tar::EntryType {
        tar::EntryType::new(self.header.kind)
    }

    #[expect(
        dead_code,
        reason = "the check of the last layer reads it, in a later commit of task 12"
    )]
    fn describe(&self) -> String {
        format!(
            "{} of type {:?}",
            String::from_utf8_lossy(&self.name),
            self.kind()
        )
    }
}

/// The fields of a header block that Go's `archive/tar` reads, parsed as it parses them.
struct Header {
    kind: u8,
    /// The name, with the ustar prefix where Go applies it.
    name: Vec<u8>,
    #[expect(
        dead_code,
        reason = "the check of the last layer reads it, in a later commit of task 12"
    )]
    mode: i64,
    #[expect(
        dead_code,
        reason = "the check of the last layer reads it, in a later commit of task 12"
    )]
    uid: i64,
    #[expect(
        dead_code,
        reason = "the check of the last layer reads it, in a later commit of task 12"
    )]
    gid: i64,
    size: u64,
    /// The ustar magic and version `00`, as BuildKit writes them.
    ustar: bool,
}

struct Layer {
    arch: Arch,
    index: usize,
}

impl Layer {
    fn io(&self, source: io::Error) -> Error {
        Error::ImageRead {
            what: format!("layer {} of the {} image", self.index, self.arch.name()),
            source,
        }
    }

    fn tar(&self, why: String) -> Error {
        Error::ImageTar {
            arch: self.arch.name(),
            layer: self.index,
            why,
        }
    }

    fn entries(&mut self, stream: &mut impl Read, role: Role) -> Result<(), Error> {
        match role {
            Role::Lower => {
                while let Some(item) = self.next(stream)? {
                    self.check_lower(&item)?;
                    self.skip(stream, &item.header)?;
                }
                Ok(())
            }
        }
    }

    /// The next header block, or `None` at the end of the archive: two zero blocks, as Go reads it,
    /// or the end of the stream where a block would start.
    fn block(&self, stream: &mut impl Read) -> Result<Option<[u8; BLOCK]>, Error> {
        let mut block = [0; BLOCK];
        let mut filled = 0;
        while filled < BLOCK {
            let rest = block.get_mut(filled..).unwrap_or_default();
            match stream.read(rest).map_err(|e| self.io(e))? {
                0 if filled == 0 => return Ok(None),
                0 => return Err(self.tar("the stream ends inside a header".to_owned())),
                count => filled += count,
            }
        }
        if block != [0; BLOCK] {
            return Ok(Some(block));
        }
        let mut next = [0; BLOCK];
        stream.read_exact(&mut next).map_err(|e| self.io(e))?;
        if next != [0; BLOCK] {
            return Err(self.tar("a zero block is followed by a header".to_owned()));
        }
        Ok(None)
    }

    /// The next entry, past its extension headers, with its data still to read.
    fn next(&self, stream: &mut impl Read) -> Result<Option<Item>, Error> {
        let mut records: Option<Vec<(String, Vec<u8>)>> = None;
        let mut long_name: Option<Vec<u8>> = None;
        let mut long_link = false;
        let mut ustar = true;
        loop {
            let Some(block) = self.block(stream)? else {
                if records.is_some() || long_name.is_some() || long_link {
                    return Err(self.tar("an extension header ends the archive".to_owned()));
                }
                return Ok(None);
            };
            let header = self.header(&block)?;
            ustar &= header.ustar;
            let size = header.size;
            let kind = tar::EntryType::new(header.kind);
            let extension = matches!(
                kind,
                tar::EntryType::XHeader | tar::EntryType::GNULongName | tar::EntryType::GNULongLink
            );
            if extension {
                if size > MAX_EXTENSION {
                    return Err(self.tar(format!(
                        "an extension header holds {size} bytes, above {MAX_EXTENSION}"
                    )));
                }
                let data = self.data(stream, size)?;
                let twice = match kind {
                    tar::EntryType::XHeader => records.replace(self.pax(&data)?).is_some(),
                    tar::EntryType::GNULongName => long_name.replace(cut(&data)).is_some(),
                    _ => std::mem::replace(&mut long_link, true),
                };
                if twice {
                    return Err(
                        self.tar("two extension headers of one kind precede an entry".to_owned())
                    );
                }
                continue;
            }
            let plain = matches!(
                kind,
                tar::EntryType::Regular
                    | tar::EntryType::Link
                    | tar::EntryType::Symlink
                    | tar::EntryType::Char
                    | tar::EntryType::Block
                    | tar::EntryType::Directory
                    | tar::EntryType::Fifo
                    | tar::EntryType::Continuous
            );
            if !plain {
                return Err(self.tar(format!("an entry has the type {kind:?}")));
            }
            // Go reads no data of these types, whatever their size says.
            let header_only = matches!(
                kind,
                tar::EntryType::Link
                    | tar::EntryType::Symlink
                    | tar::EntryType::Char
                    | tar::EntryType::Block
                    | tar::EntryType::Directory
                    | tar::EntryType::Fifo
            );
            if header_only && size != 0 {
                return Err(self.tar(format!("an entry of the type {kind:?} has a size")));
            }
            let gnu = long_link || long_name.is_some();
            let records = records.unwrap_or_default();
            // Go skips an empty PAX value, and an empty GNU long name. Where both name the entry,
            // Go takes the GNU one; this check refuses the pair rather than follow that order.
            let set = |key: &str| records.iter().any(|(k, v)| k == key && !v.is_empty());
            let long = long_name.filter(|name| !name.is_empty());
            if (set("path") || set("linkpath")) && (long.is_some() || long_link) {
                return Err(self.tar("an entry has both a PAX name and a GNU long name".to_owned()));
            }
            let path = records
                .iter()
                .find(|(key, value)| key == "path" && !value.is_empty());
            let name = match (path, long) {
                (Some((_, value)), _) => value.clone(),
                (None, Some(name)) => name,
                (None, None) => header.name.clone(),
            };
            let base = clean(&name).unwrap_or_default();
            let base = base.rsplit('/').next().unwrap_or_default();
            if base.starts_with(".wh.") && size != 0 {
                return Err(self.tar("a whiteout has a size".to_owned()));
            }
            return Ok(Some(Item {
                name,
                header,
                records,
                gnu,
                ustar,
            }));
        }
    }

    /// The fields of `block` as Go's `archive/tar` parses them, and refuses what it refuses: a
    /// number that is not octal or base-256 in mode, uid, gid, size, mtime, the device numbers, or
    /// the GNU times, a wrong checksum, and a negative size. A header with the star trailer, whose
    /// prefix Go reads shorter, and a GNU header whose times Go cannot read, after which Go reads
    /// its prefix, are refused too.
    fn header(&self, block: &[u8; BLOCK]) -> Result<Header, Error> {
        let field = |from: usize, to: usize| block.get(from..to).unwrap_or_default();
        let number = |from: usize, to: usize, what: &str| {
            numeric(field(from, to))
                .ok_or_else(|| self.tar(format!("a header has a malformed {what}")))
        };
        let sum: i64 = block
            .iter()
            .enumerate()
            .map(|(at, byte)| {
                i64::from(if (148..156).contains(&at) {
                    b' '
                } else {
                    *byte
                })
            })
            .sum();
        if octal(field(148, 156)) != Some(sum) {
            return Err(self.tar("a header has a wrong checksum".to_owned()));
        }
        let magic = field(257, 263);
        let ustar = magic == b"ustar\0";
        let gnu = magic == b"ustar " && field(263, 265) == b" \0";
        if ustar && field(508, 512) == b"tar\0" {
            return Err(self.tar("a header has the trailer of the star format".to_owned()));
        }
        let mode = number(100, 108, "mode")?;
        let uid = number(108, 116, "uid")?;
        let gid = number(116, 124, "gid")?;
        let size = number(124, 136, "size")?;
        number(136, 148, "mtime")?;
        if ustar || gnu {
            number(329, 337, "device major")?;
            number(337, 345, "device minor")?;
        }
        if gnu {
            for (from, to) in [(345, 357), (357, 369)] {
                if field(from, to).first() != Some(&0) {
                    number(from, to, "GNU time")?;
                }
            }
        }
        let size =
            u64::try_from(size).map_err(|_| self.tar("a header has a negative size".to_owned()))?;
        let mut name = cut(field(0, 100));
        let prefix = cut(field(345, 500));
        if ustar && !prefix.is_empty() {
            name = [prefix.as_slice(), b"/", name.as_slice()].concat();
        }
        Ok(Header {
            kind: field(156, 157).first().copied().unwrap_or_default(),
            name,
            mode,
            uid,
            gid,
            size,
            ustar: ustar && field(263, 265) == b"00",
        })
    }

    /// The PAX records of an `x` header, each key once. A record that Go reads otherwise is refused:
    /// `size`, which moves the data, and the GNU sparse records, which change the name.
    fn pax(&self, data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let malformed = || self.tar("a PAX header is malformed".to_owned());
        let mut records: Vec<(String, Vec<u8>)> = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let space = rest
                .iter()
                .position(|byte| *byte == b' ')
                .ok_or_else(malformed)?;
            let length = std::str::from_utf8(rest.get(..space).unwrap_or_default());
            let length: usize = length
                .ok()
                .and_then(|text| text.parse().ok())
                .ok_or_else(malformed)?;
            let (record, after) = rest.split_at_checked(length).ok_or_else(malformed)?;
            let body = record
                .get(space + 1..)
                .and_then(|body| body.strip_suffix(b"\n"));
            let body = body.ok_or_else(malformed)?;
            let equals = body
                .iter()
                .position(|byte| *byte == b'=')
                .ok_or_else(malformed)?;
            let (key, value) = body.split_at(equals);
            let key = String::from_utf8(key.to_vec()).map_err(|_| malformed())?;
            let value = value.get(1..).unwrap_or_default().to_vec();
            let names = ["path", "linkpath", "uname", "gname"];
            let nul = if names.contains(&key.as_str()) {
                value.contains(&0)
            } else {
                key.contains('\0')
            };
            if key.is_empty() || nul || !pax_value(&key, &value) {
                return Err(malformed());
            }
            if key == "size" || key.starts_with("GNU.sparse.") {
                return Err(self.tar(format!("a PAX header holds the key {key}")));
            }
            if records.iter().any(|(known, _)| *known == key) {
                return Err(self.tar(format!("a PAX header holds the key {key} twice")));
            }
            records.push((key, value));
            rest = after;
        }
        Ok(records)
    }

    /// The `size` bytes of data of an entry, and its padding.
    fn data(&self, stream: &mut impl Read, size: u64) -> Result<Vec<u8>, Error> {
        let mut data = Vec::new();
        stream
            .take(size)
            .read_to_end(&mut data)
            .map_err(|e| self.io(e))?;
        if (data.len() as u64) < size {
            return Err(self.tar("the stream ends inside an entry".to_owned()));
        }
        self.pad(stream, size)?;
        Ok(data)
    }

    /// Skips the data of the entry of `header`, and its padding.
    fn skip(&self, stream: &mut impl Read, header: &Header) -> Result<(), Error> {
        let size = header.size;
        let skipped = io::copy(&mut stream.take(size), &mut io::sink()).map_err(|e| self.io(e))?;
        if skipped < size {
            return Err(self.tar("the stream ends inside an entry".to_owned()));
        }
        self.pad(stream, size)
    }

    fn pad(&self, stream: &mut impl Read, size: u64) -> Result<(), Error> {
        let pad = (BLOCK - (size % BLOCK as u64) as usize) % BLOCK;
        let mut zeros = [0; BLOCK];
        let buf = zeros.get_mut(..pad).unwrap_or_default();
        stream.read_exact(buf).map_err(|e| self.io(e))
    }

    /// A lower layer replaces neither the root, nor `usr`, nor `usr/bin`, with anything else than a
    /// directory, and whites none of them out.
    fn check_lower(&self, item: &Item) -> Result<(), Error> {
        const ABOVE: [&str; 3] = ["", "usr", "usr/bin"];
        let refused = |why| Error::ImageLayerEntry {
            arch: self.arch.name(),
            layer: self.index,
            name: String::from_utf8_lossy(&item.name).into_owned(),
            why,
        };
        let name = clean(&item.name).ok_or_else(|| refused("it leaves the root"))?;
        if ABOVE.contains(&name.as_str()) && !item.kind().is_dir() {
            return Err(refused("it replaces a directory above /usr/bin/tadoru"));
        }
        let (dir, base) = name.rsplit_once('/').unwrap_or(("", &name));
        let whiteout = match base.strip_prefix(".wh.") {
            Some(".wh..opq") => dir == "usr/bin",
            Some(target) => ABOVE.contains(&[dir, target].join("/").trim_start_matches('/')),
            None => false,
        };
        if whiteout {
            return Err(refused("it whites out /usr/bin or a directory above it"));
        }
        Ok(())
    }
}

/// A number of a header as Go's `parseNumeric` reads it: base-256 where the first byte has its top
/// bit, else octal.
fn numeric(field: &[u8]) -> Option<i64> {
    let Some(first) = field.first().filter(|first| *first & 0x80 != 0) else {
        return octal(field);
    };
    let invert = if first & 0x40 != 0 { 0xff } else { 0 };
    let mut value: u64 = 0;
    for (at, byte) in field.iter().enumerate() {
        let byte = if at == 0 {
            (byte ^ invert) & 0x7f
        } else {
            byte ^ invert
        };
        if value >> 56 != 0 {
            return None;
        }
        value = value << 8 | u64::from(byte);
    }
    let value = i64::try_from(value).ok()?;
    Some(if invert == 0xff { !value } else { value })
}

/// An octal number as Go's `parseOctal` reads it: spaces and NULs trimmed at both ends, the text up
/// to the first NUL, and an empty field as 0.
fn octal(field: &[u8]) -> Option<i64> {
    let pad = |byte: &u8| *byte == b' ' || *byte == 0;
    let start = field
        .iter()
        .position(|byte| !pad(byte))
        .unwrap_or(field.len());
    let end = field
        .iter()
        .rposition(|byte| !pad(byte))
        .map_or(start, |at| at + 1);
    let text = cut(field.get(start..end).unwrap_or_default());
    if text.is_empty() {
        return Some(0);
    }
    let text = std::str::from_utf8(&text)
        .ok()
        .filter(|text| !text.starts_with('+'))?;
    // Go casts the unsigned value to a signed one.
    u64::from_str_radix(text, 8).ok().map(|value| value as i64)
}

/// Whether the value of a PAX record parses as Go parses it: an empty value is skipped, ids are
/// decimal 64-bit numbers, and times are seconds with an optional fraction of digits.
fn pax_value(key: &str, value: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(value) else {
        return !matches!(key, "uid" | "gid" | "atime" | "mtime" | "ctime");
    };
    if text.is_empty() {
        return true;
    }
    match key {
        "uid" | "gid" => text.parse::<i64>().is_ok(),
        "atime" | "mtime" | "ctime" => {
            let (seconds, fraction) = text.split_once('.').unwrap_or((text, ""));
            seconds.parse::<i64>().is_ok() && fraction.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => true,
    }
}

/// `name` as Go's `filepath.Clean` gives it, relative to the root, or `None` where `..` leaves the
/// root.
fn clean(name: &[u8]) -> Option<String> {
    let name = String::from_utf8_lossy(name);
    let mut parts: Vec<&str> = Vec::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// The bytes before the first NUL, as Go reads a GNU long name.
fn cut(data: &[u8]) -> Vec<u8> {
    data.split(|byte| *byte == 0)
        .next()
        .unwrap_or_default()
        .to_vec()
}
