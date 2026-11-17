//! The layers of a release image, read as a container runtime reads them. A runtime reads a layer
//! with Go's `archive/tar` and cleans each name the way `filepath.Clean` does, so this reader parses
//! each header block itself and refuses whatever the two readers can take otherwise: a repeated PAX
//! key, a PAX `size`, a global header, a sparse file, an extension header past 64 KiB, a header
//! with a bad checksum.
//!
//! Each layer is read to its end. Its inflated bytes are hashed for its diff ID and capped at
//! 2 GiB, and a gzip layer must end with its own trailer: no second member, no byte after it. A
//! lower layer may hold any file, but no entry that replaces the root, `usr` or `usr/bin` with
//! anything else than a directory. The last layer holds the binary and nothing else: `usr/`,
//! optionally `usr/bin/`, and the file `usr/bin/tadoru`, in ustar headers with canonical names,
//! with at most one PAX header, for its capability alone.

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
pub enum Role<'a> {
    /// Below the last layer.
    Lower,
    /// The last layer, which holds the binary: the bytes of the binary of the archive.
    Binary(&'a [u8]),
}

/// Reads the layer `bytes`, gzip or plain, number `index` of the `arch` image, to its end under the
/// rules of its role, and gives its diff ID: the SHA-256 of its inflated bytes.
pub fn read(
    arch: Arch,
    index: usize,
    gzip: bool,
    bytes: &[u8],
    role: Role<'_>,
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
    records: Vec<(String, Vec<u8>)>,
    /// A GNU long name or long link name was in front of it.
    gnu: bool,
    /// Every header of the entry has the ustar magic and version.
    ustar: bool,
}

impl Item {
    fn kind(&self) -> tar::EntryType {
        tar::EntryType::new(self.header.kind)
    }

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
    mode: i64,
    uid: i64,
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

    fn entries(&mut self, stream: &mut impl Read, role: Role<'_>) -> Result<(), Error> {
        match role {
            Role::Lower => {
                while let Some(item) = self.next(stream)? {
                    self.check_lower(&item)?;
                    self.skip(stream, &item.header)?;
                }
                Ok(())
            }
            Role::Binary(binary) => self.check_binary(stream, binary),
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

/// The binary in the last layer.
const BINARY_PATH: &str = "usr/bin/tadoru";

/// The PAX record of the attribute that holds the file capabilities of an entry.
const CAPABILITY: &str = "SCHILY.xattr.security.capability";

impl Layer {
    /// The last layer: `usr/`, optionally `usr/bin/`, then `usr/bin/tadoru` and the end of the
    /// archive, in ustar headers with these names exactly. The binary has mode 755, owner 0:0, its
    /// capability alone in its one PAX header, and the bytes of the archive binary. Only zero bytes
    /// follow the end.
    fn check_binary(&self, stream: &mut impl Read, binary: &[u8]) -> Result<(), Error> {
        let arch = self.arch.name();
        let unexpected = |item: &Option<Item>| Error::ImageBinaryLayer {
            arch,
            found: item.as_ref().map_or("no entry".to_owned(), Item::describe),
        };
        // Each directory as BuildKit writes it, so that the runtime user can reach the binary and
        // nobody else can replace it.
        let plain_dir = |item: &Item, name: &[u8]| {
            let header = &item.header;
            item.name == name
                && item.kind().is_dir()
                && item.ustar
                && !item.gnu
                && item.records.is_empty()
                && (header.mode, header.uid, header.gid) == (0o755, 0, 0)
        };
        let mut item = self.next(stream)?;
        for name in [&b"usr/"[..], b"usr/bin/"] {
            match &item {
                Some(found) if plain_dir(found, name) => {
                    self.skip(stream, &found.header)?;
                    item = self.next(stream)?;
                }
                _ => return Err(unexpected(&item)),
            }
        }
        let Some(file) = &item else {
            return Err(unexpected(&item));
        };
        let shape = file.name == BINARY_PATH.as_bytes()
            && file.kind() == tar::EntryType::Regular
            && file.ustar
            && !file.gnu
            && file.records.iter().all(|(key, _)| key == CAPABILITY);
        if !shape {
            return Err(unexpected(&item));
        }
        let header = &file.header;
        let broken = |e| self.io(e);
        let facts = (header.mode, header.uid, header.gid);
        if facts != (0o755, 0, 0) {
            return Err(Error::ImageBinaryFacts {
                arch,
                found: format!("mode {:o}, owner {}:{}", facts.0, facts.1, facts.2),
            });
        }
        let capability = file.records.iter().find(|(key, _)| key == CAPABILITY);
        let capability = capability.map(|(_, value)| value.as_slice());
        if !capability.is_some_and(net_bind_service) {
            return Err(Error::ImageCapability {
                arch,
                found: capability.map_or("none".to_owned(), |value| format!("{value:02x?}")),
            });
        }
        let size = header.size;
        if size != binary.len() as u64 || self.data(stream, size)? != binary {
            return Err(Error::ImageBinaryDiffers { arch });
        }
        let after = self.next(stream)?;
        if after.is_some() {
            return Err(unexpected(&after));
        }
        let mut rest = [0; BLOCK];
        loop {
            let count = stream.read(&mut rest).map_err(broken)?;
            if count == 0 {
                return Ok(());
            }
            if rest
                .get(..count)
                .unwrap_or_default()
                .iter()
                .any(|byte| *byte != 0)
            {
                return Err(self.tar("bytes follow the end of the archive".to_owned()));
            }
        }
    }
}

/// Whether `value`, a `vfs_cap_data` of Linux, gives exactly `cap_net_bind_service=+ep`: revision 2,
/// or revision 3 with the root ID 0, the effective flag, the bit of CAP_NET_BIND_SERVICE (10) alone
/// in the permitted set, and no inheritable capability.
fn net_bind_service(value: &[u8]) -> bool {
    let (words, rest) = value.as_chunks::<4>();
    let words: Vec<u32> = words.iter().map(|word| u32::from_le_bytes(*word)).collect();
    rest.is_empty()
        && matches!(
            words.as_slice(),
            [0x0200_0001, 0x400, 0, 0, 0] | [0x0300_0001, 0x400, 0, 0, 0, 0]
        )
}

#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod tests {
    use std::io::Write;

    use super::*;

    /// A header block and the data after it.
    pub(crate) type Raw = ([u8; BLOCK], Vec<u8>);

    pub(crate) type Entries = Vec<Raw>;

    /// A header block of `name` written as it stands, ustar or of the old format.
    pub(crate) fn header(
        name: &[u8],
        kind: u8,
        size: usize,
        mode: u32,
        uid: u64,
        ustar: bool,
    ) -> [u8; BLOCK] {
        let mut header = if ustar {
            tar::Header::new_ustar()
        } else {
            tar::Header::new_old()
        };
        let field = header
            .as_old_mut()
            .name
            .get_mut(..name.len())
            .expect("name");
        field.copy_from_slice(name);
        header.set_entry_type(tar::EntryType::new(kind));
        header.set_size(size as u64);
        header.set_mode(mode);
        header.set_uid(uid);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();
        *header.as_bytes()
    }

    /// An entry of a ustar header and its data.
    pub(crate) fn entry(name: &str, kind: u8, mode: u32, data: &[u8]) -> Raw {
        let block = header(name.as_bytes(), kind, data.len(), mode, 0, true);
        (block, data.to_vec())
    }

    /// The data of a PAX header of `records`.
    pub(crate) fn pax(records: &[(&str, &[u8])]) -> Vec<u8> {
        let mut data = Vec::new();
        for (key, value) in records {
            let rest = key.len() + value.len() + 3;
            let mut length = rest + 1;
            while length.to_string().len() + rest != length {
                length += 1;
            }
            data.extend(format!("{length} {key}=").into_bytes());
            data.extend(*value);
            data.push(b'\n');
        }
        data
    }

    /// The tar of `entries`, each padded to its block, and the two zero blocks of its end.
    pub(crate) fn tar_of(entries: &Entries) -> Vec<u8> {
        let mut out = Vec::new();
        for (block, data) in entries {
            out.extend(block);
            out.extend(data);
            out.resize(out.len().next_multiple_of(BLOCK), 0);
        }
        out.resize(out.len() + 2 * BLOCK, 0);
        out
    }

    fn lower(entries: &Entries) -> Result<String, Error> {
        read(Arch::Amd64, 0, false, &tar_of(entries), Role::Lower)
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(bytes).expect("write");
        encoder.finish().expect("gzip")
    }

    #[test]
    fn headers_that_go_reads_otherwise_are_refused() {
        let file = || entry("etc/x", b'0', 0o644, b"x");
        let two_paths = pax(&[("path", b"etc/a"), ("path", b"usr/bin")]);
        let oversized = pax(&[("comment", &[b'a'; 64 << 10])]);
        let cases: [(Entries, &str); 6] = [
            (
                vec![entry("pax", b'x', 0, &two_paths), file()],
                "the key path twice",
            ),
            (
                vec![entry("pax", b'x', 0, &pax(&[("size", b"1")])), file()],
                "the key size",
            ),
            (
                vec![entry("pax", b'x', 0, &oversized), file()],
                "above 65536",
            ),
            (
                vec![entry("g", b'g', 0, &pax(&[("path", b"usr")])), file()],
                "XGlobalHeader",
            ),
            (
                vec![entry("pax", b'x', 0, b"9 path\n"), file()],
                "malformed",
            ),
            (
                vec![entry("pax", b'x', 0, &pax(&[("path", b"etc/a")]))],
                "ends the archive",
            ),
        ];
        for (entries, why) in cases {
            let refused = lower(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageTar { why: text, .. }) if text.contains(why)),
                "{why}: {refused:?}"
            );
        }
        let mut bad = file();
        bad.0[148] ^= 1;
        let mut star = tar::Header::new_ustar();
        star.as_mut_bytes()[508..].copy_from_slice(b"tar\0");
        star.set_cksum();
        let star = (*star.as_bytes(), Vec::new());
        for (entries, why) in [(vec![bad], "checksum"), (vec![star], "star")] {
            let refused = lower(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageTar { why: text, .. }) if text.contains(why)),
                "{why}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_stream_that_go_reads_otherwise_is_refused() {
        let file = || entry("etc/x", b'0', 0o644, b"x");
        let x = |records: &[(&str, &[u8])]| entry("pax", b'x', 0, &pax(records));
        let mut zero_first = vec![0; BLOCK];
        zero_first.extend(tar_of(&vec![file()]));
        let whole = tar_of(&vec![file()]);
        let mut short_extension = header(b"pax", b'x', 100, 0, 0, true).to_vec();
        short_extension.extend(b"10 a=1234\n");
        let cases: [(Vec<u8>, &str); 7] = [
            (zero_first, "a zero block is followed by a header"),
            (whole[..100].to_vec(), "ends inside a header"),
            (whole[..BLOCK].to_vec(), "ends inside an entry"),
            (short_extension, "ends inside an entry"),
            (
                tar_of(&vec![x(&[("a", b"1")]), x(&[("b", b"1")]), file()]),
                "two extension headers",
            ),
            (
                tar_of(&vec![x(&[("GNU.sparse.name", b"usr/bin")]), file()]),
                "GNU.sparse.name",
            ),
            (
                tar_of(&vec![x(&[("path", b"usr\0bin")]), file()]),
                "malformed",
            ),
        ];
        for (bytes, why) in cases {
            let refused = read(Arch::Amd64, 0, false, &bytes, Role::Lower);
            assert!(
                matches!(&refused, Err(Error::ImageTar { why: text, .. }) if text.contains(why)),
                "{why}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_lower_layer_keeps_the_directories_above_the_binary() {
        let allowed = vec![
            entry("usr/", b'5', 0o755, b""),
            entry("usr/bin/tadoru", b'0', 0o755, b"old"),
            entry("usr/bin/.wh.sh", b'0', 0o644, b""),
            entry("bin", b'2', 0o777, b""),
        ];
        assert!(lower(&allowed).is_ok());
        let refused = [
            vec![entry("usr/bin", b'2', 0o777, b"")],
            vec![entry("usr//bin/", b'2', 0o777, b"")],
            vec![entry("./usr", b'0', 0o644, b"")],
            vec![entry("usr/.wh.bin", b'0', 0o644, b"")],
            vec![entry("usr/bin/.wh..wh..opq", b'0', 0o644, b"")],
            vec![entry("usr/../../etc/x", b'0', 0o644, b"")],
            // Extension headers without the ustar magic apply, as Go applies them.
            vec![
                (
                    header(b"pax", b'x', 16, 0, 0, false),
                    pax(&[("path", b"usr/bin")]),
                ),
                entry("innocent", b'2', 0o777, b""),
            ],
            vec![
                (header(b"long", b'L', 8, 0, 0, false), b"usr/bin\0".to_vec()),
                entry("innocent", b'2', 0o777, b""),
            ],
        ];
        for entries in refused {
            let checked = lower(&entries);
            assert!(
                matches!(&checked, Err(Error::ImageLayerEntry { .. })),
                "{checked:?}"
            );
        }
    }

    #[test]
    fn a_gzip_layer_ends_with_its_trailer_and_the_inflated_bytes_are_capped() {
        let plain = tar_of(&vec![entry("etc/x", b'0', 0o644, b"x")]);
        let packed = gzip(&plain);
        let id = format!("sha256:{:x}", Sha256::digest(&plain));
        assert_eq!(
            read(Arch::Amd64, 0, true, &packed, Role::Lower).ok(),
            Some(id)
        );
        let mut crc = packed.clone();
        let at = crc.len() - 8;
        crc[at] ^= 1;
        let cut = packed[..packed.len() - 4].to_vec();
        let twice = [packed.clone(), packed.clone()].concat();
        let trailing = [packed.clone(), b"x".to_vec()].concat();
        for (bytes, read_error) in [(crc, true), (cut, true), (twice, false), (trailing, false)] {
            let checked = read(Arch::Amd64, 0, true, &bytes, Role::Lower);
            let expected = match &checked {
                Err(Error::ImageRead { .. }) => read_error,
                Err(Error::ImageTar { why, .. }) => !read_error && why.contains("follow"),
                _ => false,
            };
            assert!(expected, "{checked:?}");
        }
        let mut capped = Counted::new(&[0_u8; 11][..], 10);
        assert!(io::copy(&mut capped, &mut io::sink()).is_err());
        assert!(Counted::new(&[0_u8; 10][..], 10).finish().is_ok());
    }

    /// `block` with `change` made, and its checksum written again.
    pub(crate) fn sealed(
        mut block: [u8; BLOCK],
        change: impl FnOnce(&mut [u8; BLOCK]),
    ) -> [u8; BLOCK] {
        change(&mut block);
        let mut header = tar::Header::new_old();
        *header.as_mut_bytes() = block;
        header.set_cksum();
        *header.as_bytes()
    }

    /// A directory of 1024 bytes, whose data is a GNU long name that this check would skip and Go
    /// reads.
    pub(crate) fn hiding_dir(name: &str) -> Raw {
        let mut hidden = header(b"././@LongLink", b'L', 18, 0, 0, false).to_vec();
        hidden.extend(b"usr/bin/elsewhere\0");
        hidden.resize(1024, 0);
        (header(name.as_bytes(), b'5', 1024, 0o755, 0, true), hidden)
    }

    /// A lower entry with a PAX name and a GNU long name.
    pub(crate) fn mixed_names() -> Entries {
        vec![
            entry("pax", b'x', 0, &pax(&[("path", b"etc/innocent")])),
            entry("long", b'L', 0, b"usr/bin\0"),
            entry("x", b'0', 0o644, b""),
        ]
    }

    #[test]
    fn every_number_of_a_header_parses_as_go_parses_it() {
        let (file, data) = entry("etc/x", b'0', 0o644, b"x");
        let refused = |block: [u8; BLOCK], what: &str| {
            let checked = lower(&vec![(block, data.clone())]);
            assert!(
                matches!(&checked, Err(Error::ImageTar { why, .. }) if why.contains(what)),
                "{what}: {checked:?}"
            );
        };
        let fields = [
            (100, "mode"),
            (108, "uid"),
            (116, "gid"),
            (124, "size"),
            (136, "mtime"),
            (329, "device major"),
            (337, "device minor"),
        ];
        for (at, what) in fields {
            refused(sealed(file, |block| block[at] = b'9'), what);
        }
        refused(sealed(file, |block| block[100] = b'+'), "mode");
        let mut unsealed = file;
        unsealed[148] = b'9';
        refused(unsealed, "checksum");
        let base256 = sealed(file, |block| {
            block[124..136].fill(0);
            block[124] = 0x80;
            block[135] = 1;
        });
        assert!(lower(&vec![(base256, data.clone())]).is_ok());
        refused(
            sealed(file, |block| block[124..136].fill(0xff)),
            "negative size",
        );
        let old = header(b"etc/x", b'0', 1, 0o644, 0, false);
        let gnu = |time: u8| {
            sealed(old, |block| {
                block[257..265].copy_from_slice(b"ustar  \0");
                block[345] = time;
            })
        };
        assert!(lower(&vec![(gnu(0), data.clone())]).is_ok());
        refused(gnu(b'9'), "GNU time");
        // A ustar magic with another version: Go applies the prefix all the same.
        let prefixed = sealed(header(b"bin", b'2', 0, 0o777, 0, true), |block| {
            block[263..265].copy_from_slice(b"xx");
            block[345..348].copy_from_slice(b"usr");
        });
        let checked = lower(&vec![(prefixed, Vec::new())]);
        assert!(
            matches!(&checked, Err(Error::ImageLayerEntry { name, .. }) if name == "usr/bin"),
            "{checked:?}"
        );
    }

    #[test]
    fn pax_values_parse_as_go_parses_them() {
        let file = || entry("etc/x", b'0', 0o644, b"x");
        let checked =
            |records: &[(&str, &[u8])]| lower(&vec![entry("pax", b'x', 0, &pax(records)), file()]);
        let bad: [(&str, &[u8]); 8] = [
            ("uid", b"invalid"),
            ("gid", b"1x"),
            ("mtime", b"1.5x"),
            ("atime", b".5"),
            ("ctime", b"x"),
            ("uname", b"a\0b"),
            ("linkpath", b"a\0"),
            ("a\0b", b"1"),
        ];
        for record in bad {
            let refused = checked(&[record]);
            assert!(
                matches!(&refused, Err(Error::ImageTar { why, .. }) if why.contains("malformed")),
                "{record:?}: {refused:?}"
            );
        }
        for record in [
            ("uid", &b"1000"[..]),
            ("mtime", b"1750000000.123"),
            ("gid", b""),
        ] {
            assert!(checked(&[record]).is_ok(), "{record:?}");
        }
    }

    #[test]
    fn a_header_only_entry_or_a_whiteout_with_a_size_is_refused() {
        let cases = [
            vec![hiding_dir("usr/bin/")],
            vec![entry("etc/link", b'2', 0o777, b"x")],
            vec![entry("etc/hard", b'1', 0o644, b"x")],
            vec![entry("etc/.wh.x", b'0', 0o644, b"x")],
        ];
        for entries in cases {
            let refused = lower(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageTar { why, .. }) if why.contains("has a size")),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_pax_name_and_a_gnu_long_name_together_are_refused() {
        let link = vec![
            entry("pax", b'x', 0, &pax(&[("linkpath", b"etc/a")])),
            entry("long", b'K', 0, b"usr/bin\0"),
            entry("x", b'1', 0o644, b""),
        ];
        for entries in [mixed_names(), link] {
            let refused = lower(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageTar { why, .. }) if why.contains("both")),
                "{refused:?}"
            );
        }
        // An empty GNU long name does not rename the entry either.
        let empty_long = vec![
            entry("long", b'L', 0, b"\0"),
            entry("usr/bin/x", b'0', 0o644, b""),
        ];
        assert!(lower(&empty_long).is_ok());
        // An empty PAX path does not rename the entry, as in Go: it keeps its header name.
        let empty = vec![
            entry("pax", b'x', 0, &pax(&[("path", b"")])),
            entry("etc/x", b'0', 0o644, b""),
        ];
        assert!(lower(&empty).is_ok());
    }

    pub(crate) const BINARY: &[u8] = b"fake tadoru of amd64\n";

    /// The value of `setcap cap_net_bind_service=+ep`.
    const NET_BIND_SERVICE: [u8; 20] = [1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    /// The last layer as the last COPY of the build writes it.
    pub(crate) fn binary_layer() -> Entries {
        vec![
            entry("usr/", b'5', 0o755, b""),
            entry("usr/bin/", b'5', 0o755, b""),
            entry("pax", b'x', 0, &pax(&[(CAPABILITY, &NET_BIND_SERVICE)])),
            entry(BINARY_PATH, b'0', 0o755, BINARY),
        ]
    }

    fn binary(entries: &Entries) -> Result<String, Error> {
        read(
            Arch::Amd64,
            3,
            false,
            &tar_of(entries),
            Role::Binary(BINARY),
        )
    }

    #[test]
    fn the_binary_layer_passes_plain_and_gzip_with_the_diff_id_of_its_tar() {
        let bytes = tar_of(&binary_layer());
        let id = format!("sha256:{:x}", Sha256::digest(&bytes));
        assert_eq!(binary(&binary_layer()).ok(), Some(id.clone()));
        let packed = read(Arch::Amd64, 3, true, &gzip(&bytes), Role::Binary(BINARY));
        assert_eq!(packed.ok(), Some(id));
    }

    #[test]
    fn an_entry_after_or_beside_the_binary_is_refused() {
        let after = [
            entry("usr/bin/other", b'0', 0o644, b"x"),
            (header(b"alias", b'1', 0, 0o644, 0, true), Vec::new()),
            entry("usr/bin", b'2', 0o777, b""),
            entry("usr/bin/.wh.tadoru", b'0', 0o644, b""),
        ];
        for extra in after {
            let mut entries = binary_layer();
            entries.push(extra);
            let refused = binary(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageBinaryLayer { .. })),
                "{refused:?}"
            );
        }
        for extra in [
            entry("etc/x", b'0', 0o644, b"x"),
            entry("usr/sbin/", b'5', 0o755, b""),
        ] {
            let mut entries = binary_layer();
            entries.insert(2, extra);
            let refused = binary(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageBinaryLayer { .. })),
                "{refused:?}"
            );
        }
        let mut after = tar_of(&binary_layer());
        after.push(1);
        let refused = read(Arch::Amd64, 3, false, &after, Role::Binary(BINARY));
        assert!(
            matches!(&refused, Err(Error::ImageTar { why, .. }) if why.contains("follow the end")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_name_that_is_not_canonical_or_another_header_is_refused_in_the_binary_layer() {
        let changes: [(usize, Raw); 9] = [
            (0, entry("./usr/", b'5', 0o755, b"")),
            (1, entry("usr/bin", b'5', 0o755, b"")),
            (3, entry("usr//bin/tadoru", b'0', 0o755, BINARY)),
            (3, entry("usr/bin/./tadoru", b'0', 0o755, BINARY)),
            // A directory of the old format, and the binary as a contiguous file.
            (0, (header(b"usr/", b'5', 0, 0o755, 0, false), Vec::new())),
            (3, entry(BINARY_PATH, b'7', 0o755, BINARY)),
            // A second PAX record, a GNU long name, and an x header without the ustar magic.
            (
                2,
                entry(
                    "pax",
                    b'x',
                    0,
                    &pax(&[(CAPABILITY, &NET_BIND_SERVICE), ("mtime", b"0")]),
                ),
            ),
            (2, entry("long", b'L', 0, b"usr/bin/tadoru\0")),
            (
                2,
                (
                    header(b"pax", b'x', 57, 0, 0, false),
                    pax(&[(CAPABILITY, &NET_BIND_SERVICE)]),
                ),
            ),
        ];
        for (at, changed) in changes {
            let mut entries = binary_layer();
            if let Some(slot) = entries.get_mut(at) {
                *slot = changed;
            }
            let refused = binary(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageBinaryLayer { .. })),
                "{at}: {refused:?}"
            );
        }
    }

    #[test]
    fn the_owner_mode_capability_and_bytes_of_the_binary_are_checked() {
        let with = |file: Raw, records: &[(&str, &[u8])]| {
            let mut entries = binary_layer();
            entries[2] = entry("pax", b'x', 0, &pax(records));
            entries[3] = file;
            binary(&entries)
        };
        let cap: &[(&str, &[u8])] = &[(CAPABILITY, &NET_BIND_SERVICE)];
        let owner = (
            header(
                BINARY_PATH.as_bytes(),
                b'0',
                BINARY.len(),
                0o755,
                1000,
                true,
            ),
            BINARY.to_vec(),
        );
        for (file, found) in [
            (owner, "mode 755, owner 1000:0"),
            (
                entry(BINARY_PATH, b'0', 0o775, BINARY),
                "mode 775, owner 0:0",
            ),
            (
                entry(BINARY_PATH, b'0', 0o4755, BINARY),
                "mode 4755, owner 0:0",
            ),
        ] {
            let refused = with(file, cap);
            assert!(
                matches!(&refused, Err(Error::ImageBinaryFacts { found: text, .. }) if text == found),
                "{refused:?}"
            );
        }
        let mut more = NET_BIND_SERVICE;
        more[4] = 1;
        for records in [&[][..], &[(CAPABILITY, &more[..])]] {
            let mut entries = binary_layer();
            entries.remove(2);
            if let [(key, value)] = records {
                entries.insert(2, entry("pax", b'x', 0, &pax(&[(key, value)])));
            }
            let refused = binary(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageCapability { .. })),
                "{refused:?}"
            );
        }
        for bytes in [&b"fake tadoru of arm64\n"[..], b"fake tadoru of amd64!\n"] {
            let refused = with(entry(BINARY_PATH, b'0', 0o755, bytes), cap);
            assert!(
                matches!(&refused, Err(Error::ImageBinaryDiffers { .. })),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn the_directories_of_the_binary_layer_are_both_there_with_mode_755_and_owner_0() {
        let changes: [(usize, Raw); 3] = [
            (0, entry("usr/", b'5', 0o000, b"")),
            (1, entry("usr/bin/", b'5', 0o777, b"")),
            (
                1,
                (header(b"usr/bin/", b'5', 0, 0o755, 1000, true), Vec::new()),
            ),
        ];
        for (at, changed) in changes {
            let mut entries = binary_layer();
            entries[at] = changed;
            let refused = binary(&entries);
            assert!(
                matches!(&refused, Err(Error::ImageBinaryLayer { .. })),
                "{refused:?}"
            );
        }
        let mut without = binary_layer();
        without.remove(1);
        let refused = binary(&without);
        assert!(
            matches!(&refused, Err(Error::ImageBinaryLayer { .. })),
            "{refused:?}"
        );
        let mut other = binary_layer();
        other[0].0 = sealed(other[0].0, |block| block[263..265].copy_from_slice(b"xx"));
        let refused = binary(&other);
        assert!(
            matches!(&refused, Err(Error::ImageBinaryLayer { .. })),
            "{refused:?}"
        );
        let mut late = binary_layer();
        late[3].0 = sealed(late[3].0, |block| {
            block[136..143].copy_from_slice(b"abcdefg")
        });
        let refused = binary(&late);
        assert!(
            matches!(&refused, Err(Error::ImageTar { why, .. }) if why.contains("mtime")),
            "{refused:?}"
        );
    }
}
