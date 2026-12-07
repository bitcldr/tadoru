//! The bytes under every body: the CRC, the varints, the texts and addresses of a stream, the table
//! of streams, and the zstd of the body.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zstd::zstd_safe::{self, DCtx, DParameter, FrameHeaderStatus, FrameType};

use super::{Fault, MAX_UNPACKED, MAX_WINDOW, Refusal};

/// The level of zstd that every body takes.
const LEVEL: i32 = 3;

/// The window of [`MAX_WINDOW`], as the log of 2 that zstd reads.
const WINDOW_LOG: u32 = 22;

/// The bytes of one varint at most: 64 bits in groups of seven.
const VARINT_BYTES: usize = 10;

/// CRC-32 of IEEE 802.3, the reflected form, as zlib and gzip compute it.
#[derive(Clone, Copy)]
pub(super) struct Crc(u32);

impl Crc {
    pub(super) const fn new() -> Self {
        Self(!0)
    }

    pub(super) fn add(mut self, bytes: &[u8]) -> Self {
        for byte in bytes {
            self.0 = TABLE[((self.0 ^ u32::from(*byte)) & 0xff) as usize] ^ (self.0 >> 8);
        }
        self
    }

    pub(super) const fn value(self) -> u32 {
        !self.0
    }
}

/// The CRC of each value of a byte, made once at compile time.
const TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut byte = 0;
    while byte < 256 {
        let mut crc = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = match crc & 1 {
                1 => 0xEDB8_8320 ^ (crc >> 1),
                _ => crc >> 1,
            };
            bit += 1;
        }
        table[byte] = crc;
        byte += 1;
    }
    table
};

/// The bytes of one stream as it is written.
#[derive(Default)]
pub(super) struct Out(pub(super) Vec<u8>);

impl Out {
    pub(super) fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push((value as u8) | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }

    pub(super) fn signed(&mut self, value: i64) {
        self.varint(((value << 1) ^ (value >> 63)) as u64);
    }

    /// 0 for none, else the value and 1. The largest value has no room for its 1: it is
    /// written as the one below it, so the compare of [`super::write`] refuses its body as
    /// [`super::Unwritable::Differs`].
    pub(super) fn some(&mut self, value: Option<u64>) {
        self.varint(value.map_or(0, |value| value.saturating_add(1)));
    }

    pub(super) fn byte(&mut self, value: u8) {
        self.0.push(value);
    }

    pub(super) fn bytes(&mut self, value: &[u8]) {
        self.0.extend_from_slice(value);
    }

    pub(super) fn text(&mut self, text: &str) {
        self.varint(text.len() as u64);
        self.bytes(text.as_bytes());
    }

    pub(super) fn some_text(&mut self, text: Option<&str>) {
        match text {
            None => self.varint(0),
            Some(text) => {
                self.varint(text.len() as u64 + 1);
                self.bytes(text.as_bytes());
            }
        }
    }

    /// 0 for none, 4 and four bytes, or 6 and sixteen bytes.
    pub(super) fn address(&mut self, address: Option<IpAddr>) {
        match address {
            None => self.byte(0),
            Some(IpAddr::V4(v4)) => {
                self.byte(4);
                self.bytes(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                self.byte(6);
                self.bytes(&v6.octets());
            }
        }
    }
}

/// The reader of one stream. Every fault names the stream, so a refusal says where it is.
pub(super) struct In<'u> {
    bytes: &'u [u8],
    stream: u16,
}

impl<'u> In<'u> {
    pub(super) const fn new(bytes: &'u [u8], stream: u16) -> Self {
        Self { bytes, stream }
    }

    pub(super) const fn fault(&self, fault: Fault) -> Refusal {
        Refusal::Stream {
            stream: self.stream,
            fault,
        }
    }

    /// The bytes not read yet. A count of values is held to it before anything is allocated,
    /// because each value takes one byte at least.
    pub(super) const fn left(&self) -> usize {
        self.bytes.len()
    }

    pub(super) fn varint(&mut self) -> Result<u64, Refusal> {
        let mut value = 0u64;
        for (place, byte) in self.bytes.iter().enumerate().take(VARINT_BYTES) {
            let bits = u64::from(byte & 0x7f);
            if place == VARINT_BYTES - 1 && bits > 1 {
                return Err(self.fault(Fault::Overflow));
            }
            value |= bits << (7 * place);
            if byte & 0x80 == 0 {
                if place > 0 && *byte == 0 {
                    return Err(self.fault(Fault::NotShortest));
                }
                self.bytes = &self.bytes[place + 1..];
                return Ok(value);
            }
        }
        match self.bytes.len() >= VARINT_BYTES {
            true => Err(self.fault(Fault::Overflow)),
            false => Err(self.fault(Fault::Short)),
        }
    }

    pub(super) fn signed(&mut self) -> Result<i64, Refusal> {
        let value = self.varint()?;
        Ok(((value >> 1) as i64) ^ -((value & 1) as i64))
    }

    /// A varint of at most `most`.
    pub(super) fn bounded(&mut self, most: u64) -> Result<u64, Refusal> {
        let value = self.varint()?;
        match value <= most {
            true => Ok(value),
            false => Err(self.fault(Fault::Bound)),
        }
    }

    /// A count of values that each take a byte at least, held to the bytes left and to `most`.
    pub(super) fn count(&mut self, most: usize) -> Result<usize, Refusal> {
        let count = self.bounded(most as u64)? as usize;
        match count <= self.left() {
            true => Ok(count),
            false => Err(self.fault(Fault::Short)),
        }
    }

    /// 0 for none, else the value and 1, with the value at most `most`.
    pub(super) fn some(&mut self, most: u64) -> Result<Option<u64>, Refusal> {
        match self.varint()? {
            0 => Ok(None),
            value if value - 1 <= most => Ok(Some(value - 1)),
            _ => Err(self.fault(Fault::Bound)),
        }
    }

    pub(super) fn byte(&mut self) -> Result<u8, Refusal> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn take(&mut self, length: usize) -> Result<&'u [u8], Refusal> {
        match self.bytes.split_at_checked(length) {
            Some((taken, rest)) => {
                self.bytes = rest;
                Ok(taken)
            }
            None => Err(self.fault(Fault::Short)),
        }
    }

    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N], Refusal> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    fn utf8(&self, bytes: &'u [u8]) -> Result<&'u str, Refusal> {
        std::str::from_utf8(bytes).map_err(|_| self.fault(Fault::Text))
    }

    /// A text of at most `most` bytes, borrowed from the body.
    pub(super) fn text(&mut self, most: usize) -> Result<&'u str, Refusal> {
        let length = self.bounded(most as u64)? as usize;
        let bytes = self.take(length)?;
        self.utf8(bytes)
    }

    pub(super) fn some_text(&mut self, most: usize) -> Result<Option<&'u str>, Refusal> {
        match self.some(most as u64)? {
            None => Ok(None),
            Some(length) => {
                let bytes = self.take(length as usize)?;
                self.utf8(bytes).map(Some)
            }
        }
    }

    pub(super) fn address(&mut self) -> Result<Option<IpAddr>, Refusal> {
        match self.byte()? {
            0 => Ok(None),
            4 => Ok(Some(IpAddr::V4(Ipv4Addr::from(self.array::<4>()?)))),
            6 => Ok(Some(IpAddr::V6(Ipv6Addr::from(self.array::<16>()?)))),
            _ => Err(self.fault(Fault::Code)),
        }
    }

    /// The end of the stream: a byte left over is a fault.
    pub(super) fn end(self) -> Result<(), Refusal> {
        match self.bytes.is_empty() {
            true => Ok(()),
            false => Err(self.fault(Fault::Left)),
        }
    }
}

/// The unpacked body of `streams`: the table, then each stream in its order.
///
/// The table holds the count of streams as a u16, then the offset and the length of each, as two
/// u32. The streams follow the table and each other with no gap.
pub(super) fn join(streams: &[Out]) -> Vec<u8> {
    let table = 2 + 8 * streams.len();
    let mut body = Vec::with_capacity(table + streams.iter().map(|out| out.0.len()).sum::<usize>());
    body.extend_from_slice(&(streams.len() as u16).to_le_bytes());
    let mut offset = table;
    for out in streams {
        body.extend_from_slice(&(offset as u32).to_le_bytes());
        body.extend_from_slice(&(out.0.len() as u32).to_le_bytes());
        offset += out.0.len();
    }
    for out in streams {
        body.extend_from_slice(&out.0);
    }
    body
}

/// The streams of an unpacked body that holds `count` of them.
///
/// Each offset and length is inside the body, no two streams overlap, and the table and the
/// streams together are the whole body: each stream starts where the one before it ends, the
/// first where the table ends, and the last ends at the end of the body.
pub(super) fn split(body: &[u8], count: u16) -> Result<Vec<In<'_>>, Refusal> {
    let table = 2 + 8 * usize::from(count);
    let Some(head) = body.get(..table) else {
        return Err(Refusal::Table);
    };
    if u16::from_le_bytes([head[0], head[1]]) != count {
        return Err(Refusal::Table);
    }
    let mut streams = Vec::with_capacity(usize::from(count));
    let mut next = table;
    for (stream, place) in head[2..].as_chunks::<8>().0.iter().enumerate() {
        let offset = u32::from_le_bytes([place[0], place[1], place[2], place[3]]) as usize;
        let length = u32::from_le_bytes([place[4], place[5], place[6], place[7]]) as usize;
        if offset != next {
            return Err(Refusal::Table);
        }
        let Some(bytes) = body.get(offset..offset.saturating_add(length)) else {
            return Err(Refusal::Table);
        };
        streams.push(In::new(bytes, stream as u16));
        next = offset + length;
    }
    match next == body.len() {
        true => Ok(streams),
        false => Err(Refusal::Table),
    }
}

/// The body packed with zstd at the level of the form, with its size stated in the zstd frame.
pub(super) fn pack(unpacked: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut compressor = zstd::bulk::Compressor::new(LEVEL)?;
    compressor.set_parameter(zstd::zstd_safe::CParameter::WindowLog(WINDOW_LOG))?;
    compressor.compress(unpacked)
}

/// `packed` unpacked into `into`, which it clears first.
///
/// `packed` must be one regular zstd frame and nothing after it, with its size stated and equal to
/// `length`, at most [`MAX_UNPACKED`], and a window of at most [`MAX_WINDOW`]. The unpack writes
/// into a buffer of exactly `length` bytes, so it stops there.
pub(super) fn unpack(packed: &[u8], length: usize, into: &mut Vec<u8>) -> Result<(), Refusal> {
    into.clear();
    let header = match zstd_safe::get_frame_header(packed) {
        Ok(FrameHeaderStatus::Complete(header)) => header,
        _ => return Err(Refusal::Packed),
    };
    if header.frameType != FrameType::ZSTD_frame {
        return Err(Refusal::Packed);
    }
    if header.windowSize > MAX_WINDOW {
        return Err(Refusal::Window(header.windowSize));
    }
    if header.frameContentSize != length as u64 || length > MAX_UNPACKED {
        return Err(Refusal::Unpacked);
    }
    if zstd_safe::find_frame_compressed_size(packed) != Ok(packed.len()) {
        return Err(Refusal::Packed);
    }
    let mut context = DCtx::create();
    if context
        .set_parameter(DParameter::WindowLogMax(WINDOW_LOG))
        .is_err()
    {
        return Err(Refusal::Packed);
    }
    // A slice of exactly the stated length, and not the spare room of a vector that an earlier
    // frame grew: zstd stops where the slice ends.
    into.resize(length, 0);
    match context.decompress(into.as_mut_slice(), packed) {
        Ok(written) if written == length => Ok(()),
        Ok(_) => {
            into.clear();
            Err(Refusal::Unpacked)
        }
        Err(_) => {
            into.clear();
            Err(Refusal::Packed)
        }
    }
}
