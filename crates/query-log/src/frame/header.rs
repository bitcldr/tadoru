//! The header of a frame: its first 32 bytes, which keep their place in every version, and the
//! fields that version 1 adds after them. Every number is little endian.

use super::wire::Crc;
use super::{
    FIXED_BYTES, HEADER_BYTES, Kind, MAX_BODY, MAX_HEADER, MAX_ROWS, MAX_UNPACKED, Magic, Refusal,
    VERSION,
};

/// The place of each field of the header, in bytes from its start.
mod at {
    pub(super) const MAGIC: usize = 0;
    pub(super) const KIND: usize = 4;
    pub(super) const VERSION: usize = 6;
    pub(super) const HEADER: usize = 8;
    pub(super) const BODY: usize = 12;
    pub(super) const UNPACKED: usize = 16;
    pub(super) const ROWS: usize = 20;
    pub(super) const CRC: usize = 24;
    pub(super) const NUMBER: usize = 28;
    pub(super) const FIRST_ID: usize = 32;
    pub(super) const LAST_ID: usize = 40;
    pub(super) const MIN_AT: usize = 48;
    pub(super) const MAX_AT: usize = 56;
    pub(super) const MIN_ELAPSED: usize = 64;
    pub(super) const MAX_ELAPSED: usize = 68;
    pub(super) const BLOOM: usize = 72;
}

/// The bytes of the client bloom of a frame: 256 bits.
pub const BLOOM_BYTES: usize = 32;

/// The fields of the first 32 bytes, which any build reads: enough to check the CRC of a frame of
/// a later version and to step over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    pub magic: Magic,
    /// The kind as its code. A later version can name a kind that this build does not know.
    pub kind: u16,
    pub version: u16,
    pub header_len: u32,
    pub body_len: u32,
    pub unpacked_len: u32,
    pub rows: u32,
    pub crc: u32,
    pub number: u32,
}

impl Envelope {
    /// The bytes of the whole frame: its header and its body.
    pub const fn frame_len(&self) -> usize {
        self.header_len as usize + self.body_len as usize
    }

    /// The envelope at the start of `bytes`, with the bounds that hold in every version.
    ///
    /// A frame cut before its 32 bytes runs past the end. The CRC and the place in the file are
    /// not checked here.
    pub fn parse(bytes: &[u8]) -> Result<Self, Refusal> {
        let Some(fixed) = bytes.get(..FIXED_BYTES) else {
            return Err(Refusal::PastEnd);
        };
        let magic = Magic::of_bytes(&fixed[..4]).ok_or(Refusal::Magic)?;
        let envelope = Self {
            magic,
            kind: u16_at(fixed, at::KIND),
            version: u16_at(fixed, at::VERSION),
            header_len: u32_at(fixed, at::HEADER),
            body_len: u32_at(fixed, at::BODY),
            unpacked_len: u32_at(fixed, at::UNPACKED),
            rows: u32_at(fixed, at::ROWS),
            crc: u32_at(fixed, at::CRC),
            number: u32_at(fixed, at::NUMBER),
        };
        let header = envelope.header_len as usize;
        if !(FIXED_BYTES..=MAX_HEADER).contains(&header) {
            return Err(Refusal::HeaderLength(envelope.header_len));
        }
        if envelope.body_len as usize > MAX_BODY {
            return Err(Refusal::BodyLength(envelope.body_len));
        }
        if envelope.unpacked_len as usize > MAX_UNPACKED {
            return Err(Refusal::UnpackedLength(envelope.unpacked_len));
        }
        if envelope.rows as usize > MAX_ROWS {
            return Err(Refusal::Rows(envelope.rows));
        }
        Ok(envelope)
    }
}

/// The header of a frame of version 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub body_len: u32,
    pub unpacked_len: u32,
    pub rows: u32,
    pub number: u32,
    pub first_id: u64,
    pub last_id: u64,
    pub min_at: i64,
    pub max_at: i64,
    pub min_elapsed_us: u32,
    pub max_elapsed_us: u32,
    pub client_bloom: [u8; BLOOM_BYTES],
}

impl Header {
    /// The header of version 1 at the start of `bytes`, with no CRC and no file: the envelope,
    /// the kind of its magic, and the length of the header of this version.
    ///
    /// A frame of a later version is refused here as [`Refusal::Version`]. [`super::read`] tells
    /// it apart from a corrupt one before it gets here.
    pub fn parse(bytes: &[u8]) -> Result<Self, Refusal> {
        let envelope = Envelope::parse(bytes)?;
        if envelope.version != VERSION {
            return Err(Refusal::Version(envelope.version));
        }
        let kind = Kind::of_code(envelope.kind)
            .filter(|kind| kind.magic() == envelope.magic)
            .ok_or(Refusal::Kind(envelope.kind))?;
        if envelope.header_len as usize != HEADER_BYTES {
            return Err(Refusal::HeaderLength(envelope.header_len));
        }
        let Some(bytes) = bytes.get(..HEADER_BYTES) else {
            return Err(Refusal::PastEnd);
        };
        let mut client_bloom = [0; BLOOM_BYTES];
        client_bloom.copy_from_slice(&bytes[at::BLOOM..at::BLOOM + BLOOM_BYTES]);
        Ok(Self {
            kind,
            body_len: envelope.body_len,
            unpacked_len: envelope.unpacked_len,
            rows: envelope.rows,
            number: envelope.number,
            first_id: u64_at(bytes, at::FIRST_ID),
            last_id: u64_at(bytes, at::LAST_ID),
            min_at: u64_at(bytes, at::MIN_AT) as i64,
            max_at: u64_at(bytes, at::MAX_AT) as i64,
            min_elapsed_us: u32_at(bytes, at::MIN_ELAPSED),
            max_elapsed_us: u32_at(bytes, at::MAX_ELAPSED),
            client_bloom,
        })
    }

    /// The bytes of the whole frame: its header and its body.
    pub const fn frame_len(&self) -> usize {
        HEADER_BYTES + self.body_len as usize
    }

    /// The header and `body`, with the CRC over both.
    pub(super) fn frame(&self, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; HEADER_BYTES];
        bytes[at::MAGIC..at::MAGIC + 4].copy_from_slice(&self.kind.magic().bytes());
        put(&mut bytes, at::KIND, &self.kind.code().to_le_bytes());
        put(&mut bytes, at::VERSION, &VERSION.to_le_bytes());
        put(&mut bytes, at::HEADER, &(HEADER_BYTES as u32).to_le_bytes());
        put(&mut bytes, at::BODY, &self.body_len.to_le_bytes());
        put(&mut bytes, at::UNPACKED, &self.unpacked_len.to_le_bytes());
        put(&mut bytes, at::ROWS, &self.rows.to_le_bytes());
        put(&mut bytes, at::NUMBER, &self.number.to_le_bytes());
        put(&mut bytes, at::FIRST_ID, &self.first_id.to_le_bytes());
        put(&mut bytes, at::LAST_ID, &self.last_id.to_le_bytes());
        put(&mut bytes, at::MIN_AT, &self.min_at.to_le_bytes());
        put(&mut bytes, at::MAX_AT, &self.max_at.to_le_bytes());
        put(
            &mut bytes,
            at::MIN_ELAPSED,
            &self.min_elapsed_us.to_le_bytes(),
        );
        put(
            &mut bytes,
            at::MAX_ELAPSED,
            &self.max_elapsed_us.to_le_bytes(),
        );
        put(&mut bytes, at::BLOOM, &self.client_bloom);
        bytes.extend_from_slice(body);
        let crc = crc_of(&bytes, HEADER_BYTES);
        put(&mut bytes, at::CRC, &crc.to_le_bytes());
        bytes
    }
}

/// The CRC of a frame whose header takes `header_len` bytes of `frame`: over the header with its
/// field of the CRC left out, then the body.
pub(super) fn crc_of(frame: &[u8], header_len: usize) -> u32 {
    Crc::new()
        .add(&frame[..at::CRC])
        .add(&frame[at::CRC + 4..header_len])
        .add(&frame[header_len..])
        .value()
}

/// The CRC that the frame at the start of `bytes` should hold, where its lengths fit in `bytes`
/// and its envelope reads: for a tool, such as a fuzz target, that changes a frame and writes its
/// CRC again.
#[cfg_attr(
    not(any(test, fuzzing, feature = "bench-internals")),
    allow(
        dead_code,
        reason = "the tests, the benches and the fuzz targets read it"
    )
)]
pub fn crc_for(bytes: &[u8]) -> Option<u32> {
    let envelope = Envelope::parse(bytes).ok()?;
    let frame = bytes.get(..envelope.frame_len())?;
    Some(crc_of(frame, envelope.header_len as usize))
}

/// The place of the CRC in the header, for the same tools.
pub const CRC_AT: usize = at::CRC;

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut value = [0; 4];
    value.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(value)
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut value = [0; 8];
    value.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(value)
}
