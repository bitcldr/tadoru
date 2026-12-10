//! The trailer of a sealed segment: its parts, each a frame of the log, and the footer of 32
//! bytes at the end of the file that names them.
//!
//! A part holds a slice of the sorted dictionary of the names of the segment, and a slice of the
//! index of its frames. [`Trailer::join`] checks the parts together: the slices follow each other,
//! the names rise across them, and the frames of the index rise, stay apart and stay before the
//! trailer, and the ids of their rows rise.

use super::rows::MAX_ID;
use super::wire::{Crc, In, Out};
use super::{BLOOM_BYTES, Fault, HEADER_BYTES, Kind, MAX_FRAME, MAX_ROWS, Magic, Refusal};
use crate::MAX_NAME_TEXT;
use crate::bands::BANDS;

/// The streams of a trailer part.
pub(super) const STREAMS: u16 = 18;
/// The bytes of the name bloom of an entry of the index: 8192 bits.
pub const NAME_BLOOM_BYTES: usize = 1024;
/// The bytes of the footer.
pub const FOOTER_BYTES: usize = 32;
/// The most names of the dictionary of a segment, and the most bytes of them.
pub const MAX_NAMES: usize = 262_144;
pub const MAX_NAME_BYTES: usize = 4 << 20;
/// The most entries of the index of a segment: its index in memory stays within 2 MiB, and each
/// entry holds a name bloom of 1 KiB.
pub const MAX_ENTRIES: usize = 2048;
/// The most parts of a trailer.
pub const MAX_PARTS: u32 = 256;
/// The smallest frame of version 1: its header, and the smallest frame of zstd that states its
/// size, 10 bytes (the magic, the descriptor, the size, and one block of one byte with its header
/// of three).
pub const MIN_FRAME: usize = HEADER_BYTES + 10;
/// The version of the footer.
const FOOTER_VERSION: u16 = 1;

/// One frame of the segment, as the index names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub kind: Kind,
    pub number: u32,
    /// The place of the frame in the file, and its bytes.
    pub offset: u64,
    pub length: u32,
    pub first_id: u64,
    pub last_id: u64,
    pub min_at: i64,
    pub max_at: i64,
    pub min_elapsed_us: u32,
    pub max_elapsed_us: u32,
    pub rows: u32,
    /// The rows that carry a field of the name, and those that carry a field of the client.
    pub with_name: u32,
    pub with_client: u32,
    /// The bloom of the names of its rows, four bits of 8,192 each from a hash of the bytes of the
    /// name (`segment::name_bloom_add`).
    pub name_bloom: [u8; NAME_BLOOM_BYTES],
    /// The client bloom of its header, so a read of a client passes over a frame that holds
    /// none of its rows with no read of the frame.
    pub client_bloom: [u8; BLOOM_BYTES],
    /// Its rows in each band of time.
    pub bands: [u32; BANDS],
}

/// One part of a trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrailerPart<'u> {
    /// The index in the dictionary of the segment of the first name of this part.
    pub first_name: u32,
    /// Its names, each after the one before it.
    pub names: Vec<&'u str>,
    pub entries: Vec<IndexEntry>,
}

/// The trailer of a segment, from all its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trailer<'u> {
    pub names: Vec<&'u str>,
    pub entries: Vec<IndexEntry>,
}

/// The last 32 bytes of a sealed segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footer {
    /// The place of the first trailer part in the file.
    pub offset: u64,
    pub parts: u32,
    /// The bytes before the first trailer part hold a range that no entry of the index covers, as
    /// damaged bytes that a start kept: they can be input of any number.
    pub damaged: bool,
}

impl Footer {
    pub fn encode(&self) -> [u8; FOOTER_BYTES] {
        let mut bytes = [0; FOOTER_BYTES];
        bytes[..8].copy_from_slice(&self.offset.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.parts.to_le_bytes());
        bytes[12..14].copy_from_slice(&FOOTER_VERSION.to_le_bytes());
        bytes[14] = u8::from(self.damaged);
        let crc = Crc::new().add(&bytes[..24]).value();
        bytes[24..28].copy_from_slice(&crc.to_le_bytes());
        bytes[28..].copy_from_slice(b"TQLE");
        bytes
    }

    /// The footer of `bytes`, with no CRC: its magic, its version, its mark of damage of zero or
    /// one, its reserved bytes at zero and its count of parts.
    pub fn parse(bytes: &[u8; FOOTER_BYTES]) -> Result<Self, Refusal> {
        if &bytes[28..] != b"TQLE" {
            return Err(Refusal::Magic);
        }
        let version = u16::from_le_bytes([bytes[12], bytes[13]]);
        if version != FOOTER_VERSION {
            return Err(Refusal::Version(version));
        }
        if bytes[14] > 1 || bytes[15..24].iter().any(|byte| *byte != 0) {
            return Err(Refusal::Zero);
        }
        let mut offset = [0; 8];
        offset.copy_from_slice(&bytes[..8]);
        let parts = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if parts == 0 || parts > MAX_PARTS {
            return Err(Refusal::Rows(parts));
        }
        Ok(Self {
            offset: u64::from_le_bytes(offset),
            parts,
            damaged: bytes[14] == 1,
        })
    }

    /// The footer at the end of `file`: [`Footer::parse`], its CRC, and the first part before
    /// the footer.
    pub fn read(file: &[u8]) -> Result<Self, Refusal> {
        let start = file
            .len()
            .checked_sub(FOOTER_BYTES)
            .ok_or(Refusal::PastEnd)?;
        let mut bytes = [0; FOOTER_BYTES];
        bytes.copy_from_slice(&file[start..]);
        let footer = Self::parse(&bytes)?;
        let crc = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if Crc::new().add(&bytes[..24]).value() != crc {
            return Err(Refusal::Crc);
        }
        match footer.offset < start as u64 {
            true => Ok(footer),
            false => Err(Refusal::PastEnd),
        }
    }
}

impl<'u> Trailer<'u> {
    /// The trailer of `parts`, in their order, before the footer `footer`.
    pub fn join(
        footer: &Footer,
        parts: impl IntoIterator<Item = TrailerPart<'u>>,
    ) -> Result<Self, Refusal> {
        let mut trailer = Self {
            names: Vec::new(),
            entries: Vec::new(),
        };
        let mut count = 0u32;
        let mut bytes = 0usize;
        // The last id of the entry of rows before, over every part: the ids rise across the
        // frames of rows, as a scan of the frames holds them.
        let mut last_id: Option<u64> = None;
        for part in parts {
            count += 1;
            let order = Refusal::Stream {
                stream: 1,
                fault: Fault::Order,
            };
            if count > footer.parts || part.first_name as usize != trailer.names.len() {
                return Err(order);
            }
            if let (Some(last), Some(first)) = (trailer.names.last(), part.names.first())
                && last >= first
            {
                return Err(order);
            }
            bytes += part.names.iter().map(|name| name.len()).sum::<usize>();
            if trailer.names.len() + part.names.len() > MAX_NAMES
                || bytes > MAX_NAME_BYTES
                || trailer.entries.len() + part.entries.len() > MAX_ENTRIES
            {
                return Err(Refusal::Stream {
                    stream: 0,
                    fault: Fault::Bound,
                });
            }
            for entry in part.entries {
                if let Some(last) = trailer.entries.last()
                    && (last.number >= entry.number
                        || last.offset + u64::from(last.length) > entry.offset)
                {
                    return Err(Refusal::Stream {
                        stream: 3,
                        fault: Fault::Order,
                    });
                }
                if entry.kind == Kind::Rows {
                    if last_id.is_some_and(|last| last >= entry.first_id) {
                        return Err(Refusal::Stream {
                            stream: 6,
                            fault: Fault::Order,
                        });
                    }
                    last_id = Some(entry.last_id);
                }
                trailer.entries.push(entry);
            }
            trailer.names.extend(part.names);
        }
        if count != footer.parts {
            return Err(Refusal::Rows(count));
        }
        match trailer.entries.last() {
            Some(last) if last.offset + u64::from(last.length) > footer.offset => {
                Err(Refusal::PastEnd)
            }
            _ => Ok(trailer),
        }
    }
}

pub(super) fn encode_part(part: &TrailerPart<'_>) -> Vec<Out> {
    let mut out: Vec<Out> = (0..STREAMS).map(|_| Out::default()).collect();
    out[0].varint(part.first_name.into());
    out[0].varint(part.names.len() as u64);
    out[0].varint(part.entries.len() as u64);
    part.names.iter().for_each(|name| out[1].text(name));
    for entry in &part.entries {
        out[2].byte(entry.kind.code() as u8);
        out[3].varint(entry.number.into());
        out[4].varint(entry.offset);
        out[5].varint(entry.length.into());
        out[6].varint(entry.first_id);
        out[7].varint(entry.last_id.wrapping_sub(entry.first_id));
        out[8].signed(entry.min_at);
        out[9].varint(entry.max_at.wrapping_sub(entry.min_at) as u64);
        out[10].varint(entry.min_elapsed_us.into());
        out[11].varint(
            entry
                .max_elapsed_us
                .wrapping_sub(entry.min_elapsed_us)
                .into(),
        );
        out[12].varint(entry.rows.into());
        out[13].varint(entry.with_name.into());
        out[14].varint(entry.with_client.into());
        out[15].bytes(&entry.name_bloom);
        out[17].bytes(&entry.client_bloom);
        entry
            .bands
            .iter()
            .for_each(|count| out[16].varint((*count).into()));
    }
    out
}

pub(super) fn decode_part(streams: Vec<In<'_>>) -> Result<TrailerPart<'_>, Refusal> {
    let mut streams: [In<'_>; STREAMS as usize] = streams.try_into().map_err(|_| Refusal::Table)?;
    let first_name = streams[0].bounded(MAX_NAMES as u64)? as u32;
    let names_count = streams[0].bounded(MAX_NAMES as u64)? as usize;
    let entries_count = streams[0].bounded(MAX_ENTRIES as u64)? as usize;
    if names_count > streams[1].left() || entries_count > streams[2].left() {
        return Err(streams[0].fault(Fault::Short));
    }
    let mut names: Vec<&str> = Vec::with_capacity(names_count);
    for _ in 0..names_count {
        let name = streams[1].text(MAX_NAME_TEXT)?;
        if names.last().is_some_and(|last| *last >= name) {
            return Err(streams[1].fault(Fault::Order));
        }
        names.push(name);
    }
    let mut entries: Vec<IndexEntry> = Vec::with_capacity(entries_count);
    for _ in 0..entries_count {
        let code = streams[2].byte()?;
        let kind = Kind::of_code(code.into())
            .filter(|kind| kind.magic() == Magic::Log && *kind != Kind::TrailerPart)
            .ok_or_else(|| streams[2].fault(Fault::Code))?;
        let entry = IndexEntry {
            kind,
            number: streams[3].bounded(u32::MAX.into())? as u32,
            offset: streams[4].varint()?,
            length: streams[5].bounded(MAX_FRAME as u64)? as u32,
            first_id: streams[6].varint()?,
            // The spans of the ids, the times and the times taken; `fixed` adds them to their starts.
            last_id: streams[7].varint()?,
            min_at: streams[8].signed()?,
            max_at: streams[9].varint()? as i64,
            min_elapsed_us: streams[10].bounded(u32::MAX.into())? as u32,
            max_elapsed_us: streams[11].bounded(u32::MAX.into())? as u32,
            rows: streams[12].bounded(MAX_ROWS as u64)? as u32,
            with_name: streams[13].bounded(MAX_ROWS as u64)? as u32,
            with_client: streams[14].bounded(MAX_ROWS as u64)? as u32,
            name_bloom: streams[15].array()?,
            client_bloom: streams[17].array()?,
            bands: {
                let mut bands = [0u32; BANDS];
                for count in &mut bands {
                    *count = streams[16].bounded(MAX_ROWS as u64)? as u32;
                }
                bands
            },
        };
        entries.push(fixed(entry, entries.last()).map_err(|fault| streams[3].fault(fault))?);
    }
    streams.into_iter().try_for_each(In::end)?;
    Ok(TrailerPart {
        first_name,
        names,
        entries,
    })
}

/// `entry` with its spans added to their starts, by the rules of an entry: the spans fit, its
/// number is past the number before it, its length holds the smallest frame, its ids are those of
/// a frame of rows, and its rows add up. A kind that holds no row has every field of the rows at
/// zero.
fn fixed(mut entry: IndexEntry, before: Option<&IndexEntry>) -> Result<IndexEntry, Fault> {
    entry.last_id = entry
        .first_id
        .checked_add(entry.last_id)
        .ok_or(Fault::Bound)?;
    entry.max_at = entry.min_at.checked_add(entry.max_at).ok_or(Fault::Bound)?;
    if entry.max_at < entry.min_at {
        return Err(Fault::Bound);
    }
    entry.max_elapsed_us = entry
        .min_elapsed_us
        .checked_add(entry.max_elapsed_us)
        .ok_or(Fault::Bound)?;
    if before.is_some_and(|before| before.number >= entry.number) {
        return Err(Fault::Order);
    }
    if (entry.length as usize) < MIN_FRAME
        || entry.offset.checked_add(entry.length.into()).is_none()
    {
        return Err(Fault::Bound);
    }
    let banded: u32 = entry.bands.iter().sum();
    let fits = match entry.kind {
        Kind::Rows => {
            entry.rows >= 1
                && entry.first_id >= 1
                && entry.last_id < MAX_ID
                && entry.last_id - entry.first_id == u64::from(entry.rows - 1)
                && entry.with_name <= entry.rows
                && entry.with_client <= entry.rows
                && banded == entry.rows
        }
        _ => {
            entry.rows == 0
                && entry.first_id == 0
                && entry.last_id == 0
                && entry.min_at == 0
                && entry.max_at == 0
                && entry.max_elapsed_us == 0
                && entry.with_name == 0
                && entry.with_client == 0
                && banded == 0
                && entry.name_bloom == [0; NAME_BLOOM_BYTES]
                && entry.client_bloom == [0; BLOOM_BYTES]
        }
    };
    match fits {
        true => Ok(entry),
        false => Err(Fault::Bound),
    }
}
