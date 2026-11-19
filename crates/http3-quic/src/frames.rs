//! The reader of the heads of frames of HTTP/3 (RFC 9114 section 7.1), which sees each octet of a
//! stream of the peer before `h3` does and says how many octets the glue can hand on now (ADR-367).
//!
//! It parses the type and the length of each frame, and the type of a unidirectional stream, and
//! nothing inside a frame but the size of the one varint of GOAWAY, CANCEL_PUSH and MAX_PUSH_ID. It
//! has no IO.
//!
//! Two rules keep what `h3` 0.0.8 holds to one bounded frame, and only inside the call that decodes
//! it:
//!
//! - A read never crosses the end of a frame. [`Reader::room`] gives the rest of the current
//!   varint, or the rest of the payload.
//! - The glue gathers each frame other than DATA, head and payload, and hands it to `h3` whole, in
//!   one piece ([`Took::Hand`]). It hands the head of a DATA frame alone, then each part of its
//!   payload as it comes. `h3` decodes right after each read (`FrameStream::poll_next`), and takes
//!   a part of DATA in the call that read it (`FrameStream::poll_data`), so it holds no undecoded
//!   octet between two calls. What waits is in the buffer of the glue: at most [`Reader::HEAD_MOST`] and the
//!   bound of the frame.
//!
//! The length of a frame is held to its bound when its head ends, before any of it goes to `h3`:
//! [`Reader::HEADERS_MOST`] for HEADERS, 4 GiB for DATA on a request stream, and [`Reader::FRAME_MOST`] for the
//! rest. GOAWAY, CANCEL_PUSH and MAX_PUSH_ID hold exactly one varint, because `h3` reads one and
//! reads the rest of their length as frames.
//!
//! The rest of a stream of QPACK, of push or of an unknown type goes on as it comes, up to
//! [`Reader::RAW_MOST`] octets in its life. `h3` reads at most one varint of such a stream after its type.

/// The error codes of RFC 9114 section 8.1 that a breach gives.
mod code {
    pub const INTERNAL_ERROR: u64 = 0x102;
    pub const FRAME_ERROR: u64 = 0x106;
    pub const EXCESSIVE_LOAD: u64 = 0x107;
}

/// The types of RFC 9114 section 7.2 that the bounds name.
mod frame {
    pub const DATA: u64 = 0x0;
    pub const HEADERS: u64 = 0x1;
    pub const CANCEL_PUSH: u64 = 0x3;
    pub const GOAWAY: u64 = 0x7;
    pub const MAX_PUSH_ID: u64 = 0xd;
    /// The type of a WebTransport stream (draft-ietf-webtrans-http3), which has no length.
    pub const WEBTRANSPORT: u64 = 0x41;
}

/// The type of the control stream (RFC 9114 section 6.2.1).
const CONTROL: u64 = 0x0;

/// Which stream of the peer a reader reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A request stream: frames from its first octet.
    Request,
    /// A unidirectional stream: its type first.
    Unidirectional,
}

/// Why a stream fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breach {
    /// A frame whose length passes its bound.
    Long {
        /// The type of the frame.
        frame: u64,
        /// The length that it declares.
        length: u64,
    },
    /// A GOAWAY, CANCEL_PUSH or MAX_PUSH_ID whose length is not the size of its one varint.
    Shape {
        /// The type of the frame.
        frame: u64,
        /// The length that it declares.
        length: u64,
    },
    /// The type of a WebTransport stream, which has no length, so no bound holds after it.
    WebTransport,
    /// A stream of QPACK, of push or of an unknown type past [`Reader::RAW_MOST`] octets.
    Raw,
    /// The glue gave more octets than [`Reader::room`] allowed, which would let a read cross the
    /// end of a frame. A fault of the glue, never of the peer.
    Overread,
    /// The stream ended inside a frame, or inside the type of a unidirectional stream (RFC 9114
    /// section 7.1). `h3` 0.0.8 can reach an assert on a DATA frame cut so (review H3-X-101), so the
    /// glue never hands such an end on.
    Cut,
}

impl Breach {
    /// The error code of RFC 9114 section 8.1 that the stream or the connection ends with:
    /// `H3_EXCESSIVE_LOAD` for a length past its bound, `H3_FRAME_ERROR` for a frame that cannot be
    /// read as its type says, and `H3_INTERNAL_ERROR` for a fault of the glue.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::Long { .. } | Self::Raw => code::EXCESSIVE_LOAD,
            Self::Shape { .. } | Self::WebTransport => code::FRAME_ERROR,
            Self::Overread => code::INTERNAL_ERROR,
            Self::Cut => code::FRAME_ERROR,
        }
    }

    /// Whether the breach ends the whole connection rather than one request stream. Every breach
    /// but a frame past its bound does: a frame that cannot be read is an error of the connection
    /// (RFC 9114 section 7.1), and so is a fault of the glue.
    #[must_use]
    pub const fn ends_the_connection(self) -> bool {
        !matches!(self, Self::Long { .. })
    }
}

/// What the glue can do on its next read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// Read at most this many octets, at least one, and give them to [`Reader::took`].
    Read(usize),
    /// The peer ended the stream.
    Ended,
}

/// What the glue does with the octets that it gathered, after [`Reader::took`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Took {
    /// Hand them all to `h3` now, in one piece.
    Hand,
    /// Keep them, and read on: the frame is not whole yet.
    Gather,
}

/// A QUIC varint (RFC 9000 section 16) that arrives one octet at a time.
#[derive(Debug, Clone, Copy, Default)]
struct Varint {
    /// Its size in octets, 0 before its first octet.
    size: u8,
    have: u8,
    value: u64,
}

impl Varint {
    /// The octets it still needs: one to learn its size, then the rest.
    fn wanted(self) -> usize {
        if self.size == 0 {
            1
        } else {
            usize::from(self.size - self.have)
        }
    }

    /// Take one octet, and give the value once it is whole. Eight octets hold 62 bits, so the
    /// value never overflows.
    fn push(&mut self, octet: u8) -> Option<u64> {
        if self.size == 0 {
            self.size = 1 << (octet >> 6);
            self.value = u64::from(octet & 0x3f);
        } else {
            self.value = (self.value << 8) | u64::from(octet);
        }
        self.have += 1;
        (self.have == self.size).then(|| std::mem::take(self).value)
    }
}

/// The size of a varint from its first octet.
const fn varint_size(first: u8) -> u64 {
    1 << (first >> 6)
}

/// Where in the stream the reader is.
#[derive(Debug, Clone, Copy)]
enum Part {
    /// The type of a unidirectional stream.
    Type(Varint),
    /// The type of a frame.
    Frame(Varint),
    /// The length of a frame of type `frame`.
    Length { frame: u64, length: Varint },
    /// The payload of a frame, of which `left` octets are to come.
    Payload { frame: u64, length: u64, left: u64 },
    /// A stream whose content is not frames, with `left` octets of its life to come.
    Raw { left: usize },
}

/// The reader of one stream of the peer.
#[derive(Debug, Clone)]
pub struct Reader {
    part: Part,
    /// The control stream, where every frame takes [`Reader::FRAME_MOST`].
    control: bool,
    ended: bool,
    breach: Option<Breach>,
    empty_data: u64,
    /// The HEADERS frames of a request stream whose head ended.
    headers: u8,
    /// The octets gathered and not yet handed.
    gathered: usize,
}

impl Reader {
    /// The most octets of one read of DATA or of a raw stream.
    pub const CHUNK: usize = 16 * 1024;

    /// The longest HEADERS frame of a request stream: the 16 KiB of a decoded field section, and
    /// room for the encoding of QPACK, which can be longer than the fields it holds.
    pub const HEADERS_MOST: u64 = 17 * 1024;

    /// The longest frame of a request stream other than HEADERS and DATA, and the longest frame of
    /// any type on the control stream.
    pub const FRAME_MOST: u64 = 16 * 1024;

    /// The longest DATA frame of a request stream: 4 GiB less one octet, so its length fits a
    /// `usize` on every target (review H3-A-007).
    pub const DATA_MOST: u64 = u32::MAX as u64;

    /// The most octets of a stream of QPACK, of push or of an unknown type, in its life.
    pub const RAW_MOST: usize = 16 * 1024;

    /// The longest head of a frame: two varints of eight octets.
    pub const HEAD_MOST: usize = 16;

    /// The reader of a stream of `kind`, before its first octet.
    #[must_use]
    pub const fn new(kind: Kind) -> Self {
        let start = Varint {
            size: 0,
            have: 0,
            value: 0,
        };
        Self {
            part: match kind {
                Kind::Request => Part::Frame(start),
                Kind::Unidirectional => Part::Type(start),
            },
            control: false,
            ended: false,
            breach: None,
            empty_data: 0,
            headers: 0,
            gathered: 0,
        }
    }

    /// What the next read can do: its room. After a breach, every call gives it again.
    ///
    /// # Errors
    ///
    /// The [`Breach`] of the stream, once it breached.
    pub fn room(&self) -> Result<Room, Breach> {
        if let Some(breach) = self.breach {
            return Err(breach);
        }
        if self.ended {
            return Ok(Room::Ended);
        }
        let room = match self.part {
            Part::Type(varint) | Part::Frame(varint) | Part::Length { length: varint, .. } => {
                varint.wanted()
            }
            // A frame that the glue gathers takes its rest in one read. DATA goes on in parts.
            Part::Payload { frame, left, .. } => {
                let most = if self.data(frame) {
                    Self::CHUNK
                } else {
                    usize::MAX
                };
                usize::try_from(left).map_or(most, |left| left.min(most))
            }
            // At the end of its life, one octet, so a read past it shows at its first octet over.
            Part::Raw { left: 0 } => 1,
            Part::Raw { left } => left.min(Self::CHUNK),
        };
        Ok(Room::Read(room))
    }

    /// Take the octets that a read gave, at most what [`Reader::room`] allowed, before any of
    /// them goes to `h3`. Where they breach, none of them goes on, nor what was gathered.
    ///
    /// # Errors
    ///
    /// The [`Breach`] that these octets make. It stays, so the stream ends. More octets than
    /// [`Reader::room`] allowed are [`Breach::Overread`].
    pub fn took(&mut self, octets: &[u8]) -> Result<Took, Breach> {
        let allowed = match self.room()? {
            Room::Read(allowed) => allowed,
            Room::Ended => 0,
        };
        let taken = if octets.len() > allowed {
            Err(Breach::Overread)
        } else {
            self.take(octets)
        };
        match taken {
            Ok(Took::Hand) => self.gathered = 0,
            Ok(Took::Gather) => self.gathered += octets.len(),
            Err(breach) => {
                self.breach = Some(breach);
                self.gathered = 0;
            }
        }
        taken
    }

    /// Whether an end of the stream here would cut a frame, or the type of a unidirectional
    /// stream: the reader is past the first octet of one and before its last.
    #[must_use]
    pub const fn cut(&self) -> bool {
        match self.part {
            Part::Type(varint) | Part::Frame(varint) => varint.size > 0,
            Part::Length { .. } | Part::Payload { .. } => true,
            Part::Raw { .. } => false,
        }
    }

    /// The peer ended the stream. The glue hands what it gathered, and `h3` judges a frame that
    /// the end cut.
    pub fn ended(&mut self) {
        self.ended = true;
        self.gathered = 0;
    }

    /// The empty DATA frames of a request stream whose head ended, counted before their head goes
    /// to `h3`.
    #[must_use]
    pub const fn empty_data(&self) -> u64 {
        self.empty_data
    }

    /// The octets that the glue gathered and holds for `h3`. `h3` itself holds nothing of this
    /// stream between two calls.
    #[must_use]
    pub const fn gathered(&self) -> usize {
        self.gathered
    }

    /// The length of the frame whose payload the glue gathers now, which a frame other than DATA
    /// is, so the glue takes room for it whole before it reads its payload.
    #[must_use]
    pub fn gathering(&self) -> Option<usize> {
        match self.part {
            Part::Payload { frame, length, .. } if !self.data(frame) => {
                usize::try_from(length).ok()
            }
            _ => None,
        }
    }

    /// Whether the trailers of a request stream have gone on, or go on with the frame that is
    /// gathered now: a second HEADERS frame. `h3` can keep them until the end of the stream.
    #[must_use]
    pub const fn trailing(&self) -> bool {
        self.headers >= 2
    }

    /// Whether a frame of type `frame` here is DATA, which the glue does not gather.
    const fn data(&self, frame: u64) -> bool {
        !self.control && frame == frame::DATA
    }

    fn take(&mut self, octets: &[u8]) -> Result<Took, Breach> {
        let mut took = Took::Gather;
        let mut rest = octets;
        while let Some((&octet, after)) = rest.split_first() {
            match &mut self.part {
                Part::Type(varint) => {
                    if let Some(kind) = varint.push(octet) {
                        self.typed(kind);
                        took = Took::Hand;
                    }
                    rest = after;
                }
                Part::Frame(varint) => {
                    if let Some(kind) = varint.push(octet) {
                        if kind == frame::WEBTRANSPORT {
                            return Err(Breach::WebTransport);
                        }
                        self.part = Part::Length {
                            frame: kind,
                            length: Varint::default(),
                        };
                    }
                    rest = after;
                }
                Part::Length { frame, length } => {
                    let frame = *frame;
                    if let Some(length) = length.push(octet) {
                        took = self.headed(frame, length)?;
                    }
                    rest = after;
                }
                Part::Payload {
                    frame,
                    length,
                    left,
                } => {
                    let (frame, length) = (*frame, *length);
                    if *left == length && one_varint(frame) && varint_size(octet) != length {
                        return Err(Breach::Shape { frame, length });
                    }
                    let here = u64::try_from(rest.len()).unwrap_or(u64::MAX).min(*left);
                    *left -= here;
                    let ended = *left == 0;
                    // `here` is at most `rest.len()`, so it fits.
                    rest = rest
                        .get(usize::try_from(here).unwrap_or(rest.len())..)
                        .unwrap_or_default();
                    if ended {
                        self.part = Part::Frame(Varint::default());
                    }
                    if ended || self.data(frame) {
                        took = Took::Hand;
                    }
                }
                Part::Raw { left } => {
                    *left = left.checked_sub(rest.len()).ok_or(Breach::Raw)?;
                    rest = &[];
                    took = Took::Hand;
                }
            }
        }
        Ok(took)
    }

    /// The type of a unidirectional stream ended.
    fn typed(&mut self, kind: u64) {
        if kind == CONTROL {
            self.control = true;
            self.part = Part::Frame(Varint::default());
        } else {
            self.part = Part::Raw {
                left: Self::RAW_MOST,
            };
        }
    }

    /// The head of a frame ended, with its type and its length. The head of DATA goes on alone,
    /// and so does a frame with no payload. Any other frame gathers its payload first.
    fn headed(&mut self, frame: u64, length: u64) -> Result<Took, Breach> {
        if one_varint(frame) && !matches!(length, 1 | 2 | 4 | 8) {
            return Err(Breach::Shape { frame, length });
        }
        if frame == frame::HEADERS && !self.control {
            self.headers = self.headers.saturating_add(1);
        }
        let most = match frame {
            _ if self.data(frame) => Self::DATA_MOST,
            frame::HEADERS if !self.control => Self::HEADERS_MOST,
            _ => Self::FRAME_MOST,
        };
        if length > most {
            return Err(Breach::Long { frame, length });
        }
        if length == 0 {
            if self.data(frame) {
                self.empty_data += 1;
            }
            self.part = Part::Frame(Varint::default());
            return Ok(Took::Hand);
        }
        self.part = Part::Payload {
            frame,
            length,
            left: length,
        };
        Ok(if self.data(frame) {
            Took::Hand
        } else {
            Took::Gather
        })
    }
}

/// Whether `frame` holds exactly one varint, of which `h3` reads one and no more.
const fn one_varint(frame: u64) -> bool {
    matches!(
        frame,
        frame::CANCEL_PUSH | frame::GOAWAY | frame::MAX_PUSH_ID
    )
}

#[cfg(test)]
mod tests;
