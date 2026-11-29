//! EDNS: Extension Mechanisms for DNS
//! ([RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)).
//!
//! EDNS is carried by a single OPT pseudo-record in the additional section. It
//! is a record only in the sense that it occupies a record's shape on the wire.
//! Every field means something else.
//!
//! | Record field | What OPT puts there |
//! |---|---|
//! | NAME | must be the root, and carries no meaning |
//! | TYPE | 41 |
//! | CLASS | the sender's maximum UDP payload size |
//! | TTL | extended response code, EDNS version, and the DO flag |
//! | RDATA | a sequence of options, each a code, a length, and bytes |
//!
//! None of that is a resource record. [`crate::Message`] lifts
//! [`Edns`] out of the additional section and keeps it beside the sections.
//! That is what lets [`crate::Record`] hold a plain `Ttl`.

use crate::ecs::{CLIENT_SUBNET, ClientSubnet, SubnetError};
use crate::ede::{EXTENDED_ERROR, ExtendedError, MalformedExtendedError};
use crate::{Kept, ProtoError, RecordType, Section};
use std::borrow::Cow;

mod expire;

pub use expire::{EXPIRE, Expire};

/// Bit layout of the 32-bit word that sits where a TTL sits
/// (RFC 6891 section 6.1.3).
mod wire {
    /// Upper eight bits of the twelve-bit response code.
    pub const EXTENDED_RCODE_SHIFT: u32 = 24;
    /// EDNS version. Zero is the only version defined.
    pub const VERSION_SHIFT: u32 = 16;
    /// DNSSEC OK (RFC 3225).
    pub const DNSSEC_OK: u32 = 0x0000_8000;
}

/// Bytes of an option header: code and length.
pub(crate) const OPTION_HEADER_LEN: usize = 4;

/// The option code of EDNS Padding (RFC 7830 section 3).
pub const PADDING: u16 = 12;

/// The EDNS state of one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns<'a> {
    /// The largest UDP response the sender will accept, carried in the CLASS
    /// field. This is what decides when a response must be truncated.
    pub payload_size: u16,
    /// EDNS version. Only zero is defined; anything else earns BADVERS.
    pub version: u8,
    /// The requester wants DNSSEC records (RFC 3225).
    pub dnssec_ok: bool,
    /// Options as they arrived, validated to tile exactly.
    options: Cow<'a, [u8]>,
    /// The kept part of each Extended DNS Error, in the order of the options of code 15. The bytes
    /// cannot carry it, and the truncating writer needs it. Empty for a record read from the wire,
    /// which keeps nothing of any text.
    kept: Vec<u16>,
}

impl<'a> Edns<'a> {
    /// The payload size to advertise unless told otherwise.
    ///
    /// 1232 is the [DNS Flag Day 2020](http://www.dnsflagday.net/2020/) value.
    /// It is large enough for most DNSSEC answers, and small enough to avoid IP
    /// fragmentation on a path with a 1280-byte minimum MTU.
    pub const DEFAULT_PAYLOAD_SIZE: u16 = 1232;

    /// Smallest payload size a requester can advertise (RFC 6891 section 6.2.3).
    pub const MIN_PAYLOAD_SIZE: u16 = 512;

    /// The highest EDNS version this implementation understands. Zero is the
    /// only version ever defined; a query asking for more earns BADVERS and is
    /// told this number (RFC 6891 section 6.1.3).
    pub const SUPPORTED_VERSION: u8 = 0;

    /// A fresh EDNS record advertising `payload_size`, version 0, DO clear.
    pub fn new(payload_size: u16) -> Self {
        Self {
            payload_size,
            version: 0,
            dnssec_ok: false,
            options: Cow::Borrowed(&[]),
            kept: Vec::new(),
        }
    }

    /// The EDNS state of an OPT record from its CLASS and TTL fields, with no option. The reader of
    /// [`Message::refusal_to`](crate::Message::refusal_to) reads no option.
    pub(crate) fn from_fixed(payload_size: u16, metadata: u32) -> Self {
        Self {
            version: (metadata >> wire::VERSION_SHIFT) as u8,
            dnssec_ok: metadata & wire::DNSSEC_OK != 0,
            ..Self::new(payload_size)
        }
    }

    /// Read the OPT record starting at `start`.
    ///
    /// Returns the EDNS state and the offset just past the record.
    /// Read the OPT record at `start`.
    ///
    /// Returns the EDNS state, the upper eight bits of the response code (which
    /// belong to `Message`, not here), and the offset just past the record.
    pub(crate) fn parse(message: &'a [u8], start: usize) -> Result<(Self, u8, usize), ProtoError> {
        // RFC 6891 section 6.1.2: NAME MUST be 0, the root as a single byte.
        // The byte matters, not the parsed name. A compression pointer that
        // resolves to an earlier root byte is the root by meaning, but it is not
        // the encoding the standard allows.
        if message.get(start) != Some(&0) {
            return Err(ProtoError::OptOwnerNameNotRoot { offset: start });
        }
        let after_name = start + 1;

        // TYPE, CLASS, TTL, RDLENGTH.
        let fields = message
            .get(after_name..after_name + 10)
            .ok_or(ProtoError::UnexpectedEnd {
                offset: after_name,
                needed: 10,
                available: message.len().saturating_sub(after_name),
            })?;

        let payload_size = u16::from_be_bytes([fields[2], fields[3]]);
        let metadata = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
        let rdlength = u16::from_be_bytes([fields[8], fields[9]]) as usize;

        let options_start = after_name + 10;
        let options_end = options_start + rdlength;
        let options = message
            .get(options_start..options_end)
            .ok_or(ProtoError::UnexpectedEnd {
                offset: options_start,
                needed: rdlength,
                available: message.len().saturating_sub(options_start),
            })?;
        validate_options(options, options_start)?;

        let edns = Self {
            payload_size,
            version: (metadata >> wire::VERSION_SHIFT) as u8,
            dnssec_ok: metadata & wire::DNSSEC_OK != 0,
            options: Cow::Borrowed(options),
            kept: Vec::new(),
        };
        let extended_rcode = (metadata >> wire::EXTENDED_RCODE_SHIFT) as u8;

        Ok((edns, extended_rcode, options_end))
    }

    /// Append this as an OPT record.
    /// Bytes this record occupies on the wire.
    ///
    /// The writer reserves this space before it drops anything, because an OPT
    /// record is never dropped. It carries the payload size and the DO bit, which
    /// the peer needs to read a truncated answer and to retry.
    pub(crate) fn wire_len(&self) -> usize {
        // Root owner name, TYPE, CLASS, the metadata word, RDLENGTH, options.
        1 + 2 + 2 + 4 + 2 + self.options.len()
    }

    /// Write the OPT record, carrying `extended_rcode` in the metadata word.
    ///
    /// The bits are a parameter and not a field, because the response code is one
    /// twelve-bit value that `Message` owns. A copy here is a second
    /// place for that value to disagree with itself.
    pub(crate) fn write_with_extended_rcode(
        &self,
        out: &mut Vec<u8>,
        extended_rcode: u8,
    ) -> Result<(), ProtoError> {
        out.push(0); // root owner name
        out.extend_from_slice(&RecordType::OPT.value().to_be_bytes());
        out.extend_from_slice(&self.payload_size.to_be_bytes());
        out.extend_from_slice(&self.metadata(extended_rcode).to_be_bytes());

        let rdlength =
            u16::try_from(self.options.len()).map_err(|_| ProtoError::SectionTooLong {
                section: Section::Additional,
                len: self.options.len(),
            })?;
        out.extend_from_slice(&rdlength.to_be_bytes());
        out.extend_from_slice(&self.options);
        Ok(())
    }

    /// The 32-bit word that goes where a TTL goes. The reserved bits are always
    /// written as zero.
    fn metadata(&self, extended_rcode: u8) -> u32 {
        ((extended_rcode as u32) << wire::EXTENDED_RCODE_SHIFT)
            | ((self.version as u32) << wire::VERSION_SHIFT)
            | if self.dnssec_ok { wire::DNSSEC_OK } else { 0 }
    }

    /// The largest UDP response we can send this peer.
    ///
    /// It is the smaller of what the peer advertised and what we are configured
    /// to send, and never below the floor RFC 6891 sets.
    ///
    /// Both bounds are needed.
    ///
    /// A peer that advertises less than 512 is raised to 512, not rejected. A
    /// refusal breaks a resolver over a detail that costs nothing to tolerate.
    ///
    /// A peer that advertises 65535 is capped by `server_limit`. Its willingness
    /// to receive a large datagram says nothing about whether the path carries
    /// one without fragmenting.
    pub fn effective_payload_size(&self, server_limit: u16) -> u16 {
        self.payload_size
            .min(server_limit)
            .max(Self::MIN_PAYLOAD_SIZE)
    }

    /// The options, in order, as code and value pairs.
    ///
    /// An option code we do not recognize is yielded unchanged rather than
    /// skipped or rejected (RFC 6891 section 6.1.2).
    pub fn options(&self) -> EdnsOptions<'_> {
        EdnsOptions {
            bytes: &self.options,
            pos: 0,
        }
    }

    /// The EDNS Client Subnet option, where the record carries one (RFC 7871).
    ///
    /// The first option of that code. `Some(Err)` is an option that is there and cannot be read,
    /// which RFC 7871 section 6 answers with FORMERR.
    pub fn client_subnet(&self) -> Option<Result<ClientSubnet, SubnetError>> {
        self.options()
            .find(|(code, _)| *code == CLIENT_SUBNET)
            .map(|(_, value)| ClientSubnet::parse(value))
    }

    /// The same record with `subnet` as its only EDNS Client Subnet option, or with none. Every
    /// other option is kept, in its order.
    #[must_use]
    pub fn with_client_subnet(self, subnet: Option<&ClientSubnet>) -> Edns<'static> {
        let mut options = Vec::with_capacity(self.options.len() + 20);
        for (code, value) in self.options() {
            if code == CLIENT_SUBNET {
                continue;
            }
            push_option(&mut options, code, value);
        }
        if let Some(subnet) = subnet {
            push_option(&mut options, CLIENT_SUBNET, &subnet.to_value());
        }
        Edns {
            payload_size: self.payload_size,
            version: self.version,
            dnssec_ok: self.dnssec_ok,
            options: Cow::Owned(options),
            kept: self.kept,
        }
    }

    /// The EDNS EXPIRE option, where the record carries one (RFC 7314).
    ///
    /// The first option of that code. Every length reads, and a length that is neither 0 nor 4 is
    /// [`Expire::Other`], which each caller ignores.
    pub fn expire(&self) -> Option<Expire> {
        self.options()
            .find(|(code, _)| *code == EXPIRE)
            .map(|(_, value)| Expire::from_value(value))
    }

    /// The same record with `expire` as its only EDNS EXPIRE option, last, or with none. Every
    /// other option is kept, in its order. [`Expire::Other`] writes no option, as `None` does, so a
    /// length that the RFC does not define is never written.
    #[must_use]
    pub fn with_expire(self, expire: Option<Expire>) -> Edns<'static> {
        let value = expire.and_then(Expire::to_value);
        let added = value
            .as_ref()
            .map_or(0, |value| OPTION_HEADER_LEN + value.len());
        let mut options = Vec::with_capacity(self.options.len() + added);
        for (code, value) in self.options() {
            if code == EXPIRE {
                continue;
            }
            push_option(&mut options, code, value);
        }
        if let Some(value) = value {
            push_option(&mut options, EXPIRE, &value);
        }
        Edns {
            payload_size: self.payload_size,
            version: self.version,
            dnssec_ok: self.dnssec_ok,
            options: Cow::Owned(options),
            kept: self.kept,
        }
    }

    /// The Extended DNS Errors, in their order (RFC 8914). `Err` is an option of code 15 that does
    /// not read, and the options after it still read. Each error has the kept part that
    /// [`Edns::with_extended_errors`] was given.
    pub fn extended_errors(
        &self,
    ) -> impl Iterator<Item = Result<ExtendedError<'_>, MalformedExtendedError>> {
        self.options()
            .filter(|(code, _)| *code == EXTENDED_ERROR)
            .enumerate()
            .map(|(index, (_, value))| {
                let kept = self.kept.get(index).copied().unwrap_or(0);
                ExtendedError::parse(value).map(|error| error.with_kept(usize::from(kept)))
            })
    }

    /// The same record with `errors` as its only Extended DNS Errors, in this order and after
    /// every other option. Every other option is kept, in its order, so `&[]` removes the errors.
    #[must_use]
    pub fn with_extended_errors(self, errors: &[ExtendedError<'_>]) -> Edns<'static> {
        let added: usize = errors
            .iter()
            .map(|error| OPTION_HEADER_LEN + 2 + error.text().len())
            .sum();
        let mut options = Vec::with_capacity(self.options.len() + added);
        for (code, value) in self.options() {
            if code == EXTENDED_ERROR {
                continue;
            }
            push_option(&mut options, code, value);
        }
        for error in errors {
            push_option(&mut options, EXTENDED_ERROR, &error.to_value());
        }
        Edns {
            payload_size: self.payload_size,
            version: self.version,
            dnssec_ok: self.dnssec_ok,
            options: Cow::Owned(options),
            // A text is at most 65533 bytes, so its kept part fits.
            kept: errors
                .iter()
                .map(|error| u16::try_from(error.kept().len()).unwrap_or(u16::MAX))
                .collect(),
        }
    }

    /// The record that a later step of the truncating writer tries, or `None` where that step
    /// changes nothing.
    ///
    /// [`Kept::Codes`] cuts the text of each option of code 15 to its kept part, in place, so the
    /// order of the options stays. A value too short for its code has nothing to cut.
    /// [`Kept::Nothing`] removes every option of code 15. Every other option stays as it is.
    pub(crate) fn cut_extended_errors(&self, to: Kept) -> Option<Edns<'static>> {
        // Most answers that do not fit carry no error, and pay for no copy here.
        if to == Kept::Whole || !self.options().any(|(code, _)| code == EXTENDED_ERROR) {
            return None;
        }
        let mut options = Vec::with_capacity(self.options.len());
        let mut changed = false;
        let mut index = 0;
        for (code, value) in self.options() {
            if code != EXTENDED_ERROR {
                push_option(&mut options, code, value);
                continue;
            }
            let kept = usize::from(self.kept.get(index).copied().unwrap_or(0));
            index += 1;
            if to == Kept::Codes {
                // The kept part is on a character boundary of the text, so the cut value
                // is still UTF-8 after its two bytes of code.
                let end = value.len().min(2 + kept);
                changed |= end < value.len();
                push_option(&mut options, code, &value[..end]);
            } else {
                changed = true;
            }
        }
        changed.then(|| Edns {
            payload_size: self.payload_size,
            version: self.version,
            dnssec_ok: self.dnssec_ok,
            options: Cow::Owned(options),
            kept: if to == Kept::Codes {
                self.kept.clone()
            } else {
                Vec::new()
            },
        })
    }

    /// The same record with no padding option, and every other option in its order. A record
    /// carries at most one padding option (RFC 7830 section 3), so the writer removes the ones a
    /// message arrived with before it pads. Public, because a removal cannot give a wrong length.
    pub fn without_padding(&self) -> Edns<'static> {
        self.with_padding_of(None)
    }

    /// The same record with one padding option of `len` zero octets, last, and every other option
    /// in its order (RFC 7830 section 3, RFC 8467 section 3). `pub(crate)`, so only the writer,
    /// which knows the final length of the message, can put one in.
    pub(crate) fn with_padding(&self, len: usize) -> Edns<'static> {
        self.with_padding_of(Some(len))
    }

    fn with_padding_of(&self, len: Option<usize>) -> Edns<'static> {
        let added = len.map_or(0, |len| OPTION_HEADER_LEN + len);
        let mut options = Vec::with_capacity(self.options.len() + added);
        for (code, value) in self.options() {
            if code == PADDING {
                continue;
            }
            push_option(&mut options, code, value);
        }
        if let Some(len) = len {
            push_option(&mut options, PADDING, &vec![0u8; len]);
        }
        Edns {
            payload_size: self.payload_size,
            version: self.version,
            dnssec_ok: self.dnssec_ok,
            options: Cow::Owned(options),
            kept: self.kept.clone(),
        }
    }

    /// Take ownership, so the record can outlive the packet it was read from.
    pub fn into_owned(self) -> Edns<'static> {
        Edns {
            payload_size: self.payload_size,
            version: self.version,
            dnssec_ok: self.dnssec_ok,
            options: Cow::Owned(self.options.into_owned()),
            kept: self.kept,
        }
    }
}

/// Iterator over an OPT record's options.
pub struct EdnsOptions<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for EdnsOptions<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        // Validated on construction, so the lengths tile the payload exactly.
        let header = self.bytes.get(self.pos..self.pos + OPTION_HEADER_LEN)?;
        let code = u16::from_be_bytes([header[0], header[1]]);
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;

        let start = self.pos + OPTION_HEADER_LEN;
        let value = self.bytes.get(start..start + len)?;
        self.pos = start + len;
        Some((code, value))
    }
}

/// Options must tile the RDATA exactly, so the iterator above never has to
/// re-check.
/// Append one option, its code and its length before its value. A value past what the length
/// field holds is cut to it, which no option this crate writes comes near.
fn push_option(options: &mut Vec<u8>, code: u16, value: &[u8]) {
    let len = u16::try_from(value.len()).unwrap_or(u16::MAX);
    options.extend_from_slice(&code.to_be_bytes());
    options.extend_from_slice(&len.to_be_bytes());
    options.extend_from_slice(&value[..usize::from(len)]);
}

fn validate_options(options: &[u8], start: usize) -> Result<(), ProtoError> {
    let mut pos = 0usize;
    while pos < options.len() {
        let header =
            options
                .get(pos..pos + OPTION_HEADER_LEN)
                .ok_or(ProtoError::MalformedEdnsOption {
                    offset: start + pos,
                })?;
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        pos = pos + OPTION_HEADER_LEN + len;
        if pos > options.len() {
            return Err(ProtoError::MalformedEdnsOption {
                offset: start + pos - len - OPTION_HEADER_LEN,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::InfoCode;

    /// The option is set, read back, replaced and removed, and the other options stay.
    #[test]
    fn a_client_subnet_is_set_and_replaced() {
        let subnet = ClientSubnet::new("192.0.2.77".parse().unwrap(), 24);
        let edns = Edns::new(1232).with_client_subnet(Some(&subnet));
        assert_eq!(edns.client_subnet(), Some(Ok(subnet)));
        let wider = ClientSubnet::new("192.0.2.77".parse().unwrap(), 16);
        let replaced = edns.with_client_subnet(Some(&wider));
        assert_eq!(replaced.client_subnet(), Some(Ok(wider)));
        assert_eq!(replaced.options().count(), 1);
        assert_eq!(replaced.with_client_subnet(None).client_subnet(), None);
    }

    /// The padding option goes last, after an ECS and an EDE option, as code 12, its length and that
    /// many zero octets. A second call replaces the first option rather than adding one.
    #[test]
    fn a_padding_option_is_written_last_as_the_rfc_draws_it() {
        let subnet = ClientSubnet::new("192.0.2.77".parse().unwrap(), 24);
        let edns = Edns::new(1232)
            .with_client_subnet(Some(&subnet))
            .with_extended_errors(&[ExtendedError::new(InfoCode::new(6))]);
        let before = option_bytes(&edns);
        let padded = edns.with_padding(3).with_padding(5);
        let mut expected = before.clone();
        expected.extend_from_slice(&[0x00, 0x0c, 0x00, 0x05, 0, 0, 0, 0, 0]);
        assert_eq!(option_bytes(&padded), expected);
        assert_eq!(option_bytes(&padded.without_padding()), before);
        assert_eq!(
            padded.extended_errors().count(),
            1,
            "the error lost its place"
        );
    }

    /// The options on the wire, as the writer puts them in RDATA.
    pub(super) fn option_bytes(edns: &Edns<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, 0).unwrap();
        out.split_off(11)
    }

    /// Every byte written by hand (RFC 8914 section 2): code 15, the length, the info code, the
    /// text.
    #[test]
    fn extended_errors_are_written_as_the_rfc_draws_them() {
        let bogus = Edns::new(1232).with_extended_errors(&[ExtendedError::new(InfoCode::new(6))]);
        assert_eq!(option_bytes(&bogus), [0x00, 0x0f, 0x00, 0x02, 0x00, 0x06]);

        let anchor = Edns::new(1232)
            .with_extended_errors(&[ExtendedError::new(InfoCode::new(33)).with_text("a.")]);
        assert_eq!(
            option_bytes(&anchor),
            [0x00, 0x0f, 0x00, 0x04, 0x00, 0x21, 0x61, 0x2e]
        );
    }

    /// The errors go after the other options, which keep their order, and `&[]` removes every
    /// option of code 15.
    #[test]
    fn extended_errors_leave_the_other_options_in_order() {
        let bytes = opt_with(&[
            0x00, 0x0a, 0x00, 0x02, 0xaa, 0xbb, // COOKIE
            0x00, 0x0f, 0x00, 0x02, 0x00, 0x03, // EDE 3
            0x00, 0x0c, 0x00, 0x00, // PADDING
        ]);
        let (edns, _, _) = Edns::parse(&bytes, 0).unwrap();
        let errors = [
            ExtendedError::new(InfoCode::new(9)),
            ExtendedError::new(InfoCode::new(33)).with_text("b."),
        ];
        let replaced = edns.with_extended_errors(&errors);
        assert_eq!(
            option_bytes(&replaced),
            [
                0x00, 0x0a, 0x00, 0x02, 0xaa, 0xbb, // COOKIE
                0x00, 0x0c, 0x00, 0x00, // PADDING
                0x00, 0x0f, 0x00, 0x02, 0x00, 0x09, // EDE 9
                0x00, 0x0f, 0x00, 0x04, 0x00, 0x21, 0x62, 0x2e, // EDE 33 "b."
            ]
        );
        let read: Vec<_> = replaced.extended_errors().collect();
        assert_eq!(read, errors.map(Ok));

        let removed = replaced.with_extended_errors(&[]);
        assert_eq!(
            option_bytes(&removed),
            [
                0x00, 0x0a, 0x00, 0x02, 0xaa, 0xbb, // COOKIE
                0x00, 0x0c, 0x00, 0x00, // PADDING
            ]
        );
        assert_eq!(removed.extended_errors().count(), 0);
    }

    /// The kept part of each error comes back out of the record, because the truncating writer cuts
    /// each text to it. Another option set later leaves it alone, and a record read from the wire
    /// keeps nothing.
    #[test]
    fn the_kept_part_of_each_error_survives_the_record() {
        let errors = [
            ExtendedError::new(InfoCode::new(33))
                .with_text("a.example. until 2026-10-01")
                .with_kept(10),
            ExtendedError::new(InfoCode::new(6)).with_text("work limit"),
            ExtendedError::new(InfoCode::new(33))
                .with_text("b.example.")
                .with_kept(1000),
        ];
        let subnet = ClientSubnet::new("192.0.2.77".parse().unwrap(), 24);
        let edns = Edns::new(1232)
            .with_extended_errors(&errors)
            .with_client_subnet(Some(&subnet))
            .into_owned();
        let kept: Vec<_> = edns
            .extended_errors()
            .map(|error| error.unwrap().kept().to_owned())
            .collect();
        assert_eq!(kept, ["a.example.", "", "b.example."]);

        let bytes = opt_with(&option_bytes(&edns));
        let (read, _, _) = Edns::parse(&bytes, 0).unwrap();
        assert!(
            read.extended_errors()
                .all(|error| error.unwrap().kept().is_empty())
        );
    }

    /// RFC 8914 section 3: a receiver accepts the option in any message. A bad option of code 15
    /// is an `Err` for that option alone, and the options after it still read.
    #[test]
    fn a_malformed_extended_error_leaves_the_record_readable() {
        let bytes = opt_with(&[
            0x00, 0x0f, 0x00, 0x01, 0x00, // one byte, shorter than a code
            0x00, 0x0f, 0x00, 0x04, 0x00, 0x06, 0xff, 0xfe, // text that is not UTF-8
            0x00, 0x0f, 0x00, 0x02, 0x00, 0x12, // EDE 18
        ]);
        let (edns, _, _) = Edns::parse(&bytes, 0).unwrap();
        let read: Vec<_> = edns.extended_errors().collect();
        assert_eq!(
            read,
            [
                Err(MalformedExtendedError::TooShort),
                Err(MalformedExtendedError::TextNotUtf8),
                Ok(ExtendedError::new(InfoCode::new(18))),
            ]
        );
    }

    /// The same bad option inside a whole message: the message reads, and only the errors of
    /// its OPT record say what is wrong.
    #[test]
    fn a_malformed_extended_error_leaves_the_message_readable() {
        let mut bytes = vec![
            0x12, 0x34, 0x81, 0x80, // ID, a response with RD and RA
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // one additional record
        ];
        bytes.extend_from_slice(&opt_with(&[0x00, 0x0f, 0x00, 0x01, 0x00]));
        let message = crate::Message::parse(&bytes).unwrap();
        let edns = message.edns.unwrap();
        let read: Vec<_> = edns.extended_errors().collect();
        assert_eq!(read, [Err(MalformedExtendedError::TooShort)]);
    }

    /// An OPT record with `options` as its RDATA.
    pub(super) fn opt_with(options: &[u8]) -> Vec<u8> {
        let mut bytes = OPT.to_vec();
        bytes[9..11].copy_from_slice(&u16::try_from(options.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(options);
        bytes
    }

    /// A real OPT record as `dig` sends it: root name, type 41, payload size
    /// 4096, no flags, no options. Every byte written by hand.
    const OPT: &[u8] = &[
        0x00, // root name
        0x00, 0x29, // TYPE 41
        0x10, 0x00, // CLASS: payload size 4096
        0x00, 0x00, 0x00, 0x00, // extended rcode 0, version 0, DO clear
        0x00, 0x00, // RDLENGTH 0
    ];

    #[test]
    fn the_type_number_is_forty_one() {
        assert_eq!(RecordType::OPT.value(), 41);
        assert_eq!(&OPT[1..3], &[0x00, 0x29]);
    }

    #[test]
    fn parses_a_real_opt_record() {
        let (edns, extended_rcode, end) = Edns::parse(OPT, 0).unwrap();
        assert_eq!(edns.payload_size, 4096);
        assert_eq!(edns.version, 0);
        assert!(!edns.dnssec_ok);
        assert_eq!(extended_rcode, 0);
        assert_eq!(edns.options().count(), 0);
        assert_eq!(end, OPT.len());
    }

    /// `options` became a `Cow` so an OPT record can outlive the packet. The
    /// common case must still borrow: allocating for every OPT record would pay
    /// the ownership cost on every query, including the ones that never leave
    /// the buffer they arrived in.
    #[test]
    fn parsed_options_borrow_the_packet() {
        let mut message = vec![0u8; 0];
        message.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0x00]);
        let options: &[u8] = &[0x00, 0x0A, 0x00, 0x02, 0xAB, 0xCD];
        message.extend_from_slice(&(options.len() as u16).to_be_bytes());
        message.extend_from_slice(options);

        let (edns, _, _) = Edns::parse(&message, 0).expect("a valid OPT record");
        assert!(
            matches!(edns.options, Cow::Borrowed(_)),
            "the common case must not allocate"
        );
    }

    /// And taking ownership keeps every field, not only the option bytes.
    #[test]
    fn owning_an_opt_record_keeps_every_field() {
        let mut message = vec![0u8; 0];
        message.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0x00]);
        let options: &[u8] = &[0x00, 0x0A, 0x00, 0x02, 0xAB, 0xCD];
        message.extend_from_slice(&(options.len() as u16).to_be_bytes());
        message.extend_from_slice(options);

        let (parsed, _, _) = Edns::parse(&message, 0).expect("a valid OPT record");
        assert_eq!(parsed.clone().into_owned(), parsed, "conversion lost data");

        let owned = {
            let packet = message.clone();
            let (edns, _, _) = Edns::parse(&packet, 0).expect("a valid OPT record");
            edns.into_owned()
        };
        assert_eq!(owned.payload_size, 1232);
        assert_eq!(owned.version, 0);
        assert!(owned.dnssec_ok);
        let seen: Vec<(u16, Vec<u8>)> = owned
            .options()
            .map(|(code, value)| (code, value.to_vec()))
            .collect();
        assert_eq!(seen, vec![(10u16, vec![0xAB, 0xCD])]);
    }

    #[test]
    fn write_reproduces_the_input_bytes() {
        let (edns, extended_rcode, _) = Edns::parse(OPT, 0).unwrap();
        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, extended_rcode)
            .unwrap();
        assert_eq!(out, OPT);
    }

    /// The metadata word packs three fields plus reserved bits. Anchored by hand
    /// so a wrong shift cannot pass.
    #[test]
    fn the_metadata_word_packs_the_documented_bits() {
        let mut bytes = OPT.to_vec();
        // extended rcode 0xAB, version 0x01, DO set.
        bytes[5] = 0xAB;
        bytes[6] = 0x01;
        bytes[7] = 0x80;
        bytes[8] = 0x00;

        let (edns, extended_rcode, _) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(extended_rcode, 0xAB);
        assert_eq!(edns.version, 1);
        assert!(edns.dnssec_ok);

        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, extended_rcode)
            .unwrap();
        assert_eq!(&out[5..9], &[0xAB, 0x01, 0x80, 0x00]);
    }

    #[test]
    fn reserved_bits_are_written_as_zero() {
        let mut bytes = OPT.to_vec();
        bytes[7] = 0xFF; // DO plus reserved
        bytes[8] = 0xFF; // all reserved

        let (edns, extended_rcode, _) = Edns::parse(&bytes, 0).unwrap();
        assert!(edns.dnssec_ok);

        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, extended_rcode)
            .unwrap();
        assert_eq!(&out[7..9], &[0x80, 0x00], "only DO survives");
    }

    #[test]
    fn parses_options() {
        let mut bytes = OPT.to_vec();
        let options: &[u8] = &[
            0x00, 0x0A, 0x00, 0x02, 0xAA, 0xBB, // COOKIE, 2 bytes
            0x00, 0x0C, 0x00, 0x00, // PADDING, empty
        ];
        bytes[9] = 0x00;
        bytes[10] = options.len() as u8;
        bytes.extend_from_slice(options);

        let (edns, _, end) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(end, bytes.len());
        assert_eq!(
            edns.options().collect::<Vec<_>>(),
            vec![(10u16, &[0xAA, 0xBB][..]), (12u16, &[][..])]
        );
    }

    #[test]
    fn an_unknown_option_code_is_kept_rather_than_rejected() {
        let mut bytes = OPT.to_vec();
        let options: &[u8] = &[0xFF, 0xFE, 0x00, 0x01, 0x42];
        bytes[10] = options.len() as u8;
        bytes.extend_from_slice(options);

        let (edns, extended_rcode, _) = Edns::parse(&bytes, 0).unwrap();
        assert_eq!(
            edns.options().collect::<Vec<_>>(),
            vec![(0xFFFEu16, &[0x42][..])]
        );

        let mut out = Vec::new();
        edns.write_with_extended_rcode(&mut out, extended_rcode)
            .unwrap();
        assert_eq!(out, bytes, "an unknown option round-trips byte for byte");
    }

    #[test]
    fn rejects_an_option_that_overruns_its_rdata() {
        let mut bytes = OPT.to_vec();
        // Claims 10 bytes of value but supplies 1.
        let options: &[u8] = &[0x00, 0x0A, 0x00, 0x0A, 0x42];
        bytes[10] = options.len() as u8;
        bytes.extend_from_slice(options);

        assert!(matches!(
            Edns::parse(&bytes, 0).unwrap_err(),
            ProtoError::MalformedEdnsOption { .. }
        ));
    }

    #[test]
    fn rejects_a_truncated_option_header() {
        let mut bytes = OPT.to_vec();
        let options: &[u8] = &[0x00, 0x0A, 0x00]; // three bytes, needs four
        bytes[10] = options.len() as u8;
        bytes.extend_from_slice(options);

        assert!(matches!(
            Edns::parse(&bytes, 0).unwrap_err(),
            ProtoError::MalformedEdnsOption { .. }
        ));
    }

    /// RFC 6891 section 6.1.2: the owner name of an OPT record is the root and
    /// nothing else.
    #[test]
    fn rejects_an_owner_name_that_is_not_the_root() {
        let mut bytes = b"\x03com\x00".to_vec();
        bytes.extend_from_slice(&OPT[1..]);

        assert_eq!(
            Edns::parse(&bytes, 0).unwrap_err(),
            ProtoError::OptOwnerNameNotRoot { offset: 0 }
        );
    }

    #[test]
    fn rejects_a_truncated_record() {
        for len in 0..OPT.len() {
            assert!(Edns::parse(&OPT[..len], 0).is_err(), "length {len}");
        }
    }

    #[test]
    fn a_new_record_advertises_the_flag_day_default() {
        let edns = Edns::new(Edns::DEFAULT_PAYLOAD_SIZE);
        assert_eq!(edns.payload_size, 1232);
        assert_eq!(edns.version, 0);
        assert!(!edns.dnssec_ok);
        assert_eq!(edns.options().count(), 0);
    }

    /// The size we can send is bounded on both sides. It is never below the floor
    /// the RFC sets, and never above what we are configured to emit.
    #[test]
    fn the_effective_size_is_bounded_at_both_ends() {
        const LIMIT: u16 = 1232;

        // Below the floor is raised, not rejected.
        assert_eq!(Edns::new(0).effective_payload_size(LIMIT), 512);
        assert_eq!(Edns::new(511).effective_payload_size(LIMIT), 512);

        // In range, the peer's number wins.
        assert_eq!(Edns::new(512).effective_payload_size(LIMIT), 512);
        assert_eq!(Edns::new(1000).effective_payload_size(LIMIT), 1000);

        // Above our configured limit, ours wins: a peer's willingness to receive
        // a large datagram says nothing about the path carrying one.
        assert_eq!(Edns::new(4096).effective_payload_size(LIMIT), LIMIT);
        assert_eq!(Edns::new(u16::MAX).effective_payload_size(LIMIT), LIMIT);

        // A server limit below the floor still cannot push us under it.
        assert_eq!(Edns::new(4096).effective_payload_size(0), 512);
    }

    /// RFC 6891 section 6.1.2 says NAME MUST be 0: the root written as a single
    /// zero byte. A compression pointer aimed at some earlier root byte is
    /// semantically the root, so a check that parsed the name and asked
    /// `is_root()` accepted it. The byte itself is what the spec constrains.
    #[test]
    fn rejects_a_compressed_owner_name_even_when_it_resolves_to_the_root() {
        // A root byte at offset 0 gives the pointer something to aim at. The OPT
        // record then uses that pointer as its owner name, not a literal zero.
        let mut bytes = vec![0x00];
        let opt_at = bytes.len();
        bytes.extend_from_slice(&[0xC0, 0x00]); // pointer to offset 0
        bytes.extend_from_slice(&RecordType::OPT.value().to_be_bytes());
        bytes.extend_from_slice(&1232u16.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());

        assert_eq!(
            Edns::parse(&bytes, opt_at).unwrap_err(),
            ProtoError::OptOwnerNameNotRoot { offset: opt_at }
        );
    }

    #[test]
    fn never_panics_on_arbitrary_input() {
        let corpus: &[&[u8]] = &[
            b"",
            b"\x00",
            OPT,
            &[
                0x00, 0x00, 0x29, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            ],
            &[0xFF; 32],
        ];
        for bytes in corpus {
            for start in 0..=bytes.len() {
                let _ = Edns::parse(bytes, start);
            }
        }
    }
}
