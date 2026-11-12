//! The master file text of record data (RFC 1035 section 5.1), read one word at a time.
//!
//! A zone file holds each record as words: the owner, the lifetime, the class, the type, and then
//! the words of the data. The tokenizer of `zone` cuts a file into words, and this module reads the
//! words of the data into an [`RData`]. The writer is the [`Display`](core::fmt::Display) of
//! [`RData`], so the reader and the writer of one type sit in one crate, beside its wire codec
//! (`docs/00-project/02-decisions.md`, ADR-066).
//!
//! Nothing here knows a line number. The caller has it, and it adds it to the [`TextError`] that
//! comes back, as it does for [`Name::from_text`].

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{
    Algorithm, Apl, AplItem, Caa, Dhcid, DigestType, Ds, Hinfo, Name, Naptr, RData, RecordType, Rp,
    ServiceBinding, Soa, Sshfp, SvcbError, Tlsa, TxtData, Uri,
};

/// The longest presentation text of a name: 255 octets, each written as `\DDD` at most.
///
/// A word past this cannot be a name, so the reader refuses it before it copies the word.
const MAX_NAME_TEXT: usize = 4 * 255;

/// One word of a master file, with the quoting it arrived under.
///
/// The text keeps its backslashes. What an escape means depends on where the word is used: a name
/// reads them as [`Name::from_text`] does, and a character string reads them as bytes. Decoding
/// them while the file is cut into words would take that choice away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    text: String,
    quoted: bool,
    paired: bool,
}

impl Word {
    /// A word, and whether it stood inside quotes.
    pub fn new(text: impl Into<String>, quoted: bool) -> Self {
        Self {
            text: text.into(),
            quoted,
            paired: false,
        }
    }

    /// A bare `key=` and the quoted value right after it, with no space between, such as
    /// `alpn="h3,h2"`. The text is the key, the `=` and the value without its quotes.
    ///
    /// RFC 9460 Appendix A writes a parameter of SVCB and HTTPS this way. A word of any other
    /// place is refused, as two words with no space between them.
    pub fn new_paired(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            quoted: false,
            paired: true,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn quoted(&self) -> bool {
        self.quoted
    }

    /// Whether the word is a key and a quoted value, as [`Word::new_paired`] builds it.
    pub fn paired(&self) -> bool {
        self.paired
    }
}

/// Why the words of a record do not read as its data.
///
/// A detail enum with no line number in it. The caller knows the line, and it adds it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TextError {
    /// A quoted word where a name, a number or an address belongs. Quoting is for character
    /// strings, and a quoted name hides whether its dots separate labels.
    #[error("a quoted word belongs to a TXT record, not to a name or a number")]
    QuotedWord,
    /// Text that is not a domain name, or a character string with a broken escape.
    #[error("{text} is not a domain name")]
    BadName { text: String },
    /// Text that is not an address of the record's own kind.
    #[error("{word} is not an address of that kind")]
    BadAddress { word: String },
    /// Text that is not one of the numbers that the record carries.
    #[error("{word} is not a number")]
    BadNumber { word: String },
    /// Text that is not a lifetime: seconds, or numbers with the units `w`, `d`, `h`, `m` and `s`.
    #[error("{word} is not a lifetime: write seconds, or units such as 1h30m")]
    BadLifetime { word: String },
    /// Text that is not a DNSSEC algorithm, as a number or as a mnemonic.
    #[error("{word} is not a DNSSEC algorithm")]
    BadAlgorithm { word: String },
    /// Text that is not bytes in hex: a character that is not a hex digit, or an odd count of them.
    #[error("{word} is not bytes in hex")]
    BadHex { word: String },
    /// Fewer words than the type needs.
    #[error("a {rtype} record needs more words")]
    MissingWords { rtype: RecordType },
    /// More words than the type takes.
    #[error("a {rtype} record takes fewer words")]
    ExtraWords { rtype: RecordType },
    /// A character string over 255 bytes, which no record can carry.
    #[error("a string of {bytes} bytes passes the {limit} one holds")]
    StringTooLong { bytes: usize, limit: usize },
    /// A TXT record with no strings at all.
    #[error("a TXT record carries at least one string")]
    NoStrings,
    /// Data that no record can carry, because its length is two bytes on the wire.
    #[error("a record of {bytes} bytes passes the {limit} one holds")]
    RdataTooLong { bytes: usize, limit: usize },
    /// A type that has no text form in this build.
    #[error("{rtype} has no text form that this build reads")]
    NoTextForm { rtype: RecordType },
    /// Text that is not strict base64: whole groups of four, padding at the end alone, and the
    /// bits it pads zero.
    #[error("{word} is not bytes in base64")]
    BadBase64 { word: String },
    /// A word of an APL record that is not `[!]family:address/prefix`, with family 1 or 2 and an
    /// address of that family.
    #[error("{word} is not an APL item, which reads [!]family:address/prefix")]
    BadAplItem { word: String },
    /// A record that breaks a rule of its type, in either form.
    #[error("a {rtype} record breaks a rule of its type: {rule}")]
    BreaksRule {
        rtype: RecordType,
        rule: &'static str,
    },
    /// The generic form of RFC 3597 section 5 with a length that is not the count of its bytes.
    #[error("the generic form declares {declared} bytes and holds {found}")]
    GenericLength { declared: usize, found: usize },
    /// The generic form of a type that this build reads, holding bytes that are not the wire form
    /// of that type: a field out of shape, a compressed name, or data that stays opaque.
    #[error("the generic form holds no {rtype} record: {problem}")]
    NotItsType { rtype: RecordType, problem: String },
    /// A key and a quoted value with no space between, such as `a="b"`, where the record does not
    /// take a parameter of SVCB or HTTPS. See [`Word::new_paired`].
    #[error("two words have no space between them")]
    PairedWord,
    /// A word of an SVCB or HTTPS record that is not a parameter of RFC 9460 section 2.1: a key
    /// that is none, or a value that does not have the format of its key.
    #[error("{word} is not a parameter of SVCB or HTTPS: {problem}")]
    BadParam { word: String, problem: &'static str },
    /// Parameters that each read, and that break a rule of RFC 9460 together, such as a key twice
    /// or a `mandatory` key that the record does not hold.
    #[error("a {rtype} record breaks RFC 9460: {error}")]
    Binding { rtype: RecordType, error: SvcbError },
}

impl RData<'_> {
    /// Read the data of one record from the words after its type.
    ///
    /// `origin` completes a relative name, and `@` stands for it. A, AAAA, NS, CNAME, PTR, SOA
    /// and TXT read here, which phase 04 holds in a zone, and DNAME, DS, DHCID, MX, SRV, HINFO, RP,
    /// NAPTR, APL, CAA, TLSA, SSHFP, SVCB, HTTPS and URI, which a zone of phase 09 holds. Another
    /// type is [`TextError::NoTextForm`].
    ///
    /// Every type reads from the generic form of RFC 3597 section 5 as well: `\# <length> <hex>`.
    /// The bytes go through the wire codec of the type, so `TYPE5 \# ...` is a CNAME and is held
    /// to the rules of one (ADR-066). A type that this build does not know stays opaque.
    pub fn from_text(
        rtype: RecordType,
        words: &[Word],
        origin: &Name<'_>,
    ) -> Result<RData<'static>, TextError> {
        // A key and a quoted value are one word in the data of SVCB and HTTPS alone (RFC 9460
        // Appendix A).
        let service = matches!(rtype, RecordType::SVCB | RecordType::HTTPS);
        if !service && words.iter().any(Word::paired) {
            return Err(TextError::PairedWord);
        }
        let rdata = match words.split_first() {
            Some((first, rest)) if !first.quoted && first.text == "\\#" => generic(rtype, rest)?,
            _ => Self::from_words(rtype, words, origin)?,
        };
        // The rules of the type hold in both forms, so the generic form cannot step around one
        // (ADR-066).
        match rules_broken(&rdata) {
            Some(rule) => Err(TextError::BreaksRule { rtype, rule }),
            None => Ok(rdata),
        }
    }

    /// The text form of the data, before the rules of its type.
    fn from_words(
        rtype: RecordType,
        words: &[Word],
        origin: &Name<'_>,
    ) -> Result<RData<'static>, TextError> {
        let count = |wanted: usize| -> Result<(), TextError> {
            match words.len() {
                len if len < wanted => Err(TextError::MissingWords { rtype }),
                len if len > wanted => Err(TextError::ExtraWords { rtype }),
                _ => Ok(()),
            }
        };
        let word = |at: usize| -> Result<&Word, TextError> {
            words.get(at).ok_or(TextError::MissingWords { rtype })
        };

        match rtype {
            RecordType::A => {
                count(1)?;
                let word = word(0)?;
                let address: Ipv4Addr =
                    plain(word)?.parse().map_err(|_| TextError::BadAddress {
                        word: preview(&word.text),
                    })?;
                Ok(RData::A(address))
            }
            RecordType::AAAA => {
                count(1)?;
                let word = word(0)?;
                let address: Ipv6Addr =
                    plain(word)?.parse().map_err(|_| TextError::BadAddress {
                        word: preview(&word.text),
                    })?;
                Ok(RData::Aaaa(address))
            }
            RecordType::NS => {
                count(1)?;
                Ok(RData::Ns(name_of(word(0)?, origin)?))
            }
            RecordType::CNAME => {
                count(1)?;
                Ok(RData::Cname(name_of(word(0)?, origin)?))
            }
            RecordType::PTR => {
                count(1)?;
                Ok(RData::Ptr(name_of(word(0)?, origin)?))
            }
            RecordType::DNAME => {
                count(1)?;
                Ok(RData::Dname(name_of(word(0)?, origin)?))
            }
            // A preference and a host (RFC 1035 section 3.3.9). The host `.` with preference 0 is
            // the null MX of RFC 7505, which a zone holds alone at its name.
            RecordType::MX => {
                count(2)?;
                Ok(RData::Mx {
                    preference: small_number_of::<u16>(word(0)?)?,
                    exchange: name_of(word(1)?, origin)?,
                })
            }
            // A priority, a weight, a port and a target (RFC 2782). The target `.` says that the
            // service is not offered at this name.
            RecordType::SRV => {
                count(4)?;
                Ok(RData::Srv {
                    priority: small_number_of::<u16>(word(0)?)?,
                    weight: small_number_of::<u16>(word(1)?)?,
                    port: small_number_of::<u16>(word(2)?)?,
                    target: name_of(word(3)?, origin)?,
                })
            }
            RecordType::DS => {
                // The key tag, the algorithm and the digest type, then the digest in hex, which
                // RFC 4034 section 5.3 lets a file split across words. Any digest reads, an empty
                // one too, so each DS that the wire form carries reads back from the text that
                // `Display` writes. A zone refuses a digest of the wrong length for its type.
                let key_tag = small_number_of::<u16>(word(0)?)?;
                let algorithm = algorithm_of(word(1)?)?;
                let digest_type = DigestType::new(small_number_of::<u8>(word(2)?)?);
                let digest = hex_of(words.get(3..).unwrap_or_default(), DS_FIELDS)?;
                Ok(RData::Ds(Ds::new(key_tag, algorithm, digest_type, digest)))
            }
            RecordType::SOA => {
                count(7)?;
                Ok(RData::Soa(Soa {
                    mname: name_of(word(0)?, origin)?,
                    rname: name_of(word(1)?, origin)?,
                    // The serial is a number. The four timers are lifetimes, so they read the
                    // units that BIND and Knot write, `( 2024010101 1d 2h 4w 1h )`.
                    serial: number_of(word(2)?)?,
                    refresh: seconds_of(word(3)?)?,
                    retry: seconds_of(word(4)?)?,
                    expire: seconds_of(word(5)?)?,
                    minimum: seconds_of(word(6)?)?,
                }))
            }
            RecordType::TXT => {
                if words.is_empty() {
                    return Err(TextError::NoStrings);
                }
                let mut bytes = Vec::new();
                for word in words {
                    let string = string_of(word)?;
                    // The length prefix is what makes it a character string, and `string_of`
                    // keeps the prefix in one byte.
                    bytes.push(u8::try_from(string.len()).map_err(|_| {
                        TextError::StringTooLong {
                            bytes: string.len(),
                            limit: RData::MAX_STRING,
                        }
                    })?);
                    bytes.extend_from_slice(&string);
                    // Checked inside the loop, so a line with thousands of strings on it stops at
                    // the limit rather than building the whole payload first.
                    if bytes.len() > RData::MAX_LEN {
                        return Err(TextError::RdataTooLong {
                            bytes: bytes.len(),
                            limit: RData::MAX_LEN,
                        });
                    }
                }
                let txt = TxtData::new(&bytes).ok_or(TextError::NoStrings)?;
                Ok(RData::Txt(txt.into_owned()))
            }
            // Two character strings, quoted or bare (RFC 1035 section 3.3.2).
            RecordType::HINFO => {
                count(2)?;
                let (cpu, os) = (string_of(word(0)?)?, string_of(word(1)?)?);
                let longest = cpu.len().max(os.len());
                Hinfo::new(cpu, os)
                    .map(RData::Hinfo)
                    .ok_or(TextError::StringTooLong {
                        bytes: longest,
                        limit: RData::MAX_STRING,
                    })
            }
            // Two names, the mailbox and the name of the TXT records (RFC 1183 section 2.2).
            RecordType::RP => {
                count(2)?;
                Ok(RData::Rp(Rp {
                    mailbox: name_of(word(0)?, origin)?,
                    text: name_of(word(1)?, origin)?,
                }))
            }
            // Two numbers, three strings and the replacement (RFC 3403 section 4.1).
            RecordType::NAPTR => {
                count(6)?;
                let strings = [
                    string_of(word(2)?)?,
                    string_of(word(3)?)?,
                    string_of(word(4)?)?,
                ];
                let longest = strings.iter().map(Vec::len).max().unwrap_or_default();
                let [flags, services, regexp] = strings;
                Naptr::new(
                    small_number_of::<u16>(word(0)?)?,
                    small_number_of::<u16>(word(1)?)?,
                    flags,
                    services,
                    regexp,
                    name_of(word(5)?, origin)?,
                )
                .map(RData::Naptr)
                .ok_or(TextError::StringTooLong {
                    bytes: longest,
                    limit: RData::MAX_STRING,
                })
            }
            // Zero or more items of `[!]family:address/prefix` (RFC 3123 section 5).
            RecordType::APL => {
                let items = words
                    .iter()
                    .map(apl_item_of)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(RData::Apl(Apl::new(items)))
            }
            // The usage, the selector and the matching type, each a number or a name of RFC 7218,
            // then the data in hex, which RFC 6698 section 2.2 lets a file split across words.
            RecordType::TLSA => {
                let number = |at: usize, names: &[(&str, u8)]| -> Result<u8, TextError> {
                    let word = word(at)?;
                    let text = plain(word)?;
                    match names
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case(text))
                    {
                        Some((_, value)) => Ok(*value),
                        None => small_number_of::<u8>(word),
                    }
                };
                let usage = number(0, &crate::catalog::TLSA_USAGES)?;
                let selector = number(1, &crate::catalog::TLSA_SELECTORS)?;
                let matching = number(2, &crate::catalog::TLSA_MATCHING)?;
                let data = hex_of(words.get(3..).unwrap_or_default(), 3)?;
                Ok(RData::Tlsa(Tlsa::new(usage, selector, matching, data)))
            }
            // The algorithm and the fingerprint type as numbers, then the fingerprint in hex, which
            // can stand in several words as the hex of TLSA does.
            // The priority, the target, and the parameters in any order (RFC 9460 section 2.1).
            RecordType::SVCB => ServiceBinding::from_words(rtype, words, origin).map(RData::Svcb),
            RecordType::HTTPS => ServiceBinding::from_words(rtype, words, origin).map(RData::Https),
            RecordType::SSHFP => {
                let algorithm = small_number_of::<u8>(word(0)?)?;
                let fingerprint_type = small_number_of::<u8>(word(1)?)?;
                let fingerprint = hex_of(words.get(2..).unwrap_or_default(), 2)?;
                Ok(RData::Sshfp(Sshfp::new(
                    algorithm,
                    fingerprint_type,
                    fingerprint,
                )))
            }
            // The flags, the tag and the value, which is one word, quoted or not, of any length the
            // record holds (RFC 8659 section 4.1.1).
            // The priority, the weight, and the target, which RFC 7553 section 4.4 writes in quotes.
            // A bare target reads too, beyond the RFC, as the value of CAA does. It has no limit of
            // 255 octets.
            RecordType::URI => {
                count(3)?;
                let priority = small_number_of::<u16>(word(0)?)?;
                let weight = small_number_of::<u16>(word(1)?)?;
                let target = bytes_of(word(2)?, RData::MAX_LEN - 4)?;
                Ok(RData::Uri(Uri::new(priority, weight, target)))
            }
            RecordType::CAA => {
                count(3)?;
                let flags = small_number_of::<u8>(word(0)?)?;
                // The canonical presentation of a tag is lower case (section 4.1.1), and a tag
                // matches in any case, so the stored tag is lower case.
                let tag = plain(word(1)?)?.to_ascii_lowercase().into_bytes();
                if tag.len() > RData::MAX_STRING {
                    return Err(TextError::StringTooLong {
                        bytes: tag.len(),
                        limit: RData::MAX_STRING,
                    });
                }
                let value = bytes_of(word(2)?, RData::MAX_LEN - 2 - tag.len())?;
                let bytes = tag.len();
                Caa::new(flags, tag, value)
                    .map(RData::Caa)
                    .ok_or(TextError::StringTooLong {
                        bytes,
                        limit: RData::MAX_STRING,
                    })
            }
            RecordType::DHCID => {
                // The data in base64, which RFC 4701 section 3.2 lets a file split across words,
                // and which BIND writes as one. The words are joined before the base64 is read, so
                // a split anywhere reads the same.
                if words.is_empty() {
                    return Err(TextError::MissingWords { rtype });
                }
                let mut text = String::new();
                for word in words {
                    text.push_str(plain(word)?);
                    // Four characters of base64 hold three bytes. Checked inside the loop, so a
                    // line of many words stops at the limit rather than joining all of them.
                    if text.len() / 4 * 3 > RData::MAX_LEN {
                        return Err(TextError::RdataTooLong {
                            bytes: text.len() / 4 * 3,
                            limit: RData::MAX_LEN,
                        });
                    }
                }
                let data = crate::base64::read(&text).ok_or_else(|| TextError::BadBase64 {
                    word: preview(&text),
                })?;
                Ok(RData::Dhcid(Dhcid::new(data)))
            }
            other => Err(TextError::NoTextForm { rtype: other }),
        }
    }
}

/// One item of an APL record: `[!]family:address/prefix`. The address part is the address with its
/// trailing zero octets left out, as RFC 3123 section 4.1 asks of a sender. The prefix and the bits
/// past it are the rules of the type, which [`rules_broken`] holds.
fn apl_item_of(word: &Word) -> Result<AplItem, TextError> {
    let text = plain(word)?;
    let bad = || TextError::BadAplItem {
        word: preview(text),
    };
    let (negated, rest) = match text.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (family, rest) = rest.split_once(':').ok_or_else(bad)?;
    let (address, prefix) = rest.rsplit_once('/').ok_or_else(bad)?;
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(family) || !digits(prefix) {
        return Err(bad());
    }
    let family: u16 = family.parse().map_err(|_| bad())?;
    let prefix: u8 = prefix.parse().map_err(|_| bad())?;
    let mut octets = match family {
        AplItem::IPV4 => address
            .parse::<Ipv4Addr>()
            .map_err(|_| bad())?
            .octets()
            .to_vec(),
        AplItem::IPV6 => address
            .parse::<Ipv6Addr>()
            .map_err(|_| bad())?
            .octets()
            .to_vec(),
        _ => return Err(bad()),
    };
    while octets.last() == Some(&0) {
        octets.pop();
    }
    AplItem::new(family, prefix, negated, octets).ok_or_else(bad)
}

/// The rule of its type that `rdata` breaks, or `None`. The wire form carries such a record, and a
/// zone refuses it in either text form.
pub(crate) fn rules_broken(rdata: &RData<'_>) -> Option<&'static str> {
    match rdata {
        RData::Naptr(naptr) => naptr.rule_broken(),
        RData::Apl(apl) => apl.rule_broken(),
        RData::Caa(caa) => caa.rule_broken(),
        RData::Tlsa(tlsa) => tlsa.rule_broken(),
        RData::Sshfp(sshfp) => sshfp.rule_broken(),
        RData::Svcb(binding) | RData::Https(binding) => binding.rule_broken(),
        RData::Uri(uri) => uri.rule_broken(),
        _ => None,
    }
}

/// The data of a record in the generic form of RFC 3597 section 5: the length in decimal, then the
/// bytes in hex across any number of words. `\# 0` is empty data.
///
/// The bytes are the wire form of the record, so they go through the wire reader with nothing
/// before them, and with no way back to opaque data. Three things refuse them:
///
/// - A field out of the shape of the type, which the wire codec refuses.
/// - A compressed name. RFC 3597 section 5 holds the data in its uncompressed form, and a pointer
///   in a text file aims at no message. The bytes must be what the record writes back.
/// - Data that stays opaque for a type with a variant, such as a DNAME that is not one name.
///   Such data does not obey the type, and ADR-066 holds the generic form to the rules of the type.
fn generic(rtype: RecordType, words: &[Word]) -> Result<RData<'static>, TextError> {
    let (length, hex) = words
        .split_first()
        .ok_or(TextError::MissingWords { rtype })?;
    let declared = usize::try_from(number_of(length)?).unwrap_or(usize::MAX);
    if declared > RData::MAX_LEN {
        return Err(TextError::RdataTooLong {
            bytes: declared,
            limit: RData::MAX_LEN,
        });
    }
    let bytes = hex_of(hex, 0)?;
    if bytes.len() != declared {
        return Err(TextError::GenericLength {
            declared,
            found: bytes.len(),
        });
    }
    let not_its_type = |problem: String| TextError::NotItsType { rtype, problem };
    // RFC 6895 section 3.1 keeps the types 128 to 255 for questions and for the metadata of a
    // message, TKEY and TSIG among them. None of them is the data of a record. `RData::parse`
    // takes a TSIG record, because a message carries one, so the refusal is here.
    if (128..=255).contains(&rtype.value()) {
        return Err(not_its_type(String::from(
            "the type is a question or the metadata of a message, not the data of a record",
        )));
    }
    let rdata = RData::parse_as_type(&bytes, rtype, 0..bytes.len())
        .map_err(|error| not_its_type(error.to_string()))?;
    if let RData::Unknown(_) = rdata
        && crate::rdata::is_typed(rtype)
    {
        return Err(not_its_type(String::from("the data does not read as one")));
    }
    let mut written = Vec::with_capacity(bytes.len());
    rdata.write(&mut written);
    if written != bytes {
        return Err(not_its_type(String::from(
            "a name in it is compressed, and the generic form holds every name in full",
        )));
    }
    Ok(rdata.into_owned())
}

/// How much of a word a refusal quotes.
const PREVIEW: usize = 64;

/// The start of a word for a refusal, cut at a character boundary with `...` after it.
///
/// A refusal names the word so the operator finds it. A word of any length can reach the reader,
/// and the whole of it in the message is a second copy and a line nobody reads.
pub(crate) fn preview(text: &str) -> String {
    if text.len() <= PREVIEW {
        return text.to_owned();
    }
    let mut end = PREVIEW;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// The text of a word that must not be quoted.
fn plain(word: &Word) -> Result<&str, TextError> {
    match (word.quoted, word.paired) {
        (true, _) => Err(TextError::QuotedWord),
        (_, true) => Err(TextError::PairedWord),
        (false, false) => Ok(&word.text),
    }
}

/// One of the numbers that a record carries, in decimal digits alone. `str::parse` also takes a
/// leading `+`, which no master file writes.
fn number_of(word: &Word) -> Result<u32, TextError> {
    let text = plain(word)?;
    let bad = || TextError::BadNumber {
        word: preview(text),
    };
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bad());
    }
    text.parse::<u32>().map_err(|_| bad())
}

/// The units of a lifetime that [`seconds_of`] reads, each a lowercase letter and the seconds it
/// stands for. Public because `manual/zones.md` names them, and a test of `zone` holds the page to
/// this list.
pub const LIFETIME_UNITS: [(u8, u64); 5] = [
    (b'w', 604_800),
    (b'd', 86_400),
    (b'h', 3_600),
    (b'm', 60),
    (b's', 1),
];

/// A lifetime in seconds, as a master file writes it: a number of seconds, or numbers each with a
/// unit, as BIND, Knot and the reference server write `1h30m` and `2d`
/// (`09-authoritative-zones/04-zone-files.md`). No RFC defines the units. Each of `w`, `d`, `h`, `m`
/// and `s` reads in any case, and the numbers add up in any order, as BIND reads them: `30m1h` is
/// 5400. The last number carries its unit, so `1h30` is refused, as BIND refuses it. A total past
/// `u32::MAX` is refused. A writer writes the seconds back.
pub fn seconds_of(word: &Word) -> Result<u32, TextError> {
    let text = plain(word)?;
    let bad = || TextError::BadLifetime {
        word: preview(text),
    };
    if text.is_empty() {
        return Err(bad());
    }
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse::<u32>().map_err(|_| bad());
    }
    let bytes = text.as_bytes();
    let (mut total, mut at) = (0_u64, 0_usize);
    while at < bytes.len() {
        let start = at;
        while bytes.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        let (Some(digits), Some(unit)) = (text.get(start..at), bytes.get(at)) else {
            return Err(bad());
        };
        let number: u64 = digits.parse().map_err(|_| bad())?;
        let (_, seconds) = LIFETIME_UNITS
            .iter()
            .find(|(letter, _)| *letter == unit.to_ascii_lowercase())
            .ok_or_else(bad)?;
        total = number
            .checked_mul(*seconds)
            .and_then(|span| total.checked_add(span))
            .ok_or_else(bad)?;
        at += 1;
    }
    u32::try_from(total).map_err(|_| bad())
}

/// A number that fits a field narrower than 32 bits.
pub(crate) fn small_number_of<T: TryFrom<u32>>(word: &Word) -> Result<T, TextError> {
    T::try_from(number_of(word)?).map_err(|_| TextError::BadNumber {
        word: preview(&word.text),
    })
}

/// A DNSSEC algorithm, as its number or as its mnemonic (RFC 4034 section 5.3 and appendix A.1).
fn algorithm_of(word: &Word) -> Result<Algorithm, TextError> {
    let text = plain(word)?;
    let bad = || TextError::BadAlgorithm {
        word: preview(text),
    };
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse::<u8>().map(Algorithm::new).map_err(|_| bad());
    }
    (0..=u8::MAX)
        .map(Algorithm::new)
        .find(|algorithm| {
            algorithm
                .mnemonic()
                .is_some_and(|name| name.eq_ignore_ascii_case(text))
        })
        .ok_or_else(bad)
}

/// The bytes of a DS record before its digest: the key tag, the algorithm and the digest type.
const DS_FIELDS: usize = 4;

/// Bytes written in hex across any number of words, none included. `head` counts the bytes of the
/// record data before them, so the limit holds for the whole record data. An odd count of digits
/// is refused.
fn hex_of(words: &[Word], head: usize) -> Result<Vec<u8>, TextError> {
    let limit = RData::MAX_LEN.saturating_sub(head);
    let mut digits = Vec::new();
    for word in words {
        let text = plain(word)?;
        // `from_str_radix` below also takes a `+` sign, so each digit is held to hex first.
        if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(TextError::BadHex {
                word: preview(text),
            });
        }
        digits.extend(text.bytes());
        if digits.len() / 2 > limit {
            return Err(TextError::RdataTooLong {
                bytes: head + digits.len() / 2,
                limit: RData::MAX_LEN,
            });
        }
    }
    let bad = || TextError::BadHex {
        word: preview(&String::from_utf8_lossy(&digits)),
    };
    if digits.len() % 2 == 1 {
        return Err(bad());
    }
    digits
        .chunks(2)
        .map(|pair| {
            let text = core::str::from_utf8(pair).map_err(|_| bad())?;
            u8::from_str_radix(text, 16).map_err(|_| bad())
        })
        .collect()
}

/// One name, absolute already, `@`, or made absolute with the origin.
///
/// Public because the master file reader of `zone` reads the owner of a record and the value of
/// `$ORIGIN` with the same rules as a name inside the data.
pub fn name_of(word: &Word, origin: &Name<'_>) -> Result<Name<'static>, TextError> {
    let text = plain(word)?;
    let bad = || TextError::BadName {
        text: preview(text),
    };

    if text == "@" {
        return Ok(origin.clone().into_owned());
    }
    if text.len() > MAX_NAME_TEXT {
        return Err(bad());
    }
    if absolute(text) {
        return Name::from_text(text).ok_or_else(bad);
    }
    // A relative name is the text, then the origin. The origin's own text ends in the root dot,
    // so the root origin is the one case that needs no separator.
    let joined = match origin.is_root() {
        true => format!("{text}."),
        false => format!("{text}.{origin}"),
    };
    Name::from_text(&joined).ok_or_else(bad)
}

/// True for text that already ends at the root.
///
/// An odd run of backslashes in front of the last dot escapes it, so `a\.` is one label and `a\\.`
/// is a label and the root.
fn absolute(text: &str) -> bool {
    let Some(head) = text.strip_suffix('.') else {
        return false;
    };
    let slashes = head.len() - head.trim_end_matches('\\').len();
    slashes % 2 == 0
}

/// One character string, with its escapes read as bytes.
///
/// The escapes are the ones [`Name::from_text`] reads, for the same reason: this is the other half
/// of RFC 1035 section 5.1.
fn string_of(word: &Word) -> Result<Vec<u8>, TextError> {
    bytes_of(word, RData::MAX_STRING)
}

/// The bytes of a word, quoted or not, with its escapes read, and at most `limit` of them.
pub(crate) fn bytes_of(word: &Word, limit: usize) -> Result<Vec<u8>, TextError> {
    let bad = || TextError::BadName {
        text: preview(&word.text),
    };
    let raw = word.text.as_bytes();
    // The reader still reads the whole word, so an escape that does not read is refused as before
    // and the refusal names the true length. It keeps one byte past the limit at most, so the
    // buffer stays small whatever the length of the word.
    let mut out = Vec::with_capacity(raw.len().min(limit + 1));
    let mut len = 0usize;
    let mut keep = |byte: u8| {
        len += 1;
        if out.len() <= limit {
            out.push(byte);
        }
    };
    let mut pos = 0;
    while pos < raw.len() {
        let byte = *raw.get(pos).ok_or_else(bad)?;
        if byte != b'\\' {
            keep(byte);
            pos += 1;
            continue;
        }
        let next = *raw.get(pos + 1).ok_or_else(bad)?;
        if !next.is_ascii_digit() {
            keep(next);
            pos += 2;
            continue;
        }
        let digits = raw.get(pos + 1..pos + 4).ok_or_else(bad)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        let value = digits
            .iter()
            .fold(0u16, |sum, digit| sum * 10 + u16::from(digit - b'0'));
        keep(u8::try_from(value).map_err(|_| bad())?);
        pos += 4;
    }

    if len > limit {
        return Err(TextError::StringTooLong { bytes: len, limit });
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Algorithm, Class, Dhcid, Dnskey, DnskeyFlags, Record, Ttl};

    fn origin() -> Name<'static> {
        Name::from_text("home.arpa.").unwrap()
    }

    /// Cut the text the way the tokenizer of `zone` does, for the simple lines these tests use: a
    /// space separates words, and a word in quotes keeps its spaces.
    fn words(text: &str) -> Vec<Word> {
        // The length of a quoted string up to its closing quote, past each escape.
        let quoted = |after: &str| {
            let mut end = 0;
            let bytes = after.as_bytes();
            while end < bytes.len() && bytes[end] != b'"' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            end.min(after.len())
        };
        let mut out = Vec::new();
        let mut rest = text.trim();
        while !rest.is_empty() {
            let key = rest.find(['"', ' ']).map(|at| rest.split_at(at));
            if let Some(after) = rest.strip_prefix('"') {
                let end = quoted(after);
                out.push(Word::new(&after[..end], true));
                rest = after[(end + 1).min(after.len())..].trim_start();
            } else if let Some((bare, tail)) =
                key.filter(|(bare, tail)| bare.ends_with('=') && tail.starts_with('"'))
            {
                // A bare `key=` and the quoted value right after it, as the tokenizer of `zone`
                // cuts them.
                let after = &tail[1..];
                let end = quoted(after);
                out.push(Word::new_paired(format!("{bare}{}", &after[..end])));
                rest = after[(end + 1).min(after.len())..].trim_start();
            } else {
                let end = rest.find(' ').unwrap_or(rest.len());
                out.push(Word::new(&rest[..end], false));
                rest = rest[end..].trim_start();
            }
        }
        out
    }

    fn read(rtype: RecordType, text: &str) -> RData<'static> {
        RData::from_text(rtype, &words(text), &origin()).unwrap()
    }

    /// A lifetime reads as seconds, or as numbers with units in any case that add up in any order,
    /// as BIND reads them. The last number carries its unit. A total past `u32::MAX` is refused.
    #[test]
    fn a_lifetime_reads_with_units() {
        let seconds = |text: &str| seconds_of(&Word::new(text, false));
        for (text, value) in [
            ("300", 300),
            ("0", 0),
            ("0s", 0),
            ("1h30m", 5_400),
            ("1H30M", 5_400),
            ("2d", 172_800),
            ("4w", 2_419_200),
            ("1w2d3h4m5s", 788_645),
            ("90m", 5_400),
            ("30m1h", 5_400),
            ("1h1h", 7_200),
            ("4294967295", u32::MAX),
            ("7101w3d6h28m15s", u32::MAX),
        ] {
            assert_eq!(seconds(text), Ok(value), "{text}");
        }
        for text in [
            "",
            "h",
            "1h30",
            "h1",
            "1x",
            "-1",
            "1.5h",
            "4294967296",
            "7101w3d6h28m16s",
            "99999999999999999999999w",
        ] {
            assert!(
                matches!(seconds(text), Err(TextError::BadLifetime { .. })),
                "{text}"
            );
        }
        assert_eq!(
            seconds_of(&Word::new("1h", true)),
            Err(TextError::QuotedWord)
        );
    }

    /// The four timers of a SOA read lifetimes with units, and the serial reads a number alone.
    #[test]
    fn the_timers_of_a_soa_read_units() {
        let RData::Soa(soa) = read(RecordType::SOA, "ns admin 2024010101 1d 2h 4w 1h") else {
            panic!("a SOA");
        };
        assert_eq!(
            (soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum),
            (2_024_010_101, 86_400, 7_200, 2_419_200, 3_600)
        );
        assert_eq!(
            read(RecordType::SOA, "ns admin 1 1d 2h 4w 1h").to_string(),
            "ns.home.arpa. admin.home.arpa. 1 86400 7200 2419200 3600"
        );
        assert!(matches!(
            RData::from_text(RecordType::SOA, &words("ns admin 1d 1 1 1 1"), &origin()),
            Err(TextError::BadNumber { .. })
        ));
    }

    /// Text to data, data to text, and text to data again, which must give the same data. Then the
    /// wire form of that data, which must parse back to it.
    fn round_trip(rtype: RecordType, text: &str) {
        let first = read(rtype, text);
        let written = first.to_string();
        let again = read(rtype, &written);
        assert_eq!(first, again, "{text} wrote {written}");

        let record = Record::new(origin(), Class::IN, Ttl::new(300).unwrap(), first.clone());
        let mut message = Vec::new();
        record.write(&mut message).unwrap();
        let (back, _) = Record::parse(&message, 0).unwrap();
        assert_eq!(back.rdata.into_owned(), first, "{text} through the wire");
    }

    /// The presentation forms of RFC 9460 Appendix D read into the bytes that the appendix gives,
    /// and each writes a text that reads into them again.
    #[test]
    fn the_service_bindings_of_rfc_9460_read_as_their_bytes() {
        let foo_com: &[u8] = b"\x03foo\x07example\x03com\x00";
        let foo_org: &[u8] = b"\x03foo\x07example\x03org\x00";
        let six = |text: &str| text.parse::<Ipv6Addr>().unwrap().octets().to_vec();
        let cases: [(&str, Vec<u8>); 10] = [
            ("0 foo.example.com.", [b"\x00\x00", foo_com].concat()),
            ("1 .", b"\x00\x01\x00".to_vec()),
            (
                "16 foo.example.com. port=53",
                [b"\x00\x10", foo_com, b"\x00\x03\x00\x02\x00\x35"].concat(),
            ),
            (
                "1 foo.example.com. key667=hello",
                [b"\x00\x01", foo_com, b"\x02\x9b\x00\x05hello"].concat(),
            ),
            (
                r#"1 foo.example.com. key667="hello\210qoo""#,
                [b"\x00\x01", foo_com, b"\x02\x9b\x00\x09hello\xd2qoo"].concat(),
            ),
            (
                r#"1 foo.example.com. ipv6hint="2001:db8::1,2001:db8::53:1""#,
                [
                    b"\x00\x01",
                    foo_com,
                    b"\x00\x06\x00\x20",
                    &six("2001:db8::1"),
                    &six("2001:db8::53:1"),
                ]
                .concat(),
            ),
            (
                r#"1 example.com. ipv6hint="2001:db8:122:344::192.0.2.33""#,
                [
                    &b"\x00\x01"[..],
                    b"\x07example\x03com\x00",
                    b"\x00\x06\x00\x10",
                    &six("2001:db8:122:344::192.0.2.33"),
                ]
                .concat(),
            ),
            (
                "16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1",
                [
                    b"\x00\x10",
                    foo_org,
                    b"\x00\x00\x00\x04\x00\x01\x00\x04",
                    b"\x00\x01\x00\x09\x02h2\x05h3-19",
                    b"\x00\x04\x00\x04\xc0\x00\x02\x01",
                ]
                .concat(),
            ),
            (
                r#"16 foo.example.org. alpn="f\\\\oo\\,bar,h2""#,
                [b"\x00\x10", foo_org, b"\x00\x01\x00\x0c\x08f\\oo,bar\x02h2"].concat(),
            ),
            (
                r"16 foo.example.org. alpn=f\\\092oo\092,bar,h2",
                [b"\x00\x10", foo_org, b"\x00\x01\x00\x0c\x08f\\oo,bar\x02h2"].concat(),
            ),
        ];
        for (text, bytes) in cases {
            let read = RData::from_text(RecordType::SVCB, &words(text), &Name::root()).unwrap();
            let mut out = Vec::new();
            read.write(&mut out);
            assert_eq!(out, bytes, "{text}");
            let written = read.to_string();
            let again = RData::from_text(RecordType::SVCB, &words(&written), &Name::root());
            assert_eq!(again, Ok(read), "{text} wrote {written}");
        }
    }

    /// The failure cases of RFC 9460 Appendix D.3 are refused, and so is a key that is none. The
    /// rules of the zone hold in the text form and in the generic form.
    #[test]
    fn a_service_binding_that_breaks_rfc_9460_is_refused() {
        let refused = |text: &str| {
            RData::from_text(RecordType::SVCB, &words(text), &Name::root()).unwrap_err()
        };
        let binding = |error| TextError::Binding {
            rtype: RecordType::SVCB,
            error,
        };
        assert_eq!(
            refused("1 foo.example.com. key123=abc key123=def"),
            binding(SvcbError::Twice { key: 123 })
        );
        assert_eq!(
            refused("1 foo.example.com. mandatory=key123"),
            binding(SvcbError::Unlisted { key: 123 })
        );
        assert_eq!(
            refused("1 foo.example.com. no-default-alpn port=53"),
            binding(SvcbError::NoAlpn)
        );
        assert_eq!(
            refused("1 foo.example.com. alpn"),
            binding(SvcbError::Value { key: 1 })
        );
        for text in [
            "1 foo.example.com. mandatory",
            "1 foo.example.com. port",
            "1 foo.example.com. ipv4hint",
            "1 foo.example.com. ipv6hint",
            "1 foo.example.com. no-default-alpn=abc",
            "1 foo.example.com. mandatory=mandatory",
            "1 foo.example.com. mandatory=key123,key123 key123=abc",
            "1 . ALPN=h2",
            "1 . key01=a",
            "1 . port=+53",
            "1 . ech=***",
            "1 . key1=h2",
        ] {
            assert!(
                matches!(refused(text), TextError::BadParam { .. }),
                "{text}: {:?}",
                refused(text)
            );
        }
        assert_eq!(refused(r#"1 . "alpn=h2""#), TextError::QuotedWord);
        assert_eq!(
            refused("1"),
            TextError::MissingWords {
                rtype: RecordType::SVCB
            }
        );

        let rule = |rule| TextError::BreaksRule {
            rtype: RecordType::SVCB,
            rule,
        };
        assert_eq!(
            refused("1 . key65535"),
            rule("key65535 is reserved, and names no key")
        );
        assert_eq!(
            refused(r"\# 7 000100FFFF0000"),
            rule("key65535 is reserved, and names no key")
        );
        assert_eq!(
            refused("1 . alpn=h2 dohpath=/dns-query"),
            rule("a dohpath holds the variable dns")
        );
        // Keys out of order read nowhere, so the generic form says why.
        assert!(matches!(
            refused(r"\# 16 00010000030002003500010003026832"),
            TextError::NotItsType { .. }
        ));
        // The wire form of a known key reads under its number, as RFC 9460 section 2.1 says.
        assert_eq!(
            read(RecordType::SVCB, r#"1 . key3="\000\053""#),
            read(RecordType::SVCB, "1 . port=53")
        );
        // A record in AliasMode keeps its keys, self-consistent or not, because a client ignores
        // them (RFC 9460 section 2.4.2). The zone warns about them.
        let RData::Svcb(alias) = read(RecordType::SVCB, "0 foo.example.com. alpn=h2") else {
            panic!("an SVCB record");
        };
        assert_eq!((alias.priority(), alias.params().len()), (0, 1));
        for text in [
            "0 foo.example.com. mandatory=key123",
            "0 foo.example.com. no-default-alpn",
        ] {
            assert!(
                RData::from_text(RecordType::SVCB, &words(text), &Name::root()).is_ok(),
                "{text}"
            );
        }

        // RFC 9460 sections 7.2, 7.3 and 8 keep escapes out of these values, and a list escapes
        // a comma and a backslash alone (Appendix A.1).
        for text in [
            r"1 . port=\05243",
            r"1 . ipv4hint=192.0.2.\049",
            r#"1 . ipv6hint="2001:db8::\049""#,
            r"1 . alpn=h2 mandatory=alp\110",
            r#"1 . alpn="h2\\x""#,
        ] {
            assert!(
                matches!(refused(text), TextError::BadParam { .. }),
                "{text}: {:?}",
                refused(text)
            );
        }
    }

    /// A `dohpath` holds the variable `dns` in any expression of its template (RFC 9461 section 5,
    /// RFC 6570 section 2.2).
    #[test]
    fn a_dohpath_names_the_variable_dns() {
        for template in [
            "/dns-query{?dns}",
            "/q{/dns}",
            "/{?x,dns}",
            "/q{?dns:20}",
            "/q{?dns*}",
        ] {
            assert!(
                RData::from_text(
                    RecordType::SVCB,
                    &words(&format!("1 . alpn=h2 dohpath={template}")),
                    &Name::root()
                )
                .is_ok(),
                "{template}"
            );
        }
        for template in [
            "/dns-query",
            "/q{?dnsx}",
            "/q?dns",
            "/q{?xdns}",
            "https://example.net/{dns}",
            "{?dns}",
            "/{dns}{",
            "/{dns}}",
            "/{{dns}}",
        ] {
            assert!(
                RData::from_text(
                    RecordType::SVCB,
                    &words(&format!("1 . alpn=h2 dohpath={template}")),
                    &Name::root()
                )
                .is_err(),
                "{template}"
            );
        }
    }

    /// One record of each type that a zone holds, in its text form: the type, a label for the seed
    /// file, and the text. The seeds of the fuzz targets `rdata_parse` and `rdata_text` come from
    /// here, the wire form of each for the first and the text for the second.
    const SAMPLES: [(RecordType, &str, &str); 23] = [
        (RecordType::A, "a", "192.0.2.1"),
        (RecordType::AAAA, "aaaa", "2001:db8::1"),
        (RecordType::NS, "ns", "ns.example.test."),
        (RecordType::CNAME, "cname", "www.example.test."),
        (RecordType::PTR, "ptr", "host.example.test."),
        (
            RecordType::SOA,
            "soa",
            "ns.example.test. admin.example.test. 1 3600 600 604800 300",
        ),
        (RecordType::TXT, "txt", r#""v=spf1 -all" "a \"b\" c""#),
        (RecordType::MX, "mx", "10 mail.example.test."),
        (RecordType::SRV, "srv", "0 5 5060 sip.example.test."),
        (RecordType::DNAME, "dname", "example.net."),
        (
            RecordType::DS,
            "ds",
            "60485 8 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A",
        ),
        (
            RecordType::DHCID,
            "dhcid",
            "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=",
        ),
        (RecordType::HINFO, "hinfo", r#""ARM" "Linux 6.1""#),
        (
            RecordType::RP,
            "rp",
            "admin.example.test. info.example.test.",
        ),
        (
            RecordType::NAPTR,
            "naptr",
            r#"100 10 "S" "SIP+D2U" "" _sip._udp.example.test."#,
        ),
        (
            RecordType::APL,
            "apl",
            "1:192.168.32.0/21 !1:192.168.38.0/28",
        ),
        (
            RecordType::CAA,
            "caa",
            r#"0 issue "ca.example.net; account=230123""#,
        ),
        (
            RecordType::TLSA,
            "tlsa",
            "3 1 1 DD6D23ED338B24A325764C9639D762089DC276A9E83FEF2D74E9042BCADA9A77",
        ),
        (
            RecordType::SSHFP,
            "sshfp",
            "4 2 9D3E11F6B4E8D2A9C1C4F6A7B0E3D5C218A9B6E4F2C7D3A1B5E9F0C8D6A4B2E1",
        ),
        (
            RecordType::SVCB,
            "svcb",
            r#"1 svc.example.test. alpn="h2,h3" port=8443 ipv4hint=192.0.2.1 dohpath="/q{?dns}""#,
        ),
        (
            RecordType::HTTPS,
            "https",
            "1 . alpn=h2 no-default-alpn ech=AQID key65000=a",
        ),
        (
            RecordType::URI,
            "uri",
            r#"10 1 "https://www.example.test/""#,
        ),
        (RecordType::new(65000), "generic", r"\# 4 0A000001"),
    ];

    /// The seeds of `rdata_parse` and `rdata_text`, one per sample, and each sample reads.
    #[test]
    fn seeds_for_the_rdata_targets() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
        let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
        for (rtype, label, text) in SAMPLES {
            let rdata = RData::from_text(rtype, &words(text), &origin())
                .unwrap_or_else(|error| panic!("{label}: {error}"));
            let mut wire = Vec::new();
            rdata.write(&mut wire);
            // Two bytes of type, a range from 0 over the whole payload, then the payload.
            let mut parse_seed = rtype.value().to_be_bytes().to_vec();
            parse_seed.extend([0, u8::try_from(wire.len()).unwrap()]);
            parse_seed.extend(&wire);
            let mut text_seed = rtype.value().to_be_bytes().to_vec();
            text_seed.extend(text.as_bytes());
            for (target, bytes) in [("rdata_parse", parse_seed), ("rdata_text", text_seed)] {
                let path = root.join(target).join(format!("catalog_{label}"));
                if write {
                    std::fs::create_dir_all(root.join(target)).unwrap();
                    std::fs::write(&path, &bytes).unwrap();
                }
                assert_eq!(
                    std::fs::read(&path).unwrap_or_default(),
                    bytes,
                    "{} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds",
                    path.display()
                );
            }
        }
    }

    /// `RData::wire_len` and `Record::wire_len` are the octets that `write` appends, for one
    /// payload of every type a zone holds, and for the DNSSEC and mail types from hand-written wire
    /// forms, whose length is the length of the bytes they read from.
    #[test]
    fn the_length_in_full_is_what_the_writer_writes() {
        let owner = Name::from_text("host.example.test.").unwrap();
        for (label, rdata, len) in every_payload() {
            let mut written = Vec::new();
            rdata.write(&mut written);
            assert_eq!(written.len(), len, "{label}");
            assert_eq!(rdata.wire_len(), len, "{label}");
            let record = Record::new(owner.clone(), Class::IN, Ttl::ZERO, rdata);
            let mut whole = Vec::new();
            record.write(&mut whole).unwrap();
            // The owner is 19 octets, then TYPE, CLASS, TTL and RDLENGTH.
            assert_eq!(record.wire_len(), 19 + 10 + len, "{label}");
            assert_eq!(whole.len(), record.wire_len(), "{label}");
        }
    }

    /// One owned payload of every type a zone holds, read from its text, and of the DNSSEC and mail
    /// types, read from hand-written wire forms, each with the length of its wire form.
    fn every_payload() -> Vec<(&'static str, RData<'static>, usize)> {
        let mut payloads = Vec::new();
        for (rtype, label, text) in SAMPLES {
            let rdata = RData::from_text(rtype, &words(text), &origin())
                .unwrap_or_else(|error| panic!("{label}: {error}"));
            let mut wire = Vec::new();
            rdata.write(&mut wire);
            payloads.push((label, rdata, wire.len()));
        }
        let name = b"\x07example\x03com\x00";
        let signer = [
            &b"\x00\x01\x08\x02\x00\x00\x0e\x10\x65\x00\x00\x00\x64\x00\x00\x00\x30\x39"[..],
            name,
            b"sig!",
        ];
        let hash = [0x11u8; 20];
        let nsec3 = [
            &b"\x01\x00\x00\x0a\x02\xab\xcd\x14"[..],
            &hash,
            b"\x00\x01\x40",
        ];
        let wire: [(RecordType, &str, Vec<u8>); 7] = [
            (RecordType::MB, "mb", name.to_vec()),
            (RecordType::MINFO, "minfo", [&name[..], name].concat()),
            (
                RecordType::DNSKEY,
                "dnskey",
                b"\x01\x01\x03\x08\x01\x02\x03".to_vec(),
            ),
            (RecordType::RRSIG, "rrsig", signer.concat()),
            (
                RecordType::NSEC,
                "nsec",
                [&name[..], b"\x00\x01\x40"].concat(),
            ),
            (RecordType::NSEC3, "nsec3", nsec3.concat()),
            (
                RecordType::NSEC3PARAM,
                "nsec3param",
                b"\x01\x00\x00\x0a\x02\xab\xcd".to_vec(),
            ),
        ];
        for (rtype, label, bytes) in &wire {
            let rdata = RData::parse(bytes, *rtype, 0..bytes.len())
                .unwrap_or_else(|error| panic!("{label}: {error}"));
            payloads.push((*label, rdata.into_owned(), bytes.len()));
        }
        payloads
    }

    /// The heap bound of a payload is never below the octets it points at, and each block that it
    /// owns adds a header of 8 octets at least, so a payload that owns any octet is bound by 32 or
    /// more. An address owns nothing.
    #[test]
    fn the_heap_bound_of_every_payload_holds_its_octets_and_a_header() {
        let mut owning = 0;
        for (label, rdata, _) in every_payload() {
            let (bound, size) = (rdata.heap_bound(), rdata.heap_size());
            match size {
                0 => assert_eq!(bound, 0, "{label}"),
                size => {
                    assert!(bound >= (size + 8).max(32), "{label}: {bound} for {size}");
                    owning += 1;
                }
            }
            let record = Record::new(origin(), Class::IN, Ttl::ZERO, rdata);
            assert_eq!(
                record.heap_bound(),
                origin().heap_bound() + bound,
                "{label}"
            );
        }
        assert_eq!(
            owning, 28,
            "every payload but the two addresses owns octets"
        );
    }

    /// The nested parts count, each in its own block: 100 ids of the `alpn` of an SVCB record, each
    /// a slot of 24 octets and a block of 32, and 100 items of an APL record, each a slot of 32 and
    /// an address in a block of 32. A borrowed name owns nothing, and spare capacity counts.
    #[test]
    fn the_heap_bound_counts_the_nested_parts_and_the_capacity() {
        let ids: Vec<String> = (0..100).map(|id| format!("a{id}")).collect();
        let svcb = read(RecordType::SVCB, &format!("1 . alpn={}", ids.join(",")));
        assert!(
            svcb.heap_bound() >= 100 * (24 + 32),
            "{}",
            svcb.heap_bound()
        );
        let items: Vec<String> = (0..100).map(|item| format!("1:10.{item}.0.0/16")).collect();
        let apl = read(RecordType::APL, &items.join(" "));
        assert!(apl.heap_bound() >= 100 * (32 + 32), "{}", apl.heap_bound());
        let mut spare = Vec::with_capacity(1000);
        spare.extend_from_slice(b"12345");
        let dhcid = RData::Dhcid(Dhcid::new(spare));
        assert!(dhcid.heap_bound() >= 1008, "{}", dhcid.heap_bound());
        let (borrowed, _) = Name::parse(b"\x01a\x00", 0).unwrap();
        assert_eq!(borrowed.heap_bound(), 0);
        assert!(borrowed.into_owned().heap_bound() >= 32);
    }

    /// A URI reads its target quoted or bare, of any length the record holds, and refuses an empty
    /// one in both forms (RFC 7553 section 4.4).
    #[test]
    fn a_uri_takes_a_target_that_is_not_empty() {
        assert_eq!(
            read(RecordType::URI, r#"10 1 "ftp://ftp1.example.com/public""#),
            RData::Uri(Uri::new(10, 1, b"ftp://ftp1.example.com/public".to_vec()))
        );
        assert_eq!(
            read(RecordType::URI, "10 1 ftp://ftp1.example.com/public"),
            read(RecordType::URI, r#"10 1 "ftp://ftp1.example.com/public""#)
        );
        let long = format!("https://example.com/{}", "a".repeat(300));
        assert_eq!(
            read(RecordType::URI, &format!("1 1 \"{long}\"")).to_string(),
            format!("1 1 \"{long}\"")
        );
        let empty = TextError::BreaksRule {
            rtype: RecordType::URI,
            rule: "a URI is not empty",
        };
        for text in [r#"10 1 """#, r"\# 4 000A0001"] {
            assert_eq!(
                RData::from_text(RecordType::URI, &words(text), &origin()),
                Err(empty.clone()),
                "{text}"
            );
        }
        assert!(matches!(
            RData::from_text(RecordType::URI, &words("65536 1 \"x:\""), &origin()),
            Err(TextError::BadNumber { .. })
        ));
        let scheme = "a URI starts with a scheme and a colon";
        let characters = "a URI holds the characters of RFC 3986 alone, and % with two hex digits \
                          for any other byte";
        for (target, broken) in [
            ("not-a-uri", scheme),
            (":x", scheme),
            ("1http://x", scheme),
            ("https://a b", characters),
            ("https://x/%zz", characters),
            ("https://x/%2", characters),
        ] {
            let text = format!("1 1 \"{target}\"");
            assert_eq!(
                RData::from_text(RecordType::URI, &words(&text), &origin()),
                Err(TextError::BreaksRule {
                    rtype: RecordType::URI,
                    rule: broken,
                }),
                "{target}"
            );
        }
        // The target takes all the record holds after its two numbers, and not one octet more.
        let longest = format!("https://x/{}", "a".repeat(RData::MAX_LEN - 4 - 10));
        let text = format!("1 1 {longest}");
        assert!(RData::from_text(RecordType::URI, &words(&text), &origin()).is_ok());
        assert!(matches!(
            RData::from_text(RecordType::URI, &words(&format!("{text}a")), &origin()),
            Err(TextError::StringTooLong { limit: 65_531, .. })
        ));
    }

    /// A TLSA reads the names of RFC 7218 in any case, writes numbers, takes any value, and is
    /// held to the length that its matching type makes.
    #[test]
    fn a_tlsa_reads_its_names_and_is_held_to_its_lengths() {
        let hash = "AB".repeat(32);
        assert_eq!(
            read(RecordType::TLSA, &format!("DANE-EE SPKI SHA2-256 {hash}")),
            read(RecordType::TLSA, &format!("3 1 1 {hash}"))
        );
        assert_eq!(
            read(RecordType::TLSA, &format!("dane-ee spki sha2-256 {hash}")).to_string(),
            format!("3 1 1 {hash}")
        );
        // BIND writes a SHA-256 hash as two words, and the reader joins them.
        let (left, right) = hash.split_at(28);
        assert_eq!(
            read(RecordType::TLSA, &format!("3 1 1 {left} {right}")),
            read(RecordType::TLSA, &format!("3 1 1 {hash}"))
        );

        let refused =
            |text: &str| RData::from_text(RecordType::TLSA, &words(text), &origin()).unwrap_err();
        let rule = |rule: &'static str| TextError::BreaksRule {
            rtype: RecordType::TLSA,
            rule,
        };
        assert_eq!(
            refused("3 1 1 ABCD"),
            rule("a SHA-256 hash holds 32 octets")
        );
        assert_eq!(
            refused(&format!("3 1 2 {hash}")),
            rule("a SHA-512 hash holds 64 octets")
        );
        assert_eq!(
            refused("3 1 0"),
            rule("a certificate or a key in full holds some data")
        );
        assert!(matches!(
            refused("DANE-XX 1 0 AB"),
            TextError::BadNumber { .. }
        ));
        // A value the registry adds later reads, and so does private use with any data, because a
        // client treats a value it does not know as unusable (RFC 6698 section 4.1).
        for text in [
            "4 1 0 AB",
            "3 3 0 AB",
            "3 1 3 AB",
            "255 255 255",
            "3 C509 1 AB",
        ] {
            let text = text.replace(" AB", &format!(" {hash}"));
            assert!(
                RData::from_text(RecordType::TLSA, &words(&text), &origin()).is_ok(),
                "{text}"
            );
        }
    }

    /// An SSHFP reads two numbers and a fingerprint in any number of words, takes any value, and
    /// is held to the length that its fingerprint type makes.
    #[test]
    fn an_sshfp_takes_any_number_and_is_held_to_its_lengths() {
        let sha256 = "0F".repeat(32);
        let sha1 = "0F".repeat(20);
        assert_eq!(
            read(RecordType::SSHFP, &format!("4 2 {}", sha256.to_lowercase())).to_string(),
            format!("4 2 {sha256}")
        );
        let (left, right) = sha256.split_at(28);
        assert_eq!(
            read(RecordType::SSHFP, &format!("4 2 {left} {right}")),
            read(RecordType::SSHFP, &format!("4 2 {sha256}"))
        );
        assert_eq!(
            read(RecordType::SSHFP, &format!("1 1 {sha1}")),
            RData::Sshfp(Sshfp::new(1, 1, vec![0x0F; 20]))
        );

        let refused =
            |text: &str| RData::from_text(RecordType::SSHFP, &words(text), &origin()).unwrap_err();
        let rule = |rule: &'static str| TextError::BreaksRule {
            rtype: RecordType::SSHFP,
            rule,
        };
        assert_eq!(
            refused(&format!("4 1 {sha256}")),
            rule("a SHA-1 fingerprint holds 20 octets")
        );
        assert_eq!(
            refused(&format!("4 2 {sha1}")),
            rule("a SHA-256 fingerprint holds 32 octets")
        );
        assert_eq!(
            refused("4 2"),
            rule("a SHA-256 fingerprint holds 32 octets")
        );
        // The generic form is held to the same rule.
        assert_eq!(
            refused("\\# 4 04020F0F"),
            rule("a SHA-256 fingerprint holds 32 octets")
        );
        assert!(matches!(
            refused("Ed25519 2 0F"),
            TextError::BadNumber { .. }
        ));
        // An algorithm or a fingerprint type that has no assignment reads, because a client passes
        // over a record that names a key or a hash it does not hold (RFC 4255 section 2.1).
        for text in ["5 2 SHA256", "4 3 0F0F", "200 9 0F", "4 0"] {
            let text = text.replace("SHA256", &sha256);
            assert!(
                RData::from_text(RecordType::SSHFP, &words(&text), &origin()).is_ok(),
                "{text}"
            );
        }
    }

    /// A CAA is held to the rules of RFC 8659 section 4: a tag of letters and digits, the syntax of
    /// `issue` and `issuewild`, and a URL of `iodef`.
    #[test]
    fn a_caa_is_held_to_the_rules_of_its_tags() {
        let refused =
            |text: &str| RData::from_text(RecordType::CAA, &words(text), &origin()).unwrap_err();
        let rule = |rule: &'static str| TextError::BreaksRule {
            rtype: RecordType::CAA,
            rule,
        };
        assert_eq!(
            refused(r#"0 iss-ue "ca.example.net""#),
            rule("a tag holds letters and digits alone")
        );
        let issue = rule("an issue value is the domain name of an authority, then parameters");
        for value in [
            r#""ca example net""#,
            r#""-ca.example.net""#,
            r#""ca.example.net; account""#,
            r#""ca.example.net; a=b;""#,
        ] {
            assert_eq!(refused(&format!("0 issue {value}")), issue, "{value}");
        }
        let iodef = rule("an iodef value is a mailto, http or https URL");
        for value in [
            r#""ftp://example.com/""#,
            r#""https://""#,
            r#""http:///x""#,
            r#""mailto:security""#,
            r#""mailto:@example.com""#,
            r#""mailto:security@?subject=x""#,
            r#""https://:443/report""#,
            r#""https://user@:443/""#,
            r#""https://[]/""#,
        ] {
            assert_eq!(refused(&format!("0 iodef {value}")), iodef, "{value}");
        }
        for value in [
            r#""https://[2001:db8::1]:8443/report""#,
            r#""https://ca.example.net:443/report?x=1""#,
            r#""mailto:security@example.com?subject=CAA""#,
            r#""mailto:?to=security@example.com""#,
            r#""mailto:?subject=CAA&to=security%40example.com""#,
        ] {
            assert!(
                RData::from_text(
                    RecordType::CAA,
                    &words(&format!("0 iodef {value}")),
                    &origin()
                )
                .is_ok(),
                "{value}"
            );
        }
        // A reserved flag bit, which section 4.1 says a record clears.
        assert_eq!(
            refused(r#"1 issue "ca.example.net""#),
            rule("the flags set no bit but 128, the critical flag")
        );
        // A tag in capitals reads, in lower case, the canonical presentation of section 4.1.1.
        assert_eq!(
            read(RecordType::CAA, r#"0 ISSUE "ca.example.net""#).to_string(),
            r#"0 issue "ca.example.net""#
        );
        // The tag in any case is the same tag (RFC 8659 section 4.1).
        assert_eq!(refused(r#"0 IODEF "x""#), iodef);
        // An empty tag, in the generic form, which the text form cannot write.
        assert_eq!(
            refused(r"\# 3 000041"),
            rule("a tag holds at least one letter or digit")
        );
        // A tag with a capital from upstream writes the generic form, which reads back with its
        // octets. Its text form reads in lower case, another octet string (review of the plan of 11.03 task 11, Q2).
        let upstream = RData::Caa(crate::Caa::new(0, b"Issue".to_vec(), b"ca".to_vec()).unwrap());
        let written = upstream.to_string();
        assert_eq!(written, r"\# 9 000549737375656361");
        let back = RData::from_text(RecordType::CAA, &words(&written), &origin()).unwrap();
        assert_eq!(back, upstream);
        let RData::Caa(lowered) = read(RecordType::CAA, r#"0 Issue "ca""#) else {
            panic!("a CAA");
        };
        assert_eq!(lowered.tag(), b"issue");
    }

    /// An APL keeps the bits of its prefix alone, and drops the trailing zero octets of an address
    /// on the wire (RFC 3123 section 4.1). An item that breaks a rule is refused in both forms.
    #[test]
    fn an_apl_is_held_to_the_rules_of_its_items() {
        let RData::Apl(apl) = read(RecordType::APL, "1:192.168.0.0/16") else {
            panic!("an APL");
        };
        assert_eq!(
            apl.items()[0].address(),
            [192, 168],
            "no trailing zero octets"
        );

        let refused =
            |text: &str| RData::from_text(RecordType::APL, &words(text), &origin()).unwrap_err();
        let rule = |rule: &'static str| TextError::BreaksRule {
            rtype: RecordType::APL,
            rule,
        };
        assert_eq!(
            refused("1:192.168.1.1/24"),
            rule("an address holds no bits past its prefix")
        );
        assert_eq!(
            refused("1:10.0.0.0/33"),
            rule("a prefix is at most the bits of its address")
        );
        for word in [
            "3:1.2.3.4/8",
            "1:1.2.3.4",
            "1:2001:db8::/32",
            "x:1.2.3.4/8",
            "1:1.2.3.4/+8",
        ] {
            assert!(
                matches!(refused(word), TextError::BadAplItem { .. }),
                "{word}"
            );
        }
        // The generic form of family 1, prefix 16, and the part `c0 a8 00`, whose last octet is a
        // trailing zero that RFC 3123 section 4.1 forbids a sender to write.
        assert_eq!(
            refused(r"\# 7 00011003C0A800"),
            rule("an address part ends in no zero octet")
        );
    }

    /// A NAPTR is held to the rules of RFC 3403 section 4.1 in both forms: flags of letters and
    /// digits, and a regular expression or a replacement, never both.
    #[test]
    fn a_naptr_that_breaks_a_rule_of_its_type_is_refused() {
        let refused =
            |text: &str| RData::from_text(RecordType::NAPTR, &words(text), &origin()).unwrap_err();
        assert_eq!(
            refused(r#"100 10 "S!" "SIP+D2U" "" _sip._udp.example.com."#),
            TextError::BreaksRule {
                rtype: RecordType::NAPTR,
                rule: "the flags hold letters and digits alone"
            }
        );
        let both = TextError::BreaksRule {
            rtype: RecordType::NAPTR,
            rule: "a regular expression and a replacement exclude each other",
        };
        assert_eq!(
            refused(r#"100 10 "u" "E2U+sip" "!^.*$!x!" sip.example.com."#),
            both
        );
        // The same record in the generic form: order 100, preference 10, `u`, `E2U+sip`, `!^.*$!x!`
        // and the name `sip.`. The wire codec reads it, and the rule refuses it all the same.
        let naptr = Naptr::new(
            100,
            10,
            b"u".to_vec(),
            b"E2U+sip".to_vec(),
            b"!^.*$!x!".to_vec(),
            Name::from_text("sip").unwrap(),
        )
        .unwrap();
        let mut wire = Vec::new();
        RData::Naptr(naptr).write(&mut wire);
        let hex: String = wire.iter().map(|byte| format!("{byte:02X}")).collect();
        assert_eq!(refused(&format!("\\# {} {hex}", wire.len())), both);
    }

    /// A known type in the generic form of RFC 3597 section 5 is that type, through its wire
    /// codec (ADR-066). The hex can stand in several words.
    #[test]
    fn a_known_type_in_the_generic_form_is_that_type() {
        let name = |text: &str| Name::from_text(text).unwrap();
        assert_eq!(
            read(RecordType::A, r"\# 4 C0000201"),
            RData::A(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(
            read(RecordType::A, r"\# 4 c000 0201"),
            RData::A(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(
            read(RecordType::CNAME, r"\# 15 036E617304686F6D65046172706100"),
            RData::Cname(name("nas.home.arpa"))
        );
        // A type with no text form in this build reads from the generic form.
        assert_eq!(
            read(RecordType::MX, r"\# 8 000A046D61696C00"),
            RData::Mx {
                preference: 10,
                exchange: name("mail"),
            }
        );
        // The generic form that `Display` writes for a key that the text form cannot carry.
        let empty = RData::Dnskey(Dnskey::new(
            DnskeyFlags::new(257),
            3,
            Algorithm::ECDSAP256SHA256,
            Vec::new(),
        ));
        assert_eq!(read(RecordType::DNSKEY, &empty.to_string()), empty);
    }

    /// A type that this build does not know is held as its bytes, and writes the generic form back.
    #[test]
    fn an_unknown_type_round_trips_in_the_generic_form() {
        round_trip(RecordType::new(65000), r"\# 4 0A000001");
        round_trip(RecordType::new(65000), r"\# 0");
    }

    /// The generic form is refused where it does not hold a record of its type.
    #[test]
    fn the_generic_form_is_refused_where_it_holds_no_record_of_its_type() {
        let refused = |rtype: RecordType, text: &str| {
            RData::from_text(rtype, &words(text), &origin()).unwrap_err()
        };
        assert_eq!(
            refused(RecordType::A, r"\# 4 C00002"),
            TextError::GenericLength {
                declared: 4,
                found: 3
            }
        );
        assert!(matches!(
            refused(RecordType::A, r"\# 4 C000020"),
            TextError::BadHex { .. }
        ));
        assert!(matches!(
            refused(RecordType::A, r"\# 4 GG000201"),
            TextError::BadHex { .. }
        ));
        assert!(matches!(
            refused(RecordType::A, r"\#"),
            TextError::MissingWords { .. }
        ));
        assert!(matches!(
            refused(RecordType::A, r"\# 70000"),
            TextError::RdataTooLong { .. }
        ));
        // Three bytes are no address.
        assert!(matches!(
            refused(RecordType::A, r"\# 3 C00002"),
            TextError::NotItsType { .. }
        ));
        // An SOA whose second name points at the first: a compressed name, which a text file
        // cannot hold, because a pointer aims at a message.
        let soa = format!("\\# 25 016100C000{}", "00000001".repeat(5));
        assert!(matches!(
            refused(RecordType::SOA, &soa),
            TextError::NotItsType { problem, .. } if problem.contains("compressed")
        ));
        // A DNAME that is not one name stays opaque on the wire, and the generic form refuses it.
        assert!(matches!(
            refused(RecordType::DNAME, r"\# 4 01610000"),
            TextError::NotItsType { .. }
        ));
        // OPT and TSIG are message metadata, ANY is a question, and 200 sits in the range that
        // RFC 6895 keeps for both.
        for rtype in [
            RecordType::OPT,
            RecordType::TSIG,
            RecordType::ANY,
            RecordType::new(200),
        ] {
            assert!(matches!(
                refused(rtype, r"\# 0"),
                TextError::NotItsType { .. }
            ));
        }
        // A quoted `\#` is a word, not the mark of the generic form.
        assert!(
            RData::from_text(
                RecordType::new(65000),
                &[Word::new(r"\#", true), Word::new("0", false)],
                &origin()
            )
            .is_err()
        );
    }

    #[test]
    fn each_type_with_a_text_form_round_trips() {
        round_trip(RecordType::A, "192.168.1.10");
        round_trip(RecordType::AAAA, "2001:db8::10");
        round_trip(RecordType::NS, "ns");
        round_trip(RecordType::CNAME, "nas.home.arpa.");
        round_trip(RecordType::PTR, "printer");
        round_trip(RecordType::SOA, "ns admin 1 3600 600 604800 300");
        round_trip(RecordType::DNAME, "home.example.");
        // RFC 4034 section 5.4, then a SHA-256 digest in two words as BIND writes it, then a
        // digest type that fixes no length, with no digest at all.
        round_trip(
            RecordType::DS,
            "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118",
        );
        round_trip(
            RecordType::DS,
            "2371 13 2 1F987CC6583E92DF0890718C42 0123456789ABCDEF0123456789ABCDEF012345",
        );
        round_trip(RecordType::DS, "60485 8 200");
        // A digest of the wrong length for its type is the zone's to refuse. The wire form
        // carries it, so the text form reads it back.
        round_trip(RecordType::DS, "60485 8 2");
        round_trip(RecordType::DS, "60485 8 2 0A0B0C");
        round_trip(
            RecordType::TXT,
            r#""v=spf1 -all" "two words" "a \"quote\" and \\ \255""#,
        );
        round_trip(RecordType::MX, "10 mail");
        round_trip(RecordType::MX, "0 .");
        round_trip(RecordType::SRV, "0 5 5060 sip.example.com.");
        round_trip(RecordType::SRV, "0 0 0 .");
        round_trip(RecordType::HINFO, r#""ARM" "Linux""#);
        round_trip(RecordType::HINFO, r#"ARM "Linux 6.1""#);
        round_trip(RecordType::RP, "admin.example.com. info.example.com.");
        round_trip(RecordType::RP, ". .");
        // The examples of RFC 8659 section 4, a critical tag of another name, and an empty value.
        round_trip(RecordType::CAA, r#"0 issue "ca.example.net""#);
        round_trip(
            RecordType::CAA,
            r#"0 issuewild "ca.example.net; account=230123""#,
        );
        round_trip(RecordType::CAA, r#"0 iodef "mailto:security@example.com""#);
        round_trip(RecordType::CAA, r#"128 tbs "Unknown""#);
        round_trip(RecordType::CAA, r#"0 issue ";""#);
        round_trip(RecordType::CAA, r#"0 issue """#);
        // The examples of RFC 3123 section 9, an empty list, and the whole of IPv4.
        round_trip(RecordType::APL, "1:192.168.32.0/21 !1:192.168.38.0/28");
        round_trip(RecordType::APL, "1:224.0.0.0/4 2:ff00::/8");
        round_trip(RecordType::APL, "");
        round_trip(RecordType::APL, "!1:0.0.0.0/0");
        // A SHA-256 hash of a key, the same hash in two words as BIND writes it, a certificate in
        // full, and private use with no data.
        let hash = "2BB183AF5ACB7A1B8C3E7FA80C4D6A2F6E5E7C3D9A0B1C2D3E4F506172834A3C";
        round_trip(RecordType::TLSA, &format!("3 1 1 {hash}"));
        let (left, right) = hash.split_at(32);
        round_trip(RecordType::TLSA, &format!("3 1 1 {left} {right}"));
        round_trip(RecordType::TLSA, "2 0 0 30820122");
        round_trip(RecordType::TLSA, "255 255 255");
        // The example of RFC 4255 section 3.2, an Ed25519 key with a SHA-256 fingerprint in two
        // words, and the reserved fingerprint type 0 with no data.
        round_trip(
            RecordType::SSHFP,
            "2 1 123456789abcdef67890123456789abcdef67890",
        );
        round_trip(
            RecordType::SSHFP,
            "4 2 9D3E11F6B4E8D2A9C1C4F6A7B0E3D5C2 18A9B6E4F2C7D3A1B5E9F0C8D6A4B2E1",
        );
        round_trip(RecordType::SSHFP, "4 0");
        // A service binding of each mode, the forms that a quote and an escape take, and a key of
        // each format.
        round_trip(RecordType::SVCB, "1 svc.example.com. alpn=h2 port=8443");
        round_trip(RecordType::HTTPS, r#"1 . alpn="h3,h2" ipv4hint=192.0.2.1"#);
        round_trip(RecordType::HTTPS, "0 www.example.net.");
        round_trip(
            RecordType::SVCB,
            r#"1 dns.example.net. alpn=h2 dohpath="/dns-query{?dns}" ipv6hint=2001:db8::53"#,
        );
        round_trip(
            RecordType::HTTPS,
            r#"1 . alpn=h3 no-default-alpn ech=AQID key65000 key65001="a b""#,
        );
        // The example of RFC 7553, and a target with characters that a master file quotes.
        round_trip(RecordType::URI, r#"10 1 "ftp://ftp1.example.com/public""#);
        round_trip(
            RecordType::URI,
            r#"0 0 "https://example.com/a;b(c)?d=e#f%20""#,
        );
        // The example of RFC 3403 section 6.2, then a rule with a regular expression.
        round_trip(
            RecordType::NAPTR,
            r#"100 10 "S" "SIP+D2U" "" _sip._udp.example.com."#,
        );
        round_trip(
            RecordType::NAPTR,
            r#"100 50 "u" "E2U+sip" "!^.*$!sip:info@example.com!" ."#,
        );
        // The example of RFC 4701 section 3.6.1, then the same split across words.
        round_trip(
            RecordType::DHCID,
            "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=",
        );
        round_trip(
            RecordType::DHCID,
            "AAIBY2/AuCccgoJbsaxc Qc9TUapptP69lOjxfNuVAA2kjEA=",
        );
    }

    /// A DHCID reads its base64 into the bytes that RFC 4701 section 3.6.1 gives, and refuses
    /// what is not base64 and what is quoted. Short data reads, because a DNS server treats it as
    /// opaque, and empty data reads from the generic form that `Display` writes for it.
    #[test]
    fn a_dhcid_reads_its_base64_and_refuses_the_rest() {
        let RData::Dhcid(dhcid) = read(
            RecordType::DHCID,
            "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=",
        ) else {
            panic!("a DHCID");
        };
        assert_eq!(
            &dhcid.data()[..3],
            [0x00, 0x02, 0x01],
            "the identifier and digest types"
        );
        assert_eq!(
            dhcid.data().len(),
            35,
            "three type bytes and a SHA-256 digest"
        );

        let refused =
            |text: &str| RData::from_text(RecordType::DHCID, &words(text), &origin()).unwrap_err();
        assert!(matches!(refused("AAIB!"), TextError::BadBase64 { .. }));
        assert!(matches!(refused("AAIBY"), TextError::BadBase64 { .. }));
        assert_eq!(
            read(RecordType::DHCID, "AAI="),
            RData::Dhcid(Dhcid::new(vec![0, 2]))
        );
        let empty = RData::Dhcid(Dhcid::new(Vec::new()));
        assert_eq!(read(RecordType::DHCID, &empty.to_string()), empty);
        assert!(matches!(refused(r#""AAIB""#), TextError::QuotedWord));
        assert!(matches!(
            RData::from_text(RecordType::DHCID, &[], &origin()).unwrap_err(),
            TextError::MissingWords { .. }
        ));
    }

    /// The data on the wire, after the owner and the ten fixed bytes, for a record read from text.
    fn wire(rtype: RecordType, text: &str) -> Vec<u8> {
        let record = Record::new(
            origin(),
            Class::IN,
            Ttl::new(300).unwrap(),
            read(rtype, text),
        );
        let mut message = Vec::new();
        record.write(&mut message).unwrap();
        // `home.arpa.` is 11 bytes, then TYPE, CLASS, TTL and RDLENGTH.
        message.split_off(11 + 10)
    }

    /// The wire form of each type against bytes written by hand from RFC 1035 sections 3.3 and
    /// 3.4.1 and RFC 3596, so a mistake that the reader and the writer share cannot pass.
    #[test]
    fn each_type_reads_into_the_wire_bytes_of_its_rfc() {
        assert_eq!(wire(RecordType::A, "192.168.1.10"), [192, 168, 1, 10]);
        assert_eq!(
            wire(RecordType::AAAA, "2001:db8::10"),
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
            ]
        );
        let ns = b"\x02ns\x04home\x04arpa\x00";
        assert_eq!(wire(RecordType::NS, "ns"), ns);
        assert_eq!(wire(RecordType::CNAME, "ns.home.arpa."), ns);
        assert_eq!(wire(RecordType::PTR, "ns"), ns);
        let mut soa = Vec::new();
        soa.extend_from_slice(ns);
        soa.extend_from_slice(b"\x05admin\x04home\x04arpa\x00");
        for number in [1u32, 3600, 600, 604_800, 300] {
            soa.extend_from_slice(&number.to_be_bytes());
        }
        assert_eq!(wire(RecordType::SOA, "ns admin 1 3600 600 604800 300"), soa);
        // RFC 6672 section 2.1: the target alone.
        assert_eq!(wire(RecordType::DNAME, "ns"), ns);
        // RFC 4034 section 5.1: key tag, algorithm, digest type, digest.
        assert_eq!(
            wire(RecordType::DS, "60485 RSASHA256 2 0A0b 0C"),
            [0xEC, 0x45, 8, 2, 0x0A, 0x0B, 0x0C]
        );
        assert_eq!(
            wire(RecordType::TXT, r#""ab" "c\"d" "\255""#),
            b"\x02ab\x03c\"d\x01\xff"
        );
    }

    fn refusal(rtype: RecordType, text: &str) -> TextError {
        RData::from_text(rtype, &words(text), &origin()).unwrap_err()
    }

    #[test]
    fn a_ds_that_is_not_one_is_refused() {
        let sha1 = "2BB183AF5F22588179A53B0A98631FAD1A292118";
        assert!(matches!(
            refusal(RecordType::DS, &format!("60485 5 1 {sha1}F")),
            TextError::BadHex { .. }
        ));
        assert!(matches!(
            refusal(RecordType::DS, "60485 5 1 +F+F"),
            TextError::BadHex { .. }
        ));
        assert!(matches!(
            refusal(RecordType::DS, &format!("60485 5 1 {}0G", &sha1[2..])),
            TextError::BadHex { .. }
        ));
        assert_eq!(
            refusal(RecordType::DS, &format!("60485 5 1 \"{sha1}\"")),
            TextError::QuotedWord
        );
        assert_eq!(
            refusal(RecordType::DS, &format!("60485 RSASHA999 1 {sha1}")),
            TextError::BadAlgorithm {
                word: "RSASHA999".into()
            }
        );
        assert!(matches!(
            refusal(RecordType::DS, &format!("60485 256 1 {sha1}")),
            TextError::BadAlgorithm { .. }
        ));
        assert!(matches!(
            refusal(RecordType::DS, &format!("65536 5 1 {sha1}")),
            TextError::BadNumber { .. }
        ));
        assert!(matches!(
            refusal(RecordType::DS, &format!("60485 5 256 {sha1}")),
            TextError::BadNumber { .. }
        ));
        assert!(matches!(
            refusal(RecordType::DS, &format!("+60485 5 1 {sha1}")),
            TextError::BadNumber { .. }
        ));
        assert_eq!(
            refusal(RecordType::DS, "60485 5"),
            TextError::MissingWords {
                rtype: RecordType::DS
            }
        );
    }

    /// The limit counts the whole record data, so the four bytes before the digest count too.
    #[test]
    fn a_ds_past_the_limit_reports_the_size_of_the_record_data() {
        let digest = "00".repeat(RData::MAX_LEN - DS_FIELDS + 1);
        assert_eq!(
            refusal(RecordType::DS, &format!("1 8 200 {digest}")),
            TextError::RdataTooLong {
                bytes: RData::MAX_LEN + 1,
                limit: RData::MAX_LEN
            }
        );
        let digest = "00".repeat(RData::MAX_LEN - DS_FIELDS);
        assert!(
            RData::from_text(
                RecordType::DS,
                &words(&format!("1 8 200 {digest}")),
                &origin()
            )
            .is_ok()
        );
    }

    #[test]
    fn a_relative_name_takes_the_origin_and_at_is_the_origin() {
        assert_eq!(
            read(RecordType::CNAME, "nas"),
            RData::Cname(Name::from_text("nas.home.arpa.").unwrap())
        );
        assert_eq!(read(RecordType::NS, "@"), RData::Ns(origin()));
    }

    #[test]
    fn the_root_origin_needs_no_separator() {
        let root = Name::<'static>::root();
        let name = name_of(&Word::new("example", false), &root).unwrap();
        assert_eq!(name, Name::from_text("example.").unwrap());
    }

    #[test]
    fn an_escaped_last_dot_keeps_a_name_relative() {
        assert!(!absolute(r"a\."));
        assert!(absolute(r"a\\."));
        assert!(absolute("a."));
    }

    #[test]
    fn the_word_count_is_held_to_the_type() {
        let none = RData::from_text(RecordType::A, &[], &origin());
        assert_eq!(
            none,
            Err(TextError::MissingWords {
                rtype: RecordType::A
            })
        );
        let two = RData::from_text(RecordType::A, &words("1.2.3.4 5.6.7.8"), &origin());
        assert_eq!(
            two,
            Err(TextError::ExtraWords {
                rtype: RecordType::A
            })
        );
        let soa = RData::from_text(RecordType::SOA, &words("ns admin 1 2 3"), &origin());
        assert_eq!(
            soa,
            Err(TextError::MissingWords {
                rtype: RecordType::SOA
            })
        );
    }

    #[test]
    fn a_quoted_word_is_refused_where_a_name_or_a_number_belongs() {
        let quoted = RData::from_text(RecordType::NS, &[Word::new("ns", true)], &origin());
        assert_eq!(quoted, Err(TextError::QuotedWord));
    }

    #[test]
    fn an_address_of_the_other_family_is_refused() {
        let wrong = RData::from_text(RecordType::A, &words("2001:db8::1"), &origin());
        assert!(matches!(wrong, Err(TextError::BadAddress { .. })));
    }

    #[test]
    fn a_string_past_255_bytes_is_refused() {
        let long = "x".repeat(256);
        let refused = RData::from_text(RecordType::TXT, &[Word::new(long, true)], &origin());
        assert_eq!(
            refused,
            Err(TextError::StringTooLong {
                bytes: 256,
                limit: RData::MAX_STRING
            })
        );
    }

    #[test]
    fn a_long_string_names_its_true_length() {
        let long = "x".repeat(10_000);
        let refused = RData::from_text(RecordType::TXT, &[Word::new(long, true)], &origin());
        assert_eq!(
            refused,
            Err(TextError::StringTooLong {
                bytes: 10_000,
                limit: RData::MAX_STRING
            })
        );
    }

    #[test]
    fn a_name_word_longer_than_any_name_is_refused_before_it_is_copied() {
        let long = "a".repeat(MAX_NAME_TEXT + 1);
        let refused = name_of(&Word::new(long, false), &origin());
        assert!(matches!(refused, Err(TextError::BadName { .. })));
    }

    #[test]
    fn a_refusal_quotes_a_short_preview_of_a_long_word() {
        let long = format!("{}\\25", "a".repeat(10_000));
        let refused = RData::from_text(RecordType::TXT, &[Word::new(long, true)], &origin());
        let Err(TextError::BadName { text }) = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(text.len(), PREVIEW + 3);
        assert!(text.ends_with("..."));
        assert_eq!(preview("short"), "short");
        // Byte 64 falls inside a two-byte character, so the cut moves back to byte 63.
        assert_eq!(preview(&format!("a{}", "é".repeat(40))).len(), 63 + 3);
    }

    #[test]
    fn a_txt_record_past_the_payload_limit_stops_at_the_limit() {
        let strings: Vec<Word> = (0..300).map(|_| Word::new("x".repeat(255), true)).collect();
        let refused = RData::from_text(RecordType::TXT, &strings, &origin());
        assert!(matches!(refused, Err(TextError::RdataTooLong { .. })));
    }

    #[test]
    fn a_type_without_a_text_form_says_so() {
        let nsec = RData::from_text(RecordType::NSEC, &words("host A"), &origin());
        assert_eq!(
            nsec,
            Err(TextError::NoTextForm {
                rtype: RecordType::NSEC
            })
        );
    }

    #[test]
    fn a_decimal_escape_past_255_is_refused() {
        let refused = RData::from_text(RecordType::TXT, &[Word::new(r"\256", true)], &origin());
        assert!(matches!(refused, Err(TextError::BadName { .. })));
    }
}
