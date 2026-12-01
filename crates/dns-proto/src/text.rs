//! The master file text of record data (RFC 1035 section 5.1), read one word at a time.
//!
//! A zone file holds each record as words: the owner, the lifetime, the class, the type, and then
//! the words of the data. The tokenizer of `zone` cuts a file into words, and this module reads the
//! words of the data into an [`RData`]. The writer is the [`Display`](core::fmt::Display) of
//! [`RData`], so the reader and the writer of one type sit in one crate, beside its wire codec.
//!
//! Nothing here knows a line number. The caller has it, and it adds it to the [`TextError`] that
//! comes back, as it does for [`Name::from_text`].

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{
    Algorithm, Apl, AplItem, Caa, Dhcid, DigestType, Dnskey, DnskeyFlags, Ds, Hinfo, Name, Naptr,
    Nsec, RData, RecordType, Rp, Rrsig, Serial, ServiceBinding, Soa, Sshfp, SvcbError, Tlsa,
    TxtData, TypeBitmap, Uri, Zonemd,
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
    /// Text that is not a record type, by its name or as `TYPE` and its number (RFC 3597 section
    /// 5), where the data of a record names a type: the type covered of an RRSIG, and each type of
    /// the bitmap of an NSEC.
    #[error("{word} is not a record type")]
    BadType { word: String },
    /// Text that is not a time of an RRSIG: `YYYYMMDDHHmmSS` in UTC, or seconds since 1970, inside
    /// the range of the field (RFC 4034 section 3.2).
    #[error("{word} is not a time: write YYYYMMDDHHmmSS in UTC, or seconds since 1970")]
    BadTime { word: String },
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
    /// `origin` completes a relative name, and `@` stands for it. A, AAAA, NS, CNAME, PTR, SOA and
    /// TXT read here, and DNAME, DS, DHCID, MX, SRV, HINFO, RP, NAPTR, APL, CAA, TLSA, SSHFP, SVCB,
    /// HTTPS, URI and ZONEMD. DNSKEY, RRSIG and NSEC read here too, for the test vectors of a
    /// signed zone, and a zone file still refuses them by their type before it reads their data.
    /// Another type is [`TextError::NoTextForm`].
    ///
    /// Every type reads from the generic form of RFC 3597 section 5 as well: `\# <length> <hex>`.
    /// The bytes go through the wire codec of the type, so `TYPE5 \# ...` is a CNAME and is held
    /// to the rules of one. A type that this build does not know stays opaque.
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
        // The rules of the type hold in both forms, so the generic form cannot step around one.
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
                    serial: Serial::new(number_of(word(2)?)?),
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
            // The serial, the scheme and the algorithm in decimal, then the digest in hex, in any
            // case, which RFC 8976 section 2.3 lets a file split across words.
            RecordType::ZONEMD => {
                let serial = Serial::new(number_of(word(0)?)?);
                let scheme = small_number_of::<u8>(word(1)?)?;
                let algorithm = small_number_of::<u8>(word(2)?)?;
                let digest = hex_of(words.get(3..).unwrap_or_default(), Zonemd::FIELDS)?;
                Ok(RData::Zonemd(Zonemd::new(
                    serial, scheme, algorithm, digest,
                )))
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
            // The data in base64, which RFC 4701 section 3.2 lets a file split across words, and
            // which BIND writes as one.
            RecordType::DHCID => Ok(RData::Dhcid(Dhcid::new(base64_of(rtype, words, 0)?))),
            // The flags, the protocol and the algorithm, then the key in base64, which RFC 4034
            // section 2.2 lets a file split across words. The algorithm reads as its number or as
            // its mnemonic.
            RecordType::DNSKEY => {
                let flags = DnskeyFlags::new(small_number_of::<u16>(word(0)?)?);
                let protocol = small_number_of::<u8>(word(1)?)?;
                let algorithm = algorithm_of(word(2)?)?;
                let key = base64_of(rtype, words.get(3..).unwrap_or_default(), DNSKEY_FIELDS)?;
                Ok(RData::Dnskey(Dnskey::new(flags, protocol, algorithm, key)))
            }
            // The type covered, the algorithm, the labels, the original lifetime, the expiration
            // and the inception, the key tag and the signer, then the signature in base64 across
            // any number of words (RFC 4034 section 3.2).
            RecordType::RRSIG => {
                let type_covered = type_of(word(0)?)?;
                let algorithm = algorithm_of(word(1)?)?;
                let labels = small_number_of::<u8>(word(2)?)?;
                let original_ttl = number_of(word(3)?)?;
                let expiration = time_of(word(4)?)?;
                let inception = time_of(word(5)?)?;
                let key_tag = small_number_of::<u16>(word(6)?)?;
                let signer = name_of(word(7)?, origin)?;
                let head = RRSIG_FIELDS + signer.wire_len();
                let signature = base64_of(rtype, words.get(8..).unwrap_or_default(), head)?;
                Ok(RData::Rrsig(Rrsig::new(
                    type_covered,
                    algorithm,
                    labels,
                    original_ttl,
                    expiration,
                    inception,
                    key_tag,
                    signer,
                    signature,
                )))
            }
            // The next name, then the types at the owner, in any order, each by its name or as
            // `TYPE` and its number (RFC 4034 section 4.2). A type named twice is one bit, and no
            // type at all is a bitmap of no windows. The bitmap is built in its shortest form.
            RecordType::NSEC => {
                let next_domain_name = name_of(word(0)?, origin)?;
                let types = words
                    .get(1..)
                    .unwrap_or_default()
                    .iter()
                    .map(type_of)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(RData::Nsec(Nsec {
                    next_domain_name,
                    type_bit_maps: TypeBitmap::from_types(&types),
                }))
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
        RData::Zonemd(zonemd) => zonemd.rule_broken(),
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
/// - Data that stays opaque for a type with a variant, such as a DNAME that is not one name. Such
///   data does not obey the type, and the generic form is held to the rules of the type.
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
/// stands for. Public because `manual/server/zones.md` names them, and a test of `zone` holds the page to
/// this list.
pub const LIFETIME_UNITS: [(u8, u64); 5] = [
    (b'w', 604_800),
    (b'd', 86_400),
    (b'h', 3_600),
    (b'm', 60),
    (b's', 1),
];

/// A lifetime in seconds, as a master file writes it: a number of seconds, or numbers each with a
/// unit, as BIND, Knot and the reference server write `1h30m` and `2d`.
/// No RFC defines the units. Each of `w`, `d`, `h`, `m`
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

/// The bytes of a DNSKEY record before its key: the flags, the protocol and the algorithm.
const DNSKEY_FIELDS: usize = 4;

/// The bytes of an RRSIG record before its signer: the type covered, the algorithm, the labels,
/// the original lifetime, the two times and the key tag.
const RRSIG_FIELDS: usize = 18;

/// A record type, by its name in any case or as `TYPE` and its number (RFC 3597 section 5).
fn type_of(word: &Word) -> Result<RecordType, TextError> {
    let text = plain(word)?;
    RecordType::parse(text).ok_or_else(|| TextError::BadType {
        word: preview(text),
    })
}

/// A time of an RRSIG as seconds since 1970 (RFC 4034 section 3.2): fourteen digits are
/// `YYYYMMDDHHmmSS` in UTC, and other digits are the seconds. A date reads from the first second
/// of 1970 to the last second of the field, in 2106, which is the range that the writer writes. A
/// date that does not exist, such as the 30th of February, and a second 60 are refused.
fn time_of(word: &Word) -> Result<u32, TextError> {
    let text = plain(word)?;
    let bad = || TextError::BadTime {
        word: preview(text),
    };
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bad());
    }
    if text.len() != 14 {
        return text.parse::<u32>().map_err(|_| bad());
    }
    // Fourteen ASCII digits, so each slice is digits on a character boundary.
    let field = |range: core::ops::Range<usize>| -> i64 {
        text.get(range)
            .and_then(|digits| digits.parse().ok())
            .unwrap_or(-1)
    };
    let (year, month, day) = (field(0..4), field(4..6), field(6..8));
    let (hour, minute, second) = (field(8..10), field(10..12), field(12..14));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad()),
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err(bad());
    }
    // The days since 1970 of a civil date, by the method of Howard Hinnant's `days_from_civil`,
    // the inverse of the one that writes the date.
    let year_from_march = if month <= 2 { year - 1 } else { year };
    let era = year_from_march.div_euclid(400);
    let year_of_era = year_from_march - era * 400;
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    u32::try_from(seconds).map_err(|_| bad())
}

/// Bytes written in base64 across one word or more, which are joined before they are read, so a
/// split anywhere reads the same. `head` counts the bytes of the record data before them, so the
/// limit holds for the whole record data. No word at all is refused: the text form has no way to
/// write empty data, and the writer writes the generic form for it.
fn base64_of(rtype: RecordType, words: &[Word], head: usize) -> Result<Vec<u8>, TextError> {
    if words.is_empty() {
        return Err(TextError::MissingWords { rtype });
    }
    let limit = RData::MAX_LEN.saturating_sub(head);
    // Four characters of base64 hold three bytes, so no text past this holds bytes that fit.
    let longest = limit.div_ceil(3) * 4;
    let too_long = |bytes: usize| TextError::RdataTooLong {
        bytes: head + bytes,
        limit: RData::MAX_LEN,
    };
    let mut text = String::new();
    for word in words {
        text.push_str(plain(word)?);
        // Checked inside the loop, so a line of many words stops at the limit rather than joining
        // all of them. The size named is the least that base64 of this length holds, with two
        // characters of padding, which is past the limit.
        if text.len() > longest {
            return Err(too_long(text.len().div_ceil(4) * 3 - 2));
        }
    }
    let bytes = crate::base64::read(&text).ok_or_else(|| TextError::BadBase64 {
        word: preview(&text),
    })?;
    match bytes.len() > limit {
        true => Err(too_long(bytes.len())),
        false => Ok(bytes),
    }
}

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
mod tests;
