//! The records that deny: NSEC (RFC 4034 section 4), NSEC3 and NSEC3PARAM (RFC 5155).
//!
//! Wire format only. What a denial proves is the resolver's to decide.

use std::borrow::Cow;
use std::fmt;

use crate::name::Name;
use crate::record_type::RecordType;

/// The types present at one owner name, as RFC 4034 section 4.1.2 encodes them.
///
/// The bytes are kept as they arrived, so a record written back is the record that was read. The
/// constructor checks the shape, so no accessor has to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypeBitmap<'a>(Cow<'a, [u8]>);

impl<'a> TypeBitmap<'a> {
    /// The bitmap of these bytes, or `None` where they are not one.
    ///
    /// Each window is a window number, a length from 1 to 32, and that many octets. The windows are
    /// in increasing order. A trailing zero octet is read as zero, as section 4.1.2 asks, rather than
    /// refused: a sender must not write one, and refusing it turns one careless signer into a
    /// failure of every name it signed. An empty list is a bitmap, which RFC 6840 section 6.4
    /// allows for an NSEC3 of an empty non-terminal.
    pub fn new(bytes: impl Into<Cow<'a, [u8]>>) -> Option<Self> {
        let bytes = bytes.into();
        let mut at = 0;
        let mut previous: Option<u8> = None;
        while at < bytes.len() {
            let window = *bytes.get(at)?;
            let length = usize::from(*bytes.get(at + 1)?);
            if length == 0 || length > 32 || previous.is_some_and(|previous| window <= previous) {
                return None;
            }
            bytes.get(at + 2..at + 2 + length)?;
            previous = Some(window);
            at += 2 + length;
        }
        Some(Self(bytes))
    }

    /// The bytes as they arrived.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// An upper bound on the heap that the bitmap holds.
    pub(crate) fn heap_bound(&self) -> usize {
        crate::heap::bytes_bound(&self.0)
    }

    /// Whether the bit of `rtype` is set.
    pub fn contains(&self, rtype: RecordType) -> bool {
        let [window, bit] = rtype.value().to_be_bytes();
        self.windows()
            .find(|(number, _)| *number == window)
            .and_then(|(_, octets)| octets.get(usize::from(bit / 8)))
            .is_some_and(|octet| octet & (0x80 >> (bit % 8)) != 0)
    }

    /// Every type whose bit is set, in increasing order.
    pub fn types(&self) -> impl Iterator<Item = RecordType> + '_ {
        self.windows().flat_map(|(window, octets)| {
            octets.iter().enumerate().flat_map(move |(index, octet)| {
                (0..8u16).filter_map(move |bit| {
                    let set = octet & (0x80 >> bit) != 0;
                    // At most 255 * 256 + 31 * 8 + 7, which is inside a u16.
                    let value = u16::from(window) * 256 + index as u16 * 8 + bit;
                    set.then_some(RecordType::new(value))
                })
            })
        })
    }

    /// The bitmap of these types, with no trailing zero octets.
    pub fn from_types(types: &[RecordType]) -> TypeBitmap<'static> {
        let mut values: Vec<u16> = types.iter().map(|rtype| rtype.value()).collect();
        values.sort_unstable();
        values.dedup();
        let mut bytes = Vec::new();
        let mut at = 0;
        while at < values.len() {
            let [window, _] = values[at].to_be_bytes();
            let mut octets = [0u8; 32];
            let mut used = 0;
            while at < values.len() && values[at].to_be_bytes()[0] == window {
                let bit = values[at].to_be_bytes()[1];
                octets[usize::from(bit / 8)] |= 0x80 >> (bit % 8);
                used = usize::from(bit / 8) + 1;
                at += 1;
            }
            bytes.push(window);
            // At most 32, because a window holds 256 bits.
            bytes.push(used as u8);
            bytes.extend_from_slice(&octets[..used]);
        }
        TypeBitmap(Cow::Owned(bytes))
    }

    pub fn into_owned(self) -> TypeBitmap<'static> {
        TypeBitmap(Cow::Owned(self.0.into_owned()))
    }

    /// The windows, each its number and its octets. The constructor checked the shape.
    fn windows(&self) -> impl Iterator<Item = (u8, &[u8])> + '_ {
        let bytes = self.as_bytes();
        let mut at = 0;
        std::iter::from_fn(move || {
            let window = *bytes.get(at)?;
            let length = usize::from(*bytes.get(at + 1)?);
            let octets = bytes.get(at + 2..at + 2 + length)?;
            at += 2 + length;
            Some((window, octets))
        })
    }
}

/// The types of the bitmap by their names, separated by spaces, as the master file form writes them.
impl fmt::Display for TypeBitmap<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, rtype) in self.types().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{rtype}")?;
        }
        Ok(())
    }
}

/// NSEC (RFC 4034 section 4.1): the next name of the zone in canonical order, and the types at the
/// owner.
///
/// Equal only where the next names are equal byte for byte. The canonical form keeps the case of
/// the next name (RFC 6840 section 5.1), so two records that differ in its case sign differently,
/// and a set must not drop one as a repeat of the other.
#[derive(Debug, Clone)]
pub struct Nsec<'a> {
    pub next_domain_name: Name<'a>,
    pub type_bit_maps: TypeBitmap<'a>,
}

impl PartialEq for Nsec<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.next_domain_name.eq_exact(&other.next_domain_name)
            && self.type_bit_maps == other.type_bit_maps
    }
}

impl Eq for Nsec<'_> {}

/// The hash reads the next name byte for byte, as equality does. The hash of `Name` folds case, so
/// records that differ only in that case would all fall in one bucket.
impl core::hash::Hash for Nsec<'_> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.next_domain_name.wire().hash(state);
        self.type_bit_maps.hash(state);
    }
}

impl Nsec<'_> {
    pub fn into_owned(self) -> Nsec<'static> {
        Nsec {
            next_domain_name: self.next_domain_name.into_owned(),
            type_bit_maps: self.type_bit_maps.into_owned(),
        }
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        self.next_domain_name.write(out);
        out.extend_from_slice(self.type_bit_maps.as_bytes());
    }

    /// Whether the text form gives back the octets of the bitmap. The text names the types, and
    /// its reader builds the shortest bitmap of them. A bitmap with a window whose octets are all
    /// zero, or a zero octet at the end of a window, reads from the wire and is not that one.
    /// [`RData`](crate::RData) writes the generic form where this is false.
    pub(crate) fn has_text_form(&self) -> bool {
        let types: Vec<RecordType> = self.type_bit_maps.types().collect();
        TypeBitmap::from_types(&types).as_bytes() == self.type_bit_maps.as_bytes()
    }
}

/// The master file form: the next name, then the types.
impl fmt::Display for Nsec<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.next_domain_name)?;
        if self.type_bit_maps.types().next().is_some() {
            write!(f, " {}", self.type_bit_maps)?;
        }
        Ok(())
    }
}

/// An NSEC3 hash algorithm. A newtype and not an enum, because an unassigned value has to
/// round-trip (RFC 3597).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nsec3Hash(u8);

impl Nsec3Hash {
    /// SHA-1, the only one assigned (RFC 5155 section 11).
    pub const SHA1: Self = Self(1);

    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u8 {
        self.0
    }
}

/// NSEC3 (RFC 5155 section 3.2). The fields are private, because the salt and the hash each have a
/// length the wire bounds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec3<'a> {
    hash_algorithm: Nsec3Hash,
    flags: u8,
    iterations: u16,
    salt: Cow<'a, [u8]>,
    next_hashed_owner_name: Cow<'a, [u8]>,
    type_bit_maps: TypeBitmap<'a>,
}

impl<'a> Nsec3<'a> {
    /// An NSEC3, or `None` where the salt or the hash is longer than a length octet holds, or the
    /// hash is empty. A zero-length hash covers nothing.
    pub fn new(
        hash_algorithm: Nsec3Hash,
        flags: u8,
        iterations: u16,
        salt: impl Into<Cow<'a, [u8]>>,
        next_hashed_owner_name: impl Into<Cow<'a, [u8]>>,
        type_bit_maps: TypeBitmap<'a>,
    ) -> Option<Self> {
        let (salt, next_hashed_owner_name) = (salt.into(), next_hashed_owner_name.into());
        let fits = salt.len() <= 255 && (1..=255).contains(&next_hashed_owner_name.len());
        fits.then_some(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_hashed_owner_name,
            type_bit_maps,
        })
    }

    pub fn hash_algorithm(&self) -> Nsec3Hash {
        self.hash_algorithm
    }

    /// The whole flags octet. RFC 5155 section 8.2 ignores a record whose flags are not 0 or 1, and
    /// [`Nsec3::opt_out`] alone cannot say that.
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// The Opt-Out flag, the lowest bit (RFC 5155 section 3.1.2.1).
    pub fn opt_out(&self) -> bool {
        self.flags & 1 != 0
    }

    pub fn iterations(&self) -> u16 {
        self.iterations
    }

    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// The hash of the next owner in the chain, as bytes rather than base32hex.
    pub fn next_hashed_owner_name(&self) -> &[u8] {
        &self.next_hashed_owner_name
    }

    pub fn type_bit_maps(&self) -> &TypeBitmap<'a> {
        &self.type_bit_maps
    }

    /// The bytes this record owns beyond its own size.
    pub(crate) fn heap_size(&self) -> usize {
        self.salt.len() + self.next_hashed_owner_name.len() + self.type_bit_maps.as_bytes().len()
    }

    /// An upper bound on the heap that this record holds.
    pub(crate) fn heap_bound(&self) -> usize {
        use crate::heap::bytes_bound;
        crate::heap::sum([
            bytes_bound(&self.salt),
            bytes_bound(&self.next_hashed_owner_name),
            self.type_bit_maps.heap_bound(),
        ])
    }

    pub fn into_owned(self) -> Nsec3<'static> {
        Nsec3 {
            salt: Cow::Owned(self.salt.into_owned()),
            next_hashed_owner_name: Cow::Owned(self.next_hashed_owner_name.into_owned()),
            type_bit_maps: self.type_bit_maps.into_owned(),
            ..self
        }
    }

    /// The octets that [`Self::write`] appends: the length of the data with every name in full.
    pub(crate) fn wire_len(&self) -> usize {
        6 + self.salt.len()
            + self.next_hashed_owner_name.len()
            + self.type_bit_maps.as_bytes().len()
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.hash_algorithm.0, self.flags]);
        out.extend_from_slice(&self.iterations.to_be_bytes());
        // The constructor held both lengths to 255.
        out.push(self.salt.len() as u8);
        out.extend_from_slice(&self.salt);
        out.push(self.next_hashed_owner_name.len() as u8);
        out.extend_from_slice(&self.next_hashed_owner_name);
        out.extend_from_slice(self.type_bit_maps.as_bytes());
    }
}

/// The NSEC3 hash of a name: SHA-1, the only NSEC3 hash algorithm assigned (RFC 5155 section 5).
pub type HashedName = [u8; Nsec3::<'static>::SHA1_LEN];

impl Nsec3<'_> {
    /// The length of a SHA-1 hash, the only NSEC3 hash algorithm assigned.
    pub const SHA1_LEN: usize = 20;

    /// The hash of `name` (RFC 5155 section 5): `IH(salt, x, 0) = H(x || salt)`, then
    /// `IH(salt, x, k) = H(IH(salt, x, k - 1) || salt)`. `x` is the name in canonical wire form.
    /// `sha1` is the hash function of the caller, because this crate holds none.
    pub fn hash<E>(
        name: &Name<'_>,
        salt: &[u8],
        iterations: u16,
        sha1: impl Fn(&[u8]) -> Result<HashedName, E>,
    ) -> Result<HashedName, E> {
        let mut input = Vec::with_capacity(Name::MAX_WIRE + salt.len());
        name.write_canonical(&mut input);
        input.extend_from_slice(salt);
        let mut hash = sha1(&input)?;
        for _ in 0..iterations {
            input.clear();
            input.extend_from_slice(&hash);
            input.extend_from_slice(salt);
            hash = sha1(&input)?;
        }
        Ok(hash)
    }

    /// The owner of the NSEC3 record of `hash` in `zone`, in lower case: the hash in base32hex, in
    /// front of the zone. [`Nsec3::hashed_owner`] reads it back. `None` where that is no name,
    /// because `zone` has more than 222 octets.
    pub fn owner_of(hash: &HashedName, zone: &Name<'_>) -> Option<Name<'static>> {
        // 20 octets give 32 characters.
        let mut wire = vec![32];
        wire.extend(base32hex(hash));
        wire.extend_from_slice(zone.wire());
        // The length of a label is below the code of each letter.
        wire.make_ascii_lowercase();
        let (name, _) = Name::parse(&wire, 0).ok()?;
        Some(name.into_owned())
    }

    /// The SHA-1 hash that `owner` spells, where it is one label of base32hex in front of `zone`,
    /// or `None`. That is the owner an NSEC3 record of `zone` must have (RFC 5155 section 3).
    ///
    /// Exactly 32 characters for 20 octets. A 33rd character of zero bits decodes to the same hash,
    /// and it is not a canonical owner.
    pub fn hashed_owner(owner: &Name<'_>, zone: &Name<'_>) -> Option<HashedName> {
        if owner.parent().is_none_or(|parent| parent != *zone) {
            return None;
        }
        let label = owner.labels().next()?;
        if label.len() != 32 {
            return None;
        }
        Self::hash_from_base32hex(label)?.try_into().ok()
    }

    /// Base32hex (RFC 4648 section 7) back to bytes, with the letters in either case and no
    /// padding. `None` for a character outside the alphabet or bits left over that are not zero.
    pub fn hash_from_base32hex(text: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(text.len() * 5 / 8);
        let (mut buffer, mut bits) = (0u32, 0u32);
        for character in text {
            let value = match character.to_ascii_uppercase() {
                digit @ b'0'..=b'9' => digit - b'0',
                letter @ b'A'..=b'V' => letter - b'A' + 10,
                _ => return None,
            };
            buffer = (buffer << 5) | u32::from(value);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((buffer >> bits) as u8);
            }
        }
        let leftover = buffer & ((1 << bits) - 1);
        (leftover == 0).then_some(out)
    }
}

/// The master file form of RFC 5155 section 3.3: the algorithm, the flags and the iterations as
/// numbers, the salt in hex or `-` where it is empty, the next hash in base32hex, then the types.
impl fmt::Display for Nsec3<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} ",
            self.hash_algorithm.0, self.flags, self.iterations
        )?;
        write_salt(f, &self.salt)?;
        f.write_str(" ")?;
        write_base32hex(f, &self.next_hashed_owner_name)?;
        if self.type_bit_maps.types().next().is_some() {
            write!(f, " {}", self.type_bit_maps)?;
        }
        Ok(())
    }
}

/// NSEC3PARAM (RFC 5155 section 4.2): the parameters a zone's own servers hash with. A validator
/// does not read it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec3Param<'a> {
    hash_algorithm: Nsec3Hash,
    flags: u8,
    iterations: u16,
    salt: Cow<'a, [u8]>,
}

impl<'a> Nsec3Param<'a> {
    /// The parameters, or `None` where the salt is longer than a length octet holds.
    pub fn new(
        hash_algorithm: Nsec3Hash,
        flags: u8,
        iterations: u16,
        salt: impl Into<Cow<'a, [u8]>>,
    ) -> Option<Self> {
        let salt = salt.into();
        (salt.len() <= 255).then_some(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
        })
    }

    pub fn hash_algorithm(&self) -> Nsec3Hash {
        self.hash_algorithm
    }

    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn iterations(&self) -> u16 {
        self.iterations
    }

    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    pub fn into_owned(self) -> Nsec3Param<'static> {
        Nsec3Param {
            salt: Cow::Owned(self.salt.into_owned()),
            ..self
        }
    }

    /// The octets that [`Self::write`] appends: the length of the data with every name in full.
    pub(crate) fn wire_len(&self) -> usize {
        5 + self.salt.len()
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.hash_algorithm.0, self.flags]);
        out.extend_from_slice(&self.iterations.to_be_bytes());
        // The constructor held the length to 255.
        out.push(self.salt.len() as u8);
        out.extend_from_slice(&self.salt);
    }
}

/// The master file form: the algorithm, the flags, the iterations, and the salt in hex or `-`.
impl fmt::Display for Nsec3Param<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} ",
            self.hash_algorithm.0, self.flags, self.iterations
        )?;
        write_salt(f, &self.salt)
    }
}

/// A salt in hex, or `-` for none (RFC 5155 section 3.3).
fn write_salt(f: &mut fmt::Formatter<'_>, salt: &[u8]) -> fmt::Result {
    if salt.is_empty() {
        return f.write_str("-");
    }
    for byte in salt {
        write!(f, "{byte:02X}")?;
    }
    Ok(())
}

/// Bytes in base32hex, unpadded (RFC 4648 section 7), the form of an NSEC3 hash.
fn write_base32hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    base32hex(bytes).try_for_each(|character| fmt::Write::write_char(f, char::from(character)))
}

/// The characters of `bytes` in base32hex, with capital letters and no padding.
fn base32hex(bytes: &[u8]) -> impl Iterator<Item = u8> {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    (0..(bytes.len() * 8).div_ceil(5)).map(|at| {
        let bit = at * 5;
        let octet = |at: usize| u16::from(bytes.get(at).copied().unwrap_or_default());
        let pair = (octet(bit / 8) << 8) | octet(bit / 8 + 1);
        ALPHABET[usize::from((pair >> (11 - bit % 8)) & 0x1F)]
    })
}

impl Nsec3Param<'_> {
    /// An upper bound on the heap that these parameters hold.
    pub(crate) fn heap_bound(&self) -> usize {
        crate::heap::bytes_bound(&self.salt)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The bitmap of the example NSEC of RFC 4034 section 4.3: A MX RRSIG NSEC TYPE1234. The RFC
    /// prints 37 bytes: window 0 of six octets, then window 4 of 27, whose last octet holds 1234.
    fn example() -> Vec<u8> {
        let mut bytes = vec![0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x1b];
        bytes.extend_from_slice(&[0; 26]);
        bytes.push(0x20);
        assert_eq!(bytes.len(), 37);
        bytes
    }

    #[test]
    fn the_example_bitmap_of_rfc_4034() {
        let bitmap = TypeBitmap::new(example()).unwrap();
        let types: Vec<u16> = bitmap.types().map(RecordType::value).collect();
        assert_eq!(types, [1, 15, 46, 47, 1234]);
        for rtype in [1, 15, 46, 47, 1234] {
            assert!(bitmap.contains(RecordType::new(rtype)), "{rtype}");
        }
        for rtype in [0, 2, 16, 48, 1233, 1235, 65535] {
            assert!(!bitmap.contains(RecordType::new(rtype)), "{rtype}");
        }
        let written = TypeBitmap::from_types(&[1, 15, 46, 47, 1234].map(RecordType::new));
        assert_eq!(written.as_bytes(), example());
    }

    /// Every type, alone, through `from_types` and back.
    #[test]
    fn every_type_round_trips() {
        for value in 0..=u16::MAX {
            let rtype = RecordType::new(value);
            let bitmap = TypeBitmap::from_types(&[rtype]);
            assert!(
                TypeBitmap::new(bitmap.as_bytes().to_vec()).is_some(),
                "{value}"
            );
            assert!(bitmap.contains(rtype), "{value}");
            assert_eq!(bitmap.types().collect::<Vec<_>>(), [rtype], "{value}");
            let other = RecordType::new(value ^ 1);
            assert!(!bitmap.contains(other), "{value}");
        }
    }

    /// The two shapes the reader refuses: a window of length 0 or past 32, and windows out of
    /// increasing order. A trailing zero octet and an empty list are read.
    #[test]
    fn the_refused_shapes() {
        assert!(
            TypeBitmap::new(&b"\x00\x00"[..]).is_none(),
            "a window of no octets"
        );
        assert!(
            TypeBitmap::new(&[&[0, 33][..], &[0; 33]].concat()[..]).is_none(),
            "past 32"
        );
        assert!(
            TypeBitmap::new(&b"\x01\x01\x40\x00\x01\x40"[..]).is_none(),
            "out of order"
        );
        assert!(
            TypeBitmap::new(&b"\x00\x01\x40\x00\x01\x40"[..]).is_none(),
            "a window twice"
        );
        assert!(
            TypeBitmap::new(&b"\x00\x02\x40"[..]).is_none(),
            "a window cut short"
        );
        assert!(TypeBitmap::new(&b"\x00"[..]).is_none(), "no length");
        let trailing = TypeBitmap::new(&b"\x00\x02\x40\x00"[..]).unwrap();
        assert_eq!(trailing.types().collect::<Vec<_>>(), [RecordType::new(1)]);
        let empty = TypeBitmap::new(&b""[..]).unwrap();
        assert_eq!(empty.types().count(), 0);
    }

    #[test]
    fn the_master_file_forms() {
        let nsec = Nsec {
            next_domain_name: Name::from_text("host.example.com").unwrap(),
            type_bit_maps: TypeBitmap::new(example()).unwrap(),
        };
        assert_eq!(
            nsec.to_string(),
            "host.example.com. A MX RRSIG NSEC TYPE1234"
        );
        let nsec3 = Nsec3::new(
            Nsec3Hash::SHA1,
            1,
            12,
            vec![0xAA, 0xBB, 0xCC, 0xDD],
            vec![0; 20],
            TypeBitmap::from_types(&[RecordType::A]),
        )
        .unwrap();
        assert_eq!(
            nsec3.to_string(),
            "1 1 12 AABBCCDD 00000000000000000000000000000000 A"
        );
        let param = Nsec3Param::new(Nsec3Hash::SHA1, 0, 0, vec![]).unwrap();
        assert_eq!(param.to_string(), "1 0 0 -");
    }

    /// Base32hex of RFC 4648 section 10, unpadded.
    #[test]
    fn base32hex_by_rfc_4648() {
        struct Hex<'a>(&'a [u8]);
        impl fmt::Display for Hex<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_base32hex(f, self.0)
            }
        }
        let cases = [
            ("", ""),
            ("f", "CO"),
            ("fo", "CPNG"),
            ("foo", "CPNMU"),
            ("foob", "CPNMUOG"),
            ("fooba", "CPNMUOJ1"),
            ("foobar", "CPNMUOJ1E8"),
        ];
        for (text, expected) in cases {
            assert_eq!(Hex(text.as_bytes()).to_string(), expected, "{text}");
        }
    }

    /// Base32hex reads in either case, and the RFC 4648 section 10 vectors read back.
    #[test]
    fn base32hex_reads_either_case_and_refuses_the_rest() {
        let upper = Nsec3::hash_from_base32hex(b"0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM").unwrap();
        let lower = Nsec3::hash_from_base32hex(b"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom").unwrap();
        assert_eq!(upper, lower);
        assert_eq!(upper.len(), Nsec3::SHA1_LEN);
        assert_eq!(
            Nsec3::hash_from_base32hex(b"CPNMUOJ1E8").unwrap(),
            b"foobar"
        );
        assert_eq!(
            Nsec3::hash_from_base32hex(b"CPNMUOJ1E8W"),
            None,
            "W is past V"
        );
        assert_eq!(
            Nsec3::hash_from_base32hex(b"CP"),
            None,
            "bits left over that are not zero"
        );
    }

    /// A SHA-1 owner is 32 characters. A 33rd of zero bits decodes to the same hash, and it is not
    /// taken. Nor is an owner of another zone, or one two labels in front of it.
    #[test]
    fn an_owner_label_is_32_characters() {
        let name = |text: &str| Name::from_text(text).unwrap();
        let zone = name("example");
        let owner = |text: &str| Nsec3::hashed_owner(&name(text), &zone);
        assert!(owner("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example").is_some());
        assert!(owner("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom0.example").is_none());
        assert!(owner("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.other").is_none());
        assert!(owner("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.a.example").is_none());
    }

    fn parse(rtype: RecordType, payload: &[u8]) -> crate::RData<'_> {
        crate::RData::parse(payload, rtype, 0..payload.len()).expect("a payload this test wrote")
    }

    /// Each type reads from hand-written bytes, and writes back the same bytes.
    #[test]
    fn each_type_reads_and_writes_back() {
        let nsec = [b"\x04host\x07example\x03com\x00".as_slice(), &example()].concat();
        let nsec3 = [
            &[1, 1, 0, 12, 4, 0xAA, 0xBB, 0xCC, 0xDD, 20][..],
            &[7; 20],
            &[0, 1, 0x40],
        ]
        .concat();
        let param = [1, 0, 0, 12, 4, 0xAA, 0xBB, 0xCC, 0xDD];
        for (rtype, bytes) in [
            (RecordType::NSEC, &nsec[..]),
            (RecordType::NSEC3, &nsec3[..]),
            (RecordType::NSEC3PARAM, &param[..]),
        ] {
            let rdata = parse(rtype, bytes);
            assert_eq!(rdata.record_type(), rtype);
            let mut written = Vec::new();
            rdata.write(&mut written);
            assert_eq!(written, bytes, "{rtype}");
        }
        let crate::RData::Nsec3(read) = parse(RecordType::NSEC3, &nsec3) else {
            panic!("an NSEC3");
        };
        assert_eq!(
            (read.hash_algorithm(), read.iterations(), read.salt()),
            (Nsec3Hash::SHA1, 12, &[0xAA, 0xBB, 0xCC, 0xDD][..])
        );
        assert!(read.opt_out());
        assert_eq!(read.next_hashed_owner_name(), [7; 20]);
        assert!(read.type_bit_maps().contains(RecordType::A));
    }

    /// The three types are typed, so none can be built opaque.
    #[test]
    fn an_opaque_denial_cannot_be_built() {
        for rtype in [RecordType::NSEC, RecordType::NSEC3, RecordType::NSEC3PARAM] {
            assert!(crate::UnknownRdata::new(rtype, &[0]).is_none(), "{rtype}");
        }
    }

    /// Two records whose next names differ only in case are two records, and each writes back as it
    /// arrived.
    #[test]
    fn nsec_equality_reads_the_case() {
        let nsec = |next: &str| Nsec {
            next_domain_name: Name::from_text(next).unwrap(),
            type_bit_maps: TypeBitmap::from_types(&[RecordType::A]),
        };
        assert_ne!(nsec("Host.example"), nsec("host.example"));
        assert_eq!(nsec("Host.example"), nsec("Host.example"));
        let mut written = Vec::new();
        crate::RData::Nsec(nsec("Host.Example")).write(&mut written);
        let read = parse(RecordType::NSEC, &written);
        assert_eq!(read, crate::RData::Nsec(nsec("Host.Example")));
    }

    /// The canonical form of an NSEC keeps the case of its Next Domain Name (RFC 6840 section 5.1).
    #[test]
    fn an_nsec_keeps_its_case_in_canonical_form() {
        let nsec = crate::RData::Nsec(Nsec {
            next_domain_name: Name::from_text("Host.Example.COM").unwrap(),
            type_bit_maps: TypeBitmap::from_types(&[RecordType::A]),
        });
        let mut canonical = Vec::new();
        nsec.write_canonical(&mut canonical).unwrap();
        assert!(canonical.starts_with(b"\x04Host\x07Example\x03COM\x00"));
    }

    #[test]
    fn opt_out_is_the_lowest_flag() {
        let bitmap = || TypeBitmap::from_types(&[]);
        assert!(
            Nsec3::new(Nsec3Hash::SHA1, 1, 0, vec![], vec![1], bitmap())
                .unwrap()
                .opt_out()
        );
        assert!(
            !Nsec3::new(Nsec3Hash::SHA1, 0, 0, vec![], vec![1], bitmap())
                .unwrap()
                .opt_out()
        );
        let odd = Nsec3::new(Nsec3Hash::SHA1, 3, 0, vec![], vec![1], bitmap()).unwrap();
        assert!(
            odd.opt_out() && odd.flags() == 3,
            "flags says what opt_out cannot"
        );
        assert!(
            Nsec3::new(Nsec3Hash::SHA1, 0, 0, vec![], vec![], bitmap()).is_none(),
            "an empty hash"
        );
        assert!(
            Nsec3::new(Nsec3Hash::SHA1, 0, 0, vec![0; 256], vec![1], bitmap()).is_none(),
            "a long salt"
        );
    }

    /// `hashed_owner` reads what `owner_of` writes, in either case. The longest zone that leaves
    /// room for a hash has 222 octets.
    #[test]
    fn the_owner_of_a_hash_reads_back_and_fits_up_to_222_octets() {
        let hash: HashedName = std::array::from_fn(|at| (at * 13) as u8);
        let zone = |last: usize| {
            let labels = [63, 63, 63, last].map(|length| "a".repeat(length));
            Name::from_text(&labels.join(".")).unwrap()
        };
        for zone in [
            Name::root(),
            Name::from_text("Example.test").unwrap(),
            zone(28),
        ] {
            let owner = Nsec3::owner_of(&hash, &zone).unwrap();
            assert_eq!(owner.wire()[0], 32);
            assert!(!owner.wire().iter().any(u8::is_ascii_uppercase));
            assert_eq!(owner.wire()[33..], zone.wire().to_ascii_lowercase());
            assert_eq!(Nsec3::hashed_owner(&owner, &zone), Some(hash));
        }
        assert_eq!(zone(28).wire_len(), 222);
        assert_eq!(zone(29).wire_len(), 223);
        assert_eq!(Nsec3::owner_of(&hash, &zone(29)), None);
    }

    /// The hash function of the caller sees the name in small letters with the salt, then each hash
    /// with the salt. The hashes of the RFC are in the tests of the crates that have a SHA-1.
    #[test]
    fn a_hash_goes_through_each_iteration_with_the_salt() {
        let seen = std::cell::RefCell::new(Vec::new());
        let count = |octets: &[u8]| {
            seen.borrow_mut().push(octets.to_vec());
            Ok::<_, ()>([seen.borrow().len() as u8; 20])
        };
        let name = Name::from_text("A.Example").unwrap();
        assert_eq!(Nsec3::hash(&name, b"\xAB\xCD", 2, count), Ok([3; 20]));
        let round = |hash: u8| [&[hash; 20][..], b"\xAB\xCD"].concat();
        assert_eq!(
            *seen.borrow(),
            [b"\x01a\x07example\x00\xAB\xCD".to_vec(), round(1), round(2)]
        );
        assert_eq!(Nsec3::hash(&name, &[], 0, |_| Err("none")), Err("none"));
    }
}
