//! The form in which a private key is stored.

use zeroize::Zeroizing;

/// A private key as a PKCS #8 file (RFC 5958), without encryption.
///
/// The octets are wiped when this drops, and also when a panic unwinds. An abort of the process
/// wipes nothing. The type has no `Debug`, no `Display`, no `Clone` and no public read. A derived
/// `Debug` is no way out: older releases of `Zeroizing` print what they hold. The buffer never
/// grows, because a growth leaves the old octets in freed memory.
///
/// ```
/// let key = signer::Pkcs8::new(zeroize::Zeroizing::new(vec![0]));
/// drop(key);
/// ```
///
/// The octets are private to this crate:
///
/// ```compile_fail,E0624
/// let key = signer::Pkcs8::new(zeroize::Zeroizing::new(vec![0]));
/// key.octets();
/// ```
pub struct Pkcs8(Zeroizing<Vec<u8>>);

impl Pkcs8 {
    /// The longest key that a key file or an import takes. An RSA key of 4096 bits has about 2400
    /// octets, and the rest is room for attributes.
    pub(crate) const MAX_OCTETS: usize = 4096;

    /// Takes the octets as they are. [`SigningKey::from_pkcs8`](crate::SigningKey::from_pkcs8)
    /// judges them.
    ///
    /// The wipe covers the buffer that arrives here and no earlier copy of it. So the caller
    /// reserves the whole length before it reads or decodes the first octet.
    pub fn new(octets: Zeroizing<Vec<u8>>) -> Self {
        Self(octets)
    }

    pub(crate) fn octets(&self) -> &[u8] {
        &self.0
    }
}
