//! A serial of an SOA record in a file or a JSON body: the plain number, as it was before the
//! server gave serials a type of their own. For `#[serde(with = "settings::serial_number")]` on a
//! field of `dns_proto::Serial`, and `settings::serial_number::option` on one of
//! `Option<dns_proto::Serial>`.

use dns_proto::Serial;
use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer};

/// Write `serial` as its number.
///
/// # Errors
///
/// Any error of `serializer`.
pub fn serialize<S: Serializer>(serial: &Serial, serializer: S) -> Result<S::Ok, S::Error> {
    serial.value().serialize(serializer)
}

/// Read a serial from its number.
///
/// # Errors
///
/// Any error of `deserializer`, such as a value that is no `u32`.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Serial, D::Error> {
    u32::deserialize(deserializer).map(Serial::new)
}

/// The same for `Option<Serial>`: `None` as no value, and a serial as its number.
pub mod option {
    use dns_proto::Serial;
    use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer};

    /// Write `serial` as its number, or as no value.
    ///
    /// # Errors
    ///
    /// Any error of `serializer`.
    // The signature is the one `serde(with)` calls: it passes a reference to the field.
    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(
        serial: &Option<Serial>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serial.map(Serial::value).serialize(serializer)
    }

    /// Read a serial from its number, or no value.
    ///
    /// # Errors
    ///
    /// Any error of `deserializer`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Serial>, D::Error> {
        Option::<u32>::deserialize(deserializer).map(|serial| serial.map(Serial::new))
    }
}
