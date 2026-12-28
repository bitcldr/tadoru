//! The read of the key that a person brings, for a caller with no dependency on `signer`: the route
//! of the API.
//!
//! The key goes into the wiped buffers of [`Import`]. The input stays with the caller, who wipes it.

use signer::Import;
pub use signer::{ImportError, KeyError};
use zone::{PolicyAlgorithm, ZoneId};

use super::import::KeyImport;
use super::rollover::bring::RolloverKey;
use super::version::algorithm_of;

impl KeyImport {
    /// The most octets of a key file that is read.
    pub const MAX_OCTETS: usize = Import::MAX_OCTETS;

    /// The import of the key that `input` holds, in PEM or DER, into `zone`.
    ///
    /// # Errors
    ///
    /// Where `input` is not one private key of PKCS #8 with no encryption. No variant has an octet
    /// of it.
    pub fn read(
        zone: ZoneId,
        mut input: &[u8],
        algorithm: Option<PolicyAlgorithm>,
        may_replace: bool,
    ) -> Result<Self, ImportError> {
        Ok(Self {
            zone,
            key: Import::read_from(&mut input)?,
            algorithm: algorithm.map(algorithm_of),
            may_replace,
            first_write: None,
        })
    }
}

impl RolloverKey {
    /// The key that `input` holds, in PEM or DER.
    ///
    /// # Errors
    ///
    /// As those of [`KeyImport::read`].
    pub fn read(mut input: &[u8]) -> Result<Self, ImportError> {
        Ok(Self {
            key: Import::read_from(&mut input)?,
            first_write: None,
        })
    }
}
