//! Readers of certificate files, which more than one crate needs: the PEM files of the trust store
//! of this machine, read with a bound, and the reader of a PKCS #12 file.
//!
//! The crate reads certificates and judges none. The TLS clients and their checks stay with the
//! callers. It depends on no crate of the workspace, so a crate that reads the trust store does not
//! build the configuration and the stores for it.

mod password;
pub mod pkcs12;
pub mod trust_store;

pub use password::Password;
