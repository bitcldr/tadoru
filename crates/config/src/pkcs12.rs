//! The reader of a PKCS #12 file, with the password as a secret of the server.
//!
//! The reader is `cert_files::pkcs12`, which takes the password as a `cert_files::Password`
//! borrowed from its secret. These keep the old path and the old signatures, and borrow the text of
//! the secret for each open, so the text stays with the secret, which wipes it.

pub use cert_files::pkcs12::{
    LeftOut, MAX_BAGS, MAX_FILE, MAX_SAFES, MAX_SALT, Opened, Reached, Unopened,
};

/// Opens a PKCS #12 file with its password, as [`cert_files::pkcs12::open`] does.
pub fn open(file: &[u8], password: &tadoru_core::Secret) -> Result<Opened, Unopened> {
    cert_files::pkcs12::open(file, &cert_files::Password::new(password.expose()))
}

/// `open`, with how far it went in `reached`, as [`cert_files::pkcs12::open_noting`] does. For
/// the oracle of a fuzz target.
#[doc(hidden)]
pub fn open_noting(
    file: &[u8],
    password: &tadoru_core::Secret,
    reached: &mut Reached,
) -> Result<Opened, Unopened> {
    cert_files::pkcs12::open_noting(file, &cert_files::Password::new(password.expose()), reached)
}
