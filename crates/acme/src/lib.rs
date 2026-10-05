//! The ACME client of the encrypted listeners (RFC 8555): it gets a certificate from an authority,
//! such as Let's Encrypt, and renews it before it expires.
//!
//! The protocol part has no IO. It builds the signed requests, writes the certificate signing
//! request and the challenge certificate, and reads the answers of the authority. The IO part sends
//! the requests, answers the challenges, and writes `pki/acme/`. Nothing on the query path depends
//! on this crate, and it does not depend on `server`. The binary wires the two together
//! (`08-encrypted-transports/06-acme.md`).

pub mod client;
pub mod der;
pub mod jws;
pub mod order;
pub mod responder;
pub mod rotate;
pub mod run;
pub mod store;
pub mod task;

#[cfg(test)]
mod testing;
