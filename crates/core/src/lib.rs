//! Shared domain types: cache keys, query context pieces, config snapshot types.
//!
//! This crate exists to keep dependency arrows pointing one way (for example,
//! cache keys live here so `resolver` can depend on `cache` and never the
//! reverse). See docs/00-project/01-architecture.md.
pub mod command;
pub mod key;
pub mod secret;
pub mod value;
pub mod verifier;

pub use command::{ChangeOrigin, CommandId, CommandState};
pub use key::{CacheKey, Generation};
pub use secret::Secret;
pub use value::{Denial, NegativeAnswer, RecordSet, Validation, Value};
pub use verifier::{
    Presented, VerifierError, hash_password, hash_token, token_matches, verify_password,
};
