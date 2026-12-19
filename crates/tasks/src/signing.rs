//! How an exchange of a zone signs: with no key, with the TSIG key that the zone names, or not at
//! all, because the zone names a key that the key set does not hold, or no key set is served. The
//! key is read once, at the start of the exchange, which keeps it to its end.

use std::sync::Arc;

use tadoru_core::{TsigKey, TsigKeys};

/// The key of an exchange, or the name of a key that the set does not hold, so the exchange sends
/// nothing.
pub(crate) type Signing = Result<Option<Arc<TsigKey>>, dns_proto::Name<'static>>;

/// The [`Signing`] of an exchange whose zone names `name`, against the key set `keys` of its
/// start.
pub(crate) fn signing(name: Option<dns_proto::Name<'static>>, keys: Option<&TsigKeys>) -> Signing {
    match name {
        None => Ok(None),
        Some(name) => match keys.and_then(|keys| keys.get(&name)) {
            Some(key) => Ok(Some(Arc::clone(key))),
            None => Err(name),
        },
    }
}
