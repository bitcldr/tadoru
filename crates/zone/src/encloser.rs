//! The closest encloser of a name (RFC 4592 section 3.3.1): the longest existing ancestor of a name
//! that does not exist.

use crate::{Zone, strip_label};

impl Zone {
    /// The key of the closest encloser of a name that the zone does not hold, whose key is `full`.
    /// A lookup finds the wildcard by it, and a proof of denial names it.
    pub(crate) fn encloser<'k>(&self, full: &'k [u8]) -> Option<&'k [u8]> {
        // One label up from the name. A caller reaches here only once the name itself is missing
        // from `names`, and the apex is always there, so the name holds strictly more labels than
        // the apex and this is never the root.
        let mut ancestor = strip_label(full);
        loop {
            // `None` is unreachable: a descendant's key ends in the apex's own key, byte for byte,
            // and the apex is always in `names`. No panic, because a query path that can panic is
            // a query path a bug can stop.
            let candidate = ancestor?;
            // The owner of a cut exists, though the zone holds no data there.
            if self.names.contains_key(candidate)
                || self.empty.contains(candidate)
                || (!self.cuts.is_empty() && self.cuts.contains_key(candidate))
            {
                return Some(candidate);
            }
            ancestor = strip_label(candidate);
        }
    }
}
