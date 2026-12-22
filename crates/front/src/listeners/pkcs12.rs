//! The reads of a PKCS #12 file that a change of the file and its password, and the settle of its
//! staged password, run inside the gate of one read at a time.

use super::{Listeners, certificates};

impl Listeners {
    /// Which of the two passwords opens the PKCS #12 file at `path`: `first`, then `then`, on one
    /// read of the file, inside the gate of one read at a time.
    pub(crate) fn pkcs12_opens(
        &self,
        path: &std::path::Path,
        first: &tadoru_core::Secret,
        then: certificates::Password<'_>,
    ) -> (crate::secrets::Opens, certificates::FileJudged) {
        let entered = self.pkcs12.enter();
        let opens = certificates::pkcs12_opens(path, first, then);
        drop(entered);
        opens
    }

    /// Read the pinned PKCS #12 file of a change with `password`, inside the gate, with every
    /// check of a read, and keep nothing.
    pub(crate) fn pkcs12_try_pinned(
        &self,
        pinned: &certificates::Pinned,
        password: certificates::Password<'_>,
    ) -> Result<(), certificates::Refusal> {
        let entered = self.pkcs12.enter();
        let loaded = certificates::see_pinned(pinned, password, &mut None).map(drop);
        drop(entered);
        loaded
    }

    /// [`Listeners::pkcs12_opens`] on the pinned file of a live change, read from its descriptor.
    pub(crate) fn pkcs12_opens_pinned(
        &self,
        pinned: &certificates::Pinned,
        first: &tadoru_core::Secret,
        then: certificates::Password<'_>,
    ) -> (crate::secrets::Opens, certificates::FileJudged) {
        let entered = self.pkcs12.enter();
        let opens = certificates::pinned_opens(pinned, first, then);
        drop(entered);
        opens
    }
}
