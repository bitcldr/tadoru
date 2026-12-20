//! The hooks of the tests of `xot`: the pauses of a show of the identity, the IDs that a test sets
//! for the draws of a link, the stream under TLS that a test holds, and the calls before each frame
//! of an exchange and before its result. Only the tests of this crate set them. A build with no test has the fallback of
//! each, which does nothing.

/// The points of the hooks in a test.
#[cfg(test)]
pub(crate) mod points;

/// The points of the hooks outside the tests, where nothing happens.
#[cfg(not(test))]
pub(crate) mod points {
    /// The stream under TLS of a link.
    pub(crate) type Io = tokio::net::TcpStream;

    /// The stream of a link as it is.
    #[inline(always)]
    pub(crate) fn wrapped(tcp: Io) -> Io {
        tcp
    }

    #[inline(always)]
    pub(crate) fn before_frame() {}

    #[inline(always)]
    pub(crate) fn before_result() {}

    pub(crate) type Drawn = ();

    #[inline(always)]
    pub(crate) fn drawn_id(_: &mut Drawn) -> Option<u16> {
        None
    }

    pub(crate) type ShowPauses = ();

    #[inline(always)]
    pub(crate) fn show_before_lock(_: &ShowPauses) {}

    #[inline(always)]
    pub(crate) fn show_inside_lock(_: &ShowPauses) {}
}

#[cfg(test)]
pub(crate) use points::*;
#[cfg(not(test))]
pub(crate) use points::*;
