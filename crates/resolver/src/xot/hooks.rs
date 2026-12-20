//! The hooks of the tests of `xot`: the pauses of a show of the identity. Only the tests of this
//! crate set them. A build with no test has the fallback of each, which does nothing.

/// The points of the hooks in a test.
#[cfg(test)]
pub(crate) mod points;

/// The points of the hooks outside the tests, where nothing happens.
#[cfg(not(test))]
pub(crate) mod points {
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
