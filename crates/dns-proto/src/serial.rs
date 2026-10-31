//! The order of serials (RFC 1982): a serial is a number in a circle of 2^32.

/// Whether serial `new` is ahead of serial `old` by RFC 1982 section 3.2: the distance from `old`
/// to `new`, modulo 2^32, is between 1 and 2^31 - 1. A distance of exactly 2^31 is no order, so it
/// is not ahead either.
pub fn is_ahead(new: u32, old: u32) -> bool {
    new != old && new.wrapping_sub(old) < 1 << 31
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The edges of the order, by hand: a step of one across the wrap, the last distance that is
    /// ahead, the distance of 2^31 that is no order in either direction, and a serial equal to
    /// itself.
    #[test]
    fn the_order_at_its_edges() {
        assert!(is_ahead(0, 4_294_967_295));
        assert!(!is_ahead(4_294_967_295, 0));
        assert!(is_ahead(2_147_483_647, 0));
        assert!(!is_ahead(0, 2_147_483_647));
        assert!(!is_ahead(2_147_483_648, 0));
        assert!(!is_ahead(0, 2_147_483_648));
        assert!(is_ahead(2_147_483_648, 1));
        assert!(!is_ahead(7, 7));
    }
}
