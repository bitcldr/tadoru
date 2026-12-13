//! S-5: a row that waits is no way in from outside the crate.

use query_log::flow::Held;

pub fn held(held: &Held) -> usize {
    std::mem::size_of_val(held)
}
