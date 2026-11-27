//! The book of the serial witness: the state of the witness that a writer changes with the gate
//! of the applier held.

use std::sync::Mutex;

/// The state of the serial witness behind the gate of the applier, which only a turn of the held
/// gate reaches. The serial witness itself, the copy of its serials and the doubts of the freeze
/// state stay on the manager: a reader reaches each of them with no gate.
#[derive(Default)]
pub(in crate::command) struct WitnessBook {
    /// Each quarantine row, with its `until`, its arc of old serials and its command, by apex in
    /// lowercased wire form, which [`ConfigManager::open_witness`](crate::command::ConfigManager::open_witness) reads at the start. A leaf lock
    /// of its own, so a publish takes no lock of the witness (`command/witness/lists.rs`).
    pub(in crate::command) whole_zone_times:
        Mutex<std::collections::BTreeMap<Vec<u8>, state::QuarantineRow>>,
    /// The apexes whose new history this process said, so each says it once (`command/witness/lists.rs`).
    pub(in crate::command) histories_said: super::lists::Said,
}
