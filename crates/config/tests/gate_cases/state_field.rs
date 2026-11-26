//! It must not compile, with the error E0616, as the state of a gate is read as a field with no
//! turn.

use std::sync::Mutex;

use config::gate::Gate;

pub fn case() {
    let gate = Gate::new(Mutex::new(0_u32));
    let state = &gate.state;
    let _ = state.lock();
}
