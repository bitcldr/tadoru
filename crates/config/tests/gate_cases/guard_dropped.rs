//! It must not compile, with the error E0505, as the guard is dropped while its turn is used.

use std::sync::Mutex;

use config::gate::Gate;

pub fn case() {
    let gate = Gate::new(Mutex::new(0_u32));
    let guard = gate.lock();
    let turn = guard.turn();
    drop(guard);
    let _ = turn.state();
}
