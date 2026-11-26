//! It must not compile, with the error E0597, as a turn is kept past the end of its guard.

use std::sync::Mutex;

use config::gate::Gate;

pub fn case() {
    let gate = Gate::new(Mutex::new(0_u32));
    let turn;
    {
        let guard = gate.lock();
        turn = guard.turn();
    }
    let _ = turn.state();
}
