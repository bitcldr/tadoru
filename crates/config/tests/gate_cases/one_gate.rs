//! It compiles: a gate, its guard, a turn, a write through the turn, and a second lock after the
//! guard drops.

use std::sync::Mutex;

use config::gate::{Gate, GateGuard, Turn};

pub fn case() -> u32 {
    let gate = Gate::new(Mutex::new(0_u32));
    {
        let guard: GateGuard<'_, Mutex<u32>> = gate.lock();
        let turn: Turn<'_, Mutex<u32>> = guard.turn();
        *turn.state().lock().unwrap() += 1;
    }
    let guard = gate.lock();
    *guard.turn().state().lock().unwrap()
}
