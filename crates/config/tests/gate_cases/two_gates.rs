//! It compiles: two gates, where a turn of each changes its own state and not the other's.

use std::sync::Mutex;

use config::gate::Gate;

pub fn case() -> (u32, u32) {
    let first = Gate::new(Mutex::new(0_u32));
    let second = Gate::new(Mutex::new(0_u32));
    let first_guard = first.lock();
    let second_guard = second.lock();
    *first_guard.turn().state().lock().unwrap() = 7;
    *second_guard.turn().state().lock().unwrap() = 9;
    let first_seen = *first_guard.turn().state().lock().unwrap();
    let second_seen = *second_guard.turn().state().lock().unwrap();
    (first_seen, second_seen)
}
