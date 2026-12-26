//! It must not compile, with the error E0277, as the guard goes to another thread.

use std::sync::Mutex;

use config::gate::Gate;

pub fn case() {
    let gate = Gate::new(Mutex::new(0_u32));
    let guard = gate.lock();
    std::thread::scope(|threads| {
        threads.spawn(move || drop(guard));
    });
}
