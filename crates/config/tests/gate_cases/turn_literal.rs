//! It must not compile, with the error E0451, as a turn is made with a struct literal outside
//! its module.

use std::sync::Mutex;

use config::gate::Turn;

pub fn case() {
    let state = Mutex::new(0_u32);
    let turn = Turn {
        state: &state,
        hold: 1,
    };
    let _ = turn.state();
}
