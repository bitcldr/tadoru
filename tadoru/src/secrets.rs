//! The secrets of this node, under `secrets/node/` of the state root
//! (`11-console-parity/07-web-service.md`, "The secrets of a node", ADR-343).
//!
//! [`files`] holds the checks, the read, and the order of a write and of a clear.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        unused_imports,
        reason = "task 7d of 07-web-service.md adds the secret task"
    )
)]
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused_imports,
        reason = "task 7d of 07-web-service.md calls the write and the clear"
    )
)]

mod files;

pub(crate) use files::{Files, Held, Outcome};
