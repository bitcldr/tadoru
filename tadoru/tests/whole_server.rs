//! The whole server, as an operator runs it: each test starts the built binary on a config root of
//! its own and asks it over real sockets. The fakes that it asks live in the test process, on
//! loopback, and answer from tables, so no question reaches the internet.
//!
//! One test target holds every test, so the helpers link once. One test holds one server and
//! several cases, because a test runner can give each test a process of its own.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step failed.
#![allow(clippy::expect_used)]

mod common;
mod lists;

#[path = "whole_server/answer_reader.rs"]
mod answer_reader;
#[path = "whole_server/authority.rs"]
mod authority;
#[path = "whole_server/blocking.rs"]
mod blocking;
#[path = "whole_server/encrypted.rs"]
mod encrypted;
#[path = "whole_server/forward.rs"]
mod forward;
#[path = "whole_server/lists_by_url.rs"]
mod lists_by_url;
#[path = "whole_server/publisher.rs"]
mod publisher;
// A release build of the server reads no route of the walk, so its walk reaches no fake.
#[cfg(debug_assertions)]
#[path = "whole_server/recursive.rs"]
mod recursive;
// A release build opens no signing.
#[cfg(debug_assertions)]
#[path = "whole_server/held.rs"]
mod held;
#[cfg(debug_assertions)]
#[path = "whole_server/key_import.rs"]
mod key_import;
#[cfg(debug_assertions)]
#[path = "whole_server/resign.rs"]
mod resign;
#[cfg(debug_assertions)]
#[path = "whole_server/restored.rs"]
mod restored;
#[cfg(debug_assertions)]
#[path = "whole_server/rollover.rs"]
mod rollover;
// The scratch root of the tests of the binary in process.
#[cfg(debug_assertions)]
#[allow(dead_code, clippy::unwrap_used)]
#[path = "../src/tests/local_root/scratch.rs"]
mod scratch;
#[path = "whole_server/server.rs"]
mod server;
#[path = "whole_server/signed.rs"]
mod signed;
#[cfg(debug_assertions)]
#[path = "whole_server/signing_health.rs"]
mod signing_health;
#[path = "whole_server/transports.rs"]
mod transports;
#[path = "whole_server/upstream.rs"]
mod upstream;
