//! The wiring of the local copy of the root in the stop of the binary, read from the source.
//!
//! The tests of the binary run the loop of the withdraws and its last delete on a server of their
//! own, not through `serve_and_stop`. So this reads `tadoru/src/main.rs`. `spawn_routes` starts the
//! loop with `local_root::watch_withdraws`, and keeps what it returns in `Routes`.
//! `serve_and_stop` settles the file with `routes.withdraws.settle` after `stop_runtime(`, when no
//! walk can withdraw a copy any more. A settle before the stop of the runtime leaves a window for a
//! withdraw after it.

#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;

/// The body of the function `name` of `text`: from its `fn` line at column 0 to the first `}` at
/// column 0 after it.
fn body<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = text.find(&format!("\nfn {name}("))? + 1;
    let end = text[start..].find("\n}\n")? + start;
    Some(&text[start..end])
}

/// What is wrong with the wiring of the local root in `text`, the source of `main.rs`, or `None`.
fn wiring_problem(text: &str) -> Option<String> {
    let Some(routes) = body(text, "spawn_routes") else {
        return Some(String::from("main.rs holds no fn spawn_routes"));
    };
    if !routes.contains("local_root::watch_withdraws(") {
        return Some(String::from(
            "spawn_routes no longer starts the loop of the withdraws with local_root::watch_withdraws",
        ));
    }
    let Some(stop) = body(text, "serve_and_stop") else {
        return Some(String::from("main.rs holds no fn serve_and_stop"));
    };
    let Some(runtime) = stop.find("stop_runtime(") else {
        return Some(String::from("serve_and_stop no longer calls stop_runtime("));
    };
    let Some(settle) = stop.find("routes.withdraws.settle(") else {
        return Some(String::from(
            "serve_and_stop no longer calls routes.withdraws.settle(, so a withdraw that the loop \
             did not delete leaves the cache snapshot of the withdrawn copy",
        ));
    };
    (settle < runtime).then(|| {
        String::from(
            "serve_and_stop calls routes.withdraws.settle( before stop_runtime(, so a walk can \
             withdraw a copy after the last delete",
        )
    })
}

#[test]
fn the_stop_settles_the_withdraws_after_the_runtime() {
    let main = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
    let text = fs::read_to_string(&main).expect("main.rs reads");
    assert_eq!(wiring_problem(&text), None);
}

/// The reader refuses each wiring that it guards against.
#[test]
fn the_reader_refuses_a_settle_before_the_runtime_and_a_missing_loop() {
    let good = "\nfn spawn_routes() {\n    local_root::watch_withdraws(a, b, c);\n}\n\
                \nfn serve_and_stop() {\n    stop_runtime(r);\n    routes.withdraws.settle(s);\n}\n";
    assert_eq!(wiring_problem(good), None);
    let early = "\nfn spawn_routes() {\n    local_root::watch_withdraws(a, b, c);\n}\n\
                 \nfn serve_and_stop() {\n    routes.withdraws.settle(s);\n    stop_runtime(r);\n}\n";
    assert!(wiring_problem(early).is_some_and(|problem| problem.contains("before stop_runtime")));
    let none = "\nfn spawn_routes() {\n    local_root::watch_withdraws(a, b, c);\n}\n\
                \nfn serve_and_stop() {\n    stop_runtime(r);\n}\n";
    assert!(wiring_problem(none).is_some_and(|problem| problem.contains("no longer calls routes")));
    let unwatched = "\nfn spawn_routes() {\n}\n\
                     \nfn serve_and_stop() {\n    stop_runtime(r);\n    routes.withdraws.settle(s);\n}\n";
    assert!(wiring_problem(unwatched).is_some_and(|problem| problem.contains("spawn_routes")));
}
