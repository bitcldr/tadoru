//! Whether each list of the catalog still answers and still reads
//! (`11-console-parity/02-allow-and-block-lists.md`, "The catalog", task 28).
//!
//! `config::catalog::BLOCKLISTS` is a table built into the server, and a test of `config` holds
//! its rules without the network. This one reads each address with the fetcher of this crate, then
//! reads the body with the reader and the gates of the entry, as a pass does. It needs the network
//! and the trust store of the machine, so `cargo test` skips it, and `extended-checks.yml` runs it:
//!
//! ```text
//! cargo test -p blocklist-sources -- --ignored catalog_lists_answer
//! ```
//!
//! It writes no file and needs no root: the pass of `refresh` writes the pair to the state root,
//! and this stops before that. It proves neither the license nor that the list still suits.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::Duration;

use blocklist::{Action, Compiled, Compiler, Format, gate, header};
use config::Blocking;
use config::catalog::{BLOCKLISTS, KnownList};

use crate::fetch::{Asking, Fetched, Fetcher, Way};
use crate::refresh::FETCH_TIMEOUT;

/// The `blocking.toml` that holds the one source that the console proposes for `list`.
fn text_of(list: &KnownList) -> String {
    let format = match list.format() {
        Format::Auto => "auto",
        Format::Abp => "abp",
    };
    format!(
        "[[source]]\nid = {:?}\nurl = {:?}\naction = {:?}\nformat = {format:?}\nsubtree = {}\n",
        list.id(),
        list.url(),
        list.action().word(),
        list.subtree(),
    )
}

/// Why a body is no list of its entry.
#[derive(Debug, PartialEq, thiserror::Error)]
enum Refused {
    #[error("the entry is not a source: {0}")]
    Entry(String),
    #[error("the reader failed: {0}")]
    Reader(String),
    #[error("the body is refused: {0}")]
    Gate(gate::Refusal),
}

/// How many times an address is asked, where the answer is a failure that may pass.
const TRIES: u32 = 3;

/// How long between two tries.
const PAUSE: Duration = Duration::from_secs(5);

/// The source that the entry becomes, with the numbers that hold it, as a pass reads them.
fn source_of(list: &KnownList) -> Result<(Blocking, gate::Limits), Refused> {
    let blocking = Blocking::from_text(&text_of(list), Path::new("blocking.toml"))
        .map_err(|error| Refused::Entry(error.to_string()))?;
    let limits = match blocking.sources() {
        [source] => blocking.limits_for(source),
        _ => return Err(Refused::Entry(String::from("not one source"))),
    };
    Ok((blocking, limits))
}

/// What reading `body` as `blocking` holds: the number of rules of its action, or why it is
/// refused.
///
/// The reading and the limits are those of the source that the entry becomes, and the gates are
/// those of a first pass: no earlier set to compare with. A published list has a floor of
/// `Limits::RULES` rules of its action, so a body with none is refused by the gate.
fn read(blocking: &Blocking, limits: gate::Limits, body: &[u8]) -> Result<u32, Refused> {
    let [source] = blocking.sources() else {
        return Err(Refused::Entry(String::from("not one source")));
    };
    let size = u64::try_from(body.len()).unwrap_or(u64::MAX);
    let mut compiler = Compiler::new(source.reading());
    compiler
        .read_body(body)
        .map_err(|error| Refused::Reader(error.to_string()))?;
    gate::readable(&compiler.counts(), size, &limits).map_err(Refused::Gate)?;
    let (rules, counts) = compiler.finish();
    let compiled = Compiled {
        id: source.id().clone(),
        rules,
        scope: source.scope(),
        counts,
        inputs: source.inputs(),
    };
    let declared = header::read(body).declared;
    gate::admissible(
        &counts,
        &compiled,
        source.action(),
        None,
        declared,
        size,
        &limits,
    )
    .map_err(Refused::Gate)?;
    let found = match source.action() {
        Action::Block => compiled.rules.block_rules(),
        Action::Allow => compiled.rules.allow_rules(),
    };
    Ok(u32::try_from(found).unwrap_or(u32::MAX))
}

/// One try at the address: the body, or why there is none.
async fn fetch_once(fetcher: &Fetcher, asking: &Asking) -> Result<Vec<u8>, String> {
    // The fetch has its own deadline. This one is a second, outer bound, so a hang of the
    // fetcher itself cannot hold the run.
    let fetched = tokio::time::timeout(
        FETCH_TIMEOUT + Duration::from_secs(30),
        fetcher.fetch(asking, &Way::direct()),
    )
    .await
    .map_err(|_| String::from("no answer before the deadline"))?
    .map_err(|problem| format!("not fetched: {problem}"))?;
    match fetched {
        Fetched::Body { bytes, .. } => Ok(bytes),
        Fetched::NotModified => Err(String::from("answered 304 to a request with no validator")),
    }
}

/// One entry: the line that says how it went. `Ok` is a pass, `Err` is the cause.
///
/// A failure to fetch is tried again after a pause, so a moment of trouble at a publisher does not
/// fail the night. The cause of the last try is the one kept. A body that is read and refused is
/// not tried again: the same body would be refused the same way.
async fn check(fetcher: Fetcher, list: &'static KnownList) -> Result<String, String> {
    let (blocking, limits) = source_of(list).map_err(|why| why.to_string())?;
    let asking = Asking {
        url: list.url().to_owned(),
        etag: None,
        modified: None,
        limit: limits.bytes,
        timeout: FETCH_TIMEOUT,
    };
    let mut tried = 1;
    let bytes = loop {
        match fetch_once(&fetcher, &asking).await {
            Ok(bytes) => break bytes,
            Err(why) if tried >= TRIES => return Err(format!("{why} (after {tried} tries)")),
            Err(_) => {
                tried += 1;
                tokio::time::sleep(PAUSE).await;
            }
        }
    };
    let size = bytes.len();
    let rules = tokio::task::spawn_blocking(move || read(&blocking, limits, &bytes))
        .await
        .map_err(|error| format!("the read did not finish: {error}"))?
        .map_err(|why| why.to_string())?;
    Ok(format!("{size} bytes, {rules} rules"))
}

/// Every entry of `lists`, at once. The failures come back together, each as `id: cause`.
async fn run(fetcher: &Fetcher, lists: &'static [KnownList]) -> (Vec<String>, Vec<String>) {
    let mut tasks = tokio::task::JoinSet::new();
    let mut named = std::collections::HashMap::new();
    for list in lists {
        let fetcher = fetcher.clone();
        let handle = tasks.spawn(check(fetcher, list));
        named.insert(handle.id(), list.id());
    }
    let (mut passed, mut failed) = (Vec::new(), Vec::new());
    while let Some(done) = tasks.join_next_with_id().await {
        match done {
            Ok((task, Ok(said))) => passed.push(format!("{}: {said}", named[&task])),
            Ok((task, Err(why))) => failed.push(format!("{}: {why}", named[&task])),
            Err(error) => failed.push(format!(
                "{}: the check did not finish: {error}",
                named
                    .get(&error.id())
                    .copied()
                    .unwrap_or("a list that no task names")
            )),
        }
    }
    passed.sort();
    failed.sort();
    (passed, failed)
}

#[tokio::test]
#[ignore = "reads the lists of the catalog over the network; extended-checks.yml runs it"]
async fn catalog_lists_answer() {
    let fetcher = Fetcher::new(env!("CARGO_PKG_VERSION")).expect("the trust store of this machine");
    let (passed, failed) = run(&fetcher, BLOCKLISTS).await;
    for line in &passed {
        println!("ok   {line}");
    }
    for line in &failed {
        println!("FAIL {line}");
    }
    assert!(
        failed.is_empty(),
        "{} of {} lists of the catalog failed:\n{}",
        failed.len(),
        BLOCKLISTS.len(),
        failed.join("\n"),
    );
    assert_eq!(passed.len(), BLOCKLISTS.len());
}

#[test]
fn a_body_that_is_not_a_list_is_refused_with_its_cause() {
    let (blocking, limits) = source_of(&BLOCKLISTS[0]).unwrap();
    // More lines than the gate looks at alone, and none of them a name.
    let mut page = String::from("<html><body>\n");
    for index in 0..150 {
        page.push_str(&format!("<p>503 Service Unavailable {index}</p>\n"));
    }
    let why = read(&blocking, limits, page.as_bytes()).unwrap_err();
    assert!(
        matches!(why, Refused::Gate(gate::Refusal::NotAList { .. })),
        "{why:?}"
    );
    assert!(why.to_string().contains("are not names"), "{why}");

    let empty = read(&blocking, limits, b"").unwrap_err();
    assert!(
        matches!(empty, Refused::Gate(gate::Refusal::TooFew { rules: 0, .. })),
        "{empty:?}"
    );
    assert!(empty.to_string().contains("the fewest"), "{empty}");
}

#[test]
fn a_body_of_names_holds_rules_of_the_action_of_its_entry() {
    let list = BLOCKLISTS
        .iter()
        .find(|list| list.format() == Format::Auto && list.action() == Action::Block)
        .expect("the catalog has a block list in the automatic format");
    let (blocking, limits) = source_of(list).unwrap();
    let mut body = String::new();
    for index in 0..2000 {
        body.push_str(&format!("host{index}.example.com\n"));
    }
    assert_eq!(read(&blocking, limits, body.as_bytes()).unwrap(), 2000);
}
