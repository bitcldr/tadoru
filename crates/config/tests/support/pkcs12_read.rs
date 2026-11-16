//! The input of the fuzz target `pkcs12_read`, and what it holds the reader of a PKCS #12 file to.
//! The target and `tests/regressions.rs` share this file. The fuzz build reads with the bounds of a
//! fuzz build, and the replay under `cargo test` with the bounds of a server, because `open` takes
//! the bounds of its build. So a crash that hangs on the bounds of a fuzz build may not come back in
//! the replay: its named test goes in `src/pkcs12/tests`, and opens the input with
//! `open_within(&input, &secret(..), Bounds::FUZZ)`, which runs the judge of the bags too.
//!
//! An input is the whole file, any bytes, as `tls_pkcs12_file` will name it. The target opens it
//! with `config::pkcs12::open_noting` three times: with `secret`, the password of most seeds, with
//! the empty text, which tries both forms of the empty password, and with `another-password`, the
//! password of one seed. Each open says how far it went: whether its preflight passed, and whether
//! its MAC passed (decision 668). A fuzz build (`cfg(fuzzing)`) bounds each KDF to 16 iterations
//! and a file to 64 iterations in all, so an input costs little. The seeds come from
//! `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds` (`src/pkcs12/tests/seeds.rs`).
//!
//! What the reader must hold (`11-console-parity/07-web-service.md`, task 11c):
//!
//! - It never panics.
//! - A file past 64 KiB is refused as too large, with its size. No other file is refused so, and
//!   no such file opens.
//! - No refusal holds a password.
//! - The preflight does not hang on the password: it passes for all three or for none, and where
//!   it fails, all three get the same refusal.
//! - The MAC alone refuses a password that it does not take: an open whose MAC failed is
//!   `Refused`, or for the empty text `OverBudget`, where the budget allows no second try. An open
//!   whose MAC passed opens, or is refused after it with something other than `Refused`.
//! - At most one of the three passwords passes the MAC.
//! - A file that opens is refused with one more byte after it, or with its last byte cut.
//! - A file that opens hands on a key and a chain of at least one certificate. The places of the
//!   chain and of the certificates left out are each place from 1 to their count once. A copy
//!   names an earlier place that is not itself a copy (task 13).

use config::pkcs12::{self, LeftOut, MAX_FILE, Opened, Reached, Unopened};
use tadoru_core::Secret;

/// The password of the seeds that open with a password.
pub const PASSWORD: &str = "secret";

/// The third password, which one seed takes.
pub const OTHER: &str = "another-password";

/// What the reader made of an input, after the rules above held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The password `secret` opens the file.
    Password,
    /// The empty password opens it.
    Empty,
    /// The third password opens it.
    Other,
    /// None of them opens it. The refusal is the one under `secret`.
    Refused(Unopened),
}

/// Opens `file` with the three passwords and holds the rules above. A broken rule panics.
pub fn check(file: &[u8]) -> Verdict {
    let opens: Vec<(&str, Result<Opened, Unopened>, Reached)> = [PASSWORD, "", OTHER]
        .into_iter()
        .map(|password| {
            let mut reached = Reached::default();
            let result = pkcs12::open_noting(file, &Secret::new(password), &mut reached);
            (password, result, reached)
        })
        .collect();
    for (password, result, reached) in &opens {
        if let Err(refusal) = result {
            let too_large = matches!(refusal, Unopened::TooLarge { .. });
            assert_eq!(
                too_large,
                file.len() > MAX_FILE,
                "a file of {} bytes: {refusal:?}",
                file.len()
            );
            if let Unopened::TooLarge { size } = refusal {
                assert_eq!(*size, file.len());
            }
            let text = refusal.to_string();
            assert!(
                !text.contains(PASSWORD) && !text.contains(OTHER),
                "a refusal holds a password: {text}"
            );
        }
        match (reached.preflight, reached.mac, result) {
            (false, true, _) => panic!("{password:?}: a MAC passed after a preflight that failed"),
            (false, false, Ok(_)) => panic!("{password:?}: a file opens with no preflight"),
            (true, false, Ok(_)) => panic!("{password:?}: a file opens with no MAC"),
            (true, false, Err(refusal)) => assert!(
                *refusal == Unopened::Refused
                    || (password.is_empty() && matches!(refusal, Unopened::OverBudget { .. })),
                "{password:?}: a MAC that failed gave {refusal:?}"
            ),
            (true, true, Err(refusal)) => assert_ne!(
                *refusal,
                Unopened::Refused,
                "{password:?}: refused after the MAC passed"
            ),
            (false, false, Err(_)) | (true, true, Ok(_)) => {}
        }
    }
    // The preflight passed for all three or for none, and a refusal of it is one refusal.
    let (_, first, reached) = &opens[0];
    for (password, result, other) in &opens[1..] {
        assert_eq!(
            reached.preflight, other.preflight,
            "{password:?}: the preflight hangs on the password"
        );
        if !reached.preflight {
            assert_eq!(
                result.as_ref().err(),
                first.as_ref().err(),
                "{password:?}: a refusal before the MAC hangs on the password"
            );
        }
    }
    let passed: Vec<&str> = opens
        .iter()
        .filter(|(_, _, reached)| reached.mac)
        .map(|(password, _, _)| *password)
        .collect();
    assert!(passed.len() <= 1, "the MAC takes {passed:?}");
    let mut verdict = None;
    for ((password, result, _), which) in
        opens
            .iter()
            .zip([Verdict::Password, Verdict::Empty, Verdict::Other])
    {
        if let Ok(opened) = result {
            holds_its_chain(opened);
            holds_only_its_own_bytes(file, password);
            verdict = Some(which);
        }
    }
    if let Some(verdict) = verdict {
        return verdict;
    }
    match &opens[0].1 {
        Ok(_) => Verdict::Password,
        Err(refusal) => Verdict::Refused(refusal.clone()),
    }
}

/// The chain and the key that a file hands on.
fn holds_its_chain(opened: &Opened) {
    assert!(!opened.key().is_empty(), "no key");
    assert!(!opened.chain().is_empty(), "no chain");
    assert_eq!(opened.chain().len(), opened.places().len());
    let mut places: Vec<usize> = opened.places().to_vec();
    for left in opened.left_out() {
        places.push(left.place());
        if let LeftOut::Copy { place, of } = *left {
            assert!(of < place, "{left:?}");
            assert!(
                !opened
                    .left_out()
                    .iter()
                    .any(|other| matches!(*other, LeftOut::Copy { place, .. } if place == of)),
                "{left:?} is a copy of a copy"
            );
        }
    }
    places.sort_unstable();
    assert_eq!(places, (1..=places.len()).collect::<Vec<_>>(), "{opened:?}");
}

/// A file that opens with `password`, with a byte more or a byte less: refused. The file that opens
/// is within 64 KiB.
fn holds_only_its_own_bytes(file: &[u8], password: &str) {
    assert!(
        file.len() <= MAX_FILE,
        "a file of {} bytes opens",
        file.len()
    );
    let password = Secret::new(password);
    let longer = [file, &[0]].concat();
    let shorter = &file[..file.len().saturating_sub(1)];
    for changed in [longer.as_slice(), shorter] {
        let result = pkcs12::open(changed, &password);
        assert!(
            matches!(
                result,
                Err(Unopened::Unreadable { .. } | Unopened::TooLarge { .. })
            ),
            "a file of {} bytes opens, and of {} bytes: {result:?}",
            file.len(),
            changed.len()
        );
    }
}
