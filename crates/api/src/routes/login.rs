//! The parts of the routes that check a password: the answers of a login that are the same for a
//! name with an account and a name without one, so that neither the time nor the answer tells a
//! stranger which names are real, the place in the queue of the hash, and what became of a change
//! of a password.

use axum::http::StatusCode;

use crate::ApiState;
use crate::problem::Problem;

/// What became of a change of a password, beside the refusals of the store.
pub(super) enum Changed {
    /// The store answered, or the change could not reach it, as [`state::Replaced`] says.
    Stored(state::Replaced),
    /// A change of one's own password named a current password that is not the one stored. It
    /// is a guess at the password, so the count of the account reads it as a failed login.
    WrongCurrent,
    /// A change of one's own password named no current password, or the account has none to compare,
    /// for example because it is off by now.
    NoCurrent,
    /// The current password was right, and the store does not say whether a second factor is on, or one came on
    /// before the write. The caller learns only that the password did not count.
    FactorUnread,
    /// The current password was right, and the code beside it was not enough.
    Code(super::code::Refused),
}

/// Whether the store does not say if the second factor of the account `id` is on. It counts as on then, and no code
/// can be judged, so a right password is refused as a wrong one. An empty id is a name with no account.
///
/// Every caller asks before it knows whether the password is right, so the time of the answer says nothing.
pub(super) fn factor_unread(store: &state::AuthStore, id: &str) -> bool {
    store.factor_is_on(id).map_or_else(
        |error| {
            tracing::error!(target: "api::routes", %error, "whether a second factor is on could not be read, so it counts as on");
            true
        },
        |_| false,
    )
}

/// [`factor_unread`] once more, on the thread of the hash right after it, for a store that failed while the password
/// waited or hashed. Every caller asks for each password, right or wrong, and before any work that only a right one
/// gets, so the time of the answer says nothing.
pub(super) fn factor_unread_again(store: &state::AuthStore, id: &str) -> bool {
    let unread = factor_unread(store, id);
    hooks::asked_again(store, id);
    unread
}

/// Why a right password was refused, for the log.
pub(super) const FACTOR_UNREAD: &str =
    "whether a second factor is on could not be read, or one came on during the request";

/// The log line of a right password that was refused for the second factor of the account `name`. The answer is the
/// one of a wrong password, so only the log says why.
pub(super) fn factor_refused(name: &str) {
    tracing::warn!(target: "api::routes", user = name, reason = FACTOR_UNREAD, "a password was refused");
}

/// A 500 of `POST /api/session`, with no cause in it. The same answer whether the name has an
/// account or not, so it tells a stranger nothing about the names.
pub(super) fn failed_login(title: &str) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        title,
        "the server could not finish the login. The log of the server says why",
    )
}

/// A verifier that no password matches.
///
/// Made at first use by hashing a secret nobody kept, rather than written down
/// here. A hand-written one has to be a valid argon2id string, or the check against
/// it fails at once, and a check that fails at once is the timing signal this
/// exists to remove: a name that does not exist answered two thousand times faster,
/// which tells anybody probing which names are real. Found by the test.
pub(super) static ABSENT_VERIFIER: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    tadoru_core::hash_password(&tadoru_core::Secret::generate(32))
        .unwrap_or_else(|_| String::from("$argon2id$"))
});

/// Make [`ABSENT_VERIFIER`] before a login needs it, so the first login with a name that no account has
/// takes no longer than any other.
pub(crate) fn ready() {
    tokio::task::spawn_blocking(|| std::sync::LazyLock::force(&ABSENT_VERIFIER));
}

/// A place in the queue for the password hash, or nothing.
///
/// The hash itself is limited to a few at once, and waiting for a turn is bounded by
/// **time** rather than by a queue length: a flood of logins otherwise leaves
/// thousands of requests waiting, each holding its body in memory. Found by review.
pub(super) async fn waiting_to_hash(state: &ApiState) -> Option<tokio::sync::OwnedSemaphorePermit> {
    tokio::time::timeout(HASHING_WAIT, state.hashing.clone().acquire_owned())
        .await
        .ok()?
        .ok()
}

/// How long a request waits for its turn at the password hash.
const HASHING_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The one answer when too many people are logging in at once.
pub(super) fn busy_hashing() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "too-busy",
        "Too many passwords are being checked at once",
        "this server checks a few passwords at a time on purpose, because the check is \
         deliberately slow. Try again in a moment",
    )
}

/// What a test does and sees between the hash of a password and the write that it is for. A release build of the
/// tests has none that uses it.
#[cfg(all(test, debug_assertions))]
pub(super) mod hooks {
    use std::sync::Mutex;

    /// What runs once after the second ask for the factor of `account`, an id, which is random.
    struct Late {
        account: String,
        run: Box<dyn FnOnce(&state::AuthStore) + Send>,
    }

    static LATE: Mutex<Vec<Late>> = Mutex::new(Vec::new());
    /// What runs once after the judge of the code, before the write.
    static JUDGED: Mutex<Vec<Late>> = Mutex::new(Vec::new());
    /// The id of the account of each new password that was hashed.
    static HASHED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn kept<T>(what: &'static Mutex<T>) -> std::sync::MutexGuard<'static, T> {
        what.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn after_the_second_ask(
        id: &str,
        late: impl FnOnce(&state::AuthStore) + Send + 'static,
    ) {
        kept(&LATE).push(Late {
            account: id.to_owned(),
            run: Box::new(late),
        });
    }

    pub(crate) fn after_the_judge(id: &str, late: impl FnOnce(&state::AuthStore) + Send + 'static) {
        kept(&JUDGED).push(Late {
            account: id.to_owned(),
            run: Box::new(late),
        });
    }

    pub(crate) fn asked_again(store: &state::AuthStore, id: &str) {
        run(&LATE, store, id);
    }

    pub(crate) fn judged(store: &state::AuthStore, id: &str) {
        run(&JUDGED, store, id);
    }

    fn run(waiting: &'static Mutex<Vec<Late>>, store: &state::AuthStore, id: &str) {
        let late = {
            let mut waiting = kept(waiting);
            let at = waiting.iter().position(|late| late.account == id);
            at.map(|at| waiting.swap_remove(at))
        };
        if let Some(late) = late {
            (late.run)(store);
        }
    }

    pub(crate) fn hashes_a_new_password(id: &str) {
        kept(&HASHED).push(id.to_owned());
    }

    /// How many new passwords of the account were hashed.
    pub(crate) fn new_passwords_hashed(id: &str) -> usize {
        let hashed = kept(&HASHED);
        hashed.iter().filter(|account| *account == id).count()
    }
}

/// Outside the tests, nothing runs between the hash and the write.
#[cfg(not(all(test, debug_assertions)))]
pub(super) mod hooks {
    #[inline(always)]
    pub(crate) fn asked_again(_: &state::AuthStore, _: &str) {}

    #[inline(always)]
    pub(crate) fn judged(_: &state::AuthStore, _: &str) {}

    #[inline(always)]
    pub(crate) fn hashes_a_new_password(_: &str) {}
}
