//! The parts of the routes that check a password: the answers of a login that are the same for a
//! name with an account and a name without one, so that neither the time nor the answer tells a
//! stranger which names are real, the place in the queue of the hash, what became of a change of a
//! password, and the new hash of a password after a good login.

use axum::http::StatusCode;

use crate::ApiState;
use crate::auth::rehash::End;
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

/// Whether the stored verifier of `account` is weaker than one of this build.
pub(super) fn is_weaker(account: &state::Account) -> bool {
    let stored = account.verifier.as_deref();
    stored.is_some_and(tadoru_core::verifier_is_weaker)
}

/// Hash the `password` of a good login again, where the stored verifier of `account` is weaker than one of this
/// build, and store that in its place. The caller checked `password` against that verifier, and the session of
/// the login is written. So a password with no right code gets nothing here.
///
/// It runs in a task of its own, and the login does not wait for it. Whatever fails here, the login is good, the
/// account keeps its verifier, and the next login tries again. The task holds the password, which is wiped where
/// it drops: right after the hash, or where the task ends or is dropped before it. The stop of the server drops
/// the task, and the thread of a hash that runs then ends by itself.
pub(super) fn renew_weaker(
    state: &ApiState,
    account: &state::Account,
    password: tadoru_core::Secret,
) {
    let Some(before) = account.verifier.clone().filter(|_| is_weaker(account)) else {
        return;
    };
    // Two logins at once make one new hash.
    let Some(turn) = state.attempts.rehashes.turn(&account.id) else {
        return;
    };
    let (state, id, name) = (state.clone(), account.id.clone(), account.name.clone());
    tokio::spawn(async move {
        let end = renewed(&state, id, before, password).await;
        let (end, cause) = match end {
            Ok(true) => (End::Renewed, None),
            // The password or the account changed, so there is nothing to renew.
            Ok(false) => return,
            Err((end, cause)) => (end, Some(cause)),
        };
        if !turn.has_line(end, std::time::Instant::now()) {
            return;
        }
        match cause {
            None => tracing::info!(
                target: "api::routes",
                user = name,
                "the stored hash of a password got the stronger settings of this version"
            ),
            Some(cause) => tracing::warn!(
                target: "api::routes",
                user = name,
                cause,
                "the stored hash of a password keeps its weaker settings until a later login. The login was good"
            ),
        }
    });
}

/// Hash `password` again and store it in the place of `before`. It says whether the account still had `before`.
async fn renewed(
    state: &ApiState,
    id: String,
    before: String,
    password: tadoru_core::Secret,
) -> Result<bool, (End, String)> {
    let Some(permit) = waiting_to_hash(state).await else {
        let cause = "too many passwords are checked at once";
        return Err((End::NoPlace, String::from(cause)));
    };
    let not_stored = |error: state::StoreError| (End::NotStored, error.to_string());
    // A login that read the account before another one renewed its hash comes here with the old one. The read
    // has the budget of one request, so a store that does not answer takes the place and the password no longer.
    let read = crate::auth::read(state, {
        let id = id.clone();
        move |store| store.account(&id)
    });
    let now = match read.await {
        Ok(now) => now.map_err(not_stored)?,
        Err(late) => return Err((End::NotStored, late.title)),
    };
    if now.is_none_or(|now| now.verifier.as_ref() != Some(&before)) {
        return Ok(false);
    }
    let hashed = tokio::task::spawn_blocking(move || {
        let hashed = tadoru_core::hash_password(&password);
        // The place is for the hash alone, and no write waits with it.
        drop((password, permit));
        hashed
    });
    let after = match hashed.await {
        Ok(Ok(after)) => after,
        Ok(Err(error)) => return Err((End::NotHashed, error.to_string())),
        Err(error) => return Err((End::NotHashed, crate::problem::ended(&error).to_string())),
    };
    let (auth, attempts) = (
        std::sync::Arc::clone(&state.auth),
        std::sync::Arc::clone(&state.attempts),
    );
    let written = tokio::task::spawn_blocking(move || {
        hooks::hashed_again(&auth, &id);
        let is_written = auth.renew_verifier(&id, &before, &after)?;
        if is_written {
            attempts.verifier_renewed(&id, &before, &after);
        }
        Ok::<_, state::StoreError>(is_written)
    });
    match written.await {
        Ok(Ok(is_written)) => Ok(is_written),
        Ok(Err(error)) => Err(not_stored(error)),
        Err(error) => Err((End::NotStored, crate::problem::ended(&error).to_string())),
    }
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
    /// What runs once between the look at what a change needs and the judge of its proof.
    static LOOKED: Mutex<Vec<Late>> = Mutex::new(Vec::new());
    /// What runs once after the new hash of the password of a good login, before its write.
    static AGAIN: Mutex<Vec<Late>> = Mutex::new(Vec::new());
    /// The id of each account that such a hash was made for.
    static HASHED_AGAIN: Mutex<Vec<String>> = Mutex::new(Vec::new());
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

    pub(crate) fn after_the_look(id: &str, late: impl FnOnce(&state::AuthStore) + Send + 'static) {
        kept(&LOOKED).push(Late {
            account: id.to_owned(),
            run: Box::new(late),
        });
    }

    pub(crate) fn after_the_new_hash(
        id: &str,
        late: impl FnOnce(&state::AuthStore) + Send + 'static,
    ) {
        kept(&AGAIN).push(Late {
            account: id.to_owned(),
            run: Box::new(late),
        });
    }

    pub(crate) fn hashed_again(store: &state::AuthStore, id: &str) {
        kept(&HASHED_AGAIN).push(id.to_owned());
        run(&AGAIN, store, id);
    }

    /// How many good logins of the account made a new hash.
    pub(crate) fn new_hashes(id: &str) -> usize {
        let hashed = kept(&HASHED_AGAIN);
        hashed.iter().filter(|account| *account == id).count()
    }

    pub(crate) fn asked_again(store: &state::AuthStore, id: &str) {
        run(&LATE, store, id);
    }

    pub(crate) fn judged(store: &state::AuthStore, id: &str) {
        run(&JUDGED, store, id);
    }

    pub(crate) fn looked(store: &state::AuthStore, id: &str) {
        run(&LOOKED, store, id);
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
    pub(crate) fn looked(_: &state::AuthStore, _: &str) {}

    #[inline(always)]
    pub(crate) fn hashed_again(_: &state::AuthStore, _: &str) {}

    #[inline(always)]
    pub(crate) fn hashes_a_new_password(_: &str) {}
}
