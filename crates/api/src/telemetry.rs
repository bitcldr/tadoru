//! Metric names for the TCP doors of the API, for the UDP doors of the console, and for the reads
//! of the accounts by the API. A UDP door counts its connections and its failed handshakes in the
//! counts of the door `console`, and the counts of QUIC are its own.
//!
//! Same rules as the other telemetry modules: a name reads `dns_<subsystem>_<name>_<unit>`, a
//! counter ends in `_total`, and the `dns_` prefix names the domain rather than this program. The
//! label `door` is `api` or `console`. The socket counts in none of them, because it serves one
//! machine, and the kernel says who connected.

use crate::Door;
use crate::auth::Class;

/// Connections of a door, from the moment they take a place to the moment they end. A connection
/// in its handshake counts.
pub const CONNECTIONS_OPEN: &str = "dns_api_connections_open";

/// Handshakes that did not finish, labelled `door` and `reason`, one of `api::tls::Failure`:
/// `timeout`, `protocol`, `eof`, `no_certificate` and `challenge`.
pub const TLS_HANDSHAKE_FAILURES: &str = "dns_api_tls_handshake_failures_total";

/// Answers of 429 for failed attempts, labelled `door` and `class`: `login` or `credential`.
pub const ATTEMPTS_REFUSED: &str = "dns_api_attempts_refused_total";

/// The alarms of failed logins at one account over every address: one each time the failures of
/// an account reach the threshold in a sliding hour, and at most one an hour for each account. So
/// it counts crossings, not accounts. No label, so no name of an account reaches the endpoint.
pub const ACCOUNTS_GUESSED: &str = "dns_api_accounts_guessed_total";

/// Answers of 503 `busy`, where the bodies in flight filled their budget, labelled `door`.
pub const BODIES_WAITING: &str = "dns_api_bodies_waiting_total";

/// Reads of `auth.sqlite` whose request stopped waiting for them, at the end of the budget of the
/// request, labelled `stage`: `place`, `thread` or `read` (`auth::Reads`). It has no label `door`,
/// because the store is one for every door, the socket included.
pub const AUTH_READS_LATE: &str = "dns_auth_reads_late_total";

/// Connections of a door closed at the accept because the peer was an IPv4 address written as
/// IPv6, labelled `door`. Every door is IPv6 only, so no real client arrives in that form.
/// The listeners of DNS count theirs in
/// `dns_forged_peers_total`.
pub const FORGED_PEERS: &str = "dns_api_forged_peers_total";

/// Handshakes of QUIC on the UDP doors of the console that run now. A connection in its handshake
/// counts in [`CONNECTIONS_OPEN`] too, so the two tell open connections from handshakes.
pub const QUIC_HANDSHAKES: &str = "dns_api_quic_handshakes";

/// Attempts of QUIC on the UDP doors of the console that got a Retry, from an address that nothing
/// proved, because the peer was at its cap, or because the handshakes in flight and the attempts of
/// such addresses that took no seat yet reached their threshold.
pub const QUIC_RETRIES: &str = "dns_api_quic_retries_total";

/// Attempts and requests of QUIC on the UDP doors of the console that were refused, labelled
/// `reason`: `budget` for the connections of every door, `client` for the cap of one peer,
/// `requests` for a request past the requests of every door, and `untracked` for every attempt
/// once the doors could not see when quinn drops a connection.
pub const QUIC_REFUSED: &str = "dns_api_quic_refused_total";

/// Connections of QUIC that hold a place of the budget of the UDP doors of the console now: open,
/// in their handshake, and closed but not yet dropped by quinn, three probe timeouts after their
/// close.
pub const QUIC_HELD: &str = "dns_api_quic_connections_held";

/// Count a refusal of a UDP door for `reason`, one of the reasons of [`QUIC_REFUSED`].
pub(crate) fn quic_refused(reason: &'static str) {
    metrics::counter!(QUIC_REFUSED, "reason" => reason).increment(1);
}

/// Count a Retry of a UDP door.
pub(crate) fn quic_retried() {
    metrics::counter!(QUIC_RETRIES).increment(1);
}

/// Count a connection of `door` that the accept closed for its peer in the mapped form.
pub(crate) fn forged(door: Door) {
    if let Some(door) = label(door) {
        metrics::counter!(FORGED_PEERS, "door" => door).increment(1);
    }
}

/// The label of `door`, or none for the socket.
fn label(door: Door) -> Option<&'static str> {
    match door {
        Door::Socket => None,
        Door::Api => Some("api"),
        Door::Console => Some("console"),
    }
}

/// The label of `class`, in the count and in the log.
pub(crate) fn class(class: Class) -> &'static str {
    match class {
        Class::Login => "login",
        Class::Credential => "credential",
    }
}

/// What a door counts of an answer that a problem made. The problem carries it to the answer, and
/// the outermost layer of the router counts it with the door, which the place that refused does
/// not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Counted {
    /// A 429 of the failed attempts, of this class.
    Refused(Class),
    /// A 503 `busy` of the budgets of bodies.
    Busy,
}

/// Count what `answer` carries, for a request of `door`.
pub(crate) fn answered(door: Door, answer: &axum::response::Response) {
    let (Some(door), Some(counted)) = (label(door), answer.extensions().get::<Counted>()) else {
        return;
    };
    match counted {
        Counted::Refused(refused) => {
            metrics::counter!(ATTEMPTS_REFUSED, "door" => door, "class" => class(*refused))
                .increment(1);
        }
        Counted::Busy => metrics::counter!(BODIES_WAITING, "door" => door).increment(1),
    }
}

/// The connections of each door open now, over every address of the door.
///
/// The gauge is set to this level rather than moved by steps. The recorder can arrive after the
/// first connections, with the first revision that names `metrics_listen`, and a step down that it
/// never saw go up read -1 for good. Each change sets the gauge under the lock, so two changes at
/// once cannot leave the older level on it.
static OPEN_API: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
static OPEN_CONSOLE: std::sync::Mutex<usize> = std::sync::Mutex::new(0);

/// Move the level of `door` by `change`, and set its gauge to it. The socket has none.
fn move_open(door: Door, change: impl FnOnce(usize) -> usize) {
    let (label, level) = match door {
        Door::Socket => return,
        Door::Api => ("api", &OPEN_API),
        Door::Console => ("console", &OPEN_CONSOLE),
    };
    let mut level = level
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *level = change(*level);
    let shown = f64::from(u32::try_from(*level).unwrap_or(u32::MAX));
    metrics::gauge!(CONNECTIONS_OPEN, "door" => label).set(shown);
}

/// The level of `door`, for a test that has no recorder yet.
#[cfg(test)]
pub(crate) fn open_level(door: Door) -> usize {
    let level = match door {
        Door::Socket => return 0,
        Door::Api => &OPEN_API,
        Door::Console => &OPEN_CONSOLE,
    };
    *level
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One connection of a door, in [`CONNECTIONS_OPEN`] until it is dropped.
#[derive(Debug)]
pub(crate) struct Open(Door);

impl Open {
    /// Count a connection of `door` that took its place.
    pub(crate) fn start(door: Door) -> Self {
        move_open(door, |level| level.saturating_add(1));
        Self(door)
    }

    /// Count a handshake of this connection that failed for `failure`.
    pub(crate) fn failed(&self, failure: crate::tls::Failure) {
        if let Some(door) = label(self.0) {
            metrics::counter!(TLS_HANDSHAKE_FAILURES, "door" => door, "reason" => failure.reason())
                .increment(1);
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        move_open(self.0, |level| level.saturating_sub(1));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// These names go into dashboards, so they are asserted against literals.
    #[test]
    fn the_names_are_what_a_dashboard_expects() {
        assert_eq!(CONNECTIONS_OPEN, "dns_api_connections_open");
        assert_eq!(
            TLS_HANDSHAKE_FAILURES,
            "dns_api_tls_handshake_failures_total"
        );
        assert_eq!(ATTEMPTS_REFUSED, "dns_api_attempts_refused_total");
        assert_eq!(BODIES_WAITING, "dns_api_bodies_waiting_total");
        assert_eq!(ACCOUNTS_GUESSED, "dns_api_accounts_guessed_total");
        assert_eq!(QUIC_HANDSHAKES, "dns_api_quic_handshakes");
        assert_eq!(QUIC_RETRIES, "dns_api_quic_retries_total");
        assert_eq!(QUIC_REFUSED, "dns_api_quic_refused_total");
        assert_eq!(QUIC_HELD, "dns_api_quic_connections_held");
    }

    /// The socket counts in no metric of a door.
    #[test]
    fn the_socket_counts_nothing() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            let open = Open::start(Door::Socket);
            open.failed(crate::tls::Failure::Eof);
            let mut answer = axum::response::Response::default();
            answer.extensions_mut().insert(Counted::Busy);
            answered(Door::Socket, &answer);
        });
        assert!(!handle.render().contains("dns_api_"), "{}", handle.render());
    }
}
