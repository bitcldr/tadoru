//! Which routes answer without the DNSSEC signatures a validating server needs.
//!
//! An upstream that strips them breaks every signed name, and some home routers do it. So the server
//! asks each forwarding route once, at a start and at each reload, and records what it found here.
//! The health endpoint reads it, and one log line names each route. The server never turns
//! validation off by itself: a switch an answer can flip is a downgrade an attacker can make.

use std::sync::Mutex;

use crate::Revision;

/// What one probe of every route found.
///
/// Three outcomes per route, and two of them are here: the route answered without the signatures, or
/// it brought no key back at all. A route in neither list answered with them. Silence is its own
/// outcome rather than a pass, because a route that never answers the probe is a route nothing is
/// known about, and validation under it can be broken.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// The routes that answered the root's keys with no signature over them.
    pub stripping: Vec<String>,
    /// The routes that brought no key back: no reply, a failure code, or a reply with no DNSKEY
    /// record.
    pub no_answer: Vec<String>,
}

impl Report {
    /// Whether every route that validates answered with the signatures.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.stripping.is_empty() && self.no_answer.is_empty()
    }
}

/// What the last probe found, by the name an operator knows each route by: the suffix of a
/// `[[forward]]`, or the word `upstreams` for the ordinary route.
///
/// In `core` because the pipeline writes it and the API reads it, and neither depends on the other.
/// One write per reload and one read per health request, so a mutex costs nothing here.
#[derive(Debug, Default)]
pub struct Signatures(Mutex<Held>);

/// What is held: the revision of the last report, and the report.
///
/// The revision is what makes two probes safe. Each probe asks the network, so two quick reloads
/// have two in flight, and the older one can finish last. Without the revision that older report
/// would be the lasting one.
#[derive(Debug, Default)]
struct Held {
    revision: Revision,
    report: Option<Report>,
}

impl Signatures {
    /// Record what the probe of `revision` found, unless a later revision reported already.
    ///
    /// `None` is a server where no route validates, and there is then nothing to report.
    pub fn record(&self, revision: Revision, report: Option<Report>) {
        let mut held = self.lock();
        // Equal revisions are not a race: the first generation reports at revision zero, and a
        // probe of the same revision read the same policy, so it is the newer word about it.
        if revision < held.revision {
            return;
        }
        *held = Held { revision, report };
    }

    /// The last report, and `None` where no route validates and before the first probe finishes.
    #[must_use]
    pub fn report(&self) -> Option<Report> {
        self.lock().report.clone()
    }

    /// A poisoned lock means a caller panicked while holding it. This is a report rather than an
    /// answer, so the rule of the cache holds: carry on with what is there.
    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        match self.0.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stripping(route: &str) -> Report {
        Report {
            stripping: vec![String::from(route)],
            no_answer: Vec::new(),
        }
    }

    /// Nothing probed and no route validating read the same, which is why both are `None`: neither
    /// one is a report an operator can act on.
    #[test]
    fn the_report_holds_what_the_last_probe_found() {
        let found = Signatures::default();
        assert_eq!(found.report(), None, "nothing probed yet");
        found.record(Revision::new(7), Some(stripping("corp.example.")));
        assert_eq!(found.report(), Some(stripping("corp.example.")));
        found.record(Revision::new(8), Some(Report::default()));
        assert_eq!(found.report(), Some(Report::default()));
        found.record(Revision::new(9), None);
        assert_eq!(found.report(), None, "validation went off");
    }

    /// A route that answered nothing is not a route that passed.
    #[test]
    fn silence_is_not_a_pass() {
        let silent = Report {
            stripping: Vec::new(),
            no_answer: vec![String::from("upstreams")],
        };
        assert!(!silent.ok(), "nothing is known about that route");
        assert!(Report::default().ok(), "every route answered signed");
    }

    /// Two probes are in flight after two quick reloads, and the older one finishes last. The
    /// report keeps the newer revision, because the older probe asked the upstreams of a
    /// configuration nobody runs.
    #[test]
    fn an_older_probe_cannot_overwrite_a_newer_report() {
        let found = Signatures::default();
        found.record(Revision::new(5), Some(stripping("upstreams")));
        found.record(Revision::new(4), Some(Report::default()));
        assert_eq!(
            found.report(),
            Some(stripping("upstreams")),
            "revision 4 arrived after 5 and was dropped"
        );
        found.record(Revision::new(5), Some(Report::default()));
        assert_eq!(
            found.report(),
            Some(Report::default()),
            "the same revision is the newer word"
        );
    }
}
