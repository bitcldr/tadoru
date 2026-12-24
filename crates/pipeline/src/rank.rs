//! The rank of the failed candidates of a race, where no candidate passed.

/// Why a judged reply fails, so the rank of a race where no candidate passes reads the cause and
/// not the code of the answer, which is SERVFAIL for most of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RaceFailure<U> {
    /// A share of the budget that an earlier half or candidate reduced ran out: `spent()`.
    Spent,
    /// Validation found the reply Bogus.
    Bogus,
    /// The chase of the reply gave no verdict, for the cause that the caller names.
    Unjudged(U),
    /// The reply carries a failure code.
    Code,
    /// Rebinding protection refused the answer of the reply (`DnsService::rebound`), which a
    /// race reads after the judgement.
    Refused,
}

impl<U> RaceFailure<U> {
    /// The place of a failed candidate in the rank of [`fallback`], the best first, or `None` for
    /// a failure code, which ranks with the failure reply of the route. A schedule never makes a
    /// reply with a failure code a candidate, so that arm is a guard.
    const fn rank(&self) -> Option<u8> {
        match self {
            Self::Spent => Some(0),
            Self::Bogus => Some(1),
            Self::Unjudged(_) => Some(2),
            Self::Refused => Some(3),
            Self::Code => None,
        }
    }
}

/// Which reply goes out of a race where no candidate passed (the choice of the maintainer,
/// 2026-11-09): the place in `failed`, the candidates that failed in the order they were judged, of
/// the one whose answer goes out, or `None` where the route's own answer goes out, which
/// `Race::unanswered` gives: the failure reply of the schedule, else its error.
///
/// The rank, the best first:
///
/// 1. a candidate that ran out of a share an earlier one reduced: `spent()`, SERVFAIL with no
///    failure entry;
/// 2. a Bogus candidate, so a client with CD gets its data and its failure entry is written;
/// 3. a candidate whose chase gave no verdict;
/// 4. a candidate that rebinding protection refused, with the refusal of today;
/// 5. the failure reply of the route, then its error.
///
/// Two of one rank go to the earlier. The rank reads the cause and not the code, so two SERVFAIL
/// answers of different causes rank apart.
pub(crate) fn fallback<U>(failed: &[RaceFailure<U>]) -> Option<usize> {
    failed
        .iter()
        .enumerate()
        .filter_map(|(at, failure)| Some((failure.rank()?, at)))
        .min()
        .map(|(_, at)| at)
}
