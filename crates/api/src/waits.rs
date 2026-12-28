//! The times of one request, as a value of the state of the API.
//!
//! The fields are private to this module, and a build that is not a test makes the value in one way
//! alone, [`Waits::SERVER`]. So no caller can leave a short time in the server, and a test of what
//! happens at the end of a time does not wait for the times of the server.

use std::time::Duration;

/// The times of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waits {
    body: Duration,
    change: Duration,
    request: Duration,
}

impl Waits {
    /// The times of the server: 10 seconds for a body, [`crate::WRITE_TIMEOUT`] and
    /// [`crate::REQUEST_TIMEOUT`].
    pub const SERVER: Self = Self {
        body: crate::guard::BODY_WAIT,
        change: crate::WRITE_TIMEOUT,
        request: crate::REQUEST_TIMEOUT,
    };

    /// Other times, for a test.
    #[cfg(test)]
    pub(crate) const fn of_a_test(body: Duration, change: Duration, request: Duration) -> Self {
        Self {
            body,
            change,
            request,
        }
    }

    /// How long a body has to arrive.
    pub(crate) const fn body(self) -> Duration {
        self.body
    }

    /// How long a change waits for its outcome, where its route sets no deadline of its own. Each
    /// route that sets one counts [`crate::WRITE_TIMEOUT`] itself.
    pub(crate) const fn change(self) -> Duration {
        self.change
    }

    /// How long the whole request may take.
    pub(crate) const fn request(self) -> Duration {
        self.request
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The times of a request of the server, with the budget of the reads of its accounts. Break:
    /// another number in any of them.
    #[test]
    fn the_waits_of_the_server_are_these() {
        let seconds = Duration::from_secs;
        let waits = Waits::of_a_test(seconds(10), seconds(20), seconds(35));
        assert_eq!(Waits::SERVER, waits);
        assert_eq!(crate::auth::Reads::default().budget(), seconds(3));
    }
}
