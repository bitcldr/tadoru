//! The setter of the tests for the second factor that the server asks for.
//!
//! A test of this crate, or a test build with debug assertions and the feature `test-support`, builds it. No
//! other build has it, so no code of a release turns the rule on.

use std::sync::Arc;

use super::{SecondFactor, SignIn, SignInFile};

impl SignInFile {
    /// The same file, as if it said `second_factor`. No text of the file says it in this build.
    #[must_use]
    pub fn with_second_factor(self, second_factor: SecondFactor) -> Self {
        let settings = SignIn {
            second_factor,
            ..(*self.settings).clone()
        };
        Self {
            settings: Arc::new(settings),
            ..self
        }
    }
}
