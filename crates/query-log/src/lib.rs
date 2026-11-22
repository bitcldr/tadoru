//! The query log and its statistics: `telemetry.sqlite`, its writer thread, its folds and its
//! reads, and `telemetry.place`, which says where the store runs.
//!
//! The code keeps its module `telemetry`, which this root re-exports whole, so its paths and its
//! visibility read as they did in `state`. The open and the error of a store come from
//! `sqlite-base`, under the names that the module uses.

use sqlite_base::{error, open};

pub use sqlite_base::StoreError;

mod telemetry;

pub use telemetry::*;
