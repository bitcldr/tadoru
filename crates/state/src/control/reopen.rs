//! The ledger of a process that opened it before the step of the state file: its connection closes
//! while the step runs, and the ledger that the step gives takes its place. Only the tests open a
//! ledger before the step, so only the tests and the feature `test-support` build this.

use rusqlite::Connection;

use super::ControlStore;
use crate::error::StoreError;

impl ControlStore {
    /// Close the connection of this ledger while `step` runs the step of the state file, then take
    /// the connection of the ledger that `step` gives back, with what else it gives. For a process
    /// that opened the ledger before the step, such as a test: a salvage moves aside no file that
    /// the process holds open, and the binary runs the step before any part opens. Where `step`
    /// fails, this ledger holds a database in memory with no table, so each later act fails.
    ///
    /// # Errors
    ///
    /// The error of `step`, and of the open of the database in memory that holds the place.
    pub fn closed_over<T>(
        &self,
        step: impl FnOnce() -> Result<(T, Self), StoreError>,
    ) -> Result<T, StoreError> {
        drop(self.swapped(place()?));
        let (out, ledger) = step()?;
        let connection = ledger
            .connection
            .into_inner()
            .ok_or_else(|| StoreError::Refused {
                problem: String::from("the ledger of the step is still taken"),
            })?;
        drop(self.swapped(connection));
        Ok(out)
    }

    /// Put `connection` in place of the connection of this ledger, and give the old one back.
    fn swapped(&self, connection: Connection) -> Connection {
        std::mem::replace(&mut *self.connection.take(), connection)
    }
}

/// The database in memory, with no table, that holds the place of a ledger while the step runs.
fn place() -> Result<Connection, StoreError> {
    Connection::open_in_memory().map_err(|error| StoreError::Failed {
        operation: "holding the place of the ledger over the step of the state file",
        problem: error.to_string(),
    })
}
