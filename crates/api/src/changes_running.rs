//! The keyed changes that run with a proof, by the id of their command.
//!
//! Such a change uses its code up before the applier writes its row. A repeat in between finds no row, and its
//! code is a used one, so without this it hears of a wrong code and counts as a failed try. The process alone
//! knows these ids. After a restart, the row of the first try says what became of it.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use config::CommandId;

/// How many run at once at most. A change waits 20 seconds at most, and few people hold a proof.
pub(crate) const MOST: usize = 256;

/// The ids that run.
#[derive(Debug, Default)]
pub(crate) struct Running(Mutex<HashSet<CommandId>>);

/// Why an id got no place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoPlace {
    /// A change with this id runs.
    Runs,
    /// [`MOST`] changes run.
    Full,
}

/// The place of an id. It goes back when this drops, so also where its work fails or panics.
#[derive(Debug)]
pub(crate) struct Place {
    id: CommandId,
    of: Arc<Running>,
}

impl Running {
    fn ids(&self) -> MutexGuard<'_, HashSet<CommandId>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the place of `id`.
    pub(crate) fn take(self: &Arc<Self>, id: &CommandId) -> Result<Place, NoPlace> {
        let mut ids = self.ids();
        if ids.contains(id) {
            return Err(NoPlace::Runs);
        }
        if ids.len() >= MOST {
            return Err(NoPlace::Full);
        }
        ids.insert(id.clone());
        Ok(Place {
            id: id.clone(),
            of: Arc::clone(self),
        })
    }

    /// How many run.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn count(&self) -> usize {
        self.ids().len()
    }

    /// Whether a change with `id` runs.
    pub(crate) fn runs(&self, id: &CommandId) -> bool {
        self.ids().contains(id)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.of.ids().remove(&self.id);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn id(name: &str) -> CommandId {
        CommandId::new(name).unwrap()
    }

    /// An id has one place, another id has its own, and the place comes back at the drop, also in a panic.
    /// Break: the place stays after its work.
    #[test]
    fn an_id_runs_once() {
        let running = Arc::new(Running::default());
        let place = running.take(&id("one")).unwrap();
        assert_eq!(running.take(&id("one")).unwrap_err(), NoPlace::Runs);
        assert!(running.runs(&id("one")) && !running.runs(&id("two")));
        drop(running.take(&id("two")).unwrap());
        drop(place);
        assert!(!running.runs(&id("one")));

        let of = Arc::clone(&running);
        let ended = std::thread::spawn(move || {
            let _place = of.take(&id("one")).unwrap();
            panic!("the work of a change ends here");
        });
        assert!(ended.join().is_err());
        assert!(running.take(&id("one")).is_ok());
    }

    /// The bound holds, and an id that runs is told so at the bound too. Break: no bound.
    #[test]
    fn the_places_have_a_bound() {
        let running = Arc::new(Running::default());
        let mut places: Vec<Place> = (0..MOST)
            .map(|at| running.take(&id(&format!("c{at}"))).unwrap())
            .collect();
        assert_eq!(running.take(&id("more")).unwrap_err(), NoPlace::Full);
        assert_eq!(running.take(&id("c0")).unwrap_err(), NoPlace::Runs);
        places.pop();
        assert!(running.take(&id("more")).is_ok());
    }
}
