//! One slice of the cache, with its own lock and its own share of the budget.
//!
//! A shard owns whole names. Every type at a name lives in one entry, so the shard is chosen by the
//! name and a write that touches two types touches one lock.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dns_proto::{Class, Name, RecordType, Ttl};
use metrics::counter;
use tadoru_core::cached::BelowNames;
use tadoru_core::{CacheKey, Denial, RecordSet, Validation};

use crate::sketch::Sketch;
use crate::{Cached, NameEntry, Stored, telemetry};

/// How many entries an eviction looks at before choosing one.
///
/// Eight is enough to be close to least-recently-used and small enough to be a
/// constant cost. The true oldest would need a global order, which is a global
/// lock, which is what sharding removes.
const SAMPLE: usize = 8;

/// How much of a shard one name may occupy, as a divisor of its budget.
///
/// One answer displacing a large part of a shard is a denial of service with
/// extra steps: ask for a name whose record set is enormous, and everything
/// else goes.
const LARGEST_SHARE: usize = 16;

/// What one bucket of a shard's map holds, without its control byte. For the tests of the table
/// count, which read the floor of the allocation as capacity times this.
#[cfg(test)]
pub(crate) const SLOT: usize = size_of::<(Arc<CacheKey<'static>>, Held)>();

/// The control bytes std's table keeps past its last bucket: one group, which is sixteen bytes at
/// most.
const GROUP: usize = 16;

/// The share of a map's slots a shard leaves free, as a divisor. A rebuild of the map gives back
/// the slots its tombstones hold, and this slack is what stops the next rebuild from coming at the
/// next insert. With an eighth free, a rebuild comes once in an eighth of the slots at most, so it
/// costs at most eight moves per insert, spread over the inserts between.
const SLACK: usize = 8;

/// One shard's names.
///
/// The entries' total is kept here rather than computed, because eviction reads
/// it on every insert and walking the map would make an insert cost the size of
/// the shard.
///
/// `sample` holds the same keys as `names`, so eviction can reach an entry
/// without walking to it. A `HashMap` offers no other way, and walking is the
/// cost this design exists to avoid. The keys are shared rather than copied, so
/// a name is stored once however many lists it appears in, and each entry
/// records where in the list its key sits so that removing one costs nothing.
#[derive(Debug)]
pub(crate) struct Shard {
    names: HashMap<Arc<CacheKey<'static>>, Held>,
    sample: Vec<Arc<CacheKey<'static>>>,
    /// What the entries account for. The tables are added in [`Shard::accounted_bytes`]: the map
    /// at the buckets `map_slots` gives, and the list and the counting table at their capacity.
    entry_bytes: usize,
    /// How many names the map's allocation holds before it must resize: its capacity with no
    /// tombstone. `HashMap::capacity` cannot say it, because a tombstone lowers that number while
    /// the allocation stays. A resize or a rebuild leaves no tombstone, so the capacity read right
    /// after one is this number, and at any other time the capacity is at or below it. So the
    /// largest capacity read since the last rebuild is the number, and that is what is kept.
    map_slots: usize,
    budget: usize,
    /// How often each name has been asked for. Read to decide whether a
    /// newcomer deserves the place of the entry it would displace.
    asked: Sketch,
}

/// When a write happens, in the three forms the shard needs: the moment, for
/// the sweep, the stale window in force, and the tick eviction counts in. One
/// value, because the three always travel together and three arguments in a row
/// are easy to pass in the wrong order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Moment {
    pub(crate) now: Instant,
    /// How long past its time to live a record set or a denial is kept.
    pub(crate) window: Duration,
    pub(crate) tick: u64,
}

/// One name's worth of new data, and what the shard needs to file it.
///
/// A struct rather than six arguments. The last two of the six were an
/// expiry time and a hash, which are easy to pass in the wrong order and
/// impossible to notice.
pub(crate) struct Incoming {
    pub(crate) key: CacheKey<'static>,
    pub(crate) set: RecordSet,
    /// The hash of the name, computed once by the cache and used both to pick
    /// this shard and to find the name's counters in the sketch.
    pub(crate) hash: u64,
    /// The time to live after clamping, which is what the entry is stored with.
    pub(crate) ttl: Ttl,
    pub(crate) expires_at: Instant,
    pub(crate) validation: Validation,
}

/// A negative answer, and what the shard needs to file it.
pub(crate) struct Denied {
    pub(crate) key: CacheKey<'static>,
    pub(crate) hash: u64,
    /// `None` denies every type at the name; `Some` denies one of them.
    pub(crate) rtype: Option<RecordType>,
    pub(crate) denial: Denial,
    pub(crate) ttl: Ttl,
    pub(crate) expires_at: Instant,
    pub(crate) validation: Validation,
}

/// A question that could not be answered, and what the shard needs to file it.
pub(crate) struct Failure {
    pub(crate) key: CacheKey<'static>,
    pub(crate) hash: u64,
    pub(crate) rtype: RecordType,
    /// `Failed`, or the whole answer that failed validation.
    pub(crate) value: tadoru_core::Value,
    pub(crate) validation: Validation,
    pub(crate) ttl: Ttl,
    pub(crate) expires_at: Instant,
}

/// What a flush of everything took out of a shard, dropped once the lock is let go.
pub(crate) struct Cleared {
    names: HashMap<Arc<CacheKey<'static>>, Held>,
    _sample: Vec<Arc<CacheKey<'static>>>,
}

impl Cleared {
    /// How many names went.
    pub(crate) fn len(&self) -> usize {
        self.names.len()
    }
}

/// One name, and where its key sits in the sample list.
///
/// The two must agree at all times. A list that could name an entry the map no
/// longer holds would grow without bound and keep the name's bytes alive where
/// the accounting could not see them, which is what an earlier version did.
#[derive(Debug)]
struct Held {
    entry: NameEntry,
    slot: usize,
    /// The hash this name was filed under. Kept so that eviction can ask the
    /// sketch about a victim without hashing its name again.
    hash: u64,
}

/// What admission weighs for one newcomer ([`Shard::pricing`]).
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Pricing {
    /// The name is held already, so it is no newcomer.
    pub(crate) held: bool,
    /// What the shard accounts for now.
    pub(crate) accounted: usize,
    /// What the newcomer is about to occupy, as admission prices it.
    pub(crate) cost: usize,
    /// What the size limit reads, the entry and its key.
    pub(crate) kept: usize,
    pub(crate) budget: usize,
    /// The largest one entry may be. Past it a newcomer is refused before admission.
    pub(crate) largest: usize,
    /// The map has a slot for one more name without a resize the shard cannot pay for.
    pub(crate) slot: bool,
}

#[cfg(test)]
impl Pricing {
    /// Whether the rule of admission decides this newcomer: it is new, small enough to keep,
    /// and there is no room for it without a victim.
    pub(crate) fn asks_the_rule(&self) -> bool {
        !self.held
            && self.kept <= self.largest
            && (self.accounted + self.cost > self.budget || !self.slot)
    }
}

/// What a newcomer is priced at, by the one rule every write follows.
///
/// This must never come out **under** the truth. `cost` decides whether a newcomer is compared
/// against a resident or waved through, and one that is waved through and then does not fit makes
/// the shard evict somebody to pay for it. `kept` is what the size limit reads, which is the
/// entry and its key, and the same measure the limit reads after the write.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Price {
    /// The entry the newcomer builds and its key: its values, its key, and its table of types.
    pub(crate) kept: usize,
    /// `kept` and the slot each outer table keeps for the name. What admission weighs against the
    /// room.
    pub(crate) cost: usize,
}

/// How a newcomer is stored, which decides what its entry owns besides its values.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Shape {
    /// Under `0` or more types, in the table of types.
    Types(usize),
    /// As the denial of the whole name, which has a place of its own and no table of types.
    Denial,
    /// As a failure, in the list of failures, whose first allocation holds four.
    Failure,
}

impl Price {
    /// The price of a name of `shape` holding `value_bytes` of values.
    ///
    /// `kept` is exact by the shape: the table of types as it will stand after the writes, which
    /// std grows from the first table of four buckets, or the list of failures at its first
    /// allocation, or nothing for the denial of the name. It equals what the entry measures after
    /// the write, so the size limit reads the same number before and after.
    ///
    /// `cost` is not exact, because it must never come out under the truth. It counts at least the
    /// first table of types for every shape, and the outer tables as though they grow for every
    /// name.
    pub(crate) fn of(value_bytes: usize, key_bytes: usize, shape: Shape) -> Self {
        let exact = match shape {
            Shape::Types(0) | Shape::Denial => 0,
            Shape::Types(types) => type_table(types),
            Shape::Failure => FAILURES_FIRST * size_of::<(RecordType, Cached)>(),
        };
        let table = exact.max(type_table(match shape {
            Shape::Types(types) => types,
            Shape::Denial | Shape::Failure => 1,
        }));
        Self {
            kept: key_bytes + value_bytes + exact,
            cost: key_bytes
                + value_bytes
                + table
                + size_of::<Held>()
                + size_of::<Arc<CacheKey<'static>>>() * 2,
        }
    }

    /// The price of `set` stored alone under `key`, as the value it is stored as: what the set
    /// owns and the block of its `Arc`. So the price kept is what the entry measures after the
    /// write.
    pub(crate) fn of_set(set: &RecordSet, key: &CacheKey<'_>) -> Self {
        Self::of(set.shared_heap_size(), key.heap_size(), Shape::Types(1))
    }
}

/// How many failures the list of a name holds after its first push. `Vec` allocates four for an
/// element of this size.
const FAILURES_FIRST: usize = 4;

/// What the table of types of a name occupies once it holds `types` types, when they arrive one
/// after another: the first table std allocates has three slots, and each resize after it makes
/// the count `grown_slots` gives.
pub(crate) fn type_table(types: usize) -> usize {
    // The capacity of the first table std allocates, which has four buckets.
    const FIRST: usize = 3;
    let mut slots = FIRST;
    while slots < types {
        slots = grown_slots(slots);
    }
    map_bytes::<RecordType, Cached>(slots)
}

impl Shard {
    pub(crate) fn new(budget: usize) -> Self {
        Self {
            names: HashMap::new(),
            sample: Vec::new(),
            entry_bytes: 0,
            map_slots: 0,
            budget,
            asked: Sketch::for_budget(budget),
        }
    }

    /// Record that a name was asked for, hit or miss.
    ///
    /// A miss is the interesting one: it is how a name that is not in the cache
    /// earns its way in. Takes `&self`, so a lookup stays on the read lock.
    pub(crate) fn record(&self, hash: u64) {
        self.asked.record(hash);
    }

    /// Store a set, then bring the shard back inside its budget.
    ///
    /// Returns false when the name was refused for being too large or for not
    /// having been asked for. The answer is still served to the client; it is
    /// simply not remembered.
    pub(crate) fn insert(&mut self, incoming: Incoming, at: Moment) -> bool {
        let Incoming {
            key,
            set,
            hash,
            ttl,
            expires_at,
            validation,
        } = incoming;
        let price = Price::of_set(&set, &key);
        let stored = Stored {
            ttl,
            expires_at,
            tick: at.tick,
            validation,
        };
        self.store(key, hash, price, at, |entry| {
            entry.insert(Arc::new(set), stored);
        })
    }

    /// Store a negative answer, under the same rules as any other.
    ///
    /// The size limit, the admission policy and the eviction that follow are
    /// the same: a denial is an entry, and a flood of names that do not exist
    /// is exactly the flood the bound exists to survive. It goes through the
    /// same function for that reason. Two copies of these rules drifted apart
    /// once already: the denial's copy left out the check that measures the
    /// whole entry after the write, so a name could grow past the limit one
    /// NODATA at a time.
    pub(crate) fn deny(&mut self, denied: Denied, at: Moment) -> bool {
        let Denied {
            key,
            hash,
            rtype,
            denial,
            ttl,
            expires_at,
            validation,
        } = denied;
        let shape = match rtype {
            Some(_) => Shape::Types(1),
            None => Shape::Denial,
        };
        let price = Price::of(denial.heap_size(), key.heap_size(), shape);
        let stored = Stored {
            ttl,
            expires_at,
            tick: at.tick,
            validation,
        };
        self.store(key, hash, price, at, |entry| match rtype {
            Some(rtype) => entry.put(
                rtype,
                tadoru_core::Value::NoRecordsOfThisType(Box::new(denial)),
                stored,
            ),
            None => entry.deny(denial, stored),
        })
    }

    /// Store the fact that a question could not be answered at all.
    ///
    /// The same path as everything else, so a flood of names nobody can resolve
    /// is bounded exactly as a flood of names nobody wants is.
    pub(crate) fn fail(&mut self, failure: Failure, at: Moment) -> bool {
        let Failure {
            key,
            hash,
            rtype,
            ttl,
            expires_at,
            value,
            validation,
        } = failure;
        let price = Price::of(value.heap_size(), key.heap_size(), Shape::Failure);
        let stored = Stored {
            ttl,
            expires_at,
            tick: at.tick,
            validation,
        };
        self.store(key, hash, price, at, |entry| {
            entry.fail(rtype, value, stored);
        })
    }

    /// The one path into this shard: check the rules, write, then check the
    /// rule that can only be checked afterwards.
    fn store(
        &mut self,
        key: CacheKey<'static>,
        hash: u64,
        price: Price,
        at: Moment,
        write: impl FnOnce(&mut NameEntry),
    ) -> bool {
        let Moment { now, window, tick } = at;
        let key_bytes = key.heap_size();
        // The key is shared with the sample list, so a name already held keeps
        // the one copy of itself that exists.
        let (key, fresh) = match self.names.get_key_value(&key) {
            Some((held, _)) => (Arc::clone(held), false),
            None => (Arc::new(key), true),
        };

        // The size limit first, and before anything is evicted. Asking
        // admission first lets a name too large to keep evict a resident on its
        // way to being refused, and a client asking for it over and over drains
        // the shard while nothing is ever stored.
        if fresh && price.kept > self.largest_entry() {
            counter!(telemetry::REFUSED, "reason" => "too_large").increment(1);
            return false;
        }

        if fresh && !self.admit(hash, price.cost, tick) {
            counter!(telemetry::REFUSED, "reason" => "not_wanted").increment(1);
            return false;
        }

        if fresh {
            self.clear_tombstones();
            // Pushed before the entry exists, so the slot is known when the
            // entry is built. A refusal below takes it out again.
            self.sample.push(Arc::clone(&key));
        }
        let slot = if fresh {
            self.sample.len() - 1
        } else {
            self.names.get(&key).map_or(0, |held| held.slot)
        };

        let largest = self.largest_entry();
        let held = self.names.entry(Arc::clone(&key)).or_insert_with(|| Held {
            entry: NameEntry::default(),
            slot,
            hash,
        });
        let before = held.entry.heap_size();

        // Only this name is swept, not the shard. A sweep here would put the
        // size of the shard under its write lock, so filling one would cost the
        // square of its size. What reclaims the dead entries of other names is
        // eviction, below.
        held.entry.expire(now, window);
        write(&mut held.entry);
        let mut after = held.entry.heap_size();

        // The data kept for the stale window goes before the name does. It is
        // the least worth keeping, and a name over the limit is forgotten
        // whole, fresh data included. Without this, a small write to a name
        // that held stale data dropped everything it held. Found by review.
        if after + key_bytes > largest {
            held.entry.expire(now, Duration::ZERO);
            after = held.entry.heap_size();
        }
        // Read after every write, so a resize the shard did not foresee is counted all the same.
        self.map_slots = self.map_slots.max(self.names.capacity());

        // The **whole** name entry is measured, not what was just added. A name
        // already in the cache can grow past the limit one type at a time, and
        // a rule that looked only at newcomers would never see it happen.
        if after + key_bytes > self.largest_entry() {
            if !fresh {
                self.entry_bytes = self.entry_bytes.saturating_sub(before + key_bytes);
            }
            self.forget(&key);
            counter!(telemetry::REFUSED, "reason" => "too_large").increment(1);
            return false;
        }

        // Saturating, because the two sides are separate estimates: an entry
        // that shrank between the two calls would otherwise wrap this to an
        // enormous number and the bound would never fire again.
        self.entry_bytes = self
            .entry_bytes
            .saturating_add(after)
            .saturating_sub(before);
        if fresh {
            self.entry_bytes = self.entry_bytes.saturating_add(key_bytes);
        }

        self.evict_to_budget(tick);
        true
    }

    /// The key can borrow, as the key of a lookup does. The map is keyed by owned keys, and it reads
    /// as a map of keys of the shorter life of the borrowed one, so the borrowed key finds them. That
    /// view lives no longer than the key, so the entry it gives does not either: each reader here
    /// ties the life of its key to the life of its answer.
    pub(crate) fn get<'s>(
        &'s self,
        key: &CacheKey<'s>,
        rtype: RecordType,
        now: Instant,
        tick: u64,
    ) -> Option<&'s Cached> {
        self.names.get(key)?.entry.get(rtype, now, tick)
    }

    pub(crate) fn get_or_stale<'s>(
        &'s self,
        key: &CacheKey<'s>,
        rtype: RecordType,
        now: Instant,
        window: Duration,
        tick: u64,
    ) -> Option<(&'s Cached, crate::Freshness)> {
        self.names
            .get(key)?
            .entry
            .get_or_stale(rtype, now, window, tick)
    }

    /// The budget of this shard, which the size limit of a snapshot reads.
    pub(crate) fn budget(&self) -> usize {
        self.budget
    }

    /// Append one snapshot block per name of `generation` with a value `kept` keeps, under this
    /// shard's read lock. `tick` is the moment of the
    /// write, which the idle time of each name is measured from.
    pub(crate) fn blocks(
        &self,
        generation: tadoru_core::Generation,
        forwards: &[tadoru_core::Partition],
        out: &mut Vec<crate::snapshot::Block>,
        mut kept: impl FnMut(Option<RecordType>, &Cached) -> Option<crate::snapshot::Saved>,
        tick: u64,
    ) {
        for (key, held) in &self.names {
            // The shared part, and the part of each forward of `forwards` at its trust
            // epoch: what a query reads now. The snapshot form has no place for the route of a
            // stub, so its entries stay out, and come back after a restart through the walk of the
            // stub.
            let read = match &key.route {
                tadoru_core::PartRoute::Shared => key.generation == generation,
                tadoru_core::PartRoute::Forward(_) => forwards.iter().any(|part| key.is_in(part)),
                tadoru_core::PartRoute::Stub(_) => false,
            };
            if !read {
                continue;
            }
            let values = held.entry.saved(&mut kept);
            if values.is_empty() {
                continue;
            }
            let idle = tick.saturating_sub(held.entry.last_used()) / 1_000;
            out.push(crate::snapshot::Block {
                name: key.name.clone(),
                class: key.class,
                forward: key.route.forward().cloned(),
                wanted: self.asked.estimate(held.hash),
                idle: u32::try_from(idle).unwrap_or(u32::MAX),
                values,
            });
        }
    }

    /// Whether the name holds data: an entry of a type or a denial.
    pub(crate) fn holds_data(&self, key: &CacheKey<'_>) -> bool {
        self.names
            .get(key)
            .is_some_and(|held| held.entry.holds_data())
    }

    /// File the restored values of one name, through the path every write takes: the size limit,
    /// admission for a newcomer, and eviction to the budget. A name here with failures alone keeps
    /// them, because they are newer than the file.
    pub(crate) fn restore(
        &mut self,
        key: CacheKey<'static>,
        hash: u64,
        values: Vec<(
            Option<RecordType>,
            tadoru_core::Value,
            Ttl,
            Instant,
            Validation,
        )>,
        at: Moment,
        used: u64,
    ) -> bool {
        // Priced by the rule every write is priced by, with the values of the whole name as one
        // value and its types counted, because the table of types grows with them. Admission
        // weighs the cost against the room, and a price without the tables let a name in that
        // the shard then paid for by evicting another.
        let value_bytes = values
            .iter()
            .map(|(_, value, _, _, _)| value.heap_size())
            .sum();
        let types = values.iter().filter(|(slot, ..)| slot.is_some()).count();
        let mut price = Price::of(value_bytes, key.heap_size(), Shape::Types(types));
        // Tested before anything changes. The ordinary write measures after it, and a name over
        // its limit is then forgotten whole, which here would take the newer failures with it. A
        // name already here is measured as it will stand after the write, and the limit reads the
        // entry and its key, as it does after every write. Found by review.
        if let Some(held) = self.names.get(&key) {
            price.kept = held.entry.after_adding(value_bytes, types) + key.heap_size();
        }
        if price.kept > self.largest_entry() {
            counter!(telemetry::REFUSED, "reason" => "too_large").increment(1);
            return false;
        }
        self.store(key, hash, price, at, |entry| {
            for (slot, value, ttl, expires_at, validation) in values {
                entry.restore(slot, value, ttl, expires_at, validation, used);
            }
        })
    }

    /// Remove every name `doomed` picks, and say how many went. Through [`Shard::remove`], the path
    /// eviction takes, so the sample list and the bytes stay in step, and without the eviction
    /// counter, which is for memory pressure alone.
    pub(crate) fn flush_where(&mut self, doomed: impl Fn(&CacheKey<'_>) -> bool) -> usize {
        let keys: Vec<Arc<CacheKey<'static>>> = self
            .names
            .keys()
            .filter(|key| doomed(key))
            .map(Arc::clone)
            .collect();
        for key in &keys {
            self.remove(key);
        }
        keys.len()
    }

    /// Take the denial of the whole name and the DNAME out of each key of `name`, and say how many
    /// keys lost one. A key left with nothing goes whole.
    pub(crate) fn trim_above(&mut self, name: &Name<'_>) -> usize {
        let keys: Vec<Arc<CacheKey<'static>>> = self
            .names
            .keys()
            .filter(|key| key.name == *name)
            .map(Arc::clone)
            .collect();
        let mut trimmed = 0;
        for key in &keys {
            let Some(held) = self.names.get_mut(key) else {
                continue;
            };
            let before = held.entry.heap_size();
            if !held.entry.trim_above() {
                continue;
            }
            trimmed += 1;
            let after = held.entry.heap_size();
            let empty = held.entry.is_empty();
            self.entry_bytes = self
                .entry_bytes
                .saturating_sub(before.saturating_sub(after));
            if empty {
                self.remove(key);
            }
        }
        trimmed
    }

    /// Take every bare denial out of this shard, and say how many names lost one. A name left with
    /// nothing goes whole, through [`Shard::remove`], so the sample list and the bytes stay in
    /// step. A reload that lowers their limit calls it under the write lock. It is no eviction, so
    /// the eviction counter does not move.
    pub(crate) fn drop_bare(&mut self) -> usize {
        let mut dropped = 0;
        let mut emptied = Vec::new();
        for (key, held) in &mut self.names {
            let before = held.entry.heap_size();
            if !held.entry.drop_bare() {
                continue;
            }
            dropped += 1;
            let after = held.entry.heap_size();
            self.entry_bytes = self
                .entry_bytes
                .saturating_sub(before.saturating_sub(after));
            if held.entry.is_empty() {
                emptied.push(Arc::clone(key));
            }
        }
        for key in &emptied {
            self.remove(key);
        }
        dropped
    }

    /// Remove every name and give the tables back. The names come back to the caller, so it drops
    /// them after it lets go of the lock: freeing each entry is most of the cost of a flush of
    /// everything, and a lookup of this shard does not wait for it.
    pub(crate) fn clear(&mut self) -> Cleared {
        self.entry_bytes = 0;
        self.map_slots = 0;
        Cleared {
            names: std::mem::take(&mut self.names),
            _sample: std::mem::take(&mut self.sample),
        }
    }

    /// The entry of one key, for a browse.
    pub(crate) fn entry<'s>(&'s self, key: &CacheKey<'s>) -> Option<&'s NameEntry> {
        self.names.get(key).map(|held| &held.entry)
    }

    /// Every key and its entry, for a walk over the names.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&CacheKey<'static>, &NameEntry)> {
        self.names.iter().map(|(key, held)| (&**key, &held.entry))
    }

    /// Add each name in the class IN strictly below `name` that a browse shows: a name of one of
    /// the parts of `shown`, the shared part and the part of each stub and of each validating
    /// forward at its trust epoch.
    pub(crate) fn count_below(
        &self,
        name: &Name<'_>,
        shown: &crate::Shown,
        now: Instant,
        window: Duration,
        out: &mut BelowNames,
    ) {
        for (key, held) in &self.names {
            if key.class == Class::IN && shown.holds(key) && held.entry.shows(now, window) {
                out.add(name, &key.name);
            }
        }
    }

    /// How many owner names a part of `shown` holds, and how many another part holds: an older
    /// generation, or an older trust epoch of a stub or a forward, which no query reads. Each
    /// owner counts once on each side, though several parts and classes hold it. Every key of one
    /// name is in one shard, because the shard comes from the name alone.
    pub(crate) fn generations(&self, shown: &crate::Shown) -> (usize, usize) {
        let mut current = std::collections::HashSet::new();
        let mut older = std::collections::HashSet::new();
        for key in self.names.keys() {
            match shown.holds(key) {
                true => current.insert(&key.name),
                false => older.insert(&key.name),
            };
        }
        (current.len(), older.len())
    }

    /// The entry under `rtype` at a name, live or not, for the prefetch claim.
    pub(crate) fn entry_of<'s>(
        &'s self,
        key: &CacheKey<'s>,
        rtype: RecordType,
    ) -> Option<&'s Cached> {
        self.names.get(key)?.entry.typed(rtype)
    }

    pub(crate) fn denial<'s>(
        &'s self,
        key: &CacheKey<'s>,
        now: Instant,
        tick: u64,
    ) -> Option<&'s Cached> {
        self.names.get(key)?.entry.denial(now, tick)
    }

    pub(crate) fn times_asked(&self, hash: u64) -> u8 {
        self.asked.estimate(hash)
    }

    pub(crate) fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether the name holds anything under `rtype`, live or kept for the stale
    /// window. For the tests of the sweep, which have no reader of stale data yet.
    #[cfg(test)]
    pub(crate) fn holds(&self, key: &CacheKey<'_>, rtype: RecordType) -> bool {
        self.names
            .get(key)
            .is_some_and(|held| held.entry.holds(rtype))
    }

    /// Whether the byte count and the sample list agree with the names held: the bytes are the sum
    /// of each entry and key, and each key sits in the list at the slot its entry records. For the
    /// tests of every path that removes part of a shard.
    #[cfg(test)]
    pub(crate) fn in_step(&self) -> bool {
        let bytes: usize = self
            .names
            .iter()
            .map(|(key, held)| held.entry.heap_size() + key.heap_size())
            .sum();
        let slots = self.names.iter().all(|(key, held)| {
            self.sample
                .get(held.slot)
                .is_some_and(|listed| Arc::ptr_eq(listed, key))
        });
        bytes == self.entry_bytes && self.sample.len() == self.names.len() && slots
    }

    /// What the map reports as its capacity: the names it holds and the slots it can still fill
    /// without a resize. For the tests of the table count, which read it as a floor under the
    /// allocation.
    #[cfg(test)]
    pub(crate) fn map_capacity(&self) -> usize {
        self.names.capacity()
    }

    /// What the map is counted at: every bucket it holds, with its control byte.
    #[cfg(test)]
    pub(crate) fn counted_map_bytes(&self) -> usize {
        map_bytes::<Arc<CacheKey<'static>>, Held>(self.map_slots.max(self.names.capacity()))
    }

    /// What the entries account for, without the tables.
    #[cfg(test)]
    pub(crate) fn entry_bytes(&self) -> usize {
        self.entry_bytes
    }

    /// What this shard holds, entries and tables together.
    ///
    /// The entries are a running total. The tables are worked out when the total is asked for:
    /// the map from the slots it is known to hold, which each write and each rebuild keep up to
    /// date, and the list and the counting table from their capacity.
    pub(crate) fn accounted_bytes(&self) -> usize {
        self.entry_bytes.saturating_add(self.table_bytes())
    }

    /// The allocations the shard owns aside from its entries: every bucket the
    /// map has, filled, spare, held in reserve or left as a tombstone, and the
    /// list eviction samples from.
    fn table_bytes(&self) -> usize {
        map_bytes::<Arc<CacheKey<'static>>, Held>(self.map_slots.max(self.names.capacity()))
            + self.other_table_bytes()
    }

    /// The list eviction samples from and the counting table: what the shard holds beside its
    /// map and its entries.
    fn other_table_bytes(&self) -> usize {
        self.sample.capacity() * size_of::<Arc<CacheKey<'static>>>() + self.asked.heap_size()
    }

    /// Whether a newcomer that occupies `cost` fits: its bytes in the budget, and a slot in a map
    /// the shard can pay for.
    ///
    /// A map past its slack has a slot only when the shard can pay for the larger map that the
    /// next resize builds. Without that check, the resize doubles the map, and eviction then takes
    /// the names that the larger map has no room for. A shard at the floor fell from 43 names to
    /// 14 that way, and it stayed there.
    /// Whether a newcomer that occupies `cost` fits, as it would stand if `removed` names holding `freed` bytes between
    /// them were gone. Removing a name gives its bytes back and leaves the tables as they are.
    fn has_room_after(&self, cost: usize, freed: usize, removed: usize) -> bool {
        self.accounted_bytes()
            .saturating_sub(freed)
            .saturating_add(cost)
            <= self.budget
            && self.has_slot_after(cost, freed, removed)
    }

    /// Whether the map takes one more name without a resize the shard cannot pay for, with
    /// `removed` names holding `freed` bytes gone.
    fn has_slot_after(&self, cost: usize, freed: usize, removed: usize) -> bool {
        if self.names.len().saturating_sub(removed) < usable(self.map_slots) {
            return true;
        }
        // The list grows with the map, and it doubles when it is full.
        let list = match self.sample.len() == self.sample.capacity() {
            true => (self.sample.capacity() * 2).max(4),
            false => self.sample.capacity(),
        };
        let grown = self
            .entry_bytes
            .saturating_sub(freed)
            .saturating_add(cost)
            .saturating_add(map_bytes::<Arc<CacheKey<'static>>, Held>(grown_slots(
                self.map_slots,
            )))
            .saturating_add(list * size_of::<Arc<CacheKey<'static>>>())
            .saturating_add(self.asked.heap_size());
        grown <= self.budget
    }

    /// Give the map back the slots its tombstones hold, when the next insert would resize it and
    /// the names alone do not need a larger one.
    ///
    /// std rehashes in place only while the map is at most half full. Past that, a map with no
    /// slot left grows to twice its size, whether the slots went to names or to tombstones. A
    /// shard that admits one name for each one it evicts leaves tombstones, so the map doubled
    /// with no name more than before. Moving the names into a new map of the same size frees them.
    ///
    /// The shard rebuilds below half full too, where std would rehash in place. Then std makes no
    /// choice between a rehash and a resize below `usable`, and the rule does not rest on where
    /// std draws its line.
    fn clear_tombstones(&mut self) {
        let len = self.names.len();
        let slots = self.map_slots;
        if len != self.names.capacity() || len >= usable(slots) {
            return;
        }
        self.rebuild(slots);
    }

    /// Move the names into a new map that holds `slots` of them before it resizes, or more
    /// where std rounds up. The new map has no tombstone, so its capacity is its slots exactly.
    fn rebuild(&mut self, slots: usize) {
        let old = std::mem::take(&mut self.names);
        let mut names = HashMap::with_capacity_and_hasher(slots, old.hasher().clone());
        names.extend(old);
        self.names = names;
        self.map_slots = self.names.capacity();
    }

    /// What admission would weigh for a newcomer of `set` under `key`, for a test that has to know
    /// that the rule is asked at all: a name already held, or one that fits in the room left, or
    /// one too large to keep, never meets it.
    #[cfg(test)]
    pub(crate) fn pricing(&self, key: &CacheKey<'_>, set: &RecordSet) -> Pricing {
        let price = Price::of_set(set, key);
        Pricing {
            held: self.names.contains_key(key),
            accounted: self.accounted_bytes(),
            cost: price.cost,
            kept: price.kept,
            budget: self.budget,
            largest: self.largest_entry(),
            slot: self.has_slot_after(price.cost, 0, 0),
        }
    }

    /// Whether the shard has room for a newcomer that occupies `bytes`, for a test that has to
    /// know what a price without the tables would have let in.
    #[cfg(test)]
    pub(crate) fn has_room_for(&self, bytes: usize) -> bool {
        self.has_room_after(bytes, 0, 0)
    }

    /// The largest a single name entry may be.
    fn largest_entry(&self) -> usize {
        (self.budget / LARGEST_SHARE).max(1)
    }

    /// Decide whether a newcomer has earned a place, and free one if it has.
    ///
    /// Eviction alone loses under a flood: every newcomer displaces something,
    /// so a stream of names nobody will ask for again empties the cache of the
    /// entries answering real traffic. A newcomer therefore takes an entry's
    /// place only when it has been asked for **more** often than that entry. A
    /// name seen once cannot displace a name seen twice, and a flood is a
    /// million names seen once.
    ///
    /// The entry it is compared against is the entry it replaces. Comparing
    /// against one sample and then evicting from another decides nothing: a
    /// newcomer can beat some cold name and cost a name in constant use its
    /// place, which is the flood winning by a longer route. Found by review of
    /// the first version, which did exactly that.
    ///
    /// Asked before the entry is built, not after. Building it first grows the
    /// map and the sample list, and those allocations survive the newcomer's
    /// removal, so a refused name could still make the shard evict to pay for
    /// the room it took on its way through.
    ///
    /// `cost` is what the newcomer is about to occupy, so the question is
    /// whether the shard has room for **this** name rather than whether it is
    /// full at this instant. Asking the second question admits everything,
    /// because eviction leaves the shard just under its budget and the next
    /// newcomer always looks free.
    fn admit(&mut self, hash: u64, cost: usize, tick: u64) -> bool {
        // The victims are chosen and judged first, and removed only when every one has lost to the
        // newcomer. Removing each as it lost left a newcomer that beat one cold name and then
        // lost to the next with the first gone and nothing to show for it.
        //
        // A loop and not one comparison. A newcomer larger than the entry it
        // displaces needs more than one place cleared, and freeing the rest
        // afterwards without comparing them would let a name that beat one cold
        // entry take several warm ones with it. Found by review.
        let wanted = self.asked.estimate(hash);
        let mut chosen: Vec<Arc<CacheKey<'static>>> = Vec::new();
        let (mut freed, mut removed) = (0, 0);
        while !self.has_room_after(cost, freed, removed) {
            let Some(victim) = self.coldest_but(tick, &chosen) else {
                break; // Nothing more here to lose to.
            };
            if wanted <= self.estimate(&victim) {
                return false;
            }
            freed += self
                .names
                .get(&victim)
                .map_or(0, |held| held.entry.heap_size())
                + victim.heap_size();
            removed += 1;
            chosen.push(victim);
        }
        for victim in chosen {
            self.remove(&victim);
            counter!(telemetry::EVICTIONS).increment(1);
        }
        true
    }

    fn estimate(&self, key: &Arc<CacheKey<'static>>) -> u8 {
        self.asked
            .estimate(self.names.get(key).map_or(0, |held| held.hash))
    }

    /// Give the shard a new share of the budget, and make it fit.
    ///
    /// A budget that shrinks has to evict now rather than at the next insert.
    /// An operator who lowers the cache size does it because the machine is
    /// short of memory, and holding the old bytes until the next query is the
    /// opposite of what they asked for.
    ///
    /// The counting table is sized from the budget, so it is rebuilt at the new
    /// size. Its own bytes count towards the bound, and one built for a larger
    /// cache can cost more than the whole new budget. The frequency counts go
    /// with it: a name that had earned its place earns it again, which is one
    /// more query per name and the honest price of a table that fits.
    pub(crate) fn set_budget(&mut self, budget: usize, tick: u64) {
        if budget == self.budget {
            return;
        }
        self.budget = budget;

        // Evicting and handing back buckets feed each other. The map's spare
        // buckets are counted, and they can only be returned once the entries
        // that needed them are gone, so one pass of each is not enough. Two are:
        // the second runs against the capacity the first handed back.
        //
        // A budget below what the tables alone cost empties the shard. That is
        // the truthful answer rather than a shard sitting over a bound it was
        // just given, and the room the tables give back is what it refills into.
        //
        // The counting table is rebuilt **after** the first pass, not before it.
        // Eviction picks the least valuable of a sample, and it needs the counts
        // to do that. Rebuilding first threw them away and left the pass choosing
        // victims with no evidence. Found by review.
        self.evict_to_budget(tick);
        self.asked = Sketch::for_budget(budget);
        self.shrink_to_fit();
        if self.accounted_bytes() > self.budget {
            self.evict_to_budget(tick);
            self.shrink_to_fit();
        }
    }

    /// Hand back the spare capacity of the tables.
    ///
    /// The map is rebuilt for the names it holds rather than shrunk in place. `shrink_to_fit`
    /// keeps a map that is already the smallest for its names, tombstones and all, so its
    /// capacity afterwards can be below its slots, and the count read from it fell short. Found
    /// by the test of the count.
    fn shrink_to_fit(&mut self) {
        self.rebuild(self.names.len());
        self.sample.shrink_to_fit();
    }

    /// Drop names until the shard fits, the least valuable of a sample first.
    fn evict_to_budget(&mut self, tick: u64) {
        while self.accounted_bytes() > self.budget {
            let Some(victim) = self.coldest(tick) else {
                // Nothing left to drop, so what is over the budget is the
                // tables' own allocation. Dropping entries cannot shrink it.
                return;
            };
            self.remove(&victim);
            counter!(telemetry::EVICTIONS).increment(1);
        }
    }

    /// The least valuable of a sample of names: the one asked for least often,
    /// and the least recently used of those.
    ///
    /// Recency alone is not enough, which the flood test showed. A name in constant use is still
    /// less recent than a name inserted a moment ago, so under a flood of new names the working set
    /// is the oldest thing in the cache and pure recency hands it to the flood. Frequency first,
    /// recency as the tie-break, is what keeps it.
    ///
    /// Every key in the list names an entry that is there, so a draw always
    /// lands on something. Eight draws can collide, which makes the sample
    /// smaller than eight and the choice slightly worse; it never makes it
    /// wrong, and paying for distinct draws would cost more than the accuracy
    /// is worth.
    fn coldest(&self, tick: u64) -> Option<Arc<CacheKey<'static>>> {
        self.coldest_but(tick, &[])
    }

    /// [`Shard::coldest`] among the names that `spared` does not hold, which are those admission
    /// has already chosen to evict. Where every draw lands on one of them, the first name in the
    /// list that is not one is the answer, so a shard with names left still has a victim.
    fn coldest_but(
        &self,
        tick: u64,
        spared: &[Arc<CacheKey<'static>>],
    ) -> Option<Arc<CacheKey<'static>>> {
        if self.sample.is_empty() {
            return None;
        }

        let mut worst: Option<((u8, u64), &Arc<CacheKey<'static>>)> = None;
        for draw in 0..SAMPLE {
            let index = self.draw(tick, draw) % self.sample.len();
            let key = &self.sample[index];
            if spared.iter().any(|chosen| Arc::ptr_eq(chosen, key)) {
                continue;
            }
            let Some(held) = self.names.get(key) else {
                continue; // Cannot happen: the two are kept in step.
            };

            let value = (self.asked.estimate(held.hash), held.entry.last_used());
            if worst.as_ref().is_none_or(|(seen, _)| value < *seen) {
                worst = Some((value, key));
            }
        }

        match worst {
            Some((_, key)) => Some(Arc::clone(key)),
            // Every draw landed on a spared name, which takes a few of a short list.
            None => self
                .sample
                .iter()
                .find(|key| !spared.iter().any(|chosen| Arc::ptr_eq(chosen, key)))
                .map(Arc::clone),
        }
    }

    /// The victim eviction would pick at `tick`, for a test that has to know it.
    #[cfg(test)]
    pub(crate) fn coldest_at(&self, tick: u64) -> Option<Arc<CacheKey<'static>>> {
        self.coldest(tick)
    }

    /// A number to index the sample list with.
    ///
    /// Not from a random generator. The list is private, its order comes from
    /// insertion, and nothing outside can see or steer where a draw lands, so
    /// asking the operating system for randomness would buy nothing. This mixes
    /// the tick with the draw number, which spreads eight draws over the list.
    fn draw(&self, tick: u64, draw: usize) -> usize {
        let mut state = tick
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(draw as u64)
            .wrapping_add(self.names.len() as u64);
        state ^= state >> 33;
        state = state.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        state ^= state >> 29;
        state as usize
    }

    /// Drop a name and give its bytes back.
    fn remove(&mut self, key: &Arc<CacheKey<'static>>) {
        let Some(held) = self.names.get(key) else {
            return;
        };
        let bytes = held.entry.heap_size() + key.heap_size();
        self.entry_bytes = self.entry_bytes.saturating_sub(bytes);
        self.forget(key);
    }

    /// Take a name out of the map and out of the sample list.
    ///
    /// The list is compacted by moving its last key into the gap, so the
    /// entry that moved is told where it went. Leaving the list alone would let
    /// it name entries that are gone, and those keys would hold their names in
    /// memory where the accounting cannot see them.
    fn forget(&mut self, key: &Arc<CacheKey<'static>>) {
        let Some(held) = self.names.remove(key) else {
            return;
        };
        self.sample.swap_remove(held.slot);
        if let Some(moved) = self.sample.get(held.slot).map(Arc::clone)
            && let Some(moved) = self.names.get_mut(&moved)
        {
            moved.slot = held.slot;
        }
    }
}

/// How many buckets a map has whose allocation holds `slots` names before it resizes.
///
/// std's table holds seven of each eight buckets, and one less than the count in a table under
/// eight. The next power of two over `slots` is that count for any table that holds half its
/// buckets or more, and not only for seven of eight. A table that held less would be counted low,
/// and the test of std's table fails first.
fn buckets(slots: usize) -> usize {
    match slots {
        0 => 0,
        slots => (slots + 1).next_power_of_two(),
    }
}

/// What a map of `K` to `V` occupies whose allocation holds `slots` entries before it resizes:
/// every bucket, with its slot and its control byte, and the group of control bytes after them.
/// The shard's map and the type map of each name are counted by it.
pub(crate) fn map_bytes<K, V>(slots: usize) -> usize {
    match buckets(slots) {
        0 => 0,
        buckets => buckets * (size_of::<(K, V)>() + 1) + GROUP,
    }
}

/// How many slots of a map with `slots` the shard fills before it treats the map as full.
fn usable(slots: usize) -> usize {
    slots - slots / SLACK
}

/// How many names the map holds after the resize that the next insert past `slots` makes. The
/// first allocation has four buckets, and each resize after it doubles the count.
fn grown_slots(slots: usize) -> usize {
    match buckets(slots) {
        0 => 3,
        buckets => buckets * 2 / 8 * 7,
    }
}
