//! The flattening task: it looks up the targets of each ANAME owner and keeps the set of its
//! addresses in [`pipeline::flattened::Flattened`] (`09-authoritative-zones/03-aname.md`).
//!
//! One task holds a timer per owner. A lookup asks for A and AAAA of each target through the query
//! path, as the server itself, and joins the addresses of all targets into one set. The set is
//! fresh for its lifetime, and the next lookup is due at nine tenths of it. A failed lookup marks
//! the set failed and tries again after 30 seconds, then after a time that doubles up to five
//! minutes. A set past its stale limit answers nothing. A query never waits for any of this: it
//! reads the last set.
//!
//! The task keeps one rule about revisions: every running lookup started from the owners of the
//! revision that the task follows. A new revision ends every running lookup, and every owner is
//! looked up again at once, with its set kept until that lookup ends.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::{AbortHandle, Id, JoinSet};

use dns_proto::{RData, Rcode, Record, RecordType, Ttl};
use pipeline::flattened::{FlatSet, OwnerKey, chain, lifetime_of, on_chain};
use pipeline::{DnsService, Lookup};
use zone::AnameOwner;

/// The shortest wait after a lookup that read a set, as after a set of lifetime zero.
const SHORTEST_READ_WAIT: Duration = Duration::from_secs(1);

/// The longest wait after a lookup that read a set.
const LONGEST_READ_WAIT: Duration = Duration::from_secs(3_600);

/// The first wait after a failed lookup. It doubles after each failure in a row.
const FIRST_FAILURE_WAIT: Duration = Duration::from_secs(30);

/// The longest wait after a failed lookup.
const LONGEST_FAILURE_WAIT: Duration = Duration::from_secs(300);

/// The first wait after a skipped lookup, one that found no place in the background budget. It
/// doubles after each skip in a row, so a server under load gets fewer lookups, not more.
const FIRST_SKIP_WAIT: Duration = Duration::from_secs(1);

/// The longest wait after a skipped lookup.
const LONGEST_SKIP_WAIT: Duration = Duration::from_secs(30);

/// How many lookups the task keeps in flight at once, each for one owner. A lookup that asks
/// outside also takes a place of the background budget, so this bounds the tasks, not the load.
const IN_FLIGHT: usize = 16;

/// Start the task. It follows the owners of the revision in force at each turn, so a revision that
/// adds an owner starts its lookup at once, and one that takes an owner away drops its set.
pub(crate) fn watch(service: DnsService, live: Arc<config::Live>) {
    let mut revisions = live.changed();
    tokio::spawn(async move {
        let mut task = Task::default();
        loop {
            task.follow(&service, Instant::now());
            task.start_due(&service, Instant::now());
            let wake = task.next_wake();
            let slept = async {
                match wake {
                    Some(wake) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(wake)).await;
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = slept => {}
                Some(joined) = task.running.join_next_with_id(), if !task.running.is_empty() => {
                    let (id, outcome) = match joined {
                        Ok(ended) => ended,
                        // A lookup that a revision ended, and that `follow` forgot already.
                        Err(error) if error.is_cancelled() => continue,
                        // A lookup that panicked is a bug. Its owner counts it as a failed lookup,
                        // so it keeps its set as stale and tries again after its wait.
                        Err(error) => {
                            tracing::error!(%error, "a lookup of the flattening task failed");
                            (error.id(), Outcome::Failed)
                        }
                    };
                    // A revision that came while the lookup ran ends it here, before it writes.
                    task.follow(&service, Instant::now());
                    if let Some((started, _)) = task.lookups.remove(&id) {
                        task.finish(&service, &started, outcome, Instant::now());
                    }
                }
                changed = revisions.changed() => {
                    if changed.is_err() {
                        tracing::info!("the flattening task stopped: no revision can follow");
                        return;
                    }
                }
            }
        }
    });
}

/// What the task holds: the owners of the revision it follows, and the lookups that run.
#[derive(Debug, Default)]
struct Task {
    /// The revision the owners came from, or `None` before the first read.
    revision: Option<u64>,
    owners: HashMap<OwnerKey, Owner>,
    running: JoinSet<Outcome>,
    /// The owner of each running lookup, the revision it started from, and the handle that ends it.
    /// A lookup that a revision ended is no longer here.
    lookups: HashMap<Id, (Started, AbortHandle)>,
}

/// Which owner a running lookup belongs to, and the revision of the owners it started from.
#[derive(Debug, Clone)]
struct Started {
    key: OwnerKey,
    revision: u64,
}

impl Task {
    /// Follow the owners of the revision in force. Under the revision that the task follows, this
    /// reads one number and returns.
    ///
    /// A new revision ends every running lookup, and every owner is due again at once. Each of
    /// those lookups started from the owners of an older revision, so `finish` drops what it finds:
    /// ending it at once frees one of the lookups in flight for a lookup that counts. A new owner
    /// gets a slot in `Flattened` and is due at once. An owner whose ANAME records changed starts
    /// again with no set, because the set of the old targets is no answer for the new ones. An
    /// owner that is gone loses its slot.
    fn follow(&mut self, service: &DnsService, now: Instant) {
        if self.revision == Some(service.revision()) {
            return;
        }
        let (revision, current) = service.aname_owners();
        self.revision = Some(revision);
        for (started, handle) in self.lookups.values() {
            handle.abort();
            if let Some(owner) = self.owners.get_mut(&started.key) {
                owner.due = now;
            }
        }
        self.lookups.clear();
        let flattened = service.flattened();
        let current: HashMap<OwnerKey, AnameOwner> = current
            .into_iter()
            .map(|(zone, aname)| (OwnerKey::new(zone, aname.name().clone()), aname))
            .collect();
        self.owners.retain(|key, owner| match current.get(key) {
            Some(aname) if *aname == owner.aname => true,
            _ => {
                flattened.remove(key);
                false
            }
        });
        // Every owner is due at once, and keeps its set until its lookup ends. A route of a target
        // can differ under the new revision, and its reload can have dropped the set. A revision is
        // an edit of the operator, so a lookup per owner is cheap.
        for owner in self.owners.values_mut() {
            owner.due = now;
        }
        for (key, aname) in current {
            if let Entry::Vacant(vacant) = self.owners.entry(key) {
                flattened.add(vacant.key().clone());
                vacant.insert(Owner::new(aname, now));
            }
        }
    }

    /// Whether a lookup of `key` runs now.
    fn runs(&self, key: &OwnerKey) -> bool {
        self.lookups
            .values()
            .any(|(started, _)| started.key == *key)
    }

    /// Start the lookup of each owner that is due and does not run, the earliest first, while fewer
    /// than [`IN_FLIGHT`] run.
    fn start_due(&mut self, service: &DnsService, now: Instant) {
        let Some(revision) = self.revision else {
            return;
        };
        let mut due: Vec<(Instant, OwnerKey)> = self
            .owners
            .iter()
            .filter(|(key, owner)| owner.due <= now && !self.runs(key))
            .map(|(key, owner)| (owner.due, key.clone()))
            .collect();
        due.sort_by_key(|(due, _)| *due);
        for (_, key) in due {
            if self.lookups.len() >= IN_FLIGHT {
                return;
            }
            let Some(owner) = self.owners.get(&key) else {
                continue;
            };
            let service = service.clone();
            let aname = owner.aname.clone();
            let handle = self
                .running
                .spawn(async move { flatten(&service, &aname).await });
            self.lookups
                .insert(handle.id(), (Started { key, revision }, handle));
        }
    }

    /// When the task wakes to start a lookup: the earliest due owner that does not run. With
    /// [`IN_FLIGHT`] lookups in flight, never: a due owner then waits for a lookup to end rather
    /// than for its time, which has passed, or the loop would turn without rest.
    fn next_wake(&self) -> Option<Instant> {
        if self.lookups.len() >= IN_FLIGHT {
            return None;
        }
        self.owners
            .iter()
            .filter(|(key, _)| !self.runs(key))
            .map(|(_, owner)| owner.due)
            .min()
    }

    /// Settle a lookup that ended with `outcome`. A lookup that started from the owners of an
    /// older revision writes nothing. `follow` ends each such lookup and forgets it, so this check
    /// holds the rule where a caller settles a lookup that `follow` did not see.
    fn finish(&mut self, service: &DnsService, started: &Started, outcome: Outcome, now: Instant) {
        if self.revision != Some(started.revision) {
            return;
        }
        if let Some(owner) = self.owners.get_mut(&started.key) {
            owner.settle(service, &started.key, started.revision, outcome, now);
        }
    }
}

/// What the task holds for one owner between two lookups. The set itself is in the map that
/// queries read, and nowhere else.
#[derive(Debug, Clone)]
struct Owner {
    /// The ANAME records of the owner, as the revision that the task follows holds them.
    aname: AnameOwner,
    /// When the next lookup is due.
    due: Instant,
    /// How many lookups in a row failed.
    failures: u32,
    /// How many lookups in a row were skipped.
    skips: u32,
}

impl Owner {
    /// An owner the task has not looked up yet, due at once.
    fn new(aname: AnameOwner, now: Instant) -> Self {
        Self {
            aname,
            due: now,
            failures: 0,
            skips: 0,
        }
    }

    /// Write what one lookup of `revision` found, and set the time of the next one. `Flattened`
    /// refuses the write where a reload handed over another revision since.
    fn settle(
        &mut self,
        service: &DnsService,
        key: &OwnerKey,
        revision: u64,
        outcome: Outcome,
        now: Instant,
    ) {
        let flattened = service.flattened();
        match outcome {
            Outcome::Read { set, read_at } => {
                self.failures = 0;
                self.skips = 0;
                // From the read, as the lifetime of the set counts. A lookup that ends later than
                // that starts the next one at once.
                let left = set.expires().saturating_duration_since(read_at);
                let due = (read_at + wait_after_read(left)).max(now);
                // The owner left the map, or a reload handed over another revision, while the
                // lookup ran: the set stays out. Its lifetime then says nothing of the set in the
                // map, so the next lookup is due at once. The task follows the new revision first.
                self.due = if flattened.insert(key, revision, set) {
                    due
                } else {
                    now
                };
            }
            Outcome::Failed => {
                self.failures = self.failures.saturating_add(1);
                self.skips = 0;
                self.due = now + wait_after_failure(self.failures);
                // The set in the map. A set past its stale limit answers nothing, failed or not.
                if let Some(set) = flattened.get(key)
                    && !set.failed()
                    && now < set.stale_until()
                {
                    flattened.insert(key, revision, FlatSet::clone(&set).with_failed(true));
                }
            }
            Outcome::Skipped => {
                self.skips = self.skips.saturating_add(1);
                self.due = now + wait_after_skip(self.skips);
            }
        }
    }
}

/// What the lookups of one owner found.
#[derive(Debug)]
enum Outcome {
    /// Every target answered, and this is the set of all their addresses, with the time of its
    /// read, the moment its last answer arrived.
    Read { set: FlatSet, read_at: Instant },
    /// A target failed. A partial set would hide the failure of the rest, so the whole lookup
    /// fails.
    Failed,
    /// The server had no place for background work, so the lookup asked nothing.
    Skipped,
}

/// Look up A and AAAA of every target of `aname`, one after another, and join the answers into one
/// set.
///
/// In turn rather than at once, so the lookups of one owner never take more than one place of the
/// background budget. Owners run beside one another, so a slow owner holds up no other one. A
/// lookup that finds no place ends the turn of its owner at once, rather than stay in flight where
/// an owner with a local target, which needs no place, could run.
///
/// A lookup reads the records of the chain from the target alone: the addresses at its end, and
/// the lifetime of the chain and of the denial at its end. Each answer runs out at the time it
/// arrived plus that lifetime, and the ANAME records run out at the read plus theirs. The set is
/// fresh until the first of these. An answer other than NOERROR fails the lookup: a target that
/// does not exist, or one that failed to resolve.
async fn flatten(service: &DnsService, aname: &AnameOwner) -> Outcome {
    let mut four = Vec::new();
    let mut six = Vec::new();
    let mut least = aname.ttl();
    let mut runs_out: Option<Instant> = None;
    for target in aname.targets() {
        for qtype in [RecordType::A, RecordType::AAAA] {
            let (answers, authorities) = match service.flatten_lookup(target, qtype).await {
                Lookup::Skipped => return Outcome::Skipped,
                Lookup::Answered { rcode, .. } if rcode != Rcode::NOERROR => {
                    tracing::debug!(
                        owner = %aname.name(),
                        %target,
                        %qtype,
                        %rcode,
                        "the lookup of an ANAME target failed"
                    );
                    return Outcome::Failed;
                }
                Lookup::Answered {
                    answers,
                    authorities,
                    ..
                } => (answers, authorities),
            };
            let arrived = Instant::now();
            // The records of the chain from the target, and no other record of the answer section:
            // an upstream can carry what nobody asked for. So a record of another name cannot hide
            // the denial at the end of the chain.
            let names = chain(target, &answers);
            let on_chain: Vec<Record<'static>> = answers
                .into_iter()
                .filter(|record| on_chain(&names, record))
                .collect();
            let end = names.last().unwrap_or(target);
            for record in on_chain.iter().filter(|record| record.name == *end) {
                match record.rdata {
                    RData::A(address) if qtype == RecordType::A => four.push(address),
                    RData::Aaaa(address) if qtype == RecordType::AAAA => six.push(address),
                    _ => {}
                }
            }
            let lifetime = lifetime_of(&on_chain, &authorities, qtype);
            least = least.min(lifetime);
            let ends = arrived + span_of(lifetime);
            runs_out = Some(runs_out.map_or(ends, |earlier| earlier.min(ends)));
        }
    }
    let read_at = Instant::now();
    let own = read_at + span_of(aname.ttl());
    let expires = runs_out.map_or(own, |ends| ends.min(own));
    Outcome::Read {
        set: FlatSet::read_until(four, six, read_at, expires, least),
        read_at,
    }
}

/// A lifetime as a span of time.
fn span_of(lifetime: Ttl) -> Duration {
    Duration::from_secs(u64::from(lifetime.seconds()))
}

/// The wait after a lookup that read a set with `left` before it expires: nine tenths of it, one
/// second at least and one hour at most. A set of lifetime zero gets the next lookup a second
/// later.
fn wait_after_read(left: Duration) -> Duration {
    (left.saturating_mul(9) / 10).clamp(SHORTEST_READ_WAIT, LONGEST_READ_WAIT)
}

/// The wait after the `failures`-th failed lookup in a row: 30 seconds, doubling, five minutes
/// at most.
fn wait_after_failure(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(4);
    (FIRST_FAILURE_WAIT * 2u32.pow(doublings)).min(LONGEST_FAILURE_WAIT)
}

/// The wait after the `skips`-th skipped lookup in a row: one second, doubling, 30 seconds at
/// most.
fn wait_after_skip(skips: u32) -> Duration {
    let doublings = skips.saturating_sub(1).min(5);
    (FIRST_SKIP_WAIT * 2u32.pow(doublings)).min(LONGEST_SKIP_WAIT)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use dns_proto::{Class, Message, Name, Opcode, Question};
    use pipeline::{QueryContext, Relays, Response, Settings, Transport};

    use super::*;

    /// The zones of `example.test`, with `lines` after its SOA and NS. The SOA denies for `minimum`
    /// seconds.
    fn zones_of(lines: &str, minimum: u32) -> Arc<zone::Zones> {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. \
             ( 1 3600 600 604800 {minimum} )\n\
             @ IN NS ns.example.test.\nns IN A 192.0.2.53\n{lines}"
        );
        let one = zone::Zone::read(
            zone::ZoneId::new("example-test").unwrap(),
            Name::from_text("example.test").unwrap(),
            &text,
        )
        .expect("a zone this test wrote");
        Arc::new(zone::Zones::new(vec![one], zone::Served::Upstream).expect("one zone"))
    }

    /// A service that answers the zone of [`zones_of`].
    fn serving(lines: &str, minimum: u32) -> DnsService {
        DnsService::new().with_zones(zones_of(lines, minimum))
    }

    /// Put the zone of `lines` in force under `revision`, with the same map of sets.
    fn revise(service: &DnsService, revision: u64, lines: &str, minimum: u32) {
        service.reload(
            revision,
            Settings {
                zones: zones_of(lines, minimum),
                ..service.settings()
            },
        );
    }

    /// One turn of the task, in line: follow the owners, then look up each one and settle it.
    async fn turn(service: &DnsService, task: &mut Task) {
        task.follow(service, Instant::now());
        let revision = task.revision.unwrap();
        let keys: Vec<OwnerKey> = task.owners.keys().cloned().collect();
        for key in keys {
            let aname = task.owners[&key].aname.clone();
            let outcome = flatten(service, &aname).await;
            task.finish(service, &Started { key, revision }, outcome, Instant::now());
        }
    }

    /// A lookup that never ends, as one that waits for an upstream, for the owner `key`.
    fn pending(task: &mut Task, key: OwnerKey) {
        let revision = task.revision.unwrap();
        let handle = task.running.spawn(std::future::pending::<Outcome>());
        task.lookups
            .insert(handle.id(), (Started { key, revision }, handle));
    }

    /// Wait up to ten seconds for the set of `owner` to hold `address` alone, and return it.
    async fn read_by(service: &DnsService, owner: OwnerKey, address: Ipv4Addr) -> Arc<FlatSet> {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(set) = service.flattened().get(&owner)
                && set.a() == [address]
            {
                return set;
            }
            assert!(Instant::now() < until, "the set never read {address}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Whether `ttl`, read now, is what a lifetime of `seconds` leaves that started at `before` or
    /// later: never more than `seconds`, and less only by the whole seconds that passed since.
    fn counts_down(ttl: u32, seconds: u32, before: Instant) -> bool {
        let passed = u32::try_from(before.elapsed().as_secs()).unwrap_or(u32::MAX);
        ttl <= seconds && ttl.saturating_add(passed).saturating_add(1) >= seconds
    }

    fn key(owner: &str) -> OwnerKey {
        OwnerKey::new(
            zone::ZoneId::new("example-test").unwrap(),
            Name::from_text(owner).unwrap(),
        )
    }

    /// A query to `service` from a client on the loopback, as a transport sends it.
    async fn ask(service: &DnsService, name: &str, qtype: RecordType) -> Message<'static> {
        let question = Question {
            name: Name::from_text(name).unwrap(),
            qtype,
            qclass: Class::IN,
        };
        let mut query = Message::query(7, Opcode::QUERY, question);
        query.flags = query.flags.with_recursion_desired(true);
        let mut bytes = Vec::new();
        query.write(&mut bytes).unwrap();
        let context = QueryContext {
            client: SocketAddr::from((Ipv4Addr::LOCALHOST, 5353)),
            arrived_on: SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
            transport: Transport::Udp,
            max_udp_payload: 1232,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: Relays::Ip {
                proxy_header: false,
                http: None,
            },
            gate: None,
        };
        let mut out = Vec::new();
        assert_eq!(
            service.handle(&bytes, context, &mut out).await,
            Response::Answered
        );
        Message::parse(&out).unwrap().into_owned()
    }

    /// The lifetime a client gets is the smallest of the ANAME records, of the alias on the way to
    /// the target, of the address, and of the denial of the family the target does not hold. The
    /// owner answers the address of its target, owned by the owner, from the first turn on.
    #[tokio::test]
    async fn an_owner_answers_its_target_with_the_smallest_lifetime() {
        let service = serving(
            "@ 600 IN ANAME www.example.test.\nwww 60 IN CNAME host\nhost IN A 192.0.2.10\n",
            30,
        );
        let mut task = Task::default();
        let first = ask(&service, "example.test", RecordType::A).await;
        assert_eq!(
            first.rcode(),
            Rcode::SERVFAIL,
            "no set before the first turn"
        );

        let before = Instant::now();
        turn(&service, &mut task).await;
        let answer = ask(&service, "example.test", RecordType::A).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(answer.answers[0].name.to_string(), "example.test.");
        assert_eq!(
            answer.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 10))
        );
        // The AAAA denial of `host` holds for 30 seconds, under the alias of 60 and the rest. The
        // set keeps the moment that denial runs out, and a query rounds the time left down.
        let ttl = answer.answers[0].ttl.seconds();
        assert!(counts_down(ttl, 30, before), "{ttl}");
        let set = service.flattened().get(&key("example.test")).unwrap();
        assert!(set.expires() >= before + Duration::from_secs(30));

        let denied = ask(&service, "example.test", RecordType::AAAA).await;
        assert_eq!(denied.rcode(), Rcode::NOERROR);
        assert!(denied.answers.is_empty());
        // Nine tenths of the time left at the read.
        let owner = &task.owners[&key("example.test")];
        assert!(owner.due >= before + Duration::from_secs(27));
        assert!(owner.due <= Instant::now() + Duration::from_secs(27));
    }

    /// The ANAME records decide the lifetime where theirs is the smallest.
    #[tokio::test]
    async fn the_aname_records_can_decide_the_lifetime() {
        let service = serving(
            "@ 10 IN ANAME host.example.test.\nhost IN A 192.0.2.10\nhost IN AAAA 2001:db8::10\n",
            300,
        );
        let mut task = Task::default();
        let before = Instant::now();
        turn(&service, &mut task).await;
        let answer = ask(&service, "example.test", RecordType::A).await;
        let ttl = answer.answers[0].ttl.seconds();
        assert!(counts_down(ttl, 10, before), "{ttl}");
    }

    /// Two targets make one set, each address once, with the smallest lifetime of the two.
    #[tokio::test]
    async fn two_targets_make_one_set() {
        let service = serving(
            "@ IN ANAME a.example.test.\n@ IN ANAME b.example.test.\n\
             a 100 IN A 192.0.2.1\na 100 IN A 192.0.2.2\nb 50 IN A 192.0.2.2\n\
             a 100 IN AAAA 2001:db8::1\nb 50 IN AAAA 2001:db8::1\n",
            3_600,
        );
        let mut task = Task::default();
        let before = Instant::now();
        turn(&service, &mut task).await;
        let set = service.flattened().get(&key("example.test")).unwrap();
        assert_eq!(
            set.a(),
            [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]
        );
        assert_eq!(set.aaaa(), ["2001:db8::1".parse::<Ipv6Addr>().unwrap()]);
        let ttl = set.ttl_at(Instant::now()).unwrap().seconds();
        assert!(counts_down(ttl, 50, before), "{ttl}");
    }

    /// A target that does not exist fails the lookup, and the owner has no set.
    #[tokio::test]
    async fn a_target_that_does_not_exist_fails_the_lookup() {
        let service = serving("@ IN ANAME none.example.test.\n", 30);
        let mut task = Task::default();
        turn(&service, &mut task).await;
        assert_eq!(task.owners[&key("example.test")].failures, 1);
        assert_eq!(service.flattened().get(&key("example.test")), None);
    }

    /// A failed lookup marks the set in the map failed, so it answers as stale past its lifetime.
    /// A set past its stale limit stays as it is, and answers nothing. A slot with no set, as one
    /// that a revision made anew, stays empty.
    #[tokio::test]
    async fn a_failed_lookup_marks_the_set_in_the_map() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let mut task = Task::default();
        turn(&service, &mut task).await;
        let key = key("example.test");
        let owner = task.owners.get_mut(&key).unwrap();
        let failed_at = Instant::now();
        owner.settle(
            &service,
            &key,
            service.revision(),
            Outcome::Failed,
            failed_at,
        );
        assert_eq!(owner.failures, 1);
        assert!(owner.due >= failed_at + Duration::from_secs(30));
        let set = service.flattened().get(&key).unwrap();
        assert!(set.failed());
        assert_eq!(set.ttl_at(set.expires()), Ttl::new(30));

        let old = FlatSet::read(
            Vec::new(),
            Vec::new(),
            Instant::now(),
            Ttl::new(60).unwrap(),
        );
        assert!(
            service
                .flattened()
                .insert(&key, service.revision(), old.clone())
        );
        owner.settle(
            &service,
            &key,
            service.revision(),
            Outcome::Failed,
            old.stale_until(),
        );
        assert_eq!(service.flattened().get(&key).as_deref(), Some(&old));
        assert_eq!(old.ttl_at(old.stale_until()), None);

        service.flattened().remove(&key);
        service.flattened().add(key.clone());
        owner.settle(
            &service,
            &key,
            service.revision(),
            Outcome::Failed,
            Instant::now(),
        );
        assert_eq!(service.flattened().get(&key), None);
    }

    /// A set that `Flattened` refused, because a reload handed over another revision while the
    /// lookup ran, sets no timer: the next lookup is due at once.
    #[test]
    fn a_refused_set_makes_the_next_lookup_due_at_once() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let now = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), now);
        let read = || Outcome::Read {
            set: FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(300).unwrap()),
            read_at: now,
        };
        owner.settle(&service, &key, service.revision() + 1, read(), now);
        assert_eq!(owner.due, now);
        assert_eq!(service.flattened().get(&key), None);
        owner.settle(&service, &key, service.revision(), read(), now);
        assert_eq!(owner.due, now + Duration::from_secs(270));
    }

    /// A skipped lookup waits a second, then two, and so on, and a lookup that read a set starts
    /// the count again.
    #[test]
    fn a_skipped_lookup_waits_longer_each_time() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let now = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), now);
        owner.settle(&service, &key, service.revision(), Outcome::Skipped, now);
        assert_eq!(owner.due, now + Duration::from_secs(1));
        owner.settle(&service, &key, service.revision(), Outcome::Skipped, now);
        assert_eq!(owner.due, now + Duration::from_secs(2));
        assert_eq!(owner.failures, 0, "a skip is no failure");
        let read = Outcome::Read {
            set: FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(30).unwrap()),
            read_at: now,
        };
        owner.settle(&service, &key, service.revision(), read, now);
        owner.settle(&service, &key, service.revision(), Outcome::Skipped, now);
        assert_eq!(owner.due, now + Duration::from_secs(1));
    }

    /// A revision ends every running lookup, and their owners are due again at once. A lookup of
    /// the older revision that ends anyway writes nothing.
    #[tokio::test]
    async fn a_revision_ends_every_running_lookup() {
        let lines = "@ IN ANAME host.example.test.\nwww IN ANAME host.example.test.\n\
                     host IN A 192.0.2.10\n";
        let service = serving(lines, 30);
        let mut task = Task::default();
        task.follow(&service, Instant::now());
        let first = task.revision.unwrap();
        for owner in ["example.test", "www.example.test"] {
            pending(&mut task, key(owner));
            task.owners.get_mut(&key(owner)).unwrap().due =
                Instant::now() + Duration::from_secs(60);
        }

        revise(&service, first + 1, lines, 30);
        let now = Instant::now();
        task.follow(&service, now);
        assert!(task.lookups.is_empty());
        for _ in 0..2 {
            let ended = task.running.join_next().await.unwrap().unwrap_err();
            assert!(ended.is_cancelled());
        }
        assert_eq!(task.owners[&key("example.test")].due, now);
        assert_eq!(task.owners[&key("www.example.test")].due, now);

        let aname = task.owners[&key("example.test")].aname.clone();
        let outcome = flatten(&service, &aname).await;
        let started = Started {
            key: key("example.test"),
            revision: first,
        };
        task.finish(&service, &started, outcome, Instant::now());
        assert_eq!(service.flattened().get(&key("example.test")), None);
    }

    /// A new revision makes every owner due at once, rather than at the time its last set gave. A
    /// reload that keeps the sets keeps them until the lookup ends, and one where a rebinding
    /// setting changed drops them.
    #[tokio::test]
    async fn a_new_revision_looks_every_owner_up_at_once() {
        let service = serving(
            "@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\nhost IN AAAA ::1\n",
            300,
        );
        let check = |on: bool| tadoru_core::Rebinding::new(on, Vec::new(), Vec::new(), Vec::new());
        let mut task = Task::default();
        turn(&service, &mut task).await;
        let owner = key("example.test");
        let due = task.owners[&owner].due;
        assert!(due > Instant::now() + Duration::from_secs(60));

        let settings = Settings {
            rebinding: check(false),
            ..service.settings()
        };
        service.reload(1, settings);
        let now = Instant::now();
        task.follow(&service, now);
        assert_eq!(task.owners[&owner].due, now);
        assert!(
            service.flattened().get(&owner).is_some(),
            "the check off keeps the set"
        );
        turn(&service, &mut task).await;
        assert!(task.owners[&owner].due > Instant::now() + Duration::from_secs(60));

        let settings = Settings {
            rebinding: check(true),
            ..service.settings()
        };
        service.reload(2, settings);
        assert_eq!(service.flattened().get(&owner), None);
        let now = Instant::now();
        task.follow(&service, now);
        assert_eq!(task.owners[&owner].due, now);
        turn(&service, &mut task).await;
        assert!(service.flattened().get(&owner).is_some());
    }

    /// A revision that adds an owner starts its lookup, one that changes the targets of an owner
    /// starts it again with no set, and one that takes an owner away drops its slot.
    #[tokio::test]
    async fn the_task_follows_the_owners_of_the_revision_in_force() {
        let service = serving(
            "@ IN ANAME host.example.test.\nold IN ANAME host.example.test.\n\
             host IN A 192.0.2.10\nother IN A 192.0.2.20\n",
            30,
        );
        let mut task = Task::default();
        turn(&service, &mut task).await;
        assert!(service.flattened().get(&key("old.example.test")).is_some());

        revise(
            &service,
            1,
            "@ IN ANAME other.example.test.\nnew IN ANAME host.example.test.\n\
             host IN A 192.0.2.10\nother IN A 192.0.2.20\n",
            30,
        );
        task.follow(&service, Instant::now());
        assert!(!task.owners.contains_key(&key("old.example.test")));
        let unused = FlatSet::read(Vec::new(), Vec::new(), Instant::now(), Ttl::ZERO);
        assert!(
            !service
                .flattened()
                .insert(&key("old.example.test"), service.revision(), unused),
            "the slot of a gone owner is gone"
        );
        assert!(task.owners[&key("new.example.test")].due <= Instant::now());
        assert_eq!(
            service.flattened().get(&key("example.test")),
            None,
            "new targets, no set"
        );
        turn(&service, &mut task).await;
        let set = service.flattened().get(&key("example.test")).unwrap();
        assert_eq!(set.a(), [Ipv4Addr::new(192, 0, 2, 20)]);
    }

    /// A lookup slower than nine tenths of the lifetime of its set starts the next one at once,
    /// because the set counts its lifetime from the read.
    #[test]
    fn a_slow_lookup_starts_the_next_one_at_once() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let read_at = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), read_at);
        let read = || Outcome::Read {
            set: FlatSet::read(Vec::new(), Vec::new(), read_at, Ttl::new(30).unwrap()),
            read_at,
        };
        let ended = read_at + Duration::from_secs(40);
        owner.settle(&service, &key, service.revision(), read(), ended);
        assert_eq!(owner.due, ended);
        owner.settle(
            &service,
            &key,
            service.revision(),
            read(),
            read_at + Duration::from_secs(1),
        );
        assert_eq!(owner.due, read_at + Duration::from_secs(27));
    }

    /// The task wakes for the earliest owner that does not run, and not at all with [`IN_FLIGHT`]
    /// lookups in flight, so a due owner it cannot start does not wake it again and again.
    #[tokio::test]
    async fn the_task_waits_for_a_lookup_to_end_rather_than_a_time_that_passed() {
        let service = serving(
            "@ IN ANAME host.example.test.\nwww IN ANAME host.example.test.\n\
             host IN A 192.0.2.10\n",
            30,
        );
        let now = Instant::now();
        let mut task = Task::default();
        task.follow(&service, now);
        task.owners.get_mut(&key("www.example.test")).unwrap().due = now + Duration::from_secs(5);
        pending(&mut task, key("example.test"));
        assert_eq!(task.next_wake(), Some(now + Duration::from_secs(5)));
        for _ in 1..IN_FLIGHT {
            pending(&mut task, key("other.example.test"));
        }
        assert_eq!(task.next_wake(), None);
    }

    /// A lookup reads the records of the chain alone: the address at its end, and its lifetime. An
    /// address of another name stays out of the set, and an address record of another name does
    /// not hide the denial at the end of the chain.
    #[tokio::test]
    async fn a_record_off_the_chain_neither_answers_nor_hides_a_denial() {
        let service = serving(
            "@ IN ANAME www.example.test.\nwww 3600 IN CNAME host\nhost 3600 IN A 192.0.2.10\n\
             other 3600 IN A 192.0.2.99\nother 3600 IN AAAA 2001:db8::99\n",
            30,
        );
        let mut task = Task::default();
        let before = Instant::now();
        turn(&service, &mut task).await;
        let set = service.flattened().get(&key("example.test")).unwrap();
        assert_eq!(set.a(), [Ipv4Addr::new(192, 0, 2, 10)]);
        assert!(set.aaaa().is_empty());
        let ttl = set.ttl_at(Instant::now()).unwrap().seconds();
        assert!(
            counts_down(ttl, 30, before),
            "the denial of host decides: {ttl}"
        );
    }

    /// The task as the binary runs it: it writes the set of an owner, follows a revision that
    /// changes the address of the target, and drops the slot of an owner that a revision takes
    /// away.
    #[tokio::test]
    async fn the_task_follows_revisions_as_it_runs() {
        // Records of two seconds, so the task looks up again within two seconds and reads the
        // revision in force then. A reload alone does not wake the task: `Live` does that in the
        // binary.
        let lines = |address: &str| {
            format!("@ IN ANAME host.example.test.\nhost 2 IN A {address}\nhost 2 IN AAAA ::1\n")
        };
        let service = serving(&lines("192.0.2.10"), 2);
        let live = Arc::new(config::Live::starting());
        let before = Instant::now();
        watch(service.clone(), Arc::clone(&live));
        let owner = key("example.test");
        let reads = |address: Ipv4Addr| read_by(&service, owner.clone(), address);
        // A set of two seconds keeps them: it is not of the class of lifetime zero.
        let set = reads(Ipv4Addr::new(192, 0, 2, 10)).await;
        assert!(set.expires() >= before + Duration::from_secs(2));

        revise(&service, 1, &lines("192.0.2.11"), 2);
        reads(Ipv4Addr::new(192, 0, 2, 11)).await;

        revise(&service, 2, "host 2 IN A 192.0.2.11\n", 2);
        let until = Instant::now() + Duration::from_secs(10);
        let unused = FlatSet::read(Vec::new(), Vec::new(), Instant::now(), Ttl::ZERO);
        while service.flattened().insert(&owner, 2, unused.clone()) {
            assert!(Instant::now() < until, "the slot of a gone owner stayed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(live);
    }

    /// A published revision wakes the task at once. The first owner has records of five minutes,
    /// so the task sleeps for four and a half, and only the signal of `Live` can make it read the
    /// owner that the revision adds.
    #[tokio::test]
    async fn a_published_revision_wakes_the_task() {
        let first = "@ IN ANAME host.example.test.
host IN A 192.0.2.10
host IN AAAA ::1
";
        let service = serving(first, 300);
        let live = Arc::new(config::Live::starting());
        watch(service.clone(), Arc::clone(&live));
        read_by(&service, key("example.test"), Ipv4Addr::new(192, 0, 2, 10)).await;

        let second = format!(
            "{first}www IN ANAME other.example.test.
other IN A 192.0.2.20
"
        );
        let snapshot = config::Snapshot::new(
            1,
            config::Node::default(),
            config::Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            zones_of(&second, 300),
        );
        live.publish_after(snapshot, |_| revise(&service, 1, &second, 300));
        read_by(
            &service,
            key("www.example.test"),
            Ipv4Addr::new(192, 0, 2, 20),
        )
        .await;
    }

    /// A set of 5 seconds is looked up again after 4.5 seconds, one of an hour or more after an
    /// hour, and one of lifetime zero after a second.
    #[test]
    fn the_next_lookup_is_at_nine_tenths_of_the_lifetime() {
        let wait = |millis| wait_after_read(Duration::from_millis(millis));
        assert_eq!(wait(5_000), Duration::from_millis(4_500));
        assert_eq!(wait(100_000), Duration::from_secs(90));
        assert_eq!(wait(86_400_000), LONGEST_READ_WAIT);
        assert_eq!(wait(1_999), Duration::from_micros(1_799_100));
        assert_eq!(wait(0), SHORTEST_READ_WAIT);
        assert_eq!(wait(1_000), SHORTEST_READ_WAIT);
    }

    /// A lookup of a target of five seconds is due again 4.5 seconds after the read.
    #[tokio::test]
    async fn a_target_of_five_seconds_is_looked_up_after_four_and_a_half() {
        let service = serving(
            "@ IN ANAME host.example.test.
host 5 IN A 192.0.2.10
host 5 IN AAAA ::1
",
            300,
        );
        let mut task = Task::default();
        let before = Instant::now();
        turn(&service, &mut task).await;
        let due = task.owners[&key("example.test")].due;
        assert!(due > before + Duration::from_millis(4_400));
        assert!(due <= Instant::now() + Duration::from_millis(4_500));
    }

    /// A failed lookup tries again after 30 seconds, then 60, 120 and 240, and never after more
    /// than five minutes. A skipped lookup tries again after a second, doubling to 30.
    #[test]
    fn a_lookup_that_did_not_read_waits_longer_each_time() {
        let waits: Vec<u64> = (1..=7)
            .map(|failures| wait_after_failure(failures).as_secs())
            .collect();
        assert_eq!(waits, [30, 60, 120, 240, 300, 300, 300]);
        let waits: Vec<u64> = (1..=8)
            .map(|skips| wait_after_skip(skips).as_secs())
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
    }
}
