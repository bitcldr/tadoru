//! The refresh of the stub zones that learn their servers from primaries
//! (`docs/09-authoritative-zones/07-zone-types.md`).
//!
//! A refresh asks one primary, with recursion clear, the questions that `zone::Learning` gives it
//! in order: the SOA of the apex, the NS set, then the addresses of each server inside the zone.
//! A question that times out is asked again, twice at most. A failure at any step ends the refresh
//! with that primary, and the next one is asked from the start.
//!
//! Each commit of the start loads what the stubs of its revision kept in `stub.zone`, before the
//! pipeline reloads ([`Start`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

/// The most questions one refresh asks one primary: the SOA, the NS set, and A and AAAA for each of
/// eight servers. One more is a primary that never lets the exchange end.
const MOST_QUESTIONS: usize = 2 + 2 * zone::MAX_STUB_SERVERS;

/// How often one question is asked of one primary where it gets no reply.
const QUESTION_TRIES: usize = 3;

/// What makes the servers of a stub its own: its apex and its primaries, sorted, each once.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    apex: dns_proto::Name<'static>,
    primaries: Vec<SocketAddr>,
}

/// The stub zones of `stubs` that learn their servers, on or off, by the id of their zone, with
/// what makes their servers their own and whether they are on.
fn learning_in(stubs: &zone::Stubs) -> BTreeMap<zone::ZoneId, (Identity, bool)> {
    stubs
        .iter()
        .filter_map(|stub| match stub.source() {
            zone::StubSource::Learned { primaries } => {
                let mut primaries = primaries.clone();
                primaries.sort_unstable();
                primaries.dedup();
                let identity = Identity {
                    apex: stub.apex().clone(),
                    primaries,
                };
                Some((stub.id().clone(), (identity, stub.enabled())))
            }
            zone::StubSource::Static(_) => None,
        })
        .collect()
}

/// What one refresh of the stub at `apex` learned, from the first of `primaries` that answers
/// every question before `until`, or why each one failed.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the refresh task of a later commit calls it")
)]
pub(crate) async fn refresh(
    client: &resolver::UpstreamClient,
    apex: &dns_proto::Name<'_>,
    primaries: &[SocketAddr],
    until: tokio::time::Instant,
) -> Result<zone::LearnedStub, String> {
    let mut failures = Vec::with_capacity(primaries.len());
    for primary in primaries {
        if tokio::time::Instant::now() >= until {
            failures.push(String::from("the refresh ran out of its time"));
            break;
        }
        match ask(client, apex, primaries, *primary, until).await {
            Ok(learned) => return Ok(learned),
            Err(failure) => failures.push(format!("{primary}: {failure}")),
        }
    }
    Err(failures.join("; "))
}

/// The exchange of a refresh with one primary.
async fn ask(
    client: &resolver::UpstreamClient,
    apex: &dns_proto::Name<'_>,
    primaries: &[SocketAddr],
    primary: SocketAddr,
    until: tokio::time::Instant,
) -> Result<zone::LearnedStub, String> {
    let mut learning = zone::Learning::new(apex, primaries);
    for _ in 0..MOST_QUESTIONS {
        let request = resolver::Request::new(learning.question());
        let mut reply = Err(String::from("no question asked"));
        // The client checks the ID, the source and the question of each reply, and asks again over
        // TCP where a datagram came back truncated. A question with no reply is asked again, as a
        // walk asks a server again, because one lost datagram is no reason to give up a primary.
        for _ in 0..QUESTION_TRIES {
            // Each copy waits the timeout of the client, the `upstream_timeout` of the revision,
            // and the refresh as a whole waits no longer than `until`.
            let attempt = until.min(tokio::time::Instant::now() + client.timeout());
            let exchange = client
                .exchange(
                    &request,
                    resolver::UpstreamProtocol::Udp,
                    &resolver::UpstreamAddress::plain(primary),
                    attempt,
                    resolver::Recursion::Clear,
                    resolver::client::OnMismatch::Escalate,
                )
                .await;
            reply = exchange.reply.map_err(|error| error.to_string());
            if reply.is_ok() || tokio::time::Instant::now() >= until {
                break;
            }
        }
        match learning
            .take(&reply?, SystemTime::now())
            .map_err(|error| error.to_string())?
        {
            zone::Learned::Ask(next) => learning = next,
            zone::Learned::Done(learned) => return Ok(learned),
        }
    }
    Err(format!(
        "asked {MOST_QUESTIONS} questions and learned no set of servers"
    ))
}

/// When the next refresh of a stub is due, from what it holds and from the last failure since it
/// last learned anything. A stub with nothing learned is due at once, and after a failure it waits
/// the retry of its timers, or the shortest retry where it holds none. A stub holds its servers
/// until the refresh of its timers ends. A time of refresh later than `now`, after the clock moved
/// back, is due at once, and a failure later than `now` counts as one at `now`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the refresh task of a later commit calls it")
)]
pub(crate) fn next_refresh(
    held: Option<&zone::LearnedStub>,
    failed_at: Option<SystemTime>,
    now: SystemTime,
) -> SystemTime {
    if let Some(failed_at) = failed_at {
        let retry = held.map_or(zone::MIN_STUB_RETRY, |held| held.timers().retry());
        return failed_at.min(now) + retry;
    }
    match held {
        Some(held) if held.refreshed() <= now => held.refreshed() + held.timers().refresh(),
        Some(_) | None => now,
    }
}

/// The stubs of a revision that learn their servers, on or off, by the id of their zone, with
/// what makes their servers their own and whether they are on.
type Known = BTreeMap<zone::ZoneId, (Identity, bool)>;

/// Hold what each stub zone of `stubs` that learns its servers kept in its `stub.zone`, on or off,
/// so a start serves those servers without waiting for a primary, and delete the file of each
/// zone that is no such stub of the revision. A file that does not load is logged and left out,
/// and one from other primaries is deleted, because the primaries of the stub changed while the
/// server was stopped. Gives the stubs and the ids of those whose file loaded.
fn load(
    state_root: &Path,
    stubs: &zone::Stubs,
    held: &pipeline::LearnedStubs,
) -> (Known, BTreeSet<zone::ZoneId>) {
    let learning = learning_in(stubs);
    let mut loaded = BTreeSet::new();
    for (id, (identity, _)) in &learning {
        match config::learned_stubs::read(state_root, id, &identity.apex, &identity.primaries) {
            Ok(Some(learned)) => {
                held.put(id.clone(), learned);
                loaded.insert(id.clone());
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    zone = %id,
                    %error,
                    "the stub zone did not load its stub.zone, and asks its primaries"
                );
                if error.setting.as_deref() == Some("primaries")
                    && let Err(error) = config::learned_stubs::remove(state_root, id)
                {
                    tracing::warn!(zone = %id, %error, "the stub.zone of other primaries stays");
                }
            }
        }
    }
    let kept: BTreeSet<zone::ZoneId> = learning.keys().cloned().collect();
    if let Err(error) = config::learned_stubs::remove_all_but(state_root, &kept) {
        tracing::warn!(%error, "the stub.zone of a stub zone that left the configuration stays");
    }
    (learning, loaded)
}

/// The load of what the stubs learned at a start, from the first commit of the start until the
/// refresh task takes over. A commit of the start can come before the binary reaches the task: a
/// command that the recovery finishes, the reconcile of the files edited while the server was
/// stopped, and the publish of the replay of the journals. Each loads the files for its revision
/// before the pipeline reloads, so no revision of the start is served without the servers that
/// its stubs kept. Review found the load after the reconcile, which can start the listeners.
pub(crate) struct Start {
    state_root: PathBuf,
    held: Arc<pipeline::LearnedStubs>,
    state: Mutex<Loading>,
}

/// Where the load of a start stands.
#[derive(Debug)]
enum Loading {
    /// The stubs and the loaded ids of the last commit, or `None` before the first commit.
    Commits(Option<(Known, BTreeSet<zone::ZoneId>)>),
    /// The task follows the revisions, and a commit loads nothing.
    Taken,
}

impl Start {
    /// The load of the files under `state_root` into `held`, which the pipeline routes from.
    pub(crate) fn new(state_root: PathBuf, held: Arc<pipeline::LearnedStubs>) -> Self {
        Self {
            state_root,
            held,
            state: Mutex::new(Loading::Commits(None)),
        }
    }

    /// Load the files for the stubs of a revision that a commit of the start puts in force,
    /// inside the publishing lock and before the pipeline reloads. A stub whose file an earlier
    /// commit loaded, and that this revision does not load, forgets its servers.
    pub(crate) fn commit(&self, stubs: &zone::Stubs) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Loading::Commits(before) = &*state else {
            return;
        };
        let (known, loaded) = load(&self.state_root, stubs, &self.held);
        if let Some((_, earlier)) = before {
            for id in earlier.difference(&loaded) {
                self.held.remove(id);
            }
        }
        *state = Loading::Commits(Some((known, loaded)));
    }

    /// The stubs of the last commit, for the task, which follows every revision after them. The
    /// caller holds the publishing lock, so no commit lands between the two.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the refresh task of a later commit calls it")
    )]
    fn take(&self) -> Known {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match std::mem::replace(&mut *state, Loading::Taken) {
            Loading::Commits(last) => last.map(|(known, _)| known).unwrap_or_default(),
            Loading::Taken => Known::new(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use dns_proto::{Class, Message, Name, RData, Rcode, Record, RecordType, Ttl};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// A primary of `corp.example` on loopback that holds `dc1.corp.example` at `address`. It
    /// drops the first `drops` copies of each question, and a silent one answers nothing. It
    /// counts the questions.
    struct Primary {
        socket: SocketAddr,
        asked: Arc<AtomicUsize>,
    }

    async fn primary_with(silent: bool, drops: usize, address: [u8; 4]) -> Primary {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            let mut copies: HashMap<(Name<'static>, RecordType), usize> = HashMap::new();
            while let Ok((len, sender)) = socket.recv_from(&mut buffer).await {
                counted.fetch_add(1, Ordering::SeqCst);
                if silent {
                    continue;
                }
                let query = Message::parse(&buffer[..len]).unwrap();
                let question = query.questions[0].clone().into_owned();
                let copy = copies
                    .entry((question.name.clone(), question.qtype))
                    .or_default();
                *copy += 1;
                if *copy <= drops {
                    continue;
                }
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.flags = reply.flags.with_authoritative(true);
                let ttl = Ttl::new(300).unwrap();
                let record =
                    |data: RData<'static>| Record::new(question.name.clone(), Class::IN, ttl, data);
                match (question.name.to_string().as_str(), question.qtype) {
                    ("corp.example.", RecordType::SOA) => {
                        reply.answers.push(record(RData::Soa(soa())));
                    }
                    ("corp.example.", RecordType::NS) => {
                        reply
                            .answers
                            .push(record(RData::Ns(name("dc1.corp.example"))));
                    }
                    ("dc1.corp.example.", RecordType::A) => {
                        reply.answers.push(record(RData::A(address.into())));
                    }
                    ("dc1.corp.example.", RecordType::AAAA) => {}
                    _ => reply.set_rcode(Rcode::REFUSED),
                }
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, sender).await;
            }
        });
        Primary {
            socket: local,
            asked,
        }
    }

    async fn primary(silent: bool) -> Primary {
        primary_with(silent, 0, [10, 0, 0, 53]).await
    }

    fn soa() -> dns_proto::Soa<'static> {
        dns_proto::Soa {
            mname: name("dc1.corp.example"),
            rname: name("admin.corp.example"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }
    }

    fn client() -> resolver::UpstreamClient {
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200))
    }

    fn until() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(10)
    }

    pub(crate) fn corp() -> zone::ZoneId {
        zone::ZoneId::new("corp").unwrap()
    }

    /// One stub of a revision: its id, its apex, its primaries, and whether it is on.
    pub(crate) type Wanted<'a> = (&'a str, &'a str, &'a [SocketAddr], bool);

    /// The revision `revision` with the stubs of `stubs`.
    pub(crate) fn revision(revision: u64, stubs: &[Wanted<'_>]) -> config::Snapshot {
        let stubs = stubs
            .iter()
            .map(|(id, apex, primaries, on)| {
                zone::StubZone::new(
                    zone::ZoneId::new(id).unwrap(),
                    name(apex),
                    *on,
                    zone::StubSource::Learned {
                        primaries: primaries.to_vec(),
                    },
                )
                .unwrap()
            })
            .collect();
        config::Snapshot::new(
            revision,
            config::Node::default(),
            config::Server::default(),
            config::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
        .with_stubs(
            Arc::new(zone::Stubs::without_zones(stubs).unwrap()),
            Vec::new(),
        )
    }

    /// What `corp.example` learned at `refreshed` from `primaries`: `dc1` at 10.0.0.54.
    pub(crate) fn learned_at(refreshed: SystemTime, primaries: &[SocketAddr]) -> zone::LearnedStub {
        let servers = zone::StubServers::read(
            &name("corp.example"),
            "$TTL 300\n@ IN NS dc1\ndc1 IN A 10.0.0.54\n",
        )
        .unwrap();
        zone::LearnedStub::new(
            servers,
            refreshed,
            zone::StubTimers::of_soa(&soa()),
            primaries,
        )
    }

    /// A refresh learns the servers, the timers of the SOA of its primary, and its primaries.
    /// Where the first primary is silent, the next one is asked from the start, and the failure of
    /// each names it.
    #[tokio::test]
    async fn a_refresh_asks_the_next_primary_where_one_fails() {
        let silent = primary(true).await;
        let answering = primary(false).await;
        let primaries = [silent.socket, answering.socket];
        let learned = refresh(&client(), &name("corp.example"), &primaries, until())
            .await
            .expect("the second primary answers");
        assert!(silent.asked.load(Ordering::SeqCst) >= 1);
        assert!(learned.from_primaries(&primaries));
        let servers: Vec<_> = learned
            .servers()
            .servers()
            .iter()
            .map(|server| (server.name().clone(), server.addresses().to_vec()))
            .collect();
        assert_eq!(
            servers,
            [(
                name("dc1.corp.example"),
                vec![std::net::IpAddr::from([10, 0, 0, 53])]
            )]
        );
        let failed = refresh(&client(), &name("corp.example"), &[silent.socket], until())
            .await
            .expect_err("nobody answers");
        assert!(failed.contains(&silent.socket.to_string()), "{failed}");
    }

    /// A question that gets no reply is asked again, twice at most, before the primary is given
    /// up: a primary that drops the first two copies of each question still teaches the stub, and
    /// one that drops three does not (LSN1-8).
    #[tokio::test]
    async fn a_question_with_no_reply_is_asked_again() {
        let dropping = primary_with(false, 2, [10, 0, 0, 53]).await;
        let learned = refresh(
            &client(),
            &name("corp.example"),
            &[dropping.socket],
            until(),
        )
        .await
        .expect("the third copy of each question gets its reply");
        assert_eq!(learned.servers().servers().len(), 1);
        let stubborn = primary_with(false, 3, [10, 0, 0, 53]).await;
        refresh(
            &client(),
            &name("corp.example"),
            &[stubborn.socket],
            until(),
        )
        .await
        .expect_err("three copies at most");
    }

    /// The next refresh: at once with nothing learned, at the end of the refresh of the timers
    /// after a refresh, at once where the time of the refresh is past the clock, and the retry
    /// after a failure, the shortest one where nothing was learned. A failure later than the clock
    /// counts as one now, so a clock that moved back does not hold the retry off (LS1-011).
    #[test]
    fn the_next_refresh_follows_the_timers() {
        let noon = SystemTime::UNIX_EPOCH + Duration::from_secs(1_792_152_000);
        let held = learned_at(noon, &["192.0.2.53:53".parse().unwrap()]);
        let hour = Duration::from_secs(3600);
        let retry = Duration::from_secs(600);
        assert_eq!(next_refresh(None, None, noon), noon);
        assert_eq!(next_refresh(Some(&held), None, noon), noon + hour);
        assert_eq!(next_refresh(Some(&held), None, noon - hour), noon - hour);
        let failed = noon + 2 * hour;
        assert_eq!(
            next_refresh(Some(&held), Some(failed), failed),
            failed + retry
        );
        assert_eq!(
            next_refresh(None, Some(failed), failed),
            failed + zone::MIN_STUB_RETRY
        );
        assert_eq!(
            next_refresh(Some(&held), Some(noon + 30 * hour), noon + 2 * hour),
            noon + 2 * hour + retry
        );
    }

    /// A start loads a `stub.zone` only for the primaries that wrote it. A file of other
    /// primaries is not loaded, and is deleted, and the file of a zone that is no learned stub of
    /// the revision goes too (LS1-001).
    #[test]
    fn a_start_loads_only_the_file_of_its_primaries() {
        let primaries: [SocketAddr; 1] = ["192.0.2.53:53".parse().unwrap()];
        let dir = tempfile::tempdir().unwrap();
        let other: SocketAddr = "192.0.2.99:53".parse().unwrap();
        let gone = zone::ZoneId::new("gone").unwrap();
        let snapshot = revision(1, &[("corp", "corp.example", &primaries, true)]);
        let own = learned_at(SystemTime::now(), &primaries);
        config::learned_stubs::write(dir.path(), &corp(), &own).unwrap();
        let held = pipeline::LearnedStubs::default();
        load(dir.path(), &snapshot.stubs, &held);
        assert!(
            held.get(&corp()).is_some(),
            "the file of its primaries did not load"
        );
        let theirs = learned_at(SystemTime::now(), &[other]);
        config::learned_stubs::write(dir.path(), &corp(), &theirs).unwrap();
        let left = learned_at(SystemTime::now(), &primaries);
        config::learned_stubs::write(dir.path(), &gone, &left).unwrap();
        let held = pipeline::LearnedStubs::default();
        load(dir.path(), &snapshot.stubs, &held);
        assert!(
            held.get(&corp()).is_none(),
            "the file of other primaries loaded"
        );
        assert!(!config::learned_stubs::path(dir.path(), &corp()).exists());
        assert!(!config::learned_stubs::path(dir.path(), &gone).exists());
    }

    /// Each commit of the start loads the files for its revision. A stub whose file an earlier
    /// commit loaded, and whose primaries the next revision changed, forgets its servers, and the
    /// task takes over with the stubs of the last commit, after which a commit loads nothing
    /// (LS1-004).
    #[test]
    fn each_commit_of_the_start_loads_its_revision() {
        let ours: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let theirs: SocketAddr = "192.0.2.99:53".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let held = Arc::new(pipeline::LearnedStubs::default());
        let start = Start::new(dir.path().to_path_buf(), Arc::clone(&held));
        let file = learned_at(SystemTime::now(), &[ours]);
        config::learned_stubs::write(dir.path(), &corp(), &file).unwrap();
        start.commit(&revision(1, &[("corp", "corp.example", &[ours], true)]).stubs);
        assert!(
            held.get(&corp()).is_some(),
            "the first commit loaded nothing"
        );
        let moved = revision(2, &[("corp", "corp.example", &[theirs], true)]);
        start.commit(&moved.stubs);
        assert!(
            held.get(&corp()).is_none(),
            "the servers of other primaries"
        );
        let known = start.take();
        assert_eq!(known, learning_in(&moved.stubs));
        config::learned_stubs::write(dir.path(), &corp(), &file).unwrap();
        start.commit(&revision(3, &[("corp", "corp.example", &[ours], true)]).stubs);
        assert!(
            held.get(&corp()).is_none(),
            "a commit after the take loaded"
        );
    }

    /// A start from a `stub.zone` past its expire answers SERVFAIL with code 22 under the stub, at
    /// once and asking no server, through the settings that the binary builds for the revision
    /// (LS1-012).
    #[tokio::test]
    async fn a_start_from_an_expired_file_answers_servfail_22() {
        let primaries: [SocketAddr; 1] = ["192.0.2.53:53".parse().unwrap()];
        let dir = tempfile::tempdir().unwrap();
        let expired = learned_at(
            SystemTime::now() - Duration::from_secs(2 * 86_400),
            &primaries,
        );
        config::learned_stubs::write(dir.path(), &corp(), &expired).unwrap();
        let held = Arc::new(pipeline::LearnedStubs::default());
        let start = Start::new(dir.path().to_path_buf(), Arc::clone(&held));
        let service = pipeline::DnsService::new().with_learned_stubs(Arc::clone(&held));
        let live = config::Live::starting();
        let snapshot = revision(1, &[("corp", "corp.example", &primaries, true)]);
        live.publish_after(snapshot, |snapshot| {
            start.commit(&snapshot.stubs);
            service.reload(
                1,
                crate::build_settings(snapshot, &crate::Walking::default()),
            );
        });
        let question = dns_proto::Question {
            name: name("www.corp.example"),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let mut query = Message::query(0x1234, dns_proto::Opcode::QUERY, question);
        query.edns = Some(dns_proto::Edns::new(1232));
        query.flags = query.flags.with_recursion_desired(true);
        let mut bytes = Vec::new();
        query.write(&mut bytes).unwrap();
        let context = pipeline::QueryContext {
            client: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 5353)),
            arrived_on: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 53)),
            transport: pipeline::Transport::Udp,
            max_udp_payload: 1232,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: pipeline::Relays::Ip {
                proxy_header: false,
                http: None,
            },
            gate: None,
        };
        let asked = std::time::Instant::now();
        let mut out = Vec::new();
        service.handle(&bytes, context, &mut out).await;
        let answer = Message::parse(&out).unwrap();
        assert_eq!(answer.rcode(), Rcode::SERVFAIL);
        let codes: Vec<dns_proto::InfoCode> = answer
            .edns
            .as_ref()
            .map(|edns| {
                edns.extended_errors()
                    .filter_map(Result::ok)
                    .map(|error| error.code())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(codes, [dns_proto::InfoCode::NO_REACHABLE_AUTHORITY]);
        assert!(
            asked.elapsed() < Duration::from_millis(500),
            "a server was asked"
        );
    }
}
