//! One look at the servers of one signed zone.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use config::SignedZone;
use dns_proto::{Dnskey, Name, Serial};
use pipeline::{NoLook, ParentAsked};
use resolver::look::{
    ApexDenial, Delegated, Delivery, LOOK_SENDS, LookBudget, Missing, ParentReply, ServerQuestion,
    ServerReply, Unasked, ZoneAddresses,
};
use signer::{FirstDs, FirstDsError, first_ds_key};
use tadoru_core::{ServerOrigin, UnixSeconds, ZoneLook};
use tokio::sync::mpsc;
use zone::signed_file::Denial;
use zone_store::zone_clock::SharedClock;

use super::debt::{Debts, Number};
use super::report::{server_of, unconfirmed};
use super::rows::{ListWrites, Rows, Writer, wait_look};
use super::{Network, Store};
use crate::evidence::{ParentShown, parent_shown};
use crate::zone_seen::{ParentSource, ServerList, ServerSources};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::signing_looks::look";

/// How long one look can take.
const LOOK_TIME: Duration = Duration::from_secs(60);
/// The most replies of the servers of a parent that wait to be read.
const PARENT_REPLIES: usize = 256;
const DNS_PORT: u16 = 53;

/// What a look found.
pub(super) struct Looked {
    pub(super) report: ZoneLook,
    /// Whether a wait of the zone runs, or has to begin.
    pub(super) waits_run: bool,
    /// Each address that this look asked and that confirmed.
    pub(super) confirmed: BTreeSet<SocketAddr>,
}

/// What a look takes from the task.
pub(super) struct Kept {
    pub(super) debts: Debts,
    /// The last debt that was made when this look began.
    pub(super) began: Number,
    pub(super) writes: mpsc::Sender<()>,
    /// Each address that the look before asked and that confirmed.
    pub(super) confirmed: BTreeSet<SocketAddr>,
}

/// Run `work` on the rows of the zone on the blocking pool.
async fn blocking<S: Store>(
    writer: &Writer<S>,
    rows: &mut Rows,
    work: impl FnOnce(&Writer<S>, &mut Rows) + Send + 'static,
) {
    let (own_writer, mut own) = (writer.clone(), rows.clone());
    let done = tokio::task::spawn_blocking(move || {
        work(&own_writer, &mut own);
        own
    });
    match done.await {
        Ok(own) => *rows = own,
        Err(error) => {
            // Nobody knows what was written, or what it was about.
            let _ = writer.debts.again(&writer.zone.zone);
            writer.debts.cut(&writer.zone.zone);
            tracing::error!(
                target: TARGET,
                error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                "a write of a look at a signed zone panicked"
            );
        }
    }
}

pub(super) async fn look<N: Network, S: Store>(
    network: Arc<N>,
    store: Arc<S>,
    clock: Arc<SharedClock>,
    zone: SignedZone,
    kept: Kept,
) -> Looked {
    // One setting of the server for the whole look.
    let network = network.pin();
    let zone = Arc::new(zone);
    let writer = Writer {
        store,
        clock: Arc::clone(&clock),
        zone: Arc::clone(&zone),
        debts: kept.debts,
        began: kept.began,
        writes: kept.writes,
    };
    let mut rows = Rows::of(&zone);
    // Before this look counts anything.
    blocking(&writer, &mut rows, |writer, rows| {
        writer.pay(rows);
        writer.marked(rows);
    })
    .await;
    let family = network.family();
    let budget = LookBudget::new(LOOK_SENDS);
    let deadline = std::time::Instant::now() + LOOK_TIME;

    let (replies, asked) = ask_parent(&*network, &writer, &mut rows, &budget, deadline).await;
    let (source_whole, source_replies): (bool, &[ParentReply]) = match &asked {
        Ok(asked) => (
            asked.servers.is_whole() && asked.delivery == Delivery::Whole,
            &replies,
        ),
        Err(_) => (false, &[]),
    };
    let parent = match asked {
        Err(NoLook::LocalUse) => ParentSource::NoneByRule,
        _ => ParentSource::Asked {
            replies: source_replies,
            whole: source_whole,
        },
    };
    let knows_parent = match &parent {
        ParentSource::Asked { replies, whole } => {
            *whole
                && !replies
                    .iter()
                    .any(|one| one.delegated == Delegated::Unknown)
        }
        ParentSource::NoneByRule => true,
    };
    let shown = parent_shown(source_replies, source_whole);
    let history: Vec<SocketAddr> = rows.servers.iter().map(|row| row.server).collect();
    let sources = ServerSources {
        parent,
        version: &zone.version,
        notify: &zone.targets,
        history: &history,
        lost: rows.lost.is_some(),
        family,
    };
    let names = sources.names();
    // A write that adds time also asks that the addresses of these names are what they are now.
    let named = names.names.iter().map(|server| server.name.clone());
    let _ = zone.named.set(named.collect());
    let found = network
        .addresses(names.names.clone(), budget.clone(), deadline)
        .await
        .unwrap_or_else(|_| nothing_found(&zone.apex, names.names.len()));
    let list = sources.listed(&names, &found);
    // A server that the family setting leaves out has its address and is in `delegated`.
    let is_left_out = |one: &Missing| one.why == Unasked::Family && one.address.is_some();
    let writes = ListWrites {
        ds_ttl: shown.largest_ttl,
        named: list.delegated.clone(),
        lost: list.lost,
        knows_named: knows_parent && !list.lost && found.missing.iter().all(is_left_out),
    };
    blocking(&writer, &mut rows, move |writer, rows| {
        writer.list(rows, &writes);
    })
    .await;

    let origin = origins(&list, &found, &zone.targets);
    let (server_replies, delivery) = ask_servers(
        &*network, &writer, &mut rows, &list, &shown, &budget, deadline,
    )
    .await;
    // The clock of the waits, right after the last answer. It can wait for a write, so it is read on
    // the blocking pool.
    // It gets the clock alone: a read of it is no write, so the stop does not wait for it.
    let own = Arc::clone(&clock);
    let read = tokio::task::spawn_blocking(move || {
        let answered = wait_look(&own);
        (answered, own.with_limit_and_wall(|_, wall| wall))
    });
    let (answered, wall) = match read.await {
        Ok((answered, wall)) => (answered, wall.ok()),
        Err(_) => (None, None),
    };
    let replied: BTreeSet<SocketAddr> = (server_replies.iter()).map(|reply| reply.server).collect();
    let mut seen = list.seen(server_replies, &zone.file);
    seen.servers.whole &= delivery == Some(Delivery::Whole);
    let whole = seen.servers.whole;
    let judged = writer.judged(&rows, &seen, &shown.servers);
    let missing = match &judged {
        Ok(FirstDs::Waits(wait) | FirstDs::GoesBack(wait)) => wait.missing().to_vec(),
        Ok(FirstDs::Stands) => Vec::new(),
        // In a change of the key that the parent names, the version in force says what a server
        // has to show.
        Err(FirstDsError::Rollover) => {
            let serving = zone.version.served_soa().serial;
            let mut missing = seen.servers.shows_keys(&zone.file, serving, &[]).missing;
            let without = seen.without_key.iter().copied();
            missing.extend(without.map(signer::Missing::OtherKeys));
            missing
        }
        Err(FirstDsError::Ds(error)) => {
            tracing::warn!(
                target: TARGET,
                zone = zone.zone.as_str(),
                error = error as &(dyn std::error::Error + 'static),
                "a key of a signed zone gives no DS"
            );
            Vec::new()
        }
    };
    let now = UnixSeconds::of(wall.unwrap_or_else(SystemTime::now));
    // A reply confirms where the judgment of the first DS takes it so. It asks for the serial of
    // the wait or a later one, so a server that is one version behind a zone that changes confirms.
    // A server that is left out as gone is not in `seen`, so it confirmed nothing.
    let not_shown = match &judged {
        Ok(FirstDs::Waits(_) | FirstDs::GoesBack(_)) => missing.clone(),
        Ok(FirstDs::Stands) | Err(_) => {
            let serial = waited_serial(&rows, &zone);
            seen.servers.shows_keys(&zone.file, serial, &[]).missing
        }
    };
    let unshown: BTreeSet<SocketAddr> = (not_shown.iter())
        .filter_map(server_of)
        .chain(seen.without_key.iter().copied())
        .collect();
    let taken = || seen.servers.servers.iter().map(|&(server, _)| server);
    let confirmed: BTreeSet<SocketAddr> = taken()
        .filter(|server| replied.contains(server) && !unshown.contains(server))
        .collect();
    // A server that did not confirm before, or that was not asked then, can have shown the old
    // thing until now, so no wait counts the time since the last look.
    if taken().any(|server| !kept.confirmed.contains(&server)) {
        blocking(&writer, &mut rows, |writer, rows| {
            writer.cut_waits(rows);
        })
        .await;
    }
    if let Ok(judged) = judged {
        blocking(&writer, &mut rows, move |writer, rows| {
            writer.conclude(rows, &judged, answered, now);
        })
        .await;
    }
    let (unconfirmed, cut) = unconfirmed(&missing, origin);
    Looked {
        // A change of the zone signing key has no row until its next look confirms. A key that was
        // ready for another key file is not ready for this one.
        waits_run: rows.ready.is_none()
            || rows.ready != first_ds_key(&zone.file).ok()
            || !rows.waits.is_empty()
            || writer.rolls_zsk(),
        confirmed,
        report: ZoneLook {
            apex: zone.apex.to_string(),
            key_file: *zone.file.identity().octets(),
            at: now,
            whole,
            unconfirmed,
            cut,
        },
    }
}

/// The serial that a server has to have now: that of a wait of the key file, and the one that the
/// zone serves where no wait has one.
fn waited_serial(rows: &Rows, zone: &SignedZone) -> Serial {
    let file = Some(*zone.file.identity().octets());
    let of_file = rows.waits.iter().filter(|row| row.key_identity == file);
    let serial = of_file.filter_map(|row| row.serial).next();
    serial.map_or(zone.version.served_soa().serial, Serial::new)
}

/// What the servers of the parent say, each reply judged as it comes.
async fn ask_parent<N: Network, S: Store>(
    network: &N,
    writer: &Writer<S>,
    rows: &mut Rows,
    budget: &LookBudget,
    deadline: std::time::Instant,
) -> (Vec<ParentReply>, Result<ParentAsked, NoLook>) {
    let (sender, mut reader) = mpsc::channel(PARENT_REPLIES);
    let apex = writer.zone.apex.clone();
    let mut asking = std::pin::pin!(network.parent(apex, budget.clone(), deadline, sender));
    let mut replies = Vec::new();
    let mut asked = None;
    loop {
        tokio::select! {
            biased;
            reply = reader.recv() => {
                let Some(reply) = reply else { break };
                let shown = parent_shown(std::slice::from_ref(&reply), false);
                replies.push(reply);
                if !shown.too_many.is_empty() {
                    let ttl = shown.largest_ttl;
                    // The look is not polled here, so it reads on only after the write.
                    blocking(writer, rows, move |writer, rows| writer.too_many(rows, ttl)).await;
                }
            }
            done = &mut asking, if asked.is_none() => asked = Some(done),
        }
    }
    let asked = match asked {
        Some(asked) => asked,
        None => asking.await,
    };
    (replies, asked)
}

/// What each server of the zone says. An old thing is stored as soon as a reply shows it.
async fn ask_servers<N: Network, S: Store>(
    network: &N,
    writer: &Writer<S>,
    rows: &mut Rows,
    list: &ServerList,
    shown: &ParentShown,
    budget: &LookBudget,
    deadline: std::time::Instant,
) -> (Vec<ServerReply>, Option<Delivery>) {
    let servers = list.servers().collect();
    let question = question(&writer.zone);
    let (mut reader, asking) = network.servers(servers, question, budget.clone(), deadline);
    let mut asking = std::pin::pin!(asking);
    let mut replies: Vec<ServerReply> = Vec::new();
    let mut delivery = None;
    let mut is_stored = false;
    loop {
        tokio::select! {
            biased;
            reply = reader.recv() => {
                let Some(reply) = reply else { break };
                replies.push(reply);
                let seen = list.seen(replies.clone(), &writer.zone.file);
                let old = writer.old_of_rollover(rows, &seen);
                if !old.is_empty() {
                    // No step of the change can pass while the write of this waits for a thread.
                    for wait in &old {
                        writer.store.old_coming(wait);
                    }
                    blocking(writer, rows, move |writer, rows| {
                        writer.start_again_marked(rows, &old);
                    })
                    .await;
                }
                if is_stored {
                    continue;
                }
                let Ok(judged) = writer.judged(rows, &seen, &shown.servers) else {
                    continue;
                };
                if writer.is_old(rows, &judged) {
                    is_stored = true;
                    blocking(writer, rows, move |writer, rows| writer.old(rows, &judged)).await;
                }
            }
            done = &mut asking, if delivery.is_none() => delivery = Some(done),
        }
    }
    let delivery = match delivery {
        Some(delivery) => delivery,
        None => asking.await,
    };
    (replies, delivery.ok())
}

fn question(zone: &SignedZone) -> ServerQuestion {
    let denial = zone.version.signed().and_then(|signed| signed.denial());
    let keys: Vec<Dnskey<'static>> = (zone.file.keys().iter())
        .map(|key| key.key().dnskey().clone())
        .collect();
    ServerQuestion {
        apex: zone.apex.clone(),
        denial: match denial {
            Some(Denial::Nsec3) => ApexDenial::Nsec3Param,
            Some(Denial::Nsec) | None => ApexDenial::Nsec,
        },
        keys,
    }
}

/// What a lookup that did not run gives: the list cannot be whole.
fn nothing_found(apex: &Name<'static>, names: usize) -> ZoneAddresses {
    ZoneAddresses {
        servers: vec![BTreeSet::new(); names],
        missing: vec![Missing {
            server: apex.clone(),
            address: None,
            why: Unasked::Spent,
        }],
    }
}

/// Where each address of `list` came from.
fn origins(
    list: &ServerList,
    found: &ZoneAddresses,
    targets: &[SocketAddr],
) -> impl Fn(SocketAddr) -> ServerOrigin + use<> {
    let delegated = list.delegated.clone();
    let of_names: BTreeSet<SocketAddr> = (found.servers.iter().flatten())
        .map(|&address| SocketAddr::new(address, DNS_PORT))
        .collect();
    let targets: BTreeSet<SocketAddr> = targets.iter().copied().collect();
    move |server| {
        if delegated.contains(&server) {
            ServerOrigin::Delegation
        } else if of_names.contains(&server) {
            ServerOrigin::NsSet
        } else if targets.contains(&server) {
            ServerOrigin::NotifyTarget
        } else {
            ServerOrigin::History
        }
    }
}
