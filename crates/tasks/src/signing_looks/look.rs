//! One look at the servers of one signed zone.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use config::SignedZone;
use dns_proto::{Dnskey, Name, Serial};
use pipeline::{NoLook, ParentAsked};
use resolver::look::{
    ApexDenial, Delivery, Heard, LOOK_SENDS, LookBudget, Missing, ParentMissing, ParentReply,
    ServerQuestion, ServerReply, Unasked, ZoneAddresses,
};
use signer::{FirstDs, Word, first_ds_key};
use state::{DsTtlSeen, WaitKind};
use tadoru_core::{
    AskedParent, LookSources, RolloverWait, ServerOrigin, UnixSeconds, ZoneLook, ZoneServer,
};
use tokio::sync::mpsc;
use zone::signed_file::Denial;
use zone_store::zone_clock::SharedClock;

use super::debt::{Debts, Number};
use super::report::{server_of, step_missing, unconfirmed};
use super::rollover::{ByWait, Next, Rolled, Shown};
use super::rows::{ListWrites, Rows, Writer, wait_look};
use super::stated::OfStep;
use super::{Network, Store};
use crate::evidence::{ParentShown, from_settings, parent_shown, showed, unreached};
use crate::zone_seen::{Naming, ParentSource, ServerList, ServerSources, naming};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::signing_looks::look";

/// How long one look can take.
pub(super) const LOOK_TIME: Duration = Duration::from_secs(60);
/// The most replies of the servers of a parent that wait to be read.
pub(super) const PARENT_REPLIES: usize = 256;
const DNS_PORT: u16 = 53;

/// What a look found.
pub(super) struct Looked {
    pub(super) report: ZoneLook,
    /// Whether a wait of the zone runs, or has to begin.
    pub(super) waits_run: bool,
    /// Each address that this look asked and that confirmed.
    pub(super) confirmed: BTreeSet<SocketAddr>,
    /// The same for each wait of a rollover.
    pub(super) confirmed_waits: ByWait,
    /// What comes next in such a rollover.
    pub(super) next: Next,
    /// What the looks of its step showed so far.
    pub(super) of_step: OfStep,
}

/// What a look takes from the task.
pub(super) struct Kept {
    pub(super) debts: Debts,
    /// The last debt that was made when this look began.
    pub(super) began: Number,
    pub(super) writes: mpsc::Sender<()>,
    /// Each address that the look before asked and that confirmed.
    pub(super) confirmed: BTreeSet<SocketAddr>,
    /// The same for each wait of a rollover.
    pub(super) confirmed_waits: ByWait,
    /// What the looks before showed of the step of a rollover.
    pub(super) of_step: OfStep,
}

/// Run `work` on the rows of the zone on the blocking pool. `None` where it panicked.
async fn blocking<S: Store, T: Send + 'static>(
    writer: &Writer<S>,
    rows: &mut Rows,
    work: impl FnOnce(&Writer<S>, &mut Rows) -> T + Send + 'static,
) -> Option<T> {
    let (own_writer, mut own) = (writer.clone(), rows.clone());
    let done = tokio::task::spawn_blocking(move || {
        let gave = work(&own_writer, &mut own);
        (own, gave)
    });
    match done.await {
        Ok((own, gave)) => {
            *rows = own;
            Some(gave)
        }
        Err(error) => {
            // Nobody knows what was written, or what it was about.
            let _ = writer.debts.again(&writer.zone.zone);
            writer.debts.cut(&writer.zone.zone);
            tracing::error!(
                target: TARGET,
                error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                "a write of a look at a signed zone panicked"
            );
            None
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
    // The read does not have what no write could store. A write of this look can store it and end the
    // debt, so the look takes it before that.
    let ds_ttl = zone.ds_ttl.with(kept.debts.of(&zone.zone).ds_ttl);
    let zone = Arc::new(SignedZone { ds_ttl, ..zone });
    let writer = Writer {
        store,
        clock: Arc::clone(&clock),
        zone: Arc::clone(&zone),
        debts: kept.debts,
        began: kept.began,
        writes: kept.writes,
    };
    let mut rows = Rows::of(&zone);
    let had_time = rows.has_unsigned_time();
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
    let (is_listed, is_ended) = halves(&asked);
    let source_replies: &[ParentReply] = match &asked {
        Ok(_) => &replies,
        Err(_) => &[],
    };
    let shown = parent_shown(source_replies, is_listed, is_ended);
    let settings = asked
        .as_ref()
        .map_or_else(|_| BTreeSet::new(), |asked| from_settings(&asked.servers));
    let asked_parent = match &asked {
        Err(NoLook::LocalUse) => AskedParent::LocalUse,
        Err(NoLook::Routed) => AskedParent::Routed,
        Ok(_) | Err(NoLook::NoValidator | NoLook::NoWalk | NoLook::Parent(_)) => {
            AskedParent::Public
        }
    };
    let (shown, naming) = match &asked {
        Ok(asked) => (
            shown.with_unasked(&asked.servers),
            naming(&asked.servers, source_replies),
        ),
        Err(_) => (shown, Naming::Open),
    };
    // The servers that keep the list of the zone from being whole, where they are the one reason.
    let gaps = match &asked {
        Ok(asked) if naming == Naming::Unreached => unreached(&asked.servers, source_replies),
        _ => Vec::new(),
    };
    let (parent, knows_parent) = match asked {
        Err(NoLook::LocalUse) => (ParentSource::NoneByRule, true),
        _ => {
            let asked = ParentSource::Asked {
                replies: source_replies,
                naming,
                is_ended,
            };
            (asked, naming == Naming::Whole && is_ended)
        }
    };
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
        ds_ttl: shown.ds_ttl(),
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
    // A person can speak for such a server, and this host still did not ask it.
    let is_reached = (server_replies.iter()).all(|reply| reply.heard != Heard::NoRoute);
    let mut seen = list.seen(server_replies, &zone.file);
    seen.servers.is_ended &= delivery == Some(Delivery::Whole);
    let is_asked = list.can_ask_all() && is_reached;
    let whole = is_asked && seen.servers.is_listed && seen.servers.is_ended;
    let judged = writer.judged(&rows, &seen, &shown.servers);
    let mut missing = match &judged {
        Ok(FirstDs::Waits(wait) | FirstDs::GoesBack(wait)) => wait.missing().to_vec(),
        Ok(FirstDs::Stands) => Vec::new(),
        Err(error) => {
            tracing::warn!(
                target: TARGET,
                zone = zone.zone.as_str(),
                error = error as &(dyn std::error::Error + 'static),
                "the first DS of a signed zone is not judged"
            );
            Vec::new()
        }
    };
    let now = UnixSeconds::of(wall.unwrap_or_else(SystemTime::now));
    // A server confirms where it shows the keys as the judgment of a wait takes them, so it gave an
    // answer, at the serial of the wait or a later one. A server that is one version behind a zone
    // that changes confirms. One that is left out as gone is not in `seen`, so it confirmed nothing.
    let not_shown = match &judged {
        Ok(FirstDs::Waits(_)) => missing.clone(),
        // What takes the key back names no silent server, so each one is judged here.
        Ok(FirstDs::GoesBack(_) | FirstDs::Stands) | Err(_) => {
            let serial = waited_serial(&rows, &zone);
            seen.servers.shows_keys(&zone.file, serial, &[]).missing
        }
    };
    let unshown: BTreeSet<SocketAddr> = (not_shown.iter())
        .filter_map(server_of)
        .chain(seen.without_key.iter().copied())
        .chain(seen.not_ended.iter().copied())
        .collect();
    let taken = || seen.servers.servers.iter().map(|&(server, _)| server);
    let confirmed: BTreeSet<SocketAddr> =
        taken().filter(|server| !unshown.contains(server)).collect();
    // A server that did not confirm before, or that was not asked then, can have shown the old
    // thing until now, so the first DS wait does not count the time since the last look. Each wait of a
    // rollover has servers of its own that confirm it.
    if taken().any(|server| !kept.confirmed.contains(&server)) {
        blocking(&writer, &mut rows, |writer, rows| writer.cut_first(rows)).await;
    }
    let confirms_first =
        matches!(&judged, Ok(FirstDs::Waits(wait)) if wait.word() == Word::Confirms);
    if let Ok(judged) = judged {
        blocking(&writer, &mut rows, move |writer, rows| {
            writer.conclude(rows, &judged, answered, now);
        })
        .await;
    }
    let parent = shown.clone();
    // A key that gives no DS record says nothing, and the judgment above logs it.
    let showed = showed(&parent, &zone.file).unwrap_or_default();
    blocking(&writer, &mut rows, move |writer, rows| {
        writer.run_unsigned(rows, &shown, answered);
    })
    .await;
    let shown = Shown {
        parent: writer.parent_after(&parent),
        zone: seen,
        look: answered,
        confirms_first,
        wall: wall.map(UnixSeconds::of),
        confirmed: kept.confirmed_waits,
        of_step: kept.of_step,
    };
    let rolled = blocking(&writer, &mut rows, move |writer, rows| {
        writer.run_rollover(rows, shown)
    })
    .await;
    let Rolled {
        next,
        confirmed: confirmed_waits,
        missing: of_rollover,
        is_long,
        mut step,
        can_be_stated,
        of_step,
    } = rolled.unwrap_or_default();
    // In a cancel the person waits for the first DS wait of the old key too.
    let mut of_step_missing = match writer.first_goal().is_some() {
        true => missing.clone(),
        false => Vec::new(),
    };
    of_step_missing.extend_from_slice(&of_rollover);
    if of_step_missing.contains(&signer::Missing::Servers) {
        // A person has to know which server to repair, because no statement is there before the parent is right.
        of_step_missing.extend(gaps.into_iter().map(signer::Missing::ParentSilent));
    }
    if writer.first_goal().is_some() {
        // Once the old key is ready, no wait of a cancel asks the servers of the zone. One that shows another
        // key set is named all the same, because it needs a person.
        let is_wrong = |one: &signer::Missing| {
            use signer::Missing::{Behind, OtherKeys, OtherSigner};
            matches!(one, Behind(_) | OtherKeys(_) | OtherSigner(_))
        };
        missing.extend(not_shown.into_iter().filter(is_wrong));
    }
    missing.extend(of_rollover);
    // A root server that the settings name can have the zone too.
    let of_zone = |server| ZoneServer {
        server,
        origin: origin(server),
        from_settings: settings.contains(&server),
    };
    if let Some(step) = &mut step {
        let named = step_missing(&of_step_missing, of_zone, &settings);
        (step.missing, step.more_missing) = named;
        step.can_be_stated = can_be_stated.into_iter().map(of_zone).collect();
    }
    let (unconfirmed, cut) = unconfirmed(&missing, of_zone);
    Looked {
        // A change of a key has no row until its next look confirms. A key that was
        // ready for another key file is not ready for this one.
        waits_run: rows.ready.is_none()
            || rows.ready != first_ds_key(&zone.file).ok()
            || rows.waits.iter().any(|row| row.kind != WaitKind::Unsigned)
            || rows.unsigned_runs(&parent, had_time)
            || writer.rolls_a_key(),
        confirmed,
        confirmed_waits,
        next,
        of_step,
        report: ZoneLook {
            apex: zone.apex.to_string(),
            key_file: *zone.file.identity().octets(),
            at: now,
            whole,
            unconfirmed,
            cut,
            rollover: is_long.then_some(RolloverWait::Long),
            parent: showed,
            sources: LookSources {
                named: zone.named.get().cloned().unwrap_or_default(),
                mark: zone.sources_mark(),
            },
            asked_parent,
            step,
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

/// Whether the servers of the parent are all known, and whether the look at them came to its end. A
/// person can speak for what the first one lacks, and never for what the second one lacks.
pub(super) fn halves(asked: &Result<ParentAsked, NoLook>) -> (bool, bool) {
    let is_cut = |one: &ParentMissing| matches!(one.why, Unasked::Spent | Unasked::OverBound);
    match asked {
        Ok(asked) => (
            asked.servers.is_whole(),
            asked.delivery == Delivery::Whole && !asked.servers.missing.iter().any(is_cut),
        ),
        // Nobody is there to ask, so nothing more comes. Each other reason is of this server, and a
        // parent can still name a key.
        Err(NoLook::LocalUse) => (false, true),
        Err(_) => (false, false),
    }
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
                let has_ds = parent_shown(std::slice::from_ref(&reply), false, false);
                replies.push(reply);
                // A DS record ends what the wait before an end of signing proved, before the look
                // reads on.
                // No end of signing passes while the write of this waits for a thread.
                for at in writer.unsigned_again(rows, &has_ds) {
                    writer.store.old_coming(&rows.waits[at]);
                }
                // A DS of the key that goes starts the wait of its rollover again, and no step passes
                // meanwhile either.
                let old = writer.old_at_parent(rows, &has_ds);
                for wait in &old {
                    writer.store.old_coming(wait);
                }
                // The look is not polled here, so it reads on only after the writes.
                blocking(writer, rows, move |writer, rows| {
                    writer.start_again_marked(rows, &old, has_ds.ds_ttl());
                    writer.ds_shown(rows, &has_ds);
                })
                .await;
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
                let old = writer.old_at_servers(rows, &seen);
                if !old.is_empty() {
                    // No step of the change can pass while the write of this waits for a thread.
                    for wait in &old {
                        writer.store.old_coming(wait);
                    }
                    blocking(writer, rows, move |writer, rows| {
                        writer.start_again_marked(rows, &old, DsTtlSeen::default());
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

/// What a lookup that did not run gives: the list did not come to its end.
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use resolver::look::{ListedServer, NoParent, ParentServers};

    use super::*;

    /// Only a bound, the end of the time and a reason of this server leave a look open.
    /// Breaks: each reason of the list leaves it open. A route counts as a zone with no parent.
    #[test]
    fn a_person_can_speak_only_for_a_look_that_ended() {
        let name = |text| Name::from_text(text).unwrap();
        let asked = |why: Option<Unasked>, delivery| {
            let missing = why.map(|why| ParentMissing {
                server: name("b.test"),
                address: None,
                why,
                is_above: false,
                has_answered: false,
            });
            let servers = ParentServers {
                zone: name("test"),
                servers: vec![ListedServer {
                    name: name("a.test"),
                    delegated: true,
                    at_apex: true,
                    addresses: vec![[192, 0, 2, 1].into()],
                }],
                missing: missing.into_iter().collect(),
            };
            Ok(ParentAsked { servers, delivery })
        };
        let (all, part) = (Delivery::Whole, Delivery::Part);
        for (asked, expected) in [
            (asked(None, all), (true, true)),
            (asked(None, part), (true, false)),
            (asked(Some(Unasked::Spent), all), (false, false)),
            (asked(Some(Unasked::OverBound), all), (false, false)),
            (asked(Some(Unasked::Lookup), all), (false, true)),
            (asked(Some(Unasked::NoRoute), all), (false, true)),
            (asked(Some(Unasked::Unclear), all), (false, true)),
            (Err(NoLook::LocalUse), (false, true)),
            (Err(NoLook::Routed), (false, false)),
            (Err(NoLook::NoValidator), (false, false)),
            (Err(NoParent::Spent.into()), (false, false)),
        ] {
            assert_eq!(halves(&asked), expected, "{asked:?}");
        }
    }
}
